#include "rut/runtime/l4_udp_proxy.h"

#include "rut/runtime/epoll_backend.h"
#include "rut/runtime/io_uring_backend.h"
#include "rut/runtime/mapped_array.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {
namespace {
constexpr int kPeers = 128;
constexpr int kBuffer = 16384;
constexpr int kWatches = 2 + kPeers * 2;
constexpr u64 kSecond = 1000000ULL;
using SocketFd = decltype(socket(AF_INET, SOCK_DGRAM, 0));  // RUT_32BIT: ABI POSIX socket fd.
using PeerSlot = range_int<0, kPeers>;
using PeerLookup = range_int<-1, kPeers>;
using Direction = range_int<0, 2>;
using WatchId = range_int<0, kWatches>;
using PeerWatchId = range_int<2, kWatches>;

[[nodiscard]] u64 deadline(u64 now, u64 delay) {
    u64 result = 0;
    if (add_overflow(now, delay, &result)) return UINT64_MAX;
    return result;
}
[[nodiscard]] u64 now_us() {
    const i64 now = monotonic_us_i64();
    return range_int{now}.max(range_constant<0>()).to_u64();
}
struct Watch {
    SocketFd fd = -1;
    IoWatchGeneration generation = 0;
    bool armed = false;
    bool cancelling = false;
    bool cancel_done = false;
};
struct Packet {
    char data[kBuffer];
    i64 size = 0;
    bool occupied = false;
};
struct Peer {
    sockaddr_in address{};
    SocketFd fd = -1;
    u64 progress = 0;
    Packet upstream;
    Packet downstream;
    bool active = false;
    bool retiring = false;
    bool read_ready = false;
    bool write_ready = false;
};

template <typename Backend>
[[nodiscard]] i64 harvest(Backend& backend, IoEvent* events, u64 now);
template <>
[[nodiscard]] i64 harvest(EpollBackend& backend, IoEvent* events, u64) {
    return backend.wait(events, 128, nullptr, 0, 100);
}
template <>
[[nodiscard]] i64 harvest(IoUringBackend& backend, IoEvent* events, u64 now) {
    u64 ns = 0;
    if (mul_overflow(deadline(now, kSecond / 10), u64{1000}, &ns))
        return backend.wait_l4(events, 128, true, UINT64_MAX);
    return backend.wait_l4(events, 128, true, ns);
}
template <typename Backend>
[[nodiscard]] bool backend_failed(Backend&) {
    return false;
}
template <>
[[nodiscard]] bool backend_failed(IoUringBackend& backend) {
    return backend.failure_code() != 0;
}
template <typename Backend>
[[nodiscard]] bool permanent_arm_failure(Backend&) {
    return false;
}
template <>
[[nodiscard]] bool permanent_arm_failure(EpollBackend&) {
    return true;
}
template <typename Backend>
void teardown(Backend& backend) {
    backend.shutdown();
}
template <>
void teardown(IoUringBackend& backend) {
    backend.shutdown_l4_force();
}

[[nodiscard]] bool count_drop(i64* count) {
    i64 next = 0;
    if (add_overflow(*count, 1, &next)) return false;
    *count = next;
    return true;
}

// The caller supplies a nonblocking datagram socket. MSG_TRUNC reports an
// entire discarded datagram, including the case where its prefix filled us.
[[nodiscard]] ssize_t receive(int fd, char* data, sockaddr_in* address, bool* truncated) {
    iovec vector{data, kBuffer};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    if (address) {
        message.msg_name = address;
        message.msg_namelen = sizeof(*address);
    }
    const ssize_t n = recvmsg(fd, &message, MSG_TRUNC);
    range_int<0, INT32_MAX + 1LL> msg_flags;
    *truncated =
        n >= 0 &&
        (!msg_flags.try_set(message.msg_flags) ||
         (msg_flags.to_u64() & range_constant<MSG_TRUNC>().to_u64()) != 0 || n > kBuffer ||
         (address && (message.msg_namelen < sizeof(*address) || address->sin_family != AF_INET)));
    return n;
}

template <typename Backend>
class Proxy {
    Backend backend_;
    MappedArray<Peer> peers_;
    Watch watches_[kWatches]{};
    sockaddr_in target_{};
    char scratch_[kBuffer]{};
    SocketFd listener_ = -1;
    range_int<0, kPeers> cursor_ = range_int<0, kPeers>::constant<0>();
    i64 dropped_ = 0;
    bool listener_read_ready_ = false;
    bool listener_write_ready_ = true;
    bool stopping_ = false;
    bool failed_ = false;

    [[nodiscard]] Peer& peer(PeerSlot slot) { return peers_.data()[slot.index()]; }
    [[nodiscard]] static auto id(PeerSlot slot, Direction direction) {
        return slot.scaled_by<2>() + direction + range_constant<2>();
    }
    [[nodiscard]] bool arm(WatchId id_value, SocketFd fd, IoL4Mask mask) {
        Watch& w = watches_[id_value.index()];
        if (w.armed || w.cancelling) return true;
        IoWatchGeneration next = 0;
        IoWatchGeneration counter = w.generation;
        if (!allocate_io_generation(counter, next, UINT32_MAX)) {
            failed_ = true;
            return false;
        }
        const IoWatchId watch_id = id_value.to<IoWatchId>();
        if (!backend_.l4_arm(fd, watch_id, next, mask)) {
            if (backend_failed(backend_) || permanent_arm_failure(backend_)) failed_ = true;
            return false;
        }
        w.fd = fd;
        w.generation = next;
        w.armed = true;
        return true;
    }
    void cancel(WatchId id_value) {
        Watch& w = watches_[id_value.index()];
        const IoWatchId watch_id = id_value.to<IoWatchId>();
        if (w.armed && !w.cancelling && backend_.l4_cancel(w.fd, watch_id, w.generation))
            w.cancelling = true;
        if (backend_failed(backend_)) failed_ = true;
    }
    void cleanup(PeerSlot slot) {
        Peer& p = peer(slot);
        for (const auto direction : checked_index_range<2>::constant<2>())
            cancel(id(slot, direction));
        for (const auto direction : checked_index_range<2>::constant<2>()) {
            const Watch& w = watches_[id(slot, direction).index()];
            if (w.armed || w.cancelling) return;
        }
        if (p.fd >= 0) close(p.fd);
        p = Peer{};
    }
    [[nodiscard]] PeerLookup find_or_create(const sockaddr_in& address, u64 now) {
        PeerLookup free_slot = PeerLookup::constant<-1>();
        for (const auto index : checked_index_range<kPeers>::constant<kPeers>()) {
            Peer& p = peer(index);
            if (p.active && !p.retiring && now >= deadline(p.progress, 30 * kSecond))
                p.retiring = true;
            if (!p.active) {
                if (free_slot < 0) free_slot = PeerLookup{index};
            } else if (!p.retiring && p.address.sin_addr.s_addr == address.sin_addr.s_addr &&
                       p.address.sin_port == address.sin_port)
                return PeerLookup{index};
        }
        if (free_slot < 0) return PeerLookup::constant<-1>();
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return PeerLookup::constant<-1>();
        if (connect(fd, reinterpret_cast<const sockaddr*>(&target_), sizeof(target_)) < 0) {
            close(fd);
            return PeerLookup::constant<-1>();
        }
        PeerSlot slot;
        if (!slot.try_set(free_slot.value())) RUT_TRAP("invalid UDP peer");
        Peer& p = peer(slot);
        p.active = true;
        p.address = address;
        p.fd = fd;
        p.progress = now;
        return free_slot;
    }
    void read_listener(u64 now) {
        listener_read_ready_ = false;
        sockaddr_in address{};
        bool truncated = false;
        const ssize_t n = receive(listener_, scratch_, &address, &truncated);
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) failed_ = true;
            return;
        }
        if (truncated) {
            if (!count_drop(&dropped_)) return;
            return;
        }
        range_int<0, kBuffer + 1> length;
        if (!length.try_set(n)) RUT_TRAP("invalid UDP length");
        const PeerLookup slot = find_or_create(address, now);
        if (slot < 0) {
            if (!count_drop(&dropped_)) return;
            return;
        }
        PeerSlot peer_slot;
        if (!peer_slot.try_set(slot.value())) RUT_TRAP("invalid UDP peer");
        Peer& p = peer(peer_slot);
        if (p.upstream.occupied) {
            if (!count_drop(&dropped_)) return;
            return;
        }
        memcpy(p.upstream.data, scratch_, length.to_u64());
        p.upstream.size = length.value();
        p.upstream.occupied = true;
        p.write_ready = true;
    }
    void read_peer(Peer& p) {
        p.read_ready = false;
        bool truncated = false;
        const ssize_t n = receive(p.fd, scratch_, nullptr, &truncated);
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) p.retiring = true;
            return;
        }
        if (truncated) {
            if (!count_drop(&dropped_)) return;
            return;
        }
        range_int<0, kBuffer + 1> length;
        if (!length.try_set(n)) RUT_TRAP("invalid UDP length");
        if (p.downstream.occupied) {
            if (!count_drop(&dropped_)) return;
            return;
        }
        memcpy(p.downstream.data, scratch_, length.to_u64());
        p.downstream.size = length.value();
        p.downstream.occupied = true;
        listener_write_ready_ = true;
    }
    void send_upstream(Peer& p, u64 now) {
        p.write_ready = false;
        range_int<0, kBuffer + 1> length;
        if (!length.try_set(p.upstream.size)) RUT_TRAP("invalid UDP send length");
        const ssize_t n = send(p.fd, p.upstream.data, length.to_u64(), MSG_NOSIGNAL);
        if (n == length.value()) {
            p.upstream.occupied = false;
            p.progress = now;
        } else if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            p.retiring = true;
    }
    void send_downstream(u64 now) {
        if (!listener_write_ready_) return;
        range_int<0, kPeers> index;
        if (!index.try_set(cursor_.value())) RUT_TRAP("invalid UDP cursor");
        for ([[maybe_unused]] const auto step : checked_index_range<kPeers>::constant<kPeers>()) {
            Peer& p = peer(index);
            if (index.value() == kPeers - 1)
                index = range_int<0, kPeers>::constant<0>();
            else if (!index.try_set((index + range_constant<1>()).value()))
                RUT_TRAP("UDP cursor");
            if (!p.active || p.retiring || !p.downstream.occupied) continue;
            cursor_ = index;
            range_int<0, kBuffer + 1> length;
            if (!length.try_set(p.downstream.size)) RUT_TRAP("invalid UDP reply length");
            const ssize_t n = sendto(listener_,
                                     p.downstream.data,
                                     length.to_u64(),
                                     MSG_NOSIGNAL,
                                     reinterpret_cast<const sockaddr*>(&p.address),
                                     sizeof(p.address));
            if (n == length.value()) {
                p.downstream.occupied = false;
                p.progress = now;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                listener_write_ready_ = false;
            else
                p.retiring = true;
            return;
        }
    }
    void event(const IoEvent& e) {
        if (e.type != IoEventType::L4Ready && e.type != IoEventType::L4Cancel) return;
        WatchId watch_id;
        if (!watch_id.try_set(e.conn_id)) {
            failed_ = true;
            return;
        }
        Watch& w = watches_[watch_id.index()];
        if (w.generation != e.non_upstream_generation) return;
        if (e.type == IoEventType::L4Cancel) {
            w.cancel_done = true;
            if (!w.armed) {
                w.cancelling = false;
                w.cancel_done = false;
            }
            return;
        }
        w.armed = false;
        if (w.cancelling && w.cancel_done) {
            w.cancelling = false;
            w.cancel_done = false;
        }
        if (stopping_) return;
        if (watch_id < 2) {
            if (e.result < 0)
                failed_ = true;
            else if (watch_id == 0)
                listener_read_ready_ = true;
            else
                listener_write_ready_ = true;
            return;
        }
        PeerWatchId peer_watch_id;
        if (!peer_watch_id.try_set(watch_id.value())) {
            failed_ = true;
            return;
        }
        const auto offset = peer_watch_id - range_constant<2>();
        range_int<0, kPeers> slot;
        if (!slot.try_set(bounded_quotient<2>(offset.to_u64()).value())) {
            failed_ = true;
            return;
        }
        Peer& p = peer(slot);
        if (!p.active || p.retiring) return;
        if (e.result < 0)
            p.retiring = true;
        else if (bounded_remainder<2>(offset.to_u64()).value() == 0)
            p.read_ready = true;
        else
            p.write_ready = true;
    }

public:
    [[nodiscard]] int run(SocketFd listener,
                          const sockaddr_in& target,
                          bool use_uring,
                          volatile sig_atomic_t* stop,
                          void (*ready)(int, bool)) {
        listener_ = listener;
        target_ = target;
        if (!peers_.init(kPeers) || !backend_.init(0, -1, 256) || !backend_.enable_l4()) {
            backend_.shutdown();
            close(listener_);
            return 1;
        }
        if (!arm(WatchId::constant<0>(), listener_, kL4Read)) {
            backend_.shutdown();
            close(listener_);
            return 1;
        }
        if (ready) ready(listener_, use_uring);
        u64 stop_time = 0;
        while (!failed_) {
            const u64 now = now_us();
            if (!now) {
                failed_ = true;
                break;
            }
            if (stop && *stop && !stopping_) {
                stopping_ = true;
                stop_time = now;
            }
            if (stopping_) {
                cancel(WatchId::constant<0>());
                cancel(WatchId::constant<1>());
            } else if (listener_read_ready_)
                read_listener(now);
            bool occupied = false;
            bool replies = false;
            for (const auto index : checked_index_range<kPeers>::constant<kPeers>()) {
                Peer& p = peer(index);
                if (!p.active) continue;
                occupied = true;
                if (stopping_ || now >= deadline(p.progress, 30 * kSecond)) p.retiring = true;
                if (p.retiring) {
                    cleanup(index);
                    continue;
                }
                if (p.read_ready) read_peer(p);
                if (!p.retiring && p.upstream.occupied && p.write_ready) send_upstream(p, now);
                if (p.retiring) {
                    cleanup(index);
                    continue;
                }
                if (p.downstream.occupied) replies = true;
                if (!arm(id(index, Direction::constant<0>()), p.fd, kL4Read) && failed_) break;
                if (p.upstream.occupied &&
                    !arm(id(index, Direction::constant<1>()), p.fd, kL4Write) && failed_)
                    break;
            }
            if (!stopping_) {
                if (replies) {
                    send_downstream(now);
                    if (!arm(WatchId::constant<1>(), listener_, kL4Write) && failed_) break;
                }
                if (!arm(WatchId::constant<0>(), listener_, kL4Read) && failed_) break;
            }
            if (stopping_ && !occupied && !watches_[WatchId::constant<0>().index()].armed &&
                !watches_[WatchId::constant<0>().index()].cancelling &&
                !watches_[WatchId::constant<1>().index()].armed &&
                !watches_[WatchId::constant<1>().index()].cancelling)
                break;
            if (stopping_ && now >= deadline(stop_time, kSecond)) {
                failed_ = true;
                break;
            }
            IoEvent events[128]{};
            const i64 count = harvest(backend_, events, now);
            if (count < 0 || backend_failed(backend_)) {
                failed_ = true;
                break;
            }
            if (stop && *stop && !stopping_) {
                stopping_ = true;
                stop_time = now;
            }
            checked_index_range<128> indices;
            if (!checked_index_range<128>::try_make(count, &indices)) {
                failed_ = true;
                break;
            }
            for (const auto index : indices) event(events[index.index()]);
        }
        teardown(backend_);
        close(listener_);
        for (const auto index : checked_index_range<kPeers>::constant<kPeers>()) {
            Peer& p = peer(index);
            if (p.active && p.fd >= 0) close(p.fd);
        }
        return failed_ ? 1 : 0;
    }
};
}  // namespace

[[nodiscard]] int run_udp_proxy(int listener_fd,
                                const sockaddr_in& target,
                                bool use_uring,
                                volatile sig_atomic_t* stop,
                                void (*ready)(int, bool)) {
    if (use_uring) {
        Proxy<IoUringBackend> proxy;
        return proxy.run(listener_fd, target, true, stop, ready);
    }
    Proxy<EpollBackend> proxy;
    return proxy.run(listener_fd, target, false, stop, ready);
}
}  // namespace rut
