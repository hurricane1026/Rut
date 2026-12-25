#include "rut/runtime/l4_proxy.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/runtime/epoll_backend.h"
#include "rut/runtime/io_uring_backend.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/tls_preread.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {
namespace {
constexpr int kConnections = 128;
constexpr int kBuffer = 16384;
constexpr int kWatches = 1 + kConnections * 4;
constexpr u64 kSecond = 1000000ULL;
using SocketFd = decltype(socket(AF_INET, SOCK_STREAM, 0));  // RUT_32BIT: ABI POSIX socket fd.
using SessionSlot = range_int<0, kConnections>;
using Side = range_int<0, 2>;
using DirectionIndex = range_int<0, 2>;
using WatchId = range_int<0, kWatches>;

[[nodiscard]] u64 deadline(u64 now, u64 delta) {
    u64 result = 0;
    if (add_overflow(now, delta, &result)) return UINT64_MAX;
    return result;
}

struct Watch {
    SocketFd fd = -1;
    IoWatchGeneration generation = 0;
    bool armed = false;
    bool cancelling = false;
    bool cancel_done = false;
};
struct Direction {
    char bytes[kBuffer];
    i64 begin = 0;
    i64 end = 0;
    bool eof = false;
    bool fin = false;
    bool read_ready = true;
    bool write_ready = true;
};
struct Session {
    SocketFd fd[2] = {-1, -1};
    Direction flow[2];
    u64 progress = 0;
    u64 accepted = 0;
    bool preface = false;
    bool active = false;
    bool connecting = false;
    bool preread = false;
    TlsPrereadState hello{};
    bool retiring = false;
};

[[nodiscard]] u64 now_us() {
    const i64 now = monotonic_us_i64();
    return range_int{now}.max(range_constant<0>()).to_u64();
}

template <typename Backend>
[[nodiscard]] i64 harvest(Backend& b, IoEvent* events, u64 now);
template <>
[[nodiscard]] i64 harvest(EpollBackend& b, IoEvent* events, u64) {
    return b.wait(events, 128, nullptr, 0, 100);
}
template <>
i64 harvest(IoUringBackend& b, IoEvent* events, u64 now) {
    u64 deadline_ns = 0;
    const u64 wait_until = deadline(now, kSecond / 10);
    if (mul_overflow(wait_until, u64{1000}, &deadline_ns))
        return b.wait_l4(events, 128, true, UINT64_MAX);
    return b.wait_l4(events, 128, true, deadline_ns);
}
template <typename Backend>
void force_shutdown(Backend& backend) {
    backend.shutdown();
}
template <>
void force_shutdown(IoUringBackend& backend) {
    backend.shutdown_l4_force();
}
template <typename Backend>
[[nodiscard]] bool arm_failure_is_fatal(Backend&) {
    return false;
}
template <>
[[nodiscard]] bool arm_failure_is_fatal(EpollBackend&) {
    return true;
}
template <typename Backend>
[[nodiscard]] bool failed(Backend&) {
    return false;
}
template <>
[[nodiscard]] bool failed(IoUringBackend& b) {
    return b.failure_code() != 0;
}

template <typename Backend>
class Proxy {
    Backend backend_;
    MappedArray<Session> sessions_;
    Watch watches_[kWatches]{};
    sockaddr_in target_{};
    const MqttRoute* routes_ = nullptr;
    const SniTargetTable* targets_ = nullptr;
    SocketFd listener_ = -1;
    bool failed_ = false;
    bool draining_ = false;
    u64 accept_after_ = 0;

    [[nodiscard]] Session& session(SessionSlot slot) { return sessions_.data()[slot.index()]; }
    [[nodiscard]] static WatchId watch_id(SessionSlot slot, Side side, DirectionIndex direction) {
        return slot.scaled_by<4>() + side.scaled_by<2>() + direction + range_constant<1>();
    }
    [[nodiscard]] Watch& watch(WatchId id) { return watches_[id.index()]; }
    [[nodiscard]] bool arm(WatchId id, SocketFd fd, IoL4Mask mask) {
        Watch& w = watch(id);
        if (w.armed || w.cancelling) return true;
        if (w.generation == UINT32_MAX) {
            failed_ = true;
            return false;
        }
        IoWatchGeneration next = 0;
        IoWatchGeneration counter = w.generation;
        if (!allocate_io_generation(counter, next, UINT32_MAX)) {
            failed_ = true;
            return false;
        }
        if (!backend_.l4_arm(fd, id.to<IoWatchId>(), next, mask)) {
            if (failed(backend_) || arm_failure_is_fatal(backend_)) failed_ = true;
            return false;
        }
        w.fd = fd;
        w.generation = next;
        w.armed = true;
        return true;
    }
    void cancel(WatchId id) {
        Watch& w = watch(id);
        if (w.armed && !w.cancelling && backend_.l4_cancel(w.fd, id.to<IoWatchId>(), w.generation))
            w.cancelling = true;
        if (failed(backend_)) failed_ = true;
    }
    void retire(SessionSlot slot) { session(slot).retiring = true; }
    void cleanup(SessionSlot slot) {
        Session& s = session(slot);
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const Side side = side_index;
            for (const auto d_index : checked_index_range<2>::constant<2>())
                cancel(watch_id(slot, side, d_index));
        }
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const Side side = side_index;
            for (const auto d_index : checked_index_range<2>::constant<2>()) {
                const Watch& w = watch(watch_id(slot, side, d_index));
                if (w.armed || w.cancelling) return;
            }
        }
        for (const auto side : checked_index_range<2>::constant<2>())
            if (s.fd[side.index()] >= 0) close(s.fd[side.index()]);
        s = Session{};
    }
    void connect_target(SessionSlot slot, const sockaddr_in& target, u64 now) {
        Session& s = session(slot);
        s.progress = now;
        s.fd[1] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (s.fd[1] < 0) {
            retire(slot);
            return;
        }
        if (connect(s.fd[1], reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0)
            s.connecting = false;
        else if (errno == EINPROGRESS)
            s.connecting = true;
        else
            retire(slot);
    }
    // -2 means incomplete, -1 invalid; otherwise the selected route index.
    [[nodiscard]] int classify(const Direction& f) const {
        const auto* b = reinterpret_cast<const unsigned char*>(f.bytes);
        if (f.end >= 1 && b[0] != 0x10) return -1;
        if (f.end >= 2 && (b[1] < 13 || b[1] > 35)) return -1;
        constexpr unsigned char fixed[] = {0, 4, 'M', 'Q', 'T', 'T', 4, 2};
        for (const auto i : checked_index_range<8>::constant<8>()) {
            const auto offset = i + range_constant<2>();
            if (f.end > offset.value() && b[offset.index()] != i.at(fixed)) return -1;
        }
        if (f.end >= 13 && b[12] != 0) return -1;
        if (f.end < 14) return -2;
        range_int<1, 24> length;
        range_int<13, 36> remaining;
        if (!length.try_set(b[13]) || !remaining.try_set(b[1]) ||
            remaining.value() != (range_constant<12>() + length).value())
            return -1;
        if (f.end < (range_constant<14>() + length).value()) return -2;
        for (const auto i : checked_index_range<23>::constant<23>()) {
            if (i.value() >= length.value()) break;
            const unsigned char c = b[(i + range_constant<14>()).index()];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
                return -1;
        }
        for (const auto i : checked_index_range<2>::constant<2>()) {
            const char* name = routes_[i.index()].client_id;
            if (name && strnlen(name, 24) == length.to_u64() &&
                memcmp(name, b + 14, length.to_u64()) == 0)
                return i.to<int>();
        }
        return -1;
    }
    void advance_preface(SessionSlot slot, u64 now) {
        Session& s = session(slot);
        Direction& f = s.flow[0];
        if (now >= deadline(s.accepted, 3 * kSecond)) {
            retire(slot);
            return;
        }
        if (f.read_ready) {
            f.read_ready = false;
            range_int<0, kBuffer> end;
            if (!end.try_set(f.end)) {
                retire(slot);
                return;
            }
            const auto space = range_constant<kBuffer>() - end;
            const ssize_t n = recv(s.fd[0], f.bytes + end.index(), space.to_u64(), 0);
            if (n == 0) {
                retire(slot);
                return;
            }
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) retire(slot);
            } else {
                range_int<1, kBuffer + 1> received;
                range_int<0, kBuffer + 1> new_end;
                if (!received.try_set(n) || n > space.value() ||
                    !new_end.try_set((end + received).value()))
                    RUT_TRAP("invalid MQTT preface");
                f.end = new_end.value();
                const int selected = classify(f);
                if (selected == -1) {
                    retire(slot);
                    return;
                }
                if (selected >= 0) {
                    s.preface = false;
                    range_int<0, 2> route;
                    if (!route.try_set(selected)) RUT_TRAP("invalid MQTT route");
                    connect_target(slot, routes_[route.index()].target, now);
                    return;
                }
            }
        }
        if (!s.retiring) {
            Side side;
            DirectionIndex direction;
            if (!side.try_set(0) || !direction.try_set(0)) RUT_TRAP("invalid L4 direction");
            [[maybe_unused]] const bool armed =
                arm(watch_id(slot, side, direction), s.fd[0], kL4Read);
        }
    }
    void accept_ready(u64 now) {
        for ([[maybe_unused]] const auto budget : checked_index_range<32>::constant<32>()) {
            SessionSlot slot;
            bool found = false;
            for (const auto slot_index :
                 checked_index_range<kConnections>::constant<kConnections>()) {
                const SessionSlot candidate = slot_index;
                if (!session(candidate).active) {
                    slot = candidate;
                    found = true;
                    break;
                }
            }
            if (!found) return;
            int fd = accept4(listener_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0) {
                const int error = errno;
                if (error == EAGAIN || error == EWOULDBLOCK) return;
                if (error == EMFILE || error == ENFILE) {
                    accept_after_ = deadline(now, kSecond);
                    return;
                }
                switch (error) {
                    case EINTR:
                    case ECONNABORTED:
                    case ENETDOWN:
                    case EPROTO:
                    case ENOPROTOOPT:
                    case EHOSTDOWN:
                    case ENONET:
                    case EHOSTUNREACH:
                    case EOPNOTSUPP:
                    case ENETUNREACH:
                        continue;
                    default:
                        failed_ = true;
                        return;
                }
            }
            Session& s = session(slot);
            s.active = true;
            s.fd[0] = fd;
            s.progress = now;
            s.accepted = now;
            if (routes_)
                s.preface = true;
            else if (targets_)
                s.preread = true;
            else
                connect_target(slot, target_, now);
        }
    }
    void advance(SessionSlot slot, u64 now) {
        Session& s = session(slot);
        if (s.retiring) {
            cleanup(slot);
            return;
        }
        if (s.preface) {
            advance_preface(slot, now);
            if (s.retiring) {
                cleanup(slot);
                return;
            }
            if (s.preface) return;
        }
        if (now >= deadline(s.progress, (s.preread || s.connecting) ? 3 * kSecond : 60 * kSecond)) {
            retire(slot);
            cleanup(slot);
            return;
        }
        if (s.preread) {
            Direction& f = s.flow[0];
            range_int<0, kBuffer + 1> end;
            if (!end.try_set(f.end)) {
                retire(slot);
                cleanup(slot);
                return;
            }
            if (f.read_ready && end.value() < kBuffer) {
                f.read_ready = false;
                const auto capacity = range_constant<kBuffer>() - end;
                const ssize_t n = recv(s.fd[0], f.bytes + end.index(), capacity.to_u64(), 0);
                if (n > 0) {
                    range_int<1, kBuffer + 1> received;
                    if (!received.try_set(n) || !end.try_set((end + received).value())) {
                        retire(slot);
                        cleanup(slot);
                        return;
                    }
                    f.end = end.value();
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    retire(slot);
                    cleanup(slot);
                    return;
                }
            }
            char name[254]{};
            const auto result = tls_preread(s.hello,
                                            reinterpret_cast<const u8*>(f.bytes),
                                            f.end,
                                            reinterpret_cast<u8*>(s.flow[1].bytes),
                                            kBuffer,
                                            name);
            if (result == TlsPrereadResult::Found) {
                const sockaddr_in* target = nullptr;
                range_int<0, kMaxSniTargets + 1> count;
                if (count.try_set(targets_->count)) {
                    for (range_int<0, kMaxSniTargets> i; i < count.value();) {
                        if (__builtin_strcmp(targets_->entries[i.index()].name, name) == 0) {
                            target = &targets_->entries[i.index()].address;
                            break;
                        }
                        if (!i.try_set((i + range_constant<1>()).value())) break;
                    }
                }
                if (!target) {
                    retire(slot);
                    cleanup(slot);
                    return;
                }
                s.preread = false;
                f.begin = 0;
                f.write_ready = true;
                connect_target(slot, *target, now);
                if (s.retiring) {
                    cleanup(slot);
                    return;
                }
            } else if (result == TlsPrereadResult::Reject || f.end == kBuffer) {
                retire(slot);
                cleanup(slot);
                return;
            } else {
                Side side;
                DirectionIndex direction;
                if (!side.try_set(0) || !direction.try_set(0)) RUT_TRAP("invalid L4 direction");
                [[maybe_unused]] const bool armed =
                    arm(watch_id(slot, side, direction), s.fd[0], kL4Read);
                return;
            }
        }
        if (s.connecting) {
            Side side;
            DirectionIndex direction;
            if (!side.try_set(1) || !direction.try_set(1)) RUT_TRAP("invalid L4 direction");
            [[maybe_unused]] const bool armed =
                arm(watch_id(slot, side, direction), s.fd[1], kL4Write);
            return;
        }
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const Side side = side_index;
            const Side other_side = range_constant<1>() - side;
            Direction& f = s.flow[side.index()];
            if (f.begin < f.end && f.write_ready) {
                range_int<0, kBuffer + 1> begin;
                range_int<1, kBuffer + 1> end;
                if (!begin.try_set(f.begin) || !end.try_set(f.end))
                    RUT_TRAP("invalid L4 buffer range");
                const auto pending = (end - begin).max(range_constant<1>());
                f.write_ready = false;
                ssize_t n = send(s.fd[other_side.index()],
                                 f.bytes + begin.index(),
                                 pending.to<u16>(),
                                 MSG_NOSIGNAL);
                if (n > 0) {
                    range_int<1, kBuffer + 1> sent;
                    if (!sent.try_set(n) || sent.value() > pending.value() ||
                        !begin.try_set((begin + sent).value()))
                        RUT_TRAP("invalid L4 send");
                    f.begin = begin.value();
                    s.progress = now;
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    retire(slot);
                    break;
                }
                if (f.begin == f.end) {
                    f.begin = f.end = 0;
                    f.read_ready = true;
                }
            }
            if (f.begin == f.end && !f.eof && f.read_ready) {
                f.read_ready = false;
                ssize_t n = recv(s.fd[side.index()], f.bytes, sizeof(f.bytes), 0);
                if (n > 0) {
                    range_int<1, kBuffer + 1> received;
                    if (!received.try_set(n)) RUT_TRAP("invalid L4 receive");
                    f.end = received.value();
                    f.write_ready = true;
                    s.progress = now;
                } else if (n == 0)
                    f.eof = true;
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    retire(slot);
                    break;
                }
            }
            if (f.eof && f.begin == f.end && !f.fin) {
                if (shutdown(s.fd[other_side.index()], SHUT_WR) < 0 && errno != ENOTCONN) {
                    retire(slot);
                    break;
                }
                f.fin = true;
            }
            if (!f.eof && f.begin == f.end) {
                DirectionIndex direction;
                if (!direction.try_set(0)) RUT_TRAP("invalid L4 direction");
                [[maybe_unused]] const bool armed =
                    arm(watch_id(slot, side, direction), s.fd[side.index()], kL4Read);
            }
            if (f.begin < f.end) {
                DirectionIndex direction;
                if (!direction.try_set(1)) RUT_TRAP("invalid L4 direction");
                [[maybe_unused]] const bool armed =
                    arm(watch_id(slot, other_side, direction), s.fd[other_side.index()], kL4Write);
            }
        }
        if (s.retiring || (s.flow[0].fin && s.flow[1].fin)) {
            retire(slot);
            cleanup(slot);
        }
    }
    void event(const IoEvent& e, u64 now) {
        if (e.type != IoEventType::L4Ready && e.type != IoEventType::L4Cancel) return;
        WatchId incoming_id;
        if (!incoming_id.try_set(e.conn_id)) {
            failed_ = true;
            return;
        }
        Watch& w = watch(incoming_id);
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
        if (incoming_id.value() == 0) {
            if (e.result >= 0 && !draining_ && listener_ >= 0)
                accept_ready(now);
            else if (e.result < 0 && !draining_)
                failed_ = true;
            return;
        }
        range_int<1, kWatches> non_listener_id;
        if (!non_listener_id.try_set(e.conn_id)) {
            failed_ = true;
            return;
        }
        const auto offset = non_listener_id - range_constant<1>();
        SessionSlot slot;
        Side side;
        DirectionIndex direction;
        const u64 decoded = offset.to_u64();
        if (!slot.try_set(bounded_quotient<4>(decoded).value()) ||
            !side.try_set(bounded_quotient<2>(bounded_remainder<4>(decoded).to_u64()).value()) ||
            !direction.try_set(bounded_remainder<2>(decoded).value())) {
            failed_ = true;
            return;
        }
        Session& s = session(slot);
        if (!s.active || s.retiring) return;
        if (e.result < 0) {
            retire(slot);
            return;
        }
        if (!s.connecting) {
            if (direction.value() == 0)
                s.flow[side.index()].read_ready = true;
            else {
                const Side other_side = range_constant<1>() - side;
                s.flow[other_side.index()].write_ready = true;
            }
        }
        if (s.connecting && side.value() == 1 && direction.value() == 1) {
            int error = 0;
            socklen_t len = sizeof(error);
            if (getsockopt(s.fd[1], SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0)
                retire(slot);
            else
                s.connecting = false;
        }
    }

public:
    [[nodiscard]] int run(SocketFd listener,
                          const sockaddr_in& target,
                          volatile sig_atomic_t* stop,
                          bool use_uring,
                          void (*ready)(int, bool),
                          const MqttRoute* routes = nullptr,
                          const SniTargetTable* targets = nullptr) {
        listener_ = listener;
        target_ = target;
        routes_ = routes;
        targets_ = targets;
        if (!sessions_.init(kConnections) || !backend_.init(0, -1, 256) || !backend_.enable_l4()) {
            backend_.shutdown();
            close(listener_);
            return 1;
        }
        WatchId kListenerWatch;
        if (!kListenerWatch.try_set(0)) RUT_TRAP("invalid listener watch id");
        if (!arm(kListenerWatch, listener_, kL4Read)) {
            backend_.shutdown();
            close(listener_);
            return 1;
        }
        if (ready) ready(listener_, use_uring);
        u64 drain_start = 0;
        while (!failed_) {
            u64 now = now_us();
            if (!now) {
                failed_ = true;
                break;
            }
            if (stop && *stop && !draining_) {
                draining_ = true;
                drain_start = now;
            }
            if (draining_) cancel(kListenerWatch);
            bool occupied = false;
            bool free_slot = false;
            for (const auto slot_index :
                 checked_index_range<kConnections>::constant<kConnections>()) {
                const SessionSlot slot = slot_index;
                Session& s = session(slot);
                if (s.active) {
                    occupied = true;
                    if (draining_ && (s.preread || now >= deadline(drain_start, 3 * kSecond)))
                        retire(slot);
                    advance(slot, now);
                } else
                    free_slot = true;
            }
            if (!draining_ && free_slot && now >= accept_after_) {
                [[maybe_unused]] const bool armed = arm(kListenerWatch, listener_, kL4Read);
            }
            const Watch& listener_watch = watch(kListenerWatch);
            if (draining_ && !occupied && !listener_watch.armed && !listener_watch.cancelling)
                break;
            if (draining_ && now >= deadline(drain_start, 4 * kSecond)) {
                failed_ = true;
                break;
            }
            IoEvent events[128]{};
            i64 count = harvest(backend_, events, now);
            if (count < 0 || failed(backend_)) {
                failed_ = true;
                break;
            }
            if (stop && *stop && !draining_) {
                draining_ = true;
                drain_start = now;
            }
            checked_index_range<128> event_indices;
            if (!checked_index_range<128>::try_make(count, &event_indices)) {
                failed_ = true;
                break;
            }
            for (const auto index : event_indices) event(events[index.index()], now);
        }
        force_shutdown(backend_);
        close(listener_);
        for (const auto slot_index : checked_index_range<kConnections>::constant<kConnections>()) {
            Session& s = session(slot_index);
            if (!s.active) continue;
            for (const auto side : checked_index_range<2>::constant<2>())
                if (s.fd[side.index()] >= 0) close(s.fd[side.index()]);
        }
        return failed_ ? 1 : 0;
    }
};
}  // namespace

int run_tcp_proxy(int listener_fd,
                  const sockaddr_in& target,
                  bool use_uring,
                  volatile sig_atomic_t* stop,
                  void (*ready)(int, bool)) {
    if (use_uring) {
        Proxy<IoUringBackend> proxy;
        return proxy.run(listener_fd, target, stop, use_uring, ready);
    }
    Proxy<EpollBackend> proxy;
    return proxy.run(listener_fd, target, stop, use_uring, ready);
}

int run_tls_passthrough(int listener_fd,
                        const SniTargetTable& targets,
                        bool use_uring,
                        volatile sig_atomic_t* stop,
                        void (*ready)(int, bool)) {
    const sockaddr_in unused{};
    if (use_uring) {
        Proxy<IoUringBackend> proxy;
        return proxy.run(listener_fd, unused, stop, use_uring, ready, nullptr, &targets);
    }
    Proxy<EpollBackend> proxy;
    return proxy.run(listener_fd, unused, stop, use_uring, ready, nullptr, &targets);
}
int run_mqtt_proxy(int listener_fd,
                   const MqttRoute* routes,
                   bool use_uring,
                   volatile sig_atomic_t* stop,
                   void (*ready)(int, bool)) {
    if (!routes) {
        close(listener_fd);
        return 1;
    }
    const sockaddr_in unused{};
    if (use_uring) {
        Proxy<IoUringBackend> proxy;
        return proxy.run(listener_fd, unused, stop, true, ready, routes);
    }
    Proxy<EpollBackend> proxy;
    return proxy.run(listener_fd, unused, stop, false, ready, routes);
}
}  // namespace rut
