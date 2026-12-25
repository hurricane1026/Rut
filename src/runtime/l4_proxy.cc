#include "rut/runtime/l4_proxy.h"

#include "rut/runtime/epoll_backend.h"
#include "rut/runtime/io_uring_backend.h"
#include "rut/runtime/mapped_array.h"

#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {
namespace {
constexpr int kConnections = 128;
constexpr int kBuffer = 16384;
constexpr int kWatches = 1 + kConnections * 4;
constexpr u64 kSecond = 1000000ULL;

u64 deadline(u64 now, u64 delta) {
    u64 result = 0;
    return __builtin_add_overflow(now, delta, &result) ? UINT64_MAX : result;
}

struct Watch {
    int fd = -1;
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
    int fd[2] = {-1, -1};
    Direction flow[2];
    u64 progress = 0;
    bool active = false;
    bool connecting = false;
    bool retiring = false;
};

u64 now_us() {
    const i64 now = monotonic_us_i64();
    return now > 0 ? static_cast<u64>(now) : 0;
}

template <typename Backend>
i64 harvest(Backend& b, IoEvent* events, u64 now);
template <>
i64 harvest(EpollBackend& b, IoEvent* events, u64) {
    return b.wait(events, 128, nullptr, 0, 100);
}
template <>
i64 harvest(IoUringBackend& b, IoEvent* events, u64 now) {
    u64 deadline_ns = 0;
    const u64 wait_until = deadline(now, kSecond / 10);
    if (__builtin_mul_overflow(wait_until, u64{1000}, &deadline_ns)) deadline_ns = UINT64_MAX;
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
bool arm_failure_is_fatal(Backend&) {
    return false;
}
template <>
bool arm_failure_is_fatal(EpollBackend&) {
    return true;
}
template <typename Backend>
bool failed(Backend&) {
    return false;
}
template <>
bool failed(IoUringBackend& b) {
    return b.failure_code() != 0;
}

template <typename Backend>
class Proxy {
    Backend backend_;
    MappedArray<Session> sessions_;
    Watch watches_[kWatches]{};
    sockaddr_in target_{};
    int listener_ = -1;
    bool failed_ = false;
    bool draining_ = false;
    u64 accept_after_ = 0;

    Session& session(int slot) {
        range_int<0, kConnections> checked;
        if (!checked.try_set(slot)) RUT_TRAP("invalid L4 session");
        return sessions_.data()[checked.index()];
    }
    static int id(int slot, int side, int direction) { return 1 + slot * 4 + side * 2 + direction; }
    bool arm(int n, int fd, IoL4Mask mask) {
        range_int<0, kWatches> checked;
        if (!checked.try_set(n)) RUT_TRAP("invalid L4 watch id");
        Watch& w = watches_[checked.index()];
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
        const IoWatchId watch_id = checked.to<IoWatchId>();
        if (!backend_.l4_arm(fd, watch_id, next, mask)) {
            if (failed(backend_) || arm_failure_is_fatal(backend_)) failed_ = true;
            return false;
        }
        w.fd = fd;
        w.generation = next;
        w.armed = true;
        return true;
    }
    void cancel(int n) {
        range_int<0, kWatches> checked;
        if (!checked.try_set(n)) RUT_TRAP("invalid L4 watch id");
        Watch& w = watches_[checked.index()];
        const IoWatchId watch_id = checked.to<IoWatchId>();
        if (w.armed && !w.cancelling && backend_.l4_cancel(w.fd, watch_id, w.generation))
            w.cancelling = true;
        if (failed(backend_)) failed_ = true;
    }
    void retire(int slot) { session(slot).retiring = true; }
    void cleanup(int slot) {
        Session& s = session(slot);
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const int side = side_index.to<int>();
            for (const auto d_index : checked_index_range<2>::constant<2>())
                cancel(id(slot, side, d_index.to<int>()));
        }
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const int side = side_index.to<int>();
            for (const auto d_index : checked_index_range<2>::constant<2>()) {
                const Watch& w = watches_[id(slot, side, d_index.to<int>())];
                if (w.armed || w.cancelling) return;
            }
        }
        for (const auto side : checked_index_range<2>::constant<2>())
            if (s.fd[side.index()] >= 0) close(s.fd[side.index()]);
        s = Session{};
    }
    void accept_ready(u64 now) {
        for ([[maybe_unused]] const auto budget : checked_index_range<32>::constant<32>()) {
            int slot = -1;
            for (const auto slot_index :
                 checked_index_range<kConnections>::constant<kConnections>()) {
                const int i = slot_index.to<int>();
                if (!session(i).active) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) return;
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
            s.fd[1] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (s.fd[1] < 0) {
                retire(slot);
                continue;
            }
            if (connect(s.fd[1], reinterpret_cast<const sockaddr*>(&target_), sizeof(target_)) == 0)
                s.connecting = false;
            else if (errno == EINPROGRESS)
                s.connecting = true;
            else
                retire(slot);
        }
    }
    void advance(int slot, u64 now) {
        Session& s = session(slot);
        if (s.retiring) {
            cleanup(slot);
            return;
        }
        if (now >= deadline(s.progress, s.connecting ? 3 * kSecond : 60 * kSecond)) {
            retire(slot);
            cleanup(slot);
            return;
        }
        if (s.connecting) {
            arm(id(slot, 1, 1), s.fd[1], kL4Write);
            return;
        }
        for (const auto side_index : checked_index_range<2>::constant<2>()) {
            const int side = side_index.to<int>();
            Direction& f = s.flow[side];
            if (f.begin < f.end && f.write_ready) {
                f.write_ready = false;
                ssize_t n = send(s.fd[1 - side],
                                 f.bytes + f.begin,
                                 static_cast<size_t>(f.end - f.begin),
                                 MSG_NOSIGNAL);
                if (n > 0) {
                    range_int<0, kBuffer + 1> begin;
                    range_int<1, kBuffer + 1> sent;
                    if (!begin.try_set(f.begin) || !sent.try_set(n) || n > f.end - f.begin ||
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
                ssize_t n = recv(s.fd[side], f.bytes, sizeof(f.bytes), 0);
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
                if (shutdown(s.fd[1 - side], SHUT_WR) < 0 && errno != ENOTCONN) {
                    retire(slot);
                    break;
                }
                f.fin = true;
            }
            if (!f.eof && f.begin == f.end) arm(id(slot, side, 0), s.fd[side], kL4Read);
            if (f.begin < f.end) arm(id(slot, 1 - side, 1), s.fd[1 - side], kL4Write);
        }
        if (s.retiring || (s.flow[0].fin && s.flow[1].fin)) {
            retire(slot);
            cleanup(slot);
        }
    }
    void event(const IoEvent& e, u64 now) {
        if (e.type != IoEventType::L4Ready && e.type != IoEventType::L4Cancel) return;
        if (e.conn_id >= kWatches) {
            failed_ = true;
            return;
        }
        Watch& w = watches_[e.conn_id];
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
        if (e.conn_id == 0) {
            if (e.result >= 0 && !draining_ && listener_ >= 0)
                accept_ready(now);
            else if (e.result < 0 && !draining_)
                failed_ = true;
            return;
        }
        range_int<1, kWatches> watch_id;
        if (!watch_id.try_set(e.conn_id)) {
            failed_ = true;
            return;
        }
        const auto offset = watch_id - range_constant<1>();
        const int slot = static_cast<int>(offset.value() / 4);
        const int sub = static_cast<int>(offset.value() % 4);
        Session& s = session(slot);
        if (!s.active || s.retiring) return;
        if (e.result < 0) {
            retire(slot);
            return;
        }
        if (!s.connecting) {
            const int side = sub / 2;
            if (sub % 2 == 0)
                s.flow[side].read_ready = true;
            else
                s.flow[1 - side].write_ready = true;
        }
        if (s.connecting && sub == 3) {
            int error = 0;
            socklen_t len = sizeof(error);
            if (getsockopt(s.fd[1], SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0)
                retire(slot);
            else
                s.connecting = false;
        }
    }

public:
    int run(int listener,
            const sockaddr_in& target,
            volatile sig_atomic_t* stop,
            bool use_uring,
            void (*ready)(int, bool)) {
        listener_ = listener;
        target_ = target;
        if (!sessions_.init(kConnections) || !backend_.init(0, -1, 256) || !backend_.enable_l4()) {
            backend_.shutdown();
            close(listener_);
            return 1;
        }
        if (!arm(0, listener_, kL4Read)) {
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
            if (draining_) cancel(0);
            bool occupied = false;
            bool free_slot = false;
            for (const auto slot_index :
                 checked_index_range<kConnections>::constant<kConnections>()) {
                const int i = slot_index.to<int>();
                Session& s = session(i);
                if (s.active) {
                    occupied = true;
                    if (draining_ && now >= deadline(drain_start, 3 * kSecond)) retire(i);
                    advance(i, now);
                } else
                    free_slot = true;
            }
            if (!draining_ && free_slot && now >= accept_after_) arm(0, listener_, kL4Read);
            if (draining_ && !occupied && !watches_[0].armed && !watches_[0].cancelling) break;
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
            Session& s = session(slot_index.to<int>());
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
}  // namespace rut
