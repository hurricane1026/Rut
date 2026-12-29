#include "rut/runtime/epoll_backend.h"

#include "background_timer_eventfd.h"
#include "core/expected.h"
#include "epoll_tls_hooks.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/error.h"
#include "rut/runtime/send_progress.h"
#include "rut/runtime/tls.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <string.h>  // memset
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

namespace rut {

static constexpr u32 kListenConnId = 0xFFFFFF;
static constexpr u32 kTimerConnId = 0xFFFFFE;
static constexpr u32 kBackgroundTimerWakeId = 0xFFFFFC;

const EpollTlsHooks* get_epoll_tls_hooks_for_test() __attribute__((weak));

namespace {

using SslWriteLength = i32;  // RUT_32BIT: ABI OpenSSL SSL_write takes an int byte count.

i32 default_ssl_accept(SSL* ssl) {
    ERR_clear_error();
    return SSL_do_handshake(ssl);
}
i32 default_ssl_read(SSL* ssl, void* buf, i32 len) {
    ERR_clear_error();
    return SSL_read(ssl, buf, len);
}
i32 default_ssl_write(SSL* ssl, const void* buf, i32 len) {
    ERR_clear_error();
    return SSL_write(ssl, buf, len);
}
i32 default_ssl_get_error(SSL* ssl, i32 rc) {
    return SSL_get_error(ssl, rc);
}
AlpnProtocol default_alpn_negotiated(SSL* ssl) {
    return tls_negotiated_protocol(ssl);
}

EpollTlsHooks default_tls_hooks = {default_ssl_accept,
                                   default_ssl_read,
                                   default_ssl_write,
                                   default_ssl_get_error,
                                   default_alpn_negotiated,
                                   tls_capture_verified_client_fingerprint,
                                   SSL_shutdown,
                                   tls_capture_server_name};

const EpollTlsHooks* get_tls_hooks() {
    if (const EpollTlsHooks* hooks =
            get_epoll_tls_hooks_for_test ? get_epoll_tls_hooks_for_test() : nullptr)
        return hooks;
    return &default_tls_hooks;
}

}  // namespace

static i32 map_tls_error(SSL* ssl, i32 rc) {
    i32 err = get_tls_hooks()->ssl_get_error(ssl, rc);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_SYSCALL) {
        if (errno != 0) return Error::from_errno(Error::Source::Socket).negative_result();
        return -ECONNRESET;
    }
    return -EPROTO;
}

static u32 tls_interest_for_error(i32 ssl_err) {
    if (ssl_err == SSL_ERROR_WANT_WRITE) return EPOLLOUT;
    return EPOLLIN;
}

static u32 tls_send_interest_for_error(i32 ssl_err) {
    return EPOLLIN | tls_interest_for_error(ssl_err);
}

static u32 tls_send_interest_for_state(const EpollBackend::SendState& ss) {
    return EPOLLIN | (ss.tls_wait_events ? ss.tls_wait_events : EPOLLIN);
}

static bool queue_pending_completion(IoEvent* pending_completions,
                                     u32& pending_count,
                                     u32 conn_id,
                                     IoEventType type,
                                     i32 result,
                                     u8 aux = 0,
                                     u32 upstream_episode = 0) {
    range_int<0, __int128_t{EpollBackend::kPendingCap} + 1> count;
    range_int<0, EpollBackend::kPendingCap> slot;
    if (!count.try_set(pending_count) || !slot.try_set(count.value())) return false;
    if ((io_event_is_upstream(type) && !valid_upstream_episode(upstream_episode)) ||
        (!io_event_is_upstream(type) && upstream_episode != 0))
        return false;

    pending_completions[slot.index()] = {conn_id, result, 0, 0, type, 0, aux, upstream_episode};
    pending_count = (++count).to<decltype(EpollBackend::pending_count)>();
    return true;
}

static bool upstream_send_state_detached(const EpollBackend::SendState& state) {
    // Treat every field as part of the detach contract. In particular, a
    // zero-length state with a stale source pointer or fd must not be mistaken
    // for an empty state and later resurrected by EPOLLOUT.
    return !state.src.valid() && state.fd < 0 && state.offset == 0 && state.remaining == 0 &&
           state.type == IoEventType::UpstreamSend && !state.tls && state.tls_wait_events == 0 &&
           state.upstream_episode == 0 && !state.tls_shutdown;
}

static i32 set_fd_interest(EpollBackend::FdInterest* interest,
                           u32 capacity,
                           i32 epoll_fd,
                           i32 fd,
                           u32 conn_id,
                           IoEventType type,
                           u32 events,
                           u32 upstream_episode) {
    if (io_event_uses_upstream_episode(type)) {
        if (!valid_upstream_episode(upstream_episode)) {
            errno = EINVAL;
            return -EINVAL;
        }
    } else if (upstream_episode != 0) {
        errno = EINVAL;
        return -EINVAL;
    }
    struct epoll_event ev;
    ev.events = events;
    ev.data.u64 = io_event_uses_upstream_episode(type)
                      ? encode_upstream_event_token({conn_id, type, upstream_episode, 0})
                      : encode_non_upstream_user_data({conn_id, type, 0});
    if (ev.data.u64 == kInvalidIoUserData) {
        errno = EINVAL;
        return -EINVAL;
    }
    // Level-triggered interest persists across events, so re-installing the
    // registration this helper last made for the fd (same mask and token) is
    // a wasted syscall — otherwise paid on every keep-alive request and every
    // upstream/TLS read. Changes made elsewhere invalidate the record.
    EpollBackend::FdInterest* last = nullptr;
    if (interest != nullptr && conn_id < capacity) {
        u32 slot = 0;
        if (!EpollBackend::fd_interest_slot(conn_id, type, &slot)) {
            errno = EINVAL;
            return -EINVAL;
        }
        last = &interest[slot];
    }
    if (last != nullptr && last->fd == fd && last->events == events && last->data == ev.data.u64)
        return 0;
    i32 rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
    if (rc < 0 && errno == ENOENT) {
        rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    }
    if (rc < 0) {
        const i32 err = errno;
        if (last != nullptr) EpollBackend::reset_fd_interest(*last);
        errno = err;
        return Error::make(err, Error::Source::Epoll).negative_result();
    }
    if (last != nullptr) {
        const auto next = wrap_seq<GenerationSeqTag>(last->gen).next().raw();
        *last = {fd, events, ev.data.u64, next};
    }
    return 0;
}

static void rearm_recv_interest(EpollBackend::FdInterest* interest,
                                i32 epoll_fd,
                                u32 conn_id,
                                IoEventType type,
                                const EpollBackend::SocketFd* downstream_fd_map,
                                const EpollBackend::SocketFd* upstream_fd_map,
                                u32 capacity,
                                u32 upstream_episode) {
    if (conn_id >= capacity) return;

    if (type == IoEventType::UpstreamRecv || type == IoEventType::UpstreamSend) {
        i32 fd = upstream_fd_map[conn_id];
        if (fd >= 0)
            set_fd_interest(interest,
                            capacity,
                            epoll_fd,
                            fd,
                            conn_id,
                            IoEventType::UpstreamRecv,
                            EPOLLIN,
                            upstream_episode);
        return;
    }

    i32 fd = downstream_fd_map[conn_id];
    if (fd >= 0)
        set_fd_interest(interest, capacity, epoll_fd, fd, conn_id, IoEventType::Recv, EPOLLIN, 0);
}

bool EpollBackend::enable_l4() {
    if (l4_enabled) return true;
    if (!l4_fds.init(range_constant<kL4Slots>().to<decltype(connection_capacity)>())) return false;
    l4_enabled = true;
    return true;
}

bool EpollBackend::l4_install(i64 index) {
    range_int<0, kL4Slots> slot;
    if (!l4_enabled || !slot.try_set(index)) return false;
    auto& entry = l4_fds[slot.to<decltype(connection_capacity)>()];
    if (!entry.read.armed && !entry.write.armed) {
        if (epoll_ctl(epoll_fd, EPOLL_CTL_DEL, entry.fd, nullptr) < 0 && errno != ENOENT)
            return false;
        entry.fd = -1;
        return true;
    }
    IoWatchGeneration counter = entry.epoch;
    IoWatchGeneration next = 0;
    if (!allocate_io_generation(counter, next, UINT32_MAX)) return false;
    epoll_event event{};
    event.events = EPOLLONESHOT | (entry.read.armed ? EPOLLIN | EPOLLRDHUP : 0u) |
                   (entry.write.armed ? EPOLLOUT : 0u);
    event.data.u64 =
        encode_non_upstream_user_data({slot.to<IoWatchId>(), IoEventType::L4Ready, next});
    int rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, entry.fd, &event);
    if (rc < 0 && errno == ENOENT) rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, entry.fd, &event);
    if (rc < 0) return false;
    entry.epoch = next;
    return true;
}

bool EpollBackend::l4_arm(int fd, IoWatchId id, IoWatchGeneration generation, IoL4Mask mask) {
    if (!l4_enabled || fd < 0 || id > kIoUserDataMaxConnId || !generation ||
        (mask != kL4Read && mask != kL4Write))
        return false;
    range_int<0, kL4Slots> chosen;
    bool found = false;
    bool free_found = false;
    range_int<0, kL4Slots> free_slot;
    for (range_int<0, kL4Slots> i;;) {
        const auto& entry = l4_fds[i.to<decltype(connection_capacity)>()];
        if ((entry.read.armed && entry.read.id == id) ||
            (entry.write.armed && entry.write.id == id))
            return false;
        if (entry.fd == fd) {
            chosen = i;
            found = true;
        }
        if (entry.fd < 0 && entry.epoch != UINT32_MAX && !free_found) {
            free_slot = i;
            free_found = true;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (!found) {
        if (!free_found) return false;
        chosen = free_slot;
    }
    auto& entry = l4_fds[chosen.to<decltype(connection_capacity)>()];
    auto& watch = mask == kL4Read ? entry.read : entry.write;
    if (watch.armed) return false;
    // A second direction needs one further epoch to cancel either watch.
    if ((entry.read.armed || entry.write.armed) &&
        range_int{entry.epoch} >= (range_constant<UINT32_MAX>() - range_constant<1>()).value())
        return false;
    const int previous_fd = entry.fd;
    entry.fd = fd;
    watch = {id, generation, true};
    if (!l4_install(chosen.value())) {
        watch = {};
        entry.fd = previous_fd;
        return false;
    }
    return true;
}

bool EpollBackend::l4_cancel(int fd, IoWatchId id, IoWatchGeneration generation) {
    if (!l4_enabled ||
        range_int{pending_count} > (range_constant<kPendingCap>() - range_constant<2>()).value())
        return false;
    for (range_int<0, kL4Slots> i;;) {
        auto& entry = l4_fds[i.to<decltype(connection_capacity)>()];
        if (entry.fd == fd) {
            L4Watch* watch = nullptr;
            if (entry.read.armed && entry.read.id == id && entry.read.generation == generation)
                watch = &entry.read;
            if (entry.write.armed && entry.write.id == id && entry.write.generation == generation)
                watch = &entry.write;
            if (!watch) return false;
            watch->armed = false;
            if (!l4_install(i.value())) {
                watch->armed = true;
                return false;
            }
            range_int<0, kPendingCap> a, b;
            if (!a.try_set(pending_count) || !b.try_set((a + range_constant<1>()).value()))
                RUT_TRAP("L4 cancellation queue full");
            pending_completions[a.index()] = {id, -ECANCELED, 0, 0, IoEventType::L4Ready, 0};
            pending_completions[a.index()].non_upstream_generation = generation;
            pending_completions[b.index()] = {id, 0, 0, 0, IoEventType::L4Cancel, 0};
            pending_completions[b.index()].non_upstream_generation = generation;
            pending_count = (b + range_constant<1>()).to<decltype(pending_count)>();
            return true;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return false;
}

u64 EpollBackend::encode_data(u32 conn_id, IoEventType type, u32 upstream_episode) {
    if (io_event_uses_upstream_episode(type))
        return encode_upstream_event_token({conn_id, type, upstream_episode, 0});
    return encode_non_upstream_user_data({conn_id, type, 0});
}

bool EpollBackend::decode_data(u64 data, u32& conn_id, IoEventType& type, u32& upstream_episode) {
    type = IoEventType{bounded_remainder<256>(data).to<u8>()};
    upstream_episode = 0;
    if (io_event_uses_upstream_episode(type)) {
        UpstreamEventToken token;
        if (!decode_upstream_event_token(data, &token)) return false;
        conn_id = token.conn_id;
        upstream_episode = token.episode;
        return true;
    }
    NonUpstreamUserData value;
    if (!decode_non_upstream_user_data(data, &value)) return false;
    conn_id = value.conn_id;
    type = value.type;
    return true;
}

core::Expected<void, Error> EpollBackend::init_state_storage(u32 capacity) {
    ConnectionSlotCount state_capacity;
    if (!validate_connection_capacity(capacity) || !state_capacity.try_set(capacity))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
    auto d = downstream_fd_map.init(capacity);
    if (!d) return core::make_unexpected(d.error());
    auto u = upstream_fd_map.init(capacity);
    if (!u) {
        downstream_fd_map.destroy();
        return core::make_unexpected(u.error());
    }
    auto a = active_upstream_episode.init(capacity);
    if (!a) {
        upstream_fd_map.destroy();
        downstream_fd_map.destroy();
        return core::make_unexpected(a.error());
    }
    auto s = send_state.init(capacity);
    if (!s) {
        active_upstream_episode.destroy();
        upstream_fd_map.destroy();
        downstream_fd_map.destroy();
        return core::make_unexpected(s.error());
    }
    auto us = upstream_send_state.init(capacity);
    if (!us) {
        send_state.destroy();
        active_upstream_episode.destroy();
        upstream_fd_map.destroy();
        downstream_fd_map.destroy();
        return core::make_unexpected(us.error());
    }
    auto ri = fd_interest.init(state_capacity.scaled_by<2>().to<decltype(capacity)>());
    if (!ri) {
        upstream_send_state.destroy();
        send_state.destroy();
        active_upstream_episode.destroy();
        upstream_fd_map.destroy();
        downstream_fd_map.destroy();
        return core::make_unexpected(ri.error());
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < capacity; ++i) {
        downstream_fd_map.data()[i.index()] = -1;
        upstream_fd_map.data()[i.index()] = -1;
        active_upstream_episode.data()[i.index()] = 0;
        send_state.data()[i.index()] = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
        upstream_send_state.data()[i.index()] = {
            {}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
        u32 slot = 0;
        range_int<0, __int128_t{kMaxConnectionCapacity} * 2 - 1> even_slot;
        if (!fd_interest_slot(i.to<unsigned>(), IoEventType::Recv, &slot) ||
            !even_slot.try_set(slot)) {
            fd_interest.destroy();
            upstream_send_state.destroy();
            send_state.destroy();
            active_upstream_episode.destroy();
            upstream_fd_map.destroy();
            downstream_fd_map.destroy();
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        fd_interest[even_slot.to<decltype(slot)>()] = {};
        fd_interest[(even_slot + range_constant<1>()).to<decltype(slot)>()] = {};
    }
    connection_capacity = capacity;
    return {};
}

void EpollBackend::destroy_state_storage() {
    connection_capacity = 0;
    fd_interest.destroy();
    upstream_send_state.destroy();
    send_state.destroy();
    active_upstream_episode.destroy();
    upstream_fd_map.destroy();
    downstream_fd_map.destroy();
}

core::Expected<void, Error> EpollBackend::init(u32 /*shard_id*/, i32 lfd, u32 capacity) {
    if ((connection_capacity != 0 && connection_capacity != capacity) || epoll_fd >= 0 ||
        timer_fd >= 0 || yield_timer_fd >= 0)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Epoll));
    auto storage = init_state_storage(capacity);
    if (!storage) return core::make_unexpected(storage.error());
    listen_fd = lfd;
    epoll_fd = -1;
    timer_fd = -1;
    yield_timer_fd = -1;
    pending_count = 0;
    pending_streak = 0;
    ready_head = 0;
    ready_count = 0;
    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        i32 err = errno;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Epoll));
    }

    timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd < 0) {
        i32 err = errno;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Timerfd));
    }

    struct itimerspec ts;
    memset(&ts, 0, sizeof(ts));
    ts.it_interval.tv_sec = 1;
    ts.it_value.tv_sec = 1;
    timerfd_settime(timer_fd, 0, &ts, nullptr);

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = encode_data(kTimerConnId, IoEventType::Timeout, 0);
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, timer_fd, &ev) < 0) {
        i32 err = errno;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Epoll));
    }

    // yield_timer_fd — one-shot, armed on demand when the JIT-yield heap's
    // top deadline changes. Disarmed at init (it_value = 0). Carries the
    // HandlerTimer event type so wait()/dispatch can route it through the
    // per-conn resume path.
    yield_timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (yield_timer_fd < 0) {
        i32 err = errno;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Timerfd));
    }
    struct epoll_event yev;
    yev.events = EPOLLIN;
    yev.data.u64 = encode_data(kTimerConnId, IoEventType::HandlerTimer, 0);
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, yield_timer_fd, &yev) < 0) {
        i32 err = errno;
        shutdown();
        return core::make_unexpected(Error::make(err, Error::Source::Epoll));
    }

    return {};
}

bool EpollBackend::enable_background_timer_wakeup() {
    if (background_timer_wake_fd >= 0) return true;
    const i32 fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) return false;
    struct epoll_event event{};
    event.events = EPOLLIN;
    event.data.u64 = encode_data(kBackgroundTimerWakeId, IoEventType::Timeout, 0);
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
        close(fd);
        return false;
    }
    background_timer_wake_fd = fd;
    return true;
}

void EpollBackend::wake_background_timers() {
    signal_background_timer_eventfd(background_timer_wake_fd);
}

void EpollBackend::arm_yield_timerfd(u64 deadline_ns) {
    if (yield_timer_fd < 0) return;
    struct itimerspec ts;
    __builtin_memset(&ts, 0, sizeof(ts));
    if (deadline_ns > 0) {
        if (!bounded_quotient<1'000'000'000>(deadline_ns).try_to_signed(&ts.it_value.tv_sec))
            return;
        ts.it_value.tv_nsec = bounded_remainder<1'000'000'000>(deadline_ns).value();
    }
    // TFD_TIMER_ABSTIME — deadline_ns is absolute CLOCK_MONOTONIC. A zero
    // value disarms the timer. it_interval stays zero → one-shot.
    timerfd_settime(yield_timer_fd, TFD_TIMER_ABSTIME, &ts, nullptr);
}

void EpollBackend::add_accept() {
    if (epoll_fd < 0 || listen_fd < 0) return;
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = encode_data(kListenConnId, IoEventType::Accept, 0);
    epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev);
}

// SSL_write may finish the client handshake while retaining an application
// record internally. Such plaintext has no corresponding kernel readiness.
bool EpollBackend::add_recv_tls(Connection& c) {
    if (c.h1_tls_transport && !c.tls_handshake_complete) {
        if (c.id >= connection_capacity || pending_count >= kPendingCap || !c.tls) return false;
        downstream_fd_map[c.id] = c.fd;
        ERR_clear_error();
        const i32 rc = SSL_do_handshake(c.tls);
        if (rc == 1) {
            c.tls_handshake_complete = true;
            return queue_pending_completion(
                pending_completions, pending_count, c.id, IoEventType::Recv, 1);
        }
        const i32 error = SSL_get_error(c.tls, rc);
        if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
            const i32 result = set_fd_interest(fd_interest.data(),
                                               connection_capacity,
                                               epoll_fd,
                                               c.fd,
                                               c.id,
                                               IoEventType::Recv,
                                               tls_interest_for_error(error),
                                               0);
            return result >= 0 ||
                   queue_pending_completion(
                       pending_completions, pending_count, c.id, IoEventType::Recv, result);
        }
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Recv, map_tls_error(c.tls, rc));
    }
    if (!c.tls || SSL_pending(c.tls) <= 0) return add_recv(c.fd, c.id);
    if (pending_count >= kPendingCap || !add_recv(c.fd, c.id)) return false;
    if (!c.recv_buf.write_avail())
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Recv, -ENOBUFS);
    int read_cap = 0;
    if (!range_int{c.recv_buf.write_avail()}.to(&read_cap))
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Recv, -ENOBUFS);
    const auto n = get_tls_hooks()->ssl_read(c.tls, c.recv_buf.write_ptr(), read_cap);
    if (n > 0) c.recv_buf.commit(range_int{n}.max(range_constant<0>()).to<unsigned>());
    return queue_pending_completion(pending_completions,
                                    pending_count,
                                    c.id,
                                    IoEventType::Recv,
                                    n > 0 ? n : map_tls_error(c.tls, n));
}

bool EpollBackend::add_recv(i32 fd, u32 conn_id) {
    if (conn_id >= connection_capacity || connection_capacity == 0) return false;
    downstream_fd_map[conn_id] = fd;
    // Re-arming the recv must not clobber an in-flight downstream send on the
    // same fd: a single fd carries one epoll interest mask, so a bare EPOLLIN
    // would drop a pending send's EPOLLOUT and stall it. This happens in the
    // full-duplex WebSocket tunnel when the client→upstream send completes and
    // we resume client reads while an upstream→client send is still draining on
    // the client fd. Mirror pause_recv: register as the pending send's type and
    // OR in EPOLLOUT so the send still drains (dispatch routes the read as Recv
    // and chains EPOLLOUT to handle_epollout).
    IoEventType type = IoEventType::Recv;
    u32 events = EPOLLIN;
    if (conn_id < connection_capacity) {
        const auto& ss = send_state[conn_id];
        if (ss.remaining > 0 && ss.fd == fd) {
            type = ss.type;
            if (ss.tls) {
                if (ss.tls_wait_events != EPOLLIN) events |= EPOLLOUT;
            } else {
                events |= EPOLLOUT;
            }
        }
    }
    set_fd_interest(
        fd_interest.data(), connection_capacity, epoll_fd, fd, conn_id, type, events, 0);
    return true;
}

bool EpollBackend::add_relay_poll(i32 fd, u32 conn_id, IoEventType type, u32 episode, bool parked) {
    if ((parked && type != IoEventType::RelayWrite) || conn_id >= connection_capacity ||
        !valid_upstream_episode(episode) || active_upstream_episode[conn_id] != episode ||
        (type != IoEventType::RelayRead && type != IoEventType::RelayWrite))
        return false;
    const i32 expected =
        type == IoEventType::RelayRead ? upstream_fd_map[conn_id] : downstream_fd_map[conn_id];
    if (fd < 0 || fd != expected) return false;
    return set_fd_interest(fd_interest.data(),
                           connection_capacity,
                           epoll_fd,
                           fd,
                           conn_id,
                           type,
                           parked ? 0u : (type == IoEventType::RelayRead ? EPOLLIN : EPOLLOUT),
                           episode) >= 0;
}

bool EpollBackend::quiesce_recv(u32 conn_id, bool upstream, u32 upstream_episode) {
    if (upstream && !valid_upstream_episode(upstream_episode)) return false;
    if (conn_id >= connection_capacity) return false;
    i32 fd = upstream ? upstream_fd_map[conn_id] : downstream_fd_map[conn_id];
    if (fd < 0) return false;
    const auto& ss = upstream ? upstream_send_state[conn_id] : send_state[conn_id];
    if (ss.remaining > 0 && ss.fd == fd && (!upstream || ss.upstream_episode == upstream_episode)) {
        // Keep flushing the in-flight send. Downstream registers type=Send so the
        // EPOLLOUT dispatches against send_state; upstream keeps type=UpstreamRecv
        // (handle_epollout routes any non-Send type to upstream_send_state). No
        // EPOLLIN/EPOLLRDHUP, so the half-close can't re-fire.
        IoEventType type = upstream ? IoEventType::UpstreamRecv : ss.type;
        u32 events = (ss.tls && ss.tls_wait_events == EPOLLIN) ? EPOLLIN : EPOLLOUT;
        return set_fd_interest(fd_interest.data(),
                               connection_capacity,
                               epoll_fd,
                               fd,
                               conn_id,
                               type,
                               events,
                               upstream ? upstream_episode : 0) >= 0;
    } else {
        // Nothing to flush — remove the fd so EPOLLHUP/ERR can't spin the loop.
        invalidate_fd_interest(conn_id, fd);
        return epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr) == 0 || errno == ENOENT;
    }
}

void EpollBackend::clear_send_state(u32 conn_id) {
    if (conn_id >= connection_capacity) return;
    send_state[conn_id] = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
    upstream_send_state[conn_id] = {{}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
}

bool EpollBackend::begin_upstream_episode(u32 conn_id, u32 episode) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(episode)) return false;
    if (active_upstream_episode[conn_id] != 0) return false;
    if (upstream_fd_map[conn_id] != -1) return false;
    if (!upstream_send_state_detached(upstream_send_state[conn_id])) return false;

    u32 slot = 0;
    if (!fd_interest_slot(conn_id, IoEventType::UpstreamRecv, &slot)) return false;
    active_upstream_episode[conn_id] = episode;
    reset_fd_interest(fd_interest[slot]);
    return true;
}

bool EpollBackend::retire_upstream_episode_after_detach(Connection& conn, u32 expected_episode) {
    const u32 conn_id = conn.id;
    if (conn_id >= connection_capacity || !valid_upstream_episode(expected_episode)) return false;
    if (active_upstream_episode[conn_id] != expected_episode ||
        conn.upstream_episode != expected_episode)
        return false;
    if (upstream_fd_map[conn_id] != -1 ||
        !upstream_send_state_detached(upstream_send_state[conn_id]))
        return false;

    // The max token cannot wrap safely: an old kernel readiness record or a
    // future synthetic completion is not necessarily visible in this queue.
    // Preserve the connection token and quarantine ownership instead.
    if (expected_episode == kIoUserDataMaxUpstreamEpisode) {
        active_upstream_episode[conn_id] = kUpstreamEpisodeExhausted;
        return false;
    }

    // No concurrent producer exists on an epoll shard. Advance first; the
    // checked helper cannot fail after the non-max preconditions above, but a
    // failure still quarantines ownership rather than exposing a partial
    // transition.
    if (!conn.next_upstream_episode()) {
        active_upstream_episode[conn_id] = kUpstreamEpisodeExhausted;
        return false;
    }
    active_upstream_episode[conn_id] = 0;
    return true;
}

bool EpollBackend::detach_upstream(Connection& conn, i32* detached_fd) {
    const u32 expected_episode = conn.upstream_episode;
    const i32 fd = conn.upstream_fd;
    if (detached_fd != nullptr) *detached_fd = -1;

    // DEL while the descriptor is still valid.  The remaining operations are
    // deliberately unconditional so a registration failure also gets a
    // complete map/send-state detach before retirement is attempted. ENOENT
    // means the descriptor was already absent, which is a safe detach state;
    // every other error must fail closed because the registration may remain.
    bool del_ok = true;
    invalidate_fd_interest(conn.id, fd);
    if (fd >= 0 && epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr) < 0) del_ok = (errno == ENOENT);
    clear_send_state(conn.id);
    if (conn.id < connection_capacity) upstream_fd_map[conn.id] = -1;
    conn.upstream_recv_armed = false;
    conn.upstream_send_armed = false;
    conn.upstream_fd = -1;

    // A failed DEL may have left the registration live. Close before retiring
    // so the kernel drops that registration before ownership advances. Treat a
    // close failure as a failed retirement precondition, but never retry close:
    // the descriptor's ownership has already been consumed by this cleanup.
    bool fd_closed = false;
    bool close_failed = false;
    if (!del_ok && fd >= 0) {
        fd_closed = true;
        close_failed = (::close(fd) < 0);
    }

    // DEL failed and close also failed: the kernel registration may still be
    // live, while the numeric descriptor may be reused by unrelated code.
    // The descriptor is consumed by this cleanup attempt; do not retry close
    // and do not leave ownership eligible for a later fd-less detach. The
    // quarantine is intentionally sticky until the backend is rebuilt, and a
    // close failure may leave the descriptor leaked by the injected/observed
    // contract.
    if (close_failed && conn.id < connection_capacity)
        active_upstream_episode[conn.id] = kUpstreamEpisodeExhausted;

    const bool retired =
        !close_failed && retire_upstream_episode_after_detach(conn, expected_episode);
    const bool reusable = del_ok && retired;
    if (reusable && detached_fd != nullptr && fd >= 0) {
        *detached_fd = fd;
    } else if (fd >= 0 && !fd_closed) {
        ::close(fd);
    }
    return reusable;
}

void EpollBackend::quarantine_upstream_episode_on_slot_release(u32 conn_id) {
    if (conn_id >= connection_capacity) return;
    const IoUpstreamEpisode owner = active_upstream_episode[conn_id];
    if (owner != 0 && owner != kUpstreamEpisodeExhausted)
        active_upstream_episode[conn_id] = kUpstreamEpisodeExhausted;
}

void EpollBackend::pause_recv(u32 conn_id, bool preserve_send_interest) {
    if (conn_id >= connection_capacity) return;
    i32 fd = downstream_fd_map[conn_id];
    if (fd < 0) return;
    // Mask EPOLLIN so client data bytes during wait(ms) don't wake us on
    // a level-triggered ready socket with no handler to consume them
    // (busy-loop risk on a full recv_buf). KEEP EPOLLRDHUP so a clean
    // peer FIN still surfaces — the kernel only sets EPOLLHUP when BOTH
    // directions are closed, and without RDHUP interest a half-close
    // would go undetected and the slot would sit until the yield
    // deadline. EPOLLERR is always delivered regardless of mask.
    IoEventType type = IoEventType::Recv;
    u32 events = EPOLLRDHUP;
    if (preserve_send_interest) {
        const auto& ss = send_state[conn_id];
        if (ss.remaining > 0 && ss.fd == fd) {
            type = ss.type;
            if (ss.tls_shutdown) {
                events = ss.tls_wait_events;  // do not wake a blocked alert write on peer FIN
            } else if (ss.tls) {
                events = (ss.tls_wait_events == EPOLLIN) ? (EPOLLIN | EPOLLRDHUP)
                                                         : (EPOLLOUT | EPOLLRDHUP);
            } else {
                events = EPOLLOUT | EPOLLRDHUP;
            }
        }
    }
    set_fd_interest(
        fd_interest.data(), connection_capacity, epoll_fd, fd, conn_id, type, events, 0);
}

void EpollBackend::pause_upstream_recv(u32 conn_id,
                                       u32 upstream_episode,
                                       bool preserve_send_interest) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode)) return;
    i32 fd = upstream_fd_map[conn_id];
    if (fd < 0) return;
    // Mask all readability (events=0) so neither buffered upstream data nor a
    // half-close (EPOLLRDHUP, which dispatch folds into has_read) can fire
    // UpstreamRecv and drive the pipeline past the parked @throttle pump.
    // EPOLLHUP/EPOLLERR are still delivered by the kernel regardless, but those
    // are genuine terminal conditions. submit_recv_upstream re-arms EPOLLIN on
    // resume, at which point any buffered upstream bytes surface immediately.
    IoEventType type = IoEventType::UpstreamRecv;
    u32 events = 0;
    if (preserve_send_interest) {
        const auto& ss = upstream_send_state[conn_id];
        if (ss.remaining > 0 && ss.fd == fd && ss.upstream_episode == upstream_episode) {
            events = EPOLLOUT;
        }
    }
    set_fd_interest(fd_interest.data(),
                    connection_capacity,
                    epoll_fd,
                    fd,
                    conn_id,
                    type,
                    events,
                    upstream_episode);
}

[[nodiscard]] bool EpollBackend::add_send_upstream(
    decltype(Connection::fd) fd, i64 connection, const u8* buf, i64 length, i64 episode) {
    range_int<0, kMaxConnectionCapacity> id;
    range_int<0, __int128_t{INT32_MAX} + 1> bytes;
    range_int<1, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> owner;
    if (!id.try_set(connection) || id.value() >= range_int{connection_capacity}.value() ||
        !bytes.try_set(length) || !owner.try_set(episode))
        return false;
    const auto conn_id = id.to<decltype(IoEvent::conn_id)>();
    const auto len = bytes.to<decltype(SendState::remaining)>();
    const auto upstream_episode = owner.to<decltype(IoEvent::upstream_episode)>();

    auto& state = upstream_send_state[conn_id];
    if (state.remaining || state.src.valid() || state.fd >= 0) return false;
    if (pending_count >= kPendingCap) {
        if (len == 0 || buf == nullptr) return false;
        const i32 previous_fd = upstream_fd_map[conn_id];
        upstream_fd_map[conn_id] = fd;
        state = {View::Borrowed::from(buf, len),
                 fd,
                 0,
                 len,
                 IoEventType::UpstreamSend,
                 false,
                 0,
                 upstream_episode,
                 0,
                 0};
        struct epoll_event ev{};
        ev.events = EPOLLIN | EPOLLOUT;
        ev.data.u64 = encode_data(conn_id, IoEventType::UpstreamRecv, upstream_episode);
        invalidate_fd_interest(conn_id, fd);
        i32 rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
        if (rc < 0 && errno == ENOENT) rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
        if (rc >= 0) return true;
        const i32 error = errno;
        state = {{}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
        upstream_fd_map[conn_id] = previous_fd;
        errno = error;
        return false;
    }

    // This operation can produce at most one synchronous completion.  The
    // producer is single-threaded/non-reentrant, so this entry check reserves
    // its completion slot without needing a separate reservation counter.
    ssize_t nw = send(fd, buf, len, MSG_NOSIGNAL);

    if (nw == bytes.to<ssize_t>()) {
        return queue_pending_completion(pending_completions,
                                        pending_count,
                                        conn_id,
                                        IoEventType::UpstreamSend,
                                        bytes.to<decltype(IoEvent::result)>(),
                                        0,
                                        upstream_episode);
    }

    if (nw < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return queue_pending_completion(pending_completions,
                                        pending_count,
                                        conn_id,
                                        IoEventType::UpstreamSend,
                                        Error::from_errno(Error::Source::Socket).negative_result(),
                                        0,
                                        upstream_episode);
    }

    const auto sent =
        range_int{nw}.max(range_constant<0>()).min(bytes).to<decltype(SendState::offset)>();
    if (conn_id < connection_capacity) {
        upstream_send_state[conn_id] = {
            View::Borrowed::from(buf, len),
            fd,
            sent,
            (bytes - range_int{sent}).max(range_constant<0>()).to<decltype(SendState::remaining)>(),
            IoEventType::UpstreamSend,
            false,
            0,
            upstream_episode};
    }

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT;
    ev.data.u64 = encode_data(conn_id, IoEventType::UpstreamRecv, upstream_episode);
    invalidate_fd_interest(conn_id, fd);
    i32 rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
    if (rc < 0 && errno == ENOENT) {
        rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    }
    if (rc < 0) {
        const auto registration_error = Error::from_errno(Error::Source::Epoll).negative_result();
        if (conn_id < connection_capacity) {
            upstream_send_state[conn_id] = {{}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
        }
        if (!queue_pending_completion(pending_completions,
                                      pending_count,
                                      conn_id,
                                      IoEventType::UpstreamSend,
                                      registration_error,
                                      kLocalSubmitFailureAux,
                                      upstream_episode))
            return false;
        return true;
    }
    return true;
}

bool EpollBackend::add_recv_upstream(i32 fd, u32 conn_id, u32 upstream_episode) {
    if (conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode)) return false;

    // Registration failure emits one local-submit completion, so reserve its
    // slot before changing the fd map or calling epoll_ctl.
    if (pending_count >= kPendingCap) return false;

    if (conn_id < connection_capacity) upstream_fd_map[conn_id] = fd;
    // Symmetric to add_recv: preserve a pending client→upstream send's EPOLLOUT
    // when resuming upstream reads, so the upstream→client send completing does
    // not strand a still-draining client→upstream send on the upstream fd. Keep
    // type=UpstreamRecv (as pause_upstream_recv does): dispatch routes EPOLLOUT
    // to upstream_send_state for any non-Send type, and reads to the upstream fd.
    IoEventType type = IoEventType::UpstreamRecv;
    u32 events = EPOLLIN;
    if (conn_id < connection_capacity) {
        const auto& ss = upstream_send_state[conn_id];
        if (ss.remaining > 0 && ss.fd == fd && ss.upstream_episode == upstream_episode) {
            if (ss.tls) {
                if (ss.tls_wait_events != EPOLLIN) events |= EPOLLOUT;
            } else {
                events |= EPOLLOUT;
            }
        }
    }
    if (set_fd_interest(fd_interest.data(),
                        connection_capacity,
                        epoll_fd,
                        fd,
                        conn_id,
                        type,
                        events,
                        upstream_episode) < 0) {
        const i32 err = errno;
        if (conn_id < connection_capacity) upstream_fd_map[conn_id] = -1;
        return queue_pending_completion(pending_completions,
                                        pending_count,
                                        conn_id,
                                        IoEventType::UpstreamRecv,
                                        Error::make(err, Error::Source::Socket).negative_result(),
                                        kLocalSubmitFailureAux,
                                        upstream_episode);
    }
    return true;
}

[[nodiscard]] bool EpollBackend::add_send(
    decltype(Connection::fd) fd, i64 connection, const u8* buf, i64 length, bool more_follows) {
    range_int<0, kMaxConnectionCapacity> id;
    range_int<0, __int128_t{INT32_MAX} + 1> bytes;
    if (!id.try_set(connection) || id.value() >= range_int{connection_capacity}.value() ||
        !bytes.try_set(length))
        return false;
    const auto conn_id = id.to<decltype(IoEvent::conn_id)>();
    const auto len = bytes.to<decltype(SendState::remaining)>();

    const auto extra_flags =
        more_follows ? range_constant<MSG_MORE>().to<decltype(SendState::msg_flags)>() : 0u;
    auto& state = send_state[conn_id];
    if (state.remaining || state.src.valid() || state.fd >= 0) return false;

    if (pending_count >= kPendingCap) {
        if (len == 0 || buf == nullptr) return false;
        const i32 previous_fd = downstream_fd_map[conn_id];
        downstream_fd_map[conn_id] = fd;
        state = {View::Borrowed::from(buf, len),
                 fd,
                 0,
                 len,
                 IoEventType::Send,
                 false,
                 0,
                 0,
                 extra_flags};
        invalidate_fd_interest(conn_id, fd);
        struct epoll_event ev{};
        ev.events = EPOLLIN | EPOLLOUT;
        ev.data.u64 = encode_data(conn_id, IoEventType::Send, 0);
        i32 rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
        if (rc < 0 && errno == ENOENT) rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
        if (rc >= 0) return true;
        const i32 error = errno;
        state = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
        downstream_fd_map[conn_id] = previous_fd;
        errno = error;
        return false;
    }

    // One immediate/error completion is the only synchronous result this
    // producer can append; partial/EAGAIN uses epoll and consumes no slot.
    constexpr int kSendFlagsMore = range_constant<range_constant<MSG_NOSIGNAL>().to_u64() |
                                                  range_constant<MSG_MORE>().to_u64()>()
                                       .to<int>();
    const int send_flags = more_follows ? kSendFlagsMore : MSG_NOSIGNAL;
    ssize_t nw = send(fd, buf, len, send_flags);

    if (nw == bytes.to<ssize_t>()) {
        return queue_pending_completion(pending_completions,
                                        pending_count,
                                        conn_id,
                                        IoEventType::Send,
                                        bytes.to<decltype(IoEvent::result)>());
    }

    if (nw < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return queue_pending_completion(pending_completions,
                                        pending_count,
                                        conn_id,
                                        IoEventType::Send,
                                        Error::from_errno(Error::Source::Socket).negative_result());
    }

    const auto sent =
        range_int{nw}.max(range_constant<0>()).min(bytes).to<decltype(SendState::offset)>();
    if (conn_id < connection_capacity) {
        send_state[conn_id] = {
            View::Borrowed::from(buf, len),
            fd,
            sent,
            (bytes - range_int{sent}).max(range_constant<0>()).to<decltype(SendState::remaining)>(),
            IoEventType::Send,
            false,
            0,
            0,
            extra_flags};
    }

    invalidate_fd_interest(conn_id, fd);
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT;
    ev.data.u64 = encode_data(conn_id, IoEventType::Send, 0);
    i32 rc = epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
    if (rc < 0 && errno == ENOENT) {
        rc = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    }
    if (rc < 0) {
        i32 err = errno;
        if (conn_id < connection_capacity) {
            send_state[conn_id] = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
        }
        if (!queue_pending_completion(pending_completions,
                                      pending_count,
                                      conn_id,
                                      IoEventType::Send,
                                      Error::make(err, Error::Source::Socket).negative_result()))
            return false;
    }
    return true;
}

[[nodiscard]] bool EpollBackend::add_send_tls(Connection& c, const u8* buf, i64 length) {
    if (connection_capacity == 0 || c.id >= connection_capacity) return false;
    if (!c.tls_active || !c.tls) return add_send(c.fd, c.id, buf, length);

    range_int<0, __int128_t{INT32_MAX} + 1> bytes;
    if (!bytes.try_set(length)) return false;
    const i64 len = bytes.value();

    auto& state = send_state[c.id];
    if (state.remaining || state.src.valid() || state.fd >= 0) return false;
    if (pending_count >= kPendingCap) {
        if (len == 0 || buf == nullptr) return false;
        const i32 previous_fd = downstream_fd_map[c.id];
        downstream_fd_map[c.id] = c.fd;
        state = {View::Borrowed::from(buf, len),
                 c.fd,
                 0,
                 bytes.to<decltype(SendState::remaining)>(),
                 IoEventType::Send,
                 true,
                 EPOLLOUT,
                 0,
                 0,
                 false};
        const i32 rc = set_fd_interest(fd_interest.data(),
                                       connection_capacity,
                                       epoll_fd,
                                       c.fd,
                                       c.id,
                                       IoEventType::Send,
                                       EPOLLIN | EPOLLOUT,
                                       0);
        if (rc >= 0) return true;
        const i32 error = errno;
        state = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
        downstream_fd_map[c.id] = previous_fd;
        errno = error;
        return false;
    }
    if (len == 0)
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Send, 0);

    // TLS may complete, fail, or hit an invalid connection id synchronously;
    // reserve the one possible completion before the first SSL_write.
    SSL* ssl = c.tls;
    const EpollTlsHooks* tls_hooks = get_tls_hooks();
    range_int<0, __int128_t{INT32_MAX} + 1> sent;
    while (sent.value() < len) {
        const i64 remaining = (bytes - sent).value();
        // SSL_write's length is an int. The logical send and completion were
        // admitted above, so this checked conversion is at the OpenSSL ABI.
        SslWriteLength ssl_write_length = 0;
        if (!range_int{remaining}.to(&ssl_write_length))
            return queue_pending_completion(
                pending_completions, pending_count, c.id, IoEventType::Send, -EOVERFLOW);
        errno = 0;
        const auto start = sent.min(range_constant<INT32_MAX - 1>());
        const auto nw = tls_hooks->ssl_write(ssl, buf + start.index(), ssl_write_length);
        if (nw > 0) {
            range_int<1, __int128_t{INT32_MAX} + 1> completed;
            if (nw > remaining || !completed.try_set(nw) ||
                !sent.try_set((sent + completed).value()))
                return queue_pending_completion(
                    pending_completions, pending_count, c.id, IoEventType::Send, -EOVERFLOW);
            continue;
        }

        i32 ssl_err = tls_hooks->ssl_get_error(ssl, nw);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            SendState pending = {View::Borrowed::from(buf, length),
                                 c.fd,
                                 0,
                                 0,
                                 IoEventType::Send,
                                 true,
                                 tls_interest_for_error(ssl_err),
                                 0};
            if (!sent.to(&pending.offset) || !range_int{remaining}.to(&pending.remaining))
                return queue_pending_completion(
                    pending_completions, pending_count, c.id, IoEventType::Send, -EOVERFLOW);
            send_state[c.id] = pending;
            i32 rc = set_fd_interest(fd_interest.data(),
                                     connection_capacity,
                                     epoll_fd,
                                     c.fd,
                                     c.id,
                                     IoEventType::Send,
                                     tls_send_interest_for_error(ssl_err),
                                     0);
            if (rc < 0) {
                send_state[c.id] = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
                if (!queue_pending_completion(
                        pending_completions, pending_count, c.id, IoEventType::Send, rc))
                    return false;
            }
            return true;
        }

        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Send, map_tls_error(ssl, nw));
    }

    return queue_pending_completion(pending_completions,
                                    pending_count,
                                    c.id,
                                    IoEventType::Send,
                                    bytes.to<decltype(IoEvent::result)>());
}

bool EpollBackend::add_tls_shutdown(Connection& c) {
    if (c.id >= connection_capacity || c.fd < 0 || !c.tls_active || c.tls == nullptr ||
        !c.ws_tls_shutdown_pending || !c.ws_upstream_send_pending || c.ws_tls_shutdown_generated ||
        send_state[c.id].remaining != 0 || pending_count >= kPendingCap)
        return false;
    const auto* hooks = get_tls_hooks();
    errno = 0;
    const i32 kRc = hooks->ssl_shutdown ? hooks->ssl_shutdown(c.tls) : SSL_shutdown(c.tls);
    if (kRc >= 0) {
        c.ws_tls_shutdown_generated = true;
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Send, 1);
    }
    const i32 kError = hooks->ssl_get_error(c.tls, kRc);
    if (kError != SSL_ERROR_WANT_READ && kError != SSL_ERROR_WANT_WRITE)
        return queue_pending_completion(
            pending_completions, pending_count, c.id, IoEventType::Send, map_tls_error(c.tls, kRc));
    auto& state = send_state[c.id];
    state = {{}, c.fd, 0, 1, IoEventType::Send, true, tls_interest_for_error(kError), 0};
    state.tls_shutdown = true;
    const i32 kRegistered = set_fd_interest(fd_interest.data(),
                                            connection_capacity,
                                            epoll_fd,
                                            c.fd,
                                            c.id,
                                            IoEventType::Send,
                                            tls_interest_for_error(kError),
                                            0);
    if (kRegistered >= 0) return true;
    state = {};
    return queue_pending_completion(
        pending_completions, pending_count, c.id, IoEventType::Send, kRegistered);
}

[[nodiscard]] bool EpollBackend::add_connect(decltype(Connection::fd) fd,
                                             i64 connection,
                                             const void* addr,
                                             i64 address_length,
                                             i64 episode) {
    range_int<0, kMaxConnectionCapacity> id;
    range_int<1, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> owner;
    socklen_t native_length = 0;
    if (!id.try_set(connection) || id.value() >= range_int{connection_capacity}.value() ||
        !owner.try_set(episode) || !range_int{address_length}.try_to_unsigned(&native_length))
        return false;
    const auto conn_id = id.to<decltype(IoEvent::conn_id)>();
    const auto upstream_episode = owner.to<decltype(IoEvent::upstream_episode)>();

    // Immediate connect results need one synthetic completion; reserve it
    // before changing the map or entering the kernel.
    if (pending_count >= kPendingCap) return false;

    u32 slot = 0;
    if (!fd_interest_slot(conn_id, IoEventType::UpstreamConnect, &slot)) return false;
    if (conn_id < connection_capacity) upstream_fd_map[conn_id] = fd;
    // A fresh socket is never registered, whatever number it reuses.
    reset_fd_interest(fd_interest[slot]);
    const auto rc = connect(fd, reinterpret_cast<const sockaddr*>(addr), native_length);
    if (rc == 0) {
        if (set_fd_interest(fd_interest.data(),
                            connection_capacity,
                            epoll_fd,
                            fd,
                            conn_id,
                            IoEventType::UpstreamRecv,
                            EPOLLIN,
                            upstream_episode) < 0) {
            if (conn_id < connection_capacity) upstream_fd_map[conn_id] = -1;
            // The probe/connect caller owns registration failure.  In
            // particular, do not turn this into a synthetic completion: the
            // pre-C1 health-probe contract treats false as deferred cleanup.
            return false;
        }
        if (!queue_pending_completion(pending_completions,
                                      pending_count,
                                      conn_id,
                                      IoEventType::UpstreamConnect,
                                      0,
                                      0,
                                      upstream_episode)) {
            if (conn_id < connection_capacity) upstream_fd_map[conn_id] = -1;
            return false;
        }
        return true;
    }

    if (errno == EINPROGRESS) {
        if (set_fd_interest(fd_interest.data(),
                            connection_capacity,
                            epoll_fd,
                            fd,
                            conn_id,
                            IoEventType::UpstreamConnect,
                            EPOLLOUT,
                            upstream_episode) < 0) {
            if (conn_id < connection_capacity) upstream_fd_map[conn_id] = -1;
            return false;
        }
        return true;
    }

    if (!queue_pending_completion(pending_completions,
                                  pending_count,
                                  conn_id,
                                  IoEventType::UpstreamConnect,
                                  Error::from_errno(Error::Source::Socket).negative_result(),
                                  0,
                                  upstream_episode)) {
        if (conn_id < connection_capacity) upstream_fd_map[conn_id] = -1;
        return false;
    }
    return true;
}

u32 EpollBackend::cancel(i32 fd,
                         u32 conn_id,
                         bool /*recv_armed*/,
                         bool /*send_armed*/,
                         bool /*upstream_recv_armed*/,
                         bool /*upstream_send_armed*/,
                         bool /*has_upstream*/) {
    invalidate_fd_interest(conn_id, fd);
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    return 0;
}

void EpollBackend::cancel_accept() {
    if (listen_fd >= 0) {
        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, listen_fd, nullptr);
    }
}

[[nodiscard]] i64 EpollBackend::wait(
    IoEvent* events, i64 max_events, Connection* conns, i64 max_conns, i64 maintenance_timeout_ms) {
    if (max_events <= 0 || max_conns < 0) return 0;
    range_int<1, __int128_t{INT64_MAX} + 1> out_limit;
    if (!out_limit.try_set(max_events)) return 0;
    const auto out_last = out_limit - range_constant<1>();
    const bool infinite_wait = maintenance_timeout_ms == kInfiniteWait;
    range_int<0, __int128_t{INT32_MAX} + 1> finite_timeout;
    if (!infinite_wait && !finite_timeout.try_set(maintenance_timeout_ms)) return 0;
    const int native_timeout = infinite_wait ? -1 : finite_timeout.to<int>();

    auto pop_pending = [&]() -> i64 {
        while (pending_count > 0) {
            range_int<0, __int128_t{kPendingCap} + 1> count;
            if (!count.try_set(pending_count)) RUT_TRAP("epoll pending count exceeds capacity");
            --count;
            range_int<0, kPendingCap> slot;
            if (!slot.try_set(count.value())) RUT_TRAP("epoll pending slot exceeds capacity");
            pending_count = count.to<decltype(pending_count)>();
            IoEvent candidate = pending_completions[slot.index()];
            if (io_event_is_upstream(candidate.type) &&
                (candidate.conn_id >= connection_capacity ||
                 active_upstream_episode[candidate.conn_id] != candidate.upstream_episode ||
                 conns == nullptr || range_int{candidate.conn_id}.value() >= max_conns ||
                 conns[candidate.conn_id].upstream_episode != candidate.upstream_episode))
                continue;
            events[0] = {};
            events[0] = candidate;
            if (pending_count == 0)
                pending_streak = 0;
            else if (pending_streak < kPendingBurstQuota) {
                range_int<0, __int128_t{kPendingBurstQuota} + 1> streak;
                if (!streak.try_set(pending_streak)) RUT_TRAP("epoll pending streak exceeds quota");
                pending_streak = (++streak).to<decltype(pending_streak)>();
            }
            return 1;
        }
        pending_streak = 0;
        return 0;
    };

    if (l4_enabled &&
        range_int{pending_count} > (range_constant<kPendingCap>() - range_constant<2>()).value())
        return pop_pending();
    if (pending_count == 0) {
        pending_streak = 0;
    } else if (pending_streak < kPendingBurstQuota) {
        return pop_pending();
    }

    using ReadyIndex = range_int<0, kReadyBatch>;
    ReadyIndex r;
    for (;;) {
        if (ready_head == ready_count) {
            const bool probe_pending = pending_count > 0;
            i32 harvested;
            for (;;) {
                const int timeout_ms = probe_pending ? 0 : native_timeout;
                harvested = epoll_wait(epoll_fd, ready, kReadyBatch, timeout_ms);
                if (harvested >= 0) break;
                // A finite maintenance wait represents a caller-owned deadline.
                // Let the caller recompute its remaining time after a signal.
                if (errno == EINTR && !probe_pending && infinite_wait) continue;
                if (probe_pending) {
                    pending_streak = 0;
                    return pop_pending();
                }
                return 0;
            }
            if (harvested == 0) {
                if (probe_pending) {
                    pending_streak = 0;
                    return pop_pending();
                }
                return 0;
            }
            range_int<1, __int128_t{kReadyBatch} + 1> batch_count;
            if (!batch_count.try_set(harvested)) RUT_TRAP("epoll ready batch exceeds capacity");
            for (ReadyIndex i;;) {
                u32 cid;
                cid = 0;
                IoEventType t{};
                u32 episode;
                episode = 0;
                i.at(ready_slot) = kNoReadySlot;
                if (decode_data(i.at(ready).data.u64, cid, t, episode) &&
                    t != IoEventType::L4Ready && cid < connection_capacity) {
                    u32 slot = 0;
                    if (fd_interest_slot(cid, t, &slot)) {
                        i.at(ready_slot) = slot;
                        i.at(ready_gen) = fd_interest[slot].gen;
                    }
                }
                const auto next = i + range_constant<1>();
                if (next >= batch_count.value()) break;
                if (!i.try_set(next.value())) RUT_TRAP("epoll ready index exceeds capacity");
            }
            ready_head = 0;
            ready_count = batch_count.to<decltype(ready_count)>();
        }
        if (!r.try_set(ready_head) || r >= ready_count)
            RUT_TRAP("epoll ready cursor exceeds harvested count");
        ready_head = (r + range_constant<1>()).to<decltype(ready_head)>();
        if (r.at(ready_slot) == kNoReadySlot ||
            fd_interest[r.at(ready_slot)].gen == r.at(ready_gen))
            break;
    }
    pending_streak = 0;
    const struct epoll_event ep_events[1] = {r.at(ready)};
    range_int<0, __int128_t{INT64_MAX} + 1> out;
    const auto emit_output_event = [&](auto&& populate) {
        range_int<0, INT64_MAX> out_slot;
        if (!out_slot.try_set_at_most(out, out_last))
            RUT_TRAP("epoll output count exceeds buffer capacity");
        events[out_slot.index()] = {};
        populate(events[out_slot.index()]);
        out = out_slot + range_constant<1>();
    };

    for (const auto& ep_event : ep_events) {
        u32 conn_id;
        conn_id = 0;
        IoEventType type{};
        u32 upstream_episode = 0;
        if (!decode_data(ep_event.data.u64, conn_id, type, upstream_episode)) continue;
        if (type == IoEventType::L4Ready) {
            NonUpstreamUserData token;
            range_int<0, kL4Slots> index;
            if (!l4_enabled || !decode_non_upstream_user_data(ep_event.data.u64, &token) ||
                !index.try_set(token.conn_id))
                continue;
            auto& entry = l4_fds[index.to<decltype(connection_capacity)>()];
            if (entry.fd < 0 || entry.epoch != token.generation) continue;
            const auto flags = ep_event.events;
            const IoL4Mask common = (flags & (EPOLLHUP | EPOLLRDHUP) ? kL4Hangup : IoL4Mask::None) |
                                    (flags & EPOLLERR ? kL4Error : IoL4Mask::None);
            bool read = entry.read.armed && (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR));
            bool write = entry.write.armed && (flags & (EPOLLOUT | EPOLLHUP | EPOLLERR));
            const auto read_watch = entry.read;
            const auto write_watch = entry.write;
            if (read) entry.read.armed = false;
            if (write) entry.write.armed = false;
            const bool installed = l4_install(index.value());
            if (!installed) {
                read = read || entry.read.armed;
                write = write || entry.write.armed;
                entry.read.armed = entry.write.armed = false;
                entry.fd = -1;
            }
            if (read)
                emit_output_event([&](IoEvent& event) {
                    event.conn_id = read_watch.id;
                    event.type = IoEventType::L4Ready;
                    event.non_upstream_generation = read_watch.generation;
                    if (installed) {
                        range_int<0, 16> result;
                        if (!result.try_set(
                                (common | ((flags & EPOLLIN) ? kL4Read : IoL4Mask::None)).bits()))
                            RUT_TRAP("invalid L4 readiness mask");
                        event.result = result.to<IoEvent::Result>();
                    } else {
                        event.result = -EIO;
                    }
                });
            if (write) {
                if (out < out_limit.value())
                    emit_output_event([&](IoEvent& event) {
                        event.conn_id = write_watch.id;
                        event.type = IoEventType::L4Ready;
                        event.non_upstream_generation = write_watch.generation;
                        if (installed) {
                            range_int<0, 16> result;
                            if (!result.try_set(
                                    (common | ((flags & EPOLLOUT) ? kL4Write : IoL4Mask::None))
                                        .bits()))
                                RUT_TRAP("invalid L4 readiness mask");
                            event.result = result.to<IoEvent::Result>();
                        } else {
                            event.result = -EIO;
                        }
                    });
                else {
                    range_int<0, kPendingCap> pending;
                    if (!pending.try_set(pending_count)) RUT_TRAP("L4 completion queue full");
                    auto& event = pending_completions[pending.index()];
                    range_int<0, 16> result;
                    if (installed &&
                        !result.try_set(
                            (common | ((flags & EPOLLOUT) ? kL4Write : IoL4Mask::None)).bits()))
                        RUT_TRAP("invalid L4 readiness mask");
                    event = {write_watch.id,
                             installed ? result.to<IoEvent::Result>() : -EIO,
                             0,
                             0,
                             IoEventType::L4Ready,
                             0};
                    event.non_upstream_generation = write_watch.generation;
                    pending_count = (pending + range_constant<1>()).to<decltype(pending_count)>();
                }
            }
            continue;
        }
        // Upstream epoll records are self-contained episode tokens. Validate
        // them before touching maps, socket state, connection buffers, or the
        // partial-send state; a malformed/stale record is simply consumed.
        if (io_event_uses_upstream_episode(type) &&
            (conns == nullptr || range_int{conn_id}.value() >= max_conns ||
             conn_id >= connection_capacity || !valid_upstream_episode(upstream_episode) ||
             conns[conn_id].upstream_episode != upstream_episode ||
             active_upstream_episode[conn_id] != upstream_episode))
            continue;
        if (type == IoEventType::RelayRead || type == IoEventType::RelayWrite) {
            const auto& relay = conns[conn_id].relay_owner;
            const bool owner = relay.active() && relay.upstream_episode == upstream_episode &&
                               relay.source_fd == conns[conn_id].upstream_fd &&
                               relay.destination_fd == conns[conn_id].fd;
            const bool client_closed =
                type == IoEventType::RelayWrite && (ep_event.events & (EPOLLHUP | EPOLLERR)) != 0;
            const bool runnable = (type == IoEventType::RelayRead &&
                                   relay.phase == RelayPhase::Reading && relay.read_armed) ||
                                  (type == IoEventType::RelayWrite &&
                                   relay.phase == RelayPhase::Writing && relay.write_armed);
            if (!owner || (!client_closed && !runnable)) continue;
            // Bias the word so numeric narrowing preserves all 32 event bits.
            const auto event_bits = range_int{ep_event.events ^ 0x80000000U};
            emit_output_event([&](IoEvent& ev) {
                ev.conn_id = conn_id;
                ev.type = type;
                ev.upstream_episode = upstream_episode;
                ev.result = client_closed ? -ECONNRESET
                                          : (event_bits - range_constant<0x80000000>())
                                                .to<decltype(IoEvent::result)>();
            });
            continue;
        }
        // EPOLLHUP/EPOLLERR always fire regardless of the interest mask
        // (per epoll_ctl(2)), so pause_recv(events=0) can't prevent them.
        // Fold them into has_read so peer-close / hard-error routes
        // through handle_epollin → recv() returns 0 or a negative error result
        // → emits a terminal Recv event the dispatcher can close on. Without
        // this, a HUP during yield would silently drop every iteration and
        // the kernel would re-deliver it forever (busy loop + slot leak).
        bool has_read = (ep_event.events & (EPOLLIN | EPOLLHUP | EPOLLERR | EPOLLRDHUP)) != 0;
        bool has_write = (ep_event.events & EPOLLOUT) != 0;
        bool send_ready = false;
        if (conn_id < connection_capacity) {
            const auto& state =
                (type == IoEventType::Send) ? send_state[conn_id] : upstream_send_state[conn_id];
            const bool kHangup = (ep_event.events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP)) != 0;
            if ((!kHangup || state.tls_shutdown) && state.remaining > 0 &&
                (state.src.valid() || state.tls_shutdown) && state.fd >= 0 &&
                (!io_event_is_upstream(type) || state.upstream_episode == upstream_episode)) {
                send_ready = state.tls_shutdown && kHangup ? true
                             : state.tls ? (state.tls_wait_events == EPOLLIN ? has_read : has_write)
                                         : has_write;
            }
        }

        if (conn_id == kListenConnId) {
            i32 fd = accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd >= 0) {
                emit_output_event([&](IoEvent& ev) {
                    ev.conn_id = 0;
                    ev.type = IoEventType::Accept;
                    ev.result = fd;
                });
            }
        } else if (conn_id == kBackgroundTimerWakeId) {
            drain_background_timer_eventfd(background_timer_wake_fd);
        } else if (conn_id == kTimerConnId) {
            // Two timerfds share kTimerConnId; the decoded type disambiguates.
            // HandlerTimer → yield_timer_fd (one-shot, ms precision, per-heap-top).
            // Timeout      → timer_fd      (1 Hz interval, drives keepalive wheel).
            i32 fd = (type == IoEventType::HandlerTimer) ? yield_timer_fd : timer_fd;
            u64 ticks = 0;
            ssize_t rr = read(fd, &ticks, sizeof(ticks));
            if (rr !=
                range_int<sizeof(ticks), __int128_t{sizeof(ticks)} + 1>{}.template to<ssize_t>())
                continue;
            if (out < out_limit.value()) {
                range_int<0, __int128_t{INT32_MAX} + 1> timer_ticks;
                if (!timer_ticks.try_set(ticks)) timer_ticks = range_constant<INT32_MAX>();
                emit_output_event([&](IoEvent& ev) {
                    ev.conn_id = 0;
                    ev.type = type;
                    ev.result = timer_ticks.to<decltype(IoEvent::result)>();
                });
            }
        } else if (type == IoEventType::UpstreamConnect &&
                   (has_write || (ep_event.events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP)))) {
            i32 err = 0;
            socklen_t errlen = sizeof(err);
            i32 cfd = (conn_id < connection_capacity) ? upstream_fd_map[conn_id] : -1;
            if (cfd >= 0) getsockopt(cfd, SOL_SOCKET, SO_ERROR, &err, &errlen);
            emit_output_event([&](IoEvent& ev) {
                ev.conn_id = conn_id;
                ev.type = IoEventType::UpstreamConnect;
                ev.result = err ? Error::make(err, Error::Source::Socket).negative_result() : 0;
                ev.upstream_episode = upstream_episode;
            });
            continue;
        } else if (send_ready) {
            goto handle_epollout;
        } else if (type == IoEventType::Recv && range_int{conn_id}.value() < max_conns &&
                   conns != nullptr && conns[conn_id].tls_active && (has_read || has_write)) {
            goto handle_epollin;
        } else if (has_read) {
        handle_epollin:
            IoEventType recv_type = type;
            if (type == IoEventType::Send) recv_type = IoEventType::Recv;
            i32 fd = -1;
            if (conn_id < connection_capacity) {
                fd = (recv_type == IoEventType::UpstreamRecv) ? upstream_fd_map[conn_id]
                                                              : downstream_fd_map[conn_id];
            }
            if (fd < 0 || range_int{conn_id}.value() >= max_conns || conns == nullptr) continue;

            auto& conn = conns[conn_id];
            auto& buf =
                (recv_type == IoEventType::UpstreamRecv) ? conn.upstream_recv_buf : conn.recv_buf;
            i32 result = -EINVAL;

            if (conn.tls_active && recv_type == IoEventType::Recv) {
                SSL* ssl = conn.tls;
                if (!ssl) {
                    result = -EINVAL;
                } else {
                    if (!conn.tls_handshake_complete) {
                        errno = 0;
                        i32 rc = conn.h1_tls_transport ? SSL_do_handshake(ssl)
                                                       : get_tls_hooks()->ssl_accept(ssl);
                        if (rc == 1) {
                            const auto kCapture = get_tls_hooks()->capture_client_fingerprint;
                            if (!kCapture || !kCapture(ssl,
                                                       conn.tls_client_cert_sha256,
                                                       conn.tls_client_cert_sha256_valid)) {
                                result = -EACCES;
                                emit_output_event([&](IoEvent& ev) {
                                    ev.conn_id = conn_id;
                                    ev.type = recv_type;
                                    ev.result = result;
                                    ev.upstream_episode = upstream_episode;
                                });
                                continue;
                            }
                            if (get_tls_hooks()->capture_server_name)
                                get_tls_hooks()->capture_server_name(
                                    ssl, conn.tls_server_name, conn.tls_server_name_length);
                            conn.tls_handshake_complete = true;
                            if (conn.h1_tls_transport) {
                                emit_output_event([&](IoEvent& ev) {
                                    ev.conn_id = conn_id;
                                    ev.type = IoEventType::Recv;
                                    ev.result = 1;  // handshake notification, no plaintext
                                });
                                continue;
                            }
                            // Fix the wire protocol from the ALPN result. Hook
                            // may be null in older test tables → keep Http11.
                            auto alpn_fn = get_tls_hooks()->alpn_negotiated;
                            if (alpn_fn && alpn_fn(ssl) == AlpnProtocol::H2)
                                conn.protocol = ConnProtocol::Http2;
                            set_fd_interest(fd_interest.data(),
                                            connection_capacity,
                                            epoll_fd,
                                            fd,
                                            conn_id,
                                            type,
                                            EPOLLIN,
                                            upstream_episode);
                        } else {
                            i32 ssl_err = get_tls_hooks()->ssl_get_error(ssl, rc);
                            if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
                                set_fd_interest(fd_interest.data(),
                                                connection_capacity,
                                                epoll_fd,
                                                fd,
                                                conn_id,
                                                type,
                                                tls_interest_for_error(ssl_err),
                                                upstream_episode);
                                continue;
                            }
                            result = map_tls_error(ssl, rc);
                            emit_output_event([&](IoEvent& ev) {
                                ev.conn_id = conn_id;
                                ev.type = recv_type;
                                ev.result = result;
                                ev.upstream_episode = upstream_episode;
                            });
                            continue;
                        }
                    }

                    const i64 avail = buf.write_avail();
                    int read_cap = 0;
                    if (avail == 0 || !range_int{avail}.to(&read_cap)) {
                        result = -ENOBUFS;
                    } else {
                        errno = 0;
                        const auto nr = get_tls_hooks()->ssl_read(ssl, buf.write_ptr(), read_cap);
                        if (nr > 0) {
                            buf.commit(range_int{nr}.max(range_constant<0>()).to<unsigned>());
                            result = nr;
                            if (type == IoEventType::Send && conn_id < connection_capacity &&
                                send_state[conn_id].remaining > 0) {
                                set_fd_interest(fd_interest.data(),
                                                connection_capacity,
                                                epoll_fd,
                                                fd,
                                                conn_id,
                                                type,
                                                tls_send_interest_for_state(send_state[conn_id]),
                                                upstream_episode);
                            } else {
                                set_fd_interest(fd_interest.data(),
                                                connection_capacity,
                                                epoll_fd,
                                                fd,
                                                conn_id,
                                                type,
                                                EPOLLIN,
                                                upstream_episode);
                            }
                        } else {
                            i32 ssl_err = get_tls_hooks()->ssl_get_error(ssl, nr);
                            if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
                                if (type == IoEventType::Send && conn_id < connection_capacity &&
                                    send_state[conn_id].remaining > 0) {
                                    set_fd_interest(
                                        fd_interest.data(),
                                        connection_capacity,
                                        epoll_fd,
                                        fd,
                                        conn_id,
                                        type,
                                        tls_send_interest_for_state(send_state[conn_id]),
                                        upstream_episode);
                                } else {
                                    set_fd_interest(fd_interest.data(),
                                                    connection_capacity,
                                                    epoll_fd,
                                                    fd,
                                                    conn_id,
                                                    type,
                                                    tls_interest_for_error(ssl_err),
                                                    upstream_episode);
                                }
                                continue;
                            }
                            result = map_tls_error(ssl, nr);
                        }
                    }
                }
            } else {
                range_int<1> read_avail;
                if (read_avail.try_set(buf.write_avail())) {
                    ssize_t nr;
                    do {
                        nr = recv(fd, buf.write_ptr(), read_avail.to_u64(), 0);
                    } while (nr < 0 && errno == EINTR);
                    if (nr > 0) {
                        decltype(result) read_bytes = 0;
                        if (!range_int{nr}.to(&read_bytes)) {
                            result = -EOVERFLOW;
                        } else {
                            buf.commit(
                                range_int{read_bytes}.max(range_constant<0>()).to<unsigned>());
                            result = read_bytes;
                        }
                    } else if (nr == 0) {
                        result = 0;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        // Spurious or stale readiness (e.g. a harvested record
                        // for a closed fd whose number was reused): no data is
                        // not a completion. Level-triggered interest re-fires.
                        continue;
                    } else {
                        result = Error::from_errno(Error::Source::Socket).negative_result();
                    }
                } else {
                    result = -ENOBUFS;
                }
            }

            // A current upstream recv token may coexist briefly with a send
            // state from an older episode. Keep only the current recv interest;
            // never preserve that stale EPOLLOUT bit or touch the old state.
            if (recv_type == IoEventType::UpstreamRecv) {
                const auto& uss = upstream_send_state[conn_id];
                u32 interest = EPOLLIN;
                if (uss.remaining > 0 && uss.fd == fd && uss.upstream_episode == upstream_episode)
                    interest |= EPOLLOUT;
                set_fd_interest(fd_interest.data(),
                                connection_capacity,
                                epoll_fd,
                                fd,
                                conn_id,
                                IoEventType::UpstreamRecv,
                                interest,
                                upstream_episode);
            }

            emit_output_event([&](IoEvent& ev) {
                ev.conn_id = conn_id;
                ev.type = recv_type;
                ev.result = result;
                ev.upstream_episode = upstream_episode;
            });

        } else if (has_write) {
            if (conn_id < connection_capacity) {
                const auto& ss = (type == IoEventType::Send) ? send_state[conn_id]
                                                             : upstream_send_state[conn_id];
                const bool upstream_state_current =
                    !io_event_is_upstream(type) || ss.upstream_episode == upstream_episode;
                if (ss.tls && ss.remaining > 0 && ss.tls_wait_events == EPOLLIN &&
                    upstream_state_current) {
                    set_fd_interest(fd_interest.data(),
                                    connection_capacity,
                                    epoll_fd,
                                    ss.fd,
                                    conn_id,
                                    ss.type,
                                    tls_send_interest_for_state(ss),
                                    io_event_is_upstream(type) ? upstream_episode : 0);
                    continue;
                }
            }
        handle_epollout:
            if (conn_id >= connection_capacity) continue;
            auto& ss =
                (type == IoEventType::Send) ? send_state[conn_id] : upstream_send_state[conn_id];
            if (io_event_is_upstream(type) && ss.upstream_episode != upstream_episode) {
                // The raw record is current, but its partial-send state is
                // stale. Do not perform I/O, clear state, or downgrade to a
                // neutral legacy registration.
                rearm_recv_interest(fd_interest.data(),
                                    epoll_fd,
                                    conn_id,
                                    type,
                                    downstream_fd_map,
                                    upstream_fd_map,
                                    connection_capacity,
                                    upstream_episode);
                continue;
            }
            if (ss.tls && (conns == nullptr || range_int{conn_id}.value() >= max_conns)) continue;
            if (ss.remaining == 0 || (!ss.src.valid() && !ss.tls_shutdown) || ss.fd < 0) {
                // No outstanding send associated with this connection.
                // Drop EPOLLOUT so a stale level-triggered wakeup cannot spin.
                rearm_recv_interest(fd_interest.data(),
                                    epoll_fd,
                                    conn_id,
                                    type,
                                    downstream_fd_map,
                                    upstream_fd_map,
                                    connection_capacity,
                                    upstream_episode);
                continue;
            }

            i32 result = 0;
            bool pending_retry = false;
            bool made_progress = false;

            if (!ss.tls && !ss.src.valid()) {
                result = -EINVAL;
                ss.remaining = 0;
            } else if (ss.tls) {
                auto& conn = conns[conn_id];
                SSL* ssl = conn.tls;
                if (!ssl) {
                    result = -EINVAL;
                } else {
                    if (ss.tls_shutdown && (ep_event.events & (EPOLLHUP | EPOLLERR))) {
                        result = -EPIPE;
                        ss.remaining = 0;
                    } else if (ss.tls_shutdown) {
                        const auto* hooks = get_tls_hooks();
                        errno = 0;
                        const i32 kRc =
                            hooks->ssl_shutdown ? hooks->ssl_shutdown(ssl) : SSL_shutdown(ssl);
                        if (kRc >= 0) {
                            conn.ws_tls_shutdown_generated = true;
                            result = 1;
                            ss.remaining = 0;
                        } else {
                            const i32 kError = hooks->ssl_get_error(ssl, kRc);
                            if (kError == SSL_ERROR_WANT_READ || kError == SSL_ERROR_WANT_WRITE) {
                                ss.tls_wait_events = tls_interest_for_error(kError);
                                set_fd_interest(fd_interest.data(),
                                                connection_capacity,
                                                epoll_fd,
                                                ss.fd,
                                                conn_id,
                                                ss.type,
                                                tls_interest_for_error(kError),
                                                0);
                                pending_retry = true;
                            } else {
                                result = map_tls_error(ssl, kRc);
                                ss.remaining = 0;
                            }
                        }
                    } else
                        while (ss.remaining > 0) {
                            i32 write_len = 0;
                            range_int<0, INT32_MAX> start;
                            if (!start.try_set(ss.offset) ||
                                !range_int{ss.remaining}.to(&write_len)) {
                                result = -EOVERFLOW;
                                ss.remaining = 0;
                                break;
                            }
                            errno = 0;
                            const auto kWritten = get_tls_hooks()->ssl_write(
                                ssl, ss.src.data() + start.index(), write_len);
                            if (kWritten > 0) {
                                range_int<1, __int128_t{UINT32_MAX} + 1> completed;
                                if (!completed.try_set(kWritten) ||
                                    !advance_send_bytes(
                                        &ss.offset, &ss.remaining, completed.to<u32>())) {
                                    result = -EOVERFLOW;
                                    ss.remaining = 0;
                                    break;
                                }
                                continue;
                            }
                            const i32 kSslError = get_tls_hooks()->ssl_get_error(ssl, kWritten);
                            if (kSslError == SSL_ERROR_WANT_READ ||
                                kSslError == SSL_ERROR_WANT_WRITE) {
                                ss.tls_wait_events = tls_interest_for_error(kSslError);
                                set_fd_interest(fd_interest.data(),
                                                connection_capacity,
                                                epoll_fd,
                                                ss.fd,
                                                conn_id,
                                                ss.type,
                                                tls_send_interest_for_error(kSslError),
                                                io_event_is_upstream(type) ? upstream_episode : 0);
                                pending_retry = true;
                                break;
                            }
                            result = map_tls_error(ssl, kWritten);
                            ss.remaining = 0;
                            break;
                        }
                    if (!pending_retry && result == 0 && !range_int{ss.offset}.to(&result))
                        result = -EOVERFLOW;
                }
            } else {
                while (ss.remaining > 0) {
                    range_int<0, INT32_MAX> start;
                    if (!start.try_set(ss.offset)) {
                        result = -EOVERFLOW;
                        ss.remaining = 0;
                        break;
                    }
                    constexpr int kSendFlagsMore =
                        range_constant<range_constant<MSG_NOSIGNAL>().to_u64() |
                                       range_constant<MSG_MORE>().to_u64()>()
                            .to<int>();
                    const int send_flags =
                        ss.msg_flags == range_constant<MSG_MORE>().to<decltype(ss.msg_flags)>()
                            ? kSendFlagsMore
                            : MSG_NOSIGNAL;
                    ssize_t nw;
                    do {
                        nw = send(ss.fd, ss.src.data() + start.index(), ss.remaining, send_flags);
                    } while (nw < 0 && errno == EINTR);
                    if (nw > 0) {
                        range_int<1, __int128_t{UINT32_MAX} + 1> completed;
                        if (!completed.try_set(nw) ||
                            !advance_send_bytes(&ss.offset, &ss.remaining, completed.to<u32>())) {
                            result = -EOVERFLOW;
                            ss.remaining = 0;
                            break;
                        }
                        made_progress = true;
                        if (ss.type == IoEventType::UpstreamSend && conns &&
                            range_int{conn_id}.value() < max_conns) {
                            Connection& c = conns[conn_id];
                            if ((c.upstream_write_idle_armed ||
                                 c.upstream_write_idle_expiry_pending) &&
                                c.upstream_write_idle_episode == upstream_episode &&
                                c.upstream_episode == upstream_episode && c.upstream_fd == ss.fd &&
                                c.recv_buf.data() == ss.src.data())
                                c.upstream_write_idle_progress_us = monotonic_us_i64();
                        }
                    } else if (nw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        pending_retry = true;
                        break;
                    } else {
                        result = (nw < 0)
                                     ? Error::from_errno(Error::Source::Socket).negative_result()
                                     : -EPIPE;
                        ss.remaining = 0;
                        break;
                    }
                }
                if (!pending_retry && result == 0 && !range_int{ss.offset}.to(&result))
                    result = -EOVERFLOW;
            }

            if (emit_send_progress && made_progress && pending_retry &&
                ss.type == IoEventType::Send && out < out_limit.value()) {
                emit_output_event([&](IoEvent& ev) {
                    ev.conn_id = conn_id;
                    ev.type = ss.type;
                    ev.result = 0;
                    ev.aux = kEpollSendProgressAux;
                    ev.upstream_episode = upstream_episode;
                });
            }

            if (pending_retry) continue;

            i32 send_fd = ss.fd;
            IoEventType next_type = (ss.type == IoEventType::UpstreamSend)
                                        ? IoEventType::UpstreamRecv
                                        : IoEventType::Recv;
            IoEventType emit_type = ss.type;
            if (type == IoEventType::Send) {
                ss = {{}, -1, 0, 0, IoEventType::Send, false, 0, 0};
            } else {
                ss = {{}, -1, 0, 0, IoEventType::UpstreamSend, false, 0, 0};
            }
            if (send_fd >= 0)
                set_fd_interest(fd_interest.data(),
                                connection_capacity,
                                epoll_fd,
                                send_fd,
                                conn_id,
                                next_type,
                                EPOLLIN,
                                io_event_is_upstream(type) ? upstream_episode : 0);

            emit_output_event([&](IoEvent& ev) {
                ev.conn_id = conn_id;
                ev.type = emit_type;
                ev.result = result;
                ev.upstream_episode = upstream_episode;
            });
        }
    }

    return out.value();
}

void EpollBackend::shutdown() {
    if (background_timer_wake_fd >= 0) close(background_timer_wake_fd);
    background_timer_wake_fd = -1;
    pending_count = 0;
    pending_streak = 0;
    ready_head = 0;
    ready_count = 0;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity; ++i)
        active_upstream_episode.data()[i.index()] = 0;
    if (timer_fd >= 0) {
        close(timer_fd);
        timer_fd = -1;
    }
    if (yield_timer_fd >= 0) {
        close(yield_timer_fd);
        yield_timer_fd = -1;
    }
    if (epoll_fd >= 0) {
        close(epoll_fd);
        epoll_fd = -1;
    }
    l4_fds.destroy();
    l4_enabled = false;
    destroy_state_storage();
}

}  // namespace rut
