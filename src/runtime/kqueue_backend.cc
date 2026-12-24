#include "rut/runtime/kqueue_backend.h"

#include "rut/common/checked_index_range.h"
#include "rut/platform/socket.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/send_progress.h"
#include "rut/runtime/tls.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace rut {
namespace {
constexpr uintptr_t kTickTimer = 1;
constexpr uintptr_t kYieldTimer = 2;
constexpr uintptr_t kWake = 3;
constexpr u32 kListener = 0xFFFFFF;
constexpr u32 kTimer = 0xFFFFFE;
constexpr i32 kWouldBlock = INT_MIN;

u64 token(u32 id, IoEventType type, u32 episode = 0) {
    return io_event_is_upstream(type) ? encode_upstream_event_token({id, type, episode, 0})
                                      : encode_non_upstream_user_data({id, type, 0});
}

int change(int queue,
           uintptr_t ident,
           i16 filter,
           u16 flags,
           u32 fflags = 0,
           intptr_t data = 0,
           u64 user_data = 0) {
    struct kevent64_s event;
    EV_SET64(&event, ident, filter, flags, fflags, data, user_data, 0, 0);
    int result;
    do {
        result = kevent64(queue, &event, 1, nullptr, 0, 0, nullptr);
    } while (result < 0 && errno == EINTR);
    return result;
}

bool remove_filter(int queue, int fd, i16 filter) {
    if (fd < 0) return false;
    return change(queue, range_int{fd}.max(range_constant<0>()).to_u64(), filter, EV_DELETE) == 0 ||
           errno == ENOENT;
}

bool detach(int queue, int fd) {
    const bool read = remove_filter(queue, fd, EVFILT_READ);
    const int error = errno;
    const bool write = remove_filter(queue, fd, EVFILT_WRITE);
    if (!read) errno = error;
    return read && write;
}

IoEvent completion(u32 id, IoEventType type, i32 result, u32 episode = 0, u8 aux = 0) {
    IoEvent event{};
    event.conn_id = id;
    event.type = type;
    event.result = result;
    event.upstream_episode = episode;
    event.aux = aux;
    return event;
}

int tls_error(SSL* ssl, int result) {
    const int error = SSL_get_error(ssl, result);
    if (error == SSL_ERROR_ZERO_RETURN) return 0;
    if (error == SSL_ERROR_SYSCALL)
        return errno ? Error::from_errno(Error::Source::Socket).negative_result() : -ECONNRESET;
    return -EPROTO;
}
}  // namespace

void KqueueBackend::fail(i32 error) {
    i32 expected = 0;
    failure_.compare_exchange_strong(expected, error ? error : EIO, std::memory_order_release);
}

core::Expected<void, Error> KqueueBackend::init(u32 /*shard_id*/, i32 listener) {
    listen_fd = listener;
    pending_count = pending_streak_ = 0;
    tls_read_hint_ = kMaxFdMap;
    failure_.store(0, std::memory_order_relaxed);
    for (const auto index : checked_index_range<kMaxFdMap>::constant<kMaxFdMap>()) {
        const auto i = index.to<decltype(IoEvent::conn_id)>();
        downstream_fd_map[i] = upstream_fd_map[i] = -1;
        active_upstream_episode[i] = 0;
        downstream_read_[i] = upstream_read_[i] = ReadMode::Disabled;
        downstream_tls_[i] = nullptr;
        tls_recv_filter_[i] = EVFILT_READ;
        clear_send_state(i);
    }
    kqueue_fd = kqueue();
    if (kqueue_fd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Kqueue));
    if (fcntl(kqueue_fd, F_SETFD, FD_CLOEXEC) < 0 ||
        change(kqueue_fd,
               kTickTimer,
               EVFILT_TIMER,
               EV_ADD | EV_ENABLE,
               NOTE_SECONDS,
               1,
               token(kTimer, IoEventType::Timeout)) < 0 ||
        change(kqueue_fd,
               kWake,
               EVFILT_USER,
               EV_ADD | EV_CLEAR,
               0,
               0,
               token(kTimer, IoEventType::Timeout)) < 0) {
        const int error = errno;
        shutdown();
        return core::make_unexpected(Error::make(error, Error::Source::Kqueue));
    }
    return {};
}

void KqueueBackend::shutdown() {
    if (kqueue_fd >= 0) close(kqueue_fd);
    kqueue_fd = -1;
    pending_count = pending_streak_ = 0;
}

void KqueueBackend::wake() {
    if (kqueue_fd >= 0 && change(kqueue_fd, kWake, EVFILT_USER, 0, NOTE_TRIGGER) < 0) fail(errno);
}

void KqueueBackend::arm_yield_timer(u64 deadline_ns) {
    if (deadline_ns == 0) {
        if (change(kqueue_fd, kYieldTimer, EVFILT_TIMER, EV_DELETE) < 0 && errno != ENOENT)
            fail(errno);
        return;
    }
    const u64 now = rut::monotonic_ns();
    const auto delay = [&] [[nodiscard]] {
        using Delay = range_int<1, __int128_t{INTPTR_MAX} + 1>;
        u64 remaining;
        if (sub_overflow(deadline_ns, now, &remaining) || remaining == 0) return Delay{};
        Delay value;
        if (!value.try_set(remaining)) return Delay{range_constant<INTPTR_MAX>()};
        return value;
    }();
    if (change(kqueue_fd,
               kYieldTimer,
               EVFILT_TIMER,
               EV_ADD | EV_ONESHOT,
               NOTE_NSECONDS,
               delay.to<intptr_t>(),
               token(kTimer, IoEventType::HandlerTimer)) < 0)
        fail(errno);
}

void KqueueBackend::add_accept() {
    if (listen_fd >= 0 && change(kqueue_fd,
                                 range_int{listen_fd}.max(range_constant<0>()).to_u64(),
                                 EVFILT_READ,
                                 EV_ADD | EV_ENABLE,
                                 0,
                                 0,
                                 token(kListener, IoEventType::Accept)) < 0)
        fail(errno);
}

void KqueueBackend::cancel_accept() {
    if (listen_fd >= 0 && !remove_filter(kqueue_fd, listen_fd, EVFILT_READ)) fail(errno);
}

bool KqueueBackend::valid_owner(u32 id, u32 episode) const {
    return id < kMaxFdMap && valid_upstream_episode(episode) &&
           active_upstream_episode[id] == episode;
}

bool KqueueBackend::register_read(u32 id, bool upstream) {
    const int fd = upstream ? upstream_fd_map[id] : downstream_fd_map[id];
    if (fd < 0) return true;
    const ReadMode mode = upstream ? upstream_read_[id] : downstream_read_[id];
    const auto& send = upstream ? upstream_send_state[id] : send_state[id];
    // SSL_read and SSL_write can each need the opposite direction. Preserve
    // the other operation's filter when updating one side of a full-duplex TLS
    // connection; send retries own READ only while SSL_write wants input.
    const bool send_reads = send.remaining && send.tls && send.tls_wait_filter == EVFILT_READ;
    const bool recv_writes =
        !upstream && mode == ReadMode::Active && tls_recv_filter_[id] == EVFILT_WRITE;
    const uintptr_t fd_ident = range_int{fd}.max(range_constant<0>()).to_u64();
    if (send_reads) {
        if (change(kqueue_fd,
                   fd_ident,
                   EVFILT_READ,
                   EV_ADD | EV_ENABLE,
                   NOTE_LOWAT,
                   1,
                   token(id, send.type, send.upstream_episode)) < 0)
            return false;
    } else if (mode == ReadMode::Disabled || recv_writes) {
        if (!remove_filter(kqueue_fd, fd, EVFILT_READ)) return false;
    } else if (change(kqueue_fd,
                      fd_ident,
                      EVFILT_READ,
                      EV_ADD | EV_ENABLE,
                      NOTE_LOWAT,
                      mode == ReadMode::EofOnly ? INT_MAX : 1,
                      token(id,
                            upstream ? IoEventType::UpstreamRecv : IoEventType::Recv,
                            upstream ? active_upstream_episode[id] : 0)) < 0) {
        return false;
    }
    if (recv_writes && (!send.remaining || send_reads))
        return change(kqueue_fd,
                      fd_ident,
                      EVFILT_WRITE,
                      EV_ADD | EV_ENABLE,
                      0,
                      0,
                      token(id, IoEventType::Recv)) == 0;
    return true;
}

bool KqueueBackend::add_recv(i32 fd, u32 id) {
    if (id >= kMaxFdMap || fd < 0) return false;
    downstream_fd_map[id] = fd;
    downstream_read_[id] = ReadMode::Active;
    if (downstream_tls_[id] && SSL_pending(downstream_tls_[id])) tls_read_hint_ = id;
    return register_read(id, false);
}

bool KqueueBackend::add_recv_upstream(i32 fd, u32 id, u32 episode) {
    if (!valid_owner(id, episode) || fd < 0) return false;
    const int previous = upstream_fd_map[id];
    upstream_fd_map[id] = fd;
    upstream_read_[id] = ReadMode::Active;
    if (register_read(id, true)) return true;
    upstream_fd_map[id] = previous;
    return false;
}

void KqueueBackend::pause_recv(u32 id, bool preserve_send_interest) {
    if (id >= kMaxFdMap) return;
    downstream_read_[id] = ReadMode::EofOnly;
    if (!register_read(id, false)) fail(errno);
    if (!preserve_send_interest && downstream_fd_map[id] >= 0 &&
        !remove_filter(kqueue_fd, downstream_fd_map[id], EVFILT_WRITE))
        fail(errno);
}

void KqueueBackend::pause_upstream_recv(u32 id, u32 episode, bool preserve_send_interest) {
    if (!valid_owner(id, episode)) return;
    upstream_read_[id] = ReadMode::Disabled;
    if (!register_read(id, true)) fail(errno);
    if (!preserve_send_interest && upstream_fd_map[id] >= 0 &&
        !remove_filter(kqueue_fd, upstream_fd_map[id], EVFILT_WRITE))
        fail(errno);
}

void KqueueBackend::quiesce_recv(u32 id, bool upstream, u32 episode) {
    if (id >= kMaxFdMap || (upstream && !valid_owner(id, episode))) return;
    (upstream ? upstream_read_[id] : downstream_read_[id]) = ReadMode::Disabled;
    if (!register_read(id, upstream)) fail(errno);
}

void KqueueBackend::clear_send_state(u32 id) {
    if (id >= kMaxFdMap) return;
    send_state[id] = {};
    upstream_send_state[id] = {};
    upstream_send_state[id].type = IoEventType::UpstreamSend;
}

[[nodiscard]] bool KqueueBackend::queue(const IoEvent& event) {
    range_int<0, kPendingCap> index;
    if (!index.try_set(pending_count)) return false;
    index.at(pending_) = event;
    pending_count = (index + range_constant<1>()).to<decltype(pending_count)>();
    return true;
}

[[nodiscard]] bool KqueueBackend::queue(decltype(IoEvent::conn_id) id,
                                        IoEventType type,
                                        IoEvent::Result result,
                                        decltype(IoEvent::upstream_episode) episode,
                                        u8 aux) {
    return queue(completion(id, type, result, episode, aux));
}

[[nodiscard]] i64 KqueueBackend::pop_pending(IoEvent* event, Connection* conns, i64 max_conns) {
    while (pending_count) {
        range_int<1, kPendingCap + 1> count;
        if (!count.try_set(pending_count)) RUT_TRAP("invalid kqueue pending completion count");
        const auto index = count - range_constant<1>();
        const IoEvent candidate = index.at(pending_);
        pending_count = index.to<decltype(pending_count)>();
        if (io_event_is_upstream(candidate.type) &&
            (!valid_owner(candidate.conn_id, candidate.upstream_episode) || !conns ||
             range_int{candidate.conn_id}.value() >= max_conns ||
             conns[candidate.conn_id].upstream_episode != candidate.upstream_episode))
            continue;
        *event = candidate;
        range_int<0, kPendingBurstQuota> streak;
        if (!streak.try_set(pending_streak_)) RUT_TRAP("invalid kqueue pending completion streak");
        pending_streak_ = (streak + range_constant<1>()).to<decltype(pending_streak_)>();
        return 1;
    }
    return 0;
}

bool KqueueBackend::arm_send(u32 id, SendState& state) {
    if (state.fd < 0) return false;
    const i16 filter = state.tls ? state.tls_wait_filter : range_constant<EVFILT_WRITE>().to<i16>();
    if (change(kqueue_fd,
               range_int{state.fd}.max(range_constant<0>()).to_u64(),
               filter,
               EV_ADD | EV_ENABLE,
               filter == EVFILT_READ ? NOTE_LOWAT : 0,
               filter == EVFILT_READ ? 1 : 0,
               token(id, state.type, state.upstream_episode)) < 0)
        return false;
    if (filter == EVFILT_READ && !remove_filter(kqueue_fd, state.fd, EVFILT_WRITE)) return false;
    return register_read(id, state.type == IoEventType::UpstreamSend);
}

// Complete synchronously or retain exactly the buffer/offset required by the
// native write filter. EV_EOF is not a substitute for recv/send: unread data
// may coexist with EOF, and a half-closed peer may still receive our response.
i32 KqueueBackend::flush_send(SendState& state, SSL* ssl) {
    while (state.remaining) {
        range_int<0, __int128_t{INT32_MAX} + 1> remaining;
        int tls_length = 0;
        if (!remaining.try_set(state.remaining) || !remaining.try_to_signed(&tls_length))
            return -EOVERFLOW;
        ssize_t written;
        errno = 0;
        if (state.tls) {
            if (!ssl) return -EINVAL;
            ERR_clear_error();
            const int tls_written =
                SSL_write(ssl, state.src.data() + range_int{state.offset}.index(), tls_length);
            if (tls_written <= 0) {
                const int error = SSL_get_error(ssl, tls_written);
                if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
                    state.tls_wait_filter =
                        error == SSL_ERROR_WANT_READ ? EVFILT_READ : EVFILT_WRITE;
                    return kWouldBlock;
                }
                return tls_error(ssl, tls_written);
            }
            written = tls_written;
        } else {
            written = send(state.fd,
                           state.src.data() + range_int{state.offset}.index(),
                           remaining.to_u64(),
                           platform::kSendFlags);
            if (written < 0 && errno == EINTR) continue;
            if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return kWouldBlock;
            if (written <= 0)
                return written == 0 ? -EPIPE
                                    : Error::from_errno(Error::Source::Socket).negative_result();
        }
        range_int<1, __int128_t{INT32_MAX} + 1> completed;
        if (!completed.try_set(written) ||
            !advance_send_bytes(
                &state.offset, &state.remaining, completed.to<decltype(state.remaining)>()))
            return -EOVERFLOW;
    }
    decltype(IoEvent::result) result = 0;
    if (!range_int{state.offset}.to(&result)) return -EOVERFLOW;
    return result;
}

bool KqueueBackend::finish_send(u32 id, SendState& state, SSL* ssl, IoEvent& event) {
    const int result = flush_send(state, ssl);
    if (result == kWouldBlock) {
        if (arm_send(id, state)) return false;
        event = completion(id,
                           state.type,
                           Error::from_errno(Error::Source::Kqueue).negative_result(),
                           state.upstream_episode,
                           state.upstream_episode ? kLocalSubmitFailureAux : 0);
    } else {
        event = completion(id, state.type, result, state.upstream_episode);
    }
    const bool upstream = state.type == IoEventType::UpstreamSend;
    const int fd = state.fd;
    state = {};
    state.type = upstream ? IoEventType::UpstreamSend : IoEventType::Send;
    if (!remove_filter(kqueue_fd, fd, EVFILT_WRITE) || !register_read(id, upstream)) fail(errno);
    if (!upstream && ssl && SSL_pending(ssl)) tls_read_hint_ = id;
    return true;
}

[[nodiscard]] bool KqueueBackend::start_send(decltype(Connection::fd) fd,
                                             i64 connection,
                                             const u8* buf,
                                             i64 length,
                                             bool upstream,
                                             i64 episode_value) {
    range_int<0, kMaxFdMap> bounded_id;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_length;
    range_int<0, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> bounded_episode;
    if (!bounded_id.try_set(connection) || !bounded_length.try_set(length) ||
        !bounded_episode.try_set(episode_value) || (length != 0 && !buf))
        return false;
    const auto id = bounded_id.to<decltype(IoEvent::conn_id)>();
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    const auto episode = bounded_episode.to<decltype(IoEvent::upstream_episode)>();
    if (upstream && !valid_owner(id, episode)) return false;
    auto& state = upstream ? upstream_send_state[id] : send_state[id];
    if (state.remaining || state.src.valid() || state.fd >= 0) return false;
    if (pending_count == kPendingCap && len == 0) return false;
    const int previous_fd = (upstream ? upstream_fd_map[id] : downstream_fd_map[id]);
    (upstream ? upstream_fd_map[id] : downstream_fd_map[id]) = fd;
    const IoEventType type = upstream ? IoEventType::UpstreamSend : IoEventType::Send;
    state = {View::Borrowed::from(buf, len), fd, 0, len, type, false, EVFILT_WRITE, episode};
    if (pending_count == kPendingCap) {
        if (arm_send(id, state)) return true;
        const int error = errno;
        state = {};
        if (upstream) state.type = IoEventType::UpstreamSend;
        (upstream ? upstream_fd_map[id] : downstream_fd_map[id]) = previous_fd;
        errno = error;
        return false;
    }
    IoEvent event{};
    if (finish_send(id, state, nullptr, event) && !queue(event))
        RUT_TRAP("kqueue send completion queue unexpectedly full");
    return true;
}

[[nodiscard]] bool KqueueBackend::add_send(decltype(Connection::fd) fd,
                                           i64 id,
                                           const u8* buf,
                                           i64 len) {
    return start_send(fd, id, buf, len, false, 0);
}

[[nodiscard]] bool KqueueBackend::add_send_upstream(
    decltype(Connection::fd) fd, i64 id, const u8* buf, i64 len, i64 episode) {
    return start_send(fd, id, buf, len, true, episode);
}

bool KqueueBackend::add_recv_tls(Connection& conn) {
    if (pending_count == kPendingCap || !add_recv(conn.fd, conn.id)) return false;
    IoEvent event{};
    if (receive(conn, false, event) && !queue(event))
        RUT_TRAP("kqueue receive completion queue unexpectedly full");
    return true;
}

[[nodiscard]] bool KqueueBackend::add_send_tls(Connection& conn, const u8* buf, i64 length) {
    const auto id = conn.id;
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_length;
    if (id >= kMaxFdMap || !bounded_length.try_set(length) || send_state[id].remaining ||
        send_state[id].src.valid() || send_state[id].fd >= 0)
        return false;
    const auto len = bounded_length.to<decltype(SendState::remaining)>();
    if (pending_count == kPendingCap && len == 0) return false;
    const int previous_fd = downstream_fd_map[id];
    SSL* const previous_tls = downstream_tls_[id];
    downstream_fd_map[id] = conn.fd;
    downstream_tls_[id] = conn.tls;
    send_state[id] = {
        View::Borrowed::from(buf, len), conn.fd, 0, len, IoEventType::Send, true, EVFILT_WRITE, 0};
    if (pending_count == kPendingCap) {
        if (arm_send(id, send_state[id])) return true;
        const int error = errno;
        send_state[id] = {};
        downstream_fd_map[id] = previous_fd;
        downstream_tls_[id] = previous_tls;
        errno = error;
        return false;
    }
    IoEvent event{};
    if (finish_send(id, send_state[id], conn.tls, event) && !queue(event))
        RUT_TRAP("kqueue TLS send completion queue unexpectedly full");
    return true;
}

[[nodiscard]] bool KqueueBackend::add_connect(decltype(Connection::fd) fd,
                                              i64 connection,
                                              const void* addr,
                                              i64 address_length,
                                              i64 episode_value) {
    range_int<0, kMaxFdMap> bounded_id;
    range_int<1, __int128_t{kIoUserDataMaxUpstreamEpisode} + 1> bounded_episode;
    socklen_t native_length = 0;
    if (!bounded_id.try_set(connection) || !bounded_episode.try_set(episode_value) ||
        !range_int{address_length}.try_to_unsigned(&native_length))
        return false;
    const auto id = bounded_id.to<decltype(IoEvent::conn_id)>();
    const auto episode = bounded_episode.to<decltype(IoEvent::upstream_episode)>();
    if (!valid_owner(id, episode) || pending_count == kPendingCap) return false;
    upstream_fd_map[id] = fd;
    upstream_read_[id] = ReadMode::Disabled;
    const int result = connect(fd, static_cast<const sockaddr*>(addr), native_length);
    if (result == 0) return queue(id, IoEventType::UpstreamConnect, 0, episode);
    if (errno != EINPROGRESS)
        return queue(id,
                     IoEventType::UpstreamConnect,
                     Error::from_errno(Error::Source::Socket).negative_result(),
                     episode);
    if (fd < 0 || change(kqueue_fd,
                         range_int{fd}.max(range_constant<0>()).to_u64(),
                         EVFILT_WRITE,
                         EV_ADD | EV_ONESHOT,
                         0,
                         0,
                         token(id, IoEventType::UpstreamConnect, episode)) < 0)
        return queue(id,
                     IoEventType::UpstreamConnect,
                     Error::from_errno(Error::Source::Kqueue).negative_result(),
                     episode,
                     kLocalSubmitFailureAux);
    return true;
}

bool KqueueBackend::receive(Connection& conn, bool upstream, IoEvent& event) {
    const u32 id = conn.id;
    const int fd = upstream ? upstream_fd_map[id] : downstream_fd_map[id];
    auto& buf = upstream ? conn.upstream_recv_buf : conn.recv_buf;
    const auto type = upstream ? IoEventType::UpstreamRecv : IoEventType::Recv;
    const u32 episode = upstream ? conn.upstream_episode : 0;
    int result = -ENOBUFS;
    if (!upstream && downstream_read_[id] == ReadMode::EofOnly) {
        // A NOTE_LOWAT EOF-only filter must not consume pipelined request bytes
        // into a yielded handler's buffer. Report peer shutdown to its owner.
        event = completion(id, type, 0);
        return true;
    }
    // While a response send owns the receive buffer, more readiness is not a
    // failed recv. Disable that filter until the send callback consumes the
    // bytes and submits the next read. In particular, do not emit ENOBUFS into
    // an empty callback slot and abort a backpressured streaming response.
    if (buf.write_avail() == 0 && conn.on_send &&
        (upstream ? conn.on_upstream_recv == nullptr : conn.on_recv == nullptr)) {
        (upstream ? upstream_read_[id] : downstream_read_[id]) = ReadMode::Disabled;
        if (!register_read(id, upstream)) fail(errno);
        return false;
    }
    if (!upstream && conn.tls_active) {
        SSL* ssl = conn.tls;
        downstream_tls_[id] = ssl;
        if (!ssl) {
            event = completion(id, type, -EINVAL);
            return true;
        }
        auto retry = [&](int rc) {
            const int error = SSL_get_error(ssl, rc);
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) return false;
            tls_recv_filter_[id] = error == SSL_ERROR_WANT_READ ? EVFILT_READ : EVFILT_WRITE;
            if (tls_recv_filter_[id] == EVFILT_READ && !send_state[id].remaining &&
                !remove_filter(kqueue_fd, fd, EVFILT_WRITE))
                fail(errno);
            if (!register_read(id, false)) fail(errno);
            return true;
        };
        if (!conn.tls_handshake_complete) {
            errno = 0;
            ERR_clear_error();
            const int rc = SSL_do_handshake(ssl);
            if (rc != 1) {
                if (retry(rc)) return false;
                event = completion(id, type, tls_error(ssl, rc));
                return true;
            }
            if (!tls_capture_verified_client_fingerprint(
                    ssl, conn.tls_client_cert_sha256, conn.tls_client_cert_sha256_valid)) {
                event = completion(id, type, -EACCES);
                return true;
            }
            tls_capture_server_name(ssl, conn.tls_server_name, conn.tls_server_name_length);
            conn.tls_handshake_complete = true;
            if (conn.h1_tls_transport) {
                event = completion(id, type, 1);
                return true;
            }
            if (tls_negotiated_protocol(ssl) == AlpnProtocol::H2)
                conn.protocol = ConnProtocol::Http2;
        }
        range_int<1> read_avail;
        if (read_avail.try_set(buf.write_avail())) {
            errno = 0;
            ERR_clear_error();
            const int tls_avail = read_avail.min(range_constant<INT_MAX>()).to<int>();
            result = SSL_read(ssl, buf.write_ptr(), tls_avail);
            if (result <= 0) {
                if (retry(result)) return false;
                result = tls_error(ssl, result);
            } else {
                buf.commit(range_int{result}.max(range_constant<0>()).to<unsigned>());
                tls_recv_filter_[id] = EVFILT_READ;
                if (!send_state[id].remaining && !remove_filter(kqueue_fd, fd, EVFILT_WRITE))
                    fail(errno);
                if (!register_read(id, false)) fail(errno);
                if (SSL_pending(ssl)) tls_read_hint_ = id;
            }
        }
    } else if (range_int<1> read_avail; read_avail.try_set(buf.write_avail())) {
        ssize_t n = 0;
        do {
            n = recv(fd, buf.write_ptr(), read_avail.to_u64(), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return false;
        result =
            range_int{n}.max(range_constant<INT_MIN>()).min(range_constant<INT_MAX>()).to<int>();
        if (result > 0)
            buf.commit(range_int{result}.max(range_constant<0>()).to<unsigned>());
        else if (result < 0)
            result = Error::from_errno(Error::Source::Socket).negative_result();
    }
    event = completion(id, type, result, episode);
    return true;
}

[[nodiscard]] i64 KqueueBackend::wait(
    IoEvent* events, i64 max_events, Connection* conns, i64 max_conns, i64 maintenance_timeout_ms) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_timeout;
    if (max_events <= 0 || max_conns < 0 || !bounded_timeout.try_set(maintenance_timeout_ms) ||
        failure_code())
        return 0;
    if (pending_count && pending_streak_ < kPendingBurstQuota)
        return pop_pending(events, conns, max_conns);
    if (tls_read_hint_ < kMaxFdMap && range_int{tls_read_hint_}.value() < max_conns && conns) {
        const u32 id = tls_read_hint_;
        tls_read_hint_ = kMaxFdMap;
        if (downstream_read_[id] == ReadMode::Active && conns[id].fd == downstream_fd_map[id] &&
            conns[id].tls && conns[id].tls == downstream_tls_[id] && SSL_pending(conns[id].tls) &&
            conns[id].recv_buf.write_avail() && receive(conns[id], false, *events))
            return 1;
    }
    // Fetch one native event at a time: callbacks can close/reuse descriptors
    // and connection slots before the next wait, so never cache a stale batch.
    struct kevent64_s ready;
    const struct timespec zero{};
    struct timespec maintenance_timeout{};
    const auto seconds = bounded_timeout.divided_by<1000>();
    const auto nanoseconds = bounded_remainder<1000>(bounded_timeout.to_u64()).scaled_by<1000000>();
    if (!seconds.try_to_signed(&maintenance_timeout.tv_sec) ||
        !nanoseconds.try_to_signed(&maintenance_timeout.tv_nsec))
        return 0;
    const struct timespec* timeout = pending_count ? &zero
                                     : maintenance_timeout_ms == kInfiniteWait
                                         ? nullptr
                                         : &maintenance_timeout;
    int n;
    do {
        n = kevent64(kqueue_fd, nullptr, 0, &ready, 1, 0, timeout);
    } while (n < 0 && errno == EINTR && timeout == nullptr);
    pending_streak_ = 0;
    if (n < 0) {
        // A finite wait must be recomputed by the shard after interruption.
        if (errno == EINTR) return 0;
        fail(errno);
        return 0;
    }
    if (n == 0) return pop_pending(events, conns, max_conns);
    if (ready.flags & EV_ERROR) {
        fail(range_int{ready.data}
                 .max(range_constant<INT_MIN>())
                 .min(range_constant<INT_MAX>())
                 .to<int>());
        return 0;
    }
    if (ready.filter == EVFILT_USER) return 0;  // control wake, not an elapsed timer tick
    if (ready.filter == EVFILT_TIMER) {
        // Darwin counts elapsed intervals even for a relative EV_ONESHOT
        // timer. Normalize handler expiration to one; periodic ticks retain
        // their count so the timer wheel can catch up after a delayed wait.
        const bool handler = ready.ident == kYieldTimer;
        const auto ticks =
            range_int{ready.data}.max(range_constant<1>()).min(range_constant<INT_MAX>()).to<int>();
        *events = completion(
            0, handler ? IoEventType::HandlerTimer : IoEventType::Timeout, handler ? 1 : ticks);
        return 1;
    }
    const u64 data = ready.udata;
    const IoEventType type = static_cast<IoEventType>(data & 0xFFu);
    range_int<0, __int128_t{INT_MAX} + 1> ready_fd;
    u32 id, episode = 0;
    if (io_event_is_upstream(type)) {
        UpstreamEventToken value;
        if (!decode_upstream_event_token(data, &value)) return 0;
        id = value.conn_id;
        episode = value.episode;
        if (!valid_owner(id, episode) || !conns || range_int{id}.value() >= max_conns ||
            conns[id].upstream_episode != episode || !ready_fd.try_set(ready.ident) ||
            upstream_fd_map[id] != ready_fd.to<int>())
            return 0;
    } else {
        NonUpstreamUserData value;
        if (!decode_non_upstream_user_data(data, &value)) return 0;
        id = value.conn_id;
    }
    if (id == kListener) {
        const int fd = platform::accept_nonblocking(listen_fd);
        if (fd < 0) {
            const int error = errno;
            if (error != EAGAIN && error != EWOULDBLOCK && error != EINTR && error != ECONNABORTED)
                fail(error);
            return 0;
        }
        *events = completion(0, IoEventType::Accept, fd);
        return 1;
    }
    if (id >= kMaxFdMap || !ready_fd.try_set(ready.ident)) return 0;
    if (!io_event_is_upstream(type) && downstream_fd_map[id] != ready_fd.to<int>()) return 0;
    if (type == IoEventType::UpstreamConnect) {
        int error = 0;
        socklen_t length = sizeof(error);
        if (getsockopt(upstream_fd_map[id], SOL_SOCKET, SO_ERROR, &error, &length) < 0)
            error = errno;
        const IoEvent::Result result =
            error == 0 ? 0 : Error::make(error, Error::Source::Socket).negative_result();
        *events = completion(id, type, result, episode);
        return 1;
    }
    if (type == IoEventType::Send || type == IoEventType::UpstreamSend) {
        auto& state = type == IoEventType::Send ? send_state[id] : upstream_send_state[id];
        if (!state.remaining || state.fd != ready_fd.to<int>()) {
            if (!remove_filter(kqueue_fd, ready_fd.to<int>(), ready.filter)) fail(errno);
            if (ready.filter == EVFILT_READ &&
                !register_read(id, type == IoEventType::UpstreamSend))
                fail(errno);
            return 0;
        }
        return finish_send(id,
                           state,
                           conns && range_int{id}.value() < max_conns ? conns[id].tls : nullptr,
                           *events)
                   ? 1
                   : 0;
    }
    if (!conns || range_int{id}.value() >= max_conns) return 0;
    return receive(conns[id], type == IoEventType::UpstreamRecv, *events) ? 1 : 0;
}

u32 KqueueBackend::cancel(i32 fd, u32 id, bool, bool, bool, bool, bool) {
    if (fd >= 0 && !detach(kqueue_fd, fd)) fail(errno);
    if (id >= kMaxFdMap) return 0;
    if (downstream_fd_map[id] == fd) {
        downstream_fd_map[id] = -1;
        downstream_tls_[id] = nullptr;
        tls_recv_filter_[id] = EVFILT_READ;
        downstream_read_[id] = ReadMode::Disabled;
        if (tls_read_hint_ == id) tls_read_hint_ = kMaxFdMap;
    }
    if (upstream_fd_map[id] == fd) {
        upstream_fd_map[id] = -1;
        upstream_read_[id] = ReadMode::Disabled;
    }
    checked_index_range<kPendingCap> pending;
    if (!decltype(pending)::try_make(pending_count, &pending))
        RUT_TRAP("invalid kqueue pending completion count");
    pending_count = 0;
    for (const auto i : pending) {
        const auto& event = i.at(pending_);
        if (event.conn_id != id && !queue(event)) RUT_TRAP("kqueue cancel compaction overflow");
    }
    return 0;
}

bool KqueueBackend::begin_upstream_episode(u32 id, u32 episode) {
    if (id >= kMaxFdMap || !valid_upstream_episode(episode) || active_upstream_episode[id] ||
        upstream_fd_map[id] >= 0 || upstream_send_state[id].remaining ||
        upstream_send_state[id].src.valid() || upstream_send_state[id].fd >= 0)
        return false;
    active_upstream_episode[id] = episode;
    return true;
}

bool KqueueBackend::retire_upstream_episode_after_detach(Connection& conn, u32 episode) {
    const u32 id = conn.id;
    if (!valid_owner(id, episode) || conn.upstream_episode != episode || upstream_fd_map[id] >= 0 ||
        upstream_send_state[id].remaining || upstream_send_state[id].src.valid() ||
        upstream_send_state[id].fd >= 0)
        return false;
    if (!conn.next_upstream_episode()) {
        active_upstream_episode[id] = kUpstreamEpisodeExhausted;
        return false;
    }
    active_upstream_episode[id] = 0;
    return true;
}

bool KqueueBackend::detach_upstream(Connection& conn, i32* detached_fd) {
    if (detached_fd) *detached_fd = -1;
    const int fd = conn.upstream_fd;
    const bool detached = fd < 0 || detach(kqueue_fd, fd);
    if (conn.id < kMaxFdMap) {
        upstream_fd_map[conn.id] = -1;
        upstream_read_[conn.id] = ReadMode::Disabled;
        upstream_send_state[conn.id] = {};
        upstream_send_state[conn.id].type = IoEventType::UpstreamSend;
    }
    conn.upstream_fd = -1;
    conn.upstream_recv_armed = conn.upstream_send_armed = false;
    // A failed filter deletion may leave kernel events live. Close before
    // retiring ownership; never retry an indeterminate close or let a later
    // fd-less detach release the quarantined slot.
    bool fd_closed = false;
    bool close_failed = false;
    if (!detached && fd >= 0) {
        fd_closed = true;
        close_failed = close(fd) < 0;
    }
    if (close_failed && conn.id < kMaxFdMap)
        active_upstream_episode[conn.id] = kUpstreamEpisodeExhausted;
    const bool retired =
        !close_failed && retire_upstream_episode_after_detach(conn, conn.upstream_episode);
    if (detached && retired && detached_fd)
        *detached_fd = fd;
    else if (fd >= 0 && !fd_closed)
        close(fd);
    return detached && retired;
}

void KqueueBackend::quarantine_upstream_episode_on_slot_release(u32 id) {
    if (id < kMaxFdMap && active_upstream_episode[id])
        active_upstream_episode[id] = kUpstreamEpisodeExhausted;
}

}  // namespace rut
