#include "rut/runtime/hotload_uds.h"

#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/platform/socket.h"
#include "safecpp/cstring_view.h"
#include <utility>

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace rut {

namespace {

static_assert(range_constant<sizeof(sockaddr_un::sun_path)>().value() <=
              HotloadUdsServer::kMaxPathCapacity);
static_assert(kHotloadUdsMaxPayloadBytes <= HotloadControlHeader::kMaxPayloadLen);

constexpr i64 kMaxMonotonicSec = 9000000000000000LL;
constexpr i64 kMaxMonotonicMs = kMaxMonotonicSec * 1000LL + 1000LL;

[[nodiscard]] u64 read_be32(const u8* src) noexcept {
    const ModularBits<u64> b0{src[0]};
    const ModularBits<u64> b1{src[1]};
    const ModularBits<u64> b2{src[2]};
    const ModularBits<u64> b3{src[3]};
    return (b0.shift_left<24u>() | b1.shift_left<16u>() | b2.shift_left<8u>() | b3).bits();
}

[[nodiscard]] u64 read_be64(const u8* src) noexcept {
    const ModularBits<u64> b0{src[0]};
    const ModularBits<u64> b1{src[1]};
    const ModularBits<u64> b2{src[2]};
    const ModularBits<u64> b3{src[3]};
    const ModularBits<u64> b4{src[4]};
    const ModularBits<u64> b5{src[5]};
    const ModularBits<u64> b6{src[6]};
    const ModularBits<u64> b7{src[7]};
    return (b0.shift_left<56u>() | b1.shift_left<48u>() | b2.shift_left<40u>() |
            b3.shift_left<32u>() | b4.shift_left<24u>() | b5.shift_left<16u>() |
            b6.shift_left<8u>() | b7)
        .bits();
}

[[nodiscard]] i64 monotonic_now_ms() noexcept {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    range_int<0, kMaxMonotonicSec> sec{};
    if (!sec.try_set(ts.tv_sec)) return 0;
    range_int<0, 1000000000> nsec{};
    if (!nsec.try_set(ts.tv_nsec)) return 0;
    const auto kMs = sec * range_constant<1000>() + bounded_quotient<1000000>(nsec.to_u64());
    return kMs.value();
}

[[nodiscard]] i64 compute_deadline_ms(i64 timeout_ms) noexcept {
    range_int<0, __int128_t{INT_MAX} + 1> clamped_timeout{};
    if (!clamped_timeout.try_set(timeout_ms)) {
        if (timeout_ms < 0) return monotonic_now_ms();
        clamped_timeout = range_constant<INT_MAX>();
    }
    range_int<0, kMaxMonotonicMs> now{};
    if (!now.try_set(monotonic_now_ms())) return clamped_timeout.value();
    const auto kDeadline = now + clamped_timeout;
    return kDeadline.value();
}

[[nodiscard]] int remaining_poll_timeout_ms(i64 deadline_ms) noexcept {
    range_int<0, __int128_t{kMaxMonotonicMs} + __int128_t{INT_MAX} + 2> deadline{};
    range_int<0, kMaxMonotonicMs> now{};
    if (!deadline.try_set(deadline_ms) || !now.try_set(monotonic_now_ms())) return 0;
    if (now.value() >= deadline.value()) return 0;
    const auto kDiff = deadline - now;
    range_int<0, __int128_t{INT_MAX} + 1> capped{};
    if (!capped.try_set(kDiff.value())) return INT_MAX;
    return capped.to<int>();
}

struct UnixAddr {
    sockaddr_un addr{};
    i64 len = 0;
    i64 path_len = 0;
    bool ok = false;
};

[[nodiscard]] UnixAddr prepare_unix_addr(const char* socket_path) noexcept {
    UnixAddr out{};
    if (socket_path == nullptr || socket_path[0] == '\0') return out;

    size_t raw_len = 0;
    if (!::safecpp::bounded_strlen(socket_path, sizeof(out.addr.sun_path), &raw_len)) return out;

    range_int<1, sizeof(out.addr.sun_path)> path_len{};
    if (!path_len.try_set(raw_len)) return out;

    out.addr.sun_family = AF_UNIX;
    const auto kCopyBytes = path_len + range_constant<1>();
    __builtin_memcpy(out.addr.sun_path, socket_path, kCopyBytes.to_u64());

    constexpr i64 kPathOffset = offsetof(sockaddr_un, sun_path);
    const auto kAddrLen = range_constant<kPathOffset>() + kCopyBytes;
#ifdef __APPLE__
    out.addr.sun_len = kAddrLen.to<decltype(out.addr.sun_len)>();
#endif
    out.len = kAddrLen.value();
    out.path_len = path_len.value();
    out.ok = true;
    return out;
}

template <typename T>
[[nodiscard]] u64 stat_id_to_u64(T v) noexcept {
    if constexpr (__is_same(T, unsigned long) || __is_same(T, unsigned long long)) {
        return v;
    } else {
        return range_int{v}.max(range_constant<0>()).to_u64();
    }
}

[[nodiscard]] bool has_poll_flag(short revents, short mask) noexcept {
    const u64 kRevents = range_int{revents}.max(range_constant<0>()).to_u64();
    const u64 kMask = range_int{mask}.max(range_constant<0>()).to_u64();
    return (kRevents & kMask) != 0u;
}

[[nodiscard]] int wait_fd_event(int fd, short events, i64 deadline_ms) noexcept {
    for (;;) {
        const int kTimeout = remaining_poll_timeout_ms(deadline_ms);
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        const int kRc = ::poll(&pfd, 1u, kTimeout);
        if (kRc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (kRc == 0) return 0;
        if (has_poll_flag(pfd.revents, POLLNVAL)) return -1;
        if (has_poll_flag(pfd.revents, events) || has_poll_flag(pfd.revents, POLLHUP) ||
            has_poll_flag(pfd.revents, POLLERR))
            return 1;
        return -1;
    }
}

[[nodiscard]] bool read_exact_timed(int fd, u8* buf, i64 count, i64 deadline_ms) noexcept {
    range_int<0, __int128_t{kHotloadUdsMaxFrameBytes} + 1> total{};
    if (!total.try_set(count)) return false;
    if (total.value() == 0) return true;
    if (buf == nullptr) return false;

    range_int<0, __int128_t{kHotloadUdsMaxFrameBytes} + 1> received{};
    while (received.value() < total.value()) {
        range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> remaining{};
        if (!remaining.try_set((total - received).value())) return false;

        const ssize_t kN = ::recv(fd, buf + received.index(), remaining.to_u64(), 0);
        if (kN > 0) {
            range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> chunk{};
            if (!chunk.try_set(kN) || !received.try_set((received + chunk).value())) return false;
            continue;
        }
        if (kN == 0) return false;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd_event(fd, POLLIN, deadline_ms) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

[[nodiscard]] bool write_all_timed(int fd, const u8* buf, i64 count, i64 deadline_ms) noexcept {
    range_int<0, __int128_t{kHotloadUdsMaxFrameBytes} + 1> total{};
    if (!total.try_set(count)) return false;
    if (total.value() == 0) return true;
    if (buf == nullptr) return false;

    range_int<0, __int128_t{kHotloadUdsMaxFrameBytes} + 1> sent{};
    while (sent.value() < total.value()) {
        range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> remaining{};
        if (!remaining.try_set((total - sent).value())) return false;

        const ssize_t kN = ::send(fd, buf + sent.index(), remaining.to_u64(), platform::kSendFlags);
        if (kN > 0) {
            range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> chunk{};
            if (!chunk.try_set(kN) || !sent.try_set((sent + chunk).value())) return false;
            continue;
        }
        if (kN == 0) return false;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd_event(fd, POLLOUT, deadline_ms) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

void send_control_response(int fd,
                           HotloadControlOp op,
                           u64 generation,
                           HotloadUdsStatus status,
                           i64 deadline_ms) noexcept {
    HotloadControlHeader resp{};
    resp.op = op;
    resp.status_code = range_int{std::to_underlying(status)}.to<u16>();
    resp.generation = generation;
    resp.payload_len = 0;

    u8 wire[HotloadControlHeader::kHeaderSize]{};
    i64 wire_len = 0;
    if (encode_hotload_frame(resp, nullptr, wire, HotloadControlHeader::kHeaderSize, &wire_len) !=
        HotloadFrameError::Ok)
        return;
    [[maybe_unused]] const bool kSent = write_all_timed(fd, wire, wire_len, deadline_ms);
}

void handle_client_connection(int client_fd,
                              HotloadUdsScratch* scratch,
                              EndpointTableStore* endpoint_store) noexcept {
    const i64 kDeadlineMs = compute_deadline_ms(kHotloadUdsClientIoTimeoutMs);

    if (!read_exact_timed(
            client_fd, scratch->frame_buf, HotloadControlHeader::kHeaderSize, kDeadlineMs)) {
        send_control_response(
            client_fd, HotloadControlOp::Nack, 0u, HotloadUdsStatus::IoTimeout, kDeadlineMs);
        return;
    }

    const u64 kHeaderGeneration = read_be64(scratch->frame_buf + 12);
    const u64 kRawPayloadLen = read_be32(scratch->frame_buf + 20);
    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> payload_len{};
    if (!payload_len.try_set(kRawPayloadLen)) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              kHeaderGeneration,
                              HotloadUdsStatus::OversizedPayload,
                              kDeadlineMs);
        return;
    }

    if (payload_len.value() > 0 &&
        !read_exact_timed(client_fd,
                          scratch->frame_buf + HotloadControlHeader::kHeaderSize,
                          payload_len.value(),
                          kDeadlineMs)) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              kHeaderGeneration,
                              HotloadUdsStatus::IoTimeout,
                              kDeadlineMs);
        return;
    }

    const auto kTotalLen = range_constant<HotloadControlHeader::kHeaderSize>() + payload_len;
    HotloadControlHeader req{};
    const u8* payload_ptr = nullptr;
    const HotloadFrameError kDecodeErr =
        decode_hotload_frame(scratch->frame_buf, kTotalLen.value(), &req, &payload_ptr);
    if (kDecodeErr != HotloadFrameError::Ok) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              kHeaderGeneration,
                              HotloadUdsStatus::MalformedFrame,
                              kDeadlineMs);
        return;
    }

    if (req.op != HotloadControlOp::ApplyEndpointSnapshot) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::UnsupportedOp,
                              kDeadlineMs);
        return;
    }

    if (endpoint_store == nullptr) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::StoreUnavailable,
                              kDeadlineMs);
        return;
    }

    auto loaded = load_endpoint_snapshot_from_bytes(payload_ptr, payload_len.to_u64());
    if (!loaded.has_value()) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::InvalidSnapshot,
                              kDeadlineMs);
        return;
    }

    if (req.generation == 0u || loaded.value()->generation != req.generation) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::GenerationMismatch,
                              kDeadlineMs);
        return;
    }

    if (!endpoint_store->publish(loaded.value().take())) {
        const HotloadUdsStatus kReason = endpoint_store->has_retired()
                                             ? HotloadUdsStatus::BusyRetiredFull
                                             : HotloadUdsStatus::NonMonotonicGeneration;
        send_control_response(
            client_fd, HotloadControlOp::Nack, req.generation, kReason, kDeadlineMs);
        return;
    }

    send_control_response(
        client_fd, HotloadControlOp::Ack, req.generation, HotloadUdsStatus::Ok, kDeadlineMs);
}

}  // namespace

core::Expected<void, Error> HotloadUdsServer::bind_and_listen(const char* socket_path) noexcept {
    if (fd_ >= 0) return core::make_unexpected(Error::make(EALREADY, Error::Source::Socket));

    const UnixAddr kUnix = prepare_unix_addr(socket_path);
    if (!kUnix.ok) return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    // Only unlink a stale path when lstat confirms it is an AF_UNIX socket AND
    // a non-blocking connect() probe fails with ECONNREFUSED (confirming no
    // active listener owns the path). Never unlink a regular file, symlink,
    // FIFO, directory, or live listener socket.
    range_int<1, __int128_t{sizeof(sockaddr_un)} + 1> bind_len{};
    if (!bind_len.try_set(kUnix.len))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    struct stat st{};
    if (::lstat(socket_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode))
            return core::make_unexpected(Error::make(EEXIST, Error::Source::Socket));
        const int kProbeFd = platform::stream_socket(AF_UNIX);
        if (kProbeFd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));
        const int kProbeRc = ::connect(
            kProbeFd, reinterpret_cast<const sockaddr*>(&kUnix.addr), bind_len.to<socklen_t>());
        const int kProbeErr = kProbeRc == 0 ? 0 : errno;
        [[maybe_unused]] const int kClosed = ::close(kProbeFd);
        if (kProbeRc == 0 || kProbeErr == EAGAIN || kProbeErr == EINPROGRESS)
            return core::make_unexpected(Error::make(EADDRINUSE, Error::Source::Socket));
        if (kProbeErr != ECONNREFUSED)
            return core::make_unexpected(Error::make(kProbeErr, Error::Source::Socket));
        if (::unlink(socket_path) != 0)
            return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    } else if (errno != ENOENT) {
        return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    }

    if (!scratch_) {
        scratch_ = make_mapped<HotloadUdsScratch>();
        if (!scratch_) return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));
    }

    const int kRawFd = platform::stream_socket(AF_UNIX);
    if (kRawFd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));

    if (::bind(kRawFd, reinterpret_cast<const sockaddr*>(&kUnix.addr), bind_len.to<socklen_t>()) !=
        0) {
        const Error kErr = Error::from_errno(Error::Source::Socket);
        [[maybe_unused]] const int kClosed = ::close(kRawFd);
        return core::make_unexpected(kErr);
    }

    struct stat bound_st{};
    if (::lstat(socket_path, &bound_st) != 0 || !S_ISSOCK(bound_st.st_mode)) {
        const Error kErr = Error::from_errno(Error::Source::Socket);
        [[maybe_unused]] const int kClosed = ::close(kRawFd);
        return core::make_unexpected(kErr);
    }
    const u64 kBoundDev = stat_id_to_u64(bound_st.st_dev);
    const u64 kBoundIno = stat_id_to_u64(bound_st.st_ino);

    if (::chmod(socket_path, 0600) != 0) {
        const Error kErr = Error::from_errno(Error::Source::Socket);
        [[maybe_unused]] const int kClosed = ::close(kRawFd);
        [[maybe_unused]] const int kUnlinked = ::unlink(socket_path);
        return core::make_unexpected(kErr);
    }

    if (::listen(kRawFd, range_constant<kListenBacklog>().to<int>()) != 0) {
        const Error kErr = Error::from_errno(Error::Source::Socket);
        [[maybe_unused]] const int kClosed = ::close(kRawFd);
        [[maybe_unused]] const int kUnlinked = ::unlink(socket_path);
        return core::make_unexpected(kErr);
    }

    range_int<1, kMaxPathCapacity> copy_len{};
    if (!copy_len.try_set(kUnix.path_len)) {
        [[maybe_unused]] const int kClosed = ::close(kRawFd);
        [[maybe_unused]] const int kUnlinked = ::unlink(socket_path);
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }

    __builtin_memcpy(path_, socket_path, (copy_len + range_constant<1>()).to_u64());
    path_len_ = copy_len.value();
    bound_dev_ = kBoundDev;
    bound_ino_ = kBoundIno;
    has_bound_identity_ = true;
    fd_ = range_int{kRawFd}.value();
    return {};
}

void HotloadUdsServer::close() noexcept {
    if (fd_ >= 0) {
        range_int<0, __int128_t{INT_MAX} + 1> close_fd{};
        if (close_fd.try_set(fd_)) {
            [[maybe_unused]] const int kClosed = ::close(close_fd.to<int>());
        }
        fd_ = -1;
    }
    if (path_len_ > 0) {
        if (has_bound_identity_) {
            struct stat cur_st{};
            if (::lstat(path_, &cur_st) == 0 && S_ISSOCK(cur_st.st_mode) &&
                stat_id_to_u64(cur_st.st_dev) == bound_dev_ &&
                stat_id_to_u64(cur_st.st_ino) == bound_ino_) {
                [[maybe_unused]] const int kUnlinked = ::unlink(path_);
            }
        }
        path_[0] = '\0';
        path_len_ = 0;
        bound_dev_ = 0u;
        bound_ino_ = 0u;
        has_bound_identity_ = false;
    }
    scratch_.reset();
}

i64 HotloadUdsServer::poll_and_serve(EndpointTableStore* endpoint_store, i64 timeout_ms) noexcept {
    if (fd_ < 0 || !scratch_) return -1;

    range_int<0, __int128_t{INT_MAX} + 1> listen_fd{};
    if (!listen_fd.try_set(fd_)) return -1;

    int poll_timeout = 0;
    if (timeout_ms < -1) return -1;
    if (timeout_ms == -1) {
        poll_timeout = -1;
    } else {
        range_int<0, __int128_t{INT_MAX} + 1> clamped{};
        poll_timeout = clamped.try_set(timeout_ms) ? clamped.to<int>() : INT_MAX;
    }

    pollfd pfd{};
    pfd.fd = listen_fd.to<int>();
    pfd.events = POLLIN;
    const int kReady = ::poll(&pfd, 1u, poll_timeout);
    if (kReady < 0) return errno == EINTR ? 0 : -1;
    if (kReady == 0) return 0;
    if (!has_poll_flag(pfd.revents, POLLIN)) {
        return (has_poll_flag(pfd.revents, POLLERR) || has_poll_flag(pfd.revents, POLLNVAL) ||
                has_poll_flag(pfd.revents, POLLHUP))
                   ? -1
                   : 0;
    }

    const int kClientFd = platform::accept_nonblocking(listen_fd.to<int>());
    if (kClientFd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNABORTED)
            return 0;
        return -1;
    }

    handle_client_connection(kClientFd, scratch_.get(), endpoint_store);
    [[maybe_unused]] const int kClosed = ::close(kClientFd);
    return 1;
}

core::Expected<HotloadControlHeader, Error> send_hotload_uds_frame(const char* socket_path,
                                                                   HotloadControlOp op,
                                                                   u64 generation,
                                                                   const u8* payload,
                                                                   i64 payload_len,
                                                                   i64 timeout_ms) noexcept {
    const UnixAddr kUnix = prepare_unix_addr(socket_path);
    if (!kUnix.ok) return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> checked_payload{};
    if (!checked_payload.try_set(payload_len) ||
        (checked_payload.value() > 0 && payload == nullptr))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    if (timeout_ms < 0) return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    auto scratch = make_mapped<HotloadUdsScratch>();
    if (!scratch) return core::make_unexpected(Error::make(ENOMEM, Error::Source::Mmap));

    HotloadControlHeader req{};
    req.op = op;
    req.status_code = 0u;
    req.generation = generation;
    req.payload_len = checked_payload.value();

    i64 frame_len = 0;
    if (encode_hotload_frame(
            req, payload, scratch->frame_buf, kHotloadUdsMaxFrameBytes, &frame_len) !=
        HotloadFrameError::Ok)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    const int kFd = platform::stream_socket(AF_UNIX);
    if (kFd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));

    range_int<1, __int128_t{sizeof(sockaddr_un)} + 1> connect_len{};
    if (!connect_len.try_set(kUnix.len)) {
        [[maybe_unused]] const int kClosed = ::close(kFd);
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }

    const i64 kDeadlineMs = compute_deadline_ms(timeout_ms);
    for (;;) {
        if (::connect(kFd,
                      reinterpret_cast<const sockaddr*>(&kUnix.addr),
                      connect_len.to<socklen_t>()) == 0) {
            break;
        }
        const int kErrNo = errno;
        if (kErrNo == EINTR) continue;
        if (kErrNo == EAGAIN) {
            // On Linux, non-blocking AF_UNIX connect() returns EAGAIN when the
            // listen backlog is full without starting a pending connection.
            // Retry with a short bounded backoff until connected or deadline expires.
            const int kRemaining = remaining_poll_timeout_ms(kDeadlineMs);
            if (kRemaining <= 0) {
                [[maybe_unused]] const int kClosed = ::close(kFd);
                return core::make_unexpected(Error::make(ETIMEDOUT, Error::Source::Socket));
            }
            const int kSleepMs = kRemaining > 1 ? 1 : kRemaining;
            [[maybe_unused]] const int kBackoff = ::poll(nullptr, 0u, kSleepMs);
            continue;
        }
        if (kErrNo == EINPROGRESS) {
            const int kWaited = wait_fd_event(kFd, POLLOUT, kDeadlineMs);
            if (kWaited <= 0) {
                [[maybe_unused]] const int kClosed = ::close(kFd);
                return core::make_unexpected(
                    Error::make(kWaited == 0 ? ETIMEDOUT : EIO, Error::Source::Socket));
            }
            int so_error = 0;
            socklen_t so_len = sizeof(so_error);
            if (::getsockopt(kFd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) != 0 || so_error != 0) {
                const Error kErr = so_error != 0 ? Error::make(so_error, Error::Source::Socket)
                                                 : Error::from_errno(Error::Source::Socket);
                [[maybe_unused]] const int kClosed = ::close(kFd);
                return core::make_unexpected(kErr);
            }
            break;
        }
        const Error kErr = Error::make(kErrNo, Error::Source::Socket);
        [[maybe_unused]] const int kClosed = ::close(kFd);
        return core::make_unexpected(kErr);
    }

    if (!write_all_timed(kFd, scratch->frame_buf, frame_len, kDeadlineMs)) {
        [[maybe_unused]] const int kClosed = ::close(kFd);
        return core::make_unexpected(Error::make(ETIMEDOUT, Error::Source::Socket));
    }

    u8 resp_buf[HotloadControlHeader::kHeaderSize]{};
    if (!read_exact_timed(kFd, resp_buf, HotloadControlHeader::kHeaderSize, kDeadlineMs)) {
        [[maybe_unused]] const int kClosed = ::close(kFd);
        return core::make_unexpected(Error::make(ETIMEDOUT, Error::Source::Socket));
    }

    [[maybe_unused]] const int kClosed = ::close(kFd);

    HotloadControlHeader resp{};
    if (decode_hotload_frame(resp_buf, HotloadControlHeader::kHeaderSize, &resp, nullptr) !=
        HotloadFrameError::Ok)
        return core::make_unexpected(Error::make(EPROTO, Error::Source::Socket));

    return resp;
}

}  // namespace rut
