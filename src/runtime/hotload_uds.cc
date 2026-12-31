#include "rut/runtime/hotload_uds.h"

#include "rut/common/checked_index_range.h"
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
constexpr i64 kSniDecodePoolBytes = kHotloadUdsMaxPayloadBytes + 1 + 2 * kSniManifestMaxEntries;

struct SniManifestDecodeScratch {
    char string_pool[kSniDecodePoolBytes]{};
};

void write_le16(u8* dst, u16 value) noexcept {
    const u64 kWide = value;
    dst[0] = bounded_remainder<256>(kWide).to<u8>();
    dst[1] = bounded_remainder<256>(shift_right_bits<8u>(kWide)).to<u8>();
}

void write_le32(u8* dst, u64 value) noexcept {
    dst[0] = bounded_remainder<256>(value).to<u8>();
    dst[1] = bounded_remainder<256>(shift_right_bits<8u>(value)).to<u8>();
    dst[2] = bounded_remainder<256>(shift_right_bits<16u>(value)).to<u8>();
    dst[3] = bounded_remainder<256>(shift_right_bits<24u>(value)).to<u8>();
}

[[nodiscard]] u16 read_le16(const u8* src) noexcept {
    return (range_int{src[1]}.scaled_by<256>() + range_int{src[0]}).to<u16>();
}

[[nodiscard]] u64 read_le32(const u8* src) noexcept {
    const ModularBits<u64> b0{src[0]};
    const ModularBits<u64> b1{src[1]};
    const ModularBits<u64> b2{src[2]};
    const ModularBits<u64> b3{src[3]};
    return (b3.shift_left<24u>() | b2.shift_left<16u>() | b1.shift_left<8u>() | b0).bits();
}

[[nodiscard]] bool copy_manifest_string(const u8* src,
                                        i64 len,
                                        char* pool,
                                        i64 pool_cap,
                                        i64* pool_pos,
                                        const char** out_str) noexcept {
    if (src == nullptr || pool == nullptr || pool_pos == nullptr || out_str == nullptr)
        return false;
    range_int<1, kSniManifestPathBufCap> checked_len{};
    if (!checked_len.try_set(len)) return false;
    if (::memchr(src, 0, checked_len.to_u64()) != nullptr) return false;

    range_int<0, kSniDecodePoolBytes + 1> pos{};
    range_int<0, kSniDecodePoolBytes + 1> cap{};
    if (!pos.try_set(*pool_pos) || !cap.try_set(pool_cap)) return false;
    const auto kNextPos = pos + checked_len + range_constant<1>();
    if (kNextPos.value() > cap.value()) return false;

    char* dst = pool + pos.index();
    __builtin_memcpy(dst, src, checked_len.to_u64());
    dst[checked_len.index()] = '\0';
    *pool_pos = kNextPos.value();
    *out_str = dst;
    return true;
}

[[nodiscard]] bool decode_sni_snapshot_payload(const u8* payload,
                                               i64 payload_len,
                                               SniManifestDecodeScratch* scratch,
                                               const char** out_default_path,
                                               SniCertEntrySpec* out_entries,
                                               i64* out_entry_count) noexcept {
    if (payload == nullptr || scratch == nullptr || out_default_path == nullptr ||
        out_entries == nullptr || out_entry_count == nullptr)
        return false;

    range_int<kSniManifestHeaderSize, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> total_len{};
    if (!total_len.try_set(payload_len)) return false;

    if (read_le32(payload) != kSniManifestMagic) return false;
    if (read_le16(payload + 4) != kSniManifestVersion) return false;

    range_int<0, kSniManifestMaxEntries + 1> entry_count{};
    if (!entry_count.try_set(read_le16(payload + 6))) return false;

    range_int<1, kSniManifestPathBufCap> default_len{};
    if (!default_len.try_set(read_le16(payload + 8))) return false;

    const auto kAfterDefault = range_constant<kSniManifestHeaderSize>() + default_len;
    if (kAfterDefault.value() > total_len.value()) return false;

    i64 pool_pos = 0;
    if (!copy_manifest_string(payload + kSniManifestHeaderSize,
                              default_len.value(),
                              scratch->string_pool,
                              kSniDecodePoolBytes,
                              &pool_pos,
                              out_default_path))
        return false;

    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> cursor{};
    if (!cursor.try_set(kAfterDefault.value())) return false;

    checked_index_range<kSniManifestMaxEntries> entry_indices{};
    if (!decltype(entry_indices)::try_make(entry_count.value(), &entry_indices)) return false;
    for (const auto idx : entry_indices) {
        const auto kHdrEnd = cursor + range_constant<4>();
        if (kHdrEnd.value() > total_len.value()) return false;

        range_int<1, kSniMaxHostnameLen + 1> host_len{};
        range_int<1, kSniManifestPathBufCap> path_len{};
        if (!host_len.try_set(read_le16(payload + cursor.index())) ||
            !path_len.try_set(read_le16(payload + (cursor + range_constant<2>()).index())))
            return false;

        const auto kHostEnd = kHdrEnd + host_len;
        const auto kRecEnd = kHostEnd + path_len;
        if (kRecEnd.value() > total_len.value()) return false;

        SniCertEntrySpec spec{};
        if (!copy_manifest_string(payload + kHdrEnd.index(),
                                  host_len.value(),
                                  scratch->string_pool,
                                  kSniDecodePoolBytes,
                                  &pool_pos,
                                  &spec.hostname) ||
            !copy_manifest_string(payload + kHostEnd.index(),
                                  path_len.value(),
                                  scratch->string_pool,
                                  kSniDecodePoolBytes,
                                  &pool_pos,
                                  &spec.identity_path))
            return false;

        out_entries[idx.index()] = spec;
        if (!cursor.try_set(kRecEnd.value())) return false;
    }

    if (cursor.value() != total_len.value()) return false;
    *out_entry_count = entry_count.value();
    return true;
}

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

void handle_sni_snapshot_request(int client_fd,
                                 const HotloadControlHeader& req,
                                 const u8* payload_ptr,
                                 i64 payload_len,
                                 TlsServerContext* tls_ctx,
                                 i64 deadline_ms) noexcept {
    if (tls_ctx == nullptr || tls_ctx->identity_file_mode) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::StoreUnavailable,
                              deadline_ms);
        return;
    }
    if (req.generation == 0u) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::NonMonotonicGeneration,
                              deadline_ms);
        return;
    }

    auto decode_scratch = make_mapped<SniManifestDecodeScratch>();
    if (!decode_scratch) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::StoreUnavailable,
                              deadline_ms);
        return;
    }

    const char* default_path = nullptr;
    SniCertEntrySpec entries[kSniManifestMaxEntries]{};
    i64 entry_count = 0;
    if (!decode_sni_snapshot_payload(
            payload_ptr, payload_len, decode_scratch.get(), &default_path, entries, &entry_count)) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::InvalidSnapshot,
                              deadline_ms);
        return;
    }

    auto prepared =
        prepare_sni_cert_table(*tls_ctx, req.generation, default_path, entries, entry_count);
    if (!prepared.has_value()) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::InvalidSnapshot,
                              deadline_ms);
        return;
    }

    if (!publish_sni_cert_table(*tls_ctx, prepared.value().take())) {
        HotloadUdsStatus reason = HotloadUdsStatus::PublishRejected;
        if (tls_ctx->retired_sni_table) {
            reason = HotloadUdsStatus::BusyRetiredFull;
        } else if (tls_ctx->sni_table && req.generation <= tls_ctx->sni_table->generation) {
            reason = HotloadUdsStatus::NonMonotonicGeneration;
        }
        send_control_response(
            client_fd, HotloadControlOp::Nack, req.generation, reason, deadline_ms);
        return;
    }

    send_control_response(
        client_fd, HotloadControlOp::Ack, req.generation, HotloadUdsStatus::Ok, deadline_ms);
}

void handle_program_request(int client_fd,
                            const HotloadControlHeader& req,
                            const u8* payload_ptr,
                            i64 payload_len,
                            const HotloadProgramHandler* program_handler,
                            i64 deadline_ms) noexcept {
    if (program_handler == nullptr) {
        send_control_response(client_fd,
                              HotloadControlOp::Nack,
                              req.generation,
                              HotloadUdsStatus::UnsupportedOp,
                              deadline_ms);
        return;
    }

    HotloadUdsStatus status = HotloadUdsStatus::UnsupportedOp;
    if (req.op == HotloadControlOp::PrepareProgram) {
        if (program_handler->prepare_fn == nullptr) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::UnsupportedOp,
                                  deadline_ms);
            return;
        }
        if (req.generation == 0u) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::NonMonotonicGeneration,
                                  deadline_ms);
            return;
        }
        if (payload_ptr == nullptr || payload_len <= 0) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::InvalidSnapshot,
                                  deadline_ms);
            return;
        }
        status = program_handler->prepare_fn(
            program_handler->ctx, req.generation, payload_ptr, payload_len);
    } else if (req.op == HotloadControlOp::Commit) {
        if (program_handler->commit_fn == nullptr) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::UnsupportedOp,
                                  deadline_ms);
            return;
        }
        if (payload_len != 0) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::InvalidSnapshot,
                                  deadline_ms);
            return;
        }
        status = program_handler->commit_fn(program_handler->ctx, req.generation);
    } else if (req.op == HotloadControlOp::Rollback) {
        if (program_handler->rollback_fn == nullptr) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::UnsupportedOp,
                                  deadline_ms);
            return;
        }
        if (payload_len != 0) {
            send_control_response(client_fd,
                                  HotloadControlOp::Nack,
                                  req.generation,
                                  HotloadUdsStatus::InvalidSnapshot,
                                  deadline_ms);
            return;
        }
        status = program_handler->rollback_fn(program_handler->ctx, req.generation);
    }

    if (status == HotloadUdsStatus::Ok) {
        send_control_response(
            client_fd, HotloadControlOp::Ack, req.generation, HotloadUdsStatus::Ok, deadline_ms);
        return;
    }
    send_control_response(client_fd, HotloadControlOp::Nack, req.generation, status, deadline_ms);
}

void handle_client_connection(int client_fd,
                              HotloadUdsScratch* scratch,
                              EndpointTableStore* endpoint_store,
                              TlsServerContext* tls_ctx,
                              const HotloadProgramHandler* program_handler) noexcept {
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

    if (req.op == HotloadControlOp::ApplySniSnapshot) {
        handle_sni_snapshot_request(
            client_fd, req, payload_ptr, payload_len.value(), tls_ctx, kDeadlineMs);
        return;
    }

    if (req.op == HotloadControlOp::PrepareProgram || req.op == HotloadControlOp::Commit ||
        req.op == HotloadControlOp::Rollback) {
        handle_program_request(
            client_fd, req, payload_ptr, payload_len.value(), program_handler, kDeadlineMs);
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

HotloadUdsStatus hotload_status_to_uds_status(HotloadStatus status) noexcept {
    switch (status) {
        case HotloadStatus::Ok:
            return HotloadUdsStatus::Ok;
        case HotloadStatus::InvalidArgument:
        case HotloadStatus::BatchInvalid:
            return HotloadUdsStatus::InvalidSnapshot;
        case HotloadStatus::NonMonotonicGeneration:
            return HotloadUdsStatus::NonMonotonicGeneration;
        case HotloadStatus::TransactionInFlight:
            return HotloadUdsStatus::TransactionInFlight;
        case HotloadStatus::BusyRetiredFull:
            return HotloadUdsStatus::BusyRetiredFull;
        case HotloadStatus::NoPreparedCandidate:
            return HotloadUdsStatus::NoPreparedCandidate;
        case HotloadStatus::BatchBusy:
        case HotloadStatus::BatchUnavailable:
        case HotloadStatus::TicketExhausted:
            return HotloadUdsStatus::PublishRejected;
    }
    return HotloadUdsStatus::PublishRejected;
}

i64 HotloadUdsServer::poll_and_serve(EndpointTableStore* endpoint_store, i64 timeout_ms) noexcept {
    return poll_and_serve(endpoint_store, nullptr, nullptr, timeout_ms);
}

i64 HotloadUdsServer::poll_and_serve(EndpointTableStore* endpoint_store,
                                     TlsServerContext* tls_ctx,
                                     i64 timeout_ms) noexcept {
    return poll_and_serve(endpoint_store, tls_ctx, nullptr, timeout_ms);
}

i64 HotloadUdsServer::poll_and_serve(EndpointTableStore* endpoint_store,
                                     TlsServerContext* tls_ctx,
                                     const HotloadProgramHandler* program_handler,
                                     i64 timeout_ms) noexcept {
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

    handle_client_connection(kClientFd, scratch_.get(), endpoint_store, tls_ctx, program_handler);
    [[maybe_unused]] const int kClosed = ::close(kClientFd);
    return 1;
}

i64 encode_sni_snapshot_payload(const char* default_identity_path,
                                const SniCertEntrySpec* entries,
                                i64 entry_count,
                                u8* out,
                                i64 out_cap) noexcept {
    if (default_identity_path == nullptr || out == nullptr) return -1;

    range_int<0, kSniManifestMaxEntries + 1> checked_entries{};
    if (!checked_entries.try_set(entry_count)) return -1;
    if (checked_entries.value() > 0 && entries == nullptr) return -1;

    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> cap{};
    if (!cap.try_set(out_cap)) {
        if (out_cap < 0) return -1;
        cap = range_constant<kHotloadUdsMaxPayloadBytes>();
    }

    size_t raw_default_len = 0;
    if (!::safecpp::bounded_strlen(default_identity_path, kSniManifestPathBufCap, &raw_default_len))
        return -1;
    range_int<1, kSniManifestPathBufCap> default_len{};
    if (!default_len.try_set(raw_default_len)) return -1;

    const auto kHeaderPlusDefault = range_constant<kSniManifestHeaderSize>() + default_len;
    if (kHeaderPlusDefault.value() > cap.value()) return -1;

    write_le32(out, kSniManifestMagic);
    write_le16(out + 4, kSniManifestVersion);
    write_le16(out + 6, checked_entries.to<u16>());
    write_le16(out + 8, default_len.to<u16>());
    __builtin_memcpy(out + kSniManifestHeaderSize, default_identity_path, default_len.to_u64());

    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> cursor{};
    if (!cursor.try_set(kHeaderPlusDefault.value())) return -1;

    checked_index_range<kSniManifestMaxEntries> entry_indices{};
    if (!decltype(entry_indices)::try_make(checked_entries.value(), &entry_indices)) return -1;
    for (const auto idx : entry_indices) {
        const SniCertEntrySpec& spec = entries[idx.index()];
        if (spec.hostname == nullptr || spec.identity_path == nullptr ||
            spec.cert_path != nullptr || spec.key_path != nullptr)
            return -1;

        size_t raw_host_len = 0;
        if (!::safecpp::bounded_strlen(spec.hostname, kSniMaxHostnameLen + 1, &raw_host_len))
            return -1;
        range_int<1, kSniMaxHostnameLen + 1> host_len{};
        if (!host_len.try_set(raw_host_len)) return -1;

        size_t raw_path_len = 0;
        if (!::safecpp::bounded_strlen(spec.identity_path, kSniManifestPathBufCap, &raw_path_len))
            return -1;
        range_int<1, kSniManifestPathBufCap> path_len{};
        if (!path_len.try_set(raw_path_len)) return -1;

        const auto kRecordSize = range_constant<4>() + host_len + path_len;
        const auto kNextCursor = cursor + kRecordSize;
        if (kNextCursor.value() > cap.value()) return -1;

        write_le16(out + cursor.index(), host_len.to<u16>());
        write_le16(out + (cursor + range_constant<2>()).index(), path_len.to<u16>());
        const auto kHostOff = cursor + range_constant<4>();
        __builtin_memcpy(out + kHostOff.index(), spec.hostname, host_len.to_u64());
        const auto kPathOff = kHostOff + host_len;
        __builtin_memcpy(out + kPathOff.index(), spec.identity_path, path_len.to_u64());

        if (!cursor.try_set(kNextCursor.value())) return -1;
    }

    return cursor.value();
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
