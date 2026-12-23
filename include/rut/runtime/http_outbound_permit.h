#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/route_host.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_frame.h"
#include "rut/runtime/http_parser.h"

namespace rut {

struct OutboundH1HeaderLedger;
struct OutboundH2HeaderLedger;

// ---------------------------------------------------------------------------
// Shared RFC 9110 / 9112 / 9113 outbound header validation & hop-by-hop helpers
// ---------------------------------------------------------------------------

// Valid HTTP field-name: non-empty tchar+ (RFC 9110 §5.6.2).
[[nodiscard]] inline bool http_outbound_header_name_ok(const char* name, i64 len) {
    if (len <= 0 || !name) return false;
    range_int<0, INT64_MAX> idx;
    while (idx < len) {
        if (!is_http_tchar(byte_value(name[idx.index()]))) return false;
        const auto next = idx + range_constant<1>();
        if (next.value() == len) break;
        if (!idx.try_set(next.value())) return false;
    }
    return true;
}

// Valid HTTP/2 regular field-name: non-empty lowercase tchar+ (RFC 9113 §8.2.1).
// Rejects uppercase ASCII ('A'-'Z') and pseudo-header prefix (':').
[[nodiscard]] inline bool http_outbound_h2_name_ok(const char* name, i64 len) {
    if (len <= 0 || !name) return false;
    range_int<0, INT64_MAX> idx;
    while (idx < len) {
        const u8 c = byte_value(name[idx.index()]);
        if ((c >= 'A' && c <= 'Z') || !is_http_tchar(c)) return false;
        const auto next = idx + range_constant<1>();
        if (next.value() == len) break;
        if (!idx.try_set(next.value())) return false;
    }
    return true;
}

// Valid HTTP/1.x outbound field-value: rejects CR, LF, NUL, C0 CTL (except HTAB), and DEL (0x7f).
[[nodiscard]] inline bool http_outbound_h1_value_ok(const char* val, i64 len) {
    if (len < 0) return false;
    if (len == 0) return true;
    if (!val) return false;
    range_int<0, INT64_MAX> idx;
    while (idx < len) {
        const u8 c = byte_value(val[idx.index()]);
        if (c != '\t' && (c < 0x20 || c == 0x7f)) return false;
        const auto next = idx + range_constant<1>();
        if (next.value() == len) break;
        if (!idx.try_set(next.value())) return false;
    }
    return true;
}

// Strict HTTP/2 outbound field-value (RFC 9113 §8.2.1):
// Rejects CR, LF, NUL, C0 CTL (except HTAB), DEL, AND leading/trailing SP or HTAB.
[[nodiscard]] inline bool http_outbound_h2_value_ok(const char* val, i64 len) {
    if (!http_outbound_h1_value_ok(val, len)) return false;
    if (len == 0) return true;
    const u8 first = byte_value(val[0]);
    if (first == ' ' || first == '\t') return false;
    range_int<1, INT64_MAX> vlen;
    if (!vlen.try_set(len)) return false;
    const auto last = vlen - range_constant<1>();
    const u8 tail = byte_value(val[last.index()]);
    if (tail == ' ' || tail == '\t') return false;
    return true;
}

[[nodiscard]] inline bool http_outbound_authority_valid(const char* ptr, i64 len) {
    StrLength slen;
    if (!ptr || !slen.try_set(len)) return false;
    char normalized[254];
    u16 normalized_len = 0;
    return route_host_from_authority(Str{ptr, slen}, normalized, &normalized_len);
}

// RFC 9110 §7.6.1 fixed hop-by-hop field names (case-insensitive).
[[nodiscard]] inline bool http_outbound_is_hop_by_hop_name(const char* name, i64 len) {
    return http_header_name_eq_ci(name, len, "connection", 10) ||
           http_header_name_eq_ci(name, len, "keep-alive", 10) ||
           http_header_name_eq_ci(name, len, "proxy-connection", 16) ||
           http_header_name_eq_ci(name, len, "proxy-authenticate", 18) ||
           http_header_name_eq_ci(name, len, "proxy-authorization", 19) ||
           http_header_name_eq_ci(name, len, "te", 2) ||
           http_header_name_eq_ci(name, len, "trailer", 7) ||
           http_header_name_eq_ci(name, len, "transfer-encoding", 17) ||
           http_header_name_eq_ci(name, len, "upgrade", 7);
}

// Hop-by-hop names stripped when downgrading HTTP/2 requests to HTTP/1.1.
// `te: trailers` is stripped too because H2->H1 synthesis does not emit `Connection: TE`.
[[nodiscard]] inline bool http_outbound_is_h1_downgrade_strip_name(const char* name, i64 len) {
    return http_outbound_is_hop_by_hop_name(name, len);
}

// Connection-specific / forbidden HTTP/2 field names (RFC 9113 §8.2.2 + RFC 9110 §7.6.1).
// `te: trailers` is permitted ONLY on outbound HTTP/2 requests (`allow_request_te_trailers`).
[[nodiscard]] inline bool http_outbound_is_h2_forbidden_field(
    const char* name, i64 name_len, const char* val, i64 val_len, bool allow_request_te_trailers) {
    if (http_header_name_eq_ci(name, name_len, "te", 2)) {
        if (allow_request_te_trailers && val && val_len == 8 &&
            __builtin_memcmp(val, "trailers", 8) == 0) {
            return false;
        }
        return true;
    }
    return http_outbound_is_hop_by_hop_name(name, name_len);
}

// Returns true iff a comma-separated RFC 9110 §7.6.1 `Connection:` value lists `target`.
[[nodiscard]] inline bool http_outbound_connection_value_nominates(const char* conn_val,
                                                                   i64 conn_len,
                                                                   const char* target,
                                                                   i64 target_len) {
    if (!conn_val || conn_len <= 0 || !target || target_len <= 0) return false;
    range_int<0, INT64_MAX> pos;
    while (pos < conn_len) {
        while (pos < conn_len) {
            const u8 c = byte_value(conn_val[pos.index()]);
            if (c != ' ' && c != '\t' && c != ',') break;
            const auto next = pos + range_constant<1>();
            if (next.value() == conn_len) return false;
            if (!pos.try_set(next.value())) return false;
        }
        const auto tok_start = pos;
        while (pos < conn_len && conn_val[pos.index()] != ',') {
            const auto next = pos + range_constant<1>();
            if (next.value() == conn_len) {
                if (!pos.try_set(next.value())) return false;
                break;
            }
            if (!pos.try_set(next.value())) return false;
        }
        auto tok_end = pos;
        while (tok_end > tok_start.value()) {
            const auto prev = (tok_end - range_constant<1>()).max(range_constant<0>());
            const u8 c = byte_value(conn_val[prev.index()]);
            if (c != ' ' && c != '\t') break;
            if (!tok_end.try_set(prev.value())) return false;
        }
        const auto tok_len = (tok_end - tok_start).max(range_constant<0>());
        if (tok_len.value() == target_len &&
            http_header_name_eq_ci(
                conn_val + tok_start.index(), tok_len.value(), target, target_len)) {
            return true;
        }
        if (pos.value() >= conn_len) break;
        const auto next = pos + range_constant<1>();
        if (next.value() >= conn_len) break;
        if (!pos.try_set(next.value())) break;
    }
    return false;
}

// Returns true iff a Connection-nominated token is allowed to be stripped
// (never allow a peer's `Connection:` header to strip framing, Host, or an
// allowed Upgrade header).
[[nodiscard]] inline bool http_outbound_may_strip_nominated_name(const char* name,
                                                                 i64 len,
                                                                 bool allow_upgrade = false) {
    if (http_header_name_eq_ci(name, len, "content-length", 14) ||
        http_header_name_eq_ci(name, len, "transfer-encoding", 17) ||
        http_header_name_eq_ci(name, len, "host", 4) ||
        (allow_upgrade && http_header_name_eq_ci(name, len, "upgrade", 7))) {
        return false;
    }
    return true;
}

// Parse an exact 3-digit HTTP status code (100..599) from a Str without early unwrapping.
[[nodiscard]] inline bool http_outbound_parse_status_3digits(const char* ptr,
                                                             i64 len,
                                                             u16* out_status) {
    if (!ptr || len != 3 || !out_status) return false;
    range_int<'0', '9' + 1> d0;
    range_int<'0', '9' + 1> d1;
    range_int<'0', '9' + 1> d2;
    if (!d0.try_set(byte_value(ptr[0])) || !d1.try_set(byte_value(ptr[1])) ||
        !d2.try_set(byte_value(ptr[2]))) {
        return false;
    }
    const auto code = (d0 - range_constant<'0'>()).scaled_by<100>() +
                      (d1 - range_constant<'0'>()).scaled_by<10>() + (d2 - range_constant<'0'>());
    if (code < 100 || code > 599) return false;
    return code.to(out_status);
}

// Scan a raw HTTP/1.x header block `[buf, buf + header_end)` (ending with `\r\n\r\n`)
// and return true iff any header in it must be stripped on default non-upgrade H1->H1 forwarding:
//   - any fixed hop-by-hop header EXCEPT `Connection: keep-alive` / `Connection: close` (handled by
//     connection framing), i.e., `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
//     `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`, OR
//   - any `Connection:` header carrying a token other than `keep-alive` / `close` (dynamic
//     RFC 9110 §7.6.1 nomination).
[[nodiscard]] inline bool http_outbound_h1_block_needs_hop_by_hop_strip(const u8* buf,
                                                                        i64 header_end,
                                                                        bool allow_upgrade) {
    if (!buf || header_end < 4) return false;
    using HeaderPos = range_int<0, __int128_t{UINT32_MAX} + 1>;
    HeaderPos limit;
    if (!limit.try_set(header_end)) return false;
    HeaderPos pos;
    // Skip start-line (request-line or status-line) to the first '\n'.
    while (pos < limit.value() && buf[pos.index()] != '\n') {
        const auto next = pos + range_constant<1>();
        if (next.value() == limit.value()) return false;
        if (!pos.try_set(next.value())) return false;
    }
    if (!pos.try_set((pos + range_constant<1>()).value())) return false;

    while (pos < limit.value()) {
        if (buf[pos.index()] == '\r' || buf[pos.index()] == '\n') break;
        const auto line_start = pos;
        auto colon = limit;
        while (pos < limit.value() && buf[pos.index()] != '\n') {
            if (colon.value() == limit.value() && buf[pos.index()] == ':') colon = pos;
            const auto next = pos + range_constant<1>();
            if (next.value() == limit.value()) {
                if (!pos.try_set(next.value())) return false;
                break;
            }
            if (!pos.try_set(next.value())) return false;
        }
        auto line_end = pos;
        if (line_end > line_start.value() &&
            buf[(line_end - range_constant<1>()).max(range_constant<0>()).index()] == '\r') {
            if (!line_end.try_set((line_end - range_constant<1>()).value())) return false;
        }
        if (colon.value() < line_end.value()) {
            const char* name_ptr = reinterpret_cast<const char*>(buf + line_start.index());
            const auto name_len = (colon - line_start).max(range_constant<0>());
            if (http_header_name_eq_ci(name_ptr, name_len.value(), "keep-alive", 10) ||
                http_header_name_eq_ci(name_ptr, name_len.value(), "proxy-connection", 16) ||
                http_header_name_eq_ci(name_ptr, name_len.value(), "proxy-authenticate", 18) ||
                http_header_name_eq_ci(name_ptr, name_len.value(), "proxy-authorization", 19) ||
                http_header_name_eq_ci(name_ptr, name_len.value(), "te", 2) ||
                http_header_name_eq_ci(name_ptr, name_len.value(), "trailer", 7) ||
                (!allow_upgrade &&
                 http_header_name_eq_ci(name_ptr, name_len.value(), "upgrade", 7))) {
                return true;
            }
            if (http_header_name_eq_ci(name_ptr, name_len.value(), "connection", 10)) {
                HeaderPos val_start;
                if (!val_start.try_set((colon + range_constant<1>()).value())) return false;
                while (val_start.value() < line_end.value()) {
                    const u8 c = buf[val_start.index()];
                    if (c != ' ' && c != '\t') break;
                    if (!val_start.try_set((val_start + range_constant<1>()).value())) return false;
                }
                auto val_end = line_end;
                while (val_end.value() > val_start.value()) {
                    const auto prev = (val_end - range_constant<1>()).max(range_constant<0>());
                    const u8 c = buf[prev.index()];
                    if (c != ' ' && c != '\t') break;
                    if (!val_end.try_set(prev.value())) return false;
                }
                const char* vptr = reinterpret_cast<const char*>(buf + val_start.index());
                const auto vlen = (val_end - val_start).max(range_constant<0>());
                const bool plain_ka = http_header_name_eq_ci(vptr, vlen.value(), "keep-alive", 10);
                const bool plain_close = http_header_name_eq_ci(vptr, vlen.value(), "close", 5);
                const bool plain_upgrade =
                    allow_upgrade && http_header_name_eq_ci(vptr, vlen.value(), "upgrade", 7);
                if (!plain_ka && !plain_close && !plain_upgrade) return true;
            }
        }
        if (pos.value() >= limit.value()) break;
        const auto next_line = pos + range_constant<1>();
        if (next_line.value() >= limit.value()) break;
        if (!pos.try_set(next_line.value())) break;
    }
    return false;
}

// Strip hop-by-hop headers AND dynamic `Connection:`-nominated headers from an
// HTTP/1.x header block `[buf, buf + header_end)` into `[out, out + out_cap)`.
// Preserves the start-line verbatim and preserves `Connection: keep-alive` / `Connection: close`
// (or omits `Connection` if it only nominated custom hop-by-hop headers).
// Never strips `Content-Length`, `Transfer-Encoding`, or `Host` even if nominated by `Connection:`.
// Returns new header block length (ending in `\r\n\r\n`), or 0 on malformed/overflow input.
[[nodiscard]] inline i64 http_outbound_strip_h1_hop_by_hop(
    const u8* buf, i64 header_end, u8* out, i64 out_cap, bool allow_upgrade) {
    if (!buf || !out || header_end < 4 || out_cap < 4) return 0;
    using HeaderPos = range_int<0, __int128_t{UINT32_MAX} + 1>;
    HeaderPos limit;
    HeaderPos cap;
    if (!limit.try_set(header_end) || !cap.try_set(out_cap)) return 0;

    // Pass 1: find start-line end and record up to 16 Connection header value spans.
    HeaderPos first_hdr;
    while (first_hdr < limit.value() && buf[first_hdr.index()] != '\n') {
        const auto next = first_hdr + range_constant<1>();
        if (next.value() == limit.value()) return 0;
        if (!first_hdr.try_set(next.value())) return 0;
    }
    if (!first_hdr.try_set((first_hdr + range_constant<1>()).value())) return 0;
    if (first_hdr.value() > cap.value()) return 0;

    static constexpr i64 kMaxConnHdrs = 16;
    Str conn_vals[kMaxConnHdrs]{};
    range_int<0, kMaxConnHdrs + 1> conn_count;
    bool conn_has_close = false;
    bool conn_has_keep_alive = false;
    bool conn_has_upgrade = false;

    auto scan_header_lines = [&](auto&& on_line) -> bool {
        HeaderPos pos = first_hdr;
        while (pos < limit.value()) {
            if (buf[pos.index()] == '\r') {
                const auto lf = pos + range_constant<1>();
                if (lf.value() >= limit.value() || buf[lf.index()] != '\n') return false;
                return true;
            }
            const auto line_start = pos;
            auto colon = limit;
            while (pos < limit.value() && buf[pos.index()] != '\n') {
                if (colon.value() == limit.value() && buf[pos.index()] == ':') colon = pos;
                const auto next = pos + range_constant<1>();
                if (next.value() == limit.value()) return false;
                if (!pos.try_set(next.value())) return false;
            }
            if (pos.value() <= line_start.value() ||
                buf[(pos - range_constant<1>()).max(range_constant<0>()).index()] != '\r') {
                return false;
            }
            HeaderPos line_end_cr;
            HeaderPos line_end_lf;
            if (!line_end_cr.try_set((pos - range_constant<1>()).value()) ||
                !line_end_lf.try_set((pos + range_constant<1>()).value())) {
                return false;
            }
            if (colon.value() >= line_end_cr.value()) return false;
            const char* name_ptr = reinterpret_cast<const char*>(buf + line_start.index());
            const auto name_len = (colon - line_start).max(range_constant<0>());
            HeaderPos val_start;
            if (!val_start.try_set((colon + range_constant<1>()).value())) return false;
            while (val_start.value() < line_end_cr.value()) {
                const u8 c = buf[val_start.index()];
                if (c != ' ' && c != '\t') break;
                if (!val_start.try_set((val_start + range_constant<1>()).value())) return false;
            }
            auto val_end = line_end_cr;
            while (val_end.value() > val_start.value()) {
                const auto prev = (val_end - range_constant<1>()).max(range_constant<0>());
                const u8 c = buf[prev.index()];
                if (c != ' ' && c != '\t') break;
                if (!val_end.try_set(prev.value())) return false;
            }
            const char* val_ptr = reinterpret_cast<const char*>(buf + val_start.index());
            const auto val_len = (val_end - val_start).max(range_constant<0>());
            HeaderPos raw_len;
            if (!raw_len.try_set((line_end_lf - line_start).max(range_constant<0>()).value()))
                return false;
            if (!on_line(name_ptr, name_len.value(), val_ptr, val_len.value(), line_start, raw_len))
                return false;
            if (!pos.try_set(line_end_lf.value())) return false;
        }
        return false;
    };

    const bool pass1_ok = scan_header_lines([&](const char* name_ptr,
                                                i64 name_len,
                                                const char* val_ptr,
                                                i64 val_len,
                                                HeaderPos,
                                                HeaderPos) -> bool {
        if (!http_header_name_eq_ci(name_ptr, name_len, "connection", 10)) return true;
        if (http_outbound_connection_value_nominates(val_ptr, val_len, "close", 5))
            conn_has_close = true;
        if (http_outbound_connection_value_nominates(val_ptr, val_len, "keep-alive", 10))
            conn_has_keep_alive = true;
        if (allow_upgrade &&
            http_outbound_connection_value_nominates(val_ptr, val_len, "upgrade", 7)) {
            conn_has_upgrade = true;
        }
        range_int<0, kMaxConnHdrs> slot;
        if (!slot.try_set(conn_count.value())) return false;
        StrLength slen;
        if (!slen.try_set(val_len)) return false;
        slot.at(conn_vals) = Str{val_ptr, slen};
        if (!conn_count.try_set((conn_count + range_constant<1>()).value())) return false;
        return true;
    });
    if (!pass1_ok) return 0;

    // Copy start-line verbatim.
    __builtin_memcpy(out, buf, first_hdr.to_u64());
    HeaderPos out_len = first_hdr;

    auto append_raw = [&](const u8* src, i64 n) -> bool {
        if (n < 0) return false;
        HeaderPos sz;
        if (!sz.try_set(n)) return false;
        const auto start = out_len;
        if (!out_len.try_set_at_most(out_len + sz, cap)) return false;
        if (sz.value() > 0) __builtin_memcpy(out + start.index(), src, sz.to_u64());
        return true;
    };

    const bool pass2_ok = scan_header_lines([&](const char* name_ptr,
                                                i64 name_len,
                                                const char*,
                                                i64,
                                                HeaderPos line_start,
                                                HeaderPos raw_len) -> bool {
        if (http_header_name_eq_ci(name_ptr, name_len, "connection", 10) ||
            http_header_name_eq_ci(name_ptr, name_len, "keep-alive", 10) ||
            http_header_name_eq_ci(name_ptr, name_len, "proxy-connection", 16) ||
            http_header_name_eq_ci(name_ptr, name_len, "proxy-authenticate", 18) ||
            http_header_name_eq_ci(name_ptr, name_len, "proxy-authorization", 19) ||
            http_header_name_eq_ci(name_ptr, name_len, "te", 2) ||
            http_header_name_eq_ci(name_ptr, name_len, "trailer", 7) ||
            (!allow_upgrade && http_header_name_eq_ci(name_ptr, name_len, "upgrade", 7))) {
            return true;
        }
        if (http_outbound_may_strip_nominated_name(name_ptr, name_len, allow_upgrade)) {
            range_int<0, kMaxConnHdrs> ci;
            while (ci < conn_count.value()) {
                const Str cv = ci.at(conn_vals);
                if (http_outbound_connection_value_nominates(
                        cv.ptr, cv.len.value(), name_ptr, name_len)) {
                    return true;
                }
                const auto next_ci = ci + range_constant<1>();
                if (next_ci.value() == conn_count.value()) break;
                if (!ci.try_set(next_ci.value())) break;
            }
        }
        return append_raw(buf + line_start.index(), raw_len.value());
    });
    if (!pass2_ok) return 0;

    // Emit normalized Connection header preserving close / keep-alive / upgrade semantics only.
    if (conn_has_upgrade) {
        static constexpr u8 kUpgradeConn[] = "Connection: Upgrade\r\n";
        if (!append_raw(kUpgradeConn, sizeof(kUpgradeConn) - 1)) return 0;
    } else if (conn_has_close) {
        static constexpr u8 kCloseConn[] = "Connection: close\r\n";
        if (!append_raw(kCloseConn, sizeof(kCloseConn) - 1)) return 0;
    } else if (conn_has_keep_alive) {
        static constexpr u8 kKaConn[] = "Connection: keep-alive\r\n";
        if (!append_raw(kKaConn, sizeof(kKaConn) - 1)) return 0;
    }
    static constexpr u8 kCrlf[] = "\r\n";
    if (!append_raw(kCrlf, 2)) return 0;
    return out_len.value();
}

// ---------------------------------------------------------------------------
// Compile-time linear OutboundH2HeaderPermit (-Wconsumed -Werror=consumed)
// ---------------------------------------------------------------------------

class RUT_CONSUMABLE(unknown) OutboundH2HeaderPermit {
    struct ProvenTag {};

    i64 header_count_value = 0;
    bool proven = false;

    explicit OutboundH2HeaderPermit(ProvenTag, i64 count)
        : header_count_value(count), proven(true) {}

    RUT_RETURN_TYPESTATE(unknown)
    OutboundH2HeaderPermit(i64 count, bool ok) : header_count_value(ok ? count : 0), proven(ok) {}

    friend struct OutboundH2HeaderLedger;

public:
    RUT_RETURN_TYPESTATE(consumed)
    OutboundH2HeaderPermit() = default;
    OutboundH2HeaderPermit(const OutboundH2HeaderPermit&) = delete;
    [[nodiscard]] OutboundH2HeaderPermit& operator=(const OutboundH2HeaderPermit&) = delete;

    OutboundH2HeaderPermit(OutboundH2HeaderPermit&& o) noexcept
        : header_count_value(o.header_count_value), proven(o.proven) {
        o.header_count_value = 0;
        o.proven = false;
    }

    [[nodiscard]] OutboundH2HeaderPermit& operator=(OutboundH2HeaderPermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~OutboundH2HeaderPermit() {
        if (proven) RUT_TRAP("OutboundH2HeaderPermit destroyed without consumption");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const noexcept { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] OutboundH2HeaderPermit transfer() {
        const i64 n = header_count_value;
        header_count_value = 0;
        proven = false;
        return OutboundH2HeaderPermit{ProvenTag{}, n};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 n = header_count_value;
        header_count_value = 0;
        proven = false;
        return n;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        header_count_value = 0;
        proven = false;
    }
};

using H2HeaderBound = range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1>;
static constexpr i64 kMaxH2ResponseHeaderBlockBytes = 8192;

[[nodiscard]] inline bool http_outbound_h2_field_len_ok(i64 nlen,
                                                        i64 vlen,
                                                        H2HeaderBound max_bytes) {
    if (nlen <= 0 || vlen < 0) return false;
    H2HeaderBound nsize;
    H2HeaderBound vsize;
    H2HeaderBound total;
    return nsize.try_set(nlen) && vsize.try_set(vlen) &&
           total.try_set_at_most(nsize + vsize, max_bytes);
}

struct OutboundH2HeaderLedger {
    // Admit outbound HTTP/2 response headers for `http2_write_response_impl`.
    // Enforces RFC 9113 §8.2.1 (valid field names, strict values with no leading/trailing OWS,
    // no pseudo-headers in caller list, no uppercase names > 256 bytes), §8.2.2 (no connection-
    // specific/hop-by-hop headers), and RFC 9110 §8.6 (no 101, no body or content-length on
    // 1xx/204, no body on 205/304, no duplicate content-length).
    // Rejects oversized name/value lengths against `max_block_bytes` before dereferencing field
    // pointers.
    [[nodiscard]] static OutboundH2HeaderPermit try_admit_response(
        u16 status,
        const hpack::Header* hdrs,
        i64 nhdrs,
        i64 body_len,
        bool headers_only,
        i64 advertised_length = -1,
        i64 max_block_bytes = kMaxH2ResponseHeaderBlockBytes) {
        H2HeaderBound max_bytes;
        if (!max_bytes.try_set(max_block_bytes)) return OutboundH2HeaderPermit{};
        if (status < 100 || status > 599 || status == 101) return OutboundH2HeaderPermit{};
        if (nhdrs < 0 || body_len < 0) return OutboundH2HeaderPermit{};
        if (nhdrs > 0 && !hdrs) return OutboundH2HeaderPermit{};

        const bool kNoContentLengthStatus = (status < 200 || status == 204);
        const bool kNoBodyStatus = (kNoContentLengthStatus || status == 205 || status == 304);
        if (kNoBodyStatus && body_len > 0) return OutboundH2HeaderPermit{};
        if (kNoContentLengthStatus && advertised_length >= 0) return OutboundH2HeaderPermit{};

        const bool serializer_emits_cl =
            !kNoContentLengthStatus && (body_len > 0 || (headers_only && advertised_length >= 0));

        range_int<0, INT64_MAX> idx;
        while (idx < nhdrs) {
            const auto& field = hdrs[idx.index()];
            const char* nptr = field.name.ptr;
            const i64 nlen = field.name.len.value();
            const char* vptr = field.value.ptr;
            const i64 vlen = field.value.len.value();
            // Reject oversized lengths before dereferencing name/value pointers.
            if (!http_outbound_h2_field_len_ok(nlen, vlen, max_bytes)) {
                return OutboundH2HeaderPermit{};
            }
            // Reject empty names, pseudo-headers (':'), and non-tchar bytes.
            if (!http_outbound_header_name_ok(nptr, nlen)) return OutboundH2HeaderPermit{};
            // Names > 256 bytes are not lowercased by http2_write_response_impl; reject uppercase.
            if (nlen > 256 && !http_outbound_h2_name_ok(nptr, nlen)) {
                return OutboundH2HeaderPermit{};
            }
            // Strict RFC 9113 §8.2.1 value validation (rejects CR/LF/NUL/CTL and leading/trailing
            // SP/HTAB).
            if (!http_outbound_h2_value_ok(vptr, vlen)) return OutboundH2HeaderPermit{};
            // Reject all connection-specific / hop-by-hop headers (responses never allow TE).
            if (http_outbound_is_h2_forbidden_field(
                    nptr, nlen, vptr, vlen, /*allow_request_te_trailers=*/false)) {
                return OutboundH2HeaderPermit{};
            }
            // Prevent illegal 1xx/204 content-length or duplicate content-length.
            if (http_header_name_eq_ci(nptr, nlen, "content-length", 14)) {
                if (kNoContentLengthStatus || serializer_emits_cl) {
                    return OutboundH2HeaderPermit{};
                }
            }
            const auto next = idx + range_constant<1>();
            if (next.value() == nhdrs) break;
            if (!idx.try_set(next.value())) return OutboundH2HeaderPermit{};
        }
        return OutboundH2HeaderPermit{nhdrs, true};
    }

    // Admit raw HTTP/2 header blocks (requests, responses, or trailers) for `http2_write_headers`.
    // Enforces RFC 9113 §8.2.1 / §8.2.2 / §8.3:
    //   - Pseudo-headers strictly precede regular headers, no duplicates, no mixing :status with
    //     request pseudo-headers, valid recognized pseudo-header names, valid non-101 :status.
    //   - Regular header names strictly lowercase tchar+.
    //   - All field values satisfy strict RFC 9113 `http_outbound_h2_value_ok`.
    //   - No connection-specific / hop-by-hop headers (`te: trailers` allowed only on requests).
    //   - No `content-length` on 1xx/204 responses or trailers (blocks with zero pseudo-headers).
    // Rejects oversized name/value lengths against `max_payload_bytes` before dereferencing field
    // pointers.
    [[nodiscard]] static OutboundH2HeaderPermit try_admit_headers(
        const hpack::Header* hs,
        i64 n,
        bool allow_request_te_trailers = true,
        i64 max_payload_bytes = range_constant<kMaxAllowedFrameSize>().value()) {
        H2HeaderBound max_bytes;
        if (!max_bytes.try_set(max_payload_bytes)) return OutboundH2HeaderPermit{};
        if (n < 0 || (n > 0 && !hs)) return OutboundH2HeaderPermit{};

        bool saw_regular = false;
        bool saw_method = false;
        bool saw_scheme = false;
        bool saw_path = false;
        bool saw_authority = false;
        bool saw_protocol = false;
        bool saw_status = false;
        u16 status_code = 0;

        range_int<0, INT64_MAX> idx;
        while (idx < n) {
            const auto& field = hs[idx.index()];
            const char* nptr = field.name.ptr;
            const i64 nlen = field.name.len.value();
            const char* vptr = field.value.ptr;
            const i64 vlen = field.value.len.value();
            if (!http_outbound_h2_field_len_ok(nlen, vlen, max_bytes)) {
                return OutboundH2HeaderPermit{};
            }
            if (!nptr) return OutboundH2HeaderPermit{};
            if (!http_outbound_h2_value_ok(vptr, vlen)) return OutboundH2HeaderPermit{};

            if (nptr[0] == ':') {
                if (saw_regular) return OutboundH2HeaderPermit{};
                if (field.name.eq(lit_str(":method"))) {
                    if (saw_method || saw_status || !http_outbound_header_name_ok(vptr, vlen))
                        return OutboundH2HeaderPermit{};
                    saw_method = true;
                } else if (field.name.eq(lit_str(":scheme"))) {
                    if (saw_scheme || saw_status || vlen <= 0) return OutboundH2HeaderPermit{};
                    saw_scheme = true;
                } else if (field.name.eq(lit_str(":path"))) {
                    if (saw_path || saw_status || vlen <= 0) return OutboundH2HeaderPermit{};
                    saw_path = true;
                } else if (field.name.eq(lit_str(":authority"))) {
                    if (saw_authority || saw_status) return OutboundH2HeaderPermit{};
                    if (vlen > 0 && !http_outbound_authority_valid(vptr, vlen)) {
                        return OutboundH2HeaderPermit{};
                    }
                    saw_authority = true;
                } else if (field.name.eq(lit_str(":protocol"))) {
                    if (saw_protocol || saw_status || vlen <= 0) return OutboundH2HeaderPermit{};
                    saw_protocol = true;
                } else if (field.name.eq(lit_str(":status"))) {
                    if (saw_status || saw_method || saw_scheme || saw_path || saw_authority ||
                        saw_protocol) {
                        return OutboundH2HeaderPermit{};
                    }
                    if (!http_outbound_parse_status_3digits(vptr, vlen, &status_code) ||
                        status_code == 101) {
                        return OutboundH2HeaderPermit{};
                    }
                    saw_status = true;
                } else {
                    return OutboundH2HeaderPermit{};
                }
            } else {
                saw_regular = true;
                if (!http_outbound_h2_name_ok(nptr, nlen)) return OutboundH2HeaderPermit{};
                const bool is_request = saw_method && !saw_status;
                if (http_outbound_is_h2_forbidden_field(
                        nptr, nlen, vptr, vlen, is_request && allow_request_te_trailers)) {
                    return OutboundH2HeaderPermit{};
                }
                const bool is_trailer = !saw_method && !saw_status;
                const bool is_no_cl_resp = saw_status && (status_code < 200 || status_code == 204);
                if (http_header_name_eq_ci(nptr, nlen, "content-length", 14) &&
                    (is_trailer || is_no_cl_resp)) {
                    return OutboundH2HeaderPermit{};
                }
            }

            const auto next = idx + range_constant<1>();
            if (next.value() == n) break;
            if (!idx.try_set(next.value())) return OutboundH2HeaderPermit{};
        }
        return OutboundH2HeaderPermit{n, true};
    }
};

// Single outbound HTTP/2 header-emission sink consuming the linear permit.
[[nodiscard]] inline i64 admit_outbound_h2_headers(
    RUT_CONSUME_PARAM OutboundH2HeaderPermit&& permit) {
    return permit.consume();
}

// ---------------------------------------------------------------------------
// Compile-time linear OutboundH1HeaderPermit (-Wconsumed -Werror=consumed)
// ---------------------------------------------------------------------------

class RUT_CONSUMABLE(unknown) OutboundH1HeaderPermit {
    struct ProvenTag {};

    i64 length_value = 0;
    bool proven = false;

    explicit OutboundH1HeaderPermit(ProvenTag, i64 len) : length_value(len), proven(true) {}

    RUT_RETURN_TYPESTATE(unknown)
    OutboundH1HeaderPermit(i64 len, bool ok) : length_value(ok ? len : 0), proven(ok) {}

    friend struct OutboundH1HeaderLedger;

public:
    RUT_RETURN_TYPESTATE(consumed)
    OutboundH1HeaderPermit() = default;
    OutboundH1HeaderPermit(const OutboundH1HeaderPermit&) = delete;
    [[nodiscard]] OutboundH1HeaderPermit& operator=(const OutboundH1HeaderPermit&) = delete;

    OutboundH1HeaderPermit(OutboundH1HeaderPermit&& o) noexcept
        : length_value(o.length_value), proven(o.proven) {
        o.length_value = 0;
        o.proven = false;
    }

    [[nodiscard]] OutboundH1HeaderPermit& operator=(OutboundH1HeaderPermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~OutboundH1HeaderPermit() {
        if (proven) RUT_TRAP("OutboundH1HeaderPermit destroyed without consumption");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const noexcept { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] OutboundH1HeaderPermit transfer() {
        const i64 n = length_value;
        length_value = 0;
        proven = false;
        return OutboundH1HeaderPermit{ProvenTag{}, n};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 n = length_value;
        length_value = 0;
        proven = false;
        return n;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        length_value = 0;
        proven = false;
    }
};

struct OutboundH1HeaderLedger {
    // Admit a local HTTP/1.x response's caller-supplied header list before serialization.
    // Validates every non-skipped header name (`tchar+`) and value (no CR/LF/NUL/CTL/DEL),
    // and rejects caller-supplied Transfer-Encoding or Connection headers.
    template <typename HeaderKV>
    [[nodiscard]] static OutboundH1HeaderPermit try_admit_local_response(u16 status,
                                                                         const HeaderKV* headers,
                                                                         i64 count) {
        if (status < 100 || status > 599 || count < 0 || (count > 0 && !headers)) {
            return OutboundH1HeaderPermit{};
        }
        range_int<0, INT64_MAX> idx;
        while (idx < count) {
            const auto& kv = headers[idx.index()];
            const i64 klen = range_int{kv.key_len}.value();
            const i64 vlen = range_int{kv.value_len}.value();
            if (!http_outbound_header_name_ok(kv.key_data, klen)) return OutboundH1HeaderPermit{};
            if (!http_outbound_h1_value_ok(kv.value_data, vlen)) return OutboundH1HeaderPermit{};
            if (http_header_name_eq_ci(kv.key_data, klen, "transfer-encoding", 17)) {
                return OutboundH1HeaderPermit{};
            }
            if (http_header_name_eq_ci(kv.key_data, klen, "connection", 10)) {
                // RFC 9110 §15.5.27: 426 Upgrade Required explicitly requires `Connection:
                // Upgrade`.
                const bool kAllowed426Upgrade =
                    (status == 426 && http_header_name_eq_ci(kv.value_data, vlen, "upgrade", 7));
                if (!kAllowed426Upgrade) return OutboundH1HeaderPermit{};
            }
            const auto next = idx + range_constant<1>();
            if (next.value() == count) break;
            if (!idx.try_set(next.value())) return OutboundH1HeaderPermit{};
        }
        return OutboundH1HeaderPermit{count, true};
    }

    // Admit an H2->H1 downgraded request header block before emitting bytes onto HTTP/1.1 wire.
    [[nodiscard]] static OutboundH1HeaderPermit try_admit_h2_downgrade_request(
        const hpack::Header* hs, i64 n) {
        if (n <= 0 || !hs) return OutboundH1HeaderPermit{};
        Str method{};
        Str path{};
        Str authority{};
        i64 host_hdr_count = 0;

        range_int<0, INT64_MAX> idx;
        while (idx < n) {
            const auto& field = hs[idx.index()];
            const char* nptr = field.name.ptr;
            const i64 nlen = field.name.len.value();
            const char* vptr = field.value.ptr;
            const i64 vlen = field.value.len.value();
            if (nlen <= 0 || !nptr) return OutboundH1HeaderPermit{};
            if (!http_outbound_h1_value_ok(vptr, vlen)) return OutboundH1HeaderPermit{};

            if (nptr[0] == ':') {
                if (field.name.eq(lit_str(":method"))) {
                    if (!http_outbound_header_name_ok(vptr, vlen)) return OutboundH1HeaderPermit{};
                    method = field.value;
                } else if (field.name.eq(lit_str(":path"))) {
                    range_int<0, INT64_MAX> pi;
                    while (pi < vlen) {
                        const u8 c = byte_value(vptr[pi.index()]);
                        if (c <= 0x20 || c >= 0x7f) return OutboundH1HeaderPermit{};
                        const auto pnext = pi + range_constant<1>();
                        if (pnext.value() == vlen) break;
                        if (!pi.try_set(pnext.value())) return OutboundH1HeaderPermit{};
                    }
                    path = field.value;
                } else if (field.name.eq(lit_str(":authority"))) {
                    if (vlen > 0 && !http_outbound_authority_valid(vptr, vlen)) {
                        return OutboundH1HeaderPermit{};
                    }
                    authority = field.value;
                }
            } else {
                if (!http_outbound_header_name_ok(nptr, nlen)) return OutboundH1HeaderPermit{};
                if (http_header_name_eq_ci(nptr, nlen, "host", 4)) {
                    if (vlen > 0 && !http_outbound_authority_valid(vptr, vlen)) {
                        return OutboundH1HeaderPermit{};
                    }
                    range_int<0, INT64_MAX> hc;
                    if (!hc.try_set(host_hdr_count)) return OutboundH1HeaderPermit{};
                    host_hdr_count = (hc + range_constant<1>()).value();
                }
            }

            const auto next = idx + range_constant<1>();
            if (next.value() == n) break;
            if (!idx.try_set(next.value())) return OutboundH1HeaderPermit{};
        }
        if (method.len.value() == 0 || path.len.value() == 0) return OutboundH1HeaderPermit{};
        // Reject multiple Host headers when :authority is absent.
        if (authority.len.value() == 0 && host_hdr_count > 1) return OutboundH1HeaderPermit{};
        return OutboundH1HeaderPermit{n, true};
    }

    // Admit a finalized outbound HTTP/1.x proxy header block `[buf, buf + header_end)`
    // after hop-by-hop stripping and framing validation.
    [[nodiscard]] static OutboundH1HeaderPermit try_admit_proxy_header_block(const u8* buf,
                                                                             i64 header_end,
                                                                             bool allow_upgrade) {
        if (!buf || header_end < 4) return OutboundH1HeaderPermit{};
        if (http_outbound_h1_block_needs_hop_by_hop_strip(buf, header_end, allow_upgrade)) {
            return OutboundH1HeaderPermit{};
        }
        return OutboundH1HeaderPermit{header_end, true};
    }
};

// Single outbound HTTP/1.x header-emission sink consuming the linear permit.
[[nodiscard]] inline i64 admit_outbound_h1_headers(
    RUT_CONSUME_PARAM OutboundH1HeaderPermit&& permit) {
    return permit.consume();
}

}  // namespace rut
