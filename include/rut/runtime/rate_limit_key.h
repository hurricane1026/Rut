#pragma once

#include "rut/common/rate_limit_key_spec.h"
#include "rut/common/types.h"
#include "rut/runtime/route_params.h"

// Composable rate-limit key — runtime value extraction. The key *spec* (the
// component list: IP / header / query / cookie / param) lives in
// common/rate_limit_key_spec.h so the compiler can carry it too; this header
// turns a spec + a request into the u64 metering key the RateLimiter uses.
//
// Values are hashed (FNV-1a/64) into one u64; composite keys just chain more
// values into the same hash, so the limiter meters one counter per unique
// tuple. All extraction is zero-copy over the request bytes — no allocation.

namespace rut {

// Request fields needed to extract component values. Passed explicitly so this
// header need not depend on the full Connection definition.
struct RateLimitKeyInput {
    u32 peer_addr = 0;
    const u8* req_buf = nullptr;  // raw request bytes (recv_buf base)
    u32 req_header_end = 0;       // offset past the final CRLFCRLF
    const char* path = nullptr;   // raw request path (may contain ?query)
    u32 path_len = 0;
    // A supplied path is usable without req_buf only when its producer has
    // independently validated it (for example HTTP/2 :path). HTTP/1 fallback
    // recovery and harness metadata do not establish that trust.
    bool path_is_trusted = false;
    const RouteParam* params = nullptr;
    u32 param_count = 0;
};

namespace rl_detail {

inline u8 lower(u8 c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<u8>(static_cast<i64>(c) + 32) : c;
}

[[nodiscard]] inline bool ci_eq(const char* a, i64 an, const char* b, i64 bn) {
    if (an < 0 || bn < 0 || (an != 0 && a == nullptr) || (bn != 0 && b == nullptr)) return false;
    if (an != bn) return false;
    range_int<0> checked_an;
    if (!checked_an.try_set(an)) return false;
    for (i64 i = 0; i < checked_an.index(); i++) {
        if (lower(static_cast<u8>(a[i])) != lower(static_cast<u8>(b[i]))) return false;
    }
    return true;
}

// FNV-1a/64 step over a byte range, folded into the running hash `h`.
[[nodiscard]] inline bool try_mix(u64 h, const void* p, i64 n, u64* out) {
    if (out == nullptr || n < 0 || (n != 0 && p == nullptr)) return false;
    const auto* b = static_cast<const u8*>(p);
    range_int<0> checked_n;
    if (!checked_n.try_set(n)) return false;
    for (i64 i = 0; i < checked_n.index(); i++) {
        h ^= b[i];
        h *= 1099511628211ull;
    }
    *out = h;
    return true;
}

// Find a request header by (case-insensitive) name; returns its value
// {ptr,len}, trimmed of optional whitespace, or {nullptr,0} if absent. Scans the
// header block in req_buf[0..header_end), skipping the request line.
[[nodiscard]] inline Str header_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > UINT32_MAX) return {nullptr, 0};
    if (!in.req_buf || in.req_header_end == 0) return {nullptr, 0};
    const char* p = reinterpret_cast<const char*>(in.req_buf);
    const i64 end = in.req_header_end;
    i64 i = 0;
    // Skip the request line (up to and past the first CRLF).
    while (i + 1 < end && (p[i] != '\r' || p[i + 1] != '\n')) i++;
    i += 2;
    // Authorization follows req.header's unique-header rule: duplicate fields
    // are ambiguous and therefore map to the missing-value bucket.
    const bool unique = ci_eq(name, name_len, "Authorization", 13);
    Str first{nullptr, 0};
    while (i < end) {
        if (i + 1 < end && p[i] == '\r' && p[i + 1] == '\n') break;  // end of headers
        const i64 line_start = i;
        i64 colon = line_start;
        while (colon < end && p[colon] != ':' && p[colon] != '\r') colon++;
        // Advance to end of this line.
        i64 line_end = colon;
        while (line_end + 1 < end && (p[line_end] != '\r' || p[line_end + 1] != '\n')) line_end++;
        if (colon < end && p[colon] == ':') {
            const u32 nlen = static_cast<u32>(colon - line_start);
            if (ci_eq(p + line_start, nlen, name, name_len)) {
                i64 vs = colon + 1;
                if (vs > line_end) {
                    i = line_end + 2;
                    continue;
                }
                while (vs < line_end && (p[vs] == ' ' || p[vs] == '\t')) vs++;
                i64 ve = line_end;
                while (ve > vs && (p[ve - 1] == ' ' || p[ve - 1] == '\t')) ve--;
                if (!unique) return {p + vs, static_cast<u32>(ve - vs)};
                if (first.ptr != nullptr) return {nullptr, 0};
                first = {p + vs, static_cast<u32>(ve - vs)};
            }
        }
        i = line_end + 2;
    }
    return first;
}

// Find a query-string parameter value in the raw path ("...?k=v&k2=v2#frag").
// The full request target (path?query) read from the request line in req_buf.
// Unlike in.path it is not capped at Connection::kMaxReqPathLen, so query values
// past that cutoff still isolate into distinct buckets. Falls back to in.path
// only when req_buf is unavailable and its producer marked that path trusted.
inline Str request_target(const RateLimitKeyInput& in) {
    if (!in.req_buf || in.req_header_end == 0)
        return in.path_is_trusted ? Str{in.path, in.path_len} : Str{nullptr, 0};
    const char* p = reinterpret_cast<const char*>(in.req_buf);
    const i64 end = in.req_header_end;
    i64 i = 0;
    while (i < end && p[i] != ' ' && p[i] != '\r' && p[i] != '\n') i++;  // method
    if (i >= end || p[i] != ' ')
        return in.path_is_trusted ? Str{in.path, in.path_len} : Str{nullptr, 0};
    const i64 ts = ++i;
    while (i < end && p[i] != ' ' && p[i] != '\r' && p[i] != '\n') i++;  // request-target
    if (i >= end || p[i] != ' ')
        return in.path_is_trusted ? Str{in.path, in.path_len} : Str{nullptr, 0};
    return {p + ts, static_cast<u32>(i - ts)};
}

[[nodiscard]] inline Str query_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > UINT32_MAX) return {nullptr, 0};
    if (!name || name_len == 0) return {nullptr, 0};
    range_int<0, __int128_t{UINT32_MAX} + 1> checked_name_len;
    if (!checked_name_len.try_set(name_len)) return {nullptr, 0};
    const u32 key_name_len = checked_name_len.to<u32>();
    const Str kTarget = request_target(in);
    const char* p = kTarget.ptr;
    const i64 plen = kTarget.len;
    if (!p) return {nullptr, 0};
    i64 i = 0;
    while (i < plen && p[i] != '?') i++;
    if (i >= plen) return {nullptr, 0};
    i++;  // past '?'
    while (i < plen && p[i] != '#') {
        const i64 ks = i;
        while (i < plen && p[i] != '=' && p[i] != '&' && p[i] != '#') i++;
        const u32 klen = static_cast<u32>(i - ks);
        const char* vp = nullptr;
        u32 vlen = 0;
        if (i < plen && p[i] == '=') {
            i++;
            const i64 vs = i;
            while (i < plen && p[i] != '&' && p[i] != '#') i++;
            vp = p + vs;
            vlen = static_cast<u32>(i - vs);
        }
        if (Str{p + ks, klen}.eq(Str{name, key_name_len})) return {vp ? vp : p + ks, vp ? vlen : 0};
        if (i < plen && p[i] == '&') i++;
    }
    return {nullptr, 0};
}

// Find a cookie value across all Cookie headers. Cookie fields are joined by
// the HTTP/2 synthesizer, but HTTP/1 may carry multiple Cookie lines. Match and
// trimming follow rut_helper_req_cookie so key extraction agrees with handlers.
[[nodiscard]] inline Str cookie_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > UINT32_MAX) return {nullptr, 0};
    if (!name || name_len == 0) return {nullptr, 0};
    range_int<0, __int128_t{UINT32_MAX} + 1> checked_name_len;
    if (!checked_name_len.try_set(name_len)) return {nullptr, 0};
    const u32 key_name_len = checked_name_len.to<u32>();
    if (!in.req_buf || in.req_header_end == 0) return {nullptr, 0};
    const char* p = reinterpret_cast<const char*>(in.req_buf);
    const i64 end = in.req_header_end;
    i64 line = 0;
    while (line + 1 < end && (p[line] != '\r' || p[line + 1] != '\n')) line++;
    line += 2;
    while (line < end) {
        if (line + 1 < end && p[line] == '\r' && p[line + 1] == '\n') break;
        const i64 line_start = line;
        i64 colon = line_start;
        while (colon < end && p[colon] != ':' && p[colon] != '\r') colon++;
        i64 line_end = colon;
        while (line_end + 1 < end && (p[line_end] != '\r' || p[line_end + 1] != '\n')) line_end++;
        if (colon < end && p[colon] == ':' &&
            ci_eq(p + line_start, colon - line_start, "Cookie", 6)) {
            i64 value_start = colon + 1;
            while (value_start < line_end && (p[value_start] == ' ' || p[value_start] == '\t'))
                value_start++;
            i64 value_end = line_end;
            while (value_end > value_start && (p[value_end - 1] == ' ' || p[value_end - 1] == '\t'))
                value_end--;
            i64 i = value_start;
            while (i < value_end) {
                while (i < value_end && (p[i] == ' ' || p[i] == '\t' || p[i] == ';')) i++;
                const i64 key_start = i;
                while (i < value_end && p[i] != '=' && p[i] != ';') i++;
                i64 key_end = i;
                while (key_end > key_start && (p[key_end - 1] == ' ' || p[key_end - 1] == '\t'))
                    key_end--;
                if (i >= value_end || p[i] != '=') {
                    while (i < value_end && p[i] != ';') i++;
                    continue;
                }
                i++;
                const i64 value_start = i;
                while (i < value_end && p[i] != ';') i++;
                i64 cookie_value_end = i;
                while (cookie_value_end > value_start &&
                       (p[cookie_value_end - 1] == ' ' || p[cookie_value_end - 1] == '\t'))
                    cookie_value_end--;
                const u32 key_len = static_cast<u32>(key_end - key_start);
                if (Str{p + key_start, key_len}.eq(Str{name, key_name_len}))
                    return {p + value_start, static_cast<u32>(cookie_value_end - value_start)};
            }
        }
        line = line_end + 2;
    }
    return {nullptr, 0};
}

// Find a route parameter value by name.
[[nodiscard]] inline Str param_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > UINT32_MAX) return {nullptr, 0};
    range_int<0, __int128_t{UINT32_MAX} + 1> checked_name_len;
    if (!checked_name_len.try_set(name_len)) return {nullptr, 0};
    const u32 key_name_len = checked_name_len.to<u32>();
    for (u32 i = 0; i < in.param_count; i++) {
        const RouteParam& rp = in.params[i];
        if (Str{rp.name, rp.name_len}.eq(Str{name, key_name_len})) return {rp.value, rp.value_len};
    }
    return {nullptr, 0};
}

}  // namespace rl_detail

// Compute the u64 metering key for a request: the full semantic rate-limit
// namespace folded with each component's extracted value. With no components,
// keys by client IP (the historical default). A 1-byte separator per component
// keeps ("ab","c") and ("a","bc") distinct. On success, `*out` is nonzero;
// 0 remains reserved for empty RateLimiter slots.
[[nodiscard]] inline bool try_rate_limit_key(u64 rate_limit_id,
                                             const RateLimitKeyComponent* comps,
                                             i64 comp_count,
                                             const RateLimitKeyInput& in,
                                             u64* out) {
    if (out == nullptr) return false;
    if (comp_count < 0 || comp_count > kMaxRateLimitKeyComponents ||
        (comp_count != 0 && comps == nullptr))
        return false;
    using namespace rl_detail;
    u64 h = 14695981039346656037ull;  // FNV-1a/64 offset basis
    if (!try_mix(h, &rate_limit_id, sizeof rate_limit_id, &h)) return false;
    if (comp_count == 0) {
        if (!try_mix(h, &in.peer_addr, sizeof in.peer_addr, &h)) return false;
    } else {
        bool uses_param = false;
        for (i64 c = 0; c < comp_count; c++) {
            const RateLimitKeyComponent& k = comps[c];
            if (k.kind < RateLimitKeyKind::Ip || k.kind > RateLimitKeyKind::Param ||
                k.name_len > RateLimitKeyComponent::kMaxName ||
                (k.kind == RateLimitKeyKind::Ip && k.name_len != 0))
                return false;
            uses_param |= k.kind == RateLimitKeyKind::Param;
        }
        if (uses_param) {
            if (in.param_count > kMaxRouteParams || (in.param_count != 0 && in.params == nullptr))
                return false;
            for (u32 i = 0; i < in.param_count; ++i) {
                if ((in.params[i].name_len != 0 && in.params[i].name == nullptr) ||
                    (in.params[i].value_len != 0 && in.params[i].value == nullptr))
                    return false;
            }
        }
        for (i64 c = 0; c < comp_count; c++) {
            const RateLimitKeyComponent& k = comps[c];
            u8 sep = static_cast<u8>(k.kind);
            if (!try_mix(h, &sep, 1, &h)) return false;
            Str v{nullptr, 0};
            switch (k.kind) {
                case RateLimitKeyKind::Ip:
                    if (!try_mix(h, &in.peer_addr, sizeof in.peer_addr, &h)) return false;
                    continue;
                case RateLimitKeyKind::Header:
                    v = header_value(in, k.name, k.name_len);
                    break;
                case RateLimitKeyKind::Query:
                    v = query_value(in, k.name, k.name_len);
                    break;
                case RateLimitKeyKind::Cookie:
                    v = cookie_value(in, k.name, k.name_len);
                    break;
                case RateLimitKeyKind::Param:
                    v = param_value(in, k.name, k.name_len);
                    break;
            }
            // A missing value hashes as an empty field — all requests lacking it
            // share one bucket, which is the sensible "unattributed" group.
            if (!try_mix(h, v.ptr, v.len, &h)) return false;
        }
    }
    *out = h == 0 ? 1 : h;
    return true;
}

}  // namespace rut
