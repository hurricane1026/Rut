#pragma once

#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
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
    const char* req_buf = nullptr;  // raw request bytes (recv_buf base)
    i64 req_header_end = 0;         // offset past the final CRLFCRLF
    const char* path = nullptr;     // raw request path (may contain ?query)
    i64 path_len = 0;
    // A supplied path is usable without req_buf only when its producer has
    // independently validated it (for example HTTP/2 :path). HTTP/1 fallback
    // recovery and harness metadata do not establish that trust.
    bool path_is_trusted = false;
    const RouteParam* params = nullptr;
    i64 param_count = 0;
};

namespace rl_detail {

using RequestIndex = range_int<0, UINT32_MAX>;
using RequestLength = range_int<0, __int128_t{UINT32_MAX} + 1>;
// A missing/truncated CRLF may leave the outer line cursor two bytes past end.
using HeaderPosition = range_int<0, __int128_t{UINT32_MAX} + 3>;

// Called only under position < an admitted end. The checked typed step also
// rejects an internal attempt to advance the terminal u32 position.
[[nodiscard]] inline RequestLength advance_byte(RequestLength position) {
    if (!position.try_set((position + range_constant<1>()).value()))
        RUT_TRAP("request cursor exceeds admitted u32 extent");
    return position;
}

// The caller guards each load against the admitted span end. Check the
// nonterminal domain before forming the byte subscript.
[[nodiscard]] inline char read_request_byte(const char* bytes, i64 position) {
    RequestIndex index;
    if (!index.try_set(position)) RUT_TRAP("request byte position is outside the index range");
    return bytes[index.index()];
}

[[nodiscard]] inline bool checked_span_length(RequestLength start,
                                              RequestLength end,
                                              RequestLength* out) {
    if (!out || start > end.value()) return false;
    *out = (end - start).max(range_constant<0>());
    return true;
}

[[nodiscard]] inline u8 lower(u8 c) {
    range_int<'A', 'Z' + 1> upper;
    return upper.try_set(c) ? (upper + range_constant<'a' - 'A'>()).to<u8>() : c;
}

[[nodiscard]] inline bool ci_eq(const char* a, i64 an, const char* b, i64 bn) {
    if (an < 0 || bn < 0 || (an != 0 && a == nullptr) || (bn != 0 && b == nullptr)) return false;
    if (an != bn) return false;
    range_int<0> checked_an;
    if (!checked_an.try_set(an)) return false;
    range_int<0, INT64_MAX> position;
    while (position < checked_an.value()) {
        if (lower(byte_value(a[position.index()])) != lower(byte_value(b[position.index()])))
            return false;
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    return true;
}

// FNV-1a/64 step over a byte range, folded into the running hash `h`.
[[nodiscard]] inline bool try_mix(u64 h, const void* p, i64 n, u64* out) {
    if (out == nullptr || n < 0 || (n != 0 && p == nullptr)) return false;
    const auto* b = static_cast<const u8*>(p);
    range_int<0> checked_n;
    if (!checked_n.try_set(n)) return false;
    range_int<0, INT64_MAX> position;
    ModularBits<u64> mixed{h};
    while (position < checked_n.value()) {
        mixed ^= ModularBits<u64>{b[position.index()]};
        mixed *= ModularBits<u64>{1099511628211ull};
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    *out = mixed.bits();
    return true;
}

// Find a request header by (case-insensitive) name; returns its value
// {ptr,len}, trimmed of optional whitespace, or {nullptr,0} if absent. Scans the
// header block in req_buf[0..header_end), skipping the request line.
[[nodiscard]] inline Str header_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > range_constant<UINT32_MAX>().value()) return {nullptr, 0};
    if (!in.req_buf || in.req_header_end <= 0 ||
        in.req_header_end > range_constant<UINT32_MAX>().value())
        return {nullptr, 0};
    const char* p = in.req_buf;
    RequestLength end;
    if (!end.try_set(in.req_header_end)) return {nullptr, 0};
    RequestLength request_line;
    while (request_line + range_constant<1>() < end.value() &&
           (read_request_byte(p, request_line.value()) != '\r' ||
            read_request_byte(p, (request_line + range_constant<1>()).value()) != '\n'))
        request_line = advance_byte(request_line);
    HeaderPosition i = request_line + range_constant<2>();
    // Authorization follows req.header's unique-header rule: duplicate fields
    // are ambiguous and therefore map to the missing-value bucket.
    const bool unique = ci_eq(name, name_len, "Authorization", 13);
    Str first{nullptr, 0};
    while (i < end.value()) {
        if (i + range_constant<1>() < end.value() && read_request_byte(p, i.value()) == '\r' &&
            read_request_byte(p, (i + range_constant<1>()).value()) == '\n')
            break;
        RequestIndex line_slot;
        if (!line_slot.try_set(i.value())) return {nullptr, 0};
        const RequestLength line_start = line_slot;
        auto colon = line_start;
        while (colon < end.value() && read_request_byte(p, colon.value()) != ':' &&
               read_request_byte(p, colon.value()) != '\r')
            colon = advance_byte(colon);
        auto line_end = colon;
        while (line_end + range_constant<1>() < end.value() &&
               (read_request_byte(p, line_end.value()) != '\r' ||
                read_request_byte(p, (line_end + range_constant<1>()).value()) != '\n'))
            line_end = advance_byte(line_end);
        if (colon < end.value() && read_request_byte(p, colon.value()) == ':') {
            RequestLength nlen;
            if (!checked_span_length(line_start, colon, &nlen)) return {nullptr, 0};
            if (ci_eq(p + line_slot.index(), nlen.value(), name, name_len)) {
                auto vs = advance_byte(colon);
                if (vs > line_end.value()) {
                    i = line_end + range_constant<2>();
                    continue;
                }
                while (vs < line_end.value() && (read_request_byte(p, vs.value()) == ' ' ||
                                                 read_request_byte(p, vs.value()) == '\t'))
                    vs = advance_byte(vs);
                auto ve = line_end;
                while (ve > vs.value() &&
                       (p[(ve.max(range_constant<1>()) - range_constant<1>()).index()] == ' ' ||
                        p[(ve.max(range_constant<1>()) - range_constant<1>()).index()] == '\t'))
                    ve = ve.max(range_constant<1>()) - range_constant<1>();
                RequestLength value_len;
                if (!checked_span_length(vs, ve, &value_len)) return {nullptr, 0};
                const auto value_start = vs.min(range_constant<UINT32_MAX - 1>());
                if (!unique) return {p + value_start.index(), value_len};
                if (first.ptr != nullptr) return {nullptr, 0};
                first = {p + value_start.index(), value_len};
            }
        }
        i = line_end + range_constant<2>();
    }
    return first;
}

// Find a query-string parameter value in the raw path ("...?k=v&k2=v2#frag").
// The full request target (path?query) read from the request line in req_buf.
// Unlike in.path it is not capped at Connection::kMaxReqPathLen, so query values
// past that cutoff still isolate into distinct buckets. Falls back to in.path
// only when req_buf is unavailable and its producer marked that path trusted.
enum class RequestTargetStatus : u8 { Missing, Present, Invalid };

[[nodiscard]] inline RequestTargetStatus try_request_target(const RateLimitKeyInput& in, Str* out) {
    if (out == nullptr) return RequestTargetStatus::Invalid;
    *out = {nullptr, 0};
    const auto trusted_fallback = [&in, out]() -> RequestTargetStatus {
        if (!in.path_is_trusted) return RequestTargetStatus::Missing;
        if (in.path_len < 0 || in.path_len > range_constant<UINT32_MAX>().value() ||
            (in.path_len != 0 && in.path == nullptr))
            return RequestTargetStatus::Invalid;
        *out = {in.path, in.path_len};
        return RequestTargetStatus::Present;
    };
    if (!in.req_buf || in.req_header_end == 0) {
        return trusted_fallback();
    }
    if (in.req_header_end < 0 || in.req_header_end > range_constant<UINT32_MAX>().value())
        return RequestTargetStatus::Invalid;
    const char* p = in.req_buf;
    RequestLength end;
    if (!end.try_set(in.req_header_end)) return RequestTargetStatus::Invalid;
    RequestLength i;
    while (i < end.value() && read_request_byte(p, i.value()) != ' ' &&
           read_request_byte(p, i.value()) != '\r' && read_request_byte(p, i.value()) != '\n')
        i = advance_byte(i);
    if (i >= end.value() || read_request_byte(p, i.value()) != ' ') return trusted_fallback();
    i = advance_byte(i);
    const auto ts = i;
    while (i < end.value() && read_request_byte(p, i.value()) != ' ' &&
           read_request_byte(p, i.value()) != '\r' && read_request_byte(p, i.value()) != '\n')
        i = advance_byte(i);
    if (i >= end.value() || read_request_byte(p, i.value()) != ' ') return trusted_fallback();
    RequestLength target_len;
    if (!checked_span_length(ts, i, &target_len)) return RequestTargetStatus::Invalid;
    const auto target_start = ts.min(range_constant<UINT32_MAX - 1>());
    *out = {p + target_start.index(), target_len};
    return RequestTargetStatus::Present;
}

[[nodiscard]] inline Str request_target(const RateLimitKeyInput& in) {
    Str out{nullptr, 0};
    const RequestTargetStatus status = try_request_target(in, &out);
    if (status == RequestTargetStatus::Invalid) return {nullptr, 0};
    return out;
}

[[nodiscard]] inline Str query_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > range_constant<UINT32_MAX>().value()) return {nullptr, 0};
    if (!name || name_len == 0) return {nullptr, 0};
    Str kTarget{nullptr, 0};
    const RequestTargetStatus target_status = try_request_target(in, &kTarget);
    if (target_status == RequestTargetStatus::Invalid) return {nullptr, 0};
    const char* p = kTarget.ptr;
    RequestLength plen;
    if (!plen.try_set(kTarget.len.value()) || !p) return {nullptr, 0};
    RequestLength i;
    while (i < plen.value() && read_request_byte(p, i.value()) != '?') i = advance_byte(i);
    if (i >= plen.value()) return {nullptr, 0};
    i = advance_byte(i);
    while (i < plen.value() && read_request_byte(p, i.value()) != '#') {
        RequestIndex key_slot;
        if (!key_slot.try_set(i.value())) return {nullptr, 0};
        const RequestLength ks = key_slot;
        while (i < plen.value() && read_request_byte(p, i.value()) != '=' &&
               read_request_byte(p, i.value()) != '&' && read_request_byte(p, i.value()) != '#')
            i = advance_byte(i);
        RequestLength klen;
        if (!checked_span_length(ks, i, &klen)) return {nullptr, 0};
        const char* vp = nullptr;
        RequestLength vlen;
        if (i < plen.value() && read_request_byte(p, i.value()) == '=') {
            i = advance_byte(i);
            const auto vs = i;
            while (i < plen.value() && read_request_byte(p, i.value()) != '&' &&
                   read_request_byte(p, i.value()) != '#')
                i = advance_byte(i);
            RequestIndex value_start;
            vp = value_start.try_set(vs.value()) ? p + value_start.index() : p + vs.index();
            if (!checked_span_length(vs, i, &vlen)) return {nullptr, 0};
        }
        if (Str{p + key_slot.index(), klen}.eq(Str{name, name_len}))
            return {vp ? vp : p + key_slot.index(), vp ? vlen : RequestLength{}};
        if (i < plen.value() && read_request_byte(p, i.value()) == '&') i = advance_byte(i);
    }
    return {nullptr, 0};
}

// Find a cookie value across all Cookie headers. Cookie fields are joined by
// the HTTP/2 synthesizer, but HTTP/1 may carry multiple Cookie lines. Match and
// trimming follow rut_helper_req_cookie so key extraction agrees with handlers.
[[nodiscard]] inline Str cookie_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > range_constant<UINT32_MAX>().value()) return {nullptr, 0};
    if (!name || name_len == 0) return {nullptr, 0};
    if (!in.req_buf || in.req_header_end <= 0 ||
        in.req_header_end > range_constant<UINT32_MAX>().value())
        return {nullptr, 0};
    const char* p = in.req_buf;
    RequestLength end;
    if (!end.try_set(in.req_header_end)) return {nullptr, 0};
    RequestLength request_line;
    while (request_line + range_constant<1>() < end.value() &&
           (read_request_byte(p, request_line.value()) != '\r' ||
            read_request_byte(p, (request_line + range_constant<1>()).value()) != '\n'))
        request_line = advance_byte(request_line);
    HeaderPosition line = request_line + range_constant<2>();
    while (line < end.value()) {
        if (line + range_constant<1>() < end.value() &&
            read_request_byte(p, line.value()) == '\r' &&
            read_request_byte(p, (line + range_constant<1>()).value()) == '\n')
            break;
        RequestIndex line_slot;
        if (!line_slot.try_set(line.value())) return {nullptr, 0};
        const RequestLength line_start = line_slot;
        auto colon = line_start;
        while (colon < end.value() && read_request_byte(p, colon.value()) != ':' &&
               read_request_byte(p, colon.value()) != '\r')
            colon = advance_byte(colon);
        auto line_end = colon;
        while (line_end + range_constant<1>() < end.value() &&
               (read_request_byte(p, line_end.value()) != '\r' ||
                read_request_byte(p, (line_end + range_constant<1>()).value()) != '\n'))
            line_end = advance_byte(line_end);
        RequestLength name_size;
        if (!checked_span_length(line_start, colon, &name_size)) return {nullptr, 0};
        if (colon < end.value() && read_request_byte(p, colon.value()) == ':' &&
            ci_eq(p + line_slot.index(), name_size.value(), "Cookie", 6)) {
            auto value_start = advance_byte(colon);
            while (value_start < line_end.value() &&
                   (read_request_byte(p, value_start.value()) == ' ' ||
                    read_request_byte(p, value_start.value()) == '\t'))
                value_start = advance_byte(value_start);
            auto value_end = line_end;
            while (value_end > value_start.value() &&
                   (p[(value_end.max(range_constant<1>()) - range_constant<1>()).index()] == ' ' ||
                    p[(value_end.max(range_constant<1>()) - range_constant<1>()).index()] == '\t'))
                value_end = value_end.max(range_constant<1>()) - range_constant<1>();
            auto i = value_start;
            while (i < value_end.value()) {
                while (i < value_end.value() && (read_request_byte(p, i.value()) == ' ' ||
                                                 read_request_byte(p, i.value()) == '\t' ||
                                                 read_request_byte(p, i.value()) == ';'))
                    i = advance_byte(i);
                const auto key_start = i;
                while (i < value_end.value() && read_request_byte(p, i.value()) != '=' &&
                       read_request_byte(p, i.value()) != ';')
                    i = advance_byte(i);
                auto key_end = i;
                while (
                    key_end > key_start.value() &&
                    (p[(key_end.max(range_constant<1>()) - range_constant<1>()).index()] == ' ' ||
                     p[(key_end.max(range_constant<1>()) - range_constant<1>()).index()] == '\t'))
                    key_end = key_end.max(range_constant<1>()) - range_constant<1>();
                if (i >= value_end.value() || read_request_byte(p, i.value()) != '=') {
                    while (i < value_end.value() && read_request_byte(p, i.value()) != ';')
                        i = advance_byte(i);
                    continue;
                }
                i = advance_byte(i);
                const auto cookie_start = i;
                while (i < value_end.value() && read_request_byte(p, i.value()) != ';')
                    i = advance_byte(i);
                auto cookie_end = i;
                while (cookie_end > cookie_start.value() &&
                       (p[(cookie_end.max(range_constant<1>()) - range_constant<1>()).index()] ==
                            ' ' ||
                        p[(cookie_end.max(range_constant<1>()) - range_constant<1>()).index()] ==
                            '\t'))
                    cookie_end = cookie_end.max(range_constant<1>()) - range_constant<1>();
                RequestLength key_len;
                RequestLength value_len;
                if (!checked_span_length(key_start, key_end, &key_len) ||
                    !checked_span_length(cookie_start, cookie_end, &value_len))
                    return {nullptr, 0};
                constexpr auto last_byte = range_constant<UINT32_MAX - 1>();
                const auto key_slot = key_start.min(last_byte);
                if (Str{p + key_slot.index(), key_len}.eq(Str{name, name_len})) {
                    const auto value_slot = cookie_start.min(last_byte);
                    return {p + value_slot.index(), value_len};
                }
            }
        }
        line = line_end + range_constant<2>();
    }
    return {nullptr, 0};
}

// Find a route parameter value by name.
[[nodiscard]] inline Str param_value(const RateLimitKeyInput& in, const char* name, i64 name_len) {
    if (name_len < 0 || name_len > range_constant<UINT32_MAX>().value()) return {nullptr, 0};
    if (in.param_count < 0 || in.param_count > range_constant<kMaxRouteParams>().value() ||
        (in.param_count != 0 && in.params == nullptr))
        return {nullptr, 0};
    range_int<0, __int128_t{kMaxRouteParams} + 1> checked_count;
    if (!checked_count.try_set(in.param_count)) return {nullptr, 0};
    range_int<0, kMaxRouteParams> index;
    while (index < checked_count.value()) {
        const RouteParam& rp = in.params[index.index()];
        if (Str{rp.name, rp.name_len}.eq(Str{name, name_len})) return {rp.value, rp.value_len};
        if (!index.try_set((index + range_constant<1>()).value())) break;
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
    if (comp_count < 0 || comp_count > range_constant<kMaxRateLimitKeyComponents>().value() ||
        (comp_count != 0 && comps == nullptr))
        return false;
    using namespace rl_detail;
    range_int<0, __int128_t{kMaxRateLimitKeyComponents} + 1> component_count;
    if (!component_count.try_set(comp_count)) return false;
    u64 h = 14695981039346656037ull;  // FNV-1a/64 offset basis
    if (!try_mix(h, &rate_limit_id, sizeof rate_limit_id, &h)) return false;
    if (comp_count == 0) {
        if (!try_mix(h, &in.peer_addr, sizeof in.peer_addr, &h)) return false;
    } else {
        bool uses_param = false;
        bool uses_header = false;
        bool uses_query = false;
        range_int<0, kMaxRateLimitKeyComponents> component;
        do {
            const RateLimitKeyComponent& k = comps[component.index()];
            if (k.kind < RateLimitKeyKind::Ip || k.kind > RateLimitKeyKind::Param ||
                k.name_len > RateLimitKeyComponent::kMaxName ||
                (k.kind == RateLimitKeyKind::Ip && k.name_len != 0))
                return false;
            uses_param |= k.kind == RateLimitKeyKind::Param;
            uses_header |= k.kind == RateLimitKeyKind::Header || k.kind == RateLimitKeyKind::Cookie;
            uses_query |= k.kind == RateLimitKeyKind::Query;
            if (!component.try_set((component + range_constant<1>()).value())) break;
        } while (component < component_count.value());
        if (uses_header &&
            (in.req_header_end < 0 || in.req_header_end > range_constant<UINT32_MAX>().value() ||
             (in.req_buf == nullptr && in.req_header_end > 0)))
            return false;
        if (uses_query) {
            if (in.req_header_end < 0 || in.req_header_end > range_constant<UINT32_MAX>().value() ||
                (in.req_buf == nullptr && in.req_header_end > 0))
                return false;
            Str target{nullptr, 0};
            if (try_request_target(in, &target) == RequestTargetStatus::Invalid) return false;
        }
        if (uses_param) {
            if (in.param_count < 0 || in.param_count > range_constant<kMaxRouteParams>().value() ||
                (in.param_count != 0 && in.params == nullptr))
                return false;
            range_int<0, __int128_t{kMaxRouteParams} + 1> count;
            if (!count.try_set(in.param_count)) return false;
            range_int<0, kMaxRouteParams> index;
            while (index < count.value()) {
                const auto& param = in.params[index.index()];
                if (param.name_len < 0 || param.value_len < 0 ||
                    (param.name_len != 0 && param.name == nullptr) ||
                    (param.value_len != 0 && param.value == nullptr))
                    return false;
                if (!index.try_set((index + range_constant<1>()).value())) break;
            }
        }
        range_int<0, __int128_t{kMaxRateLimitKeyComponents} + 1> cursor;
        for (; cursor < component_count.value();
             cursor = cursor.min(component_count.max(range_constant<1>()) - range_constant<1>()) +
                      range_constant<1>()) {
            range_int<0, kMaxRateLimitKeyComponents> slot;
            if (!slot.try_set(cursor.value())) return false;
            const RateLimitKeyComponent& k = comps[slot.index()];
            u8 sep = u8(k.kind);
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
            if (!try_mix(h, v.ptr, v.len.value(), &h)) return false;
        }
    }
    *out = h == 0 ? 1 : h;
    return true;
}

}  // namespace rut
