#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

// Outcome of validating a single response-header pair. Callers map
// these to their own error domains (FrontendError for the compiler,
// a boolean rejection for the runtime's public API).
enum class HttpHeaderValidation : u8 {
    Ok,
    EmptyKey,          // key is zero bytes
    InvalidKeyChar,    // byte not in the HTTP tchar grammar
    InvalidValueChar,  // byte is a control char (< 0x20, except tab) or 0x7f
    ReservedKey,       // key is Content-Length / Transfer-Encoding / Connection
};

// HTTP/1.1 "token" grammar (RFC 7230 §3.2.6). Field names MUST be
// tokens, so we reject anything outside this set — including spaces,
// separators, and control characters. Keeps us safe from header
// injection and from accidentally accepting a key that the formatter
// would serialize as ambiguous (e.g. "Content-Type " with a trailing
// space won't match the default-suppression check).
inline bool is_http_tchar(u8 c) {
    // RFC token bytes as a 256-bit set. The high half is empty, so obs-text
    // remains rejected without a separate range branch.
    static constexpr u64 kTokenBits[4] = {
        0x03ff6cfa00000000ULL, 0x57ffffffc7fffffeULL, 0x0000000000000000ULL, 0x0000000000000000ULL};
    const auto byte = range_int{c};
    const auto word = byte.divided_by<64>();
    const auto bit = bounded_remainder<64>(byte.to_u64());
    return ((bounded_shift_right(word.at(kTokenBits), bit)) & 1u) != 0;
}

// Case-insensitive ASCII compare — returns true iff the two byte
// ranges are equal under ASCII case folding. Header names are
// case-insensitive per HTTP, so duplicate-key checks and reserved-key
// checks use this.
[[nodiscard]] inline bool http_header_name_eq_ci(const char* a,
                                                 i64 a_len,
                                                 const char* b,
                                                 i64 b_len) {
    if (a_len < 0 || b_len < 0 || a_len != b_len || (a_len && (!a || !b))) return false;
    range_int<0, INT64_MAX> index;
    while (index < a_len) {
        u8 ca = byte_value(a[index.index()]);
        u8 cb = byte_value(b[index.index()]);
        if (ca >= 'A' && ca <= 'Z') {
            range_int<'A', 'Z' + 1> upper;
            if (!upper.try_set(ca)) return false;
            ca = (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
        }
        if (cb >= 'A' && cb <= 'Z') {
            range_int<'A', 'Z' + 1> upper;
            if (!upper.try_set(cb)) return false;
            cb = (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
        }
        if (ca != cb) return false;
        const auto next_index = index + range_constant<1>();
        if (next_index.value() == a_len) break;
        if (!index.try_set(next_index.value())) return false;
    }
    return true;
}

// True iff a (parser OWS-trimmed) Connection field value is exactly the single
// token `keep-alive`, in any case. On an HTTP/1.1 request this only restates
// the default persistence (RFC 9112 §9.3), so it carries no other meaning.
[[nodiscard]] inline bool http_connection_value_is_exact_keep_alive(const char* value, i64 len) {
    return http_header_name_eq_ci(value, len, "keep-alive", 10);
}

// Names we don't let users set: they'd conflict with runtime-managed
// framing / hop-by-hop handling. Content-Length is recomputed from
// the body we actually send; Transfer-Encoding would contradict the
// fixed-length framing; Connection is appended by the formatter
// based on the keep-alive decision. Accepting any of these would
// open the door to request-smuggling-style client/proxy confusion.
[[nodiscard]] inline bool is_reserved_response_header_name(const char* name, i64 len) {
    return http_header_name_eq_ci(name, len, "Content-Length", 14) ||
           http_header_name_eq_ci(name, len, "Transfer-Encoding", 17) ||
           http_header_name_eq_ci(name, len, "Connection", 10);
}

// Validate a single (key, value) header pair for use as a
// response-header entry. Returns Ok if acceptable, or a categorical
// error code the caller maps to its own diagnostic.
[[nodiscard]] inline HttpHeaderValidation validate_response_header(const char* key,
                                                                   StrLength key_len,
                                                                   const char* value,
                                                                   StrLength value_len) {
    if (key_len.value() == 0) return HttpHeaderValidation::EmptyKey;
    if (!key) return HttpHeaderValidation::InvalidKeyChar;
    range_int<0, INT64_MAX> key_index;
    while (key_index < key_len.value()) {
        if (!is_http_tchar(byte_value(key[key_index.index()]))) {
            return HttpHeaderValidation::InvalidKeyChar;
        }
        const auto next_key_index = key_index + range_constant<1>();
        if (next_key_index.value() == key_len.value()) break;
        if (!key_index.try_set(next_key_index.value())) return HttpHeaderValidation::InvalidKeyChar;
    }
    if (is_reserved_response_header_name(key, key_len.value())) {
        return HttpHeaderValidation::ReservedKey;
    }
    if (value_len.value() != 0 && !value) return HttpHeaderValidation::InvalidValueChar;
    range_int<0, INT64_MAX> value_index;
    while (value_index < value_len.value()) {
        const u8 c = byte_value(value[value_index.index()]);
        // Horizontal tab is permitted in values (RFC 7230 field-vchar
        // actually allows obs-fold historically, but modern parsers
        // treat bare tabs OK; CR/LF/NUL and other C0 controls are
        // strict-reject for wire safety).
        if (c != '\t' && (c < 0x20 || c == 0x7f)) {
            return HttpHeaderValidation::InvalidValueChar;
        }
        const auto next_value_index = value_index + range_constant<1>();
        if (next_value_index.value() == value_len.value()) break;
        if (!value_index.try_set(next_value_index.value()))
            return HttpHeaderValidation::InvalidValueChar;
    }
    return HttpHeaderValidation::Ok;
}

// Resolve a standard HTTP response header dot-enum case name (without leading
// '.') to its canonical wire header name. Shared between parser (`headers: {}`)
// and analyzer (`resp.set/add/remove`).
[[nodiscard]] inline bool resolve_http_response_header_case(Str case_name, Str* out) noexcept {
    if (!out) return false;
    struct Entry {
        Str name;
        Str wire;
    };
    static constexpr Entry kTable[] = {
        {lit_str("contentType"), lit_str("Content-Type")},
        {lit_str("cacheControl"), lit_str("Cache-Control")},
        {lit_str("vary"), lit_str("Vary")},
        {lit_str("etag"), lit_str("ETag")},
        {lit_str("contentEncoding"), lit_str("Content-Encoding")},
        {lit_str("location"), lit_str("Location")},
        {lit_str("server"), lit_str("Server")},
        {lit_str("retryAfter"), lit_str("Retry-After")},
        {lit_str("setCookie"), lit_str("Set-Cookie")},
        {lit_str("contentDisposition"), lit_str("Content-Disposition")},
        {lit_str("xContentTypeOptions"), lit_str("X-Content-Type-Options")},
        {lit_str("xFrameOptions"), lit_str("X-Frame-Options")},
        {lit_str("strictTransportSecurity"), lit_str("Strict-Transport-Security")},
    };
    for (const auto& entry : kTable) {
        if (case_name.eq(entry.name)) {
            *out = entry.wire;
            return true;
        }
    }
    return false;
}

// Resolve a standard Content-Type MIME dot-enum case name (without leading '.')
// to its canonical media type string.
[[nodiscard]] inline bool resolve_http_content_type_case(Str case_name, Str* out) noexcept {
    if (!out) return false;
    struct Entry {
        Str name;
        Str mime;
    };
    static constexpr Entry kTable[] = {
        {lit_str("json"), lit_str("application/json")},
        {lit_str("text"), lit_str("text/plain; charset=utf-8")},
        {lit_str("html"), lit_str("text/html; charset=utf-8")},
        {lit_str("xml"), lit_str("application/xml")},
        {lit_str("js"), lit_str("application/javascript")},
        {lit_str("css"), lit_str("text/css; charset=utf-8")},
        {lit_str("svg"), lit_str("image/svg+xml")},
        {lit_str("wasm"), lit_str("application/wasm")},
        {lit_str("grpc"), lit_str("application/grpc")},
        {lit_str("octetStream"), lit_str("application/octet-stream")},
    };
    for (const auto& entry : kTable) {
        if (case_name.eq(entry.name)) {
            *out = entry.mime;
            return true;
        }
    }
    return false;
}

[[nodiscard]] inline bool http_header_name_is_content_type(Str name) noexcept {
    return http_header_name_eq_ci(name.ptr, name.len.value(), "Content-Type", 12);
}

}  // namespace rut
