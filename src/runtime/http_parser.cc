#include "rut/runtime/http_parser.h"

#include "core/expected.h"
#include "runtime/simd/simd.h"
#include "rut/common/range_int.h"
#include "rut/runtime/error.h"
#include "rut/runtime/route_canon.h"

namespace rut {

// ============================================================================
// Branch prediction
// ============================================================================

#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

// ============================================================================
// Integer-based helpers
// ============================================================================

static inline u32 load_u32(const u8* p) {
    u32 v;
    __builtin_memcpy(&v, p, 4);
    return v;
}

static inline u64 load_u64(const u8* p) {
    u64 v;
    __builtin_memcpy(&v, p, 8);
    return v;
}

static constexpr u32 u32_lit(char a, char b, char c, char d) {
    return range_int{byte_value(a)}.to<u32>() | (range_int{byte_value(b)}.to<u32>() << 8) |
           (range_int{byte_value(c)}.to<u32>() << 16) | (range_int{byte_value(d)}.to<u32>() << 24);
}

static constexpr u64 u64_lit(const char* s) {
    u64 v = 0;
    for (int i = 0; i < 8; i++) v |= range_int{byte_value(s[i])}.to_u64() << (i * 8);
    return v;
}

// ============================================================================
// str_ci_eq — u64 batch comparison
// ============================================================================

[[nodiscard]] static inline bool str_ci_eq(const u8* a, const char* b, i64 input_length) {
    if (input_length < 0) return false;
    constexpr u64 kMask8 = 0x2020202020202020ULL;
    constexpr u32 kMask4 = 0x20202020U;
    i64 i = 0;
    for (; input_length - i >= 8; i += 8) {
        u64 va = load_u64(a + i);
        u64 vb;
        __builtin_memcpy(&vb, b + i, 8);
        if ((va | kMask8) != (vb | kMask8)) return false;
    }
    if (input_length - i >= 4) {
        u32 va = load_u32(a + i);
        u32 vb;
        __builtin_memcpy(&vb, b + i, 4);
        if ((va | kMask4) != (vb | kMask4)) return false;
        i += 4;
    }
    for (; i < input_length; i++) {
        if ((a[i] | 0x20) != (byte_value(b[i]) | 0x20)) return false;
    }
    return true;
}

// ============================================================================
// parse_uint — branchless digit check
// ============================================================================

// Parse a decimal unsigned integer from `p[0..len)`.
// Returns the parsed value, or error on empty input, non-digit, or overflow.
[[nodiscard]] static inline core::Expected<i64, Error> parse_uint(const u8* p, i64 len) {
    if (UNLIKELY(len <= 0))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::HttpParser));
    i64 val = 0;
    for (i64 i = 0; i < len; i++) {
        const auto digit = range_int(p[i]) - range_int<'0', '1'>{};
        if (UNLIKELY(digit.value() < 0 || digit.value() > 9))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::HttpParser));
        const i64 kDigit = digit.value();
        if (UNLIKELY(val > (INT64_MAX - kDigit) / 10))
            return core::make_unexpected(Error::make(ERANGE, Error::Source::HttpParser));
        val = val * 10 + kDigit;
    }
    return val;
}

// ============================================================================
// Method parsing — direct pattern match, no scan loop needed.
// Caller passes buf pointing to start of request line.
// The cursor is after the method and its separating space on success.
// ============================================================================

struct ParsedMethod {
    HttpMethod method = HttpMethod::Unknown;
    range_int<0, 9> cursor;
};

[[nodiscard]] static inline ParsedMethod parse_method_direct(const u8* buf, i64 end) {
    if (UNLIKELY(end < 4)) return {};

    // Fast path: load first 4 bytes and dispatch
    u32 v4 = load_u32(buf);

    // 3-byte methods: "GET " or "PUT "
    if (v4 == u32_lit('G', 'E', 'T', ' ')) {
        return {HttpMethod::GET, range_constant<4>()};
    }
    if (v4 == u32_lit('P', 'U', 'T', ' ')) {
        return {HttpMethod::PUT, range_constant<4>()};
    }

    // 4-byte methods: "POST" + ' ' or "HEAD" + ' '
    if (UNLIKELY(end < 5)) return {};
    if (v4 == u32_lit('P', 'O', 'S', 'T') && buf[4] == ' ') {
        return {HttpMethod::POST, range_constant<5>()};
    }
    if (v4 == u32_lit('H', 'E', 'A', 'D') && buf[4] == ' ') {
        return {HttpMethod::HEAD, range_constant<5>()};
    }

    // 5-byte methods
    if (UNLIKELY(end < 6)) return {};
    if (v4 == u32_lit('P', 'A', 'T', 'C') && buf[4] == 'H' && buf[5] == ' ') {
        return {HttpMethod::PATCH, range_constant<6>()};
    }
    if (v4 == u32_lit('T', 'R', 'A', 'C') && buf[4] == 'E' && buf[5] == ' ') {
        return {HttpMethod::TRACE, range_constant<6>()};
    }

    // 6-byte method: "DELETE"
    if (UNLIKELY(end < 7)) return {};
    if (v4 == u32_lit('D', 'E', 'L', 'E') && buf[4] == 'T' && buf[5] == 'E' && buf[6] == ' ') {
        return {HttpMethod::DELETE, range_constant<7>()};
    }

    // 7-byte methods: "OPTIONS" or "CONNECT"
    if (UNLIKELY(end < 8)) return {};
    u32 hi = load_u32(buf + 4);
    if (v4 == u32_lit('O', 'P', 'T', 'I') && hi == u32_lit('O', 'N', 'S', ' ')) {
        return {HttpMethod::OPTIONS, range_constant<8>()};
    }
    if (v4 == u32_lit('C', 'O', 'N', 'N') && hi == u32_lit('E', 'C', 'T', ' ')) {
        return {HttpMethod::CONNECT, range_constant<8>()};
    }

    return {};
}

// ============================================================================
// Version constants
// ============================================================================

// Version + CRLF: check "HTTP/1.1\r\n" or "HTTP/1.0\r\n" as u64 + u16
static constexpr u64 kHttp11 = u64_lit("HTTP/1.1");
static constexpr u64 kHttp10 = u64_lit("HTTP/1.0");
static constexpr u16 kCRLF = u16{'\r'} | (u16{'\n'} << 8);

// ============================================================================
// Semantic header matching — first-byte + length dispatch
// Avoids str_ci_eq call for most headers.
// ============================================================================

// Connection: comma-separated token parsing (handles "close, upgrade" etc.)
static inline void match_connection(const u8* val, i64 value_length, ParsedRequest* req) {
    i64 i = 0;
    while (i < value_length) {
        // Skip leading OWS and commas
        while (i < value_length && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        if (i >= value_length) break;

        // Find end of token
        i64 tok_start = i;
        while (i < value_length && val[i] != ',' && val[i] != ' ' && val[i] != '\t') i++;
        const i64 tok_len = i - tok_start;

        if (tok_len == 5 && str_ci_eq(val + tok_start, "close", 5)) {
            req->keep_alive = false;
            req->connection_close = true;  // sticky across duplicate Connection fields
            req->upgrade = false;          // close is contradictory with upgrade
            return;                        // close overrides keep-alive (RFC 7230)
        } else if (tok_len == 10 && str_ci_eq(val + tok_start, "keep-alive", 10)) {
            // Suppress if a close token was already seen on an earlier,
            // separate Connection field -- e.g. `Connection: close` then a
            // later `Connection: keep-alive` -- so `keep_alive` is sticky
            // false the same way `connection_close` is sticky true (Codex
            // sweep-3 review, PR #696). Within a *single* field's token
            // list this is moot: `close` always wins regardless of which
            // token comes first (it either overwrites `keep_alive` after
            // this branch already ran, or its own branch above returns
            // before this one is ever reached).
            if (!req->connection_close) req->keep_alive = true;
        } else if (tok_len == 7 && str_ci_eq(val + tok_start, "upgrade", 7)) {
            // Suppress if a close token was seen in any Connection field — a
            // "close … upgrade" request (even split across fields) is not an upgrade.
            if (!req->connection_close) req->upgrade = true;
        }
    }
}

static inline bool is_transfer_coding_token_char(u8 c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '!' ||
           c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
           c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

// Classify one complete Transfer-Encoding field. Parameters and duplicate
// fields are deliberately unsupported. The legacy `chunked` bit is parsed
// separately below; HTTP/1 dispatch admits only the classified final-chunked
// subset and rejects unsupported or ambiguous framing before routing.
[[nodiscard]] static inline RequestTransferEncoding classify_transfer_encoding(const u8* val,
                                                                               i64 value_length) {
    if (value_length <= 0) return RequestTransferEncoding::Unsupported;
    bool saw_token = false;
    bool saw_chunked = false;
    i64 i = 0;
    for (;;) {
        while (i < value_length && (val[i] == ' ' || val[i] == '\t')) i++;
        if (i == value_length || val[i] == ',') return RequestTransferEncoding::Unsupported;

        const i64 start = i;
        while (i < value_length && is_transfer_coding_token_char(val[i])) i++;
        if (i == start) return RequestTransferEncoding::Unsupported;
        saw_token = true;
        const bool is_chunked = i - start == 7 && str_ci_eq(val + start, "chunked", 7);
        if (is_chunked) {
            if (saw_chunked) return RequestTransferEncoding::Unsupported;
            saw_chunked = true;
        }

        while (i < value_length && (val[i] == ' ' || val[i] == '\t')) i++;
        if (i == value_length)
            return saw_token && saw_chunked ? RequestTransferEncoding::FinalChunked
                                            : RequestTransferEncoding::Unsupported;
        if (val[i] != ',') return RequestTransferEncoding::Unsupported;
        // `chunked` must be the final coding, and a comma must introduce a
        // non-empty next token.
        if (is_chunked) return RequestTransferEncoding::Unsupported;
        i++;
    }
}

// Check and apply semantic headers inline.
// Returns quickly for non-semantic headers via first-byte + length dispatch.
[[nodiscard]] static inline ParseStatus apply_semantic_header(
    const u8* name, i64 name_len, const u8* val, i64 value_length, ParsedRequest* req) {
    if (name_len <= 0 || value_length < 0) return ParseStatus::Error;
    // Dispatch on (first_byte | 0x20) and length for fast rejection
    u8 first = name[0] | 0x20;

    if (first == 'c') {
        if (name_len == 14 && str_ci_eq(name + 1, "ontent-length", 13)) {
            auto cl = parse_uint(val, value_length);
            if (UNLIKELY(!cl)) return ParseStatus::Error;
            if (UNLIKELY(req->content_length_count == 255)) return ParseStatus::Error;
            req->content_length_count++;
            if (UNLIKELY(req->has_content_length)) {
                // Duplicate Content-Length with different value → reject
                if (req->content_length != cl.value()) return ParseStatus::Error;
                return ParseStatus::Complete;
            }
            req->content_length = cl.value();
            req->has_content_length = true;
            return ParseStatus::Complete;
        }
        if (name_len == 10 && str_ci_eq(name + 1, "onnection", 9)) {
            match_connection(val, value_length, req);
            return ParseStatus::Complete;
        }
    } else if (first == 't') {
        if (name_len == 17 && str_ci_eq(name + 1, "ransfer-encoding", 16)) {
            if (req->transfer_encoding != RequestTransferEncoding::Unparsed) {
                req->transfer_encoding = RequestTransferEncoding::Unsupported;
            } else {
                req->transfer_encoding = classify_transfer_encoding(val, value_length);
            }
            // Parse as comma-separated token list, match full "chunked" token
            i64 ti = 0;
            while (ti < value_length) {
                while (ti < value_length && (val[ti] == ' ' || val[ti] == '\t' || val[ti] == ','))
                    ti++;
                if (ti >= value_length) break;
                i64 tok_start = ti;
                while (ti < value_length && val[ti] != ',' && val[ti] != ' ' && val[ti] != '\t')
                    ti++;
                const i64 tok_len = ti - tok_start;
                if (tok_len == 7 && str_ci_eq(val + tok_start, "chunked", 7)) {
                    req->chunked = true;
                    break;
                }
            }
            return ParseStatus::Complete;
        }
    } else if (first == 'u') {
        if (name_len == 7 && str_ci_eq(name + 1, "pgrade", 6)) {
            // has_upgrade_header = any non-OWS token (an empty/whitespace-only Upgrade
            // requests no protocol and must not gate a tunnel). Preserve the generic header
            // interpretation for passthrough routes; terminate-mode WebSocket eligibility
            // separately requires an exact comma-list item below.
            i64 i = 0;
            while (i < value_length) {
                while (i < value_length && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
                if (i >= value_length) break;
                while (i < value_length && val[i] != ',' && val[i] != ' ' && val[i] != '\t') i++;
                req->has_upgrade_header = true;
            }
            i = 0;
            while (i <= value_length) {
                const i64 kItemStart = i;
                while (i < value_length && val[i] != ',') i++;
                i64 end = i;
                i64 start = kItemStart;
                while (start < end && (val[start] == ' ' || val[start] == '\t')) start++;
                while (end > start && (val[end - 1] == ' ' || val[end - 1] == '\t')) end--;
                if (end - start == 9 && str_ci_eq(val + start, "websocket", 9))
                    req->upgrade_is_websocket = true;
                if (i == value_length) break;
                i++;
            }
            return ParseStatus::Complete;
        }
    }
    return ParseStatus::Complete;  // not a semantic header — no-op
}

// ============================================================================
// Core parser — single-pass, no find_header_end pre-scan
// ============================================================================

// Single-pass parser: parses method, URI, version, and headers directly
// from the buffer. Returns Incomplete if the buffer does not contain
// enough data. On ambiguous cases (could be incomplete or malformed),
// falls back to find_header_end() to disambiguate.

// The SIMD scanners and the stored header-end cursor share a 32-bit offset.
using Http1ScanLength = range_int<0, __int128_t{UINT32_MAX} + 1>;

[[nodiscard]] ParseStatus HttpParser::parse(const u8* buf, i64 input_length, ParsedRequest* req) {
    header_end = 0;  // Clear on entry so stale values are never exposed on Incomplete/Error.
    req->reset();
    Http1ScanLength scan_length;
    if (UNLIKELY(!scan_length.try_set(input_length) || (input_length != 0 && !buf)))
        return ParseStatus::Error;
    const auto len = scan_length.to<decltype(header_end)>();

    // Quick check: need at least 4 bytes to try method matching.
    if (UNLIKELY(len < 4)) {
        return ParseStatus::Incomplete;
    }

    // Single-pass: parse directly without find_header_end pre-scan.
    // We check bounds at each step and return Incomplete if needed.
    u32 pos = 0;
    // Declare loop variables here so goto doesn't jump over them.
    decltype(req->header_count) hdr_count = 0;
    Header* headers = req->headers;

    // --- Request line: METHOD SP URI SP HTTP/1.x CRLF ---

    // Method — direct pattern match
    const auto method = parse_method_direct(buf, input_length);
    req->method = method.method;
    pos = method.cursor.to<decltype(pos)>();
    if (UNLIKELY(req->method == HttpMethod::Unknown)) goto maybe_incomplete;

    // URI — SIMD scan for space within full buffer. The same pass also
    // reports canon_end (first '?' or '#' before the space, or the space
    // position) so we can populate path_canon without a second scan.
    //
    // path_canon is only populated for origin-form request-targets
    // (i.e. URIs starting with '/'). Asterisk-form ("*", OPTIONS) and
    // authority-form ("host:port", CONNECT) intentionally leave
    // path_canon as {nullptr, 0}. Both RouteConfig::match (which
    // canonicalizes from raw input) and RouteConfig::match_canonical
    // (the parser-fed fast path) refuse to route non-origin-form
    // targets — match() rejects on `path[0] != '/'` at entry, and
    // match_canonical's null-ptr guard returns nullptr for the
    // sentinel canon. The raw `path` field stays populated so other
    // request-handling code (logging, OPTIONS responder, CONNECT
    // tunnel setup) can still see the original target.
    {
        const auto uri_start = range_int{pos};
        i64 scanned_canon_end = 0;
        simd::ScanExtent uri_end;
        if (!uri_end.try_set(
                simd::scan_uri(buf, range_int{pos}, range_int{len}, &scanned_canon_end)))
            return ParseStatus::Error;
        simd::ScanExtent canon_end;
        if (!canon_end.try_set(scanned_canon_end)) return ParseStatus::Error;
        if (UNLIKELY(uri_end >= len)) goto maybe_incomplete;
        if (UNLIKELY(uri_end.value() <= uri_start.value())) return ParseStatus::Error;
        const i64 uri_length = (uri_end - uri_start).value();
        req->path = {reinterpret_cast<const char*>(buf + uri_start.index()), uri_length};
        for (i64 i = uri_start.value(); i < uri_end.value(); i++)
            req->target_has_fragment |= buf[i] == '#';
        if (buf[uri_start.index()] == '/') {
            if (UNLIKELY(canon_end.value() < uri_start.value() ||
                         canon_end.value() > uri_end.value()))
                return ParseStatus::Error;
            const i64 canonical_length = (canon_end - uri_start).value();
            req->path_canon = finalize_path_canonical(
                reinterpret_cast<const char*>(buf + uri_start.index()), canonical_length);
        }
        pos = (uri_end + range_int<1, 2>{}).min(range_int(len)).to<decltype(pos)>();
    }

    // Version + CRLF
    if (UNLIKELY((range_int{pos} + range_int<10, 11>{}).template to<i64>() > input_length))
        goto maybe_incomplete;
    {
        u64 ver = load_u64(buf + range_int{pos}.index());
        u16 crlf_val;
        __builtin_memcpy(&crlf_val, buf + (range_int{pos} + range_int<8, 9>{}).index(), 2);
        if (UNLIKELY(crlf_val != kCRLF)) return ParseStatus::Error;
        if (LIKELY(ver == kHttp11)) {
            req->version = HttpVersion::Http11;
            req->keep_alive = true;
        } else if (ver == kHttp10) {
            req->version = HttpVersion::Http10;
            req->keep_alive = false;
        } else {
            return ParseStatus::Error;
        }
    }
    pos = (range_int(pos) + range_int<10, 11>{}).min(range_int(len)).to<u32>();

    // --- Headers (single-pass) ---
    for (;;) {
        // Need at least 2 bytes to check for end-of-headers or start of a header
        if (UNLIKELY((range_int{pos} + range_int<2, 3>{}).template to<i64>() > input_length)) {
            return ParseStatus::Incomplete;
        }

        // End of headers?
        if (buf[pos] == '\r') {
            if (LIKELY(buf[(range_int{pos} + range_int<1, 2>{}).index()] == '\n')) {
                pos = (range_int(pos) + range_int<2, 3>{}).min(range_int(len)).to<u32>();
                break;
            }
            return ParseStatus::Error;
        }

        // Header name — inline fast path
        u32 name_start = pos;
        simd::ScanExtent colon_pos;
        if (UNLIKELY(
                !colon_pos.try_set(simd::scan_header_name(buf, range_int{pos}, range_int{len}))))
            goto maybe_incomplete;
        if (UNLIKELY(colon_pos.value() <= range_int{name_start}.value())) return ParseStatus::Error;
        const i64 name_len = (colon_pos - range_int{name_start}).value();
        pos = (colon_pos + range_constant<1>()).min(range_int{len}).to<decltype(pos)>();
        const u32 raw_value_start = pos;

        // Skip OWS — hot path: single space after colon
        if (UNLIKELY(pos >= len)) goto maybe_incomplete;
        if (LIKELY(buf[pos] == ' ')) {
            ++pos;
        }
        while (UNLIKELY(pos < len && (buf[pos] == ' ' || buf[pos] == '\t'))) ++pos;
        if (UNLIKELY(pos >= len)) goto maybe_incomplete;

        {
            // Header value — SIMD scan for \r
            u32 value_start = pos;
            simd::ScanExtent cr_pos;
            if (!cr_pos.try_set(simd::scan_header_value(buf, range_int{pos}, range_int{len})))
                return ParseStatus::Error;
            const auto after_cr = range_int{cr_pos} + range_int<1, 2>{};
            if (UNLIKELY(after_cr.template to<i64>() >= input_length)) goto maybe_incomplete;
            if (UNLIKELY(buf[after_cr.index()] != '\n')) return ParseStatus::Error;
            pos = cr_pos.to<decltype(pos)>();

            // Trim trailing OWS
            u32 value_end = pos;
            if (UNLIKELY(value_end > value_start &&
                         buf[range_int{value_end}.template to<i64>() - 1] <= ' ')) {
                while (value_end > value_start &&
                       (buf[range_int{value_end}.template to<i64>() - 1] == ' ' ||
                        buf[range_int{value_end}.template to<i64>() - 1] == '\t')) {
                    --value_end;
                }
            }

            if (UNLIKELY(value_end < value_start ||
                         cr_pos.value() < range_int{raw_value_start}.value()))
                return ParseStatus::Error;
            const i64 value_len = (range_int{value_end} - range_int{value_start}).value();
            const i64 raw_value_len = (cr_pos - range_int{raw_value_start}).value();

            // Store header
            if (UNLIKELY(hdr_count >= kMaxHeaders)) return ParseStatus::Error;
            headers[hdr_count].name = {
                reinterpret_cast<const char*>(buf + range_int{name_start}.index()), name_len};
            headers[hdr_count].value = {
                reinterpret_cast<const char*>(buf + range_int{value_start}.index()), value_len};
            headers[hdr_count].raw_value = {
                reinterpret_cast<const char*>(buf + range_int{raw_value_start}.index()),
                raw_value_len};
            hdr_count++;

            // Semantic header detection
            ParseStatus sem = apply_semantic_header(buf + range_int{name_start}.index(),
                                                    name_len,
                                                    buf + range_int{value_start}.index(),
                                                    value_len,
                                                    req);
            if (UNLIKELY(sem == ParseStatus::Error)) return ParseStatus::Error;
        }

        pos = (range_int(pos) + range_int<2, 3>{}).min(range_int(len)).to<u32>();  // skip \r\n
    }

    req->header_count = hdr_count;
    header_end = pos;

    if (req->transfer_encoding == RequestTransferEncoding::Unparsed)
        req->transfer_encoding = RequestTransferEncoding::None;

    // Reject requests with both Content-Length and Transfer-Encoding: chunked
    // to prevent request-smuggling attacks (RFC 7230 §3.3.3).
    if (UNLIKELY(req->chunked && req->has_content_length)) return ParseStatus::Error;

    return ParseStatus::Complete;

maybe_incomplete:
    // We hit a condition that could mean "need more data" or "malformed".
    // Disambiguate: if \r\n\r\n exists in the buffer, the request is
    // complete but malformed → Error. Otherwise → Incomplete.
    // This check is cold-path only — never called for valid requests.
    if (simd::find_header_end(buf, range_int{len}, range_constant<0>()) > 0) {
        return ParseStatus::Error;
    }
    return ParseStatus::Incomplete;
}

// ============================================================================
// Response parser — semantic header matching
// ============================================================================

// Connection header parsing for responses (sets both keep_alive and connection_close).
static inline void match_connection_response(const u8* val,
                                             i64 value_length,
                                             ParsedResponse* resp) {
    i64 i = 0;
    while (i < value_length) {
        // Skip leading OWS and commas
        while (i < value_length && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        if (i >= value_length) break;

        // Find end of token
        i64 tok_start = i;
        while (i < value_length && val[i] != ',' && val[i] != ' ' && val[i] != '\t') i++;
        const i64 tok_len = i - tok_start;

        if (tok_len == 5 && str_ci_eq(val + tok_start, "close", 5)) {
            resp->connection_close = true;
            resp->keep_alive = false;
            return;  // close is sticky (RFC 7230)
        } else if (tok_len == 10 && str_ci_eq(val + tok_start, "keep-alive", 10)) {
            resp->keep_alive = true;
        }
    }
}

// Check and apply semantic headers for responses.
[[nodiscard]] static inline ParseStatus apply_semantic_header_response(
    const u8* name, i64 name_len, const u8* val, i64 value_length, ParsedResponse* resp) {
    if (name_len <= 0 || value_length < 0) return ParseStatus::Error;
    u8 first = name[0] | 0x20;

    if (first == 'c') {
        if (name_len == 14 && str_ci_eq(name + 1, "ontent-length", 13)) {
            auto cl = parse_uint(val, value_length);
            if (UNLIKELY(!cl)) return ParseStatus::Error;
            if (UNLIKELY(resp->has_content_length)) {
                if (resp->content_length != cl.value()) return ParseStatus::Error;
                return ParseStatus::Complete;
            }
            resp->content_length = cl.value();
            resp->has_content_length = true;
            return ParseStatus::Complete;
        }
        if (name_len == 10 && str_ci_eq(name + 1, "onnection", 9)) {
            match_connection_response(val, value_length, resp);
            return ParseStatus::Complete;
        }
    } else if (first == 't') {
        if (name_len == 17 && str_ci_eq(name + 1, "ransfer-encoding", 16)) {
            i64 ti = 0;
            while (ti < value_length) {
                while (ti < value_length && (val[ti] == ' ' || val[ti] == '\t' || val[ti] == ','))
                    ti++;
                if (ti >= value_length) break;
                i64 tok_start = ti;
                while (ti < value_length && val[ti] != ',' && val[ti] != ' ' && val[ti] != '\t')
                    ti++;
                const i64 tok_len = ti - tok_start;
                if (tok_len == 7 && str_ci_eq(val + tok_start, "chunked", 7)) {
                    resp->chunked = true;
                    break;
                }
            }
            return ParseStatus::Complete;
        }
    }
    return ParseStatus::Complete;
}

// ============================================================================
// Response parser — single-pass
// ============================================================================

[[nodiscard]] ParseStatus HttpResponseParser::parse(const u8* buf,
                                                    i64 input_length,
                                                    ParsedResponse* resp) {
    header_end = 0;
    Http1ScanLength scan_length;
    if (UNLIKELY(!scan_length.try_set(input_length) || (input_length != 0 && !buf)))
        return ParseStatus::Error;
    const auto len = scan_length.to<decltype(header_end)>();

    // Minimum: "HTTP/1.x NNN\r\n\r\n" = 17 bytes for an empty-header response.
    // But we need at least 12 to even begin parsing the status line.
    if (UNLIKELY(len < 12)) {
        return ParseStatus::Incomplete;
    }

    resp->reset();
    u32 pos = 0;
    decltype(resp->header_count) hdr_count = 0;
    Header* headers = resp->headers;

    // --- Status line: HTTP/1.x SP NNN SP reason CRLF ---

    // Check "HTTP/1." prefix (7 bytes) via u64 load
    if (UNLIKELY((range_int{pos} + range_int<10, 11>{}).template to<i64>() > input_length))
        return ParseStatus::Incomplete;
    {
        u64 ver_prefix = load_u64(buf + range_int{pos}.index());
        // Mask off the version digit (byte 7) to check "HTTP/1."
        constexpr u64 kHttpSlash1Dot = u64_lit("HTTP/1.0") & 0x00FFFFFFFFFFFFFFULL;
        if (UNLIKELY((ver_prefix & 0x00FFFFFFFFFFFFFFULL) != kHttpSlash1Dot))
            return ParseStatus::Error;

        u8 ver_digit = buf[(range_int{pos} + range_int<7, 8>{}).index()];
        if (LIKELY(ver_digit == '1')) {
            resp->version = HttpVersion::Http11;
            resp->keep_alive = true;  // HTTP/1.1 default
        } else if (ver_digit == '0') {
            resp->version = HttpVersion::Http10;
            resp->keep_alive = false;  // HTTP/1.0 default
        } else {
            return ParseStatus::Error;
        }
    }
    pos = (range_int(pos) + range_int<8, 9>{}).min(range_int(len)).to<u32>();  // past "HTTP/1.x"

    // Expect SP
    if (UNLIKELY(buf[pos] != ' ')) return ParseStatus::Error;
    ++pos;

    // Parse 3-digit status code
    if (UNLIKELY((range_int{pos} + range_int<3, 4>{}).template to<i64>() > input_length))
        return ParseStatus::Incomplete;
    {
        using Digit = range_int<0, 10>;
        Digit hundreds, tens, units;
        if (UNLIKELY(!hundreds.try_set(range_int{buf[pos]}.template to<i64>() - '0') ||
                     !tens.try_set(range_int{buf[(range_int{pos} + range_int<1, 2>{}).index()]}
                                       .template to<i64>() -
                                   '0') ||
                     !units.try_set(range_int{buf[(range_int{pos} + range_int<2, 3>{}).index()]}
                                        .template to<i64>() -
                                    '0')))
            return ParseStatus::Error;
        const auto code = hundreds.scaled_by<100>() + tens.scaled_by<10>() + units;
        if (UNLIKELY(code.value() < 100 || code.value() > 599)) return ParseStatus::Error;
        resp->status_code = code.to<u16>();
    }
    pos = (range_int(pos) + range_int<3, 4>{}).min(range_int(len)).to<u32>();

    // Require the RFC status-line separator, then retain the exact reason phrase.
    if (UNLIKELY(pos >= len)) return ParseStatus::Incomplete;
    if (buf[pos] != ' ' && buf[pos] != '\r') return ParseStatus::Error;
    {
        u32 reason_start = pos;
        if (buf[pos] == ' ') ++reason_start;
        u32 scan = pos;
        while (scan < len && buf[scan] != '\r') scan++;
        if (UNLIKELY((range_int{scan} + range_int<1, 2>{}).template to<i64>() >= input_length))
            return ParseStatus::Incomplete;
        if (UNLIKELY(buf[(range_int{scan} + range_int<1, 2>{}).index()] != '\n'))
            return ParseStatus::Error;
        if (UNLIKELY(scan < reason_start)) return ParseStatus::Error;
        const i64 reason_length = (range_int{scan} - range_int{reason_start}).value();
        resp->reason = {reinterpret_cast<const char*>(buf + range_int{reason_start}.index()),
                        reason_length};
        pos = (range_int(scan) + range_int<2, 3>{}).min(range_int(len)).to<u32>();  // past \r\n
    }

    // --- Headers (single-pass, same as request parser) ---
    for (;;) {
        if (UNLIKELY((range_int{pos} + range_int<2, 3>{}).template to<i64>() > input_length)) {
            return ParseStatus::Incomplete;
        }

        // End of headers?
        if (buf[pos] == '\r') {
            if (LIKELY(buf[(range_int{pos} + range_int<1, 2>{}).index()] == '\n')) {
                pos = (range_int(pos) + range_int<2, 3>{}).min(range_int(len)).to<u32>();
                break;
            }
            return ParseStatus::Error;
        }

        // Header name
        u32 name_start = pos;
        simd::ScanExtent colon_pos;
        if (UNLIKELY(
                !colon_pos.try_set(simd::scan_header_name(buf, range_int{pos}, range_int{len}))))
            goto maybe_incomplete;
        if (UNLIKELY(colon_pos.value() <= range_int{name_start}.value())) return ParseStatus::Error;
        const i64 name_len = (colon_pos - range_int{name_start}).value();
        pos = (colon_pos + range_constant<1>()).min(range_int{len}).to<decltype(pos)>();
        const u32 raw_value_start = pos;

        // Skip OWS
        if (UNLIKELY(pos >= len)) goto maybe_incomplete;
        if (LIKELY(buf[pos] == ' ')) {
            pos++;
        }
        while (UNLIKELY(pos < len && (buf[pos] == ' ' || buf[pos] == '\t'))) pos++;
        if (UNLIKELY(pos >= len)) goto maybe_incomplete;

        {
            // Header value — SIMD scan for \r
            u32 value_start = pos;
            simd::ScanExtent cr_pos;
            if (!cr_pos.try_set(simd::scan_header_value(buf, range_int{pos}, range_int{len})))
                return ParseStatus::Error;
            const auto after_cr = range_int{cr_pos} + range_int<1, 2>{};
            if (UNLIKELY(after_cr.template to<i64>() >= input_length)) goto maybe_incomplete;
            if (UNLIKELY(buf[after_cr.index()] != '\n')) return ParseStatus::Error;
            pos = cr_pos.to<decltype(pos)>();

            // Trim trailing OWS
            u32 value_end = pos;
            if (UNLIKELY(value_end > value_start &&
                         buf[range_int{value_end}.template to<i64>() - 1] <= ' ')) {
                while (value_end > value_start &&
                       (buf[range_int{value_end}.template to<i64>() - 1] == ' ' ||
                        buf[range_int{value_end}.template to<i64>() - 1] == '\t')) {
                    --value_end;
                }
            }

            if (UNLIKELY(value_end < value_start ||
                         cr_pos.value() < range_int{raw_value_start}.value()))
                return ParseStatus::Error;
            const i64 value_len = (range_int{value_end} - range_int{value_start}).value();
            const i64 raw_value_len = (cr_pos - range_int{raw_value_start}).value();

            // Store header (skip storage if at capacity — proxy only needs
            // semantic headers, so exceeding kMaxHeaders is not an error).
            if (LIKELY(hdr_count < kMaxHeaders)) {
                headers[hdr_count].name = {
                    reinterpret_cast<const char*>(buf + range_int{name_start}.index()), name_len};
                headers[hdr_count].value = {
                    reinterpret_cast<const char*>(buf + range_int{value_start}.index()), value_len};
                headers[hdr_count].raw_value = {
                    reinterpret_cast<const char*>(buf + range_int{raw_value_start}.index()),
                    raw_value_len};
                hdr_count++;
            } else {
                // Beyond capacity: keep parsing (semantic headers still apply
                // below) but record that headers[] is now truncated.
                resp->headers_truncated = true;
            }

            // Semantic header detection (always runs, even if header not stored)
            ParseStatus sem = apply_semantic_header_response(buf + range_int{name_start}.index(),
                                                             name_len,
                                                             buf + range_int{value_start}.index(),
                                                             value_len,
                                                             resp);
            if (UNLIKELY(sem == ParseStatus::Error)) return ParseStatus::Error;
            if (name_len == 14 &&
                str_ci_eq(buf + (range_int{name_start} + range_int<1, 2>{}).index(),
                          "ontent-length",
                          13)) {
                if (resp->content_length_count != 255) resp->content_length_count++;
            }
        }

        pos = (range_int(pos) + range_int<2, 3>{}).min(range_int(len)).to<u32>();  // skip \r\n
    }

    resp->header_count = hdr_count;
    header_end = pos;
    return ParseStatus::Complete;

maybe_incomplete:
    if (simd::find_header_end(buf, range_int{len}, range_constant<0>()) > 0) {
        return ParseStatus::Error;
    }
    return ParseStatus::Incomplete;
}

// ============================================================================
// Utility
// ============================================================================

Str http_method_str(HttpMethod m) {
    switch (m) {
        case HttpMethod::GET:
            return {"GET", 3};
        case HttpMethod::POST:
            return {"POST", 4};
        case HttpMethod::PUT:
            return {"PUT", 3};
        case HttpMethod::DELETE:
            return {"DELETE", 6};
        case HttpMethod::PATCH:
            return {"PATCH", 5};
        case HttpMethod::HEAD:
            return {"HEAD", 4};
        case HttpMethod::OPTIONS:
            return {"OPTIONS", 7};
        case HttpMethod::CONNECT:
            return {"CONNECT", 7};
        case HttpMethod::TRACE:
            return {"TRACE", 5};
        case HttpMethod::Unknown:
            return {"UNKNOWN", 7};
    }
    return {"UNKNOWN", 7};
}

}  // namespace rut
