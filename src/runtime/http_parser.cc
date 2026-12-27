#include "rut/runtime/http_parser.h"

#include "runtime/simd/simd.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/route_host.h"
#include "rut/common/trap.h"
#include "rut/runtime/parse_integer.h"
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
    v = 0;
    __builtin_memcpy(&v, p, 4);
    return v;
}

static inline u64 load_u64(const u8* p) {
    u64 v = 0;
    __builtin_memcpy(&v, p, 8);
    return v;
}

static constexpr u32 u32_lit(char a, char b, char c, char d) {
    using Word = u32;  // RUT_32BIT: PROTOCOL 4-byte packed HTTP token word matching load_u32.
    return (range_int{byte_value(a)} + range_int{byte_value(b)}.scaled_by<256>() +
            range_int{byte_value(c)}.scaled_by<65536>() +
            range_int{byte_value(d)}.scaled_by<16777216>())
        .to<Word>();
}

static constexpr u64 u64_lit(const char* s) {
    u64 v = 0;
    for (range_int<0, 8> position;;) {
        // position in [0,7] bounds the shift to [0,56].
        v |= ModularBits<u64>{range_int{byte_value(s[position.index()])}.to_u64()}
                 .shift_left(position.scaled_by<8>())
                 .bits();
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    return v;
}

// ============================================================================
// str_ci_eq — u64 batch comparison
// ============================================================================

// All callers compare a fixed literal after checking the available length.
template <size_t N>
[[nodiscard]] static inline bool str_ci_eq(const u8* a, const char (&b)[N]) {
    constexpr i64 kLength = N - 1;
    constexpr i64 kWords = kLength / 8 * 8;
    constexpr i64 kTail = kLength / 4 * 4;
    constexpr u64 kMask8 = 0x2020202020202020ULL;
    constexpr u32 kMask4 = 0x20202020U;
    const auto* literal = reinterpret_cast<const u8*>(b);
    if constexpr (kWords > 0) {
        range_int<0, kWords + 1> offset;
        while (offset < kWords) {
            range_int<0, kWords - 7> slot;
            if (!slot.try_set(offset.value())) return false;
            if ((load_u64(a + slot.index()) | kMask8) !=
                (load_u64(literal + slot.index()) | kMask8))
                return false;
            offset = slot + range_constant<8>();
        }
    }
    if constexpr (kTail > kWords) {
        if ((load_u32(a + kWords) | kMask4) != (load_u32(literal + kWords) | kMask4)) return false;
    }
    if constexpr (kTail < kLength) {
        range_int<kTail, kLength + 1> tail;
        while (tail < kLength) {
            range_int<kTail, kLength> slot;
            if (!slot.try_set(tail.value())) return false;
            const u64 lhs = a[slot.index()];
            const u64 rhs = literal[slot.index()];
            if ((lhs | 0x20u) != (rhs | 0x20u)) return false;
            tail = slot + range_constant<1>();
        }
    }
    return true;
}

// ============================================================================
// Method parsing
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
static constexpr u16 kCRLF =
    (range_constant<'\r'>() + range_constant<'\n'>().scaled_by<256>()).to<u16>();

// ============================================================================
// Semantic header matching — first-byte + length dispatch
// Avoids str_ci_eq call for most headers.
// ============================================================================

namespace {
using Offset = simd::ScanExtent;
using ScanSlot = range_int<0, UINT32_MAX>;

[[nodiscard]] inline bool is_ows(u8 ch) {
    return ch == ' ' || ch == '\t';
}

[[nodiscard]] inline Offset trim_end(const u8* buf, Offset start, Offset end) {
    while (end > start.value()) {
        const auto previous = end.max(range_constant<1>()) - range_constant<1>();
        if (!is_ows(buf[previous.index()])) break;
        end = previous;
    }
    return end;
}

struct FieldCursor {
    Offset length;
    Offset pos{};

    [[nodiscard]] bool more() const { return pos < length.value(); }
    [[nodiscard]] u8 current(const u8* data) const {
        ScanSlot index;
        if (!index.try_set(pos.value())) RUT_TRAP("HTTP field cursor at maximum endpoint");
        return data[index.index()];
    }
    void advance() { pos = (pos + range_constant<1>()).min(length); }
    template <typename Predicate>
    void skip_while(const u8* data, Predicate predicate) {
        if (!more()) return;
        ScanSlot start;
        if (!start.try_set(pos.value())) RUT_TRAP("HTTP field cursor at maximum endpoint");
        const auto* cursor = data + start.index();
        const auto* end = data + length.index();
        while (cursor != end && predicate(*cursor)) ++cursor;
        if (!pos.try_set(cursor - data)) RUT_TRAP("HTTP field cursor outside scan extent");
    }

    void skip_ows(const u8* data) { skip_while(data, is_ows); }

    // Connection and the legacy chunked flag accept both commas and OWS
    // as separators. Strict Transfer-Encoding classification is separate.
    [[nodiscard]] bool word(const u8* data, Offset* start) {
        skip_while(data, [](u8 ch) { return is_ows(ch) || ch == ','; });
        *start = pos;
        skip_while(data, [](u8 ch) { return !is_ows(ch) && ch != ','; });
        return pos != start->value();
    }

    template <size_t N>
    [[nodiscard]] bool matches(const u8* data, Offset start, const char (&literal)[N]) const {
        constexpr i64 kSize = N - 1;
        if (pos - start != kSize) return false;
        if constexpr (kSize == 0) return true;
        ScanSlot index;
        return index.try_set(start.value()) && str_ci_eq(data + index.index(), literal);
    }
};

static inline bool is_transfer_coding_token_char(u8 c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '!' ||
           c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
           c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

// Classify one complete Transfer-Encoding field. Parameters and duplicate
// fields are deliberately unsupported. The legacy `chunked` bit is parsed
// separately below; HTTP/1 dispatch admits only the classified final-chunked
// subset and rejects unsupported or ambiguous framing before routing.
[[nodiscard]] inline RequestTransferEncoding classify_transfer_encoding(const u8* data,
                                                                        FieldCursor cursor) {
    for (;;) {
        cursor.skip_ows(data);
        const auto start = cursor.pos;
        cursor.skip_while(data, is_transfer_coding_token_char);
        if (cursor.pos == start.value()) return RequestTransferEncoding::Unsupported;
        const bool chunked = cursor.matches(data, start, "chunked");
        cursor.skip_ows(data);
        if (!cursor.more())
            return chunked ? RequestTransferEncoding::FinalChunked
                           : RequestTransferEncoding::Unsupported;
        if (chunked || cursor.current(data) != ',') return RequestTransferEncoding::Unsupported;
        cursor.advance();
    }
}

inline void match_upgrade(const u8* data, FieldCursor cursor, ParsedRequest* req) {
    while (cursor.more()) {
        cursor.skip_ows(data);
        const auto start = cursor.pos;
        cursor.skip_while(data, [](u8 ch) { return ch != ','; });
        const auto end = trim_end(data, start, cursor.pos);
        if (end > start.value()) req->has_upgrade_header = true;
        ScanSlot item;
        if (end - start == 9 && item.try_set(start.value()) &&
            str_ci_eq(data + item.index(), "websocket"))
            req->upgrade_is_websocket = true;
        if (cursor.more()) cursor.advance();
    }
}

template <bool Response, typename Message>
[[nodiscard]] inline bool apply_semantic_header(
    const u8* name, i64 name_len, const u8* value_data, FieldCursor value, Message* msg) {
    const u64 first_byte = name[0];
    const u8 first = bounded_remainder<256>(first_byte | 0x20u).to<u8>();
    if (first == 'c' && name_len == 14 && str_ci_eq(name + 1, "ontent-length")) {
        // The integer parser accepts signs. HTTP Content-Length permits only digits.
        i64 parsed = 0;
        if (!value.more() || value.current(value_data) < '0' || value.current(value_data) > '9' ||
            !parse_integer<true>({reinterpret_cast<const char*>(value_data), value.length},
                                 &parsed))
            return false;
        const auto next = range_int{msg->content_length_count} + range_constant<1>();
        if constexpr (Response) {
            if (msg->has_content_length && msg->content_length != parsed) return false;
            msg->content_length_count = next.min(range_constant<255>()).template to<u8>();
        } else {
            if (!next.to(&msg->content_length_count)) return false;
            if (msg->has_content_length && msg->content_length != parsed) return false;
        }
        msg->content_length = parsed;
        msg->has_content_length = true;
    } else if (first == 'c' && name_len == 10 && str_ci_eq(name + 1, "onnection")) {
        Offset start;
        while (value.word(value_data, &start)) {
            if (value.matches(value_data, start, "close")) {
                msg->connection_close = true;
                msg->keep_alive = false;
                if constexpr (!Response) msg->upgrade = false;
                break;
            }
            if (value.matches(value_data, start, "keep-alive")) {
                if (!msg->connection_close) msg->keep_alive = true;
            } else if constexpr (!Response) {
                if (!msg->connection_close && value.matches(value_data, start, "upgrade"))
                    msg->upgrade = true;
            }
        }
    } else if (first == 't' && name_len == 17 && str_ci_eq(name + 1, "ransfer-encoding")) {
        msg->transfer_encoding = msg->transfer_encoding == RequestTransferEncoding::Unparsed
                                     ? classify_transfer_encoding(value_data, value)
                                     : RequestTransferEncoding::Unsupported;
        Offset start;
        while (value.word(value_data, &start)) {
            if (value.matches(value_data, start, "chunked")) {
                msg->chunked = true;
                break;
            }
        }
    } else if constexpr (!Response) {
        if (first == 'h' && name_len == 4 && str_ci_eq(name + 1, "ost")) {
            const auto next = range_int{msg->host_count} + range_constant<1>();
            msg->host_count = next.min(range_constant<255>()).template to<u8>();
            char normalized[254];
            u16 normalized_len = 0;
            if (!route_host_from_authority(
                    {reinterpret_cast<const char*>(value_data), value.length},
                    normalized,
                    &normalized_len))
                msg->host_invalid = true;
        } else if (first == 'u' && name_len == 7 && str_ci_eq(name + 1, "pgrade")) {
            match_upgrade(value_data, value, msg);
        }
    }
    return true;
}

[[nodiscard]] inline ParseStatus incomplete_or_error(const u8* buf, Offset length) {
    return simd::find_header_end(buf, length, range_constant<0>()) > 0 ? ParseStatus::Error
                                                                       : ParseStatus::Incomplete;
}

template <bool Response, typename Message, typename End>
[[nodiscard]] inline ParseStatus parse_headers(
    const u8* buf, Offset length, Offset pos, Message* msg, End* header_end) {
    range_int<0, __int128_t{kMaxHeaders} + 1> count;
    for (;;) {
        range_int<0, UINT32_MAX - 1> pair_start;
        if (UNLIKELY(!pair_start.try_set_at_most(pos, length - range_constant<2>())))
            return ParseStatus::Incomplete;
        if (buf[pair_start.index()] == '\r') {
            const ScanSlot pair_lf = pair_start + range_constant<1>();
            if (buf[pair_lf.index()] != '\n') return ParseStatus::Error;
            msg->header_count = count.template to<decltype(msg->header_count)>();
            const auto after_pair = pair_start + range_constant<2>();
            if (!after_pair.to(header_end)) return ParseStatus::Error;
            return ParseStatus::Complete;
        }

        const auto name = pos;
        Offset colon;
        if (!colon.try_set(simd::scan_header_name(buf, name, length)))
            return incomplete_or_error(buf, length);
        if (UNLIKELY(colon <= name.value())) return ParseStatus::Error;
        Offset raw;
        if (UNLIKELY(!raw.try_set((colon + range_constant<1>()).value()) || raw >= length.value()))
            return incomplete_or_error(buf, length);
        FieldCursor field{length, raw};
        if (LIKELY(field.current(buf) == ' ')) field.advance();
        field.skip_ows(buf);
        if (UNLIKELY(!field.more())) return incomplete_or_error(buf, length);

        const auto start = field.pos;
        Offset cr;
        if (!cr.try_set(simd::scan_header_value(buf, start, length))) return ParseStatus::Error;
        ScanSlot lf;
        if (UNLIKELY(!lf.try_set_at_most(cr + range_constant<1>(), length - range_constant<1>())))
            return incomplete_or_error(buf, length);
        if (UNLIKELY(buf[lf.index()] != '\n' || cr < start.value())) return ParseStatus::Error;
        const auto end = trim_end(buf, start, cr);
        const auto name_len = colon - name;
        const auto value_len = (end - start).max(range_constant<0>());
        constexpr auto last_byte = range_constant<UINT32_MAX - 1>();
        const auto name_slot = name.min(last_byte);
        const auto value_slot = start.min(last_byte);
        const auto* name_ptr = buf + name_slot.index();
        const auto* value_ptr = buf + value_slot.index();
        const auto slot = count;
        if (LIKELY(count.try_set((slot + range_constant<1>()).value()))) {
            const auto header_slot = slot.min(range_constant<__int128_t{kMaxHeaders} - 1>());
            const auto raw_slot = raw.min(last_byte);
            msg->headers[header_slot.index()] = {
                {reinterpret_cast<const char*>(name_ptr), name_len.value()},
                {reinterpret_cast<const char*>(value_ptr), value_len},
                {reinterpret_cast<const char*>(buf + raw_slot.index()), (cr - raw).value()}};
        } else if constexpr (Response) {
            // Keep applying semantic headers after response storage fills.
            msg->headers_truncated = true;
        } else {
            return ParseStatus::Error;
        }
        if (!apply_semantic_header<Response>(
                name_ptr, name_len.value(), value_ptr, {value_len}, msg))
            return ParseStatus::Error;
        pos = lf + range_constant<1>();
    }
}
}  // namespace

// Single-pass parser: parses method, URI, version, and headers directly
// from the buffer. Returns Incomplete if the buffer does not contain
// enough data. On ambiguous cases (could be incomplete or malformed),
// falls back to find_header_end() to disambiguate.

[[nodiscard]] ParseStatus HttpParser::parse(const u8* buf, i64 input_length, ParsedRequest* req) {
    header_end = 0;  // Clear on entry so stale values are never exposed on Incomplete/Error.
    req->reset();
    Offset scan_length;
    if (UNLIKELY(!scan_length.try_set(input_length) || (input_length != 0 && !buf)))
        return ParseStatus::Error;
    const i64 len = scan_length.value();

    // Quick check: need at least 4 bytes to try method matching.
    if (UNLIKELY(len < 4)) {
        return ParseStatus::Incomplete;
    }

    // Single-pass: parse directly without find_header_end pre-scan.
    // We check bounds at each step and return Incomplete if needed.
    Offset pos;
    // --- Request line: METHOD SP URI SP HTTP/1.x CRLF ---

    // Method — direct pattern match
    const auto method = parse_method_direct(buf, input_length);
    req->method = method.method;
    if (UNLIKELY(req->method == HttpMethod::Unknown)) return incomplete_or_error(buf, scan_length);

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
        const auto uri_start = method.cursor;
        i64 scanned_canon_end = 0;
        simd::ScanExtent uri_end;
        if (!uri_end.try_set(simd::scan_uri(buf, uri_start, scan_length, &scanned_canon_end)))
            return ParseStatus::Error;
        simd::ScanExtent canon_end;
        if (!canon_end.try_set(scanned_canon_end)) return ParseStatus::Error;
        if (UNLIKELY(uri_end.value() >= len)) return incomplete_or_error(buf, scan_length);
        if (UNLIKELY(uri_end.value() <= uri_start.value())) return ParseStatus::Error;
        const i64 uri_length = (uri_end - uri_start).value();
        req->path = {reinterpret_cast<const char*>(buf + uri_start.index()), uri_length};
        for (auto i = ::rut::checked_loop_start(uri_start.value()); i < uri_end.value(); ++i)
            req->target_has_fragment |= buf[i.index()] == '#';
        if (buf[uri_start.index()] == '/') {
            if (UNLIKELY(canon_end.value() < uri_start.value() ||
                         canon_end.value() > uri_end.value()))
                return ParseStatus::Error;
            const i64 canonical_length = (canon_end - uri_start).value();
            req->path_canon = finalize_path_canonical(
                reinterpret_cast<const char*>(buf + uri_start.index()), canonical_length);
        }
        pos = (uri_end + range_constant<1>()).min(scan_length);
    }

    // Version + CRLF
    const auto after_version = pos + range_constant<10>();
    if (UNLIKELY(after_version > len)) return incomplete_or_error(buf, scan_length);
    {
        const auto version = pos.min(range_constant<UINT32_MAX - 10>());
        u64 ver = load_u64(buf + version.index());
        u16 crlf_val = 0;
        __builtin_memcpy(&crlf_val, buf + (version + range_constant<8>()).index(), 2);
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
    const auto status =
        parse_headers<false>(buf, scan_length, after_version.min(scan_length), req, &header_end);
    if (status != ParseStatus::Complete) return status;

    if (req->transfer_encoding == RequestTransferEncoding::Unparsed)
        req->transfer_encoding = RequestTransferEncoding::None;

    // Reject requests with both Content-Length and Transfer-Encoding: chunked
    // to prevent request-smuggling attacks (RFC 7230 §3.3.3).
    if (UNLIKELY(req->chunked && req->has_content_length)) return ParseStatus::Error;

    return ParseStatus::Complete;
}

[[nodiscard]] ParseStatus HttpResponseParser::parse(const u8* buf,
                                                    i64 input_length,
                                                    ParsedResponse* resp) {
    header_end = 0;
    Offset scan_length;
    if (UNLIKELY(!scan_length.try_set(input_length) || (input_length != 0 && !buf)))
        return ParseStatus::Error;
    const i64 len = scan_length.value();

    // The fixed prefix through the third status digit occupies twelve bytes.
    if (UNLIKELY(len < 12)) return ParseStatus::Incomplete;
    resp->reset();

    // Check "HTTP/1." prefix (7 bytes) via u64 load
    {
        u64 ver_prefix = load_u64(buf);
        // Mask off the version digit (byte 7) to check "HTTP/1."
        constexpr u64 kHttpSlash1Dot = u64_lit("HTTP/1.0") & 0x00FFFFFFFFFFFFFFULL;
        if (UNLIKELY((ver_prefix & 0x00FFFFFFFFFFFFFFULL) != kHttpSlash1Dot))
            return ParseStatus::Error;

        u8 ver_digit = buf[7];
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
    if (UNLIKELY(buf[8] != ' ')) return ParseStatus::Error;
    {
        using Digit = range_int<0, 10>;
        Digit hundreds, tens, units;
        if (UNLIKELY(!hundreds.try_set((range_int{buf[9]} - range_constant<'0'>()).value()) ||
                     !tens.try_set((range_int{buf[10]} - range_constant<'0'>()).value()) ||
                     !units.try_set((range_int{buf[11]} - range_constant<'0'>()).value())))
            return ParseStatus::Error;
        const auto code = hundreds.scaled_by<100>() + tens.scaled_by<10>() + units;
        if (UNLIKELY(code.value() < 100 || code.value() > 599)) return ParseStatus::Error;
        resp->status_code = code.to<u16>();
    }

    if (UNLIKELY(len == 12)) return ParseStatus::Incomplete;
    if (buf[12] != ' ' && buf[12] != '\r') return ParseStatus::Error;
    range_int<12, 14> reason = range_constant<12>();
    if (buf[12] == ' ') reason = range_constant<13>();
    FieldCursor line{scan_length, reason};
    // RFC 9112 §4: reason-phrase = 1*( HTAB / SP / VCHAR / obs-text ).
    // Reject bare LF, NUL, other C0 controls, and DEL inside the status line.
    line.skip_while(buf, [](u8 ch) { return ch == '\t' || (ch >= 0x20 && ch != 0x7f); });
    ScanSlot stop;
    if (UNLIKELY(stop.try_set_at_most(line.pos, scan_length - range_constant<1>()) &&
                 buf[stop.index()] != '\r'))
        return ParseStatus::Error;
    ScanSlot lf;
    if (UNLIKELY(
            !lf.try_set_at_most(line.pos + range_constant<1>(), scan_length - range_constant<1>())))
        return ParseStatus::Incomplete;
    if (UNLIKELY(buf[lf.index()] != '\n')) return ParseStatus::Error;
    resp->reason = {reinterpret_cast<const char*>(buf + reason.index()),
                    (line.pos - reason).value()};
    const ParseStatus status =
        parse_headers<true>(buf, scan_length, lf + range_constant<1>(), resp, &header_end);
    if (status != ParseStatus::Complete) return status;
    if (resp->transfer_encoding == RequestTransferEncoding::Unparsed)
        resp->transfer_encoding = RequestTransferEncoding::None;
    return ParseStatus::Complete;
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
