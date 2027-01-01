#pragma once

#include "rut/common/types.h"

namespace rut {

// --- HTTP method enum (0..8 for known methods, 255 for unknown) ---
enum class HttpMethod : u8 {
    GET = 0,
    POST = 1,
    PUT = 2,
    DELETE = 3,
    PATCH = 4,
    HEAD = 5,
    OPTIONS = 6,
    CONNECT = 7,
    TRACE = 8,
    Unknown = 255,
};

enum class HttpVersion : u8 {
    Http10 = 0,
    Http11 = 1,
    Unknown = 255,
};

// Conservative request Transfer-Encoding framing classification. HTTP/1
// dispatch rejects unsupported or ambiguous framing before routing; HTTP/1.0
// does not admit Transfer-Encoding even when the final coding is chunked.
enum class RequestTransferEncoding : u8 {
    Unparsed,
    None,
    FinalChunked,
    Unsupported,
};

// A single HTTP header: name + value, both non-owning views into recv_buf.
struct Header {
    Str name;
    Str value;
    // Complete wire value after the colon, before semantic OWS trimming.
    // `value` remains the historical trimmed semantic view.
    Str raw_value;
};

// Maximum headers we store per request. Beyond this, parsing returns error.
static constexpr u64 kMaxHeaders = 128;
static_assert(kMaxHeaders < 255, "request Content-Length count must fit in u8");

// Result of an incremental parse call.
enum class ParseStatus : u8 {
    Complete,    // Full request-line + headers parsed; body may follow.
    Incomplete,  // Need more data — call parse() again after next recv.
    Error,       // Malformed request — close connection.
};

// Parsed HTTP request — all Str fields point into the original recv buffer.
// Zero-copy: no allocations, no memcpy for method/path/headers.
struct ParsedRequest {
    HttpMethod method;
    Str path;        // raw URI as parsed, e.g. "/api/users?id=1#frag"
    Str path_canon;  // canonical path for routing — leading '/' and any
                     // trailing '/' stripped; bytes after first '?' or
                     // '#' excluded. Free byproduct of the URI SIMD scan;
                     // RouteConfig::match_canonical consumes this directly.
    HttpVersion version;

    Header headers[kMaxHeaders];
    u32 header_count;

    i64 content_length;  // From Content-Length header, 0 if absent.
    bool keep_alive;     // Derived from Connection header + HTTP version.
    bool chunked;        // Transfer-Encoding: chunked
    RequestTransferEncoding transfer_encoding;
    bool has_content_length;    // True if Content-Length header was seen.
    u8 content_length_count;    // Number of successfully parsed Content-Length fields.
    u8 host_count;              // Number of Host headers seen (saturates at 255).
    bool host_invalid;          // True if any Host header was empty or failed authority grammar.
    bool upgrade;               // Connection: upgrade token present
    bool has_upgrade_header;    // Upgrade: header present (both required for a
                                // valid upgrade — Connection is hop-by-hop alone)
    bool upgrade_is_websocket;  // the Upgrade: token is specifically "websocket"
    bool connection_close;      // a Connection: close token was seen (sticky across
                                // duplicate Connection fields — suppresses upgrade)
    // Full raw request-target witness. Unlike path_canon and Connection::req_path,
    // this is computed before any canonicalization or bounded copy, so a '#'
    // after a long query remains visible to exact-route safety checks.
    bool target_has_fragment;

    void reset() {
        method = HttpMethod::Unknown;
        path = {nullptr, 0};
        path_canon = {nullptr, 0};
        version = HttpVersion::Unknown;
        header_count = 0;
        content_length = 0;
        keep_alive = false;
        chunked = false;
        transfer_encoding = RequestTransferEncoding::Unparsed;
        has_content_length = false;
        content_length_count = 0;
        host_count = 0;
        host_invalid = false;
        upgrade = false;
        has_upgrade_header = false;
        upgrade_is_websocket = false;
        connection_close = false;
        target_has_fragment = false;
    }
};

[[nodiscard]] inline bool request_content_length_identity_is_valid(bool has_content_length,
                                                                   u8 content_length_count,
                                                                   i64 content_length) {
    return has_content_length ? content_length >= 0 && content_length_count != 0 &&
                                    content_length_count <= kMaxHeaders
                              : content_length_count == 0 && content_length == 0;
}

[[nodiscard]] inline bool request_content_length_identity_is_valid(const ParsedRequest& request) {
    return request_content_length_identity_is_valid(
        request.has_content_length, request.content_length_count, request.content_length);
}

// Incremental HTTP/1.x request parser.
//
// Usage:
//   HttpParser parser;
//   parser.reset();
//   // On each recv:
//   ParseStatus s = parser.parse(buf, len, &request);
//   if (s == ParseStatus::Complete) { /* headers done, body at buf + parser.header_end */ }
//   if (s == ParseStatus::Incomplete) { /* wait for more data */ }
//   if (s == ParseStatus::Error) { /* 400, close connection */ }
//
// Design: single-pass, always starts from buf[0]. Each call is a full
// reparse of the provided buffer. On Complete, `header_end` is the offset
// past the final \r\n\r\n (first body byte).
struct HttpParser {
    u32 header_end;  // Set on Complete: offset of first body byte.

    void reset() { header_end = 0; }

    // Parse request-line + headers from buf[0..len).
    // On Complete, populates `req` and sets `header_end`.
    [[nodiscard]] ParseStatus parse(const u8* buf, i64 len, ParsedRequest* req);
};

// Parsed HTTP response — all Str fields point into the original recv buffer.
// Zero-copy: no allocations, no memcpy for headers.
struct ParsedResponse {
    HttpVersion version;
    Str reason;
    u16 status_code;  // 100-599
    u32 header_count;
    Header headers[kMaxHeaders];
    i64 content_length;
    bool has_content_length;
    u8 content_length_count;
    bool chunked;
    RequestTransferEncoding transfer_encoding;
    bool keep_alive;        // HTTP/1.1 default true, HTTP/1.0 default false
    bool connection_close;  // explicit Connection: close
    // True if the response carried more than kMaxHeaders header fields, so
    // headers[] holds only the first kMaxHeaders. Semantic headers are still
    // applied for all of them, but a consumer that scans the stored array (e.g.
    // the h2 proxy's hop-by-hop filter) can't see the dropped tail and should
    // treat the response as untrustworthy. header_count alone can't signal this:
    // it saturates at kMaxHeaders, so exactly-full and truncated look identical.
    bool headers_truncated;

    void reset() {
        version = HttpVersion::Unknown;
        reason = {nullptr, 0};
        status_code = 0;
        header_count = 0;
        content_length = 0;
        has_content_length = false;
        content_length_count = 0;
        chunked = false;
        transfer_encoding = RequestTransferEncoding::Unparsed;
        keep_alive = true;  // HTTP/1.1 default
        connection_close = false;
        headers_truncated = false;
    }
};

// Incremental HTTP/1.x response parser.
//
// Usage:
//   HttpResponseParser parser;
//   parser.reset();
//   ParseStatus s = parser.parse(buf, len, &resp);
//   if (s == ParseStatus::Complete) { /* headers done, body at buf + parser.header_end */ }
//   if (s == ParseStatus::Incomplete) { /* wait for more data */ }
//   if (s == ParseStatus::Error) { /* 502, close connection */ }
struct HttpResponseParser {
    u32 header_end;  // Set on Complete: offset of first body byte.

    void reset() { header_end = 0; }

    // Parse response status-line + headers from buf[0..len).
    // On Complete, populates `resp` and sets `header_end`.
    [[nodiscard]] ParseStatus parse(const u8* buf, i64 len, ParsedResponse* resp);
};

// --- Utility ---

// Convert HttpMethod enum to string (for logging/responses).
Str http_method_str(HttpMethod m);

}  // namespace rut
