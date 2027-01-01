#include "rut/common/checked_index_range.h"
#include "rut/common/exact_path_view.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/uri_normalize.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/request_body_override.h"
#include "rut/runtime/simd/simd.h"
#include "test_buffer.h"
#include <string>

#include <string.h>

using namespace rut;

// ============================================================================
// Helpers
// ============================================================================

static ParseStatus parse_one(const char* raw, ParsedRequest* req, HttpParser* parser) {
    parser->reset();
    auto len = static_cast<u32>(__builtin_strlen(raw));
    return parser->parse(reinterpret_cast<const u8*>(raw), len, req);
}

// Parse from raw bytes (for embedded NUL / escape sequences).
static ParseStatus parse_raw(const u8* raw, u32 len, ParsedRequest* req, HttpParser* parser) {
    parser->reset();
    return parser->parse(raw, len, req);
}

// Feed data byte-by-byte, calling parse() after each byte.
// Returns final status.
static ParseStatus parse_incremental(const u8* raw,
                                     i64 len,
                                     ParsedRequest* req,
                                     HttpParser* parser) {
    parser->reset();
    for (range_int<0, kI64ExclusiveEnd> i; i < len;) {
        ++i;
        ParseStatus s = parser->parse(raw, i.value(), req);
        if (s != ParseStatus::Incomplete) return s;
    }
    return ParseStatus::Incomplete;
}

// Check if a header with given name exists and return its value.
static bool find_header(const ParsedRequest& req, const char* name, Str* out_value) {
    const size_t name_len = __builtin_strlen(name);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
        if (req.headers[i.index()].name.len.value() == name_len &&
            __builtin_memcmp(req.headers[i.index()].name.ptr, name, name_len) == 0) {
            *out_value = req.headers[i.index()].value;
            return true;
        }
    }
    return false;
}

TEST(Util, FindHeaderEndHandlesShortAndResumedSpans) {
    CHECK_EQ(simd::find_header_end(nullptr, range_constant<0>(), range_constant<0>()), 0);
    constexpr u8 wire[] = "abcdefghijklmnop\r\n\r\nbody";
    for (const auto length : ::safecpp::checked_index_range<20>::constant<20>())
        CHECK_EQ(
            simd::find_header_end(wire, range_int{length.to<::safecpp::u8>()}, range_constant<0>()),
            0);
    CHECK_EQ(simd::find_header_end(wire, range_constant<20>(), range_constant<0>()), 20);
    CHECK_EQ(simd::find_header_end(wire, range_constant<24>(), range_constant<19>()), 20);
    CHECK_EQ(simd::find_header_end(wire, range_constant<24>(), range_constant<24>()), 0);
}

TEST(Util, ScanHeaderNameUsesSignedInvalidSentinel) {
    constexpr u8 good[] = "abcdefghijklmnop: value";
    constexpr u8 bad[] = "abcdefghijklmn p: value";
    CHECK_EQ(simd::scan_header_name(nullptr, range_constant<0>(), range_constant<0>()), -1);
    CHECK_EQ(simd::scan_header_name(good, range_constant<0>(), range_constant<16>()), -1);
    CHECK_EQ(simd::scan_header_name(good, range_constant<0>(), range_constant<17>()), 16);
    CHECK_EQ(simd::scan_header_name(good, range_constant<16>(), range_constant<17>()), 16);
    CHECK_EQ(simd::scan_header_name(bad, range_constant<0>(), range_constant<17>()), -1);
}

TEST(Util, ScanHeaderValueUsesSignedInvalidSentinel) {
    constexpr u8 good[] = "abcdefghijklmnop\r";
    constexpr u8 bad[] = "abcdefghijklmn\001p\r";
    CHECK_EQ(simd::scan_header_value(nullptr, range_constant<0>(), range_constant<0>()), 0);
    CHECK_EQ(simd::scan_header_value(good, range_constant<0>(), range_constant<16>()), 16);
    CHECK_EQ(simd::scan_header_value(good, range_constant<0>(), range_constant<17>()), 16);
    CHECK_EQ(simd::scan_header_value(good, range_constant<16>(), range_constant<17>()), 16);
    CHECK_EQ(simd::scan_header_value(bad, range_constant<0>(), range_constant<17>()), -1);
}

TEST(Util, ScanUriPreservesCanonicalOutputOnInvalidByte) {
    constexpr u8 invalid[] = "/hello\001bad rest";
    i64 canonical = 91;
    CHECK_EQ(simd::scan_uri(
                 invalid, range_constant<0>(), range_constant<sizeof(invalid) - 1>(), &canonical),
             -1);
    CHECK_EQ(canonical, 91);
    constexpr u8 valid[] = "/abcdefghijklmnop?q=x rest";
    CHECK_EQ(
        simd::scan_uri(valid, range_constant<0>(), range_constant<sizeof(valid) - 1>(), &canonical),
        21);
    CHECK_EQ(canonical, 17);
}

TEST(Util, ScanUriNoSpaceReturnsEnd) {
    const u8 uri[] = "/hello/world?mode=fast";
    i64 canon_end = -1;
    CHECK_EQ(
        simd::scan_uri(uri, range_constant<0>(), range_constant<sizeof(uri) - 1>(), &canon_end),
        range_constant<sizeof(uri) - 1>().value());
    CHECK_EQ(canon_end, 12u);
}

TEST(Util, ScanUriNoSpaceWithoutQueryReturnsEnd) {
    const u8 uri[] = "/hello/world";
    i64 canon_end = -1;
    constexpr auto len = range_constant<sizeof(uri) - 1>();
    CHECK_EQ(simd::scan_uri(uri, range_constant<0>(), len, &canon_end), len.value());
    CHECK_EQ(canon_end, len.value());
}

// ============================================================================
// Test vector structures for data-driven tests
// ============================================================================

struct ValidRequestVec {
    const char* name;
    const char* raw;
    HttpMethod method;
    const char* path;
    HttpVersion version;
    u32 header_count;
    u32 content_length;
    bool keep_alive;
    bool chunked;
};

struct InvalidRequestVec {
    const char* name;
    const u8* raw;
    u32 len;
};

// Convenience macro for invalid test vectors with string literals
#define INVALID_STR(name_str, raw_str) \
    {name_str, reinterpret_cast<const u8*>(raw_str), static_cast<u32>(sizeof(raw_str) - 1)}

// ============================================================================
// Valid request corpus — ported from llhttp sample.md, method.md, uri.md,
// connection.md, content-length.md
// ============================================================================

static const ValidRequestVec kValidRequests[] = {
    // --- sample.md ---
    {"simple_options",
     "OPTIONS /url HTTP/1.1\r\nHeader1: Value1\r\nHeader2:\tValue2\r\n\r\n",
     HttpMethod::OPTIONS,
     "/url",
     HttpVersion::Http11,
     2,
     0,
     true,
     false},

    {"head_method",
     "HEAD /url HTTP/1.1\r\n\r\n",
     HttpMethod::HEAD,
     "/url",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"curl_get",
     "GET /test HTTP/1.1\r\n"
     "User-Agent: curl/7.18.0 (i486-pc-linux-gnu) libcurl/7.18.0 OpenSSL/0.9.8g zlib/1.2.3.3 "
     "libidn/1.1\r\n"
     "Host: 0.0.0.0=5000\r\n"
     "Accept: */*\r\n"
     "\r\n",
     HttpMethod::GET,
     "/test",
     HttpVersion::Http11,
     3,
     0,
     true,
     false},

    {"firefox_get",
     "GET /favicon.ico HTTP/1.1\r\n"
     "Host: 0.0.0.0=5000\r\n"
     "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9) Gecko/2008061015 Firefox/3.0\r\n"
     "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
     "Accept-Language: en-us,en;q=0.5\r\n"
     "Accept-Encoding: gzip,deflate\r\n"
     "Accept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.7\r\n"
     "Keep-Alive: 300\r\n"
     "Connection: keep-alive\r\n"
     "\r\n",
     HttpMethod::GET,
     "/favicon.ico",
     HttpVersion::Http11,
     8,
     0,
     true,
     false},

    {"dumbpack",
     "GET /dumbpack HTTP/1.1\r\naaaaaaaaaaaaa:++++++++++\r\n\r\n",
     HttpMethod::GET,
     "/dumbpack",
     HttpVersion::Http11,
     1,
     0,
     true,
     false},

    {"no_headers_no_body",
     "GET /get_no_headers_no_body/world HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "/get_no_headers_no_body/world",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"one_header_no_body",
     "GET /get_one_header_no_body HTTP/1.1\r\nAccept: */*\r\n\r\n",
     HttpMethod::GET,
     "/get_one_header_no_body",
     HttpVersion::Http11,
     1,
     0,
     true,
     false},

    {"apache_bench_get",
     "GET /test HTTP/1.0\r\n"
     "Host: 0.0.0.0:5000\r\n"
     "User-Agent: ApacheBench/2.3\r\n"
     "Accept: */*\r\n"
     "\r\n",
     HttpMethod::GET,
     "/test",
     HttpVersion::Http10,
     3,
     0,
     false,
     false},

    // --- method.md ---
    {"connect_request",
     "CONNECT 0-home0.netscape.com:443 HTTP/1.0\r\n"
     "User-agent: Mozilla/1.1N\r\n"
     "Proxy-authorization: basic aGVsbG86d29ybGQ=\r\n"
     "\r\n",
     HttpMethod::CONNECT,
     "0-home0.netscape.com:443",
     HttpVersion::Http10,
     2,
     0,
     false,
     false},

    {"connect_caps",
     "CONNECT HOME0.NETSCAPE.COM:443 HTTP/1.0\r\n"
     "User-agent: Mozilla/1.1N\r\n"
     "Proxy-authorization: basic aGVsbG86d29ybGQ=\r\n"
     "\r\n",
     HttpMethod::CONNECT,
     "HOME0.NETSCAPE.COM:443",
     HttpVersion::Http10,
     2,
     0,
     false,
     false},

    {"connect_body",
     "CONNECT foo.bar.com:443 HTTP/1.0\r\n"
     "User-agent: Mozilla/1.1N\r\n"
     "Proxy-authorization: basic aGVsbG86d29ybGQ=\r\n"
     "Content-Length: 10\r\n"
     "\r\n",
     HttpMethod::CONNECT,
     "foo.bar.com:443",
     HttpVersion::Http10,
     3,
     10,
     false,
     false},

    {"patch_request",
     "PATCH /file.txt HTTP/1.1\r\n"
     "Host: www.example.com\r\n"
     "Content-Type: application/example\r\n"
     "If-Match: \"e0023aa4e\"\r\n"
     "Content-Length: 10\r\n"
     "\r\n",
     HttpMethod::PATCH,
     "/file.txt",
     HttpVersion::Http11,
     4,
     10,
     true,
     false},

    {"trace_request",
     "TRACE /path HTTP/1.1\r\n\r\n",
     HttpMethod::TRACE,
     "/path",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    // --- uri.md ---
    {"uri_quotes",
     "GET /with_\"lovely\"_quotes?foo=\"bar\" HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "/with_\"lovely\"_quotes?foo=\"bar\"",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_double_question_mark",
     "GET /test.cgi?foo=bar?baz HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "/test.cgi?foo=bar?baz",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_host_query",
     "GET http://hypnotoad.org?hail=all HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "http://hypnotoad.org?hail=all",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_host_port_query",
     "GET http://hypnotoad.org:1234?hail=all HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "http://hypnotoad.org:1234?hail=all",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_pipe",
     "GET /test.cgi?query=| HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "/test.cgi?query=|",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_host_port",
     "GET http://hypnotoad.org:1234 HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "http://hypnotoad.org:1234",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_fragment",
     "GET /forums/1/topics/2375?page=1#posts-17408 HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "/forums/1/topics/2375?page=1#posts-17408",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    {"uri_underscore_host",
     "CONNECT home_0.netscape.com:443 HTTP/1.0\r\n"
     "User-agent: Mozilla/1.1N\r\n"
     "Proxy-authorization: basic aGVsbG86d29ybGQ=\r\n"
     "\r\n",
     HttpMethod::CONNECT,
     "home_0.netscape.com:443",
     HttpVersion::Http10,
     2,
     0,
     false,
     false},

    {"uri_basic_auth",
     "GET http://a%12:b!&*$@hypnotoad.org:1234/toto HTTP/1.1\r\n\r\n",
     HttpMethod::GET,
     "http://a%12:b!&*$@hypnotoad.org:1234/toto",
     HttpVersion::Http11,
     0,
     0,
     true,
     false},

    // --- connection.md ---
    {"conn_keep_alive",
     "PUT /url HTTP/1.1\r\nConnection: keep-alive\r\n\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     1,
     0,
     true,
     false},

    {"conn_close",
     "PUT /url HTTP/1.1\r\nConnection: close\r\n\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     1,
     0,
     false,
     false},

    {"conn_upgrade",
     "PUT /url HTTP/1.1\r\n"
     "Connection: upgrade\r\n"
     "Upgrade: ws\r\n"
     "\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     2,
     0,
     true,
     false},

    {"conn_upgrade_content",
     "PUT /url HTTP/1.1\r\n"
     "Connection: upgrade\r\n"
     "Content-Length: 4\r\n"
     "Upgrade: ws\r\n"
     "\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     3,
     4,
     true,
     false},

    {"websocket_upgrade",
     "GET /demo HTTP/1.1\r\n"
     "Host: example.com\r\n"
     "Connection: Upgrade\r\n"
     "Sec-WebSocket-Key2: 12998 5 Y3 1  .P00\r\n"
     "Sec-WebSocket-Protocol: sample\r\n"
     "Upgrade: WebSocket\r\n"
     "Sec-WebSocket-Key1: 4 @1  46546xW%0l 1 5\r\n"
     "Origin: http://example.com\r\n"
     "\r\n",
     HttpMethod::GET,
     "/demo",
     HttpVersion::Http11,
     7,
     0,
     true,
     false},

    {"upgrade_post",
     "POST /demo HTTP/1.1\r\n"
     "Host: example.com\r\n"
     "Connection: Upgrade\r\n"
     "Upgrade: HTTP/2.0\r\n"
     "Content-Length: 15\r\n"
     "\r\n",
     HttpMethod::POST,
     "/demo",
     HttpVersion::Http11,
     4,
     15,
     true,
     false},

    // --- content-length.md ---
    {"cl_with_zeroes",
     "PUT /url HTTP/1.1\r\nContent-Length: 003\r\n\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     1,
     3,
     true,
     false},

    {"cl_with_followup",
     "PUT /url HTTP/1.1\r\nContent-Length: 003\r\nOhai: world\r\n\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     2,
     3,
     true,
     false},

    {"cl_funky_case",
     "GET /get_funky_content_length_body_hello HTTP/1.0\r\nconTENT-Length: 5\r\n\r\n",
     HttpMethod::GET,
     "/get_funky_content_length_body_hello",
     HttpVersion::Http10,
     1,
     5,
     false,
     false},

    {"cl_spaces_surrounding",
     "POST / HTTP/1.1\r\nContent-Length:  42 \r\n\r\n",
     HttpMethod::POST,
     "/",
     HttpVersion::Http11,
     1,
     42,
     true,
     false},

    // --- transfer-encoding.md ---
    {"te_chunked",
     "POST /chunked HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
     HttpMethod::POST,
     "/chunked",
     HttpVersion::Http11,
     1,
     0,
     true,
     true},

    // --- Multi-value Connection header ---
    {"conn_multi_tokens",
     "PUT /url HTTP/1.1\r\nConnection: close, token, upgrade, token, keep-alive\r\n\r\n",
     HttpMethod::PUT,
     "/url",
     HttpVersion::Http11,
     1,
     0,
     false,  // close is sticky — overrides subsequent keep-alive
     false},

    // --- Realistic requests ---
    {"post_form",
     "POST /login HTTP/1.1\r\n"
     "Host: example.com\r\n"
     "Content-Type: application/x-www-form-urlencoded\r\n"
     "Content-Length: 27\r\n"
     "Connection: close\r\n"
     "\r\n",
     HttpMethod::POST,
     "/login",
     HttpVersion::Http11,
     4,
     27,
     false,
     false},

    {"post_json",
     "POST /api/data HTTP/1.1\r\n"
     "Host: api.example.com\r\n"
     "Content-Type: application/json\r\n"
     "Content-Length: 100\r\n"
     "\r\n",
     HttpMethod::POST,
     "/api/data",
     HttpVersion::Http11,
     3,
     100,
     true,
     false},

    {"delete_resource",
     "DELETE /api/users/42 HTTP/1.1\r\n"
     "Host: api.example.com\r\n"
     "Authorization: Bearer token123\r\n"
     "\r\n",
     HttpMethod::DELETE,
     "/api/users/42",
     HttpVersion::Http11,
     2,
     0,
     true,
     false},

    {"options_cors",
     "OPTIONS /api/data HTTP/1.1\r\n"
     "Host: api.example.com\r\n"
     "Origin: http://frontend.example.com\r\n"
     "Access-Control-Request-Method: POST\r\n"
     "Access-Control-Request-Headers: Content-Type\r\n"
     "\r\n",
     HttpMethod::OPTIONS,
     "/api/data",
     HttpVersion::Http11,
     4,
     0,
     true,
     false},

    {"get_many_headers",
     "GET /complex HTTP/1.1\r\n"
     "Host: example.com\r\n"
     "Accept: text/html\r\n"
     "Accept-Language: en-US,en;q=0.9\r\n"
     "Accept-Encoding: gzip, deflate, br\r\n"
     "Cache-Control: no-cache\r\n"
     "Pragma: no-cache\r\n"
     "Cookie: session=abc123; theme=dark\r\n"
     "Referer: http://example.com/page\r\n"
     "X-Forwarded-For: 192.168.1.1\r\n"
     "X-Request-ID: req-001\r\n"
     "\r\n",
     HttpMethod::GET,
     "/complex",
     HttpVersion::Http11,
     10,
     0,
     true,
     false},
};

static constexpr u32 kNumValidRequests = sizeof(kValidRequests) / sizeof(kValidRequests[0]);

// ============================================================================
// Invalid request corpus — ported from llhttp invalid.md, content-length.md
// ============================================================================

// Helper: build invalid vector from string literal (auto-strlen)
static const char* const kInvalidRequestStrs[] = {
    // invalid.md: ICE protocol
    "GET /music/sweet/music ICE/1.0\r\nHost: example.com\r\n\r\n",
    // invalid.md: IHTTP
    "GET /music/sweet/music IHTTP/1.0\r\nHost: example.com\r\n\r\n",
    // invalid.md: RTSP protocol with PUT
    "PUT /music/sweet/music RTSP/1.0\r\nHost: example.com\r\n\r\n",
    // invalid.md: invalid header token @
    "GET / HTTP/1.1\r\nFo@: Failure\r\n\r\n",
    // invalid.md: invalid header token \x01
    "GET / HTTP/1.1\r\nFoo\x01test: Bar\r\n\r\n",
    // invalid.md: empty header name (colon first)
    "GET / HTTP/1.1\r\n: Bar\r\n\r\n",
    // invalid.md: invalid HTTP version 5.6
    "GET / HTTP/5.6\r\n\r\n",
    // invalid.md: space before header
    "GET / HTTP/1.1\r\n Host: foo\r\n\r\n",
    // content-length.md: overflow
    "PUT /url HTTP/1.1\r\nContent-Length: 1000000000000000000000\r\n\r\n",
    // content-length.md: spaces in middle "4 2"
    "POST / HTTP/1.1\r\nContent-Length: 4 2\r\n\r\n",
    // content-length.md: spaces "13 37"
    "POST / HTTP/1.1\r\nContent-Length: 13 37\r\n\r\n",
    // invalid method
    "FOOBAR / HTTP/1.1\r\n\r\n",
    // no version
    "GET /\r\n\r\n",
    // HTTP/2.0 version
    "GET / HTTP/2.0\r\n\r\n",
    // HTTP/0.9 version
    "GET / HTTP/0.9\r\n\r\n",
    // empty method
    " / HTTP/1.1\r\n\r\n",
    // control char in URI
    "GET /\x01path HTTP/1.1\r\n\r\n",
    // control char in header name
    "GET / HTTP/1.1\r\nBad\x01Name: value\r\n\r\n",
    // header name with space
    "GET / HTTP/1.1\r\nBad Name: value\r\n\r\n",
    // Content-Length negative
    "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
    // Content-Length not a number
    "POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
    // Content-Length overflow i64
    "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n",
    // Missing URI (double space)
    "GET  HTTP/1.1\r\n\r\n",
    // Truncated version string
    "GET / HTTP/1.\r\n\r\n",
    // Missing HTTP prefix
    "GET / XTTP/1.1\r\n\r\n",
    // version with letters
    "GET / HTTP/a.b\r\n\r\n",
    // Tab in method
    "GE\tT / HTTP/1.1\r\n\r\n",
    // Only method, no path
    "GET\r\n\r\n",
    // Header value with NUL
    // (can't embed \x00 in string literal, handled separately below)
    // ANNOUNCE (not a valid HTTP method)
    "ANNOUNCE /test HTTP/1.0\r\n\r\n",
    // REPORT (not a valid HTTP method for our parser)
    "REPORT /test HTTP/1.1\r\n\r\n",
    // M-SEARCH (not a valid HTTP method for our parser)
    "M-SEARCH * HTTP/1.1\r\n\r\n",
    // PURGE (not a valid HTTP method for our parser)
    "PURGE /file.txt HTTP/1.1\r\n\r\n",
    // SEARCH (not a valid HTTP method for our parser)
    "SEARCH / HTTP/1.1\r\n\r\n",
    // LINK (not a valid HTTP method for our parser)
    "LINK /images/my_dog.jpg HTTP/1.1\r\n\r\n",
    // UNLINK (not a valid HTTP method for our parser)
    "UNLINK /images/my_dog.jpg HTTP/1.1\r\n\r\n",
    // SOURCE (not a valid HTTP method for our parser)
    "SOURCE /music HTTP/1.1\r\n\r\n",
    // QUERY (not a valid HTTP method for our parser)
    "QUERY /contacts HTTP/1.1\r\n\r\n",
    // PRI (not a valid HTTP method)
    "PRI * HTTP/1.1\r\n\r\n",
    // MKCOL → MKCOLA mismatch
    "MKCOLA / HTTP/1.1\r\n\r\n",
};

static constexpr u32 kNumInvalidStrs = sizeof(kInvalidRequestStrs) / sizeof(kInvalidRequestStrs[0]);

// ============================================================================
// TEST SUITE 1: Valid request corpus
// ============================================================================

TEST(Corpus, ValidRequests) {
    HttpParser parser;
    ParsedRequest req;

    for (::safecpp::range_int<0, __int128_t{kNumValidRequests} + 1> i; i < kNumValidRequests; ++i) {
        const auto& v = kValidRequests[i.index()];
        auto s = parse_one(v.raw, &req, &parser);

        if (s != ParseStatus::Complete) {
            rut::test::out("  FAIL vector: ");
            rut::test::out(v.name);
            rut::test::out(" (expected Complete)\n");
        }
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(static_cast<u8>(req.method), static_cast<u8>(v.method));

        // Check path
        const auto path_len = __builtin_strlen(v.path);
        if (!req.path.eq(Str{v.path, path_len})) {
            rut::test::out("  FAIL vector: ");
            rut::test::out(v.name);
            rut::test::out(" (path mismatch)\n");
        }
        CHECK(req.path.eq(Str{v.path, path_len}));

        CHECK_EQ(static_cast<u8>(req.version), static_cast<u8>(v.version));
        CHECK_EQ(req.header_count, v.header_count);
        CHECK_EQ(req.content_length, v.content_length);
        CHECK_EQ(req.keep_alive, v.keep_alive);
        CHECK_EQ(req.chunked, v.chunked);
    }
}

// ============================================================================
// TEST SUITE 2: Invalid request corpus
// ============================================================================

TEST(Corpus, InvalidRequests) {
    HttpParser parser;
    ParsedRequest req;

    for (::safecpp::range_int<0, __int128_t{kNumInvalidStrs} + 1> i; i < kNumInvalidStrs; ++i) {
        auto len = ::rut::test::checked_test_integer<unsigned>(
            __builtin_strlen(kInvalidRequestStrs[i.index()]));
        auto s = parse_raw(
            reinterpret_cast<const u8*>(kInvalidRequestStrs[i.index()]), len, &req, &parser);
        if (s != ParseStatus::Error) {
            rut::test::out("  FAIL invalid[");
            rut::test::out_int(test::checked_test_integer<int>(i.to<unsigned>()));
            rut::test::out("] expected Error\n");
        }
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
    }
}

// Control char in header value (can't use string literal due to \x00 truncation)
TEST(Corpus, InvalidControlCharHeaderValue) {
    HttpParser parser;
    ParsedRequest req;

    const u8 raw[] =
        "GET / HTTP/1.1\r\n"
        "Host: bad\x01value\r\n"
        "\r\n";
    auto s = parse_raw(raw, sizeof(raw) - 1, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// A valid upgrade needs BOTH Connection: upgrade AND an Upgrade header — the
// Connection token alone (hop-by-hop) must not gate the WebSocket 101 tunnel.
TEST(Corpus, ConnectionUpgradeSetsFlag) {
    HttpParser parser;
    ParsedRequest req;
    const u8 up[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(up, sizeof(up) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(req.upgrade);
    CHECK(req.has_upgrade_header);    // gate = upgrade && has_upgrade_header
    CHECK(req.upgrade_is_websocket);  // the token is specifically "websocket"

    // A non-WebSocket upgrade (e.g. h2c) sets has_upgrade_header but NOT upgrade_is_websocket,
    // so terminate mode won't arm on it.
    parser.reset();
    req.reset();
    const u8 h2c[] = "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(h2c, sizeof(h2c) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_upgrade_header);
    CHECK(!req.upgrade_is_websocket);

    // "websocket" later in a comma-separated Upgrade list is still detected.
    parser.reset();
    req.reset();
    const u8 list[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c, websocket\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(list, sizeof(list) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_upgrade_header);
    CHECK(req.upgrade_is_websocket);

    // Connection: upgrade with NO Upgrade header → not a valid upgrade.
    parser.reset();
    req.reset();
    const u8 conn_only[] = "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(conn_only, sizeof(conn_only) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(req.upgrade);
    CHECK(!req.has_upgrade_header);

    // "close, upgrade" is contradictory — close clears the upgrade intent.
    parser.reset();
    req.reset();
    const u8 close_up[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade, close\r\nUpgrade: websocket\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(close_up, sizeof(close_up) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.upgrade);  // close wins
    CHECK(!req.keep_alive);

    // close split into a separate Connection field still suppresses upgrade.
    parser.reset();
    req.reset();
    const u8 split[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: close\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(split, sizeof(split) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.upgrade);  // close is sticky across Connection fields

    // An empty / whitespace-only Upgrade header requests no protocol.
    parser.reset();
    req.reset();
    const u8 empty_up[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade:  \r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(empty_up, sizeof(empty_up) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(req.upgrade);
    CHECK(!req.has_upgrade_header);  // empty Upgrade value → not a valid upgrade

    parser.reset();
    req.reset();
    const u8 normal[] = "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n";
    REQUIRE_EQ(static_cast<u8>(parse_raw(normal, sizeof(normal) - 1, &req, &parser)),
               static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.upgrade);
    CHECK(!req.has_upgrade_header);
}

// ============================================================================
// TEST SUITE 3: Incremental parsing — feed byte-by-byte for every valid vector
// ============================================================================

TEST(Incremental, ValidByteByByte) {
    HttpParser parser;
    ParsedRequest req;

    for (::safecpp::range_int<0, __int128_t{kNumValidRequests} + 1> i; i < kNumValidRequests; ++i) {
        const auto& v = kValidRequests[i.index()];
        auto len = static_cast<u32>(__builtin_strlen(v.raw));
        auto s = parse_incremental(reinterpret_cast<const u8*>(v.raw), len, &req, &parser);
        if (s != ParseStatus::Complete) {
            rut::test::out("  FAIL incremental: ");
            rut::test::out(v.name);
            rut::test::out("\n");
        }
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(static_cast<u8>(req.method), static_cast<u8>(v.method));
    }
}

// ============================================================================
// TEST SUITE 4: Split at every position for valid vectors
// (Feed first N bytes, then full buffer — tests incremental reparse)
// ============================================================================

TEST(Split, ValidSplitAtEveryPosition) {
    HttpParser parser;
    ParsedRequest req;
    u32 tested = 0;

    // Test first 10 vectors (each generates len-1 sub-tests)
    u32 limit = kNumValidRequests < 10 ? kNumValidRequests : 10;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < limit; ++i) {
        const auto& v = kValidRequests[i.index()];
        auto len = static_cast<u32>(__builtin_strlen(v.raw));

        for (::safecpp::range_int<1, UINT32_MAX + 1LL> split; split < len; ++split) {
            parser.reset();
            // First feed: partial
            auto s1 = parser.parse(reinterpret_cast<const u8*>(v.raw), split.to<unsigned>(), &req);
            if (s1 == ParseStatus::Complete) {
                // Split was after the headers — that's fine
                test::add_test_count(tested);
                continue;
            }
            CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Incomplete));

            // Second feed: full buffer
            auto s2 = parser.parse(reinterpret_cast<const u8*>(v.raw), len, &req);
            if (s2 != ParseStatus::Complete) {
                rut::test::out("  FAIL split: ");
                rut::test::out(v.name);
                rut::test::out("\n");
            }
            CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
            test::add_test_count(tested);
        }
    }
    // Should have tested hundreds of split points
    CHECK_GT(tested, 100u);
}

// ============================================================================
// TEST SUITE 5: Method × Version combinatorial
// ============================================================================

TEST(Combinatorial, MethodVersion) {
    const char* methods[] = {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"};
    const HttpMethod method_enums[] = {HttpMethod::GET,
                                       HttpMethod::POST,
                                       HttpMethod::PUT,
                                       HttpMethod::DELETE,
                                       HttpMethod::PATCH,
                                       HttpMethod::HEAD,
                                       HttpMethod::OPTIONS,
                                       HttpMethod::CONNECT,
                                       HttpMethod::TRACE};
    const char* versions[] = {"HTTP/1.0", "HTTP/1.1"};
    const HttpVersion version_enums[] = {HttpVersion::Http10, HttpVersion::Http11};

    HttpParser parser;
    ParsedRequest req;
    u8 buf[256];
    u32 tested = 0;

    for (const auto m : ::safecpp::checked_index_range<9>::constant<9>()) {
        for (const auto v : ::safecpp::checked_index_range<2>::constant<2>()) {
            // Build: "METHOD /path VERSION\r\n\r\n"
            u32 pos = 0;
            const char* method = methods[m.index()];
            while (*method)
                test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*method++);
            test::append_test_byte(buf, pos) = ' ';
            test::append_test_byte(buf, pos) = '/';
            test::append_test_byte(buf, pos) = 'p';
            test::append_test_byte(buf, pos) = ' ';
            const char* ver = versions[v.index()];
            while (*ver) test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*ver++);
            test::append_test_byte(buf, pos) = '\r';
            test::append_test_byte(buf, pos) = '\n';
            test::append_test_byte(buf, pos) = '\r';
            test::append_test_byte(buf, pos) = '\n';

            auto s = parse_raw(buf, pos, &req, &parser);
            CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
            CHECK_EQ(req.method, method_enums[m.index()]);
            CHECK_EQ(req.version, version_enums[v.index()]);
            test::add_test_count(tested);
        }
    }
    CHECK_EQ(tested, 18u);
}

// ============================================================================
// TEST SUITE 6: Method × Version × N headers combinatorial
// ============================================================================

TEST(Combinatorial, MethodVersionHeaders) {
    const char* methods[] = {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"};
    const HttpMethod method_enums[] = {HttpMethod::GET,
                                       HttpMethod::POST,
                                       HttpMethod::PUT,
                                       HttpMethod::DELETE,
                                       HttpMethod::PATCH,
                                       HttpMethod::HEAD,
                                       HttpMethod::OPTIONS,
                                       HttpMethod::CONNECT,
                                       HttpMethod::TRACE};

    HttpParser parser;
    ParsedRequest req;
    u8 buf[4096];

    // For each method, test with 0, 1, 5, 10, 32 headers
    u32 header_counts[] = {0, 1, 5, 10, 32};
    u32 tested = 0;

    for (const auto m : ::safecpp::checked_index_range<9>::constant<9>()) {
        for (const auto hc : ::safecpp::checked_index_range<5>::constant<5>()) {
            u32 pos = 0;
            // Request line
            const char* method = methods[m.index()];
            while (*method)
                test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*method++);
            const char* rest = " /test HTTP/1.1\r\n";
            while (*rest)
                test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*rest++);

            // Headers
            auto num_headers = header_counts[hc.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> h; h < num_headers; ++h) {
                test::append_test_byte(buf, pos) = 'X';
                test::append_test_byte(buf, pos) = '-';
                test::append_test_byte(buf, pos) =
                    test::checked_test_sum<u8>('A', divide_const<26u>(h.to<unsigned>()));
                test::append_test_byte(buf, pos) =
                    test::checked_test_sum<u8>('A', remainder_const<26u>(h.to<unsigned>()));
                test::append_test_byte(buf, pos) = ':';
                test::append_test_byte(buf, pos) = ' ';
                test::append_test_byte(buf, pos) = 'v';
                test::append_test_byte(buf, pos) =
                    test::checked_test_sum<u8>('0', remainder_const<10u>(h.to<unsigned>()));
                test::append_test_byte(buf, pos) = '\r';
                test::append_test_byte(buf, pos) = '\n';
            }
            test::append_test_byte(buf, pos) = '\r';
            test::append_test_byte(buf, pos) = '\n';

            auto s = parse_raw(buf, pos, &req, &parser);
            CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
            CHECK_EQ(req.method, method_enums[m.index()]);
            CHECK_EQ(req.header_count, num_headers);
            test::add_test_count(tested);
        }
    }
    CHECK_EQ(tested, 45u);
}

// ============================================================================
// TEST SUITE 7: Header value edge cases from llhttp
// ============================================================================

TEST(HeaderValue, ExtendedChars) {
    // obs-text (0x80-0xFF) should be valid in header values
    HttpParser parser;
    ParsedRequest req;

    // "Test: Düsseldorf" — UTF-8 ü = 0xC3 0xBC
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Test: D\xC3\xBCsseldorf\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 1u);
}

TEST(HeaderValue, Byte0xFF) {
    // 0xFF in header value (from llhttp sample.md)
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "OPTIONS /url HTTP/1.1\r\n"
        "Header1: Value1\r\n"
        "Header2: \xFFValue2\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 2u);
}

TEST(HeaderValue, TabInValue) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X-Tab: \tvalue\t \r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"value", 5}));
}

TEST(HeaderValue, EmptyValue) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X-Empty:\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"", 0}));
}

TEST(HeaderValue, LeadingTrailingOWS) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host:   example.com  \r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"example.com", 11}));
}

TEST(HeaderValue, PlusChars) {
    // From llhttp DUMBPACK test
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "GET /dumbpack HTTP/1.1\r\n"
        "aaaaaaaaaaaaa:++++++++++\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"++++++++++", 10}));
}

// ============================================================================
// TEST SUITE 8: Content-Length edge cases from llhttp
// ============================================================================

TEST(ContentLength, WithLeadingZeroes) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("PUT /url HTTP/1.1\r\nContent-Length: 003\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 3u);
}

TEST(ContentLength, Zero) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 1u);
    CHECK_EQ(req.content_length, 0u);
    CHECK(request_content_length_identity_is_valid(req));
}

TEST(ContentLength, AbsentHasNeutralFieldIdentity) {
    HttpParser parser;
    ParsedRequest req;

    const auto s = parse_one("POST / HTTP/1.1\r\nHost: x\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_FALSE(req.has_content_length);
    CHECK_EQ(req.content_length_count, 0u);
    CHECK_EQ(req.content_length, 0u);
    CHECK(request_content_length_identity_is_valid(req));

    CHECK_FALSE(request_content_length_identity_is_valid(false, 1, 0));
    CHECK_FALSE(request_content_length_identity_is_valid(false, 0, 1));
    CHECK_FALSE(request_content_length_identity_is_valid(true, 0, 0));
    CHECK_FALSE(request_content_length_identity_is_valid(true, kMaxHeaders + 1, 0));
    CHECK_FALSE(request_content_length_identity_is_valid(true, 1, -1));
    CHECK(request_content_length_identity_is_valid(true, 1, 0));
    CHECK(request_content_length_identity_is_valid(true, 2, 5));
}

TEST(ContentLength, MaxU32) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 4294967295\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 4294967295u);
}

TEST(ContentLength, Overflow) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "PUT /url HTTP/1.1\r\nContent-Length: 1000000000000000000000\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(ContentLength, MaxU32PlusOne) {
    HttpParser parser;
    ParsedRequest req;
    // 4294967296 = UINT32_MAX + 1 — valid in the logical length domain.
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 4294967296\r\n\r\n", &req, &parser);
    CHECK_EQ(s, ParseStatus::Complete);
    CHECK_EQ(req.content_length, i64{UINT32_MAX} + 1);
}

TEST(ContentLength, MaxU32PlusFive) {
    HttpParser parser;
    ParsedRequest req;
    // 4294967300 — valid in the logical length domain.
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 4294967300\r\n\r\n", &req, &parser);
    CHECK_EQ(s, ParseStatus::Complete);
    CHECK_EQ(req.content_length, i64{UINT32_MAX} + 5);
}

TEST(ContentLength, ElevenDigits) {
    HttpParser parser;
    ParsedRequest req;
    // 42949672950 — valid in the logical length domain.
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 42949672950\r\n\r\n", &req, &parser);
    CHECK_EQ(s, ParseStatus::Complete);
    CHECK_EQ(req.content_length, i64{42949672950});
}

TEST(ContentLength, Int64MaxAndOverflow) {
    HttpParser parser;
    ParsedRequest req;
    auto s =
        parse_one("POST / HTTP/1.1\r\nContent-Length: 9223372036854775807\r\n\r\n", &req, &parser);
    CHECK_EQ(s, ParseStatus::Complete);
    CHECK_EQ(req.content_length, i64{INT64_MAX});
    s = parse_one("POST / HTTP/1.1\r\nContent-Length: 9223372036854775808\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(ContentLength, MaxU32MinusOne) {
    HttpParser parser;
    ParsedRequest req;
    // 4294967294 = UINT32_MAX - 1 — valid
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 4294967294\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 4294967294u);
}

TEST(ContentLength, ManyLeadingZeroes) {
    HttpParser parser;
    ParsedRequest req;
    // Many leading zeroes — valid, parses to 1
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 00000000001\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 1u);
}

TEST(ContentLength, AllZeroes) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 0000000000\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 0u);
}

TEST(ContentLength, SpacesInMiddle) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: 4 2\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(ContentLength, Negative) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(ContentLength, NonNumeric) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(ContentLength, CaseInsensitive) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\ncontent-length: 42\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 42u);
}

TEST(ContentLength, FunkyCase) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.0\r\nconTENT-Length: 5\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 5u);
}

// ============================================================================
// TEST SUITE 9: Connection header edge cases
// ============================================================================

TEST(Connection, Http11DefaultKeepAlive) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.1\r\nHost: x\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);
}

TEST(Connection, Http10DefaultClose) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.0\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(Connection, Http10ExplicitKeepAlive) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);
}

TEST(Connection, Http11ExplicitClose) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.1\r\nConnection: close\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(Connection, CaseInsensitive) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.1\r\nconnection: CLOSE\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

// ============================================================================
// TEST SUITE 10: Transfer-Encoding
// ============================================================================

TEST(TransferEncoding, Chunked) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TransferEncoding, ChunkedCaseInsensitive) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\ntransfer-encoding: CHUNKED\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TransferEncoding, NotChunked) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
}

// ============================================================================
// TEST SUITE 11: Header end offset
// ============================================================================

TEST(HeaderEnd, SimpleRequest) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one("GET / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(parser.header_end, 18u);
}

TEST(HeaderEnd, WithHeaders) {
    HttpParser parser;
    ParsedRequest req;

    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n"
        "body here",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(parser.header_end, 27u);
}

TEST(HeaderEnd, WithContentLength) {
    HttpParser parser;
    ParsedRequest req;

    const char* raw =
        "POST /data HTTP/1.1\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello";
    auto s = parse_one(raw, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    // "POST /data HTTP/1.1\r\nContent-Length: 5\r\n\r\n" = 42 bytes
    CHECK_EQ(parser.header_end, 42u);
}

// ============================================================================
// TEST SUITE 12: Parser reset / reuse
// ============================================================================

TEST(Reuse, AcrossRequests) {
    HttpParser parser;
    ParsedRequest req;

    auto s1 = parse_one("GET /first HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/first", 6}));
    CHECK_FALSE(req.has_content_length);
    CHECK_EQ(req.content_length_count, 0u);

    auto s2 = parse_one("POST /second HTTP/1.1\r\nContent-Length: 5\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(static_cast<u8>(req.method), static_cast<u8>(HttpMethod::POST));
    CHECK(req.path.eq(Str{"/second", 7}));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 1u);
    CHECK_EQ(req.content_length, 5u);

    const auto s3 = parse_one("GET /third HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s3), static_cast<u8>(ParseStatus::Complete));
    CHECK_FALSE(req.has_content_length);
    CHECK_EQ(req.content_length_count, 0u);
    CHECK_EQ(req.content_length, 0u);
}

TEST(Reuse, AfterError) {
    HttpParser parser;
    ParsedRequest req;

    // First: error
    auto s1 = parse_one("FOOBAR / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Error));

    // Second: should work fine after reset
    auto s2 = parse_one("GET / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
}

// ============================================================================
// TEST SUITE 13: Incomplete (partial) requests
// ============================================================================

TEST(Incomplete, EmptyBuffer) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    auto s = parser.parse(reinterpret_cast<const u8*>(""), 0, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(Incomplete, PartialMethod) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    auto s = parser.parse(reinterpret_cast<const u8*>("GE"), 2, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(Incomplete, PartialRequestLine) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    auto s = parser.parse(reinterpret_cast<const u8*>("GET / HTTP/1.1"), 14, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(Incomplete, PartialHeaders) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    const char* partial =
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n";
    auto len = static_cast<u32>(__builtin_strlen(partial));
    auto s = parser.parse(reinterpret_cast<const u8*>(partial), len, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(Incomplete, OneCRLF) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    const char* partial = "GET / HTTP/1.1\r\n";
    auto len = static_cast<u32>(__builtin_strlen(partial));
    auto s = parser.parse(reinterpret_cast<const u8*>(partial), len, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(Incomplete, HeaderNoFinalCRLF) {
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    const char* partial =
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r";
    auto len = static_cast<u32>(__builtin_strlen(partial));
    auto s = parser.parse(reinterpret_cast<const u8*>(partial), len, &req);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

// ============================================================================
// TEST SUITE 14: Edge cases
// ============================================================================

TEST(Edge, LongUri) {
    u8 buf[2048];
    u32 pos = 0;
    const char method[] = "GET /";
    test::append_test_bytes(buf, pos, method, sizeof(method) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<1000>::constant<1000>())
        test::append_test_byte(buf, pos) = 'a';
    const char rest[] = " HTTP/1.1\r\n\r\n";
    test::append_test_bytes(buf, pos, rest, sizeof(rest) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.path.len.value(), 1001u);
}

TEST(Edge, MaxHeaders) {
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    u32 rl_len = sizeof(rl) - 1;
    test::append_test_bytes(buf, pos, rl, rl_len);

    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 1> i; i < kMaxHeaders; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) = ':';
        test::append_test_byte(buf, pos) = ' ';
        test::append_test_byte(buf, pos) = 'v';
        test::append_test_byte(buf, pos) = '\r';
        test::append_test_byte(buf, pos) = '\n';
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, kMaxHeaders);
}

TEST(Edge, TooManyHeaders) {
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    u32 rl_len = sizeof(rl) - 1;
    test::append_test_bytes(buf, pos, rl, rl_len);

    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 2> i; i < kMaxHeaders + 1; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) = ':';
        test::append_test_byte(buf, pos) = ' ';
        test::append_test_byte(buf, pos) = 'v';
        test::append_test_byte(buf, pos) = '\r';
        test::append_test_byte(buf, pos) = '\n';
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Edge, PercentEncoded) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /path%20with%20spaces HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/path%20with%20spaces", 21}));
}

TEST(Edge, LongHeaderValue) {
    // Header value of 500 chars
    u8 buf[2048];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\nX-Long: ";
    u32 rl_len = sizeof(rl) - 1;
    test::append_test_bytes(buf, pos, rl, rl_len);

    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<500>::constant<500>())
        test::append_test_byte(buf, pos) = 'x';
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.headers[0].value.len.value(), 500u);
}

TEST(Edge, LongHeaderName) {
    // Header name of 200 chars
    u8 buf[2048];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    u32 rl_len = sizeof(rl) - 1;
    test::append_test_bytes(buf, pos, rl, rl_len);

    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<200>::constant<200>())
        test::append_test_byte(buf, pos) = 'x';
    test::append_test_byte(buf, pos) = ':';
    test::append_test_byte(buf, pos) = ' ';
    test::append_test_byte(buf, pos) = 'v';
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.headers[0].name.len.value(), 200u);
}

// ============================================================================
// TEST SUITE 15: Invalid request line variations
// ============================================================================

TEST(InvalidRL, EmptyMethod) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(" / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(InvalidRL, DoubleSpace) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET  HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(InvalidRL, NoPath) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(InvalidRL, TruncatedVersion) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/1.\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(InvalidRL, WrongProtocol) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / XTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(InvalidRL, VersionLetters) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/a.b\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// TEST SUITE 16: Systematic invalid header name chars
// ============================================================================

TEST(InvalidHeader, SystematicBadTokens) {
    HttpParser parser;
    ParsedRequest req;
    // Characters that are NOT valid in header names per RFC 7230
    const u8 bad_chars[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x22,  // SP, "
        0x28, 0x29, 0x2C, 0x2F,                                      // ( ) , /
        0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,                          // ; < = > ? @
        0x5B, 0x5C, 0x5D,                                            // [ \ ]
        0x7B, 0x7D, 0x7F,                                            // { } DEL
    };
    u32 tested = 0;

    for (::safecpp::range_int<0, __int128_t{sizeof(bad_chars)} + 1> i; i < sizeof(bad_chars); ++i) {
        u8 buf[64];
        u32 pos = 0;
        const char prefix[] = "GET / HTTP/1.1\r\nX";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = bad_chars[i.index()];
        const char suffix[] = "Y: val\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        // Should be Error (invalid token in header name)
        // Some chars like \r or \n might cause different parse paths
        // but should still not return Complete
        CHECK_NE(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        test::add_test_count(tested);
    }
    CHECK_GT(tested, 40u);
}

// ============================================================================
// TEST SUITE 17: URI path systematic validation
// ============================================================================

TEST(URI, ValidPathChars) {
    HttpParser parser;
    ParsedRequest req;
    // All printable ASCII except SP and DEL should be valid in URI
    u32 tested = 0;

    for (::safecpp::range_int<33, 256> c; c < 0x7F; ++c) {
        u8 buf[64];
        u32 pos = 0;
        const char prefix[] = "GET /";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = c.to<unsigned char>();
        const char suffix[] = " HTTP/1.1\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 94u);
}

TEST(URI, ControlCharsInvalid) {
    HttpParser parser;
    ParsedRequest req;
    u32 tested = 0;

    // Control chars 0x01-0x1F should be invalid in URI (0x00 truncates strlen)
    for (::safecpp::range_int<1, 256> c; c < 0x20; ++c) {
        u8 buf[64];
        u32 pos = 0;
        const char prefix[] = "GET /";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = c.to<unsigned char>();
        const char suffix[] = "x HTTP/1.1\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        // Should be Error or Incomplete (not Complete with invalid char in URI)
        CHECK_NE(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 31u);
}

// ============================================================================
// TEST SUITE 18: Utility functions
// ============================================================================

TEST(Utility, MethodStr) {
    CHECK(http_method_str(HttpMethod::GET).eq(Str{"GET", 3}));
    CHECK(http_method_str(HttpMethod::POST).eq(Str{"POST", 4}));
    CHECK(http_method_str(HttpMethod::PUT).eq(Str{"PUT", 3}));
    CHECK(http_method_str(HttpMethod::DELETE).eq(Str{"DELETE", 6}));
    CHECK(http_method_str(HttpMethod::PATCH).eq(Str{"PATCH", 5}));
    CHECK(http_method_str(HttpMethod::HEAD).eq(Str{"HEAD", 4}));
    CHECK(http_method_str(HttpMethod::OPTIONS).eq(Str{"OPTIONS", 7}));
    CHECK(http_method_str(HttpMethod::CONNECT).eq(Str{"CONNECT", 7}));
    CHECK(http_method_str(HttpMethod::TRACE).eq(Str{"TRACE", 5}));
    CHECK(http_method_str(HttpMethod::Unknown).eq(Str{"UNKNOWN", 7}));
}

// ============================================================================
// TEST SUITE 19: Header-specific parsing from llhttp corpus
// ============================================================================

TEST(HeaderParsing, MultipleHeaders) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept: text/html\r\n"
        "User-Agent: test/1.0\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 3u);
    CHECK(req.headers[0].name.eq(Str{"Host", 4}));
    CHECK(req.headers[0].value.eq(Str{"example.com", 11}));
    CHECK(req.headers[1].name.eq(Str{"Accept", 6}));
    CHECK(req.headers[1].value.eq(Str{"text/html", 9}));
    CHECK(req.headers[2].name.eq(Str{"User-Agent", 10}));
    CHECK(req.headers[2].value.eq(Str{"test/1.0", 8}));
}

TEST(HeaderParsing, LongUserAgent) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /test HTTP/1.1\r\n"
        "User-Agent: curl/7.18.0 (i486-pc-linux-gnu) libcurl/7.18.0 OpenSSL/0.9.8g zlib/1.2.3.3 "
        "libidn/1.1\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    Str ua_val;
    CHECK(find_header(req, "User-Agent", &ua_val));
    CHECK_EQ(ua_val.len.value(), 85u);
}

TEST(HeaderParsing, QuotesInValue) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "If-Match: \"e0023aa4e\"\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    Str val;
    CHECK(find_header(req, "If-Match", &val));
    CHECK(val.eq(Str{"\"e0023aa4e\"", 11}));
}

TEST(HeaderParsing, ProxyAuth) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "CONNECT foo:443 HTTP/1.0\r\n"
        "Proxy-authorization: basic aGVsbG86d29ybGQ=\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    Str val;
    CHECK(find_header(req, "Proxy-authorization", &val));
    CHECK(val.eq(Str{"basic aGVsbG86d29ybGQ=", 22}));
}

// ============================================================================
// TEST SUITE 20: Method enumeration exhaustive
// ============================================================================

TEST(Methods, AllNine) {
    struct MethodTestVec {
        const char* raw;
        HttpMethod expected;
    };
    const MethodTestVec vecs[] = {
        {"GET / HTTP/1.1\r\n\r\n", HttpMethod::GET},
        {"POST / HTTP/1.1\r\n\r\n", HttpMethod::POST},
        {"PUT / HTTP/1.1\r\n\r\n", HttpMethod::PUT},
        {"DELETE / HTTP/1.1\r\n\r\n", HttpMethod::DELETE},
        {"PATCH / HTTP/1.1\r\n\r\n", HttpMethod::PATCH},
        {"HEAD / HTTP/1.1\r\n\r\n", HttpMethod::HEAD},
        {"OPTIONS / HTTP/1.1\r\n\r\n", HttpMethod::OPTIONS},
        {"CONNECT host:443 HTTP/1.1\r\n\r\n", HttpMethod::CONNECT},
        {"TRACE / HTTP/1.1\r\n\r\n", HttpMethod::TRACE},
    };

    HttpParser parser;
    ParsedRequest req;
    for (const auto& v : vecs) {
        auto s = parse_one(v.raw, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(static_cast<u8>(req.method), static_cast<u8>(v.expected));
    }
}

// ============================================================================
// TEST SUITE 21: nginx test vectors — URI edge cases (http_uri.t)
// ============================================================================

TEST(NginxURI, IncompletePercentEncoding) {
    HttpParser parser;
    ParsedRequest req;
    // nginx rejects /foo/bar% — we accept (permissive URI, let router validate)
    auto s = parse_one("GET /foo/bar% HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/foo/bar%", 9}));
}

TEST(NginxURI, IncompletePercentOneDigit) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /foo/bar%1 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/foo/bar%1", 10}));
}

TEST(NginxURI, AbsoluteFormSimple) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET http://localhost/ HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"http://localhost/", 17}));
}

TEST(NginxURI, AbsoluteFormWithPort) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET http://localhost:8080/path HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"http://localhost:8080/path", 26}));
}

TEST(NginxURI, AbsoluteFormWithQuery) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET http://localhost?args HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"http://localhost?args", 21}));
}

TEST(NginxURI, AbsoluteFormWithQueryAndFragment) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET http://localhost?args#frag HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"http://localhost?args#frag", 26}));
}

TEST(NginxURI, AbsoluteFormPortQuery) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET http://localhost:8080?args HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"http://localhost:8080?args", 26}));
}

TEST(NginxURI, DotSegments) {
    HttpParser parser;
    ParsedRequest req;
    // We pass through dot segments un-normalized (router handles it)
    auto s = parse_one("GET /foo/bar/.. HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/foo/bar/..", 11}));
}

TEST(NginxURI, DotSegmentSingle) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /foo/bar/. HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/foo/bar/.", 10}));
}

TEST(NginxURI, PercentEncodedControl) {
    HttpParser parser;
    ParsedRequest req;
    // /%02 — percent-encoded control char is valid in URI
    auto s = parse_one("GET /%02 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/%02", 4}));
}

TEST(NginxURI, RawControlCharInvalid) {
    HttpParser parser;
    ParsedRequest req;
    // Raw \x02 in URI — invalid
    auto s = parse_one("GET /\x02 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxURI, DELCharInvalid) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /\x7f HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// TEST SUITE 22: nginx test vectors — duplicate headers (http_headers_multi.t)
// ============================================================================

TEST(NginxHeaders, DuplicateContentLength) {
    HttpParser parser;
    ParsedRequest req;
    // Duplicate Content-Length with different values must be rejected
    // to prevent request-smuggling (RFC 7230 §3.3.3).
    auto s = parse_one(
        "PUT /url HTTP/1.1\r\n"
        "Content-Length: 1\r\n"
        "Content-Length: 2\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, DuplicateContentLengthSameValue) {
    HttpParser parser;
    ParsedRequest req;
    // Duplicate Content-Length with the same value is allowed.
    auto s = parse_one(
        "PUT /url HTTP/1.1\r\n"
        "Content-Length: 5\r\n"
        "Content-Length: 5\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 2u);
    CHECK_EQ(req.content_length, 5u);
    CHECK(request_content_length_identity_is_valid(req));
}

TEST(NginxHeaders, ContentLengthAndTransferEncodingConflict) {
    HttpParser parser;
    ParsedRequest req;
    // Both Content-Length and Transfer-Encoding: chunked is rejected
    // to prevent request-smuggling (RFC 7230 §3.3.3).
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 10\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// --- Duplicate Content-Length: more edge cases ---

TEST(NginxHeaders, DuplicateContentLengthZeroZero) {
    HttpParser parser;
    ParsedRequest req;
    // Two CL: 0 headers — same value, should be accepted
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 0\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 2u);
    CHECK_EQ(req.content_length, 0u);
    CHECK(request_content_length_identity_is_valid(req));
}

TEST(NginxHeaders, DuplicateContentLengthZeroNonzero) {
    HttpParser parser;
    ParsedRequest req;
    // CL: 0 then CL: 5 — different values, must reject
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 0\r\n"
        "Content-Length: 5\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, TripleDuplicateContentLength) {
    HttpParser parser;
    ParsedRequest req;
    // Three identical CL headers — allowed
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 42\r\n"
        "Content-Length: 42\r\n"
        "Content-Length: 42\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 3u);
    CHECK_EQ(req.content_length, 42u);
    CHECK(request_content_length_identity_is_valid(req));
}

TEST(NginxHeaders, MaximumHeaderCountBoundsContentLengthCount) {
    std::string request = "POST / HTTP/1.1\r\n";
    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 1> i; i < kMaxHeaders; ++i)
        request += "Content-Length: 0\r\n";
    request += "\r\n";

    HttpParser parser;
    ParsedRequest req;
    const auto s = parse_raw(reinterpret_cast<const u8*>(request.data()),
                             static_cast<u32>(request.size()),
                             &req,
                             &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, kMaxHeaders);
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, kMaxHeaders);
    CHECK_EQ(req.content_length, 0u);
    CHECK(request_content_length_identity_is_valid(req));
}

TEST(NginxHeaders, TripleDuplicateContentLengthMismatch) {
    HttpParser parser;
    ParsedRequest req;
    // Two same, one different — must reject
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 42\r\n"
        "Content-Length: 42\r\n"
        "Content-Length: 43\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, ContentLengthAfterOtherHeaders) {
    HttpParser parser;
    ParsedRequest req;
    // CL after other headers, duplicate with mismatch
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 10\r\n"
        "Accept: */*\r\n"
        "Content-Length: 20\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// --- Content-Length + Transfer-Encoding conflict: more cases ---

TEST(NginxHeaders, TransferEncodingThenContentLength) {
    HttpParser parser;
    ParsedRequest req;
    // TE first, CL second — also rejected
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 10\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, ContentLengthZeroWithChunked) {
    HttpParser parser;
    ParsedRequest req;
    // CL: 0 + chunked — still a conflict per RFC
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Content-Length: 0\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, TransferEncodingNonChunkedWithCL) {
    HttpParser parser;
    ParsedRequest req;
    // TE: gzip (not chunked) + CL — no conflict (chunked flag not set)
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Content-Length: 10\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
    CHECK_EQ(req.content_length, 10u);
}

TEST(NginxHeaders, ChunkedInTokenList) {
    HttpParser parser;
    ParsedRequest req;
    // TE: gzip, chunked — chunked is in the token list
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Transfer-Encoding: gzip, chunked\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(NginxHeaders, ChunkedInTokenListWithCL) {
    HttpParser parser;
    ParsedRequest req;
    // TE with chunked in list + CL — conflict
    auto s = parse_one(
        "POST /url HTTP/1.1\r\n"
        "Transfer-Encoding: gzip, chunked\r\n"
        "Content-Length: 10\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// --- Connection header token parsing edge cases ---

TEST(NginxHeaders, ConnectionCloseUpgrade) {
    HttpParser parser;
    ParsedRequest req;
    // "close, upgrade" — close takes precedence
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection: close, upgrade\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(NginxHeaders, ConnectionKeepAliveUpgrade) {
    HttpParser parser;
    ParsedRequest req;
    // "keep-alive, upgrade"
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection: keep-alive, upgrade\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);
}

TEST(NginxHeaders, ConnectionTokenWithSpaces) {
    HttpParser parser;
    ParsedRequest req;
    // Extra spaces around tokens
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection:  close , upgrade \r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(NginxHeaders, ConnectionEmptyTokens) {
    HttpParser parser;
    ParsedRequest req;
    // Empty tokens between commas should be skipped
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection: ,,close,,\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(NginxHeaders, ConnectionCloseThenKeepAlive) {
    HttpParser parser;
    ParsedRequest req;
    // "close" then "keep-alive" — close is sticky per RFC 7230
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection: close, keep-alive\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);  // close overrides keep-alive
}

TEST(NginxHeaders, ConnectionKeepAliveThenClose) {
    HttpParser parser;
    ParsedRequest req;
    // "keep-alive" then "close" — close wins
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Connection: keep-alive, close\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

TEST(NginxHeaders, DuplicateHost) {
    HttpParser parser;
    ParsedRequest req;
    // nginx rejects duplicate Host headers. We just store both.
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host: a.com\r\n"
        "Host: b.com\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 2u);
}

TEST(NginxHeaders, UnderscoreInHeaderName) {
    HttpParser parser;
    ParsedRequest req;
    // nginx has allow_underscores config. We accept underscores always
    // (underscore is a valid RFC 7230 token character).
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X_Custom_Header: value\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].name.eq(Str{"X_Custom_Header", 15}));
}

TEST(NginxHeaders, HyphenInHeaderName) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X-Custom-Header: value\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].name.eq(Str{"X-Custom-Header", 15}));
}

TEST(NginxHeaders, NulInHeaderValue) {
    HttpParser parser;
    ParsedRequest req;
    // nginx rejects NUL in header value
    u8 raw[] =
        "GET / HTTP/1.1\r\n"
        "Host: bad\x00val\r\n"
        "\r\n";
    auto s = parse_raw(raw, sizeof(raw) - 1, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxHeaders, LargeNumberOfHeaders) {
    HttpParser parser;
    ParsedRequest req;
    // nginx default large_client_header_buffers: 4 × 8k
    // Test with 50 headers (within our kMaxHeaders limit)
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    test::append_test_bytes(buf, pos, rl, sizeof(rl) - 1);

    for (::safecpp::range_int<0, 51> i; i < 50; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        const char val[] = ": some-value-here\r\n";
        test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 50u);
}

// ============================================================================
// TEST SUITE 23: nginx test vectors — version parsing
// ============================================================================

TEST(NginxVersion, Http10) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/1.0\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(static_cast<u8>(req.version), static_cast<u8>(HttpVersion::Http10));
}

TEST(NginxVersion, Http11) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(static_cast<u8>(req.version), static_cast<u8>(HttpVersion::Http11));
}

TEST(NginxVersion, MajorVersion2) {
    HttpParser parser;
    ParsedRequest req;
    // nginx rejects major version > 1
    auto s = parse_one("GET / HTTP/2.0\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, MajorVersion5) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/5.6\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, MajorVersion0) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/0.9\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, VersionLetters) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/a.b\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, MissingSlash) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, MissingDot) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/11\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(NginxVersion, ExtraDigits) {
    HttpParser parser;
    ParsedRequest req;
    // HTTP/1.12 — we reject (only accept 1.0 and 1.1)
    auto s = parse_one("GET / HTTP/1.12\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// TEST SUITE 24: nginx test vectors — method edge cases
// ============================================================================

TEST(NginxMethod, NginxMethods) {
    HttpParser parser;
    ParsedRequest req;
    // nginx accepts MKCOL, PROPFIND, PROPPATCH, etc. We don't — verify rejection.
    const char* nginx_only_methods[] = {
        "MKCOL",
        "PROPFIND",
        "PROPPATCH",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "REPORT",
        "SEARCH",
        "PURGE",
        "LINK",
        "UNLINK",
        "SOURCE",
        "ANNOUNCE",
        "QUERY",
    };
    u32 tested = 0;
    for (const char* method : nginx_only_methods) {
        u8 buf[128];
        u32 pos = 0;
        while (*method)
            test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*method++);
        const char rest[] = " / HTTP/1.1\r\n\r\n";
        test::append_test_bytes(buf, pos, rest, sizeof(rest) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 15u);
}

TEST(NginxMethod, MethodCaseSensitive) {
    HttpParser parser;
    ParsedRequest req;
    // HTTP methods are case-sensitive — "get" should be rejected
    const char* wrong_case[] = {"get",
                                "Get",
                                "gET",
                                "post",
                                "Post",
                                "put",
                                "Put",
                                "delete",
                                "head",
                                "options",
                                "patch",
                                "connect",
                                "trace"};
    u32 tested = 0;
    for (const char* method : wrong_case) {
        u8 buf[128];
        u32 pos = 0;
        const char* m = method;
        while (*m) test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(*m++);
        const char rest[] = " / HTTP/1.1\r\n\r\n";
        test::append_test_bytes(buf, pos, rest, sizeof(rest) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 13u);
}

// ============================================================================
// TEST SUITE 25: nginx test vectors — CONNECT method specifics
// ============================================================================

TEST(NginxConnect, AuthorityForm) {
    HttpParser parser;
    ParsedRequest req;
    // CONNECT uses authority-form URI: host:port
    auto s = parse_one("CONNECT example.com:443 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"example.com:443", 15}));
}

TEST(NginxConnect, WithHeaders) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "CONNECT proxy.example.com:8080 HTTP/1.1\r\n"
        "Host: proxy.example.com:8080\r\n"
        "Proxy-Authorization: basic dXNlcjpwYXNz\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 2u);
}

TEST(NginxConnect, IPAddress) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("CONNECT 192.168.1.1:443 HTTP/1.0\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"192.168.1.1:443", 15}));
}

// ============================================================================
// TEST SUITE 26: nginx test vectors — long request lines
// ============================================================================

TEST(NginxLong, RequestLine200Chars) {
    // nginx tests: GET /foo{200 chars}bar HTTP/1.0
    u8 buf[512];
    u32 pos = 0;
    const char prefix[] = "GET /foo";
    test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<200>::constant<200>())
        test::append_test_byte(buf, pos) = 'x';
    const char suffix[] = "bar HTTP/1.0\r\n\r\n";
    test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.path.len.value(), 207u);  // /foo + 200x + bar
}

TEST(NginxLong, HeaderValue200Chars) {
    // nginx tests: X-Foo: foo{200 chars}bar
    u8 buf[512];
    u32 pos = 0;
    const char prefix[] = "GET / HTTP/1.1\r\nX-Foo: foo";
    test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<200>::constant<200>())
        test::append_test_byte(buf, pos) = 'x';
    const char suffix[] = "bar\r\n\r\n";
    test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.headers[0].value.len.value(), 206u);  // foo + 200x + bar
}

TEST(NginxLong, RequestLine2000Chars) {
    u8 buf[4096];
    u32 pos = 0;
    const char prefix[] = "GET /";
    test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2000>::constant<2000>())
        test::append_test_byte(buf, pos) = 'a';
    const char suffix[] = " HTTP/1.1\r\n\r\n";
    test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.path.len.value(), 2001u);
}

// ============================================================================
// TEST SUITE 27: nginx test vectors — header name token chars
// ============================================================================

TEST(NginxToken, ValidTokenChars) {
    HttpParser parser;
    ParsedRequest req;
    // RFC 7230 token: !#$%&'*+-.^_`|~ plus DIGIT and ALPHA
    // Test each valid non-alphanumeric token char in header name
    const char valid_specials[] = "!#$%&'*+-.^_`|~";
    u32 tested = 0;

    for (const char special : valid_specials) {
        if (special == 0) break;
        u8 buf[128];
        u32 pos = 0;
        const char prefix[] = "GET / HTTP/1.1\r\nX";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(special);
        const char suffix[] = "Y: val\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 15u);
}

TEST(NginxToken, DigitsInHeaderName) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X-123-Header: value\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].name.eq(Str{"X-123-Header", 12}));
}

TEST(NginxToken, AllLowercase) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "x-lowercase: value\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].name.eq(Str{"x-lowercase", 11}));
}

TEST(NginxToken, AllUppercase) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "X-UPPERCASE: value\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].name.eq(Str{"X-UPPERCASE", 11}));
}

// ============================================================================
// TEST SUITE 28: nginx test vectors — keepalive / Connection semantics
// ============================================================================

TEST(NginxKeepalive, Http10NoConnectionHeader) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /test HTTP/1.0\r\n"
        "Host: localhost\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);  // HTTP/1.0 default
}

TEST(NginxKeepalive, Http10WithKeepAlive) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /test HTTP/1.0\r\n"
        "Host: localhost\r\n"
        "Connection: keep-alive\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);
}

TEST(NginxKeepalive, Http11NoConnectionHeader) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /test HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);  // HTTP/1.1 default
}

TEST(NginxKeepalive, Http11WithClose) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /test HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.keep_alive);
}

// ============================================================================
// TEST SUITE 29: nginx-style realistic requests
// ============================================================================

TEST(NginxRealistic, ProxyRequest) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET http://backend.example.com/api/v1/users HTTP/1.1\r\n"
        "Host: backend.example.com\r\n"
        "X-Forwarded-For: 10.0.0.1\r\n"
        "X-Real-IP: 10.0.0.1\r\n"
        "Accept: application/json\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 4u);
}

TEST(NginxRealistic, MultipartUpload) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "POST /upload HTTP/1.1\r\n"
        "Host: files.example.com\r\n"
        "Content-Type: multipart/form-data; boundary=----WebKitFormBoundary\r\n"
        "Content-Length: 1048576\r\n"
        "Connection: keep-alive\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 1048576u);
    CHECK(req.keep_alive);
}

TEST(NginxRealistic, WebSocketUpgrade) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET /ws HTTP/1.1\r\n"
        "Host: echo.websocket.org\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Origin: http://example.com\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 6u);
}

TEST(NginxRealistic, HealthCheck) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "HEAD /health HTTP/1.1\r\n"
        "Host: backend:8080\r\n"
        "User-Agent: nginx-health-check\r\n"
        "Connection: close\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(static_cast<u8>(req.method), static_cast<u8>(HttpMethod::HEAD));
    CHECK(!req.keep_alive);
}

TEST(NginxRealistic, GrpcRequest) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "POST /service.Method HTTP/1.1\r\n"
        "Host: grpc.example.com\r\n"
        "Content-Type: application/grpc\r\n"
        "Content-Length: 256\r\n"
        "TE: trailers\r\n"
        "Grpc-Timeout: 5S\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 256u);
    CHECK_EQ(req.header_count, 5u);
}

TEST(NginxRealistic, HSTSPreload) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept: text/html\r\n"
        "Accept-Encoding: gzip, deflate, br\r\n"
        "Accept-Language: en-US,en;q=0.9\r\n"
        "Cache-Control: max-age=0\r\n"
        "If-None-Match: \"abc123\"\r\n"
        "If-Modified-Since: Mon, 01 Jan 2024 00:00:00 GMT\r\n"
        "Sec-Fetch-Dest: document\r\n"
        "Sec-Fetch-Mode: navigate\r\n"
        "Sec-Fetch-Site: none\r\n"
        "Sec-Fetch-User: ?1\r\n"
        "Upgrade-Insecure-Requests: 1\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 12u);
}

// ============================================================================
// TEST SUITE 30: Incremental for nginx vectors
// ============================================================================

TEST(NginxIncremental, ProxyRequestByteByByte) {
    HttpParser parser;
    ParsedRequest req;
    const char* raw =
        "GET http://backend.example.com/api/v1/users HTTP/1.1\r\n"
        "Host: backend.example.com\r\n"
        "X-Forwarded-For: 10.0.0.1\r\n"
        "\r\n";
    auto len = static_cast<u32>(__builtin_strlen(raw));
    auto s = parse_incremental(reinterpret_cast<const u8*>(raw), len, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 2u);
}

TEST(NginxIncremental, WebSocketByteByByte) {
    HttpParser parser;
    ParsedRequest req;
    const char* raw =
        "GET /ws HTTP/1.1\r\n"
        "Host: echo.websocket.org\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n";
    auto len = static_cast<u32>(__builtin_strlen(raw));
    auto s = parse_incremental(reinterpret_cast<const u8*>(raw), len, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 5u);
}

// ============================================================================
// TEST SUITE: Request smuggling attack vectors
// ============================================================================

TEST(Smuggling, CLCLDifferent) {
    HttpParser parser;
    ParsedRequest req;
    // Classic CL-CL smuggling: two different Content-Length values
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 6\r\n"
        "Content-Length: 5\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Smuggling, CLTEChunked) {
    HttpParser parser;
    ParsedRequest req;
    // CL-TE smuggling: Content-Length + Transfer-Encoding: chunked
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 13\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Smuggling, TECLChunked) {
    HttpParser parser;
    ParsedRequest req;
    // TE-CL smuggling: Transfer-Encoding first, then Content-Length
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 6\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Smuggling, CLTEWithOtherHeaders) {
    HttpParser parser;
    ParsedRequest req;
    // CL-TE hidden among many headers
    auto s = parse_one(
        "POST /api HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept: */*\r\n"
        "Content-Length: 100\r\n"
        "X-Custom: foo\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Cookie: session=abc\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Smuggling, CLZeroTEChunked) {
    HttpParser parser;
    ParsedRequest req;
    // CL:0 + TE:chunked — still a conflict
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Content-Length: 0\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(Smuggling, TEChunkedInList) {
    HttpParser parser;
    ParsedRequest req;
    // chunked buried in a TE token list + CL
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Transfer-Encoding: gzip, chunked\r\n"
        "Content-Length: 5\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// TEST SUITE: Transfer-Encoding token parsing edge cases
// ============================================================================

TEST(TETokens, ChunkedOnly) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TETokens, GzipChunked) {
    HttpParser parser;
    ParsedRequest req;
    auto s =
        parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TETokens, ChunkedGzip) {
    HttpParser parser;
    ParsedRequest req;
    // chunked first, then gzip — chunked still detected
    auto s =
        parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TETokens, GzipOnly) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
}

TEST(TETokens, DeflateIdentity) {
    HttpParser parser;
    ParsedRequest req;
    auto s =
        parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: deflate, identity\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
}

TEST(TETokens, ChunkedWithSpaces) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding:  chunked \r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TETokens, ChunkedCaseMixed) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.chunked);
}

TEST(TETokens, NotchunkedSubstring) {
    HttpParser parser;
    ParsedRequest req;
    // "notchunked" must NOT be detected as chunked (suffix match would fail here)
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: notchunked\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
}

TEST(TETokens, ChunkedExtSuffix) {
    HttpParser parser;
    ParsedRequest req;
    // "chunkedx" is not "chunked"
    auto s = parse_one("POST / HTTP/1.1\r\nTransfer-Encoding: chunkedx\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
}

TEST(TEFraming, ConservativeOrderedClassificationAndReset) {
    struct Case {
        const char* raw;
        ParseStatus status;
        RequestTransferEncoding framing;
        bool legacy_chunked;
    };
    const Case cases[] = {
        {"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::None,
         false},
        {"GET / HTTP/1.1\r\nTE: trailers\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::None,
         false},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::FinalChunked,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: GZip, Chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::FinalChunked,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         false},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked;foo=bar\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         false},
        {"POST / HTTP/1.1\r\nTransfer-Encoding:\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         false},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: ,chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked,\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: gzip,,chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: bad/token\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         false},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         true},
        {"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: gzip\r\n\r\nx",
         ParseStatus::Complete,
         RequestTransferEncoding::Unsupported,
         false},
        {"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
         ParseStatus::Error,
         RequestTransferEncoding::FinalChunked,
         true},
    };

    HttpParser parser;
    ParsedRequest req;
    req.transfer_encoding = RequestTransferEncoding::FinalChunked;
    for (const auto& tc : cases) {
        const auto status = parse_one(tc.raw, &req, &parser);
        CHECK_EQ(static_cast<u8>(status), static_cast<u8>(tc.status));
        CHECK_EQ(static_cast<u8>(req.transfer_encoding), static_cast<u8>(tc.framing));
        CHECK_EQ(req.chunked, tc.legacy_chunked);
    }
    req.reset();
    CHECK_EQ(static_cast<u8>(req.transfer_encoding),
             static_cast<u8>(RequestTransferEncoding::Unparsed));
    CHECK(parse_raw(reinterpret_cast<const u8*>("G"), 1, &req, &parser) == ParseStatus::Incomplete);
    CHECK_EQ(static_cast<u8>(req.transfer_encoding),
             static_cast<u8>(RequestTransferEncoding::Unparsed));
}

// ============================================================================
// TEST SUITE: obs-text (0x80-0xFF) in header values
// ============================================================================

TEST(ObsText, Latin1InValue) {
    HttpParser parser;
    ParsedRequest req;
    // Düsseldorf — UTF-8: D\xC3\xBCsseldorf
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "City: D\xC3\xBCsseldorf\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
}

TEST(ObsText, AllHighBytes) {
    // Every byte 0x80-0xFF should be valid in header value
    HttpParser parser;
    ParsedRequest req;
    u32 tested = 0;
    for (::safecpp::range_int<128, UINT32_MAX + 1LL> c; c <= 0xFF; ++c) {
        u8 buf[64];
        u32 pos = 0;
        const char prefix[] = "GET / HTTP/1.1\r\nX: ";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(c.to<unsigned>());
        const char suffix[] = "\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 128u);
}

TEST(ObsText, HighBytesInUriRejected) {
    // Bytes 0x80-0xFF must be rejected in URI
    HttpParser parser;
    ParsedRequest req;
    u32 tested = 0;
    for (::safecpp::range_int<128, UINT32_MAX + 1LL> c; c <= 0xFF; ++c) {
        u8 buf[64];
        u32 pos = 0;
        const char prefix[] = "GET /";
        test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
        test::append_test_byte(buf, pos) = test::checked_test_integer<u8>(c.to<unsigned>());
        const char suffix[] = " HTTP/1.1\r\n\r\n";
        test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
        test::add_test_count(tested);
    }
    CHECK_EQ(tested, 128u);
}

// ============================================================================
// TEST SUITE: Incremental parsing — precise split points
// ============================================================================

TEST(IncrSplit, SplitInCRLFCRLF) {
    HttpParser parser;
    ParsedRequest req;
    static constexpr char raw[] = "GET / HTTP/1.1\r\n\r\n";
    constexpr i64 len = sizeof(raw) - 1;

    // Split right before final \r\n (at the \r of \r\n\r\n)
    for (auto split = ::rut::checked_loop_start(len - 4); split < len; ++split) {
        parser.reset();
        auto s1 = parser.parse(reinterpret_cast<const u8*>(raw), split.value(), &req);
        CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Incomplete));

        auto s2 = parser.parse(reinterpret_cast<const u8*>(raw), len, &req);
        CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    }
}

TEST(IncrSplit, SplitInVersion) {
    HttpParser parser;
    ParsedRequest req;
    const char* raw = "GET / HTTP/1.1\r\n\r\n";
    auto len = static_cast<u32>(__builtin_strlen(raw));

    // Split in the middle of "HTTP/1.1"
    for (::safecpp::range_int<6, 15> split; split <= 13; ++split) {
        parser.reset();
        auto s1 = parser.parse(reinterpret_cast<const u8*>(raw), split.to<unsigned>(), &req);
        CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Incomplete));

        auto s2 = parser.parse(reinterpret_cast<const u8*>(raw), len, &req);
        CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    }
}

TEST(IncrSplit, SplitInHeaderValue) {
    HttpParser parser;
    ParsedRequest req;
    const char* raw =
        "GET / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";
    auto len = static_cast<u32>(__builtin_strlen(raw));

    // Split at every position within the header value "example.com"
    for (::safecpp::range_int<22, 35> split; split <= 33; ++split) {
        parser.reset();
        auto s1 = parser.parse(reinterpret_cast<const u8*>(raw), split.to<unsigned>(), &req);
        CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Incomplete));

        auto s2 = parser.parse(reinterpret_cast<const u8*>(raw), len, &req);
        CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    }
}

TEST(IncrSplit, SplitBetweenHeaders) {
    HttpParser parser;
    ParsedRequest req;
    const char* raw =
        "GET / HTTP/1.1\r\n"
        "Host: a\r\n"
        "Accept: b\r\n"
        "\r\n";
    auto len = static_cast<u32>(__builtin_strlen(raw));

    // Split between the two headers (at the \r\n boundary)
    // "GET / HTTP/1.1\r\nHost: a\r\n" = 27 bytes
    parser.reset();
    auto s1 = parser.parse(reinterpret_cast<const u8*>(raw), 27, &req);
    CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Incomplete));

    auto s2 = parser.parse(reinterpret_cast<const u8*>(raw), len, &req);
    CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, 2u);
}

// ============================================================================
// TEST SUITE: Header value edge cases
// ============================================================================

TEST(HeaderValueEdge, SingleChar) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/1.1\r\nX: a\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"a", 1}));
}

TEST(HeaderValueEdge, OnlySpaces) {
    HttpParser parser;
    ParsedRequest req;
    // Value "   " should be trimmed to empty
    auto s = parse_one("GET / HTTP/1.1\r\nX:   \r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"", 0}));
}

TEST(HeaderValueEdge, EqualsInValue) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Authorization: Basic dXNlcjpwYXNz\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"Basic dXNlcjpwYXNz", 18}));
}

TEST(HeaderValueEdge, SemicolonInValue) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Cookie: a=1; b=2; c=3\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"a=1; b=2; c=3", 13}));
}

TEST(HeaderValueEdge, ColonInValue) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "GET / HTTP/1.1\r\n"
        "Host: example.com:8080\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.headers[0].value.eq(Str{"example.com:8080", 16}));
}

TEST(HeaderValueEdge, VeryLongValue) {
    // Header value of exactly 1000 chars
    u8 buf[2048];
    u32 pos = 0;
    const char prefix[] = "GET / HTTP/1.1\r\nX-Big: ";
    test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
    for (::safecpp::range_int<0, 1001> i; i < 1000; ++i)
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('a', remainder_const<26u>(i.to_u64()));
    const char suffix[] = "\r\n\r\n";
    test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.headers[0].value.len.value(), 1000u);
}

// ============================================================================
// TEST SUITE: Multiple semantic headers interaction
// ============================================================================

TEST(MultiSemantic, CLThenConnection) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Content-Length: 10\r\n"
        "Connection: close\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 10u);
    CHECK(!req.keep_alive);
}

TEST(MultiSemantic, ConnectionThenCL) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Connection: keep-alive\r\n"
        "Content-Length: 42\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.keep_alive);
    CHECK_EQ(req.content_length, 42u);
}

TEST(MultiSemantic, TEGzipWithCLAllowed) {
    HttpParser parser;
    ParsedRequest req;
    // TE: gzip (not chunked) + CL is fine
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Transfer-Encoding: gzip\r\n"
        "Content-Length: 100\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(!req.chunked);
    CHECK_EQ(req.content_length, 100u);
}

TEST(MultiSemantic, AllThreeNonConflicting) {
    HttpParser parser;
    ParsedRequest req;
    // CL + Connection + non-chunked TE — no conflict
    auto s = parse_one(
        "POST / HTTP/1.1\r\n"
        "Content-Length: 50\r\n"
        "Connection: keep-alive\r\n"
        "Transfer-Encoding: identity\r\n"
        "\r\n",
        &req,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.content_length, 50u);
    CHECK(req.keep_alive);
    CHECK(!req.chunked);
}

// ============================================================================
// TEST SUITE: URI high-byte and special char coverage
// ============================================================================

TEST(URIChars, AtSign) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /user@host HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/user@host", 10}));
}

TEST(URIChars, Tilde) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /~user HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/~user", 6}));
}

TEST(URIChars, Semicolons) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /path;params HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/path;params", 12}));
}

TEST(URIChars, Brackets) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /path[0] HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
}

TEST(URIChars, Braces) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /path{id} HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
}

TEST(URIChars, BackslashInURI) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET /path\\file HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
}

TEST(URIChars, DoubleSlash) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET //path HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"//path", 6}));
}

TEST(URIChars, JustSlash) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("GET / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"/", 1}));
}

TEST(URIChars, Asterisk) {
    HttpParser parser;
    ParsedRequest req;
    auto s = parse_one("OPTIONS * HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"*", 1}));
}

TEST(URIChars, LongQueryString) {
    u8 buf[512];
    u32 pos = 0;
    const char prefix[] = "GET /search?q=";
    test::append_test_bytes(buf, pos, prefix, sizeof(prefix) - 1);
    for (::safecpp::range_int<0, 201> i; i < 200; ++i)
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('a', remainder_const<26u>(i.to_u64()));
    const char suffix[] = "&page=1 HTTP/1.1\r\n\r\n";
    test::append_test_bytes(buf, pos, suffix, sizeof(suffix) - 1);

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.path.len.value(), 217u);  // /search?q= (10) + 200 + &page=1 (7)
}

// ============================================================================
// TEST SUITE: Header count boundary
// ============================================================================

TEST(HeaderCount, Exactly100RequestAndResponse) {
    constexpr u64 kEnvoyDefaultHeaders = 100;
    {
        u8 buf[8192];
        i64 pos = 0;
        const char rl[] = "GET / HTTP/1.1\r\n";
        test::append_test_bytes(buf, pos, rl, sizeof(rl) - 1);
        for (::safecpp::range_int<0, 101> i; i < kEnvoyDefaultHeaders; ++i) {
            test::append_test_byte(buf, pos) = 'X';
            test::append_test_byte(buf, pos) = '-';
            test::append_test_byte(buf, pos) =
                test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
            test::append_test_byte(buf, pos) =
                test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
            const char val[] = ": v\r\n";
            test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
        }
        test::append_test_byte(buf, pos) = '\r';
        test::append_test_byte(buf, pos) = '\n';

        HttpParser parser;
        ParsedRequest req;
        auto s = parse_raw(buf, pos, &req, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(req.header_count, kEnvoyDefaultHeaders);
    }
    {
        u8 buf[8192];
        i64 pos = 0;
        const char sl[] = "HTTP/1.1 200 OK\r\n";
        test::append_test_bytes(buf, pos, sl, sizeof(sl) - 1);
        for (::safecpp::range_int<0, 101> i; i < kEnvoyDefaultHeaders; ++i) {
            test::append_test_byte(buf, pos) = 'X';
            test::append_test_byte(buf, pos) = '-';
            test::append_test_byte(buf, pos) =
                test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
            test::append_test_byte(buf, pos) =
                test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
            const char val[] = ": v\r\n";
            test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
        }
        test::append_test_byte(buf, pos) = '\r';
        test::append_test_byte(buf, pos) = '\n';

        HttpResponseParser parser;
        parser.reset();
        ParsedResponse resp;
        resp.reset();
        auto s = parser.parse(buf, pos, &resp);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(resp.header_count, kEnvoyDefaultHeaders);
        CHECK(!resp.headers_truncated);
    }
}

TEST(HeaderCount, ExactlyMaxMinusOne) {
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    test::append_test_bytes(buf, pos, rl, sizeof(rl) - 1);
    for (::safecpp::range_int<0, __int128_t{kMaxHeaders}> i; i < kMaxHeaders - 1; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        const char val[] = ": v\r\n";
        test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, kMaxHeaders - 1);
}

TEST(HeaderCount, ExactlyMax) {
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    test::append_test_bytes(buf, pos, rl, sizeof(rl) - 1);
    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 1> i; i < kMaxHeaders; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        const char val[] = ": v\r\n";
        test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(req.header_count, kMaxHeaders);
}

TEST(HeaderCount, ExactlyMaxPlusOneRejected) {
    u8 buf[8192];
    u32 pos = 0;
    const char rl[] = "GET / HTTP/1.1\r\n";
    test::append_test_bytes(buf, pos, rl, sizeof(rl) - 1);
    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 2> i; i < kMaxHeaders + 1; ++i) {
        test::append_test_byte(buf, pos) = 'X';
        test::append_test_byte(buf, pos) = '-';
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', divide_const<26u>(i.to<unsigned>()));
        test::append_test_byte(buf, pos) =
            test::checked_test_sum<u8>('A', remainder_const<26u>(i.to<unsigned>()));
        const char val[] = ": v\r\n";
        test::append_test_bytes(buf, pos, val, sizeof(val) - 1);
    }
    test::append_test_byte(buf, pos) = '\r';
    test::append_test_byte(buf, pos) = '\n';

    HttpParser parser;
    ParsedRequest req;
    auto s = parse_raw(buf, pos, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// Response parser helpers
// ============================================================================

static ParseStatus parse_response(const char* raw,
                                  ParsedResponse* resp,
                                  HttpResponseParser* parser) {
    parser->reset();
    auto len = static_cast<u32>(__builtin_strlen(raw));
    return parser->parse(reinterpret_cast<const u8*>(raw), len, resp);
}

static ParseStatus parse_response_raw(const u8* raw,
                                      u32 len,
                                      ParsedResponse* resp,
                                      HttpResponseParser* parser) {
    parser->reset();
    return parser->parse(raw, len, resp);
}

static bool find_resp_header(const ParsedResponse& resp, const char* name, Str* out_value) {
    const auto name_len = __builtin_strlen(name);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < resp.header_count; ++i) {
        if (resp.headers[i.index()].name.len.value() == name_len) {
            bool match = true;
            for (::safecpp::range_int<0> j; j < name_len; ++j) {
                if (resp.headers[i.index()].name.ptr[j.index()] != name[j.index()]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                *out_value = resp.headers[i.index()].value;
                return true;
            }
        }
    }
    return false;
}

// ============================================================================
// Response parser tests
// ============================================================================

TEST(response_parser, basic_200) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK_EQ(resp.header_count, 1u);
    CHECK(resp.has_content_length);
    CHECK_EQ(resp.content_length, 5u);
    CHECK(resp.keep_alive);  // HTTP/1.1 default
    CHECK(!resp.chunked);
    CHECK(!resp.connection_close);

    // header_end should point to first body byte
    Str val;
    CHECK(find_resp_header(resp, "Content-Length", &val));
    CHECK_EQ(val.len.value(), 1u);  // "5"

    // Verify body starts at header_end
    const char* raw =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello";
    CHECK_EQ(raw[parser.header_end], 'h');
}

TEST(response_parser, wide_content_length) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 4294967296\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(s, ParseStatus::Complete);
    CHECK_EQ(resp.content_length, i64{UINT32_MAX} + 1);
}

TEST(response_parser, counts_only_content_length_and_saturates_after_truncation) {
    HttpResponseParser parser;
    ParsedResponse resp;
    REQUIRE(parse_response("HTTP/1.1 200 OK\r\nXontent-Length: 1\r\ncontent-length: 2\r\n\r\n",
                           &resp,
                           &parser) == ParseStatus::Complete);
    CHECK_EQ(resp.content_length_count, 1);
    CHECK_EQ(resp.content_length, 2);
    char wire[8192] = "HTTP/1.1 200 OK\r\n";
    constexpr char field[] = "Content-Length: 2\r\n";
    char* end = wire + strlen(wire);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<256>::constant<256>()) {
        memcpy(end, field, sizeof(field) - 1);
        end += sizeof(field) - 1;
    }
    memcpy(end, "\r\n", 3);
    REQUIRE(parse_response(wire, &resp, &parser) == ParseStatus::Complete);
    CHECK(resp.headers_truncated);
    CHECK_EQ(resp.header_count, kMaxHeaders);
    CHECK_EQ(resp.content_length_count, 255);
    memcpy(end, "Content-Length: 3\r\n\r\n", sizeof("Content-Length: 3\r\n\r\n"));
    CHECK(parse_response(wire, &resp, &parser) == ParseStatus::Error);
}

TEST(http_parser, content_length_unsigned_decimal_boundaries) {
    HttpParser request;
    HttpResponseParser response;
    ParsedRequest req;
    ParsedResponse resp;
    REQUIRE(parse_one("POST / HTTP/1.1\r\nContent-Length: 0009223372036854775807\r\n\r\n",
                      &req,
                      &request) == ParseStatus::Complete);
    CHECK_EQ(req.content_length, INT64_MAX);
    CHECK(parse_one("POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n", &req, &request) ==
          ParseStatus::Error);
    CHECK(parse_response("HTTP/1.1 200\r\nContent-Length: -0\r\n\r\n", &resp, &response) ==
          ParseStatus::Error);
    CHECK(parse_response("HTTP/1.1 200\r\nContent-Length: 9223372036854775808\r\n\r\n",
                         &resp,
                         &response) == ParseStatus::Error);
}

TEST(response_parser, preserves_version_reason_raw_ows_and_cl_count) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 Custom Reason\r\n"
        "X-TrAcE:  one \t\r\n"
        "Content-Length: 2\r\n"
        "Content-Length: 2\r\n"
        "\r\nok",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(static_cast<u8>(resp.version), static_cast<u8>(HttpVersion::Http11));
    CHECK_EQ(resp.reason.len.value(), 13u);
    CHECK(memcmp(resp.reason.ptr, "Custom Reason", 13) == 0);
    CHECK_EQ(resp.content_length_count, 2u);
    CHECK_EQ(resp.headers[0].raw_value.len.value(), 7u);
    CHECK(memcmp(resp.headers[0].raw_value.ptr, "  one \t", 7) == 0);
}

TEST(response_parser, 404) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 9\r\n"
        "\r\n"
        "Not Found",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 404);
    CHECK_EQ(resp.content_length, 9u);
    CHECK(resp.has_content_length);
}

TEST(response_parser, chunked) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK(resp.chunked);
    CHECK(!resp.has_content_length);
}

TEST(response_parser, connection_close) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Connection: close\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "OK",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK(resp.connection_close);
    CHECK(!resp.keep_alive);
    CHECK_EQ(resp.content_length, 2u);
}

TEST(http_parser, rejects_lengths_outside_the_scanner_range) {
    HttpParser request_parser{};
    HttpResponseParser response_parser{};
    ParsedRequest request;
    ParsedResponse response;
    const u8 byte = 'H';
    const i64 too_large = i64{1} << 32;

    CHECK_EQ(request_parser.parse(&byte, -1, &request), ParseStatus::Error);
    CHECK_EQ(response_parser.parse(&byte, -1, &response), ParseStatus::Error);
    CHECK_EQ(request_parser.parse(&byte, too_large, &request), ParseStatus::Error);
    CHECK_EQ(response_parser.parse(&byte, too_large, &response), ParseStatus::Error);
    CHECK_EQ(request_parser.parse(nullptr, 0, &request), ParseStatus::Incomplete);
    CHECK_EQ(response_parser.parse(nullptr, 0, &response), ParseStatus::Incomplete);
    CHECK_EQ(request_parser.header_end, 0);
    CHECK_EQ(response_parser.header_end, 0);
}

TEST(response_parser, incomplete) {
    HttpResponseParser parser;
    ParsedResponse resp;

    // Partial status line
    auto s = parse_response("HTTP/1.1 20", &resp, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));

    // Status line complete but no header terminator
    s = parse_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n", &resp, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));

    // Very short input
    s = parse_response("HTTP", &resp, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Incomplete));
}

TEST(response_parser, no_headers) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK_EQ(resp.header_count, 0u);
    CHECK(!resp.has_content_length);
    CHECK(!resp.chunked);
    CHECK(resp.keep_alive);
}

TEST(response_parser, content_length_body_split) {
    // Headers complete but body not fully in buffer — parser should still
    // return Complete (it only parses headers, not body).
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 100\r\n"
        "\r\n"
        "partial",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK_EQ(resp.content_length, 100u);
    CHECK(resp.has_content_length);
    // header_end should be valid — body starts after \r\n\r\n
    CHECK_GT(parser.header_end, 0u);
}

TEST(response_parser, http10_no_keepalive) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.0 200 OK\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "OK",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 200);
    CHECK(!resp.keep_alive);  // HTTP/1.0 default
}

TEST(response_parser, connection_keepalive_explicit) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.0 200 OK\r\n"
        "Connection: keep-alive\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(resp.keep_alive);
    CHECK(!resp.connection_close);
}

TEST(response_parser, multiple_headers) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 301 Moved Permanently\r\n"
        "Location: /new-path\r\n"
        "Content-Length: 0\r\n"
        "X-Custom: value\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK_EQ(resp.status_code, 301);
    CHECK_EQ(resp.header_count, 3u);
    CHECK_EQ(resp.content_length, 0u);
    CHECK(resp.has_content_length);
}

TEST(response_parser, duplicate_content_length_same_value) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(resp.has_content_length);
    CHECK_EQ(resp.content_length, 5u);
}

TEST(response_parser, duplicate_content_length_mismatch) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n"
        "Content-Length: 6\r\n"
        "\r\n"
        "hello!",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, invalid_version_prefix) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "XHTTP/1.1 200 OK\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, invalid_version_digit) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.2 200 OK\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, malformed_status_codes_rejected) {
    struct Case {
        const char* raw;
    };
    static const Case cases[] = {
        {"HTTP/1.1 XYZ Bad\r\n\r\n"},
        {"HTTP/1.1 20X Bad\r\n\r\n"},
        {"HTTP/1.1 099 Low\r\n\r\n"},
        {"HTTP/1.1 600 High\r\n\r\n"},
    };

    HttpResponseParser parser;
    ParsedResponse resp;
    for (const auto& tc : cases) {
        auto s = parse_response(tc.raw, &resp, &parser);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
    }
}

TEST(response_parser, empty_content_length_rejected) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length:\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, trims_trailing_ows_in_header_value) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5 \t \r\n"
        "\r\n"
        "hello",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    CHECK(resp.has_content_length);
    CHECK_EQ(resp.content_length, 5u);

    Str val;
    CHECK(find_resp_header(resp, "Content-Length", &val));
    CHECK_EQ(val.len.value(), 1u);
    CHECK_EQ(val.ptr[0], '5');
}

TEST(response_parser, malformed_reason_phrase_cr_without_lf) {
    HttpResponseParser parser;
    ParsedResponse resp;
    static const u8 raw[] = "HTTP/1.1 200 OK\rX";
    auto s = parse_response_raw(raw, sizeof(raw) - 1, &resp, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, malformed_header_terminator_cr_without_lf) {
    HttpResponseParser parser;
    ParsedResponse resp;
    static const u8 raw[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\rX";
    auto s = parse_response_raw(raw, sizeof(raw) - 1, &resp, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

TEST(response_parser, invalid_header_name_with_full_terminator_errors) {
    HttpResponseParser parser;
    ParsedResponse resp;
    auto s = parse_response(
        "HTTP/1.1 200 OK\r\n"
        "Bad Header\r\n"
        "\r\n",
        &resp,
        &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Error));
}

// ============================================================================
// TEST SUITE: path_canon — PR #50 round 7 path A
// The parser now produces path_canon (canonical-for-routing view) as a
// free byproduct of the URI SIMD scan. RouteConfig::match_canonical
// consumes it directly. Verify the canon shape for several URI patterns.
// ============================================================================

namespace {

struct CanonCase {
    const char* name;
    const char* raw;        // full request bytes
    const char* path_exp;   // expected req.path (raw URI as-is)
    const char* canon_exp;  // expected req.path_canon (post-canon view)
};

constexpr CanonCase kPathCanonCases[] = {
    {"plain", "GET /api/v1/users HTTP/1.1\r\n\r\n", "/api/v1/users", "api/v1/users"},
    {"trailing-slash", "GET /admin/ HTTP/1.1\r\n\r\n", "/admin/", "admin"},
    {"trailing-slash-run", "GET /a/b/// HTTP/1.1\r\n\r\n", "/a/b///", "a/b"},
    {"with-query", "GET /search?q=abc HTTP/1.1\r\n\r\n", "/search?q=abc", "search"},
    {"with-fragment", "GET /page#anchor HTTP/1.1\r\n\r\n", "/page#anchor", "page"},
    {"query-and-fragment",
     "GET /forum/1/topic/2?p=3#post-4 HTTP/1.1\r\n\r\n",
     "/forum/1/topic/2?p=3#post-4",
     "forum/1/topic/2"},
    {"query-with-trailing-slash",
     "GET /admin/?token=x HTTP/1.1\r\n\r\n",
     "/admin/?token=x",
     "admin"},
    {"root-only", "GET / HTTP/1.1\r\n\r\n", "/", ""},
    {"nested-deep",
     "GET /api/v1/teams/42/members/alice HTTP/1.1\r\n\r\n",
     "/api/v1/teams/42/members/alice",
     "api/v1/teams/42/members/alice"},
};

}  // namespace

TEST(PathCanon, canonical_view_matches_expected) {
    HttpParser parser;
    ParsedRequest req;
    for (const auto& c : kPathCanonCases) {
        auto s = parse_one(c.raw, &req, &parser);
        if (s != ParseStatus::Complete) {
            rut::test::out("  FAIL canon case: ");
            rut::test::out(c.name);
            rut::test::out(" (parse incomplete)\n");
        }
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));

        const auto path_len = __builtin_strlen(c.path_exp);
        const auto canon_len = __builtin_strlen(c.canon_exp);

        if (!req.path.eq(Str{c.path_exp, path_len})) {
            rut::test::out("  FAIL canon case: ");
            rut::test::out(c.name);
            rut::test::out(" (raw path mismatch)\n");
        }
        CHECK(req.path.eq(Str{c.path_exp, path_len}));

        if (!req.path_canon.eq(Str{c.canon_exp, canon_len})) {
            rut::test::out("  FAIL canon case: ");
            rut::test::out(c.name);
            rut::test::out(" (canon path mismatch)\n");
        }
        CHECK(req.path_canon.eq(Str{c.canon_exp, canon_len}));
    }
}

TEST(PathCanon, canon_view_lives_inside_recv_buffer) {
    // path_canon must point into the same buffer as path — no allocations,
    // no temporaries that go out of scope. Verify the canon Str's bytes
    // are byte-identical to the corresponding slice of path.
    HttpParser parser;
    ParsedRequest req;
    static const char raw[] = "GET /admin/x?y=1 HTTP/1.1\r\n\r\n";
    auto s = parse_one(raw, &req, &parser);
    CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
    // path = "/admin/x?y=1", path_canon should be "admin/x" — view at
    // offset 1 (skip leading '/') with len 7 (stop before '?'), and
    // the bytes must match the corresponding slice of path.
    CHECK_EQ(req.path_canon.ptr, req.path.ptr + 1);
    CHECK_EQ(req.path_canon.len.value(), 7u);
    CHECK(req.path_canon.eq(Str{"admin/x", 7}));
    CHECK(memcmp(req.path_canon.ptr, req.path.ptr + 1, 7) == 0);
}

TEST(PathCanon, leading_slash_run_collapsed) {
    // RFC 3986 leaves leading-slash count semantic, but the
    // match_canonical contract requires "no leading '/'" — so
    // canonicalize_request strips ALL leading slashes, not just one.
    HttpParser parser;
    ParsedRequest req;

    auto s1 = parse_one("GET //api/v1 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path_canon.eq(Str{"api/v1", 6}));

    auto s2 = parse_one("GET ///api/v1/ HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path_canon.eq(Str{"api/v1", 6}));

    // Embedded multi-slashes are preserved (different route).
    auto s3 = parse_one("GET /api//v1 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s3), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path_canon.eq(Str{"api//v1", 7}));
}

TEST(PathCanon, non_origin_form_leaves_canon_null) {
    // Asterisk-form ("OPTIONS *") and authority-form ("CONNECT host:port")
    // are valid HTTP/1.1 request-targets that don't represent paths. The
    // parser must NOT populate path_canon for them, otherwise the routing
    // hot path (RouteConfig::match_canonical) would route them via a
    // configured "/" catchall — a security regression that the older
    // RouteConfig::match() entry guarded against via origin-form rejection.
    HttpParser parser;
    ParsedRequest req;

    // asterisk-form
    auto s1 = parse_one("OPTIONS * HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s1), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path.eq(Str{"*", 1}));
    CHECK(req.path_canon.ptr == nullptr);
    CHECK_EQ(req.path_canon.len.value(), 0u);

    // authority-form (CONNECT)
    auto s2 = parse_one("CONNECT example.com:443 HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s2), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path_canon.ptr == nullptr);
    CHECK_EQ(req.path_canon.len.value(), 0u);

    // origin-form root "/" — canon is non-null but len 0 (legitimate)
    auto s3 = parse_one("GET / HTTP/1.1\r\n\r\n", &req, &parser);
    CHECK_EQ(static_cast<u8>(s3), static_cast<u8>(ParseStatus::Complete));
    CHECK(req.path_canon.ptr != nullptr);
    CHECK_EQ(req.path_canon.len.value(), 0u);
}

TEST(request_parser, full_target_fragment_witness_survives_long_query_and_resets) {
    HttpParser parser;
    ParsedRequest req;
    std::string raw = "GET /static?";
    raw.append(96, 'x');
    raw += "#fragment HTTP/1.1\r\nHost: x\r\n\r\n";
    parser.reset();
    REQUIRE_EQ(
        parser.parse(reinterpret_cast<const u8*>(raw.data()), static_cast<u32>(raw.size()), &req),
        ParseStatus::Complete);
    CHECK(req.target_has_fragment);
    CHECK(req.path_canon.eq({"static", 6}));

    parser.reset();
    REQUIRE_EQ(parse_one("GET /static?x=1 HTTP/1.1\r\nHost: x\r\n\r\n", &req, &parser),
               ParseStatus::Complete);
    CHECK_FALSE(req.target_has_fragment);

    parser.reset();
    const char malformed[] = "GET /static#fragment HTTP/1.1\r\nBroken\r\n\r\n";
    CHECK_EQ(parser.parse(reinterpret_cast<const u8*>(malformed), sizeof(malformed) - 1, &req),
             ParseStatus::Error);
    CHECK(req.target_has_fragment);
}

// A response with exactly kMaxHeaders fields is fully stored and NOT flagged
// truncated; one more field saturates header_count at kMaxHeaders and sets the
// headers_truncated flag. The h2 proxy keys its hop-by-hop-safety 502 off this
// flag, so the exactly-full boundary must not be mistaken for truncation.
TEST(response_parser, headers_truncated_flag) {
    // Build "HTTP/1.1 200 OK\r\n" + n distinct "x-hN: v\r\n" headers + CRLF.
    auto build = [](char (&out)[2048], size_t n) {
        u32 o = 0;
        constexpr char status[] = "HTTP/1.1 200 OK\r\n";
        constexpr char name[] = "x-h";
        constexpr char value[] = ": v\r\n";
        constexpr char terminator[] = "\r\n";
        test::append_test_bytes(out, o, status, sizeof(status) - 1);
        for (::safecpp::range_int<0> i; i < n; ++i) {
            test::append_test_bytes(out, o, name, sizeof(name) - 1);
            if (i >= 100)
                test::append_test_byte(out, o) =
                    test::checked_test_sum<char>('0', divide_const<100u>(i.to_u64()));
            if (i >= 10)
                test::append_test_byte(out, o) = test::checked_test_sum<char>(
                    '0', remainder_const<10u>(divide_const<10u>(i.to_u64())));
            test::append_test_byte(out, o) =
                test::checked_test_sum<char>('0', remainder_const<10u>(i.to_u64()));
            test::append_test_bytes(out, o, value, sizeof(value) - 1);
        }
        test::append_test_bytes(out, o, terminator, sizeof(terminator) - 1);
        return o;
    };
    {
        HttpResponseParser parser;
        parser.reset();
        ParsedResponse resp;
        resp.reset();
        char raw[2048];
        u32 len = build(raw, kMaxHeaders);  // exactly full
        auto s = parser.parse(reinterpret_cast<const u8*>(raw), len, &resp);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(resp.header_count, kMaxHeaders);
        CHECK(!resp.headers_truncated);  // all stored — a valid response
    }
    {
        HttpResponseParser parser;
        parser.reset();
        ParsedResponse resp;
        resp.reset();
        char raw[2048];
        u32 len = build(raw, kMaxHeaders + 1);  // one over capacity
        auto s = parser.parse(reinterpret_cast<const u8*>(raw), len, &resp);
        CHECK_EQ(static_cast<u8>(s), static_cast<u8>(ParseStatus::Complete));
        CHECK_EQ(resp.header_count, kMaxHeaders);  // saturates
        CHECK(resp.headers_truncated);             // tail dropped from headers[]
    }
}

static i64 request_header_end(const char* raw) {
    const char* end = strstr(raw, "\r\n\r\n");
    return end == nullptr ? 0 : test::checked_test_sum<i64>(end - raw, 4u);
}

TEST(http_parser, request_body_override_rewrites_length_and_preserves_tail) {
    char buffer[256];
    const char* same = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc";
    memcpy(buffer, same, strlen(same));
    range_int<0, 1000> input_length;
    REQUIRE(input_length.try_set(strlen(same)));
    i64 total = input_length.value();
    i64 header_end = request_header_end(buffer);
    REQUIRE(header_end != 0);
    REQUIRE(replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, 3, lit_str("xyz")));
    CHECK_EQ(total, static_cast<u32>(strlen(same)));
    CHECK(memcmp(buffer + header_end, "xyz", 3) == 0);

    const char* tail =
        "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc"
        "GET /next HTTP/1.1\r\n\r\n";
    memcpy(buffer, tail, strlen(tail));
    total = static_cast<u32>(strlen(tail));
    header_end = request_header_end(buffer);
    REQUIRE(header_end != 0);
    REQUIRE(replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, 3, lit_str("z")));
    CHECK(strstr(buffer, "Content-Length: 1\r\n") != nullptr);
    const char* expected_tail = "zGET /next HTTP/1.1\r\n\r\n";
    CHECK(memcmp(buffer + header_end, expected_tail, strlen(expected_tail)) == 0);
    CHECK_EQ(total, test::checked_test_difference<i64>(strlen(tail), 2u));

    memcpy(buffer, same, strlen(same));
    total = static_cast<u32>(strlen(same));
    header_end = request_header_end(buffer);
    REQUIRE(replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, 3, lit_str("longer")));
    CHECK(strstr(buffer, "Content-Length: 6\r\n") != nullptr);
    CHECK(memcmp(buffer + header_end, "longer", 6) == 0);

    memcpy(buffer, same, strlen(same));
    total = static_cast<u32>(strlen(same));
    header_end = request_header_end(buffer);
    REQUIRE(replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, 3, lit_str("")));
    CHECK(strstr(buffer, "Content-Length: 0\r\n") != nullptr);
    CHECK_EQ(total, header_end);
}

TEST(http_parser, request_body_override_bounds_intermediate_header_expansion) {
    // Normalizing a space-less Content-Length header grows that line by one byte
    // while the body is removed entirely. The first in-place move therefore writes
    // through old_total + 1, so capacity must cover that intermediate extent even
    // though the final request is two bytes shorter.
    const char* raw = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length:3\r\n\r\nabc";
    const u32 raw_len = static_cast<u32>(strlen(raw));
    char buffer[128];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(buffer); ++i)
        buffer[i.index()] = char{0x5a};
    memcpy(buffer, raw, raw_len);
    i64 total = raw_len;
    i64 header_end = request_header_end(buffer);
    REQUIRE(header_end != 0);
    CHECK(!replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, raw_len, &header_end, 3, lit_str("")));
    CHECK_EQ(total, raw_len);
    CHECK_EQ(buffer[raw_len], static_cast<char>(0x5a));  // guard byte untouched

    total = raw_len;
    header_end = request_header_end(buffer);
    REQUIRE(replace_h1_body_in_place(reinterpret_cast<u8*>(buffer),
                                     &total,
                                     test::checked_test_sum(raw_len, 1u),
                                     &header_end,
                                     3,
                                     lit_str("")));
    CHECK(strstr(buffer, "Content-Length: 0\r\n") != nullptr);
    CHECK_EQ(total, test::checked_test_difference(raw_len, 2u));
    CHECK_EQ(buffer[test::checked_test_sum(raw_len, 1u)], char{0x5a});
}

TEST(http_parser, request_body_override_preserves_64k_body_limit) {
    const char* raw = "POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\na";
    char buffer[66000];
    char body[65536];
    memset(body, 'z', sizeof(body));
    const auto length = strlen(raw);
    memcpy(buffer, raw, length);
    i64 header_end = request_header_end(buffer);
    i64 total = test::checked_test_sum<i64>(header_end, 1);
    CHECK(!replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, -1, {body, 65537}));
    CHECK(memcmp(buffer, raw, length) == 0);
    REQUIRE(replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, -1, {body, 65536}));
    CHECK_EQ(test::checked_test_difference<i64>(total, header_end), 65536);
    CHECK(memcmp(buffer + header_end, body, sizeof(body)) == 0);
}

TEST(http_parser, request_body_override_rejects_invalid_signed_extents_without_mutation) {
    const char* raw = "POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\na";
    char buffer[128];
    const auto length = strlen(raw);
    memcpy(buffer, raw, length);
    const i64 original_header_end = request_header_end(buffer);
    i64 total = -1;
    i64 header_end = original_header_end;
    CHECK(!replace_h1_body_in_place(
        reinterpret_cast<u8*>(buffer), &total, sizeof(buffer), &header_end, -1, lit_str("z")));
    CHECK_EQ(total, -1);
    CHECK_EQ(header_end, original_header_end);
    CHECK(memcmp(buffer, raw, length) == 0);
    total = test::checked_test_sum<i64>(original_header_end, 1);
    CHECK(!replace_h1_body_in_place(reinterpret_cast<u8*>(buffer),
                                    &total,
                                    test::checked_test_difference<i64>(total, 1),
                                    &header_end,
                                    -1,
                                    lit_str("z")));
    CHECK(memcmp(buffer, raw, length) == 0);
    CHECK_EQ(total, test::checked_test_sum<i64>(original_header_end, 1));
    CHECK_EQ(header_end, original_header_end);
}

TEST(http_parser, request_body_override_rejects_ambiguous_or_oversized_frames) {
    char buffer[128];
    const char* duplicate =
        "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na";
    const char* chunked =
        "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n";
    const char* missing = "POST /x HTTP/1.1\r\nHost: a\r\n\r\na";
    const char* valid = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\na";
    const char* invalid[] = {duplicate, chunked, missing};
    for (const char* raw : invalid) {
        memcpy(buffer, raw, strlen(raw));
        range_int<0, 1000> input_length;
        REQUIRE(input_length.try_set(strlen(raw)));
        i64 total = input_length.value();
        i64 header_end = request_header_end(buffer);
        CHECK(!replace_h1_body_in_place(reinterpret_cast<u8*>(buffer),
                                        &total,
                                        sizeof(buffer),
                                        &header_end,
                                        -1,
                                        lit_str("sanitized")));
    }
    memcpy(buffer, valid, strlen(valid));
    range_int<0, 1000> input_length;
    REQUIRE(input_length.try_set(strlen(valid)));
    i64 total = input_length.value();
    i64 header_end = request_header_end(buffer);
    CHECK(!replace_h1_body_in_place(reinterpret_cast<u8*>(buffer),
                                    &total,
                                    sizeof(buffer),
                                    &header_end,
                                    2,
                                    lit_str("sanitized")));
}

TEST(http_parser, request_header_raw_and_trimmed_spans_preserve_whitespace) {
    HttpParser parser;
    ParsedRequest req;
    const char request[] = "GET / HTTP/1.1\r\nX-Test:  one \t\r\nEmpty:\r\n\r\n";
    REQUIRE_EQ(parser.parse(reinterpret_cast<const u8*>(request), sizeof(request) - 1, &req),
               ParseStatus::Complete);
    REQUIRE_EQ(req.header_count, 2u);
    CHECK(req.headers[0].name.eq(lit_str("X-Test")));
    CHECK(req.headers[0].value.eq(lit_str("one")));
    CHECK(req.headers[0].raw_value.eq(lit_str("  one \t")));
    CHECK(req.headers[1].name.eq(lit_str("Empty")));
    CHECK_EQ(req.headers[1].value.len.value(), 0);
    CHECK_EQ(req.headers[1].raw_value.len.value(), 0);
}

[[nodiscard]] static ParseStatus parse_incremental_i64(const u8* raw,
                                                       i64 len,
                                                       ParsedRequest* req,
                                                       HttpParser* parser) {
    parser->reset();
    range_int<0> input_len;
    if (!input_len.try_set(len)) RUT_TRAP("parse_incremental_i64 length out of range");
    range_int<1> i;
    while (i.value() <= input_len.value()) {
        const ParseStatus s = parser->parse(raw, i.value(), req);
        if (s != ParseStatus::Incomplete) return s;
        if (i.value() == input_len.value()) break;
        range_int<1, INT64_MAX> prev;
        if (!prev.try_set(i.value())) RUT_TRAP("parse_incremental_i64 cursor overflow");
        i = prev + range_constant<1>();
    }
    return ParseStatus::Incomplete;
}

[[nodiscard]] static ParseStatus parse_response_incremental_i64(const u8* raw,
                                                                i64 len,
                                                                ParsedResponse* resp,
                                                                HttpResponseParser* parser) {
    parser->reset();
    range_int<0> input_len;
    if (!input_len.try_set(len)) RUT_TRAP("parse_response_incremental_i64 length out of range");
    range_int<1> i;
    while (i.value() <= input_len.value()) {
        const ParseStatus s = parser->parse(raw, i.value(), resp);
        if (s != ParseStatus::Incomplete) return s;
        if (i.value() == input_len.value()) break;
        range_int<1, INT64_MAX> prev;
        if (!prev.try_set(i.value())) RUT_TRAP("parse_response_incremental_i64 cursor overflow");
        i = prev + range_constant<1>();
    }
    return ParseStatus::Incomplete;
}

// ============================================================================
// Adversarial Security Test Suite (#1503)
// ============================================================================

namespace {

[[nodiscard]] char sec_char(range_int<0, 256> value) {
    const u8 byte = value.to<u8>();
    char ch = 0;
    __builtin_memcpy(&ch, &byte, 1);
    return ch;
}

[[nodiscard]] i64 sec_len_i64(size_t value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("test length out of range");
    return len.value();
}

template <size_t Cap>
struct SecBuf {
    char data[Cap]{};
    range_int<0, __int128_t{Cap} + 1> len{};

    void append_bytes(const char* src, i64 count) {
        range_int<0, __int128_t{Cap} + 1> n;
        if (!n.try_set(count)) RUT_TRAP("test buffer append count out of range");
        range_int<0, __int128_t{Cap} + 1> next;
        if (!next.try_set((len + n).value())) RUT_TRAP("test buffer overflow");
        checked_index_range<Cap> copy_range;
        if (!decltype(copy_range)::try_make(n.value(), &copy_range))
            RUT_TRAP("test buffer append range out of bounds");
        for (const auto i : copy_range) {
            range_int<0, Cap> dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("test buffer index out of bounds");
            dst.at(data) = src[i.index()];
        }
        len = next;
    }

    void append(const char* lit) { append_bytes(lit, sec_len_i64(strlen(lit))); }

    void append_repeat(i64 count, char ch) {
        range_int<0, __int128_t{Cap} + 1> n;
        if (!n.try_set(count)) RUT_TRAP("test buffer repeat count out of range");
        range_int<0, __int128_t{Cap} + 1> next;
        if (!next.try_set((len + n).value())) RUT_TRAP("test buffer overflow");
        checked_index_range<Cap> fill_range;
        if (!decltype(fill_range)::try_make(n.value(), &fill_range))
            RUT_TRAP("test buffer repeat range out of bounds");
        for (const auto i : fill_range) {
            range_int<0, Cap> dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("test buffer index out of bounds");
            dst.at(data) = ch;
        }
        len = next;
    }

    void push(char ch) {
        range_int<0, Cap> dst;
        if (!dst.try_set(len.value())) RUT_TRAP("test buffer push overflow");
        dst.at(data) = ch;
        if (!len.try_increment()) RUT_TRAP("test buffer push length overflow");
    }

    void append_index(i64 value) {
        range_int<0> v;
        if (!v.try_set(value)) RUT_TRAP("test buffer index value negative");
        char digits[24]{};
        range_int<0, sizeof(digits) + 1> write_pos;
        if (!write_pos.try_set(sizeof(digits))) RUT_TRAP("test buffer digits init failed");
        if (v.value() == 0) {
            if (!write_pos.try_decrement()) RUT_TRAP("test buffer digits underflow");
            range_int<0, sizeof(digits)> slot;
            if (!slot.try_set(write_pos.value())) RUT_TRAP("test buffer digits slot invalid");
            slot.at(digits) = '0';
        } else {
            while (v.value() > 0) {
                const auto digit = bounded_remainder<10>(v.to_u64());
                if (!write_pos.try_decrement()) RUT_TRAP("test buffer digits underflow");
                range_int<0, sizeof(digits)> slot;
                if (!slot.try_set(write_pos.value())) RUT_TRAP("test buffer digits slot invalid");
                slot.at(digits) = sec_char(range_constant<'0'>() + digit);
                v = v.divided_by<10>();
            }
        }
        const auto digit_len = range_constant<sizeof(digits)>() - write_pos;
        range_int<0, sizeof(digits)> start_slot;
        if (!start_slot.try_set(write_pos.value())) RUT_TRAP("test buffer digits start invalid");
        append_bytes(digits + start_slot.index(), digit_len.value());
    }

    [[nodiscard]] const u8* bytes() const { return reinterpret_cast<const u8*>(data); }
    [[nodiscard]] i64 size() const { return len.value(); }
    [[nodiscard]] Str str() const { return Str{data, len.value()}; }
};

}  // namespace

TEST(parser_security, exhaustive_256_byte_matrix_h1_request_line_and_headers) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    HttpParser parser;
    ParsedRequest req;

    // Test at both short (scalar tail) and SIMD-lane-crossing offsets (15/16/17/31/32/33).
    const i64 kPrefixLens[] = {1, 15, 16, 17, 31, 32, 33};
    for (const i64 prefix_len : kPrefixLens) {
        // 1. Request target bytes: visible ASCII (0x21..0x7E) only.
        for (const auto b : kBytes) {
            SecBuf<128> raw;
            raw.append("GET /");
            raw.append_repeat(prefix_len, 'a');
            raw.push(sec_char(b));
            raw.append("b HTTP/1.1\r\nHost: x\r\n\r\n");
            const ParseStatus s = parser.parse(raw.bytes(), raw.size(), &req);
            const bool expect_ok = (b.value() >= 0x21 && b.value() <= 0x7e);
            if (expect_ok) {
                CHECK_EQ(s, ParseStatus::Complete);
            } else {
                CHECK_EQ(s, ParseStatus::Error);
            }
        }

        // 2. Header name bytes: RFC 9110 tchar only.
        for (const auto b : kBytes) {
            SecBuf<128> raw;
            raw.append("GET / HTTP/1.1\r\nX-");
            raw.append_repeat(prefix_len, 'a');
            raw.push(sec_char(b));
            raw.append("z: val\r\n\r\n");
            const ParseStatus s = parser.parse(raw.bytes(), raw.size(), &req);
            const bool expect_ok = is_http_tchar(b.to<u8>()) || b.value() == ':';
            // Note: b == ':' splits header name earlier and puts "z: val" in value,
            // which is valid HTTP header syntax; every non-tchar non-':' byte must fail.
            if (expect_ok) {
                CHECK_EQ(s, ParseStatus::Complete);
            } else {
                CHECK_EQ(s, ParseStatus::Error);
            }
        }

        // 3. Header value bytes: HTAB, SP..0x7E, and obs-text (0x80..0xFF).
        // Rejects NUL, CR, LF, all other C0 controls, and DEL (0x7F).
        for (const auto b : kBytes) {
            SecBuf<128> raw;
            raw.append("GET / HTTP/1.1\r\nX-Val: ");
            raw.append_repeat(prefix_len, 'v');
            raw.push(sec_char(b));
            raw.append("end\r\n\r\n");
            const ParseStatus s = parser.parse(raw.bytes(), raw.size(), &req);
            const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
            if (expect_ok) {
                CHECK_EQ(s, ParseStatus::Complete);
            } else {
                CHECK_EQ(s, ParseStatus::Error);
            }
        }
    }
}

TEST(parser_security, exhaustive_256_byte_matrix_h1_response_reason_and_headers) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    HttpResponseParser parser;
    ParsedResponse resp;

    // 1. Response status-line reason phrase: RFC 9112 §4 forbids NUL, bare LF,
    // other C0 controls (except HTAB), and DEL.
    for (const auto b : kBytes) {
        SecBuf<128> raw;
        raw.append("HTTP/1.1 200 O");
        raw.push(sec_char(b));
        raw.append("K\r\nContent-Length: 0\r\n\r\n");
        const ParseStatus s = parser.parse(raw.bytes(), raw.size(), &resp);
        const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
        if (expect_ok) {
            CHECK_EQ(s, ParseStatus::Complete);
        } else {
            CHECK_EQ(s, ParseStatus::Error);
        }
    }

    // Explicitly verify bare LF header injection inside status line is rejected.
    const char* injected_status =
        "HTTP/1.1 200 OK\nSet-Cookie: admin=1\r\nContent-Length: 0\r\n\r\n";
    CHECK_EQ(parser.parse(reinterpret_cast<const u8*>(injected_status),
                          sec_len_i64(strlen(injected_status)),
                          &resp),
             ParseStatus::Error);

    // 2. Response header value bytes across SIMD boundary.
    for (const i64 prefix_len : {1, 16, 33}) {
        for (const auto b : kBytes) {
            SecBuf<128> raw;
            raw.append("HTTP/1.1 200 OK\r\nX-Resp: ");
            raw.append_repeat(prefix_len, 'r');
            raw.push(sec_char(b));
            raw.append("z\r\n\r\n");
            const ParseStatus s = parser.parse(raw.bytes(), raw.size(), &resp);
            const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
            if (expect_ok) {
                CHECK_EQ(s, ParseStatus::Complete);
            } else {
                CHECK_EQ(s, ParseStatus::Error);
            }
        }
    }
}

TEST(parser_security, request_smuggling_and_framing_adversarial_corpus) {
    HttpParser parser;
    ParsedRequest req;

    // Must be rejected outright by HttpParser::parse.
    const char* kRejectVectors[] = {
        // CL + TE smuggling (both orders, case variations).
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\ntransfer-encoding: CHUNKED\r\ncontent-length: 0\r\n\r\n",
        // Conflicting / malformed Content-Length values.
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5 5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5abc\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999\r\n\r\n",
        // Line-ending & obs-fold & colon-whitespace smuggling.
        "GET / HTTP/1.1\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\nX-Smuggled: 1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost\t: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n folded: value\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n\tfolded: value\r\n\r\n",
        "GET / HTTP/1.1\r\n: empty-name\r\n\r\n",
        // Request-line framing / version smuggling.
        "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET /  HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.2\r\nHost: a\r\n\r\n",
        "GET / HTTP/2.0\r\nHost: a\r\n\r\n",
        "GET / http/1.1\r\nHost: a\r\n\r\n",
        "get / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET /a b HTTP/1.1\r\nHost: a\r\n\r\n",
    };

    for (const char* raw : kRejectVectors) {
        const i64 len = sec_len_i64(strlen(raw));
        CHECK_EQ(parser.parse(reinterpret_cast<const u8*>(raw), len, &req), ParseStatus::Error);
        // Incremental byte-by-byte parsing must also reject (never complete).
        CHECK_EQ(parse_incremental_i64(reinterpret_cast<const u8*>(raw), len, &req, &parser),
                 ParseStatus::Error);
    }

    // Obfuscated Transfer-Encoding variants must NEVER classify as FinalChunked.
    const char* kUnsupportedTeVectors[] = {
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;q=1\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: , chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked,\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: "
        "chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: "
        "chunked\r\n\r\n",
    };
    for (const char* raw : kUnsupportedTeVectors) {
        const i64 len = sec_len_i64(strlen(raw));
        REQUIRE_EQ(parser.parse(reinterpret_cast<const u8*>(raw), len, &req),
                   ParseStatus::Complete);
        CHECK(req.transfer_encoding == RequestTransferEncoding::Unsupported);
    }
}

TEST(parser_security, streaming_splits_and_simd_scalar_oracle_parity) {
    // Corpus spanning 16/32/64-byte SIMD boundaries for URI, header names, and values.
    const char* kValidCorpus[] = {
        "GET /a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p?k=1&v=2 HTTP/1.1\r\n"
        "Host: long-example-hostname-crossing-simd-lanes.example.com\r\n"
        "X-Very-Long-Header-Name-Crossing-32-Byte-Lane: "
        "value-that-crosses-multiple-16-and-32-byte-simd-blocks-0123456789\r\n"
        "Content-Length: 0\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET ///multi///slash///path///?a=1#frag HTTP/1.1\r\nHost: a\r\n\r\n",
    };

    for (const char* raw : kValidCorpus) {
        const auto* bytes = reinterpret_cast<const u8*>(raw);
        const i64 len = sec_len_i64(strlen(raw));
        HttpParser whole_parser;
        ParsedRequest whole_req;
        REQUIRE_EQ(whole_parser.parse(bytes, len, &whole_req), ParseStatus::Complete);

        // Byte-by-byte incremental must match whole-buffer parse identically.
        HttpParser inc_parser;
        ParsedRequest inc_req;
        REQUIRE_EQ(parse_incremental_i64(bytes, len, &inc_req, &inc_parser), ParseStatus::Complete);
        CHECK_EQ(inc_parser.header_end, whole_parser.header_end);
        CHECK_EQ(inc_req.header_count, whole_req.header_count);
        CHECK(inc_req.path.eq(whole_req.path));
        CHECK_EQ(inc_req.path_canon.ptr != nullptr, whole_req.path_canon.ptr != nullptr);
        if (whole_req.path_canon.ptr) CHECK(inc_req.path_canon.eq(whole_req.path_canon));

        // Verify active SIMD scanners match scalar semantics across every sub-offset.
        constexpr i64 kMaxOracleLen = 512;
        checked_index_range<kMaxOracleLen> offsets;
        REQUIRE(decltype(offsets)::try_make(len, &offsets));
        simd::ScanExtent limit;
        REQUIRE(limit.try_set(len));
        for (const auto off : offsets) {
            simd::ScanExtent start;
            REQUIRE(start.try_set(off.value()));
            i64 simd_canon = -1;
            const i64 simd_uri = simd::scan_uri(bytes, start, limit, &simd_canon);
            // Reference scalar scan_uri
            range_int<0, kMaxOracleLen + 1> ref_canon;
            REQUIRE(ref_canon.try_set(len));
            i64 ref_uri = len;
            for (const auto p : offsets) {
                if (p.value() < off.value()) continue;
                const u8 ch = bytes[p.index()];
                if (ch == ' ') {
                    if (ref_canon.value() == len) REQUIRE(ref_canon.try_set(p.value()));
                    ref_uri = p.value();
                    break;
                }
                if (ch < 0x21 || ch > 0x7e) {
                    ref_uri = -1;
                    break;
                }
                if ((ch == '?' || ch == '#') && ref_canon.value() == len)
                    REQUIRE(ref_canon.try_set(p.value()));
            }
            CHECK_EQ(simd_uri, ref_uri);
            if (ref_uri >= 0) CHECK_EQ(simd_canon, ref_canon.value());

            const i64 simd_val = simd::scan_header_value(bytes, start, limit);
            i64 ref_val = len;
            for (const auto p : offsets) {
                if (p.value() < off.value()) continue;
                const u8 ch = bytes[p.index()];
                if (ch == '\r') {
                    ref_val = p.value();
                    break;
                }
                if ((ch < 0x20 && ch != '\t') || ch == 0x7f) {
                    ref_val = -1;
                    break;
                }
            }
            CHECK_EQ(simd_val, ref_val);
        }
    }
}

TEST(parser_security, uri_normalize_exhaustive_percent_never_decodes_crlf_or_controls) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    static constexpr char kHex[] = "0123456789abcdef";
    char out[256];
    i64 out_len = 0;

    // Every %00..%FF byte encoded in a path must never produce raw control/space/DEL bytes.
    for (const auto b : kBytes) {
        const auto hi = b.divided_by<16>();
        const auto lo = bounded_remainder<16>(b.to_u64());
        char raw[8] = {'/', 'a', '/', '%', hi.at(kHex), lo.at(kHex), 'z', '\0'};
        const Str input{raw, 7};
        REQUIRE(forward_target_valid(input));
        REQUIRE(normalize_forward_target(input, out, sizeof(out), &out_len));
        REQUIRE(out_len > 0);
        CHECK_EQ(range_constant<0>().at(out), '/');
        checked_index_range<sizeof(out)> out_range;
        REQUIRE(decltype(out_range)::try_make(out_len, &out_range));
        for (const auto i : out_range) {
            const u8 ch = byte_value(i.at(out));
            // Unlike NGINX $uri, Rut's normalizer must NEVER decode %0d/%0a/%00 into raw CRLF/NUL.
            CHECK(ch >= 0x21 && ch <= 0x7e);
        }
    }

    // %0d%0a must stay percent-encoded (uppercased), never become raw CRLF.
    REQUIRE(
        normalize_forward_target(lit_str("/x%0d%0aSet-Cookie:%20a=1"), out, sizeof(out), &out_len));
    CHECK((Str{out, out_len}.eq(lit_str("/x%0D%0ASet-Cookie:%20a=1"))));

    // Dot-segments and encoded dot-segments resolve safely and never escape root.
    REQUIRE(normalize_forward_target(lit_str("/public/%2e%2e/admin"), out, sizeof(out), &out_len));
    CHECK((Str{out, out_len}.eq(lit_str("/admin"))));
    REQUIRE(normalize_forward_target(lit_str("/../../../etc/passwd"), out, sizeof(out), &out_len));
    CHECK((Str{out, out_len}.eq(lit_str("/etc/passwd"))));
    REQUIRE(normalize_forward_target(lit_str("///a////./b/../c//"), out, sizeof(out), &out_len));
    CHECK((Str{out, out_len}.eq(lit_str("/a/c/"))));

    // Malformed percent encodings, fragments, spaces, controls, and non-origin-form must fail.
    const char* kBadTargets[] = {
        "",
        "relative/path",
        "http://evil.com/a",
        "/a%2",
        "/a%",
        "/a%zz",
        "/a%2g",
        "/a#frag",
        "/a b",
        "/a\tb",
        "/a\r\nb",
    };
    for (const char* bad : kBadTargets) {
        const Str input{bad, sec_len_i64(strlen(bad))};
        CHECK_FALSE(forward_target_valid(input));
        CHECK_FALSE(normalize_forward_target(input, out, sizeof(out), &out_len));
    }
}

TEST(parser_security, h1_response_adversarial_status_framing_and_streaming_splits) {
    HttpResponseParser parser;
    ParsedResponse resp;

    // Malformed status lines, invalid status codes, conflicting/bad CL, obs-fold, bare LF.
    const char* kBadResponses[] = {
        "HTTP/1.1 099 TooLow\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 600 TooHigh\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 20a BadDigit\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 -20 Neg\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 2000 FourDigits\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        "http/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5abc\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-A: 1\nX-Smuggled: 2\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-A: 1\r\n folded: 2\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-A : 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\n: empty\r\n\r\n",
    };
    for (const char* raw : kBadResponses) {
        const auto* bytes = reinterpret_cast<const u8*>(raw);
        const i64 len = sec_len_i64(strlen(raw));
        CHECK_EQ(parser.parse(bytes, len, &resp), ParseStatus::Error);
        CHECK_EQ(parse_response_incremental_i64(bytes, len, &resp, &parser), ParseStatus::Error);
    }

    // Valid edge-case responses: empty/omitted reason phrase, multi-token TE, sticky Connection:
    // close, and long SIMD-crossing headers — verified whole-buffer AND byte-by-byte incremental.
    const char* kValidResponses[] = {
        "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close, "
        "keep-alive\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n"
        "X-Long-Response-Header-Crossing-64-Byte-Simd-Alignment-Boundary-0123456789: "
        "value-spanning-over-sixty-four-bytes-for-sse2-avx2-avx512-verification-"
        "0123456789abcdef\r\n"
        "X-Empty:\r\nX-Ws:   \t \r\n\r\n",
    };
    for (const char* raw : kValidResponses) {
        const auto* bytes = reinterpret_cast<const u8*>(raw);
        const i64 len = sec_len_i64(strlen(raw));
        HttpResponseParser whole_p;
        ParsedResponse whole_r;
        REQUIRE_EQ(whole_p.parse(bytes, len, &whole_r), ParseStatus::Complete);

        HttpResponseParser inc_p;
        ParsedResponse inc_r;
        REQUIRE_EQ(parse_response_incremental_i64(bytes, len, &inc_r, &inc_p),
                   ParseStatus::Complete);
        CHECK_EQ(inc_p.header_end, whole_p.header_end);
        CHECK_EQ(inc_r.status_code, whole_r.status_code);
        CHECK_EQ(inc_r.header_count, whole_r.header_count);
        CHECK_EQ(inc_r.keep_alive, whole_r.keep_alive);
        CHECK_EQ(inc_r.chunked, whole_r.chunked);
        CHECK(inc_r.reason.eq(whole_r.reason));
    }
    // Verify sticky close on "Connection: close, keep-alive".
    {
        const char* sticky =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close, "
            "keep-alive\r\n\r\n";
        REQUIRE_EQ(
            parser.parse(reinterpret_cast<const u8*>(sticky), sec_len_i64(strlen(sticky)), &resp),
            ParseStatus::Complete);
        CHECK(resp.chunked);
        CHECK(resp.connection_close);
        CHECK_FALSE(resp.keep_alive);
    }
}

TEST(parser_security, h1_method_capacity_and_64byte_simd_lane_boundaries) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    HttpParser parser;
    ParsedRequest req;

    // 1. Method 256-byte matrix: any bogus method byte must reject.
    for (const auto b : kBytes) {
        if (b.value() == 'G') continue;
        SecBuf<64> raw;
        raw.push(sec_char(b));
        raw.append("ET / HTTP/1.1\r\nHost: x\r\n\r\n");
        CHECK_EQ(parser.parse(raw.bytes(), raw.size(), &req), ParseStatus::Error);
    }
    // Non-standard / malformed method tokens and OPTIONS/CONNECT target forms.
    const char* kBadMethods[] = {
        "UNKNOWN / HTTP/1.1\r\nHost: x\r\n\r\n",
        "GETS / HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT\t host:443 HTTP/1.1\r\nHost: host:443\r\n\r\n",
        "OPTIONS * HTTP/1.1 \r\nHost: x\r\n\r\n",
    };
    for (const char* bad : kBadMethods) {
        CHECK_EQ(parser.parse(reinterpret_cast<const u8*>(bad), sec_len_i64(strlen(bad)), &req),
                 ParseStatus::Error);
    }
    // OPTIONS *?a=1 is non-origin-form: path_canon must remain {nullptr, 0}.
    {
        const char* opt = "OPTIONS *?a=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        REQUIRE_EQ(parser.parse(reinterpret_cast<const u8*>(opt), sec_len_i64(strlen(opt)), &req),
                   ParseStatus::Complete);
        CHECK(req.path_canon.ptr == nullptr);
        CHECK_EQ(req.path_canon.len.value(), 0);
    }

    // 2. Exact kMaxHeaders (128) vs kMaxHeaders + 1 (129) on request & response.
    {
        constexpr auto kMaxHeadersVal = range_constant<kMaxHeaders>();
        constexpr auto kReqSlots = checked_index_range<kMaxHeaders>::constant<kMaxHeaders>();
        constexpr auto kRespSlots =
            checked_index_range<kMaxHeaders + 1>::constant<kMaxHeaders + 1>();
        SecBuf<2048> req64;
        req64.append("GET / HTTP/1.1\r\n");
        for (const auto i : kReqSlots) {
            req64.append("X-H");
            req64.append_index(i.value());
            req64.append(": v\r\n");
        }
        SecBuf<2048> req65 = req64;
        req65.append("X-Overflow: v\r\n\r\n");
        req64.append("\r\n");
        REQUIRE_EQ(parser.parse(req64.bytes(), req64.size(), &req), ParseStatus::Complete);
        CHECK_EQ(range_int{req.header_count}.value(), kMaxHeadersVal.value());
        CHECK_EQ(parser.parse(req65.bytes(), req65.size(), &req), ParseStatus::Error);

        // Response allows >kMaxHeaders while setting headers_truncated = true.
        SecBuf<2048> resp65;
        resp65.append("HTTP/1.1 200 OK\r\n");
        for (const auto i : kRespSlots) {
            resp65.append("X-R");
            resp65.append_index(i.value());
            resp65.append(": v\r\n");
        }
        resp65.append("\r\n");
        HttpResponseParser rp;
        ParsedResponse pr;
        REQUIRE_EQ(rp.parse(resp65.bytes(), resp65.size(), &pr), ParseStatus::Complete);
        CHECK(pr.headers_truncated);
        CHECK_EQ(range_int{pr.header_count}.value(), kMaxHeadersVal.value());
    }

    // 3. Long URI / header name / header value crossing 64-byte AVX-512 lanes (63..129, 4096).
    const i64 kLongOffsets[] = {63, 64, 65, 127, 128, 129, 4096};
    const range_int<0, 256> kEvilBytes[] = {
        range_constant<0x00>(),
        range_constant<0x0a>(),
        range_constant<0x1f>(),
        range_constant<0x7f>(),
    };
    for (const i64 off : kLongOffsets) {
        // Valid long URI, header name, and header value.
        SecBuf<16384> ok;
        ok.append("GET /");
        ok.append_repeat(off, 'p');
        ok.append(" HTTP/1.1\r\nX-");
        ok.append_repeat(off, 'n');
        ok.append(": ");
        ok.append_repeat(off, 'v');
        ok.append("\r\n\r\n");
        CHECK_EQ(parser.parse(ok.bytes(), ok.size(), &req), ParseStatus::Complete);

        // Plant NUL / LF / DEL right at offset `off` inside URI, name, and value.
        for (const auto evil : kEvilBytes) {
            SecBuf<8192> bad_uri;
            bad_uri.append("GET /");
            bad_uri.append_repeat(off, 'p');
            bad_uri.push(sec_char(evil));
            bad_uri.append("z HTTP/1.1\r\nHost: x\r\n\r\n");
            CHECK_EQ(parser.parse(bad_uri.bytes(), bad_uri.size(), &req), ParseStatus::Error);

            SecBuf<8192> bad_val;
            bad_val.append("GET / HTTP/1.1\r\nX-V: ");
            bad_val.append_repeat(off, 'v');
            bad_val.push(sec_char(evil));
            bad_val.append("z\r\n\r\n");
            CHECK_EQ(parser.parse(bad_val.bytes(), bad_val.size(), &req), ParseStatus::Error);
        }
    }
}

TEST(parser_security, uri_normalize_and_exact_path_boundaries_and_aliasing) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();

    // 1. Exact kMaxForwardTargetBytes (8192 accepted, 8193 rejected) & capacity/null guards.
    constexpr auto kMaxTarget = range_constant<kMaxForwardTargetBytes>();
    constexpr auto kTargetMinusOne = kMaxTarget - range_constant<1>();
    constexpr auto kTargetPlusOne = kMaxTarget + range_constant<1>();
    SecBuf<kMaxForwardTargetBytes + 2> max_ok;
    max_ok.push('/');
    max_ok.append_repeat(kTargetMinusOne.value(), 'a');
    SecBuf<kMaxForwardTargetBytes + 2> too_long;
    too_long.push('/');
    too_long.append_repeat(kMaxTarget.value(), 'a');
    char big_out[kMaxForwardTargetBytes + 2];
    i64 out_len = 0;

    CHECK(forward_target_valid(max_ok.str()));
    CHECK(normalize_forward_target(max_ok.str(), big_out, kMaxTarget.value(), &out_len));
    CHECK_EQ(out_len, kMaxTarget.value());
    CHECK_FALSE(normalize_forward_target(max_ok.str(), big_out, kTargetMinusOne.value(), &out_len));
    CHECK_FALSE(forward_target_valid(too_long.str()));
    CHECK_EQ(too_long.size(), kTargetPlusOne.value());
    CHECK_FALSE(normalize_forward_target(too_long.str(), big_out, sizeof(big_out), &out_len));
    CHECK_FALSE(normalize_forward_target(lit_str("/ok"), nullptr, 16, &out_len));
    CHECK_FALSE(normalize_forward_target(lit_str("/ok"), big_out, 16, nullptr));

    // Trailing dot-segment and query preservation invariants.
    struct NormCase {
        const char* in;
        const char* expected;
    };
    const NormCase kNormCases[] = {
        {"/a/..", "/"},
        {"/a/b/..", "/a/"},
        {"/a/b/.", "/a/b/"},
        {"/a/%2e", "/a/"},
        {"/a/%2e%2e", "/"},
        {"/a/b/../c?x=../%2e%2e&y=1", "/a/c?x=../%2e%2e&y=1"},
        {"/", "/"},
    };
    for (const auto& tc : kNormCases) {
        const Str input{tc.in, sec_len_i64(strlen(tc.in))};
        REQUIRE(normalize_forward_target(input, big_out, sizeof(big_out), &out_len));
        CHECK((Str{big_out, out_len}.eq({tc.expected, sec_len_i64(strlen(tc.expected))})));
    }

    // 2. normalize_exact_path_slashes: 256-byte control/fragment matrix, bounds, and alias
    // rejection.
    char exact_out[128];
    auto exact_len = kMaxExactPathViewLen;
    exact_len = 0;
    for (const auto b : kBytes) {
        char raw[5] = {'/', 'a', sec_char(b), 'b', '\0'};
        const auto res =
            normalize_exact_path_slashes({raw, 4}, exact_out, sizeof(exact_out), &exact_len);
        const bool expect_ok = (b.value() >= 0x20 && b.value() != 0x7f && b.value() != '#');
        CHECK_EQ(res == ExactPathNormalizationResult::Success, expect_ok);
    }
    // Leading double-slash must fail closed.
    CHECK_EQ(
        normalize_exact_path_slashes(lit_str("//api"), exact_out, sizeof(exact_out), &exact_len),
        ExactPathNormalizationResult::InvalidInput);
    // Exact kMaxExactPathViewLen (62) vs 63 overflow.
    constexpr auto kMaxExact = range_constant<kMaxExactPathViewLen>();
    SecBuf<kMaxExactPathViewLen + 2> exact62;
    exact62.push('/');
    exact62.append_repeat((kMaxExact - range_constant<1>()).value(), 'x');
    SecBuf<kMaxExactPathViewLen + 2> exact63;
    exact63.push('/');
    exact63.append_repeat(kMaxExact.value(), 'x');
    CHECK_EQ(normalize_exact_path_slashes(exact62.str(), exact_out, sizeof(exact_out), &exact_len),
             ExactPathNormalizationResult::Success);
    CHECK_EQ(exact_len, kMaxExactPathViewLen);
    CHECK_EQ(normalize_exact_path_slashes(exact63.str(), exact_out, sizeof(exact_out), &exact_len),
             ExactPathNormalizationResult::OutputOverflow);
    // Aliased input/output ranges must be rejected transactionally.
    char alias_buf[16] = "/a//b";
    CHECK_EQ(normalize_exact_path_slashes({alias_buf, 5}, alias_buf, sizeof(alias_buf), &exact_len),
             ExactPathNormalizationResult::InvalidInput);
    CHECK_EQ(normalize_exact_path_slashes(
                 {alias_buf, 5}, alias_buf + 2, sizeof(alias_buf) - 2, &exact_len),
             ExactPathNormalizationResult::InvalidInput);
}

TEST(parser_security, seam_special_methods_upgrade_100continue_and_response_poisoning) {
    HttpParser req_parser;
    ParsedRequest req;

    // 1. CONNECT authority-form & OPTIONS asterisk-form must leave path_canon null.
    {
        const char* conn_req =
            "CONNECT upstream.example.com:443 HTTP/1.1\r\n"
            "Host: upstream.example.com:443\r\n\r\n";
        REQUIRE_EQ(req_parser.parse(
                       reinterpret_cast<const u8*>(conn_req), sec_len_i64(strlen(conn_req)), &req),
                   ParseStatus::Complete);
        CHECK_EQ(req.method, HttpMethod::CONNECT);
        CHECK(req.path.eq(lit_str("upstream.example.com:443")));
        CHECK(req.path_canon.ptr == nullptr);
        CHECK_EQ(req.path_canon.len.value(), 0);
    }

    // 2. Expect: 100-continue with CL and with Transfer-Encoding: chunked, plus CL+TE rejection.
    {
        const char* exp_cl =
            "POST /upload HTTP/1.1\r\nHost: x\r\n"
            "Expect: 100-continue\r\nContent-Length: 10\r\n\r\n";
        REQUIRE_EQ(req_parser.parse(
                       reinterpret_cast<const u8*>(exp_cl), sec_len_i64(strlen(exp_cl)), &req),
                   ParseStatus::Complete);
        CHECK(req.has_content_length);
        CHECK_EQ(req.content_length, 10);

        const char* exp_te =
            "POST /upload HTTP/1.1\r\nHost: x\r\n"
            "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
        REQUIRE_EQ(req_parser.parse(
                       reinterpret_cast<const u8*>(exp_te), sec_len_i64(strlen(exp_te)), &req),
                   ParseStatus::Complete);
        CHECK(req.transfer_encoding == RequestTransferEncoding::FinalChunked);

        const char* exp_smuggle =
            "POST /upload HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n"
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        CHECK_EQ(
            req_parser.parse(
                reinterpret_cast<const u8*>(exp_smuggle), sec_len_i64(strlen(exp_smuggle)), &req),
            ParseStatus::Error);
    }

    // 3. Upgrade: websocket framing — Connection: close MUST suppress Upgrade across split headers.
    {
        const char* ws_ok =
            "GET /ws HTTP/1.1\r\nHost: x\r\n"
            "Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n";
        REQUIRE_EQ(
            req_parser.parse(reinterpret_cast<const u8*>(ws_ok), sec_len_i64(strlen(ws_ok)), &req),
            ParseStatus::Complete);
        CHECK(req.upgrade);
        CHECK(req.upgrade_is_websocket);

        const char* ws_closed =
            "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        REQUIRE_EQ(
            req_parser.parse(
                reinterpret_cast<const u8*>(ws_closed), sec_len_i64(strlen(ws_closed)), &req),
            ParseStatus::Complete);
        CHECK(req.connection_close);
        CHECK_FALSE(req.keep_alive);
        CHECK_FALSE(req.upgrade);
    }

    // 4. Response-queue poisoning & sticky Connection: close across split response headers.
    HttpResponseParser resp_parser;
    ParsedResponse resp;
    {
        const char* split_close =
            "HTTP/1.1 200 OK\r\n"
            "Connection: close\r\n"
            "Connection: keep-alive\r\n"
            "Content-Length: 0\r\n\r\n";
        REQUIRE_EQ(
            resp_parser.parse(
                reinterpret_cast<const u8*>(split_close), sec_len_i64(strlen(split_close)), &resp),
            ParseStatus::Complete);
        CHECK(resp.connection_close);
        CHECK_FALSE(resp.keep_alive);

        const char* rev_close =
            "HTTP/1.1 200 OK\r\n"
            "Connection: keep-alive\r\n"
            "Connection: close\r\n"
            "Content-Length: 0\r\n\r\n";
        REQUIRE_EQ(
            resp_parser.parse(
                reinterpret_cast<const u8*>(rev_close), sec_len_i64(strlen(rev_close)), &resp),
            ParseStatus::Complete);
        CHECK(resp.connection_close);
        CHECK_FALSE(resp.keep_alive);
    }

    // 5. Informational 100/103 response chained directly before 200 OK in the same read buffer:
    // header_end must land cleanly on byte 0 of the final response without consuming any of it.
    {
        static constexpr char kInfoPart[] = "HTTP/1.1 100 Continue\r\n\r\n";
        static constexpr char kChained[] =
            "HTTP/1.1 100 Continue\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        constexpr i64 kChainedLen = range_constant<sizeof(kChained) - 1>().value();
        constexpr i64 kInfoLen = range_constant<sizeof(kInfoPart) - 1>().value();
        constexpr i64 kFinalLen =
            (range_constant<sizeof(kChained) - 1>() - range_constant<sizeof(kInfoPart) - 1>())
                .value();
        const auto* bytes = reinterpret_cast<const u8*>(kChained);
        REQUIRE_EQ(resp_parser.parse(bytes, kChainedLen, &resp), ParseStatus::Complete);
        CHECK_EQ(resp.status_code, 100u);
        CHECK_EQ(range_int{resp_parser.header_end}.value(), kInfoLen);

        ParsedResponse final_resp;
        REQUIRE_EQ(resp_parser.parse(bytes + kInfoLen, kFinalLen, &final_resp),
                   ParseStatus::Complete);
        CHECK_EQ(final_resp.status_code, 200u);
        CHECK(final_resp.has_content_length);
        CHECK_EQ(final_resp.content_length, 2);
        range_int<0, sizeof(kChained)> final_hdr_end;
        REQUIRE(final_hdr_end.try_set(resp_parser.header_end));
        range_int<0, sizeof(kChained)> body_off;
        REQUIRE(body_off.try_set((range_constant<kInfoLen>() + final_hdr_end).value()));
        REQUIRE_LT(body_off.value(), kChainedLen);
        CHECK_EQ(body_off.at(kChained), 'o');
    }

    // 6. HEAD response carrying Content-Length: header_end stays strictly at end of headers.
    {
        const char* head_resp =
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n";
        const i64 len = sec_len_i64(strlen(head_resp));
        REQUIRE_EQ(resp_parser.parse(reinterpret_cast<const u8*>(head_resp), len, &resp),
                   ParseStatus::Complete);
        CHECK_EQ(resp.status_code, 200u);
        CHECK(resp.has_content_length);
        CHECK_EQ(resp.content_length, 4096);
        CHECK_EQ(range_int{resp_parser.header_end}.value(), len);
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
