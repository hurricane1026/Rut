#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_parser.h"

namespace rut {

struct Http1AdmissionLedger;
struct Http2AdmissionLedger;
struct HttpResponseAdmissionLedger;

// Compile-time unforgeable linear proof that raw HTTP/1.1 request bytes passed
// strict HttpParser::parse() admission (ParseStatus::Complete, admissible
// Transfer-Encoding framing, and no literal URI fragment).
//
// Only Http1AdmissionLedger::try_admit() can mint an unconsumed permit. With
// Clang -Wconsumed -Werror=consumed:
//   1. Callers MUST branch on `if (!permit)` before entering route/proxy dispatch.
//   2. Every control-flow path MUST consume a valid permit (via transfer() into
//      admit_http1_request_for_dispatch() or explicit dismiss() on early rejection).
//   3. Forging, copying, leaking, or double-consuming a permit fails at compile time.
class RUT_CONSUMABLE(unknown) Http1AdmissionPermit {
    struct ProvenTag {};

    i64 header_end_value = 0;
    bool proven = false;

    Http1AdmissionPermit(i64 header_end, bool is_proven)
        : header_end_value(header_end), proven(is_proven) {
        if (is_proven && header_end <= 0)
            RUT_TRAP("Http1AdmissionPermit created with non-positive header_end");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    Http1AdmissionPermit(ProvenTag, i64 header_end) : header_end_value(header_end), proven(true) {
        if (header_end <= 0) RUT_TRAP("Http1AdmissionPermit created with non-positive header_end");
    }

    friend struct Http1AdmissionLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) Http1AdmissionPermit() = default;
    Http1AdmissionPermit(const Http1AdmissionPermit&) = delete;
    [[nodiscard]] Http1AdmissionPermit& operator=(const Http1AdmissionPermit&) = delete;
    Http1AdmissionPermit(Http1AdmissionPermit&&) = delete;
    [[nodiscard]] Http1AdmissionPermit& operator=(Http1AdmissionPermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~Http1AdmissionPermit() {
        if (proven) RUT_TRAP("Http1AdmissionPermit destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 header_end() const { return header_end_value; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] Http1AdmissionPermit transfer() {
        const i64 kEnd = header_end_value;
        header_end_value = 0;
        proven = false;
        return Http1AdmissionPermit{ProvenTag{}, kEnd};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 kEnd = header_end_value;
        header_end_value = 0;
        proven = false;
        return kEnd;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        header_end_value = 0;
        proven = false;
    }
};

struct Http1AdmissionLedger {
    [[nodiscard]] static Http1AdmissionPermit try_admit(const u8* buf,
                                                        i64 len,
                                                        HttpParser* parser,
                                                        ParsedRequest* req,
                                                        ParseStatus* status_out = nullptr) {
        if (!parser || !req) {
            if (status_out) *status_out = ParseStatus::Error;
            return Http1AdmissionPermit{};
        }
        parser->reset();
        const ParseStatus status = parser->parse(buf, len, req);
        if (status_out) *status_out = status;
        if (status != ParseStatus::Complete) return Http1AdmissionPermit{};
        const i64 end = range_int{parser->header_end}.value();
        if (end <= 0) return Http1AdmissionPermit{};
        if (req->target_has_fragment) return Http1AdmissionPermit{};
        if (req->host_count > 1 || req->host_invalid) return Http1AdmissionPermit{};
        if (req->transfer_encoding != RequestTransferEncoding::None &&
            req->transfer_encoding != RequestTransferEncoding::Unparsed) {
            if (req->transfer_encoding != RequestTransferEncoding::FinalChunked ||
                req->has_content_length || req->version != HttpVersion::Http11)
                return Http1AdmissionPermit{};
        }
        return Http1AdmissionPermit{end, true};
    }
};

// Single HTTP/1.1 admission sink gating routing, JIT handler, and proxy dispatch.
[[nodiscard]] inline i64 admit_http1_request_for_dispatch(
    RUT_CONSUME_PARAM Http1AdmissionPermit&& permit) {
    return permit.consume();
}

// Compile-time unforgeable linear proof that an HTTP/2 header block passed
// strict h2_headers_to_request() validation with no literal URI fragment.
class RUT_CONSUMABLE(unknown) Http2AdmissionPermit {
    struct ProvenTag {};

    bool proven = false;

    explicit Http2AdmissionPermit(bool is_proven) : proven(is_proven) {}

    RUT_RETURN_TYPESTATE(unconsumed)
    explicit Http2AdmissionPermit(ProvenTag) : proven(true) {}

    friend struct Http2AdmissionLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) Http2AdmissionPermit() = default;
    Http2AdmissionPermit(const Http2AdmissionPermit&) = delete;
    [[nodiscard]] Http2AdmissionPermit& operator=(const Http2AdmissionPermit&) = delete;
    Http2AdmissionPermit(Http2AdmissionPermit&&) = delete;
    [[nodiscard]] Http2AdmissionPermit& operator=(Http2AdmissionPermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~Http2AdmissionPermit() {
        if (proven) RUT_TRAP("Http2AdmissionPermit destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] Http2AdmissionPermit transfer() {
        proven = false;
        return Http2AdmissionPermit{ProvenTag{}};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void consume() { proven = false; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() { proven = false; }
};

struct Http2AdmissionLedger {
    [[nodiscard]] static Http2AdmissionPermit try_admit(const hpack::Header* headers,
                                                        i64 nheaders,
                                                        ParsedRequest* req,
                                                        Str* protocol_out = nullptr) {
        if (!req || !h2_headers_to_request(headers, nheaders, req, protocol_out))
            return Http2AdmissionPermit{};
        if (req->target_has_fragment) return Http2AdmissionPermit{};
        return Http2AdmissionPermit{true};
    }
};

// Single HTTP/2 admission sink gating routing, JIT handler, and proxy dispatch.
inline void admit_http2_request_for_dispatch(RUT_CONSUME_PARAM Http2AdmissionPermit&& permit) {
    permit.consume();
}

// Compile-time unforgeable linear proof that raw upstream HTTP/1.x response
// bytes passed strict HttpResponseParser::parse() admission (ParseStatus::Complete,
// valid status code, admissible Transfer-Encoding framing with no TE+CL conflict
// and no HTTP/1.0 or 1xx/204 Transfer-Encoding).
class RUT_CONSUMABLE(unknown) HttpResponseAdmissionPermit {
    struct ProvenTag {};

    i64 header_end_value = 0;
    bool proven = false;

    HttpResponseAdmissionPermit(i64 header_end, bool is_proven)
        : header_end_value(header_end), proven(is_proven) {
        if (is_proven && header_end <= 0)
            RUT_TRAP("HttpResponseAdmissionPermit created with non-positive header_end");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    HttpResponseAdmissionPermit(ProvenTag, i64 header_end)
        : header_end_value(header_end), proven(true) {
        if (header_end <= 0)
            RUT_TRAP("HttpResponseAdmissionPermit created with non-positive header_end");
    }

    friend struct HttpResponseAdmissionLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) HttpResponseAdmissionPermit() = default;
    HttpResponseAdmissionPermit(const HttpResponseAdmissionPermit&) = delete;
    [[nodiscard]] HttpResponseAdmissionPermit& operator=(const HttpResponseAdmissionPermit&) =
        delete;
    HttpResponseAdmissionPermit(HttpResponseAdmissionPermit&&) = delete;
    [[nodiscard]] HttpResponseAdmissionPermit& operator=(HttpResponseAdmissionPermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~HttpResponseAdmissionPermit() {
        if (proven) RUT_TRAP("HttpResponseAdmissionPermit destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 header_end() const { return header_end_value; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] HttpResponseAdmissionPermit transfer() {
        const i64 kEnd = header_end_value;
        header_end_value = 0;
        proven = false;
        return HttpResponseAdmissionPermit{ProvenTag{}, kEnd};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 kEnd = header_end_value;
        header_end_value = 0;
        proven = false;
        return kEnd;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        header_end_value = 0;
        proven = false;
    }
};

struct HttpResponseAdmissionLedger {
    [[nodiscard]] static HttpResponseAdmissionPermit try_admit(const u8* buf,
                                                               i64 len,
                                                               HttpResponseParser* parser,
                                                               ParsedResponse* resp,
                                                               ParseStatus* status_out = nullptr) {
        if (!parser || !resp) {
            if (status_out) *status_out = ParseStatus::Error;
            return HttpResponseAdmissionPermit{};
        }
        parser->reset();
        const ParseStatus status = parser->parse(buf, len, resp);
        if (status_out) *status_out = status;
        if (status != ParseStatus::Complete) return HttpResponseAdmissionPermit{};
        const i64 end = range_int{parser->header_end}.value();
        if (end <= 0) return HttpResponseAdmissionPermit{};
        if (resp->status_code < 100 || resp->status_code > 599)
            return HttpResponseAdmissionPermit{};
        // RFC 9110 §8.6 / RFC 9112 §6.1 & §6.3: 1xx responses MUST NOT carry Content-Length,
        // 204 responses MUST NOT carry non-zero Content-Length, and 1xx/204 responses MUST NOT
        // carry Transfer-Encoding. 304 responses MAY carry Transfer-Encoding as representation
        // metadata while remaining strictly bodyless in the response callbacks.
        if (resp->has_content_length &&
            (resp->status_code < 200 || (resp->status_code == 204 && resp->content_length != 0))) {
            return HttpResponseAdmissionPermit{};
        }
        if (resp->transfer_encoding != RequestTransferEncoding::None &&
            resp->transfer_encoding != RequestTransferEncoding::Unparsed) {
            if (resp->transfer_encoding != RequestTransferEncoding::FinalChunked ||
                resp->has_content_length || resp->version != HttpVersion::Http11 ||
                resp->status_code < 200 || resp->status_code == 204)
                return HttpResponseAdmissionPermit{};
        }
        return HttpResponseAdmissionPermit{end, true};
    }
};

// Single HTTP/1.x upstream response admission sink gating framing & forwarding.
[[nodiscard]] inline i64 admit_http1_response_for_dispatch(
    RUT_CONSUME_PARAM HttpResponseAdmissionPermit&& permit) {
    return permit.consume();
}

}  // namespace rut
