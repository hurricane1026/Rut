// Differential tests for HTTP/1.1 request, HTTP/1.1 response, and chunked
// parsers against independent RFC 9112/9110 scalar ABNF reference oracles.
//
// Zero external dependencies: validates Rut's SIMD/SWAR parsers against
// clean-room scalar grammar oracles across thousands of deterministic mutated
// inputs, smuggling patterns, SIMD-lane boundaries, and arbitrary streaming splits.

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/http_parser.h"
#include "test.h"
#include <cstring>
#include <string>
#include <vector>

using namespace rut;

namespace {

[[nodiscard]] u8 diff_byte(i64 value) {
    u8 out = 0;
    if (!range_int{value}.to(&out)) RUT_TRAP("diff byte out of range");
    return out;
}

[[nodiscard]] char diff_char(i64 value) {
    const u8 byte = diff_byte(value);
    char ch = 0;
    __builtin_memcpy(&ch, &byte, 1);
    return ch;
}

[[nodiscard]] i64 diff_len(size_t value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("diff length out of range");
    return len.value();
}

[[nodiscard]] size_t diff_u64(i64 value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("diff negative count");
    return len.to_u64();
}

[[nodiscard]] bool ci_eq_bytes(const u8* a, i64 alen, const char* lit, i64 llen) {
    if (alen != llen) return false;
    for (i64 i = 0; i < alen; i++) {
        u8 ca = a[i];
        u8 cb = byte_value(lit[i]);
        if (ca >= 'A' && ca <= 'Z') ca = diff_byte(range_int{ca}.value() + 32);
        if (cb >= 'A' && cb <= 'Z') cb = diff_byte(range_int{cb}.value() + 32);
        if (ca != cb) return false;
    }
    return true;
}

[[nodiscard]] bool is_rfc_field_value_byte(u8 c) {
    return c == '\t' || (c >= 0x20 && c != 0x7f);
}

[[nodiscard]] bool is_rfc_uri_byte(u8 c) {
    return c >= 0x21 && c <= 0x7e;
}

[[nodiscard]] bool oracle_parse_u63_decimal(const u8* p, i64 len, i64* out) {
    if (len <= 0) return false;
    i64 acc = 0;
    for (i64 i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') return false;
        const i64 d = range_int{p[i]}.value() - '0';
        if (acc > (INT64_MAX - d) / 10) return false;
        acc = acc * 10 + d;
    }
    *out = acc;
    return true;
}

struct OracleHeader {
    std::string name;
    std::string value;
};

struct OracleRequest {
    HttpMethod method = HttpMethod::Unknown;
    std::string path;
    HttpVersion version = HttpVersion::Http11;
    std::vector<OracleHeader> headers;
    i64 header_end = 0;
    bool has_content_length = false;
    i64 content_length = 0;
    bool keep_alive = true;
    bool connection_close = false;
    bool chunked = false;
    RequestTransferEncoding te = RequestTransferEncoding::None;
};

struct OracleResponse {
    HttpVersion version = HttpVersion::Http11;
    u16 status_code = 0;
    std::string reason;
    std::vector<OracleHeader> headers;
    i64 header_end = 0;
    bool has_content_length = false;
    i64 content_length = 0;
    bool keep_alive = true;
    bool connection_close = false;
    bool chunked = false;
};

[[nodiscard]] bool oracle_has_crlfcrlf(const u8* buf, i64 len) {
    for (i64 i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
            return true;
    }
    return false;
}

[[nodiscard]] RequestTransferEncoding oracle_classify_te(const u8* p, i64 len) {
    i64 pos = 0;
    for (;;) {
        while (pos < len && (p[pos] == ' ' || p[pos] == '\t')) pos++;
        const i64 start = pos;
        while (pos < len && is_http_tchar(p[pos])) pos++;
        if (pos == start) return RequestTransferEncoding::Unsupported;
        const bool is_chunked = ci_eq_bytes(p + start, pos - start, "chunked", 7);
        while (pos < len && (p[pos] == ' ' || p[pos] == '\t')) pos++;
        if (pos == len)
            return is_chunked ? RequestTransferEncoding::FinalChunked
                              : RequestTransferEncoding::Unsupported;
        if (is_chunked || p[pos] != ',') return RequestTransferEncoding::Unsupported;
        pos++;
    }
}

[[nodiscard]] ParseStatus oracle_parse_request(const u8* buf, i64 len, OracleRequest* out) {
    *out = {};
    if (len < 0 || (len > 0 && !buf)) return ParseStatus::Error;
    if (len < 4) return ParseStatus::Incomplete;

    auto fail_or_incomplete = [&]() {
        return oracle_has_crlfcrlf(buf, len) ? ParseStatus::Error : ParseStatus::Incomplete;
    };

    // Method
    i64 sp1 = -1;
    for (i64 i = 0; i < len && i < 9; i++) {
        if (buf[i] == ' ') {
            sp1 = i;
            break;
        }
    }
    if (sp1 <= 0) return fail_or_incomplete();
    auto match_method = [&](const char* m, i64 mlen, HttpMethod kind) {
        if (sp1 == mlen && memcmp(buf, m, diff_u64(mlen)) == 0) {
            out->method = kind;
            return true;
        }
        return false;
    };
    if (!match_method("GET", 3, HttpMethod::GET) && !match_method("POST", 4, HttpMethod::POST) &&
        !match_method("PUT", 3, HttpMethod::PUT) &&
        !match_method("DELETE", 6, HttpMethod::DELETE) &&
        !match_method("PATCH", 5, HttpMethod::PATCH) &&
        !match_method("HEAD", 4, HttpMethod::HEAD) &&
        !match_method("OPTIONS", 7, HttpMethod::OPTIONS) &&
        !match_method("CONNECT", 7, HttpMethod::CONNECT) &&
        !match_method("TRACE", 5, HttpMethod::TRACE)) {
        return fail_or_incomplete();
    }

    // Request target
    i64 pos = sp1 + 1;
    const i64 uri_start = pos;
    while (pos < len && buf[pos] != ' ') {
        if (!is_rfc_uri_byte(buf[pos])) return ParseStatus::Error;
        pos++;
    }
    if (pos >= len) return fail_or_incomplete();
    if (pos == uri_start) return ParseStatus::Error;
    out->path.assign(reinterpret_cast<const char*>(buf + uri_start), diff_u64(pos - uri_start));
    pos++;  // skip SP

    // Version + CRLF
    if (pos + 10 > len) return fail_or_incomplete();
    if (memcmp(buf + pos, "HTTP/1.", 7) != 0) return ParseStatus::Error;
    if (buf[pos + 7] == '1') {
        out->version = HttpVersion::Http11;
        out->keep_alive = true;
    } else if (buf[pos + 7] == '0') {
        out->version = HttpVersion::Http10;
        out->keep_alive = false;
    } else {
        return ParseStatus::Error;
    }
    if (buf[pos + 8] != '\r' || buf[pos + 9] != '\n') return ParseStatus::Error;
    pos += 10;

    bool te_seen = false;
    i64 cl_count = 0;
    const i64 kMaxHdrs = range_int{kMaxHeaders}.value();
    for (;;) {
        if (pos + 2 > len) return ParseStatus::Incomplete;
        if (buf[pos] == '\r') {
            if (buf[pos + 1] != '\n') return ParseStatus::Error;
            out->header_end = pos + 2;
            if (out->chunked && out->has_content_length) return ParseStatus::Error;
            return ParseStatus::Complete;
        }
        const i64 name_start = pos;
        while (pos < len && is_http_tchar(buf[pos])) pos++;
        if (pos >= len) return fail_or_incomplete();
        if (pos == name_start || buf[pos] != ':') return ParseStatus::Error;
        const i64 name_len = pos - name_start;
        pos++;  // skip ':'
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
        if (pos >= len) return fail_or_incomplete();
        const i64 val_start = pos;
        while (pos < len && buf[pos] != '\r') {
            if (!is_rfc_field_value_byte(buf[pos])) return ParseStatus::Error;
            pos++;
        }
        if (pos + 1 >= len) return fail_or_incomplete();
        if (buf[pos + 1] != '\n') return ParseStatus::Error;
        i64 val_end = pos;
        while (val_end > val_start && (buf[val_end - 1] == ' ' || buf[val_end - 1] == '\t'))
            val_end--;

        if (diff_len(out->headers.size()) >= kMaxHdrs) return ParseStatus::Error;
        out->headers.push_back(
            {std::string(reinterpret_cast<const char*>(buf + name_start), diff_u64(name_len)),
             std::string(reinterpret_cast<const char*>(buf + val_start),
                         diff_u64(val_end - val_start))});

        const u8* np = buf + name_start;
        const u8* vp = buf + val_start;
        const i64 vlen = val_end - val_start;
        if (ci_eq_bytes(np, name_len, "content-length", 14)) {
            i64 parsed = 0;
            if (!oracle_parse_u63_decimal(vp, vlen, &parsed)) return ParseStatus::Error;
            if (out->has_content_length && out->content_length != parsed) return ParseStatus::Error;
            if (cl_count >= 255) return ParseStatus::Error;
            cl_count++;
            out->has_content_length = true;
            out->content_length = parsed;
        } else if (ci_eq_bytes(np, name_len, "connection", 10)) {
            i64 cpos = 0;
            while (cpos < vlen) {
                while (cpos < vlen && (vp[cpos] == ' ' || vp[cpos] == '\t' || vp[cpos] == ','))
                    cpos++;
                const i64 tok = cpos;
                while (cpos < vlen && vp[cpos] != ' ' && vp[cpos] != '\t' && vp[cpos] != ',')
                    cpos++;
                if (cpos == tok) break;
                if (ci_eq_bytes(vp + tok, cpos - tok, "close", 5)) {
                    out->connection_close = true;
                    out->keep_alive = false;
                    break;
                }
                if (ci_eq_bytes(vp + tok, cpos - tok, "keep-alive", 10) && !out->connection_close)
                    out->keep_alive = true;
            }
        } else if (ci_eq_bytes(np, name_len, "transfer-encoding", 17)) {
            out->te = te_seen ? RequestTransferEncoding::Unsupported : oracle_classify_te(vp, vlen);
            te_seen = true;
            i64 cpos = 0;
            while (cpos < vlen) {
                while (cpos < vlen && (vp[cpos] == ' ' || vp[cpos] == '\t' || vp[cpos] == ','))
                    cpos++;
                const i64 tok = cpos;
                while (cpos < vlen && vp[cpos] != ' ' && vp[cpos] != '\t' && vp[cpos] != ',')
                    cpos++;
                if (cpos == tok) break;
                if (ci_eq_bytes(vp + tok, cpos - tok, "chunked", 7)) {
                    out->chunked = true;
                    break;
                }
            }
        }
        pos += 2;
    }
}

[[nodiscard]] ParseStatus oracle_parse_response(const u8* buf, i64 len, OracleResponse* out) {
    *out = {};
    if (len < 0 || (len > 0 && !buf)) return ParseStatus::Error;
    if (len < 12) return ParseStatus::Incomplete;
    if (memcmp(buf, "HTTP/1.", 7) != 0) return ParseStatus::Error;
    if (buf[7] == '1') {
        out->version = HttpVersion::Http11;
        out->keep_alive = true;
    } else if (buf[7] == '0') {
        out->version = HttpVersion::Http10;
        out->keep_alive = false;
    } else {
        return ParseStatus::Error;
    }
    if (buf[8] != ' ') return ParseStatus::Error;
    if (buf[9] < '0' || buf[9] > '9' || buf[10] < '0' || buf[10] > '9' || buf[11] < '0' ||
        buf[11] > '9')
        return ParseStatus::Error;
    const i64 code = (range_int{buf[9]}.value() - '0') * 100 +
                     (range_int{buf[10]}.value() - '0') * 10 + (range_int{buf[11]}.value() - '0');
    if (code < 100 || code > 599) return ParseStatus::Error;
    if (!range_int{code}.to(&out->status_code)) return ParseStatus::Error;
    if (len == 12) return ParseStatus::Incomplete;
    if (buf[12] != ' ' && buf[12] != '\r') return ParseStatus::Error;
    i64 pos = buf[12] == ' ' ? 13 : 12;
    const i64 reason_start = pos;
    while (pos < len && is_rfc_field_value_byte(buf[pos])) pos++;
    if (pos < len && buf[pos] != '\r') return ParseStatus::Error;
    if (pos + 1 >= len) return ParseStatus::Incomplete;
    if (buf[pos + 1] != '\n') return ParseStatus::Error;
    out->reason.assign(reinterpret_cast<const char*>(buf + reason_start),
                       diff_u64(pos - reason_start));
    pos += 2;

    auto fail_or_incomplete = [&]() {
        return oracle_has_crlfcrlf(buf, len) ? ParseStatus::Error : ParseStatus::Incomplete;
    };
    const i64 kMaxHdrs = range_int{kMaxHeaders}.value();
    for (;;) {
        if (pos + 2 > len) return ParseStatus::Incomplete;
        if (buf[pos] == '\r') {
            if (buf[pos + 1] != '\n') return ParseStatus::Error;
            out->header_end = pos + 2;
            return ParseStatus::Complete;
        }
        const i64 name_start = pos;
        while (pos < len && is_http_tchar(buf[pos])) pos++;
        if (pos >= len) return fail_or_incomplete();
        if (pos == name_start || buf[pos] != ':') return ParseStatus::Error;
        const i64 name_len = pos - name_start;
        pos++;
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
        if (pos >= len) return fail_or_incomplete();
        const i64 val_start = pos;
        while (pos < len && buf[pos] != '\r') {
            if (!is_rfc_field_value_byte(buf[pos])) return ParseStatus::Error;
            pos++;
        }
        if (pos + 1 >= len) return fail_or_incomplete();
        if (buf[pos + 1] != '\n') return ParseStatus::Error;
        i64 val_end = pos;
        while (val_end > val_start && (buf[val_end - 1] == ' ' || buf[val_end - 1] == '\t'))
            val_end--;
        if (diff_len(out->headers.size()) < kMaxHdrs) {
            out->headers.push_back(
                {std::string(reinterpret_cast<const char*>(buf + name_start), diff_u64(name_len)),
                 std::string(reinterpret_cast<const char*>(buf + val_start),
                             diff_u64(val_end - val_start))});
        }
        const u8* np = buf + name_start;
        const u8* vp = buf + val_start;
        const i64 vlen = val_end - val_start;
        if (ci_eq_bytes(np, name_len, "content-length", 14)) {
            i64 parsed = 0;
            if (!oracle_parse_u63_decimal(vp, vlen, &parsed)) return ParseStatus::Error;
            if (out->has_content_length && out->content_length != parsed) return ParseStatus::Error;
            out->has_content_length = true;
            out->content_length = parsed;
        } else if (ci_eq_bytes(np, name_len, "connection", 10)) {
            i64 cpos = 0;
            while (cpos < vlen) {
                while (cpos < vlen && (vp[cpos] == ' ' || vp[cpos] == '\t' || vp[cpos] == ','))
                    cpos++;
                const i64 tok = cpos;
                while (cpos < vlen && vp[cpos] != ' ' && vp[cpos] != '\t' && vp[cpos] != ',')
                    cpos++;
                if (cpos == tok) break;
                if (ci_eq_bytes(vp + tok, cpos - tok, "close", 5)) {
                    out->connection_close = true;
                    out->keep_alive = false;
                    break;
                }
                if (ci_eq_bytes(vp + tok, cpos - tok, "keep-alive", 10) && !out->connection_close)
                    out->keep_alive = true;
            }
        } else if (ci_eq_bytes(np, name_len, "transfer-encoding", 17)) {
            i64 cpos = 0;
            while (cpos < vlen) {
                while (cpos < vlen && (vp[cpos] == ' ' || vp[cpos] == '\t' || vp[cpos] == ','))
                    cpos++;
                const i64 tok = cpos;
                while (cpos < vlen && vp[cpos] != ' ' && vp[cpos] != '\t' && vp[cpos] != ',')
                    cpos++;
                if (cpos == tok) break;
                if (ci_eq_bytes(vp + tok, cpos - tok, "chunked", 7)) {
                    out->chunked = true;
                    break;
                }
            }
        }
        pos += 2;
    }
}

[[nodiscard]] ChunkStatus oracle_parse_chunked(const u8* buf,
                                               i64 len,
                                               std::string* body_out,
                                               i64* consumed_out) {
    body_out->clear();
    *consumed_out = 0;
    i64 pos = 0;
    for (;;) {
        if (pos >= len) return ChunkStatus::NeedMore;
        i64 sz = 0;
        bool saw_digit = false;
        while (pos < len) {
            const u8 c = buf[pos];
            i64 d = -1;
            if (c >= '0' && c <= '9')
                d = range_int{c}.value() - '0';
            else if (c >= 'a' && c <= 'f')
                d = range_int{c}.value() - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                d = range_int{c}.value() - 'A' + 10;
            if (d < 0) break;
            if (sz > (INT64_MAX - d) / 16) return ChunkStatus::Error;
            sz = sz * 16 + d;
            saw_digit = true;
            pos++;
        }
        if (pos >= len) return ChunkStatus::NeedMore;
        if (!saw_digit) return ChunkStatus::Error;
        if (buf[pos] == ';') {
            pos++;
            while (pos < len && buf[pos] != '\r') {
                if (!is_rfc_field_value_byte(buf[pos])) return ChunkStatus::Error;
                pos++;
            }
            if (pos >= len) return ChunkStatus::NeedMore;
        }
        if (buf[pos] != '\r') return ChunkStatus::Error;
        pos++;
        if (pos >= len) return ChunkStatus::NeedMore;
        if (buf[pos] != '\n') return ChunkStatus::Error;
        pos++;

        if (sz == 0) {
            for (;;) {
                if (pos >= len) return ChunkStatus::NeedMore;
                if (buf[pos] == '\r') {
                    pos++;
                    if (pos >= len) return ChunkStatus::NeedMore;
                    if (buf[pos] != '\n') return ChunkStatus::Error;
                    pos++;
                    *consumed_out = pos;
                    return ChunkStatus::Done;
                }
                if (!is_http_tchar(buf[pos])) return ChunkStatus::Error;
                pos++;
                while (pos < len && is_http_tchar(buf[pos])) pos++;
                if (pos >= len) return ChunkStatus::NeedMore;
                if (buf[pos] != ':') return ChunkStatus::Error;
                pos++;
                while (pos < len && buf[pos] != '\r') {
                    if (!is_rfc_field_value_byte(buf[pos])) return ChunkStatus::Error;
                    pos++;
                }
                if (pos >= len) return ChunkStatus::NeedMore;
                pos++;
                if (pos >= len) return ChunkStatus::NeedMore;
                if (buf[pos] != '\n') return ChunkStatus::Error;
                pos++;
            }
        }
        if (pos + sz > len) return ChunkStatus::NeedMore;
        body_out->append(reinterpret_cast<const char*>(buf + pos), diff_u64(sz));
        pos += sz;
        if (pos >= len) return ChunkStatus::NeedMore;
        if (buf[pos] != '\r') return ChunkStatus::Error;
        pos++;
        if (pos >= len) return ChunkStatus::NeedMore;
        if (buf[pos] != '\n') return ChunkStatus::Error;
        pos++;
    }
}

struct Rng {
    u64 state = 0x9e3779b97f4a7c15ULL;
    [[nodiscard]] u64 next() {
        u64 x = state;
        x ^= x << 13u;
        x ^= x >> 7u;
        x ^= x << 17u;
        state = x;
        return x;
    }
    [[nodiscard]] i64 range(i64 bound) {
        return bounded_remainder(next(), range_int<1>{}.max(range_int{bound})).value();
    }
};

void check_request_parity(rut::test::TestCase* _tc, const std::string& input) {
    const auto* bytes = reinterpret_cast<const u8*>(input.data());
    const i64 len = diff_len(input.size());
    HttpParser rut_parser;
    ParsedRequest rut_req;
    const ParseStatus rs = rut_parser.parse(bytes, len, &rut_req);

    OracleRequest oracle_req;
    const ParseStatus os = oracle_parse_request(bytes, len, &oracle_req);
    CHECK_EQ(rs == ParseStatus::Complete, os == ParseStatus::Complete);
    if (oracle_has_crlfcrlf(bytes, len)) CHECK_EQ(rs, os);
    if (rs == ParseStatus::Complete && os == ParseStatus::Complete) {
        CHECK_EQ(range_int{rut_parser.header_end}.value(), oracle_req.header_end);
        CHECK_EQ(rut_req.method, oracle_req.method);
        CHECK(rut_req.path.eq({oracle_req.path.data(), diff_len(oracle_req.path.size())}));
        CHECK_EQ(rut_req.version, oracle_req.version);
        CHECK_EQ(range_int{rut_req.header_count}.value(), diff_len(oracle_req.headers.size()));
        for (i64 i = 0; i < range_int{rut_req.header_count}.value(); i++) {
            const size_t idx = diff_u64(i);
            CHECK(rut_req.headers[i].name.eq({oracle_req.headers[idx].name.data(),
                                              diff_len(oracle_req.headers[idx].name.size())}));
            CHECK(rut_req.headers[i].value.eq({oracle_req.headers[idx].value.data(),
                                               diff_len(oracle_req.headers[idx].value.size())}));
        }
        CHECK_EQ(rut_req.has_content_length, oracle_req.has_content_length);
        CHECK_EQ(rut_req.content_length, oracle_req.content_length);
        CHECK_EQ(rut_req.keep_alive, oracle_req.keep_alive);
        CHECK_EQ(rut_req.connection_close, oracle_req.connection_close);
        CHECK_EQ(rut_req.chunked, oracle_req.chunked);
        CHECK_EQ(rut_req.transfer_encoding, oracle_req.te);
    }
}

void check_response_parity(rut::test::TestCase* _tc, const std::string& input) {
    const auto* bytes = reinterpret_cast<const u8*>(input.data());
    const i64 len = diff_len(input.size());
    HttpResponseParser rut_parser;
    ParsedResponse rut_resp;
    const ParseStatus rs = rut_parser.parse(bytes, len, &rut_resp);

    OracleResponse oracle_resp;
    const ParseStatus os = oracle_parse_response(bytes, len, &oracle_resp);
    CHECK_EQ(rs == ParseStatus::Complete, os == ParseStatus::Complete);
    if (oracle_has_crlfcrlf(bytes, len)) CHECK_EQ(rs, os);
    if (rs == ParseStatus::Complete && os == ParseStatus::Complete) {
        CHECK_EQ(range_int{rut_parser.header_end}.value(), oracle_resp.header_end);
        CHECK_EQ(rut_resp.version, oracle_resp.version);
        CHECK_EQ(rut_resp.status_code, oracle_resp.status_code);
        CHECK(rut_resp.reason.eq({oracle_resp.reason.data(), diff_len(oracle_resp.reason.size())}));
        CHECK_EQ(range_int{rut_resp.header_count}.value(), diff_len(oracle_resp.headers.size()));
        CHECK_EQ(rut_resp.has_content_length, oracle_resp.has_content_length);
        CHECK_EQ(rut_resp.content_length, oracle_resp.content_length);
        CHECK_EQ(rut_resp.keep_alive, oracle_resp.keep_alive);
        CHECK_EQ(rut_resp.connection_close, oracle_resp.connection_close);
        CHECK_EQ(rut_resp.chunked, oracle_resp.chunked);
    }
}

void check_chunked_parity(rut::test::TestCase* _tc, const std::string& input, i64 step_size) {
    const auto* bytes = reinterpret_cast<const u8*>(input.data());
    const i64 len = diff_len(input.size());

    std::string oracle_body;
    i64 oracle_consumed = 0;
    const ChunkStatus os = oracle_parse_chunked(bytes, len, &oracle_body, &oracle_consumed);

    ChunkedParser p;
    p.reset();
    std::string rut_body;
    i64 pos = 0;
    ChunkStatus rs = ChunkStatus::NeedMore;
    while (pos < len) {
        const i64 chunk = (len - pos) < step_size ? (len - pos) : step_size;
        i64 sub = 0;
        while (sub < chunk) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            rs = p.feed(bytes + pos + sub, chunk - sub, &consumed, &out_start, &out_len);
            if (rs == ChunkStatus::Data) {
                rut_body.append(reinterpret_cast<const char*>(bytes + pos + sub + out_start),
                                diff_u64(out_len));
                sub += consumed;
            } else {
                sub += consumed;
                break;
            }
        }
        pos += sub;
        if (rs == ChunkStatus::Done || rs == ChunkStatus::Error) break;
    }
    if (rs == ChunkStatus::Data) rs = ChunkStatus::NeedMore;
    CHECK_EQ(rs, os);
    if (rs == ChunkStatus::Done && os == ChunkStatus::Done) {
        CHECK_EQ(pos, oracle_consumed);
        CHECK(rut_body == oracle_body);
    }
}

}  // namespace

TEST(http_parser_diff, request_mutational_differential_against_rfc9112_oracle) {
    const std::vector<std::string> kSeeds = {
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "POST /api/v1/items?a=1&b=2 HTTP/1.1\r\nHost: api.example.com\r\n"
        "Content-Length: 42\r\nConnection: keep-alive\r\nX-Trace: abc\t123\r\n\r\n",
        "PUT /very/long/path/crossing/simd/16/32/64/byte/boundaries/0123456789abcdef "
        "HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n"
        "Connection: keep-alive, close\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\n\r\n",
        "POST /smuggle HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\n",
        "GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
    };

    const i64 kEvilBytes[] = {0x00,
                              0x01,
                              0x09,
                              0x0a,
                              0x0b,
                              0x0c,
                              0x0d,
                              0x1f,
                              0x20,
                              0x21,
                              0x2c,
                              0x3a,
                              0x7e,
                              0x7f,
                              0x80,
                              0xff};
    constexpr i64 kNumEvil = 16;

    Rng rng;
    for (const auto& seed : kSeeds) {
        check_request_parity(_tc, seed);
        // Every prefix truncation.
        for (i64 p = 0; p < diff_len(seed.size()); p++) {
            check_request_parity(_tc, seed.substr(0, diff_u64(p)));
        }
    }

    // 2,000 deterministic mutations across seeds.
    for (i64 iter = 0; iter < 2000; iter++) {
        std::string s = kSeeds[diff_u64(rng.range(diff_len(kSeeds.size())))];
        const i64 n_muts = 1 + rng.range(3);
        for (i64 m = 0; m < n_muts && !s.empty(); m++) {
            const i64 slen = diff_len(s.size());
            const i64 idx = rng.range(slen);
            const i64 op = rng.range(4);
            const char ch = diff_char(kEvilBytes[rng.range(kNumEvil)]);
            if (op == 0) {
                s[diff_u64(idx)] = ch;
            } else if (op == 1) {
                s.insert(diff_u64(idx), 1, ch);
            } else if (op == 2) {
                s.erase(diff_u64(idx), 1);
            } else {
                s.resize(diff_u64(idx));
            }
        }
        check_request_parity(_tc, s);
    }
}

TEST(http_parser_diff, response_mutational_differential_against_rfc9112_oracle) {
    const std::vector<std::string> kSeeds = {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
        "Connection: keep-alive\r\n\r\n",
        "HTTP/1.0 302 Found\r\nLocation: /next\r\nConnection: keep-alive\r\n"
        "Content-Length: 12\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.1 204 No Content\r\n"
        "X-Long-Header-Spanning-Simd-Boundary-0123456789abcdef: "
        "value-crossing-64-byte-lanes-0123456789abcdefghijklmnopqrstuvwxyz\r\n\r\n",
    };

    const i64 kEvilBytes[] = {
        0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x30, 0x39, 0x3a, 0x7f, 0x80, 0xff};
    constexpr i64 kNumEvil = 12;

    Rng rng;
    rng.state = 0x123456789abcdef1ULL;
    for (const auto& seed : kSeeds) {
        check_response_parity(_tc, seed);
        for (i64 p = 0; p < diff_len(seed.size()); p++) {
            check_response_parity(_tc, seed.substr(0, diff_u64(p)));
        }
    }

    for (i64 iter = 0; iter < 1500; iter++) {
        std::string s = kSeeds[diff_u64(rng.range(diff_len(kSeeds.size())))];
        const i64 n_muts = 1 + rng.range(3);
        for (i64 m = 0; m < n_muts && !s.empty(); m++) {
            const i64 idx = rng.range(diff_len(s.size()));
            const i64 op = rng.range(4);
            const char ch = diff_char(kEvilBytes[rng.range(kNumEvil)]);
            if (op == 0) {
                s[diff_u64(idx)] = ch;
            } else if (op == 1) {
                s.insert(diff_u64(idx), 1, ch);
            } else if (op == 2) {
                s.erase(diff_u64(idx), 1);
            } else {
                s.resize(diff_u64(idx));
            }
        }
        check_response_parity(_tc, s);
    }
}

TEST(http_parser_diff, chunked_mutational_differential_and_streaming_splits) {
    const std::vector<std::string> kSeeds = {
        "0\r\n\r\n",
        "5\r\nhello\r\n0\r\n\r\n",
        "5;ext=val\r\nhello\r\n3\r\nbye\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\nGET /next HTTP/1.1\r\n\r\n",
        "a;foo=bar;baz=1\r\n0123456789\r\n0;last=1\r\nTrailer-One: ok\r\n\r\n",
        "0\r\nNotAHeader\r\n\r\n",
    };

    const i64 kEvilBytes[] = {
        0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x30, 0x3a, 0x3b, 0x61, 0x7f, 0xff};
    constexpr i64 kNumEvil = 12;

    Rng rng;
    rng.state = 0xfedcba9876543217ULL;
    for (const auto& seed : kSeeds) {
        check_chunked_parity(_tc, seed, 4096);
        check_chunked_parity(_tc, seed, 1);
        check_chunked_parity(_tc, seed, 3);
    }

    for (i64 iter = 0; iter < 1500; iter++) {
        std::string s = kSeeds[diff_u64(rng.range(diff_len(kSeeds.size())))];
        const i64 n_muts = 1 + rng.range(3);
        for (i64 m = 0; m < n_muts && !s.empty(); m++) {
            const i64 idx = rng.range(diff_len(s.size()));
            const i64 op = rng.range(4);
            const char ch = diff_char(kEvilBytes[rng.range(kNumEvil)]);
            if (op == 0) {
                s[diff_u64(idx)] = ch;
            } else if (op == 1) {
                s.insert(diff_u64(idx), 1, ch);
            } else if (op == 2) {
                s.erase(diff_u64(idx), 1);
            } else {
                s.resize(diff_u64(idx));
            }
        }
        check_chunked_parity(_tc, s, 4096);
        check_chunked_parity(_tc, s, 1 + rng.range(5));
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
