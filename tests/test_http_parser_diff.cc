// Differential tests for HTTP/1.1 request, HTTP/1.1 response, and chunked
// parsers against independent RFC 9112/9110 scalar ABNF reference oracles.
//
// Zero external dependencies: validates Rut's SIMD/SWAR parsers against
// clean-room scalar grammar oracles across thousands of deterministic mutated
// inputs, smuggling patterns, SIMD-lane boundaries, and arbitrary streaming splits.

#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/http_parser.h"
#include "test.h"
#include <cstring>

using namespace rut;

namespace {

constexpr size_t kMaxDiffBuf = 1024;
constexpr size_t kMaxOracleHeaders = range_constant<kMaxHeaders>().to_u64();
using DiffLen = range_int<0, __int128_t{kMaxDiffBuf} + 1>;
using DiffIdx = range_int<0, kMaxDiffBuf>;

template <i64 Begin, __int128_t End>
[[nodiscard]] u8 diff_byte(range_int<Begin, End> value) {
    u8 out = 0;
    if (!value.to(&out)) RUT_TRAP("diff byte out of range");
    return out;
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

struct DiffBuf {
    u8 data[kMaxDiffBuf]{};
    DiffLen len{};

    void clear() { len = {}; }

    [[nodiscard]] bool empty() const { return len.value() == 0; }

    [[nodiscard]] const char* chars() const { return reinterpret_cast<const char*>(data); }

    void append_bytes(const u8* src, i64 count) {
        DiffLen n;
        if (!n.try_set(count)) RUT_TRAP("diff buf append count out of range");
        DiffLen next;
        if (!next.try_set((len + n).value())) RUT_TRAP("diff buf overflow");
        checked_index_range<kMaxDiffBuf> copy_range;
        if (!decltype(copy_range)::try_make(n.value(), &copy_range))
            RUT_TRAP("diff buf append range out of bounds");
        for (const auto i : copy_range) {
            DiffIdx dst;
            if (!dst.try_set((len + i).value())) RUT_TRAP("diff buf append index overflow");
            dst.at(data) = src[i.index()];
        }
        len = next;
    }

    void assign_cstr(const char* lit) {
        clear();
        append_bytes(reinterpret_cast<const u8*>(lit), diff_len(strlen(lit)));
    }

    void assign_prefix(const u8* src, DiffLen count) {
        clear();
        append_bytes(src, count.value());
    }

    void set_at(DiffLen idx, u8 value) {
        DiffIdx slot;
        if (!slot.try_set(idx.value()) || idx.value() >= len.value())
            RUT_TRAP("diff buf set_at out of bounds");
        slot.at(data) = value;
    }

    void insert_at(DiffLen idx, u8 value) {
        if (idx.value() > len.value()) RUT_TRAP("diff buf insert out of bounds");
        DiffLen next;
        if (!next.try_set((len + range_constant<1>()).value()))
            RUT_TRAP("diff buf insert overflow");
        DiffLen pos = len;
        while (pos.value() > idx.value()) {
            DiffIdx prev;
            DiffIdx dst;
            if (!prev.try_set((pos - range_constant<1>()).value()) || !dst.try_set(pos.value()))
                RUT_TRAP("diff buf insert shift overflow");
            dst.at(data) = prev.at(data);
            pos = prev;
        }
        DiffIdx slot;
        if (!slot.try_set(idx.value())) RUT_TRAP("diff buf insert slot invalid");
        slot.at(data) = value;
        len = next;
    }

    void erase_at(DiffLen idx) {
        if (idx.value() >= len.value()) RUT_TRAP("diff buf erase out of bounds");
        const auto next_val = (len - range_constant<1>()).max(range_constant<0>()).value();
        DiffLen next;
        if (!next.try_set(next_val)) RUT_TRAP("diff buf erase underflow");
        DiffLen pos = idx;
        while (pos.value() < next.value()) {
            DiffIdx dst;
            DiffIdx src;
            if (!dst.try_set(pos.value()) || !src.try_set((pos + range_constant<1>()).value()))
                RUT_TRAP("diff buf erase shift overflow");
            dst.at(data) = src.at(data);
            if (!pos.try_increment()) RUT_TRAP("diff buf erase advance overflow");
        }
        len = next;
    }

    void truncate_to(DiffLen new_len) {
        if (new_len.value() > len.value()) RUT_TRAP("diff buf truncate past end");
        len = new_len;
    }

    [[nodiscard]] bool equals(const DiffBuf& other) const {
        if (len.value() != other.len.value()) return false;
        checked_index_range<kMaxDiffBuf> cmp_range;
        if (!decltype(cmp_range)::try_make(len.value(), &cmp_range)) return false;
        for (const auto i : cmp_range) {
            if (i.at(data) != i.at(other.data)) return false;
        }
        return true;
    }
};

[[nodiscard]] bool advance_checked(DiffLen* pos, DiffLen delta, DiffLen limit) {
    DiffLen next;
    if (!next.try_set(((*pos) + delta).value()) || next.value() > limit.value()) return false;
    *pos = next;
    return true;
}

[[nodiscard]] u8 byte_at(const u8* buf, DiffLen idx) {
    DiffIdx slot;
    if (!slot.try_set(idx.value())) RUT_TRAP("diff byte_at out of bounds");
    return buf[slot.index()];
}

[[nodiscard]] Str make_slice(const u8* buf, DiffLen start, DiffLen end) {
    if (end.value() < start.value()) RUT_TRAP("diff slice inverted");
    const auto span = (end - start).max(range_constant<0>());
    return Str{reinterpret_cast<const char*>(buf + start.index()), span.value()};
}

[[nodiscard]] bool ci_eq_bytes(const u8* a, DiffLen alen, const char* lit, i64 llen) {
    if (alen.value() != llen) return false;
    checked_index_range<kMaxDiffBuf> range;
    if (!decltype(range)::try_make(alen.value(), &range)) return false;
    for (const auto i : range) {
        u8 ca = a[i.index()];
        u8 cb = byte_value(lit[i.index()]);
        if (ca >= 'A' && ca <= 'Z') ca = diff_byte(range_int{ca} + range_constant<32>());
        if (cb >= 'A' && cb <= 'Z') cb = diff_byte(range_int{cb} + range_constant<32>());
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

[[nodiscard]] bool oracle_parse_u63_decimal(const u8* p, DiffLen len, i64* out) {
    if (len.value() <= 0) return false;
    range_int<0> acc{};
    checked_index_range<kMaxDiffBuf> digits;
    if (!decltype(digits)::try_make(len.value(), &digits)) return false;
    for (const auto i : digits) {
        range_int<'0', '9' + 1> digit_ch;
        if (!digit_ch.try_set(p[i.index()])) return false;
        const auto d = digit_ch - range_constant<'0'>();
        constexpr auto kLastPrefix = range_constant<INT64_MAX / 10>();
        range_int<0, INT64_MAX / 10> safe_prefix;
        if (safe_prefix.try_set_at_most(acc, range_constant<INT64_MAX / 10 - 1>())) {
            acc = safe_prefix.scaled_by<10>() + d;
        } else {
            range_int<0, INT64_MAX % 10 + 1> last_digit;
            if (acc.value() != kLastPrefix.value() ||
                !last_digit.try_set_at_most(d, range_constant<INT64_MAX % 10>()))
                return false;
            acc = kLastPrefix.scaled_by<10>() + last_digit;
        }
    }
    *out = acc.value();
    return true;
}

struct OracleHeader {
    Str name{};
    Str value{};
};

struct OracleRequest {
    HttpMethod method = HttpMethod::Unknown;
    Str path{};
    HttpVersion version = HttpVersion::Http11;
    OracleHeader headers[kMaxOracleHeaders]{};
    range_int<0, __int128_t{kMaxOracleHeaders} + 1> header_count{};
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
    Str reason{};
    OracleHeader headers[kMaxOracleHeaders]{};
    range_int<0, __int128_t{kMaxOracleHeaders} + 1> header_count{};
    i64 header_end = 0;
    bool has_content_length = false;
    i64 content_length = 0;
    bool keep_alive = true;
    bool connection_close = false;
    bool chunked = false;
};

[[nodiscard]] bool oracle_has_crlfcrlf(const u8* buf, DiffLen len) {
    if (len.value() < 4) return false;
    const auto last_start = (len - range_constant<3>()).max(range_constant<0>());
    checked_index_range<kMaxDiffBuf> starts;
    if (!decltype(starts)::try_make(last_start.value(), &starts)) return false;
    for (const auto i : starts) {
        if (buf[i.index()] == '\r' && buf[(i + range_constant<1>()).index()] == '\n' &&
            buf[(i + range_constant<2>()).index()] == '\r' &&
            buf[(i + range_constant<3>()).index()] == '\n')
            return true;
    }
    return false;
}

[[nodiscard]] RequestTransferEncoding oracle_classify_te(const u8* p, DiffLen len) {
    DiffLen pos{};
    for (;;) {
        while (pos.value() < len.value()) {
            const u8 ch = byte_at(p, pos);
            if (ch != ' ' && ch != '\t') break;
            if (!advance_checked(&pos, range_constant<1>(), len))
                return RequestTransferEncoding::Unsupported;
        }
        const DiffLen start = pos;
        while (pos.value() < len.value() && is_http_tchar(byte_at(p, pos))) {
            if (!advance_checked(&pos, range_constant<1>(), len))
                return RequestTransferEncoding::Unsupported;
        }
        if (pos.value() == start.value()) return RequestTransferEncoding::Unsupported;
        DiffLen tok_len;
        if (!tok_len.try_set((pos - start).max(range_constant<0>()).value()))
            return RequestTransferEncoding::Unsupported;
        const bool is_chunked = ci_eq_bytes(p + start.index(), tok_len, "chunked", 7);
        while (pos.value() < len.value()) {
            const u8 ch = byte_at(p, pos);
            if (ch != ' ' && ch != '\t') break;
            if (!advance_checked(&pos, range_constant<1>(), len))
                return RequestTransferEncoding::Unsupported;
        }
        if (pos.value() == len.value())
            return is_chunked ? RequestTransferEncoding::FinalChunked
                              : RequestTransferEncoding::Unsupported;
        if (is_chunked || byte_at(p, pos) != ',') return RequestTransferEncoding::Unsupported;
        if (!advance_checked(&pos, range_constant<1>(), len))
            return RequestTransferEncoding::Unsupported;
    }
}

[[nodiscard]] ParseStatus oracle_parse_request(const u8* buf, DiffLen len, OracleRequest* out) {
    *out = OracleRequest{};
    if (len.value() > 0 && !buf) return ParseStatus::Error;
    if (len.value() < 4) return ParseStatus::Incomplete;

    auto fail_or_incomplete = [&]() {
        return oracle_has_crlfcrlf(buf, len) ? ParseStatus::Error : ParseStatus::Incomplete;
    };

    // Method
    DiffLen sp1{};
    bool found_sp1 = false;
    const i64 method_limit = len.value() < 9 ? len.value() : 9;
    checked_index_range<9> method_scan;
    if (!decltype(method_scan)::try_make(method_limit, &method_scan)) return ParseStatus::Error;
    for (const auto i : method_scan) {
        if (buf[i.index()] == ' ') {
            if (!sp1.try_set(i.value())) return ParseStatus::Error;
            found_sp1 = true;
            break;
        }
    }
    if (!found_sp1 || sp1.value() == 0) return fail_or_incomplete();
    auto match_method = [&](const char* m, i64 mlen, HttpMethod kind) {
        if (sp1.value() == mlen && memcmp(buf, m, diff_u64(mlen)) == 0) {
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
    DiffLen pos = sp1;
    if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();
    const DiffLen uri_start = pos;
    while (pos.value() < len.value() && byte_at(buf, pos) != ' ') {
        if (!is_rfc_uri_byte(byte_at(buf, pos))) return ParseStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
    }
    if (pos.value() >= len.value()) return fail_or_incomplete();
    if (pos.value() == uri_start.value()) return ParseStatus::Error;
    out->path = make_slice(buf, uri_start, pos);
    if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();

    // Version + CRLF
    if ((len - pos).value() < 10) return fail_or_incomplete();
    if (memcmp(buf + pos.index(), "HTTP/1.", 7) != 0) return ParseStatus::Error;
    const u8 minor = byte_at(buf + pos.index(), range_constant<7>());
    if (minor == '1') {
        out->version = HttpVersion::Http11;
        out->keep_alive = true;
    } else if (minor == '0') {
        out->version = HttpVersion::Http10;
        out->keep_alive = false;
    } else {
        return ParseStatus::Error;
    }
    if (byte_at(buf + pos.index(), range_constant<8>()) != '\r' ||
        byte_at(buf + pos.index(), range_constant<9>()) != '\n')
        return ParseStatus::Error;
    if (!advance_checked(&pos, range_constant<10>(), len)) return ParseStatus::Error;

    bool te_seen = false;
    range_int<0, 256> cl_count{};
    for (;;) {
        if ((len - pos).value() < 2) return ParseStatus::Incomplete;
        if (byte_at(buf, pos) == '\r') {
            if (byte_at(buf + pos.index(), range_constant<1>()) != '\n') return ParseStatus::Error;
            if (!advance_checked(&pos, range_constant<2>(), len)) return ParseStatus::Error;
            out->header_end = pos.value();
            if (out->chunked && out->has_content_length) return ParseStatus::Error;
            return ParseStatus::Complete;
        }
        const DiffLen name_start = pos;
        while (pos.value() < len.value() && is_http_tchar(byte_at(buf, pos))) {
            if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
        }
        if (pos.value() >= len.value()) return fail_or_incomplete();
        if (pos.value() == name_start.value() || byte_at(buf, pos) != ':')
            return ParseStatus::Error;
        DiffLen name_len;
        if (!name_len.try_set((pos - name_start).max(range_constant<0>()).value()))
            return ParseStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();
        while (pos.value() < len.value()) {
            const u8 ch = byte_at(buf, pos);
            if (ch != ' ' && ch != '\t') break;
            if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();
        }
        if (pos.value() >= len.value()) return fail_or_incomplete();
        const DiffLen val_start = pos;
        while (pos.value() < len.value() && byte_at(buf, pos) != '\r') {
            if (!is_rfc_field_value_byte(byte_at(buf, pos))) return ParseStatus::Error;
            if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
        }
        if ((len - pos).value() < 2) return fail_or_incomplete();
        if (byte_at(buf + pos.index(), range_constant<1>()) != '\n') return ParseStatus::Error;
        DiffLen val_end = pos;
        while (val_end.value() > val_start.value()) {
            DiffLen prev;
            if (!prev.try_set((val_end - range_constant<1>()).value())) return ParseStatus::Error;
            const u8 ch = byte_at(buf, prev);
            if (ch != ' ' && ch != '\t') break;
            val_end = prev;
        }

        DiffLen name_end;
        if (!name_end.try_set((name_start + name_len).value())) return ParseStatus::Error;
        range_int<0, kMaxOracleHeaders> slot;
        if (!slot.try_set(out->header_count.value())) return ParseStatus::Error;
        slot.at(out->headers) = {make_slice(buf, name_start, name_end),
                                 make_slice(buf, val_start, val_end)};
        if (!out->header_count.try_increment()) return ParseStatus::Error;

        const u8* np = buf + name_start.index();
        const u8* vp = buf + val_start.index();
        DiffLen vlen;
        if (!vlen.try_set((val_end - val_start).max(range_constant<0>()).value()))
            return ParseStatus::Error;
        if (ci_eq_bytes(np, name_len, "content-length", 14)) {
            i64 parsed = 0;
            if (!oracle_parse_u63_decimal(vp, vlen, &parsed)) return ParseStatus::Error;
            if (out->has_content_length && out->content_length != parsed) return ParseStatus::Error;
            if (cl_count.value() >= 255) return ParseStatus::Error;
            if (!cl_count.try_increment()) return ParseStatus::Error;
            out->has_content_length = true;
            out->content_length = parsed;
        } else if (ci_eq_bytes(np, name_len, "connection", 10)) {
            DiffLen cpos{};
            while (cpos.value() < vlen.value()) {
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch != ' ' && ch != '\t' && ch != ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                const DiffLen tok = cpos;
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch == ' ' || ch == '\t' || ch == ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                if (cpos.value() == tok.value()) break;
                DiffLen tlen;
                if (!tlen.try_set((cpos - tok).max(range_constant<0>()).value()))
                    return ParseStatus::Error;
                if (ci_eq_bytes(vp + tok.index(), tlen, "close", 5)) {
                    out->connection_close = true;
                    out->keep_alive = false;
                    break;
                }
                if (ci_eq_bytes(vp + tok.index(), tlen, "keep-alive", 10) && !out->connection_close)
                    out->keep_alive = true;
            }
        } else if (ci_eq_bytes(np, name_len, "transfer-encoding", 17)) {
            out->te = te_seen ? RequestTransferEncoding::Unsupported : oracle_classify_te(vp, vlen);
            te_seen = true;
            DiffLen cpos{};
            while (cpos.value() < vlen.value()) {
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch != ' ' && ch != '\t' && ch != ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                const DiffLen tok = cpos;
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch == ' ' || ch == '\t' || ch == ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                if (cpos.value() == tok.value()) break;
                DiffLen tlen;
                if (!tlen.try_set((cpos - tok).max(range_constant<0>()).value()))
                    return ParseStatus::Error;
                if (ci_eq_bytes(vp + tok.index(), tlen, "chunked", 7)) {
                    out->chunked = true;
                    break;
                }
            }
        }
        if (!advance_checked(&pos, range_constant<2>(), len)) return ParseStatus::Error;
    }
}

[[nodiscard]] ParseStatus oracle_parse_response(const u8* buf, DiffLen len, OracleResponse* out) {
    *out = OracleResponse{};
    if (len.value() > 0 && !buf) return ParseStatus::Error;
    if (len.value() < 12) return ParseStatus::Incomplete;
    if (memcmp(buf, "HTTP/1.", 7) != 0) return ParseStatus::Error;
    const u8 minor = byte_at(buf, range_constant<7>());
    if (minor == '1') {
        out->version = HttpVersion::Http11;
        out->keep_alive = true;
    } else if (minor == '0') {
        out->version = HttpVersion::Http10;
        out->keep_alive = false;
    } else {
        return ParseStatus::Error;
    }
    if (byte_at(buf, range_constant<8>()) != ' ') return ParseStatus::Error;
    range_int<'0', '9' + 1> d0;
    range_int<'0', '9' + 1> d1;
    range_int<'0', '9' + 1> d2;
    if (!d0.try_set(byte_at(buf, range_constant<9>())) ||
        !d1.try_set(byte_at(buf, range_constant<10>())) ||
        !d2.try_set(byte_at(buf, range_constant<11>())))
        return ParseStatus::Error;
    const auto code = (d0 - range_constant<'0'>()).scaled_by<100>() +
                      (d1 - range_constant<'0'>()).scaled_by<10>() + (d2 - range_constant<'0'>());
    if (code.value() < 100 || code.value() > 599) return ParseStatus::Error;
    if (!code.to(&out->status_code)) return ParseStatus::Error;
    if (len.value() == 12) return ParseStatus::Incomplete;
    const u8 sep = byte_at(buf, range_constant<12>());
    if (sep != ' ' && sep != '\r') return ParseStatus::Error;
    DiffLen pos = sep == ' ' ? DiffLen{range_constant<13>()} : DiffLen{range_constant<12>()};
    const DiffLen reason_start = pos;
    while (pos.value() < len.value() && is_rfc_field_value_byte(byte_at(buf, pos))) {
        if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
    }
    if (pos.value() < len.value() && byte_at(buf, pos) != '\r') return ParseStatus::Error;
    if ((len - pos).value() < 2) return ParseStatus::Incomplete;
    if (byte_at(buf + pos.index(), range_constant<1>()) != '\n') return ParseStatus::Error;
    out->reason = make_slice(buf, reason_start, pos);
    if (!advance_checked(&pos, range_constant<2>(), len)) return ParseStatus::Error;

    auto fail_or_incomplete = [&]() {
        return oracle_has_crlfcrlf(buf, len) ? ParseStatus::Error : ParseStatus::Incomplete;
    };
    for (;;) {
        if ((len - pos).value() < 2) return ParseStatus::Incomplete;
        if (byte_at(buf, pos) == '\r') {
            if (byte_at(buf + pos.index(), range_constant<1>()) != '\n') return ParseStatus::Error;
            if (!advance_checked(&pos, range_constant<2>(), len)) return ParseStatus::Error;
            out->header_end = pos.value();
            return ParseStatus::Complete;
        }
        const DiffLen name_start = pos;
        while (pos.value() < len.value() && is_http_tchar(byte_at(buf, pos))) {
            if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
        }
        if (pos.value() >= len.value()) return fail_or_incomplete();
        if (pos.value() == name_start.value() || byte_at(buf, pos) != ':')
            return ParseStatus::Error;
        DiffLen name_len;
        if (!name_len.try_set((pos - name_start).max(range_constant<0>()).value()))
            return ParseStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();
        while (pos.value() < len.value()) {
            const u8 ch = byte_at(buf, pos);
            if (ch != ' ' && ch != '\t') break;
            if (!advance_checked(&pos, range_constant<1>(), len)) return fail_or_incomplete();
        }
        if (pos.value() >= len.value()) return fail_or_incomplete();
        const DiffLen val_start = pos;
        while (pos.value() < len.value() && byte_at(buf, pos) != '\r') {
            if (!is_rfc_field_value_byte(byte_at(buf, pos))) return ParseStatus::Error;
            if (!advance_checked(&pos, range_constant<1>(), len)) return ParseStatus::Error;
        }
        if ((len - pos).value() < 2) return fail_or_incomplete();
        if (byte_at(buf + pos.index(), range_constant<1>()) != '\n') return ParseStatus::Error;
        DiffLen val_end = pos;
        while (val_end.value() > val_start.value()) {
            DiffLen prev;
            if (!prev.try_set((val_end - range_constant<1>()).value())) return ParseStatus::Error;
            const u8 ch = byte_at(buf, prev);
            if (ch != ' ' && ch != '\t') break;
            val_end = prev;
        }
        DiffLen name_end;
        if (!name_end.try_set((name_start + name_len).value())) return ParseStatus::Error;
        range_int<0, kMaxOracleHeaders> slot;
        if (slot.try_set(out->header_count.value())) {
            slot.at(out->headers) = {make_slice(buf, name_start, name_end),
                                     make_slice(buf, val_start, val_end)};
            if (!out->header_count.try_increment()) return ParseStatus::Error;
        }
        const u8* np = buf + name_start.index();
        const u8* vp = buf + val_start.index();
        DiffLen vlen;
        if (!vlen.try_set((val_end - val_start).max(range_constant<0>()).value()))
            return ParseStatus::Error;
        if (ci_eq_bytes(np, name_len, "content-length", 14)) {
            i64 parsed = 0;
            if (!oracle_parse_u63_decimal(vp, vlen, &parsed)) return ParseStatus::Error;
            if (out->has_content_length && out->content_length != parsed) return ParseStatus::Error;
            out->has_content_length = true;
            out->content_length = parsed;
        } else if (ci_eq_bytes(np, name_len, "connection", 10)) {
            DiffLen cpos{};
            while (cpos.value() < vlen.value()) {
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch != ' ' && ch != '\t' && ch != ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                const DiffLen tok = cpos;
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch == ' ' || ch == '\t' || ch == ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                if (cpos.value() == tok.value()) break;
                DiffLen tlen;
                if (!tlen.try_set((cpos - tok).max(range_constant<0>()).value()))
                    return ParseStatus::Error;
                if (ci_eq_bytes(vp + tok.index(), tlen, "close", 5)) {
                    out->connection_close = true;
                    out->keep_alive = false;
                    break;
                }
                if (ci_eq_bytes(vp + tok.index(), tlen, "keep-alive", 10) && !out->connection_close)
                    out->keep_alive = true;
            }
        } else if (ci_eq_bytes(np, name_len, "transfer-encoding", 17)) {
            DiffLen cpos{};
            while (cpos.value() < vlen.value()) {
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch != ' ' && ch != '\t' && ch != ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                const DiffLen tok = cpos;
                while (cpos.value() < vlen.value()) {
                    const u8 ch = byte_at(vp, cpos);
                    if (ch == ' ' || ch == '\t' || ch == ',') break;
                    if (!advance_checked(&cpos, range_constant<1>(), vlen))
                        return ParseStatus::Error;
                }
                if (cpos.value() == tok.value()) break;
                DiffLen tlen;
                if (!tlen.try_set((cpos - tok).max(range_constant<0>()).value()))
                    return ParseStatus::Error;
                if (ci_eq_bytes(vp + tok.index(), tlen, "chunked", 7)) {
                    out->chunked = true;
                    break;
                }
            }
        }
        if (!advance_checked(&pos, range_constant<2>(), len)) return ParseStatus::Error;
    }
}

[[nodiscard]] ChunkStatus oracle_parse_chunked(const u8* buf,
                                               DiffLen len,
                                               DiffBuf* body_out,
                                               i64* consumed_out) {
    body_out->clear();
    *consumed_out = 0;
    DiffLen pos{};
    for (;;) {
        if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        range_int<0> sz{};
        bool saw_digit = false;
        while (pos.value() < len.value()) {
            const u8 c = byte_at(buf, pos);
            range_int<0, 16> d;
            range_int<'0', '9' + 1> dec_ch;
            range_int<'a', 'f' + 1> low_ch;
            range_int<'A', 'F' + 1> up_ch;
            if (dec_ch.try_set(c)) {
                d = dec_ch - range_constant<'0'>();
            } else if (low_ch.try_set(c)) {
                d = (low_ch - range_constant<'a'>()) + range_constant<10>();
            } else if (up_ch.try_set(c)) {
                d = (up_ch - range_constant<'A'>()) + range_constant<10>();
            } else {
                break;
            }
            range_int<0, INT64_MAX / 16 + 1> prefix;
            if (!prefix.try_set_at_most(sz, range_constant<INT64_MAX / 16>()))
                return ChunkStatus::Error;
            sz = prefix.scaled_by<16>() + d;
            saw_digit = true;
            if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
        }
        if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        if (!saw_digit) return ChunkStatus::Error;
        if (byte_at(buf, pos) == ';') {
            if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
            while (pos.value() < len.value() && byte_at(buf, pos) != '\r') {
                if (!is_rfc_field_value_byte(byte_at(buf, pos))) return ChunkStatus::Error;
                if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
            }
            if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        }
        if (byte_at(buf, pos) != '\r') return ChunkStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
        if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        if (byte_at(buf, pos) != '\n') return ChunkStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;

        if (sz.value() == 0) {
            for (;;) {
                if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
                if (byte_at(buf, pos) == '\r') {
                    if (!advance_checked(&pos, range_constant<1>(), len))
                        return ChunkStatus::NeedMore;
                    if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
                    if (byte_at(buf, pos) != '\n') return ChunkStatus::Error;
                    if (!advance_checked(&pos, range_constant<1>(), len))
                        return ChunkStatus::NeedMore;
                    *consumed_out = pos.value();
                    return ChunkStatus::Done;
                }
                if (!is_http_tchar(byte_at(buf, pos))) return ChunkStatus::Error;
                if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
                while (pos.value() < len.value() && is_http_tchar(byte_at(buf, pos))) {
                    if (!advance_checked(&pos, range_constant<1>(), len))
                        return ChunkStatus::NeedMore;
                }
                if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
                if (byte_at(buf, pos) != ':') return ChunkStatus::Error;
                if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
                while (pos.value() < len.value() && byte_at(buf, pos) != '\r') {
                    if (!is_rfc_field_value_byte(byte_at(buf, pos))) return ChunkStatus::Error;
                    if (!advance_checked(&pos, range_constant<1>(), len))
                        return ChunkStatus::NeedMore;
                }
                if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
                if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
                if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
                if (byte_at(buf, pos) != '\n') return ChunkStatus::Error;
                if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
            }
        }
        DiffLen chunk_sz;
        if (!chunk_sz.try_set(sz.value()) || sz.value() > (len - pos).value())
            return ChunkStatus::NeedMore;
        body_out->append_bytes(buf + pos.index(), chunk_sz.value());
        if (!advance_checked(&pos, chunk_sz, len)) return ChunkStatus::NeedMore;
        if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        if (byte_at(buf, pos) != '\r') return ChunkStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
        if (pos.value() >= len.value()) return ChunkStatus::NeedMore;
        if (byte_at(buf, pos) != '\n') return ChunkStatus::Error;
        if (!advance_checked(&pos, range_constant<1>(), len)) return ChunkStatus::NeedMore;
    }
}

struct Rng {
    u64 state = 0x9e3779b97f4a7c15ULL;
    [[nodiscard]] u64 next() {
        auto x = ModularBits<u64>{state};
        x = x ^ x.shift_left<13>();
        x = x ^ x.shift_right<7>();
        x = x ^ x.shift_left<17>();
        state = x.bits();
        return state;
    }
    [[nodiscard]] i64 range(i64 bound) {
        return bounded_remainder(next(), range_int<1>{}.max(range_int{bound})).value();
    }
};

void mutate_buf(DiffBuf* s, Rng* rng, const i64* evil_bytes, i64 num_evil) {
    const auto mut_range = range_constant<1>() + bounded_remainder<3>(rng->next());
    range_int<0, 4> m{};
    while (m.value() < mut_range.value() && !s->empty()) {
        DiffLen idx;
        if (!idx.try_set(rng->range(s->len.value()))) RUT_TRAP("mutation idx out of range");
        const i64 op = rng->range(4);
        range_int<0, 32> evil_idx;
        if (!evil_idx.try_set(rng->range(num_evil))) RUT_TRAP("mutation evil idx out of range");
        const u8 ch = diff_byte(range_int{evil_bytes[evil_idx.index()]});
        if (op == 0) {
            s->set_at(idx, ch);
        } else if (op == 1) {
            s->insert_at(idx, ch);
        } else if (op == 2) {
            s->erase_at(idx);
        } else {
            s->truncate_to(idx);
        }
        if (!m.try_increment()) break;
    }
}

void check_request_parity(rut::test::TestCase* _tc, const DiffBuf& input) {
    HttpParser rut_parser;
    ParsedRequest rut_req;
    const ParseStatus rs = rut_parser.parse(input.data, input.len.value(), &rut_req);

    OracleRequest oracle_req;
    const ParseStatus os = oracle_parse_request(input.data, input.len, &oracle_req);
    CHECK_EQ(rs == ParseStatus::Complete, os == ParseStatus::Complete);
    if (oracle_has_crlfcrlf(input.data, input.len)) CHECK_EQ(rs, os);
    if (rs == ParseStatus::Complete && os == ParseStatus::Complete) {
        CHECK_EQ(range_int{rut_parser.header_end}.value(), oracle_req.header_end);
        CHECK_EQ(rut_req.method, oracle_req.method);
        CHECK(rut_req.path.eq(oracle_req.path));
        CHECK_EQ(rut_req.version, oracle_req.version);
        CHECK_EQ(range_int{rut_req.header_count}.value(), oracle_req.header_count.value());
        checked_index_range<kMaxOracleHeaders> hdr_range;
        REQUIRE(decltype(hdr_range)::try_make(oracle_req.header_count.value(), &hdr_range));
        for (const auto i : hdr_range) {
            CHECK(i.at(rut_req.headers).name.eq(i.at(oracle_req.headers).name));
            CHECK(i.at(rut_req.headers).value.eq(i.at(oracle_req.headers).value));
        }
        CHECK_EQ(rut_req.has_content_length, oracle_req.has_content_length);
        CHECK_EQ(rut_req.content_length, oracle_req.content_length);
        CHECK_EQ(rut_req.keep_alive, oracle_req.keep_alive);
        CHECK_EQ(rut_req.connection_close, oracle_req.connection_close);
        CHECK_EQ(rut_req.chunked, oracle_req.chunked);
        CHECK_EQ(rut_req.transfer_encoding, oracle_req.te);
    }
}

void check_response_parity(rut::test::TestCase* _tc, const DiffBuf& input) {
    HttpResponseParser rut_parser;
    ParsedResponse rut_resp;
    const ParseStatus rs = rut_parser.parse(input.data, input.len.value(), &rut_resp);

    OracleResponse oracle_resp;
    const ParseStatus os = oracle_parse_response(input.data, input.len, &oracle_resp);
    CHECK_EQ(rs == ParseStatus::Complete, os == ParseStatus::Complete);
    if (oracle_has_crlfcrlf(input.data, input.len)) CHECK_EQ(rs, os);
    if (rs == ParseStatus::Complete && os == ParseStatus::Complete) {
        CHECK_EQ(range_int{rut_parser.header_end}.value(), oracle_resp.header_end);
        CHECK_EQ(rut_resp.version, oracle_resp.version);
        CHECK_EQ(rut_resp.status_code, oracle_resp.status_code);
        CHECK(rut_resp.reason.eq(oracle_resp.reason));
        CHECK_EQ(range_int{rut_resp.header_count}.value(), oracle_resp.header_count.value());
        CHECK_EQ(rut_resp.has_content_length, oracle_resp.has_content_length);
        CHECK_EQ(rut_resp.content_length, oracle_resp.content_length);
        CHECK_EQ(rut_resp.keep_alive, oracle_resp.keep_alive);
        CHECK_EQ(rut_resp.connection_close, oracle_resp.connection_close);
        CHECK_EQ(rut_resp.chunked, oracle_resp.chunked);
    }
}

void check_chunked_parity(rut::test::TestCase* _tc, const DiffBuf& input, i64 step_size_raw) {
    range_int<1, 4097> step_size;
    REQUIRE(step_size.try_set(step_size_raw));

    DiffBuf oracle_body;
    i64 oracle_consumed = 0;
    const ChunkStatus os =
        oracle_parse_chunked(input.data, input.len, &oracle_body, &oracle_consumed);

    ChunkedParser p;
    p.reset();
    DiffBuf rut_body;
    DiffLen pos{};
    ChunkStatus rs = ChunkStatus::NeedMore;
    while (pos.value() < input.len.value()) {
        const auto rem = (input.len - pos).max(range_constant<0>());
        DiffLen chunk;
        REQUIRE(chunk.try_set(rem.value() < step_size.value() ? rem.value() : step_size.value()));
        DiffLen sub{};
        while (sub.value() < chunk.value()) {
            const auto avail = (chunk - sub).max(range_constant<0>());
            DiffLen offset;
            REQUIRE(offset.try_set((pos + sub).value()));
            i64 consumed_raw = 0;
            i64 out_start_raw = 0;
            i64 out_len_raw = 0;
            rs = p.feed(input.data + offset.index(),
                        avail.value(),
                        &consumed_raw,
                        &out_start_raw,
                        &out_len_raw);
            DiffLen consumed;
            REQUIRE(consumed.try_set(consumed_raw));
            if (rs == ChunkStatus::Data) {
                DiffLen out_start;
                DiffLen out_len;
                REQUIRE(out_start.try_set(out_start_raw));
                REQUIRE(out_len.try_set(out_len_raw));
                DiffLen slice_off;
                REQUIRE(slice_off.try_set((offset + out_start).value()));
                rut_body.append_bytes(input.data + slice_off.index(), out_len.value());
                REQUIRE(advance_checked(&sub, consumed, chunk));
            } else {
                REQUIRE(advance_checked(&sub, consumed, chunk));
                break;
            }
        }
        REQUIRE(advance_checked(&pos, sub, input.len));
        if (rs == ChunkStatus::Done || rs == ChunkStatus::Error) break;
    }
    if (rs == ChunkStatus::Data) rs = ChunkStatus::NeedMore;
    CHECK_EQ(rs, os);
    if (rs == ChunkStatus::Done && os == ChunkStatus::Done) {
        CHECK_EQ(pos.value(), oracle_consumed);
        CHECK(rut_body.equals(oracle_body));
    }
}

}  // namespace

TEST(http_parser_diff, request_mutational_differential_against_rfc9112_oracle) {
    constexpr const char* kSeeds[] = {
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
    constexpr size_t kNumSeeds = sizeof(kSeeds) / sizeof(kSeeds[0]);

    constexpr i64 kEvilBytes[] = {0x00,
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
    constexpr auto kSeedRange = checked_index_range<kNumSeeds>::constant<kNumSeeds>();
    for (const auto seed_idx : kSeedRange) {
        DiffBuf seed;
        seed.assign_cstr(seed_idx.at(kSeeds));
        check_request_parity(_tc, seed);
        checked_index_range<kMaxDiffBuf> prefixes;
        REQUIRE(decltype(prefixes)::try_make(seed.len.value(), &prefixes));
        for (const auto p : prefixes) {
            DiffBuf pref;
            DiffLen plen;
            REQUIRE(plen.try_set(p.value()));
            pref.assign_prefix(seed.data, plen);
            check_request_parity(_tc, pref);
        }
    }

    // 2,000 deterministic mutations across seeds.
    constexpr auto kIters = checked_index_range<2000>::constant<2000>();
    for ([[maybe_unused]] const auto iter : kIters) {
        range_int<0, kNumSeeds> pick;
        REQUIRE(pick.try_set(rng.range(diff_len(kNumSeeds))));
        DiffBuf s;
        s.assign_cstr(pick.at(kSeeds));
        mutate_buf(&s, &rng, kEvilBytes, kNumEvil);
        check_request_parity(_tc, s);
    }
}

TEST(http_parser_diff, response_mutational_differential_against_rfc9112_oracle) {
    constexpr const char* kSeeds[] = {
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
    constexpr size_t kNumSeeds = sizeof(kSeeds) / sizeof(kSeeds[0]);

    constexpr i64 kEvilBytes[] = {
        0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x30, 0x39, 0x3a, 0x7f, 0x80, 0xff};
    constexpr i64 kNumEvil = 12;

    Rng rng;
    rng.state = 0x123456789abcdef1ULL;
    constexpr auto kSeedRange = checked_index_range<kNumSeeds>::constant<kNumSeeds>();
    for (const auto seed_idx : kSeedRange) {
        DiffBuf seed;
        seed.assign_cstr(seed_idx.at(kSeeds));
        check_response_parity(_tc, seed);
        checked_index_range<kMaxDiffBuf> prefixes;
        REQUIRE(decltype(prefixes)::try_make(seed.len.value(), &prefixes));
        for (const auto p : prefixes) {
            DiffBuf pref;
            DiffLen plen;
            REQUIRE(plen.try_set(p.value()));
            pref.assign_prefix(seed.data, plen);
            check_response_parity(_tc, pref);
        }
    }

    constexpr auto kIters = checked_index_range<1500>::constant<1500>();
    for ([[maybe_unused]] const auto iter : kIters) {
        range_int<0, kNumSeeds> pick;
        REQUIRE(pick.try_set(rng.range(diff_len(kNumSeeds))));
        DiffBuf s;
        s.assign_cstr(pick.at(kSeeds));
        mutate_buf(&s, &rng, kEvilBytes, kNumEvil);
        check_response_parity(_tc, s);
    }
}

TEST(http_parser_diff, chunked_mutational_differential_and_streaming_splits) {
    constexpr const char* kSeeds[] = {
        "0\r\n\r\n",
        "5\r\nhello\r\n0\r\n\r\n",
        "5;ext=val\r\nhello\r\n3\r\nbye\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\nGET /next HTTP/1.1\r\n\r\n",
        "a;foo=bar;baz=1\r\n0123456789\r\n0;last=1\r\nTrailer-One: ok\r\n\r\n",
        "0\r\nNotAHeader\r\n\r\n",
    };
    constexpr size_t kNumSeeds = sizeof(kSeeds) / sizeof(kSeeds[0]);

    constexpr i64 kEvilBytes[] = {
        0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x30, 0x3a, 0x3b, 0x61, 0x7f, 0xff};
    constexpr i64 kNumEvil = 12;

    Rng rng;
    rng.state = 0xfedcba9876543217ULL;
    constexpr auto kSeedRange = checked_index_range<kNumSeeds>::constant<kNumSeeds>();
    for (const auto seed_idx : kSeedRange) {
        DiffBuf seed;
        seed.assign_cstr(seed_idx.at(kSeeds));
        check_chunked_parity(_tc, seed, 4096);
        check_chunked_parity(_tc, seed, 1);
        check_chunked_parity(_tc, seed, 3);
    }

    constexpr auto kIters = checked_index_range<1500>::constant<1500>();
    for ([[maybe_unused]] const auto iter : kIters) {
        range_int<0, kNumSeeds> pick;
        REQUIRE(pick.try_set(rng.range(diff_len(kNumSeeds))));
        DiffBuf s;
        s.assign_cstr(pick.at(kSeeds));
        mutate_buf(&s, &rng, kEvilBytes, kNumEvil);
        check_chunked_parity(_tc, s, 4096);
        check_chunked_parity(
            _tc, s, (range_constant<1>() + bounded_remainder<5>(rng.next())).value());
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
