#include "rut/runtime/http_compress.h"

#include "safecpp/checked_arithmetic.h"
#include "safecpp/range_int.h"

#include <brotli/encode.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

#define ZLIB_CONST
#include <zconf.h>
#include <zlib.h>

namespace rut {

namespace {

constexpr bool is_ows(char c) noexcept {
    return c == ' ' || c == '\t';
}

constexpr char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

Str trim_ows(Str s) noexcept {
    i64 begin = 0;
    i64 end = s.len.value();
    while (begin < end && is_ows(s.ptr[begin])) ++begin;
    while (end > begin && is_ows(s.ptr[end - 1])) --end;
    return Str(begin < end ? s.ptr + begin : nullptr, end - begin);
}

bool eq_ci(Str a, Str b) noexcept {
    if (a.len.value() != b.len.value()) return false;
    for (i64 i = 0; i < a.len.value(); ++i) {
        if (ascii_lower(a.ptr[i]) != ascii_lower(b.ptr[i])) return false;
    }
    return true;
}

bool starts_with_ci(Str s, Str prefix) noexcept {
    if (s.len.value() < prefix.len.value()) return false;
    return eq_ci(Str(s.ptr, prefix.len), prefix);
}

bool ends_with_ci(Str s, Str suffix) noexcept {
    if (s.len.value() < suffix.len.value()) return false;
    return eq_ci(Str(s.ptr + (s.len.value() - suffix.len.value()), suffix.len), suffix);
}

// Parse qvalue per RFC 9110 §12.4.2 into [0, 1000]. Returns -1 if malformed.
i32 parse_qvalue(Str raw) noexcept {
    const Str s = trim_ows(raw);
    const i64 n = s.len.value();
    if (n == 0 || n > 5) return -1;
    if (s.ptr[0] == '1') {
        if (n == 1) return 1000;
        if (s.ptr[1] != '.') return -1;
        for (i64 i = 2; i < n; ++i) {
            if (s.ptr[i] != '0') return -1;
        }
        return 1000;
    }
    if (s.ptr[0] == '0') {
        if (n == 1) return 0;
        if (s.ptr[1] != '.') return -1;
        i32 weight = 0;
        i32 scale = 100;
        for (i64 i = 2; i < n; ++i) {
            const char c = s.ptr[i];
            if (c < '0' || c > '9') return -1;
            weight += static_cast<i32>(c - '0') * scale;
            scale /= 10;
        }
        return weight;
    }
    return -1;
}

bool is_compressible_media_type(Str raw_ct) noexcept {
    // Strip parameters (e.g. "; charset=utf-8").
    i64 len = raw_ct.len.value();
    for (i64 i = 0; i < len; ++i) {
        if (raw_ct.ptr[i] == ';') {
            len = i;
            break;
        }
    }
    const Str media = trim_ows(Str(raw_ct.ptr, len));
    if (media.len.value() == 0) return false;

    if (starts_with_ci(media, lit_str("text/"))) return true;
    if (eq_ci(media, lit_str("application/json")) ||
        eq_ci(media, lit_str("application/javascript")) ||
        eq_ci(media, lit_str("application/x-javascript")) ||
        eq_ci(media, lit_str("application/xml")) ||
        eq_ci(media, lit_str("application/xhtml+xml")) ||
        eq_ci(media, lit_str("application/rss+xml")) ||
        eq_ci(media, lit_str("application/atom+xml")) ||
        eq_ci(media, lit_str("application/wasm")) || eq_ci(media, lit_str("application/grpc")) ||
        eq_ci(media, lit_str("image/svg+xml")) || eq_ci(media, lit_str("font/ttf")) ||
        eq_ci(media, lit_str("font/otf")) ||
        eq_ci(media, lit_str("application/vnd.ms-fontobject"))) {
        return true;
    }
    if (ends_with_ci(media, lit_str("+json")) || ends_with_ci(media, lit_str("+xml"))) {
        return true;
    }
    return false;
}

bool cache_control_has_no_transform(Str cc) noexcept {
    i64 pos = 0;
    const i64 n = cc.len.value();
    while (pos < n) {
        i64 comma = pos;
        while (comma < n && cc.ptr[comma] != ',') ++comma;
        const Str item = trim_ows(Str(cc.ptr + pos, comma - pos));
        if (eq_ci(item, lit_str("no-transform"))) return true;
        pos = comma + 1;
    }
    return false;
}

struct ZlibStreamState {
    z_stream stream{};
};

}  // namespace

Str http_encoding_token(HttpEncoding encoding) noexcept {
    switch (encoding) {
        case HttpEncoding::Identity:
            return lit_str("identity");
        case HttpEncoding::Gzip:
            return lit_str("gzip");
        case HttpEncoding::Deflate:
            return lit_str("deflate");
        case HttpEncoding::Brotli:
            return lit_str("br");
        case HttpEncoding::Zstd:
            return lit_str("zstd");
    }
    return lit_str("identity");
}

HttpEncoding http_negotiate_encoding(Str accept_encoding,
                                     const HttpCompressPolicy& policy) noexcept {
    if (accept_encoding.len.value() == 0 || accept_encoding.ptr == nullptr) {
        return HttpEncoding::Identity;
    }

    // Track explicit q-values (-1 = not mentioned, 0 = explicitly rejected, 1..1000 = weight).
    i32 q_zstd = -1;
    i32 q_br = -1;
    i32 q_gzip = -1;
    i32 q_deflate = -1;
    i32 q_star = -1;

    i64 pos = 0;
    const i64 total = accept_encoding.len.value();
    while (pos < total) {
        i64 comma = pos;
        while (comma < total && accept_encoding.ptr[comma] != ',') ++comma;
        const Str entry = trim_ows(Str(accept_encoding.ptr + pos, comma - pos));
        pos = comma + 1;
        if (entry.len.value() == 0) continue;

        i64 semi = 0;
        const i64 elen = entry.len.value();
        while (semi < elen && entry.ptr[semi] != ';') ++semi;
        const Str coding = trim_ows(Str(entry.ptr, semi));
        if (coding.len.value() == 0) continue;

        i32 q = 1000;
        bool valid_entry = true;
        i64 p = semi + 1;
        while (p < elen) {
            i64 next_semi = p;
            while (next_semi < elen && entry.ptr[next_semi] != ';') ++next_semi;
            const Str param = trim_ows(Str(entry.ptr + p, next_semi - p));
            p = next_semi + 1;
            if (param.len.value() == 0) continue;

            i64 eq_pos = 0;
            const i64 plen = param.len.value();
            while (eq_pos < plen && param.ptr[eq_pos] != '=') ++eq_pos;
            if (eq_pos >= plen) {
                valid_entry = false;
                break;
            }
            const Str pname = trim_ows(Str(param.ptr, eq_pos));
            const Str pval = trim_ows(Str(param.ptr + eq_pos + 1, plen - eq_pos - 1));
            if (eq_ci(pname, lit_str("q"))) {
                const i32 parsed = parse_qvalue(pval);
                if (parsed < 0) {
                    valid_entry = false;
                    break;
                }
                q = parsed;
            }
        }
        if (!valid_entry) continue;

        if (eq_ci(coding, lit_str("zstd"))) {
            q_zstd = q;
        } else if (eq_ci(coding, lit_str("br"))) {
            q_br = q;
        } else if (eq_ci(coding, lit_str("gzip")) || eq_ci(coding, lit_str("x-gzip"))) {
            q_gzip = q;
        } else if (eq_ci(coding, lit_str("deflate"))) {
            q_deflate = q;
        } else if (eq_ci(coding, lit_str("*"))) {
            q_star = q;
        }
    }

    auto effective_q = [q_star](i32 explicit_q, bool enabled) noexcept -> i32 {
        if (!enabled) return 0;
        if (explicit_q >= 0) return explicit_q;
        return q_star > 0 ? q_star : 0;
    };

    const i32 eff_zstd = effective_q(q_zstd, policy.enable_zstd);
    const i32 eff_br = effective_q(q_br, policy.enable_brotli);
    const i32 eff_gzip = effective_q(q_gzip, policy.enable_gzip);
    const i32 eff_deflate = effective_q(q_deflate, policy.enable_deflate);

    // Tie-break preference: zstd > br > gzip > deflate.
    HttpEncoding best = HttpEncoding::Identity;
    i32 best_q = 0;
    if (eff_zstd > best_q) {
        best_q = eff_zstd;
        best = HttpEncoding::Zstd;
    }
    if (eff_br > best_q) {
        best_q = eff_br;
        best = HttpEncoding::Brotli;
    }
    if (eff_gzip > best_q) {
        best_q = eff_gzip;
        best = HttpEncoding::Gzip;
    }
    if (eff_deflate > best_q) {
        best_q = eff_deflate;
        best = HttpEncoding::Deflate;
    }
    return best;
}

bool http_should_compress_response(const HttpResponseCompressMeta& meta,
                                   const HttpCompressPolicy& policy) noexcept {
    if (meta.is_head_request) return false;
    if (meta.status_code < 200 || meta.status_code == 204 || meta.status_code == 205 ||
        meta.status_code == 304) {
        return false;
    }
    if (meta.content_range.len.value() != 0) return false;
    if (meta.content_encoding.len.value() != 0) {
        const Str ce = trim_ows(meta.content_encoding);
        if (ce.len.value() != 0 && !eq_ci(ce, lit_str("identity"))) return false;
    }
    if (meta.cache_control.len.value() != 0 && cache_control_has_no_transform(meta.cache_control)) {
        return false;
    }
    if (meta.has_content_length && meta.content_length < policy.min_length) {
        return false;
    }
    if (!is_compressible_media_type(meta.content_type)) {
        return false;
    }
    return true;
}

bool http_vary_covers_accept_encoding(Str vary_value) noexcept {
    i64 pos = 0;
    const i64 n = vary_value.len.value();
    while (pos < n) {
        i64 comma = pos;
        while (comma < n && vary_value.ptr[comma] != ',') ++comma;
        const Str item = trim_ows(Str(vary_value.ptr + pos, comma - pos));
        if (eq_ci(item, lit_str("*")) || eq_ci(item, lit_str("accept-encoding"))) return true;
        pos = comma + 1;
    }
    return false;
}

bool http_compress_weaken_etag(Str etag, char* out, i64 out_cap, i64* out_len) noexcept {
    if (!out_len || out_cap < 0) return false;
    *out_len = 0;
    const Str trimmed = trim_ows(etag);
    const i64 n = trimmed.len.value();
    if (n == 0) return true;
    const bool already_weak = n >= 2 && trimmed.ptr[0] == 'W' && trimmed.ptr[1] == '/';
    const i64 needed = n + (already_weak ? 0 : 2);
    if (!out || needed > out_cap) return false;
    if (already_weak) {
        memcpy(out, trimmed.ptr, static_cast<size_t>(n));
    } else {
        out[0] = 'W';
        out[1] = '/';
        memcpy(out + 2, trimmed.ptr, static_cast<size_t>(n));
    }
    *out_len = needed;
    return true;
}

HttpStreamCompressor::~HttpStreamCompressor() noexcept {
    destroy();
}

void HttpStreamCompressor::destroy() noexcept {
    if (!state_) {
        encoding_ = HttpEncoding::Identity;
        return;
    }
    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            auto* st = static_cast<ZlibStreamState*>(state_);
            deflateEnd(&st->stream);
            free(st);
            break;
        }
        case HttpEncoding::Zstd: {
            auto* cs = static_cast<ZSTD_CStream*>(state_);
            ZSTD_freeCStream(cs);
            break;
        }
        case HttpEncoding::Brotli: {
            auto* br = static_cast<BrotliEncoderState*>(state_);
            BrotliEncoderDestroyInstance(br);
            break;
        }
        case HttpEncoding::Identity:
            break;
    }
    state_ = nullptr;
    encoding_ = HttpEncoding::Identity;
}

bool HttpStreamCompressor::init(HttpEncoding encoding, const HttpCompressPolicy& policy) noexcept {
    destroy();
    if (encoding == HttpEncoding::Identity) return false;

    switch (encoding) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            safecpp::range_int<1, 10> level;
            if (!level.try_set(policy.gzip_level)) return false;
            auto* st = static_cast<ZlibStreamState*>(calloc(1, sizeof(ZlibStreamState)));
            if (!st) return false;
            const int wbits = (encoding == HttpEncoding::Gzip) ? (15 + 16) : 15;
            if (deflateInit2(&st->stream,
                             static_cast<int>(level.value()),
                             Z_DEFLATED,
                             wbits,
                             8,
                             Z_DEFAULT_STRATEGY) != Z_OK) {
                free(st);
                return false;
            }
            state_ = st;
            encoding_ = encoding;
            return true;
        }
        case HttpEncoding::Zstd: {
            safecpp::range_int<1, 6> level;
            if (!level.try_set(policy.zstd_level)) return false;
            ZSTD_CStream* cs = ZSTD_createCStream();
            if (!cs) return false;
            if (ZSTD_isError(ZSTD_initCStream(cs, static_cast<int>(level.value())))) {
                ZSTD_freeCStream(cs);
                return false;
            }
            state_ = cs;
            encoding_ = encoding;
            return true;
        }
        case HttpEncoding::Brotli: {
            safecpp::range_int<0, 12> quality;
            if (!quality.try_set(policy.brotli_quality)) return false;
            BrotliEncoderState* br = BrotliEncoderCreateInstance(nullptr, nullptr, nullptr);
            if (!br) return false;
            if (!BrotliEncoderSetParameter(
                    br, BROTLI_PARAM_QUALITY, static_cast<uint32_t>(quality.value()))) {
                BrotliEncoderDestroyInstance(br);
                return false;
            }
            state_ = br;
            encoding_ = encoding;
            return true;
        }
        case HttpEncoding::Identity:
            return false;
    }
    return false;
}

HttpCompressStatus HttpStreamCompressor::compress_chunk(
    const u8* in, i64 in_len, u8* out, i64 out_cap, i64* in_consumed, i64* out_written) noexcept {
    if (!in_consumed || !out_written) return HttpCompressStatus::Error;
    *in_consumed = 0;
    *out_written = 0;
    if (!state_ || in_len < 0 || out_cap <= 0 || !out || (in_len > 0 && !in)) {
        return HttpCompressStatus::Error;
    }
    if (in_len == 0) return HttpCompressStatus::Ok;

    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            auto* st = static_cast<ZlibStreamState*>(state_);
            const uInt chunk_in = (in_len > 0x7fffffffLL) ? static_cast<uInt>(0x7fffffffU)
                                                          : static_cast<uInt>(in_len);
            const uInt chunk_out = (out_cap > 0x7fffffffLL) ? static_cast<uInt>(0x7fffffffU)
                                                            : static_cast<uInt>(out_cap);
            st->stream.next_in = in;
            st->stream.avail_in = chunk_in;
            st->stream.next_out = out;
            st->stream.avail_out = chunk_out;
            const int rc = deflate(&st->stream, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_BUF_ERROR) return HttpCompressStatus::Error;
            *in_consumed = static_cast<i64>(chunk_in - st->stream.avail_in);
            *out_written = static_cast<i64>(chunk_out - st->stream.avail_out);
            return (st->stream.avail_in > 0 && st->stream.avail_out == 0)
                       ? HttpCompressStatus::NeedMoreOutput
                       : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Zstd: {
            auto* cs = static_cast<ZSTD_CStream*>(state_);
            ZSTD_inBuffer zin{in, static_cast<size_t>(in_len), 0};
            ZSTD_outBuffer zout{out, static_cast<size_t>(out_cap), 0};
            const size_t rc = ZSTD_compressStream(cs, &zout, &zin);
            if (ZSTD_isError(rc)) return HttpCompressStatus::Error;
            *in_consumed = static_cast<i64>(zin.pos);
            *out_written = static_cast<i64>(zout.pos);
            return (zin.pos < zin.size && zout.pos == zout.size)
                       ? HttpCompressStatus::NeedMoreOutput
                       : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Brotli: {
            auto* br = static_cast<BrotliEncoderState*>(state_);
            size_t avail_in = static_cast<size_t>(in_len);
            const uint8_t* next_in = in;
            size_t avail_out = static_cast<size_t>(out_cap);
            uint8_t* next_out = out;
            if (!BrotliEncoderCompressStream(br,
                                             BROTLI_OPERATION_PROCESS,
                                             &avail_in,
                                             &next_in,
                                             &avail_out,
                                             &next_out,
                                             nullptr)) {
                return HttpCompressStatus::Error;
            }
            *in_consumed = in_len - static_cast<i64>(avail_in);
            *out_written = out_cap - static_cast<i64>(avail_out);
            return (avail_in > 0 && avail_out == 0) ? HttpCompressStatus::NeedMoreOutput
                                                    : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Identity:
            return HttpCompressStatus::Error;
    }
    return HttpCompressStatus::Error;
}

HttpCompressStatus HttpStreamCompressor::finish(u8* out,
                                                i64 out_cap,
                                                i64* out_written,
                                                bool* done) noexcept {
    if (!out_written || !done) return HttpCompressStatus::Error;
    *out_written = 0;
    *done = false;
    if (!state_ || out_cap <= 0 || !out) return HttpCompressStatus::Error;

    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            auto* st = static_cast<ZlibStreamState*>(state_);
            const uInt chunk_out = (out_cap > 0x7fffffffLL) ? static_cast<uInt>(0x7fffffffU)
                                                            : static_cast<uInt>(out_cap);
            st->stream.next_in = nullptr;
            st->stream.avail_in = 0;
            st->stream.next_out = out;
            st->stream.avail_out = chunk_out;
            const int rc = deflate(&st->stream, Z_FINISH);
            *out_written = static_cast<i64>(chunk_out - st->stream.avail_out);
            if (rc == Z_STREAM_END) {
                *done = true;
                return HttpCompressStatus::Ok;
            }
            if (rc == Z_OK || rc == Z_BUF_ERROR) {
                return HttpCompressStatus::NeedMoreOutput;
            }
            return HttpCompressStatus::Error;
        }
        case HttpEncoding::Zstd: {
            auto* cs = static_cast<ZSTD_CStream*>(state_);
            ZSTD_outBuffer zout{out, static_cast<size_t>(out_cap), 0};
            const size_t remaining = ZSTD_endStream(cs, &zout);
            if (ZSTD_isError(remaining)) return HttpCompressStatus::Error;
            *out_written = static_cast<i64>(zout.pos);
            if (remaining == 0) {
                *done = true;
                return HttpCompressStatus::Ok;
            }
            return HttpCompressStatus::NeedMoreOutput;
        }
        case HttpEncoding::Brotli: {
            auto* br = static_cast<BrotliEncoderState*>(state_);
            size_t avail_in = 0;
            const uint8_t* next_in = nullptr;
            size_t avail_out = static_cast<size_t>(out_cap);
            uint8_t* next_out = out;
            if (!BrotliEncoderCompressStream(br,
                                             BROTLI_OPERATION_FINISH,
                                             &avail_in,
                                             &next_in,
                                             &avail_out,
                                             &next_out,
                                             nullptr)) {
                return HttpCompressStatus::Error;
            }
            *out_written = out_cap - static_cast<i64>(avail_out);
            if (BrotliEncoderIsFinished(br)) {
                *done = true;
                return HttpCompressStatus::Ok;
            }
            return HttpCompressStatus::NeedMoreOutput;
        }
        case HttpEncoding::Identity:
            return HttpCompressStatus::Error;
    }
    return HttpCompressStatus::Error;
}

bool http_compress_oneshot(HttpEncoding encoding,
                           const HttpCompressPolicy& policy,
                           const u8* in,
                           i64 in_len,
                           u8* out,
                           i64 out_cap,
                           i64* out_len,
                           bool require_smaller) noexcept {
    if (!out_len || in_len < 0 || out_cap <= 0 || !out || (in_len > 0 && !in)) return false;
    *out_len = 0;

    HttpStreamCompressor comp;
    if (!comp.init(encoding, policy)) return false;

    i64 in_pos = 0;
    i64 out_pos = 0;
    while (in_pos < in_len) {
        if (out_pos >= out_cap) return false;
        i64 consumed = 0;
        i64 written = 0;
        const auto st = comp.compress_chunk(
            in + in_pos, in_len - in_pos, out + out_pos, out_cap - out_pos, &consumed, &written);
        if (st == HttpCompressStatus::Error) return false;
        in_pos += consumed;
        out_pos += written;
        if (st == HttpCompressStatus::NeedMoreOutput && out_pos >= out_cap) return false;
        if (consumed == 0 && written == 0) return false;
    }

    bool done = false;
    while (!done) {
        if (out_pos >= out_cap) return false;
        i64 written = 0;
        const auto st = comp.finish(out + out_pos, out_cap - out_pos, &written, &done);
        if (st == HttpCompressStatus::Error) return false;
        out_pos += written;
        if (!done && out_pos >= out_cap) return false;
    }

    if (require_smaller && out_pos >= in_len) return false;
    *out_len = out_pos;
    return true;
}

}  // namespace rut
