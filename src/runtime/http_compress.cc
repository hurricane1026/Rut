#include "rut/runtime/http_compress.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/slice_pool.h"

#include <brotli/decode.h>
#include <brotli/encode.h>
#include <string.h>

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>

#define ZLIB_CONST
#include <zconf.h>
#include <zlib.h>

namespace rut {

namespace {

using CompressExtent = range_int<0, UINT32_MAX + 1LL>;
using ZlibChunkExtent = range_int<0, 0x7fffffffLL + 1LL>;
using ZlibAllocExtent = unsigned int;  // RUT_32BIT: ABI zlib alloc_func callback extent.

[[nodiscard]] constexpr bool is_ows(char c) noexcept {
    return c == ' ' || c == '\t';
}

[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        const range_int<0, 256> b{byte_value(c)};
        range_int<0, 128> lower;
        if (lower.try_set((b + range_constant<'a' - 'A'>()).value())) {
            return lower.to<char>();
        }
    }
    return c;
}

[[nodiscard]] inline char str_char_at(Str s, CompressExtent idx) noexcept {
    return *(s.ptr + idx.index());
}

[[nodiscard]] inline bool next_extent(CompressExtent cur,
                                      CompressExtent limit,
                                      CompressExtent* out) noexcept {
    if (cur.value() >= limit.value()) return false;
    return out->try_set((cur + range_constant<1>()).value());
}

[[nodiscard]] inline bool step_extent(CompressExtent* idx, CompressExtent limit) noexcept {
    return next_extent(*idx, limit, idx);
}

[[nodiscard]] Str trim_ows(Str s) noexcept {
    CompressExtent end;
    if (s.ptr == nullptr || s.empty() || !end.try_set(s.len.value())) return {};
    CompressExtent begin{};
    while (begin.value() < end.value() && is_ows(str_char_at(s, begin))) {
        if (!step_extent(&begin, end)) break;
    }
    while (end.value() > begin.value()) {
        CompressExtent prev{};
        if (!prev.try_set((end - range_constant<1>()).value())) break;
        if (!is_ows(str_char_at(s, prev))) break;
        end = prev;
    }
    return s.slice(begin.value(), end.value());
}

[[nodiscard]] bool eq_ci(Str a, Str b) noexcept {
    if (a.len.value() != b.len.value()) return false;
    if (a.empty()) return true;
    CompressExtent len;
    if (a.ptr == nullptr || b.ptr == nullptr || !len.try_set(a.len.value())) return false;
    for (CompressExtent i{}; i.value() < len.value();) {
        if (ascii_lower(str_char_at(a, i)) != ascii_lower(str_char_at(b, i))) return false;
        if (!step_extent(&i, len)) break;
    }
    return true;
}

[[nodiscard]] bool starts_with_ci(Str s, Str prefix) noexcept {
    if (s.len.value() < prefix.len.value()) return false;
    return eq_ci(s.slice(0, prefix.len.value()), prefix);
}

[[nodiscard]] bool ends_with_ci(Str s, Str suffix) noexcept {
    if (s.len.value() < suffix.len.value()) return false;
    return eq_ci(s.slice((s.len - suffix.len).value(), s.len.value()), suffix);
}

// Parse qvalue per RFC 9110 §12.4.2 into [0, 1000]. Returns -1 if malformed.
[[nodiscard]] i64 parse_qvalue(Str raw) noexcept {
    const Str s = trim_ows(raw);
    CompressExtent len;
    if (s.ptr == nullptr || s.empty() || s.len.value() > 5 || !len.try_set(s.len.value())) {
        return -1;
    }
    const char c0 = str_char_at(s, CompressExtent{});
    if (c0 == '1') {
        if (len.value() == 1) return 1000;
        CompressExtent idx{};
        if (!idx.try_set(1) || str_char_at(s, idx) != '.') return -1;
        for (CompressExtent i = range_constant<2>(); i.value() < len.value();) {
            if (str_char_at(s, i) != '0') return -1;
            if (!step_extent(&i, len)) break;
        }
        return 1000;
    }
    if (c0 == '0') {
        if (len.value() == 1) return 0;
        CompressExtent idx{};
        if (!idx.try_set(1) || str_char_at(s, idx) != '.') return -1;
        range_int<0, 1001> weight{};
        range_int<0, 101> scale = range_constant<100>();
        for (CompressExtent i = range_constant<2>(); i.value() < len.value();) {
            const char c = str_char_at(s, i);
            if (c < '0' || c > '9') return -1;
            range_int<0, 10> digit;
            if (!digit.try_set(
                    (range_int<0, 256>{byte_value(c)} - range_constant<'0'>()).value())) {
                return -1;
            }
            if (!weight.try_set((weight + digit * scale).value())) return -1;
            if (!scale.try_set(scale.divided_by<10>().value())) return -1;
            if (!step_extent(&i, len)) break;
        }
        return weight.value();
    }
    return -1;
}

[[nodiscard]] bool is_compressible_media_type(Str raw_ct) noexcept {
    CompressExtent len;
    if (raw_ct.ptr == nullptr || raw_ct.empty() || !len.try_set(raw_ct.len.value())) return false;
    // Strip parameters (e.g. "; charset=utf-8").
    CompressExtent semi = len;
    for (CompressExtent i{}; i.value() < len.value();) {
        if (str_char_at(raw_ct, i) == ';') {
            semi = i;
            break;
        }
        if (!step_extent(&i, len)) break;
    }
    const Str media = trim_ows(raw_ct.slice(0, semi.value()));
    if (media.empty()) return false;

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

// Pool-backed codec state living at the start of a SlicePool bulk slice.
// All codec allocations (zlib-ng, zstd, brotli) are served exclusively via bump
// allocation from the primary bulk slice and up to kMaxExtraSlices additional
// bulk slices borrowed from the same SlicePool, with zero process-heap malloc,
// calloc, or mmap calls on the hot path.
struct HttpCompressCodec {
    static constexpr i64 kMaxExtraSlices = 16;
    static constexpr i64 kBulkCap = SlicePool::kBulkSliceSize;

    SlicePool* pool = nullptr;
    HttpEncoding encoding = HttpEncoding::Identity;
    z_stream zstream{};
    ZSTD_CStream* zstd_stream = nullptr;
    BrotliEncoderState* brotli_state = nullptr;

    i64 primary_used = sizeof(HttpCompressCodec);
    SliceSlot extra_slices[kMaxExtraSlices]{};
    i64 extra_used[kMaxExtraSlices]{};
    range_int<0, kMaxExtraSlices + 1> extra_count{};

    [[nodiscard]] void* bump_alloc(i64 bytes) noexcept {
        constexpr i64 kAlignment = 16;
        if (bytes <= 0 || bytes > kBulkCap) return nullptr;

        range_int<0, kBulkCap + 1> admitted_bytes;
        if (!admitted_bytes.try_set(bytes)) return nullptr;

        // Try primary bulk slice first.
        range_int<0, kBulkCap + 1> used;
        if (used.try_set(primary_used)) {
            const auto aligned = align_up<kAlignment>(used);
            const i64 start = aligned.value();
            if (start <= kBulkCap && bytes <= (range_constant<kBulkCap>() - aligned).value()) {
                u8* const result = reinterpret_cast<u8*>(this) + start;
                memset(result, 0, admitted_bytes.to_u64());
                primary_used = (aligned + admitted_bytes).value();
                return result;
            }
        }

        // Try the most recently acquired extra bulk slice.
        if (extra_count.value() > 0) {
            range_int<0, kMaxExtraSlices> last_idx;
            if (last_idx.try_set((extra_count - range_constant<1>()).value())) {
                range_int<0, kBulkCap + 1> eused;
                if (eused.try_set(last_idx.at(extra_used))) {
                    const auto aligned = align_up<kAlignment>(eused);
                    const i64 start = aligned.value();
                    if (start <= kBulkCap &&
                        bytes <= (range_constant<kBulkCap>() - aligned).value()) {
                        u8* const base = last_idx.at(extra_slices).data();
                        if (base != nullptr) {
                            u8* const result = base + start;
                            memset(result, 0, admitted_bytes.to_u64());
                            last_idx.at(extra_used) = (aligned + admitted_bytes).value();
                            return result;
                        }
                    }
                }
            }
        }

        // Borrow another bulk slice from the owning SlicePool.
        if (pool == nullptr || extra_count.value() >= kMaxExtraSlices) return nullptr;
        range_int<0, kMaxExtraSlices> next_idx;
        if (!next_idx.try_set(extra_count.value())) return nullptr;
        SliceLease bulk = pool->alloc_bulk_lease();
        if (!bulk) return nullptr;
        next_idx.at(extra_slices).store_into_empty(bulk.transfer());
        u8* const result = next_idx.at(extra_slices).data();
        if (result == nullptr) return nullptr;
        memset(result, 0, admitted_bytes.to_u64());
        next_idx.at(extra_used) = admitted_bytes.value();
        if (!extra_count.try_set((extra_count + range_constant<1>()).value())) return nullptr;
        return result;
    }

    void release_extra_slices() noexcept {
        if (pool == nullptr) {
            extra_count = {};
            return;
        }
        for (range_int<0, kMaxExtraSlices> i{}; i.value() < extra_count.value();) {
            SliceLease lease = i.at(extra_slices).take();
            if (lease) lease.release(*pool);
            i.at(extra_used) = 0;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        extra_count = {};
    }
};

[[nodiscard]] voidpf zlib_codec_alloc(voidpf opaque,
                                      ZlibAllocExtent items,
                                      ZlibAllocExtent size) noexcept {
    if (opaque == nullptr) return nullptr;
    auto& codec = *reinterpret_cast<HttpCompressCodec*>(opaque);
    i64 bytes = 0;
    if (mul_overflow(items, size, &bytes)) return nullptr;
    return codec.bump_alloc(bytes);
}

void zlib_codec_free(voidpf, voidpf) noexcept {}

[[nodiscard]] void* zstd_codec_alloc(void* opaque, size_t size) noexcept {
    if (opaque == nullptr) return nullptr;
    range_int<0, HttpCompressCodec::kBulkCap + 1> admitted;
    if (!admitted.try_set(size)) return nullptr;
    auto& codec = *reinterpret_cast<HttpCompressCodec*>(opaque);
    return codec.bump_alloc(admitted.value());
}

void zstd_codec_free(void*, void*) noexcept {}

[[nodiscard]] void* brotli_codec_alloc(void* opaque, size_t size) noexcept {
    if (opaque == nullptr) return nullptr;
    range_int<0, HttpCompressCodec::kBulkCap + 1> admitted;
    if (!admitted.try_set(size)) return nullptr;
    auto& codec = *reinterpret_cast<HttpCompressCodec*>(opaque);
    return codec.bump_alloc(admitted.value());
}

void brotli_codec_free(void*, void*) noexcept {}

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
        case HttpEncoding::NotAcceptable:
            return lit_str("");
    }
    return lit_str("identity");
}

bool http_cache_control_has_no_transform(Str cache_control) noexcept {
    CompressExtent len;
    if (cache_control.ptr == nullptr || cache_control.empty() ||
        !len.try_set(cache_control.len.value())) {
        return false;
    }
    CompressExtent pos{};
    while (pos.value() < len.value()) {
        CompressExtent comma = pos;
        while (comma.value() < len.value() && str_char_at(cache_control, comma) != ',') {
            if (!step_extent(&comma, len)) break;
        }
        const Str item = trim_ows(cache_control.slice(pos.value(), comma.value()));
        if (eq_ci(item, lit_str("no-transform"))) return true;
        if (!next_extent(comma, len, &pos)) break;
    }
    return false;
}

void HttpAcceptEncodingState::feed(Str accept_encoding) noexcept {
    CompressExtent total;
    if (accept_encoding.ptr == nullptr || accept_encoding.empty() ||
        !total.try_set(accept_encoding.len.value())) {
        return;
    }
    saw_any = true;

    CompressExtent pos{};
    while (pos.value() < total.value()) {
        CompressExtent comma = pos;
        while (comma.value() < total.value() && str_char_at(accept_encoding, comma) != ',') {
            if (!step_extent(&comma, total)) break;
        }
        const Str entry = trim_ows(accept_encoding.slice(pos.value(), comma.value()));
        if (!next_extent(comma, total, &pos)) {
            pos = total;
        }
        CompressExtent entry_len;
        if (entry.empty() || !entry_len.try_set(entry.len.value())) continue;

        CompressExtent semi{};
        while (semi.value() < entry_len.value() && str_char_at(entry, semi) != ';') {
            if (!step_extent(&semi, entry_len)) break;
        }
        const Str coding = trim_ows(entry.slice(0, semi.value()));
        if (coding.empty()) continue;

        i64 q = 1000;
        bool valid_entry = true;
        CompressExtent p{};
        if (next_extent(semi, entry_len, &p)) {
            while (p.value() < entry_len.value()) {
                CompressExtent next_semi = p;
                while (next_semi.value() < entry_len.value() &&
                       str_char_at(entry, next_semi) != ';') {
                    if (!step_extent(&next_semi, entry_len)) break;
                }
                const Str param = trim_ows(entry.slice(p.value(), next_semi.value()));
                if (!next_extent(next_semi, entry_len, &p)) {
                    p = entry_len;
                }
                CompressExtent param_len;
                if (param.empty() || !param_len.try_set(param.len.value())) continue;

                CompressExtent eq_pos{};
                while (eq_pos.value() < param_len.value() && str_char_at(param, eq_pos) != '=') {
                    if (!step_extent(&eq_pos, param_len)) break;
                }
                if (eq_pos.value() >= param_len.value()) {
                    valid_entry = false;
                    break;
                }
                const Str pname = trim_ows(param.slice(0, eq_pos.value()));
                CompressExtent val_start{};
                if (!next_extent(eq_pos, param_len, &val_start)) {
                    valid_entry = false;
                    break;
                }
                const Str pval = trim_ows(param.slice(val_start.value(), param_len.value()));
                if (eq_ci(pname, lit_str("q"))) {
                    const i64 parsed = parse_qvalue(pval);
                    if (parsed < 0) {
                        valid_entry = false;
                        break;
                    }
                    q = parsed;
                }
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
        } else if (eq_ci(coding, lit_str("identity"))) {
            q_identity = q;
        } else if (eq_ci(coding, lit_str("*"))) {
            q_star = q;
        }
    }
}

HttpNegotiationResult HttpAcceptEncodingState::finalize(
    const HttpCompressPolicy& policy) const noexcept {
    if (!saw_any) {
        return {HttpEncoding::Identity, true};
    }

    auto effective_q = [star = q_star](i64 explicit_q, bool enabled) noexcept -> i64 {
        if (!enabled) return 0;
        if (explicit_q >= 0) return explicit_q;
        return star > 0 ? star : 0;
    };

    const i64 eff_zstd = effective_q(q_zstd, policy.enable_zstd);
    const i64 eff_br = effective_q(q_br, policy.enable_brotli);
    const i64 eff_gzip = effective_q(q_gzip, policy.enable_gzip);
    const i64 eff_deflate = effective_q(q_deflate, policy.enable_deflate);

    // RFC 9110 §12.5.3: identity is acceptable by default unless explicitly
    // excluded by identity;q=0 or *;q=0 without a more specific identity entry.
    const bool identity_implicit = (q_identity < 0 && q_star < 0);
    const i64 eff_identity = (q_identity >= 0) ? q_identity : (q_star >= 0 ? q_star : 0);
    const bool identity_ok = (eff_identity > 0 || identity_implicit);

    // Tie-break preference: zstd > br > gzip > deflate.
    HttpEncoding best = HttpEncoding::Identity;
    i64 best_q = 0;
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

    if (eff_identity > best_q) {
        return {HttpEncoding::Identity, true};
    }
    if (best_q > 0) {
        return {best, identity_ok};
    }
    if (identity_ok) {
        return {HttpEncoding::Identity, true};
    }
    return {HttpEncoding::NotAcceptable, false};
}

HttpEncoding http_negotiate_encoding(Str accept_encoding,
                                     const HttpCompressPolicy& policy) noexcept {
    HttpAcceptEncodingState state{};
    state.feed(accept_encoding);
    return state.finalize(policy).encoding;
}

bool http_should_compress_response(const HttpResponseCompressMeta& meta,
                                   const HttpCompressPolicy& policy) noexcept {
    if (meta.is_head_request) return false;
    if (meta.status_code < 200 || meta.status_code == 204 || meta.status_code == 205 ||
        meta.status_code == 304) {
        return false;
    }
    if (!meta.content_range.empty()) return false;
    if (!meta.content_encoding.empty()) {
        const Str ce = trim_ows(meta.content_encoding);
        if (!ce.empty() && !eq_ci(ce, lit_str("identity"))) return false;
    }
    if (meta.has_no_transform) return false;
    if (!meta.cache_control.empty() && http_cache_control_has_no_transform(meta.cache_control)) {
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
    CompressExtent len;
    if (vary_value.ptr == nullptr || vary_value.empty() || !len.try_set(vary_value.len.value())) {
        return false;
    }
    CompressExtent pos{};
    while (pos.value() < len.value()) {
        CompressExtent comma = pos;
        while (comma.value() < len.value() && str_char_at(vary_value, comma) != ',') {
            if (!step_extent(&comma, len)) break;
        }
        const Str item = trim_ows(vary_value.slice(pos.value(), comma.value()));
        if (eq_ci(item, lit_str("*")) || eq_ci(item, lit_str("accept-encoding"))) return true;
        if (!next_extent(comma, len, &pos)) break;
    }
    return false;
}

bool http_compress_weaken_etag(Str etag, char* out, i64 out_cap, i64* out_len) noexcept {
    if (!out_len || out_cap < 0) return false;
    *out_len = 0;
    const Str trimmed = trim_ows(etag);
    if (trimmed.empty()) return true;
    CompressExtent n;
    if (!n.try_set(trimmed.len.value())) return false;
    bool already_weak = false;
    if (n.value() >= 2) {
        CompressExtent idx1{};
        if (idx1.try_set(1)) {
            already_weak =
                str_char_at(trimmed, CompressExtent{}) == 'W' && str_char_at(trimmed, idx1) == '/';
        }
    }
    const i64 prefix_len = already_weak ? 0 : 2;
    i64 needed = 0;
    if (add_overflow(n.value(), prefix_len, &needed)) return false;
    if (!out || needed > out_cap) return false;
    if (already_weak) {
        memcpy(out, trimmed.ptr, n.to_u64());
    } else {
        out[0] = 'W';
        out[1] = '/';
        memcpy(out + 2, trimmed.ptr, n.to_u64());
    }
    *out_len = needed;
    return true;
}

HttpStreamCompressor::~HttpStreamCompressor() noexcept {
    destroy();
}

void HttpStreamCompressor::destroy() noexcept {
    if (pool_ == nullptr) {
        encoding_ = HttpEncoding::Identity;
        return;
    }
    SliceLease storage = storage_.take();
    if (!storage) {
        encoding_ = HttpEncoding::Identity;
        pool_ = nullptr;
        return;
    }
    auto* codec = storage.as<HttpCompressCodec>();
    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate:
            deflateEnd(&codec->zstream);
            break;
        case HttpEncoding::Zstd:
            if (codec->zstd_stream != nullptr) {
                ZSTD_freeCStream(codec->zstd_stream);
                codec->zstd_stream = nullptr;
            }
            break;
        case HttpEncoding::Brotli:
            if (codec->brotli_state != nullptr) {
                BrotliEncoderDestroyInstance(codec->brotli_state);
                codec->brotli_state = nullptr;
            }
            break;
        case HttpEncoding::Identity:
        case HttpEncoding::NotAcceptable:
            break;
    }
    codec->release_extra_slices();
    codec->~HttpCompressCodec();
    storage.release(*pool_);
    pool_ = nullptr;
    encoding_ = HttpEncoding::Identity;
}

bool HttpStreamCompressor::init(SlicePool& pool,
                                HttpEncoding encoding,
                                const HttpCompressPolicy& policy) noexcept {
    destroy();
    if (encoding == HttpEncoding::Identity || encoding == HttpEncoding::NotAcceptable) {
        return false;
    }

    SliceLease storage = pool.alloc_bulk_lease();
    if (!storage) return false;
    auto* codec = new (storage.data()) HttpCompressCodec{};
    codec->pool = &pool;
    codec->encoding = encoding;

    bool ok = false;
    switch (encoding) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            range_int<1, 10> level;
            if (level.try_set(policy.gzip_level)) {
                codec->zstream.zalloc = zlib_codec_alloc;
                codec->zstream.zfree = zlib_codec_free;
                codec->zstream.opaque = codec;
                const int wbits = (encoding == HttpEncoding::Gzip) ? (15 + 16) : 15;
                if (deflateInit2(&codec->zstream,
                                 level.to<int>(),
                                 Z_DEFLATED,
                                 wbits,
                                 7,
                                 Z_DEFAULT_STRATEGY) == Z_OK) {
                    ok = true;
                }
            }
            break;
        }
        case HttpEncoding::Zstd: {
            range_int<1, 6> level;
            if (level.try_set(policy.zstd_level)) {
                const ZSTD_customMem cmem{zstd_codec_alloc, zstd_codec_free, codec};
                ZSTD_CStream* cs = ZSTD_createCStream_advanced(cmem);
                if (cs != nullptr) {
                    if (!ZSTD_isError(
                            ZSTD_CCtx_setParameter(cs, ZSTD_c_compressionLevel, level.to<int>())) &&
                        !ZSTD_isError(ZSTD_CCtx_setParameter(cs, ZSTD_c_strategy, ZSTD_fast)) &&
                        !ZSTD_isError(ZSTD_CCtx_setParameter(cs, ZSTD_c_windowLog, 14)) &&
                        !ZSTD_isError(ZSTD_CCtx_setParameter(cs, ZSTD_c_hashLog, 13)) &&
                        !ZSTD_isError(ZSTD_CCtx_setParameter(cs, ZSTD_c_chainLog, 13))) {
                        codec->zstd_stream = cs;
                        ok = true;
                    } else {
                        ZSTD_freeCStream(cs);
                    }
                }
            }
            break;
        }
        case HttpEncoding::Brotli: {
            range_int<0, 12> quality;
            if (quality.try_set(policy.brotli_quality)) {
                // FAST_ONE_PASS (quality 0) avoids Brotli's >256 KiB Command/two-pass
                // buffers so every allocation fits strictly within SlicePool::kBulkSliceSize
                // (256 KiB) with zero heap or mmap allocations.
                BrotliEncoderState* br =
                    BrotliEncoderCreateInstance(brotli_codec_alloc, brotli_codec_free, codec);
                if (br != nullptr) {
                    if (BrotliEncoderSetParameter(br, BROTLI_PARAM_QUALITY, 0u) &&
                        BrotliEncoderSetParameter(br, BROTLI_PARAM_LGWIN, 16u)) {
                        codec->brotli_state = br;
                        ok = true;
                    } else {
                        BrotliEncoderDestroyInstance(br);
                    }
                }
            }
            break;
        }
        case HttpEncoding::Identity:
        case HttpEncoding::NotAcceptable:
            break;
    }

    if (!ok) {
        codec->release_extra_slices();
        codec->~HttpCompressCodec();
        storage.release(pool);
        return false;
    }

    storage_.store_into_empty(storage.transfer());
    pool_ = &pool;
    encoding_ = encoding;
    return true;
}

HttpCompressStatus HttpStreamCompressor::compress_chunk(
    const u8* in, i64 in_len, u8* out, i64 out_cap, i64* in_consumed, i64* out_written) noexcept {
    if (!in_consumed || !out_written) return HttpCompressStatus::Error;
    *in_consumed = 0;
    *out_written = 0;
    CompressExtent in_ext;
    CompressExtent out_ext;
    if (storage_.empty() || !in_ext.try_set(in_len) || !out_ext.try_set(out_cap) ||
        out_ext.value() <= 0 || !out || (in_ext.value() > 0 && !in)) {
        return HttpCompressStatus::Error;
    }
    if (in_ext.value() == 0) return HttpCompressStatus::Ok;

    auto* codec = storage_.as<HttpCompressCodec>();
    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            const ZlibChunkExtent chunk_in = in_ext.min(range_constant<0x7fffffffLL>());
            const ZlibChunkExtent chunk_out = out_ext.min(range_constant<0x7fffffffLL>());
            codec->zstream.next_in = in;
            codec->zstream.avail_in = chunk_in.to<uInt>();
            codec->zstream.next_out = out;
            codec->zstream.avail_out = chunk_out.to<uInt>();
            const int rc = deflate(&codec->zstream, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_BUF_ERROR) return HttpCompressStatus::Error;
            ZlibChunkExtent rem_in;
            ZlibChunkExtent rem_out;
            if (!rem_in.try_set(codec->zstream.avail_in) ||
                !rem_out.try_set(codec->zstream.avail_out)) {
                return HttpCompressStatus::Error;
            }
            *in_consumed = (chunk_in - rem_in).value();
            *out_written = (chunk_out - rem_out).value();
            return (codec->zstream.avail_in > 0 && codec->zstream.avail_out == 0)
                       ? HttpCompressStatus::NeedMoreOutput
                       : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Zstd: {
            ZSTD_inBuffer zin{in, in_ext.to_u64(), 0};
            ZSTD_outBuffer zout{out, out_ext.to_u64(), 0};
            const size_t rc = ZSTD_compressStream(codec->zstd_stream, &zout, &zin);
            if (ZSTD_isError(rc)) return HttpCompressStatus::Error;
            CompressExtent consumed_r;
            CompressExtent written_r;
            if (!consumed_r.try_set(zin.pos) || !written_r.try_set(zout.pos)) {
                return HttpCompressStatus::Error;
            }
            *in_consumed = consumed_r.value();
            *out_written = written_r.value();
            return (zin.pos < zin.size && zout.pos == zout.size)
                       ? HttpCompressStatus::NeedMoreOutput
                       : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Brotli: {
            size_t avail_in = in_ext.to_u64();
            const uint8_t* next_in = in;
            size_t avail_out = out_ext.to_u64();
            uint8_t* next_out = out;
            if (!BrotliEncoderCompressStream(codec->brotli_state,
                                             BROTLI_OPERATION_PROCESS,
                                             &avail_in,
                                             &next_in,
                                             &avail_out,
                                             &next_out,
                                             nullptr)) {
                return HttpCompressStatus::Error;
            }
            CompressExtent rem_in;
            CompressExtent rem_out;
            if (!rem_in.try_set(avail_in) || !rem_out.try_set(avail_out)) {
                return HttpCompressStatus::Error;
            }
            *in_consumed = (in_ext - rem_in).value();
            *out_written = (out_ext - rem_out).value();
            return (avail_in > 0 && avail_out == 0) ? HttpCompressStatus::NeedMoreOutput
                                                    : HttpCompressStatus::Ok;
        }
        case HttpEncoding::Identity:
        case HttpEncoding::NotAcceptable:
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
    CompressExtent out_ext;
    if (storage_.empty() || !out_ext.try_set(out_cap) || out_ext.value() <= 0 || !out) {
        return HttpCompressStatus::Error;
    }

    auto* codec = storage_.as<HttpCompressCodec>();
    switch (encoding_) {
        case HttpEncoding::Gzip:
        case HttpEncoding::Deflate: {
            const ZlibChunkExtent chunk_out = out_ext.min(range_constant<0x7fffffffLL>());
            codec->zstream.next_in = nullptr;
            codec->zstream.avail_in = 0;
            codec->zstream.next_out = out;
            codec->zstream.avail_out = chunk_out.to<uInt>();
            const int rc = deflate(&codec->zstream, Z_FINISH);
            ZlibChunkExtent rem_out;
            if (!rem_out.try_set(codec->zstream.avail_out)) return HttpCompressStatus::Error;
            *out_written = (chunk_out - rem_out).value();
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
            ZSTD_outBuffer zout{out, out_ext.to_u64(), 0};
            const size_t remaining = ZSTD_endStream(codec->zstd_stream, &zout);
            if (ZSTD_isError(remaining)) return HttpCompressStatus::Error;
            CompressExtent written_r;
            if (!written_r.try_set(zout.pos)) return HttpCompressStatus::Error;
            *out_written = written_r.value();
            if (remaining == 0) {
                *done = true;
                return HttpCompressStatus::Ok;
            }
            return HttpCompressStatus::NeedMoreOutput;
        }
        case HttpEncoding::Brotli: {
            size_t avail_in = 0;
            const uint8_t* next_in = nullptr;
            size_t avail_out = out_ext.to_u64();
            uint8_t* next_out = out;
            if (!BrotliEncoderCompressStream(codec->brotli_state,
                                             BROTLI_OPERATION_FINISH,
                                             &avail_in,
                                             &next_in,
                                             &avail_out,
                                             &next_out,
                                             nullptr)) {
                return HttpCompressStatus::Error;
            }
            CompressExtent rem_out;
            if (!rem_out.try_set(avail_out)) return HttpCompressStatus::Error;
            *out_written = (out_ext - rem_out).value();
            if (BrotliEncoderIsFinished(codec->brotli_state)) {
                *done = true;
                return HttpCompressStatus::Ok;
            }
            return HttpCompressStatus::NeedMoreOutput;
        }
        case HttpEncoding::Identity:
        case HttpEncoding::NotAcceptable:
            return HttpCompressStatus::Error;
    }
    return HttpCompressStatus::Error;
}

bool http_compress_oneshot(SlicePool& pool,
                           HttpEncoding encoding,
                           const HttpCompressPolicy& policy,
                           const u8* in,
                           i64 in_len,
                           u8* out,
                           i64 out_cap,
                           i64* out_len,
                           bool require_smaller) noexcept {
    CompressExtent in_ext;
    CompressExtent out_ext;
    if (!out_len || !in_ext.try_set(in_len) || !out_ext.try_set(out_cap) || out_ext.value() <= 0 ||
        !out || (in_ext.value() > 0 && !in)) {
        return false;
    }
    *out_len = 0;

    HttpStreamCompressor comp;
    if (!comp.init(pool, encoding, policy)) return false;

    CompressExtent in_pos{};
    CompressExtent out_pos{};
    while (in_pos.value() < in_ext.value()) {
        if (out_pos.value() >= out_ext.value()) return false;
        i64 consumed = 0;
        i64 written = 0;
        const auto st = comp.compress_chunk(in + in_pos.index(),
                                            (in_ext - in_pos).value(),
                                            out + out_pos.index(),
                                            (out_ext - out_pos).value(),
                                            &consumed,
                                            &written);
        if (st == HttpCompressStatus::Error) return false;
        CompressExtent c_ext;
        CompressExtent w_ext;
        if (!c_ext.try_set(consumed) || !w_ext.try_set(written)) return false;
        if (!in_pos.try_set((in_pos + c_ext).value()) ||
            !out_pos.try_set((out_pos + w_ext).value())) {
            return false;
        }
        if (st == HttpCompressStatus::NeedMoreOutput && out_pos.value() >= out_ext.value()) {
            return false;
        }
        if (consumed == 0 && written == 0) return false;
    }

    bool done = false;
    while (!done) {
        if (out_pos.value() >= out_ext.value()) return false;
        i64 written = 0;
        const auto st =
            comp.finish(out + out_pos.index(), (out_ext - out_pos).value(), &written, &done);
        if (st == HttpCompressStatus::Error) return false;
        CompressExtent w_ext;
        if (!w_ext.try_set(written) || !out_pos.try_set((out_pos + w_ext).value())) return false;
        if (!done && out_pos.value() >= out_ext.value()) return false;
    }

    if (require_smaller && out_pos.value() >= in_ext.value()) return false;
    *out_len = out_pos.value();
    return true;
}

bool http_parse_encoding(Str name, HttpEncoding* out) noexcept {
    if (!out || !name.ptr || name.len.value() <= 0 || name.len.value() > 16) return false;
    if (eq_ci(name, lit_str("identity"))) {
        *out = HttpEncoding::Identity;
        return true;
    }
    if (eq_ci(name, lit_str("gzip")) || eq_ci(name, lit_str("x-gzip"))) {
        *out = HttpEncoding::Gzip;
        return true;
    }
    if (eq_ci(name, lit_str("deflate"))) {
        *out = HttpEncoding::Deflate;
        return true;
    }
    if (eq_ci(name, lit_str("br"))) {
        *out = HttpEncoding::Brotli;
        return true;
    }
    if (eq_ci(name, lit_str("zstd"))) {
        *out = HttpEncoding::Zstd;
        return true;
    }
    return false;
}

bool http_decompress_oneshot(SlicePool& pool,
                             HttpEncoding encoding,
                             const u8* in,
                             i64 in_len,
                             u8* out,
                             i64 out_cap,
                             i64* out_len) noexcept {
    if (!out_len) return false;
    *out_len = 0;
    range_int<0, kMaxHttpDecompressInputBytes + 1> in_ext;
    range_int<0, kMaxHttpDecompressBytes + 1> out_ext;
    if (!in_ext.try_set(in_len) || !out_ext.try_set(out_cap)) return false;
    if (in_ext.value() > 0 && !in) return false;
    if (out_ext.value() > 0 && !out) return false;

    if (encoding == HttpEncoding::Identity) {
        if (in_ext.value() > out_ext.value()) return false;
        if (in_ext.value() > 0) __builtin_memcpy(out, in, in_ext.to_u64());
        *out_len = in_ext.value();
        return true;
    }
    if (in_ext.value() == 0) return false;

    if (encoding != HttpEncoding::Gzip && encoding != HttpEncoding::Deflate &&
        encoding != HttpEncoding::Brotli && encoding != HttpEncoding::Zstd) {
        return false;
    }

    if (encoding == HttpEncoding::Zstd) {
        // Avoid expanding ZSTD_CONTENTSIZE_{UNKNOWN,ERROR} (0ULL - 1 / 0ULL - 2),
        // which trigger the AST arithmetic-proof gate at the macro expansion site.
        // Exact values are static_asserted against zstd.h in tests/test_http_compress.cc.
        constexpr unsigned long long kZstdContentSizeUnknown = 0xffffffffffffffffULL;
        constexpr unsigned long long kZstdContentSizeError = 0xfffffffffffffffeULL;
        const unsigned long long frame_size = ZSTD_getFrameContentSize(in, in_ext.to_u64());
        if (frame_size == kZstdContentSizeError) return false;
        if (frame_size != kZstdContentSizeUnknown && frame_size > out_ext.to_u64()) return false;
        const size_t compressed_size = ZSTD_findFrameCompressedSize(in, in_ext.to_u64());
        if (ZSTD_isError(compressed_size) || compressed_size != in_ext.to_u64()) return false;
    }

    // Allocate all decoder state from a SlicePool bulk slice (matching
    // HttpStreamCompressor::init) with zero process-heap malloc/new.
    SliceLease storage = pool.alloc_bulk_lease();
    if (!storage) return false;
    auto* codec = new (storage.data()) HttpCompressCodec{};
    codec->pool = &pool;
    codec->encoding = encoding;

    bool ok = false;
    range_int<0, kMaxHttpDecompressBytes + 1> decoded{};
    if (encoding == HttpEncoding::Gzip || encoding == HttpEncoding::Deflate) {
        codec->zstream.zalloc = zlib_codec_alloc;
        codec->zstream.zfree = zlib_codec_free;
        codec->zstream.opaque = codec;
        const int wbits = encoding == HttpEncoding::Gzip ? (16 + MAX_WBITS) : MAX_WBITS;
        if (inflateInit2(&codec->zstream, wbits) == Z_OK) {
            codec->zstream.next_in = in;
            codec->zstream.avail_in = in_ext.to<uInt>();
            codec->zstream.next_out = out;
            codec->zstream.avail_out = out_ext.to<uInt>();
            const int rc = inflate(&codec->zstream, Z_FINISH);
            const bool stream_ok = rc == Z_STREAM_END && codec->zstream.avail_in == 0;
            const u64 produced = codec->zstream.total_out;
            inflateEnd(&codec->zstream);
            if (stream_ok && decoded.try_set(produced) && decoded.value() <= out_ext.value()) {
                ok = true;
            }
        }
    } else if (encoding == HttpEncoding::Brotli) {
        auto* st = BrotliDecoderCreateInstance(brotli_codec_alloc, brotli_codec_free, codec);
        if (st != nullptr) {
            size_t avail_in = in_ext.to_u64();
            const uint8_t* next_in = in;
            size_t avail_out = out_ext.to_u64();
            uint8_t* next_out = out;
            size_t total_out = 0;
            const auto rc = BrotliDecoderDecompressStream(
                st, &avail_in, &next_in, &avail_out, &next_out, &total_out);
            const bool stream_ok = rc == BROTLI_DECODER_RESULT_SUCCESS && avail_in == 0;
            BrotliDecoderDestroyInstance(st);
            if (stream_ok && decoded.try_set(total_out) && decoded.value() <= out_ext.value()) {
                ok = true;
            }
        }
    } else if (encoding == HttpEncoding::Zstd) {
        const ZSTD_customMem cmem{zstd_codec_alloc, zstd_codec_free, codec};
        ZSTD_DCtx* dctx = ZSTD_createDCtx_advanced(cmem);
        if (dctx != nullptr) {
            const size_t rc = ZSTD_decompressDCtx(dctx, out, out_ext.to_u64(), in, in_ext.to_u64());
            ZSTD_freeDCtx(dctx);
            if (!ZSTD_isError(rc) && decoded.try_set(rc) && decoded.value() <= out_ext.value()) {
                ok = true;
            }
        }
    }

    codec->release_extra_slices();
    codec->~HttpCompressCodec();
    storage.release(pool);
    if (!ok) return false;
    *out_len = decoded.value();
    return true;
}

}  // namespace rut
