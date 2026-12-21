#pragma once

#include "rut/common/types.h"
#include "rut/runtime/slice_lease.h"

namespace rut {

struct SlicePool;

enum class HttpEncoding : u8 {
    Identity = 0,
    Gzip = 1,
    Deflate = 2,
    Brotli = 3,
    Zstd = 4,
    NotAcceptable = 5,
};

struct HttpCompressPolicy {
    bool enable_zstd = true;
    bool enable_brotli = true;
    bool enable_gzip = true;
    bool enable_deflate = false;
    i64 min_length = 1024;
    i64 zstd_level = 3;      // [1, 5] (fast / doubleFast strategies)
    i64 brotli_quality = 4;  // [0, 11] (low-latency online default: 4)
    i64 gzip_level = 6;      // [1, 9]
};

// Compact POD per-route compression configuration lowered from @compress.
struct RouteCompressConfig {
    static constexpr u8 kGzip = 0x01u;
    static constexpr u8 kBrotli = 0x02u;
    static constexpr u8 kZstd = 0x04u;
    static constexpr u8 kDeflate = 0x08u;
    static constexpr u8 kAllMask = 0x0fu;
    static constexpr u8 kDefaultMask = 0x07u;
    static constexpr i64 kMaxMinLength = 16LL * 1024LL * 1024LL;

    u8 enabled_mask = 0;
    u8 gzip_level = 6;
    u8 brotli_quality = 4;
    u8 zstd_level = 3;
    i64 min_length = 1024;

    [[nodiscard]] constexpr bool enabled() const noexcept { return enabled_mask != 0; }

    [[nodiscard]] constexpr bool valid() const noexcept {
        if (enabled_mask == 0) return true;
        if ((range_int{enabled_mask}.to_u64() & ~range_int{kAllMask}.to_u64()) != 0) return false;
        if (gzip_level < 1 || gzip_level > 9) return false;
        if (brotli_quality > 11) return false;
        if (zstd_level < 1 || zstd_level > 5) return false;
        if (min_length < 0 || min_length > kMaxMinLength) return false;
        return true;
    }

    [[nodiscard]] constexpr HttpCompressPolicy to_policy() const noexcept {
        HttpCompressPolicy p{};
        const u64 mask = range_int{enabled_mask}.to_u64();
        p.enable_gzip = (mask & range_int{kGzip}.to_u64()) != 0;
        p.enable_brotli = (mask & range_int{kBrotli}.to_u64()) != 0;
        p.enable_zstd = (mask & range_int{kZstd}.to_u64()) != 0;
        p.enable_deflate = (mask & range_int{kDeflate}.to_u64()) != 0;
        p.min_length = min_length;
        p.gzip_level = range_int{gzip_level}.value();
        p.brotli_quality = range_int{brotli_quality}.value();
        p.zstd_level = range_int{zstd_level}.value();
        return p;
    }
};

struct HttpResponseCompressMeta {
    i64 status_code = 200;
    bool is_head_request = false;
    bool has_content_length = false;
    bool has_no_transform = false;
    i64 content_length = 0;
    Str content_type{};
    Str content_encoding{};
    Str cache_control{};
    Str content_range{};
};

[[nodiscard]] Str http_encoding_token(HttpEncoding encoding) noexcept;

struct HttpNegotiationResult {
    HttpEncoding encoding = HttpEncoding::Identity;
    bool identity_acceptable = true;
};

// Incremental RFC 9110 Accept-Encoding parser that combines multiple
// Accept-Encoding header field values before selecting the best coding.
struct HttpAcceptEncodingState {
    bool saw_any = false;
    i64 q_zstd = -1;
    i64 q_br = -1;
    i64 q_gzip = -1;
    i64 q_deflate = -1;
    i64 q_identity = -1;
    i64 q_star = -1;

    void feed(Str accept_encoding) noexcept;
    [[nodiscard]] HttpNegotiationResult finalize(const HttpCompressPolicy& policy) const noexcept;
};

// Parse RFC 9110 Accept-Encoding with q-values (0.000..1.000), explicit q=0
// rejections, identity weighting, and '*' wildcard, selecting the highest-weight
// enabled coding (tie-break preference: zstd > br > gzip > deflate).
// Returns HttpEncoding::NotAcceptable when no enabled coding and not identity
// are acceptable (e.g. "*;q=0" or "*;q=0, identity;q=0").
[[nodiscard]] HttpEncoding http_negotiate_encoding(Str accept_encoding,
                                                   const HttpCompressPolicy& policy) noexcept;

// Check whether a single Cache-Control header value contains "no-transform".
[[nodiscard]] bool http_cache_control_has_no_transform(Str cache_control) noexcept;

// Evaluate RFC 9110 response eligibility for compression (status, method,
// existing Content-Encoding, Cache-Control: no-transform, Content-Range,
// minimum length, and compressible Content-Type).
[[nodiscard]] bool http_should_compress_response(const HttpResponseCompressMeta& meta,
                                                 const HttpCompressPolicy& policy) noexcept;

// Check whether a Vary header already covers Accept-Encoding (or '*').
[[nodiscard]] bool http_vary_covers_accept_encoding(Str vary_value) noexcept;

// Weak-downgrade a strong ETag ("abc" -> W/"abc") into out[0..out_cap).
// Already-weak or empty ETags are copied verbatim. Returns false if out_cap is
// insufficient.
[[nodiscard]] bool http_compress_weaken_etag(Str etag,
                                             char* out,
                                             i64 out_cap,
                                             i64* out_len) noexcept;

enum class HttpCompressStatus : u8 {
    Ok = 0,
    NeedMoreOutput = 1,
    Error = 2,
};

// Streaming HTTP response compressor supporting gzip/deflate (safecpp zlib-ng),
// zstd (vendored zstd_compress), and br (pinned upstream google/brotli).
// All codec state is allocated from a caller-provided SlicePool (never heap
// malloc/calloc on the hot path) and deterministically released on destroy().
class HttpStreamCompressor {
public:
    HttpStreamCompressor() noexcept = default;
    ~HttpStreamCompressor() noexcept;

    HttpStreamCompressor(const HttpStreamCompressor&) = delete;
    [[nodiscard]] HttpStreamCompressor& operator=(const HttpStreamCompressor&) = delete;

    [[nodiscard]] bool init(SlicePool& pool,
                            HttpEncoding encoding,
                            const HttpCompressPolicy& policy) noexcept;
    void destroy() noexcept;

    [[nodiscard]] HttpEncoding encoding() const noexcept { return encoding_; }
    [[nodiscard]] bool active() const noexcept { return !storage_.empty(); }

    // Compress a chunk of input bytes into out[0..out_cap).
    [[nodiscard]] HttpCompressStatus compress_chunk(const u8* in,
                                                    i64 in_len,
                                                    u8* out,
                                                    i64 out_cap,
                                                    i64* in_consumed,
                                                    i64* out_written) noexcept;

    // Finalize the compressed stream and flush trailing bytes/checksums.
    // Call repeatedly while *done == false (e.g. when output buffer fills).
    [[nodiscard]] HttpCompressStatus finish(u8* out,
                                            i64 out_cap,
                                            i64* out_written,
                                            bool* done) noexcept;

private:
    HttpEncoding encoding_ = HttpEncoding::Identity;
    SlicePool* pool_ = nullptr;
    SliceSlot storage_{};
};

// One-shot bounded compression helper backed by SlicePool. Returns false if
// compression fails, output capacity is exceeded, or the compressed
// representation is not smaller than the uncompressed input (when
// require_smaller is true).
[[nodiscard]] bool http_compress_oneshot(SlicePool& pool,
                                         HttpEncoding encoding,
                                         const HttpCompressPolicy& policy,
                                         const u8* in,
                                         i64 in_len,
                                         u8* out,
                                         i64 out_cap,
                                         i64* out_len,
                                         bool require_smaller = true) noexcept;

// Parse an HTTP Content-Encoding token ("identity", "gzip", "x-gzip",
// "deflate", "br", "zstd", case-insensitive ASCII).
[[nodiscard]] bool http_parse_encoding(Str name, HttpEncoding* out) noexcept;

// One-shot bomb-safe bounded decompression for identity/gzip/deflate/br/zstd.
// Decoded output is capped at kMaxHttpDecompressBytes (65536 bytes). Compressed
// input uses a separate ceiling (kMaxHttpDecompressInputBytes) because valid
// incompressible payloads at the output limit exceed 65536 bytes after codec
// framing overhead (e.g., gzip header + stored blocks + trailer). Codec state
// is allocated exclusively from `pool` (no heap malloc/new on the hot path).
// Rejects truncated streams, trailing garbage, unknown encodings, and payloads
// exceeding the input or output limits.
static constexpr i64 kMaxHttpDecompressBytes = 65536;
static constexpr i64 kMaxHttpDecompressInputBytes = 131072;
[[nodiscard]] bool http_decompress_oneshot(SlicePool& pool,
                                           HttpEncoding encoding,
                                           const u8* in,
                                           i64 in_len,
                                           u8* out,
                                           i64 out_cap,
                                           i64* out_len) noexcept;

}  // namespace rut
