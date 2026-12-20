#pragma once

#include "rut/common/types.h"

namespace rut {

enum class HttpEncoding : u8 {
    Identity = 0,
    Gzip = 1,
    Deflate = 2,
    Brotli = 3,
    Zstd = 4,
};

struct HttpCompressPolicy {
    bool enable_zstd = true;
    bool enable_brotli = true;
    bool enable_gzip = true;
    bool enable_deflate = false;
    i64 min_length = 1024;
    i32 zstd_level = 3;      // [1, 5] (fast / doubleFast strategies)
    i32 brotli_quality = 4;  // [0, 11] (low-latency online default: 4)
    i32 gzip_level = 6;      // [1, 9]
};

// Compact 8-byte POD per-route compression configuration lowered from @compress.
struct RouteCompressConfig {
    static constexpr u8 kGzip = 1u << 0;
    static constexpr u8 kBrotli = 1u << 1;
    static constexpr u8 kZstd = 1u << 2;
    static constexpr u8 kDeflate = 1u << 3;
    static constexpr u8 kAllMask = kGzip | kBrotli | kZstd | kDeflate;
    static constexpr u8 kDefaultMask = kGzip | kBrotli | kZstd;
    static constexpr u32 kMaxMinLength = 16u * 1024u * 1024u;

    u8 enabled_mask = 0;
    u8 gzip_level = 6;
    u8 brotli_quality = 4;
    u8 zstd_level = 3;
    u32 min_length = 1024;

    [[nodiscard]] constexpr bool enabled() const noexcept { return enabled_mask != 0; }

    [[nodiscard]] constexpr bool valid() const noexcept {
        if (enabled_mask == 0) return true;
        if ((enabled_mask & ~kAllMask) != 0) return false;
        if (gzip_level < 1 || gzip_level > 9) return false;
        if (brotli_quality > 11) return false;
        if (zstd_level < 1 || zstd_level > 5) return false;
        if (min_length > kMaxMinLength) return false;
        return true;
    }

    [[nodiscard]] constexpr HttpCompressPolicy to_policy() const noexcept {
        HttpCompressPolicy p{};
        p.enable_gzip = (enabled_mask & kGzip) != 0;
        p.enable_brotli = (enabled_mask & kBrotli) != 0;
        p.enable_zstd = (enabled_mask & kZstd) != 0;
        p.enable_deflate = (enabled_mask & kDeflate) != 0;
        p.min_length = static_cast<i64>(min_length);
        p.gzip_level = static_cast<i32>(gzip_level);
        p.brotli_quality = static_cast<i32>(brotli_quality);
        p.zstd_level = static_cast<i32>(zstd_level);
        return p;
    }
};

struct HttpResponseCompressMeta {
    i32 status_code = 200;
    bool is_head_request = false;
    bool has_content_length = false;
    i64 content_length = 0;
    Str content_type{};
    Str content_encoding{};
    Str cache_control{};
    Str content_range{};
};

[[nodiscard]] Str http_encoding_token(HttpEncoding encoding) noexcept;

// Parse RFC 9110 Accept-Encoding with q-values (0.000..1.000), explicit q=0
// rejections, and '*' wildcard, selecting the highest-weight enabled coding
// (tie-break preference: zstd > br > gzip > deflate).
[[nodiscard]] HttpEncoding http_negotiate_encoding(Str accept_encoding,
                                                   const HttpCompressPolicy& policy) noexcept;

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
class HttpStreamCompressor {
public:
    HttpStreamCompressor() noexcept = default;
    ~HttpStreamCompressor() noexcept;

    HttpStreamCompressor(const HttpStreamCompressor&) = delete;
    HttpStreamCompressor& operator=(const HttpStreamCompressor&) = delete;

    [[nodiscard]] bool init(HttpEncoding encoding, const HttpCompressPolicy& policy) noexcept;
    void destroy() noexcept;

    [[nodiscard]] HttpEncoding encoding() const noexcept { return encoding_; }
    [[nodiscard]] bool active() const noexcept { return state_ != nullptr; }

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
    void* state_ = nullptr;
};

// One-shot bounded compression helper. Returns false if compression fails,
// output capacity is exceeded, or the compressed representation is not smaller
// than the uncompressed input (when require_smaller is true).
[[nodiscard]] bool http_compress_oneshot(HttpEncoding encoding,
                                         const HttpCompressPolicy& policy,
                                         const u8* in,
                                         i64 in_len,
                                         u8* out,
                                         i64 out_cap,
                                         i64* out_len,
                                         bool require_smaller = true) noexcept;

}  // namespace rut
