#include "rut/compiler/analyze.h"
#include "rut/compiler/lexer.h"
#include "rut/compiler/lower_rir.h"
#include "rut/compiler/mir_build.h"
#include "rut/compiler/parser.h"
#include "rut/compiler/verifier.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_compress.h"
#include "rut/runtime/slice_pool.h"
#include "test.h"
#include <cstring>
#include <string>
#include <vector>

#include <brotli/decode.h>
#include <zstd.h>

#define ZLIB_CONST
#include <zconf.h>
#include <zlib.h>
#undef compress

using namespace rut;

namespace {

using TestExtent = range_int<0, UINT32_MAX + 1LL>;

struct TestPool {
    SlicePool pool;
    [[nodiscard]] bool init() { return pool.init(64, 0, 0, 16).has_value(); }
    ~TestPool() { pool.destroy(); }
};

[[nodiscard]] i64 to_i64_extent(size_t n) {
    TestExtent ext;
    if (!ext.try_set(n)) return 0;
    return ext.value();
}

[[nodiscard]] size_t to_size_extent(i64 n) {
    TestExtent ext;
    if (!ext.try_set(n)) return 0;
    return ext.to_u64();
}

[[nodiscard]] std::vector<u8> make_http_json_payload(size_t size) {
    static constexpr char kSample[] =
        "{\"status\":\"ok\",\"gateway\":\"rut\",\"items\":["
        "{\"id\":1,\"path\":\"/v1/users\",\"cache\":\"public, max-age=60\"},"
        "{\"id\":2,\"path\":\"/v1/orders\",\"encoding\":\"gzip, br, zstd\"}]}\n";
    std::vector<u8> out(size);
    const size_t n = sizeof(kSample) - 1;
    for (size_t i = 0; i < size; ++i) {
        out[i] = byte_value(kSample[i % n]);
    }
    return out;
}

[[nodiscard]] bool decompress_zlib_or_gzip(const u8* data,
                                           size_t len,
                                           int wbits,
                                           std::vector<u8>& out) {
    TestExtent len_ext;
    if (!len_ext.try_set(len)) return false;
    z_stream strm{};
    if (inflateInit2(&strm, wbits) != Z_OK) return false;
    strm.next_in = data;
    strm.avail_in = len_ext.to<uInt>();
    out.clear();
    u8 chunk[4096];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        strm.next_out = chunk;
        strm.avail_out = sizeof(chunk);
        rc = inflate(&strm, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&strm);
            return false;
        }
        const size_t got = sizeof(chunk) - strm.avail_out;
        out.insert(out.end(), chunk, chunk + got);
    }
    return inflateEnd(&strm) == Z_OK;
}

[[nodiscard]] bool decompress_brotli(const u8* data,
                                     size_t len,
                                     size_t expected_size,
                                     std::vector<u8>& out) {
    out.assign(expected_size + 64, 0);
    size_t decoded_size = out.size();
    const auto rc = BrotliDecoderDecompress(len, data, &decoded_size, out.data());
    if (rc != BROTLI_DECODER_RESULT_SUCCESS) return false;
    out.resize(decoded_size);
    return true;
}

[[nodiscard]] bool decompress_zstd(const u8* data,
                                   size_t len,
                                   size_t expected_size,
                                   std::vector<u8>& out) {
    out.assign(expected_size + 64, 0);
    const size_t decoded = ZSTD_decompress(out.data(), out.size(), data, len);
    if (ZSTD_isError(decoded)) return false;
    out.resize(decoded);
    return true;
}

[[nodiscard]] bool compress_streaming_small_chunks(SlicePool& pool,
                                                   HttpEncoding enc,
                                                   const HttpCompressPolicy& policy,
                                                   const std::vector<u8>& input,
                                                   i64 in_chunk_size,
                                                   i64 out_chunk_size,
                                                   std::vector<u8>& compressed) {
    HttpStreamCompressor comp;
    if (!comp.init(pool, enc, policy)) return false;
    compressed.clear();
    std::vector<u8> out_buf(to_size_extent(out_chunk_size));

    i64 in_pos = 0;
    const i64 total_in = to_i64_extent(input.size());
    while (in_pos < total_in) {
        const i64 take = (total_in - in_pos > in_chunk_size) ? in_chunk_size : (total_in - in_pos);
        i64 sub_pos = 0;
        while (sub_pos < take) {
            i64 consumed = 0;
            i64 written = 0;
            const auto st = comp.compress_chunk(input.data() + in_pos + sub_pos,
                                                take - sub_pos,
                                                out_buf.data(),
                                                out_chunk_size,
                                                &consumed,
                                                &written);
            if (st == HttpCompressStatus::Error) return false;
            if (written > 0) {
                compressed.insert(compressed.end(), out_buf.data(), out_buf.data() + written);
            }
            sub_pos += consumed;
            if (consumed == 0 && written == 0) return false;
        }
        in_pos += take;
    }

    bool done = false;
    while (!done) {
        i64 written = 0;
        const auto st = comp.finish(out_buf.data(), out_chunk_size, &written, &done);
        if (st == HttpCompressStatus::Error) return false;
        if (written > 0) {
            compressed.insert(compressed.end(), out_buf.data(), out_buf.data() + written);
        }
    }
    comp.destroy();
    // Verify destroy() is idempotent.
    comp.destroy();
    return true;
}

[[nodiscard]] const char* find_bytes(const char* haystack,
                                     size_t haystack_len,
                                     const char* needle,
                                     size_t needle_len) {
    return reinterpret_cast<const char*>(memmem(haystack, haystack_len, needle, needle_len));
}

}  // namespace

TEST(http_compress, accept_encoding_negotiation_and_qvalues) {
    HttpCompressPolicy policy{};
    REQUIRE(http_negotiate_encoding(lit_str(""), policy) == HttpEncoding::Identity);
    REQUIRE(http_negotiate_encoding(lit_str("gzip, deflate, br, zstd"), policy) ==
            HttpEncoding::Zstd);
    REQUIRE(http_negotiate_encoding(lit_str("gzip, deflate, br"), policy) == HttpEncoding::Brotli);
    REQUIRE(http_negotiate_encoding(lit_str("x-gzip"), policy) == HttpEncoding::Gzip);

    // Explicit q-value ordering overrides server tie-break preference.
    REQUIRE(http_negotiate_encoding(lit_str("zstd;q=0.5, br;q=0.8, gzip;q=1.0"), policy) ==
            HttpEncoding::Gzip);
    // Explicit q=0 rejects even when '*' is present.
    REQUIRE(http_negotiate_encoding(lit_str("zstd;q=0, br;q=0, *;q=0.5"), policy) ==
            HttpEncoding::Gzip);
    REQUIRE(http_negotiate_encoding(lit_str("gzip;q=0, br;q=0, zstd;q=0"), policy) ==
            HttpEncoding::Identity);

    // Identity quality participates in negotiation (RFC 9110 §12.5.3).
    REQUIRE(http_negotiate_encoding(lit_str("identity;q=1, gzip;q=0.1"), policy) ==
            HttpEncoding::Identity);
    REQUIRE(http_negotiate_encoding(lit_str("identity;q=0.5, gzip;q=0.8"), policy) ==
            HttpEncoding::Gzip);
    REQUIRE(http_negotiate_encoding(lit_str("*;q=0, identity;q=1"), policy) ==
            HttpEncoding::Identity);

    // Explicit exclusion of all codings and identity returns NotAcceptable.
    REQUIRE(http_negotiate_encoding(lit_str("*;q=0, identity;q=0"), policy) ==
            HttpEncoding::NotAcceptable);
    REQUIRE(http_negotiate_encoding(lit_str("*;q=0"), policy) == HttpEncoding::NotAcceptable);
    REQUIRE(http_negotiate_encoding(lit_str("identity;q=0"), policy) ==
            HttpEncoding::NotAcceptable);
    REQUIRE(http_negotiate_encoding(lit_str("gzip;q=0.5, identity;q=0"), policy) ==
            HttpEncoding::Gzip);

    // Deflate only selected when enabled.
    policy.enable_deflate = true;
    REQUIRE(http_negotiate_encoding(lit_str("deflate"), policy) == HttpEncoding::Deflate);
    policy.enable_deflate = false;
    REQUIRE(http_negotiate_encoding(lit_str("deflate"), policy) == HttpEncoding::Identity);
}

TEST(http_compress, response_eligibility_vary_and_etag) {
    HttpCompressPolicy policy{};
    HttpResponseCompressMeta meta{};
    meta.status_code = 200;
    meta.has_content_length = true;
    meta.content_length = 4096;
    meta.content_type = lit_str("application/json; charset=utf-8");

    REQUIRE(http_should_compress_response(meta, policy));

    // Too small
    meta.content_length = 512;
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.content_length = 4096;

    // Non-compressible media types
    meta.content_type = lit_str("image/png");
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.content_type = lit_str("application/problem+json");
    REQUIRE(http_should_compress_response(meta, policy));
    meta.content_type = lit_str("image/svg+xml");
    REQUIRE(http_should_compress_response(meta, policy));

    // Existing Content-Encoding, Cache-Control: no-transform, Range, HEAD, 204/304
    meta.content_encoding = lit_str("gzip");
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.content_encoding = {};

    meta.cache_control = lit_str("public, no-transform, max-age=60");
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.cache_control = lit_str("public, max-age=60");
    REQUIRE(http_should_compress_response(meta, policy));

    meta.has_no_transform = true;
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.has_no_transform = false;

    meta.content_range = lit_str("bytes 0-100/4096");
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.content_range = {};

    meta.is_head_request = true;
    REQUIRE(!http_should_compress_response(meta, policy));
    meta.is_head_request = false;

    meta.status_code = 304;
    REQUIRE(!http_should_compress_response(meta, policy));

    // Vary & ETag helpers
    REQUIRE(!http_vary_covers_accept_encoding(lit_str("Origin, User-Agent")));
    REQUIRE(http_vary_covers_accept_encoding(lit_str("Origin, Accept-Encoding")));
    REQUIRE(http_vary_covers_accept_encoding(lit_str("*")));

    char etag_buf[64]{};
    i64 etag_len = 0;
    REQUIRE(
        http_compress_weaken_etag(lit_str("\"abc123\""), etag_buf, sizeof(etag_buf), &etag_len));
    REQUIRE(etag_len == 10 && memcmp(etag_buf, "W/\"abc123\"", 10) == 0);
    REQUIRE(
        http_compress_weaken_etag(lit_str("W/\"abc123\""), etag_buf, sizeof(etag_buf), &etag_len));
    REQUIRE(etag_len == 10 && memcmp(etag_buf, "W/\"abc123\"", 10) == 0);
}

TEST(http_compress, streaming_and_oneshot_gzip_deflate_brotli_zstd) {
    TestPool tp;
    REQUIRE(tp.init());
    HttpCompressPolicy policy{};
    policy.enable_deflate = true;
    const auto input = make_http_json_payload(64 * 1024);

    // 1. Gzip (rutlang-ai/zlib-ng safecpp, pool-backed)
    {
        std::vector<u8> gz;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(
            tp.pool, HttpEncoding::Gzip, policy, input, 113, 64, gz));
        REQUIRE(gz.size() > 18 && gz.size() < input.size() / 4);
        REQUIRE(gz[0] == 0x1f && gz[1] == 0x8b);
        REQUIRE(decompress_zlib_or_gzip(gz.data(), gz.size(), 15 + 16, restored));
        REQUIRE(restored == input);
    }

    // 2. Deflate (rutlang-ai/zlib-ng safecpp, pool-backed)
    {
        std::vector<u8> def;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(
            tp.pool, HttpEncoding::Deflate, policy, input, 257, 96, def));
        REQUIRE(def.size() > 6 && def.size() < input.size() / 4);
        REQUIRE(decompress_zlib_or_gzip(def.data(), def.size(), 15, restored));
        REQUIRE(restored == input);
    }

    // 3. Brotli (google/brotli v1.2.1, strictly SlicePool-backed)
    {
        std::vector<u8> br;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(
            tp.pool, HttpEncoding::Brotli, policy, input, 4096, 64, br));
        REQUIRE(br.size() > 4 && br.size() < input.size() / 4);
        REQUIRE(decompress_brotli(br.data(), br.size(), input.size(), restored));
        REQUIRE(restored == input);

        std::vector<u8> br_oneshot(input.size());
        i64 br_len = 0;
        REQUIRE(http_compress_oneshot(tp.pool,
                                      HttpEncoding::Brotli,
                                      policy,
                                      input.data(),
                                      to_i64_extent(input.size()),
                                      br_oneshot.data(),
                                      to_i64_extent(br_oneshot.size()),
                                      &br_len,
                                      true));
        REQUIRE(br_len > 4 && to_size_extent(br_len) < input.size() / 4);
        REQUIRE(
            decompress_brotli(br_oneshot.data(), to_size_extent(br_len), input.size(), restored));
        REQUIRE(restored == input);
    }

    // 4. Zstd (third_party/zstd 1.5.7, strictly SlicePool-backed)
    {
        std::vector<u8> zst;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(
            tp.pool, HttpEncoding::Zstd, policy, input, 311, 64, zst));
        REQUIRE(zst.size() > 8 && zst.size() < input.size() / 4);
        // Zstd magic number: 0xFD2FB528 little-endian
        REQUIRE(zst[0] == 0x28 && zst[1] == 0xb5 && zst[2] == 0x2f && zst[3] == 0xfd);
        REQUIRE(decompress_zstd(zst.data(), zst.size(), input.size(), restored));
        REQUIRE(restored == input);
    }

    // 5. One-shot require_smaller rejects incompressible tiny payload
    u8 tiny[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    u8 out[128]{};
    i64 out_len = 0;
    REQUIRE(!http_compress_oneshot(
        tp.pool, HttpEncoding::Gzip, policy, tiny, sizeof(tiny), out, sizeof(out), &out_len, true));
    REQUIRE(http_compress_oneshot(tp.pool,
                                  HttpEncoding::Gzip,
                                  policy,
                                  tiny,
                                  sizeof(tiny),
                                  out,
                                  sizeof(out),
                                  &out_len,
                                  false));
    REQUIRE(out_len > 0);
}

TEST(http_compress, rut_compress_decorator_compiles_to_rir) {
    static constexpr const char kSource[] = R"(
listen :8080

@compress
route GET "/default" {
    return response(200, body: "hello")
}

@compress(minSize: 64, gzip: true, br: false, zstd: true, deflate: true, level: 4)
route GET "/custom" {
    return response(200, body: "hello")
}
)";
    auto tokens = lex(Str(kSource, to_i64_extent(strlen(kSource))));
    REQUIRE(tokens.has_value());
    auto ast = parse_file(tokens.value());
    REQUIRE(ast.has_value());
    auto hir = analyze_file(*ast.value());
    REQUIRE(hir.has_value());
    auto mir = build_mir(*hir.value());
    REQUIRE(mir.has_value());
    FrontendRirModule rir_out{};
    REQUIRE(rir_out.init(8));
    auto lowered = lower_to_rir(*mir.value(), rir_out);
    REQUIRE(lowered.has_value());
    REQUIRE(rir::verify_module(rir_out.module).ok);
    REQUIRE(rir_out.module.func_count == 2u);

    const auto& f0 = rir_out.module.functions[0];
    REQUIRE(f0.compress.enabled());
    REQUIRE(f0.compress.enabled_mask == RouteCompressConfig::kDefaultMask);
    REQUIRE(f0.compress.min_length == 1024);
    REQUIRE(f0.compress.gzip_level == 6u);
    REQUIRE(f0.compress.brotli_quality == 4u);
    REQUIRE(f0.compress.zstd_level == 3u);

    const auto& f1 = rir_out.module.functions[1];
    REQUIRE(f1.compress.enabled());
    REQUIRE(f1.compress.enabled_mask == (RouteCompressConfig::kGzip | RouteCompressConfig::kZstd |
                                         RouteCompressConfig::kDeflate));
    REQUIRE(f1.compress.min_length == 64);
    REQUIRE(f1.compress.gzip_level == 4u);
    REQUIRE(f1.compress.brotli_quality == 4u);
    REQUIRE(f1.compress.zstd_level == 4u);
    rir_out.destroy();

    // Negative cases: all encodings disabled
    static constexpr const char kNoEncodings[] = R"(
listen :8080
@compress(gzip: false, br: false, zstd: false)
route GET "/bad" { return 200 }
)";
    auto bad_toks = lex(Str(kNoEncodings, to_i64_extent(strlen(kNoEncodings))));
    REQUIRE(bad_toks.has_value());
    auto bad_ast = parse_file(bad_toks.value());
    REQUIRE(!bad_ast.has_value());
}

TEST(http_compress, h2_compress_snapshot_round_trip) {
    static_assert(__is_trivially_constructible(H2CompressSnapshot));
    static_assert(__is_trivially_constructible(Http2Conn));

    RouteCompressConfig cfg{};
    cfg.enabled_mask = RouteCompressConfig::kGzip | RouteCompressConfig::kBrotli;
    cfg.gzip_level = 7;
    cfg.brotli_quality = 5;
    cfg.zstd_level = 4;
    cfg.min_length = 256;

    const H2CompressSnapshot snap = H2CompressSnapshot::from(cfg, HttpEncoding::Brotli, false);
    const RouteCompressConfig restored = snap.to_config();
    REQUIRE(restored.enabled_mask == cfg.enabled_mask);
    REQUIRE(restored.gzip_level == cfg.gzip_level);
    REQUIRE(restored.brotli_quality == cfg.brotli_quality);
    REQUIRE(restored.zstd_level == cfg.zstd_level);
    REQUIRE(restored.min_length == cfg.min_length);
    REQUIRE(snap.negotiated_encoding == HttpEncoding::Brotli);
    REQUIRE(!snap.identity_acceptable);

    const H2CompressSnapshot cleared = H2CompressSnapshot::empty();
    REQUIRE(!cleared.to_config().enabled());
    REQUIRE(cleared.negotiated_encoding == HttpEncoding::Identity);
    REQUIRE(cleared.identity_acceptable);
}

TEST(http_compress, typed_dot_enums_for_compress_and_http_headers) {
    // Positive: @compress(encodings: [...]), response(..., headers: {.contentType: .json, ...}),
    // and resp.set/add/remove with typed header and Content-Type MIME dot-enums.
    static constexpr const char kSource[] = R"(
listen :8080

@compress(encodings: [.zstd, .gzip], minSize: 128, level: 5)
route GET "/typed-dict" {
    return response(200, body: "{}", headers: {.contentType: .json, .cacheControl: "public, max-age=60"})
}

@compress(encodings: [.br])
route GET "/typed-resp" {
    let resp = response(200)
    resp.set(.contentType, .text)
    resp.add(.vary, "Origin")
    resp.remove(.server)
    return resp
}

route GET "/mixed-compat" {
    return response(200, body: "ok", headers: {"Content-Type": .html, "X-Custom": "1"})
}
)";
    auto tokens = lex(Str(kSource, to_i64_extent(strlen(kSource))));
    REQUIRE(tokens.has_value());
    auto ast = parse_file(tokens.value());
    REQUIRE(ast.has_value());
    auto hir = analyze_file(*ast.value());
    REQUIRE(hir.has_value());
    auto mir = build_mir(*hir.value());
    REQUIRE(mir.has_value());
    FrontendRirModule rir_out{};
    REQUIRE(rir_out.init(8));
    auto lowered = lower_to_rir(*mir.value(), rir_out);
    REQUIRE(lowered.has_value());
    REQUIRE(rir::verify_module(rir_out.module).ok);
    REQUIRE(rir_out.module.func_count == 3u);

    const auto& f0 = rir_out.module.functions[0];
    REQUIRE(f0.compress.enabled());
    REQUIRE(f0.compress.enabled_mask == (RouteCompressConfig::kZstd | RouteCompressConfig::kGzip));
    REQUIRE(f0.compress.min_length == 128u);
    REQUIRE(f0.compress.gzip_level == 5u);
    REQUIRE(f0.compress.zstd_level == 5u);

    const auto& f1 = rir_out.module.functions[1];
    REQUIRE(f1.compress.enabled());
    REQUIRE(f1.compress.enabled_mask == RouteCompressConfig::kBrotli);

    // Verify canonical wire header names and MIME values in HIR
    REQUIRE(hir.value()->routes.len == 3u);
    const auto& r0_hdrs = hir.value()->routes[0].control.direct_term.response_headers;
    REQUIRE(r0_hdrs.len == 2u);
    REQUIRE(r0_hdrs[0].key.eq(lit_str("Content-Type")));
    REQUIRE(r0_hdrs[0].value.eq(lit_str("application/json")));
    REQUIRE(r0_hdrs[1].key.eq(lit_str("Cache-Control")));
    REQUIRE(r0_hdrs[1].value.eq(lit_str("public, max-age=60")));

    const auto& r1_hdrs = hir.value()->routes[1].control.direct_term.response_headers;
    REQUIRE(r1_hdrs.len == 2u);
    REQUIRE(r1_hdrs[0].key.eq(lit_str("Content-Type")));
    REQUIRE(r1_hdrs[0].value.eq(lit_str("text/plain; charset=utf-8")));
    REQUIRE(r1_hdrs[1].key.eq(lit_str("Vary")));
    REQUIRE(r1_hdrs[1].value.eq(lit_str("Origin")));

    const auto& r2_hdrs = hir.value()->routes[2].control.direct_term.response_headers;
    REQUIRE(r2_hdrs.len == 2u);
    REQUIRE(r2_hdrs[0].key.eq(lit_str("Content-Type")));
    REQUIRE(r2_hdrs[0].value.eq(lit_str("text/html; charset=utf-8")));
    REQUIRE(r2_hdrs[1].key.eq(lit_str("X-Custom")));
    REQUIRE(r2_hdrs[1].value.eq(lit_str("1")));
    rir_out.destroy();

    // Negative parser cases for @compress(encodings: ...) and headers: {...}
    static constexpr const char* kBadParseCases[] = {
        // empty encodings list
        "listen :8080\n@compress(encodings: [])\nroute GET \"/a\" { return 200 }\n",
        // duplicate encoding
        "listen :8080\n@compress(encodings: [.gzip, .gzip])\nroute GET \"/a\" { return 200 }\n",
        // unknown encoding
        "listen :8080\n@compress(encodings: [.lz4])\nroute GET \"/a\" { return 200 }\n",
        // mixing encodings list with boolean flag
        "listen :8080\n@compress(encodings: [.gzip], br: true)\nroute GET \"/a\" { return 200 }\n",
        // unknown header dot-enum in response(headers:)
        "listen :8080\nroute GET \"/a\" { return response(200, headers: {.unknownHdr: \"1\"}) }\n",
        // MIME dot-enum on non-Content-Type header in response(headers:)
        "listen :8080\nroute GET \"/a\" { return response(200, headers: {.cacheControl: .json}) "
        "}\n",
        // unknown MIME dot-enum in response(headers:)
        "listen :8080\nroute GET \"/a\" { return response(200, headers: {.contentType: .bogus}) "
        "}\n",
        // duplicate header via dot-enum + string literal
        "listen :8080\nroute GET \"/a\" { return response(200, headers: {.contentType: .json, "
        "\"content-type\": \"text/plain\"}) }\n",
    };
    for (const char* src : kBadParseCases) {
        auto t = lex(Str(src, to_i64_extent(strlen(src))));
        REQUIRE(t.has_value());
        auto a = parse_file(t.value());
        REQUIRE(!a.has_value());
    }

    // Negative analyzer cases for resp.set/add/remove dot-enums
    static constexpr const char* kBadAnalyzeCases[] = {
        // unknown header dot-enum
        "listen :8080\nroute GET \"/a\" {\n let r = response(200)\n r.set(.unknownHdr, \"1\")\n "
        "return r\n}\n",
        // MIME dot-enum on non-Content-Type header
        "listen :8080\nroute GET \"/a\" {\n let r = response(200)\n r.set(.cacheControl, .json)\n "
        "return r\n}\n",
        // unknown MIME dot-enum
        "listen :8080\nroute GET \"/a\" {\n let r = response(200)\n r.set(.contentType, .bogus)\n "
        "return r\n}\n",
        // associated-value payload on Content-Type MIME dot-enum
        "listen :8080\nroute GET \"/a\" {\n let r = response(200)\n "
        "r.set(.contentType, .json(undefinedName))\n return r\n}\n",
        // associated-value payload on header dot-enum
        "listen :8080\nroute GET \"/a\" {\n let r = response(200)\n "
        "r.remove(.server(undefinedName))\n return r\n}\n",
    };
    for (const char* src : kBadAnalyzeCases) {
        auto t = lex(Str(src, to_i64_extent(strlen(src))));
        REQUIRE(t.has_value());
        auto a = parse_file(t.value());
        REQUIRE(a.has_value());
        auto h = analyze_file(*a.value());
        REQUIRE(!h.has_value());
    }
}

TEST(http_compress, h1_response_hook_compresses_and_rewrites_headers) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 64;
    conn.negotiated_encoding =
        http_negotiate_encoding(lit_str("gzip, br, zstd"), conn.active_compress.to_policy());
    REQUIRE(conn.negotiated_encoding == HttpEncoding::Zstd);

    const auto payload = make_http_json_payload(4096);
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
        {"ETag", 4, "\"v1\"", 4},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     2,
                                                     true));

    const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire_len = to_size_extent(conn.send_buf.len());
    const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
    REQUIRE(sep != nullptr);
    const size_t hdr_len = to_size_extent(sep - wire);
    REQUIRE(find_bytes(wire, hdr_len, "Content-Encoding: zstd\r\n", 24) != nullptr);
    REQUIRE(find_bytes(wire, hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
    REQUIRE(find_bytes(wire, hdr_len, "ETag: W/\"v1\"\r\n", 14) != nullptr);

    const u8* comp_body = reinterpret_cast<const u8*>(sep + 4);
    const size_t comp_len = wire_len - hdr_len - 4;
    REQUIRE(comp_len > 0 && comp_len < payload.size() / 4);
    std::vector<u8> restored;
    REQUIRE(decompress_zstd(comp_body, comp_len, payload.size(), restored));
    REQUIRE(restored == payload);
}

TEST(http_compress, h1_identity_fallback_emits_vary_without_duplication) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 64;
    conn.negotiated_encoding = HttpEncoding::Identity;

    const auto payload = make_http_json_payload(2048);
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     1,
                                                     true));

    const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire_len = to_size_extent(conn.send_buf.len());
    const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
    REQUIRE(sep != nullptr);
    const size_t hdr_len = to_size_extent(sep - wire);
    REQUIRE(find_bytes(wire, hdr_len, "Content-Encoding:", 17) == nullptr);
    REQUIRE(find_bytes(wire, hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
    REQUIRE(wire_len - hdr_len - 4 == payload.size());

    // When Vary already covers Accept-Encoding, do not duplicate it.
    conn.send_buf.reset();
    const ResponseHeaderKV hdrs_with_vary[] = {
        {"Content-Type", 12, "application/json", 16},
        {"Vary", 4, "Origin, Accept-Encoding", 23},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs_with_vary,
                                                     2,
                                                     true));
    const char* wire2 = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire2_len = to_size_extent(conn.send_buf.len());
    const char* sep2 = find_bytes(wire2, wire2_len, "\r\n\r\n", 4);
    REQUIRE(sep2 != nullptr);
    const size_t hdr2_len = to_size_extent(sep2 - wire2);
    REQUIRE(find_bytes(wire2, hdr2_len, "Vary: Origin, Accept-Encoding\r\n", 31) != nullptr);
    REQUIRE(find_bytes(wire2, hdr2_len, "Vary: Accept-Encoding\r\n", 23) == nullptr);
}

TEST(http_compress, h1_multiple_cache_control_headers_honor_no_transform) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 64;
    conn.negotiated_encoding = HttpEncoding::Gzip;

    const auto payload = make_http_json_payload(2048);
    // Earlier Cache-Control carries no-transform; a later Cache-Control must not mask it.
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
        {"Cache-Control", 13, "no-transform", 12},
        {"Cache-Control", 13, "public, max-age=60", 18},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     3,
                                                     true));

    const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire_len = to_size_extent(conn.send_buf.len());
    const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
    REQUIRE(sep != nullptr);
    const size_t hdr_len = to_size_extent(sep - wire);
    REQUIRE(find_bytes(wire, hdr_len, "Content-Encoding:", 17) == nullptr);
    REQUIRE(wire_len - hdr_len - 4 == payload.size());
}

TEST(http_compress, h1_oversized_strong_etag_falls_back_to_uncompressed) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 64;
    conn.negotiated_encoding = HttpEncoding::Zstd;

    // Strong ETag > 254 bytes cannot be weakened into the 256-byte buffer.
    std::string long_etag = "\"" + std::string(260, 'a') + "\"";
    const auto payload = make_http_json_payload(2048);
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
        {"ETag", 4, long_etag.data(), to_i64_extent(long_etag.size())},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     2,
                                                     true));

    const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire_len = to_size_extent(conn.send_buf.len());
    const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
    REQUIRE(sep != nullptr);
    const size_t hdr_len = to_size_extent(sep - wire);
    // Must NOT publish compressed bytes with an unchanged strong ETag.
    REQUIRE(find_bytes(wire, hdr_len, "Content-Encoding:", 17) == nullptr);
    REQUIRE(find_bytes(wire, hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
    REQUIRE(find_bytes(wire, hdr_len, long_etag.data(), long_etag.size()) != nullptr);
    REQUIRE(wire_len - hdr_len - 4 == payload.size());
    REQUIRE(memcmp(sep + 4, payload.data(), payload.size()) == 0);
}

TEST(http_compress, multiple_accept_encoding_headers_combined) {
    HttpCompressPolicy policy{};
    HttpAcceptEncodingState state{};
    state.feed(lit_str("gzip;q=0.1"));
    state.feed(lit_str("br;q=1, identity;q=0"));
    const HttpNegotiationResult res = state.finalize(policy);
    REQUIRE(res.encoding == HttpEncoding::Brotli);
    REQUIRE(!res.identity_acceptable);

    static constexpr char kReq[] =
        "GET /data HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept-Encoding: gzip;q=0.1\r\n"
        "Accept-Encoding: br;q=1, identity;q=0\r\n\r\n";
    const HttpNegotiationResult h1_res = negotiate_h1_accept_encoding(
        reinterpret_cast<const u8*>(kReq), to_i64_extent(strlen(kReq)), policy);
    REQUIRE(h1_res.encoding == HttpEncoding::Brotli);
    REQUIRE(!h1_res.identity_acceptable);
}

TEST(http_compress, h1_identity_exclusion_returns_406_and_forces_compression) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 8;

    const auto payload = make_http_json_payload(2048);
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
    };

    // 1. NotAcceptable (*;q=0, identity;q=0) -> 406 Not Acceptable with Vary: Accept-Encoding.
    conn.negotiated_encoding = HttpEncoding::NotAcceptable;
    conn.negotiated_identity_acceptable = false;
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     1,
                                                     true));
    {
        const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
        const size_t wire_len = to_size_extent(conn.send_buf.len());
        const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
        REQUIRE(sep != nullptr);
        const size_t hdr_len = to_size_extent(sep - wire);
        REQUIRE(find_bytes(wire, hdr_len, "HTTP/1.1 406 Not Acceptable\r\n", 29) != nullptr);
        REQUIRE(find_bytes(wire, hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
        REQUIRE(wire_len - hdr_len - 4 == 0);
        REQUIRE(conn.resp_status == 406);
    }

    // 2. gzip, identity;q=0 on an incompressible tiny payload -> still compresses (require_smaller
    // = false) rather than falling back to excluded identity.
    conn.send_buf.reset();
    conn.resp_status = 200;
    conn.negotiated_encoding = HttpEncoding::Gzip;
    conn.negotiated_identity_acceptable = false;
    const char tiny_json[] = "{\"a\":1,\"b\":2}";
    REQUIRE(format_h1_response_with_optional_compression(
        conn, 200, tiny_json, to_i64_extent(sizeof(tiny_json) - 1), hdrs, 1, true));
    {
        const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
        const size_t wire_len = to_size_extent(conn.send_buf.len());
        const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
        REQUIRE(sep != nullptr);
        const size_t hdr_len = to_size_extent(sep - wire);
        REQUIRE(find_bytes(wire, hdr_len, "HTTP/1.1 200 OK\r\n", 17) != nullptr);
        REQUIRE(find_bytes(wire, hdr_len, "Content-Encoding: gzip\r\n", 24) != nullptr);
    }

    // 3. gzip, identity;q=0 with oversized strong ETag (> 254B) -> cannot publish compressed bytes
    // safely and identity is excluded -> 406 Not Acceptable.
    conn.send_buf.reset();
    conn.resp_status = 200;
    std::string long_etag = "\"" + std::string(260, 'x') + "\"";
    const ResponseHeaderKV etag_hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
        {"ETag", 4, long_etag.data(), to_i64_extent(long_etag.size())},
    };
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     etag_hdrs,
                                                     2,
                                                     true));
    {
        const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
        const size_t wire_len = to_size_extent(conn.send_buf.len());
        const char* sep = find_bytes(wire, wire_len, "\r\n\r\n", 4);
        REQUIRE(sep != nullptr);
        const size_t hdr_len = to_size_extent(sep - wire);
        REQUIRE(find_bytes(wire, hdr_len, "HTTP/1.1 406 Not Acceptable\r\n", 29) != nullptr);
        REQUIRE(wire_len - hdr_len - 4 == 0);
    }
}

TEST(http_compress, h1_head_emits_negotiated_headers_and_compressed_content_length) {
    TestPool tp;
    REQUIRE(tp.init());
    Connection conn{};
    conn.json_arena.backend.pool = &tp.pool;
    u8 send_storage[16384]{};
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    conn.active_compress.enabled_mask = RouteCompressConfig::kDefaultMask;
    conn.active_compress.min_length = 64;
    conn.negotiated_encoding = HttpEncoding::Zstd;
    conn.negotiated_identity_acceptable = true;

    const auto payload = make_http_json_payload(4096);
    const ResponseHeaderKV hdrs[] = {
        {"Content-Type", 12, "application/json", 16},
        {"ETag", 4, "\"v1\"", 4},
    };

    // First compute GET compressed body length.
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     2,
                                                     true,
                                                     false,
                                                     false,
                                                     false,
                                                     false));
    const char* get_wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t get_len = to_size_extent(conn.send_buf.len());
    const char* get_sep = find_bytes(get_wire, get_len, "\r\n\r\n", 4);
    REQUIRE(get_sep != nullptr);
    const size_t get_comp_len = get_len - to_size_extent(get_sep - get_wire) - 4;
    REQUIRE(get_comp_len > 0 && get_comp_len < payload.size() / 4);

    // Now format HEAD (headers_only = true, fallback_headers_only = true).
    conn.send_buf.reset();
    REQUIRE(
        format_h1_response_with_optional_compression(conn,
                                                     200,
                                                     reinterpret_cast<const char*>(payload.data()),
                                                     to_i64_extent(payload.size()),
                                                     hdrs,
                                                     2,
                                                     true,
                                                     false,
                                                     false,
                                                     true,
                                                     true));
    const char* head_wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t head_len = to_size_extent(conn.send_buf.len());
    const char* head_sep = find_bytes(head_wire, head_len, "\r\n\r\n", 4);
    REQUIRE(head_sep != nullptr);
    const size_t head_hdr_len = to_size_extent(head_sep - head_wire);
    const std::string expected_cl = "Content-Length: " + std::to_string(get_comp_len) + "\r\n";
    REQUIRE(find_bytes(head_wire, head_hdr_len, expected_cl.data(), expected_cl.size()) != nullptr);
    REQUIRE(find_bytes(head_wire, head_hdr_len, "Content-Encoding: zstd\r\n", 24) != nullptr);
    REQUIRE(find_bytes(head_wire, head_hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
    REQUIRE(find_bytes(head_wire, head_hdr_len, "ETag: W/\"v1\"\r\n", 14) != nullptr);
    // HEAD must send zero body bytes on the wire.
    REQUIRE(head_len - head_hdr_len - 4 == 0);
}

TEST(http_compress, oneshot_decompress_round_trip_bombs_and_malformed_inputs) {
    static_assert(0xffffffffffffffffULL == ZSTD_CONTENTSIZE_UNKNOWN);
    static_assert(0xfffffffffffffffeULL == ZSTD_CONTENTSIZE_ERROR);
    TestPool tp;
    REQUIRE(tp.init());
    HttpCompressPolicy policy{};
    policy.enable_deflate = true;

    HttpEncoding parsed = HttpEncoding::Identity;
    REQUIRE(http_parse_encoding(lit_str("GZIP"), &parsed) && parsed == HttpEncoding::Gzip);
    REQUIRE(http_parse_encoding(lit_str("x-gzip"), &parsed) && parsed == HttpEncoding::Gzip);
    REQUIRE(http_parse_encoding(lit_str("Deflate"), &parsed) && parsed == HttpEncoding::Deflate);
    REQUIRE(http_parse_encoding(lit_str("BR"), &parsed) && parsed == HttpEncoding::Brotli);
    REQUIRE(http_parse_encoding(lit_str("zstd"), &parsed) && parsed == HttpEncoding::Zstd);
    REQUIRE(http_parse_encoding(lit_str("identity"), &parsed) && parsed == HttpEncoding::Identity);
    REQUIRE_FALSE(http_parse_encoding(lit_str("lz4"), &parsed));
    REQUIRE_FALSE(http_parse_encoding(lit_str(""), &parsed));

    const auto payload = make_http_json_payload(4096);
    const HttpEncoding codecs[] = {
        HttpEncoding::Gzip, HttpEncoding::Deflate, HttpEncoding::Brotli, HttpEncoding::Zstd};
    for (HttpEncoding enc : codecs) {
        u8 compressed[8192]{};
        i64 comp_len = 0;
        REQUIRE(http_compress_oneshot(tp.pool,
                                      enc,
                                      policy,
                                      payload.data(),
                                      to_i64_extent(payload.size()),
                                      compressed,
                                      sizeof(compressed),
                                      &comp_len,
                                      true));
        REQUIRE(comp_len > 0);

        // Exact round-trip
        u8 decoded[8192]{};
        i64 dec_len = 0;
        REQUIRE(http_decompress_oneshot(
            tp.pool, enc, compressed, comp_len, decoded, sizeof(decoded), &dec_len));
        REQUIRE_EQ(dec_len, to_i64_extent(payload.size()));
        REQUIRE(__builtin_memcmp(decoded, payload.data(), payload.size()) == 0);

        // Bomb protection: output cap smaller than decoded size fails closed
        u8 small_out[512]{};
        i64 small_len = 0;
        REQUIRE_FALSE(http_decompress_oneshot(
            tp.pool, enc, compressed, comp_len, small_out, sizeof(small_out), &small_len));

        // Truncated input fails closed
        REQUIRE_FALSE(http_decompress_oneshot(
            tp.pool, enc, compressed, comp_len / 2, decoded, sizeof(decoded), &dec_len));

        // Trailing garbage fails closed
        u8 trailing[8193]{};
        __builtin_memcpy(trailing, compressed, to_size_extent(comp_len));
        trailing[comp_len] = 0x5au;
        REQUIRE_FALSE(http_decompress_oneshot(
            tp.pool, enc, trailing, comp_len + 1, decoded, sizeof(decoded), &dec_len));
    }

    // Incompressible 65536-byte payload: gzip framing pushes compressed length
    // above kMaxHttpDecompressBytes while still decoding within output cap.
    std::vector<u8> incomp(to_size_extent(kMaxHttpDecompressBytes));
    u64 state = 0x9e3779b97f4a7c15ULL;
    using IncompIndex = range_int<0, kMaxHttpDecompressBytes>;
    using IncompCount = range_int<0, kMaxHttpDecompressBytes + 1>;
    for (IncompCount cursor{}; cursor.value() < kMaxHttpDecompressBytes;) {
        IncompIndex idx;
        REQUIRE(idx.try_set(cursor.value()));
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        range_int<0, 256> byte;
        REQUIRE(byte.try_set(state & 0xffu));
        incomp[idx.index()] = byte.to<u8>();
        const bool advanced = cursor.try_set((cursor + range_constant<1>()).value());
        REQUIRE(advanced);
    }
    for (HttpEncoding enc : codecs) {
        std::vector<u8> compressed(70000);
        i64 comp_len = 0;
        REQUIRE(http_compress_oneshot(tp.pool,
                                      enc,
                                      policy,
                                      incomp.data(),
                                      to_i64_extent(incomp.size()),
                                      compressed.data(),
                                      to_i64_extent(compressed.size()),
                                      &comp_len,
                                      false));
        if (enc == HttpEncoding::Gzip) {
            REQUIRE(comp_len > kMaxHttpDecompressBytes);
        }
        std::vector<u8> decoded(to_size_extent(kMaxHttpDecompressBytes));
        i64 dec_len = 0;
        REQUIRE(http_decompress_oneshot(tp.pool,
                                        enc,
                                        compressed.data(),
                                        comp_len,
                                        decoded.data(),
                                        to_i64_extent(decoded.size()),
                                        &dec_len));
        REQUIRE_EQ(dec_len, kMaxHttpDecompressBytes);
        REQUIRE(__builtin_memcmp(decoded.data(), incomp.data(), incomp.size()) == 0);
    }

    // Input ceiling enforced independently of output cap
    {
        u8 decoded[64]{};
        i64 dec_len = 0;
        std::vector<u8> oversized(to_size_extent(kMaxHttpDecompressInputBytes + 1), 0);
        REQUIRE_FALSE(http_decompress_oneshot(tp.pool,
                                              HttpEncoding::Gzip,
                                              oversized.data(),
                                              to_i64_extent(oversized.size()),
                                              decoded,
                                              sizeof(decoded),
                                              &dec_len));
    }

    // Identity round-trip + cap enforcement
    u8 id_out[8192]{};
    i64 id_len = 0;
    REQUIRE(http_decompress_oneshot(tp.pool,
                                    HttpEncoding::Identity,
                                    payload.data(),
                                    to_i64_extent(payload.size()),
                                    id_out,
                                    sizeof(id_out),
                                    &id_len));
    REQUIRE_EQ(id_len, to_i64_extent(payload.size()));
    REQUIRE_FALSE(http_decompress_oneshot(tp.pool,
                                          HttpEncoding::Identity,
                                          payload.data(),
                                          to_i64_extent(payload.size()),
                                          id_out,
                                          512,
                                          &id_len));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
