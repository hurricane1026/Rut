#include "rut/compiler/analyze.h"
#include "rut/compiler/lexer.h"
#include "rut/compiler/lower_rir.h"
#include "rut/compiler/mir_build.h"
#include "rut/compiler/parser.h"
#include "rut/compiler/verifier.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/http_compress.h"
#include "test.h"
#include <cstring>
#include <vector>

#include <brotli/decode.h>
#include <zstd.h>

#define ZLIB_CONST
#include <zconf.h>
#include <zlib.h>
#undef compress

using namespace rut;

namespace {

std::vector<u8> make_http_json_payload(size_t size) {
    static constexpr char kSample[] =
        "{\"status\":\"ok\",\"gateway\":\"rut\",\"items\":["
        "{\"id\":1,\"path\":\"/v1/users\",\"cache\":\"public, max-age=60\"},"
        "{\"id\":2,\"path\":\"/v1/orders\",\"encoding\":\"gzip, br, zstd\"}]}\n";
    std::vector<u8> out(size);
    const size_t n = sizeof(kSample) - 1;
    for (size_t i = 0; i < size; ++i) {
        out[i] = static_cast<u8>(kSample[i % n]);
    }
    return out;
}

bool decompress_zlib_or_gzip(const u8* data, size_t len, int wbits, std::vector<u8>& out) {
    z_stream strm{};
    if (inflateInit2(&strm, wbits) != Z_OK) return false;
    strm.next_in = data;
    strm.avail_in = static_cast<uInt>(len);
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

bool decompress_brotli(const u8* data, size_t len, size_t expected_size, std::vector<u8>& out) {
    out.assign(expected_size + 64, 0);
    size_t decoded_size = out.size();
    const auto rc = BrotliDecoderDecompress(len, data, &decoded_size, out.data());
    if (rc != BROTLI_DECODER_RESULT_SUCCESS) return false;
    out.resize(decoded_size);
    return true;
}

bool decompress_zstd(const u8* data, size_t len, size_t expected_size, std::vector<u8>& out) {
    out.assign(expected_size + 64, 0);
    const size_t decoded = ZSTD_decompress(out.data(), out.size(), data, len);
    if (ZSTD_isError(decoded)) return false;
    out.resize(decoded);
    return true;
}

bool compress_streaming_small_chunks(HttpEncoding enc,
                                     const HttpCompressPolicy& policy,
                                     const std::vector<u8>& input,
                                     i64 in_chunk_size,
                                     i64 out_chunk_size,
                                     std::vector<u8>& compressed) {
    HttpStreamCompressor comp;
    if (!comp.init(enc, policy)) return false;
    compressed.clear();
    std::vector<u8> out_buf(static_cast<size_t>(out_chunk_size));

    i64 in_pos = 0;
    const i64 total_in = static_cast<i64>(input.size());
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
    return true;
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
    HttpCompressPolicy policy{};
    policy.enable_deflate = true;
    const auto input = make_http_json_payload(64 * 1024);

    // 1. Gzip (rutlang-ai/zlib-ng safecpp)
    {
        std::vector<u8> gz;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(HttpEncoding::Gzip, policy, input, 113, 64, gz));
        REQUIRE(gz.size() > 18 && gz.size() < input.size() / 4);
        REQUIRE(gz[0] == 0x1f && gz[1] == 0x8b);
        REQUIRE(decompress_zlib_or_gzip(gz.data(), gz.size(), 15 + 16, restored));
        REQUIRE(restored == input);
    }

    // 2. Deflate (rutlang-ai/zlib-ng safecpp)
    {
        std::vector<u8> def;
        std::vector<u8> restored;
        REQUIRE(
            compress_streaming_small_chunks(HttpEncoding::Deflate, policy, input, 257, 96, def));
        REQUIRE(def.size() > 6 && def.size() < input.size() / 4);
        REQUIRE(decompress_zlib_or_gzip(def.data(), def.size(), 15, restored));
        REQUIRE(restored == input);
    }

    // 3. Brotli (google/brotli v1.2.1)
    {
        std::vector<u8> br;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(HttpEncoding::Brotli, policy, input, 199, 64, br));
        REQUIRE(br.size() > 4 && br.size() < input.size() / 4);
        REQUIRE(decompress_brotli(br.data(), br.size(), input.size(), restored));
        REQUIRE(restored == input);
    }

    // 4. Zstd (third_party/zstd 1.5.7)
    {
        std::vector<u8> zst;
        std::vector<u8> restored;
        REQUIRE(compress_streaming_small_chunks(HttpEncoding::Zstd, policy, input, 311, 64, zst));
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
        HttpEncoding::Gzip, policy, tiny, sizeof(tiny), out, sizeof(out), &out_len, true));
    REQUIRE(http_compress_oneshot(
        HttpEncoding::Gzip, policy, tiny, sizeof(tiny), out, sizeof(out), &out_len, false));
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
    auto tokens = lex(Str(kSource, static_cast<i64>(strlen(kSource))));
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
    REQUIRE(f0.compress.min_length == 1024u);
    REQUIRE(f0.compress.gzip_level == 6u);
    REQUIRE(f0.compress.brotli_quality == 4u);
    REQUIRE(f0.compress.zstd_level == 3u);

    const auto& f1 = rir_out.module.functions[1];
    REQUIRE(f1.compress.enabled());
    REQUIRE(f1.compress.enabled_mask == (RouteCompressConfig::kGzip | RouteCompressConfig::kZstd |
                                         RouteCompressConfig::kDeflate));
    REQUIRE(f1.compress.min_length == 64u);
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
    auto bad_toks = lex(Str(kNoEncodings, static_cast<i64>(strlen(kNoEncodings))));
    REQUIRE(bad_toks.has_value());
    auto bad_ast = parse_file(bad_toks.value());
    REQUIRE(!bad_ast.has_value());
}

TEST(http_compress, h1_response_hook_compresses_and_rewrites_headers) {
    Connection conn{};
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
                                                     static_cast<u32>(payload.size()),
                                                     hdrs,
                                                     2,
                                                     true));

    const char* wire = reinterpret_cast<const char*>(conn.send_buf.data());
    const size_t wire_len = static_cast<size_t>(conn.send_buf.len());
    const char* sep = static_cast<const char*>(memmem(wire, wire_len, "\r\n\r\n", 4));
    REQUIRE(sep != nullptr);
    const size_t hdr_len = static_cast<size_t>(sep - wire);
    REQUIRE(memmem(wire, hdr_len, "Content-Encoding: zstd\r\n", 24) != nullptr);
    REQUIRE(memmem(wire, hdr_len, "Vary: Accept-Encoding\r\n", 23) != nullptr);
    REQUIRE(memmem(wire, hdr_len, "ETag: W/\"v1\"\r\n", 14) != nullptr);

    const u8* comp_body = reinterpret_cast<const u8*>(sep + 4);
    const size_t comp_len = wire_len - hdr_len - 4;
    REQUIRE(comp_len > 0 && comp_len < payload.size() / 4);
    std::vector<u8> restored;
    REQUIRE(decompress_zstd(comp_body, comp_len, payload.size(), restored));
    REQUIRE(restored == payload);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
