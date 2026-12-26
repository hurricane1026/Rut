// Benchmark: HTTP/2 HPACK + framing hot paths.
//
// Build:  ninja -C build bench_hpack
// Run:    ./build/bench/bench_hpack
//
// Establishes absolute throughput for the inbound h2 hot path: Huffman
// encode/decode, HPACK prefix integers, full header-block decode (what every
// request pays), response header encode, and frame-header parse. Numbers guard
// against regressions; see bench_http_parser for the HTTP/1 comparison pattern.

#include "bench.h"
#include "rut/common/range_int.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_frame.h"
#include "safecpp/checked_index_range.h"

extern "C" {
#include <nghttp2/nghttp2.h>  // NGHTTP2_STATICLIB comes from the nghttp2_ref target
}

using namespace rut;

namespace {

// A representative browser request header set.
constexpr hpack::Header kReqHeaders[] = {
    {{":method", 7}, {"GET", 3}},
    {{":scheme", 7}, {"https", 5}},
    {{":authority", 10}, {"www.example.com", 15}},
    {{":path", 5}, {"/index.html", 11}},
    {{"user-agent", 10},
     {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/120.0 Safari/537.36",
      90}},
    {{"accept", 6},
     {"text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8", 72}},
    {{"accept-encoding", 15}, {"gzip, deflate, br", 17}},
    {{"accept-language", 15}, {"en-US,en;q=0.9", 14}},
    {{"cookie", 6}, {"session=abc123def456; theme=dark; lang=en", 41}},
    {{"referer", 7}, {"https://www.example.com/", 24}},
};
constexpr i64 kReqHeaderCount = sizeof(kReqHeaders) / sizeof(kReqHeaders[0]);

// A typical response header set.
constexpr hpack::Header kRespHeaders[] = {
    {{":status", 7}, {"200", 3}},
    {{"content-type", 12}, {"text/html; charset=utf-8", 24}},
    {{"content-length", 14}, {"4096", 4}},
    {{"server", 6}, {"rut", 3}},
    {{"date", 4}, {"Mon, 21 Oct 2013 20:13:21 GMT", 29}},
    {{"cache-control", 13}, {"max-age=3600", 12}},
};
constexpr i64 kRespHeaderCount = sizeof(kRespHeaders) / sizeof(kRespHeaders[0]);

constexpr i64 header_bytes(const hpack::Header* hs, i64 n) {
    i64 t = 0;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (!try_add_to(&t, hs[i.index()].name.len.value()) ||
            !try_add_to(&t, hs[i.index()].value.len.value()))
            RUT_TRAP("HPACK fixture exceeds header byte count");
    }
    return t;
}

// Each field can require an index prefix and two string-length prefixes.
// Each u32 HPACK prefix occupies at most six bytes; strings never expand
// beyond their raw bytes because the encoder chooses Huffman only if shorter.
constexpr i64 kReqRawBytes = header_bytes(kReqHeaders, kReqHeaderCount);
constexpr i64 kRespRawBytes = header_bytes(kRespHeaders, kRespHeaderCount);
constexpr i64 kReqCapacity = 4096;
constexpr i64 kRespCapacity = 1024;
static_assert(kReqRawBytes >= 0 && kReqRawBytes + 18 * kReqHeaderCount <= kReqCapacity);
static_assert(kRespRawBytes >= 0 && kRespRawBytes + 18 * kRespHeaderCount <= kRespCapacity);
constexpr auto kReqRawReported = range_constant<kReqRawBytes>().to_u64();
constexpr auto kRespRawReported = range_constant<kRespRawBytes>().to_u64();
// The prefix-integer primitive retains its existing u32 carrier type.
using HpackInteger = decltype(hpack::encode_integer(nullptr, 0, 0, 0));

}  // namespace

int main() {
    bench::out("\n");

    // Encode the request header block once (this is what a peer sends us).
    static u8 req_block[kReqCapacity];
    i64 req_block_len = 0;
    for (::safecpp::range_int<0, __int128_t{kReqHeaderCount} + 1> i; i < kReqHeaderCount; ++i) {
        const i64 n = hpack::encode_header(
            req_block + req_block_len, kReqHeaders[i.index()].name, kReqHeaders[i.index()].value);
        if (n < 0 || !try_add_to(&req_block_len, n) || req_block_len > kReqCapacity) return 1;
    }

    const char* const kLongValue =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0 Safari/537.36";
    constexpr i64 kLongLen = 90;
    static u8 huff_enc[256];
    const i64 huff_len =
        hpack::huffman_encoded_len(reinterpret_cast<const u8*>(kLongValue), kLongLen);
    range_int<0, sizeof(huff_enc) + 1> bounded_huff_len;
    if (!bounded_huff_len.try_set(huff_len)) return 1;
    const u64 huff_reported_len = bounded_huff_len.to_u64();
    if (hpack::huffman_encode(huff_enc, reinterpret_cast<const u8*>(kLongValue), kLongLen) !=
        huff_len)
        return 1;

    // --- Huffman ---
    {
        bench::Bench b;
        b.title("HPACK Huffman (90-byte User-Agent token)");
        b.min_iterations(2000000);
        b.warmup(100000);
        b.print_header();

        b.bytes_per_op(kLongLen);
        b.run("huffman_encode", [&] {
            u8 out[256];
            i64 n = hpack::huffman_encode(out, reinterpret_cast<const u8*>(kLongValue), kLongLen);
            bench::do_not_optimize(&n);
            bench::do_not_optimize(out);
        });
        b.bytes_per_op(huff_reported_len);
        b.run("huffman_decode", [&] {
            u8 out[256];
            auto n = hpack::huffman_decode(out, sizeof(out), huff_enc, huff_len);
            bench::do_not_optimize(&n);
            bench::do_not_optimize(out);
        });
        bench::out("\n");
    }

    // --- Prefix integers ---
    {
        bench::Bench b;
        b.title("HPACK prefix integer");
        b.min_iterations(5000000);
        b.warmup(100000);
        b.print_header();
        // Prefix integers retain their bounded 32-bit value range.
        u8 enc[8];
        const auto enc_n = hpack::encode_integer(enc, 1337, 5, 0x00);
        b.run("encode_integer(1337)", [&] {
            u8 out[8];
            auto n = hpack::encode_integer(out, 1337, 5, 0x00);
            bench::do_not_optimize(&n);
            bench::do_not_optimize(out);
        });
        b.run("decode_u32_integer(1337)", [&] {
            i64 v = 0;
            auto n = hpack::decode_u32_integer(enc, enc_n, 5, &v);
            bench::do_not_optimize(&n);
            bench::do_not_optimize(&v);
        });
        bench::out("\n");
    }

    // --- Header block decode (inbound hot path) ---
    {
        bench::Bench b;
        b.title("HPACK header block — 10-header browser request");
        b.min_iterations(1000000);
        b.warmup(50000);
        range_int<0, sizeof(req_block) + 1> bounded_req_len;
        if (!bounded_req_len.try_set(req_block_len)) return 1;
        const u64 req_reported_len = bounded_req_len.to_u64();
        const size_t req_native_len = bounded_req_len.to_u64();
        b.bytes_per_op(req_reported_len);
        b.print_header();

        b.run("rut decode_header_block", [&] {
            hpack::DynamicTable dyn;
            dyn.init(4096);
            u8 scratch[4096];
            hpack::Header hs[64];
            i64 nh = 0;
            bool ok = hpack::decode_header_block(
                dyn, req_block, req_block_len, scratch, sizeof(scratch), hs, 64, &nh);
            bench::do_not_optimize(&ok);
            bench::do_not_optimize(&nh);
        });

        // nghttp2 baseline: reuse one inflater, reset per block via end_headers.
        nghttp2_hd_inflater* inf = nullptr;
        nghttp2_hd_inflate_new(&inf);
        b.run("nghttp2 inflate", [&] {
            const u8* in = req_block;
            size_t inlen = req_native_len;
            for (;;) {
                nghttp2_nv nv;
                int flags = 0;
                ssize_t rv = nghttp2_hd_inflate_hd2(inf, &nv, &flags, in, inlen, 1);
                if (rv < 0 || !try_subtract_from(&inlen, rv)) break;
                in += rv;
                bench::do_not_optimize(&nv);
                if (flags & NGHTTP2_HD_INFLATE_FINAL) break;
                if (rv == 0 && inlen == 0) break;
            }
            nghttp2_hd_inflate_end_headers(inf);
        });
        nghttp2_hd_inflate_del(inf);
        b.compare();
        bench::out("  (block encodes to ");
        bench::out_u64(req_reported_len);
        bench::out(" bytes; ");
        bench::out_u64(kReqRawReported);
        bench::out(" raw header bytes)\n\n");
    }

    // --- Response header encode (outbound hot path) ---
    {
        bench::Bench b;
        b.title("HPACK encode — 6-header response");
        b.min_iterations(1000000);
        b.warmup(50000);
        b.bytes_per_op(kRespRawReported);
        b.print_header();
        // Validate the fixed fixture before timing; the encoders return -1 for invalid input.
        hpack::Encoder preflight;
        preflight.init(4096);
        u8 preflight_out[kRespCapacity];
        for (::safecpp::range_int<0, __int128_t{kRespHeaderCount} + 1> i; i < kRespHeaderCount;
             ++i) {
            if (hpack::encode_header(preflight_out,
                                     kRespHeaders[i.index()].name,
                                     kRespHeaders[i.index()].value) < 0 ||
                preflight.encode(
                    preflight_out, kRespHeaders[i.index()].name, kRespHeaders[i.index()].value) < 0)
                return 1;
        }
        // Stateless encoder (re-encodes every literal each call).
        b.run("rut encode_header (stateless)", [&] {
            u8 out[kRespCapacity];
            i64 o = 0;
            for (::safecpp::range_int<0, __int128_t{kRespHeaderCount} + 1> i; i < kRespHeaderCount;
                 ++i) {
                const i64 wrote = hpack::encode_header(
                    out + o, kRespHeaders[i.index()].name, kRespHeaders[i.index()].value);
                if (wrote < 0 || !try_add_to(&o, wrote) || o > kRespCapacity)
                    RUT_TRAP("HPACK benchmark response exceeds output capacity");
            }
            bench::do_not_optimize(&o);
            bench::do_not_optimize(out);
        });

        // Stateful encoder with dynamic-table indexing, reused across calls —
        // apples-to-apples with nghttp2's reused deflater (both index in steady
        // state).
        hpack::Encoder renc;
        renc.init(4096);
        b.run("rut Encoder (indexing)", [&] {
            u8 out[kRespCapacity];
            i64 o = 0;
            for (::safecpp::range_int<0, __int128_t{kRespHeaderCount} + 1> i; i < kRespHeaderCount;
                 ++i) {
                const i64 wrote = renc.encode(
                    out + o, kRespHeaders[i.index()].name, kRespHeaders[i.index()].value);
                if (wrote < 0 || !try_add_to(&o, wrote) || o > kRespCapacity)
                    RUT_TRAP("HPACK benchmark response exceeds output capacity");
            }
            bench::do_not_optimize(&o);
            bench::do_not_optimize(out);
        });

        // nghttp2 deflate baseline (reused deflater → indexes in steady state).
        nghttp2_nv nva[kRespHeaderCount];
        for (::safecpp::range_int<0, __int128_t{kRespHeaderCount} + 1> i; i < kRespHeaderCount;
             ++i) {
            nva[i.index()].name =
                const_cast<u8*>(reinterpret_cast<const u8*>(kRespHeaders[i.index()].name.ptr));
            nva[i.index()].value =
                const_cast<u8*>(reinterpret_cast<const u8*>(kRespHeaders[i.index()].value.ptr));
            nva[i.index()].namelen = kRespHeaders[i.index()].name.len.value();
            nva[i.index()].valuelen = kRespHeaders[i.index()].value.len.value();
            nva[i.index()].flags = NGHTTP2_NV_FLAG_NONE;
        }
        nghttp2_hd_deflater* def = nullptr;
        nghttp2_hd_deflate_new(&def, 4096);
        b.run("nghttp2 deflate", [&] {
            u8 out[kRespCapacity];
            ssize_t o = nghttp2_hd_deflate_hd(def, out, sizeof(out), nva, kRespHeaderCount);
            bench::do_not_optimize(&o);
            bench::do_not_optimize(out);
        });
        nghttp2_hd_deflate_del(def);
        b.compare();
        bench::out("\n");
    }

    // --- Frame header parse ---
    {
        bench::Bench b;
        b.title("HTTP/2 frame header");
        b.min_iterations(5000000);
        b.warmup(100000);
        b.print_header();
        u8 fh[kFrameHeaderSize];
        Http2FrameHeader h;
        h.length = range_constant<16384>();
        constexpr u8 kDataFrame = 0;
        static_assert(Http2FrameType{kDataFrame} == Http2FrameType::Data);
        h.type = kDataFrame;
        h.flags = http2_flag::kEndStream;
        h.stream_id = 5;
        if (write_frame_header(fh, h) != sizeof(fh)) return 1;
        b.run("parse_frame_header", [&] {
            Http2FrameHeader out;
            ParseStatus s = parse_frame_header(fh, kFrameHeaderSize, &out);
            bench::do_not_optimize(&s);
            bench::do_not_optimize(&out);
        });
        bench::out("\n");
    }

    return 0;
}
