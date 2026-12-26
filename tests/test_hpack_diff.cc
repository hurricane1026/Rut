// Differential test: rut's HPACK codec vs nghttp2 (vendored reference).
//
// Two directions, the strongest correctness oracle we have:
//   1. rut encode  -> nghttp2 inflate  == original
//   2. nghttp2 deflate -> rut decode   == original   (exercises rut's decoder
//      on real-world compressed blocks: dynamic indexing + Huffman that
//      nghttp2's encoder emits)
// Plus a shared-dynamic-table sequence (nghttp2 encoder state vs rut decoder
// state must stay in sync across requests) and a randomized fuzz.

#include "rut/runtime/hpack.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

extern "C" {
#include <nghttp2/nghttp2.h>  // NGHTTP2_STATICLIB comes from the nghttp2_ref target
}

using namespace rut;

namespace {

struct KV {
    const char* name;
    const char* value;
};

size_t slen(const char* s) {
    return __builtin_strlen(s);
}

nghttp2_nv to_nv(const KV& kv) {
    nghttp2_nv nv;
    nv.name = reinterpret_cast<u8*>(const_cast<char*>(kv.name));
    nv.value = reinterpret_cast<u8*>(const_cast<char*>(kv.value));
    nv.namelen = slen(kv.name);
    nv.valuelen = slen(kv.value);
    nv.flags = NGHTTP2_NV_FLAG_NONE;
    return nv;
}

bool copy_decoded_field(
    const nghttp2_nv& field, char* arena, size_t capacity, size_t& used, KV& out) {
    size_t value_pos = 0;
    size_t next = 0;
    if (add_overflow(used, field.namelen, &value_pos) || !try_add_to(&value_pos, 1u) ||
        add_overflow(value_pos, field.valuelen, &next) || !try_add_to(&next, 1u) || next > capacity)
        return false;

    char* name = arena + used;
    char* value = arena + value_pos;
    if (field.namelen != 0) __builtin_memcpy(name, field.name, field.namelen);
    if (field.valuelen != 0) __builtin_memcpy(value, field.value, field.valuelen);
    name[field.namelen] = '\0';
    value[field.valuelen] = '\0';
    out = {name, value};
    used = next;
    return true;
}

template <size_t Capacity, typename Count, typename Encode>
void append_hpack_header(u8 (&block)[Capacity], Count& used, const KV& field, Encode encode) {
    const Str name{field.name, slen(field.name)};
    const Str value{field.value, slen(field.value)};
    // A literal can contain a name index plus two string length prefixes.
    constexpr size_t kMaxPrefixBytes = 3u * 6u;
    size_t end = used;
    if (!try_add_to(&end, name.len.value()) || !try_add_to(&end, value.len.value()) ||
        !try_add_to(&end, kMaxPrefixBytes) || end > Capacity)
        test::test_arithmetic_failure();
    const i64 length = encode(block + used, name, value);
    if (length <= 0 || !try_add_to(&used, length) || used > end) test::test_arithmetic_failure();
}

// Decode a header block with nghttp2; copy emitted (name,value) into out.
// Returns header count, or -1 on error.
i32 nghttp2_decode(const u8* block, u32 len, KV* out, char* arena, u32 arena_cap, u32 max_out) {
    nghttp2_hd_inflater* inf = nullptr;
    if (nghttp2_hd_inflate_new(&inf) != 0) return -1;
    const u8* in = block;
    size_t inlen = len;
    u32 nout = 0;
    size_t ap = 0;
    i32 result = -1;
    for (;;) {
        nghttp2_nv nv;
        int flags = 0;
        ssize_t rv = nghttp2_hd_inflate_hd2(inf, &nv, &flags, in, inlen, /*in_final=*/1);
        if (rv < 0 || !try_subtract_from(&inlen, rv)) goto done;
        in += rv;
        if (flags & NGHTTP2_HD_INFLATE_EMIT) {
            if (nout >= max_out || !copy_decoded_field(nv, arena, arena_cap, ap, out[nout]))
                goto done;
            test::add_test_count(nout);
        }
        if (flags & NGHTTP2_HD_INFLATE_FINAL) break;
        if (rv == 0 && inlen == 0) break;
    }
    nghttp2_hd_inflate_end_headers(inf);
    if (add_overflow(nout, 0, &result)) result = -1;
done:
    nghttp2_hd_inflate_del(inf);
    return result;
}

bool kv_eq(const char* a, const char* b) {
    return __builtin_strcmp(a, b) == 0;
}

bool hdr_eq_kv(const hpack::Header& h, const KV& kv) {
    return h.name.eq(Str{kv.name, slen(kv.name)}) && h.value.eq(Str{kv.value, slen(kv.value)});
}

}  // namespace

TEST(hpack_diff, our_encode_nghttp2_inflate) {
    const KV reqs[] = {
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "www.example.com"},
        {":path", "/index.html"},
        {"user-agent", "Mozilla/5.0 rut-test"},
        {"accept", "text/html,*/*;q=0.8"},
        {"x-custom-header", "some-arbitrary-value-123"},
    };
    constexpr u32 kN = sizeof(reqs) / sizeof(reqs[0]);

    u8 block[4096];
    u32 bp = 0;
    for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i)
        append_hpack_header(block, bp, reqs[i.index()], hpack::encode_header);

    KV out[32];
    char arena[4096];
    i32 n = nghttp2_decode(block, bp, out, arena, sizeof(arena), 32);
    REQUIRE(n == static_cast<i32>(kN));
    for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i) {
        CHECK(kv_eq(out[i.index()].name, reqs[i.index()].name));
        CHECK(kv_eq(out[i.index()].value, reqs[i.index()].value));
    }
}

TEST(hpack_diff, nghttp2_deflate_our_decode) {
    const KV reqs[] = {
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", "api.example.com"},
        {":path", "/v1/resource?id=42"},
        {"content-type", "application/json"},
        {"content-length", "1024"},
        {"authorization", "Bearer abcdefghijklmnopqrstuvwxyz0123456789"},
        {"accept-encoding", "gzip, deflate, br"},
    };
    constexpr u32 kN = sizeof(reqs) / sizeof(reqs[0]);

    nghttp2_nv nva[kN];
    for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i)
        nva[i.index()] = to_nv(reqs[i.index()]);

    nghttp2_hd_deflater* def = nullptr;
    REQUIRE(nghttp2_hd_deflate_new(&def, 4096) == 0);
    u8 block[4096];
    size_t bound = nghttp2_hd_deflate_bound(def, nva, kN);
    REQUIRE(bound <= sizeof(block));
    ssize_t bp = nghttp2_hd_deflate_hd(def, block, sizeof(block), nva, kN);
    REQUIRE(bp > 0);

    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 scratch[8192];
    hpack::Header hs[64];
    i64 nh = 0;
    REQUIRE(hpack::decode_header_block(
        dyn, block, static_cast<u32>(bp), scratch, sizeof(scratch), hs, 64, &nh));
    REQUIRE(nh == kN);
    for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i)
        CHECK(hdr_eq_kv(hs[i.index()], reqs[i.index()]));

    nghttp2_hd_deflate_del(def);
}

TEST(hpack_diff, sequence_shared_dynamic_table) {
    // nghttp2 encoder keeps a dynamic table across requests; rut's decoder must
    // track the identical eviction/indexing decisions to stay in sync.
    nghttp2_hd_deflater* def = nullptr;
    REQUIRE(nghttp2_hd_deflate_new(&def, 4096) == 0);
    hpack::DynamicTable dyn;
    dyn.init(4096);

    const KV r1[] = {{":method", "GET"}, {":path", "/"}, {"cookie", "a=1; b=2"}};
    const KV r2[] = {{":method", "GET"}, {":path", "/"}, {"cookie", "a=1; b=2"}};  // all indexable
    const KV r3[] = {{":method", "GET"}, {":path", "/next"}, {"cookie", "a=1; b=2"}};
    const KV* reqs[] = {r1, r2, r3};
    const u32 counts[] = {3, 3, 3};

    for (const auto round : ::safecpp::checked_index_range<3>::constant<3>()) {
        nghttp2_nv nva[8];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < counts[round.index()]; ++i)
            nva[i.index()] = to_nv(reqs[round.index()][i.index()]);
        u8 block[2048];
        ssize_t bp = nghttp2_hd_deflate_hd(def, block, sizeof(block), nva, counts[round.index()]);
        REQUIRE(bp > 0);
        u8 scratch[4096];
        hpack::Header hs[32];
        i64 nh = 0;
        REQUIRE(hpack::decode_header_block(
            dyn, block, static_cast<u32>(bp), scratch, sizeof(scratch), hs, 32, &nh));
        REQUIRE(nh == counts[round.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < counts[round.index()]; ++i)
            CHECK(hdr_eq_kv(hs[i.index()], reqs[round.index()][i.index()]));
    }
    nghttp2_hd_deflate_del(def);
}

namespace {
u32 g_rng = 0xdeadbeefu;
u32 rnd() {
    auto bits = ModularBits{g_rng};
    bits = bits ^ bits.shift_left<13>();
    bits = bits ^ bits.shift_right<17>();
    g_rng = (bits ^ bits.shift_left<5>()).bits();
    return g_rng;
}
}  // namespace

TEST(hpack_diff, fuzz_both_directions) {
    g_rng = 0x1f2e3d4cu;
    static char src[16384];  // backing store for generated name/value strings
    KV kvs[8];

    for ([[maybe_unused]] const auto iter : ::safecpp::checked_index_range<500>::constant<500>()) {
        const auto nh = test::checked_test_sum(1u, remainder_const<6>(rnd()));
        u32 sp = 0;
        bool fit = true;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i) {
            const auto nl = test::checked_test_sum(1u, remainder_const<16>(rnd()));
            const auto vl = test::checked_test_sum(1u, remainder_const<48>(rnd()));
            auto end = sp;
            if (!try_add_to(&end, nl) || !try_add_to(&end, vl) || !try_add_to(&end, 2u) ||
                end > sizeof(src)) {
                fit = false;
                break;
            }
            char* nm = src + sp;
            for (::safecpp::range_int<0> j; j < nl; ++j)
                test::append_test_byte(src, sp) =
                    test::checked_test_sum<char>('a', remainder_const<26u>(rnd()));
            test::append_test_byte(src, sp) = '\0';
            char* vl_p = src + sp;
            // Printable values (nghttp2 validates header field values somewhat;
            // keep them clean so the differential is about HPACK, not validation).
            for (::safecpp::range_int<0> j; j < vl; ++j)
                test::append_test_byte(src, sp) =
                    test::checked_test_sum<char>(0x20, remainder_const<0x5eu>(rnd()));
            test::append_test_byte(src, sp) = '\0';
            kvs[i.index()].name = nm;
            kvs[i.index()].value = vl_p;
        }
        if (!fit) continue;

        // Direction A: rut encode -> nghttp2 inflate.
        u8 block[8192];
        u32 bp = 0;
        for (::safecpp::range_int<0> i; i < nh; ++i)
            append_hpack_header(block, bp, kvs[i.index()], hpack::encode_header);
        KV out[8];
        char arena[8192];
        i32 dn = nghttp2_decode(block, bp, out, arena, sizeof(arena), 8);
        REQUIRE(dn == static_cast<i32>(nh));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i) {
            CHECK(kv_eq(out[i.index()].name, kvs[i.index()].name));
            CHECK(kv_eq(out[i.index()].value, kvs[i.index()].value));
        }

        // Direction B: nghttp2 deflate -> rut decode.
        nghttp2_nv nva[8];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i)
            nva[i.index()] = to_nv(kvs[i.index()]);
        nghttp2_hd_deflater* def = nullptr;
        REQUIRE(nghttp2_hd_deflate_new(&def, 4096) == 0);
        u8 nblock[8192];
        ssize_t nbp = nghttp2_hd_deflate_hd(def, nblock, sizeof(nblock), nva, nh);
        REQUIRE(nbp > 0);
        hpack::DynamicTable dyn;
        dyn.init(4096);
        u8 scratch[16384];
        hpack::Header hs[16];
        i64 dh = 0;
        REQUIRE(hpack::decode_header_block(
            dyn, nblock, static_cast<u32>(nbp), scratch, sizeof(scratch), hs, 16, &dh));
        REQUIRE(dh == nh);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i)
            CHECK(hdr_eq_kv(hs[i.index()], kvs[i.index()]));
        nghttp2_hd_deflate_del(def);
    }
}

TEST(hpack_diff, our_indexing_encoder_vs_nghttp2_inflate) {
    // rut's stateful Encoder (dynamic indexing) must produce blocks nghttp2's
    // inflater decodes correctly across a multi-request sequence.
    const KV reqs[] = {
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "www.example.com"},
        {":path", "/"},
        {"cookie", "sid=abc123; theme=dark"},
        {"user-agent", "rut/1.0"},
    };
    constexpr u32 kN = sizeof(reqs) / sizeof(reqs[0]);

    hpack::Encoder enc;
    enc.init(4096);
    nghttp2_hd_inflater* inf = nullptr;
    REQUIRE(nghttp2_hd_inflate_new(&inf) == 0);

    for ([[maybe_unused]] const auto round : ::safecpp::checked_index_range<3>::constant<3>()) {
        u8 block[1024];
        u32 bp = 0;
        for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i)
            append_hpack_header(block, bp, reqs[i.index()], [&](u8* data, Str name, Str value) {
                return enc.encode(data, name, value);
            });
        // Decode this block with nghttp2.
        KV out[16];
        char arena[2048];
        u32 nout = 0;
        size_t ap = 0;
        const u8* in = block;
        size_t inlen = bp;
        bool ok = true;
        for (;;) {
            nghttp2_nv nv;
            int flags = 0;
            ssize_t rv = nghttp2_hd_inflate_hd2(inf, &nv, &flags, in, inlen, 1);
            if (rv < 0 || !try_subtract_from(&inlen, rv)) {
                ok = false;
                break;
            }
            in += rv;
            if (flags & NGHTTP2_HD_INFLATE_EMIT) {
                if (nout >= sizeof(out) / sizeof(out[0]) ||
                    !copy_decoded_field(nv, arena, sizeof(arena), ap, out[nout])) {
                    ok = false;
                    break;
                }
                test::add_test_count(nout);
            }
            if (flags & NGHTTP2_HD_INFLATE_FINAL) break;
            if (rv == 0 && inlen == 0) break;
        }
        nghttp2_hd_inflate_end_headers(inf);
        REQUIRE(ok);
        REQUIRE(nout == kN);
        for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i) {
            CHECK(kv_eq(out[i.index()].name, reqs[i.index()].name));
            CHECK(kv_eq(out[i.index()].value, reqs[i.index()].value));
        }
    }
    nghttp2_hd_inflate_del(inf);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
