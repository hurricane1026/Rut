// Tests for the HPACK primitives (src/runtime/hpack.cc): prefix integers,
// Huffman coding, and string literals (RFC 7541 §5). Validated against the
// official examples in RFC 7541 Appendix C plus structural round-trips that
// exercise every Huffman symbol.

#include "rut/runtime/hpack.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

#include <sys/mman.h>
#include <unistd.h>

using namespace rut;

namespace {
bool bytes_eq(const u8* a, const u8* b, i64 n) {
    for (::safecpp::range_int<0> i; i < n; ++i)
        if (a[i.index()] != b[i.index()]) return false;
    return true;
}
}  // namespace

// === Prefix integers (RFC 7541 §5.1, examples C.1) ===

TEST(hpack_int, c1_1_small_value_5bit) {
    // C.1.1: 10 encoded with a 5-bit prefix fits in the prefix → 0x0a.
    u8 buf[8];
    i64 n = hpack::encode_integer(buf, 10, 5, 0x00);
    CHECK_EQ(n, 1u);
    CHECK_EQ(buf[0], 0x0a);
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, n, 5, &v), 1u);
    CHECK_EQ(v, 10u);
}

TEST(hpack_int, c1_2_multibyte_5bit) {
    // C.1.2: 1337 with a 5-bit prefix → 0x1f 0x9a 0x0a.
    u8 buf[8];
    i64 n = hpack::encode_integer(buf, 1337, 5, 0x00);
    CHECK_EQ(n, 3u);
    const u8 want[] = {0x1f, 0x9a, 0x0a};
    CHECK(bytes_eq(buf, want, 3));
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, n, 5, &v), 3u);
    CHECK_EQ(v, 1337u);
}

TEST(hpack_int, c1_3_full_byte_prefix) {
    // C.1.3: 42 with an 8-bit prefix → 0x2a.
    u8 buf[8];
    i64 n = hpack::encode_integer(buf, 42, 8, 0x00);
    CHECK_EQ(n, 1u);
    CHECK_EQ(buf[0], 0x2a);
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, n, 8, &v), 1u);
    CHECK_EQ(v, 42u);
}

TEST(hpack_int, prefix_flag_bits_preserved) {
    // The high (8 - prefix_bits) bits carry representation flags untouched.
    u8 buf[8];
    i64 n = hpack::encode_integer(buf, 2, 6, 0xc0);
    CHECK_EQ(n, 1u);
    CHECK_EQ(buf[0], 0xc2);
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, n, 6, &v), 1u);
    CHECK_EQ(v, 2u);
}

TEST(hpack_int, roundtrip_boundaries) {
    const u32 vals[] = {0, 30, 31, 32, 127, 128, 16383, 16384, 0xfffffffeu, 0xffffffffu};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> k; k < sizeof(vals) / sizeof(vals[0]); ++k) {
        u8 buf[8];
        i64 n = hpack::encode_integer(buf, vals[k.index()], 5, 0x00);
        i64 v = 0;
        CHECK_EQ(hpack::decode_u32_integer(buf, n, 5, &v), n);
        CHECK_EQ(v, vals[k.index()]);
    }
}

TEST(hpack_int, all_prefix_widths_bound_the_fifth_continuation) {
    for (::safecpp::range_int<1, 10> width; width <= 8; ++width) {
        u8 bytes[7]{};
        REQUIRE(hpack::encode_integer(bytes, UINT32_MAX, width.to<unsigned char>(), 0) == 6);
        i64 result = 123;
        CHECK_EQ(hpack::decode_u32_integer(bytes, 5, width.to<unsigned char>(), &result), 0);
        CHECK_EQ(result, 123);
        REQUIRE(hpack::decode_u32_integer(bytes, 6, width.to<unsigned char>(), &result) == 6);
        CHECK_EQ(result, UINT32_MAX);
        result = 123;
        bytes[5] = 0x10;
        CHECK_EQ(hpack::decode_u32_integer(bytes, 6, width.to<unsigned char>(), &result), 0);
        CHECK_EQ(result, 123);
        bytes[5] = 0x80;
        CHECK_EQ(hpack::decode_u32_integer(bytes, 7, width.to<unsigned char>(), &result), 0);
        CHECK_EQ(result, 123);
    }
}

TEST(hpack_int, decode_truncated_is_error) {
    // First octet says "continuation follows" but no more bytes.
    u8 buf[1] = {0x1f};
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, 1, 5, &v), 0u);
}

TEST(hpack_int, rejects_invalid_prefix_width_without_publishing) {
    const u8 invalid_widths[] = {0, 9, 64, 255};
    for (const u8 width : invalid_widths) {
        u8 bytes[6] = {42};
        i64 value = 123;
        CHECK_EQ(hpack::decode_u32_integer(bytes, sizeof(bytes), width, &value), 0u);
        CHECK_EQ(value, 123u);
        CHECK_EQ(hpack::encode_integer(bytes, 1, width, 0), 0u);
        CHECK_EQ(bytes[0], 42);
    }
}

TEST(hpack_int, encode_rejects_out_of_range_value_without_writes) {
    u8 output[8] = {0x5a};
    CHECK_EQ(hpack::encode_integer(output, -1, 5, 0), 0);
    CHECK_EQ(
        hpack::encode_integer(output, (range_int{UINT32_MAX} + range_constant<1>()).value(), 5, 0),
        0);
    CHECK_EQ(output[0], 0x5a);
}

TEST(hpack_int, negative_length_preserves_output) {
    const u8 input[] = {42};
    i64 value = 123;
    CHECK_EQ(hpack::decode_u32_integer(input, -1, 5, &value), 0);
    CHECK_EQ(value, 123);
}

TEST(hpack_int, decode_overflow_is_error) {
    // A continuation that pushes the value past 32 bits must fail.
    u8 buf[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10};
    i64 v = 0;
    CHECK_EQ(hpack::decode_u32_integer(buf, sizeof(buf), 5, &v), 0u);
}

// === Huffman (RFC 7541 §5.2 / App. B, examples C.4 / C.6) ===

TEST(hpack_huffman, byte_rounding_and_carry_boundaries) {
    static_assert(hpack::huffman_encoded_bytes_from_bits(INT64_MAX - 7) == INT64_MAX / 8);
    static_assert(hpack::huffman_encoded_bytes_from_bits(INT64_MAX - 6) == -1);
    static_assert(hpack::huffman_encoded_bytes_from_bits(-1) == -1);
    // Seven 5-bit symbols followed by 30-bit codes straddle the group boundary.
    const u8 input[] = {'0', '0', '0', '0', '0', '0', '0', 10, 13, 22, 'a'};
    u8 encoded[64]{}, decoded[sizeof(input)]{};
    for (::safecpp::range_int<1, 13> n; n <= 11; ++n) {
        const auto bytes = hpack::huffman_encoded_len(input, n.value());
        REQUIRE(hpack::huffman_encode(encoded, input, n.value()) == bytes);
        CHECK_EQ(hpack::huffman_decode(
                     decoded, test::checked_test_difference<i64>(n.value(), 1), encoded, bytes),
                 -1);
        REQUIRE(hpack::huffman_decode(decoded, n.value(), encoded, bytes) == n);
        CHECK_EQ(__builtin_memcmp(input, decoded, range_int{n}.max(range_constant<0>()).to_u64()),
                 0);
    }
}

TEST(hpack_huffman, every_symbol_roundtrips) {
    // Encoding then decoding each byte must reproduce it — proves every code in
    // the table decodes uniquely (no trie collisions).
    for (const auto s : ::safecpp::checked_index_range<256>::constant<256>()) {
        const u8 in = ::safecpp::bounded_remainder<256>(s.to_u64()).to<u8>();
        u8 enc[8];
        i64 n = hpack::huffman_encode(enc, &in, 1);
        u8 dec[8];
        i64 d = hpack::huffman_decode(dec, sizeof(dec), enc, n);
        CHECK_EQ(d, 1);
        CHECK_EQ(dec[0], in);
    }
}

TEST(hpack_huffman, all_bytes_stream_roundtrips) {
    u8 all[256];
    for (const auto i : ::safecpp::checked_index_range<256>::constant<256>())
        all[i.index()] = ::safecpp::bounded_remainder<256>(i.to_u64()).to<u8>();
    u8 enc[1024];
    i64 n = hpack::huffman_encode(enc, all, 256);
    u8 dec[256];
    i64 d = hpack::huffman_decode(dec, sizeof(dec), enc, n);
    CHECK_EQ(d, 256);
    CHECK(bytes_eq(dec, all, 256));
}

TEST(hpack_huffman, bounded_header_block_length_uses_full_bit_count) {
    constexpr i64 kMaxInput = i64{~u32{0}};
    constexpr i64 kMaxBits = kMaxInput * 30;
    static_assert(kMaxBits < 0x7fffffffffffffffLL);
    static_assert(hpack::huffman_encoded_bytes_from_bits(kMaxBits) > kMaxInput);
    // HTTP/2 header blocks are bounded at 16 KiB. Symbol 0 has a 13-bit code,
    // so this exercises the length calculation across the full production cap.
    u8 input[16384] = {};
    CHECK_EQ(hpack::huffman_encoded_len(input, sizeof(input)), 26624);
}

TEST(hpack_huffman, rfc_c4_1_www_example_com) {
    const char* s = "www.example.com";
    const u8 want[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    u8 enc[32];
    i64 n = hpack::huffman_encode(enc, reinterpret_cast<const u8*>(s), 15);
    CHECK_EQ(n, sizeof(want));
    CHECK(bytes_eq(enc, want, n));
    u8 dec[32];
    i64 d = hpack::huffman_decode(dec, sizeof(dec), want, sizeof(want));
    CHECK_EQ(d, 15);
    CHECK(bytes_eq(dec, reinterpret_cast<const u8*>(s), 15));
}

TEST(hpack_huffman, rfc_c4_2_no_cache) {
    const char* s = "no-cache";
    const u8 want[] = {0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf};
    u8 enc[16];
    i64 n = hpack::huffman_encode(enc, reinterpret_cast<const u8*>(s), 8);
    CHECK_EQ(n, sizeof(want));
    CHECK(bytes_eq(enc, want, n));
}

TEST(hpack_huffman, rfc_c6_1_private) {
    const char* s = "private";
    const u8 want[] = {0xae, 0xc3, 0x77, 0x1a, 0x4b};
    u8 enc[16];
    i64 n = hpack::huffman_encode(enc, reinterpret_cast<const u8*>(s), 7);
    CHECK_EQ(n, sizeof(want));
    CHECK(bytes_eq(enc, want, n));
    u8 dec[16];
    i64 d = hpack::huffman_decode(dec, sizeof(dec), want, sizeof(want));
    CHECK_EQ(d, 7);
    CHECK(bytes_eq(dec, reinterpret_cast<const u8*>(s), 7));
}

TEST(hpack_huffman, invalid_signed_spans_are_rejected_before_access) {
    u8 byte = 0x5a;
    CHECK_EQ(hpack::huffman_encoded_len(&byte, -1), -1);
    CHECK_EQ(hpack::huffman_encoded_len(&byte, INT64_MAX), -1);
    CHECK_EQ(hpack::huffman_encode(&byte, &byte, -1), -1);
    CHECK_EQ(hpack::huffman_encode(&byte, &byte, INT64_MAX), -1);
    CHECK_EQ(hpack::huffman_decode(&byte, -1, &byte, 1), -1);
    CHECK_EQ(hpack::huffman_decode(&byte, 1, &byte, -1), -1);
    CHECK_EQ(hpack::huffman_decode(&byte, 1, nullptr, 1), -1);
    CHECK_EQ(hpack::huffman_decode(nullptr, 1, &byte, 0), -1);
    CHECK_EQ(hpack::huffman_decode(&byte, 1, nullptr, 0), 0);
    const u8 encoded[] = {0x1f};  // "a"
    CHECK_EQ(hpack::huffman_decode(&byte, 0, encoded, sizeof(encoded)), -1);
    CHECK_EQ(hpack::huffman_decode(nullptr, 0, encoded, sizeof(encoded)), -1);
    CHECK_EQ(byte, 0x5a);
    CHECK_EQ(hpack::huffman_encode(nullptr, nullptr, 0), 0);
    CHECK_EQ(hpack::huffman_decode(nullptr, 0, nullptr, 0), 0);
}

TEST(hpack_huffman, decode_eos_symbol_is_error) {
    // EOS code is 0x3fffffff/30 bits; a buffer of all-1 bits forms it and must
    // be rejected (EOS may not appear as a decoded symbol).
    const u8 buf[] = {0xff, 0xff, 0xff, 0xff, 0xff};
    u8 dec[16];
    CHECK_EQ(hpack::huffman_decode(dec, sizeof(dec), buf, sizeof(buf)), -1);
}

TEST(hpack_huffman, decode_guarded_input_with_exact_and_short_output) {
    constexpr u8 kEncoded[] = {
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    constexpr u8 kPlain[] = "www.example.com";
    constexpr auto kExact = range_constant<sizeof(kPlain) - 1>();
    constexpr auto kShort = kExact - range_constant<1>();
    range_int<sizeof(kEncoded), INT64_MAX / 2 + 1> page;
    REQUIRE(page.try_set(sysconf(_SC_PAGESIZE)));
    const auto mapping_size = page.scaled_by<2>().to_u64();
    auto* mapping = reinterpret_cast<u8*>(
        mmap(nullptr, mapping_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(mapping != MAP_FAILED);
    const int protected_page = mprotect(mapping + page.index(), page.to_u64(), PROT_NONE);
    if (protected_page != 0) munmap(mapping, mapping_size);
    REQUIRE_EQ(protected_page, 0);
    auto* input = mapping + (page - range_constant<sizeof(kEncoded)>()).index();
    __builtin_memcpy(input, kEncoded, sizeof(kEncoded));

    constexpr u8 kCanary = 0x5a;
    u8 output[sizeof(kPlain) + 1];
    __builtin_memset(output, kCanary, sizeof(output));
    auto* decoded = &output[1];
    CHECK_EQ(hpack::huffman_decode(decoded, kShort.value(), input, sizeof(kEncoded)), -1);
    CHECK(bytes_eq(decoded, kPlain, kShort.value()));
    CHECK_EQ(output[0], kCanary);
    CHECK_EQ(decoded[kShort.index()], kCanary);
    CHECK_EQ(decoded[kExact.index()], kCanary);

    CHECK_EQ(hpack::huffman_decode(decoded, kExact.value(), input, sizeof(kEncoded)),
             kExact.value());
    CHECK(bytes_eq(decoded, kPlain, kExact.value()));
    CHECK_EQ(output[0], kCanary);
    CHECK_EQ(decoded[kExact.index()], kCanary);
    CHECK_EQ(hpack::huffman_decode(nullptr, 0, mapping + page.index(), 0), 0);
    CHECK_EQ(munmap(mapping, mapping_size), 0);
}

// === String literals (RFC 7541 §5.2) ===

TEST(hpack_string, encode_rejects_out_of_range_length_without_writes) {
    u8 output[4] = {0x5a, 0x5a, 0x5a, 0x5a};
    const u8 input = 0;
    CHECK_EQ(hpack::encode_string(output, &input, -1), 0);
    CHECK_EQ(
        hpack::encode_string(output, &input, (range_int{UINT32_MAX} + range_constant<1>()).value()),
        0);
    for (u8 value : output) CHECK_EQ(value, 0x5a);
}

TEST(hpack_string, plain_roundtrip) {
    const char* s = "custom-key";
    u8 enc[32];
    u32 n = hpack::encode_string(enc, reinterpret_cast<const u8*>(s), 10);
    u8 out[32];
    i64 out_len = 0;
    i64 consumed = hpack::decode_string(enc, n, out, sizeof(out), &out_len);
    CHECK_EQ(consumed, n);
    CHECK_EQ(out_len, 10u);
    CHECK(bytes_eq(out, reinterpret_cast<const u8*>(s), 10));
}

TEST(hpack_string, plain_decode_capacity_and_empty_output) {
    const u8 input[] = {3, 0x80, 0, 0xff, 0};
    constexpr u8 kCanary = 0x5a;
    u8 output[] = {kCanary, kCanary, kCanary, kCanary, kCanary};
    i64 length = 123;
    CHECK_EQ(hpack::decode_string(input, sizeof(input), &output[1], 2, &length), 0);
    CHECK_EQ(length, 123);
    for (u8 byte : output) CHECK_EQ(byte, kCanary);

    CHECK_EQ(hpack::decode_string(input, sizeof(input), &output[1], 3, &length), 4);
    CHECK_EQ(length, 3);
    CHECK(bytes_eq(&output[1], &input[1], 3));
    CHECK_EQ(output[0], kCanary);
    CHECK_EQ(output[4], kCanary);

    const u8 empty[] = {0};
    CHECK_EQ(hpack::decode_string(empty, sizeof(empty), nullptr, 0, &length), 1);
    CHECK_EQ(length, 0);
}

TEST(hpack_string, length_prefix_sentinel_and_continuation_boundaries) {
    u8 input[128];
    range_int<0, sizeof(input)> position;
    do {
        position.at(input) = (position + range_constant<128>()).to<u8>();
    } while (position.try_set((position + range_constant<1>()).value()));

    constexpr u8 kCanary = 0x5a;
    const struct {
        i64 length;
        i64 encoded_length;
        i64 prefix_length;
        u8 prefix[2];
    } cases[] = {
        {126, 127, 1, {0x7e, 0}},
        {127, 129, 2, {0x7f, 0}},
        {128, 130, 2, {0x7f, 1}},
    };
    for (const auto& tc : cases) {
        u8 buffer[132];
        for (auto& byte : buffer) byte = kCanary;
        auto* encoded = buffer + range_constant<1>().index();
        REQUIRE_EQ(hpack::encode_string(encoded, input, tc.length), tc.encoded_length);
        CHECK(bytes_eq(encoded, tc.prefix, tc.prefix_length));
        CHECK(bytes_eq(encoded + tc.prefix_length, input, tc.length));
        CHECK_EQ(buffer[0], kCanary);
        CHECK_EQ(encoded[tc.encoded_length], kCanary);
    }

    u8 empty[] = {kCanary, kCanary, kCanary};
    CHECK_EQ(hpack::encode_string(&empty[1], nullptr, 0), 1);
    CHECK_EQ(empty[0], kCanary);
    CHECK_EQ(empty[1], 0);
    CHECK_EQ(empty[2], kCanary);
}

TEST(hpack_string, chooses_huffman_when_shorter) {
    // "www.example.com" is 15 raw but 12 Huffman → encoder sets the H bit.
    const char* s = "www.example.com";
    u8 enc[32];
    u32 n = hpack::encode_string(enc, reinterpret_cast<const u8*>(s), 15);
    CHECK((enc[0] & 0x80) != 0);   // H flag set
    CHECK_EQ(enc[0] & 0x7f, 12u);  // Huffman length
    CHECK_EQ(n, 13u);              // 1 header + 12 payload
    u8 out[32];
    i64 out_len = 0;
    CHECK_EQ(hpack::decode_string(enc, n, out, sizeof(out), &out_len), n);
    CHECK_EQ(out_len, 15u);
    CHECK(bytes_eq(out, reinterpret_cast<const u8*>(s), 15));
}

TEST(hpack_string, chooses_plain_when_huffman_length_ties) {
    const u8 input[] = {'a'};
    u8 encoded[2] = {};
    CHECK_EQ(hpack::encode_string(encoded, input, 1), 2);
    CHECK_EQ(encoded[0], 1);
    CHECK_EQ(encoded[1], 'a');
}

TEST(hpack_string, negative_spans_preserve_output) {
    const u8 input[] = {1, 'a'};
    u8 output[] = {0x5a};
    i64 length = 123;
    CHECK_EQ(hpack::decode_string(input, -1, output, 1, &length), 0);
    CHECK_EQ(hpack::decode_string(input, 2, output, -1, &length), 0);
    CHECK_EQ(length, 123);
    CHECK_EQ(output[0], 0x5a);
}

TEST(hpack_string, decode_truncated_payload_is_error) {
    // Header claims length 5 but only 2 payload bytes follow.
    const u8 buf[] = {0x05, 'a', 'b'};
    u8 out[16];
    i64 out_len = 0;
    CHECK_EQ(hpack::decode_string(buf, sizeof(buf), out, sizeof(out), &out_len), 0u);
}

// === Header field representations: decode / encode (RFC 7541 §6, App. C) ===

namespace {
u32 cstr_len(const char* s) {
    u32 n = 0;
    while (s[n]) test::add_test_count(n);
    return n;
}
bool hdr_is(const hpack::Header& h, const char* name, const char* value) {
    return h.name.eq(Str{name, cstr_len(name)}) && h.value.eq(Str{value, cstr_len(value)});
}
Str cstr(const char* s) {
    return Str{s, cstr_len(s)};
}
}  // namespace

TEST(hpack_decode, signed_bounds_reject_before_publishing_count) {
    hpack::DynamicTable dyn;
    dyn.init(4096);
    const u8 block[] = {0x82};
    u8 output[16]{};
    hpack::Header headers[1]{};
    i64 count = 77;
    CHECK_FALSE(
        hpack::decode_header_block(dyn, block, -1, output, sizeof(output), headers, 1, &count));
    CHECK_EQ(count, 77);
    CHECK_FALSE(
        hpack::decode_header_block(dyn, block, sizeof(block), output, -1, headers, 1, &count));
    CHECK_EQ(count, 77);
    CHECK_FALSE(hpack::decode_header_block(
        dyn, block, sizeof(block), output, sizeof(output), headers, -1, &count));
    CHECK_EQ(count, 77);
    REQUIRE(hpack::decode_header_block(
        dyn, block, sizeof(block), output, sizeof(output), headers, 1, &count));
    CHECK_EQ(count, 1);
}

TEST(hpack_decode, indexed_name_copy_reserves_space_before_eviction) {
    hpack::DynamicTable dyn;
    dyn.init(34);
    const u8 first[] = {0x40, 1, 'x', 1, 'a'};
    const u8 next[] = {0x7e, 1, 'b'};  // dynamic name index 62
    u8 output[2]{};
    hpack::Header headers[1]{};
    i64 count = 0;
    REQUIRE(hpack::decode_header_block(dyn, first, sizeof(first), output, 2, headers, 1, &count));
    count = 77;
    CHECK_FALSE(hpack::decode_header_block(dyn, next, sizeof(next), output, 1, headers, 1, &count));
    CHECK_EQ(count, 77);
    CHECK_EQ(dyn.nent, 1u);
    CHECK_EQ(dyn.buf[1], 'a');
    REQUIRE(hpack::decode_header_block(dyn, next, sizeof(next), output, 2, headers, 1, &count));
    CHECK_EQ(count, 1);
    CHECK(hdr_is(headers[0], "x", "b"));
    CHECK_EQ(dyn.nent, 1u);
    CHECK_EQ(dyn.buf[1], 'b');
}

TEST(hpack_decode, c2_1_literal_incremental) {
    // C.2.1: custom-key: custom-header, added to the dynamic table.
    const u8 block[] = {0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0d,
                        'c',  'u',  's', 't', 'o', 'm', '-', 'h', 'e', 'a', 'd', 'e', 'r'};
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[256];
    hpack::Header hs[8];
    i64 n = 0;
    REQUIRE(hpack::decode_header_block(dyn, block, sizeof(block), out, sizeof(out), hs, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(hs[0], "custom-key", "custom-header"));
    CHECK_EQ(dyn.nent, 1u);
    CHECK_EQ(dyn.table_size, 10u + 13u + 32u);  // 55
}

TEST(hpack_decode, c2_4_indexed) {
    // C.2.4: 0x82 -> :method: GET (static index 2).
    const u8 block[] = {0x82};
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[64];
    hpack::Header hs[4];
    i64 n = 0;
    REQUIRE(hpack::decode_header_block(dyn, block, sizeof(block), out, sizeof(out), hs, 4, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(hs[0], ":method", "GET"));
}

TEST(hpack_decode, c3_request_sequence_shared_context) {
    // C.3.1/3.2/3.3: three requests sharing one decoding context. The dynamic
    // table built by earlier requests is referenced by later ones.
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[512];
    hpack::Header hs[16];
    i64 n = 0;

    // C.3.1
    const u8 b1[] = {0x82, 0x86, 0x84, 0x41, 0x0f, 'w', 'w', 'w', '.', 'e',
                     'x',  'a',  'm',  'p',  'l',  'e', '.', 'c', 'o', 'm'};
    REQUIRE(hpack::decode_header_block(dyn, b1, sizeof(b1), out, sizeof(out), hs, 16, &n));
    CHECK_EQ(n, 4u);
    CHECK(hdr_is(hs[0], ":method", "GET"));
    CHECK(hdr_is(hs[1], ":scheme", "http"));
    CHECK(hdr_is(hs[2], ":path", "/"));
    CHECK(hdr_is(hs[3], ":authority", "www.example.com"));
    CHECK_EQ(dyn.nent, 1u);

    // C.3.2: 0xbe references dynamic[1] (:authority www.example.com); adds
    // cache-control: no-cache.
    const u8 b2[] = {0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 'n', 'o', '-', 'c', 'a', 'c', 'h', 'e'};
    REQUIRE(hpack::decode_header_block(dyn, b2, sizeof(b2), out, sizeof(out), hs, 16, &n));
    CHECK_EQ(n, 5u);
    CHECK(hdr_is(hs[3], ":authority", "www.example.com"));
    CHECK(hdr_is(hs[4], "cache-control", "no-cache"));
    CHECK_EQ(dyn.nent, 2u);

    // C.3.3: custom-key: custom-value (literal name), plus indexed lookups.
    const u8 b3[] = {0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 'c',  'u', 's', 't',
                     'o',  'm',  '-',  'k',  'e',  'y',  0x0c, 'c', 'u', 's',
                     't',  'o',  'm',  '-',  'v',  'a',  'l',  'u', 'e'};
    REQUIRE(hpack::decode_header_block(dyn, b3, sizeof(b3), out, sizeof(out), hs, 16, &n));
    CHECK_EQ(n, 5u);
    CHECK(hdr_is(hs[0], ":method", "GET"));
    CHECK(hdr_is(hs[1], ":scheme", "https"));
    CHECK(hdr_is(hs[2], ":path", "/index.html"));
    CHECK(hdr_is(hs[3], ":authority", "www.example.com"));
    CHECK(hdr_is(hs[4], "custom-key", "custom-value"));
    CHECK_EQ(dyn.nent, 3u);
}

TEST(hpack_decode, huffman_literal_value) {
    // Literal incremental, name index 1 (:authority), Huffman value
    // "www.example.com" (C.4.1 payload). H bit set, length 12.
    const u8 block[] = {
        0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[64];
    hpack::Header hs[4];
    i64 n = 0;
    REQUIRE(hpack::decode_header_block(dyn, block, sizeof(block), out, sizeof(out), hs, 4, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(hs[0], ":authority", "www.example.com"));
}

TEST(hpack_decode, size_update_evicts) {
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[256];
    hpack::Header hs[4];
    i64 n = 0;
    // Add custom-key: custom-header (size 55).
    const u8 add[] = {0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0d,
                      'c',  'u',  's', 't', 'o', 'm', '-', 'h', 'e', 'a', 'd', 'e', 'r'};
    REQUIRE(hpack::decode_header_block(dyn, add, sizeof(add), out, sizeof(out), hs, 4, &n));
    CHECK_EQ(dyn.nent, 1u);
    // A size update to 0 (0x20) must evict everything.
    const u8 shrink[] = {0x20};
    REQUIRE(hpack::decode_header_block(dyn, shrink, sizeof(shrink), out, sizeof(out), hs, 4, &n));
    CHECK_EQ(n, 0u);
    CHECK_EQ(dyn.nent, 0u);
}

TEST(hpack_decode, eviction_drops_oldest) {
    hpack::DynamicTable dyn;
    dyn.init(60);  // room for one ~55-octet entry
    u8 out[256];
    hpack::Header hs[4];
    i64 n = 0;
    const u8 a[] = {0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0d,
                    'c',  'u',  's', 't', 'o', 'm', '-', 'h', 'e', 'a', 'd', 'e', 'r'};  // 55
    REQUIRE(hpack::decode_header_block(dyn, a, sizeof(a), out, sizeof(out), hs, 4, &n));
    const u8 b[] = {0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0c,
                    'c',  'u',  's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e'};  // 54
    REQUIRE(hpack::decode_header_block(dyn, b, sizeof(b), out, sizeof(out), hs, 4, &n));
    CHECK_EQ(dyn.nent, 1u);  // A evicted to fit B
    // Index 62 = newest = B.
    const u8 ref62[] = {0xbe};
    REQUIRE(hpack::decode_header_block(dyn, ref62, sizeof(ref62), out, sizeof(out), hs, 4, &n));
    CHECK(hdr_is(hs[0], "custom-key", "custom-value"));
    // Index 63 no longer exists -> decode error.
    const u8 ref63[] = {0xbf};
    CHECK_FALSE(hpack::decode_header_block(dyn, ref63, sizeof(ref63), out, sizeof(out), hs, 4, &n));
}

TEST(hpack_decode, bad_index_is_error) {
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 out[64];
    hpack::Header hs[4];
    i64 n = 0;
    const u8 block[] = {0xff, 0x00};  // indexed, index 62 with empty dynamic table
    CHECK_FALSE(hpack::decode_header_block(dyn, block, sizeof(block), out, sizeof(out), hs, 4, &n));
}

TEST(hpack_encode, exact_static_match_is_indexed) {
    u8 out[32];
    u32 n = hpack::encode_header(out, cstr(":method"), cstr("GET"));
    CHECK_EQ(n, 1u);
    CHECK_EQ(out[0], 0x82);
}

TEST(hpack_encode, roundtrip_static_name) {
    u8 out[64];
    u32 n = hpack::encode_header(out, cstr(":path"), cstr("/sample/path"));
    CHECK((out[0] & 0xf0) == 0x00);  // literal without indexing
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 dbuf[64];
    hpack::Header hs[4];
    i64 c = 0;
    REQUIRE(hpack::decode_header_block(dyn, out, n, dbuf, sizeof(dbuf), hs, 4, &c));
    CHECK_EQ(c, 1u);
    CHECK(hdr_is(hs[0], ":path", "/sample/path"));
}

TEST(hpack_encode, roundtrip_literal_name_and_value) {
    u8 out[64];
    u32 n = hpack::encode_header(out, cstr("x-custom"), cstr("a-value"));
    hpack::DynamicTable dyn;
    dyn.init(4096);
    u8 dbuf[64];
    hpack::Header hs[4];
    i64 c = 0;
    REQUIRE(hpack::decode_header_block(dyn, out, n, dbuf, sizeof(dbuf), hs, 4, &c));
    CHECK_EQ(c, 1u);
    CHECK(hdr_is(hs[0], "x-custom", "a-value"));
    CHECK_EQ(dyn.nent, 0u);  // encoder never indexes -> decoder adds nothing
}

// === Deterministic round-trip fuzz (encode -> decode equality) ===

namespace {
u32 g_rng = 0x12345678u;
u32 next_rng() {
    auto bits = safecpp::ModularBits{g_rng};
    bits ^= bits.shift_left<13>();
    bits ^= bits.shift_right<17>();
    g_rng = (bits ^ bits.shift_left<5>()).bits();
    return g_rng;
}
}  // namespace

TEST(hpack_fuzz, encode_decode_roundtrip) {
    g_rng = 0x9e3779b9u;
    u8 src[8192];  // generated header bytes
    u8 block[16384];
    u8 scratch[16384];
    hpack::Header out[64];

    for ([[maybe_unused]] const auto iter :
         ::safecpp::checked_index_range<2000>::constant<2000>()) {
        const auto nh = test::checked_test_sum(1u, ::safecpp::remainder_const<8u>(next_rng()));
        // Generate `nh` headers into src, recording offsets.
        u32 sp = 0;
        u32 noff[8], nlen[8], voff[8], vlen[8];
        bool fit = true;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i) {
            const auto nl = test::checked_test_sum(1u, ::safecpp::remainder_const<20u>(next_rng()));
            const auto vl = ::safecpp::remainder_const<60u>(next_rng());
            if (test::checked_test_sum(test::checked_test_sum(sp, nl), vl) > sizeof(src)) {
                fit = false;
                break;
            }
            noff[i.index()] = sp;
            nlen[i.index()] = nl;
            // Names: printable, lowercase-ish (avoids ':' pseudo-header ambiguity).
            for (::safecpp::range_int<0> j; j < nl; ++j)
                test::append_test_byte(src, sp) =
                    test::checked_test_sum<u8>('a', ::safecpp::remainder_const<26u>(next_rng()));
            voff[i.index()] = sp;
            vlen[i.index()] = vl;
            // Values: full octet range to stress Huffman.
            for (::safecpp::range_int<0> j; j < vl; ++j)
                test::append_test_byte(src, sp) =
                    test::checked_test_integer<u8>(next_rng() & 0xffu);
        }
        if (!fit) continue;

        // Encode all headers into one block.
        u32 bp = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i) {
            const Str name{reinterpret_cast<const char*>(src + noff[i.index()]), nlen[i.index()]};
            const Str value{reinterpret_cast<const char*>(src + voff[i.index()]), vlen[i.index()]};
            test::add_test_count(bp, hpack::encode_header(block + bp, name, value));
        }

        hpack::DynamicTable dyn;
        dyn.init(4096);
        i64 dn = 0;
        REQUIRE(hpack::decode_header_block(dyn, block, bp, scratch, sizeof(scratch), out, 64, &dn));
        REQUIRE(dn == nh);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nh; ++i) {
            const Str name{reinterpret_cast<const char*>(src + noff[i.index()]), nlen[i.index()]};
            const Str value{reinterpret_cast<const char*>(src + voff[i.index()]), vlen[i.index()]};
            CHECK(out[i.index()].name.eq(name));
            CHECK(out[i.index()].value.eq(value));
        }
    }
}

// === Stateful encoder: dynamic-table indexing ===

TEST(hpack_encoder, dynamic_indexing_roundtrip) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    u8 block[256];
    u8 scratch[256];
    hpack::Header out[8];
    i64 n = 0;

    // First occurrence: literal with incremental indexing → added to both tables.
    u32 b1 = enc.encode(block, cstr("custom-key"), cstr("custom-value"));
    REQUIRE(hpack::decode_header_block(dec, block, b1, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(out[0], "custom-key", "custom-value"));

    // Second identical field: now an exact dynamic match → a single index octet.
    u32 b2 = enc.encode(block, cstr("custom-key"), cstr("custom-value"));
    CHECK_EQ(b2, 1u);
    REQUIRE(hpack::decode_header_block(dec, block, b2, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(out[0], "custom-key", "custom-value"));
}

TEST(hpack_encoder, rejects_inconsistent_eviction_counters) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 block[256];
    REQUIRE(enc.encode(block, cstr("custom-key"), cstr("custom-value")) > 0);
    enc.dyn.byte_used = 0;

    CHECK_FALSE(enc.set_table_size(0));
    CHECK_EQ(enc.dyn.nent, 1u);
    CHECK_EQ(enc.dyn.max_size, 4096u);
    CHECK_EQ(enc.emit_pending_size_update(block), 0u);
}

// A shrink-then-grow between header blocks (e.g. peer SETTINGS 0 then 4096) must
// signal the SMALLEST size first (RFC 7541 §4.2), so the decoder evicts in
// lockstep — signalling only the final size would leave the decoder's entries in
// place while the encoder evicted, desyncing the tables.
TEST(hpack_encoder, shrink_then_grow_signals_minimum_size) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    u8 block[256];
    u8 scratch[256];
    hpack::Header out[8];
    i64 n = 0;

    // Round-trip a field so BOTH tables hold one dynamic entry.
    u32 b = enc.encode(block, cstr("custom-key"), cstr("custom-value"));
    REQUIRE(hpack::decode_header_block(dec, block, b, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(enc.dyn.nent, 1u);
    CHECK_EQ(dec.nent, 1u);

    // Peer shrinks the table to 0 then back to 4096 before the next block.
    CHECK(enc.set_table_size(0));
    CHECK_EQ(enc.dyn.nent, 0u);  // encoder evicted at the shrink
    CHECK(enc.set_table_size(4096));

    // The next block leads with the size updates. A correct encoder signals 0
    // first (decoder evicts its entry) then 4096; signalling only 4096 would
    // leave dec.nent == 1 and desync.
    i64 bp = enc.emit_pending_size_update(block);
    REQUIRE(bp >= 2u);                // two §6.3 updates: 0 then 4096
    CHECK_EQ(block[0] & 0xe0, 0x20);  // first instruction is a size update
    test::add_test_count(bp, enc.encode(block + bp, cstr(":status"), cstr("200")));
    n = 0;
    u32 encoded_len;
    REQUIRE(range_int{bp}.to(&encoded_len));
    REQUIRE(
        hpack::decode_header_block(dec, block, encoded_len, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(out[0], ":status", "200"));
    CHECK_EQ(dec.nent, 0u);         // decoder evicted at the signalled shrink
    CHECK_EQ(dec.max_size, 4096u);  // ...then grew back
}

// A peer that advertises a smaller SETTINGS_HEADER_TABLE_SIZE must make the
// encoder (a) cap its dynamic table, (b) lead the next block with a §6.3 size
// update, and (c) stay in sync with a decoder bounded to the same size.
TEST(hpack_encoder, invalid_table_size_preserves_state) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 original[sizeof(enc)];
    __builtin_memcpy(original, &enc, sizeof(enc));
    CHECK_FALSE(enc.set_table_size(-1));
    CHECK_FALSE(enc.set_table_size((range_int{UINT32_MAX} + range_constant<1>()).value()));
    CHECK_EQ(__builtin_memcmp(original, &enc, sizeof(enc)), 0);
}

TEST(hpack_encoder, honors_peer_table_size_with_size_update) {
    hpack::Encoder enc;
    enc.init(4096);
    // Index a field so the table is non-empty before the shrink.
    u8 warm[256];
    REQUIRE(enc.encode(warm, cstr("custom-key"), cstr("custom-value")) > 0);
    CHECK_EQ(enc.dyn.nent, 1u);

    // Peer shrinks the table to 0 → no dynamic entries may survive, and a size
    // update must be armed.
    CHECK(enc.set_table_size(0));
    CHECK_EQ(enc.dyn.max_size, 0u);
    CHECK_EQ(enc.dyn.nent, 0u);  // everything evicted
    CHECK_EQ(enc.pending_size_update, 0);

    // The next header block must begin with the §6.3 size update (pattern 001),
    // and a decoder bounded to 0 must decode it without desyncing.
    hpack::DynamicTable dec;
    dec.init(0);
    u8 block[256];
    i64 bp = enc.emit_pending_size_update(block);
    REQUIRE(bp >= 1u);
    CHECK_EQ(block[0] & 0xe0, 0x20);        // 001xxxxx
    CHECK_EQ(enc.pending_size_update, -1);  // disarmed after emit
    test::add_test_count(bp, enc.encode(block + bp, cstr(":status"), cstr("200")));
    u8 scratch[256];
    hpack::Header out[8];
    i64 n = 0;
    u32 encoded_len;
    REQUIRE(range_int{bp}.to(&encoded_len));
    REQUIRE(
        hpack::decode_header_block(dec, block, encoded_len, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(hdr_is(out[0], ":status", "200"));

    // An unchanged advertisement arms nothing (no spurious updates per SETTINGS).
    CHECK(enc.set_table_size(0));
    CHECK_EQ(enc.pending_size_update, -1);
}

TEST(hpack_encoder, static_exact_match_is_one_byte) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 block[64];
    // :method GET is static index 2 — one octet, no dynamic insertion.
    u32 n = enc.encode(block, cstr(":method"), cstr("GET"));
    CHECK_EQ(n, 1u);
    CHECK_EQ(block[0], 0x82);
    CHECK_EQ(enc.dyn.nent, 0u);  // static full matches don't grow the table
}

TEST(hpack_encoder, sequence_stays_in_sync_with_decoder) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    const char* names[] = {":method", ":path", "accept", "x-request-id"};
    const char* values[] = {"GET", "/api/v1/users", "application/json", "abc-123"};
    // Encode the same request set three times; decode each block against one
    // shared decoder. Steady-state blocks must shrink as indexing kicks in.
    u32 first_size = 0;
    u32 last_size = 0;
    for (const auto round : ::safecpp::checked_index_range<3>::constant<3>()) {
        u8 block[512];
        u32 bp = 0;
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
            test::add_test_count(
                bp, enc.encode(block + bp, cstr(names[i.index()]), cstr(values[i.index()])));
        if (round.to<unsigned>() == 0) first_size = bp;
        last_size = bp;

        u8 scratch[1024];
        hpack::Header out[16];
        i64 n = 0;
        REQUIRE(hpack::decode_header_block(dec, block, bp, scratch, sizeof(scratch), out, 16, &n));
        REQUIRE(n == 4u);
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
            CHECK(out[i.index()].name.eq(cstr(names[i.index()])));
            CHECK(out[i.index()].value.eq(cstr(values[i.index()])));
        }
    }
    CHECK(last_size < first_size);  // dynamic indexing compressed the repeats
}

TEST(hpack_encoder, oversized_entry_clears_table_and_keeps_peer_in_sync) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    u8 block[20000];
    u8 scratch[12000];
    hpack::Header out[8];
    i64 n = 0;

    // Seed both sides so that clearing can be checked through the old dynamic
    // index as well as through the table counters.
    i64 warm = enc.encode(block, cstr("seed"), cstr("entry"));
    REQUIRE(warm > 0);
    REQUIRE(hpack::decode_header_block(dec, block, warm, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(enc.dyn.nent, 1u);
    CHECK_EQ(dec.nent, 1u);

    static char huge_name[5000];
    static char huge_value[5000];
    for (::safecpp::range_int<0, __int128_t{sizeof(huge_name)} + 1> i; i < sizeof(huge_name); ++i)
        huge_name[i.index()] = 'n';
    for (::safecpp::range_int<0, __int128_t{sizeof(huge_value)} + 1> i; i < sizeof(huge_value); ++i)
        huge_value[i.index()] = 'v';
    const Str huge_name_view{huge_name, sizeof(huge_name)};
    const Str huge_value_view{huge_value, sizeof(huge_value)};

    const i64 encoded = enc.encode(block, huge_name_view, huge_value_view);
    REQUIRE(encoded > 0);
    CHECK_EQ(enc.dyn.nent, 0u);
    CHECK_EQ(enc.dyn.byte_used, 0u);
    CHECK_EQ(enc.dyn.table_size, 0u);
    CHECK_EQ(enc.dyn.max_size, 4096u);
    REQUIRE(hpack::decode_header_block(dec, block, encoded, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(n, 1u);
    CHECK(out[0].name.eq(huge_name_view));
    CHECK(out[0].value.eq(huge_value_view));
    CHECK_EQ(dec.nent, 0u);
    CHECK_EQ(dec.byte_used, 0u);
    CHECK_EQ(dec.table_size, 0u);
    CHECK_EQ(dec.max_size, 4096u);

    // The seeded entry must not remain addressable after the clear.  A new
    // entry can still be indexed immediately, proving both sides recovered.
    const u8 old_index[] = {0xbe};  // static-count + first dynamic entry
    CHECK_FALSE(hpack::decode_header_block(
        dec, old_index, sizeof(old_index), scratch, sizeof(scratch), out, 8, &n));
    const i64 after = enc.encode(block, cstr("after"), cstr("clear"));
    REQUIRE(after > 0);
    REQUIRE(hpack::decode_header_block(dec, block, after, scratch, sizeof(scratch), out, 8, &n));
    CHECK_EQ(dec.nent, 1u);
    const i64 indexed = enc.encode(block, cstr("after"), cstr("clear"));
    CHECK_EQ(indexed, 1);
    REQUIRE(hpack::decode_header_block(dec, block, indexed, scratch, sizeof(scratch), out, 8, &n));
    CHECK(hdr_is(out[0], "after", "clear"));
}

TEST(hpack_encoder, oversized_entry_exact_table_boundary) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    u8 block[12000];
    u8 scratch[5000];
    hpack::Header out[4];
    i64 n = 0;
    static char name[4001];
    static char value[64];
    for (const auto i : ::safecpp::checked_index_range<4001>::constant<4001>())
        name[i.index()] = 'n';
    for (::safecpp::range_int<0, __int128_t{sizeof(value)} + 1> i; i < sizeof(value); ++i)
        value[i.index()] = 'v';

    // 4000 + 64 + 32 == the negotiated table size: it fits exactly.
    const Str exact_name{name, 4000};
    const Str exact_value{value, sizeof(value)};
    const i64 exact = enc.encode(block, exact_name, exact_value);
    REQUIRE(exact > 0);
    REQUIRE(hpack::decode_header_block(dec, block, exact, scratch, sizeof(scratch), out, 4, &n));
    CHECK_EQ(enc.dyn.nent, 1u);
    CHECK_EQ(enc.dyn.table_size, 4096u);
    CHECK_EQ(dec.nent, 1u);
    CHECK_EQ(dec.table_size, 4096u);

    // Adding one payload byte makes a valid entry larger than the table.  It
    // must clear and succeed, rather than fail the whole header block.
    const Str one_over{name, 4001};
    const i64 oversized = enc.encode(block, one_over, exact_value);
    REQUIRE(oversized > 0);
    REQUIRE(
        hpack::decode_header_block(dec, block, oversized, scratch, sizeof(scratch), out, 4, &n));
    CHECK_EQ(enc.dyn.nent, 0u);
    CHECK_EQ(dec.nent, 0u);
    CHECK_EQ(enc.dyn.max_size, 4096u);
    CHECK_EQ(dec.max_size, 4096u);
}

TEST(hpack_encoder, oversized_value_clears_table_and_roundtrips) {
    hpack::Encoder enc;
    enc.init(4096);
    hpack::DynamicTable dec;
    dec.init(4096);
    u8 block[12000];
    u8 scratch[6000];
    hpack::Header out[4];
    i64 n = 0;

    i64 warm = enc.encode(block, cstr("seed"), cstr("entry"));
    REQUIRE(warm > 0);
    REQUIRE(hpack::decode_header_block(dec, block, warm, scratch, sizeof(scratch), out, 4, &n));
    CHECK_EQ(enc.dyn.nent, 1u);
    CHECK_EQ(dec.nent, 1u);

    static char huge_value[5000];
    for (::safecpp::range_int<0, __int128_t{sizeof(huge_value)} + 1> i; i < sizeof(huge_value); ++i)
        huge_value[i.index()] = 'v';
    const Str small_name = cstr("small-name");
    const Str oversized_value{huge_value, sizeof(huge_value)};
    const i64 encoded = enc.encode(block, small_name, oversized_value);
    REQUIRE(encoded > 0);
    CHECK_EQ(enc.dyn.nent, 0u);
    CHECK_EQ(enc.dyn.byte_used, 0u);
    CHECK_EQ(enc.dyn.table_size, 0u);
    CHECK_EQ(enc.dyn.max_size, 4096u);
    REQUIRE(hpack::decode_header_block(dec, block, encoded, scratch, sizeof(scratch), out, 4, &n));
    CHECK_EQ(n, 1u);
    CHECK(out[0].name.eq(small_name));
    CHECK(out[0].value.eq(oversized_value));
    CHECK_EQ(dec.nent, 0u);
    CHECK_EQ(dec.byte_used, 0u);
    CHECK_EQ(dec.table_size, 0u);
    CHECK_EQ(dec.max_size, 4096u);
}

TEST(hpack_encoder, malformed_carrier_does_not_mutate_dynamic_table) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 block[256];
    REQUIRE(enc.encode(block, cstr("seed"), cstr("entry")) > 0);
    u8 before[sizeof(enc.dyn)];
    __builtin_memcpy(before, &enc.dyn, sizeof(before));

    CHECK_EQ(enc.encode(block, Str{nullptr, 1}, cstr("value")), -1);
    CHECK(bytes_eq(before, reinterpret_cast<const u8*>(&enc.dyn), sizeof(before)));
    CHECK_EQ(hpack::encode_header(block, Str{nullptr, 1}, cstr("value")), -1);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
