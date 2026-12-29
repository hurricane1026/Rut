#include "rut/runtime/hpack.h"

#include "rut/common/range_int.h"
#include "rut/common/trap.h"

namespace rut::hpack {

namespace {

// HPACK Huffman code table (RFC 7541 Appendix B), indexed by symbol 0..256.
// code = the bit pattern (right-aligned), bits = its length. Symbol 256 is EOS.
using HuffmanCodeBits = u32;  // RUT_32BIT: PROTOCOL RFC 7541 Appendix B codes use up to 30 bits.
struct HuffCode {
    HuffmanCodeBits code;
    u8 bits;
};

constexpr i64 kSymCount = 257;  // 0..255 + EOS

constexpr HuffCode kHuff[kSymCount] = {
    {0x1ff8, 13},     {0x7fffd8, 23},   {0xfffffe2, 28},  {0xfffffe3, 28},  {0xfffffe4, 28},
    {0xfffffe5, 28},  {0xfffffe6, 28},  {0xfffffe7, 28},  {0xfffffe8, 28},  {0xffffea, 24},
    {0x3ffffffc, 30}, {0xfffffe9, 28},  {0xfffffea, 28},  {0x3ffffffd, 30}, {0xfffffeb, 28},
    {0xfffffec, 28},  {0xfffffed, 28},  {0xfffffee, 28},  {0xfffffef, 28},  {0xffffff0, 28},
    {0xffffff1, 28},  {0xffffff2, 28},  {0x3ffffffe, 30}, {0xffffff3, 28},  {0xffffff4, 28},
    {0xffffff5, 28},  {0xffffff6, 28},  {0xffffff7, 28},  {0xffffff8, 28},  {0xffffff9, 28},
    {0xffffffa, 28},  {0xffffffb, 28},  {0x14, 6},        {0x3f8, 10},      {0x3f9, 10},
    {0xffa, 12},      {0x1ff9, 13},     {0x15, 6},        {0xf8, 8},        {0x7fa, 11},
    {0x3fa, 10},      {0x3fb, 10},      {0xf9, 8},        {0x7fb, 11},      {0xfa, 8},
    {0x16, 6},        {0x17, 6},        {0x18, 6},        {0x0, 5},         {0x1, 5},
    {0x2, 5},         {0x19, 6},        {0x1a, 6},        {0x1b, 6},        {0x1c, 6},
    {0x1d, 6},        {0x1e, 6},        {0x1f, 6},        {0x5c, 7},        {0xfb, 8},
    {0x7ffc, 15},     {0x20, 6},        {0xffb, 12},      {0x3fc, 10},      {0x1ffa, 13},
    {0x21, 6},        {0x5d, 7},        {0x5e, 7},        {0x5f, 7},        {0x60, 7},
    {0x61, 7},        {0x62, 7},        {0x63, 7},        {0x64, 7},        {0x65, 7},
    {0x66, 7},        {0x67, 7},        {0x68, 7},        {0x69, 7},        {0x6a, 7},
    {0x6b, 7},        {0x6c, 7},        {0x6d, 7},        {0x6e, 7},        {0x6f, 7},
    {0x70, 7},        {0x71, 7},        {0x72, 7},        {0xfc, 8},        {0x73, 7},
    {0xfd, 8},        {0x1ffb, 13},     {0x7fff0, 19},    {0x1ffc, 13},     {0x3ffc, 14},
    {0x22, 6},        {0x7ffd, 15},     {0x3, 5},         {0x23, 6},        {0x4, 5},
    {0x24, 6},        {0x5, 5},         {0x25, 6},        {0x26, 6},        {0x27, 6},
    {0x6, 5},         {0x74, 7},        {0x75, 7},        {0x28, 6},        {0x29, 6},
    {0x2a, 6},        {0x7, 5},         {0x2b, 6},        {0x76, 7},        {0x2c, 6},
    {0x8, 5},         {0x9, 5},         {0x2d, 6},        {0x77, 7},        {0x78, 7},
    {0x79, 7},        {0x7a, 7},        {0x7b, 7},        {0x7ffe, 15},     {0x7fc, 11},
    {0x3ffd, 14},     {0x1ffd, 13},     {0xffffffc, 28},  {0xfffe6, 20},    {0x3fffd2, 22},
    {0xfffe7, 20},    {0xfffe8, 20},    {0x3fffd3, 22},   {0x3fffd4, 22},   {0x3fffd5, 22},
    {0x7fffd9, 23},   {0x3fffd6, 22},   {0x7fffda, 23},   {0x7fffdb, 23},   {0x7fffdc, 23},
    {0x7fffdd, 23},   {0x7fffde, 23},   {0xffffeb, 24},   {0x7fffdf, 23},   {0xffffec, 24},
    {0xffffed, 24},   {0x3fffd7, 22},   {0x7fffe0, 23},   {0xffffee, 24},   {0x7fffe1, 23},
    {0x7fffe2, 23},   {0x7fffe3, 23},   {0x7fffe4, 23},   {0x1fffdc, 21},   {0x3fffd8, 22},
    {0x7fffe5, 23},   {0x3fffd9, 22},   {0x7fffe6, 23},   {0x7fffe7, 23},   {0xffffef, 24},
    {0x3fffda, 22},   {0x1fffdd, 21},   {0xfffe9, 20},    {0x3fffdb, 22},   {0x3fffdc, 22},
    {0x7fffe8, 23},   {0x7fffe9, 23},   {0x1fffde, 21},   {0x7fffea, 23},   {0x3fffdd, 22},
    {0x3fffde, 22},   {0xfffff0, 24},   {0x1fffdf, 21},   {0x3fffdf, 22},   {0x7fffeb, 23},
    {0x7fffec, 23},   {0x1fffe0, 21},   {0x1fffe1, 21},   {0x3fffe0, 22},   {0x1fffe2, 21},
    {0x7fffed, 23},   {0x3fffe1, 22},   {0x7fffee, 23},   {0x7fffef, 23},   {0xfffea, 20},
    {0x3fffe2, 22},   {0x3fffe3, 22},   {0x3fffe4, 22},   {0x7ffff0, 23},   {0x3fffe5, 22},
    {0x3fffe6, 22},   {0x7ffff1, 23},   {0x3ffffe0, 26},  {0x3ffffe1, 26},  {0xfffeb, 20},
    {0x7fff1, 19},    {0x3fffe7, 22},   {0x7ffff2, 23},   {0x3fffe8, 22},   {0x1ffffec, 25},
    {0x3ffffe2, 26},  {0x3ffffe3, 26},  {0x3ffffe4, 26},  {0x7ffffde, 27},  {0x7ffffdf, 27},
    {0x3ffffe5, 26},  {0xfffff1, 24},   {0x1ffffed, 25},  {0x7fff2, 19},    {0x1fffe3, 21},
    {0x3ffffe6, 26},  {0x7ffffe0, 27},  {0x7ffffe1, 27},  {0x3ffffe7, 26},  {0x7ffffe2, 27},
    {0xfffff2, 24},   {0x1fffe4, 21},   {0x1fffe5, 21},   {0x3ffffe8, 26},  {0x3ffffe9, 26},
    {0xffffffd, 28},  {0x7ffffe3, 27},  {0x7ffffe4, 27},  {0x7ffffe5, 27},  {0xfffec, 20},
    {0xfffff3, 24},   {0xfffed, 20},    {0x1fffe6, 21},   {0x3fffe9, 22},   {0x1fffe7, 21},
    {0x1fffe8, 21},   {0x7ffff3, 23},   {0x3fffea, 22},   {0x3fffeb, 22},   {0x1ffffee, 25},
    {0x1ffffef, 25},  {0xfffff4, 24},   {0xfffff5, 24},   {0x3ffffea, 26},  {0x7ffff4, 23},
    {0x3ffffeb, 26},  {0x7ffffe6, 27},  {0x3ffffec, 26},  {0x3ffffed, 26},  {0x7ffffe7, 27},
    {0x7ffffe8, 27},  {0x7ffffe9, 27},  {0x7ffffea, 27},  {0x7ffffeb, 27},  {0xffffffe, 28},
    {0x7ffffec, 27},  {0x7ffffed, 27},  {0x7ffffee, 27},  {0x7ffffef, 27},  {0x7fffff0, 27},
    {0x3ffffee, 26},  {0x3fffffff, 30},
};

static_assert([] {
    for (const auto& entry : kHuff) {
        range_int<5, 31> width;
        if (!width.try_set(entry.bits) || entry.code >= bit_mask_at<unsigned long long>(width))
            return false;
    }
    return true;
}());

constexpr i16 kEosSym = 256;

// Compile-time decode trie. Each node has two children (bit 0 / bit 1); a leaf
// stores its symbol. Built once at compile time from kHuff — no runtime init,
// no allocation, inherently thread-safe (read-only).
constexpr i64 kMaxNodes = 600;  // <= 2*257-1 internal+leaf nodes
struct HuffTrie {
    i16 child[kMaxNodes][2];
    i16 sym[kMaxNodes];
    i16 node_count;
};

[[nodiscard]] consteval HuffTrie build_trie() {
    static_assert(kMaxNodes <= INT16_MAX && kSymCount <= INT16_MAX);
    HuffTrie t{};
    for (range_int<0, kMaxNodes> i;;) {
        t.child[i.index()][0] = -1;
        t.child[i.index()][1] = -1;
        t.sym[i.index()] = -1;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    t.node_count = 1;  // node 0 = root
    for (range_int<0, kSymCount> s;;) {
        const i16 symbol = s.to<i16>();
        const HuffmanCodeBits kCode = s.at(kHuff).code;
        auto remaining = range_int{s.at(kHuff).bits};
        i16 node = 0;
        while (remaining.value() > 0) {
            remaining = (remaining - range_constant<1>()).max(range_int<0, 1>{});
            range_int<0, 32> bit_position;
            if (!bit_position.try_set(remaining.value()))
                RUT_TRAP("HPACK Huffman code exceeds its bit width");
            // bit_position proves the shift is within the 32-bit code.
            const auto kBit = bounded_remainder<2>(bounded_shift_right(kCode, bit_position));
            if (t.child[node][kBit.index()] < 0) {
                range_int<1, kMaxNodes> node_count;
                if (!node_count.try_set(t.node_count))
                    RUT_TRAP("HPACK Huffman tree exceeds its node capacity");
                t.child[node][kBit.index()] = node_count.to<i16>();
                t.node_count = (node_count + range_constant<1>()).to<i16>();
            }
            node = t.child[node][kBit.index()];
        }
        t.sym[node] = symbol;
        if (!s.try_set((s + range_constant<1>()).value())) break;
    }
    return t;
}

constexpr HuffTrie kTrie = build_trie();

// Table-driven Huffman decode FSM (nghttp2-style), built at compile time from
// the bit trie. Each step consumes a 4-bit nibble: from state `node`, fsm_next
// is the resulting trie node and fsm_sym (<256) the symbol completed during the
// nibble (at most one, since the shortest code is 5 bits). fsm_fail marks an
// EOS symbol completing in the stream (a decode error). pad_ok[node] marks a
// state that is a valid trailing-padding position (root, or 1..7 ones along the
// EOS prefix). The HPACK Huffman code is complete, so every nibble transition
// is valid mid-stream — no failure path except EOS and end-of-input padding.
constexpr u16 kNoHuffmanByte = 256;

struct HuffFsm {
    i16 next[kMaxNodes][16];
    u16 sym[kMaxNodes][16];
    u8 fail[kMaxNodes][16];
    u8 pad_ok[kMaxNodes];
};

[[nodiscard]] constexpr HuffFsm build_fsm() {
    HuffFsm f{};
    for (range_int<0, kMaxNodes> n;;) {
        auto& sym_row = f.sym[n.index()];
        for (range_int<0, 16> v;;) {
            sym_row[v.index()] = kNoHuffmanByte;
            if (!v.try_set((v + range_constant<1>()).value())) break;
        }
        if (!n.try_set((n + range_constant<1>()).value())) break;
    }
    range_int<0, kMaxNodes + 1> node_count;
    if (!node_count.try_set(kTrie.node_count))
        RUT_TRAP("HPACK Huffman state exceeds its node capacity");
    constexpr range_int<0, 4> kNibbleBits[] = {
        range_int<0, 4>::constant<3>(),
        range_int<0, 4>::constant<2>(),
        range_int<0, 4>::constant<1>(),
        range_int<0, 4>::constant<0>(),
    };
    for (range_int<0, kMaxNodes> n; n.value() < node_count.value();) {
        const auto ni = n.index();
        auto& next_row = f.next[ni];
        auto& sym_row = f.sym[ni];
        auto& fail_row = f.fail[ni];
        const i16 start_node = n.to<i16>();
        for (range_int<0, 16> v;;) {
            const auto vi = v.index();
            const u64 v_bits = v.to_u64();
            i16 cur = start_node;
            u16 emitted = kNoHuffmanByte;
            u8 failed = 0;
            for (const auto bit : kNibbleBits) {
                const auto digit = bounded_remainder<2>(bounded_shift_right(v_bits, bit));
                cur = kTrie.child[cur][digit.index()];
                if (cur < 0) break;  // unreachable: code is complete
                if (kTrie.sym[cur] >= 0) {
                    if (kTrie.sym[cur] == kEosSym)
                        failed = 1;
                    else
                        emitted = range_int{kTrie.sym[cur]}.max(range_constant<0>()).to<u16>();
                    cur = 0;  // back to root for the remaining bits
                }
            }
            next_row[vi] = cur;
            sym_row[vi] = emitted;
            fail_row[vi] = failed;
            if (!v.try_set((v + range_constant<1>()).value())) break;
        }
        if (!n.try_set((n + range_constant<1>()).value())) break;
    }
    // Valid padding states: root and each node along the all-ones (EOS) prefix
    // at depth 1..7.
    f.pad_ok[0] = 1;
    i16 node = 0;
    for (range_int<1, 8> depth;;) {
        node = kTrie.child[node][1];
        if (node < 0) break;
        f.pad_ok[node] = 1;
        if (!depth.try_set((depth + range_constant<1>()).value())) break;
    }
    return f;
}

constexpr HuffFsm kFsm = build_fsm();

using WireLength = range_int<0, UINT32_MAX + 1LL>;
using WireIndex = range_int<0, UINT32_MAX>;
using PrefixWidth = range_int<1, 9>;
using IntegerBytes = range_int<1, 7>;
constexpr u8 kLowBits[] = {0, 1, 3, 7, 15, 31, 63, 127, 255};

}  // namespace

[[nodiscard]] i64 decode_u32_integer(const u8* in, i64 len, u8 prefix_bits, i64* out) {
    PrefixWidth width;
    if (len <= 0 || !in || !out || !width.try_set(prefix_bits)) return 0;
    const u8 mask = width.at(kLowBits);
    const i64 value = in[0] & mask;
    if (value < range_int{mask}.value()) {
        *out = value;
        return 1;
    }
    // Five continuation bytes cover 32 bits. Check the full contribution of
    // the last byte before accepting the result or publishing it to the caller.
    WireLength acc{mask};
    range_int<1, 6> pos;
    for (;;) {
        if (pos >= len) return 0;
        const u8 byte = in[pos.index()];
        const auto shift = (pos - range_constant<1>()).scaled_by<7>();
        const auto digit = bounded_remainder<128>(byte);
        range_int<0, 1ULL << 35u> part;
        if (!part.try_set(ModularBits<u64>{digit.to_u64()}.shift_left(shift).bits()) ||
            !acc.try_set((acc + part).value()))
            return 0;
        const auto next = pos + range_constant<1>();
        if ((byte & 0x80u) == 0u) {
            *out = acc.value();
            return next.value();
        }
        if (!pos.try_set(next.value())) return 0;
    }
}

[[nodiscard]] i64 encode_integer(u8* out, i64 value, u8 prefix_bits, u8 prefix_top) {
    WireLength bounded;
    PrefixWidth width;
    if (!out || !bounded.try_set(value) || !width.try_set(prefix_bits)) return 0;
    const u8 mask = width.at(kLowBits);
    if (value < range_int{mask}.value()) {
        out[0] = bounded_remainder<256>(range_int{prefix_top}.to_u64() | bounded.to_u64()).to<u8>();
        return 1;
    }
    out[0] = prefix_top | mask;
    auto remainder = (bounded - range_int{mask}).max(range_constant<0>());
    range_int<1, 6> pos;
    while (remainder >= 128) {
        out[pos.index()] =
            (bounded_remainder<128>(remainder.to_u64()) + range_constant<128>()).to<u8>();
        remainder = remainder.divided_by<128>();
        if (!pos.try_set((pos + range_constant<1>()).value())) return 0;
    }
    out[pos.index()] = bounded_remainder<128>(remainder.to_u64()).to<u8>();
    return (pos + range_constant<1>()).value();
}

// Include the seven padding bits used by huffman_encoded_bytes_from_bits.
static constexpr i64 kMaxHuffmanInput = (INT64_MAX - 7) / 30;

[[nodiscard]] i64 huffman_encoded_len(const u8* src, i64 len) {
    range_int<0, kMaxHuffmanInput + 1> input_remaining;
    if (!input_remaining.try_set(len) || (len != 0 && !src)) return -1;
    constexpr auto kBudget = range_constant<INT64_MAX - 7>();
    StrLength remaining = kBudget;
    // Amortize the budget check over eight independent table lookups.
    while (input_remaining >= 8) {
        const auto group = range_int{kHuff[src[0]].bits} + range_int{kHuff[src[1]].bits} +
                           range_int{kHuff[src[2]].bits} + range_int{kHuff[src[3]].bits} +
                           range_int{kHuff[src[4]].bits} + range_int{kHuff[src[5]].bits} +
                           range_int{kHuff[src[6]].bits} + range_int{kHuff[src[7]].bits};
        if (!remaining.try_set((remaining - group).value())) return -1;
        src += 8;
        if (!input_remaining.try_set((input_remaining - range_constant<8>()).value())) return -1;
    }
    for (range_int<0, 7> i; i.value() < input_remaining.value();) {
        if (!remaining.try_set((remaining - range_int{kHuff[src[i.index()]].bits}).value()))
            return -1;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return huffman_encoded_bytes_from_bits((kBudget - remaining).value());
}

[[nodiscard]] i64 huffman_encode(u8* out, const u8* src, i64 len) {
    range_int<0, kMaxHuffmanInput + 1> input_len;
    if (!input_len.try_set(len) || (len != 0 && (!src || !out))) return -1;
    // Only the low pending bits of the previous octet are live. Retaining
    // one byte bounds every append even for a 30-bit Huffman code.
    u8 carry = 0;
    range_int<0, 8> pending;
    range_int<0, INT64_MAX / 8 + 1> written;
    auto emit = [&] [[nodiscard]] (u8 byte) {
        range_int<1, INT64_MAX / 8 + 1> next;
        if (!next.try_set((written + range_constant<1>()).value())) return false;
        const auto slot = next - range_constant<1>();
        written = next;
        out[slot.index()] = byte;
        return true;
    };
    for (range_int<0, kMaxHuffmanInput> i; i.value() < input_len.value();) {
        const auto entry = kHuff[src[i.index()]];
        // The table assertion proves the width fits in five bits.
        const auto width = bounded_remainder<32>(entry.bits);
        const u64 acc =
            (ModularBits<u64>{range_int{carry}.to_u64()}.shift_left(width).bits()) | entry.code;
        auto bits = pending + width;
        while (bits >= 8) {
            bits = (bits - range_constant<8>()).max(range_constant<0>());
            if (!emit(bounded_remainder<256>(bounded_shift_right(acc, bits)).to<u8>())) return -1;
        }
        pending = bounded_remainder<8>(bits.to_u64());
        carry = bounded_remainder<256>(acc).to<u8>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (pending != 0) {
        const auto pad = range_constant<8>() - pending;
        const u64 padded =
            (ModularBits<u64>{range_int{carry}.to_u64()}.shift_left(pad).bits()) | pad.at(kLowBits);
        if (!emit(bounded_remainder<256>(padded).to<u8>())) return -1;
    }
    return written.value();
}

[[nodiscard]] i64 huffman_decode(u8* out, i64 cap, const u8* src, i64 len) {
    StrLength input_length;
    if (!input_length.try_set(len) || cap < 0 || (len != 0 && !src) || (cap != 0 && !out))
        return -1;
    StrLength written;
    auto emit = [&] [[nodiscard]] (u16 symbol) {
        range_int<0, INT64_MAX> slot;
        if (written >= cap || !slot.try_set(written.value())) return false;
        out[slot.index()] = bounded_remainder<256>(symbol).to<u8>();
        written = slot + range_constant<1>();
        return true;
    };
    i16 node = 0;
    for (StrLength cursor; cursor < input_length.value();) {
        range_int<0, INT64_MAX> slot;
        if (!slot.try_set(cursor.value()))
            RUT_TRAP("HPACK Huffman cursor reached its terminal value");
        const u8 kByte = src[slot.index()];
        // High nibble then low nibble — one FSM step each.
        const u64 kHi = shift_right_bits<4u>(kByte);
        if (kFsm.fail[node][kHi]) return -1;  // EOS symbol in the stream
        const u16 kHiSymbol = kFsm.sym[node][kHi];
        if (kHiSymbol < kNoHuffmanByte && !emit(kHiSymbol)) return -1;
        node = kFsm.next[node][kHi];
        const u64 kLo = kByte & 0xfu;
        if (kFsm.fail[node][kLo]) return -1;
        const u16 kLoSymbol = kFsm.sym[node][kLo];
        if (kLoSymbol < kNoHuffmanByte && !emit(kLoSymbol)) return -1;
        node = kFsm.next[node][kLo];
        if (!cursor.try_set_at_most(slot + range_constant<1>(), input_length))
            RUT_TRAP("HPACK Huffman cursor exceeded its length");
    }
    // Trailing bits must be a valid EOS-prefix padding (root or 1..7 ones).
    if (!kFsm.pad_ok[node]) return -1;
    return written.value();
}

[[nodiscard]] i64 decode_string(const u8* in, i64 len, u8* out, i64 cap, i64* out_len) {
    WireLength input_length;
    WireLength output_capacity;
    if (!input_length.try_set(len) || !output_capacity.try_set(cap) || len == 0 || !in ||
        !out_len || (cap && !out))
        return 0;
    const bool kHuffman = (in[0] & 0x80u) != 0u;
    i64 slen = 0;
    const i64 kHdr = decode_u32_integer(in, len, 7, &slen);
    if (kHdr == 0) return 0;
    WireLength decoded_length;
    if (!decoded_length.try_set(slen)) return 0;
    range_int<1, 7> header_length;
    if (!header_length.try_set(kHdr)) return 0;
    if (slen > (input_length - header_length).value()) return 0;
    const u8* data = in + header_length.index();
    if (kHuffman) {
        const i64 kLimit = output_capacity.min(range_constant<INT32_MAX>()).value();
        const i64 kN = huffman_decode(out, kLimit, data, slen);
        if (kN < 0) return 0;
        *out_len = kN;
    } else {
        if (decoded_length > output_capacity.value()) return 0;
        const auto* end = data + decoded_length.value();
        auto* destination = out;
        for (auto* source = data; source != end; ++source, ++destination) *destination = *source;
        *out_len = slen;
    }
    return (header_length + decoded_length).value();
}

[[nodiscard]] i64 encode_string(u8* out, const u8* src, i64 len) {
    WireLength length;
    if (!out || !length.try_set(len) || (len && !src)) return 0;
    const i64 compressed = huffman_encoded_len(src, len);
    IntegerBytes header;
    if (compressed >= 0 && compressed < len) {
        if (!header.try_set(encode_integer(out, compressed, 7, 0x80))) return 0;
        WireLength written;
        if (!written.try_set(huffman_encode(out + header.index(), src, len)) ||
            written != compressed)
            return 0;
        return (header + written).value();
    }
    if (!header.try_set(encode_integer(out, len, 7, 0x00))) return 0;
    u8* const data = out + header.index();
    for (WireLength cursor; cursor < length.value();) {
        range_int<0, UINT32_MAX> index;
        if (!index.try_set(cursor.value())) RUT_TRAP("HPACK literal copy cursor is not an index");
        data[index.index()] = src[index.index()];
        if (!cursor.try_set_at_most(cursor + range_constant<1>(), length))
            RUT_TRAP("HPACK literal copy cursor exceeded its length");
    }
    return (header + length).value();
}

namespace {

// Static table (RFC 7541 Appendix A), 1-based in the protocol. Entries with no
// predefined value carry an empty value string.
struct StaticEntry {
    const char* name;
    u16 nlen;
    const char* value;
    u16 vlen;
};

constexpr StaticEntry kStatic[] = {
    {":authority", 10, "", 0},
    {":method", 7, "GET", 3},
    {":method", 7, "POST", 4},
    {":path", 5, "/", 1},
    {":path", 5, "/index.html", 11},
    {":scheme", 7, "http", 4},
    {":scheme", 7, "https", 5},
    {":status", 7, "200", 3},
    {":status", 7, "204", 3},
    {":status", 7, "206", 3},
    {":status", 7, "304", 3},
    {":status", 7, "400", 3},
    {":status", 7, "404", 3},
    {":status", 7, "500", 3},
    {"accept-charset", 14, "", 0},
    {"accept-encoding", 15, "gzip, deflate", 13},
    {"accept-language", 15, "", 0},
    {"accept-ranges", 13, "", 0},
    {"accept", 6, "", 0},
    {"access-control-allow-origin", 27, "", 0},
    {"age", 3, "", 0},
    {"allow", 5, "", 0},
    {"authorization", 13, "", 0},
    {"cache-control", 13, "", 0},
    {"content-disposition", 19, "", 0},
    {"content-encoding", 16, "", 0},
    {"content-language", 16, "", 0},
    {"content-length", 14, "", 0},
    {"content-location", 16, "", 0},
    {"content-range", 13, "", 0},
    {"content-type", 12, "", 0},
    {"cookie", 6, "", 0},
    {"date", 4, "", 0},
    {"etag", 4, "", 0},
    {"expect", 6, "", 0},
    {"expires", 7, "", 0},
    {"from", 4, "", 0},
    {"host", 4, "", 0},
    {"if-match", 8, "", 0},
    {"if-modified-since", 17, "", 0},
    {"if-none-match", 13, "", 0},
    {"if-range", 8, "", 0},
    {"if-unmodified-since", 19, "", 0},
    {"last-modified", 13, "", 0},
    {"link", 4, "", 0},
    {"location", 8, "", 0},
    {"max-forwards", 12, "", 0},
    {"proxy-authenticate", 18, "", 0},
    {"proxy-authorization", 19, "", 0},
    {"range", 5, "", 0},
    {"referer", 7, "", 0},
    {"refresh", 7, "", 0},
    {"retry-after", 11, "", 0},
    {"server", 6, "", 0},
    {"set-cookie", 10, "", 0},
    {"strict-transport-security", 25, "", 0},
    {"transfer-encoding", 17, "", 0},
    {"user-agent", 10, "", 0},
    {"vary", 4, "", 0},
    {"via", 3, "", 0},
    {"www-authenticate", 16, "", 0},
};

constexpr i64 kStaticCount = sizeof(kStatic) / sizeof(kStatic[0]);  // 61

[[nodiscard]] bool str_eq(Str a, const char* b, u16 blen) {
    const auto length = range_int{blen};
    if (a.len.value() != length.value()) return false;
    for (auto cursor = range_int{u16{0}}; cursor < length.value();) {
        range_int<0, UINT16_MAX> slot;
        if (!slot.try_set(cursor.value()))
            RUT_TRAP("HPACK static comparison cursor invariant violated");
        if (a.ptr[slot.index()] != b[slot.index()]) return false;
        if (!cursor.try_set_at_most(slot + range_constant<1>(), length))
            RUT_TRAP("HPACK static comparison length invariant violated");
    }
    return true;
}

[[nodiscard]] bool valid_str_carrier(Str value) {
    return (value.len.value() == 0 || value.ptr != nullptr);
}

// --- Dynamic table operations (bytes kept packed in insertion order) ---

void dyn_clear(DynamicTable& d) {
    d.nent = 0;
    d.byte_used = 0;
    d.table_size = 0;
}

[[nodiscard]] bool dyn_evict_oldest(DynamicTable& d) {
    range_int<1, __int128_t{DynamicTable::kMaxEntries} + 1> entries;
    if (!entries.try_set(d.nent) || d.byte_used > DynamicTable::kByteCap) return false;
    const auto& oldest = d.ents[0];
    const auto payload = range_int(oldest.nlen) + range_int(oldest.vlen);
    const auto cost = payload + range_int<32, 33>{};
    constexpr i64 kByteCap = DynamicTable::kByteCap;
    range_int<0, kByteCap + 1> next_used;
    u32 next_size;
    next_size = 0;
    if (!next_used.try_set((range_int(d.byte_used) - payload).value()) ||
        !(range_int(d.table_size) - cost).to(&next_size))
        return false;
    for (range_int<1, DynamicTable::kMaxEntries> position; position.value() < entries.value();) {
        auto entry = position.at(d.ents);
        if (!(range_int(entry.off) - payload).to(&entry.off)) {
            // The metadata was inconsistent. Drop the partial compaction and
            // report failure so the caller stops using this HPACK context.
            dyn_clear(d);
            return false;
        }
        (position - range_constant<1>()).at(d.ents) = entry;
        if (!position.try_set((position + range_constant<1>()).value())) break;
    }
    __builtin_memmove(d.buf, d.buf + payload.index(), next_used.to_u64());
    d.byte_used = next_used.to<decltype(d.byte_used)>();
    d.table_size = next_size;
    d.nent = (entries - range_constant<1>()).to<decltype(d.nent)>();
    return true;
}

[[nodiscard]] bool dyn_set_max_size(DynamicTable& d, i64 size) {
    range_int<0, UINT32_MAX + 1LL> bounded_size;
    if (!bounded_size.try_set(size)) return false;
    while (range_int{d.table_size}.value() > size)
        if (!dyn_evict_oldest(d)) return false;
    d.max_size = bounded_size.to<decltype(d.max_size)>();
    return true;
}

// Add (name,value). Caller MUST ensure the source bytes do not alias d.buf.
[[nodiscard]] bool dyn_add(DynamicTable& d, Str name, Str value) {
    if (!valid_str_carrier(name) || !valid_str_carrier(value)) return false;
    constexpr auto kByteCap = range_constant<DynamicTable::kByteCap>();
    using TableBytes = range_int<0, __int128_t{DynamicTable::kByteCap} + 1>;
    TableBytes name_length, value_length;
    // Oversized entries clear the table before any source bytes are read.
    if (!name_length.try_set(name.len.value()) || !value_length.try_set(value.len.value())) {
        dyn_clear(d);
        return true;
    }
    const auto payload = name_length + value_length;
    const auto cost = payload + range_constant<32>();
    if (payload > kByteCap.value() || cost > d.max_size) {
        dyn_clear(d);
        return true;
    }
    while ((range_int(d.table_size) + cost).value() > range_int{d.max_size}.value() ||
           d.nent >= DynamicTable::kMaxEntries)
        if (!dyn_evict_oldest(d)) return false;
    range_int<0, DynamicTable::kMaxEntries> slot;
    if (!slot.try_set(d.nent)) return false;
    const auto offset = range_int(d.byte_used);
    const auto end = offset + payload;
    if (end.value() > kByteCap.value()) return false;
    if (name_length.value() != 0)
        __builtin_memcpy(d.buf + offset.index(), name.ptr, name_length.to<u16>());
    if (value_length.value() != 0)
        __builtin_memcpy(d.buf + (offset + name_length).index(), value.ptr, value_length.to<u16>());
    // The eviction loop reserves the entry's full cost, which includes its payload.
    d.byte_used = end.min(kByteCap).to<u32>();
    d.ents[slot.index()] = {offset.to<decltype(DynamicTable::Entry::off)>(),
                            name_length.to<u16>(),
                            value_length.to<u16>()};
    d.nent = (slot + range_constant<1>()).to<decltype(d.nent)>();
    d.table_size = (range_int(d.table_size) + cost).min(range_int(d.max_size)).to<u32>();
    return true;
}

[[nodiscard]] bool dyn_get(const DynamicTable& d, i64 i, Str* name, Str* value) {
    if (i < 0 || d.nent > DynamicTable::kMaxEntries || i >= range_int{d.nent}.value()) return false;
    const auto end = d.ents + range_int{d.nent}.index();
    const DynamicTable::Entry& e = *(end - range_int{i}.max(range_constant<0>()).index() - 1);
    const auto offset = range_int{e.off};
    *name = Str{reinterpret_cast<const char*>(d.buf + offset.index()), e.nlen};
    *value =
        Str{reinterpret_cast<const char*>(d.buf + (offset + range_int{e.nlen}).index()), e.vlen};
    return true;
}

// The table index starts at the newest dynamic entry, following all static entries.
constexpr auto kFirstDynamicIndex =
    range_int<kStaticCount, __int128_t{kStaticCount} + 1>{} + range_int<1, 2>{};

// Resolve a 1-based HPACK index to (name,value). idx 1..61 = static.
[[nodiscard]] bool resolve_full(const DynamicTable& d, i64 idx, Str* name, Str* value) {
    if (idx <= 0) return false;
    using StaticIndex = range_int<1, range_int{kStaticCount}.template to<i64>() + 1>;
    StaticIndex index;
    if (index.try_set(idx)) {
        const StaticEntry& e = (index - range_int<1, 2>{}).at(kStatic);
        *name = {e.name, e.nlen};
        *value = {e.value, e.vlen};
        return true;
    }
    return dyn_get(
        d, (range_int{idx}.max(range_constant<1>()) - kFirstDynamicIndex).value(), name, value);
}

[[nodiscard]] bool resolve_name(const DynamicTable& d, i64 idx, Str* name) {
    Str value;
    return resolve_full(d, idx, name, &value);
}

[[nodiscard]] i64 static_find_full(Str name, Str value) {
    for (range_int<0, kStaticCount> slot;;) {
        const auto& entry = slot.at(kStatic);
        if (str_eq(name, entry.name, entry.nlen) && str_eq(value, entry.value, entry.vlen))
            return (slot + range_constant<1>()).value();
        if (!slot.try_set((slot + range_constant<1>()).value())) break;
    }
    return 0;
}

[[nodiscard]] i64 static_find_name(Str name) {
    for (range_int<0, kStaticCount> slot;;) {
        const auto& entry = slot.at(kStatic);
        if (str_eq(name, entry.name, entry.nlen)) return (slot + range_constant<1>()).value();
        if (!slot.try_set((slot + range_constant<1>()).value())) break;
    }
    return 0;
}

constexpr auto kMaxDynamicEntries =
    range_int<DynamicTable::kMaxEntries, __int128_t{DynamicTable::kMaxEntries} + 1>{};

[[nodiscard]] i64 dyn_find_full(const DynamicTable& d, Str name, Str value) {
    const auto count = range_int{d.nent}.min(kMaxDynamicEntries);
    if (count == 0) return 0;
    range_int<0, DynamicTable::kMaxEntries> slot;
    if (!slot.try_set((count - range_constant<1>()).value())) return 0;
    for (;;) {
        const auto& entry = slot.at(d.ents);
        const auto offset = range_int{entry.off};
        const Str entry_name{reinterpret_cast<const char*>(d.buf + offset.index()), entry.nlen};
        const Str entry_value{
            reinterpret_cast<const char*>(d.buf + (offset + range_int{entry.nlen}).index()),
            entry.vlen};
        if (entry_name.eq(name) && entry_value.eq(value))
            return (kFirstDynamicIndex + (count - slot) - range_constant<1>()).value();
        if (!slot.try_decrement()) break;
    }
    return 0;
}

[[nodiscard]] i64 dyn_find_name(const DynamicTable& d, Str name) {
    const auto count = range_int{d.nent}.min(kMaxDynamicEntries);
    if (count == 0) return 0;
    range_int<0, DynamicTable::kMaxEntries> slot;
    if (!slot.try_set((count - range_constant<1>()).value())) return 0;
    for (;;) {
        const auto& entry = slot.at(d.ents);
        const Str entry_name{reinterpret_cast<const char*>(d.buf + range_int{entry.off}.index()),
                             entry.nlen};
        if (entry_name.eq(name))
            return (kFirstDynamicIndex + (count - slot) - range_constant<1>()).value();
        if (!slot.try_decrement()) break;
    }
    return 0;
}

}  // namespace

void DynamicTable::init(i64 settings_max) {
    const auto maximum =
        range_int{settings_max}.max(range_constant<0>()).min(range_constant<kHardCap>());
    hard_max = maximum.to<decltype(hard_max)>();
    max_size = hard_max;
    nent = 0;
    byte_used = 0;
    table_size = 0;
}

[[nodiscard]] bool decode_header_block(DynamicTable& dyn,
                                       const u8* in,
                                       i64 len,
                                       u8* out_buf,
                                       i64 out_cap,
                                       Header* headers,
                                       i64 max_headers,
                                       i64* count) {
    WireLength input, pos, used, fields;
    if (!count || !input.try_set(len) || (len && !in) || out_cap < 0 || max_headers < 0)
        return false;

    auto read_integer = [&] [[nodiscard]] (WireIndex start, u8 prefix, i64* result) {
        IntegerBytes bytes;
        return bytes.try_set(decode_u32_integer(
                   in + start.index(), (input - start).value(), prefix, result)) &&
               pos.try_set_at_most(start + bytes, input);
    };
    auto read_literal = [&] [[nodiscard]] (Str* result) {
        // Indexed fields do not use the output buffer. Admit its wire-sized
        // capacity only when a literal is actually present.
        WireIndex source;
        WireLength capacity;
        if (pos == input.value() || !source.try_set(pos.value()) || !capacity.try_set(out_cap) ||
            (out_cap && !out_buf))
            return false;
        u8* dest = out_buf;
        if (out_buf) {
            // Only an empty literal can start at the maximum wire-sized endpoint.
            WireIndex destination;
            dest = destination.try_set(used.value()) ? out_buf + destination.index()
                                                     : out_buf + used.index();
        }
        i64 decoded = 0;
        const i64 consumed = decode_string(in + source.index(),
                                           (input - source).value(),
                                           dest,
                                           (capacity - used).value(),
                                           &decoded);
        range_int<1, UINT32_MAX + 1LL> bytes;
        WireLength length;
        if (!bytes.try_set(consumed) || !pos.try_set_at_most(pos + bytes, input) ||
            !length.try_set(decoded) || !used.try_set_at_most(used + length, capacity))
            return false;
        *result = {reinterpret_cast<const char*>(dest), length};
        return true;
    };
    auto append = [&] [[nodiscard]] (Str name, Str value) {
        WireIndex slot;
        if (!headers || fields >= max_headers || !slot.try_set(fields.value())) return false;
        fields = slot + range_constant<1>();
        headers[slot.index()] = {name, value};
        return true;
    };
    while (pos < input.value()) {
        WireIndex slot;
        if (!slot.try_set(pos.value())) return false;
        const u8 byte = in[slot.index()];
        if ((byte & 0x80u) != 0u) {
            i64 index = 0;
            Str name, value;
            if (!read_integer(slot, 7, &index) || index == 0 ||
                !resolve_full(dyn, index, &name, &value) || !append(name, value))
                return false;
            continue;
        }
        if ((byte & 0x20u) != 0u && (byte & 0x40u) == 0u) {
            // RFC 7541 §4.2: dynamic table size updates MUST occur only at the
            // beginning of a header block, before any header field.
            if (fields != 0) return false;
            i64 size = 0;
            if (!read_integer(slot, 5, &size) || size > range_int{dyn.hard_max}.value() ||
                !dyn_set_max_size(dyn, size))
                return false;
            continue;
        }
        const bool incremental = (byte & 0x40u) != 0u;
        i64 index = 0;
        if (!read_integer(slot, incremental ? 6 : 4, &index)) return false;
        Str name, value;
        if (index == 0) {
            if (!read_literal(&name)) return false;
        } else if (!resolve_name(dyn, index, &name)) {
            return false;
        }
        if (!read_literal(&value)) return false;
        if (incremental) {
            // An indexed name may alias dyn.buf. Preserve it before eviction.
            if (index != 0) {
                WireLength length;
                const auto start = used;
                if (!length.try_set(name.len.value()) || start + length > out_cap ||
                    !used.try_set((start + length).value()))
                    return false;
                u8* dest = out_buf;
                if (length != 0) {
                    WireIndex destination;
                    if (!destination.try_set(start.value())) return false;
                    dest = out_buf + destination.index();
                    __builtin_memcpy(dest, name.ptr, length.to_u64());
                } else if (out_buf) {
                    dest = out_buf + start.index();
                }
                name = {reinterpret_cast<const char*>(dest), length};
            }
            if (!dyn_add(dyn, name, value)) return false;
        }
        if (!append(name, value)) return false;
    }
    *count = fields.value();
    return true;
}

namespace {
[[nodiscard]] i64 encode_literal(u8* out, i64 index, bool incremental, Str name, Str value) {
    IntegerBytes prefix;
    if (!prefix.try_set(encode_integer(out, index, incremental ? 6 : 4, incremental ? 0x40 : 0)))
        return -1;
    // Each literal can occupy its entire 32-bit length plus six prefix bytes.
    using StringBytes = range_int<0, UINT32_MAX + 7LL>;
    StringBytes name_bytes, value_bytes;
    if (index == 0 &&
        (!name_bytes.try_set(encode_string(
             out + prefix.index(), reinterpret_cast<const u8*>(name.ptr), name.len.value())) ||
         name_bytes == 0))
        return -1;
    const auto offset = prefix + name_bytes;
    if (!value_bytes.try_set(encode_string(
            out + offset.index(), reinterpret_cast<const u8*>(value.ptr), value.len.value())) ||
        value_bytes == 0)
        return -1;
    return (offset + value_bytes).value();
}
}  // namespace

[[nodiscard]] i64 encode_header(u8* out, Str name, Str value) {
    if (!out || !valid_str_carrier(name) || !valid_str_carrier(value) ||
        name.len.value() > range_constant<UINT32_MAX>().value() ||
        value.len.value() > range_constant<UINT32_MAX>().value())
        return -1;
    const i64 kFull = static_find_full(name, value);
    if (kFull > 0) return encode_integer(out, kFull, 7, 0x80);

    return encode_literal(out, static_find_name(name), false, name, value);
}

[[nodiscard]] i64 Encoder::encode(u8* out, Str name, Str value) {
    if (!out || !valid_str_carrier(name) || !valid_str_carrier(value) ||
        name.len.value() > range_constant<UINT32_MAX>().value() ||
        value.len.value() > range_constant<UINT32_MAX>().value())
        return -1;
    // Exact (name,value) match → Indexed Header Field (§6.1, 1 byte for small
    // indices). Check the dynamic table first: in steady state most fields hit
    // it, and it is far smaller than the 61-entry static table, so this skips
    // the static scan on the common path. Either index is valid per §2.3.3.
    const i64 kDynFull = dyn_find_full(dyn, name, value);
    if (kDynFull > 0) return encode_integer(out, kDynFull, 7, 0x80);
    const i64 kStaticFull = static_find_full(name, value);
    if (kStaticFull > 0) return encode_integer(out, kStaticFull, 7, 0x80);

    // Otherwise Literal with Incremental Indexing (§6.2.1, 6-bit name index)
    // and add the field so the next occurrence indexes to 1 byte.
    i64 nidx = static_find_name(name);
    if (nidx == 0) nidx = dyn_find_name(dyn, name);
    const i64 encoded = encode_literal(out, nidx, true, name, value);
    if (encoded < 0) return -1;
    // Index resolution above used the pre-add table — the same order the peer's
    // decoder sees — so adding now keeps both tables in sync.
    if (!dyn_add(dyn, name, value)) return -1;
    return encoded;
}

// React to the peer's advertised SETTINGS_HEADER_TABLE_SIZE (RFC 7541 §4.2).
//
// The table size we may index against is min(peer's advertised maximum, our own
// fixed dynamic-table buffer DynamicTable::kHardCap). Using less than the peer
// allows is always legal, so a peer offering more than kHardCap (e.g. browsers
// advertise 64KiB) simply leaves us at our budget — a no-op, since we start
// there. The case that *must* act is a peer advertising less than our current
// limit: we shrink to match (evicting entries that no longer fit) and arm a §6.3
// dynamic table size update so the next header block tells the peer's decoder the
// new size in lockstep. Without that the two tables desync and decoding breaks.
[[nodiscard]] bool Encoder::set_table_size(i64 settings_max) {
    range_int<0, UINT32_MAX + 1LL> bounded_settings;
    if (!bounded_settings.try_set(settings_max)) return false;
    constexpr auto kCap =
        range_int<DynamicTable::kHardCap, __int128_t{DynamicTable::kHardCap} + 1>{};
    const auto size = bounded_settings.min(kCap);
    const i32 next = size.to<i32>();
    // The size currently in effect for the peer's decoder is the final pending
    // value if one is armed, else our live table limit. No net change → nothing
    // to do (avoids spurious size updates on duplicate SETTINGS).
    const i64 kCurrent =
        pending_size_update >= 0 ? pending_size_update : range_int{dyn.max_size}.template to<i64>();
    if (next == kCurrent) return true;
    if (!dyn_set_max_size(dyn, size.value())) return false;
    // A shrink-then-grow between header blocks must signal the minimum first
    // so the decoder evicts identically (§4.2).
    if (pending_size_update < 0 || next < pending_min_size) pending_min_size = next;
    pending_size_update = next;
    return true;
}

[[nodiscard]] i64 Encoder::emit_pending_size_update(u8* out) {
    if (pending_size_update < 0) return 0;
    // §6.3 dynamic table size update: pattern 001 (0x20) + 5-bit prefix integer.
    // Signal the smallest size reached first (so the decoder evicts identically),
    // then the final size when it differs.
    const auto final_size = range_int(pending_size_update).max(range_int<0, 1>{});
    range_int<0, 7> first;
    if (pending_min_size >= 0 && pending_min_size != pending_size_update) {
        const auto minimum_size = range_int(pending_min_size).max(range_int<0, 1>{});
        if (!first.try_set(encode_integer(out, minimum_size.value(), 5, 0x20))) return 0;
    }
    range_int<0, 7> final;
    if (!final.try_set(encode_integer(out + first.index(), final_size.value(), 5, 0x20))) return 0;
    pending_size_update = -1;
    pending_min_size = -1;
    // A 32-bit prefix integer uses at most six octets, including its first byte.
    constexpr auto kMaxPair = range_int<12, 13>{};
    return (first + final).min(kMaxPair).value();
}

}  // namespace rut::hpack
