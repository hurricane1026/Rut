#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
namespace integer_detail {

// Each caller proves that the complete word is inside the supplied view.
[[nodiscard]] inline bool digits8(const char* data, u32* result) {
    u64 word = 0;
    __builtin_memcpy(&word, data, sizeof(word));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    word = __builtin_bswap64(word);
#endif
    constexpr u64 kAsciiZero = 0x3030303030303030ULL;
    const ModularBits<u64> bits{word};
    const ModularBits<u64> ascii_zero{kAsciiZero};
    if (((bits + ModularBits<u64>{0x4646464646464646ULL}) | (bits - ascii_zero)).bits() &
        0x8080808080808080ULL)
        return false;
    // The packed arithmetic intentionally keeps the low bits of each word.
    auto packed_digits = bits - ascii_zero;
    packed_digits = packed_digits * ModularBits<u64>{10} + packed_digits.shift_right<8>();
    constexpr ModularBits<u64> kPairMask{0x000000ff000000ffULL};
    const u64 packed =
        ((packed_digits & kPairMask) * ModularBits<u64>{0x000f424000000064ULL} +
         (packed_digits.shift_right<16>() & kPairMask) * ModularBits<u64>{0x0000271000000001ULL})
            .bits();
    using ResultWord = u32;  // RUT_32BIT: ABI 32-bit packed decimal output matching digits8.
    *result = bounded_quotient<(u64{1} << 32u)>(packed).to<ResultWord>();
    return true;
}

[[nodiscard]] inline bool digits4(const char* data, u32* result) {
    u32 word;
    word = 0;
    __builtin_memcpy(&word, data, sizeof(word));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    word = __builtin_bswap32(word);
#endif
    constexpr u32 kAsciiZero = 0x30303030u;
    using Word = u32;  // RUT_32BIT: ABI 4-byte SWAR digit word loaded from input.
    const ModularBits<Word> bits{word};
    const ModularBits<Word> ascii_zero{kAsciiZero};
    if (((bits + ModularBits<Word>{0x46464646u}) | (bits - ascii_zero)).bits() & 0x80808080u)
        return false;
    auto packed_digits = bits - ascii_zero;
    packed_digits = packed_digits * ModularBits<Word>{10} + packed_digits.shift_right<8>();
    *result = ((packed_digits & ModularBits<Word>{0x00ff00ffu}) * ModularBits<Word>{0x00640001u})
                  .shift_right<16>()
                  .bits();
    return true;
}

struct PortableDigits {
    static constexpr bool kBlock16 = false;
    [[nodiscard]] static bool read8(const char* data, u32* result) { return digits8(data, result); }
};

template <i64 Step>
    requires(Step > 0)
[[nodiscard]] inline bool subtract_length(i64* length) {
    range_int<Step, kI64ExclusiveEnd> remaining;
    if (!remaining.try_set(*length)) return false;
    *length = (remaining - range_int<Step, Step + 1>{}).value();
    return true;
}

}  // namespace integer_detail

// Strict decimal conversion of the entire non-owning span. No allocation,
// terminator, padding, alignment, locale or CPU feature requirements. On failure
// the output is unchanged. Wide selects the signed 64-bit rather than 32-bit range.
template <bool Wide, class Digits = integer_detail::PortableDigits>
[[nodiscard]] inline bool parse_integer(Str text, i64* output) {
    if (!text.ptr || text.len.value() <= 0 || !output) return false;
    const char* data = text.ptr;
    i64 length = text.len.value();
    const bool negative = *data == '-';
    if (negative || *data == '+') {
        ++data;
        if (!integer_detail::subtract_length<1>(&length)) return false;
        if (length == 0) return false;
    }
    u64 number = 0;
    // Protocol fields are commonly short: avoid block setup and range checks
    // when every possible digit sequence already fits in both result types.
    if (length >= 8) {
        if (*data == '0') {
            while (length >= 8) {
                u64 zeros = 0;
                __builtin_memcpy(&zeros, data, sizeof(zeros));
                if (zeros != 0x3030303030303030ULL) break;
                data += 8;
                if (!integer_detail::subtract_length<8>(&length)) return false;
            }
            while (length > 0 && *data == '0') {
                ++data;
                if (!integer_detail::subtract_length<1>(&length)) return false;
            }
        }
        if (length > (Wide ? 19LL : 10LL)) return false;
        if constexpr (Digits::kBlock16) {
            if (length >= 16) {
                u64 block = 0;
                if (!Digits::read16(data, &block)) return false;
                number = block;
                data += 16;
                if (!integer_detail::subtract_length<16>(&length)) return false;
            }
        }
        while (length >= 8) {
            u32 block;
            block = 0;
            if (!Digits::read8(data, &block)) return false;
            number =
                (ModularBits<u64>{number} * ModularBits<u64>{100000000} + ModularBits<u64>{block})
                    .bits();
            data += 8;
            if (!integer_detail::subtract_length<8>(&length)) return false;
        }
        if (length >= 4) {
            u32 block;
            block = 0;
            if (!integer_detail::digits4(data, &block)) return false;
            number = (ModularBits<u64>{number} * ModularBits<u64>{10000} + ModularBits<u64>{block})
                         .bits();
            data += 4;
            if (!integer_detail::subtract_length<4>(&length)) return false;
        }
    }
    while (length > 0) {
        const u8 byte = byte_value(*data++);
        if (byte < '0' || byte > '9') return false;
        // In ASCII the low nibble of a validated digit is its decimal value.
        static_assert('0' == 0x30 && '9' == 0x39);
        number = (ModularBits<u64>{number} * ModularBits<u64>{10} +
                  ModularBits<u64>{bounded_remainder<16>(byte).to_u64()})
                     .bits();
        if (!integer_detail::subtract_length<1>(&length)) return false;
    }
    constexpr u64 kPositiveLimit = Wide ? INT64_MAX : INT32_MAX;
    const u64 limit = (ModularBits<u64>{kPositiveLimit} + ModularBits<u64>{negative}).bits();
    if (number > limit) return false;
    *output = signed_wrapping_value(
        negative ? (ModularBits<u64>{0} - ModularBits<u64>{number}).bits() : number);
    return true;
}

// Compile-time selected runtime entry points. The implementation translation
// unit alone receives ISA flags; callers retain the normal deployment baseline.
[[nodiscard]] bool parse_integer32(Str text, i64* output);
[[nodiscard]] bool parse_integer64(Str text, i64* output);
const char* parse_integer_arch();

}  // namespace rut
