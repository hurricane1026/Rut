#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

[[nodiscard]] inline constexpr char last_decimal_digit(u64 value) {
    static constexpr char kDigits[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
    return bounded_remainder<10>(value).at(kDigits);
}

inline constexpr u32 kFormatIntegerBufferSize = [] {
    u32 size = 1;  // Minus sign.
    for (i64 value = INT64_MIN; value != 0; value /= 10) ++size;
    return size;
}();

inline constexpr i64 kWideFormatIntegerBufferSize = 40;

[[nodiscard]] inline Str format_integer_wide(__int128 value,
                                             char (&buffer)[kWideFormatIntegerBufferSize]) {
    const bool negative = value < 0;
    __uint128_t magnitude = value;
    if (negative) {
        magnitude = -(value + 1);
        if (add_overflow(magnitude, __uint128_t{1}, &magnitude)) return {};
    }
    char* cursor = buffer + sizeof(buffer);
    do {
        *--cursor = "0123456789"[magnitude % 10];
        magnitude /= 10;
    } while (magnitude != 0);
    if (negative) *--cursor = '-';
    StrLength length;
    if (!length.try_set(buffer + sizeof(buffer) - cursor)) return {};
    return {cursor, length};
}

// Canonical signed decimal into caller-owned scratch: no allocation, NUL or
// padding. The returned view occupies the tail of the buffer.
[[nodiscard]] inline Str format_integer(i64 value, char (&buffer)[kFormatIntegerBufferSize]) {
    struct DecimalPairs {
        char digits[100][2];
    };
    static constexpr auto kPairs = [] {
        DecimalPairs pairs{};
        for (u32 i = 0; i < 100; ++i) {
            pairs.digits[i][0] = last_decimal_digit(i / 10);
            pairs.digits[i][1] = last_decimal_digit(i);
        }
        return pairs;
    }();
    const bool kNegative = value < 0;
    // Unsigned negation also gives the exact magnitude of INT64_MIN.
    const u64 bits = value;  // Conversion to unsigned is modulo 2^64.
    u64 magnitude = kNegative ? wrapping_sub(u64{0}, bits) : bits;
    char* cursor = buffer + sizeof(buffer);
    auto append_pair = [&] {
        const auto& pair = bounded_remainder<100>(magnitude).at(kPairs.digits);
        cursor -= sizeof(pair);
        __builtin_memcpy(cursor, pair, sizeof(pair));
    };
    while (magnitude >= 100) {
        append_pair();
        magnitude /= 100;
    }
    if (magnitude >= 10)
        append_pair();
    else
        *--cursor = last_decimal_digit(magnitude);
    if (kNegative) *--cursor = '-';
    StrLength length;
    if (!length.try_set(buffer + sizeof(buffer) - cursor)) return {};
    return {cursor, length};
}

}  // namespace rut
