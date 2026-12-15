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
    range_int<1, 21> size;
    auto value = range_int<INT64_MIN, 1>::constant<INT64_MIN>();
    for (; value != 0;) {
        const auto next_size = size + range_constant<1>();
        if (!size.try_set(next_size.value())) return u32{0};
        const auto quotient = value.divided_by<10>();
        if (!value.try_set(quotient.value())) return u32{0};
    }
    return size.to<u32>();
}();

inline constexpr i64 kWideFormatIntegerBufferSize = 40;

// Canonical unsigned decimal into caller-owned scratch. The returned view occupies the
// tail of the twenty-byte buffer and covers the complete u64 domain.
[[nodiscard]] inline Str format_unsigned_integer(u64 value,
                                                 char (&buffer)[kFormatIntegerBufferSize]) {
    range_int<0, kFormatIntegerBufferSize + 1> cursor = range_constant<kFormatIntegerBufferSize>();
    auto write_digit = [&](u64 number) {
        range_int<1, kFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) RUT_TRAP("u64 formatter cursor escaped its range");
        const auto next = body - range_constant<1>();
        range_int<0, kFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) RUT_TRAP("u64 formatter cursor update failed");
        next.at(buffer) = last_decimal_digit(number);
        cursor = next_cursor;
    };
    write_digit(value);
    auto quotient = bounded_quotient<10>(value);
    while (quotient != 0) {
        write_digit(quotient.to_u64());
        const auto next = quotient.divided_by<10>();
        if (!quotient.try_set(next.value())) RUT_TRAP("u64 formatter quotient escaped its range");
    }
    const auto end = range_constant<kFormatIntegerBufferSize>();
    StrLength length;
    if (!length.try_set((end - cursor).value()))
        RUT_TRAP("u64 formatter produced an invalid nonempty length");
    return {buffer + cursor.index(), length};
}

[[nodiscard]] inline Str format_integer_wide(__int128 value,
                                             char (&buffer)[kWideFormatIntegerBufferSize]) {
    const bool negative = value < 0;
    __uint128_t magnitude = value;
    if (negative) {
        magnitude = -(value + 1);
        if (add_overflow(magnitude, __uint128_t{1}, &magnitude)) return {};
    }
    range_int<0, kWideFormatIntegerBufferSize + 1> cursor;
    if (!cursor.try_set(sizeof(buffer))) return {};
    do {
        range_int<0, 10> digit;
        if (!digit.try_set(static_cast<u64>(magnitude % 10))) return {};
        range_int<1, kWideFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return {};
        const auto next = body - range_constant<1>();
        range_int<0, kWideFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) return {};
        next.at(buffer) = "0123456789"[digit.index()];
        cursor = next_cursor;
        magnitude /= 10;
    } while (magnitude != 0);
    if (negative) {
        range_int<1, kWideFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return {};
        const auto next = body - range_constant<1>();
        range_int<0, kWideFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) return {};
        next.at(buffer) = '-';
        cursor = next_cursor;
    }
    StrLength length;
    range_int<0, kWideFormatIntegerBufferSize + 1> end;
    if (!end.try_set(sizeof(buffer)) || !length.try_set((end - cursor).value())) return {};
    return {buffer + cursor.index(), length};
}

// Canonical signed decimal into caller-owned scratch: no allocation, NUL or
// padding. The returned view occupies the tail of the buffer.
[[nodiscard]] inline Str format_integer(i64 value, char (&buffer)[kFormatIntegerBufferSize]) {
    struct DecimalPairs {
        char digits[100][2];
    };
    static constexpr auto kPairs = [] {
        DecimalPairs pairs{};
        range_int<0, 100> i;
        while (i.value() < 100) {
            const auto tens = i.divided_by<10>();
            pairs.digits[i.index()][0] = last_decimal_digit(tens.to_u64());
            pairs.digits[i.index()][1] = last_decimal_digit(i.to_u64());
            const auto next = i + range_constant<1>();
            if (next.value() == 100) break;
            if (!i.try_set(next.value())) return pairs;
        }
        return pairs;
    }();
    const bool kNegative = value < 0;
    // Unsigned negation also gives the exact magnitude of INT64_MIN.
    const u64 bits = value;  // Conversion to unsigned is modulo 2^64.
    const u64 magnitude = kNegative ? wrapping_sub(u64{0}, bits) : bits;
    range_int<0, kFormatIntegerBufferSize + 1> cursor;
    if (!cursor.try_set(sizeof(buffer))) return {};
    auto append_pair = [&](range_int<0, 100> remainder) {
        const auto& pair = remainder.at(kPairs.digits);
        range_int<2, kFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return false;
        const auto next = body - range_constant<2>();
        range_int<0, kFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) return false;
        __builtin_memcpy(&next.at(buffer), pair, sizeof(pair));
        cursor = next_cursor;
        return true;
    };
    range_int<0, 100> leading;
    if (magnitude >= 100) {
        if (!append_pair(bounded_remainder<100>(magnitude))) return {};
        auto quotient = bounded_quotient<100>(magnitude);
        while (quotient >= 100) {
            if (!append_pair(bounded_remainder<100>(quotient.to_u64()))) return {};
            const auto next = quotient.divided_by<100>();
            if (!quotient.try_set(next.value())) return {};
        }
        if (!leading.try_set(quotient.value())) return {};
    } else {
        leading = bounded_remainder<100>(magnitude);
    }
    if (leading >= 10) {
        if (!append_pair(leading)) return {};
    } else {
        range_int<1, kFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return {};
        const auto next = body - range_constant<1>();
        range_int<0, kFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) return {};
        next.at(buffer) = last_decimal_digit(leading.to_u64());
        cursor = next_cursor;
    }
    if (kNegative) {
        range_int<1, kFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return {};
        const auto next = body - range_constant<1>();
        range_int<0, kFormatIntegerBufferSize + 1> next_cursor;
        if (!next_cursor.try_set(next.value())) return {};
        next.at(buffer) = '-';
        cursor = next_cursor;
    }
    StrLength length;
    range_int<0, kFormatIntegerBufferSize + 1> end;
    if (!end.try_set(sizeof(buffer)) || !length.try_set((end - cursor).value())) return {};
    return {buffer + cursor.index(), length};
}

}  // namespace rut
