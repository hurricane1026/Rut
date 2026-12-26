#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

[[nodiscard]] inline constexpr char last_decimal_digit(u64 value) {
    static constexpr char kDigits[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
    return bounded_remainder<10>(value).at(kDigits);
}

inline constexpr i64 kFormatIntegerBufferSize = []() -> i64 {
    range_int<1, 21> size;
    auto value = range_int<INT64_MIN, 1>::constant<INT64_MIN>();
    for (; value != 0;) {
        const auto next_size = size + range_constant<1>();
        if (!size.try_set(next_size.value())) return 0;
        const auto quotient = value.divided_by<10>();
        if (!value.try_set(quotient.value())) return 0;
    }
    return size.value();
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
    return {buffer + cursor.min(range_constant<kFormatIntegerBufferSize - 1>()).index(), length};
}

[[nodiscard]] inline bool try_negate_wide(__int128 value, __uint128_t* out) {
    return !sub_overflow(__int128{0}, value, out);
}

[[nodiscard]] inline Str format_integer_wide(__int128 value,
                                             char (&buffer)[kWideFormatIntegerBufferSize]) {
    const bool negative = value < 0;
    __uint128_t magnitude = 0;
    if (negative) {
        if (!try_negate_wide(value, &magnitude)) return {};
    } else if (!try_add_to(&magnitude, value)) {
        return {};
    }
    // Split at fixed decimal boundaries. The top chunk of a signed 128-bit
    // magnitude is at most 170, and each lower chunk fits in 18 digits.
    constexpr i64 kChunkDigits = 18;
    constexpr i64 kChunkBase = 1'000'000'000'000'000'000;
    const __uint128_t upper = divide_const<kChunkBase>(magnitude);
    u64 low_value, middle_value, high_value;
    if (add_overflow(remainder_const<kChunkBase>(magnitude), __uint128_t{0}, &low_value) ||
        add_overflow(remainder_const<kChunkBase>(upper), __uint128_t{0}, &middle_value) ||
        add_overflow(divide_const<kChunkBase>(upper), __uint128_t{0}, &high_value))
        return {};
    range_int<0, kChunkBase> low, middle;
    range_int<0, 171> high;
    if (!low.try_set(low_value) || !middle.try_set(middle_value) || !high.try_set(high_value))
        return {};

    constexpr auto kEnd = range_constant<kWideFormatIntegerBufferSize>();
    range_int<0, kWideFormatIntegerBufferSize + 1> cursor = kEnd;
    auto write_chunk = [&](u64 chunk, bool padded) {
        char scratch[kFormatIntegerBufferSize];
        const Str text = format_unsigned_integer(chunk, scratch);
        using ChunkWidth = range_int<1, kChunkDigits + 1>;
        ChunkWidth digits;
        if (!digits.try_set(text.len.value())) return false;
        const ChunkWidth width = padded ? ChunkWidth{range_constant<kChunkDigits>()} : digits;
        if (width > cursor.value()) return false;
        range_int<0, kChunkDigits> padding;
        range_int<0, kWideFormatIntegerBufferSize> start, digits_start;
        if (!padding.try_set((width - digits).value()) ||
            !start.try_set((cursor - width).value()) ||
            !digits_start.try_set((start + padding).value()))
            return false;
        __builtin_memset(&start.at(buffer), '0', padding.to_u64());
        __builtin_memcpy(&digits_start.at(buffer), text.ptr, digits.to_u64());
        cursor = start;
        return true;
    };
    const bool has_upper = high != 0 || middle != 0;
    if (!write_chunk(low.to_u64(), has_upper) ||
        (has_upper && !write_chunk(middle.to_u64(), high != 0)) ||
        (high != 0 && !write_chunk(high.to_u64(), false)))
        return {};
    if (negative) {
        range_int<1, kWideFormatIntegerBufferSize + 1> body;
        if (!body.try_set(cursor.value())) return {};
        const auto next = body - range_constant<1>();
        next.at(buffer) = '-';
        cursor = next;
    }
    StrLength length;
    if (!length.try_set((kEnd - cursor).value())) return {};
    return {buffer + cursor.min(range_constant<kWideFormatIntegerBufferSize - 1>()).index(),
            length};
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
    // Compute magnitude in signed range so INT64_MIN never narrows or wraps via signed conversion.
    range_int<0> nonneg;
    if (kNegative) {
        range_int<INT64_MIN, 0> neg;
        if (!neg.try_set(value) || !nonneg.try_set((range_constant<-1>() - neg).value())) return {};
    } else if (!nonneg.try_set(value)) {
        return {};
    }
    const u64 magnitude = kNegative
                              ? (ModularBits<u64>{nonneg.to_u64()} + ModularBits<u64>{1}).bits()
                              : nonneg.to_u64();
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
    return {buffer + cursor.min(range_constant<kFormatIntegerBufferSize - 1>()).index(), length};
}

}  // namespace rut
