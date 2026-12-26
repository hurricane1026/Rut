#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/modular_int.h"
#include "safecpp/range_int.h"
#include "test.h"

namespace rut::test {

[[nodiscard]] inline uint8_t test_pattern_byte(uint64_t index,
                                               uint64_t multiplier,
                                               uint64_t increment = 0) {
    using Bits = safecpp::ModularBits<uint64_t>;
    const auto value = Bits{index} * Bits{multiplier} + Bits{increment};
    return checked_test_integer<uint8_t>((value & Bits{UINT8_MAX}).bits());
}

template <typename Integer>
[[nodiscard]] Integer checked_test_byte_distance(const void* end, const void* begin) {
    if (!end || !begin) test_arithmetic_failure();
    return checked_test_difference<Integer>(reinterpret_cast<uintptr_t>(end),
                                            reinterpret_cast<uintptr_t>(begin));
}

template <typename Integer>
void write_test_little_endian(Integer value, unsigned char (&bytes)[sizeof(Integer)]) {
    for (unsigned char& byte : bytes) {
        byte = checked_test_integer<unsigned char>(value & UINT8_MAX);
        if constexpr (sizeof(Integer) > 1)
            value = safecpp::shift_right_bits<8>(value);
        else
            value = 0;
    }
}

template <typename Integer, typename Position>
[[nodiscard]] Integer test_bit(Position position) {
    safecpp::range_int<0, sizeof(Integer) * __CHAR_BIT__> shift;
    if (!shift.try_set(position)) test_arithmetic_failure();
    return safecpp::ModularBits<Integer>{1}.shift_left(shift).bits();
}

template <typename Byte, size_t Capacity, typename Count>
Byte& append_test_byte(Byte (&buffer)[Capacity], Count& used) {
    safecpp::range_int<0, Capacity> index;
    if (!index.try_set(used) || !safecpp::try_add_to(&used, 1)) test_arithmetic_failure();
    return index.at(buffer);
}

template <typename Byte, size_t Capacity, typename Count>
void append_test_bytes(Byte (&buffer)[Capacity], Count& used, const void* bytes, size_t length) {
    size_t start = 0;
    Count end = 0;
    safecpp::range_int<0, __int128_t{Capacity} + 1> admitted_end;
    if (safecpp::add_overflow(used, 0, &start) || safecpp::add_overflow(used, length, &end) ||
        !admitted_end.try_set(end))
        test_arithmetic_failure();
    if (length != 0) __builtin_memcpy(buffer + start, bytes, length);
    used = end;
}

template <size_t Capacity, typename Offset, typename Encoder, typename... Args>
void append_test_frame(uint8_t (&buffer)[Capacity], Offset& used, Encoder encode, Args... args) {
    size_t start = 0;
    safecpp::i64 capacity = 0;
    if (safecpp::add_overflow(used, 0, &start) ||
        safecpp::sub_overflow(Capacity, start, &capacity) || capacity < 0)
        test_arithmetic_failure();
    const auto written = encode(buffer + start, capacity, args...);
    if (written <= 0 || written > capacity || !safecpp::try_add_to(&used, written))
        test_arithmetic_failure();
}

}  // namespace rut::test
