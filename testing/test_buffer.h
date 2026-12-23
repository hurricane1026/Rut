#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/range_int.h"
#include "test.h"

namespace rut::test {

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
    if (safecpp::add_overflow(used, 0, &start) || safecpp::add_overflow(used, length, &end) ||
        end > Capacity)
        test_arithmetic_failure();
    if (length != 0) __builtin_memcpy(buffer + start, bytes, length);
    used = end;
}

template <size_t Capacity, typename Offset, typename Encoder, typename... Args>
void append_test_frame(uint8_t (&buffer)[Capacity], Offset& used, Encoder encode, Args... args) {
    size_t start = 0;
    uint32_t capacity = 0;
    if (safecpp::add_overflow(used, 0, &start) || safecpp::sub_overflow(Capacity, start, &capacity))
        test_arithmetic_failure();
    const auto written = encode(buffer + start, capacity, args...);
    if (written <= 0 || written > capacity || !safecpp::try_add_to(&used, written))
        test_arithmetic_failure();
}

}  // namespace rut::test
