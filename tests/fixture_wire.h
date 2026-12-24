#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/types.h"
#include <vector>

namespace rut::test {

using FixtureWireWord = u32;  // RUT_32BIT: PROTOCOL Four-byte little-endian fixture field.

template <typename Integer>
[[nodiscard]] Integer fixture_little_endian(Integer value) {
    static_assert(__is_same(Integer, u16) || __is_same(Integer, FixtureWireWord) ||
                  __is_same(Integer, u64));
    if constexpr (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) {
        return value;
    } else if constexpr (__is_same(Integer, u16)) {
        return __builtin_bswap16(value);
    } else if constexpr (__is_same(Integer, FixtureWireWord)) {
        return __builtin_bswap32(value);
    } else {
        return __builtin_bswap64(value);
    }
}

template <typename Integer>
void append_fixture_integer(std::vector<unsigned char>& bytes, Integer value) {
    const Integer wire = fixture_little_endian(value);
    unsigned char encoded[sizeof(wire)];
    __builtin_memcpy(encoded, &wire, sizeof(wire));
    bytes.insert(bytes.end(), encoded, encoded + sizeof(encoded));
}

template <typename Integer>
[[nodiscard]] bool read_fixture_integer(const unsigned char* bytes,
                                        size_t length,
                                        size_t& offset,
                                        Integer& value) {
    size_t end = 0;
    if (add_overflow(offset, sizeof(Integer), &end) || end > length) return false;
    Integer wire{};
    __builtin_memcpy(&wire, bytes + offset, sizeof(wire));
    value = fixture_little_endian(wire);
    offset = end;
    return true;
}

}  // namespace rut::test
