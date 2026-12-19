#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
inline constexpr u32 kUuidTextLength = 36;
inline constexpr u32 kUuidRequestBudget = 256 * 1024;

// The OS reader must return exactly 16 bytes. A short read or failure never
// publishes a partial UUID. Reader injection keeps failure/vector tests local.
template <typename ReadEntropy>
bool generate_uuid(char (&out)[kUuidTextLength], ReadEntropy read_entropy) {
    constexpr i64 kEntropyBytes = 16;
    u8 bytes[kEntropyBytes]{};
    const auto entropy_result = read_entropy(bytes, sizeof(bytes));
    if (entropy_result != kEntropyBytes) return false;
    // RFC 9562 UUID v4: 122 random bits, version 4, RFC variant 10xx.
    bytes[6] = (bounded_remainder<16>(bytes[6]) + range_constant<0x40>()).to<u8>();
    bytes[8] = (bounded_remainder<64>(bytes[8]) + range_constant<0x80>()).to<u8>();
    constexpr char kHex[] = "0123456789abcdef";
    using EntropyIndex = range_int<0, kEntropyBytes>;
    using OutputIndex = range_int<0, kUuidTextLength>;
    using HexIndex = range_int<0, 16>;
    EntropyIndex input_index;
    OutputIndex output_index;
    const auto write_hex = [&](HexIndex nibble, bool last) {
        out[output_index.index()] = nibble.at(kHex);
        if (last) return true;
        const auto next_output = output_index + range_constant<1>();
        return output_index.try_set(next_output.value());
    };
    while (input_index < kEntropyBytes) {
        if (input_index == 4 || input_index == 6 || input_index == 8 || input_index == 10) {
            out[output_index.index()] = '-';
            if (!output_index.try_set((output_index + range_constant<1>()).value())) return false;
        }
        const u8 byte = bytes[input_index.index()];
        if (!write_hex(range_int{byte}.divided_by<16>(), false)) return false;
        if (!write_hex(bounded_remainder<16>(byte), input_index == 15)) return false;
        const auto next_input = input_index + range_constant<1>();
        if (next_input.value() == kEntropyBytes) break;
        if (!input_index.try_set(next_input.value())) return false;
    }
    return true;
}
}  // namespace rut
