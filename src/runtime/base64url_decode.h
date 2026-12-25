#pragma once
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"
namespace rut::base64url_internal {
constexpr i64 kBase64InputLimit = 3LL * json::kMaxBytes;
[[nodiscard]] inline bool decode(Str in, char* out, i64 capacity, i64* result_length) {
    if (!result_length) return false;
    *result_length = 0;
    if (capacity < 0 || (capacity && !out)) return false;
    range_int<0, kBase64InputLimit + 1> length;
    range_int<0, __int128_t{kBase64InputLimit} + 1> input_size;
    if (!input_size.try_set(in.len.value()) || (in.len.value() != 0 && in.ptr == nullptr) ||
        remainder_const<4>(in.len.value()) == 1)
        return false;
    const i64 input_len = input_size.value();
    range_int<0, __int128_t{UINT32_MAX} + 1> accumulator;
    range_int<0, 8> bits;
    for (::safecpp::range_int<0> i; i < input_len; ++i) {
        const char c = in.ptr[i.index()];
        range_int<0, 64> value;
        const i64 ch = range_int{c}.value();
        range_int<'A', 'Z' + 1> upper;
        range_int<'a', 'z' + 1> lower;
        range_int<'0', '9' + 1> digit;
        if (upper.try_set(ch))
            value = (upper - range_constant<'A'>());
        else if (lower.try_set(ch))
            value = (lower - range_constant<'a'>() + range_constant<26>());
        else if (digit.try_set(ch))
            value = (digit - range_constant<'0'>() + range_constant<52>());
        else if (c == '-')
            value = range_constant<62>();
        else if (c == '_')
            value = range_constant<63>();
        else
            return false;
        accumulator =
            bounded_remainder<(1ULL << 32u)>(accumulator.scaled_by<64>().to_u64() | value.to_u64());
        const auto incoming_bits = bits + range_constant<6>();
        bits = bounded_remainder<8>(incoming_bits.to_u64());
        if (incoming_bits >= 8) {
            if (length == capacity) return false;
            reinterpret_cast<u8*>(out)[(length++).index()] =
                bounded_remainder<256>(bounded_shift_right(accumulator.to_u64(), bits)).to<u8>();
        }
    }
    if (bits == 0) {
        *result_length = length.value();
        return true;
    }
    range_int<0, 8> tail_bits;
    if (!tail_bits.try_set(bits.value())) return false;
    range_int<1, 129> mask_limit;
    if (!mask_limit.try_set(bit_mask_at<u64>(tail_bits))) return false;
    const u32 mask = (mask_limit - range_int<1, 2>{}).to<u32>();
    if ((accumulator.to_u64() & mask) != 0) return false;
    *result_length = length.value();
    return true;
}
}  // namespace rut::base64url_internal
