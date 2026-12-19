#pragma once

#include "rut/common/range_int.h"

namespace rut {

// Publish a signed value only if its magnitude and sign are representable.
[[nodiscard]] constexpr bool try_signed_magnitude(u64 magnitude, bool negative, i64* out) {
    range_int<0> value;
    if (value.try_set(magnitude)) {
        *out = negative ? (range_constant<0>() - value).value() : value.value();
        return true;
    }
    if (!negative || magnitude != (u64{1} << 63u)) return false;
    *out = INT64_MIN;
    return true;
}

}  // namespace rut
