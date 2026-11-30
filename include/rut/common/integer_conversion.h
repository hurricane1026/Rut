#pragma once

#include "rut/common/types.h"

namespace rut {

// The signed upper bound also proves that the conversion fits in i64.
template <i64 Max = INT64_MAX>
    requires(Max >= 0)
[[nodiscard]] constexpr bool try_u64_to_i64(u64 value, i64* out) {
    if (value > u64{Max}) return false;
    *out = static_cast<i64>(value);
    return true;
}

}  // namespace rut
