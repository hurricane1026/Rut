#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/integer_types.h"

// Bootstrap admission for range_int; keep this header independent of range_int.
namespace rut {

// The signed upper bound also proves that the conversion fits in i64.
template <i64 Max = INT64_MAX>
    requires(Max >= 0)
[[nodiscard]] constexpr bool try_u64_to_i64(u64 value, i64* out) {
    if (value > u64{Max}) return false;
    i64 converted;
    if (add_overflow(value, 0LL, &converted)) return false;
    *out = converted;
    return true;
}

}  // namespace rut
