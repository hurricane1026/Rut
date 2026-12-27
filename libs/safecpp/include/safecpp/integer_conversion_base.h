#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_types.h"

// Bootstrap admission for range_int; keep this header independent of range_int.
namespace safecpp {

// The signed upper bound also proves that the conversion fits in i64.
#if defined(__cpp_concepts) && __cpp_concepts >= 201907L
template <i64 Max = INT64_MAX>
    requires(Max >= 0)
#else
template <i64 Max = INT64_MAX, typename = typename detail::enable_if<(Max >= 0)>::type>
#endif
SAFECPP_NODISCARD constexpr bool try_u64_to_i64(u64 value, i64* out) {
    if (value > u64{Max}) return false;
    i64 converted = 0;
    if (add_overflow(value, 0LL, &converted)) return false;
    *out = converted;
    return true;
}

}  // namespace safecpp
