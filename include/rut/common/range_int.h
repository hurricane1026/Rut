#pragma once

#include "rut/common/integer_conversion_base.h"
#include "rut/common/trap.h"
#include "safecpp/range_int.h"

namespace rut {

using ::safecpp::align_up;
using ::safecpp::bounded_quotient;
using ::safecpp::bounded_remainder;
using ::safecpp::kI64ExclusiveEnd;
using ::safecpp::range_constant;
using ::safecpp::range_int;
using ::safecpp::signed_wrapping_value;

// IDs use zero as an absent value. Callers validate the table-specific
// upper bound before converting a present ID to a zero-based subscript.
template <typename T>
[[nodiscard]] constexpr i64 one_based_index(T id) {
    range_int<1, kI64ExclusiveEnd> present;
    if (!present.try_set(id)) RUT_TRAP("invalid one-based ID");
    return (present - range_constant<1>()).index();
}

namespace detail {

using ::safecpp::detail::kRangeProof;
using ::safecpp::detail::kRangeSourceBegin;
using ::safecpp::detail::kRangeSourceEnd;
using ::safecpp::detail::kRangeSourceSigned;
using ::safecpp::detail::ProductRange;
using ::safecpp::detail::RangeProof;
using ::safecpp::detail::RangeProofAccessor;
using ::safecpp::detail::RangeSetSource;
using ::safecpp::detail::RangeSource;
using ::safecpp::detail::SignedAbiInteger;
using ::safecpp::detail::UnsignedAbiInteger;

}  // namespace detail

}  // namespace rut

#include "rut/common/modular_int.h"
