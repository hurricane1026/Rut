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
