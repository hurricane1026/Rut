#pragma once

#include "safecpp/checked_arithmetic.h"

namespace rut {

using ::safecpp::add_overflow;
using ::safecpp::divide_const;
using ::safecpp::ModularBits;
using ::safecpp::mul_overflow;
using ::safecpp::remainder_const;
using ::safecpp::sub_overflow;
using ::safecpp::TelemetryCounter;
using ::safecpp::try_add_to;
using ::safecpp::try_signed_divide;
using ::safecpp::try_signed_remainder;
using ::safecpp::try_subtract_from;
using ::safecpp::WrapSeq;

// Publish an exact result only on success, including when out aliases an input.
// Callback code can then handle failure without exposing wrapped output bits.
template <typename Left, typename Right, typename Result>
[[nodiscard]] constexpr bool try_sum(Left left, Right right, Result* out) {
    Result value;
    if (add_overflow(left, right, &value)) return false;
    *out = value;
    return true;
}

template <typename Left, typename Right, typename Result>
[[nodiscard]] constexpr bool try_difference(Left left, Right right, Result* out) {
    Result value;
    if (sub_overflow(left, right, &value)) return false;
    *out = value;
    return true;
}

template <typename Left, typename Right, typename Result>
[[nodiscard]] constexpr bool try_product(Left left, Right right, Result* out) {
    Result value;
    if (mul_overflow(left, right, &value)) return false;
    *out = value;
    return true;
}

namespace detail {

using ::safecpp::detail::ModularAccess;
using ::safecpp::detail::WrappingInteger;

}  // namespace detail

}  // namespace rut
