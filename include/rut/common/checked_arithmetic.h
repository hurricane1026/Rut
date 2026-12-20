#pragma once

#include "safecpp/checked_arithmetic.h"

namespace rut {

using ::safecpp::add_overflow;
using ::safecpp::ModularBits;
using ::safecpp::mul_overflow;
using ::safecpp::sub_overflow;
using ::safecpp::TelemetryCounter;
using ::safecpp::try_add_to;
using ::safecpp::try_subtract_from;
using ::safecpp::WrapSeq;

namespace detail {

using ::safecpp::detail::ModularAccess;
using ::safecpp::detail::WrappingInteger;

}  // namespace detail

}  // namespace rut
