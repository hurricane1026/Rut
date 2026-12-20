#pragma once

#include "safecpp/trap.h"

namespace rut::detail {

using ::safecpp::detail::log_and_trap;
#if defined(__STDC_HOSTED__) && __STDC_HOSTED__
using ::safecpp::detail::log_fatal;
#endif

}  // namespace rut::detail

#define RUT_TRAP(...) SAFECPP_TRAP(__VA_ARGS__)
