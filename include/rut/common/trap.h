#pragma once

#ifdef __cplusplus
#include "safecpp/trap.h"

namespace rut::detail {

using ::safecpp::detail::log_and_trap;
#if defined(__STDC_HOSTED__) && __STDC_HOSTED__
using ::safecpp::detail::log_fatal;
#endif

}  // namespace rut::detail

#define RUT_TRAP(...) SAFECPP_TRAP(__VA_ARGS__)
#else
#include <stdio.h>

// The C-only libraries cannot link the C++ SafeCpp diagnostics.
#define RUT_TRAP(message)                                                   \
    do {                                                                    \
        fprintf(stderr, "rut: %s:%d: %s\n", __FILE__, __LINE__, (message)); \
        fflush(stderr);                                                     \
        __builtin_trap();                                                   \
    } while (0)
#endif
