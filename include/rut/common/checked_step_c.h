#pragma once

#include "rut/common/trap.h"
#include "safecpp/checked_arithmetic_c.h"

#include <stddef.h>
#include <stdint.h>

// For C loops whose bounds guarantee that the terminal value fits.
// Overflow means the loop invariant has been violated.
static inline void rut_advance_index(size_t* cursor) {
    if (SAFECPP_ADD_OVERFLOW(*cursor, 1, cursor)) RUT_TRAP("loop counter overflow");
}

static inline void rut_advance_i64(int64_t* cursor) {
    if (SAFECPP_ADD_OVERFLOW(*cursor, 1, cursor)) RUT_TRAP("loop counter overflow");
}

static inline void rut_retreat_int(int* cursor) {
    if (SAFECPP_SUB_OVERFLOW(*cursor, 1, cursor)) RUT_TRAP("loop counter underflow");
}
