#pragma once

// Return nonzero if the mathematical result cannot be represented by *out.
// The builtins evaluate each argument once and write the result bits even
// on overflow. Check the return value before using the result.
#define SAFECPP_ADD_OVERFLOW(left, right, out) __builtin_add_overflow((left), (right), (out))
#define SAFECPP_SUB_OVERFLOW(left, right, out) __builtin_sub_overflow((left), (right), (out))
#define SAFECPP_MUL_OVERFLOW(left, right, out) __builtin_mul_overflow((left), (right), (out))

#ifndef __cplusplus
#define SAFECPP_SHR_CONST(value, shift)                                                     \
    ({                                                                                      \
        _Static_assert((shift) < sizeof(value) * __CHAR_BIT__, "shift count out of range"); \
        (value) >> (shift);                                                                 \
    })
#define SAFECPP_DIV_CONST(value, divisor)                                          \
    ({                                                                             \
        _Static_assert((divisor) != 0 && !((divisor) < 0 && ((divisor) + 1) == 0), \
                       "divisor must not be 0 or -1");                             \
        (value) / (divisor);                                                       \
    })
#define SAFECPP_REM_CONST(value, divisor)                                          \
    ({                                                                             \
        _Static_assert((divisor) != 0 && !((divisor) < 0 && ((divisor) + 1) == 0), \
                       "divisor must not be 0 or -1");                             \
        (value) % (divisor);                                                       \
    })
#endif
