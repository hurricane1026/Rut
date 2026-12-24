#pragma once

// Return nonzero if the mathematical result cannot be represented by *out.
// The builtins evaluate each argument once and write the result bits even
// on overflow. Check the return value before using the result.
#define SAFECPP_ADD_OVERFLOW(left, right, out) __builtin_add_overflow((left), (right), (out))
#define SAFECPP_SUB_OVERFLOW(left, right, out) __builtin_sub_overflow((left), (right), (out))
#define SAFECPP_MUL_OVERFLOW(left, right, out) __builtin_mul_overflow((left), (right), (out))
