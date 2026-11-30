#include "rut/common/checked_arithmetic.h"

using namespace rut;
extern "C" {
bool compare_checked_add(long long left, long long right, long long* out) {
#ifdef RUT_USE_RANGE_INT
    return add_overflow(left, right, out);
#else
    return __builtin_add_overflow(left, right, out);
#endif
}

bool compare_checked_subtract(unsigned long long left, unsigned long long right, unsigned long long* out) {
#ifdef RUT_USE_RANGE_INT
    return sub_overflow(left, right, out);
#else
    return __builtin_sub_overflow(left, right, out);
#endif
}

bool compare_checked_multiply(int left, int right, int* out) {
#ifdef RUT_USE_RANGE_INT
    return mul_overflow(left, right, out);
#else
    return __builtin_mul_overflow(left, right, out);
#endif
}

unsigned int compare_wrapping_add(unsigned int left, unsigned int right) {
#ifdef RUT_USE_RANGE_INT
    return wrapping_add(left, right);
#else
    return left + right;
#endif
}

unsigned long long compare_wrapping_sub(unsigned long long left, unsigned long long right) {
#ifdef RUT_USE_RANGE_INT
    return wrapping_sub(left, right);
#else
    return left - right;
#endif
}

unsigned long long compare_wrapping_multiply(unsigned long long left, unsigned long long right) {
#ifdef RUT_USE_RANGE_INT
    return wrapping_mul(left, right);
#else
    return left * right;
#endif
}

}  // extern "C"
