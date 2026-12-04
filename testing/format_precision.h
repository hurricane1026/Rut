#pragma once

#include "rut/common/trap.h"
#include "rut/common/types.h"

namespace rut::test {
// printf's dynamic precision is an int. Reject an unrepresentable test view.
[[nodiscard]] inline int format_precision(i64 value) {
    range_int<0, __int128_t{__INT_MAX__} + 1> length;
    if (!length.try_set(value)) RUT_TRAP("test format precision out of range");
    return length.to<int>();
}
}  // namespace rut::test
