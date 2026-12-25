#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/trap.h"

namespace rut {

// Callers enforce their recursion limit before requesting the next depth.
// Preserve the declared counter type and reject an unrepresentable successor.
template <typename T>
[[nodiscard]] constexpr T next_recursion_depth(T depth) {
    if (!try_add_to(&depth, 1)) RUT_TRAP("compiler recursion depth overflow");
    return depth;
}

}  // namespace rut
