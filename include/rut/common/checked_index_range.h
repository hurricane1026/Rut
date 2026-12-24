#pragma once

#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "safecpp/checked_index_range.h"

namespace rut {

using ::safecpp::checked_index_range;

// Dynamic starts can equal or exceed the loop limit. Preserve the empty
// iteration case while checking that the cursor itself is representable.
template <__int128_t End = kI64ExclusiveEnd, typename T>
[[nodiscard]] constexpr range_int<0, End> checked_loop_start(T start) {
    range_int<0, End> cursor;
    if (!cursor.try_set(start)) RUT_TRAP("loop start outside cursor range");
    return cursor;
}

}  // namespace rut
