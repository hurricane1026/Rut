#pragma once

#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"

namespace rut {

// Connection identifiers are 24-bit values. The top four values are reserved
// for background wake, cancel, timer, and listener events.
inline constexpr u32 kDefaultConnectionCapacity = 16384;
inline constexpr u32 kMaxConnectionCapacity = 0xFFFFFC;

using ConnectionSlotIndex = range_int<0, kMaxConnectionCapacity>;

// A free or deferred slot must belong to this initialized connection table.
[[nodiscard]] inline ConnectionSlotIndex checked_connection_slot(i64 slot, i64 capacity) {
    ConnectionSlotIndex index;
    if (!index.try_set(slot) || slot >= capacity)
        RUT_TRAP("connection slot outside initialized capacity");
    return index;
}

[[nodiscard]] constexpr bool validate_connection_capacity(i64 capacity) {
    return capacity >= 1 && capacity <= range_int{kMaxConnectionCapacity}.value();
}

template <typename Loop>
constexpr u32 connection_capacity_of(const Loop& loop) {
    if constexpr (requires { loop.connection_capacity; }) {
        return loop.connection_capacity;
    } else {
        return Loop::kMaxConns;
    }
}

}  // namespace rut
