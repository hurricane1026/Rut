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
using HandlerGeneration = range_int<0, UINT32_MAX + 1LL>;
using LiveHandlerGeneration = range_int<1, UINT32_MAX + 1LL>;

[[nodiscard]] constexpr bool try_next_handler_generation(HandlerGeneration current,
                                                         LiveHandlerGeneration& next) {
    return next.try_set_at_most(current + range_constant<1>(), range_constant<UINT32_MAX>());
}

// A free or deferred slot must belong to this initialized connection table.
[[nodiscard]] inline ConnectionSlotIndex checked_connection_slot(i64 slot, i64 capacity) {
    ConnectionSlotIndex index;
    if (!index.try_set(slot) || slot >= capacity)
        RUT_TRAP("connection slot outside initialized capacity");
    return index;
}

using ConnectionSlotCount = range_int<0, __int128_t{kMaxConnectionCapacity} + 1>;

[[nodiscard]] inline ConnectionSlotCount checked_connection_count(i64 count, i64 capacity) {
    ConnectionSlotCount limit;
    ConnectionSlotCount admitted;
    if (!limit.try_set(capacity) || !admitted.try_set(count) || admitted > limit.value())
        RUT_TRAP("connection count outside initialized capacity");
    return admitted;
}

[[nodiscard]] inline ConnectionSlotCount advance_connection_count(ConnectionSlotCount count,
                                                                  ConnectionSlotCount limit) {
    ConnectionSlotCount next;
    if (!next.try_set_at_most(count + range_constant<1>(), limit))
        RUT_TRAP("connection count exceeds capacity");
    return next;
}

[[nodiscard]] inline ConnectionSlotCount active_connection_count(ConnectionSlotCount capacity,
                                                                 ConnectionSlotCount available,
                                                                 ConnectionSlotCount retired) {
    ConnectionSlotCount inactive;
    if (!inactive.try_set_at_most(available + retired, capacity))
        RUT_TRAP("free and handler-retired slots exceed connection capacity");
    return (capacity - inactive).max(range_constant<0>());
}

// Stack storage retains its packed representation; arithmetic stays typed until
// the final length-field write. The caller controls when ownership permits return.
template <typename Slot, typename StoredCount>
inline void append_connection_slot(Slot* slots,
                                   StoredCount* length,
                                   ConnectionSlotCount capacity,
                                   ConnectionSlotIndex slot) {
    const auto position = checked_connection_count(*length, capacity.value());
    const auto next = advance_connection_count(position, capacity);
    const ConnectionSlotIndex index = next.max(range_constant<1>()) - range_constant<1>();
    const auto admitted = checked_connection_slot(slot.value(), capacity.value());
    if (slots == nullptr) RUT_TRAP("connection stack has no storage");
    if constexpr (__is_same(Slot, ConnectionSlotIndex))
        slots[index.index()] = admitted;
    else
        slots[index.index()] = admitted.template to<Slot>();
    *length = next.template to<StoredCount>();
}

// Call only after any backend-specific ownership and quarantine checks.
template <typename Slot, typename StoredCount>
inline void publish_reclaimed_connection_slot(Slot* slots,
                                              StoredCount* length,
                                              ConnectionSlotCount& handler_retired,
                                              ConnectionSlotCount capacity,
                                              ConnectionSlotIndex slot,
                                              HandlerGeneration generation) {
    if (generation == UINT32_MAX) {
        handler_retired = advance_connection_count(handler_retired, capacity);
        return;
    }
    append_connection_slot(slots, length, capacity, slot);
}

template <typename Slot, typename StoredCount>
[[nodiscard]] inline ConnectionSlotIndex pop_connection_slot(Slot* slots,
                                                             StoredCount* length,
                                                             ConnectionSlotCount capacity) {
    const auto count = checked_connection_count(*length, capacity.value());
    if (count == 0) RUT_TRAP("connection stack is empty");
    const auto remaining = count.max(range_constant<1>()) - range_constant<1>();
    if (slots == nullptr) RUT_TRAP("connection stack has no storage");
    const auto slot =
        checked_connection_slot(range_int{slots[remaining.index()]}.value(), capacity.value());
    *length = remaining.template to<StoredCount>();
    return slot;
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
