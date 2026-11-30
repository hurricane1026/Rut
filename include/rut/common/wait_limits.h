#pragma once

#include "rut/common/types.h"

namespace rut {

inline constexpr u32 kMaxRouteWaits = 4;
inline constexpr u32 kWaitResultSlotsPerWait = 2;
inline constexpr u32 kPersistentLocalSlotBase = kMaxRouteWaits * kWaitResultSlotsPerWait;
inline constexpr u32 kMaxPersistentScalarLocals = 16;
inline constexpr u32 kMaxJitHandlerSlots = static_cast<u32>(
    static_cast<i64>(kPersistentLocalSlotBase) + static_cast<i64>(kMaxPersistentScalarLocals));

}  // namespace rut
