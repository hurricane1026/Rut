#pragma once

#include "rut/common/types.h"

namespace rut {

inline constexpr u32 kMaxRouteWaits = 4;
inline constexpr u32 kWaitResultSlotsPerWait = 2;
inline constexpr u32 kPersistentLocalSlotBase = kMaxRouteWaits * kWaitResultSlotsPerWait;
inline constexpr u32 kMaxPersistentScalarLocals = 16;
inline constexpr u32 kMaxJitHandlerSlots =
    (range_int<kPersistentLocalSlotBase, __int128_t{kPersistentLocalSlotBase} + 1>{} +
     range_int<kMaxPersistentScalarLocals, __int128_t{kMaxPersistentScalarLocals} + 1>{})
        .to<u32>();

}  // namespace rut
