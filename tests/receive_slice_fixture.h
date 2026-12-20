#pragma once

#include "rut/runtime/connection_base.h"

namespace rut {

// Synthetic connections may use stack storage or deliberately foreign slices.
struct ReceiveSliceFixture {
    [[nodiscard]] static SliceSlot& slot(ReceiveSlice& slice) { return slice.storage; }
};

}  // namespace rut
