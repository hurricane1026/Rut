#pragma once

#include "rut/common/linear_type.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/mir.h"
#include "rut/compiler/rir.h"
#include "rut/runtime/arena.h"

namespace rut {

struct FrontendRirModule {
    MmapArena arena;
    rir::Module module{};
    Str source_name{};

    [[nodiscard]] bool init(i64 func_cap, i64 struct_cap = 1);
    void destroy();
};

[[nodiscard]] FrontendResult<void> lower_to_rir(const MirModule& mir RUT_NOESCAPE,
                                                FrontendRirModule& out);
[[nodiscard]] FrontendResult<void> lower_to_rir_for_internal_propagation(
    const MirModule& mir RUT_NOESCAPE, FrontendRirModule& out);

}  // namespace rut
