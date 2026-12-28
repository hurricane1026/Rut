#pragma once

#include "rut/runtime/arena.h"
#include "rut/runtime/jwe_dir.h"

namespace rut {
class JweThreadBinding {
    JweDirKey key_;
    bool bound_ = false;

public:
    JweThreadBinding() = default;
    JweThreadBinding(const JweThreadBinding&) = delete;
    [[nodiscard]] JweThreadBinding& operator=(const JweThreadBinding&) = delete;
    ~JweThreadBinding();
    [[nodiscard]] bool bind(Str raw_key);
};

// Synchronous. out must be independent of input, arena, and key state.
// storage must have a pool; nonempty plaintext initializes it lazily after
// authentication. Plaintext is wiped on arena reset.
[[nodiscard]] bool open_shard_jwe(Str compact, SliceArena& storage, Str* out);
}  // namespace rut
