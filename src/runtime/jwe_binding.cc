#include "rut/runtime/jwe_binding.h"

namespace rut {
namespace {
thread_local JweDirKey* active = nullptr;
}

bool JweThreadBinding::bind(Str raw_key) {
    if (bound_ || active || !key_.init(raw_key)) return false;
    active = &key_;
    bound_ = true;
    return true;
}

JweThreadBinding::~JweThreadBinding() {
    if (bound_ && active == &key_) active = nullptr;
}

bool open_shard_jwe(Str compact, SliceArena& storage, Str* out) {
    if (!out) return false;
    if (!active) {
        *out = {};
        return false;
    }
    return active->open_in_arena(compact, storage, out);
}
}  // namespace rut
