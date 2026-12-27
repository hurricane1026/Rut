// Shard implementation — template instantiations live in shard.h (header-only).
// This file is kept for future non-template shard utilities.

#include "rut/runtime/shard.h"

#include "rut/runtime/config_reload_batch.h"

namespace rut {

// Explicit template instantiations are not needed since Shard<Backend>
// is fully defined in the header and instantiated in main.cc.

}  // namespace rut
