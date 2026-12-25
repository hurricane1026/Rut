#pragma once

namespace rut {
// Installed by the native helper on first use; runtime remains independent of
// the helper library and never allocates LRU state to perform reclamation.
inline thread_local void (*lru_reclaim_on_config_change)() = nullptr;

inline void lru_reclaim_retired() {
    if (lru_reclaim_on_config_change) lru_reclaim_on_config_change();
}
}  // namespace rut
