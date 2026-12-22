#pragma once

#include "rut/common/types.h"

namespace rut {
// None is internal absence for non-forward operations and native compatibility.
// The language never supplies a default.
enum class LoadBalancePolicy : u8 {
    None,
    RoundRobin,
    LeastRequests,
    ConsistentHash,
    ExplicitBackend,
    Invalid = 255
};
inline constexpr u32 kMaxForwardSites = 512;
inline bool load_balance_policy_valid(LoadBalancePolicy policy) {
    return policy == LoadBalancePolicy::None || policy == LoadBalancePolicy::RoundRobin ||
           policy == LoadBalancePolicy::LeastRequests ||
           policy == LoadBalancePolicy::ConsistentHash ||
           policy == LoadBalancePolicy::ExplicitBackend;
}
struct ForwardLoadBalance {
    u16 site;  // 1-based compiled operation identity; zero for native compatibility
    LoadBalancePolicy policy;
    // Request-owned digest, copied with H2 pending/async metadata. Never borrows key bytes.
    u8 hash_digest[32];
    bool hash_grpc;
    u16 hash_status;  // 0 absent, 1 valid, 400 invalid key, 503 digest/config error
    u8 backend_index;
};
inline bool forward_load_balance_valid(ForwardLoadBalance spec) {
    return spec.policy == LoadBalancePolicy::None
               ? spec.site == 0
               : (load_balance_policy_valid(spec.policy) && spec.site != 0 &&
                  spec.site <= kMaxForwardSites);
}
// Disjoint shard-owned sidecars. Configuration RCU pins cover both metadata and
// these gauges; old requests never decrement counters in a replacement config.
struct alignas(64) BackendSelectionState {
    u32 active[64][8]{};
    u16 cursor[kMaxForwardSites]{};
    // Smooth weighted selection is local to the forward site and shard.
    // Reset credits when eligibility changes so recovering/previously busy
    // backends cannot accumulate an unbounded scheduling debt.
    // Eight 16-bit weights have a total <=524280; credits and intermediate
    // sums fit in i32 even at Kong's maximum Target weight of 65535.
    i32 weighted_current[kMaxForwardSites][8]{};
    u8 weighted_eligible[kMaxForwardSites]{};
};
}  // namespace rut
