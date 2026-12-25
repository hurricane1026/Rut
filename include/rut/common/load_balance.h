#pragma once

#include "rut/common/types.h"

namespace rut {
inline constexpr i64 kMaxStaticBackends = 16;
using BackendMask = u16;
using BackendSlot = range_int<0, kMaxStaticBackends>;
using BackendCount = range_int<0, kMaxStaticBackends + 1>;

[[nodiscard]] constexpr BackendMask backend_bit(BackendSlot slot) {
    constexpr BackendMask bits[] = {
        1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768};
    return slot.at(bits);
}
[[nodiscard]] constexpr BackendMask backend_low_mask(BackendCount count) {
    constexpr BackendMask masks[] = {
        0, 1, 3, 7, 15, 31, 63, 127, 255, 511, 1023, 2047, 4095, 8191, 16383, 32767, 65535};
    return count.at(masks);
}

// None is internal absence for non-forward operations and native compatibility.
// The language never supplies a default.
enum class LoadBalancePolicy : u8 {
    None,
    RoundRobin,
    LeastRequests,
    ConsistentHash,
    Invalid = 255
};
inline constexpr u32 kMaxForwardSites = 512;
inline bool load_balance_policy_valid(LoadBalancePolicy policy) {
    return policy == LoadBalancePolicy::None || policy == LoadBalancePolicy::RoundRobin ||
           policy == LoadBalancePolicy::LeastRequests ||
           policy == LoadBalancePolicy::ConsistentHash;
}
struct ForwardLoadBalance {
    u16 site;  // 1-based compiled operation identity; zero for native compatibility
    LoadBalancePolicy policy;
    // Request-owned digest, copied with H2 pending/async metadata. Never borrows key bytes.
    u8 hash_digest[32];
    bool hash_grpc;
    u16 hash_status;  // 0 absent, 1 valid, 400 invalid key, 503 digest/config error
};
inline bool forward_load_balance_valid(ForwardLoadBalance spec) {
    return spec.policy == LoadBalancePolicy::None
               ? spec.site == 0
               : (load_balance_policy_valid(spec.policy) && spec.site != 0 &&
                  spec.site <= kMaxForwardSites);
}
// The connection and gRPC exchange hold pointers to this existing counter width.
using BackendActiveCount = u32;  // RUT_32BIT: ABI shard counter pointer contract.

// Disjoint shard-owned sidecars. Configuration RCU pins cover both metadata and
// these gauges; old requests never decrement counters in a replacement config.
struct alignas(64) BackendSelectionState {
    BackendActiveCount active[64][kMaxStaticBackends]{};
    u16 cursor[kMaxForwardSites]{};
    // Smooth weighted selection is local to the forward site and shard.
    // Reset credits when eligibility changes so recovering/previously busy
    // backends cannot accumulate an unbounded scheduling debt.
    // Sixteen 16-bit weights have a total <=1048560; credits and intermediate
    // sums remain bounded at Kong's maximum Target weight of 65535.
    i64 weighted_current[kMaxForwardSites][kMaxStaticBackends]{};
    BackendMask weighted_eligible[kMaxForwardSites]{};
};
}  // namespace rut
