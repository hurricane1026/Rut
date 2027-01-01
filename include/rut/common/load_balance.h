#pragma once

#include "rut/common/types.h"

namespace rut {
inline constexpr i64 kMaxStaticBackends = 16;
class BackendMask {
    u16 mask_ = 0;

public:
    using rep_type = u16;

    constexpr BackendMask() noexcept = default;
    explicit constexpr BackendMask(u16 raw) noexcept : mask_(raw) {}

    [[nodiscard]] static constexpr BackendMask none() noexcept { return BackendMask{0}; }
    [[nodiscard]] constexpr u16 raw() const noexcept { return mask_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return mask_ == 0; }

    [[nodiscard]] constexpr BackendMask operator|(BackendMask other) const noexcept {
        return BackendMask{(ModularBits<u16>{mask_} | ModularBits<u16>{other.mask_}).bits()};
    }
    [[nodiscard]] constexpr BackendMask operator&(BackendMask other) const noexcept {
        return BackendMask{(ModularBits<u16>{mask_} & ModularBits<u16>{other.mask_}).bits()};
    }
    [[nodiscard]] constexpr BackendMask operator^(BackendMask other) const noexcept {
        return BackendMask{(ModularBits<u16>{mask_} ^ ModularBits<u16>{other.mask_}).bits()};
    }
    [[nodiscard]] constexpr BackendMask operator~() const noexcept {
        return BackendMask{(~ModularBits<u16>{mask_}).bits()};
    }
    constexpr void operator|=(BackendMask other) noexcept {
        ModularBits<u16> next{mask_};
        next |= ModularBits<u16>{other.mask_};
        mask_ = next.bits();
    }
    constexpr void operator&=(BackendMask other) noexcept {
        ModularBits<u16> next{mask_};
        next &= ModularBits<u16>{other.mask_};
        mask_ = next.bits();
    }
    constexpr void operator^=(BackendMask other) noexcept {
        ModularBits<u16> next{mask_};
        next ^= ModularBits<u16>{other.mask_};
        mask_ = next.bits();
    }
    [[nodiscard]] constexpr bool operator==(const BackendMask&) const noexcept = default;
};
static_assert(sizeof(BackendMask) == sizeof(u16));
static_assert(alignof(BackendMask) == alignof(u16));
static_assert(__is_trivially_copyable(BackendMask));
static_assert(__is_standard_layout(BackendMask));
using BackendSlot = range_int<0, kMaxStaticBackends>;
using BackendCount = range_int<0, kMaxStaticBackends + 1>;

[[nodiscard]] constexpr BackendMask backend_bit(BackendSlot slot) {
    constexpr BackendMask bits[] = {BackendMask{1},
                                    BackendMask{2},
                                    BackendMask{4},
                                    BackendMask{8},
                                    BackendMask{16},
                                    BackendMask{32},
                                    BackendMask{64},
                                    BackendMask{128},
                                    BackendMask{256},
                                    BackendMask{512},
                                    BackendMask{1024},
                                    BackendMask{2048},
                                    BackendMask{4096},
                                    BackendMask{8192},
                                    BackendMask{16384},
                                    BackendMask{32768}};
    return slot.at(bits);
}
[[nodiscard]] constexpr BackendMask backend_low_mask(BackendCount count) {
    constexpr BackendMask masks[] = {BackendMask{0},
                                     BackendMask{1},
                                     BackendMask{3},
                                     BackendMask{7},
                                     BackendMask{15},
                                     BackendMask{31},
                                     BackendMask{63},
                                     BackendMask{127},
                                     BackendMask{255},
                                     BackendMask{511},
                                     BackendMask{1023},
                                     BackendMask{2047},
                                     BackendMask{4095},
                                     BackendMask{8191},
                                     BackendMask{16383},
                                     BackendMask{32767},
                                     BackendMask{65535}};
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
    static constexpr i64 kMaxUpstreams = 128;
    BackendActiveCount active[kMaxUpstreams][kMaxStaticBackends]{};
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
