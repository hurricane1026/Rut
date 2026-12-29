#pragma once

#include "rut/common/types.h"

namespace rut {

inline constexpr i64 kMaxPeakEwmaHosts = 256;
inline constexpr i64 kMinPeakEwmaDecayWindowUs = 1'000;
inline constexpr i64 kMaxPeakEwmaDecayWindowUs = 300'000'000;
inline constexpr i64 kDefaultPeakEwmaDecayWindowUs = 10'000'000;
inline constexpr i64 kMinPeakEwmaRttUs = 1;
inline constexpr i64 kMaxPeakEwmaRttUs = 300'000'000;
inline constexpr i64 kDefaultPeakEwmaRttUs = 10'000;
inline constexpr i64 kPeakEwmaWeightScale = 65'536;
inline constexpr i64 kMaxPeakEwmaInflight = 1'000'000'000;

struct PeakEwmaConfig {
    i64 decay_window_us = kDefaultPeakEwmaDecayWindowUs;
    i64 default_rtt_us = kDefaultPeakEwmaRttUs;
};

// Pure-integer fixed-point approximation of exp(-dt_us / decay_window_us)
// scaled to [0, kPeakEwmaWeightScale]. Monotonically non-increasing in dt_us;
// returns kPeakEwmaWeightScale for dt_us <= 0 and 0 for dt_us >= 16 * decay_window_us.
[[nodiscard]] i64 peak_ewma_decay_weight(i64 dt_us, i64 decay_window_us);

// Per-shard bounded Peak EWMA + Power-of-Two-Choices (P2C) load balancer.
// Zero heap allocation, zero floating-point / libm dependency, deterministic RNG inputs.
class PeakEwmaPool {
public:
    static constexpr i64 kMaxHosts = kMaxPeakEwmaHosts;

    [[nodiscard]] bool init(const PeakEwmaConfig& cfg, i64 host_count);

    [[nodiscard]] bool initialized() const { return initialized_; }
    [[nodiscard]] i64 host_count() const { return host_count_; }

    // Select an eligible host index in [0, host_count), or -1 if none is eligible.
    // `eligible` (if non-null) marks healthy/routable hosts; `weights` (if non-null)
    // supplies positive per-host weights (non-positive weights are treated as ineligible).
    [[nodiscard]] i64 select_p2c(i64 now_us,
                                 u64 rand_a,
                                 u64 rand_b,
                                 const bool* eligible = nullptr,
                                 const i64* weights = nullptr) const;

    void on_request_start(i64 host_idx);
    void on_request_complete(i64 host_idx, i64 rtt_us, i64 now_us);
    void on_request_cancel(i64 host_idx);

    [[nodiscard]] i64 ewma_rtt_us(i64 host_idx) const;
    [[nodiscard]] i64 inflight(i64 host_idx) const;
    [[nodiscard]] i64 load_cost(i64 host_idx, i64 now_us) const;

private:
    struct HostState {
        i64 rtt_fp = kDefaultPeakEwmaRttUs * kPeakEwmaWeightScale;
        i64 last_update_us = 0;
        i64 inflight = 0;
        bool observed = false;
    };

    [[nodiscard]] i64 decayed_rtt_us(const HostState& state, i64 now_us) const;

    PeakEwmaConfig cfg_{};
    i64 host_count_ = 0;
    bool initialized_ = false;
    HostState hosts_[kMaxPeakEwmaHosts]{};
};

}  // namespace rut
