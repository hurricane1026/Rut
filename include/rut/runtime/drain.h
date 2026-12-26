#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <time.h>

namespace rut {

// Drain configuration for graceful shutdown.
// Envoy-style probabilistic drain: after drain begins, each completing
// request has P(close) = elapsed / drain_period. This spreads connection
// teardown over time instead of thundering-herd close.
struct DrainConfig {
    i64 period_secs = 30;  // total drain window before force-close
};

// Monotonic clock — no syscall on modern Linux (vDSO).
[[nodiscard]] inline u64 monotonic_secs() {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return range_int{ts.tv_sec}.max(range_constant<0>()).to_u64();
}

// Drain probability: returns true if this connection should be closed.
// Linear ramp: P = elapsed / period. At deadline, always true.
// Uses a simple deterministic hash of conn_id + elapsed to avoid
// needing a PRNG — cheap and good enough for drain distribution.
[[nodiscard]] inline bool should_drain_close(i64 conn_id,
                                             u64 drain_start,
                                             u64 now,
                                             i64 period_secs) {
    range_int<1, 0x7fffffffffffffffLL> period_range;
    if (!period_range.try_set(period_secs) || conn_id < 0) return true;
    u64 elapsed = 0;
    if (sub_overflow(now, drain_start, &elapsed)) return true;
    const u64 period = period_range.to_u64();
    if (elapsed >= period) return true;

    // Preserve the established u32 distribution for all CLI periods. For wider
    // internal durations, use the cache table's full-width multiply-mix shape.
    const u64 owner = range_int{conn_id}.max(range_constant<0>()).to_u64();
    ModularBits<u64> hash =
        (ModularBits<u64>{owner} * ModularBits<u64>{2654435761u}) & ModularBits<u64>{UINT32_MAX};
    if (period > UINT32_MAX) {
        hash = ModularBits<u64>{owner ^ 0x9E3779B97F4A7C15ull} *
               ModularBits<u64>{0x9E3779B97F4A7C15ull};
        hash ^= hash.shift_right<29>();
        hash *= ModularBits<u64>{0xBF58476D1CE4E5B9ull};
        hash ^= hash.shift_right<32>();
    }
    const u64 threshold = bounded_remainder(hash.bits(), period_range).to_u64();
    return threshold < elapsed;
}

}  // namespace rut
