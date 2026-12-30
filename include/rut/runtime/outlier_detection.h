#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

// Bounded capacity for shard-local outlier detection pools (supports K8s
// Services with up to 256 endpoints with zero heap allocation).
inline constexpr i64 kMaxOutlierHosts = 256;
inline constexpr i64 kMinOutlierConsecutive = 1;
inline constexpr i64 kMaxOutlierConsecutive = 1000;
inline constexpr i64 kMinOutlierEjectionTimeMs = 1;
inline constexpr i64 kMaxOutlierEjectionTimeMs = 86400000;
inline constexpr i64 kMaxOutlierEjectionPercent = 100;
inline constexpr i64 kMaxOutlierEjectionMultiplier = 1000;

inline constexpr i64 kMaxRetryBudgetPercent = 100;
inline constexpr i64 kMaxMinRetryConcurrency = 10000;
inline constexpr i64 kMaxRetriesPerRequestLimit = 16;
inline constexpr i64 kMinPerTryTimeoutMs = 1;
inline constexpr i64 kMaxPerTryTimeoutMs = 3600000;

// Classification of upstream errors tracked by outlier detection.
enum class OutlierErrorKind : u8 {
    // Generic upstream HTTP 5xx response.
    Http5xx = 0,
    // External upstream HTTP gateway response (HTTP 502/503/504).
    GatewayFailure = 1,
    // Locally originated transport failure (connect error, reset, or timeout).
    LocalOriginFailure = 2,
};

// Envoy-style passive outlier detection policy.
//
// Simultaneous ejection cap (`max_ejection_limit(host_count)`):
//   - If `max_ejection_percent == 0` or `host_count <= 0`: 0 hosts may be ejected.
//   - Otherwise compute `floor_limit = (host_count * max_ejection_percent) / 100`.
//   - Envoy minimum-1 rule: if `floor_limit == 0` and `host_count >= 2`, at least
//     1 host may be ejected; otherwise the cap is `floor_limit`.
struct OutlierPolicy {
    i64 consecutive_5xx = 5;
    i64 consecutive_gateway_failure = 5;
    i64 base_ejection_time_ms = 30000;
    i64 max_ejection_time_ms = 300000;
    i64 max_ejection_percent = 10;
    bool split_external_local_origin_errors = false;

    [[nodiscard]] constexpr bool valid() const noexcept {
        return consecutive_5xx >= kMinOutlierConsecutive &&
               consecutive_5xx <= kMaxOutlierConsecutive &&
               consecutive_gateway_failure >= kMinOutlierConsecutive &&
               consecutive_gateway_failure <= kMaxOutlierConsecutive &&
               base_ejection_time_ms >= kMinOutlierEjectionTimeMs &&
               base_ejection_time_ms <= kMaxOutlierEjectionTimeMs &&
               max_ejection_time_ms >= base_ejection_time_ms &&
               max_ejection_time_ms <= kMaxOutlierEjectionTimeMs && max_ejection_percent >= 0 &&
               max_ejection_percent <= kMaxOutlierEjectionPercent;
    }

    [[nodiscard]] constexpr i64 max_ejection_limit(i64 host_count) const noexcept {
        if (!valid() || host_count <= 0 || host_count > kMaxOutlierHosts ||
            max_ejection_percent == 0) {
            return 0;
        }
        range_int<1, kMaxOutlierHosts + 1> hosts;
        range_int<1, kMaxOutlierEjectionPercent + 1> percent;
        if (!hosts.try_set(host_count) || !percent.try_set(max_ejection_percent)) return 0;
        const auto kFloorLimit = (hosts * percent).divided_by<100>().value();
        if (kFloorLimit == 0 && host_count >= 2) return 1;
        return kFloorLimit;
    }
};

// Per-backend shard-local outlier detection state.
struct OutlierHostState {
    i64 consecutive_5xx_count = 0;
    i64 consecutive_gateway_count = 0;
    i64 ejection_multiplier = 0;
    i64 ejected_until_ms = 0;
    bool ejected = false;
};

// Shard-local, zero-allocation passive outlier detection pool.
class OutlierPool {
public:
    OutlierPool() = default;

    // Initializes the pool for `host_count` backends in [1, kMaxOutlierHosts].
    // Fails closed (returns false and leaves pool uninitialized) on invalid policy
    // or out-of-range host_count.
    [[nodiscard]] bool init(const OutlierPolicy& policy, i64 host_count) noexcept;

    // Records a healthy response for `host_idx` at monotonic timestamp `now_ms`.
    // Resets consecutive error streaks; if the host is not currently ejected (or
    // its ejection has expired), decays `ejection_multiplier` toward 0.
    // Returns false if uninitialized, `host_idx` is out of range, or `now_ms < 0`.
    [[nodiscard]] bool record_success(i64 host_idx, i64 now_ms) noexcept;

    // Records an upstream error for `host_idx` at monotonic timestamp `now_ms`.
    // First expires any hosts whose `ejected_until_ms <= now_ms`. If the host
    // reaches its configured streak threshold and the current ejected count is
    // strictly below `max_ejection_limit()`, ejects the host for
    // `min(base_ejection_time_ms * multiplier, max_ejection_time_ms)`.
    // Returns true iff this call newly ejected `host_idx`.
    [[nodiscard]] bool record_error(i64 host_idx, OutlierErrorKind kind, i64 now_ms) noexcept;

    // Lazily unejects all hosts whose `ejected_until_ms <= now_ms`.
    // Returns the number of hosts transitioned from ejected to healthy.
    [[nodiscard]] i64 sweep_expired(i64 now_ms) noexcept;

    // Returns true iff `host_idx` is currently ejected at `now_ms`
    // (`ejected && now_ms < ejected_until_ms`).
    [[nodiscard]] bool is_ejected(i64 host_idx, i64 now_ms) const noexcept;

    // Counts hosts currently ejected at `now_ms`.
    [[nodiscard]] i64 ejected_count(i64 now_ms) const noexcept;

    // Counts hosts currently healthy at `now_ms` (`host_count() - ejected_count(now_ms)`).
    [[nodiscard]] i64 healthy_count(i64 now_ms) const noexcept;

    [[nodiscard]] bool initialized() const noexcept { return initialized_; }
    [[nodiscard]] i64 host_count() const noexcept { return host_count_.value(); }
    [[nodiscard]] i64 max_ejection_limit() const noexcept {
        return initialized_ ? policy_.max_ejection_limit(host_count_.value()) : 0;
    }
    [[nodiscard]] const OutlierPolicy& policy() const noexcept { return policy_; }

    // Inspects per-host state; returns nullptr if uninitialized or out of bounds.
    [[nodiscard]] const OutlierHostState* host_state(i64 host_idx) const noexcept;

private:
    using HostRange = checked_index_range<kMaxOutlierHosts>;
    using HostIndex = range_int<0, kMaxOutlierHosts>;

    [[nodiscard]] bool resolve_host(i64 host_idx, HostIndex* out) const noexcept;

    OutlierPolicy policy_{};
    OutlierHostState hosts_[kMaxOutlierHosts]{};
    range_int<0, kMaxOutlierHosts + 1> host_count_{};
    bool initialized_ = false;
};

// Envoy / Linkerd-style concurrency retry budget policy.
struct RetryBudgetPolicy {
    i64 budget_percent = 20;
    i64 min_retry_concurrency = 3;
    i64 max_retries_per_request = 2;
    i64 per_try_timeout_ms = 1000;

    [[nodiscard]] constexpr bool valid() const noexcept {
        return budget_percent >= 0 && budget_percent <= kMaxRetryBudgetPercent &&
               min_retry_concurrency >= 0 && min_retry_concurrency <= kMaxMinRetryConcurrency &&
               max_retries_per_request >= 0 &&
               max_retries_per_request <= kMaxRetriesPerRequestLimit &&
               per_try_timeout_ms >= kMinPerTryTimeoutMs &&
               per_try_timeout_ms <= kMaxPerTryTimeoutMs;
    }
};

// Point-in-time counters for RetryBudget observability.
struct RetryBudgetStats {
    i64 active_requests = 0;
    i64 active_retries = 0;
    i64 retries_allowed_total = 0;
    i64 retries_rejected_total = 0;
};

// Shard-local retry budget tracker preventing retry storms.
//
// A retry is permitted iff:
//   (active_retries < min_retry_concurrency) ||
//   (active_retries * 100 < active_requests * budget_percent)
class RetryBudget {
public:
    RetryBudget() = default;

    // Initializes the tracker with `policy`. Fails closed on invalid policy.
    [[nodiscard]] bool init(const RetryBudgetPolicy& policy) noexcept;

    // Tracks an active original upstream request (saturating on overflow,
    // guarded against underflow).
    void begin_request() noexcept;
    void end_request() noexcept;

    // Attempts to acquire a retry slot. Increments `active_retries` and
    // `retries_allowed_total` on success; increments `retries_rejected_total`
    // on rejection.
    [[nodiscard]] bool try_acquire_retry() noexcept;

    // Releases a previously acquired retry slot (guarded against underflow).
    void release_retry() noexcept;

    [[nodiscard]] RetryBudgetStats stats() const noexcept { return stats_; }
    [[nodiscard]] const RetryBudgetPolicy& policy() const noexcept { return policy_; }
    [[nodiscard]] bool initialized() const noexcept { return initialized_; }

private:
    RetryBudgetPolicy policy_{};
    RetryBudgetStats stats_{};
    bool initialized_ = false;
};

}  // namespace rut
