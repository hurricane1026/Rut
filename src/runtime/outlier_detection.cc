#include "rut/runtime/outlier_detection.h"

namespace rut {

namespace {

constexpr i64 kStepOne = 1;
constexpr i64 kPercentScale = 100;

constexpr void saturating_increment(i64* counter) noexcept {
    i64 next = 0;
    if (try_sum(*counter, kStepOne, &next)) {
        *counter = next;
    }
}

constexpr void bounded_increment(i64* counter, i64 cap) noexcept {
    if (*counter < cap) {
        i64 next = 0;
        if (try_sum(*counter, kStepOne, &next)) {
            *counter = next;
        }
    }
}

}  // namespace

bool OutlierPool::init(const OutlierPolicy& policy, i64 host_count) noexcept {
    initialized_ = false;
    host_count_ = {};
    if (!policy.valid() || host_count <= 0 || host_count > kMaxOutlierHosts) {
        return false;
    }
    range_int<0, kMaxOutlierHosts + 1> checked_count;
    if (!checked_count.try_set(host_count)) return false;

    HostRange range;
    if (!HostRange::try_make(checked_count.value(), &range)) return false;
    for (const auto idx : range) {
        idx.at(hosts_) = OutlierHostState{};
    }

    policy_ = policy;
    host_count_ = checked_count;
    initialized_ = true;
    return true;
}

bool OutlierPool::resolve_host(i64 host_idx, HostIndex* out) const noexcept {
    if (!initialized_ || out == nullptr || host_idx < 0 || host_idx >= host_count_.value()) {
        return false;
    }
    return out->try_set(host_idx);
}

i64 OutlierPool::sweep_expired(i64 now_ms) noexcept {
    if (!initialized_ || now_ms < 0) return 0;

    HostRange range;
    if (!HostRange::try_make(host_count_.value(), &range)) return 0;

    i64 unejected = 0;
    for (const auto idx : range) {
        OutlierHostState& host = idx.at(hosts_);
        if (host.ejected && now_ms >= host.ejected_until_ms) {
            host.ejected = false;
            host.ejected_until_ms = 0;
            saturating_increment(&unejected);
        }
    }
    return unejected;
}

bool OutlierPool::record_success(i64 host_idx, i64 now_ms) noexcept {
    HostIndex idx;
    if (now_ms < 0 || !resolve_host(host_idx, &idx)) return false;

    OutlierHostState& host = idx.at(hosts_);
    if (host.ejected && now_ms >= host.ejected_until_ms) {
        host.ejected = false;
        host.ejected_until_ms = 0;
    }

    host.consecutive_5xx_count = 0;
    host.consecutive_gateway_count = 0;

    if (!host.ejected && host.ejection_multiplier > 0) {
        i64 decayed = 0;
        if (try_difference(host.ejection_multiplier, kStepOne, &decayed)) {
            host.ejection_multiplier = decayed;
        }
    }
    return true;
}

bool OutlierPool::record_error(i64 host_idx, OutlierErrorKind kind, i64 now_ms) noexcept {
    HostIndex idx;
    if (now_ms < 0 || !resolve_host(host_idx, &idx)) return false;

    // Expire elapsed ejections first so recovered slots do not block new ejections.
    [[maybe_unused]] const i64 kExpired = sweep_expired(now_ms);

    OutlierHostState& host = idx.at(hosts_);
    if (host.ejected && now_ms < host.ejected_until_ms) {
        return false;
    }

    bool threshold_reached = false;
    switch (kind) {
        case OutlierErrorKind::Http5xx:
            bounded_increment(&host.consecutive_5xx_count, kMaxOutlierConsecutive);
            host.consecutive_gateway_count = 0;
            threshold_reached = host.consecutive_5xx_count >= policy_.consecutive_5xx;
            break;
        case OutlierErrorKind::GatewayFailure:
            // External HTTP 502/503/504 responses always count toward both
            // consecutive_gateway_failure and consecutive_5xx, even when
            // split_external_local_origin_errors is enabled.
            bounded_increment(&host.consecutive_gateway_count, kMaxOutlierConsecutive);
            bounded_increment(&host.consecutive_5xx_count, kMaxOutlierConsecutive);
            threshold_reached =
                host.consecutive_gateway_count >= policy_.consecutive_gateway_failure ||
                host.consecutive_5xx_count >= policy_.consecutive_5xx;
            break;
        case OutlierErrorKind::LocalOriginFailure:
            bounded_increment(&host.consecutive_gateway_count, kMaxOutlierConsecutive);
            if (!policy_.split_external_local_origin_errors) {
                bounded_increment(&host.consecutive_5xx_count, kMaxOutlierConsecutive);
            }
            threshold_reached =
                host.consecutive_gateway_count >= policy_.consecutive_gateway_failure ||
                (!policy_.split_external_local_origin_errors &&
                 host.consecutive_5xx_count >= policy_.consecutive_5xx);
            break;
    }

    if (!threshold_reached) return false;

    const i64 limit = max_ejection_limit();
    if (ejected_count(now_ms) >= limit) {
        return false;
    }

    bounded_increment(&host.ejection_multiplier, kMaxOutlierEjectionMultiplier);

    i64 duration_ms = policy_.max_ejection_time_ms;
    i64 scaled_ms = 0;
    if (try_product(policy_.base_ejection_time_ms, host.ejection_multiplier, &scaled_ms) &&
        scaled_ms < duration_ms) {
        duration_ms = scaled_ms;
    }

    i64 until_ms = INT64_MAX;
    if (!try_sum(now_ms, duration_ms, &until_ms)) {
        until_ms = INT64_MAX;
    }

    host.ejected = true;
    host.ejected_until_ms = until_ms;
    host.consecutive_5xx_count = 0;
    host.consecutive_gateway_count = 0;
    return true;
}

bool OutlierPool::is_ejected(i64 host_idx, i64 now_ms) const noexcept {
    HostIndex idx;
    if (now_ms < 0 || !resolve_host(host_idx, &idx)) return false;

    const OutlierHostState& host = idx.at(hosts_);
    return host.ejected && now_ms < host.ejected_until_ms;
}

i64 OutlierPool::ejected_count(i64 now_ms) const noexcept {
    if (!initialized_ || now_ms < 0) return 0;

    HostRange range;
    if (!HostRange::try_make(host_count_.value(), &range)) return 0;

    i64 count = 0;
    for (const auto idx : range) {
        const OutlierHostState& host = idx.at(hosts_);
        if (host.ejected && now_ms < host.ejected_until_ms) {
            saturating_increment(&count);
        }
    }
    return count;
}

i64 OutlierPool::healthy_count(i64 now_ms) const noexcept {
    if (!initialized_ || now_ms < 0) return 0;
    const i64 ejected = ejected_count(now_ms);
    i64 healthy = 0;
    if (!try_difference(host_count_.value(), ejected, &healthy) || healthy < 0) return 0;
    return healthy;
}

const OutlierHostState* OutlierPool::host_state(i64 host_idx) const noexcept {
    HostIndex idx;
    if (!resolve_host(host_idx, &idx)) return nullptr;
    return &idx.at(hosts_);
}

bool RetryBudget::init(const RetryBudgetPolicy& policy) noexcept {
    initialized_ = false;
    stats_ = RetryBudgetStats{};
    if (!policy.valid()) return false;
    policy_ = policy;
    initialized_ = true;
    return true;
}

void RetryBudget::begin_request() noexcept {
    if (!initialized_) return;
    saturating_increment(&stats_.active_requests);
}

void RetryBudget::end_request() noexcept {
    if (!initialized_ || stats_.active_requests <= 0) return;
    i64 next = 0;
    if (try_difference(stats_.active_requests, kStepOne, &next)) {
        stats_.active_requests = next;
    }
}

bool RetryBudget::try_acquire_retry() noexcept {
    if (!initialized_) return false;

    bool allowed = stats_.active_retries < policy_.min_retry_concurrency;
    if (!allowed && policy_.budget_percent > 0 && stats_.active_requests > 0) {
        i64 retry_scaled = 0;
        i64 request_scaled = 0;
        const bool retry_ok = try_product(stats_.active_retries, kPercentScale, &retry_scaled);
        const bool request_ok =
            try_product(stats_.active_requests, policy_.budget_percent, &request_scaled);
        if (retry_ok && request_ok) {
            allowed = retry_scaled < request_scaled;
        } else if (retry_ok && !request_ok) {
            // active_requests * budget_percent > INT64_MAX >= active_retries * 100.
            allowed = true;
        } else {
            allowed = false;
        }
    }

    if (allowed) {
        i64 next_active = 0;
        if (try_sum(stats_.active_retries, kStepOne, &next_active)) {
            stats_.active_retries = next_active;
            saturating_increment(&stats_.retries_allowed_total);
            return true;
        }
    }

    saturating_increment(&stats_.retries_rejected_total);
    return false;
}

void RetryBudget::release_retry() noexcept {
    if (!initialized_ || stats_.active_retries <= 0) return;
    i64 next = 0;
    if (try_difference(stats_.active_retries, kStepOne, &next)) {
        stats_.active_retries = next;
    }
}

}  // namespace rut
