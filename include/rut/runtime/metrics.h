#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/rate_limit.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {

// Latency histogram — log-scale buckets for request/upstream duration.
//
// Buckets: [<100μs, <500μs, <1ms, <5ms, <10ms, <50ms, <100ms, <500ms, <1s, <5s, ≥5s]
// Recording: ~3ns (one clz + one array increment).
//
// Per-shard, no atomics needed (single-writer). Aggregated on read by metrics endpoint.

struct LatencyHistogram {
    static constexpr u32 kBucketCount = 11;

    // Bucket upper bounds in microseconds. Last bucket (index 10) is ≥5s.
    static constexpr u32 kBounds[kBucketCount] = {
        100, 500, 1000, 5000, 10000, 50000, 100000, 500000, 1000000, 5000000, 0xFFFFFFFF};

    u64 buckets[kBucketCount];
    u64 sum_us;  // total duration across all recorded samples
    u64 count;   // total number of samples

    void init() {
        for (::safecpp::range_int<0, __int128_t{kBucketCount} + 1> i; i < kBucketCount; ++i)
            buckets[i.index()] = 0;
        sum_us = 0;
        count = 0;
    }

    // Record a duration in microseconds. O(1) — uses clz for fast bucket lookup.
    void record(u64 duration_us) {
        range_int<0, kBucketCount> bucket;
        if (!bucket.try_set(find_bucket(duration_us))) return;
        auto& bucket_count = bucket.at(buckets);
        TelemetryCounter<u64>::increment(&bucket_count);
        TelemetryCounter<u64>::increment(&sum_us, duration_us);
        TelemetryCounter<u64>::increment(&count);
    }

    // Find bucket index for a given duration.
    // Uses binary-search-like approach with clz for the common fast path.
    static u32 find_bucket(u64 duration_us) {
        // Fast path: most requests are <10ms (buckets 0-4).
        // Use the bit width to narrow down, then linear check.
        if (duration_us < 100) return 0;
        if (duration_us < 500) return 1;
        if (duration_us < 1000) return 2;
        if (duration_us < 5000) return 3;
        if (duration_us < 10000) return 4;
        if (duration_us < 50000) return 5;
        if (duration_us < 100000) return 6;
        if (duration_us < 500000) return 7;
        if (duration_us < 1000000) return 8;
        if (duration_us < 5000000) return 9;
        return 10;
    }
};

enum class BackgroundTimerEvent : u8 {
    Started,
    Coalesced,
    QueueFull,
    Stale,
    Expired,
    LateStart,
    Count,
};

// Per-shard metrics are written by their owning shard thread only.
// Read by the metrics/Prometheus endpoint (cross-thread, but reads of u64
// on x86-64 are atomic at aligned addresses).

struct ShardMetrics {
    static constexpr u32 kRateLimitReasonCount = 5;
    static constexpr u32 kRateLimitScopeCount = RateLimitDecision::kScopeCount;
    static constexpr u32 kRateLimitRuleReasonCount = RateLimitDecision::kRuleReasonCount;
    // --- Request metrics ---
    u64 requests_total;   // completed requests
    u64 requests_active;  // currently processing (inc on recv, dec on response sent)

    // Rate-limit admission is recorded once per request. Reason slots are fixed
    // (budget, shard collision, state overflow, missing global, missing ID) so
    // exposition remains bounded and label cardinality cannot follow user keys.
    u64 rate_limit_attempts_total;
    u64 rate_limit_rejected_total;
    u64 rate_limit_rejected_by_reason[kRateLimitReasonCount];
    u64 rate_limit_rules_evaluated_by_scope[kRateLimitScopeCount];
    u64 rate_limit_rules_rejected_by_scope_reason[kRateLimitScopeCount][kRateLimitRuleReasonCount];

    // Native gRPC RPC lifecycle, independent of connection-level HTTP accounting.
    u64 grpc_started;
    u64 grpc_active;
    u64 grpc_completed[17];  // canonical grpc-status 0..16
    LatencyHistogram grpc_latency;

    // Timer updates and cross-thread scrapes use relaxed atomic accesses.
    static constexpr i64 kBackgroundTimerEventCount =
        range_int{std::to_underlying(BackgroundTimerEvent::Count)}.value();
    i64 background_timer_events[kBackgroundTimerEventCount];

    i64 background_timer_count(BackgroundTimerEvent event) const {
        return __atomic_load_n(&background_timer_events[std::to_underlying(event)],
                               __ATOMIC_RELAXED);
    }

    void on_background_timer(BackgroundTimerEvent event) {
        const i64 count = background_timer_count(event);
        i64 next = count;
        if (try_add_to(&next, 1))
            __atomic_store_n(
                &background_timer_events[std::to_underlying(event)], next, __ATOMIC_RELAXED);
    }

    // --- Connection metrics ---
    u64 connections_total;   // total accepted
    u64 connections_active;  // currently open
    u64 connections_closed;  // total closed

    // --- Latency ---
    LatencyHistogram request_latency;

    // --- Memory metrics (snapshot, updated periodically) ---
    u64 memory_arena_used;
    u64 memory_slices_used;
    u64 memory_slices_free;
    u64 memory_connections_used;

    void init() {
        requests_total = 0;
        requests_active = 0;
        rate_limit_attempts_total = 0;
        rate_limit_rejected_total = 0;
        for (auto& count : rate_limit_rejected_by_reason) count = 0;
        constexpr i64 kScopeCount = kRateLimitScopeCount;
        for (::safecpp::range_int<0, __int128_t{kScopeCount} + 1> scope; scope < kScopeCount;
             ++scope) {
            rate_limit_rules_evaluated_by_scope[scope.index()] = 0;
            for (::safecpp::range_int<0, __int128_t{kRateLimitRuleReasonCount} + 1> reason;
                 reason < kRateLimitRuleReasonCount;
                 ++reason)
                rate_limit_rules_rejected_by_scope_reason[scope.index()][reason.index()] = 0;
        }
        grpc_started = grpc_active = 0;
        for (auto& count : grpc_completed) count = 0;
        grpc_latency.init();
        for (auto& count : background_timer_events) count = 0;
        connections_total = 0;
        connections_active = 0;
        connections_closed = 0;
        request_latency.init();
        memory_arena_used = 0;
        memory_slices_used = 0;
        memory_slices_free = 0;
        memory_connections_used = 0;
    }

    // --- Recording helpers (called from shard thread) ---

    void on_accept() {
        TelemetryCounter<u64>::increment(&connections_total);
        if (!try_add_to(&connections_active, u64{1})) connections_active = UINT64_MAX;
    }

    void on_close() {
        if (connections_active > 0 && !try_subtract_from(&connections_active, u64{1}))
            RUT_TRAP("active connection count underflow");
        TelemetryCounter<u64>::increment(&connections_closed);
    }

    void on_grpc_start() {
        TelemetryCounter<u64>::increment(&grpc_started);
        if (!try_add_to(&grpc_active, u64{1})) grpc_active = UINT64_MAX;
    }

    void on_grpc_complete(u8 status, u64 duration_us) {
        if (grpc_active > 0 && !try_subtract_from(&grpc_active, u64{1}))
            RUT_TRAP("active gRPC count underflow");
        range_int<0, sizeof(grpc_completed) / sizeof(grpc_completed[0])> status_slot;
        if (!status_slot.try_set(status)) status_slot = range_constant<2>();
        auto& completed = status_slot.at(grpc_completed);
        TelemetryCounter<u64>::increment(&completed);
        grpc_latency.record(duration_us);
    }

    void on_request_start() {
        if (!try_add_to(&requests_active, u64{1})) requests_active = UINT64_MAX;
    }

    void on_rate_limit(const RateLimitDecision& decision) {
        TelemetryCounter<u64>::increment(&rate_limit_attempts_total);
        constexpr i64 kScopeCount = kRateLimitScopeCount;
        constexpr i64 kReasonCount = kRateLimitRuleReasonCount;
        for (::safecpp::range_int<0, __int128_t{kScopeCount} + 1> scope; scope < kScopeCount;
             ++scope) {
            TelemetryCounter<u64>::increment(&rate_limit_rules_evaluated_by_scope[scope.index()],
                                             decision.rules_evaluated_by_scope[scope.index()]);
            for (::safecpp::range_int<0, __int128_t{kReasonCount} + 1> i; i < kReasonCount; ++i)
                TelemetryCounter<u64>::increment(
                    &rate_limit_rules_rejected_by_scope_reason[scope.index()][i.index()],
                    decision.rules_rejected_by_scope_reason[scope.index()][i.index()]);
        }
        if (decision.allowed) return;
        TelemetryCounter<u64>::increment(&rate_limit_rejected_total);
        range_int<0, kRateLimitReasonCount> reason;
        switch (decision.reject_reason) {
            case RateLimitRejectReason::Budget:
                reason = range_constant<0>();
                break;
            case RateLimitRejectReason::ShardCollision:
                reason = range_constant<1>();
                break;
            case RateLimitRejectReason::StateOverflow:
                reason = range_constant<2>();
                break;
            case RateLimitRejectReason::MissingGlobal:
                reason = range_constant<3>();
                break;
            case RateLimitRejectReason::MissingSemanticId:
                reason = range_constant<4>();
                break;
            case RateLimitRejectReason::None:
                reason = range_constant<0>();
                break;
        }
        auto& rejected = reason.at(rate_limit_rejected_by_reason);
        TelemetryCounter<u64>::increment(&rejected);
    }

    void on_request_inactive() {
        if (requests_active > 0 && !try_subtract_from(&requests_active, u64{1}))
            RUT_TRAP("active request count underflow");
    }

    void on_request_complete(u32 duration_us) {
        TelemetryCounter<u64>::increment(&requests_total);
        on_request_inactive();
        request_latency.record(duration_us);
    }
};

// Aggregate metrics across all shards (for Prometheus endpoint).
// Caller provides array of ShardMetrics pointers and count.
// Result is a single ShardMetrics with summed counters and merged histograms.
inline ShardMetrics aggregate_metrics(ShardMetrics* const* shards, u32 count) {
    ShardMetrics agg{};
    agg.init();

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        const auto& s = *shards[i.index()];
        TelemetryCounter<u64>::increment(&agg.requests_total, s.requests_total);
        TelemetryCounter<u64>::increment(&agg.requests_active, s.requests_active);
        TelemetryCounter<u64>::increment(&agg.rate_limit_attempts_total,
                                         s.rate_limit_attempts_total);
        TelemetryCounter<u64>::increment(&agg.rate_limit_rejected_total,
                                         s.rate_limit_rejected_total);
        for (::safecpp::range_int<0, __int128_t{ShardMetrics::kRateLimitReasonCount} + 1> reason;
             reason < ShardMetrics::kRateLimitReasonCount;
             ++reason)
            TelemetryCounter<u64>::increment(&agg.rate_limit_rejected_by_reason[reason.index()],
                                             s.rate_limit_rejected_by_reason[reason.index()]);
        for (::safecpp::range_int<0, __int128_t{ShardMetrics::kRateLimitScopeCount} + 1> scope;
             scope < ShardMetrics::kRateLimitScopeCount;
             ++scope) {
            TelemetryCounter<u64>::increment(
                &agg.rate_limit_rules_evaluated_by_scope[scope.index()],
                s.rate_limit_rules_evaluated_by_scope[scope.index()]);
            for (::safecpp::range_int<0, __int128_t{ShardMetrics::kRateLimitRuleReasonCount} + 1>
                     reason;
                 reason < ShardMetrics::kRateLimitRuleReasonCount;
                 ++reason)
                TelemetryCounter<u64>::increment(
                    &agg.rate_limit_rules_rejected_by_scope_reason[scope.index()][reason.index()],
                    s.rate_limit_rules_rejected_by_scope_reason[scope.index()][reason.index()]);
        }
        for (::safecpp::range_int<0, __int128_t{ShardMetrics::kBackgroundTimerEventCount} + 1>
                 event;
             event < ShardMetrics::kBackgroundTimerEventCount;
             ++event) {
            const i64 count =
                __atomic_load_n(&s.background_timer_events[event.index()], __ATOMIC_RELAXED);
            if (!try_add_to(&agg.background_timer_events[event.index()], count))
                agg.background_timer_events[event.index()] = INT64_MAX;
        }
        TelemetryCounter<u64>::increment(&agg.grpc_started, s.grpc_started);
        TelemetryCounter<u64>::increment(&agg.grpc_active, s.grpc_active);
        for (const auto code : ::safecpp::checked_index_range<17>::constant<17>())
            TelemetryCounter<u64>::increment(&agg.grpc_completed[code.index()],
                                             s.grpc_completed[code.index()]);
        for (::safecpp::range_int<0, __int128_t{LatencyHistogram::kBucketCount} + 1> b;
             b < LatencyHistogram::kBucketCount;
             ++b)
            TelemetryCounter<u64>::increment(&agg.grpc_latency.buckets[b.index()],
                                             s.grpc_latency.buckets[b.index()]);
        TelemetryCounter<u64>::increment(&agg.grpc_latency.sum_us, s.grpc_latency.sum_us);
        TelemetryCounter<u64>::increment(&agg.grpc_latency.count, s.grpc_latency.count);
        TelemetryCounter<u64>::increment(&agg.connections_total, s.connections_total);
        TelemetryCounter<u64>::increment(&agg.connections_active, s.connections_active);
        TelemetryCounter<u64>::increment(&agg.connections_closed, s.connections_closed);
        TelemetryCounter<u64>::increment(&agg.memory_arena_used, s.memory_arena_used);
        TelemetryCounter<u64>::increment(&agg.memory_slices_used, s.memory_slices_used);
        TelemetryCounter<u64>::increment(&agg.memory_slices_free, s.memory_slices_free);
        TelemetryCounter<u64>::increment(&agg.memory_connections_used, s.memory_connections_used);

        for (::safecpp::range_int<0, __int128_t{LatencyHistogram::kBucketCount} + 1> b;
             b < LatencyHistogram::kBucketCount;
             ++b) {
            TelemetryCounter<u64>::increment(&agg.request_latency.buckets[b.index()],
                                             s.request_latency.buckets[b.index()]);
        }
        TelemetryCounter<u64>::increment(&agg.request_latency.sum_us, s.request_latency.sum_us);
        TelemetryCounter<u64>::increment(&agg.request_latency.count, s.request_latency.count);
    }
    return agg;
}

}  // namespace rut
