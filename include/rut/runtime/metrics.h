#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/common/types.h"
#include "rut/runtime/rate_limit.h"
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
        for (u32 i = 0; i < kBucketCount; i++) buckets[i] = 0;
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

struct CustomMetricCatalog;

struct CustomMetricsTable {
    static constexpr i64 kMaxCustomMetrics = 32;
    static constexpr i64 kMaxCustomMetricNameLen = 64;
    using SlotCount = range_int<0, kMaxCustomMetrics + 1>;
    using SlotIndex = range_int<0, kMaxCustomMetrics>;
    using NameCursor = range_int<0, kMaxCustomMetricNameLen + 1>;
    enum class Kind : u8 { None = 0, Counter = 1, Gauge = 2, Histogram = 3 };
    struct Slot {
        char name[kMaxCustomMetricNameLen]{};
        u8 name_len = 0;
        Kind kind = Kind::None;
        u8 published = 0;
        u64 counter_val = 0;
        i64 gauge_val = 0;
        LatencyHistogram hist{};
    };
    Slot slots[kMaxCustomMetrics]{};
    SlotCount count{};
    CustomMetricCatalog* catalog = nullptr;

    [[nodiscard]] static bool is_reserved_name(const char* name, i64 len) {
        if (!name) return false;
        constexpr i64 kLogsEmittedLen = 18;
        constexpr i64 kLogsDroppedLen = 18;
        if (len == kLogsEmittedLen &&
            __builtin_memcmp(name, "logs_emitted_total", kLogsEmittedLen) == 0)
            return true;
        if (len == kLogsDroppedLen &&
            __builtin_memcmp(name, "logs_dropped_total", kLogsDroppedLen) == 0)
            return true;
        return false;
    }

    [[nodiscard]] static bool valid_name(const char* name, i64 len) {
        NameCursor bounded_len;
        if (!name || len <= 0 || !bounded_len.try_set(len)) return false;
        if (is_reserved_name(name, len)) return false;
        const char c0 = name[0];
        if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_' || c0 == ':'))
            return false;
        NameCursor idx;
        if (!idx.try_set(1)) return false;
        while (idx.value() < bounded_len.value()) {
            const char c = name[idx.index()];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == ':'))
                return false;
            if (!idx.try_set((idx + range_constant<1>()).value())) break;
        }
        return true;
    }

    [[nodiscard]] static bool matches_with_suffix(const char* base,
                                                  i64 base_len,
                                                  const char* cand,
                                                  i64 cand_len,
                                                  const char* suffix,
                                                  i64 suffix_len) {
        i64 total = 0;
        if (base_len <= 0 || suffix_len <= 0 || add_overflow(base_len, suffix_len, &total) ||
            cand_len != total)
            return false;
        NameCursor base_bounded;
        NameCursor suffix_bounded;
        if (!base_bounded.try_set(base_len) || !suffix_bounded.try_set(suffix_len)) return false;
        return __builtin_memcmp(cand, base, base_bounded.to_u64()) == 0 &&
               __builtin_memcmp(cand + base_bounded.index(), suffix, suffix_bounded.to_u64()) == 0;
    }

    [[nodiscard]] static bool has_histogram_collision(
        const char* a, i64 a_len, Kind a_kind, const char* b, i64 b_len, Kind b_kind) {
        if (a_kind == Kind::Histogram) {
            if (matches_with_suffix(a, a_len, b, b_len, "_sum", 4) ||
                matches_with_suffix(a, a_len, b, b_len, "_count", 6) ||
                matches_with_suffix(a, a_len, b, b_len, "_bucket", 7))
                return true;
        }
        if (b_kind == Kind::Histogram) {
            if (matches_with_suffix(b, b_len, a, a_len, "_sum", 4) ||
                matches_with_suffix(b, b_len, a, a_len, "_count", 6) ||
                matches_with_suffix(b, b_len, a, a_len, "_bucket", 7))
                return true;
        }
        return false;
    }

    void init(CustomMetricCatalog* cat = nullptr) {
        count = {};
        catalog = cat;
        checked_index_range<kMaxCustomMetrics> range;
        if (!decltype(range)::try_make(kMaxCustomMetrics, &range)) return;
        for (const auto slot_idx : range) {
            auto& slot = slot_idx.at(slots);
            __builtin_memset(slot.name, 0, sizeof(slot.name));
            slot.name_len = 0;
            slot.kind = Kind::None;
            slot.published = 0;
            slot.counter_val = 0;
            slot.gauge_val = 0;
            slot.hist.init();
        }
    }

    [[nodiscard]] Slot* find_or_add(const char* name, i64 len, Kind kind);
};

// Process-wide bounded catalog of custom metric names and kinds.
// Accessed only on the cold first-touch registration path per shard; the hot
// path reads and mutates the shard-local CustomMetricsTable without locking.
// Enforcing the 32-slot cap here guarantees every accepted metric across all
// shards can be aggregated and exported without silent truncation.
struct CustomMetricCatalog {
    static constexpr i64 kMaxCustomMetrics = CustomMetricsTable::kMaxCustomMetrics;
    static constexpr i64 kMaxCustomMetricNameLen = CustomMetricsTable::kMaxCustomMetricNameLen;
    using SlotCount = CustomMetricsTable::SlotCount;
    using SlotIndex = CustomMetricsTable::SlotIndex;
    struct Entry {
        char name[kMaxCustomMetricNameLen]{};
        u8 name_len = 0;
        CustomMetricsTable::Kind kind = CustomMetricsTable::Kind::None;
    };
    Entry entries[kMaxCustomMetrics]{};
    SlotCount count{};
    u8 lock_state = 0;

    void init() {
        count = {};
        lock_state = 0;
        checked_index_range<kMaxCustomMetrics> range;
        if (!decltype(range)::try_make(kMaxCustomMetrics, &range)) return;
        for (const auto idx : range) {
            auto& e = idx.at(entries);
            __builtin_memset(e.name, 0, sizeof(e.name));
            e.name_len = 0;
            e.kind = CustomMetricsTable::Kind::None;
        }
    }

    [[nodiscard]] bool find_or_register(const char* name,
                                        i64 len,
                                        CustomMetricsTable::Kind kind,
                                        SlotIndex* out_slot) {
        if (!out_slot || !CustomMetricsTable::valid_name(name, len)) return false;
        CustomMetricsTable::NameCursor bounded_len;
        if (!bounded_len.try_set(len)) return false;
        while (__atomic_exchange_n(&lock_state, u8{1}, __ATOMIC_ACQUIRE) != 0) {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
        bool ok = false;
        bool matched = false;
        bool conflict = false;
        SlotCount cur{};
        while (cur.value() < count.value()) {
            SlotIndex idx;
            if (!idx.try_set(cur.value())) break;
            const auto& e = idx.at(entries);
            const i64 e_len = range_int{e.name_len}.value();
            if (e_len == len && __builtin_memcmp(e.name, name, bounded_len.to_u64()) == 0) {
                matched = true;
                if (e.kind == kind) {
                    *out_slot = idx;
                    ok = true;
                }
                break;
            }
            if (CustomMetricsTable::has_histogram_collision(
                    e.name, e_len, e.kind, name, len, kind)) {
                conflict = true;
                break;
            }
            if (!cur.try_set((cur + range_constant<1>()).value())) break;
        }
        if (!matched && !conflict && count.value() < kMaxCustomMetrics) {
            SlotIndex new_idx;
            SlotCount next_count;
            if (new_idx.try_set(count.value()) &&
                next_count.try_set((count + range_constant<1>()).value())) {
                auto& e = new_idx.at(entries);
                __builtin_memcpy(e.name, name, bounded_len.to_u64());
                e.name_len = bounded_len.to<u8>();
                e.kind = kind;
                count = next_count;
                *out_slot = new_idx;
                ok = true;
            }
        }
        __atomic_store_n(&lock_state, u8{0}, __ATOMIC_RELEASE);
        return ok;
    }
};

[[nodiscard]] inline CustomMetricsTable::Slot* CustomMetricsTable::find_or_add(const char* name,
                                                                               i64 len,
                                                                               Kind kind) {
    if (!valid_name(name, len)) return nullptr;
    NameCursor bounded_len;
    if (!bounded_len.try_set(len)) return nullptr;
    SlotCount cur{};
    while (cur.value() < count.value()) {
        SlotIndex idx;
        if (!idx.try_set(cur.value())) break;
        auto& slot = idx.at(slots);
        if (slot.kind != Kind::None) {
            const i64 slot_len = range_int{slot.name_len}.value();
            if (slot_len == len && __builtin_memcmp(slot.name, name, bounded_len.to_u64()) == 0)
                return slot.kind == kind ? &slot : nullptr;
            if (catalog == nullptr &&
                has_histogram_collision(slot.name, slot_len, slot.kind, name, len, kind))
                return nullptr;
        }
        if (!cur.try_set((cur + range_constant<1>()).value())) break;
    }
    if (catalog != nullptr) {
        SlotIndex slot_idx;
        if (!catalog->find_or_register(name, len, kind, &slot_idx)) return nullptr;
        auto& slot = slot_idx.at(slots);
        if (slot.kind == Kind::None) {
            __builtin_memcpy(slot.name, name, bounded_len.to_u64());
            slot.name_len = bounded_len.to<u8>();
            slot.kind = kind;
            slot.counter_val = 0;
            slot.gauge_val = 0;
            slot.hist.init();
            // Publish with release ordering after all slot metadata and initial
            // values are written so cross-shard readers on weakly ordered
            // architectures (ARM64) never observe a half-initialized slot.
            __atomic_store_n(&slot.published, u8{1}, __ATOMIC_RELEASE);
        }
        SlotCount next_end;
        if (next_end.try_set((slot_idx + range_constant<1>()).value()) &&
            next_end.value() > count.value())
            count = next_end;
        return slot.kind == kind ? &slot : nullptr;
    }
    if (count.value() >= kMaxCustomMetrics) return nullptr;
    SlotIndex new_idx;
    SlotCount next_count;
    if (!new_idx.try_set(count.value()) ||
        !next_count.try_set((count + range_constant<1>()).value()))
        return nullptr;
    auto& slot = new_idx.at(slots);
    __builtin_memcpy(slot.name, name, bounded_len.to_u64());
    slot.name_len = bounded_len.to<u8>();
    slot.kind = kind;
    slot.counter_val = 0;
    slot.gauge_val = 0;
    slot.hist.init();
    __atomic_store_n(&slot.published, u8{1}, __ATOMIC_RELEASE);
    count = next_count;
    return &slot;
}

[[nodiscard]] inline CustomMetricCatalog* shared_custom_metrics_catalog() {
    static CustomMetricCatalog catalog{};
    return &catalog;
}

[[nodiscard]] inline CustomMetricsTable* shard_custom_metrics_storage(i64 shard_id) {
    static CustomMetricsTable tables[kMaxShards]{};
    range_int<0, kMaxShards> idx;
    return idx.try_set(shard_id) ? &idx.at(tables) : nullptr;
}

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
        if (count < INT64_MAX)
            __atomic_store_n(
                &background_timer_events[std::to_underlying(event)], count + 1, __ATOMIC_RELAXED);
    }

    // --- Connection metrics ---
    u64 connections_total;   // total accepted
    u64 connections_active;  // currently open

    // --- Custom user metrics & structured logs (S3.3a, out-of-line table keeps ShardMetrics small)
    // ---
    CustomMetricsTable* custom = nullptr;
    u64 custom_logs_emitted = 0;
    u64 custom_logs_dropped = 0;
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
        for (i64 scope = 0; scope < kScopeCount; scope++) {
            rate_limit_rules_evaluated_by_scope[scope] = 0;
            for (u32 reason = 0; reason < kRateLimitRuleReasonCount; reason++)
                rate_limit_rules_rejected_by_scope_reason[scope][reason] = 0;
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
        custom = nullptr;
        custom_logs_emitted = 0;
        custom_logs_dropped = 0;
    }

    void attach_custom(i64 shard_id, CustomMetricCatalog* catalog = nullptr) {
        if (catalog == nullptr) {
            catalog = shared_custom_metrics_catalog();
            if (shard_id == 0) catalog->init();
        }
        custom = shard_custom_metrics_storage(shard_id);
        if (custom) custom->init(catalog);
    }

    [[nodiscard]] bool inc_custom_counter(const char* name, i64 len, i64 delta) {
        range_int<0, __int128_t{INT64_MAX} + 1> bounded_delta;
        if (!custom || !bounded_delta.try_set(delta)) return false;
        auto* slot = custom->find_or_add(name, len, CustomMetricsTable::Kind::Counter);
        if (!slot) return false;
        TelemetryCounter<u64>::increment(&slot->counter_val, bounded_delta.to_u64());
        return true;
    }

    [[nodiscard]] bool set_custom_gauge(const char* name, i64 len, i64 value) {
        if (!custom) return false;
        auto* slot = custom->find_or_add(name, len, CustomMetricsTable::Kind::Gauge);
        if (!slot) return false;
        slot->gauge_val = value;
        return true;
    }

    [[nodiscard]] bool observe_custom_histogram(const char* name, i64 len, i64 value_us) {
        range_int<0, __int128_t{INT64_MAX} + 1> bounded_us;
        if (!custom || !bounded_us.try_set(value_us)) return false;
        auto* slot = custom->find_or_add(name, len, CustomMetricsTable::Kind::Histogram);
        if (!slot) return false;
        slot->hist.record(bounded_us.to_u64());
        return true;
    }

    void on_custom_log(bool emitted) {
        if (emitted)
            TelemetryCounter<u64>::increment(&custom_logs_emitted);
        else
            TelemetryCounter<u64>::increment(&custom_logs_dropped);
    }

    // --- Recording helpers (called from shard thread) ---

    void on_accept() {
        TelemetryCounter<u64>::increment(&connections_total);
        if (!try_add_to(&connections_active, u64{1})) connections_active = UINT64_MAX;
    }

    void on_close() {
        if (connections_active > 0) connections_active--;
        TelemetryCounter<u64>::increment(&connections_closed);
    }

    void on_grpc_start() {
        TelemetryCounter<u64>::increment(&grpc_started);
        if (!try_add_to(&grpc_active, u64{1})) grpc_active = UINT64_MAX;
    }

    void on_grpc_complete(u8 status, u64 duration_us) {
        if (grpc_active > 0) grpc_active--;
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
        for (i64 scope = 0; scope < kScopeCount; scope++) {
            TelemetryCounter<u64>::increment(&rate_limit_rules_evaluated_by_scope[scope],
                                             decision.rules_evaluated_by_scope[scope]);
            for (i64 i = 0; i < kReasonCount; i++)
                TelemetryCounter<u64>::increment(
                    &rate_limit_rules_rejected_by_scope_reason[scope][i],
                    decision.rules_rejected_by_scope_reason[scope][i]);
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

    void on_request_complete(u32 duration_us) {
        TelemetryCounter<u64>::increment(&requests_total);
        if (requests_active > 0) requests_active--;
        request_latency.record(duration_us);
    }
};

[[nodiscard]] inline i64 saturating_add_i64(i64 a, i64 b) {
    i64 sum = 0;
    if (add_overflow(a, b, &sum)) return b < 0 ? INT64_MIN : INT64_MAX;
    return sum;
}

// Aggregate metrics across all shards (for Prometheus endpoint).
// Caller provides array of ShardMetrics pointers and count.
// Result is a single ShardMetrics with summed counters and merged histograms.
[[nodiscard]] inline ShardMetrics aggregate_metrics(ShardMetrics* const* shards,
                                                    i64 count,
                                                    CustomMetricsTable* custom_out = nullptr) {
    ShardMetrics agg;
    agg.init();
    if (custom_out) {
        custom_out->init();
        agg.custom = custom_out;
    }

    range_int<0, __int128_t{UINT32_MAX} + 1> shard_count;
    if (!shards || count <= 0 || !shard_count.try_set(count)) return agg;

    for (range_int<0, __int128_t{UINT32_MAX} + 1> i{}; i.value() < shard_count.value();) {
        const auto& s = *shards[i.index()];
        TelemetryCounter<u64>::increment(&agg.requests_total, s.requests_total);
        TelemetryCounter<u64>::increment(&agg.requests_active, s.requests_active);
        TelemetryCounter<u64>::increment(&agg.rate_limit_attempts_total,
                                         s.rate_limit_attempts_total);
        TelemetryCounter<u64>::increment(&agg.rate_limit_rejected_total,
                                         s.rate_limit_rejected_total);
        for (u32 reason = 0; reason < ShardMetrics::kRateLimitReasonCount; reason++)
            TelemetryCounter<u64>::increment(&agg.rate_limit_rejected_by_reason[reason],
                                             s.rate_limit_rejected_by_reason[reason]);
        for (u32 scope = 0; scope < ShardMetrics::kRateLimitScopeCount; scope++) {
            TelemetryCounter<u64>::increment(&agg.rate_limit_rules_evaluated_by_scope[scope],
                                             s.rate_limit_rules_evaluated_by_scope[scope]);
            for (u32 reason = 0; reason < ShardMetrics::kRateLimitRuleReasonCount; reason++)
                TelemetryCounter<u64>::increment(
                    &agg.rate_limit_rules_rejected_by_scope_reason[scope][reason],
                    s.rate_limit_rules_rejected_by_scope_reason[scope][reason]);
        }
        for (i64 event = 0; event < ShardMetrics::kBackgroundTimerEventCount; ++event) {
            i64 sum = 0;
            const i64 count = s.background_timer_count(static_cast<BackgroundTimerEvent>(event));
            agg.background_timer_events[event] =
                add_overflow(agg.background_timer_events[event], count, &sum) ? INT64_MAX : sum;
        }
        TelemetryCounter<u64>::increment(&agg.grpc_started, s.grpc_started);
        TelemetryCounter<u64>::increment(&agg.grpc_active, s.grpc_active);
        for (u32 code = 0; code < 17; code++)
            TelemetryCounter<u64>::increment(&agg.grpc_completed[code], s.grpc_completed[code]);
        for (u32 b = 0; b < LatencyHistogram::kBucketCount; b++)
            TelemetryCounter<u64>::increment(&agg.grpc_latency.buckets[b],
                                             s.grpc_latency.buckets[b]);
        TelemetryCounter<u64>::increment(&agg.grpc_latency.sum_us, s.grpc_latency.sum_us);
        TelemetryCounter<u64>::increment(&agg.grpc_latency.count, s.grpc_latency.count);
        TelemetryCounter<u64>::increment(&agg.connections_total, s.connections_total);
        TelemetryCounter<u64>::increment(&agg.connections_active, s.connections_active);
        TelemetryCounter<u64>::increment(&agg.connections_closed, s.connections_closed);
        TelemetryCounter<u64>::increment(&agg.memory_arena_used, s.memory_arena_used);
        TelemetryCounter<u64>::increment(&agg.memory_slices_used, s.memory_slices_used);
        TelemetryCounter<u64>::increment(&agg.memory_slices_free, s.memory_slices_free);
        TelemetryCounter<u64>::increment(&agg.memory_connections_used, s.memory_connections_used);

        for (u32 b = 0; b < LatencyHistogram::kBucketCount; b++) {
            TelemetryCounter<u64>::increment(&agg.request_latency.buckets[b],
                                             s.request_latency.buckets[b]);
        }
        TelemetryCounter<u64>::increment(&agg.request_latency.sum_us, s.request_latency.sum_us);
        TelemetryCounter<u64>::increment(&agg.request_latency.count, s.request_latency.count);

        TelemetryCounter<u64>::increment(&agg.custom_logs_emitted, s.custom_logs_emitted);
        TelemetryCounter<u64>::increment(&agg.custom_logs_dropped, s.custom_logs_dropped);
        if (custom_out && s.custom) {
            checked_index_range<CustomMetricsTable::kMaxCustomMetrics> custom_slots;
            if (decltype(custom_slots)::try_make(CustomMetricsTable::kMaxCustomMetrics,
                                                 &custom_slots)) {
                for (const auto idx : custom_slots) {
                    const auto& src = idx.at(s.custom->slots);
                    if (__atomic_load_n(&src.published, __ATOMIC_ACQUIRE) == 0 ||
                        src.kind == CustomMetricsTable::Kind::None)
                        continue;
                    const auto src_kind = src.kind;
                    auto* dst = custom_out->find_or_add(
                        src.name, range_int{src.name_len}.value(), src_kind);
                    if (dst != nullptr) {
                        if (src_kind == CustomMetricsTable::Kind::Counter) {
                            TelemetryCounter<u64>::increment(&dst->counter_val, src.counter_val);
                        } else if (src_kind == CustomMetricsTable::Kind::Gauge) {
                            dst->gauge_val = saturating_add_i64(dst->gauge_val, src.gauge_val);
                        } else if (src_kind == CustomMetricsTable::Kind::Histogram) {
                            checked_index_range<LatencyHistogram::kBucketCount> buckets;
                            if (decltype(buckets)::try_make(LatencyHistogram::kBucketCount,
                                                            &buckets)) {
                                for (const auto b : buckets)
                                    TelemetryCounter<u64>::increment(&b.at(dst->hist.buckets),
                                                                     b.at(src.hist.buckets));
                            }
                            TelemetryCounter<u64>::increment(&dst->hist.sum_us, src.hist.sum_us);
                            TelemetryCounter<u64>::increment(&dst->hist.count, src.hist.count);
                        }
                    }
                }
            }
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return agg;
}

// Thread-local active shard metrics for background timer callbacks (which run
// without a Connection*). HTTP/WS handlers pass ConnectionBase::shard_metrics.
[[nodiscard]] inline ShardMetrics*& current_thread_shard_metrics() {
    thread_local ShardMetrics* active = nullptr;
    return active;
}

struct ScopedShardMetrics {
    ShardMetrics* prev = nullptr;
    explicit ScopedShardMetrics(ShardMetrics* m) : prev(current_thread_shard_metrics()) {
        current_thread_shard_metrics() = m;
    }
    ~ScopedShardMetrics() { current_thread_shard_metrics() = prev; }
    ScopedShardMetrics(const ScopedShardMetrics&) = delete;
    [[nodiscard]] ScopedShardMetrics& operator=(const ScopedShardMetrics&) = delete;
};

template <typename Loop>
[[nodiscard]] inline ShardMetrics* loop_shard_metrics(Loop* loop) {
    if constexpr (requires { loop->metrics; }) {
        return loop ? loop->metrics : nullptr;
    } else {
        return nullptr;
    }
}

}  // namespace rut
