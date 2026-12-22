#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/metrics.h"
#include <utility>

// Prometheus text-format (v0.0.4) serializer for aggregated ShardMetrics.
// Pure and allocation-free: the caller provides the output buffer. No stdlib —
// integers and the histogram sum are formatted by hand. Returns the number of
// bytes written, or 0 if the output would not fit in `cap` (nothing partial is
// relied upon by callers; they treat 0 as "buffer too small").
namespace rut {

namespace prom_detail {

// Append helper that tracks overflow. Once the buffer is exceeded it stops
// writing but keeps the `ok` flag false so the caller can reject the result.
struct Writer {
    char* buf;
    i64 cap;
    range_int<0, __int128_t{UINT32_MAX} + 1> len;
    bool ok = true;

    void ch(char c) {
        range_int<1, __int128_t{UINT32_MAX} + 1> next;
        if (!next.try_set((len + range_constant<1>()).value())) {
            ok = false;
            return;
        }
        const auto slot = next - range_constant<1>();
        if (slot < cap)
            buf[slot.index()] = c;
        else
            ok = false;
        len = next;
    }
    void str(const char* s) {
        while (*s != '\0') ch(*s++);
    }
    void strn(const char* s, i64 n) {
        if (!s || n <= 0) return;
        CustomMetricsTable::NameCursor limit;
        if (!limit.try_set(n)) {
            ok = false;
            return;
        }
        CustomMetricsTable::NameCursor idx{};
        while (idx.value() < limit.value()) {
            ch(s[idx.index()]);
            if (!idx.try_set((idx + range_constant<1>()).value())) break;
        }
    }
    void i64v(i64 v) {
        char tmp[kFormatIntegerBufferSize];
        const Str digits = format_integer(v, tmp);
        range_int<1, kFormatIntegerBufferSize + 1> length;
        if (!length.try_set(digits.len.value()))
            RUT_TRAP("prometheus i64 formatter length escaped its range");
        range_int<0, kFormatIntegerBufferSize> index;
        while (index.value() < length.value()) {
            ch(digits.ptr[index.index()]);
            const auto next = index + range_constant<1>();
            if (next.value() == length.value()) break;
            if (!index.try_set(next.value())) {
                ok = false;
                return;
            }
        }
    }
    void u64v(u64 v) {
        char tmp[20];
        const Str digits = format_unsigned_integer(v, tmp);
        range_int<1, 21> length;
        if (!length.try_set(digits.len.value()))
            RUT_TRAP("prometheus u64 formatter length escaped its range");
        range_int<0, kFormatIntegerBufferSize> index;
        while (index.value() < length.value()) {
            ch(digits.ptr[index.index()]);
            const auto next = index + range_constant<1>();
            if (next.value() == length.value()) break;
            if (!index.try_set(next.value())) {
                RUT_TRAP("prometheus u64 formatter cursor escaped its range");
            }
        }
    }
    // Append microseconds as a fixed-point seconds value: <int>.<6-digit frac>.
    void seconds_from_us(u64 us) {
        u64v(bounded_quotient<1'000'000>(us).to_u64());
        ch('.');
        auto frac = bounded_remainder<1'000'000>(us);
        // Zero-pad to 6 digits.
        char d[6];
        range_int<0, 7> remaining = range_constant<6>();
        while (remaining > 0) {
            const auto index = remaining.max(range_constant<1>()) - range_constant<1>();
            index.at(d) = last_decimal_digit(frac.to_u64());
            const auto next = frac.divided_by<10>();
            if (!frac.try_set(next.value())) RUT_TRAP("prometheus fraction escaped its range");
            remaining = index;
        }
        range_int<0, 6> index;
        do {
            ch(index.at(d));
        } while (index.try_set((index + range_constant<1>()).value()));
    }
};

// Emit one "# HELP/# TYPE/name value" counter or gauge block.
inline void emit_scalar(
    Writer& w, const char* name, const char* help, const char* type, u64 value) {
    w.str("# HELP ");
    w.str(name);
    w.ch(' ');
    w.str(help);
    w.ch('\n');
    w.str("# TYPE ");
    w.str(name);
    w.ch(' ');
    w.str(type);
    w.ch('\n');
    w.str(name);
    w.ch(' ');
    w.u64v(value);
    w.ch('\n');
}

}  // namespace prom_detail

// Cumulative `le` upper bounds (seconds) for LatencyHistogram::kBounds, plus the
// implicit +Inf. Indices align with kBounds[0..kBucketCount-1]; the last bound
// (≥5s) maps to +Inf.
inline const char* const kPromLatencyLe[LatencyHistogram::kBucketCount] = {
    "0.0001", "0.0005", "0.001", "0.005", "0.01", "0.05", "0.1", "0.5", "1", "5", "+Inf"};

[[nodiscard]] inline i64 format_prometheus(const ShardMetrics& m, char* buf, i64 cap) {
    prom_detail::Writer w{buf, cap < 0 ? 0 : cap};
    using prom_detail::emit_scalar;

    emit_scalar(w, "rut_requests_total", "Total completed requests.", "counter", m.requests_total);
    emit_scalar(w,
                "rut_requests_active",
                "Requests currently being processed.",
                "gauge",
                m.requests_active);
    emit_scalar(w,
                "rut_rate_limit_attempts_total",
                "Requests evaluated by rate-limit admission.",
                "counter",
                m.rate_limit_attempts_total);
    emit_scalar(w,
                "rut_rate_limit_rejected_total",
                "Requests rejected by rate-limit admission.",
                "counter",
                m.rate_limit_rejected_total);
    static constexpr const char* kRateLimitReasons[] = {
        "budget", "shard_collision", "state_overflow", "missing_global", "missing_id"};
    w.str("# HELP rut_rate_limit_rejected_reason_total Rate-limit rejections by reason.\n");
    w.str("# TYPE rut_rate_limit_rejected_reason_total counter\n");
    for (u32 i = 0; i < ShardMetrics::kRateLimitReasonCount; i++) {
        w.str("rut_rate_limit_rejected_reason_total{reason=\"");
        w.str(kRateLimitReasons[i]);
        w.str("\"} ");
        w.u64v(m.rate_limit_rejected_by_reason[i]);
        w.ch('\n');
    }
    static constexpr const char* kRateLimitScopes[] = {"shard", "global"};
    w.str("# HELP rut_rate_limit_rules_evaluated_total Active rate-limit rules evaluated.\n");
    w.str("# TYPE rut_rate_limit_rules_evaluated_total counter\n");
    for (u32 scope = 0; scope < ShardMetrics::kRateLimitScopeCount; scope++) {
        w.str("rut_rate_limit_rules_evaluated_total{scope=\"");
        w.str(kRateLimitScopes[scope]);
        w.str("\"} ");
        w.u64v(m.rate_limit_rules_evaluated_by_scope[scope]);
        w.ch('\n');
    }
    w.str("# HELP rut_rate_limit_rules_rejected_total Active rate-limit rules rejected.\n");
    w.str("# TYPE rut_rate_limit_rules_rejected_total counter\n");
    for (u32 scope = 0; scope < ShardMetrics::kRateLimitScopeCount; scope++) {
        for (u32 reason = 0; reason < ShardMetrics::kRateLimitRuleReasonCount; reason++) {
            w.str("rut_rate_limit_rules_rejected_total{scope=\"");
            w.str(kRateLimitScopes[scope]);
            w.str("\",reason=\"");
            w.str(kRateLimitReasons[reason]);
            w.str("\"} ");
            w.u64v(m.rate_limit_rules_rejected_by_scope_reason[scope][reason]);
            w.ch('\n');
        }
    }
    static constexpr const char* kTimerOutcomes[] = {
        "started", "coalesced", "queue_full", "stale", "expired"};
    static constexpr BackgroundTimerEvent kTimerEvents[] = {
        BackgroundTimerEvent::Started,
        BackgroundTimerEvent::Coalesced,
        BackgroundTimerEvent::QueueFull,
        BackgroundTimerEvent::Stale,
        BackgroundTimerEvent::Expired,
    };
    static_assert(sizeof(kTimerOutcomes) / sizeof(kTimerOutcomes[0]) ==
                  std::to_underlying(BackgroundTimerEvent::LateStart));
    static_assert(sizeof(kTimerEvents) / sizeof(kTimerEvents[0]) ==
                  std::to_underlying(BackgroundTimerEvent::LateStart));
    w.str("# HELP rut_background_timer_triggers_total Background timer triggers by outcome.\n");
    w.str("# TYPE rut_background_timer_triggers_total counter\n");
    for (unsigned outcome = 0; outcome < std::to_underlying(BackgroundTimerEvent::LateStart);
         ++outcome) {
        w.str("rut_background_timer_triggers_total{outcome=\"");
        w.str(kTimerOutcomes[outcome]);
        w.str("\"} ");
        w.u64v(range_int{m.background_timer_count(kTimerEvents[outcome])}
                   .max(range_constant<0>())
                   .to_u64());
        w.ch('\n');
    }
    emit_scalar(w,
                "rut_background_timer_late_starts_total",
                "Background timer callbacks started after their scheduled time.",
                "counter",
                range_int{m.background_timer_count(BackgroundTimerEvent::LateStart)}
                    .max(range_constant<0>())
                    .to_u64());
    emit_scalar(
        w, "rut_connections_total", "Total accepted connections.", "counter", m.connections_total);
    emit_scalar(
        w, "rut_connections_active", "Currently open connections.", "gauge", m.connections_active);
    emit_scalar(
        w, "rut_connections_closed", "Total closed connections.", "counter", m.connections_closed);

    emit_scalar(
        w, "rut_grpc_started_total", "Total admitted native gRPC RPCs.", "counter", m.grpc_started);
    emit_scalar(w, "rut_grpc_active", "Native gRPC RPCs currently active.", "gauge", m.grpc_active);
    w.str("# HELP rut_grpc_completed_total Retired native gRPC RPCs by final status.\n");
    w.str("# TYPE rut_grpc_completed_total counter\n");
    for (u32 code = 0; code < 17; code++) {
        w.str("rut_grpc_completed_total{grpc_status=\"");
        w.u64v(code);
        w.str("\"} ");
        w.u64v(m.grpc_completed[code]);
        w.ch('\n');
    }
    w.str("# HELP rut_grpc_duration_seconds Native gRPC RPC lifetime in seconds.\n");
    w.str("# TYPE rut_grpc_duration_seconds histogram\n");
    u64 grpc_cumulative = 0;
    for (u32 i = 0; i < LatencyHistogram::kBucketCount; i++) {
        TelemetryCounter<u64>::increment(&grpc_cumulative, m.grpc_latency.buckets[i]);
        w.str("rut_grpc_duration_seconds_bucket{le=\"");
        w.str(kPromLatencyLe[i]);
        w.str("\"} ");
        w.u64v(grpc_cumulative);
        w.ch('\n');
    }
    w.str("rut_grpc_duration_seconds_sum ");
    w.seconds_from_us(m.grpc_latency.sum_us);
    w.str("\nrut_grpc_duration_seconds_count ");
    w.u64v(m.grpc_latency.count);
    w.ch('\n');

    // Request latency histogram (cumulative buckets, then _sum/_count).
    w.str("# HELP rut_request_duration_seconds Request duration in seconds.\n");
    w.str("# TYPE rut_request_duration_seconds histogram\n");
    u64 cumulative = 0;
    for (u32 i = 0; i < LatencyHistogram::kBucketCount; i++) {
        TelemetryCounter<u64>::increment(&cumulative, m.request_latency.buckets[i]);
        w.str("rut_request_duration_seconds_bucket{le=\"");
        w.str(kPromLatencyLe[i]);
        w.str("\"} ");
        w.u64v(cumulative);
        w.ch('\n');
    }
    w.str("rut_request_duration_seconds_sum ");
    w.seconds_from_us(m.request_latency.sum_us);
    w.ch('\n');
    w.str("rut_request_duration_seconds_count ");
    w.u64v(m.request_latency.count);
    w.ch('\n');

    emit_scalar(
        w, "rut_memory_arena_used_bytes", "Arena bytes in use.", "gauge", m.memory_arena_used);
    emit_scalar(w,
                "rut_memory_slices_used",
                "Network buffer slices in use.",
                "gauge",
                m.memory_slices_used);
    emit_scalar(
        w, "rut_memory_slices_free", "Free network buffer slices.", "gauge", m.memory_slices_free);
    emit_scalar(w,
                "rut_memory_connections_used",
                "Connection slots in use.",
                "gauge",
                m.memory_connections_used);
    emit_scalar(w,
                "rut_custom_logs_emitted_total",
                "Structured log records emitted via log.emit.",
                "counter",
                m.custom_logs_emitted);
    emit_scalar(w,
                "rut_custom_logs_dropped_total",
                "Structured log records dropped via log.emit.",
                "counter",
                m.custom_logs_dropped);
    if (m.custom) {
        CustomMetricsTable::SlotCount cm{};
        while (cm.value() < m.custom->count.value()) {
            CustomMetricsTable::SlotIndex slot_idx;
            if (!slot_idx.try_set(cm.value())) break;
            const auto& slot = slot_idx.at(m.custom->slots);
            const i64 name_len = range_int{slot.name_len}.value();
            if (slot.kind == CustomMetricsTable::Kind::Counter) {
                w.str("# TYPE rut_custom_");
                w.strn(slot.name, name_len);
                w.str(" counter\nrut_custom_");
                w.strn(slot.name, name_len);
                w.ch(' ');
                w.u64v(slot.counter_val);
                w.ch('\n');
            } else if (slot.kind == CustomMetricsTable::Kind::Gauge) {
                w.str("# TYPE rut_custom_");
                w.strn(slot.name, name_len);
                w.str(" gauge\nrut_custom_");
                w.strn(slot.name, name_len);
                w.ch(' ');
                w.i64v(slot.gauge_val);
                w.ch('\n');
            } else if (slot.kind == CustomMetricsTable::Kind::Histogram) {
                w.str("# TYPE rut_custom_");
                w.strn(slot.name, name_len);
                w.str(" histogram\n");
                u64 cum = 0;
                checked_index_range<LatencyHistogram::kBucketCount> buckets;
                if (decltype(buckets)::try_make(LatencyHistogram::kBucketCount, &buckets)) {
                    for (const auto b : buckets) {
                        TelemetryCounter<u64>::increment(&cum, b.at(slot.hist.buckets));
                        w.str("rut_custom_");
                        w.strn(slot.name, name_len);
                        w.str("_bucket{le=\"");
                        w.str(b.at(kPromLatencyLe));
                        w.str("\"} ");
                        w.u64v(cum);
                        w.ch('\n');
                    }
                }
                w.str("rut_custom_");
                w.strn(slot.name, name_len);
                w.str("_sum ");
                w.seconds_from_us(slot.hist.sum_us);
                w.str("\nrut_custom_");
                w.strn(slot.name, name_len);
                w.str("_count ");
                w.u64v(slot.hist.count);
                w.ch('\n');
            }
            if (!cm.try_set((cm + range_constant<1>()).value())) break;
        }
    }

    decltype(cap) written = 0;
    return w.ok && w.len.to(&written) ? written : 0;
}

}  // namespace rut
