#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

inline constexpr i64 kOtlpTraceIdBytes = 16;
inline constexpr i64 kOtlpSpanIdBytes = 8;
inline constexpr i64 kOtlpSpanNameCap = 64;
inline constexpr i64 kOtlpHttpMethodCap = 16;
inline constexpr i64 kOtlpUpstreamNameCap = 64;

enum class OtlpSpanKind : u8 {
    Internal = 1,
    Server = 2,
    Client = 3,
};

enum class OtlpStatusCode : u8 {
    Unset = 0,
    Ok = 1,
    Error = 2,
};

struct OtlpSpanRecord {
    u8 trace_id[kOtlpTraceIdBytes]{};
    u8 span_id[kOtlpSpanIdBytes]{};
    u8 parent_span_id[kOtlpSpanIdBytes]{};
    bool has_parent = false;
    OtlpSpanKind kind = OtlpSpanKind::Internal;
    OtlpStatusCode status = OtlpStatusCode::Unset;
    u64 start_time_unix_ns = 0;
    u64 end_time_unix_ns = 0;
    i64 http_status_code = 0;
    char name[kOtlpSpanNameCap]{};
    i64 name_len = 0;
    char http_method[kOtlpHttpMethodCap]{};
    i64 http_method_len = 0;
    char upstream_name[kOtlpUpstreamNameCap]{};
    i64 upstream_name_len = 0;

    [[nodiscard]] bool valid() const noexcept;
};

// Per-shard zero-heap-allocation bounded FIFO ring buffer for OTLP spans.
// Never blocks the hot path under exporter backpressure: drops new spans when
// full and tracks drop counters for observability.
class OtlpSpanRing {
public:
    static constexpr i64 kMaxBufferedSpans = 256;

    [[nodiscard]] bool push(const OtlpSpanRecord& span) noexcept;
    [[nodiscard]] bool pop(OtlpSpanRecord* out) noexcept;
    [[nodiscard]] bool peek_at(i64 offset, OtlpSpanRecord* out) const noexcept;

    [[nodiscard]] i64 size() const noexcept { return count_.value(); }
    [[nodiscard]] bool empty() const noexcept { return count_.value() == 0; }
    [[nodiscard]] bool full() const noexcept { return count_.value() == kMaxBufferedSpans; }

    [[nodiscard]] i64 accepted_total() const noexcept { return accepted_total_; }
    [[nodiscard]] i64 backpressure_dropped_total() const noexcept {
        return backpressure_dropped_total_;
    }
    [[nodiscard]] i64 invalid_dropped_total() const noexcept { return invalid_dropped_total_; }

private:
    OtlpSpanRecord slots_[kMaxBufferedSpans];
    range_int<0, kMaxBufferedSpans> head_{};
    range_int<0, kMaxBufferedSpans + 1> count_{};
    i64 accepted_total_ = 0;
    i64 backpressure_dropped_total_ = 0;
    i64 invalid_dropped_total_ = 0;
};

// Serialize a slice of validated spans into an OpenTelemetry OTLP/HTTP JSON
// (`v1/traces`) payload. Returns exact byte count written (without NUL) on
// success, or 0 fail-closed on invalid input or insufficient `out_cap`.
[[nodiscard]] i64 encode_otlp_traces_json(const char* service_name,
                                          i64 service_name_len,
                                          const OtlpSpanRecord* spans,
                                          i64 span_count,
                                          char* out,
                                          i64 out_cap) noexcept;

// Peek and drain up to `max_spans` spans from `ring` into `out` as a single
// OTLP/HTTP JSON batch. If `out_cap` is too small for even 1 span, leaves
// `ring` intact (no spans lost), sets `*out_drained_count = 0`, and returns 0.
[[nodiscard]] i64 drain_otlp_batch_json(OtlpSpanRing* ring,
                                        const char* service_name,
                                        i64 service_name_len,
                                        i64 max_spans,
                                        char* out,
                                        i64 out_cap,
                                        i64* out_drained_count) noexcept;

}  // namespace rut
