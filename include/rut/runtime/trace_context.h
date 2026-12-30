#pragma once

#include "rut/common/types.h"

namespace rut {

inline constexpr i64 kTraceIdBytes = 16;
inline constexpr i64 kParentIdBytes = 8;
inline constexpr i64 kTraceParentLength = 55;
inline constexpr i64 kTraceParentBufferSize = 56;
inline constexpr i64 kMaxTraceStateBytes = 512;
inline constexpr i64 kMaxTraceStateMembers = 32;
inline constexpr i64 kMaxTraceStateKeyBytes = 256;
inline constexpr i64 kMaxTraceStateValueBytes = 256;
inline constexpr u8 kTraceFlagSampled = 0x01u;
inline constexpr u8 kTraceVersionV0 = 0x00u;
inline constexpr u8 kTraceVersionInvalid = 0xffu;

// W3C Trace Context Level 1 `traceparent` value.
struct TraceParent {
    u8 version = kTraceVersionV0;
    u8 trace_id[kTraceIdBytes]{};
    u8 parent_id[kParentIdBytes]{};
    u8 trace_flags = 0;

    [[nodiscard]] bool sampled() const noexcept { return (trace_flags & kTraceFlagSampled) != 0; }
};

// Parse a W3C Trace Context Level 1 `traceparent` header value.
// Enforces lowercase hex, dashes at offsets 2/35/52, non-zero trace_id and
// parent_id, rejection of version 0xff, exact 55-byte length for version 00,
// and forward-compatible `len == 55 || (len > 55 && input[55] == '-')` for
// versions 01..fe. Leaves `out` unmodified on failure.
[[nodiscard]] bool parse_traceparent(const char* input, i64 len, TraceParent& out) noexcept;

// Format a valid `TraceParent` as canonical 55-byte lowercase hex plus NUL
// terminator into `out[56]`. Returns 55 on success, or 0 if `tp` is invalid
// (version 0xff or all-zero trace_id/parent_id) or `out` is null.
[[nodiscard]] i64 format_traceparent(const TraceParent& tp,
                                     char out[kTraceParentBufferSize]) noexcept;

// Generate a fresh version-00 root `TraceParent` with cryptographically random
// non-zero trace_id and parent_id via vendored OpenSSL RAND_bytes.
[[nodiscard]] bool generate_root_traceparent(bool sampled, TraceParent& out) noexcept;

// Derive a child `TraceParent` preserving `trace_id` and the sampled flag
// (normalizing version to 0x00 and clearing unsupported/reserved flag bits)
// with a fresh non-zero `parent_id` distinct from `incoming.parent_id`.
// Safe when `&incoming == &out`.
[[nodiscard]] bool derive_child_traceparent(const TraceParent& incoming, TraceParent& out) noexcept;

// Gateway ingress helper: if `incoming_header` is a valid `traceparent`, derive
// a child span; otherwise generate a fresh root span with `default_sampled`.
[[nodiscard]] bool propagate_or_generate_traceparent(const char* incoming_header,
                                                     i64 incoming_len,
                                                     bool default_sampled,
                                                     TraceParent& out) noexcept;

// Validate a W3C Trace Context Level 1 `tracestate` header value:
// - at most 512 bytes and at most 32 non-empty list-members
// - OWS trimming around comma-separated members (empty members ignored)
// - valid simple (`key`) or multi-tenant (`tenant@system`) keys
// - valid printable ASCII values (0x20..0x7e excluding ',' and '=', non-space
//   final byte, length 1..256)
// - no duplicate keys
[[nodiscard]] bool validate_tracestate(const char* input, i64 len) noexcept;

}  // namespace rut
