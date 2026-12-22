#pragma once

#include "rut/common/types.h"
#include "rut/jit/handler_abi.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/jit/yield_contract.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/password_gateway.h"
#include "rut/runtime/timer_wheel.h"

namespace rut {

// ── Outcome of a JIT handler invocation ────────────────────────────
//
// Decouples the handler ABI (packed u64) from the event-loop wiring.
// Callers (epoll_event_loop, iouring_event_loop, simulate_engine) invoke
// the handler via `invoke_jit_handler()` and then dispatch on `kind`:
//
//   - ReturnStatus: send HTTP response with `status_code` and finish.
//   - Forward:     proxy to upstream #`upstream_id`.
//   - Redirect:    validated redirect-policy id; this foundation rejects it
//                  locally because response serialization is not present.
//   - TimerYield:  schedule a wake `timer_ms` from now and resume the
//                   same handler with `ctx.state = next_state`. The
//                   handler was paused at a `wait(ms)` (or later
//                   `any(wait(h, ms))`) boundary; the event loop picks
//                   the timer mechanism and precision — for example,
//                   consuming `timer_ms` directly via IORING_OP_TIMEOUT
//                   or a min-heap + one-shot timerfd, or bucketing via
//                   the 1-second TimerWheel.
//   - Error:       handler returned an unsupported action — event loop
//                   should close the connection with 500.

struct JitDispatchOutcome {
    enum class Kind : u8 {
        ReturnStatus,
        Forward,
        TimerYield,
        EventYield,
        Redirect,
        Error,
    };

    Kind kind = Kind::Error;
    u16 status_code = 0;
    u16 upstream_id = 0;
    // Compact immutable request-policy id carried in HandlerResult.status_code
    // for Forward outcomes; zero preserves transparent forwarding.
    u16 request_policy_id = 0;
    // Compact immutable response-policy id carried in HandlerResult.next_state
    // for Forward outcomes; zero preserves transparent forwarding.
    u16 response_policy_id = 0;
    // 1-based RouteConfig::policy_bundles index for ForwardBundle outcomes.
    u16 policy_bundle_id = 0;
    // 1-based RouteConfig::redirect_policies index for Redirect outcomes.
    u16 redirect_policy_id = 0;
    // Resolved failure-policy id retained across the fixed-body wait. This is
    // runtime metadata, not an additional legacy HandlerResult ABI slot.
    u16 failure_policy_id = 0;
    // Resolved optional timeout-failure id from the same packed policy bundle.
    u16 timeout_failure_policy_id = 0;
    // Resolved exact per-forward response-read inactivity interval. The packed
    // handler ABI still carries only policy_bundle_id; dispatch fills this from
    // the pinned RouteConfig before any forwarding effect.
    u8 response_read_timeout_seconds = 0;
    u16 next_state = 0;
    jit::YieldKind yield_kind = jit::YieldKind::Timer;
    u32 timer_ms = 0;  // raw ms payload; callers pick their own precision
    // 1-based index into RouteConfig::response_bodies for
    // Kind::ReturnStatus; 0 = no custom body. Decoded from the
    // upstream_id slot per handler ABI.
    //
    // Meaning of body_idx == 0 depends on response_headers_idx:
    //   body_idx == 0, headers_idx == 0: "no custom body" → dispatch
    //       falls back to format_static_response. For status codes
    //       that allow a body, that emits the reason-phrase as body;
    //       for codes that must have no body (1xx / 204 / 304) the
    //       formatter correctly emits Content-Length: 0 and no body
    //       bytes.
    //   body_idx == 0, headers_idx != 0: "headers-only response" (the
    //       user wrote `response(301, headers: {...})`) → empty body,
    //       Content-Length: 0, custom headers emitted on the wire.
    //   body_idx > 0 but out-of-range: config mismatch; dispatch falls
    //       back to the reason-phrase body (subject to the same
    //       no-body-code rule above). Preserved in both the
    //       no-headers and headers paths.
    u16 response_body_idx = 0;
    // 1-based index into RouteConfig::response_header_sets for
    // Kind::ReturnStatus; 0 = no custom headers. Decoded from the
    // next_state slot per handler ABI (reused while action is
    // ReturnStatus — next_state has no resumption meaning there).
    u16 response_headers_idx = 0;
};

#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch-enum"
#pragma GCC diagnostic error "-Wswitch"
constexpr bool yield_kind_matches_event(jit::YieldKind kind, IoEventType type) {
    // Event eligibility is payload-independent here. Timer delivery also checks
    // the armed timer in the loop; a timer-only wait uses its own resume path.
    const auto contract = jit::yield_contract(kind, 1);
    switch (type) {
        case IoEventType::Recv:
            return contract.primary == jit::YieldArm::DownstreamRecv;
        case IoEventType::Send:
            return contract.primary == jit::YieldArm::DownstreamSend;
        case IoEventType::UpstreamConnect:
            return contract.primary == jit::YieldArm::UpstreamConnect;
        case IoEventType::UpstreamRecv:
            return contract.primary == jit::YieldArm::UpstreamRecv;
        case IoEventType::UpstreamSend:
            return contract.primary == jit::YieldArm::UpstreamSend;
        case IoEventType::Timeout:
        case IoEventType::HandlerTimer:
            return contract.secondary == jit::YieldArm::Timer;
        case IoEventType::Accept:
        case IoEventType::RelayRead:
        case IoEventType::RelayWrite:
        case IoEventType::ResponseReadTimer:
        case IoEventType::Count:
            return false;
    }
    return false;
}

constexpr jit::YieldKind yield_kind_from_event(IoEventType type) {
    switch (type) {
        case IoEventType::Recv:
            return jit::YieldKind::Recv;
        case IoEventType::Send:
            return jit::YieldKind::Send;
        case IoEventType::UpstreamConnect:
            return jit::YieldKind::UpstreamConnect;
        case IoEventType::UpstreamRecv:
            return jit::YieldKind::UpstreamRecv;
        case IoEventType::UpstreamSend:
            return jit::YieldKind::UpstreamSend;
        case IoEventType::RelayRead:
        case IoEventType::RelayWrite:
            return jit::YieldKind::HttpGet;
        case IoEventType::Timeout:
        case IoEventType::HandlerTimer:
            return jit::YieldKind::Timer;
        case IoEventType::Accept:
        case IoEventType::ResponseReadTimer:
        case IoEventType::Count:
            return jit::YieldKind::HttpGet;
    }
    return jit::YieldKind::Timer;
}
#pragma GCC diagnostic pop

// Invoke a JIT-compiled handler once and translate the packed result
// into an event-loop-facing outcome. Does NOT loop: a Yield returns either
// TimerYield or EventYield, and the caller is expected to resume by setting
// `ctx.state = out.next_state` and calling this function again after the
// requested timer or event fires.
//
[[nodiscard]] inline JitDispatchOutcome decode_jit_handler_result(u64 packed);

// Caller owns storage for `ctx`. If the handler reads wait result fields after
// a resume, `ctx` must include the 8-byte-aligned frame slots advertised by
// `slot_count`, and the same 8-byte-aligned storage must be reused across
// resumes. The entry call must set `ctx.state = 0`.
[[nodiscard]] inline JitDispatchOutcome invoke_jit_handler(jit::HandlerFn fn,
                                                           void* conn,
                                                           jit::HandlerCtx& ctx,
                                                           const u8* req_data,
                                                           JitRequestLength req_len,
                                                           void* arena) {
    if (!fn) return {};
    return decode_jit_handler_result(fn(conn, &ctx, req_data, req_len, arena));
}

template <typename Loop>
[[nodiscard]] inline JitDispatchOutcome invoke_jit_handler(jit::HandlerFn fn,
                                                           ConnectionBase* conn,
                                                           jit::HandlerCtx& ctx,
                                                           const u8* req_data,
                                                           JitRequestLength req_len,
                                                           void* arena,
                                                           Loop* loop,
                                                           Http2WireStreamId stream = 0) {
    if (!fn || !conn || !loop) return {};
    ShardMetrics* active_metrics = nullptr;
    if constexpr (requires { loop->metrics; }) active_metrics = loop->metrics;
    ScopedShardMetrics metrics_scope(active_metrics, conn_custom_metrics_current(loop, conn));
    if (auto* gateway = request_password_gateway(loop)) {
        if constexpr (requires {
                          loop->conn_handle_of(*conn);
                          loop->resolve_conn(ConnHandle{});
                      }) {
            PasswordHandlerScope scope(gateway, *loop, *conn, stream);
            return invoke_jit_handler(fn, conn, ctx, req_data, req_len, arena);
        } else {
            return {};
        }
    }
    return invoke_jit_handler(fn, conn, ctx, req_data, req_len, arena);
}

[[nodiscard]] inline JitDispatchOutcome decode_jit_handler_result(u64 packed) {
    JitDispatchOutcome out{};
    const auto r = jit::HandlerResult::unpack(packed);

    switch (r.action) {
        case jit::HandlerAction::ReturnStatus:
            out.kind = JitDispatchOutcome::Kind::ReturnStatus;
            out.status_code = r.status_code;
            // ABI: upstream_id carries a 1-based response-body index
            // and next_state a 1-based response-header-set index for
            // ReturnStatus (0 = no custom body / no custom headers;
            // dispatch behaviour when idx == 0 — reason-phrase fallback
            // vs. headers-only empty body — is documented on the
            // response_body_idx field above).
            out.response_body_idx = r.upstream_id;
            out.response_headers_idx = r.next_state;
            return out;
        case jit::HandlerAction::Forward:
        case jit::HandlerAction::ForwardBundle:
            out.kind = JitDispatchOutcome::Kind::Forward;
            out.upstream_id = r.upstream_id;
            out.request_policy_id = r.status_code;
            if (r.action == jit::HandlerAction::ForwardBundle) {
                out.policy_bundle_id = r.next_state;
            } else {
                out.response_policy_id = r.next_state;
            }
            return out;
        case jit::HandlerAction::Redirect:
            if (!jit::HandlerResult::redirect_fields_valid(r)) return out;
            out.kind = JitDispatchOutcome::Kind::Redirect;
            out.redirect_policy_id = r.upstream_id;
            return out;
        case jit::HandlerAction::Yield:
            out.next_state = r.next_state;
            out.yield_kind = r.yield_kind;
            const auto arm = jit::yield_contract(r.yield_kind, r.yield_payload_u32()).primary;
            if (arm == jit::YieldArm::None) return out;
            out.kind = arm == jit::YieldArm::Timer ? JitDispatchOutcome::Kind::TimerYield
                                                   : JitDispatchOutcome::Kind::EventYield;
            out.timer_ms = r.yield_payload_u32();
            return out;
    }
    return out;  // unreachable; leaves Kind::Error
}

template <typename Loop>
[[nodiscard]] inline JitDispatchOutcome invoke_jit_handler_h2(jit::HandlerFn fn,
                                                              ConnectionBase* conn,
                                                              jit::HandlerCtx& ctx,
                                                              const u8* req_data,
                                                              i64 req_len,
                                                              void* arena,
                                                              Loop* loop,
                                                              i64 password_stream_id) {
    JitDispatchOutcome out{};
    if (fn == nullptr) return out;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_req_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_stream_id;
    if (!bounded_req_len.try_set(req_len) || !bounded_stream_id.try_set(password_stream_id))
        return out;

    return invoke_jit_handler(fn,
                              conn,
                              ctx,
                              req_data,
                              bounded_req_len.to<JitRequestLength>(),
                              arena,
                              loop,
                              bounded_stream_id.to<Http2WireStreamId>());
}

}  // namespace rut
