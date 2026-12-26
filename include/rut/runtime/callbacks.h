#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/traffic_capture.h"
#include "safecpp/checked_index_range.h"

namespace rut {

enum class HttpMethod : u8;
[[nodiscard]] u8 map_log_method(HttpMethod method);

struct EpollEventLoop;
struct IoUringEventLoop;

#if RUT_ENABLE_WEBSOCKET
template <typename Loop>
void on_ws_upstream_recv(void* lp, Connection& conn, IoEvent ev);
#endif

template <typename Loop>
void proxy_stream_complete(Loop* loop, Connection& conn);

// Verify capture slice size constants match the authoritative CaptureEntry::kMaxHeaderLen.
// These are defined separately in each EventLoop type to avoid circular includes.
static_assert(CaptureEntry::kMaxHeaderLen == 8192,
              "Update kCaptureSliceSize in all EventLoop types if this changes");

// HTTP status codes used in callbacks.
static constexpr u16 kStatusOK = 200;
static constexpr u16 kStatusInternalServerError = 500;
static constexpr u16 kStatusBadGateway = 502;

// Minimum bytes for a valid HTTP response status line ("HTTP/1.x NNN").
static constexpr u32 kMinResponseLen = 12;

// Result of attempting to admit one successor in the HTTP/1 pipeline.  The
// limit case must remain distinct from an ordinary response with no leftover
// bytes: callers close through the normal connection ledger on LimitExceeded.
enum class PipelineTransitionResult : u8 {
    NoSuccessor,
    Advanced,
    LimitExceeded,
};

static constexpr u32 kResponse200Len = sizeof(
                                           "HTTP/1.1 200 OK\r\n"
                                           "Content-Length: 2\r\n"
                                           "Connection: keep-alive\r\n"
                                           "\r\n"
                                           "OK") -
                                       1;

static constexpr u32 kResponse200CloseLen = sizeof(
                                                "HTTP/1.1 200 OK\r\n"
                                                "Content-Length: 2\r\n"
                                                "Connection: close\r\n"
                                                "\r\n"
                                                "OK") -
                                            1;

// Callbacks are template functions parameterized on the concrete EventLoop type.
// Each is assigned to a per-event-type slot (on_recv, on_send, on_upstream_recv,
// on_upstream_send). dispatch_event routes events to the correct slot —
// callbacks only receive their expected event type. Zero virtual dispatch.

template <typename Loop>
void on_header_received(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_response_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_request_complete(Loop* lp, Connection& conn, u16 status, i64 resp_size);
template <typename Loop>
[[nodiscard]] bool client_send(Loop*, Connection&, const u8* buf RUT_ASYNC_RETAINED, i64);

template <typename Loop>
void on_jit_wait_send_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_upstream_connected(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_upstream_request_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_upstream_response(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_proxy_response_sent(void* lp, Connection& conn, IoEvent ev);

// Internal completion for a fully-built, header-only HTTP/1 response whose
// downstream send races an exact old-upstream retirement. No production policy
// path selects it until the broader reusable-failure contract is wired.
template <typename Loop>
void on_prebuilt_http1_header_sent(void* lp, Connection& conn, IoEvent ev);

// Completion for a validated preconnect failure response (e.g. a staged 502).
// Defined in callbacks_impl.h and used by the io_uring staged-response path.
template <typename Loop>
void on_validated_preconnect_failure_sent(void* lp, Connection& conn, IoEvent ev);

// Run the existing post-proxy-response HTTP/1 pipeline/header tail. io_uring
// may invoke this at batch end after its old upstream recv episode retires;
// other loops call it directly from on_proxy_response_sent.
template <typename Loop>
void continue_http1_request_boundary(Loop* loop, Connection& conn);

template <typename Loop>
void on_response_header_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_complete_response_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_response_body_recvd(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_response_body_sent(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
void pump_response_read_deadline_body(Loop* loop, Connection& conn);

template <typename Loop>
void on_request_body_sent(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
inline bool initial_request_send_owner(const Connection& conn) {
    return conn.state == ConnState::Proxying && conn.upstream_send_armed &&
           !conn.upstream_abandoned && conn.on_upstream_send == &on_upstream_request_sent<Loop>;
}

template <typename Loop>
inline bool final_request_body_send_inflight(const Connection& conn) {
    const bool complete =
        (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining == 0) ||
        (conn.req_body_mode == BodyMode::Chunked &&
         conn.req_chunk_parser.state == ChunkedParser::State::Complete);
    return conn.state == ConnState::Proxying && complete && conn.upstream_send_armed &&
           conn.on_upstream_send == &on_request_body_sent<Loop> && !conn.upstream_abandoned;
}

template <typename Loop>
inline bool completed_request_waiting_response_owner(const Connection& conn) {
    const bool framing_complete =
        conn.req_body_mode == BodyMode::None ||
        (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining == 0) ||
        (conn.req_body_mode == BodyMode::Chunked &&
         conn.req_chunk_parser.state == ChunkedParser::State::Complete);
    return conn.state == ConnState::Proxying && conn.request_upload_complete &&
           !conn.upstream_request_incomplete && !conn.upstream_abandoned && conn.upstream_fd >= 0 &&
           !conn.proxy_resp_started && conn.on_upstream_send == nullptr &&
           conn.on_upstream_recv == &on_upstream_response<Loop> && framing_complete;
}

template <typename Loop>
inline bool preserved_response_drain_owner(const Connection& conn) {
    const bool response_owner = conn.on_send == &on_proxy_response_sent<Loop> ||
                                conn.on_send == &on_response_sent<Loop> ||
                                conn.on_send == &on_response_header_sent<Loop> ||
                                conn.on_send == &on_response_body_sent<Loop> ||
                                conn.on_send == &on_complete_response_sent<Loop>;
    return conn.state == ConnState::Sending && conn.req_body_lossy_successor &&
           !conn.upstream_request_incomplete && conn.proxy_resp_started && conn.send_armed &&
           response_owner;
}

template <typename Loop>
inline bool preserved_response_late_recv_owner(const Connection& conn) {
    const bool response_owner =
        conn.on_send == &on_proxy_response_sent<Loop> || conn.on_send == &on_response_sent<Loop> ||
        conn.on_send == &on_response_header_sent<Loop> ||
        conn.on_send == &on_response_body_sent<Loop> ||
        conn.on_send == &on_complete_response_sent<Loop> ||
        conn.on_upstream_recv == &on_response_body_recvd<Loop> || conn.relay_owner.active();
    return conn.state == ConnState::Sending && !conn.upstream_request_incomplete &&
           conn.proxy_resp_started && response_owner;
}

// Strictly prove the current HTTP/1 request boundary before admitting a
// lossy successor while the initial upstream connect owns the request.
bool ordinary_local_response_request_boundary_reusable(const Connection& conn);

template <typename Loop>
inline bool initial_connect_request_owner(const Connection& conn) {
    const bool retry_snapshot_owner = conn.retry_req_snapshot_replayable &&
                                      conn.send_buf.data() != nullptr &&
                                      conn.retry_req_send_len <= conn.send_buf.len();
    const bool request_owner = conn.retry_req_send_len == 0
                                   ? ordinary_local_response_request_boundary_reusable(conn)
                                   : retry_snapshot_owner;
    return conn.state == ConnState::Proxying && conn.upstream_connect_armed &&
           conn.upstream_fd >= 0 && !conn.upstream_abandoned && !conn.proxy_resp_started &&
           conn.on_upstream_send == &on_upstream_connected<Loop> && !conn.req_wants_upgrade &&
           request_owner;
}

// A TLS overflow may arrive while a live request body is still incomplete and
// the initial upstream connect owns the first request send.  The ordinary
// initial-connect owner above intentionally proves a reusable request boundary,
// so keep this separate and admit only the exact strict HTTP/1 body shape.
template <typename Loop>
inline bool tls_partial_initial_connect_request_owner(const Connection& conn) {
    if (conn.state != ConnState::Proxying || !conn.upstream_connect_armed || conn.upstream_fd < 0 ||
        conn.upstream_abandoned || conn.proxy_resp_started ||
        conn.on_upstream_send != &on_upstream_connected<Loop> || conn.req_wants_upgrade ||
        conn.retry_req_send_len != 0 || conn.protocol != ConnProtocol::Http11 ||
        !conn.req_strict_h1_complete || conn.req_malformed || !conn.recv_buf.valid() ||
        conn.recv_buf.is_released() || conn.req_header_end == 0 ||
        range_int{conn.req_header_end}.value() > conn.req_initial_send_len ||
        conn.req_initial_send_len > range_int{conn.recv_buf.len()}.value() ||
        !conn.request_body_incomplete())
        return false;
    if (conn.req_body_mode == BodyMode::ContentLength) {
        range_int<1> declared, remaining, initial;
        if (!conn.req_client_has_content_length || conn.req_client_has_transfer_encoding ||
            !declared.try_set(conn.req_content_length) ||
            !remaining.try_set(conn.req_body_remaining) || remaining > declared.value() ||
            !initial.try_set(conn.req_initial_send_len))
            return false;
        // Compare body spans directly, even when the declared length reaches INT64_MAX.
        return declared - remaining == (initial - range_int{conn.req_header_end}).value();
    }
    // Chunked partial-send ownership needs a fresh parse of the exact captured
    // body prefix. Until that proof is available, leave it on the conservative 413 path.
    return false;
}

template <typename Loop>
void on_request_body_recvd(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_jit_request_body_recvd(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_early_upstream_recvd(void* lp, Connection& conn, IoEvent ev);

// JIT handler dispatch — invoked from timer.tick when pending_handler_fn
// is set (distinguishes resume from keepalive expiry). Defined in
// callbacks_impl.h alongside the rest of the handler-chain logic.
template <typename Loop>
void resume_jit_handler(Loop* loop, Connection& conn);

// Emit 504 Gateway Timeout for a proxying connection whose upstream stalled
// before responding — invoked from timer.tick. Defined in callbacks_impl.h.
template <typename Loop>
void respond_upstream_timeout(Loop* loop, Connection& conn);
template <typename Loop>
void expire_upstream_write_idle(Loop* loop, Connection& conn);

// Record a pre-response upstream timeout before an explicit io_uring deadline
// enters its deferred expiry path. Defined in callbacks_impl.h.
template <typename Loop>
void record_passive_timeout(Loop* loop, Connection& conn);

// Retire timed-out plaintext connects and resume eligible retries at batch end.
template <typename Loop>
void expire_connect_attempt(Loop* loop, Connection& conn);
template <typename Loop>
void resume_connect_retries(Loop* loop, u32 slots);

// io_uring only: refuse a streamed request whose body overflowed recv_buf (the
// backend had to drop bytes) with 413 + close instead of a silent close. Invoked
// from the downstream recv dispatch; defined in callbacks_impl.h.
template <typename Loop>
void respond_request_body_overflow(Loop* loop, Connection& conn);

template <typename Loop>
bool try_prebuilt_strict_read_timeout(Loop* loop, Connection& conn);

// Answer a suspended HTTP/2 proxy stream with a synthetic status (e.g. 504 on
// upstream timeout from the timer tick, 502 on failure) and tear down the
// upstream side. Defined in callbacks_impl.h.
template <typename Loop>
void grpc_tls_ready(Loop* loop, Connection& conn);
void grpc_record_handshake_result(Connection& conn, Http2Conn* h2, bool success, u64 now_us);
template <typename Loop>
inline void grpc_record_handshake_result(Loop* loop, Connection& conn, bool success, u64 now_us) {
    const RouteConfig* current = pinned_config_ptr(loop->config_ptr);
    if (current != conn.request_config.config_ptr()) return;
    grpc_record_handshake_result(conn, resolve_h2(loop, conn), success, now_us);
}
template <typename Loop>
void grpc_tick(Loop* loop, Connection& conn);
template <typename Loop>
void on_h2_data(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
void h2_on_upstream_response(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
void grpc_deadline_fired(Loop* loop, Connection& conn);

template <typename Loop>
void h2_proxy_fail(Loop* loop, Connection& conn, u16 status);

template <typename Loop>
void h2_proxy_timeout(Loop* loop, Connection& conn);

// Resume a throttled (@throttle) client send parked for the next byte-rate
// window — invoked from the per-shard timer tick. Defined in callbacks_impl.h.
template <typename Loop>
void throttle_resume(Loop* loop, Connection& conn);

#if RUT_ENABLE_WEBSOCKET
// Handle a timer-wheel wake for a WebSocket: keep its shutdown deadline fixed,
// resume throttled traffic, and continue to exempt quiet tunnels from idle close.
template <typename Loop>
bool ws_handle_timer_tick(Loop* loop, Connection& conn);
#endif

// Start one built-in active health-check probe to (upstream_idx, backend_idx):
// connect a fresh socket, GET <hc_path>, parse the status, and feed the result
// into the shared BackendHealth via record_backend_result. Invoked from the
// per-shard 1s sweep (EventLoopCRTP::sweep_health_probes). Defined in
// callbacks_impl.h. No-op if the slot pool is exhausted
// (never starve real traffic with probes).
// Returns true iff a probe socket was submitted (may consume one epoll
// pending-ring slot); false if skipped/aborted before submit. sweep_health_probes
// budgets probes against the fixed ring using this.
template <typename Loop>
bool start_health_probe(Loop* loop, u16 upstream_idx, u32 backend_idx);

// True while a built-in active health-check probe is already outstanding for the
// backend. Defined in callbacks_impl.h; EventLoopCRTP uses it to distinguish an
// intentional in-flight skip from a local launch deferral.
bool probe_in_flight(u16 upstream_id, u32 backend_idx);
bool probe_backend_latched_down(u16 upstream_id, u32 backend_idx);

// Release the single-probe guard only after the backend has retired all I/O.
void release_health_probe_guard(Connection& conn);

// Backend-specific probe teardown. The in-flight guard is released only after
// all I/O ownership has drained (immediate for reactor backends).
// Invoked from the per-shard timer tick to reap a stalled probe. Defined in
// callbacks_impl.h.
template <typename Loop>
void free_probe_conn(Loop* loop, Connection& conn);

// Record an active-probe outcome, but only if the config that LAUNCHED the probe
// is still current (config-pin guard against a hot reload repointing the numeric
// upstream index). Invoked from the per-shard timer tick. Defined in
// callbacks_impl.h.
enum class ActiveProbeOutcome : u8 { Healthy, Transport, Timeout, Http };
template <typename Loop>
void record_probe_if_current(Loop* loop, Connection& conn, ActiveProbeOutcome outcome, u64 now_us);

// Clear ALL per-(upstream, backend) active/passive health verdicts. Called from
// sweep_health_probes on a config change (hot reload). Defined in callbacks_impl.h.
void reset_backend_health();

template <typename Loop>
void on_early_upstream_recvd_send_inflight(void* lp, Connection& conn, IoEvent ev);

template <typename Loop>
void on_body_send_with_early_response(void* lp, Connection& conn, IoEvent ev);

extern template void on_header_received<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_jit_wait_send_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_connected<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_request_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_response<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_proxy_response_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_header_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_body_recvd<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_body_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_request_body_sent<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_request_body_recvd<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_jit_request_body_recvd<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_early_upstream_recvd<EpollEventLoop>(void*, Connection&, IoEvent);
extern template void on_early_upstream_recvd_send_inflight<EpollEventLoop>(void*,
                                                                           Connection&,
                                                                           IoEvent);
extern template void on_body_send_with_early_response<EpollEventLoop>(void*, Connection&, IoEvent);

extern template void on_header_received<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_jit_wait_send_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_connected<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_request_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_upstream_response<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void h2_on_upstream_response<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_proxy_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_header_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_complete_response_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_response_body_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void pump_response_read_deadline_body<IoUringEventLoop>(IoUringEventLoop*,
                                                                        Connection&);
extern template void on_request_body_sent<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_request_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_jit_request_body_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_early_upstream_recvd<IoUringEventLoop>(void*, Connection&, IoEvent);
extern template void on_early_upstream_recvd_send_inflight<IoUringEventLoop>(void*,
                                                                             Connection&,
                                                                             IoEvent);
extern template void on_body_send_with_early_response<IoUringEventLoop>(void*,
                                                                        Connection&,
                                                                        IoEvent);

inline u8 ascii_lower(u8 c) {
    range_int<'A', 'Z' + 1> uppercase;
    if (uppercase.try_set(c)) return (uppercase + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
    return c;
}

[[nodiscard]] inline bool ascii_ci_eq(const u8* data, const char* lit, i64 len) {
    if (len < 0 || (len > 0 && (!data || !lit))) return false;
    for (::safecpp::range_int<0> i; i < len; ++i) {
        if (ascii_lower(data[i.index()]) != ascii_lower(byte_value(lit[i.index()]))) return false;
    }
    return true;
}

}  // namespace rut
