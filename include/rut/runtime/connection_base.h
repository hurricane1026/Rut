#pragma once

#include "rut/common/buffer.h"
#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/linear_type.h"
#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/common/request_policy.h"
#include "rut/common/route_host.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/common/wait_limits.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_host.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/buf_span.h"
#include "rut/runtime/buffered_send_vector.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/direct_body_recv_phase.h"
#include "rut/runtime/epoch_pin.h"
#include "rut/runtime/gauge_table.h"
#include "rut/runtime/http_cache.h"
#include "rut/runtime/http_compress.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/io_timespec.h"
#include "rut/runtime/keep_alive_permit.h"
#include "rut/runtime/listener_context.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/response_body_chain.h"
#include "rut/runtime/response_read_timer.h"
#include "rut/runtime/slice_lease.h"
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/tls_engine.h"
#include "rut/runtime/traffic_capture.h"
#include "rut/runtime/ws_deflate.h"
#include "rut/runtime/ws_extensions.h"
#include "rut/runtime/ws_terminate.h"
#include <utility>

#include <openssl/types.h>

namespace rut {

[[nodiscard]] inline i64 monotonic_us_i64() {
    i64 now = 0;
    return try_u64_to_i64(monotonic_us(), &now) ? now : 0;
}

struct H1TlsUpstream;

struct RouteConfig;  // forward for per-request config pin below
struct Http2Conn;    // forward: per-connection HTTP/2 engine, pool-allocated

enum class BodyMode : u8 {
    None,           // No body
    ContentLength,  // Known size via Content-Length
    Chunked,        // Transfer-Encoding: chunked
    UntilClose,     // Read until EOF (HTTP/1.0)
};

enum class WsHandshakePhase : u8 { None, Prepared, Validated };

// io_uring only: while a streamed request body is being forwarded upstream and
// nothing consumes recv_buf, the downstream multishot recv is paused once fewer
// than this many bytes of room remain (two provided buffers, see kProvidedBufSize
// in io_backend.h), leaving slack for CQEs already in flight. Resumed when the
// upstream send completes and the sent prefix is dropped.
inline constexpr u32 kRequestBodyRecvHeadroom = 8192;

// True when the loop's backend completes recvs asynchronously into provided buffers
// (io_uring: kAsyncIo). Gates the request-body pause / 413 logic, which only exists
// there; a sync mock loop that merely defines pause_recv must not run it.
template <typename Loop>
constexpr bool loop_backend_async_io() {
    if constexpr (requires { decltype(Loop::backend)::kAsyncIo; }) {
        return decltype(Loop::backend)::kAsyncIo;
    } else {
        return false;
    }
}

// Active wire protocol on a connection, fixed after the TLS handshake from the
// ALPN result (plaintext connections stay Http11). Drives parse/serialize path.
enum class ConnProtocol : u8 {
    Http11,
    Http2,
};

enum class ConnState : u8 {
    Idle,
    ReadingHeader,
    ReadingBody,
    ExecHandler,
    Proxying,
    Sending,
    Count,
};

enum class ResponseReadDeadlineState : u8 {
    None,
    Preflight,
    Validated,
    Armed,
    ExpiryPending,
    BatchPending,
    RefreshPending,
    BodyComplete,
};

enum class CompleteContentLengthResponseClass : u8 {
    Unsupported,
    BoundedPositiveBody,
    CoherentSingleRange206,
};

enum class ResponseReadDeadlineSendKind : u8 {
    None,
    Header,
    Body,
    Combined,
};

// Immutable request/response contract selected before the JIT handler runs.
// The profile is part of every explicit-deadline ownership proof; method tests
// outside the centralized classifier must never widen this domain.
enum class ResponseReadDeadlineProfile : u8 {
    None,
    HeaderOnlyHead,
    BodylessNonHeadContentLengthZero,
    FixedContentLengthUploadNonHeadContentLengthZero,
    FixedContentLengthUploadHeaderOnlyHead,
};

static_assert(sizeof(ResponseReadDeadlineProfile) == sizeof(u8));

[[nodiscard]] constexpr bool response_read_deadline_profile_is_fixed_upload(
    ResponseReadDeadlineProfile profile) {
    switch (profile) {
        case ResponseReadDeadlineProfile::FixedContentLengthUploadNonHeadContentLengthZero:
        case ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead:
            return true;
        case ResponseReadDeadlineProfile::None:
        case ResponseReadDeadlineProfile::HeaderOnlyHead:
        case ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero:
            return false;
    }
    return false;
}

[[nodiscard]] constexpr bool response_read_deadline_profile_suppresses_head(
    ResponseReadDeadlineProfile profile) {
    switch (profile) {
        case ResponseReadDeadlineProfile::HeaderOnlyHead:
        case ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead:
            return true;
        case ResponseReadDeadlineProfile::None:
        case ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero:
        case ResponseReadDeadlineProfile::FixedContentLengthUploadNonHeadContentLengthZero:
            return false;
    }
    return false;
}

// Immutable request-upload identity for the bounded fixed-Content-Length
// explicit-deadline profile. The active, first-response-batch, and D1/D2
// copies are compared byte-for-byte by field so no transition can manufacture
// a body/upload proof after the original request bytes have been released.
struct ResponseReadDeadlineUploadProof {
    u32 handler_generation = 0;
    u32 raw_header_end = 0;
    u32 raw_content_length = 0;
    u32 raw_total_length = 0;
    u32 rewritten_header_end = 0;
    u32 rewritten_total_length = 0;
    u32 upload_episode = 0;
    u32 expected_upload_length = 0;
    u16 route_index = 0xffffu;
    u16 upstream_id = 0xffffu;
    u16 request_policy_id = 0;
    jit::HandlerFn route_fn = nullptr;
    // Parser-proven downstream persistence intent. This is admitted only for
    // the complete-Content-Length bodyless non-HEAD profile and remains part
    // of the same immutable request-policy identity across every phase.
    bool downstream_close = false;

    template <typename Self, typename Visitor>
    static void visit_owner_fields(Self& proof, Visitor&& visit) {
        visit(proof.handler_generation, u32{0});
        visit(proof.raw_header_end, u32{0});
        visit(proof.raw_content_length, u32{0});
        visit(proof.raw_total_length, u32{0});
        visit(proof.rewritten_header_end, u32{0});
        visit(proof.rewritten_total_length, u32{0});
        visit(proof.upload_episode, u32{0});
        visit(proof.expected_upload_length, u32{0});
        visit(proof.route_index, u16{0xffffu});
        visit(proof.upstream_id, u16{0xffffu});
        visit(proof.request_policy_id, u16{0});
        visit(proof.route_fn, static_cast<jit::HandlerFn>(nullptr));
        visit(proof.downstream_close, false);
    }

    [[nodiscard]] bool owner_is_neutral() const {
        bool neutral = true;
        visit_owner_fields(*this, [&](const auto& value, const auto& reset_value) {
            neutral = neutral && value == reset_value;
        });
        return neutral;
    }

    void clear_owner() {
        visit_owner_fields(*this,
                           [](auto& value, const auto& reset_value) { value = reset_value; });
    }
};

enum class Http1PrebuiltResponseLayout : u8 {
    None,
    HeaderOnlyHead,
    HeaderOnlyNoBodyStatus,
    FullContentLengthNonHead,
};

enum class Http1PrebuiltResponsePurpose : u8 {
    None,
    StrictHeadHeaderOnly,
    StrictNoBodyMetadataSuccess,
    StrictNonHeadCl0Success,
    ResponseReadTimeout,
    ConfiguredForwardFailure,
};

// Request-buffer ownership captured by the internal HTTP/1 prebuilt-response
// rendezvous.  The value describes where request 1 still lives while an old
// upstream episode and the downstream header send drain independently.
enum class Http1RequestBufferDisposition : u8 {
    None,
    PrefixInRecv,
    RetrySendBuf,
    ExistingPipeline,
};

static constexpr u8 kHttp1WaitHeaderSend = 1u << 0u;
static constexpr u8 kHttp1WaitUpstreamRetirement = 1u << 1u;

enum class RawRequestTargetWitnessState : u8 {
    Neutral,
    Invalid,
    Valid,
};

struct RawRequestTargetWitnessResult {
    RawRequestTargetWitnessState state;
    Str target;
};

static_assert(std::to_underlying(ConnState::Count) == 6u,
              "ConnState count is part of the static network state contract");

// Transport ownership for a direct upstream recv targeting a complete-buffered
// response chain. The CQE uses this immutable snapshot even after connection
// teardown resets the logical response-deadline state.
struct ChainDirectRecvOwner {
    View::Borrowed dst{};
    u32 episode = 0;
    bool active = false;
};

enum class RelayPhase : u8 { Idle, Reading, Writing, Closing };

// One serialized upstream->pipe->downstream response segment.  The owner is
// deliberately independent from UpstreamRecv/SendState: a splice completion
// must never commit bytes to an upstream buffer or advance the ordinary send
// proactor.
struct RelayOwner {
    i32 pipe_read = -1;
    i32 pipe_write = -1;
    RelayPhase phase = RelayPhase::Idle;
    u32 upstream_episode = 0;
    i32 source_fd = -1;
    i32 destination_fd = -1;
    i64 segment_len = 0;
    i64 segment_sent = 0;
    i64 body_bytes = 0;
    bool read_armed = false;
    bool write_armed = false;
    bool close_pending = false;
    bool read_cancel_retry = false;
    bool write_cancel_retry = false;
    bool read_cancel_owned = false;
    bool write_cancel_owned = false;
    bool admit_after_prefix = false;
    // Set only when the first relay poll could not be admitted.  The caller
    // may then decline to the ordinary copy path; once a byte was pulled the
    // same failure is terminal and never sets this marker.
    bool initial_declined = false;
    bool active() const { return phase != RelayPhase::Idle; }
};

struct ConnectionBase;
template <typename Pool>
[[nodiscard]] bool reserve_request_receive_headroom(Pool&, ConnectionBase&, i64);

// Keep ownership operations out of ordinary callbacks. The event loops
// preserve these slots across deferred close and release them at teardown.
class RUT_SLOT ReceiveSlice {
    SliceSlot storage;
    friend struct ConnectionBase;
    friend struct IoUringEventLoop;
    friend struct EpollEventLoop;
    friend struct KqueueEventLoop;
    template <typename Backend>
    friend struct EventLoop;
    template <typename Pool>
    friend bool reserve_request_receive_headroom(Pool&, ConnectionBase&, i64);
    friend struct ReceiveSliceFixture;

    ReceiveSlice(const ReceiveSlice&) = default;
    [[nodiscard]] ReceiveSlice& operator=(const ReceiveSlice&) = default;
    void restore(const ReceiveSlice& saved) {
        if (!empty()) RUT_TRAP("restoring an occupied receive slice");
        storage = saved.storage;
    }
    void release(SlicePool& pool) { storage.release(pool); }
    [[nodiscard]] SliceLease take() { return storage.take(); }
    void store(SlicePool& pool, RUT_CONSUME_PARAM SliceLease&& lease) {
        storage.store(pool, lease.transfer());
    }
    void store_into_empty(RUT_CONSUME_PARAM SliceLease&& lease) {
        storage.store_into_empty(lease.transfer());
    }

public:
    ReceiveSlice() = default;
    [[nodiscard]] bool empty() const { return storage.empty(); }
    [[nodiscard]] explicit operator bool() const { return !empty(); }
    [[nodiscard]] i64 capacity() const { return storage.capacity(); }
    [[nodiscard]] u8* data() const RUT_LIFETIMEBOUND { return storage.data(); }
};
static_assert(sizeof(ReceiveSlice) == sizeof(SliceSlot));
static_assert(__is_trivially_copyable(ReceiveSlice));

// Each send direction can hold multiple allocations through sendmsg.
// Pins survive deferred close and retire only with the matching target.
class SliceSends {
    friend struct IoUringBackend;
    friend struct FlightLedger;
    friend struct ConnectionBase;
    struct Sources {
        bool request : 1 = false;
        bool response : 1 = false;
        bool relay : 1 = false;
        [[nodiscard]] bool pending() const { return request || response || relay; }
    };
    Sources downstream{};
    Sources upstream{};
    [[nodiscard]] SliceSends& operator=(const SliceSends&) = default;

public:
    [[nodiscard]] bool pending() const { return downstream.pending() || upstream.pending(); }
    [[nodiscard]] bool downstream_pending() const { return downstream.pending(); }
    [[nodiscard]] bool request_pending() const { return downstream.request || upstream.request; }
    [[nodiscard]] bool response_pending() const { return downstream.response || upstream.response; }
    [[nodiscard]] bool relay_pending() const { return downstream.relay || upstream.relay; }
    void require_request_unborrowed() const {
        if (request_pending()) RUT_TRAP("rebinding a borrowed request slice");
    }
};
static_assert(sizeof(SliceSends) == 2);

struct RUT_POOLED_OBJECT ConnectionBase {
    static constexpr u16 kMetricsClientFlag = 1u;
    static constexpr u16 kLiveDnsPinnedFlag = 2u;
    static constexpr u16 kDynamicEndpointPinnedFlag = 4u;
    static constexpr u32 kMaxReqPathLen = 64;
    static constexpr u32 kMaxUpstreamNameLen = 24;
    static constexpr u16 kMaxPipelineDepth = 16;
    // Keep persistent wait fields coupled to the shared route wait limit:
    // every wait stores kind/result in two i64 slots.
    static constexpr u32 kMaxJitHandlerSlots = rut::kMaxJitHandlerSlots;
    static_assert(kMaxJitHandlerSlots >= 2u, "JIT wait frame must hold at least one wait result");
    // Event callback type — void* loop to avoid circular dependency.
    using Callback = void (*)(void* loop, ConnectionBase& conn, IoEvent ev);

    // Per-event-type callback slots (Seastar-inspired).
    // Each slot receives ONLY its designated event type. The dispatch
    // layer routes events to the correct slot and handles null slots
    // centrally (drain/ignore/close). No event-type guard code needed
    // inside callbacks.
    Callback on_recv;           // IoEventType::Recv only
    Callback on_send;           // IoEventType::Send only
    Callback on_upstream_recv;  // IoEventType::UpstreamRecv only
    Callback on_upstream_send;  // IoEventType::UpstreamSend + UpstreamConnect

    // Set all 4 slots atomically. Full state transitions MUST use this
    // to prevent stale callbacks in slots that aren't explicitly changed.
    void set_slots(Callback recv, Callback send, Callback up_recv, Callback up_send) {
        if (uses_iouring_tls()) {
            tls_pending_on_recv = recv;
        } else {
            on_recv = recv;
        }
        on_send = send;
        on_upstream_recv = up_recv;
        on_upstream_send = up_send;
    }

    void clear_slots() { set_slots(nullptr, nullptr, nullptr, nullptr); }

    // Continue reading an incomplete HTTP/1.1 request header on a fresh or
    // ReadingHeader connection. Cannot be used to reuse a connection after a
    // response or body — use transition_to_reading_next_http1_header() with a
    // KeepAlivePermit instead.
    void continue_reading_header(Callback recv) {
        if (state != ConnState::ReadingHeader && state != ConnState::Idle)
            RUT_TRAP("continue_reading_header called outside ReadingHeader");
        state = ConnState::ReadingHeader;
        set_slots(recv, nullptr, nullptr, nullptr);
    }

    // Enter or re-arm HTTP/2 frame reading on an established Http2 connection.
    void transition_to_reading_h2(Callback recv) {
        if (protocol != ConnProtocol::Http2 && h2.empty())
            RUT_TRAP("transition_to_reading_h2 called on non-HTTP/2 connection");
        state = ConnState::ReadingHeader;
        set_slots(recv, nullptr, nullptr, nullptr);
    }

    // Sole HTTP/1.1 keep-alive reuse sink: consumes an unforgeable linear
    // KeepAlivePermit proving the predecessor request body is complete/drained
    // before transitioning back to ReadingHeader for the successor request.
    void transition_to_reading_next_http1_header(RUT_CONSUME_PARAM KeepAlivePermit&& permit,
                                                 Callback recv) {
        const i64 proven_id = permit.consume();
        if (proven_id != range_int{id}.value()) RUT_TRAP("KeepAlivePermit connection id mismatch");
        clear_dynamic_endpoint();
        state = ConnState::ReadingHeader;
        set_slots(recv, nullptr, nullptr, nullptr);
    }

    void transition_to_reading_body(Callback recv) {
        state = ConnState::ReadingBody;
        set_slots(recv, nullptr, nullptr, nullptr);
    }

    void transition_to_sending(Callback send) {
        state = ConnState::Sending;
        set_slots(nullptr, send, nullptr, nullptr);
    }

    void transition_to_exec_handler_wait() {
        state = ConnState::ExecHandler;
        clear_slots();
    }

    bool uses_iouring_tls() const { return tls_active && tls_engine.ssl != nullptr; }

    // Check if any slot is active (for dispatch guard).
    bool has_active_slot() const {
        return on_recv || on_send || on_upstream_recv || on_upstream_send;
    }

    i32 fd;
    u32 id;
    ConnState state;  // for debugging/metrics only
    u8 shard_id;
    u16 flags;
    bool metrics_client() const { return (flags & kMetricsClientFlag) != 0; }
    void set_metrics_client(bool client) {
        if (client)
            flags |= kMetricsClientFlag;
        else
            flags &= range_constant<0xffffu ^ kMetricsClientFlag>().to<u16>();
    }
    bool live_dns_pinned() const { return (flags & kLiveDnsPinnedFlag) != 0; }
    void set_live_dns_pinned(bool pinned) {
        if (pinned)
            flags |= kLiveDnsPinnedFlag;
        else
            flags &= range_constant<0xffffu ^ kLiveDnsPinnedFlag>().to<u16>();
    }
    [[nodiscard]] bool dynamic_endpoint_pinned() const {
        return (flags & kDynamicEndpointPinnedFlag) != 0;
    }
    void set_dynamic_endpoint_pinned(bool pinned) {
        if (pinned)
            flags |= kDynamicEndpointPinnedFlag;
        else
            flags &= range_constant<0xffffu ^ kDynamicEndpointPinnedFlag>().to<u16>();
    }
    void clear_dynamic_endpoint() noexcept {
        dynamic_endpoint_addr = {};
        dynamic_endpoint_addr_len = 0;
        set_dynamic_endpoint_pinned(false);
    }
    u16 timer_slot;
    // Idle-buffer trim mark (io_uring sweep only; see IoUringEventLoop::
    // sweep_idle_trim): this connection's timer node has been examined since it
    // was last armed. Cleared by TimerWheel::add (every arm and re-arm goes
    // through it), set only by the 1 Hz sweep. Kept beside timer_node so the clear
    // lands on the cache line the arm already dirties (static_assert in
    // timer_wheel.cc).
    bool idle_trim_examined;
    ListNode timer_node;
    ListNode idle_node;

    // Upstream (only when proxying)
    i32 upstream_fd;
    u32 upstream_write_idle_episode = 0;
    // A dedicated pooled Connection owns outbound H1 TLS I/O and cancellation.
    // The owner holds a non-wrapping ConnHandle to that transport; the
    // transport owns the H1TlsUpstream sidecar slice in a linear SliceSlot.
    ConnHandle h1_tls_upstream = ConnHandle::invalid();
    SliceSlot h1_tls_transport{};
    ForwardLoadBalance forward_load_balance{};
    u32* backend_active = nullptr;
    void release_backend_active() {
        if (backend_active) {
            auto current = *backend_active;
            range_int<1, __int128_t{UINT32_MAX} + 1> active;
            if (active.try_set(current)) {
                const auto remaining = active - range_constant<1>();
                *backend_active = remaining.to<decltype(current)>();
            }
            backend_active = nullptr;
        }
    }
    u16 upstream_idx;
    u8 upstream_attempts;     // connect attempts so far (initial + retries) this request
    u8 upstream_backend_idx;  // which backend endpoint the current connect targets
    bool response_header_timeout_armed;
    bool upstream_write_idle_armed = false;
    bool upstream_write_idle_expiry_pending = false;
    bool proxy_resp_started;  // true once upstream response bytes were sent to the client
    bool upstream_abandoned;  // gave up on the upstream (timeout); ignore late upstream CQEs
    // io_uring: a request-body CQE overflowed recv_buf and the client was refused with
    // 413 (respond_request_body_overflow); later recv errors must not cut that response.
    bool req_body_overflow_rejected;
    // A lossy downstream CQE discarded bytes after the complete current body.
    // Only this provenance permits dropping a pipelined successor on completion.
    bool req_body_lossy_successor;
    // An early upstream response ended the upload: the rest of the request body is
    // read and dropped, never forwarded (prepare_early_response_state).
    bool req_body_abandoned;
    // HTTP/1 idle upstream reuse: `upstream_keep_alive` is set when the upstream
    // response is parsed iff its connection may be reused (keep-alive, not
    // close-delimited) — the completion path then returns the fd to the per-shard
    // idle pool instead of closing it. `upstream_reused` marks a request whose
    // upstream socket came from that pool, so a send/recv failure before any
    // response byte can fall back to a fresh connect (idempotent methods only).
    bool upstream_keep_alive;
    bool upstream_reused;
    // Set when a request-body write to the upstream FAILS (initial forward or a
    // streamed chunk) so the upload was not fully delivered. The body counters
    // (req_body_remaining / req_chunk_parser) are advanced before the send is
    // submitted, so they can read "complete" even though those bytes never landed;
    // this flag is the authoritative "upload finished cleanly" signal that
    // proxy_upstream_reusable consults before pooling — a socket whose upload
    // desynced must never be reused (the next request would be parsed as leftover
    // body). Reset at the per-request boundary like the other reuse flags.
    bool upstream_request_incomplete;
    // io_uring-only deferred idle-pool return: an upstream fd to park in the pool
    // once its cancelled multishot recv terminal drains (handing the fd out while a
    // recv is still draining on it would let two recvs race the same socket). -1 =
    // none. epoll detaches synchronously and never uses this. See
    // IoUringEventLoop::return_idle_upstream / try_deferred_upstream_rearm.
    i32 idle_return_fd;
    u16 idle_return_uid;
    u8 idle_return_bidx;
    // A lossy receive was harvested in the current io_uring wait batch. The
    // backend appends all selected-buffer payloads before dispatch, so a
    // preceding positive CQE must not parse or forward bytes before this later
    // loss is accounted for. Kept beside the idle-return byte fields to reuse
    // their existing alignment slot.
    bool req_body_lossy_batch;
    // Active RouteConfig pinned when idle_return_fd was parked (return_idle_upstream).
    // A hot reload can land while the cancelled recv is still draining; poll_command
    // only drains sockets ALREADY in the pool, so the deferred fd would escape that
    // drain and later be put_idle'd into the freshly-drained pool under a now-stale
    // (upstream_id, backend_idx). try_deferred_upstream_rearm compares this against the
    // live config and CLOSES instead of pooling on mismatch. request_config can't be
    // reused: the keep-alive client repoints it on its next request while this drains.
    // Pointer-identity token only (never dereferenced, no epoch held); cleared together
    // with idle_return_fd at every site that resolves the parked fd. (The clear in
    // close_conn_impl's already-drained branch is defensive: the slot's reset() clears it
    // anyway when the slot is reused.)
    PinnedConfigSlot idle_return_config;
    // io_uring-only deferred close: close_conn was called on a conn whose deferred
    // idle-pool return (idle_return_fd) had not yet drained its cancelled recv. Rather
    // than discard the still-reusable upstream fd (and free the slot), the conn is kept
    // allocated with this set; once the recv drains, try_deferred_upstream_rearm parks
    // the fd in the pool AND performs the slot-free close_conn deferred. See
    // IoUringEventLoop::close_conn_impl / try_deferred_upstream_rearm.
    bool close_after_idle_return;
    // Active health-check probe (slice 2, epoll only): this Connection is not a
    // real client request but a built-in periodic HTTP probe to one upstream
    // backend (fd == -1, no downstream; upstream_fd is the probe socket). Gates
    // close_conn to the minimal probe teardown (no metrics/epoch/access-log).
    bool is_health_probe;
    bool health_probe_guard_transferred;
    bool health_probe_guard_inherited;
    bool health_probe_tcp;  // launch-owned mode, valid even after config retirement
    // Endpoints already tried by this request; packed into alignment padding
    // before health_probe_config_identity to keep Connection size unchanged.
    BackendMask upstream_attempted_backends;
    u64 health_probe_config_identity;
    // io_uring h2-proxy reuse guards (epoll is synchronous → both stay false there).
    // h2_proxy_recv_draining: a multishot upstream recv from a torn-down h2 proxy
    // episode may still deliver a terminal CQE; the next episode must not arm its
    // own recv (which shares the conn_id/type user_data) until that terminal drains,
    // or the stale CQE would be misrouted to the new stream. Cleared when the
    // terminal is accounted in dispatch.
    bool h2_proxy_recv_draining;
    // h2_proxy_synth_quarantined: an upstream request send was still in flight when
    // an h2 proxy episode was torn down (timeout). The send SQE still sources
    // pending_synth, so a subsequent request must not overwrite it until that send
    // CQE drains. Cleared when the stale UpstreamSend terminal is accounted.
    bool h2_proxy_synth_quarantined;
    // forward(set_path:) request mutation: a JIT handler may rewrite the request
    // path before proxying. The runtime helper records the new path (a view into
    // stable JIT constant memory); on_upstream_connected rewrites the request
    // line in recv_buf before forwarding. Reset per request.
    bool req_path_overridden;
    // Counts follow the active upstream socket and a deferred io_uring return.
    // They occupy padding here to keep the per-connection footprint bounded.
    i32 upstream_completed_requests;
    Str req_path_override;
    // forward(set_body:) applies eagerly while the handler runs. A failed
    // override poisons forwarding instead of silently sending the original
    // credential-bearing body.
    bool req_body_overridden;
    bool req_body_override_failed;
    i32 idle_return_completed_requests;
    Str req_body_override;
    // Foundation-only target-transform effect. The recorded flag distinguishes
    // no effect from a forged zero/sentinel ID; every recorded effect is rejected
    // before upstream selection until target materialization exists.
    u16 target_transform_id;
    bool target_transform_recorded;
    // Request-arena copy accounting fits in the existing padding before the
    // aligned request-header override array, so it does not grow Connection.
    u16 req_header_owned_bytes;
    // forward(set_header:) request mutation: rut_helper_req_set_header records
    // (name, value) overrides (views into stable JIT constant memory);
    // on_upstream_connected injects/replaces those header lines in recv_buf before
    // forwarding. Bounded; reset per request. No default member initializers, so
    // the struct stays trivially constructible for the SlabPool.
    static constexpr u32 kMaxReqHeaderOverrides = 16;
    struct ReqHeaderOverride {
        Str name;
        Str value;
    };
    ReqHeaderOverride req_header_overrides[kMaxReqHeaderOverrides];
    u8 req_header_override_count;
    // Bit i selects append semantics (`req.add`) for override slot i; clear
    // means replace/dedupe (`req.set`).
    u16 req_header_append_mask;
    // Bit i deletes every matching field; mutually exclusive with append.
    u16 req_header_remove_mask;
    // Set when rut_helper_req_set_header is called past kMaxReqHeaderOverrides
    // (reachable only via direct RIR — the DSL caps + dedupes entries). The apply
    // path fails the request closed so a dropped override can't be forwarded as a
    // silent no-op. Reset per request alongside the count.
    bool req_header_override_overflow;
    // Request-arena copies for runtime header mutations, bounded independently
    // of other JSON/string allocations. No per-connection inline byte buffer.
    static constexpr u32 kMaxReqHeaderOwnedBytes = 8192;
    // Ordered response-header mutations recorded by compiled Response builders.
    // Forward paths re-anchor request-backed values into a stable request snapshot
    // before recv_buf is released.
    static constexpr u32 kMaxRespHeaderMutations = 16;
    enum class RespHeaderMutationMode : u8 { Set, Add, Remove };
    struct RespHeaderMutation {
        Str name;
        Str value;
        RespHeaderMutationMode mode;
    };
    RespHeaderMutation resp_header_mutations[kMaxRespHeaderMutations];
    // Helpers append to the pending builder-local prefix so resp.header() can
    // observe source order. Only return of that builder publishes it.
    u8 resp_header_mutation_pending_count;
    bool resp_header_mutation_pending_overflow;
    u8 resp_header_mutation_count;
    bool resp_header_mutation_overflow;
    // Lazy slice used to serialize mutated forwarded response headers separately
    // from upstream_recv_buf. Keeping the header block independent lets a full
    // upstream body buffer stream normally even when mutations grow the headers.
    SliceSlot response_header_slice;
    SliceBuffer response_header_buf;

    // Evaluate both fields unconditionally so a failed name still clears a dangling value.
    [[nodiscard]] static bool reanchor_header_pair(
        const u8* old_base, i64 len, const u8* new_base, Str* name, Str* value) {
        const bool kNameOk = reanchor_str_within(old_base, len, new_base, len, name);
        const bool kValueOk = reanchor_str_within(old_base, len, new_base, len, value);
        return kNameOk && kValueOk;
    }

    void reanchor_request_overrides(const u8* old_base, u32 old_len, const u8* new_base) {
        const i64 len = range_int{old_len}.value();
        if (!reanchor_str_within(old_base, len, new_base, len, &req_path_override))
            req_header_override_overflow = true;
        for (::safecpp::range_int<0> i; i < range_int{req_header_override_count}.value(); ++i) {
            if (!reanchor_header_pair(old_base,
                                      len,
                                      new_base,
                                      &req_header_overrides[i.index()].name,
                                      &req_header_overrides[i.index()].value))
                req_header_override_overflow = true;
        }
    }

    void reanchor_response_mutations(const u8* old_base, u32 old_len, const u8* new_base) {
        const i64 len = range_int{old_len}.value();
        for (::safecpp::range_int<0> i; i < range_int{resp_header_mutation_count}.value(); ++i) {
            if (!reanchor_header_pair(old_base,
                                      len,
                                      new_base,
                                      &resp_header_mutations[i.index()].name,
                                      &resp_header_mutations[i.index()].value))
                resp_header_mutation_overflow = true;
        }
    }

    // Preserve request-backed after-mutation values before forward(set_path:),
    // forward(set_header:) or forward(set_body:) rewrite recv_buf in place.
    // send_buf remains pinned until the response completes; on_upstream_request_sent
    // later reserves this snapshot as the prefix used by pipeline_stash.
    bool snapshot_response_mutations_before_request_rewrite() {
        if (resp_header_mutation_count == 0 || retry_req_send_len != 0 ||
            response_mutations_snapshotted)
            return true;
        if (req_initial_send_len <= 0 || req_initial_send_len > range_int{recv_buf.len()}.value() ||
            req_initial_send_len > send_buf.capacity())
            return false;
        decltype(req_header_end) initial_len = 0;
        if (!range_int{req_initial_send_len}.to(&initial_len)) return false;
        const u8* old_base = recv_buf.data();
        send_buf.reset();
        if (range_int{send_buf.write(old_base, req_initial_send_len)}.value() !=
            req_initial_send_len)
            return false;
        reanchor_response_mutations(old_base, initial_len, send_buf.data());
        response_mutations_snapshotted = true;
        retry_req_snapshot_replayable =
            !req_path_overridden && !req_body_overridden && req_header_override_count == 0;
        return true;
    }

    // Copy request-backed mutation values out of a synthesized request before
    // HTTP/2 reuses its request scratch for the encoded response. Literal values
    // already live in JIT-owned storage and do not need copying.
    [[nodiscard]] bool stabilize_response_mutations(const u8* source, u32 source_len) {
        const u8 count = resp_header_mutation_count;
        if (count > kMaxRespHeaderMutations) return false;

        auto survives_folding = [&](u8 index) {
            const auto& current = resp_header_mutations[index];
            if (current.mode == RespHeaderMutationMode::Remove) return false;
            const auto next = range_int(index) + range_int<1, 2>{};
            for (auto later_index =
                     ::rut::checked_loop_start<UINT32_MAX + 1LL>(next.to<unsigned>());
                 later_index < count;
                 ++later_index) {
                const auto& later = resp_header_mutations[later_index.index()];
                if (later.mode != RespHeaderMutationMode::Add &&
                    http_header_name_eq_ci(current.name.ptr,
                                           current.name.len.value(),
                                           later.name.ptr,
                                           later.name.len.value()))
                    return false;
            }
            return true;
        };

        const auto* source_chars = reinterpret_cast<const char*>(source);
        u32 remaining = response_header_buf.capacity_u32();
        for (::safecpp::range_int<0, 256> i; i < count; ++i) {
            if (!survives_folding(i.to<unsigned char>())) continue;
            const auto& value = resp_header_mutations[i.index()].value;
            if (!byte_span_within(source_chars, source_len, value.ptr, value.len.value())) continue;
            // Both operands fit in u32. Their i64 difference fits in u32 only
            // when this value fits in the remaining space.
            range_int<0, UINT32_MAX + 1LL> value_len;
            if (!value_len.try_set(value.len.value()) ||
                !(range_int(remaining) - value_len).to(&remaining))
                return false;
        }

        response_header_buf.reset();
        for (::safecpp::range_int<0, 256> i; i < count; ++i) {
            if (!survives_folding(i.to<unsigned char>())) continue;
            auto& value = resp_header_mutations[i.index()].value;
            if (!byte_span_within(source_chars, source_len, value.ptr, value.len.value())) continue;
            const auto offset = range_int(response_header_buf.len());
            const auto* ptr = reinterpret_cast<const u8*>(value.ptr);
            if (range_int{response_header_buf.write(ptr, value.len.value())}.value() !=
                value.len.value())
                return false;
            value.ptr = reinterpret_cast<const char*>(response_header_buf.data() + offset.index());
        }
        return true;
    }
    // Upstream concurrency slot: set true between try_acquire and release so the
    // slot is freed exactly once, on whatever exit path runs (completion, failure,
    // or close). `upstream_slot_uid` records which backend's gauge to decrement.
    bool upstream_slot_held;
    u16 upstream_slot_uid;
    HttpEncoding negotiated_encoding = HttpEncoding::Identity;
    bool negotiated_identity_acceptable = true;

    HttpCache::Token http_cache_token{};
    u32 http_cache_ttl = 0;
    u32 http_cache_route = 0;
    u64 http_cache_config = 0;
    u64 http_cache_mutation_host = 0;
    RouteCompressConfig active_compress{};

    // Persistent io_uring fields use alignment gaps in the connection layout.
    UpstreamFlight connect_flight;

    // @throttle downstream pacing — per-connection token bucket (virtual-time /
    // GCRA) for sends to the client. Set per request from the matched route. The
    // proxy body pump advances `throttle_tat_ns` by sent_bytes × 1e9 / bps (full
    // precision; see client_send); when it runs ahead of real time the pump parks
    // for the exact deficit on the
    // per-shard precise timer, resumed by throttle_resume (see callbacks_impl.h).
    u32 throttle_down_bps;     // bytes/sec cap (0 = unthrottled); also the "enabled" flag
    u64 throttle_tat_ns;       // GCRA theoretical arrival time (monotonic ns)
    bool throttle_paused;      // pump parked waiting for byte-budget to recover
    u32 throttle_pending_len;  // buffered upstream bytes to replay on resume
    // After a 101 Switching Protocols response the connection becomes a
    // transparent full-duplex byte tunnel (WebSocket passthrough): the 4 slots
    // splice client↔upstream and the keepalive timeout no longer closes it.
    bool is_ws_tunnel;
    // WebSocket tunnel send state tracks the submitted prefix in each direction
    // so raced recv completions can leave later bytes buffered for the next send.
    bool ws_client_send_pending;
    bool ws_upstream_send_pending;
    // Preserve pre-tunnel closure and drain each half-closed leg before teardown.
    bool ws_pre_tunnel_upstream_closed;
    bool ws_client_eof;
    bool ws_upstream_eof;
    // Graceful shutdown gets one bounded drain window.
    bool ws_shutdown_deadline_armed;
    // Bytes submitted for the current tunnel send. A best-effort recv pause can
    // still race with already-harvested CQEs, so completion must consume only
    // the submitted prefix and preserve later buffered bytes.
    i64 ws_client_send_len;
    i64 ws_upstream_send_len;
    // Bytes in the upstream's original 101 header block. This is the prefix
    // consumed from upstream_recv_buf after the (possibly rewritten) response
    // reaches the client.
    u32 ws_upgrade_response_len;
    u32 ws_client_header_len = 0;  // before gateway subprotocol/extension rewrites
    // Sent 101 header bytes after mutations, used by access logs and capture.
    i64 ws_upgrade_sent_len;
    // TimerWheel cursor at the first shutdown transition. Unsigned subtraction
    // keeps elapsed-tick checks correct across cursor wraparound.
    TimerWheel::Tick ws_shutdown_started_tick;

    // WebSocket TERMINATE mode (vs the passthrough tunnel above). Set from the matched
    // route at request time; `is_ws_terminate` is armed at the 101 transition once the
    // per-direction inspection buffers are acquired. In terminate mode the data phase is
    // parsed/inspected/re-framed per message (ws_inspect) instead of spliced raw.
    bool is_ws_terminate_route;  // matched route requested terminate (vs passthrough)
    bool is_ws_terminate;        // active: 101 seen + inspection buffers acquired
    // Opening handshake facts are connection-owned across upstream I/O. The slice
    // is CPU-only scratch and is never submitted to a kernel operation.
    SliceSlot ws_handshake_slice{};
    u32 ws_handshake_offers_len = 0;
    WsHandshakePhase ws_handshake_phase = WsHandshakePhase::None;
    Str ws_subprotocol{};             // immutable route-owned policy, pinned with request_config
    Str ws_negotiated_subprotocol{};  // borrowed from the retained owned 101 header
    WsDeflateAgreement ws_downstream_deflate{};
    WsDeflateAgreement ws_upstream_deflate{};
    WsDeflateSlot ws_downstream_codec{};
    WsDeflateSlot ws_upstream_codec{};
    WsMessageHandlerFn ws_open_handler = nullptr;
    WsMessageHandlerFn ws_close_handler = nullptr;
    bool ws_session_started = false;
    bool ws_session_close_notified = false;
    bool ws_session_epoch_held = false;
    WsMessageHandlerFn ws_handler;  // per-message decision callback (route-supplied)
    i64 ws_max_message_size;        // configured bounded payload size
    // Resolve both branch tables from the request's pinned config at inspection time.
    i64 ws_policy_route_index = -1;
    WsHandlerOutput ws_handler_output{};
    WsTextRewrite ws_forward_text{};  // route-owned replacement view, pinned with the route config
    [[nodiscard]] bool ws_has_nonempty_rewrite() const;
    Str ws_close_reason{};              // pinned route-owned close reason
    WsClosePayload ws_close_payload{};  // owned across inspector/receive-buffer retirement
    // Received peer statuses are independent of the initiating local policy.
    // Retain them even if an inspector or receive buffer is reset while draining.
    WsClosePayload ws_client_close_payload{};
    WsClosePayload ws_upstream_close_payload{};
    u16 ws_close_code;   // route's message.close(code) status (seeds both inspectors)
    WsInspector ws_c2u;  // client->upstream inspection state (masked)
    WsInspector ws_u2c;  // upstream->client inspection state (unmasked)
    // Separate reassembly and output slices per direction. Output remains stable while
    // an asynchronous send is in flight; consumed input is compacted on completion.
    SliceSlot ws_c2u_msg{};  // client->upstream reassembly slice
    SliceSlot ws_u2c_msg{};  // upstream->client reassembly slice
    SliceSlot ws_c2u_out{};  // client->upstream output, retained until send completion
    SliceSlot ws_u2c_out{};  // upstream->client output, retained until send completion
    // Resolve both legs at the call boundary. The parser retains framing
    // state across reads, never a codec or branch table from an earlier call.
    [[nodiscard]] WsInspectStatus ws_inspect_direction(bool from_client,
                                                       const u8* input,
                                                       i64 length,
                                                       i64 output_capacity,
                                                       i64 message_capacity,
                                                       void* context,
                                                       i64* consumed,
                                                       i64* produced);
    [[nodiscard]] bool ws_receive_compressed(bool from_client) const {
        return (from_client ? ws_downstream_codec : ws_upstream_codec).get() != nullptr;
    }
    [[nodiscard]] i64 ws_buffer_capacity() const {
        return ws_max_message_size > kWsTerminateMessageCapacity ? SlicePool::kBulkSliceSize
                                                                 : SlicePool::kSliceSize;
    }
    bool alloc_ws_buffers(SlicePool& pool) {
        if (ws_max_message_size < 0 || ws_max_message_size > kWsMaxMessageCapacity) return false;
        const i64 kCapacity = ws_buffer_capacity();
        const WsDeflateOptions kDownstream{ws_downstream_deflate.client_window,
                                           ws_downstream_deflate.server_window,
                                           ws_downstream_deflate.client_no_context_takeover};
        const WsDeflateOptions kUpstream{ws_upstream_deflate.server_window,
                                         ws_upstream_deflate.client_window,
                                         ws_upstream_deflate.server_no_context_takeover};
#if RUT_ENABLE_WEBSOCKET
        const bool kCodecsMatch =
            (ws_downstream_deflate.enabled
                 ? ws_downstream_codec &&
                       ws_deflate_matches(*ws_downstream_codec.get(), kDownstream)
                 : !ws_downstream_codec) &&
            (ws_upstream_deflate.enabled
                 ? ws_upstream_codec && ws_deflate_matches(*ws_upstream_codec.get(), kUpstream)
                 : !ws_upstream_codec);
#else
        const bool kCodecsMatch = !ws_downstream_codec && !ws_upstream_codec;
        (void)kDownstream;
        (void)kUpstream;
        if (ws_downstream_deflate.enabled || ws_upstream_deflate.enabled) return false;
#endif
        if (ws_c2u_msg || ws_u2c_msg || ws_c2u_out || ws_u2c_out)
            return kCodecsMatch && ws_c2u_msg && ws_u2c_msg && ws_c2u_out && ws_u2c_out &&
                   range_int{pool.capacity_of(ws_c2u_msg.data())}.value() == kCapacity &&
                   range_int{pool.capacity_of(ws_u2c_msg.data())}.value() == kCapacity &&
                   range_int{pool.capacity_of(ws_c2u_out.data())}.value() == kCapacity &&
                   range_int{pool.capacity_of(ws_u2c_out.data())}.value() == kCapacity;
        if (ws_downstream_codec || ws_upstream_codec) return false;
        // Allocate all four WebSocket slices via linear leases so every
        // rollback path is statically checked by Clang -Werror=consumed.
        auto alloc_one = [&pool, kCapacity]() -> SliceLease {
            return kCapacity == range_constant<SlicePool::kSliceSize>().value()
                       ? pool.alloc_lease()
                       : pool.alloc_bulk_lease();
        };
        SliceLease c2u_msg = alloc_one();
        if (!c2u_msg) return false;
        SliceLease u2c_msg = alloc_one();
        if (!u2c_msg) {
            c2u_msg.release(pool);
            return false;
        }
        SliceLease c2u_out = alloc_one();
        if (!c2u_out) {
            u2c_msg.release(pool);
            c2u_msg.release(pool);
            return false;
        }
        SliceLease u2c_out = alloc_one();
        if (!u2c_out) {
            c2u_out.release(pool);
            u2c_msg.release(pool);
            c2u_msg.release(pool);
            return false;
        }
#if RUT_ENABLE_WEBSOCKET
        if ((ws_downstream_deflate.enabled && !ws_downstream_codec.create(pool, kDownstream)) ||
            (ws_upstream_deflate.enabled && !ws_upstream_codec.create(pool, kUpstream))) {
            free_ws_codecs(pool);
            u2c_out.release(pool);
            c2u_out.release(pool);
            u2c_msg.release(pool);
            c2u_msg.release(pool);
            return false;
        }
#endif
        ws_c2u_msg.store_into_empty(c2u_msg.transfer());
        ws_u2c_msg.store_into_empty(u2c_msg.transfer());
        ws_c2u_out.store_into_empty(c2u_out.transfer());
        ws_u2c_out.store_into_empty(u2c_out.transfer());
        return true;
    }
    void free_ws_codecs(SlicePool& pool) {
#if RUT_ENABLE_WEBSOCKET
        ws_downstream_codec.destroy(pool);
        ws_upstream_codec.destroy(pool);
#else
        (void)pool;
#endif
    }
    i64 ws_c2u_consumed;  // recv_buf bytes consumed by the in-flight c->u send
    i64 ws_u2c_consumed;  // upstream_recv_buf bytes consumed by the in-flight u->c send
    // Each leg tracks Close send completion independently of peer acknowledgement.
    // After local initiation only closing controls are processed; application
    // callbacks stop. The original shutdown deadline also bounds acknowledgement.
    bool ws_closing;
    bool ws_close_client_need;
    bool ws_close_client_inflight;
    bool ws_close_upstream_need;
    bool ws_close_upstream_inflight;
    bool ws_close_client_received = false;
    bool ws_close_upstream_received = false;
    bool ws_close_client_sent = false;
    bool ws_close_upstream_sent = false;
    bool ws_tls_shutdown_pending = false;
    bool ws_tls_shutdown_generated = false;
    bool ws_tls_shutdown_need_read = false;
    bool ws_client_write_shutdown = false;
    bool ws_close_handshake_complete = false;
    bool ws_record_peer_close(bool from_client, const WsInspector& inspector) {
        bool& received = from_client ? ws_close_client_received : ws_close_upstream_received;
        if (received) return true;  // the first valid peer Close wins
        if (!inspector.received_close) return false;
        auto& payload = from_client ? ws_client_close_payload : ws_upstream_close_payload;
        if (!payload.assign(inspector.echo_close_code, inspector.echo_close_reason())) return false;
        received = true;
        return true;
    }
    WsSessionCloseContext ws_session_close_context() const {
        WsSessionCloseContext context{};
        if (ws_close_client_received)
            context.client = {ws_client_close_payload.code, ws_client_close_payload.reason(), true};
        if (ws_close_upstream_received)
            context.upstream = {
                ws_upstream_close_payload.code, ws_upstream_close_payload.reason(), true};
        context.was_clean = ws_close_handshake_complete;
        return context;
    }
    // Dedicated inline control storage is never reused while its send is pending.
    u8 ws_close_frame_client[range_int{kWsMaxHeaderSize}.template to<i64>() +
                             range_int<kWsMaxControlPayload, __int128_t{kWsMaxControlPayload} + 1>{}
                                 .template to<i64>()];
    u8 ws_close_frame_upstream[range_int{kWsMaxHeaderSize}.template to<i64>() +
                               range_int<kWsMaxControlPayload,
                                         __int128_t{kWsMaxControlPayload} + 1>{}
                                   .template to<i64>()];

    // JIT handler state.
    //   handler_state: current state-machine index; handler reads this at
    //     entry and dispatches. On yield the runtime stores next_state here.
    //   handler_ctx:   points at handler_ctx_storage while a JIT handler is
    //     running. The first slots store wait result kind/result pairs across
    //     resume boundaries.
    //   pending_handler_fn: non-null while the handler has yielded and is
    //     waiting for its timer/io completion. The tick callback uses this
    //     to distinguish "resume JIT handler" from "keepalive expired,
    //     close connection". Reset to null on terminal outcome.
    u16 handler_state;
    jit::YieldKind pending_yield_kind;
    jit::YieldKind resume_event_kind;
    i32 resume_event_result;
    IoUpstreamEpisode connect_flight_episode = 0;
    jit::HandlerCtx* handler_ctx;
    jit::HandlerFn pending_handler_fn;
    // Intrusive shard-ready continuation. The loop unlinks it before close/free.
    ConnHandle jit_ready_prev = ConnHandle::invalid();
    ConnHandle jit_ready_next = ConnHandle::invalid();
    u32 jit_ready_generation = 0;
    u16 jit_ready_state = 0;
    bool jit_ready_queued = false;
    alignas(alignof(u64)) u8
        handler_ctx_storage[sizeof(jit::HandlerCtx) +
                            range_int{kMaxJitHandlerSlots}.template to<i64>() * 8]{};

    jit::HandlerCtx* reset_jit_ctx() {
        __builtin_memset(handler_ctx_storage, 0, sizeof(handler_ctx_storage));
        auto* ctx = reinterpret_cast<jit::HandlerCtx*>(handler_ctx_storage);
        ctx->slot_count = kMaxJitHandlerSlots;
        handler_ctx = ctx;
        return ctx;
    }

    jit::HandlerCtx* jit_ctx() {
        if (handler_ctx == nullptr) return reset_jit_ctx();
        return handler_ctx;
    }

    // Per-request generation counter. Incremented on every new request
    // (in on_header_received) so the epoll YieldHeap can filter out
    // stale entries left behind by a close+reuse that lands in the same
    // microsecond as the new request — req_start_us alone is not
    // strictly unique at μs granularity under close-during-yield churn.
    //
    // Default-initialized and deliberately NOT reset in reset(): the
    // counter must persist across slot reuse so every generation on a
    // given slot is distinct (first use: 0 → 1; reuse: N → N+1; …).
    u32 handler_gen = 0;

    // Reserved for upstream I/O episode fencing. Deliberately preserved by
    // reset()/slot reuse; the transport slices will advance it before each
    // upstream episode so stale completions cannot match a later episode.
    u32 upstream_episode = 1;
    // One final header verdict/timeout per upstream attempt. Reset on connect
    // submission and pool borrow: pooling may retain the I/O episode token.
    u32 passive_response_episode = 0;
    u32 passive_timeout_episode = 0;
    u32 connect_timeout_episode = 0;
    // Request and transport identity while a timed-out connect is retired.
    bool connect_retry_pending = false;
    bool connect_retry_tls_detached = false;
    bool response_body_idle_armed = false;
    bool response_body_idle_expiry_pending = false;
    u32 connect_retry_handler_gen = 0;
    u32 connect_retry_retired_episode = 0;
    u32 connect_retry_current_episode = 0;
    i32 connect_retry_downstream_fd = -1;
    u64 connect_retry_req_start_us = 0;
    u64 connect_retry_config_identity = 0;
    u64 connect_retry_deadline_us = 0;
    PinnedConfigSlot connect_retry_config{};
    u16 connect_retry_upstream_idx = 0;
    bool connect_retry_slot_held = false;
    u16 connect_retry_slot_uid = 0;
    u8 connect_retry_attempts = 0;
    u8 connect_retry_backend_idx = 0;
    BackendMask connect_retry_attempted_backends = BackendMask::none();

    // Fail-closed terminal state for an exhausted io_uring episode token. Like
    // upstream_episode, this deliberately survives reset(): a quarantined slot
    // must never return to the allocator or wrap back to an old kernel token.
    bool upstream_episode_quarantined = false;

    // Fail-closed terminal state for flight-accounting corruption (for example
    // an owned kernel CQE arriving when pending_ops is already 0). Like
    // upstream_episode_quarantined, this deliberately survives reset() and
    // additionally blocks FlightLedger::try_prove_quiescent() so kernel-owned
    // slices are never returned to SlicePool while DMA custody is uncertain.
    bool flight_accounting_quarantined = false;

    // Persistent generation plus current-owner metadata for the bounded
    // explicit first-response deadline.  The generation deliberately survives
    // reset()/slot reuse; active ownership does not.
    u32 response_read_deadline_generation = 0;
    u32 response_read_deadline_owner_generation;
    u32 response_read_deadline_upstream_episode;
    u16 response_read_deadline_bundle_id;
    u8 response_read_deadline_seconds;
    ForwardResponseBufferingMode response_read_deadline_buffering;
    ResponseReadDeadlineProfile response_read_deadline_profile;
    u8 response_read_deadline_method;
    u8 response_read_deadline_route_method;
    ResponseReadDeadlineState response_read_deadline_state;
    bool response_read_deadline_first_batch;
    ResponseReadDeadlineProfile response_read_deadline_first_batch_profile;
    u8 response_read_deadline_first_batch_method;
    u8 response_read_deadline_first_batch_route_method;
    u32 response_read_deadline_first_batch_generation;
    u16 response_read_deadline_first_batch_bundle_id;
    ForwardResponseBufferingMode response_read_deadline_first_batch_buffering;
    ResponseReadDeadlineUploadProof response_read_deadline_upload;
    ResponseReadDeadlineUploadProof response_read_deadline_first_batch_upload;
    // Exact cumulative positive-copy proof for the current deadline owner.
    // Set only after whole-batch witness validation and preserved across
    // incomplete-header re-arms; cleared with active deadline ownership.
    u32 response_read_deadline_progress_generation;
    u32 response_read_deadline_progress_episode;
    i64 response_read_deadline_progress_bytes;
    // Bounded positive-Content-Length response owner.  This is selected only
    // after the strict GET response header is fully validated.  The counters
    // are monotonic across recv-buffer compaction and downstream send gaps.
    ResponseReadDeadlinePostCommitPhase response_read_deadline_post_commit_phase;
    u32 response_read_deadline_post_commit_generation;
    u32 response_read_deadline_post_commit_episode;
    UpstreamFlight send_flight;  // Persistent across slot reuse, like connect_flight.
    i64 response_read_deadline_post_commit_raw_header_end;
    i64 response_read_deadline_post_commit_declared_body;
    CompleteContentLengthResponseClass response_read_deadline_post_commit_response_class;
    u64 response_read_deadline_post_commit_range_first;
    u64 response_read_deadline_post_commit_range_last;
    u64 response_read_deadline_post_commit_range_total;
    i64 response_read_deadline_post_commit_origin_received;
    i64 response_read_deadline_post_commit_downstream_submitted;
    i64 response_read_deadline_post_commit_downstream_completed;
    i64 response_read_deadline_post_commit_inflight_body;
    // Monotonic body prefix permitted downstream by bounded raw-upstream
    // buffer releases. CompleteContentLength leaves this zero.
    i64 response_read_deadline_post_commit_release_target;
    // For the complete-Content-Length barrier this is the exact body prefix
    // selected for publication.  It equals declared_body on success, zero on
    // inactivity, and origin_received on a clean premature EOF.
    i64 response_read_deadline_post_commit_send_body;
    bool response_read_deadline_post_commit_close_after_drain;
    bool response_read_deadline_post_commit_terminal_pending;
    bool response_read_deadline_post_commit_pump_pending;
    // Exact downstream Send CQE ownership for the post-commit stream.  The
    // monotonically increasing token is encoded in io_uring user_data; the
    // tombstone survives retirement/request-boundary handoff so late CQEs
    // cannot steal a successor request's accounting.
    u32 response_read_deadline_send_generation = 0;
    u32 response_read_deadline_send_owner_generation;
    u32 response_read_deadline_send_tombstone_generation = 0;
    u32 response_read_deadline_send_deadline_generation;
    u32 response_read_deadline_send_upstream_episode;
    View::Borrowed response_read_deadline_send_src{};
    u32 response_read_deadline_send_len;
    i32 response_read_deadline_send_fd;
    ResponseReadDeadlineSendKind response_read_deadline_send_kind;
    bool response_read_deadline_send_owner_active;
    u32 response_read_deadline_send_close_generation = 0;
    bool response_read_deadline_send_close_target_owned = false;
    bool response_read_deadline_send_close_cancel_owned = false;

    // Logical single-shot TLS application-send identity. It is separate from
    // the per-SQE ciphertext identity and lives until the plaintext
    // continuation is delivered or the connection closes.
    u32 tls_send_owner_generation = 0;
    i32 tls_send_owner_fd = -1;
    u32 tls_send_owner_handler_generation = 0;

    // Generic precise response-read transport timer. The timespec and active
    // identity are kernel-owned storage: reset() must not mutate them before
    // every owned CQE has been harvested. The generation counter survives
    // ordinary reset/slot reuse and never wraps through the cancel-marker bit.
    IoTimespec response_read_timer_timespec{};
    u32 response_read_timer_generation = 0;
    u32 response_read_timer_owner_generation = 0;
    u32 response_read_timer_deadline_generation = 0;
    u32 response_read_timer_upstream_episode = 0;
    // Monotonic deadline origin for the narrow precise owner. Accepted progress
    // is proved separately; a profile may retain this pinned origin without
    // cancel/rearm churn.
    u64 response_read_timer_last_progress_ns = 0;
    ResponseReadTimerPhase response_read_timer_phase = ResponseReadTimerPhase::None;
    bool response_read_timer_target_owned = false;
    bool response_read_timer_cancel_owned = false;

    // Independent handler timer state fits the alignment gap before request_config.
    HandlerTimerOwners yield_timer_owners;

    template <typename Self, typename Visitor>
    static void visit_response_read_timer_owner_fields(Self& c, Visitor&& visit) {
        visit(c.response_read_timer_timespec.tv_sec,
              decltype(c.response_read_timer_timespec.tv_sec){0LL});
        visit(c.response_read_timer_timespec.tv_nsec,
              decltype(c.response_read_timer_timespec.tv_nsec){0LL});
        visit(c.response_read_timer_owner_generation, u32{0});
        visit(c.response_read_timer_deadline_generation, u32{0});
        visit(c.response_read_timer_upstream_episode, u32{0});
        visit(c.response_read_timer_phase, ResponseReadTimerPhase::None);
        visit(c.response_read_timer_target_owned, false);
        visit(c.response_read_timer_cancel_owned, false);
    }

    [[nodiscard]] bool response_read_timer_owner_is_neutral() const {
        bool neutral = true;
        visit_response_read_timer_owner_fields(*this,
                                               [&](const auto& value, const auto& reset_value) {
                                                   neutral = neutral && value == reset_value;
                                               });
        return neutral;
    }

    [[nodiscard]] bool response_read_timer_owner_is_valid() const {
        const bool keys_valid =
            response_read_timer_owner_generation != 0 &&
            response_read_timer_owner_generation <= kResponseReadTimerGenerationMask &&
            response_read_timer_owner_generation == response_read_timer_generation &&
            response_read_timer_deadline_generation != 0 &&
            valid_upstream_episode(response_read_timer_upstream_episode);
        const bool timespec_valid = valid_positive_io_timespec(response_read_timer_timespec);
        switch (response_read_timer_phase) {
            case ResponseReadTimerPhase::None:
                return response_read_timer_owner_is_neutral();
            case ResponseReadTimerPhase::Armed:
                return keys_valid && timespec_valid && response_read_timer_target_owned &&
                       !response_read_timer_cancel_owned;
            case ResponseReadTimerPhase::CancelPending:
                return keys_valid && timespec_valid &&
                       (response_read_timer_target_owned || response_read_timer_cancel_owned);
        }
        return false;
    }

    // Clear is legal only after every kernel owner has drained. This protects
    // response_read_timer_timespec from reset/reuse while IORING_OP_TIMEOUT can
    // still dereference it.
    bool clear_response_read_timer_owner() {
        if (response_read_timer_target_owned || response_read_timer_cancel_owned) return false;
        visit_response_read_timer_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        return true;
    }

    bool next_response_read_timer_generation() {
        return response_read_timer_owner_is_neutral() &&
               allocate_io_generation(response_read_timer_generation,
                                      response_read_timer_owner_generation,
                                      kResponseReadTimerGenerationMask);
    }

    // Consume one exact target/cancel CQE. CancelPending owners drain
    // independently; their keys remain unchanged until the second CQE arrives.
    bool consume_response_read_timer_completion(u32 tagged_generation) {
        if (!response_read_timer_owner_is_valid()) return false;
        const auto result = consume_response_read_timer_owner(response_read_timer_phase,
                                                              response_read_timer_owner_generation,
                                                              tagged_generation,
                                                              &response_read_timer_target_owned,
                                                              &response_read_timer_cancel_owned);
        if (result == TimerCompletion::Rejected) return false;
        if (result == TimerCompletion::Drained) {
            const bool cleared = clear_response_read_timer_owner();
            if (cleared && response_read_deadline_state == ResponseReadDeadlineState::None)
                response_read_timer_last_progress_ns = 0;
            return cleared;
        }
        return true;
    }

    bool next_response_read_deadline_send_generation() {
        return next_non_upstream_send_generation(response_read_deadline_send_owner_generation);
    }

    // One monotonically increasing token namespace covers ordinary and strict plaintext and
    // raw TLS sends. Allocating a raw/logical TLS token must not overwrite the
    // active strict plaintext owner's generation.
    bool next_non_upstream_send_generation(u32& generation) {
        return allocate_io_generation(
            response_read_deadline_send_generation, generation, kNonUpstreamSendGenerationMask);
    }

    template <typename Self, typename Visitor>
    static void visit_tls_single_shot_send_owner_fields(Self& c, Visitor&& visit) {
        visit(c.tls_send_owner_generation, u32{0});
        visit(c.tls_send_owner_fd, i32{-1});
        visit(c.tls_send_owner_handler_generation, u32{0});
        visit(c.tls_send_src, View::Borrowed{});
        visit(c.tls_send_len, u32{0});
        visit(c.tls_send_off, u32{0});
        visit(c.tls_pending_on_send, static_cast<Callback>(nullptr));
    }

    template <typename Self, typename Visitor>
    static void visit_tls_raw_send_owner_fields(Self& c, Visitor&& visit) {
        visit(c.tls_out_inflight, false);
        visit(c.tls_out_inflight_len, u32{0});
        visit(c.tls_out_inflight_generation, u32{0});
        visit(c.tls_out_inflight_fd, i32{-1});
        visit(c.tls_out_inflight_src, View::Borrowed{});
    }

    [[nodiscard]] bool tls_single_shot_send_owner_is_neutral() const {
        return tls_send_owner_generation == 0 && tls_send_owner_fd == -1 &&
               tls_send_owner_handler_generation == 0 && !tls_send_src.valid() &&
               tls_send_len == 0 && tls_send_off == 0 && tls_pending_on_send == nullptr;
    }

    // Whether a downstream send is followed, straight from its own completion
    // and without waiting on any other I/O or computation, by more bytes of the
    // same response. Such sends carry MSG_MORE: the kernel then coalesces a
    // short head (e.g. the header slice of a large local body) with the next
    // chunk instead of pushing it alone. A lone sub-MSS head can leave a small
    // receive window below one MSS with the rest queued, and the stream then
    // waits for a delayed ACK or the persist timer. Anything that waits on
    // upstream I/O must push.
    [[nodiscard]] bool plaintext_send_has_follow_up(i64 len = 0) const {
        if (local_body_remaining != 0) return true;
        if (response_read_deadline_post_commit_phase ==
            ResponseReadDeadlinePostCommitPhase::HeaderSend) {
            // The rewritten header has an exact send owner, and the body
            // pump can submit this published prefix after its completion.
            return !tls_active && len != 0 &&
                   response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded &&
                   !response_read_deadline_post_commit_terminal_pending &&
                   response_read_deadline_send_owner_active &&
                   response_read_deadline_send_kind == ResponseReadDeadlineSendKind::Header &&
                   response_read_deadline_send_src.data() == response_header_buf.data() &&
                   range_int{response_read_deadline_send_len}.value() == len &&
                   range_int{response_header_buf.len()}.value() == len &&
                   response_read_deadline_send_fd == fd && fd >= 0 &&
                   response_read_deadline_post_commit_inflight_body == 0 &&
                   response_read_deadline_post_commit_downstream_submitted == 0 &&
                   response_read_deadline_post_commit_downstream_completed == 0 &&
                   response_read_deadline_post_commit_release_target != 0 &&
                   response_read_deadline_post_commit_release_target <=
                       response_read_deadline_post_commit_origin_received;
        }
        // A bounded proxy may cork only bytes already received behind this
        // exact body send. Future origin arrivals must never hold a push.
        if (tls_active || len == 0 ||
            response_read_deadline_buffering != ForwardResponseBufferingMode::Bounded ||
            response_read_deadline_post_commit_phase !=
                ResponseReadDeadlinePostCommitPhase::BodySend ||
            response_read_deadline_post_commit_terminal_pending ||
            response_read_deadline_post_commit_inflight_body != len ||
            response_read_deadline_post_commit_downstream_submitted <
                response_read_deadline_post_commit_downstream_completed ||
            !nonnegative_interval_has_size(response_read_deadline_post_commit_downstream_completed,
                                           response_read_deadline_post_commit_downstream_submitted,
                                           len) ||
            response_read_deadline_post_commit_origin_received <=
                response_read_deadline_post_commit_downstream_completed)
            return false;
        // Received bytes below the publication boundary still await origin
        // progress. Cork only a follow-up the body pump can send immediately.
        return response_read_deadline_post_commit_release_target <=
                   response_read_deadline_post_commit_origin_received &&
               response_read_deadline_post_commit_release_target >
                   response_read_deadline_post_commit_downstream_submitted;
    }

    // TLS variant for a raw ciphertext send of `len` bytes from tls_out_buf:
    // only ciphertext already queued behind it counts. Plaintext still to be
    // encrypted (or a local body chunk still to be fed) would hold the corked
    // record for a whole encryption pass, which costs latency at low
    // concurrency more than the coalescing gains.
    [[nodiscard]] bool tls_ciphertext_send_has_follow_up(u32 len) const {
        return len < tls_out_buf.len();
    }

    [[nodiscard]] bool tls_raw_send_owner_is_neutral() const {
        return !tls_out_inflight && tls_out_inflight_len == 0 && tls_out_inflight_generation == 0 &&
               tls_out_inflight_fd == -1 && !tls_out_inflight_src.valid();
    }

    void clear_response_read_deadline_send_owner() {
        visit_response_read_deadline_send_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
    }

    bool next_response_read_deadline_generation() {
        return allocate_io_generation(response_read_deadline_generation,
                                      response_read_deadline_owner_generation,
                                      0xFFFFFFFFu);
    }

    // Canonical inventories of active response-read-deadline ownership and
    // their neutral values. Reset, mode selection, and exhaustive tests consume
    // these same inventories so a new owner cannot drift between those paths.
    template <typename Self, typename Visitor>
    static void visit_response_read_deadline_owner_fields(Self& c, Visitor&& visit) {
        visit(c.response_read_deadline_owner_generation, u32{0});
        visit(c.response_read_deadline_upstream_episode, u32{0});
        visit(c.response_read_deadline_bundle_id, u16{0});
        visit(c.response_read_deadline_seconds, u8{0});
        visit(c.response_read_deadline_buffering, ForwardResponseBufferingMode::None);
        visit(c.response_read_deadline_profile, ResponseReadDeadlineProfile::None);
        visit(c.response_read_deadline_method, u8{0xffu});
        visit(c.response_read_deadline_route_method, u8{0xffu});
        visit(c.response_read_deadline_state, ResponseReadDeadlineState::None);
        visit(c.response_read_deadline_progress_generation, u32{0});
        visit(c.response_read_deadline_progress_episode, u32{0});
        visit(c.response_read_deadline_progress_bytes, i64{});
        visit(c.response_read_deadline_post_commit_phase,
              ResponseReadDeadlinePostCommitPhase::None);
        visit(c.response_read_deadline_post_commit_generation, u32{0});
        visit(c.response_read_deadline_post_commit_episode, u32{0});
        visit(c.response_read_deadline_post_commit_raw_header_end, i64{});
        visit(c.response_read_deadline_post_commit_declared_body, i64{});
        visit(c.response_read_deadline_post_commit_response_class,
              CompleteContentLengthResponseClass::Unsupported);
        visit(c.response_read_deadline_post_commit_range_first, u64{0});
        visit(c.response_read_deadline_post_commit_range_last, u64{0});
        visit(c.response_read_deadline_post_commit_range_total, u64{0});
        visit(c.response_read_deadline_post_commit_origin_received, i64{});
        visit(c.response_read_deadline_post_commit_downstream_submitted, i64{});
        visit(c.response_read_deadline_post_commit_downstream_completed, i64{});
        visit(c.response_read_deadline_post_commit_inflight_body, i64{});
        visit(c.response_read_deadline_post_commit_release_target, i64{});
        visit(c.response_read_deadline_post_commit_send_body, i64{});
        visit(c.response_read_deadline_post_commit_close_after_drain, false);
        visit(c.response_read_deadline_post_commit_terminal_pending, false);
        visit(c.response_read_deadline_post_commit_pump_pending, false);
        visit(c.response_read_deadline_first_batch, false);
        visit(c.response_read_deadline_first_batch_profile, ResponseReadDeadlineProfile::None);
        visit(c.response_read_deadline_first_batch_method, u8{0xffu});
        visit(c.response_read_deadline_first_batch_route_method, u8{0xffu});
        visit(c.response_read_deadline_first_batch_generation, u32{0});
        visit(c.response_read_deadline_first_batch_bundle_id, u16{0});
        visit(c.response_read_deadline_first_batch_buffering, ForwardResponseBufferingMode::None);
    }

    template <typename Self, typename Visitor>
    static void visit_response_read_deadline_send_owner_fields(Self& c, Visitor&& visit) {
        visit(c.response_read_deadline_send_owner_generation, u32{0});
        visit(c.response_read_deadline_send_deadline_generation, u32{0});
        visit(c.response_read_deadline_send_upstream_episode, u32{0});
        visit(c.response_read_deadline_send_src, View::Borrowed{});
        visit(c.response_read_deadline_send_len, u32{0});
        visit(c.response_read_deadline_send_fd, i32{-1});
        visit(c.response_read_deadline_send_kind, ResponseReadDeadlineSendKind::None);
        visit(c.response_read_deadline_send_owner_active, false);
    }

    template <typename Self, typename Visitor>
    static void visit_response_read_deadline_send_close_owner_fields(Self& c, Visitor&& visit) {
        visit(c.response_read_deadline_send_close_generation, u32{0});
        visit(c.response_read_deadline_send_close_target_owned, false);
        visit(c.response_read_deadline_send_close_cancel_owned, false);
    }

    [[nodiscard]] bool response_read_deadline_owner_is_neutral() const {
        bool neutral = response_read_deadline_upload.owner_is_neutral() &&
                       response_read_deadline_first_batch_upload.owner_is_neutral();
        const auto check = [&](const auto& value, const auto& reset_value) {
            neutral = neutral && value == reset_value;
        };
        visit_response_read_deadline_owner_fields(*this, check);
        visit_response_read_deadline_send_owner_fields(*this, check);
        visit_response_read_deadline_send_close_owner_fields(*this, check);
        return neutral;
    }

    [[nodiscard]] bool response_read_deadline_connected_auxiliary_owners_are_neutral() const {
        bool neutral = response_read_deadline_first_batch_upload.owner_is_neutral();
        const auto check = [&](const auto& value, const auto& reset_value) {
            neutral = neutral && value == reset_value;
        };
        check(response_read_deadline_progress_generation, u32{0});
        check(response_read_deadline_progress_episode, u32{0});
        check(response_read_deadline_progress_bytes, i64{});
        check(response_read_deadline_post_commit_phase, ResponseReadDeadlinePostCommitPhase::None);
        check(response_read_deadline_post_commit_generation, u32{0});
        check(response_read_deadline_post_commit_episode, u32{0});
        check(response_read_deadline_post_commit_raw_header_end, i64{});
        check(response_read_deadline_post_commit_declared_body, i64{});
        check(response_read_deadline_post_commit_response_class,
              CompleteContentLengthResponseClass::Unsupported);
        check(response_read_deadline_post_commit_range_first, u64{0});
        check(response_read_deadline_post_commit_range_last, u64{0});
        check(response_read_deadline_post_commit_range_total, u64{0});
        check(response_read_deadline_post_commit_origin_received, i64{});
        check(response_read_deadline_post_commit_downstream_submitted, i64{});
        check(response_read_deadline_post_commit_downstream_completed, i64{});
        check(response_read_deadline_post_commit_inflight_body, i64{});
        check(response_read_deadline_post_commit_release_target, i64{});
        check(response_read_deadline_post_commit_send_body, i64{});
        check(response_read_deadline_post_commit_close_after_drain, false);
        check(response_read_deadline_post_commit_terminal_pending, false);
        check(response_read_deadline_post_commit_pump_pending, false);
        check(response_read_deadline_first_batch, false);
        check(response_read_deadline_first_batch_profile, ResponseReadDeadlineProfile::None);
        check(response_read_deadline_first_batch_method, u8{0xffu});
        check(response_read_deadline_first_batch_route_method, u8{0xffu});
        check(response_read_deadline_first_batch_generation, u32{0});
        check(response_read_deadline_first_batch_bundle_id, u16{0});
        check(response_read_deadline_first_batch_buffering, ForwardResponseBufferingMode::None);
        visit_response_read_deadline_send_owner_fields(*this, check);
        visit_response_read_deadline_send_close_owner_fields(*this, check);
        return neutral;
    }

    void clear_response_read_deadline() {
        visit_response_read_deadline_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        clear_response_read_deadline_send_owner();
        response_read_deadline_upload.clear_owner();
        response_read_deadline_first_batch_upload.clear_owner();
        if (response_read_timer_owner_is_neutral()) response_read_timer_last_progress_ns = 0;
    }

    template <typename Self, typename Visitor>
    static void visit_http1_prebuilt_response_proof_fields(Self& c, Visitor&& visit) {
        visit(c.http1_prebuilt_response_layout, Http1PrebuiltResponseLayout::None);
        visit(c.http1_prebuilt_response_purpose, Http1PrebuiltResponsePurpose::None);
        visit(c.http1_prebuilt_deadline_profile, ResponseReadDeadlineProfile::None);
        visit(c.http1_prebuilt_deadline_method, u8{0xffu});
        visit(c.http1_prebuilt_deadline_route_method, u8{0xffu});
        visit(c.http1_prebuilt_deadline_generation, u32{0});
        visit(c.http1_prebuilt_deadline_bundle_id, u16{0});
        visit(c.http1_prebuilt_deadline_config, PinnedConfigSlot{});
        visit(c.http1_prebuilt_header_end, u32{0});
        visit(c.http1_prebuilt_total_len, u32{0});
        visit(c.http1_prebuilt_body_len, u32{0});
        visit(c.http1_prebuilt_status, u16{0});
    }

    [[nodiscard]] bool http1_prebuilt_response_proof_is_neutral() const {
        bool neutral = http1_prebuilt_deadline_upload.owner_is_neutral();
        const auto check = [&](const auto& value, const auto& reset_value) {
            neutral = neutral && value == reset_value;
        };
        visit_http1_prebuilt_response_proof_fields(*this, check);
        return neutral;
    }

    void clear_http1_prebuilt_response_proof() {
        visit_http1_prebuilt_response_proof_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        http1_prebuilt_deadline_upload = ResponseReadDeadlineUploadProof{};
    }

    void reset_passive_health_observations() {
        passive_response_episode = 0;
        passive_timeout_episode = 0;
    }

    // Advance the token without wrapping. Zero is the invalid sentinel and
    // max is the final representable token; callers must quarantine the
    // episode owner when this returns false rather than reusing an old token.
    bool next_upstream_episode() {
        range_int<1, kIoUserDataMaxUpstreamEpisode> current;
        if (!current.try_set(upstream_episode)) return false;
        upstream_episode = (current + range_constant<1>()).to<decltype(upstream_episode)>();
        return true;
    }

    // Route config pinned for the lifetime of the current request. Set
    // in on_header_received from the loop's config pointer; referenced
    // by handle_jit_outcome (e.g., Forward upstream resolution) so a
    // config hot-swap during wait(ms) can't resolve an upstream_id
    // against the post-swap config. Cleared by reset().
    PinnedConfigSlot request_config;

    // Immutable process/listener identity copied at accept-time. Unlike
    // request_config this survives keep-alive request boundaries and is
    // cleared only when the connection slot is reset.
    ListenerContext listener_context;

    // Per-connection timespec storage for IORING_OP_TIMEOUT yields. The
    // kernel reads this asynchronously after SQE submission, so it must
    // outlive the submit call — on-connection storage is the simplest
    // stable lifetime. Unused by the epoll backend (which uses a shared
    // yield_timer_fd + min-heap).
    IoTimespec yield_timespec;
    // Per-slot identity survives reset until every delayed CQE has drained.
    u32 yield_timer_gen = 0;

    bool keep_alive;
    bool tls_active;
    bool tls_handshake_complete;
    // Verified inbound mTLS identity; fixed connection-owned storage survives
    // keep-alive and H2 streams, and is cleared on connection-slot reset.
    char tls_server_name[254]{};
    u16 tls_server_name_length = 0;
    char tls_client_cert_sha256[64]{};
    bool tls_client_cert_sha256_valid = false;
    // Active wire protocol. Defaults to Http11; set from the ALPN result once
    // the TLS handshake completes, or on detecting the cleartext h2c preface.
    ConnProtocol protocol;
    // Number of successfully completed requests on the currently accepted
    // downstream transport. This is transport identity, not request metadata:
    // reset() clears it on slot allocation/reuse, while keep-alive request
    // boundaries deliberately preserve it. Saturates instead of wrapping.
    i64 downstream_completed_request_count;

    void record_downstream_request_completion() {
        range_int<INT64_MIN, INT64_MAX> current;
        if (current.try_set(downstream_completed_request_count))
            downstream_completed_request_count = (current + range_constant<1>()).to<i64>();
    }

    void copy_downstream_transport_state_from(const ConnectionBase& source) {
        downstream_completed_request_count = source.downstream_completed_request_count;
        __builtin_memcpy(
            tls_client_cert_sha256, source.tls_client_cert_sha256, sizeof(tls_client_cert_sha256));
        tls_client_cert_sha256_valid = source.tls_client_cert_sha256_valid;
        __builtin_memcpy(tls_server_name, source.tls_server_name, sizeof(tls_server_name));
        tls_server_name_length = source.tls_server_name_length;
        // Handshake owner/state stays local to each Connection; snapshots never
        // transfer its SlicePool pointer.
    }

    // Per-connection HTTP/2 engine, lazily allocated from a per-shard SlabPool
    // when the connection switches to Http2; returned to the pool on close.
    // Empty for HTTP/1 connections (they pay nothing).
    SlabSlot<Http2Conn> h2;
    SSL* tls;

    // --- io_uring TLS termination (event-loop-layer) ---
    // The epoll backend terminates TLS with a socket BIO inside the backend
    // (SSL does its own recv/send on readiness). io_uring can't — SSL must never
    // touch the fd — so it drives a TlsEngine over the custom zero-copy BIO from
    // the event-loop layer. These fields are unused by the epoll path (it uses
    // `tls` above); io_uring leaves `tls` null and uses `tls_engine`.
    TlsEngine tls_engine;
    SliceSlot tls_in_slice;  // ciphertext arriving from the network (recv lands here)
    SliceBuffer tls_in_buf;
    SliceSlot tls_out_slice;  // ciphertext to send: handshake flights + encrypted app data
    SliceBuffer tls_out_buf;
    // A tls_out_buf send is in flight; the buffer cannot be reused until its CQE.
    bool tls_out_inflight;
    // Bytes the in-flight raw send covers. Read-ahead may append more ciphertext
    // to tls_out_buf after the SQE captured its length, so the drain handler must
    // consume against this, not the (possibly grown) tls_out_buf.len(). See
    // docs/iouring-tls-output-buffer.md §3.1.
    u32 tls_out_inflight_len;
    // Immutable source/fd/token snapshot for the current raw TLS target.
    // Read-ahead can append output but cannot change the submitted prefix.
    u32 tls_out_inflight_generation = 0;
    i32 tls_out_inflight_fd = -1;
    View::Borrowed tls_out_inflight_src{};
    // Proxy-over-TLS streaming backpressure state (io_uring). Per-response, not
    // per-connection — cleared at the keep-alive request boundary, not only reset().
    bool tls_recv_paused_hw;   // upstream recv paused at the high watermark
    bool resp_fully_buffered;  // whole proxy body read+encrypted into tls_out_buf
    bool tls_proxy_stream;     // mid proxy-over-TLS body (vs single-shot / handshake)
    // Persistent io_uring receive ownership uses the alignment gap here.
    bool recv_terminal_harvested = false;
    UpstreamFlight recv_flight;
    // Plaintext awaiting encryption for an app-data send. Encryption may need
    // several rounds when the ciphertext doesn't fit tls_out_buf in one shot; the
    // send-completion handler resumes from tls_send_off and only fires the real
    // continuation (tls_pending_on_send) once all plaintext is encrypted+sent.
    View::Borrowed tls_send_src{};
    u32 tls_send_len;
    u32 tls_send_off;
    Callback tls_pending_on_recv;
    Callback tls_pending_on_send;

    // HTTP pipelining state
    u16 pipeline_depth;      // pipelined requests processed on this connection
    u16 pipeline_stash_len;  // bytes of next request stashed in send_buf (proxy)
    // Non-zero only for one completely admitted depth-1 HTTP/1 successor.  The
    // token is bound to handler_gen so later strict-owner predicates can reject
    // stale or forged pipeline state without repurposing pipeline_depth (which
    // remains the chain/reassembly counter).  Foundation only: existing runtime
    // guards deliberately do not consume this token yet.
    u32 http1_pipeline_request_generation;
    // Snapshot taken at the synthetic request boundary before
    // transition_to_reading_header replaces the previous callback slots. It is
    // retained across fragmented depth-one reparses and consumed only by the
    // bounded exact local-response successor predicate.
    bool http1_pipeline_boundary_owners_settled;
    // A response mutation may pin the pre-override request in send_buf. Such a
    // snapshot reserves the retry prefix but is not replayable after rewriting.
    bool retry_req_snapshot_replayable;
    bool response_mutations_snapshotted;
    bool req_malformed;  // true if request body is malformed (reject)

    void copy_http1_pipeline_state_from(const ConnectionBase& source) {
        pipeline_depth = source.pipeline_depth;
        pipeline_stash_len = source.pipeline_stash_len;
        http1_pipeline_request_generation = source.http1_pipeline_request_generation;
        http1_pipeline_boundary_owners_settled = source.http1_pipeline_boundary_owners_settled;
        req_target_has_fragment = source.req_target_has_fragment;
        req_target_form_unsupported = source.req_target_form_unsupported;
        req_target_form_reject_before_pre_route = source.req_target_form_reject_before_pre_route;
        // Unlike the admission facts above, raw-target offsets are owned by one
        // concrete recv_buf episode.  A metadata-only state copy cannot prove
        // that ownership, so it deliberately leaves the destination neutral.
        req_metadata_episode = 0;
        clear_raw_request_target_witness();
    }

    // Body streaming state (proxy large body support)
    decltype(HttpParser::header_end) req_header_end;  // offset past request headers (\r\n\r\n)
    i64 req_content_length;    // original Content-Length value (for send capping)
    i64 req_initial_send_len;  // max bytes to send in initial upstream forward
    // Idle-reuse retry snapshot length. When a request is forwarded to a REUSED
    // pooled upstream socket, recv_buf is reset at request-sent (so pipelined
    // downstream bytes read during the wait flow through pipeline_recover, and the
    // just-sent request can't leak into the next request). To still allow the rare
    // post-send dead-socket fallback (origin FIN landing just after take_idle's
    // MSG_PEEK probe), the exact request bytes are snapshotted into the front of
    // send_buf. If the same client read also carried pipelined surplus, pipeline_stash
    // appends that suffix after this snapshot; pipeline_stash_len describes the suffix.
    // >0 means "a replayable copy lives in send_buf" and on_upstream_connected replays
    // [0, retry_req_send_len) instead of recv_buf. Reset at the per-request boundary
    // like the reuse flags.
    u32 retry_req_send_len;
    // Non-zero when the explicit source request policy has rewritten recv_buf.
    // This is reset at the request boundary and is deliberately separate from
    // the route/config lifetime: the bytes are owned by this connection slice.
    u16 request_policy_id;
    // A policy Forward whose fixed Content-Length body has not arrived yet.
    // The JIT handler is invoked once; these compact fields retain its immutable
    // Forward outcome while the pinned request_config/epoch waits for the body.
    bool request_policy_body_pending;
    u16 pending_forward_upstream_id;
    u16 pending_forward_request_policy_id;
    u16 pending_forward_response_policy_id;
    u16 pending_forward_failure_policy_id;
    u16 pending_forward_timeout_failure_policy_id;
    // Semantic request facts kept separate from the transport's counters:
    // buffered means the complete fixed-CL request is staged, while upload
    // complete is published only after the upstream send finishes.
    bool request_body_fully_buffered;
    bool request_upload_complete;
    // Non-zero selects the strict H1 response serializer for this request.
    u16 response_policy_id;
    // Strict HEAD responses preserve the upstream representation length in the
    // downstream headers but never forward representation bytes.
    bool response_policy_suppress_body;
    // Non-zero selects the bounded H1 failure serializer for connect failures.
    u16 failure_policy_id;
    // Optional cause-specific timeout response selected with this request.
    // Foundation metadata only until #267 runtime wiring consumes it.
    u16 timeout_failure_policy_id;
    // Pinned per-request failure disposition.  This is deliberately separate
    // from the policy table so later request rewrites or config swaps cannot
    // change how an already selected connect failure is serialized.
    bool failure_policy_suppress_body;
    // Exact parsed request HTTP version (HttpVersion underlying value).
    u8 req_http_version;  // HttpVersion::Http10/Http11, 255 when unknown.
    // True only for the current request after the strict parser completed an
    // HTTP/1.0 or HTTP/1.1 header block. Fallback method/path recovery never
    // publishes it.
    bool req_strict_h1_complete;
    // A checked, connection-owned witness for the complete request-target.  The
    // target itself remains in recv_buf; these fields never borrow a pointer and
    // are neutral unless capture_request_metadata completed a strict origin-form
    // parse for the current metadata episode.  The witness includes the query
    // spelling and is independent of the bounded req_path logging copy.
    u32 req_metadata_episode;
    u32 req_raw_target_episode;
    u32 req_raw_target_offset;
    u32 req_raw_target_length;
    // Full raw request-target fragment witness for the current request. This is
    // deliberately independent of the bounded req_path copy and canonical view.
    bool req_target_has_fragment;
    // Raw H1 target-form admission, independent of strict method parsing.
    bool req_target_form_unsupported;
    bool req_target_form_reject_before_pre_route;
    // Access-log-only owned copy of the original strict-H1 target. It is
    // populated only when access logging is enabled and remains valid after the
    // borrowed recv_buf witness is cleared by rewrite/consume/reset paths.
    AccessLogTargetSnapshot access_log_target_snapshot;
    // Opt-in SourceLive Host profile snapshot. Its original header bound and
    // episode survive request rewrites; the borrowed ParsedRequest views do not.
    AccessLogDownstreamHostSnapshot access_log_downstream_host_snapshot;

    void clear_access_log_target_snapshot() {
        access_log_target_snapshot.episode = 0;
        access_log_target_snapshot.target_length = 0;
        access_log_target_snapshot.target_state = AccessLogTargetState::LegacyNullTerminated;
        access_log_target_snapshot.path[0] = '\0';
    }

    void clear_raw_request_target_witness() {
        req_raw_target_episode = 0;
        req_raw_target_offset = 0;
        req_raw_target_length = 0;
    }

    void begin_request_metadata_episode() {
        req_metadata_episode = wrap_seq<GenerationSeqTag>(req_metadata_episode).next().raw();
        if (req_metadata_episode == 0) req_metadata_episode = 1;
        clear_raw_request_target_witness();
        clear_access_log_target_snapshot();
        clear_access_log_downstream_host_snapshot(access_log_downstream_host_snapshot);
    }

    // Reset/compaction paths must use this instead of resetting recv_buf
    // directly.  It makes a previous request's offsets neutral before the
    // backing storage can be repopulated with a successor request.
    void reset_request_receive_buffer() {
        clear_raw_request_target_witness();
        // A lossy marker is scoped to the harvest batch/request that consumed
        // it; never carry it into a keep-alive successor.
        req_body_lossy_batch = false;
        recv_buf.reset();
    }

    void consume_request_receive_buffer(i64 count) {
        clear_raw_request_target_witness();
        recv_buf.consume(count);
    }

    // True while the downstream request body still has bytes to come and they are
    // being forwarded upstream. Anything the downstream recv appends to recv_buf
    // behind the chunk already handed upstream is then request-stream body, not a
    // pipelined successor.
    bool request_body_incomplete() const {
        return !req_body_abandoned &&
               ((req_body_mode == BodyMode::ContentLength && req_body_remaining > 0) ||
                (req_body_mode == BodyMode::Chunked &&
                 req_chunk_parser.state != ChunkedParser::State::Complete));
    }

    RawRequestTargetWitnessResult checked_raw_request_target() const {
        const RawRequestTargetWitnessResult neutral{RawRequestTargetWitnessState::Neutral,
                                                    {nullptr, 0}};
        const RawRequestTargetWitnessResult invalid{RawRequestTargetWitnessState::Invalid,
                                                    {nullptr, 0}};
        if (req_raw_target_episode == 0 && req_raw_target_offset == 0 && req_raw_target_length == 0)
            return neutral;
        if (req_raw_target_episode == 0 || req_raw_target_offset == 0 ||
            req_raw_target_length == 0 || req_metadata_episode == 0 ||
            req_raw_target_episode != req_metadata_episode || !req_strict_h1_complete ||
            req_malformed || req_header_end == 0 || req_initial_send_len == 0 ||
            range_int{req_header_end}.value() > req_initial_send_len || !recv_buf.valid() ||
            recv_buf.is_released())
            return invalid;

        const u32 capacity = recv_buf.capacity_u32();
        const u32 count = recv_buf.len();
        if (recv_slice.empty() || recv_slice_capacity == 0 || capacity != recv_slice_capacity ||
            count > capacity || req_header_end > count ||
            req_initial_send_len > range_int{count}.value() ||
            req_raw_target_offset >= req_header_end)
            return invalid;
        constexpr auto one = range_constant<1>();
        const auto header_end = range_int{req_header_end};
        range_int<1, UINT32_MAX> target_start;
        range_int<0, UINT32_MAX> target_end;
        if (!target_start.try_set(req_raw_target_offset) ||
            !target_end.try_set_at_most(target_start + range_int{req_raw_target_length},
                                        header_end - one))
            return invalid;

        const u8* base = recv_buf.data();
        const uintptr_t address = reinterpret_cast<uintptr_t>(base);
        uintptr_t address_end = 0;
        if (base != recv_slice.data() || address < 4096 ||
            !raw_byte_span_address_end(base, capacity, &address_end))
            return invalid;

        const char* method = nullptr;
        range_int<0, 8> method_length;
        switch (static_cast<LogHttpMethod>(req_method)) {
            case LogHttpMethod::Get:
                method = "GET";
                method_length = range_constant<3>();
                break;
            case LogHttpMethod::Post:
                method = "POST";
                method_length = range_constant<4>();
                break;
            case LogHttpMethod::Put:
                method = "PUT";
                method_length = range_constant<3>();
                break;
            case LogHttpMethod::Delete:
                method = "DELETE";
                method_length = range_constant<6>();
                break;
            case LogHttpMethod::Patch:
                method = "PATCH";
                method_length = range_constant<5>();
                break;
            case LogHttpMethod::Head:
                method = "HEAD";
                method_length = range_constant<4>();
                break;
            case LogHttpMethod::Options:
                method = "OPTIONS";
                method_length = range_constant<7>();
                break;
            case LogHttpMethod::Connect:
                method = "CONNECT";
                method_length = range_constant<7>();
                break;
            case LogHttpMethod::Trace:
                method = "TRACE";
                method_length = range_constant<5>();
                break;
            case LogHttpMethod::Other:
                return invalid;
        }
        if (method == nullptr || target_start != (method_length + one).value() ||
            method_length >= header_end.value() || base[method_length.index()] != ' ' ||
            __builtin_memcmp(base, method, method_length.to_u64()) != 0)
            return invalid;

        // Bind the offsets to the strictly parsed request line, not merely an
        // arbitrary slash-delimited substring elsewhere in the header block.
        // Bounds above are proven before these bytes are examined.
        const bool h10 = req_http_version == std::to_underlying(HttpVersion::Http10);
        const bool h11 = req_http_version == std::to_underlying(HttpVersion::Http11);
        constexpr auto version_bytes = range_constant<10>();
        range_int<0, UINT32_MAX> version_start;
        if ((!h10 && !h11) || base[(target_start - one).index()] != ' ' ||
            base[target_start.index()] != '/' || base[target_end.index()] != ' ' ||
            !version_start.try_set_at_most(target_end + one, header_end - version_bytes) ||
            __builtin_memcmp(base + version_start.index(),
                             h11 ? "HTTP/1.1\r\n" : "HTTP/1.0\r\n",
                             version_bytes.to_u64()) != 0)
            return invalid;
        return {
            RawRequestTargetWitnessState::Valid,
            {reinterpret_cast<const char*>(base + target_start.index()), req_raw_target_length}};
    }

    // Called exactly once at request start when the owning loop has access
    // logging enabled. checked_raw_request_target() performs every provenance
    // and range gate before any target byte is copied here.
    void capture_access_log_target_snapshot(bool path_only = false) {
        clear_access_log_target_snapshot();
        const u32 episode = req_metadata_episode;
        const RawRequestTargetWitnessResult witness = checked_raw_request_target();
        if (witness.state == RawRequestTargetWitnessState::Valid) {
            if (witness.target.len.value() == 0 ||
                witness.target.len.value() >
                    range_constant<kAccessLogObservedStrictH1TargetMax>().value()) {
                access_log_target_snapshot.target_state = AccessLogTargetState::Invalid;
            } else {
                const Str kTarget =
                    path_only ? access_log_target_path_prefix(witness.target) : witness.target;
                if (!kTarget.len.to(&access_log_target_snapshot.target_length)) {
                    access_log_target_snapshot.target_state = AccessLogTargetState::Invalid;
                    return;
                }
                if (kTarget.len.value() > range_constant<kAccessLogCompleteTargetMax>().value()) {
                    access_log_target_snapshot.target_state = AccessLogTargetState::OverLimit;
                } else {
                    for (::safecpp::range_int<0> i; i < kTarget.len.value(); ++i)
                        access_log_target_snapshot.path[i.index()] = kTarget.ptr[i.index()];
                    access_log_target_snapshot.target_state = AccessLogTargetState::Complete;
                }
            }
        } else if (witness.state == RawRequestTargetWitnessState::Neutral) {
            access_log_target_snapshot.target_state = AccessLogTargetState::Unavailable;
        } else {
            access_log_target_snapshot.target_state = AccessLogTargetState::Invalid;
        }
        // Publish the owner last. A zero episode can never be consumed as the
        // current request and therefore remains fail-closed at completion.
        access_log_target_snapshot.episode = episode;
    }
    // Request-side keep-alive intent of the CURRENT request, as parsed from its
    // request line + Connection header (HTTP/1.1 default true, HTTP/1.0 default
    // false, "Connection: close" → false). The proxy forwards the client's
    // request bytes (incl. its Connection header / version) verbatim upstream, so
    // this is what told the origin whether it may close after responding. Gate
    // upstream idle-pooling on THIS, not on conn.keep_alive (which is derived from
    // drain state, not the request). Recorded by capture_request_metadata.
    bool req_keep_alive;
    // Parsed downstream intent preserved across request-policy materialisation,
    // which rewrites req_keep_alive for the upstream request.
    bool req_client_keep_alive;
    bool req_client_connection_close;
    bool req_client_connection_close_exact;
    // Exactly one Connection field whose whole value is `keep-alive`.
    bool req_client_connection_keep_alive_exact;
    bool req_client_has_content_length;
    u8 req_client_content_length_count;
    RequestTransferEncoding req_client_transfer_encoding;
    // Original request framing/upgrade facts captured before any request-policy
    // rewrite. SuppressBody HEAD admission must not lose these when rewritten
    // requests strip hop-by-hop fields.
    bool req_client_has_transfer_encoding;
    bool req_client_single_chunked;
    bool req_client_has_te;
    bool req_client_has_expect;
    bool req_client_has_upgrade_header;
    bool req_client_upgrade_token;
    u8 req_client_connection_count;
    bool req_wants_upgrade;          // client sent Connection: upgrade (gates 101 tunnel)
    bool req_upgrade_is_websocket;   // the request Upgrade list offered "websocket"
    bool resp_upgrade_is_websocket;  // the backend 101 selected "websocket" (gates terminate)
    BodyMode req_body_mode;
    i64 req_body_remaining;          // bytes left for request body (Content-Length)
    ChunkedParser req_chunk_parser;  // for chunked request body end detection
    i64 req_chunk_decoded_bytes;     // decoded octets already consumed by req_chunk_parser
    i64 req_chunk_limit_route_ref;   // route pinned during bounded body reception
    // True once any request-body byte has started streaming upstream (recv_buf is
    // reset + refilled with body chunks, so the original headers+body are gone).
    // Once set, the request can no longer be replayed from recv_buf, so the
    // reused-socket retry predicate refuses it. Reset at the per-request boundary.
    bool req_body_streamed;
    static constexpr i64 kMaxInterimResponses = 16;
    BodyMode resp_body_mode;
    u8 interim_resp_count;
    // Per-slot pause counters survive reset. Both occupy existing alignment gaps.
    IoPauseGeneration recv_pause_generation = 0;
    i64 resp_body_remaining;          // bytes left for Content-Length mode
    ChunkedParser resp_chunk_parser;  // for chunked mode end detection
    i64 resp_body_sent;               // total response body bytes sent (for access log)
    u32 upstream_send_len;            // bytes from upstream_recv_buf in current client send

    // io_uring multishot recv tracking: true while the multishot SQE is
    // armed in the kernel (set on submit, cleared on final CQE without
    // IORING_CQE_F_MORE). Separate flags for client and upstream to avoid
    // an upstream recv CQE clearing the client's armed state.
    bool recv_armed;
    bool send_armed;
    bool upstream_connect_armed;
    bool upstream_recv_armed;
    bool upstream_send_armed;
    bool recv_paused_for_send;
    bool recv_pause_cancel_pending;
    // The close cancel and its receive target drain independently.
    bool recv_close_cancel_owned;
    // Independent ownership for the recv target while its pause cancel drains.
    // The cancel CQE and the target terminal may arrive in either order.
    bool recv_pause_target_inflight;
    // True when code asked to recv during a send-wait pause window and the
    // read should be re-armed after the cancel CQE drains.
    bool recv_pause_rearm_pending;
    bool upstream_recv_paused_for_send;
    bool upstream_recv_pause_cancel_pending;
    bool upstream_recv_pause_rearm_pending;
    // True from when a pause cancel is issued until the CANCELLED recv's own terminal
    // CQE (-ECANCELED, or a normal completion that beat the cancel) has drained. Unlike
    // upstream_recv_armed — which proxy_stream_complete clears at the keep-alive
    // boundary while the old recv is still in flight — this is cleared ONLY by that
    // terminal CQE, so it is the reliable "the cancelled recv has not yet drained"
    // signal that gates re-arm (alongside upstream_recv_pause_cancel_pending).
    bool upstream_recv_cancel_inflight;
    // Captures resp_fully_buffered AT PAUSE TIME: true if the pause fired at the keep-
    // alive boundary (body already complete) rather than mid-stream backpressure. The
    // cancelled recv's terminal CQE is then stale post-body data and must be suppressed,
    // not delivered to the next pipelined request's slots. Captured here because
    // proxy_stream_complete clears resp_fully_buffered before that terminal drains, so
    // the live flag is unreliable. Cleared with upstream_recv_cancel_inflight.
    bool upstream_recv_terminal_stale;
    // Bounded io_uring strict-abandonment retirement state. The latest retiring
    // token remains as a tombstone after both owned finals drain and across
    // ordinary reset()/slot reuse, so an old final cannot fall into generic
    // stale-CQE accounting. A later proven retirement atomically replaces it
    // with the then-current token; it is initialized exactly once
    // here rather than being cleared by reset(). Active ownership/retry fields
    // are still reset normally and preserved explicitly by io_uring's deferred-
    // free path while kernel work pins the connection storage.
    u32 upstream_retiring_episode = 0;
    bool upstream_retirement_active;
    u8 upstream_retirement_target_owned;
    u8 upstream_retirement_cancel_owned;
    u8 upstream_retirement_cancel_retry;
    // A close may land after C2 admitted the successor episode while its
    // connect/send/recv is still in flight. Preserve exact target/cancel
    // ownership through reset so only matching successor CQEs drain accounting.
    // The episode remains as a tombstone after the masks reach zero.
    u32 upstream_close_episode;
    u8 upstream_close_target_owned;
    u8 upstream_close_cancel_owned;
    bool upstream_close_pause_cancel_owned;
    // Generic HTTP/1 request-boundary rendezvous used by io_uring while the
    // strict upstream recv episode above drains. Request-completion bookkeeping
    // has already run when deferred is set; buffered downstream bytes must not
    // enter the next request until the loop consumes ready at batch end. The
    // successor episode binds the marker to this exact live slot generation.
    bool http1_boundary_deferred;
    bool http1_boundary_ready;
    SliceSends slice_sends;
    u32 http1_boundary_successor_episode;
    // Internal, policy-agnostic prebuilt-header rendezvous. HeaderSend and
    // UpstreamRetirement are independently owned wait bits; request 2 is
    // admitted only after both clear and the batch-end scan consumes readiness.
    // A non-None disposition is the active marker even after the wait mask is
    // zero. The exact prefix remains pinned until retirement and header send no
    // longer reference recv/send slices.
    u8 http1_prebuilt_wait;
    Http1RequestBufferDisposition http1_prebuilt_disposition;
    u32 http1_prebuilt_request_prefix_len;
    Http1PrebuiltResponseLayout http1_prebuilt_response_layout;
    Http1PrebuiltResponsePurpose http1_prebuilt_response_purpose;
    ResponseReadDeadlineProfile http1_prebuilt_deadline_profile;
    u8 http1_prebuilt_deadline_method;
    u8 http1_prebuilt_deadline_route_method;
    u32 http1_prebuilt_deadline_generation;
    u16 http1_prebuilt_deadline_bundle_id;
    // Persistent across reset and slot reuse, in the gap before the pinned config.
    IoRecvGeneration recv_generation = 0;
    PinnedConfigSlot http1_prebuilt_deadline_config;
    ResponseReadDeadlineUploadProof http1_prebuilt_deadline_upload;
    u32 http1_prebuilt_header_end;
    u32 http1_prebuilt_total_len;
    u32 http1_prebuilt_body_len;
    u16 http1_prebuilt_status;
    // True when an idle-return stale upstream recv CQE carried bytes. The stale branch
    // rolls those bytes back out of upstream_recv_buf, so the deferred pool-return path
    // needs this separate marker to close rather than reuse a desynced fd.
    bool upstream_recv_idle_stale_bytes;
    // True while a released, closed (non-pooled) upstream's recv is still draining
    // under a pause cancel. Everything in upstream_recv_buf is then stale (the
    // successor's recv is deferred until the drain), including a lossy -ENOBUFS
    // prefix the stale branch cannot roll back, so the drain resets the buffer.
    bool upstream_recv_close_quarantine;
    // True while a handler yield timer is logically armed. For io_uring,
    // the timer may be backed either by an IORING_OP_TIMEOUT SQE or by the
    // coarse timer wheel fallback.
    bool yield_armed;
    // True only when an IORING_OP_TIMEOUT SQE is in flight for the yield.
    // Used to avoid cancel SQEs for wheel-backed yields.
    bool yield_timeout_armed;

    // Response status (set by handler/proxy, used by access log)
    u16 resp_status;

    // Access-log metadata captured from the request/peer.
    u8 req_method;
    // Raw HTTP/1 request bytes received downstream and assigned to this request boundary.
    i64 downstream_req_size;
    // Internal request/upstream-policy length bookkeeping; not the preserved downstream access
    // size or actual partial-send telemetry.
    i64 req_size;
    u32 peer_addr;
    u16 peer_port;
    char routing_host_bytes[254]{};
    u16 routing_host_length = 0;
    bool capture_routing_host(const ParsedRequest& request) {
        routing_host_length = 0;
        Str authority{};
        range_int<0, __int128_t{kMaxHeaders} + 1> count;
        checked_index_range<kMaxHeaders> headers;
        if (!decltype(headers)::try_make(request.header_count, &headers)) return false;
        for (const auto i : headers) {
            if (!route_host_equal(i.at(request.headers).name, {"host", 4})) continue;
            authority = i.at(request.headers).value;
            if (!count.try_increment()) return false;
        }
        // A route without a Host condition remains eligible when Host is absent.
        if (count == 0) return true;
        if (count != 1 ||
            !route_host_from_authority(authority, routing_host_bytes, &routing_host_length))
            return false;
        if (!route_host_pattern_valid(routing_host())) routing_host_length = 0;
        return true;
    }
    Str routing_host() const { return {routing_host_bytes, routing_host_length}; }
    char req_path[kMaxReqPathLen];
    // Long HTTP/1 routing paths own a slice independent of the receive buffer.
    SliceSlot h1_routing_path{};
    // View into req_path or h1_routing_path covering the canonical path slice
    // (leading '/' stripped, trailing '/' run trimmed, bytes after first
    // '?' or '#' excluded). Populated by capture_request_metadata as a
    // free byproduct of the URI SIMD scan. After HTTP/1 admission, dispatch
    // retains the full view in h1_routing_path if the snapshot was truncated.
    // Valid only for the current request — reset() clears.
    Str req_path_canon;

    // Proxy timing/name for access log.
    u32 upstream_us;
    sockaddr_in live_dns_address{};
    sockaddr_storage dynamic_endpoint_addr{};
    i64 dynamic_endpoint_addr_len = 0;
    char upstream_name[kMaxUpstreamNameLen];
    // Independent of downstream pauses, including during simultaneous drains.
    IoPauseGeneration upstream_recv_pause_generation = 0;
    u64 upstream_start_us;

    // Bytes staged in the owning loop's capture slice for this request.
    u16 capture_header_len;
    IoUpstreamEpisode recv_flight_episode = 0;  // Persistent until the last owner drains.

    // Request timing (for access log)
    u64 req_start_us;

    // Ownership transferred from request timing after completion bookkeeping
    // but before a deferred continuation releases the RCU config epoch. HTTP/2
    // async streams use it while parked without h1-style request metrics; the
    // internal HTTP/1 prebuilt-response rendezvous uses it after req_start_us is
    // cleared and before batch-end request-boundary admission.
    bool epoch_held;

    // A closing io_uring slot may still have a downstream Send CQE whose
    // source is the current config's borrowed local response body.  Keep the
    // config epoch pinned across free_conn::reset() until that CQE (or its
    // cancel) has drained.
    bool epoch_leave_deferred;

    // Outstanding I/O ops submitted to the backend. Incremented on
    // submit_recv/submit_send/etc., decremented when the final CQE
    // arrives in dispatch() (multishot CQEs with IORING_CQE_F_MORE
    // don't decrement). Used to drive CQE-based slice reclamation:
    // a closed connection's pooled slices are only returned to the pool
    // after all in-flight ops have completed (pending_ops reaches 0).
    //
    // u32: multishot recv stays armed across keep-alive cycles, but
    // on_response_sent re-submits submit_recv each cycle, growing the
    // counter by ~1 per request. u32 avoids wraparound (~4B requests).
    // The proper fix is to not re-arm multishot recv on keep-alive.
    u32 pending_ops;

    // Recv/send buffers — backed by SlicePool slices (16KB each).
    // Slices are allocated in EventLoop::alloc_conn_impl() and freed in free_conn_impl().
    // Free connections hold nullptr; a live idle connection keeps its slices bound
    // (the io_uring loop trims their dirty pages once idle for a few seconds).
    ReceiveSlice recv_slice;
    // Last actual origin write, used only by the opt-in upload idle timeout.
    i64 upstream_write_idle_progress_us = 0;
    SliceSlot send_slice;
    SliceBuffer recv_buf;
    SliceBuffer send_buf;
    // JSON results own slices until the request completes. Never point a
    // pending response at a thread-local helper workspace.
    SliceArena json_arena{};
    Str jit_response_body{};
    bool jit_response_body_valid = false;
    bool jit_response_head = false;
    u32 send_progress;
    View::Borrowed local_body_cursor{};
    u32 local_body_remaining = 0;
    u32 local_body_send_len = 0;
    // The local body's sealed memfd (fd, or -1) and its first byte, so a
    // chunk at local_body_cursor is file offset cursor - base.
    i32 local_body_file_fd = -1;
    IoUpstreamEpisode send_flight_episode = 0;
    View::Borrowed local_body_base{};
    u32 local_response_size = 0;
    // Capacity declared when recv_slice was installed by the owning loop. Keep
    // this independent of Buffer's mutable binding for request metadata checks.
    u32 recv_slice_capacity;

    // Upstream recv buffer — separate from client recv_buf to prevent:
    // 1. Client pipelined data being parsed as upstream response
    // 2. Stale UpstreamRecv CQEs corrupting client request parsing
    // 3. Client Recv during response streaming polluting upstream body data
    // Lazy-allocated: only proxy connections pay the cost.
    ReceiveSlice upstream_recv_slice;
    SliceBuffer upstream_recv_buf;
    ResponseBodyChain response_body_tail{};
    ChainDirectRecvOwner chain_direct_recv_owner{};
    RelayOwner relay_owner{};

    // io_uring only: true while a *direct* one-shot upstream recv (straight
    // into either upstream_recv_buf's bulk-sized destination, or — for a
    // response_read_deadline connection buffering a complete body
    // (response_read_deadline_post_commit_phase == Buffering) —
    // response_body_tail's tail node; see IoUringBackend::add_recv_upstream_direct)
    // is armed in the kernel. Set on successful submit, cleared only by the
    // backend when that recv's terminal CQE is consumed. While true,
    // upstream_recv_slice / upstream_recv_buf (or the chain tail node) must
    // not be freed or rebound: the kernel may still be writing into that
    // exact memory. epoll never sets this.
    bool upstream_recv_direct_armed = false;

    // A validated large plaintext Content-Length body can start its overflow
    // chain with a bulk node. Unknown/small responses and TLS retain the
    // measured ordinary-slice threshold, and allocation still falls back.
    u32 buffered_response_bulk_after() const {
        if (!tls_active &&
            response_read_deadline_post_commit_phase ==
                ResponseReadDeadlinePostCommitPhase::Buffering &&
            response_read_deadline_post_commit_declared_body >
                range_constant<SlicePool::kBulkSliceSize>().value())
            return 0;
        return tls_active ? ResponseBodyChain::kBulkAfterTls
                          : ResponseBodyChain::kBulkAfterPlaintext;
    }
    BufferedSendVector response_send_vector{};
    // Only chain-owned committed bytes may cross a node boundary in one send.
    [[nodiscard]] i64 buffered_response_send_span_size() const {
        const auto first = buffered_response_front_extent();
        if (tls_active || upstream_recv_buf.len() != 0 ||
            response_read_deadline_buffering != ForwardResponseBufferingMode::Bounded ||
            response_body_tail.head == nullptr || response_body_tail.head->next == nullptr)
            return first.value();
        const auto* next = response_body_tail.head->next.get();
        const auto second = range_int{next->len} - range_int{next->offset};
        return (first + second).value();
    }
    bool buffered_response_send_range_is_valid(u32 len) const {
        const i64 first = buffered_response_front_size();
        if (range_int{len}.value() <= first) return true;
        if (range_int{len}.value() > buffered_response_send_span_size() ||
            response_body_tail.head == nullptr || response_body_tail.head->next == nullptr ||
            upstream_recv_buf.len() != 0)
            return false;
        const auto* next = response_body_tail.head->next.get();
        return response_send_vector.first_source == buffered_response_data() &&
               response_send_vector.second_source ==
                   ResponseBodyChain::payload_at(next, next->offset) &&
               response_send_vector.first_size == first &&
               response_send_vector.total_size == range_int{len}.value();
    }
    [[nodiscard]] auto buffered_response_length() const {
        return range_int{upstream_recv_buf.len()} + response_body_tail.size;
    }
    [[nodiscard]] i64 buffered_response_len() const { return buffered_response_length().value(); }
    [[nodiscard]] ResponseBodyChain::FrontExtent buffered_response_front_extent() const {
        return upstream_recv_buf.len()
                   ? ResponseBodyChain::FrontExtent{range_int{upstream_recv_buf.len()}}
                   : response_body_tail.front_extent();
    }
    const u8* buffered_response_data() const {
        return upstream_recv_buf.len() ? upstream_recv_buf.data() : response_body_tail.data();
    }
    [[nodiscard]] i64 buffered_response_front_size() const {
        return upstream_recv_buf.len() ? upstream_recv_buf.len() : response_body_tail.front_size();
    }

    // io_uring: the final response was written directly and its Send
    // completion (which accounts the request) is still pending.
    bool direct_write_completion_pending;
    u32 response_body_idle_episode = 0;
    // io_uring plaintext body relay: the second upstream receive slice. While
    // a client send reads one slice, the next upstream recv fills the other.
    // Owned like the other slices: freed only once no kernel op references it.
    ReceiveSlice upstream_relay_slice;
    u32 upstream_relay_send_len;  // bytes of upstream_relay_slice in flight; 0 = none
    // Nonzero while TLS overflow classification is deferred; also records the
    // copied prefix length. The high bit marks deferred classification.
    u32 tls_recv_overflow_prefix_len;
    static constexpr u64 kTlsOverflowResumeBit = 1ull << 31u;
    bool tls_recv_overflow_resume_pending() const {
        return (tls_recv_overflow_prefix_len & kTlsOverflowResumeBit) != 0;
    }
    u32 tls_recv_overflow_prefix_size() const {
        return tls_recv_overflow_prefix_len & ~kTlsOverflowResumeBit;
    }
    void set_tls_recv_overflow_prefix_size(u32 size) {
        tls_recv_overflow_prefix_len =
            size | (tls_recv_overflow_prefix_len & kTlsOverflowResumeBit);
    }
    void set_tls_recv_overflow_resume_pending(bool pending) {
        if (pending)
            tls_recv_overflow_prefix_len |= kTlsOverflowResumeBit;
        else
            tls_recv_overflow_prefix_len &= ~kTlsOverflowResumeBit;
    }
    bool recv_pause_must_survive_send() const {
        return req_body_lossy_successor || req_body_abandoned || req_body_overflow_rejected ||
               tls_recv_overflow_prefix_len != 0;
    }
    void clear_recv_pause_for_send() {
        if (!recv_pause_must_survive_send()) recv_paused_for_send = false;
    }

    [[nodiscard]] static bool slice_contains_source(const ReceiveSlice& slice, const u8* source) {
        i64 offset = 0;
        return byte_span_offset_within(slice.data(), slice.capacity(), source, 1, &offset);
    }

    [[nodiscard]] SliceSends::Sources send_sources(const u8* first,
                                                   const u8* second = nullptr) const {
        const auto uses = [&](const ReceiveSlice& slice) {
            return slice && (slice_contains_source(slice, first) ||
                             (second && slice_contains_source(slice, second)));
        };
        return {uses(recv_slice), uses(upstream_recv_slice), uses(upstream_relay_slice)};
    }

    [[nodiscard]] bool tls_borrows_slice(const ReceiveSlice& slice) const {
        return tls_send_src.valid() && slice_contains_source(slice, tls_send_src.data());
    }

    [[nodiscard]] bool upstream_recv_slice_borrowed() const {
        return upstream_recv_direct_armed || slice_sends.response_pending() ||
               tls_borrows_slice(upstream_recv_slice);
    }

    [[nodiscard]] bool upstream_relay_slice_borrowed() const {
        return upstream_relay_send_len != 0 || slice_sends.relay_pending() ||
               tls_borrows_slice(upstream_relay_slice);
    }

    void bind_request_receive_buffer(RUT_CONSUME_PARAM SliceLease&& storage) {
        slice_sends.require_request_unborrowed();
        recv_slice.store_into_empty(storage.transfer());
        range_int<1, __int128_t{UINT32_MAX} + 1> capacity;
        if (!capacity.try_set(recv_slice.capacity())) RUT_TRAP("invalid receive slice capacity");
        clear_raw_request_target_witness();
        recv_slice_capacity = capacity.to<decltype(recv_slice_capacity)>();
        recv_buf.bind(recv_slice.data(), capacity.value());
    }

    void clear_response_accounting() {
        resp_status = 0;
        resp_body_mode = BodyMode::None;
        interim_resp_count = 0;
        resp_body_remaining = 0;
        resp_chunk_parser.reset();
        resp_body_sent = 0;
        upstream_send_len = 0;
    }

    static constexpr i64 kMaxGaugeLeases = 8;
    GaugeLeaseToken gauge_leases[kMaxGaugeLeases]{};
    i64 gauge_lease_count = 0;

    [[nodiscard]] bool record_gauge_lease(const GaugeLeaseToken& token) {
        if (gauge_lease_count < 0 || gauge_lease_count >= kMaxGaugeLeases) return false;
        range_int<0, kMaxGaugeLeases> slot;
        if (!slot.try_set(gauge_lease_count)) return false;
        slot.at(gauge_leases) = token;
        gauge_lease_count = (slot + range_constant<1>()).value();
        return true;
    }

    void tag_gauge_leases_since(i64 start_count, i64 stream_id) {
        if (stream_id == 0) return;
        const i64 n = gauge_lease_count;
        if (start_count < 0) start_count = 0;
        for (range_int<0, kMaxGaugeLeases + 1> i; i.value() < n && i.value() < kMaxGaugeLeases;
             ++i) {
            if (i.value() < start_count) continue;
            range_int<0, kMaxGaugeLeases> slot;
            if (!slot.try_set(i.value())) break;
            if (slot.at(gauge_leases).stream_id == 0) slot.at(gauge_leases).stream_id = stream_id;
        }
    }

    void release_gauge_leases_for_stream(i64 stream_id) {
        const i64 n = gauge_lease_count;
        GaugeLeaseToken to_release[kMaxGaugeLeases]{};
        range_int<0, kMaxGaugeLeases + 1> release_count;
        range_int<0, kMaxGaugeLeases + 1> keep_count;
        for (range_int<0, kMaxGaugeLeases + 1> i; i.value() < n && i.value() < kMaxGaugeLeases;
             ++i) {
            range_int<0, kMaxGaugeLeases> src;
            if (!src.try_set(i.value())) break;
            const GaugeLeaseToken token = src.at(gauge_leases);
            if (token.stream_id == stream_id) {
                range_int<0, kMaxGaugeLeases> dst;
                if (dst.try_set(release_count.value())) {
                    dst.at(to_release) = token;
                    release_count = dst + range_constant<1>();
                }
            } else {
                range_int<0, kMaxGaugeLeases> dst;
                if (dst.try_set(keep_count.value())) {
                    dst.at(gauge_leases) = token;
                    keep_count = dst + range_constant<1>();
                }
            }
        }
        gauge_lease_count = keep_count.value();
        for (range_int<0, kMaxGaugeLeases + 1> i; i.value() < n && i.value() < kMaxGaugeLeases;
             ++i) {
            if (i.value() < keep_count.value()) continue;
            range_int<0, kMaxGaugeLeases> slot;
            if (!slot.try_set(i.value())) break;
            slot.at(gauge_leases) = {};
        }
        for (range_int<0, kMaxGaugeLeases + 1> i;
             i.value() < release_count.value() && i.value() < kMaxGaugeLeases;
             ++i) {
            range_int<0, kMaxGaugeLeases> slot;
            if (!slot.try_set(i.value())) break;
            release_gauge_lease_token(slot.at(to_release));
        }
    }

    void release_gauge_leases() {
        const i64 n = gauge_lease_count;
        gauge_lease_count = 0;
        for (range_int<0, kMaxGaugeLeases + 1> i; i < n && i < kMaxGaugeLeases; ++i) {
            range_int<0, kMaxGaugeLeases> slot;
            if (!slot.try_set(i.value())) break;
            release_gauge_lease_token(slot.at(gauge_leases));
            slot.at(gauge_leases) = {};
        }
    }

    void (*on_close)(void*, ConnectionBase&);

    void reset() {
        if (!h1_routing_path.empty()) RUT_TRAP("Connection reset with live HTTP/1 routing path");
        // Loop retirement must release this CPU-only slice before slot reuse.
        if (!ws_handshake_slice.empty() || ws_handshake_phase != WsHandshakePhase::None)
            RUT_TRAP("Connection %u reset before releasing its WebSocket handshake slice", id);
        release_gauge_leases();
        json_arena.destroy();
        jit_response_body = {};
        jit_response_body_valid = false;
        response_body_tail = {};
        chain_direct_recv_owner = {};
        relay_owner = {};
        on_recv = nullptr;
        on_send = nullptr;
        on_close = nullptr;
        on_upstream_recv = nullptr;
        on_upstream_send = nullptr;
        fd = -1;
        id = 0;
        state = ConnState::Idle;
        shard_id = 0;
        flags = kMetricsClientFlag;
        timer_slot = 0;
        timer_node.init();
        idle_node.init();
        upstream_fd = -1;
        h1_tls_upstream = ConnHandle::invalid();
        h1_tls_transport = {};
        forward_load_balance = {};
        backend_active = nullptr;
        upstream_idx = 0;
        live_dns_address = {};
        set_live_dns_pinned(false);
        clear_dynamic_endpoint();
        upstream_attempts = 0;
        connect_timeout_episode = 0;
        connect_retry_pending = false;
        connect_retry_tls_detached = false;
        connect_retry_config = {};
        upstream_backend_idx = 0;
        upstream_attempted_backends = BackendMask::none();
        response_header_timeout_armed = false;
        response_body_idle_armed = false;
        response_body_idle_expiry_pending = false;
        response_body_idle_episode = 0;
        upstream_write_idle_armed = false;
        upstream_write_idle_expiry_pending = false;
        upstream_write_idle_episode = 0;
        upstream_write_idle_progress_us = 0;
        proxy_resp_started = false;
        interim_resp_count = 0;
        upstream_abandoned = false;
        req_body_overflow_rejected = false;
        req_body_lossy_batch = false;
        tls_recv_overflow_prefix_len = 0;
        req_body_lossy_successor = false;
        req_body_abandoned = false;
        upstream_keep_alive = false;
        upstream_reused = false;
        upstream_request_incomplete = false;
        upstream_completed_requests = 0;
        idle_return_completed_requests = 0;
        idle_return_fd = -1;
        idle_return_uid = 0;
        idle_return_bidx = 0;
        idle_return_config = {};
        close_after_idle_return = false;
        is_health_probe = false;
        health_probe_guard_transferred = false;
        health_probe_guard_inherited = false;
        health_probe_tcp = false;
        health_probe_config_identity = 0;
        h2_proxy_recv_draining = false;
        h2_proxy_synth_quarantined = false;
        req_path_overridden = false;
        req_path_override = {nullptr, 0};
        req_body_overridden = false;
        req_body_override_failed = false;
        req_body_override = {nullptr, 0};
        target_transform_id = 0;
        target_transform_recorded = false;
        req_header_override_count = 0;
        req_header_append_mask = 0;
        req_header_remove_mask = 0;
        req_header_override_overflow = false;
        req_header_owned_bytes = 0;
        resp_header_mutation_pending_count = 0;
        resp_header_mutation_pending_overflow = false;
        resp_header_mutation_count = 0;
        resp_header_mutation_overflow = false;
        response_header_slice = {};
        response_header_buf.bind(nullptr, 0);
        upstream_slot_held = false;
        upstream_slot_uid = 0;
        if (http_cache_token.generation) local_http_cache().cancel(http_cache_token);
        http_cache_token = {};
        http_cache_ttl = 0;
        http_cache_route = 0;
        http_cache_config = 0;
        http_cache_mutation_host = 0;
        active_compress = {};
        negotiated_encoding = HttpEncoding::Identity;
        throttle_down_bps = 0;
        throttle_tat_ns = 0;
        throttle_paused = false;
        throttle_pending_len = 0;
        is_ws_tunnel = false;
        ws_client_send_pending = false;
        ws_upstream_send_pending = false;
        ws_client_send_len = 0;
        ws_upstream_send_len = 0;
        ws_upgrade_response_len = 0;
        ws_upgrade_sent_len = 0;
        ws_client_header_len = 0;
        ws_pre_tunnel_upstream_closed = false;
        ws_client_eof = false;
        ws_upstream_eof = false;
        ws_shutdown_deadline_armed = false;
        ws_shutdown_started_tick = {};
        is_ws_terminate_route = false;
        is_ws_terminate = false;
        ws_handshake_slice = {};
        ws_handshake_offers_len = 0;
        ws_handshake_phase = WsHandshakePhase::None;
        ws_subprotocol = {};
        ws_negotiated_subprotocol = {};
        ws_downstream_deflate = {};
        ws_upstream_deflate = {};
        ws_downstream_codec = {};
        ws_upstream_codec = {};
        ws_handler = nullptr;
        ws_open_handler = nullptr;
        ws_close_handler = nullptr;
        ws_session_started = false;
        ws_session_close_notified = false;
        ws_session_epoch_held = false;
        ws_max_message_size = 0;
        ws_close_reason = {};
        ws_close_payload = {};
        ws_client_close_payload = {};
        ws_upstream_close_payload = {};
        ws_close_code = 1000;
        ws_forward_text = {};
        ws_handler_output = {};
        ws_c2u.dynamic_output = nullptr;
        ws_u2c.dynamic_output = nullptr;
        ws_policy_route_index = -1;
        ws_c2u.reset();
        ws_u2c.reset();
        ws_c2u.message_len = {};
        ws_u2c.message_len = {};
        ws_c2u_msg = {};
        ws_u2c_msg = {};
        ws_c2u_out = {};
        ws_u2c_out = {};
        ws_c2u_consumed = 0;
        ws_u2c_consumed = 0;
        ws_closing = false;
        ws_close_client_need = false;
        ws_close_client_inflight = false;
        ws_close_upstream_need = false;
        ws_close_upstream_inflight = false;
        ws_close_client_received = false;
        ws_close_upstream_received = false;
        ws_close_client_sent = false;
        ws_close_upstream_sent = false;
        ws_tls_shutdown_pending = false;
        ws_tls_shutdown_generated = false;
        ws_tls_shutdown_need_read = false;
        ws_client_write_shutdown = false;
        ws_close_handshake_complete = false;
        idle_trim_examined = false;
        handler_state = 0;
        pending_yield_kind = jit::YieldKind::Timer;
        resume_event_kind = jit::YieldKind::Timer;
        resume_event_result = 0;
        handler_ctx = nullptr;
        // Deliberately NOT reset here: handler_gen persists across
        // reset() so a stale YieldHeap entry whose target slot was
        // recycled reliably fails the generation match. It's
        // initialized at accept-time via EventLoop::alloc_conn_impl.
        // upstream_episode follows the same persistence rule for the future
        // upstream-event token contract and is intentionally not reset here.
        // response_read_deadline_generation follows that persistence rule too;
        // only the live owner is cleared.
        clear_response_read_deadline();
        visit_response_read_deadline_send_close_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        // The precise response-read timer owns its on-connection timespec until
        // both target/cancel CQEs drain. Preserve active ownership across reset;
        // neutral storage may be hygienically cleared without touching its
        // persistent generation counter.
        if (response_read_timer_owner_is_neutral()) clear_response_read_timer_owner();
        request_config = {};
        listener_context = {};
        pending_handler_fn = nullptr;
        jit_ready_prev = ConnHandle::invalid();
        jit_ready_next = ConnHandle::invalid();
        jit_ready_queued = false;
        jit_ready_generation = 0;
        jit_ready_state = 0;
        if (yield_timer_owners.empty()) yield_timespec = {};
        keep_alive = false;
        tls_active = false;
        tls_handshake_complete = false;
        __builtin_memset(tls_client_cert_sha256, 0, sizeof(tls_client_cert_sha256));
        tls_client_cert_sha256_valid = false;
        tls_server_name_length = 0;
        __builtin_memset(tls_server_name, 0, sizeof(tls_server_name));
        protocol = ConnProtocol::Http11;
        downstream_completed_request_count = 0;
        h2.reset();  // pool slot is released by free_conn_impl, not reset()
        tls = nullptr;
        // tls_engine.ssl is SSL_free'd by close_conn_impl before reset(); null
        // here purely for hygiene on slot reuse (no double-free).
        tls_engine.ssl = nullptr;
        tls_engine.in = View{};
        tls_engine.in_off = {};
        tls_engine.out.bind(nullptr, 0);
        tls_engine.handshake_done = false;
        tls_in_slice = {};
        tls_in_buf.bind(nullptr, 0);
        tls_out_slice = {};
        tls_out_buf.bind(nullptr, 0);
        visit_tls_raw_send_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        tls_recv_paused_hw = false;
        resp_fully_buffered = false;
        tls_proxy_stream = false;
        tls_pending_on_recv = nullptr;
        visit_tls_single_shot_send_owner_fields(
            *this, [](auto& value, const auto& reset_value) { value = reset_value; });
        pipeline_depth = 0;
        pipeline_stash_len = 0;
        http1_pipeline_request_generation = 0;
        http1_pipeline_boundary_owners_settled = false;
        req_header_end = 0;
        req_content_length = 0;
        req_initial_send_len = 0;
        retry_req_send_len = 0;
        retry_req_snapshot_replayable = true;
        response_mutations_snapshotted = false;
        req_malformed = false;
        request_policy_id = 0;
        request_policy_body_pending = false;
        pending_forward_upstream_id = 0;
        pending_forward_request_policy_id = 0;
        pending_forward_response_policy_id = 0;
        pending_forward_failure_policy_id = 0;
        pending_forward_timeout_failure_policy_id = 0;
        request_body_fully_buffered = false;
        request_upload_complete = false;
        response_policy_id = 0;
        response_policy_suppress_body = false;
        failure_policy_id = 0;
        timeout_failure_policy_id = 0;
        failure_policy_suppress_body = false;
        req_http_version = 255;
        req_strict_h1_complete = false;
        req_metadata_episode = 0;
        req_raw_target_episode = 0;
        req_raw_target_offset = 0;
        req_raw_target_length = 0;
        req_target_has_fragment = false;
        req_target_form_unsupported = false;
        req_target_form_reject_before_pre_route = false;
        clear_access_log_target_snapshot();
        clear_access_log_downstream_host_snapshot(access_log_downstream_host_snapshot);
        req_keep_alive = false;
        req_client_keep_alive = false;
        req_client_connection_close = false;
        req_client_connection_close_exact = false;
        req_client_connection_keep_alive_exact = false;
        req_client_has_content_length = false;
        req_client_content_length_count = 0;
        req_client_transfer_encoding = RequestTransferEncoding::Unparsed;
        req_client_has_transfer_encoding = false;
        req_client_single_chunked = false;
        req_client_has_te = false;
        req_client_has_expect = false;
        req_client_has_upgrade_header = false;
        req_client_upgrade_token = false;
        req_client_connection_count = 0;
        req_wants_upgrade = false;
        req_upgrade_is_websocket = false;
        resp_upgrade_is_websocket = false;
        req_body_mode = BodyMode::None;
        req_body_remaining = 0;
        req_chunk_parser.reset();
        req_chunk_decoded_bytes = 0;
        req_chunk_limit_route_ref = 0;
        req_body_streamed = false;
        clear_response_accounting();
        recv_armed = false;
        send_armed = false;
        upstream_connect_armed = false;
        upstream_recv_armed = false;
        upstream_recv_direct_armed = false;
        upstream_send_armed = false;
        recv_paused_for_send = false;
        recv_pause_cancel_pending = false;
        recv_close_cancel_owned = false;
        recv_pause_target_inflight = false;
        recv_pause_rearm_pending = false;
        upstream_recv_paused_for_send = false;
        upstream_recv_pause_cancel_pending = false;
        upstream_recv_pause_rearm_pending = false;
        upstream_recv_cancel_inflight = false;
        upstream_recv_terminal_stale = false;
        // upstream_retiring_episode deliberately persists across reset()/reuse;
        // see its declaration. Active ownership never does.
        upstream_retirement_active = false;
        upstream_retirement_target_owned = 0;
        upstream_retirement_cancel_owned = 0;
        upstream_retirement_cancel_retry = 0;
        upstream_close_episode = 0;
        upstream_close_target_owned = 0;
        upstream_close_cancel_owned = 0;
        upstream_close_pause_cancel_owned = false;
        http1_boundary_deferred = false;
        http1_boundary_ready = false;
        http1_boundary_successor_episode = 0;
        http1_prebuilt_wait = 0;
        http1_prebuilt_disposition = Http1RequestBufferDisposition::None;
        http1_prebuilt_request_prefix_len = 0;
        clear_http1_prebuilt_response_proof();
        upstream_recv_idle_stale_bytes = false;
        upstream_recv_close_quarantine = false;
        yield_armed = false;
        yield_timeout_armed = false;
        req_method = 0;
        downstream_req_size = 0;
        req_size = 0;
        peer_addr = 0;
        peer_port = 0;
        req_path[0] = '\0';
        routing_host_length = 0;
        req_path_canon = {nullptr, 0};
        upstream_us = 0;
        upstream_name[0] = '\0';
        upstream_start_us = 0;
        capture_header_len = 0;
        req_start_us = 0;
        epoch_held = false;
        epoch_leave_deferred = false;
        pending_ops = 0;
        recv_slice.storage = {};
        recv_slice_capacity = 0;
        send_slice = {};
        recv_buf.bind(nullptr, 0);
        send_buf.bind(nullptr, 0);
        send_progress = 0;
        local_body_cursor = {};
        local_body_remaining = 0;
        local_body_send_len = 0;
        local_body_file_fd = -1;
        local_body_base = {};
        local_response_size = 0;
        upstream_recv_slice.storage = {};
        upstream_recv_buf.bind(nullptr, 0);
        direct_write_completion_pending = false;
        upstream_relay_slice.storage = {};
        upstream_relay_send_len = 0;
    }
};

}  // namespace rut
