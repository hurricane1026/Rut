#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/types.h"
#include "rut/runtime/grpc_proxy_state.h"
#include "rut/runtime/hpack.h"
#include "rut/runtime/http2_frame.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/route_params.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_lease.h"

// HTTP/2 connection engine (RFC 7540): drives the client preface, the SETTINGS
// handshake, the frame loop, per-stream HEADERS/CONTINUATION assembly (HPACK
// decoded), DATA delivery, and connection/stream flow control. It is transport
// agnostic — the caller feeds inbound bytes and flushes the outbound bytes the
// engine produces (SETTINGS, ACKs, WINDOW_UPDATE, PING ACK, RST_STREAM,
// GOAWAY). Completed request headers and body chunks are delivered via
// callbacks. Wiring into the socket/connection loop happens in a later layer.
namespace rut {

enum class Http2StreamState : u8 {
    Idle,
    Open,
    HalfClosedLocal,   // we sent END_STREAM; peer may still send DATA we discard
    HalfClosedRemote,  // peer sent END_STREAM; we may still respond
    Closed,
};

// What a suspended stream is waiting on. None = no stream suspended. Timer = a
// JIT handler yielded on wait(ms) (resumed by the yield timer). Proxy = the
// stream is being forwarded to an h1 upstream (resumed by upstream I/O).
enum class H2AsyncKind : u8 { None, Timer, Proxy };
enum class H2OutboundBodySource : u8 { None, RouteConfig, ProxySynth, JitDynamic };

// Trivially constructible snapshot of per-stream compression state for SlabPool<Http2Conn>.
struct H2CompressSnapshot {
    u8 enabled_mask;
    u8 gzip_level;
    u8 brotli_quality;
    u8 zstd_level;
    i64 min_length;
    HttpEncoding negotiated_encoding;
    bool identity_acceptable;

    [[nodiscard]] constexpr RouteCompressConfig to_config() const noexcept {
        RouteCompressConfig c{};
        c.enabled_mask = enabled_mask;
        c.gzip_level = gzip_level;
        c.brotli_quality = brotli_quality;
        c.zstd_level = zstd_level;
        c.min_length = min_length;
        return c;
    }

    [[nodiscard]] static constexpr H2CompressSnapshot from(RouteCompressConfig c,
                                                           HttpEncoding enc,
                                                           bool id_ok) noexcept {
        return {
            c.enabled_mask, c.gzip_level, c.brotli_quality, c.zstd_level, c.min_length, enc, id_ok};
    }

    [[nodiscard]] static constexpr H2CompressSnapshot empty() noexcept {
        return {0, 6, 4, 3, 1024, HttpEncoding::Identity, true};
    }
};

struct Http2Stream {
    u32 id;
    Http2StreamState state;
    i32 send_window;  // how much DATA we may send to the peer on this stream
    i32 recv_window;  // how much DATA the peer may send us on this stream
    bool got_headers;
    u8 interim_headers_count;
    bool websocket;  // validated RFC 8441 request; DATA is a duplex tunnel
    // 1-based index into RouteConfig::routes (0 = none).
    i64 websocket_route_ref;
    u16 websocket_open_error;
    // Streaming consumers return credit only after releasing buffered DATA.
    bool manual_window;
    u32 recv_credit;
    u32 recv_unconsumed;
    u64 headers_received_us;
};

struct Http2Conn;
struct SlicePool;
void h2_clear_outbound(Http2Conn& h2);

// Result of feeding a chunk of inbound bytes.
struct Http2Result {
    i64 consumed;  // inbound bytes consumed (whole frames + preface only)
    bool close;    // connection error or GOAWAY emitted — flush out, then close
};

// Trivially-constructible mirror of RouteParam (which carries default member
// initializers) so that Http2Conn — allocated from a SlabPool that requires
// trivial constructibility — can snapshot matched route params inline.
struct H2RouteParam {
    const char* name;
    i64 name_len;
    const char* value;
    i64 value_len;
};

struct RUT_POOLED_OBJECT Http2Conn {
    static constexpr u32 kMaxStreams = 64;
    static constexpr u32 kHeaderBlockCap = 16384;    // assembled HPACK fragments
    static constexpr u32 kHeaderScratchCap = 16384;  // decoded name/value bytes
    static constexpr u32 kMaxHeadersPerReq = 64;
    // Protocol-level DoS defenses (CVE-2023-44487, CVE-2024-27316, CVE-2019-9512/9513/9515/9518).
    static constexpr i64 kMaxContinuationFrames = 16;
    static constexpr i64 kMaxPeerRstStreams = 100;
    static constexpr i64 kPeerRstRefillPerSec = 4;
    static constexpr i64 kMaxConsecutiveEmptyData = 32;
    static constexpr i64 kMaxInboundControlFrames = 128;
    static constexpr i64 kInboundControlRefillPerSec = 4;
    static constexpr i64 kMaxNonProductiveFrames = 128;
    static constexpr i64 kMaxInterimResponses = 16;

    // Delivered when a stream's header block completes (END_HEADERS). `headers`
    // points into engine scratch valid only for the call.
    using OnHeaders = void (*)(void* ctx,
                               Http2Conn& c,
                               Http2WireStreamId stream_id,
                               const hpack::Header* headers,
                               i64 nheaders,
                               bool end_stream);
    // Delivered per DATA frame (may be called multiple times per stream).
    using OnData = void (*)(void* ctx,
                            Http2Conn& c,
                            Http2WireStreamId stream_id,
                            const u8* data,
                            i64 len,
                            bool end_stream);
    // Delivered when a stream is reset by the peer (RST_STREAM).
    using OnReset = void (*)(void* ctx,
                             Http2Conn& c,
                             Http2WireStreamId stream_id,
                             Http2Error error);

    GrpcProxyState grpc;

    OnHeaders on_headers;
    OnData on_data;
    OnReset on_reset;
    // Like on_headers, views are valid only during the callback. Installed after init().
    OnHeaders on_trailers;
    bool client;
    bool peer_settings_seen;
    bool peer_goaway;
    u32 peer_last_stream;
    u32 conn_recv_credit;
    bool recv_credit_failed;  // A callback could not return credit for discarded DATA.

    hpack::DynamicTable hpack_dec;
    hpack::Encoder hpack_enc;  // response-side encoder (dynamic indexing)
    Http2Settings our_settings;
    Http2Settings peer_settings;
    i64 conn_send_window;
    i64 conn_recv_window;
    bool preface_seen;
    bool our_settings_sent;
    bool goaway_sent;
    u32 last_stream_id;    // highest peer-initiated stream id seen
    u32 cont_stream;       // stream awaiting CONTINUATION (0 = none)
    bool cont_end_stream;  // END_STREAM flagged on the pending HEADERS
    bool cont_discard;     // pending header block should be decoded, then reset
    bool cont_refuse;      // pending new stream is decoded, then refused
    i64 cont_frame_count;
    i64 peer_rst_count;
    i64 peer_rst_refill_sec;
    i64 empty_data_frames;
    i64 inbound_control_frames;
    i64 inbound_control_refill_sec;
    i64 non_productive_frames;
    u32 hdr_block_len;
    u8 hdr_block[kHeaderBlockCap];
    u8 hdr_scratch[kHeaderScratchCap];

    Http2Stream streams[kMaxStreams];
    u32 nstreams;

    // Pending request awaiting DATA frames. For body-reading handlers the
    // serving layer appends DATA after synthesized HTTP/1 request headers; for
    // routes that only need Content-Length validation it keeps only the headers
    // and counts DATA bytes. One at a time for now: pending_stream == 0 means none.
    // A route snapshot is captured at END_HEADERS so delayed DATA handling does not
    // re-match if config swaps between HEADERS and DATA.
    static constexpr u32 kBodySynthCap = 16384;
    u32 pending_stream;
    bool pending_is_head;
    i64 pending_body_start;
    i64 pending_synth_len;
    i64 pending_body_len;
    i64 pending_content_length;
    bool pending_has_content_length;
    bool pending_buffer_body;
    bool pending_limited_data;
    bool pending_request_forwardable;
    bool pending_prepared_forward;
    bool pending_overflow;  // body exceeded kBodySynthCap → respond 413
    // Snapshot of matched route decisions at END_HEADERS time for deferred
    // requests. This keeps delayed DATA handlers stable when config changes
    // between HEADERS and DATA frames.
    PinnedConfigSlot pending_route_config;
    // 1-based index into pending_route_config->routes (0 = none).
    i64 pending_route_ref;
    RouteAction pending_route_action;
    u16 pending_static_status;
    ForwardLoadBalance pending_load_balance;
    u16 pending_forward_upstream_id;
    jit::HandlerFn pending_jit_fn;
    // Route param VALUES the matcher produced point into hdr_scratch, which the
    // engine reuses for the next decoded header block. The snapshot re-anchors
    // each value into pending_synth — a stable, per-connection verbatim copy of
    // the request (including the path the values are substrings of) — so a
    // concurrently multiplexed stream's HEADERS can't clobber req.param(). Param
    // NAMES point into the snapshotted RouteConfig and stay valid.
    H2RouteParam pending_route_params[kMaxRouteParams];
    u32 pending_route_param_count;
    H2CompressSnapshot pending_compress;
    u8 pending_synth[kBodySynthCap];

    // A local JIT ReturnStatus on a gRPC request with declared Content-Length
    // runs at HEADERS time, but its response waits for END_STREAM so the
    // declared length can be checked.  Keep the outcome and response mutations
    // independent of Connection's scratch mutation log: another multiplexed
    // stream may invoke a handler before this one finishes.
    struct PendingRespMutation {
        u16 name_offset;
        u16 name_len;
        u16 value_offset;
        u16 value_len;
        u8 mode;
    };
    bool pending_local_outcome;
    u16 pending_local_status;
    u16 pending_local_body_idx;
    u16 pending_local_headers_idx;
    bool pending_local_is_head;
    PinnedConfigSlot pending_local_cfg;
    u8 pending_local_mutation_count;
    bool pending_local_mutation_overflow;
    u32 pending_local_mutation_bytes;
    PendingRespMutation pending_local_mutations[16];

    // One suspended async (wait/timer) stream at a time, mirroring the
    // pending_stream body constraint. When a JIT handler yields on a timer the
    // serving layer parks it here: the resume point lives on the Connection
    // (pending_handler_fn / handler_state / jit_ctx — a connection is either h1
    // or h2, never both, so reusing those is safe), and the request bytes stay in
    // pending_synth[0..async_synth_len). async_stream == 0 means no suspension.
    // The connection stops pulling new frames while a stream sleeps; others queue
    // and resume after — the same one-at-a-time tradeoff as pending_stream.
    // The resume point (fn + state) is parked here, not on the Connection, until
    // the yield timer is actually armed: setting conn.pending_handler_fn before
    // the connection leaves the keepalive wheel would let a keepalive tick during
    // the response flush resume (or close) the stream early. h2_arm_async_timer
    // transfers these to the Connection atomically with schedule_yield_timer.
    u32 async_stream;
    u64 async_headers_received_us;
    bool async_is_head;
    bool async_proxy_response_seen;
    H2AsyncKind async_kind;
    PinnedConfigSlot async_cfg;
    u32 async_synth_len;
    // Bytes of the synthesized request already written to the upstream. io_uring
    // sends can complete short (full socket buffer, large header block), so the
    // proxy resubmits the remainder until async_synth_sent == async_synth_len.
    u32 async_synth_sent;
    // Request properties captured before a timer yield. A resumed handler may
    // return Forward, which must apply the same body/header validation as an
    // immediate Forward outcome without consulting reused decoder scratch.
    bool async_request_body_followed;
    bool async_request_body_buffered_for_forward;
    bool async_limited_data;
    bool async_request_stream_open;
    bool async_request_forwardable;
    bool async_request_has_content_length;
    i64 async_request_content_length;
    u32 async_timer_ms;
    jit::HandlerFn async_fn;
    u16 async_state;
    // Proxy suspension only: selected upstream and the running count of upstream
    // h1 response bytes accumulated back into pending_synth (reused as the
    // response buffer once the request is sent).
    ForwardLoadBalance async_load_balance;
    u16 async_upstream_id;
    u32 pending_http_cache_ttl;
    u32 pending_http_cache_route;
    u32 async_http_cache_ttl;
    u32 async_http_cache_route;
    H2CompressSnapshot async_compress;
    u32 async_resp_len;

    // One response body owner is staged at a time. The body remains a borrowed
    // RouteConfig view, inline buffer, or owned SliceSlot; DATA pumping fills
    // this owner in a later slice.
    u32 outbound_stream;
    PinnedConfigSlot outbound_config;
    // 1-based index into outbound_config->response_bodies when outbound_source
    // is RouteConfig (0 = none).
    i64 outbound_body_ref;
    u32 outbound_body_len;
    u32 outbound_body_offset;
    bool outbound_final_staged;
    H2OutboundBodySource outbound_source;
    u32 queued_stream;
    PinnedConfigSlot queued_config;
    // 1-based index into queued_config->response_bodies when queued_source
    // is RouteConfig (0 = none).
    i64 queued_body_ref;
    u32 queued_body_len;
    u32 queued_body_offset;
    bool queued_final_staged;
    H2OutboundBodySource queued_source;
    // Small JIT bodies fit inline; larger (up to one SlicePool slice) bodies
    // borrow a pool slice until their final DATA frame or cancellation.
    u8 jit_outbound_body[8192];
    u8 jit_queued_body[8192];
    SliceSlot jit_outbound_slice;
    SlicePool* jit_outbound_pool;
    SliceSlot jit_queued_slice;
    SlicePool* jit_queued_pool;
    bool response_flush_pending;

    // Set callbacks (any may be null) then call init().
    void init();
    // HTTP/2 prior-knowledge client. Caller writes the preface + our SETTINGS.
    void init_client();
    [[nodiscard]] Http2Stream* open_stream(Http2WireStreamId id);
    // Return previously delivered DATA credit. False on double-consume/overflow.
    [[nodiscard]] bool consume_data(Http2WireStreamId stream_id, i64 len);

    [[nodiscard]] const RouteEntry* resolve_pending_route() const {
        const RouteConfig* cfg = pending_route_config.config_ptr();
        return cfg ? cfg->route_from_ref(pending_route_ref) : nullptr;
    }

    [[nodiscard]] const u8* outbound_body_data() const {
        switch (outbound_source) {
            case H2OutboundBodySource::None:
                return nullptr;
            case H2OutboundBodySource::RouteConfig: {
                const RouteConfig* cfg = outbound_config.config_ptr();
                return cfg ? cfg->response_body_from_ref(outbound_body_ref) : nullptr;
            }
            case H2OutboundBodySource::ProxySynth:
                return pending_synth;
            case H2OutboundBodySource::JitDynamic:
                return !jit_outbound_slice.empty() ? jit_outbound_slice.data() : jit_outbound_body;
        }
        return nullptr;
    }

    [[nodiscard]] const u8* queued_body_data() const {
        switch (queued_source) {
            case H2OutboundBodySource::None:
                return nullptr;
            case H2OutboundBodySource::RouteConfig: {
                const RouteConfig* cfg = queued_config.config_ptr();
                return cfg ? cfg->response_body_from_ref(queued_body_ref) : nullptr;
            }
            case H2OutboundBodySource::ProxySynth:
                return pending_synth;
            case H2OutboundBodySource::JitDynamic:
                return !jit_queued_slice.empty() ? jit_queued_slice.data() : jit_queued_body;
        }
        return nullptr;
    }

    // Replenish the inbound control-frame rate-limit bucket for elapsed whole
    // monotonic seconds (up to kMaxInboundControlFrames burst capacity).
    void refill_inbound_control_budget(i64 now_sec);
    // Replenish the peer RST_STREAM rate-limit bucket for elapsed whole
    // monotonic seconds (up to kMaxPeerRstStreams burst capacity).
    void refill_peer_rst_budget(i64 now_sec);

    // Consume as many complete frames (and the preface) as `in` holds, writing
    // any required control frames into out[0..out_cap). Partial trailing frames
    // are left unconsumed for the next call. On a connection error a GOAWAY is
    // written and close=true is returned. `cb_ctx` is passed on the stack to
    // callbacks for this process() call only and never retained on Http2Conn.
    // `now_sec >= 0` overrides the monotonic second clock for deterministic
    // control-frame and peer RST_STREAM rate-limit accounting; negative values
    // read CLOCK_MONOTONIC lazily only when a non-ACK control frame or
    // RST_STREAM arrives.
    [[nodiscard]] Http2Result process(const u8* in,
                                      i64 len,
                                      u8* out,
                                      i64 out_cap,
                                      i64* out_written,
                                      void* cb_ctx = nullptr,
                                      i64 now_sec = -1);

    // Look up a stream by id, or null.
    [[nodiscard]] Http2Stream* find_stream(Http2WireStreamId id);
};

template <typename Loop>
[[nodiscard]] inline Http2Conn* resolve_h2(Loop* loop, H2Handle handle) {
    if (loop == nullptr || !handle.valid()) return nullptr;
    if constexpr (requires { loop->resolve_h2(handle); }) {
        return loop->resolve_h2(handle);
    } else if constexpr (requires { loop->h2_pool.resolve(handle); }) {
        return loop->h2_pool.resolve(handle);
    } else {
        return nullptr;
    }
}

template <typename Loop, typename Conn>
[[nodiscard]] inline Http2Conn* resolve_h2(Loop* loop, const Conn& conn) {
    return resolve_h2(loop, conn.h2.handle());
}

// Scoped binding of callbacks onto an Http2Conn. Guarantees that callback
// function pointers are cleared on every return path while validating
// generational ownership via `H2Handle` so closing and reusing the underlying
// Http2Conn slot inside a callback cannot clobber a new connection's callbacks
// on scope exit. The dispatch context pointer is passed directly on the stack
// to `Http2Conn::process()` and never stored on `Http2Conn`.
template <typename Loop, typename Conn>
class ScopedH2Dispatch {
    Loop* loop_ptr = nullptr;
    H2Handle h2_handle = H2Handle::invalid();

public:
    ScopedH2Dispatch(Loop* loop,
                     Conn& conn,
                     Http2Conn::OnHeaders on_headers,
                     Http2Conn::OnHeaders on_trailers,
                     Http2Conn::OnData on_data,
                     Http2Conn::OnReset on_reset)
        : loop_ptr(loop), h2_handle(conn.h2.handle()) {
        if (Http2Conn* target = resolve_h2(loop_ptr, h2_handle)) {
            target->on_headers = on_headers;
            target->on_trailers = on_trailers;
            target->on_data = on_data;
            target->on_reset = on_reset;
        }
    }

    ScopedH2Dispatch(const ScopedH2Dispatch&) = delete;
    [[nodiscard]] ScopedH2Dispatch& operator=(const ScopedH2Dispatch&) = delete;

    ~ScopedH2Dispatch() {
        if (Http2Conn* target = resolve_h2(loop_ptr, h2_handle)) {
            target->on_headers = nullptr;
            target->on_trailers = nullptr;
            target->on_data = nullptr;
            target->on_reset = nullptr;
        }
    }
};

// --- Response serialization (stateless; encoder never indexes) ---

// Write a HEADERS frame for `hs[0..n]` on stream_id into out. Sets END_HEADERS
// (we never split header blocks) and END_STREAM when end_stream. out must hold
// kFrameHeaderSize + encoded header bytes. Returns octets written, or 0 if the
// encoded block would exceed out_cap.
[[nodiscard]] i64 http2_write_headers(u8* out,
                                      i64 out_cap,
                                      Http2WireStreamId stream_id,
                                      const hpack::Header* hs,
                                      i64 n,
                                      bool end_stream);

// Write a DATA frame into the bounded output span. Returns octets written,
// or 0 if the input length or output capacity is invalid.
[[nodiscard]] i64 http2_write_data(
    u8* out, i64 out_cap, Http2WireStreamId stream_id, const u8* data, i64 len, bool end_stream);

// Serialize a complete response for stream_id into out using the connection's
// dynamic-indexing encoder: a HEADERS frame (:status, the `nhdrs` caller-
// supplied headers, plus content-length when there is a body), then a DATA frame
// if body_len > 0. END_STREAM is set on the last frame. Returns total octets
// written, or 0 if it would exceed out_cap.
[[nodiscard]] i64 http2_write_response(u8* out,
                                       i64 out_cap,
                                       hpack::Encoder& enc,
                                       Http2WireStreamId stream_id,
                                       u16 status,
                                       const hpack::Header* hdrs,
                                       i64 nhdrs,
                                       const u8* body,
                                       i64 body_len);

[[nodiscard]] i64 http2_write_response_headers(u8* out,
                                               i64 out_cap,
                                               hpack::Encoder& enc,
                                               Http2WireStreamId stream_id,
                                               u16 status,
                                               const hpack::Header* hdrs,
                                               i64 nhdrs,
                                               i64 body_len,
                                               bool end_stream);

[[nodiscard]] i64 http2_write_head_response_headers(u8* out,
                                                    i64 out_cap,
                                                    hpack::Encoder& enc,
                                                    Http2WireStreamId stream_id,
                                                    u16 status,
                                                    const hpack::Header* hdrs,
                                                    i64 nhdrs,
                                                    i64 representation_length);

// --- Request bridge ---

// Map a decoded HTTP/2 header list into the ParsedRequest the existing routing
// and JIT handlers consume (handlers read ParsedRequest via the parse-once
// cache, so no codegen change is needed for h2). Pseudo-headers :method and
// :path are required; :authority is rewritten to a synthesized "host" header;
// :scheme is dropped; other fields are copied. path_canon is computed the same
// way the HTTP/1 parser does (leading '/' and trailing '/' run stripped, query
// and fragment excluded). req's Str fields point into the source header bytes,
// except the synthesized host name which points at static storage. Returns false
// on a malformed request (missing/duplicate :method or :path, unknown method,
// or more headers than ParsedRequest holds).
// Extended CONNECT is accepted only when an explicit protocol output is supplied.
// Callers must additionally check local SETTINGS negotiation and END_STREAM.
[[nodiscard]] bool h2_headers_to_request(const hpack::Header* hs,
                                         i64 n,
                                         ParsedRequest* req,
                                         Str* protocol = nullptr);

}  // namespace rut
