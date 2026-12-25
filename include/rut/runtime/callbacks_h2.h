#pragma once

// HTTP/2 serving path, shared by both backends (templated on Loop). Drives the
// per-connection Http2Conn engine: feed inbound bytes, run dispatch for each
// completed request, serialize responses as HEADERS(+DATA), and flush.
//
// Serves: static (return-status) routes, the default 200, synchronous JIT
// handlers (status + optional body/headers + request bodies), timer-yielding JIT
// handlers (wait(ms) — suspended on the async slot, resumed via the yield timer),
// and no-body proxy/JIT-forward routes (forwarded to the h1 upstream, response
// buffered and re-framed). One suspended stream per connection (others queue).
// Still 503: event-yield JIT handlers and proxy/JIT-forward outcomes carrying a
// request body. HTTP/1 is untouched: this path is only entered when
// conn.protocol == Http2 (ALPN) or the cleartext h2c preface is detected.

#include "rut/common/byte_span.h"
#include "rut/common/range_int.h"
#include "rut/runtime/access_log.h"  // monotonic_us
#include "rut/runtime/connection.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/grpc_json.h"
#include "rut/runtime/grpc_protocol.h"
#include "rut/runtime/grpc_web.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_admission_permit.h"
#include "rut/runtime/http_cache_connection.h"
#include "rut/runtime/http_outbound_permit.h"
#include "rut/runtime/http_parser.h"  // http_method_str
#include "rut/runtime/jit_dispatch.h"
#include "rut/runtime/rate_limit_enforce.h"
#include "rut/runtime/receive_headroom.h"
#include "rut/runtime/request_body_override.h"
#include "rut/runtime/route_method.h"
#include "rut/runtime/route_params.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/simd/simd.h"
#include "rut/runtime/ws_handshake.h"
#include "safecpp/checked_index_range.h"
#include <utility>

#include <string.h>  // memmove

namespace rut {
[[nodiscard]] inline u16 h2_forward_failure_status(Http2Conn& h2, Http2WireStreamId sid) {
    const auto* stream = h2.find_stream(sid);
    return stream && stream->websocket_open_error ? stream->websocket_open_error : 503;
}
template <typename Loop>
void h2ws_open_sessions(Loop*, Connection&);

// Implemented in callbacks.cc using the HTTP/1 override helpers. The h2
// forwarding path temporarily presents its synthesized HTTP/1 request through
// Connection::recv_buf so both protocols share the same validation and rewrite
// semantics without making this standalone header depend on callbacks_impl.h.
bool h2_apply_forward_request_overrides(Connection& conn, const RouteConfig* config = nullptr);

inline void h2_reset_request_mutations(Connection& conn, bool release_json_body = true) {
    // Only untagged (stream 0) leases belong to connection-level mutation reset;
    // active HTTP/2 stream leases (gRPC, suspended timer/proxy, parked local
    // outcomes) are tagged with their wire stream_id and released on that
    // stream's completion or reset.
    conn.release_gauge_leases_for_stream(0);
    if (release_json_body) {
        conn.json_arena.destroy();
        conn.jit_response_body = {};
        conn.jit_response_body_valid = false;
    }
    conn.clear_raw_request_target_witness();
    conn.req_path_overridden = false;
    conn.req_path_override = {nullptr, 0};
    conn.req_body_overridden = false;
    conn.req_body_override_failed = false;
    conn.req_body_override = {nullptr, 0};
    conn.target_transform_id = 0;
    conn.target_transform_recorded = false;
    conn.req_header_owned_bytes = 0;
    conn.req_header_override_count = 0;
    conn.req_header_append_mask = 0;
    conn.req_header_remove_mask = 0;
    conn.req_header_override_overflow = false;
    conn.resp_header_mutation_pending_count = 0;
    conn.resp_header_mutation_pending_overflow = false;
    conn.resp_header_mutation_count = 0;
    conn.resp_header_mutation_overflow = false;
    if (conn.response_header_buf.valid()) conn.response_header_buf.reset();
}

inline void h2_release_completed_jit_json(Connection& conn) {
    // Gauge leases are tracked separately per HTTP/2 stream (not tied to
    // retain_json) so Forward/gRPC streams retain their leases until completion
    // or cancellation while synchronous outcomes release on exit.
    conn.json_arena.destroy();
    conn.jit_response_body = {};
    conn.jit_response_body_valid = false;
}

[[nodiscard]] inline bool h2_prepare_forward_request(Connection& conn,
                                                     const u8* synth,
                                                     i64 synth_len,
                                                     u8* out,
                                                     i64 out_cap,
                                                     i64* out_len,
                                                     const RouteConfig* config = nullptr) {
    range_int<0, UINT32_MAX + 1LL> length;
    range_int<0, UINT32_MAX + 1LL> capacity;
    if (!out_len || !length.try_set(synth_len) || !capacity.try_set(out_cap) ||
        length.value() > capacity.value())
        return false;
    __builtin_memmove(out, synth, length.to_u64());
    const i64 header_end_wide = simd::find_header_end(out, length, range_constant<0>());
    range_int<0, __int128_t{UINT32_MAX} + 1> header_end;
    if (header_end_wide == 0 || !header_end.try_set(header_end_wide)) return false;

    SliceBuffer saved_buf = conn.recv_buf.take();
    const u32 saved_header_end = conn.req_header_end;
    const i64 saved_initial_send_len = conn.req_initial_send_len;
    const RequestTransferEncoding saved_transfer_encoding = conn.req_client_transfer_encoding;
    // Only the synchronous rewrite borrows out. The connection keeps its receive lease.
    conn.clear_raw_request_target_witness();
    conn.recv_buf.bind(out, capacity.value());
    conn.recv_buf.commit(synth_len);
    conn.req_header_end = header_end.to<u32>();
    conn.req_initial_send_len = synth_len;
    conn.req_client_transfer_encoding = RequestTransferEncoding::None;
    bool ok = h2_apply_forward_request_overrides(conn, config);
    if (conn.req_body_override_failed) ok = false;
    if (ok && conn.req_body_overridden) {
        i64 length = conn.recv_buf.len();
        i64 header_end_after_overrides = conn.req_header_end;
        ok = replace_h1_body_in_place(
            out, &length, out_cap, &header_end_after_overrides, -1, conn.req_body_override);
        if (ok) {
            if (!range_int{header_end_after_overrides}.to(&conn.req_header_end))
                ok = false;
            else
                conn.recv_buf.set_len(length);
        }
    }
    if (ok) *out_len = conn.recv_buf.len();
    conn.recv_buf.take_from(saved_buf);
    conn.req_header_end = saved_header_end;
    conn.req_initial_send_len = saved_initial_send_len;
    conn.req_client_transfer_encoding = saved_transfer_encoding;
    return ok;
}

template <typename Loop>
[[nodiscard]] inline ConnHandle h2_conn_handle_of(Loop* loop, const Connection& c) {
    if (loop == nullptr) return ConnHandle::invalid();
    if constexpr (requires { loop->conn_handle_of(c); }) {
        return loop->conn_handle_of(c);
    } else {
        return ConnHandle::invalid();
    }
}

template <typename Loop>
[[nodiscard]] inline Connection* h2_resolve_conn(Loop* loop, ConnHandle handle) {
    if (loop == nullptr || !handle.valid()) return nullptr;
    if constexpr (requires { loop->resolve_conn(handle); }) {
        return loop->resolve_conn(handle);
    } else {
        return nullptr;
    }
}

// Compute the new cursor from unused space so even an INT64_MAX capacity
// never requires adding two unconstrained signed lengths.
struct H2WriteWindow {
    StrLength capacity;
    StrLength room;

    [[nodiscard]] bool open(i64 cap, i64 used) {
        StrLength offset;
        return capacity.try_set(cap) && offset.try_set(used) &&
               room.try_set((capacity - offset).value());
    }

    [[nodiscard]] bool commit(i64 written, i64* used) const {
        StrLength count;
        if (!count.try_set(written) || count.value() > room.value()) return false;
        *used = (capacity - (room - count).max(range_constant<0>())).value();
        return true;
    }
};

// Per-process() dispatch context, pointed at by Http2Conn::cb_ctx for the
// duration of one process() call. Response frames produced by the on_headers
// callback accumulate in `resp_buf`.
template <typename Loop>
struct H2Dispatch {
    Loop* loop;
    ConnHandle conn_handle;
    Buffer resp_buf;
    i64 resp_len;
    bool overflow;
    // Sticky for the duration of one Http2Conn::process() call. Callbacks may
    // request connection close, but must not reclaim the connection while the
    // engine is still walking coalesced frames on its stack.
    bool close_after_process = false;
    u32 owned_stream = 0;
    i64 owned_resp_begin = 0;
    i64 owned_resp_end = 0;
    i64 queued_resp_begin = 0;
    i64 queued_resp_end = 0;
    // Bodyful staging assigns the current connection encoder before using this
    // pending state; bodyless dispatches never read it.
    hpack::Encoder owned_hpack_after{};
    bool owned_hpack_pending = false;

    H2Dispatch(Loop* loop_,
               Connection* conn_,
               u8* resp_,
               i64 resp_cap_,
               i64 resp_len_,
               bool overflow_,
               bool close_after_process_ = false)
        : loop(loop_),
          conn_handle(conn_ ? h2_conn_handle_of(loop_, *conn_) : ConnHandle::invalid()),
          resp_buf(resp_, resp_cap_ >= 0 ? resp_cap_ : 0),
          resp_len(resp_len_),
          overflow(overflow_),
          close_after_process(close_after_process_) {}

    H2Dispatch(Loop* loop_,
               ConnHandle conn_handle_,
               u8* resp_,
               i64 resp_cap_,
               i64 resp_len_,
               bool overflow_,
               bool close_after_process_ = false)
        : loop(loop_),
          conn_handle(conn_handle_),
          resp_buf(resp_, resp_cap_ >= 0 ? resp_cap_ : 0),
          resp_len(resp_len_),
          overflow(overflow_),
          close_after_process(close_after_process_) {}

    [[nodiscard]] Connection* conn() const { return h2_resolve_conn(loop, conn_handle); }
    [[nodiscard]] Http2Conn* h2() const {
        Connection* c = conn();
        return c ? resolve_h2(loop, *c) : nullptr;
    }
    [[nodiscard]] u8* resp() { return resp_buf.write_ptr(); }
    [[nodiscard]] const u8* resp() const { return resp_buf.data(); }
    [[nodiscard]] i64 resp_cap() const { return resp_buf.capacity(); }
};

[[nodiscard]] inline GrpcExchange* grpc_find(SlicePool&, Http2Conn&, Http2WireStreamId);
template <typename Loop>
[[nodiscard]] bool grpc_start(Loop*,
                              Connection&,
                              Http2WireStreamId,
                              const RouteConfig*,
                              u16,
                              const hpack::Header*,
                              i64,
                              const ParsedRequest&,
                              bool);
template <typename Loop>
[[nodiscard]] bool grpc_start_synth(
    H2Dispatch<Loop>&, Http2WireStreamId, const RouteConfig*, u16, const u8*, i64, bool);
template <typename Loop>
[[nodiscard]] bool grpc_web_start_synth(H2Dispatch<Loop>&,
                                        Http2WireStreamId,
                                        const RouteConfig*,
                                        u16,
                                        const u8*,
                                        i64,
                                        const u8*,
                                        i64,
                                        bool);
template <typename Loop>
[[nodiscard]] i64 grpc_pump_downstream(Loop*, Connection&, u8*, i64);
template <typename Loop>
void grpc_release(Loop*, GrpcExchange*, bool);
template <typename Loop>
void grpc_request_data(Loop*, Connection&, GrpcExchange&, const u8*, i64, bool);
template <typename Loop>
void grpc_request_trailers(void*, Http2Conn&, Http2WireStreamId, const hpack::Header*, i64, bool);
template <typename Loop>
bool grpc_grow_recv(Loop*, Connection&);
template <typename Loop>
void grpc_refresh_timer(Loop*, Connection&);

// Append a response (HEADERS + optional DATA body) for a stream, encoded with
// the connection's dynamic-indexing encoder. `hdrs[0..nhdrs)` are extra
// response headers (after :status, before content-length).

// Mark a stream Closed once its final (END_STREAM) response has been serialized.
// http2_write_response always sets END_STREAM on the last frame, so every emitted
// response completes the stream from our side. Without this the Http2Stream stays
// in the live table forever (the serving layer writes frames directly, bypassing
// the engine's stream state), and after kMaxStreams slots have ever been used
// alloc_stream — which only reuses Closed slots — starts refusing new streams on a
// long-lived keep-alive connection even though none are active.
inline void h2_close_stream(Http2Conn* h2, Http2WireStreamId stream_id) {
    if (Http2Stream* s = h2->find_stream(stream_id)) {
        // We've serialized our END_STREAM response. If the peer already finished
        // its side (HalfClosedRemote), the stream is fully closed and its slot is
        // reusable. If the peer is still sending (Open) — e.g. a request without
        // END_STREAM to a route that ignores the body — move to half-closed(local):
        // keep the slot live so the engine accepts and discards the peer's trailing
        // DATA instead of mistaking the still-open remote side for a closed stream
        // and replying with a spurious RST_STREAM.
        s->state = (s->state == Http2StreamState::HalfClosedRemote)
                       ? Http2StreamState::Closed
                       : Http2StreamState::HalfClosedLocal;
    }
}

inline void h2_promote_queued(Http2Conn& h2) {
    if (!h2.jit_outbound_slice.empty() && h2.jit_outbound_pool != nullptr)
        h2.jit_outbound_slice.release(*h2.jit_outbound_pool);
    h2.jit_outbound_slice = SliceSlot{nullptr, 0};
    h2.jit_outbound_pool = nullptr;
    h2.outbound_stream = h2.queued_stream;
    h2.outbound_config = h2.queued_config;
    h2.outbound_body_ref = h2.queued_body_ref;
    h2.outbound_body_len = h2.queued_body_len;
    h2.outbound_body_offset = h2.queued_body_offset;
    h2.outbound_final_staged = h2.queued_final_staged;
    h2.outbound_source = h2.queued_source;
    if (h2.outbound_source == H2OutboundBodySource::JitDynamic) {
        SliceLease queued_lease = h2.jit_queued_slice.take();
        if (queued_lease) {
            h2.jit_outbound_pool = h2.jit_queued_pool;
            h2.jit_outbound_slice.store_into_empty(queued_lease.transfer());
            h2.jit_queued_pool = nullptr;
        } else {
            __builtin_memcpy(h2.jit_outbound_body, h2.jit_queued_body, h2.outbound_body_len);
        }
    }
    h2.queued_stream = 0;
    h2.queued_config = PinnedConfigSlot::borrowed(nullptr);
    h2.queued_body_ref = 0;
    h2.queued_body_len = 0;
    h2.queued_body_offset = 0;
    h2.queued_final_staged = false;
    h2.queued_source = H2OutboundBodySource::None;
}

inline void h2_clear_primary_outbound(Http2Conn& h2) {
    if (!h2.jit_outbound_slice.empty() && h2.jit_outbound_pool != nullptr)
        h2.jit_outbound_slice.release(*h2.jit_outbound_pool);
    h2.jit_outbound_slice = SliceSlot{nullptr, 0};
    h2.jit_outbound_pool = nullptr;
    h2.outbound_stream = 0;
    h2.outbound_config = PinnedConfigSlot::borrowed(nullptr);
    h2.outbound_body_ref = 0;
    h2.outbound_body_len = 0;
    h2.outbound_body_offset = 0;
    h2.outbound_final_staged = false;
    h2.outbound_source = H2OutboundBodySource::None;
}

inline void h2_clear_queued_outbound(Http2Conn& h2) {
    if (!h2.jit_queued_slice.empty() && h2.jit_queued_pool != nullptr)
        h2.jit_queued_slice.release(*h2.jit_queued_pool);
    h2.jit_queued_slice = SliceSlot{nullptr, 0};
    h2.jit_queued_pool = nullptr;
    h2.queued_stream = 0;
    h2.queued_config = PinnedConfigSlot::borrowed(nullptr);
    h2.queued_body_ref = 0;
    h2.queued_body_len = 0;
    h2.queued_body_offset = 0;
    h2.queued_final_staged = false;
    h2.queued_source = H2OutboundBodySource::None;
}

enum class H2PumpStatus : u8 { Blocked, Produced, Invalid };

// Append at most one DATA frame to a wire buffer. The caller must invoke this
// only while no downstream send is in flight; flow-control windows are deducted
// when the frame is published into the buffer, not when its CQE arrives.
[[nodiscard]] inline u32 h2_pump_outbound(Http2Conn& h2, u8* out, i64 cap, H2PumpStatus* status) {
    *status = H2PumpStatus::Blocked;
    if (h2.outbound_stream == 0 || h2.outbound_final_staged) return 0;
    const u8* outbound_body = h2.outbound_body_data();
    if (outbound_body == nullptr || h2.outbound_body_len == 0 ||
        h2.outbound_body_offset >= h2.outbound_body_len) {
        *status = H2PumpStatus::Invalid;
        return 0;
    }
    if (h2.outbound_final_staged) {
        return 0;
    }
    Http2Stream* stream = h2.find_stream(h2.outbound_stream);
    if (stream == nullptr || (stream->state != Http2StreamState::Open &&
                              stream->state != Http2StreamState::HalfClosedRemote)) {
        *status = H2PumpStatus::Invalid;
        return 0;
    }
    if (h2.conn_send_window <= 0 || stream->send_window <= 0) return 0;
    constexpr i64 kHeader = kFrameHeaderSize;
    if (cap <= kHeader) return 0;
    const auto offset = range_int{h2.outbound_body_offset};
    const i64 kRemaining = (range_int{h2.outbound_body_len} - offset).value();
    i64 n = kRemaining;
    const i64 max_frame_size = range_int{h2.peer_settings.max_frame_size}.value();
    if (n > max_frame_size) n = max_frame_size;
    if (n > h2.conn_send_window) n = h2.conn_send_window;
    if (n > stream->send_window) n = stream->send_window;
    i64 available;
    if (sub_overflow(cap, kHeader, &available)) return 0;
    if (n > available) n = available;
    if (n == 0) return 0;
    range_int<0, range_int{kMaxAllowedFrameSize}.value() + 1> payload;
    u32 next_offset;
    next_offset = 0;
    range_int<0, UINT32_MAX> source_offset;
    if (!payload.try_set(n) || !(offset + payload).to(&next_offset) ||
        !source_offset.try_set(offset.value())) {
        *status = H2PumpStatus::Invalid;
        return 0;
    }
    Http2FrameHeader frame{};
    frame.length = payload;
    frame.type = std::to_underlying(Http2FrameType::Data);
    frame.flags = (n == kRemaining) ? http2_flag::kEndStream : 0;
    frame.stream_id = h2.outbound_stream;
    if (write_frame_header(out, frame) != kFrameHeaderSize) return 0;
    __builtin_memcpy(out + kHeader, outbound_body + source_offset.index(), payload.to_u64());
    h2.outbound_body_offset = next_offset;
    h2.conn_send_window =
        (range_int{h2.conn_send_window}.max(range_constant<0>()) - payload).value();
    stream->send_window = (range_int{stream->send_window}.max(range_int<0, 1>{}) - payload)
                              .max(range_int<0, 1>{})
                              .to<i32>();
    h2.outbound_final_staged = n == kRemaining;
    *status = H2PumpStatus::Produced;
    return (range_constant<kHeader>() + payload).to<u32>();
}

// Connection-specific (hop-by-hop) header names that MUST NOT appear in an HTTP/2
// response (RFC 7540 §8.1.2.2). validate_response_header already blocks Connection
// / Transfer-Encoding / Content-Length, but a route's response(headers:) set can
// still carry keep-alive / proxy-connection / upgrade / te — drop those on the h2
// path so a compliant client doesn't reject the response as malformed.
[[nodiscard]] inline bool h2_is_prohibited_response_header(const char* name, i64 len) {
    return http_header_name_eq_ci(name, len, "connection", 10) ||
           http_header_name_eq_ci(name, len, "keep-alive", 10) ||
           http_header_name_eq_ci(name, len, "proxy-connection", 16) ||
           http_header_name_eq_ci(name, len, "proxy-authenticate", 18) ||
           http_header_name_eq_ci(name, len, "proxy-authorization", 19) ||
           http_header_name_eq_ci(name, len, "transfer-encoding", 17) ||
           http_header_name_eq_ci(name, len, "trailer", 7) ||
           http_header_name_eq_ci(name, len, "upgrade", 7) ||
           http_header_name_eq_ci(name, len, "te", 2);
}

template <typename Loop>
[[nodiscard]] bool h2_stage_owned_response(H2Dispatch<Loop>& d,
                                           Http2WireStreamId stream_id,
                                           u16 status,
                                           const hpack::Header* hdrs,
                                           i64 nhdrs,
                                           const u8* body,
                                           i64 body_len,
                                           H2OutboundBodySource source,
                                           const RouteConfig* cfg) {
    range_int<1, UINT32_MAX + 1LL> length;
    if (!length.try_set(body_len) || nhdrs < 0) return false;
    Connection* conn = d.conn();
    Http2Conn* h2_ptr = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2_ptr) return false;
    Http2Conn& h2 = *h2_ptr;
    if (!conn->epoch_held || h2.find_stream(stream_id) == nullptr) return false;
    const bool queued = h2.outbound_stream != 0;
    H2WriteWindow window;
    if (!window.open(d.resp_cap(), d.resp_len)) {
        d.overflow = true;
        return false;
    }
    if (queued && (h2.queued_stream != 0 || (source != H2OutboundBodySource::RouteConfig &&
                                             source != H2OutboundBodySource::JitDynamic)))
        return false;
    SlicePool* body_pool = nullptr;
    const bool needs_jit_slice =
        source == H2OutboundBodySource::JitDynamic && body != nullptr &&
        body_len > range_constant<sizeof(h2.jit_outbound_body)>().value() &&
        body_len <= range_constant<SlicePool::kSliceSize>().value();
    SliceLease body_lease = [&]() -> SliceLease {
        if (!needs_jit_slice) return SliceLease{};
        body_pool = conn->json_arena.backend.pool;
        if (body_pool == nullptr) return SliceLease{};
        return body_pool->alloc_lease();
    }();
    i64 body_ref = 0;
    if (source == H2OutboundBodySource::RouteConfig) {
        if (cfg == nullptr || body == nullptr) {
            if (body_lease) body_lease.release(*body_pool);
            return false;
        }
        body_ref = cfg->response_body_ref_of(body);
        if (body_ref == 0) {
            if (body_lease) body_lease.release(*body_pool);
            return false;
        }
    } else if (source == H2OutboundBodySource::JitDynamic) {
        if (body == nullptr || body_len > range_constant<SlicePool::kSliceSize>().value()) {
            if (body_lease) body_lease.release(*body_pool);
            return false;
        }
        if (body_len <= range_constant<sizeof(h2.jit_outbound_body)>().value()) {
            u8* storage = queued ? h2.jit_queued_body : h2.jit_outbound_body;
            __builtin_memcpy(storage, body, length.to_u64());
            body = storage;
        } else {
            if (!body_lease) return false;
            __builtin_memcpy(body_lease.data(), body, length.to_u64());
            body = body_lease.data();
        }
    } else if (source == H2OutboundBodySource::ProxySynth) {
        if (body != h2.pending_synth ||
            body_len > range_constant<Http2Conn::kBodySynthCap>().value() ||
            conn->h2_proxy_synth_quarantined) {
            if (body_lease) body_lease.release(*body_pool);
            return false;
        }
    } else {
        if (body_lease) body_lease.release(*body_pool);
        return false;
    }
    if (queued) {
        d.queued_resp_begin = d.resp_len;
    } else {
        d.owned_stream = stream_id;
        d.owned_resp_begin = d.resp_len;
        d.owned_hpack_after = h2.hpack_enc;
    }
    if (!d.owned_hpack_pending) d.owned_hpack_after = h2.hpack_enc;
    auto& enc = d.owned_hpack_after;
    const i64 n = http2_write_response_headers(d.resp() + d.resp_len,
                                               window.room.value(),
                                               enc,
                                               stream_id,
                                               status,
                                               hdrs,
                                               nhdrs,
                                               body_len,
                                               false);
    if (n == 0 || !window.commit(n, &d.resp_len)) {
        if (body_lease) body_lease.release(*body_pool);
        if (d.resp_len != 0) d.overflow = true;
        return false;
    }
    if (queued) {
        d.queued_resp_end = d.resp_len;
        h2.queued_stream = stream_id;
        h2.queued_config = PinnedConfigSlot::borrowed(cfg);
        h2.queued_body_ref = body_ref;
        h2.queued_body_len = length.to<decltype(h2.queued_body_len)>();
        h2.queued_body_offset = 0;
        h2.queued_final_staged = false;
        h2.queued_source = source;
        if (!h2.jit_queued_slice.empty() && h2.jit_queued_pool != nullptr)
            h2.jit_queued_slice.release(*h2.jit_queued_pool);
        h2.jit_queued_slice = SliceSlot{nullptr, 0};
        if (body_lease) {
            h2.jit_queued_slice.store_into_empty(body_lease.transfer());
            h2.jit_queued_pool = body_pool;
        } else {
            h2.jit_queued_pool = nullptr;
        }
    } else {
        d.owned_resp_end = d.resp_len;
        h2.outbound_stream = stream_id;
        h2.outbound_config = PinnedConfigSlot::borrowed(cfg);
        h2.outbound_body_ref = body_ref;
        h2.outbound_body_len = length.to<decltype(h2.outbound_body_len)>();
        h2.outbound_body_offset = 0;
        h2.outbound_final_staged = false;
        h2.outbound_source = source;
        if (!h2.jit_outbound_slice.empty() && h2.jit_outbound_pool != nullptr)
            h2.jit_outbound_slice.release(*h2.jit_outbound_pool);
        h2.jit_outbound_slice = SliceSlot{nullptr, 0};
        if (body_lease) {
            h2.jit_outbound_slice.store_into_empty(body_lease.transfer());
            h2.jit_outbound_pool = body_pool;
        } else {
            h2.jit_outbound_pool = nullptr;
        }
    }
    d.owned_hpack_pending = true;
    h2.response_flush_pending = true;
    return true;
}

template <typename Loop>
inline void h2_commit_owned_hpack(H2Dispatch<Loop>& d) {
    if (!d.owned_hpack_pending) return;
    if (Http2Conn* h2 = d.h2()) h2->hpack_enc = d.owned_hpack_after;
    d.owned_hpack_pending = false;
}

template <typename Loop>
void h2_emit_response(H2Dispatch<Loop>& d,
                      Http2WireStreamId stream_id,
                      u16 status,
                      const hpack::Header* hdrs,
                      i64 nhdrs,
                      const u8* body,
                      i64 body_len,
                      bool allow_fallback = true) {
    Http2Conn* h2 = d.h2();
    if (!h2) {
        d.overflow = true;
        return;
    }
    auto enc = d.owned_hpack_pending ? d.owned_hpack_after : h2->hpack_enc;
    if (body_len != 0 || nhdrs < 0) {
        d.overflow = true;
        return;
    }
    H2WriteWindow window;
    if (!window.open(d.resp_cap(), d.resp_len)) {
        d.overflow = true;
        return;
    }
    const i64 kN = http2_write_response(d.resp() + d.resp_len,
                                        window.room.value(),
                                        enc,
                                        stream_id,
                                        status,
                                        hdrs,
                                        nhdrs,
                                        body,
                                        body_len);
    if (kN != 0) {
        if (!window.commit(kN, &d.resp_len)) {
            d.overflow = true;
            return;
        }
        if (d.owned_hpack_pending)
            d.owned_hpack_after = enc;
        else
            h2->hpack_enc = enc;
        h2_close_stream(h2, stream_id);
        return;
    }
    // The response didn't fit. If it isn't the first frame in the batch, or the
    // caller opted out of the generic fallback (e.g. the proxy wants its own 502),
    // just flag overflow so the caller decides.
    if (d.resp_len != 0 || !allow_fallback) {
        d.overflow = true;
        return;
    }
    // The fallback is the first frame, so the existing response length is zero.
    enc = d.owned_hpack_pending ? d.owned_hpack_after : h2->hpack_enc;
    const i64 kFallback =
        http2_write_response(d.resp(), d.resp_cap(), enc, stream_id, 500, nullptr, 0, nullptr, 0);
    if (kFallback == 0)
        d.overflow = true;
    else {
        if (d.owned_hpack_pending)
            d.owned_hpack_after = enc;
        else
            h2->hpack_enc = enc;
        d.resp_len = kFallback;
        h2_close_stream(h2, stream_id);
    }
}

// Append a status-only response (HEADERS with :status, END_STREAM).
template <typename Loop>
void h2_emit_status(H2Dispatch<Loop>& d, Http2WireStreamId stream_id, u16 status) {
    h2_emit_response(d, stream_id, status, nullptr, 0, nullptr, 0);
}

template <typename Loop>
void h2_emit_rate_limit(H2Dispatch<Loop>& d,
                        Http2WireStreamId stream_id,
                        const RateLimitDecision& decision) {
    if (!decision.retry_known) {
        h2_emit_status(d, stream_id, 429);
        return;
    }
    char retry_after[20];
    const i64 retry_len = rate_limit_retry_after_value(decision.next_wait_us, retry_after);
    static constexpr char kRetryAfter[] = "retry-after";
    hpack::Header header{{kRetryAfter, sizeof(kRetryAfter) - 1}, {retry_after, retry_len}};
    const i64 before = d.resp_len;
    h2_emit_response(d, stream_id, 429, &header, 1, nullptr, 0, /*allow_fallback=*/false);
    if (d.overflow) {
        // Retry-After is advisory. If a constrained HPACK/output buffer cannot
        // encode it, preserve the rate-limit status rather than synthesizing 500.
        d.overflow = false;
        h2_emit_response(d, stream_id, 429, nullptr, 0, nullptr, 0, /*allow_fallback=*/false);
        if (d.resp_len == before) d.overflow = true;
    }
}

// Synthesize a minimal HTTP/1 request from decoded h2 headers into out, so a JIT
// handler's parse-cache prime (which parses raw HTTP/1 bytes) sees the request.
// Returns the byte length, or 0 on missing pseudo-headers / overflow.
[[nodiscard]] inline i64 h2_synth_h1_request(const hpack::Header* hs, i64 n, u8* out, i64 cap) {
    auto outbound_permit = OutboundH1HeaderLedger::try_admit_h2_downgrade_request(hs, n);
    if (!outbound_permit) return 0;
    const i64 admitted = admit_outbound_h1_headers(outbound_permit.transfer());
    range_int<0, __int128_t{UINT32_MAX} + 1> capacity;
    if (admitted != n || n < 0 || !capacity.try_set(cap)) return 0;
    Str method{nullptr, 0};
    Str path{nullptr, 0};
    Str authority{nullptr, 0};
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (hs[i.index()].name.eq(Str{":method", 7}))
            method = hs[i.index()].value;
        else if (hs[i.index()].name.eq(Str{":path", 5}))
            path = hs[i.index()].value;
        else if (hs[i.index()].name.eq(Str{":authority", 10}))
            authority = hs[i.index()].value;
    }
    if (method.len.value() == 0 || path.len.value() == 0) return 0;

    range_int<0, __int128_t{UINT32_MAX} + 1> o;
    auto put = [&](const char* s, i64 len) -> bool {
        decltype(o) size;
        if (!size.try_set(len)) return false;
        const auto kStart = o;
        if (!o.try_set_at_most(o + size, capacity)) return false;
        u8* cursor = out + kStart.index();
        const u8* const kEnd = out + o.index();
        while (cursor < kEnd) {
            *cursor = byte_value(*s);
            cursor += range_constant<1>().index();
            s += range_constant<1>().index();
        }
        return true;
    };
    if (!put(method.ptr, method.len.value()) || !put(" ", 1) || !put(path.ptr, path.len.value()) ||
        !put(" HTTP/1.1\r\n", 11))
        return 0;
    if (authority.len.value() > 0 &&
        (!put("host: ", 6) || !put(authority.ptr, authority.len.value()) || !put("\r\n", 2)))
        return 0;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (hs[i.index()].name.len.value() > 0 && hs[i.index()].name.ptr[0] == ':')
            continue;                                           // pseudo-headers
        if (hs[i.index()].name.eq(Str{"cookie", 6})) continue;  // combined below
        if (http_outbound_is_h1_downgrade_strip_name(hs[i.index()].name.ptr,
                                                     hs[i.index()].name.len.value()))
            continue;
        // When :authority is present it already produced the Host line above; drop
        // a regular `host` field so the synthesized request (and any upstream we
        // proxy it to) doesn't carry two conflicting Host headers (:authority is
        // authoritative — it's what Rut routed/authorized against). RFC 7540 §8.1.2.3.
        if (authority.len.value() > 0 && hs[i.index()].name.eq(Str{"host", 4})) continue;
        if (!put(hs[i.index()].name.ptr, hs[i.index()].name.len.value()) || !put(": ", 2) ||
            !put(hs[i.index()].value.ptr, hs[i.index()].value.len.value()) || !put("\r\n", 2))
            return 0;
    }
    // HTTP/2 may split Cookie into multiple `cookie` fields (RFC 7540 §8.1.2.5).
    // Join them into one HTTP/1 `cookie:` header (RFC 6265 form) so everything
    // downstream — routing, handler parsing, cookie rate-limit keys — sees the
    // full value instead of just the first field. Emitted after the other headers
    // (a second pass) so an interleaved header can't split the cookie line.
    bool cookie_open = false;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (!hs[i.index()].name.eq(Str{"cookie", 6})) continue;
        if (!put(cookie_open ? "; " : "cookie: ", cookie_open ? 2 : 8) ||
            !put(hs[i.index()].value.ptr, hs[i.index()].value.len.value()))
            return 0;
        cookie_open = true;
    }
    if (cookie_open && !put("\r\n", 2)) return 0;
    if (!put("\r\n", 2)) return 0;
    return o.value();
}

// Route-match values point into the HPACK decoder scratch, while JIT execution
// may suspend and outlive that scratch. The synthesized h1 request contains the
// raw :path verbatim after "METHOD "; point immediate-dispatch params at that
// copy so h2_stash_synth can re-anchor them when a handler yields.
template <size_t Capacity, typename Output>
[[nodiscard]] inline i64 h2_reanchor_route_params(const hpack::Header* headers,
                                                  i64 nheaders,
                                                  const RouteParam* params,
                                                  i64 param_count,
                                                  const u8 (&synth)[Capacity],
                                                  Output (&out)[kMaxRouteParams]) {
    Str method{nullptr, 0};
    Str path{nullptr, 0};
    for (::safecpp::range_int<0> i; i < nheaders; ++i) {
        if (headers[i.index()].name.eq(Str{":method", 7}))
            method = headers[i.index()].value;
        else if (headers[i.index()].name.eq(Str{":path", 5}))
            path = headers[i.index()].value;
    }
    constexpr i64 kMaxParams = range_constant<kMaxRouteParams>().value();
    const i64 kCapped = param_count > kMaxParams ? kMaxParams : param_count;
    using Extent = range_int<0, __int128_t{Capacity} + 1>;
    Extent method_length, path_length, path_end;
    if (!method_length.try_set(method.len.value()) || !path_length.try_set(path.len.value()))
        return 0;
    const auto path_start = method_length + range_constant<1>();
    if (!path_end.try_set((path_start + path_length).value())) return 0;
    Output* cursor = out;
    for (::safecpp::range_int<0> i; i < kCapped; ++i) {
        const RouteParam& p = params[i.index()];
        i64 relative_offset = 0;
        if (!byte_span_offset_within(
                path.ptr, path.len.value(), p.value, p.value_len, &relative_offset))
            continue;
        Extent value_offset, value_length, offset;
        if (!value_offset.try_set(relative_offset) || !value_length.try_set(p.value_len) ||
            !offset.try_set_at_most(path_start + value_offset, path_end - value_length))
            continue;
        range_int<0, Capacity> slot;
        const u8* const origin =
            slot.try_set(offset.value()) ? synth + slot.index() : synth + offset.index();
        *cursor = {p.name, p.name_len, reinterpret_cast<const char*>(origin), p.value_len};
        cursor += range_constant<1>().index();
    }
    const i64 stored = cursor - out;
    return stored;
}

// Extra validation for an h2 request about to be forwarded upstream as HTTP/1.1.
// h2_headers_to_request already enforced the core pseudo-header rules, but two
// hazards are harmless for a local handler yet corrupt a *forwarded* HTTP/1.1
// request, so gate them only on the proxy path:
//   1. Missing :scheme — RFC 7540 §8.1.2.3 makes it mandatory for non-CONNECT
//      requests; h2_headers_to_request tracks but doesn't require it (CONNECT and
//      synthetic local requests legitimately omit it), so a scheme-less proxy
//      request would otherwise reach the upstream.
//   2. Missing/ambiguous Host — without a usable :authority, exactly one
//      non-empty regular `host` field is required. Otherwise the synthesized
//      HTTP/1.1 request has no Host or duplicate Host fields. (When a non-empty
//      :authority is present h2_synth_h1_request drops every regular host.)
// Returns false to reject (→ 400) before opening the upstream.
[[nodiscard]] inline bool h2_proxy_request_forwardable(const hpack::Header* hs, i64 n) {
    if (n < 0 || (n != 0 && hs == nullptr)) return false;
    bool have_scheme = false;
    bool have_authority = false;
    bool have_host = false;
    bool multiple_hosts = false;
    bool have_usable_host = false;
    Str authority{};
    Str host{};
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (hs[i.index()].name.eq(Str{":scheme", 7}))
            have_scheme = hs[i.index()].value.len.value() != 0;
        else if (hs[i.index()].name.eq(Str{":authority", 10})) {
            have_authority = hs[i.index()].value.len.value() != 0;
            authority = hs[i.index()].value;
        } else if (hs[i.index()].name.len.value() > 0 && hs[i.index()].name.ptr[0] != ':' &&
                   hs[i.index()].name.eq(Str{"host", 4})) {
            if (have_host) multiple_hosts = true;
            have_host = true;
            have_usable_host = hs[i.index()].value.len.value() != 0;
            host = hs[i.index()].value;
        }
    }
    if (!have_scheme) return false;
    if (multiple_hosts) return false;
    if (have_authority) {
        if (have_host && !http_header_name_eq_ci(
                             host.ptr, host.len.value(), authority.ptr, authority.len.value()))
            return false;
        char normalized[254];
        u16 normalized_len = 0;
        return route_host_from_authority(authority, normalized, &normalized_len);
    }
    if (!have_host || !have_usable_host) return false;
    char normalized[254];
    u16 normalized_len = 0;
    return route_host_from_authority(host, normalized, &normalized_len);
}

inline bool h2_should_buffer_forward_body(const RouteEntry& route, const ParsedRequest& req) {
    return route.h2_buffer_forward_body && !grpc_request(req);
}

inline void h2_clear_pending(Http2Conn& h2) {
    h2.pending_http_cache_ttl = h2.pending_http_cache_route = 0;
    h2.pending_stream = 0;
    h2.pending_is_head = false;
    h2.pending_body_start = 0;
    h2.pending_synth_len = 0;
    h2.pending_body_len = 0;
    h2.pending_content_length = 0;
    h2.pending_has_content_length = false;
    h2.pending_buffer_body = false;
    h2.pending_grpc_web = false;
    h2.pending_grpc_json = false;
    h2.pending_request_forwardable = false;
    h2.pending_prepared_forward = false;
    h2.pending_overflow = false;
    h2.pending_route_config = PinnedConfigSlot::borrowed(nullptr);
    h2.pending_route_ref = 0;
    h2.pending_route_action = RouteAction::Static;
    h2.pending_static_status = 200;
    h2.pending_load_balance = {};
    h2.pending_forward_upstream_id = 0;
    h2.pending_jit_fn = nullptr;
    h2.pending_route_param_count = 0;
    for (::safecpp::range_int<0, __int128_t{kMaxRouteParams} + 1> i; i < kMaxRouteParams; ++i) {
        h2.pending_route_params[i.index()] = {};
    }
    h2.pending_compress = H2CompressSnapshot::empty();
    h2.pending_local_outcome = false;
    h2.pending_local_status = 0;
    h2.pending_local_body_idx = 0;
    h2.pending_local_headers_idx = 0;
    h2.pending_local_is_head = false;
    h2.pending_local_cfg = PinnedConfigSlot::borrowed(nullptr);
    h2.pending_local_mutation_count = 0;
    h2.pending_local_mutation_overflow = false;
    h2.pending_local_mutation_bytes = 0;
}

template <typename Loop>
void h2_async_epoch_enter(Loop* loop, Connection& conn);
inline void h2_clear_async(Http2Conn& h2);

template <typename Loop>
[[nodiscard]] bool h2_park_local_outcome(H2Dispatch<Loop>& d,
                                         Http2WireStreamId stream_id,
                                         const JitDispatchOutcome& o,
                                         const RouteConfig* cfg,
                                         bool is_head,
                                         i64 content_length,
                                         bool replace_owned_async = false) {
    Connection* conn = d.conn();
    Http2Conn* h2_ptr = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2_ptr) return false;
    Http2Conn& h2 = *h2_ptr;
    if (h2.pending_stream != 0 || (h2.async_stream != 0 && !replace_owned_async)) return false;

    // The timer-resume path is converting the occupied async slot into a
    // deferred local response. Stabilize request-backed mutation values before
    // publishing any pending state so allocation failure cannot leave two live
    // owners of the same response.
    if (replace_owned_async && conn->resp_header_mutation_count != 0 &&
        (!d.loop->alloc_response_header_buf(*conn) ||
         !conn->stabilize_response_mutations(h2.pending_synth, h2.async_synth_len)))
        return false;

    h2_async_epoch_enter(d.loop, *conn);
    h2.pending_stream = stream_id;
    h2.pending_has_content_length = true;
    h2.pending_content_length = content_length;
    h2.pending_body_len = 0;
    h2.pending_buffer_body = false;
    h2.pending_local_outcome = true;
    h2.pending_local_status = o.status_code;
    h2.pending_load_balance = conn->forward_load_balance;
    h2.pending_local_body_idx = o.response_body_idx;
    h2.pending_local_headers_idx = o.response_headers_idx;
    h2.pending_local_is_head = is_head;
    h2.pending_local_cfg = PinnedConfigSlot::borrowed(cfg);
    h2.pending_compress = replace_owned_async
                              ? h2.async_compress
                              : H2CompressSnapshot::from(conn->active_compress,
                                                         conn->negotiated_encoding,
                                                         conn->negotiated_identity_acceptable);
    h2.pending_local_mutation_count = 0;
    h2.pending_local_mutation_overflow =
        conn->resp_header_mutation_overflow || conn->resp_header_mutation_pending_overflow;
    h2.pending_local_mutation_bytes = 0;
    const i64 mutation_count = conn->resp_header_mutation_count;
    static_assert(sizeof(h2.pending_local_mutations) ==
                  Connection::kMaxRespHeaderMutations * sizeof(Http2Conn::PendingRespMutation));
    if (mutation_count > range_constant<Connection::kMaxRespHeaderMutations>().value())
        h2.pending_local_mutation_overflow = true;
    for (range_int<0, Connection::kMaxRespHeaderMutations> slot; slot.value() < mutation_count;) {
        const auto& src = conn->resp_header_mutations[slot.index()];
        if (h2.pending_local_mutation_bytes > Http2Conn::kBodySynthCap) {
            h2.pending_local_mutation_overflow = true;
            break;
        }
        const auto kRemaining =
            range_int<Http2Conn::kBodySynthCap, __int128_t{Http2Conn::kBodySynthCap} + 1>{} -
            range_int{h2.pending_local_mutation_bytes};
        range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> nlen;
        range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> vlen;
        if (!nlen.try_set(src.name.len.value()) || !vlen.try_set(src.value.len.value())) {
            h2.pending_local_mutation_overflow = true;
            break;
        }
        const auto kNeed = nlen + vlen;
        if (kNeed.value() > kRemaining.value()) {
            h2.pending_local_mutation_overflow = true;
            break;
        }
        u32 name_end = 0;
        u32 value_end = 0;
        if (!(range_int{h2.pending_local_mutation_bytes} + nlen).to(&name_end) ||
            !(range_int{name_end} + vlen).to(&value_end))
            return false;
        u16 name_offset = 0;
        u16 name_len = 0;
        u16 value_offset = 0;
        u16 value_len = 0;
        if (!range_int{h2.pending_local_mutation_bytes}.to(&name_offset) || !nlen.to(&name_len) ||
            !range_int{name_end}.to(&value_offset) || !vlen.to(&value_len))
            return false;
        auto& dst = h2.pending_local_mutations[slot.index()];
        h2.pending_local_mutation_count = (slot + range_constant<1>()).to<u8>();
        constexpr auto last_byte = range_constant<__int128_t{Http2Conn::kBodySynthCap} - 1>();
        dst.name_offset = name_offset;
        dst.name_len = name_len;
        if (nlen != 0) {
            const auto start = range_int{name_offset}.min(last_byte);
            __builtin_memcpy(h2.pending_synth + start.index(), src.name.ptr, nlen.to_u64());
        }
        dst.value_offset = value_offset;
        dst.value_len = value_len;
        if (vlen != 0) {
            const auto start = range_int{value_offset}.min(last_byte);
            __builtin_memcpy(h2.pending_synth + start.index(), src.value.ptr, vlen.to_u64());
        }
        h2.pending_local_mutation_bytes = value_end;
        dst.mode = std::to_underlying(src.mode);
        if (!slot.try_set((slot + range_constant<1>()).value())) break;
    }
    if (replace_owned_async) h2_clear_async(h2);
    return true;
}

// pending_body_start points just after the synthesized CRLFCRLF; DATA bytes are
// appended there only when the matched handler actually reads req.body.
inline bool h2_finalize_synth_body(Http2Conn& h2) {
    if (h2.pending_body_start < 4 || h2.pending_body_start > h2.pending_synth_len) return false;
    return !h2.pending_has_content_length || h2.pending_content_length == h2.pending_body_len;
}

// Insert "content-length: <body_len>\r\n" immediately before the blank-line
// terminator of a synthesized HTTP/1 request, shifting any buffered body to the
// right. `body_start` points just past the "\r\n\r\n" terminator. Returns false
// (leaving the buffer untouched) if the result would exceed cap. Used to expose
// HTTP/2 DATA-only bodies (no client content-length) through the HTTP/1-shaped
// JIT body parser, which keys off content-length.
[[nodiscard]] inline bool h2_inject_content_length(
    u8* buf, i64* len, i64 body_start, i64 body_len, i64 cap) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_body;
    if (!len || cap < 0 || !bounded_body.try_set(body_len) || !bounded_len.try_set(*len) ||
        bounded_len.value() > cap || body_start < 4 || body_start > *len || !buf)
        return false;
    char scratch[kFormatIntegerBufferSize];
    const Str digits = format_integer(bounded_body.value(), scratch);
    range_int<1, 11> digit_count;
    range_int<4, UINT32_MAX + 1LL> start;
    if (!digit_count.try_set(digits.len.value()) || !start.try_set(body_start)) return false;
    constexpr auto kKey = lit_str("content-length: ");
    constexpr auto kKeyLen = range_constant<kKey.len.value()>();
    constexpr auto kCRLF = range_constant<2>();
    const auto ins = kKeyLen + digit_count + kCRLF;
    const auto new_len = bounded_len + ins;
    if (new_len.value() > cap) return false;
    const auto at = start - kCRLF;
    const auto tail = (bounded_len - at).max(range_constant<0>());
    __builtin_memmove(buf + (at + ins).index(), buf + at.index(), tail.to_u64());
    __builtin_memcpy(buf + at.index(), kKey.ptr, kKeyLen.index());
    __builtin_memcpy(buf + (at + kKeyLen).index(), digits.ptr, digit_count.to_u64());
    __builtin_memcpy(buf + (at + kKeyLen + digit_count).index(), "\r\n", kCRLF.index());
    *len = new_len.value();
    return true;
}

template <typename Loop>
[[nodiscard]] bool h2_defer_until_data_end(H2Dispatch<Loop>& d,
                                           Http2WireStreamId stream_id,
                                           const hpack::Header* headers,
                                           i64 nheaders,
                                           const ParsedRequest& req,
                                           bool buffer_body,
                                           RouteAction action,
                                           const RouteConfig* route_config,
                                           const RouteEntry* route,
                                           const RouteParam* params,
                                           i64 param_count,
                                           u16 static_status) {
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return false;
    // One deferred request at a time, AND none while a wait/proxy stream is
    // suspended: both reuse pending_synth, so a second would corrupt the first.
    // Also refuse while pending_synth is quarantined (a torn-down proxy episode's
    // io_uring upstream send still sources it until its CQE drains).
    if (h2->pending_stream != 0 || h2->async_stream != 0 || conn->h2_proxy_synth_quarantined) {
        h2_emit_status(d, stream_id, 503);
        return false;
    }
    // Only JIT handlers consume the synthesized HTTP/1 request. Static / proxy /
    // default deferrals just count DATA octets and validate Content-Length, so
    // they never serialize the header list — that avoids a spurious 400 when a
    // large-but-legal h2 header block exceeds the HTTP/1 synth cap.
    i64 synth_len = 0;
    if (action == RouteAction::JitHandler) {
        synth_len =
            h2_synth_h1_request(headers, nheaders, h2->pending_synth, Http2Conn::kBodySynthCap);
        if (synth_len == 0) {
            h2_emit_status(d, stream_id, 400);
            return false;
        }
    }
    h2->pending_body_start = synth_len;
    h2->pending_synth_len = synth_len;
    h2->pending_body_len = 0;
    h2->pending_content_length = req.content_length;
    h2->pending_has_content_length = req.has_content_length;
    h2->pending_buffer_body = buffer_body;
    h2->pending_request_forwardable =
        action == RouteAction::JitHandler && h2_proxy_request_forwardable(headers, nheaders);
    h2->pending_prepared_forward = false;
    h2->pending_overflow = false;
    h2->pending_route_config = PinnedConfigSlot::borrowed(route_config);
    h2->pending_route_ref =
        (route_config != nullptr && route != nullptr) ? route_config->route_ref_of(route) : 0;
    h2->pending_route_action = action;
    h2->pending_static_status = static_status;
    h2->pending_load_balance = {};
    h2->pending_forward_upstream_id = 0;
    h2->pending_jit_fn = route ? route->fn : nullptr;
    // Snapshot route params for the deferred handler. Only JIT handlers consume
    // params, and only they build the synthesized request; re-anchor each param
    // value into pending_synth (stable) rather than the matcher's hdr_scratch
    // source, which the next decoded header block reuses. Param values are
    // substrings of the raw :path, which h2_synth_h1_request copied verbatim into
    // pending_synth right after "METHOD ".
    const i64 stored = action == RouteAction::JitHandler
                           ? h2_reanchor_route_params(headers,
                                                      nheaders,
                                                      params,
                                                      param_count,
                                                      h2->pending_synth,
                                                      h2->pending_route_params)
                           : 0;
    h2->pending_route_param_count = range_int{stored}
                                        .max(range_constant<0>())
                                        .min(range_constant<kMaxRouteParams>())
                                        .to<decltype(h2->pending_route_param_count)>();
    h2->pending_stream = stream_id;
    h2->pending_is_head = req.method == HttpMethod::HEAD;
    h2->pending_compress = H2CompressSnapshot::from(
        conn->active_compress, conn->negotiated_encoding, conn->negotiated_identity_acceptable);
    return true;
}

// A body-agnostic handler has already run and selected Forward, but the peer
// left its request stream open. Preserve the prepared request and drain/count
// DATA exactly once: a non-empty body is rejected, while an empty END_STREAM can
// still use the existing no-body proxy path without invoking the handler twice.
template <typename Loop>
[[nodiscard]] bool h2_defer_prepared_forward(H2Dispatch<Loop>& d,
                                             Http2WireStreamId stream_id,
                                             const ParsedRequest& req,
                                             const RouteConfig* cfg,
                                             u16 upstream_id,
                                             const u8* synth,
                                             i64 synth_len,
                                             bool replace_owned_async = false) {
    range_int<0, range_constant<Http2Conn::kBodySynthCap>().value() + 1> length;
    if (!length.try_set(synth_len)) return false;
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return false;
    const bool async_conflict =
        h2->async_stream != 0 && (!replace_owned_async || h2->async_stream != stream_id);
    if (h2->pending_stream != 0 || async_conflict || conn->h2_proxy_synth_quarantined) return false;
    for (::safecpp::range_int<0> i; i < length.value(); ++i)
        h2->pending_synth[i.index()] = synth[i.index()];
    h2->pending_stream = stream_id;
    h2->pending_is_head = req.method == HttpMethod::HEAD;
    h2->pending_body_start = synth_len;
    h2->pending_synth_len = synth_len;
    h2->pending_body_len = 0;
    h2->pending_content_length = req.content_length;
    h2->pending_has_content_length = req.has_content_length;
    h2->pending_buffer_body = false;
    h2->pending_request_forwardable = true;
    h2->pending_prepared_forward = true;
    h2->pending_overflow = false;
    h2->pending_route_config = PinnedConfigSlot::borrowed(cfg);
    h2->pending_route_ref = 0;
    h2->pending_route_action = RouteAction::JitHandler;
    h2->pending_static_status = 200;
    h2->pending_load_balance = conn->forward_load_balance;
    h2->pending_forward_upstream_id = upstream_id;
    h2->pending_jit_fn = nullptr;
    h2->pending_route_param_count = 0;
    return true;
}

// Serialize a handler's ReturnStatus outcome — status, plus an optional body and
// custom header set materialized from the route config — as the stream's HTTP/2
// response. Shared by the immediate and async-resume paths.
template <typename Loop>
void h2_emit_outcome(H2Dispatch<Loop>& d,
                     Http2WireStreamId stream_id,
                     const JitDispatchOutcome& o,
                     const RouteConfig* cfg,
                     bool is_head) {
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return;
    struct JsonArenaRelease {
        Connection* conn;
        bool enabled;
        ~JsonArenaRelease() {
            if (enabled) h2_release_completed_jit_json(*conn);
        }
    } json_release{conn, true};
    const auto& hash = conn->forward_load_balance;
    if (hash.policy == LoadBalancePolicy::ConsistentHash && hash.hash_status != 1 &&
        hash.hash_grpc) {
        const hpack::Header headers[] = {
            {{"content-type", 12}, {"application/grpc", 16}},
            {{"grpc-status", 11}, hash.hash_status == 400 ? Str{"3", 1} : Str{"14", 2}}};
        h2_emit_response(d, stream_id, 200, headers, 2, nullptr, 0);
        return;
    }
    const u8* body = nullptr;
    u32 body_len = 0;
    if (o.response_body_idx == 0xffffu) {
        if (!conn->jit_response_body_valid) {
            h2_emit_status(d, stream_id, 500);
            return;
        }
        body = reinterpret_cast<const u8*>(conn->jit_response_body.ptr);
        if (!conn->jit_response_body.len.to(&body_len)) {
            h2_emit_status(d, stream_id, 500);
            return;
        }
    }
    if (o.response_body_idx != 0 && cfg != nullptr &&
        o.response_body_idx <= cfg->response_body_count) {
        const auto& b = cfg->response_bodies[(range_int{o.response_body_idx} - range_constant<1>())
                                                 .max(range_constant<0>())
                                                 .index()];
        body = reinterpret_cast<const u8*>(b.data);
        body_len = b.len;
    }
    constexpr i64 kMaxEffectiveHeaders = (range_constant<RouteConfig::kMaxHeadersPerSet>() +
                                          range_constant<Connection::kMaxRespHeaderMutations>())
                                             .value();
    hpack::Header hdrs[kMaxEffectiveHeaders];
    range_int<0, kMaxEffectiveHeaders + 1> nhdrs;
    auto append_header = [&](Str name, Str value) {
        range_int<0, kMaxEffectiveHeaders> slot;
        if (!slot.try_set(nhdrs.value())) return false;
        hdrs[slot.index()].name = name;
        hdrs[slot.index()].value = value;
        nhdrs = slot + range_constant<1>();
        return true;
    };
    if (o.response_headers_idx != 0 && cfg != nullptr &&
        o.response_headers_idx <= cfg->response_header_set_count) {
        const auto& ref =
            cfg->response_header_sets[(range_int{o.response_headers_idx} - range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()];
        for (::safecpp::range_int<0, 65536> i{}; i.to<::safecpp::u16>() < ref.count; ++i) {
            const auto key_index =
                (range_int{ref.offset} + range_int{i.to<::safecpp::u16>()}).index();
            const char* kn = cfg->header_keys[key_index].data;
            const u32 kl = cfg->header_keys[key_index].len;
            // Connection-specific fields are prohibited in HTTP/2 (RFC 7540
            // §8.1.2.2) and make compliant clients treat the response as malformed.
            // validate_response_header only reserves Connection/Transfer-Encoding/
            // Content-Length, so keep-alive/proxy-connection/upgrade/te can still
            // reach here from a route's response(headers:) set — drop them.
            if (h2_is_prohibited_response_header(kn, kl)) continue;
            if (!append_header(
                    {kn, kl},
                    {cfg->header_values[key_index].data, cfg->header_values[key_index].len})) {
                h2_emit_status(d, stream_id, 500);
                return;
            }
        }
    }
    const i64 mutation_count = conn->resp_header_mutation_count;
    if (conn->resp_header_mutation_overflow ||
        mutation_count > range_constant<Connection::kMaxRespHeaderMutations>().value()) {
        h2_emit_status(d, stream_id, 500);
        return;
    }
    for (range_int<0, Connection::kMaxRespHeaderMutations> mi; mi.value() < mutation_count;) {
        const auto& mutation = conn->resp_header_mutations[mi.index()];
        const bool remove = mutation.mode == Connection::RespHeaderMutationMode::Remove;
        if (validate_response_header(mutation.name.ptr,
                                     mutation.name.len,
                                     remove ? "" : mutation.value.ptr,
                                     remove ? StrLength{} : mutation.value.len) !=
            HttpHeaderValidation::Ok) {
            h2_emit_status(d, stream_id, 500);
            return;
        }
        if (mutation.mode != Connection::RespHeaderMutationMode::Add) {
            const auto previous = nhdrs;
            nhdrs = {};
            for (range_int<0, kMaxEffectiveHeaders> i; i.value() < previous.value();) {
                const auto& header = i.at(hdrs);
                const bool matched = http_header_name_eq_ci(header.name.ptr,
                                                            header.name.len.value(),
                                                            mutation.name.ptr,
                                                            mutation.name.len.value());
                if (!matched && !append_header(header.name, header.value)) {
                    h2_emit_status(d, stream_id, 500);
                    return;
                }
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
        }
        if (!remove &&
            !h2_is_prohibited_response_header(mutation.name.ptr, mutation.name.len.value()) &&
            !append_header(mutation.name, mutation.value)) {
            h2_emit_status(d, stream_id, 500);
            return;
        }
        if (!mi.try_set((mi + range_constant<1>()).value())) break;
    }
    // Statuses that cannot carry a representation body are serialized without
    // one over HTTP/2 too, matching the ordinary HTTP/1 formatter.
    const bool bodyless_status =
        o.status_code < 200 || o.status_code == 204 || o.status_code == 205 || o.status_code == 304;
    if (body_len != 0 && !bodyless_status) {
        auto emit_h2_head = [&](const hpack::Header* h, i64 nh, i64 clen) {
            hpack::Encoder staged = d.owned_hpack_pending ? d.owned_hpack_after : h2->hpack_enc;
            H2WriteWindow window;
            if (!window.open(d.resp_cap(), d.resp_len)) {
                d.overflow = true;
                return;
            }
            const i64 n = http2_write_head_response_headers(d.resp() + d.resp_len,
                                                            window.room.value(),
                                                            staged,
                                                            stream_id,
                                                            o.status_code,
                                                            h,
                                                            nh,
                                                            clen);
            if (n == 0 || !window.commit(n, &d.resp_len)) {
                if (d.resp_len != 0)
                    d.overflow = true;
                else
                    h2_emit_status(d, stream_id, 500);
                return;
            }
            if (d.owned_hpack_pending)
                d.owned_hpack_after = staged;
            else
                h2->hpack_enc = staged;
            h2_close_stream(h2, stream_id);
        };

        constexpr i64 kMaxCompOutHeaders =
            (range_constant<kMaxEffectiveHeaders>() + range_constant<2>()).value();
        hpack::Header out_hdrs[kMaxCompOutHeaders];
        const hpack::Header* emit_hdrs = hdrs;
        i64 emit_nhdrs = nhdrs.value();

        if (conn->active_compress.enabled() && body != nullptr) {
            const HttpCompressPolicy policy = conn->active_compress.to_policy();
            HttpResponseCompressMeta meta{};
            meta.status_code = range_int{o.status_code}.value();
            meta.is_head_request = false;
            meta.has_content_length = true;
            meta.content_length = range_int{body_len}.value();
            bool has_ct = false;
            bool has_vary_ae = false;
            i64 etag_idx = -1;
            for (range_int<0, kMaxEffectiveHeaders> i{}; i.value() < nhdrs.value();) {
                const auto& h = i.at(hdrs);
                if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "content-type", 12)) {
                    meta.content_type = h.value;
                    has_ct = true;
                } else if (http_header_name_eq_ci(
                               h.name.ptr, h.name.len.value(), "content-encoding", 16)) {
                    if (meta.content_encoding.empty() ||
                        !http_header_name_eq_ci(h.value.ptr, h.value.len.value(), "identity", 8)) {
                        meta.content_encoding = h.value;
                    }
                } else if (http_header_name_eq_ci(
                               h.name.ptr, h.name.len.value(), "cache-control", 13)) {
                    if (http_cache_control_has_no_transform(h.value)) {
                        meta.has_no_transform = true;
                    }
                } else if (http_header_name_eq_ci(
                               h.name.ptr, h.name.len.value(), "content-range", 13)) {
                    meta.content_range = h.value;
                } else if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "vary", 4)) {
                    if (http_vary_covers_accept_encoding(h.value)) {
                        has_vary_ae = true;
                    }
                } else if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "etag", 4)) {
                    etag_idx = i.value();
                }
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            if (!has_ct) meta.content_type = lit_str("text/plain");
            if (http_should_compress_response(meta, policy)) {
                auto emit_not_acceptable = [&]() {
                    const hpack::Header na_hdrs[1] = {
                        {lit_str("vary"), lit_str("accept-encoding")}};
                    h2_emit_response(d, stream_id, 406, na_hdrs, 1, nullptr, 0);
                };
                if (conn->negotiated_encoding == HttpEncoding::NotAcceptable) {
                    emit_not_acceptable();
                    return;
                }
                constexpr i64 kMaxH2CompIn = 65536;
                constexpr i64 kMaxH2CompOut = SlicePool::kSliceSize;
                char weak_etag[256];
                i64 weak_etag_len = 0;
                bool etag_ok = true;
                if (etag_idx >= 0) {
                    range_int<0, kMaxEffectiveHeaders> etag_slot;
                    if (!etag_slot.try_set(etag_idx)) {
                        etag_ok = false;
                    } else {
                        etag_ok =
                            http_compress_weaken_etag(etag_slot.at(hdrs).value,
                                                      weak_etag,
                                                      range_constant<sizeof(weak_etag)>().value(),
                                                      &weak_etag_len);
                    }
                }
                if (etag_ok && conn->negotiated_encoding != HttpEncoding::Identity &&
                    conn->json_arena.backend.pool != nullptr &&
                    range_int{body_len}.value() <= kMaxH2CompIn) {
                    u8 comp_buf[kMaxH2CompOut];
                    i64 comp_len = 0;
                    const bool require_smaller = conn->negotiated_identity_acceptable;
                    if (http_compress_oneshot(*conn->json_arena.backend.pool,
                                              conn->negotiated_encoding,
                                              policy,
                                              body,
                                              range_int{body_len}.value(),
                                              comp_buf,
                                              kMaxH2CompOut,
                                              &comp_len,
                                              require_smaller) &&
                        comp_len > 0) {
                        range_int<0, kMaxCompOutHeaders + 1> out_n{};
                        for (range_int<0, kMaxEffectiveHeaders> i{};
                             i.value() < nhdrs.value() && out_n.value() < kMaxCompOutHeaders;) {
                            range_int<0, kMaxCompOutHeaders> dst_slot;
                            if (!dst_slot.try_set(out_n.value())) break;
                            dst_slot.at(out_hdrs) = i.at(hdrs);
                            if (i.value() == etag_idx) {
                                dst_slot.at(out_hdrs).value = Str(weak_etag, weak_etag_len);
                            }
                            if (!out_n.try_set((out_n + range_constant<1>()).value())) break;
                            if (!i.try_set((i + range_constant<1>()).value())) break;
                        }
                        if (out_n.value() < kMaxCompOutHeaders) {
                            range_int<0, kMaxCompOutHeaders> dst_slot;
                            if (dst_slot.try_set(out_n.value())) {
                                dst_slot.at(out_hdrs) = {
                                    lit_str("content-encoding"),
                                    http_encoding_token(conn->negotiated_encoding)};
                                if (!out_n.try_set((out_n + range_constant<1>()).value())) {
                                    h2_emit_status(d, stream_id, 500);
                                    return;
                                }
                            }
                        }
                        if (!has_vary_ae && out_n.value() < kMaxCompOutHeaders) {
                            range_int<0, kMaxCompOutHeaders> dst_slot;
                            if (dst_slot.try_set(out_n.value())) {
                                dst_slot.at(out_hdrs) = {lit_str("vary"),
                                                         lit_str("accept-encoding")};
                                if (!out_n.try_set((out_n + range_constant<1>()).value())) {
                                    h2_emit_status(d, stream_id, 500);
                                    return;
                                }
                            }
                        }
                        if (is_head) {
                            emit_h2_head(out_hdrs, out_n.value(), comp_len);
                            return;
                        }
                        if (!h2_stage_owned_response(d,
                                                     stream_id,
                                                     o.status_code,
                                                     out_hdrs,
                                                     out_n.value(),
                                                     comp_buf,
                                                     comp_len,
                                                     H2OutboundBodySource::JitDynamic,
                                                     cfg)) {
                            if (!d.overflow) h2_emit_status(d, stream_id, 500);
                        }
                        return;
                    }
                }
                if (!conn->negotiated_identity_acceptable) {
                    emit_not_acceptable();
                    return;
                }
                // Eligible negotiable response fell back to identity (uncompressed):
                // still emit Vary: Accept-Encoding if not already covered.
                if (!has_vary_ae && nhdrs.value() < kMaxCompOutHeaders) {
                    range_int<0, kMaxCompOutHeaders + 1> out_n{};
                    for (range_int<0, kMaxEffectiveHeaders> i{};
                         i.value() < nhdrs.value() && out_n.value() < kMaxCompOutHeaders;) {
                        range_int<0, kMaxCompOutHeaders> dst_slot;
                        if (!dst_slot.try_set(out_n.value())) break;
                        dst_slot.at(out_hdrs) = i.at(hdrs);
                        if (!out_n.try_set((out_n + range_constant<1>()).value())) break;
                        if (!i.try_set((i + range_constant<1>()).value())) break;
                    }
                    if (out_n.value() < kMaxCompOutHeaders) {
                        range_int<0, kMaxCompOutHeaders> dst_slot;
                        if (dst_slot.try_set(out_n.value())) {
                            dst_slot.at(out_hdrs) = {lit_str("vary"), lit_str("accept-encoding")};
                            if (!out_n.try_set((out_n + range_constant<1>()).value())) {
                                h2_emit_status(d, stream_id, 500);
                                return;
                            }
                        }
                    }
                    emit_hdrs = out_hdrs;
                    emit_nhdrs = out_n.value();
                }
            }
        }
        if (is_head) {
            emit_h2_head(emit_hdrs, emit_nhdrs, range_int{body_len}.value());
            return;
        }
        if (!h2_stage_owned_response(d,
                                     stream_id,
                                     o.status_code,
                                     emit_hdrs,
                                     emit_nhdrs,
                                     body,
                                     body_len,
                                     o.response_body_idx == 0xffffu
                                         ? H2OutboundBodySource::JitDynamic
                                         : H2OutboundBodySource::RouteConfig,
                                     cfg)) {
            if (!d.overflow) h2_emit_status(d, stream_id, 500);
        }
    } else {
        h2_emit_response(d, stream_id, o.status_code, hdrs, nhdrs.value(), nullptr, 0);
    }
}

// An h2 stream going async (wait/proxy) must pin the RCU config epoch the same
// way the HTTP/1 request path does — otherwise a config hot-reload during the
// wait can free the RouteConfig/RouteEntry pinned in the async slot before the
// stream resumes. epoch_held is the "in epoch" marker close_conn also checks, so
// the pair stays balanced even on an abnormal close. A dedicated flag (not
// req_start_us) keeps the metrics requests_active count correct — the h2 path
// never called on_request_start, so it must not trigger the close-time
// decrement. Idempotent.
template <typename Loop>
void h2_async_epoch_enter(Loop* loop, Connection& conn) {
    if (!conn.epoch_held) {
        loop->epoch_enter();
        conn.epoch_held = true;
    }
}
template <typename Loop>
void h2_async_epoch_leave(Loop* loop, Connection& conn) {
    if (const Http2Conn* h2 = resolve_h2(loop, conn);
        h2 != nullptr &&
        (h2->async_stream != 0 || h2->pending_stream != 0 || h2->outbound_stream != 0 ||
         h2->queued_stream != 0 || h2->grpc.active != 0 || h2->grpc.upstream))
        return;
    if (conn.epoch_held) {
        loop->epoch_leave();
        conn.epoch_held = false;
    }
}

// Release the single async-suspend slot.
inline void h2_clear_async(Http2Conn& h2) {
    h2.async_stream = 0;
    h2.async_headers_received_us = 0;
    h2.async_is_head = false;
    h2.async_proxy_response_seen = false;
    h2.async_kind = H2AsyncKind::None;
    h2.async_cfg = PinnedConfigSlot::borrowed(nullptr);
    h2.async_synth_len = 0;
    h2.async_synth_sent = 0;
    h2.async_request_body_followed = false;
    h2.async_request_body_buffered_for_forward = false;
    h2.async_request_stream_open = false;
    h2.async_request_forwardable = false;
    h2.async_request_has_content_length = false;
    h2.async_request_content_length = 0;
    h2.async_timer_ms = 0;
    h2.async_fn = nullptr;
    h2.async_state = 0;
    h2.async_load_balance = {};
    h2.async_compress = H2CompressSnapshot::empty();
    h2.async_upstream_id = 0;
    h2.async_http_cache_ttl = 0;
    h2.async_http_cache_route = 0;
    h2.async_resp_len = 0;
}

// Copy a synthesized h1 request into pending_synth (the per-connection stable
// buffer) so it survives a suspension. Clamps to the buffer; a no-op when the
// source already is pending_synth (the deferred-body path). Returns the length.
[[nodiscard]] inline auto h2_stash_synth(Http2Conn& h2, const u8* synth, i64 synth_len) {
    const auto length = range_int{synth_len}
                            .max(range_constant<0>())
                            .min(range_constant<Http2Conn::kBodySynthCap>());
    if (synth != h2.pending_synth)
        for (::safecpp::range_int<0> i; i < length.value(); ++i)
            h2.pending_synth[i.index()] = synth[i.index()];
    return length;
}

// Park a timer-yielding handler's resume point on the connection's single async
// slot (the request bytes are copied into pending_synth so they survive the
// sleep). The precise yield timer is armed later by h2_arm_async_timer, after
// this batch's queued frames flush. Returns false when a stream is already
// suspended — one async wait at a time, mirroring pending_stream — so the caller
// answers 503.
template <typename Loop>
[[nodiscard]] bool h2_suspend_timer(H2Dispatch<Loop>& d,
                                    Http2WireStreamId stream_id,
                                    jit::HandlerFn fn,
                                    const JitDispatchOutcome& o,
                                    const RouteConfig* cfg,
                                    const u8* synth,
                                    i64 synth_len,
                                    bool request_body_followed,
                                    bool request_forwardable,
                                    bool is_head,
                                    const ParsedRequest* open_request = nullptr,
                                    bool body_buffered_for_forward = false) {
    range_int<0, UINT32_MAX + 1LL> length;
    if (!length.try_set(synth_len)) return false;
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return false;
    // Refuse if a stream is already suspended OR a body-reading request is deferred
    // — both reuse pending_synth, so a second would corrupt the first's bytes — OR
    // while pending_synth is quarantined behind a draining io_uring upstream send.
    if (h2->async_stream != 0 || h2->pending_stream != 0 || h2->grpc.active != 0 ||
        conn->h2_proxy_synth_quarantined)
        return false;
    auto* ctx = conn->jit_ctx();
    const i64 param_count = ctx->route_param_count;
    if (param_count > range_constant<kMaxRouteParams>().value()) return false;
    // Pin the config epoch BEFORE storing cfg/route — a backpressured flush of the
    // suspending batch could otherwise let a hot reload reclaim them while parked.
    h2_async_epoch_enter(d.loop, *conn);
    h2->async_synth_len = h2_stash_synth(*h2, synth, synth_len).to<decltype(h2->async_synth_len)>();
    // Immediate dispatch uses a stack synth. Preserve every request-backed
    // pointer retained across the yield, not just the raw request bytes.
    conn->reanchor_request_overrides(
        synth, length.to<decltype(h2->async_synth_len)>(), h2->pending_synth);
    conn->reanchor_response_mutations(
        synth, length.to<decltype(h2->async_synth_len)>(), h2->pending_synth);
    for (range_int<0, kMaxRouteParams> i; i.value() < param_count;) {
        auto& param = ctx->route_params[i.index()];
        auto& value = param.value;

        i64 offset = 0;
        if (value &&
            byte_span_offset_within(synth, length.value(), value, param.value_len, &offset))
            value = reinterpret_cast<const char*>(h2->pending_synth + offset);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    h2->async_stream = stream_id;
    if (auto* stream = h2->find_stream(stream_id))
        h2->async_headers_received_us = stream->headers_received_us;
    h2->async_is_head = is_head;
    h2->async_kind = H2AsyncKind::Timer;
    h2->async_cfg = PinnedConfigSlot::borrowed(cfg);
    h2->async_request_body_followed = request_body_followed;
    h2->async_request_body_buffered_for_forward = body_buffered_for_forward;
    h2->async_request_stream_open = open_request != nullptr;
    h2->async_request_forwardable = request_forwardable;
    h2->async_request_has_content_length =
        open_request != nullptr && open_request->has_content_length;
    h2->async_request_content_length = open_request != nullptr ? open_request->content_length : 0;
    h2->async_timer_ms = o.timer_ms;
    h2->async_fn = fn;
    h2->async_state = o.next_state;
    h2->async_compress = H2CompressSnapshot::from(
        conn->active_compress, conn->negotiated_encoding, conn->negotiated_identity_acceptable);
    return true;
}

// Park a proxy stream on the async slot: the synthesized h1 request is stashed in
// pending_synth to be forwarded upstream (then reused to accumulate the upstream
// response). The upstream connect is started later by h2_proxy_begin, after this
// batch flushes. Returns false when a stream is already suspended → caller 503s.
template <typename Loop>
[[nodiscard]] bool h2_suspend_proxy(H2Dispatch<Loop>& d,
                                    Http2WireStreamId stream_id,
                                    const RouteConfig* cfg,
                                    u16 upstream_id,
                                    const u8* synth,
                                    i64 synth_len,
                                    i64 cache_ttl = 0,
                                    i64 cache_route = 0) {
    range_int<0, UINT32_MAX + 1LL> length;
    range_int<0, UINT32_MAX + 1LL> ttl;
    range_int<0, UINT32_MAX + 1LL> route;
    if (!length.try_set(synth_len) || !ttl.try_set(cache_ttl) || !route.try_set(cache_route))
        return false;
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return false;
    // Refuse while another stream is suspended OR a body-reading request is
    // deferred — both reuse pending_synth (see h2_suspend_timer) — OR while
    // pending_synth is quarantined behind a draining io_uring upstream send.
    if (h2->async_stream != 0 || h2->pending_stream != 0 || h2->grpc.active != 0 ||
        conn->h2_proxy_synth_quarantined)
        return false;
    // Pin the config epoch before storing cfg/route (see h2_suspend_timer).
    h2_async_epoch_enter(d.loop, *conn);
    h2->async_synth_len = h2_stash_synth(*h2, synth, synth_len).to<decltype(h2->async_synth_len)>();
    h2->async_stream = stream_id;
    h2->async_is_head = false;
    h2->async_kind = H2AsyncKind::Proxy;
    h2->async_http_cache_ttl = ttl.to<decltype(h2->async_http_cache_ttl)>();
    h2->async_http_cache_route = route.to<decltype(h2->async_http_cache_route)>();
    h2->async_cfg = PinnedConfigSlot::borrowed(cfg);
    h2->async_load_balance = conn->forward_load_balance;
    h2->async_upstream_id = upstream_id;
    h2->async_resp_len = 0;
    return true;
}

// Cancels only the current stream's task on any terminal/failure exit. Another
// parked stream must not be affected by an unrelated stream's response/reset.
struct H2PasswordTaskGuard {
    PasswordGateway* gateway;
    u32 connection;
    u32 stream;
    bool retain = false;
    ~H2PasswordTaskGuard() {
        if (gateway && !retain) gateway->cancel_request(connection, password_h2_generation(stream));
    }
};

// Invoke a JIT handler given the assembled HTTP/1 request bytes (headers, plus
// body for POST), then serialize its response. A timer yield (wait(ms)) or
// forwarding outcome parks the stream for async continuation; event yields are
// not supported over h2 yet → 503.
template <typename Loop>
void h2_invoke_emit(H2Dispatch<Loop>& d,
                    Http2WireStreamId stream_id,
                    const RouteEntry* route,
                    const RouteParam* params,
                    i64 param_count,
                    const RouteConfig* cfg,
                    const u8* synth,
                    i64 synth_len,
                    bool request_body_followed,
                    bool request_forwardable,
                    bool is_head = false,
                    const ParsedRequest* open_request = nullptr,
                    bool body_buffered_for_forward = false,
                    bool grpc_web = false,
                    i64 grpc_web_body_len = 0,
                    bool grpc_json = false) {
    range_int<0, UINT32_MAX + 1LL> bounded_synth;
    if (!bounded_synth.try_set(synth_len)) {
        h2_emit_status(d, stream_id, 500);
        return;
    }
    range_int<0, range_constant<kMaxRouteParams>().value() + 1> bounded_count;
    if (!bounded_count.try_set(param_count)) {
        h2_emit_status(d, stream_id, 500);
        return;
    }
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return;
    auto* passwords = request_password_gateway(d.loop);
    if (passwords && h2->async_stream != 0 && h2->async_stream != stream_id) {
        h2_emit_status(d, stream_id, 503);
        return;
    }
    H2PasswordTaskGuard password_task{passwords, conn->id, stream_id};
    const i64 lease_mark = conn->gauge_lease_count;
    bool retain_leases = false;
    struct LeaseLifetime {
        Connection* conn;
        i64 mark;
        i64 stream_id;
        bool* retain;
        bool tagged = false;
        void tag() {
            if (tagged) return;
            tagged = true;
            conn->tag_gauge_leases_since(mark, stream_id);
        }
        ~LeaseLifetime() {
            if (!*retain) {
                tag();
                conn->release_gauge_leases_for_stream(stream_id);
            }
        }
    } lease_lifetime{conn, lease_mark, stream_id, &retain_leases};
    bool retain_json = false;
    struct JsonLifetime {
        Connection* conn;
        bool* retain;
        ~JsonLifetime() {
            if (!*retain) h2_release_completed_jit_json(*conn);
        }
    } json_lifetime{conn, &retain_json};
    if (route_requires_response_read_timeout_preflight_close(route, cfg)) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    conn->forward_load_balance = {};
    conn->json_arena.destroy();
    conn->jit_response_body = {};
    conn->jit_response_body_valid = false;
    auto* ctx = conn->reset_jit_ctx();
    conn->resp_header_mutation_pending_count = 0;
    conn->resp_header_mutation_pending_overflow = false;
    conn->resp_header_mutation_count = 0;
    conn->resp_header_mutation_overflow = false;
    if (conn->response_header_buf.valid()) conn->response_header_buf.reset();
    ctx->state = 0;
    ctx->resume_event_kind = std::to_underlying(jit::YieldKind::Timer);
    ctx->resume_event_result = 0;
    ctx->route_param_count = bounded_count.to<decltype(ctx->route_param_count)>();
    if (param_count != 0)
        __builtin_memcpy(
            ctx->route_params, params, bounded_count.scaled_by<sizeof(RouteParam)>().to_u64());

    JitDispatchOutcome kOutcome = invoke_jit_handler_h2(route->fn,
                                                        conn,
                                                        *ctx,
                                                        synth,
                                                        bounded_synth.value(),
                                                        /*arena=*/nullptr,
                                                        d.loop,
                                                        stream_id);
    lease_lifetime.tag();
    if (kOutcome.kind == JitDispatchOutcome::Kind::Forward) {
        if (kOutcome.policy_bundle_id != 0) {
            if (cfg == nullptr || !cfg->policy_bundle_id_is_valid(kOutcome.policy_bundle_id)) {
                d.close_after_process = true;
                return;
            }
            kOutcome.response_read_timeout_seconds =
                cfg->policy_bundles[(range_int{kOutcome.policy_bundle_id} - range_constant<1>())
                                        .max(range_constant<0>())
                                        .index()]
                    .response_read_timeout_seconds;
        }
        if (kOutcome.response_read_timeout_seconds != 0) {
            d.close_after_process = true;
            return;
        }
    }
    if (conn->target_transform_recorded &&
        (kOutcome.kind != JitDispatchOutcome::Kind::Forward || cfg == nullptr ||
         !cfg->target_transform_id_is_valid(conn->target_transform_id) ||
         cfg->target_transforms[::rut::one_based_index(conn->target_transform_id)].mode ==
             ForwardTargetTransformMode::CleanPrefix)) {
        h2_emit_status(d, stream_id, 400);
        return;
    }
    if (kOutcome.kind == JitDispatchOutcome::Kind::Redirect) {
        // Redirect serialization is deliberately unavailable in this
        // increment. Validate the pinned table reference, then reject before
        // creating any H2 proxy/async state or upstream work.
        if (cfg == nullptr || !cfg->redirect_policy_id_is_valid(kOutcome.redirect_policy_id)) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        h2_emit_status(d, stream_id, 400);
        return;
    }
    if (grpc_web && kOutcome.kind == JitDispatchOutcome::Kind::TimerYield) {
        h2_emit_status(d, stream_id, 400);
        return;
    }
    if (kOutcome.kind == JitDispatchOutcome::Kind::TimerYield) {
        if (!h2_suspend_timer(d,
                              stream_id,
                              route->fn,
                              kOutcome,
                              cfg,
                              synth,
                              synth_len,
                              request_body_followed,
                              request_forwardable,
                              is_head,
                              open_request,
                              body_buffered_for_forward))
            h2_emit_status(d, stream_id, 503);  // a stream is already suspended
        else {
            retain_json = true;
            retain_leases = true;
            password_task.retain = true;
        }
        return;
    }
    if (kOutcome.kind == JitDispatchOutcome::Kind::Forward) {
        if (conn->req_path_overridden && !forward_target_valid(conn->req_path_override)) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        // Failure-policy serialization is not implemented in the H2 path;
        // never reinterpret a bundle as transparent forwarding.
        if (kOutcome.policy_bundle_id != 0) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        if (kOutcome.response_policy_id != 0 &&
            (cfg == nullptr || !cfg->response_policy_id_is_valid(kOutcome.response_policy_id) ||
             conn->resp_header_mutation_count != 0 ||
             conn->resp_header_mutation_pending_count != 0 ||
             conn->resp_header_mutation_pending_overflow || conn->resp_header_mutation_overflow)) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        // Response serialization is not implemented yet. Never silently
        // downgrade a valid non-zero policy to transparent forwarding.
        if (kOutcome.response_policy_id != 0) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        if (kOutcome.request_policy_id != 0) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        if (request_body_followed && open_request == nullptr && !body_buffered_for_forward) {
            h2_emit_status(d, stream_id, 503);
            return;
        }
        if (!request_forwardable) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        if (grpc_web) {
            if (conn->req_path_overridden || conn->req_body_overridden ||
                conn->req_body_override_failed || conn->target_transform_recorded ||
                conn->req_header_override_count != 0 || conn->req_header_override_overflow ||
                conn->resp_header_mutation_count != 0 || conn->resp_header_mutation_overflow ||
                conn->resp_header_mutation_pending_count != 0 ||
                conn->resp_header_mutation_pending_overflow || cfg == nullptr ||
                cfg->host_scope_count != 0 || kOutcome.upstream_id >= cfg->upstream_count ||
                !cfg->upstreams[kOutcome.upstream_id].http2 ||
                cfg->upstreams[kOutcome.upstream_id].tls.enabled ||
                cfg->upstreams[kOutcome.upstream_id].addr_count != 1 || grpc_web_body_len < 0 ||
                grpc_web_body_len > synth_len) {
                h2_emit_status(d, stream_id, 400);
                return;
            }
            range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> body_length;
            if (!body_length.try_set(grpc_web_body_len)) {
                h2_emit_status(d, stream_id, 400);
                return;
            }
            const auto body_start = bounded_synth - body_length;
            range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> start;
            if (!start.try_set(body_start.value())) {
                h2_emit_status(d, stream_id, 400);
                return;
            }
            u8 json_frame[kGrpcJsonMaxFrame];
            const u8* body = synth + start.index();
            i64 body_len = grpc_web_body_len;
            if (grpc_json) {
                const auto result = grpc_json_encode_request(
                    body, body_len, json_frame, sizeof(json_frame), &body_len);
                if (result != GrpcJsonError::None) {
                    h2_emit_status(d, stream_id, result == GrpcJsonError::Oversized ? 413 : 400);
                    return;
                }
                body = json_frame;
            } else {
                GrpcWebFrame frame;
                const auto result = grpc_web_parse_request(body, body_len, &frame);
                if (result != GrpcWebError::None) {
                    h2_emit_status(d,
                                   stream_id,
                                   result == GrpcWebError::Oversized    ? 413
                                   : result == GrpcWebError::Compressed ? 415
                                                                        : 400);
                    return;
                }
            }
            if (!grpc_web_start_synth(d,
                                      stream_id,
                                      cfg,
                                      kOutcome.upstream_id,
                                      synth,
                                      synth_len,
                                      body,
                                      body_len,
                                      grpc_json))
                h2_emit_status(d, stream_id, h2_forward_failure_status(*h2, stream_id));
            else
                retain_leases = true;
            return;
        }
        const bool stable = conn->resp_header_mutation_count == 0 ||
                            (d.loop->alloc_response_header_buf(*conn) &&
                             conn->stabilize_response_mutations(
                                 synth, bounded_synth.to<decltype(Http2Conn::async_synth_len)>()));
        u8 forward_synth[Http2Conn::kBodySynthCap];
        i64 forward_len = 0;
        const bool prepared =
            stable &&
            h2_prepare_forward_request(*conn,
                                       synth,
                                       bounded_synth.to<decltype(Http2Conn::async_synth_len)>(),
                                       forward_synth,
                                       sizeof(forward_synth),
                                       &forward_len,
                                       cfg);
        if (!prepared) {
            h2_emit_status(d, stream_id, 500);
            return;
        }
        if (cfg == nullptr || kOutcome.upstream_id >= cfg->upstream_count) {
            h2_emit_status(d, stream_id, 503);
            return;
        }
        if (cfg->upstreams[kOutcome.upstream_id].http2 ||
            (h2->find_stream(stream_id) && h2->find_stream(stream_id)->websocket)) {
            if (!grpc_start_synth(d,
                                  stream_id,
                                  cfg,
                                  kOutcome.upstream_id,
                                  forward_synth,
                                  forward_len,
                                  !request_body_followed))
                h2_emit_status(d, stream_id, h2_forward_failure_status(*h2, stream_id));
            else
                retain_leases = true;
            return;
        }
        const bool parked =
            open_request != nullptr
                ? h2_defer_prepared_forward(d,
                                            stream_id,
                                            *open_request,
                                            cfg,
                                            kOutcome.upstream_id,
                                            forward_synth,
                                            forward_len)
                : h2_suspend_proxy(
                      d, stream_id, cfg, kOutcome.upstream_id, forward_synth, forward_len);
        if (!parked)
            h2_emit_status(d, stream_id, 503);
        else {
            retain_leases = true;
            const u32 ttl = route ? route->http_cache_ttl : 0;
            range_int<0, __int128_t{UINT32_MAX} + 1> route_index;
            if (route && !route_index.try_set(route - cfg->routes)) route_index = {};
            if (h2->pending_stream == stream_id) {
                h2->pending_http_cache_ttl = ttl;
                h2->pending_http_cache_route =
                    route_index.to<decltype(h2->pending_http_cache_route)>();
            } else {
                h2->async_http_cache_ttl = ttl;
                h2->async_http_cache_route = route_index.to<decltype(h2->async_http_cache_route)>();
            }
        }
        return;
    }
    if (kOutcome.kind != JitDispatchOutcome::Kind::ReturnStatus) {
        h2_emit_status(d, stream_id, 503);  // forward/event-yield over h2: follow-up
        return;
    }
    // gRPC requests with a declared length must still be streamed into the
    // exchange immediately when the handler chooses Forward.  A local response
    // has no upstream side effect, so park its already-computed outcome until
    // END_STREAM validates the length.
    if (open_request != nullptr && open_request->has_content_length &&
        grpc_request(*open_request)) {
        if (h2_park_local_outcome(
                d, stream_id, kOutcome, cfg, is_head, open_request->content_length)) {
            retain_json = true;
            retain_leases = true;
        } else {
            h2_emit_status(d, stream_id, 503);
        }
        return;
    }
    h2_emit_outcome(d, stream_id, kOutcome, cfg, is_head);
}

// A deferred stream is complete. If the matched handler reads req.body,
// pending_synth holds headers plus DATA; otherwise it holds only headers and
// pending_body_len is used for Content-Length validation.
template <typename Loop>
void h2_finish_body(H2Dispatch<Loop>& d, Http2WireStreamId stream_id) {
    if (d.close_after_process) return;
    Connection* conn = d.conn();
    Http2Conn* h2 = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2) return;
    if (h2->pending_overflow) {
        const bool kBuffered = h2->pending_buffer_body;
        h2_clear_pending(*h2);
        conn->release_gauge_leases_for_stream(stream_id);
        h2_emit_status(d, stream_id, kBuffered ? 413 : 400);
        return;
    }
    // A client-supplied Content-Length must equal the actual DATA octet count,
    // for every deferred action — not just body-reading handlers.
    if (h2->pending_has_content_length && h2->pending_content_length != h2->pending_body_len) {
        h2_clear_pending(*h2);
        conn->release_gauge_leases_for_stream(stream_id);
        h2_emit_status(d, stream_id, 400);
        return;
    }

    if (h2->pending_local_outcome) {
        const u16 status = h2->pending_local_status;
        const u16 body_idx = h2->pending_local_body_idx;
        const u16 headers_idx = h2->pending_local_headers_idx;
        const bool is_head = h2->pending_local_is_head;
        const ForwardLoadBalance load_balance = h2->pending_load_balance;
        const H2CompressSnapshot saved_compress = h2->pending_compress;
        const RouteConfig* cfg = h2->pending_local_cfg.config_ptr();
        bool mutation_overflow =
            h2->pending_local_mutation_overflow ||
            h2->pending_local_mutation_count > Connection::kMaxRespHeaderMutations;
        const u8 saved_mutation_count = h2->pending_local_mutation_count;
        range_int<0, __int128_t{Connection::kMaxRespHeaderMutations} + 1> mutation_count;
        if (!mutation_overflow && !mutation_count.try_set(saved_mutation_count))
            RUT_TRAP("HTTP/2 pending mutation count exceeds capacity");
        using MutationExtent = range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1>;
        MutationExtent mutation_bytes;
        if (!mutation_bytes.try_set(h2->pending_local_mutation_bytes)) {
            mutation_overflow = true;
            mutation_count = {};
        }
        Http2Conn::PendingRespMutation mutations[Connection::kMaxRespHeaderMutations];
        for (range_int<0, Connection::kMaxRespHeaderMutations> i;
             i.value() < mutation_count.value();) {
            i.at(mutations) = i.at(h2->pending_local_mutations);
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        h2_clear_pending(*h2);
        conn->release_gauge_leases_for_stream(stream_id);
        // The parked outcome may own a dynamic JSON body; keep its arena alive
        // until h2_emit_outcome has staged the bytes.
        h2_reset_request_mutations(*conn, false);
        conn->forward_load_balance = load_balance;
        for (range_int<0, Connection::kMaxRespHeaderMutations> i;
             i.value() < mutation_count.value();) {
            const auto& saved = i.at(mutations);
            auto anchor = [&](auto start, auto length) -> const char* {
                MutationExtent offset;
                if (!offset.try_set_at_most(range_int{start}, mutation_bytes - range_int{length}))
                    return nullptr;
                range_int<0, Http2Conn::kBodySynthCap> slot;
                const u8* const data = slot.try_set(offset.value())
                                           ? h2->pending_synth + slot.index()
                                           : h2->pending_synth + offset.index();
                return reinterpret_cast<const char*>(data);
            };
            const char* const name = anchor(saved.name_offset, saved.name_len);
            const char* const value = anchor(saved.value_offset, saved.value_len);
            if (name == nullptr || value == nullptr) {
                mutation_overflow = true;
                break;
            }
            auto& dst = i.at(conn->resp_header_mutations);
            dst.name = {name, saved.name_len};
            dst.value = {value, saved.value_len};
            dst.mode = Connection::RespHeaderMutationMode{saved.mode};
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        conn->resp_header_mutation_count = mutation_overflow ? 0 : saved_mutation_count;
        conn->resp_header_mutation_overflow = mutation_overflow;
        JitDispatchOutcome outcome{};
        outcome.kind = JitDispatchOutcome::Kind::ReturnStatus;
        outcome.status_code = status;
        outcome.response_body_idx = body_idx;
        outcome.response_headers_idx = headers_idx;
        if (mutation_overflow)
            h2_emit_status(d, stream_id, 500);
        else {
            conn->active_compress = saved_compress.to_config();
            conn->negotiated_encoding = saved_compress.negotiated_encoding;
            conn->negotiated_identity_acceptable = saved_compress.identity_acceptable;
            h2_emit_outcome(d, stream_id, outcome, cfg, is_head);
        }
        h2_reset_request_mutations(*conn);
        return;
    }

    if (h2->pending_prepared_forward) {
        const i64 kBodyLen = h2->pending_body_len;
        range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> bounded_synth;
        if (!bounded_synth.try_set(h2->pending_synth_len)) {
            h2_clear_pending(*h2);
            conn->release_gauge_leases_for_stream(stream_id);
            h2_emit_status(d, stream_id, 503);
            return;
        }
        const auto kSynthLen = bounded_synth.to<decltype(HttpParser::header_end)>();
        const RouteConfig* cfg = h2->pending_route_config.config_ptr();
        conn->forward_load_balance = h2->pending_load_balance;
        const u16 kUpstreamId = h2->pending_forward_upstream_id;
        const u32 kCacheTtl = h2->pending_http_cache_ttl;
        const u32 kCacheRoute = h2->pending_http_cache_route;
        const u8* synth = h2->pending_synth;
        h2_clear_pending(*h2);
        if (kBodyLen != 0) {
            conn->release_gauge_leases_for_stream(stream_id);
            h2_emit_status(d, stream_id, 503);
            return;
        }
        if (!h2_suspend_proxy(
                d, stream_id, cfg, kUpstreamId, synth, kSynthLen, kCacheTtl, kCacheRoute)) {
            conn->release_gauge_leases_for_stream(stream_id);
            h2_emit_status(d, stream_id, 503);
        }
        return;
    }

    const RouteAction kAction = h2->pending_route_action;
    if (kAction != RouteAction::JitHandler) {
        // Static / default / proxy: respond from the decision made at HEADERS
        // time. No synthesized request was built for these.
        const u16 kStatus = (kAction == RouteAction::Proxy) ? 503 : h2->pending_static_status;
        h2_clear_pending(*h2);
        h2_emit_status(d, stream_id, kStatus);
        return;
    }

    // Body-reading handler whose client omitted Content-Length: inject the
    // observed body length so the HTTP/1-shaped parse exposes the DATA bytes.
    if (h2->pending_buffer_body && !h2->pending_has_content_length &&
        (h2->pending_body_len < 0 ||
         h2->pending_body_len > range_int{Http2Conn::kBodySynthCap}.template to<i64>() ||
         h2->pending_body_len > range_int{UINT32_MAX}.template to<i64>())) {
        h2_clear_pending(*h2);
        h2_emit_status(d, stream_id, 413);
        return;
    }
    const u32 kBodyLen =
        range_int{h2->pending_body_len}.max(range_int(u32{0})).min(range_int(UINT32_MAX)).to<u32>();
    if (h2->pending_buffer_body && !h2->pending_has_content_length &&
        !h2_inject_content_length(h2->pending_synth,
                                  &h2->pending_synth_len,
                                  h2->pending_body_start,
                                  kBodyLen,
                                  Http2Conn::kBodySynthCap)) {
        h2_clear_pending(*h2);
        h2_emit_status(d, stream_id, 413);
        return;
    }

    range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1> bounded_synth;
    if (!bounded_synth.try_set(h2->pending_synth_len)) {
        h2_clear_pending(*h2);
        h2_emit_status(d, stream_id, 413);
        return;
    }
    const auto kLen = bounded_synth.to<decltype(HttpParser::header_end)>();
    const u8* synth = h2->pending_synth;
    const RouteConfig* cfg = h2->pending_route_config.config_ptr();
    const bool kIsHead = h2->pending_is_head;
    const RouteEntry* route = h2->resolve_pending_route();
    const jit::HandlerFn kJitFn = h2->pending_jit_fn;
    const bool kGrpcWeb = h2->pending_grpc_web;
    const bool kGrpcJson = h2->pending_grpc_json;
    const i64 kGrpcWebBodyLen = h2->pending_body_len;
    const bool kBufferedForForward =
        kGrpcWeb || (route && route->h2_buffer_forward_body && h2->pending_buffer_body);
    const bool kRequestBodyFollowed = h2->pending_body_len != 0;
    const bool kRequestForwardable = h2->pending_request_forwardable;
    const H2CompressSnapshot kPendingCompress = h2->pending_compress;
    const u32 kRouteParamCount = h2->pending_route_param_count;
    RouteParam route_params[kMaxRouteParams];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kRouteParamCount; ++i) {
        const H2RouteParam& p = h2->pending_route_params[i.index()];
        route_params[i.index()] = {p.name, p.name_len, p.value, p.value_len};
    }

    h2_clear_pending(*h2);  // clear before responding
    if (route == nullptr || kJitFn == nullptr) {
        h2_emit_status(d, stream_id, 500);
        return;
    }
    conn->active_compress = kPendingCompress.to_config();
    conn->negotiated_encoding = kPendingCompress.negotiated_encoding;
    conn->negotiated_identity_acceptable = kPendingCompress.identity_acceptable;
    // No rate-limit charge here: #131 pins the matched route/config at HEADERS
    // time (h2->pending_route*), so the deferred body dispatches to exactly the
    // route metered at HEADERS time — h2_dispatch_request charges body routes
    // there (a reload can't swap the route out from under the pinned dispatch).
    h2_invoke_emit(d,
                   stream_id,
                   route,
                   route_params,
                   kRouteParamCount,
                   cfg,
                   synth,
                   kLen,
                   kRequestBodyFollowed,
                   kRequestForwardable,
                   kIsHead,
                   nullptr,
                   kBufferedForForward,
                   kGrpcWeb,
                   kGrpcWebBodyLen,
                   kGrpcJson);
}

// Resolve a completed header block (END_HEADERS) to a response. end_stream is
// the HEADERS frame's flag — false means a request body (DATA frames) follows.
template <typename Loop>
void h2_dispatch_request(H2Dispatch<Loop>& d,
                         Http2WireStreamId stream_id,
                         const hpack::Header* headers,
                         i64 nheaders,
                         bool end_stream) {
    if (d.close_after_process) return;
    Connection* conn = d.conn();
    Http2Conn* h2_ptr = conn ? resolve_h2(d.loop, *conn) : nullptr;
    if (!conn || !h2_ptr) return;
    if (auto* stream = h2_ptr->find_stream(stream_id)) stream->headers_received_us = monotonic_us();
    const RouteConfig* config = conn->request_config.config_ptr();
    const bool has_exact_inventory =
        config != nullptr && config->has_exact_strict_local_response_inventory();
    const bool has_strict_inventory =
        has_exact_inventory ||
        (config != nullptr && config->has_non_exact_strict_local_response_inventory());
    // Public metadata integrity is global and precedes malformed-header 400,
    // firewall, or any frame publication. Exact H2 serialization is not yet an
    // admitted capability: a valid raw match closes with zero bytes below,
    // while an unambiguous nonmatch continues through the legacy selector.
    // Header parsing, mutation-log reset and these selectors are synchronous
    // and do not publish or invoke configuration callbacks before selection.
    const auto strict_view =
        RouteConfig::strict_local_response_view(has_strict_inventory ? config : nullptr);
    if (has_strict_inventory && !strict_view.valid_for(config)) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    // Slash-normalized exact selection is currently admitted only for H1,
    // where the strict parser supplies a checked full raw-target witness. H2
    // must not silently ignore this inventory or reinterpret it as Raw.
    if (has_exact_inventory &&
        strict_view.has_slash_normalized_exact_strict_local_response_inventory()) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    // A prepared Forward waiting to learn whether its open request stream is
    // actually empty owns both pending_synth and the connection mutation log.
    if (h2_ptr->pending_prepared_forward) {
        // Classify the new stream through a local request only.  In particular,
        // do not clear or consume the prepared stream's pending owner or the
        // connection-owned mutation log while deciding whether pre-route must
        // fence this method before the legacy prepared-forward 503.
        ParsedRequest pending_req{};
        const bool pending_headers_valid = h2_headers_to_request(headers, nheaders, &pending_req);
        if (pending_headers_valid) {
            const u8 pending_method_key = route_method_key(pending_req.method);
            if (strict_view.pre_route_policy_id(pending_method_key) != 0) {
                d.close_after_process = true;
                d.resp_len = 0;
                d.overflow = false;
                return;
            }
        }
        if (has_exact_inventory) {
            d.close_after_process = true;
            d.resp_len = 0;
            d.overflow = false;
            return;
        }
        if (pending_req.target_has_fragment ||
            (pending_req.method == HttpMethod::CONNECT && pending_req.path.len.value() != 0 &&
             pending_req.path.ptr[0] == '/')) {
            h2_emit_status(d, stream_id, 400);
            return;
        }
        h2_emit_status(d, stream_id, 503);
        return;
    }
    // The mutation logs are connection-owned. Clear them at every new request
    // boundary once no suspended proxy owns them; a later plain proxy stream must
    // never inherit a completed JIT stream's mutations.
    if (h2_ptr->async_stream == 0) h2_reset_request_mutations(*conn);
    ParsedRequest req{};
    Str protocol{};
    auto h2_admission = Http2AdmissionLedger::try_admit(headers, nheaders, &req, &protocol);
    if (!h2_admission) {
        const u8 kMethodKeyFail = route_method_key(req.method);
        const u16 kPreRouteFail = strict_view.pre_route_policy_id(kMethodKeyFail);
        if ((has_exact_inventory || kPreRouteFail != 0) && req.target_has_fragment) {
            d.close_after_process = true;
            d.resp_len = 0;
            d.overflow = false;
            return;
        }
        h2_emit_status(d, stream_id, 400);
        return;
    }
    bool incoming_web = false;
    bool grpc_web = false;
    bool grpc_json = false;
    if constexpr (requires { d.loop->grpc_json_path; }) {
        const char* configured = d.loop->grpc_json_path;
        bool exact_path = false;
        if (configured) {
            range_int<0, 1024> configured_len;
            while (configured_len < 1023 && configured[configured_len.index()] != '\0') {
                if (!configured_len.try_set((configured_len + range_constant<1>()).value())) break;
            }
            if (configured_len == 0 || configured[configured_len.index()] != '\0' ||
                configured[0] != '/') {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 400);
                return;
            }
            exact_path = req.path.ptr && req.path.len.value() == configured_len.value() &&
                         __builtin_memcmp(req.path.ptr, configured, configured_len.to_u64()) == 0;
            range_int<1, 1024> nonempty_len;
            if (!exact_path && nonempty_len.try_set(configured_len.value())) {
                const auto canonical_len = nonempty_len - range_constant<1>();
                if (req.path_canon.ptr && req.path_canon.len.value() == canonical_len.value() &&
                    __builtin_memcmp(req.path_canon.ptr, configured + 1, canonical_len.to_u64()) ==
                        0) {
                    h2_admission.dismiss();
                    h2_emit_status(d, stream_id, 400);
                    return;
                }
            }
        }
        if (exact_path) {
            bool valid_type = false, unsupported = false;
            range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> count, types;
            if (!count.try_set(nheaders)) {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 400);
                return;
            }
            for (range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> i; i < count.value();) {
                const auto& header = headers[i.index()];
                if (grpc_header_name(header.name, {"content-type", 12})) {
                    if (!types.try_set((types + range_constant<1>()).value())) unsupported = true;
                    if (grpc_header_name(header.value, {"application/json", 16})) valid_type = true;
                }
                if (grpc_header_name(header.name, {"grpc-encoding", 13}) ||
                    grpc_header_name(header.name, {"content-encoding", 16}) ||
                    grpc_header_name(header.name, {"grpc-timeout", 12}))
                    unsupported = true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            if (!valid_type || types != 1 || unsupported) {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 415);
                return;
            }
            if (req.method != HttpMethod::POST || end_stream) {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 400);
                return;
            }
            grpc_json = grpc_web = true;
        }
    }
    if constexpr (requires { d.loop->grpc_web_path; }) {
        const char* configured = d.loop->grpc_web_path;
        if (configured) {
            range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> header_count;
            if (!header_count.try_set(nheaders)) {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 400);
                return;
            }
            for (range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> i;
                 i < header_count.value();) {
                const auto& header = headers[i.index()];
                if (grpc_header_name(header.name, {"content-type", 12}) &&
                    header.value.len.value() >= 20 &&
                    http_header_name_eq_ci(header.value.ptr, 20, "application/grpc-web", 20))
                    incoming_web = true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
        }
        bool path_matches = false;
        if (configured && req.method == HttpMethod::POST && req.path.ptr) {
            range_int<0> i;
            bool matched = true;
            while (i < req.path.len.value()) {
                if (configured[i.index()] == '\0' ||
                    req.path.ptr[i.index()] != configured[i.index()]) {
                    matched = false;
                    break;
                }
                ++i;
            }
            path_matches = matched && configured[i.index()] == '\0';
        }
        if (path_matches) {
            bool web_type = false;
            bool unsupported = false;
            range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> count;
            if (!count.try_set(nheaders)) {
                h2_admission.dismiss();
                h2_emit_status(d, stream_id, 400);
                return;
            }
            range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> types;
            for (range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> i; i < count.value();) {
                const auto& header = headers[i.index()];
                if (grpc_header_name(header.name, {"content-type", 12})) {
                    if (!types.try_set((types + range_constant<1>()).value())) {
                        unsupported = true;
                        break;
                    }
                    if (grpc_web_content_type(header.value)) web_type = true;
                }
                if (grpc_header_name(header.name, {"grpc-encoding", 13}) ||
                    grpc_header_name(header.name, {"content-encoding", 16}) ||
                    grpc_header_name(header.name, {"grpc-timeout", 12}))
                    unsupported = true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
            if (incoming_web || !grpc_request(req)) {
                if (!web_type || types != 1 || unsupported) {
                    h2_admission.dismiss();
                    h2_emit_status(d, stream_id, 415);
                    return;
                }
                if (end_stream) {
                    h2_admission.dismiss();
                    h2_emit_status(d, stream_id, 400);
                    return;
                }
                grpc_web = true;
            }
        }
    }
    if (incoming_web && !grpc_web) {
        h2_admission.dismiss();
        h2_emit_status(d, stream_id, 415);
        return;
    }
    const bool kWebsocket = protocol.len.value() != 0;
    if (kWebsocket) {
        auto& h2 = *h2_ptr;
        if (!RUT_ENABLE_WEBSOCKET || !h2.our_settings.enable_connect_protocol || end_stream) {
            h2_admission.dismiss();
            h2_emit_status(d, stream_id, 400);
            return;
        }
        i64 offers = 0;
        const auto kResult = ws_prepare_h2_handshake(req, nullptr, 0, &offers);
        if (kResult != WsHandshakeRequestResult::Ready) {
            h2_admission.dismiss();
            if (kResult == WsHandshakeRequestResult::VersionRequired) {
                const hpack::Header kVersion{{"sec-websocket-version", 21}, {"13", 2}};
                h2_emit_response(d, stream_id, 426, &kVersion, 1, nullptr, 0);
            } else {
                h2_emit_status(d, stream_id, 400);
            }
            return;
        }
        if (auto* stream = h2.find_stream(stream_id)) stream->websocket = true;
    }
    const bool kIsHead = req.method == HttpMethod::HEAD;
    const u8 kMethodKey = route_method_key(req.method);
    const u16 pre_route_policy_id = strict_view.pre_route_policy_id(kMethodKey);
    const bool kOriginFormConnect = !kWebsocket && req.method == HttpMethod::CONNECT &&
                                    req.path.len.value() != 0 && req.path.ptr[0] == '/';
    if ((has_exact_inventory || pre_route_policy_id != 0) && kOriginFormConnect) {
        h2_admission.dismiss();
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    if (kOriginFormConnect) {
        h2_admission.dismiss();
        h2_emit_status(d, stream_id, 400);
        return;
    }
    if (end_stream && req.has_content_length && req.content_length != 0) {
        h2_admission.dismiss();
        h2_emit_status(d, stream_id, 400);
        return;
    }

    // Firewall gate — mirrors the HTTP/1 path (callbacks_impl.h checks
    // firewall_allows_peer before route matching and 403s). Without this an h2
    // client bypasses a deny/default-deny rule and can reach a protected upstream
    // via the proxy route; enforce it here for every h2 route, before dispatch.
    if (config && !config->firewall_allows_peer(conn->peer_addr, conn->peer_port)) {
        h2_admission.dismiss();
        h2_emit_status(d, stream_id, 403);
        return;
    }
    admit_http2_request_for_dispatch(h2_admission.transfer());
    if (!config) {
        if (!end_stream && req.has_content_length) {
            if (!h2_defer_until_data_end(d,
                                         stream_id,
                                         headers,
                                         nheaders,
                                         req,
                                         /*buffer_body=*/false,
                                         RouteAction::Static,
                                         /*route_config=*/nullptr,
                                         /*route=*/nullptr,
                                         /*params=*/nullptr,
                                         /*param_count=*/0,
                                         /*static_status=*/200))
                return;
            return;
        }
        h2_emit_status(d, stream_id, 200);  // route-less fallback (matches HTTP/1)
        return;
    }

    // Phase 1 has no H2 strict serializer. A concrete match is therefore a
    // protocol fail-close with no staged frame; an unambiguous nonmatch retains
    // the exact legacy route/unmatched behavior.
    if (pre_route_policy_id != 0) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    if (has_exact_inventory &&
        strict_view.match_exact_strict_local_response(req.path, kMethodKey) != 0) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }
    if (config->host_scope_count != 0 && !conn->capture_routing_host(req)) {
        h2_emit_status(d, stream_id, 400);
        return;
    }
    RouteParam params[kMaxRouteParams]{};
    u32 param_count = 0;
    const RouteEntry* route = config->match_canonical(
        req.path_canon, kMethodKey, params, &param_count, kMaxRouteParams, conn->routing_host());

    if (!route) {
        // H2 serialization for configured unmatched policies is intentionally
        // outside the bounded capability. Presence (including forged partial
        // public state) therefore makes a miss protocol-fail-close: discard any
        // frames staged by this process batch and use the existing outer close
        // path. Metadata-absent configs retain the exact legacy 200 behavior.
        if (config->has_unmatched_metadata()) {
            d.close_after_process = true;
            d.resp_len = 0;
            d.overflow = false;
            return;
        }
        if (!end_stream && req.has_content_length) {
            if (!h2_defer_until_data_end(d,
                                         stream_id,
                                         headers,
                                         nheaders,
                                         req,
                                         /*buffer_body=*/false,
                                         RouteAction::Static,
                                         config,
                                         /*route=*/nullptr,
                                         /*params=*/nullptr,
                                         /*param_count=*/0,
                                         /*static_status=*/200))
                return;
            return;
        }
        h2_emit_status(d, stream_id, 200);  // default (matches HTTP/1 catchall)
        return;
    }

    if (route->forward_post_to_put != 0) {
        h2_emit_status(d, stream_id, 400);
        return;
    }

    if (route->request_body_limit != 0) {
        const u16 status = req.has_content_length &&
                                   req.content_length > range_int{route->request_body_limit}.value()
                               ? 413
                           : !req.has_content_length && !end_stream ? 411
                                                                    : 0;
        if (status != 0) {
            h2_emit_status(d, stream_id, status);
            return;
        }
    }

    if (route_requires_response_read_timeout_preflight_close(route, config)) {
        d.close_after_process = true;
        d.resp_len = 0;
        d.overflow = false;
        return;
    }

    // Enforce @rateLimit before dispatch — the same per-shard buckets as HTTP/1
    // (see rate_limit_enforce.h), so a route can't be called unmetered over h2.
    // Build an HTTP/1-shaped view so header/query/cookie key components extract
    // identically; IP and route-param keys work regardless of the synth.
    // Body-reading handlers defer dispatch to h2_finish_body (after the DATA
    // frames), but #131 pins the matched route/config at HEADERS time
    // (h2->pending_route*), so the deferred body runs against exactly this route.
    // Meter HERE for every route (including deferred-body ones) — a config reload
    // can't swap the route out from under the pinned dispatch, and finish_body
    // does not re-charge, so each request is metered exactly once.
    if (route->rate_limit.count > 0) {
        u8 rl_synth[8192];
        const i64 kRlLen = h2_synth_h1_request(headers, nheaders, rl_synth, sizeof(rl_synth));
        if (kRlLen == 0 && rate_limit_needs_req_buf(route->rate_limit)) {
            // The HTTP/1 synthesis overflowed the scratch buffer (header block too
            // large), so a header/cookie key would extract empty and collapse
            // distinct callers into one bucket — a padded request could then throttle
            // unrelated keys. Reject instead of metering an empty key. (IP/param keys
            // don't read the buffer, and query keys fall back to :path below, so they
            // are not gated here.)
            h2_emit_status(d, stream_id, 431);  // Request Header Fields Too Large
            return;
        }
        RateLimitKeyInput key_in;
        key_in.peer_addr = conn->peer_addr;
        key_in.req_buf = kRlLen ? reinterpret_cast<const char*>(rl_synth) : nullptr;
        key_in.req_header_end = kRlLen;
        key_in.path = req.path.ptr;  // :path fallback for query keys on overflow
        key_in.path_len = range_int{req.path.len.value()}.template to<i64>();
        key_in.path_is_trusted = true;  // decoded and validated HTTP/2 :path
        key_in.params = params;
        key_in.param_count = range_int{param_count}.template to<i64>();
        const RateLimitDecision rate_limit = rate_limit_decision(
            d.loop, route->rate_limit, route->rate_limit_ids, key_in, monotonic_us());
        if constexpr (requires { d.loop->metrics; }) {
            if (d.loop->metrics) d.loop->metrics->on_rate_limit(rate_limit);
        }
        if (!rate_limit.allowed) {
            h2_emit_rate_limit(d, stream_id, rate_limit);
            return;
        }
    }

    // An Extended CONNECT has no ordinary request body: subsequent DATA belongs
    // to the tunnel. Reject unsupported inspection/body consumers before any
    // handler can yield, so a resumed forward cannot bypass the capability gate.
    if (kWebsocket && route->needs_req_body) {
        h2_emit_status(d, stream_id, 503);
        return;
    }

    if (kWebsocket) {
        h2_ptr->find_stream(stream_id)->websocket_route_ref =
            (config != nullptr && route != nullptr) ? config->route_ref_of(route) : 0;
    }
    conn->active_compress = route ? route->compress : RouteCompressConfig{};
    conn->negotiated_encoding = HttpEncoding::Identity;
    conn->negotiated_identity_acceptable = true;
    if (conn->active_compress.enabled()) {
        HttpAcceptEncodingState ae_state{};
        range_int<0, UINT32_MAX + 1LL> total_hdrs;
        if (total_hdrs.try_set(nheaders)) {
            for (range_int<0, UINT32_MAX + 1LL> hi{}; hi.value() < total_hdrs.value();) {
                const auto& h = *(headers + hi.index());
                if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "accept-encoding", 15)) {
                    ae_state.feed(h.value);
                }
                if (!hi.try_set((hi + range_constant<1>()).value())) break;
            }
        }
        const HttpNegotiationResult neg = ae_state.finalize(conn->active_compress.to_policy());
        conn->negotiated_encoding = neg.encoding;
        conn->negotiated_identity_acceptable = neg.identity_acceptable;
    }
    if (grpc_web && route->action == RouteAction::Proxy) {
        h2_emit_status(d, stream_id, 400);
        return;
    }
    switch (route->action) {
        case RouteAction::Static:
            if (!end_stream && req.has_content_length) {
                if (!h2_defer_until_data_end(d,
                                             stream_id,
                                             headers,
                                             nheaders,
                                             req,
                                             /*buffer_body=*/false,
                                             RouteAction::Static,
                                             config,
                                             route,
                                             params,
                                             param_count,
                                             route->status_code))
                    return;
                return;
            }
            h2_emit_status(d, stream_id, route->status_code);
            return;
        case RouteAction::JitHandler: {
            if (!route->fn) {
                h2_emit_status(d, stream_id, 500);
                return;
            }
            // A declared Content-Length must be validated at END_STREAM even
            // when the handler does not read req.body. Such handlers still
            // avoid buffering DATA; requests without a declared length retain
            // the immediate body-agnostic dispatch path below.
            const bool buffer_forward_body = grpc_web || h2_should_buffer_forward_body(*route, req);
            if (!end_stream && (route->needs_req_body || buffer_forward_body ||
                                (req.has_content_length && !grpc_request(req)))) {
                if (!h2_defer_until_data_end(
                        d,
                        stream_id,
                        headers,
                        nheaders,
                        req,
                        /*buffer_body=*/route->needs_req_body || buffer_forward_body,
                        RouteAction::JitHandler,
                        config,
                        route,
                        params,
                        param_count,
                        200))
                    return;
                h2_ptr->pending_grpc_web = grpc_web;
                h2_ptr->pending_grpc_json = grpc_json;
                return;
            }
            // No body dependency to wait for — invoke now.
            u8 synth[Http2Conn::kBodySynthCap];
            range_int<1, sizeof(synth) + 1> synth_length;
            if (!synth_length.try_set(
                    h2_synth_h1_request(headers, nheaders, synth, sizeof(synth)))) {
                h2_emit_status(d, stream_id, 400);
                return;
            }
            RouteParam stable_params[kMaxRouteParams];
            const i64 kStableParamCount = h2_reanchor_route_params(
                headers, nheaders, params, param_count, synth, stable_params);
            h2_invoke_emit(d,
                           stream_id,
                           route,
                           stable_params,
                           kStableParamCount,
                           config,
                           synth,
                           synth_length.to<decltype(Http2Conn::async_synth_len)>(),
                           !end_stream,
                           h2_proxy_request_forwardable(headers, nheaders),
                           kIsHead,
                           end_stream ? nullptr : &req);
            return;
        }
        case RouteAction::Proxy:
        default:
            conn->forward_load_balance = {};
            if (route->upstream_id < config->upstream_count &&
                (config->upstreams[route->upstream_id].http2 || kWebsocket)) {
                if (!h2_proxy_request_forwardable(headers, nheaders)) {
                    h2_emit_status(d, stream_id, 400);
                    return;
                }
                if (!grpc_start(d.loop,
                                *conn,
                                stream_id,
                                config,
                                route->upstream_id,
                                headers,
                                nheaders,
                                req,
                                end_stream))
                    h2_emit_status(d, stream_id, h2_forward_failure_status(*h2_ptr, stream_id));
                return;
            }
            if (kWebsocket) {
                h2_emit_status(
                    d, stream_id, 503);  // H2-to-H1 translation is a separate capability.
                return;
            }
            // Any request body (DATA frames follow) blocks proxying: we'd forward
            // the synthesized headers immediately and silently drop the body
            // (it's never tied to pending_stream). Gate on end_stream, NOT just a
            // declared content-length — an h2 POST can stream a body with no
            // content-length. Defer to drain DATA, then 503 (forwarding request
            // bodies over h2 is a follow-up); see h2_finish_body's Proxy branch.
            if (!end_stream) {
                if (!h2_defer_until_data_end(d,
                                             stream_id,
                                             headers,
                                             nheaders,
                                             req,
                                             /*buffer_body=*/false,
                                             RouteAction::Proxy,
                                             config,
                                             route,
                                             params,
                                             param_count,
                                             200))
                    return;
                return;
            }
            // No-body proxy: park the stream and forward to the h1 upstream,
            // re-framing its response into h2 (h2_proxy_begin, after flush).
            {
                // Reject requests that would forward a malformed/ambiguous HTTP/1.1
                // request upstream (missing :scheme, duplicate Host) before opening it.
                if (!h2_proxy_request_forwardable(headers, nheaders)) {
                    h2_emit_status(d, stream_id, 400);
                    return;
                }
                u8 synth[Http2Conn::kBodySynthCap];
                range_int<1, sizeof(synth) + 1> synth_length;
                if (!synth_length.try_set(
                        h2_synth_h1_request(headers, nheaders, synth, sizeof(synth)))) {
                    h2_emit_status(d, stream_id, 400);
                    return;
                }
                range_int<0, __int128_t{UINT32_MAX} + 1> route_index;
                if (!route_index.try_set(route - config->routes) ||
                    !h2_suspend_proxy(
                        d,
                        stream_id,
                        config,
                        route->upstream_id,
                        synth,
                        synth_length.to<decltype(Http2Conn::async_synth_len)>(),
                        route->http_cache_ttl,
                        route_index.to<decltype(Http2Conn::pending_http_cache_route)>()))
                    h2_emit_status(d, stream_id, 503);  // a stream is already suspended
            }
            return;
    }
}

template <typename Loop>
void h2_on_headers_cb(void* ctx,
                      Http2Conn& /*c*/,
                      Http2WireStreamId stream_id,
                      const hpack::Header* hs,
                      i64 n,
                      bool end) {
    auto* d = static_cast<H2Dispatch<Loop>*>(ctx);
    if (d->close_after_process || n < 0 ||
        n > range_constant<Http2Conn::kMaxHeadersPerReq>().value())
        return;
    h2_dispatch_request(*d, stream_id, hs, n, end);
}

// DATA frames for a deferred request: count every body octet, append only when
// the matched handler reads req.body, and finalize at END_STREAM. DATA for any
// other stream is ignored (flow control already ran).
template <typename Loop>
void h2_on_data_cb(void* ctx,
                   Http2Conn& c,
                   Http2WireStreamId stream_id,
                   const u8* data,
                   i64 len,
                   bool end_stream) {
    range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1> length;
    if (!length.try_set(len)) return;
    auto* d = static_cast<H2Dispatch<Loop>*>(ctx);
    if (d->close_after_process) return;
    if constexpr (requires {
                      d->loop->grpc_upstreams;
                      d->loop->pool.alloc_bulk_lease();
                  }) {
        if (GrpcExchange* x = grpc_find(d->loop->pool, c, stream_id)) {
            if (Connection* conn = d->conn())
                grpc_request_data(d->loop, *conn, *x, data, len, end_stream);
            return;
        }
    }
    if (c.pending_stream != stream_id) return;
    StrLength accumulated;
    StrLength remaining;
    constexpr auto kLimit = range_constant<INT64_MAX>();
    const bool count_failed = !accumulated.try_set(c.pending_body_len) ||
                              !remaining.try_set((kLimit - accumulated - length).value());
    const RouteEntry* pending_route = c.resolve_pending_route();
    if (pending_route && pending_route->request_body_limit != 0 &&
        (count_failed ||
         (kLimit - remaining).value() > range_int{pending_route->request_body_limit}.value())) {
        h2_clear_pending(c);
        h2_emit_status(*d, stream_id, 413);
        return;
    }
    if (count_failed) {
        c.pending_overflow = true;
    } else {
        c.pending_body_len = (kLimit - remaining).value();
    }
    if (c.pending_grpc_web &&
        c.pending_body_len > (c.pending_grpc_json ? kGrpcJsonMaxInput : kGrpcWebMaxPayload + 5))
        c.pending_overflow = true;
    if (c.pending_buffer_body) {
        using BodyLength = range_int<0, __int128_t{Http2Conn::kBodySynthCap} + 1>;
        BodyLength offset;
        BodyLength next;
        if (!offset.try_set(c.pending_synth_len) || !next.try_set((offset + length).value())) {
            c.pending_overflow = true;
        } else if (length != 0) {
            range_int<0, Http2Conn::kBodySynthCap> start;
            if (!start.try_set(offset.value())) {
                c.pending_overflow = true;
            } else {
                __builtin_memcpy(c.pending_synth + start.index(), data, length.to_u64());
                c.pending_synth_len = next.value();
            }
        }
    }
    if (end_stream) h2_finish_body(*d, stream_id);
}

// A peer RST_STREAM. If it cancels the stream currently parked on the async slot
// (a wait/proxy that the client coalesced HEADERS + RST_STREAM for in one packet),
// abandon the parked work: clear the slot so this batch neither arms the yield
// timer nor opens the upstream nor sends a response for a stream the client already
// cancelled. The timer/upstream are armed only AFTER process() returns, so at RST
// time there is no in-flight I/O to undo; the config epoch pinned for the suspend
// is released by the post-process path once async_stream is clear.
inline void h2_on_reset_cb(void* /*ctx*/,
                           Http2Conn& c,
                           Http2WireStreamId stream_id,
                           Http2Error /*err*/) {
    if (c.async_stream != 0 && c.async_stream == stream_id) h2_clear_async(c);
    if (c.pending_stream == stream_id) h2_clear_pending(c);
    if (c.outbound_stream == stream_id) {
        if (c.queued_stream != 0) {
            h2_clear_primary_outbound(c);
            h2_promote_queued(c);
        } else {
            h2_clear_outbound(c);
        }
    }
}

template <typename Loop>
void h2_on_reset_dispatch_cb(void* ctx, Http2Conn& c, Http2WireStreamId stream_id, Http2Error err) {
    auto* d = static_cast<H2Dispatch<Loop>*>(ctx);
    Connection* conn = d->conn();
    if (auto* passwords = request_password_gateway(d->loop); passwords && conn)
        passwords->cancel_request(conn->id, password_h2_generation(stream_id));
    if constexpr (requires {
                      d->loop->grpc_upstreams;
                      d->loop->pool.alloc_bulk_lease();
                  }) {
        if (GrpcExchange* x = grpc_find(d->loop->pool, c, stream_id))
            grpc_release(d->loop, x, true);
    }
    if (conn && stream_id != 0) conn->release_gauge_leases_for_stream(stream_id);
    const bool kOutboundOwner = c.outbound_stream == stream_id;
    if (d->close_after_process) return;
    if (kOutboundOwner && d->owned_hpack_pending && d->owned_stream == stream_id) {
        if (d->resp_len == d->owned_resp_end) {
            d->resp_len = d->owned_resp_begin;
            d->owned_hpack_pending = false;
            d->owned_stream = 0;
        } else if (d->resp_len > d->owned_resp_end) {
            // A later response was encoded against the owner's pending HPACK
            // state. It cannot be removed independently; discard the whole
            // batch before any wire bytes are submitted.
            d->close_after_process = true;
            d->owned_hpack_pending = false;
            d->owned_stream = 0;
        }
    }
    if (c.queued_stream == stream_id) {
        if (d->owned_hpack_pending && d->queued_resp_end != 0) {
            // A same-batch queued response is an HPACK suffix; discard the
            // complete batch before any bytes are submitted.
            d->close_after_process = true;
            h2_clear_outbound(c);
            d->owned_hpack_pending = false;
        } else {
            h2_clear_queued_outbound(c);
        }
    }
    h2_on_reset_cb(ctx, c, stream_id, err);
    // A parked owner has no downstream send to drain, so its flush gate can be
    // released with the epoch. If this batch already staged response bytes, or
    // a send CQE is still outstanding, retain the gate until on_h2_sent clears it.
    if (kOutboundOwner && c.outbound_stream == 0 && c.queued_stream == 0 && d->resp_len == 0 &&
        (!conn || !conn->send_armed))
        c.response_flush_pending = false;
}

// Forward declaration: defined below; on_h2_data re-arms via this on send done.
template <typename Loop>
void on_h2_data(void* lp, Connection& conn, IoEvent ev);

// Transfer the parked async resume point (Http2Conn async_*) onto the Connection
// and arm the precise yield timer — atomically leaving the keepalive wheel, the
// same sequence the HTTP/1 TimerYield path uses. Done only once the suspended
// stream's batch has flushed, so conn.pending_handler_fn is never set while the
// connection is still on the keepalive wheel (which would let a keepalive tick
// resume or close it early). Returns schedule_yield_timer's verdict; false means
// the wait couldn't be scheduled faithfully → caller fails the connection.
template <typename Loop>
[[nodiscard]] bool h2_arm_async_timer(Loop* loop, Connection& conn) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) return false;
    conn.pending_handler_fn = h2->async_fn;
    conn.handler_state = h2->async_state;
    conn.pending_yield_kind = jit::YieldKind::Timer;
    conn.transition_to_exec_handler_wait();
    return loop->schedule_yield_timer(conn, h2->async_timer_ms);
}

// Defined in callbacks_impl.h (needs the upstream helpers): open the upstream
// connection for a proxy-suspended stream and forward the request.
template <typename Loop>
void h2_proxy_begin(Loop* loop, Connection& conn);

// Once a suspended stream's batch has flushed, start whatever it is waiting on:
// arm the resume timer (Timer) or open the upstream connection (Proxy). Pins the
// RCU config epoch first so a hot-reload during the wait can't free the config
// pinned in the async slot (released when the stream completes).
template <typename Loop>
void h2_begin_suspended_io(Loop* loop, Connection& conn) {
    h2_async_epoch_enter(loop, conn);
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        loop->close_conn(conn);
        return;
    }
    if (h2->async_kind == H2AsyncKind::Proxy) {
        h2_proxy_begin<Loop>(loop, conn);
        return;
    }
    if (!h2_arm_async_timer<Loop>(loop, conn)) loop->close_conn(conn);
}

// Send-completion callback for the h2 path (partial-send aware, mirrors
// on_response_sent). On completion: close if the engine asked to, else go back
// to reading frames.
template <typename Loop>
void on_h2_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const i64 kSendLen = conn.send_buf.len();
    const i64 kProgress = conn.send_progress;
    const i64 kResult = ev.result;
    i64 next = 0;
    if (kResult < 0 || kProgress > kSendLen || !try_sum(kProgress, kResult, &next) ||
        next > kSendLen) {
        if (Http2Conn* h2 = resolve_h2(loop, conn)) h2_clear_outbound(*h2);
        loop->close_conn(conn);
        return;
    }
    const i64 kNext = next;
    if (!range_int{kNext}.to(&conn.send_progress)) {
        if (Http2Conn* h2 = resolve_h2(loop, conn)) h2_clear_outbound(*h2);
        loop->close_conn(conn);
        return;
    }
    if (kNext < kSendLen) {
        if (kResult == 0) {
            if (Http2Conn* h2 = resolve_h2(loop, conn)) h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
        conn.transition_to_sending(&on_h2_sent<Loop>);
        const auto remaining = (range_int{kSendLen}.max(range_constant<0>()) -
                                range_int{kNext}.max(range_constant<0>()))
                                   .value();
        if (remaining > range_constant<UINT32_MAX>().value() ||
            !loop->submit_send(conn, conn.send_buf.data() + kNext, remaining)) {
            if (Http2Conn* h2 = resolve_h2(loop, conn)) h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    conn.send_progress = 0;
    conn.send_buf.reset();
    if (!conn.h2.empty()) h2ws_open_sessions(loop, conn);
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (h2 && h2->outbound_stream != 0) {
        if (h2->outbound_final_staged) {
            const Http2WireStreamId stream_id = h2->outbound_stream;
            h2_close_stream(h2, stream_id);
            conn.release_gauge_leases_for_stream(stream_id);
            if (h2->queued_stream != 0) {
                h2_promote_queued(*h2);
                H2PumpStatus queued_status = H2PumpStatus::Blocked;
                const i64 queued_n = h2_pump_outbound(
                    *h2, conn.send_buf.write_ptr(), conn.send_buf.write_avail(), &queued_status);
                if (queued_status == H2PumpStatus::Invalid) {
                    h2_clear_outbound(*h2);
                    loop->close_conn(conn);
                    return;
                }
                conn.send_buf.commit(queued_n);
                if (queued_n != 0) {
                    conn.transition_to_sending(&on_h2_sent<Loop>);
                    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
                        h2_clear_outbound(*h2);
                        loop->close_conn(conn);
                    }
                    return;
                }
            } else {
                h2_clear_outbound(*h2);
                h2_async_epoch_leave(loop, conn);
            }
        } else {
            H2PumpStatus pump_status = H2PumpStatus::Blocked;
            const u32 n = h2_pump_outbound(
                *h2, conn.send_buf.write_ptr(), conn.send_buf.write_avail(), &pump_status);
            if (pump_status == H2PumpStatus::Invalid) {
                h2_clear_outbound(*h2);
                loop->close_conn(conn);
                return;
            }
            conn.send_buf.commit(n);
            if (n != 0) {
                conn.transition_to_sending(&on_h2_sent<Loop>);
                if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
                    h2_clear_outbound(*h2);
                    loop->close_conn(conn);
                }
                return;
            }
        }
    }
    if (h2 && h2->outbound_stream == 0) h2->response_flush_pending = false;
    if (!conn.keep_alive) {  // engine signalled a connection error
        loop->close_conn(conn);
        return;
    }
    // A stream is suspended (wait() or proxy): now that its batch has flushed,
    // start what it waits on — arm the resume timer, or open the upstream
    // connection — instead of reading more frames (one suspended stream at a
    // time, others queue until it resumes).
    if (h2 && h2->async_stream != 0) {
        h2_begin_suspended_io<Loop>(loop, conn);
        return;
    }
    // Keep serving frames on this connection.
    conn.transition_to_reading_h2(&on_h2_data<Loop>);
    // A just-resumed stream may have left coalesced frames buffered (process()
    // stops consuming once a stream parks). Drain them now rather than blocking
    // on a socket read the client may never make — they were already received.
    if (h2 && (conn.recv_buf.len() > 0 || h2->grpc.active || h2->conn_recv_credit)) {
        IoEvent synth{conn.id, 1, 0, 0, IoEventType::Recv, 0};
        on_h2_data<Loop>(static_cast<void*>(loop), conn, synth);
        return;
    }
    loop->submit_recv(conn);
}

// Recv callback for an h2 connection: feed bytes to the engine, run dispatch,
// flush control + response frames.
template <typename Loop>
void on_h2_data(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    conn.send_progress = 0;
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (ev.result <= 0 || !h2) {
        loop->close_conn(conn);
        return;
    }

    h2->grpc.busy = true;
    // Control frames the engine emits (SETTINGS/ACK/WINDOW_UPDATE/PING/GOAWAY).
    u8 ctrl[8192];
    // Response frames produced by the dispatch callback.
    // Keep control frames and staged response frames within the downstream
    // send slice.  The control buffer can consume up to 8 KiB.
    static constexpr u32 kRespCap = 8192;
    static constexpr u32 kRespStorageCap = 16384;
    u8 resp[kRespStorageCap];
    H2Dispatch<Loop> d{loop, &conn, resp, kRespCap, 0, false, false};

    ScopedH2Dispatch<Loop, Connection> dispatch_guard(loop,
                                                      conn,
                                                      &h2_on_headers_cb<Loop>,
                                                      &grpc_request_trailers<Loop>,
                                                      &h2_on_data_cb<Loop>,
                                                      &h2_on_reset_dispatch_cb<Loop>);
    // Pin the RCU config epoch BEFORE snapshotting and matching the config, so a
    // hot reload (poll_command runs once per loop iteration, after this dispatch
    // batch) can't reclaim a RouteConfig/RouteEntry that a stream parks on —
    // whether it suspends on wait/proxy or defers its body to a later DATA batch.
    // Released at the bottom of this batch when nothing stays parked; held across
    // batches otherwise (and dropped on resume or close_conn).
    h2_async_epoch_enter(loop, conn);
    conn.request_config.set_borrowed(pinned_config_ptr(loop->config_ptr));

    i64 ctrl_len = 0;
    if constexpr (requires { loop->is_draining(); }) {
        if (loop->is_draining() && !h2->goaway_sent) {
            ctrl_len = write_goaway(ctrl, h2->last_stream_id, Http2Error::NoError);
            h2->goaway_sent = true;
        }
    }
    range_int<0, sizeof(ctrl) + 1> control;
    if (!control.try_set(ctrl_len)) {
        loop->close_conn(conn);
        return;
    }
    i64 engine_written = 0;
    const auto available = range_constant<sizeof(ctrl)>() - control;
    const auto slot = control.min(range_constant<sizeof(ctrl) - 1>());
    u8* const output = available == 0 ? ctrl + control.index() : ctrl + slot.index();
    Http2Result r = h2->process(
        conn.recv_buf.data(), conn.recv_buf.len(), output, available.value(), &engine_written, &d);
    range_int<0, sizeof(ctrl) + 1> engine;
    if (!engine.try_set(engine_written) || !control.try_set((control + engine).value())) {
        h2_clear_outbound(*h2);
        loop->close_conn(conn);
        return;
    }
    ctrl_len = control.value();

    if (d.close_after_process) {
        h2_clear_outbound(*h2);
        loop->close_conn(conn);
        return;
    }
    h2_commit_owned_hpack(d);

    // Compact unconsumed bytes (a partial trailing frame) to the front so the
    // next recv appends after them.
    if (r.consumed > range_int{conn.recv_buf.len()}.value()) {
        h2_clear_outbound(*h2);
        loop->close_conn(conn);
        return;
    }
    conn.consume_request_receive_buffer(r.consumed);

    // Reserve room for a complete receive after retaining a partial frame.
    // Nonzero tail space can still be smaller than the next provided-buffer
    // completion. Promote after process releases its input view and compaction;
    // an empty ordinary slice keeps its existing allocation.
    if constexpr (requires { loop->pool.alloc_bulk_lease(); }) {
        if (!r.close && !reserve_request_receive_headroom(loop->pool, conn, kDefaultMaxFrameSize)) {
            loop->close_conn(conn);
            return;
        }
    }

    const bool kClose = r.close || d.overflow;

    // Both pumps share the send slice with control frames. Recompute the
    // remaining space after gRPC has consumed its part.
    range_int<0, sizeof(resp) + 1> stored;
    auto output_start = [&]() {
        range_int<0, sizeof(resp)> origin;
        return origin.try_set(stored.value()) ? resp + origin.index() : resp + stored.index();
    };
    auto pump_room = [&]() {
        const auto wire =
            (range_int{conn.send_buf.capacity()}.max(range_constant<0>()) - control - stored)
                .max(range_constant<0>());
        return (range_constant<sizeof(resp)>() - stored).min(wire);
    };
    auto advance = [&](i64 bytes, i64 room) {
        range_int<0, sizeof(resp) + 1> produced;
        if (!produced.try_set(bytes) || bytes > room ||
            !stored.try_set((stored + produced).value()))
            return false;
        d.resp_len = stored.value();
        return true;
    };
    if (!kClose && h2->grpc.active) {
        if (!stored.try_set(d.resp_len)) {
            loop->close_conn(conn);
            return;
        }
        const auto room = pump_room();
        const i64 produced = grpc_pump_downstream(loop, conn, output_start(), room.value());
        if (!advance(produced, room.value())) {
            loop->close_conn(conn);
            return;
        }
    }
    h2->grpc.busy = false;
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                  }) {
        if (h2->grpc.timer_deadline_us) grpc_refresh_timer(loop, conn);
        if (h2->grpc.active == 0 && h2->grpc.timer_deadline_us == 0 && h2->outbound_stream == 0 &&
            !conn.send_armed) {
            if constexpr (requires { loop->timer.refresh(&conn, loop->keepalive_timeout); })
                loop->timer.refresh(&conn, loop->keepalive_timeout);
        }
    }
    if (!kClose && h2->outbound_stream != 0) {
        if (!stored.try_set(d.resp_len)) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
        const auto room = pump_room();
        H2PumpStatus pump_status = H2PumpStatus::Blocked;
        const i64 written = h2_pump_outbound(*h2, output_start(), room.value(), &pump_status);
        if (pump_status == H2PumpStatus::Invalid || !advance(written, room.value())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
    }

    // A handler suspended on wait() during this batch. Flush whatever queued
    // (control frames + any synchronously-completed streams' responses); the
    // resume timer is armed afterward — in on_h2_sent if there's output to send,
    // or right here if there isn't. Not entered on kClose: a closing connection
    // abandons the suspended handler rather than parking it.
    if (h2->async_stream != 0 && !kClose) {
        if (ctrl_len == 0 && d.resp_len == 0) {
            h2_begin_suspended_io<Loop>(loop, conn);
            return;
        }
        conn.send_buf.reset();
        conn.send_buf.append_up_to_capacity(ctrl, ctrl_len);
        conn.send_buf.append_up_to_capacity(resp, d.resp_len);
        conn.keep_alive = true;
        conn.transition_to_sending(&on_h2_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    // Past the suspend path: no wait/proxy stream parked this batch. Release the
    // config epoch pinned at the top — unless a body-defer still holds cfg/route
    // for a later DATA batch (keep it then), or a parked stream rides a close
    // (close_conn releases it). The leave is idempotent, so a later close_conn is
    // a harmless no-op.
    if (h2->async_stream == 0 && h2->pending_stream == 0) h2_async_epoch_leave(loop, conn);

    // No output and a partial frame that fills the whole recv buffer => the peer
    // sent a frame larger than we can buffer. Fail closed.
    if (ctrl_len == 0 && d.resp_len == 0) {
        if (kClose || conn.recv_buf.write_avail() == 0) {
            loop->close_conn(conn);
            return;
        }
        conn.transition_to_reading_h2(&on_h2_data<Loop>);
        loop->submit_recv(conn);
        return;
    }

    // Combine control + response frames into the send buffer and flush.
    conn.send_buf.reset();
    conn.send_buf.append_up_to_capacity(ctrl, ctrl_len);
    conn.send_buf.append_up_to_capacity(resp, d.resp_len);
    conn.keep_alive = !kClose;  // on_h2_sent closes the connection when false
    conn.transition_to_sending(&on_h2_sent<Loop>);
    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
        h2_clear_outbound(*h2);
        loop->close_conn(conn);
    }
}

// Switch a connection to HTTP/2 and process whatever bytes already arrived.
// Lazily allocates + initializes the engine once.
template <typename Loop>
void enter_h2(Loop* loop, Connection& conn, IoEvent ev) {
    if (conn.h2.empty()) {
        if (!loop->alloc_h2(conn)) {
            loop->close_conn(conn);
            return;
        }
        Http2Conn* h2 = resolve_h2(loop, conn);
        if (!h2) {
            loop->close_conn(conn);
            return;
        }
        h2->on_headers = nullptr;
        h2->on_data = nullptr;
        h2->on_reset = nullptr;
        h2->init();
        h2->our_settings.enable_connect_protocol = RUT_ENABLE_WEBSOCKET ? 1 : 0;
    }
    conn.transition_to_reading_h2(&on_h2_data<Loop>);
    on_h2_data<Loop>(static_cast<void*>(loop), conn, ev);
}

// Resume a timer-suspended HTTP/2 stream. Called from resume_jit_handler when the
// connection is HTTP/2 (the timer drains in both backends funnel through there).
// Re-invokes the handler from the parked request bytes; on ReturnStatus
// serializes the stream's response and flushes (after which on_h2_sent re-arms
// recv since the async slot is cleared); on another wait() re-arms without
// flushing; on Forward converts the occupied timer slot into a proxy slot and
// starts the upstream directly. Event yields over h2 are not supported yet.
template <typename Loop>
void h2_resume_jit_handler(Loop* loop, Connection& conn) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (h2 == nullptr || h2->async_stream == 0) {
        loop->close_conn(conn);
        return;
    }
    // schedule_yield_timer took the connection off the keepalive wheel; put it
    // back before we re-enter Sending, so a client that stops reading the
    // resumed response can't strand the connection with no timer to reap it
    // (mirrors the HTTP/1 resume_jit_handler).
    loop->timer.refresh(&conn, loop->keepalive_timeout);
    const u32 kStreamId = h2->async_stream;
    H2PasswordTaskGuard password_task{request_password_gateway(loop), conn.id, kStreamId};
    const i64 lease_mark = conn.gauge_lease_count;
    bool retain_leases = false;
    struct LeaseLifetime {
        Connection* conn;
        i64 mark;
        i64 stream_id;
        bool* retain;
        bool tagged = false;
        void tag() {
            if (tagged) return;
            tagged = true;
            conn->tag_gauge_leases_since(mark, stream_id);
        }
        ~LeaseLifetime() {
            if (!*retain) {
                tag();
                conn->release_gauge_leases_for_stream(stream_id);
            }
        }
    } lease_lifetime{&conn, lease_mark, kStreamId, &retain_leases};
    const bool kIsHead = h2->async_is_head;
    auto* ctx = conn.jit_ctx();
    ctx->state = conn.handler_state;
    ctx->resume_event_kind = std::to_underlying(conn.resume_event_kind);
    ctx->resume_event_result = conn.resume_event_result;
    bool retain_json = false;
    struct JsonLifetime {
        Connection* conn;
        bool* retain;
        ~JsonLifetime() {
            if (!*retain) h2_release_completed_jit_json(*conn);
        }
    } json_lifetime{&conn, &retain_json};
    conn.forward_load_balance = {};
    JitDispatchOutcome kOutcome = invoke_jit_handler_h2(conn.pending_handler_fn,
                                                        &conn,
                                                        *ctx,
                                                        h2->pending_synth,
                                                        h2->async_synth_len,
                                                        /*arena=*/nullptr,
                                                        loop,
                                                        kStreamId);
    lease_lifetime.tag();

    const RouteConfig* const async_cfg = h2->async_cfg.config_ptr();
    if (kOutcome.kind == JitDispatchOutcome::Kind::Forward) {
        if (kOutcome.policy_bundle_id != 0) {
            if (async_cfg == nullptr ||
                !async_cfg->policy_bundle_id_is_valid(kOutcome.policy_bundle_id)) {
                loop->close_conn(conn);
                return;
            }
            kOutcome.response_read_timeout_seconds =
                async_cfg
                    ->policy_bundles[(range_int{kOutcome.policy_bundle_id} - range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()]
                    .response_read_timeout_seconds;
        }
        if (kOutcome.response_read_timeout_seconds != 0) {
            loop->close_conn(conn);
            return;
        }
    }

    if (conn.target_transform_recorded &&
        (kOutcome.kind != JitDispatchOutcome::Kind::Forward || async_cfg == nullptr ||
         !async_cfg->target_transform_id_is_valid(conn.target_transform_id) ||
         async_cfg
                 ->target_transforms[(range_int{conn.target_transform_id} - range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()]
                 .mode == ForwardTargetTransformMode::CleanPrefix)) {
        u8 resp[8192];
        H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
        h2_emit_status(d, kStreamId, 400);
        conn.pending_handler_fn = nullptr;
        h2_clear_async(*h2);
        h2_async_epoch_leave(loop, conn);
        if (d.resp_len == 0 || d.overflow) {
            loop->close_conn(conn);
            return;
        }
        conn.send_progress = 0;
        conn.send_buf.reset();
        conn.send_buf.append_up_to_capacity(resp, d.resp_len);
        conn.keep_alive = true;
        conn.transition_to_sending(&on_h2_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    // Another wait(): keep the stream parked and re-arm without flushing.
    if (kOutcome.kind == JitDispatchOutcome::Kind::TimerYield) {
        retain_json = true;
        h2->async_timer_ms = kOutcome.timer_ms;
        h2->async_state = kOutcome.next_state;
        if (!h2_arm_async_timer<Loop>(loop, conn))
            loop->close_conn(conn);
        else {
            retain_leases = true;
            password_task.retain = true;
        }
        return;
    }

    if (kOutcome.kind == JitDispatchOutcome::Kind::Redirect) {
        // The timer owns the async slot and config epoch. Reject the
        // foundation-only action and release both before sending status.
        u8 resp[8192];
        H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
        // Resolve the pinned id even though both valid and invalid ids are
        // rejected until H2 serialization exists.
        [[maybe_unused]] const bool valid =
            async_cfg != nullptr &&
            async_cfg->redirect_policy_id_is_valid(kOutcome.redirect_policy_id);
        h2_emit_status(d, kStreamId, 400);
        conn.pending_handler_fn = nullptr;
        h2_clear_async(*h2);
        h2_async_epoch_leave(loop, conn);
        if (d.resp_len == 0 || d.overflow) {
            loop->close_conn(conn);
            return;
        }
        conn.send_progress = 0;
        conn.send_buf.reset();
        conn.send_buf.append_up_to_capacity(resp, d.resp_len);
        conn.keep_alive = true;
        conn.transition_to_sending(&on_h2_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    if (kOutcome.kind == JitDispatchOutcome::Kind::Forward) {
        u16 failure_status =
            conn.req_path_overridden && !forward_target_valid(conn.req_path_override) ? 400 : 0;
        if (kOutcome.policy_bundle_id != 0) failure_status = 400;
        if (kOutcome.response_policy_id != 0 &&
            (async_cfg == nullptr ||
             !async_cfg->response_policy_id_is_valid(kOutcome.response_policy_id) ||
             conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_pending_count != 0 ||
             conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow))
            failure_status = 400;
        if (failure_status == 0 && kOutcome.response_policy_id != 0) failure_status = 400;
        if (kOutcome.request_policy_id != 0) failure_status = 400;
        if (failure_status == 0 && h2->async_request_body_followed &&
            !h2->async_request_stream_open && !h2->async_request_body_buffered_for_forward) {
            failure_status = 503;
        } else if (!h2->async_request_forwardable) {
            failure_status = 400;
        }
        if (failure_status == 0 &&
            (async_cfg == nullptr || kOutcome.upstream_id >= async_cfg->upstream_count)) {
            failure_status = 503;
        }

        u8 forward_synth[Http2Conn::kBodySynthCap];
        i64 forward_len = 0;
        if (failure_status == 0) {
            const bool stable =
                conn.resp_header_mutation_count == 0 ||
                (loop->alloc_response_header_buf(conn) &&
                 conn.stabilize_response_mutations(h2->pending_synth, h2->async_synth_len));
            if (!stable || !h2_prepare_forward_request(conn,
                                                       h2->pending_synth,
                                                       h2->async_synth_len,
                                                       forward_synth,
                                                       sizeof(forward_synth),
                                                       &forward_len,
                                                       async_cfg))
                failure_status = 500;
        }

        range_int<0, RouteConfig::kMaxUpstreams> async_upstream_idx;
        const bool async_upstream_valid = async_cfg != nullptr &&
                                          kOutcome.upstream_id < async_cfg->upstream_count &&
                                          async_upstream_idx.try_set(kOutcome.upstream_id);
        const bool async_upstream_h2 =
            async_upstream_valid && async_cfg->upstreams[async_upstream_idx.index()].http2;
        if (failure_status == 0 && h2->async_request_stream_open &&
            !(h2->find_stream(kStreamId) && h2->find_stream(kStreamId)->websocket) &&
            !async_upstream_h2) {
            ParsedRequest open_request;
            open_request.reset();
            open_request.has_content_length = h2->async_request_has_content_length;
            open_request.content_length_count = h2->async_request_has_content_length ? 1 : 0;
            open_request.content_length = h2->async_request_content_length;
            u8 resp[8192];
            H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
            if (!h2_defer_prepared_forward(d,
                                           kStreamId,
                                           open_request,
                                           async_cfg,
                                           kOutcome.upstream_id,
                                           forward_synth,
                                           forward_len,
                                           /*replace_owned_async=*/true)) {
                failure_status = 503;
            } else {
                retain_leases = true;
                conn.pending_handler_fn = nullptr;
                h2_clear_async(*h2);
                conn.transition_to_reading_h2(&on_h2_data<Loop>);
                if (conn.recv_buf.len() > 0) {
                    range_int<0, __int128_t{INT32_MAX} + 1> recv_len;
                    if (!recv_len.try_set(conn.recv_buf.len())) {
                        loop->close_conn(conn);
                        return;
                    }
                    IoEvent synth{
                        conn.id, recv_len.to<IoEvent::Result>(), 0, 0, IoEventType::Recv, 0};
                    on_h2_data<Loop>(static_cast<void*>(loop), conn, synth);
                } else {
                    loop->submit_recv(conn);
                }
                return;
            }
        }

        if (failure_status == 0) {
            if (async_upstream_valid &&
                (async_upstream_h2 ||
                 (h2->find_stream(kStreamId) && h2->find_stream(kStreamId)->websocket))) {
                u8 resp[8192];
                H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
                if (!grpc_start_synth(d,
                                      kStreamId,
                                      async_cfg,
                                      kOutcome.upstream_id,
                                      forward_synth,
                                      forward_len,
                                      !h2->async_request_stream_open)) {
                    failure_status = h2_forward_failure_status(*h2, kStreamId);
                } else {
                    retain_leases = true;
                    conn.pending_handler_fn = nullptr;
                    h2_clear_async(*h2);
                    conn.transition_to_reading_h2(&on_h2_data<Loop>);
                    if (conn.recv_buf.len() > 0) {
                        range_int<0, __int128_t{INT32_MAX} + 1> recv_len;
                        if (!recv_len.try_set(conn.recv_buf.len())) {
                            loop->close_conn(conn);
                            return;
                        }
                        IoEvent synth{
                            conn.id, recv_len.to<IoEvent::Result>(), 0, 0, IoEventType::Recv, 0};
                        on_h2_data<Loop>(static_cast<void*>(loop), conn, synth);
                    } else {
                        if (h2->grpc.active)
                            grpc_kick_downstream(loop, conn);
                        else
                            loop->submit_recv(conn);
                    }
                    return;
                }
            }
            // The timer already owns the single async slot and its config epoch.
            // Convert it in place instead of calling h2_suspend_proxy (which
            // correctly refuses an occupied slot).
            retain_leases = true;
            h2->async_synth_len =
                h2_stash_synth(*h2, forward_synth, forward_len).to<decltype(h2->async_synth_len)>();
            h2->async_synth_sent = 0;
            h2->async_is_head = false;
            h2->async_kind = H2AsyncKind::Proxy;
            h2->async_load_balance = conn.forward_load_balance;
            h2->async_upstream_id = kOutcome.upstream_id;
            h2->async_resp_len = 0;
            h2->async_timer_ms = 0;
            h2->async_fn = nullptr;
            h2->async_state = 0;
            conn.pending_handler_fn = nullptr;
            h2_proxy_begin<Loop>(loop, conn);
            return;
        }

        u8 resp[8192];
        H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
        h2_emit_status(d, kStreamId, failure_status);
        conn.pending_handler_fn = nullptr;
        h2_clear_async(*h2);
        h2_async_epoch_leave(loop, conn);
        if (d.resp_len == 0 || d.overflow) {
            loop->close_conn(conn);
            return;
        }
        conn.send_progress = 0;
        conn.send_buf.reset();
        conn.send_buf.append_up_to_capacity(resp, d.resp_len);
        conn.keep_alive = true;
        conn.transition_to_sending(&on_h2_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    u8 resp[8192];
    H2Dispatch<Loop> d{loop, &conn, resp, sizeof(resp), 0, false};
    if (kOutcome.kind == JitDispatchOutcome::Kind::ReturnStatus) {
        if (h2->async_request_stream_open && h2->async_request_has_content_length) {
            ParsedRequest request;
            HttpParser parser;
            parser.reset();
            if (parser.parse(h2->pending_synth, h2->async_synth_len, &request) ==
                    ParseStatus::Complete &&
                grpc_request(request)) {
                if (h2_park_local_outcome(d,
                                          kStreamId,
                                          kOutcome,
                                          async_cfg,
                                          kIsHead,
                                          h2->async_request_content_length,
                                          true)) {
                    retain_json = true;
                    retain_leases = true;
                    conn.pending_handler_fn = nullptr;
                    conn.transition_to_reading_h2(&on_h2_data<Loop>);
                    if (conn.recv_buf.len() > 0) {
                        range_int<0, __int128_t{INT32_MAX} + 1> recv_len;
                        if (!recv_len.try_set(conn.recv_buf.len())) {
                            loop->close_conn(conn);
                            return;
                        }
                        IoEvent synth{
                            conn.id, recv_len.to<IoEvent::Result>(), 0, 0, IoEventType::Recv, 0};
                        on_h2_data<Loop>(static_cast<void*>(loop), conn, synth);
                    } else {
                        loop->submit_recv(conn);
                    }
                    return;
                } else {
                    // A failed stabilization/allocation must consume the
                    // timer-owned async episode and fail closed. Falling
                    // through would serialize the original outcome while the
                    // old async owners remained live.
                    kOutcome.status_code = 500;
                    kOutcome.response_body_idx = 0;
                    kOutcome.response_headers_idx = 0;
                    h2_reset_request_mutations(conn);
                }
            } else {
                h2_reset_request_mutations(conn);
                kOutcome.kind = JitDispatchOutcome::Kind::ReturnStatus;
                kOutcome.status_code = 400;
                kOutcome.response_body_idx = 0;
                kOutcome.response_headers_idx = 0;
            }
        }
        conn.active_compress = h2->async_compress.to_config();
        conn.negotiated_encoding = h2->async_compress.negotiated_encoding;
        conn.negotiated_identity_acceptable = h2->async_compress.identity_acceptable;
        h2_emit_outcome(d, kStreamId, kOutcome, async_cfg, kIsHead);
    } else {
        h2_emit_status(d, kStreamId, 503);  // forward / event-yield over h2: follow-up
    }
    if (h2->outbound_stream != 0) {
        H2PumpStatus pump_status = H2PumpStatus::Blocked;
        H2WriteWindow window;
        if (!window.open(sizeof(resp), d.resp_len)) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
        const i64 kN = h2_pump_outbound(*h2, resp + d.resp_len, window.room.value(), &pump_status);
        if (pump_status == H2PumpStatus::Invalid || !window.commit(kN, &d.resp_len)) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
    }
    h2_commit_owned_hpack(d);

    // Clear the suspension before responding so the flush's on_h2_sent re-arms
    // recv (async_stream == 0) rather than the timer. The async episode is over —
    // release the config epoch pinned at park time.
    conn.pending_handler_fn = nullptr;
    h2_clear_async(*h2);
    h2_async_epoch_leave(loop, conn);

    if (d.resp_len == 0 || d.overflow) {
        loop->close_conn(conn);
        return;
    }
    conn.send_progress = 0;
    conn.send_buf.reset();
    conn.send_buf.append_up_to_capacity(resp, d.resp_len);
    conn.keep_alive = true;
    conn.transition_to_sending(&on_h2_sent<Loop>);
    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
        h2_clear_outbound(*h2);
        loop->close_conn(conn);
    }
}

}  // namespace rut

#include "rut/runtime/callbacks_grpc.h"
