#pragma once

// Included after callbacks_h2.h. All sends copy into the Connection's owned
// send slice: retiring an RPC never frees memory referenced by an async SQE.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/grpc_json.h"
#include "rut/runtime/grpc_protocol.h"
#include "rut/runtime/grpc_web.h"
#include "rut/runtime/parse_integer.h"
#include "rut/runtime/receive_headroom.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/upstream_pool.h"
#include "rut/runtime/ws_h2.h"
#include "rut/runtime/ws_handshake.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {
using GrpcHeaderCount = range_int<0, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1>;

template <i64 Begin, __int128_t End>
inline void grpc_advance_count(range_int<Begin, End>& count) {
    if (!count.try_set((count + range_constant<1>()).value()))
        RUT_TRAP("gRPC local count exceeds its range");
}

template <__int128_t End>
inline void grpc_retreat_count(range_int<0, End>& count) {
    range_int<1, End> nonempty;
    if (!nonempty.try_set(count.value())) RUT_TRAP("gRPC local count is empty");
    count = nonempty - range_constant<1>();
}

template <typename T, size_t N, __int128_t End>
inline void grpc_append_bounded(T (&items)[N], range_int<0, End>& count, const T& item) {
    range_int<0, N> slot;
    if (!slot.try_set(count.value())) RUT_TRAP("gRPC header count exceeds its array");
    slot.at(items) = item;
    if (!count.try_set((slot + range_constant<1>()).value()))
        RUT_TRAP("gRPC header count exceeds its range");
}

template <i64 Capacity, typename Count>
[[nodiscard]] inline auto grpc_indices(Count count) {
    checked_index_range<Capacity> indices;
    if (!decltype(indices)::try_make(count, &indices))
        RUT_TRAP("gRPC snapshot count exceeds its array");
    return indices;
}

template <typename Loop>
[[nodiscard]] inline ConnHandle grpc_conn_handle_of(Loop* loop, const Connection& c) {
    if (!loop) return ConnHandle::invalid();
    if constexpr (requires { loop->conn_handle_of(c); }) {
        return loop->conn_handle_of(c);
    } else {
        return ConnHandle::invalid();
    }
}

template <typename Loop>
[[nodiscard]] inline Connection* grpc_resolve_conn(Loop* loop, ConnHandle handle) {
    if (!loop || !handle.valid()) return nullptr;
    if constexpr (requires { loop->resolve_conn(handle); }) {
        return loop->resolve_conn(handle);
    } else {
        return nullptr;
    }
}

template <typename Loop>
[[nodiscard]] inline H2Handle grpc_h2_handle_of(Loop* /*loop*/, const Connection& c) {
    return c.h2.handle();
}

template <typename Loop>
[[nodiscard]] inline Http2Conn* grpc_resolve_h2(Loop* loop, H2Handle handle) {
    return resolve_h2(loop, handle);
}

template <typename Loop>
[[nodiscard]] inline Http2Conn* grpc_resolve_h2(Loop* loop, const Connection& c) {
    return resolve_h2(loop, c);
}

[[nodiscard]] inline bool grpc_count_bytes(u64* total, u64 count) {
    // Streaming RPCs can accumulate the full u64 range.
    return try_add_to(total, count);
}

[[nodiscard]] constexpr auto grpc_stream_slot(GrpcProxyState::Slot cursor,
                                              GrpcProxyState::Slot offset) {
    const auto kPosition = cursor + offset;
    return bounded_remainder<GrpcProxyState::kStreamSlots>(kPosition.to_u64());
}

[[nodiscard]] constexpr u64 grpc_elapsed_us(u64 now, u64 start) {
    u64 elapsed = 0;
    if (sub_overflow(now, start, &elapsed)) return 0;
    return elapsed;
}

template <typename Loop>
inline bool current_health_generation(Loop*, const RouteConfig*);
inline u32 select_backend(u16 upstream_id, u32 backend_count, u64 now_us);
[[nodiscard]] inline decltype(UpstreamTarget::addr_count) select_forward_backend(
    const RouteConfig*,
    decltype(UpstreamTarget::addr_count),
    ForwardLoadBalance,
    u16,
    decltype(UpstreamTarget::addr_count),
    u64,
    BackendMask = BackendMask::none());
inline void grpc_release_backend_active(GrpcExchange& x) {
    if (x.backend_active) {
        auto current = *x.backend_active;
        range_int<1, __int128_t{UINT32_MAX} + 1> active;
        if (active.try_set(current)) {
            const auto remaining = active - range_constant<1>();
            *x.backend_active = remaining.to<decltype(current)>();
        }
        x.backend_active = nullptr;
    }
}
inline void record_backend_result(u16 upstream_id, u32 backend_idx, bool success, u64 now_us);

template <typename Loop>
void grpc_refresh_timer(Loop*, Connection&);
template <typename Loop>
void grpc_drive_upstream(Loop*, Connection&);
template <typename Loop>
void grpc_kick_downstream(Loop*, Connection&);
template <typename Loop>
void grpc_deadline_fired(Loop*, Connection&);
template <typename Loop>
void grpc_on_upstream_data(void*, Connection&, IoEvent);
template <typename Loop>
void grpc_on_upstream_sent(void*, Connection&, IoEvent);
template <typename Loop>
void h2ws_h1_drive(Loop*, Connection&);
template <typename Loop>
void h2ws_h1_received(void*, Connection&, IoEvent);
template <typename Loop>
bool h2ws_h1_tls_finished(Loop*, Connection&);

template <typename Loop>
void h1ws_h2_received(void*, Connection&, IoEvent);
[[nodiscard]] inline i64 h1ws_h2_response(Connection&, const hpack::Header*, i64, bool, u8*, i64);

[[nodiscard]] inline GrpcExchange* grpc_resolve_exchange(SlicePool& pool,
                                                         SlicePool::BulkHandle handle) {
    const auto* slot = pool.resolve_bulk(handle);
    return slot ? slot->as<GrpcExchange>() : nullptr;
}

[[nodiscard]] inline GrpcExchange* grpc_allocate_exchange(SlicePool& pool) {
    static_assert(sizeof(GrpcExchange) <= SlicePool::kBulkSliceSize);
    const auto handle = pool.alloc_published_bulk();
    GrpcExchange* x = grpc_resolve_exchange(pool, handle);
    if (!x) return nullptr;
    ::new (__builtin_addressof(x->ws_storage)) SliceSlot::Link<WsH2Session>{};
    x->init();
    x->handle = handle;
    return x;
}

inline void grpc_destroy_exchange(SlicePool& pool, GrpcExchange& exchange) {
    SliceLease lease = pool.take_bulk(exchange.handle);
    if (!lease || lease.as<GrpcExchange>() != &exchange) RUT_TRAP("invalid exchange lease");
    ws_h2_destroy(pool, exchange);
    lease.release(pool);
}

[[nodiscard]] inline GrpcExchange* grpc_find(SlicePool& pool, Http2Conn& h, Http2WireStreamId id) {
    for (auto handle : h.grpc.streams)
        if (GrpcExchange* x = grpc_resolve_exchange(pool, handle);
            x && (h.grpc.upstream ? x->upstream_stream : x->downstream_stream) == id)
            return x;
    return nullptr;
}
inline bool grpc_attach(Http2Conn& h, GrpcExchange* x) {
    GrpcProxyState::Slot active;
    if (!x || !x->handle || !active.try_set(h.grpc.active)) return false;
    for (auto& entry : h.grpc.streams) {
        if (entry) continue;
        entry = x->handle;
        h.grpc.active = (active + range_constant<1>()).to<decltype(h.grpc.active)>();
        return true;
    }
    return false;
}
inline void grpc_queue_cancel(Http2Conn& h, u32 stream_id) {
    if (h.grpc.websocket_http1) return;  // the dedicated HTTP/1 socket closes on detach
    auto& g = h.grpc;
    constexpr Http2RstStreamBytes kRstLength;
    range_int<0, range_constant<sizeof(g.control)>().value() - kRstLength.value() + 1> offset;
    // The parser owns the tail of control while callbacks are active. Queue
    // cancellations separately until its output length has been committed.
    if (!g.busy && offset.try_set(g.control_len)) {
        const auto written =
            write_rst_stream(g.control + offset.index(), stream_id, Http2Error::Cancel);
        g.control_len = (offset + written).to<decltype(g.control_len)>();
        return;
    }
    checked_index_range<GrpcProxyState::kStreamSlots> pending;
    if (!decltype(pending)::try_make(g.pending_cancel_count, &pending))
        RUT_TRAP("invalid deferred cancellation count");
    for (const auto slot : pending)
        if (slot.at(g.pending_cancels) == stream_id) return;
    GrpcProxyState::Slot slot;
    if (slot.try_set(g.pending_cancel_count)) {
        slot.at(g.pending_cancels) = stream_id;
        g.pending_cancel_count =
            (slot + range_constant<1>()).to<decltype(g.pending_cancel_count)>();
    }
}
inline void grpc_flush_pending_cancels(Http2Conn& h) {
    auto& g = h.grpc;
    constexpr Http2RstStreamBytes kRstLength;
    range_int<0, range_constant<sizeof(g.control)>().value() - kRstLength.value() + 1> offset;
    while (g.pending_cancel_count && offset.try_set(g.control_len)) {
        range_int<1, GrpcProxyState::kStreamSlots + 1> pending;
        if (!pending.try_set(g.pending_cancel_count))
            RUT_TRAP("invalid deferred cancellation count");
        const auto slot = pending - range_constant<1>();
        g.pending_cancel_count = slot.to<decltype(g.pending_cancel_count)>();
        const auto stream_id = slot.at(g.pending_cancels);
        const auto written =
            write_rst_stream(g.control + offset.index(), stream_id, Http2Error::Cancel);
        g.control_len = (offset + written).to<decltype(g.control_len)>();
    }
}
inline void grpc_detach(Http2Conn& h, GrpcExchange* x) {
    if (!x) return;
    for (auto& entry : h.grpc.streams) {
        if (entry != x->handle) continue;
        entry = {};
        range_int<1, GrpcProxyState::kStreamSlots + 1> active;
        if (active.try_set(h.grpc.active))
            h.grpc.active = (active - range_constant<1>()).to<decltype(h.grpc.active)>();
        if (!h.grpc.active) h.grpc.idle_since_us = monotonic_us();
        return;
    }
}
using GrpcDecimalDigit = range_int<0, 10>;

[[nodiscard]] constexpr bool grpc_decimal_digit(char byte, GrpcDecimalDigit* digit) {
    return digit->try_set((range_int{byte} - range_constant<'0'>()).value());
}

[[nodiscard]] inline bool grpc_timeout(Str value, u64* micros) {
    range_int<2, 10> value_len;
    if (!value_len.try_set(value.len.value())) return false;
    const auto digit_len = value_len - range_constant<1>();
    const char* cursor = value.ptr;
    const char* const end = cursor + digit_len.index();
    range_int<0, 100'000'000> parsed;
    while (cursor != end) {
        GrpcDecimalDigit digit;
        if (!grpc_decimal_digit(*cursor++, &digit)) return false;
        const auto next = parsed.scaled_by<10>() + digit;
        if (!parsed.try_set(next.value())) return false;
    }
    u64 result = 0;
    switch (value.ptr[digit_len.index()]) {
        case 'H':
            result = parsed.scaled_by<3'600'000'000>().to_u64();
            break;
        case 'M':
            result = parsed.scaled_by<60'000'000>().to_u64();
            break;
        case 'S':
            result = parsed.scaled_by<1'000'000>().to_u64();
            break;
        case 'm':
            result = parsed.scaled_by<1000>().to_u64();
            break;
        case 'u':
            result = parsed.to_u64();
            break;
        case 'n':
            result = (parsed + range_constant<999>()).divided_by<1000>().to_u64();
            break;
        default:
            return false;
    }
    *micros = result;
    return true;
}
[[nodiscard]] inline i64 grpc_error_headers(u8* out, i64 cap, u32 sid, u8 code, bool started) {
    char status[2] = {last_decimal_digit(range_int{code}.divided_by<10>().to_u64()),
                      last_decimal_digit(range_int{code}.to_u64())};
    const Str value = code >= 10 ? Str{status, 2} : Str{status + 1, 1};
    const hpack::Header hs[] = {{{":status", 7}, {"200", 3}},
                                {{"content-type", 12}, {"application/grpc", 16}},
                                {{"grpc-status", 11}, value}};
    return http2_write_headers(out, cap, sid, hs + (started ? 2 : 0), started ? 1 : 3, true);
}

// Extended CONNECT failures are ordinary HTTP before acceptance and a stream
// reset afterward. They must never acquire gRPC trailers or reset sibling streams.
[[nodiscard]] inline i64 h2_websocket_error(u8* out, i64 cap, u32 sid, u8 failure, bool started) {
    if (started) return cap >= 13 ? write_rst_stream(out, sid, Http2Error::Cancel).value() : 0;
    const Str kStatus = failure == 14  ? Str{"503", 3}
                        : failure == 4 ? Str{"504", 3}
                                       : Str{"502", 3};
    const hpack::Header kHeader{{":status", 7}, kStatus};
    return http2_write_headers(out, cap, sid, &kHeader, 1, true);
}

inline void grpc_log_target(AccessLogEntry& entry, Str path, bool path_only = false) {
    bool valid = path.ptr && path.len.value() && path.ptr[0] == '/' &&
                 path.len.value() <= range_constant<kAccessLogObservedStrictH1TargetMax>().value();
    for (::safecpp::range_int<0> j; valid && j < path.len.value(); ++j) {
        const u8 kByte = byte_value(path.ptr[j.index()]);
        valid = kByte > 32 && kByte != 127;
    }
    if (!valid) {
        entry.target_state = AccessLogTargetState::Invalid;
        entry.target_length =
            path_only ? 0u : bounded_remainder<65536>(path.len.to_u64()).to<u16>();
        return;
    }
    if (path_only) path = access_log_target_path_prefix(path);
    if (!path.len.to(&entry.target_length)) {
        entry.target_state = AccessLogTargetState::Invalid;
        return;
    }
    entry.target_state = path.len.value() > range_constant<kAccessLogCompleteTargetMax>().value()
                             ? AccessLogTargetState::OverLimit
                             : AccessLogTargetState::Complete;
    if (entry.target_state == AccessLogTargetState::Complete)
        __builtin_memcpy(entry.path, path.ptr, path.len.to_u64());
}

// Record exactly once when the exchange retires. Completion means the final
// trailers were staged into downstream-owned output, not acknowledged by peer.
template <typename Loop>
void grpc_observe(Loop* loop, GrpcExchange& x) {
    if (!x.observed) return;
    x.observed = false;
    const u64 kElapsed = grpc_elapsed_us(monotonic_us(), x.started_us);
    const u8 kStatus = x.response_end_sent ? (x.failure ? x.failure : x.response_status) : 1;
    if (loop->metrics) loop->metrics->on_grpc_complete(kStatus, kElapsed);
    auto& entry = x.log_entry;
    entry.timestamp_us = realtime_us();
    range_int<0, __int128_t{UINT32_MAX} + 1> duration;
    entry.duration_us =
        duration.try_set(kElapsed) ? duration.to<decltype(entry.duration_us)>() : UINT32_MAX;
    // No separate upstream latency sample: lifetime includes downstream backpressure.
    range_int<0, __int128_t{UINT32_MAX} + 1> req_size;
    entry.req_size =
        req_size.try_set(x.request_bytes) ? req_size.to<decltype(entry.req_size)>() : UINT32_MAX;
    range_int<0, __int128_t{UINT32_MAX} + 1> resp_size;
    entry.resp_size = resp_size.try_set(x.staged_response_bytes)
                          ? resp_size.to<decltype(entry.resp_size)>()
                          : UINT32_MAX;
    entry.grpc_status_plus_one = wrap_seq<ProtocolSeqTag>(kStatus).next().raw();
    if (loop->access_log && loop->live_access_log)
        loop->live_access_log->fail_protocol(EINVAL);
    else if (loop->live_access_log && !loop->live_access_log->captures_downstream_host())
        loop->live_access_log->publish(entry);
    else if (loop->access_log)
        loop->access_log->push(entry);
}

inline void grpc_discard_receive_data(Http2Conn& h, u32 stream_id, i64 len) {
    if (!len || h.grpc.websocket_http1 || h.grpc.websocket_http1_downstream) return;
    // The caller closes at a safe boundary after the parser releases its state.
    if (!h.consume_data(stream_id, len)) h.recv_credit_failed = true;
}

inline void grpc_discard_buffered_response_data(Http2Conn& h, const GrpcExchange& x) {
    if (!x.grpc_web) grpc_discard_receive_data(h, x.upstream_stream, x.download_len);
}

// Return all buffered credit on retirement (including cancellation), so one
// cancelled RPC cannot exhaust the connection window for unrelated RPCs.
template <typename Loop>
void grpc_release(Loop* loop, GrpcExchange* x, bool cancel) {
    grpc_observe(loop, *x);
    const ConnHandle up_handle = x->upstream;
    Connection* down = grpc_resolve_conn(loop, x->downstream);
    if (down && x->downstream_stream != 0)
        down->release_gauge_leases_for_stream(x->downstream_stream);
    Connection* up = grpc_resolve_conn(loop, up_handle);
    if (Http2Conn* down_h2 = down ? grpc_resolve_h2(loop, *down) : nullptr) {
        grpc_discard_receive_data(*down_h2, x->downstream_stream, x->upload_len);
        if (auto* stream = down_h2->find_stream(x->downstream_stream))
            stream->manual_window = false;
        grpc_detach(*down_h2, x);
        if (!down_h2->grpc.busy) {
            grpc_refresh_timer(loop, *down);
            if (!down_h2->grpc.active && !down_h2->grpc.timer_deadline_us) {
                if constexpr (requires { loop->timer.refresh(down, loop->keepalive_timeout); })
                    loop->timer.refresh(down, loop->keepalive_timeout);
            }
        }
    }
    if (Http2Conn* up_h2 = up ? grpc_resolve_h2(loop, *up) : nullptr) {
        auto& h = *up_h2;
        grpc_discard_buffered_response_data(h, *x);
        if (auto* s = h.find_stream(x->upstream_stream)) {
            if (cancel && x->request_headers_sent) grpc_queue_cancel(h, x->upstream_stream);
            s->state = Http2StreamState::Closed;
        }
        grpc_detach(h, x);
    }
    if (x->slot_held) loop->upstream_release(x->upstream_id);
    grpc_release_backend_active(*x);
    grpc_destroy_exchange(loop->pool, *x);
    if (Connection* live_up = grpc_resolve_conn(loop, up_handle); live_up) {
        if (Http2Conn* live_up_h2 = grpc_resolve_h2(loop, *live_up);
            live_up_h2 && !live_up_h2->grpc.busy)
            grpc_drive_upstream(loop, *live_up);
    }
}

template <typename Loop>
void grpc_connection_closed(void* lp, Connection& conn) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2) return;
    auto& g = h2->grpc;
    g.busy = true;
    if (g.timer_deadline_us) {
        if constexpr (requires { loop->disarm_yield_timer(conn); }) loop->disarm_yield_timer(conn);
    }
    // During connect the descriptor is also held in upstream_fd for the
    // backend's connect operation. The ordinary close path must close it once.
    if (g.connecting && conn.fd == conn.upstream_fd) conn.fd = -1;
    if (g.upstream) {
        // BIO methods belong to this session context and must outlive its SSL.
        if (g.client_tls.ssl_ctx) {
            if (conn.tls_engine.ssl) tls_engine_free(conn.tls_engine);
            if (conn.tls) {
                destroy_tls_session(conn.tls);
                conn.tls = nullptr;
            }
            destroy_tls_client_context(g.client_tls);
        }
        const ConnHandle self_handle = grpc_conn_handle_of(loop, conn);
        ConnHandle* link = &loop->grpc_upstreams;
        while (link->valid()) {
            if (self_handle.valid() && *link == self_handle) {
                *link = g.pool_next;
                break;
            }
            Connection* node = grpc_resolve_conn(loop, *link);
            if (!node) {
                *link = ConnHandle::invalid();
                break;
            }
            if (node == &conn) {
                *link = g.pool_next;
                break;
            }
            Http2Conn* node_h2 = grpc_resolve_h2(loop, *node);
            if (!node_h2) break;
            link = &node_h2->grpc.pool_next;
        }
        g.pool_next = ConnHandle::invalid();
        for (auto& handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x) continue;
            x->upstream = ConnHandle::invalid();
            if (!x->failure && (!x->response_end || (x->websocket && !x->request_end_sent)))
                x->failure = 14;
            x->response_end = true;
            const ConnHandle down_handle = x->downstream;
            grpc_release_backend_active(*x);
            if (x->slot_held) {
                loop->upstream_release(x->upstream_id);
                x->slot_held = false;
            }
            handle = {};
            if (Connection* down = grpc_resolve_conn(loop, down_handle))
                grpc_kick_downstream(loop, *down);
        }
        g.active = 0;
    } else {
        for (auto& handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x) continue;
            const ConnHandle up_handle = x->upstream;
            grpc_release(loop, x, true);
            if (Connection* up = grpc_resolve_conn(loop, up_handle); up) {
                if (Http2Conn* up_h2 = grpc_resolve_h2(loop, *up); up_h2 && !up_h2->grpc.busy)
                    grpc_drive_upstream(loop, *up);
            }
        }
    }
}

template <typename Loop>
bool grpc_grow_recv(Loop* loop, Connection& conn) {
    return reserve_request_receive_headroom(
        loop->pool,
        conn,
        (range_constant<kDefaultMaxFrameSize>() + range_constant<kFrameHeaderSize>()).value());
}

// Client session callbacks only stage owned bytes. They never close a session
// while Http2Conn::process still has it on its stack.
template <typename Loop>
struct GrpcClientDispatch {
    Loop* loop;
    ConnHandle conn;
};

inline bool grpc_snapshot_response_mutations(const Connection& down, GrpcExchange& x) {
    if (down.resp_header_mutation_overflow ||
        down.resp_header_mutation_count > GrpcExchange::kMaxResponseMutations)
        return false;
    x.response_mutation_count = down.resp_header_mutation_count;
    x.response_mutation_bytes = {};
    constexpr auto kStorageSize = range_constant<GrpcExchange::kHeaders>();
    constexpr auto kLastByte = range_constant<__int128_t{GrpcExchange::kHeaders} - 1>();
    for (::safecpp::range_int<0> i; i < range_int{x.response_mutation_count}.value(); ++i) {
        const auto& source = down.resp_header_mutations[i.index()];
        GrpcExchange::MutationByteCount name_len;
        GrpcExchange::MutationByteCount value_len;
        if (!name_len.try_set(source.name.len.value()) ||
            !value_len.try_set(source.value.len.value()))
            return false;
        const auto kValueOffset = x.response_mutation_bytes + name_len;
        const auto kEnd = kValueOffset + value_len;
        if (kEnd > kStorageSize.value()) {
            x.response_mutation_overflow = true;
            return false;
        }
        auto& target = x.response_mutations[i.index()];
        target.name_offset = x.response_mutation_bytes;
        target.name_len = name_len;
        target.value_offset = kValueOffset.min(kStorageSize);
        target.value_len = value_len;
        const auto name_start = target.name_offset.min(kLastByte);
        u8* name_dst = x.response_mutation_storage + name_start.index();
        for (::safecpp::range_int<0> j; j < name_len.value(); ++j) {
            char c = source.name.ptr[j.index()];
            range_int<'A', 'Z' + 1> upper;
            if (upper.try_set(range_int{c}.value()))
                c = (upper + range_constant<'a' - 'A'>()).to<char>();
            name_dst[j.index()] = byte_value(c);
        }
        if (value_len != 0) {
            const auto value_start = target.value_offset.min(kLastByte);
            __builtin_memcpy(x.response_mutation_storage + value_start.index(),
                             source.value.ptr,
                             value_len.to_u64());
        }
        x.response_mutation_bytes = kEnd.min(kStorageSize);
        target.mode = std::to_underlying(source.mode);
    }
    return true;
}

template <size_t N>
[[nodiscard]] inline bool grpc_apply_response_mutations(GrpcExchange& x,
                                                        hpack::Header (&headers)[N],
                                                        range_int<0, __int128_t{N} + 1>* count,
                                                        i64 capacity) {
    range_int<0, __int128_t{N} + 1> limit;
    if (!limit.try_set(capacity) || count->value() > capacity) return false;
    for (::safecpp::range_int<0> mi; mi < range_int{x.response_mutation_count}.value(); ++mi) {
        const auto& mutation = x.response_mutations[mi.index()];
        const auto* storage = x.response_mutation_storage;
        range_int<0, GrpcExchange::kHeaders> name_start, value_start;
        const char* name =
            reinterpret_cast<const char*>(name_start.try_set(mutation.name_offset.value())
                                              ? storage + name_start.index()
                                              : storage + mutation.name_offset.index());
        const char* value =
            reinterpret_cast<const char*>(value_start.try_set(mutation.value_offset.value())
                                              ? storage + value_start.index()
                                              : storage + mutation.value_offset.index());
        const bool remove =
            mutation.mode == std::to_underlying(Connection::RespHeaderMutationMode::Remove);
        if (validate_response_header(name,
                                     mutation.name_len,
                                     remove ? "" : value,
                                     remove ? StrLength{} : StrLength{mutation.value_len}) !=
            HttpHeaderValidation::Ok)
            return false;
        if (mutation.mode != std::to_underlying(Connection::RespHeaderMutationMode::Add)) {
            for (range_int<0, __int128_t{N} + 1> i; i < count->value();) {
                range_int<0, N> slot;
                if (!slot.try_set(i.value()))
                    RUT_TRAP("gRPC header mutation slot exceeds its array");
                if (!http_header_name_eq_ci(slot.at(headers).name.ptr,
                                            slot.at(headers).name.len.value(),
                                            name,
                                            mutation.name_len.value())) {
                    grpc_advance_count(i);
                    continue;
                }
                range_int<1, __int128_t{N} + 1> move;
                if (!move.try_set((i + range_constant<1>()).value()))
                    RUT_TRAP("gRPC header removal position exceeds its array");
                for (; move < count->value(); grpc_advance_count(move)) {
                    range_int<0, N> dst, src;
                    if (!dst.try_set((move - range_constant<1>()).value()) ||
                        !src.try_set(move.value()))
                        RUT_TRAP("gRPC header compaction slot exceeds its array");
                    dst.at(headers) = src.at(headers);
                }
                grpc_retreat_count(*count);
            }
        }
        if (!remove && !h2_is_prohibited_response_header(name, mutation.name_len.value())) {
            if (count->value() >= capacity) return false;
            grpc_append_bounded(
                headers, *count, {{name, mutation.name_len}, {value, mutation.value_len}});
        }
    }
    return true;
}

template <size_t N>
[[nodiscard]] inline bool grpc_apply_response_mutations(GrpcExchange& x,
                                                        hpack::Header (&headers)[N],
                                                        i64* count,
                                                        i64 capacity) {
    range_int<0, __int128_t{N} + 1> bounded;
    if (!bounded.try_set(*count)) return false;
    const bool ok = grpc_apply_response_mutations(x, headers, &bounded, capacity);
    *count = bounded.value();
    return ok;
}

[[nodiscard]] inline bool grpc_has_status(const hpack::Header* hs, i64 n) {
    for (::safecpp::range_int<0> i; i < n; ++i)
        if (hs[i.index()].name.eq({"grpc-status", 11})) return true;
    return false;
}
// Invalid or duplicate status metadata is reported as UNKNOWN in telemetry;
// forwarding remains opaque and does not rewrite backend trailers.
[[nodiscard]] inline u8 grpc_observed_status(const hpack::Header* hs, i64 n) {
    bool seen = false;
    u8 status = 2;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (!hs[i.index()].name.eq({"grpc-status", 11})) continue;
        if (seen) return 2;
        seen = true;
        const Str kValue = hs[i.index()].value;
        if (!kValue.len.value()) return 2;
        using GrpcStatus = range_int<0, 17>;
        GrpcStatus parsed;
        range_int<0, UINT32_MAX + 1LL> value_len;
        if (!value_len.try_set(kValue.len.value())) return 2;
        const char* cursor = kValue.ptr;
        const char* const kEnd = cursor + value_len.index();
        while (cursor != kEnd) {
            GrpcDecimalDigit digit;
            if (!grpc_decimal_digit(*cursor++, &digit)) return 2;
            const auto kNext = parsed.scaled_by<10>() + digit;
            if (!parsed.try_set(kNext.value())) return 2;
        }
        status = parsed.to<u8>();
    }
    return status;
}
template <typename Loop>
inline void grpc_release_slot(Loop* loop, GrpcExchange& x) {
    grpc_release_backend_active(x);
    if (!x.slot_held) return;
    loop->upstream_release(x.upstream_id);
    x.slot_held = false;
}
inline bool grpc_request_header_allowed(const hpack::Header& h) {
    if (h.name.eq({"connection", 10}) || h.name.eq({"keep-alive", 10}) ||
        h.name.eq({"proxy-connection", 16}) || h.name.eq({"proxy-authenticate", 18}) ||
        h.name.eq({"proxy-authorization", 19}) || h.name.eq({"trailer", 7}) ||
        h.name.eq({"transfer-encoding", 17}) || h.name.eq({"upgrade", 7}))
        return false;
    if (h.name.eq({"te", 2}) && !h.value.eq({"trailers", 8})) return false;
    return true;
}
inline bool grpc_response_header_allowed(const hpack::Header& h) {
    return !h.name.eq({"content-length", 14});
}
inline bool grpc_rejected_by_goaway(const Http2Conn& h, const GrpcExchange& x) {
    return h.peer_goaway && (!x.request_headers_sent || x.upstream_stream > h.peer_last_stream);
}
inline void grpc_begin_handshake(GrpcProxyState& g, u64 now_us) {
    if (!g.connected_at_us) g.connected_at_us = now_us;
}
inline void grpc_record_connect_result(const Connection& conn, bool success, u64 now_us) {
    record_backend_result(conn.upstream_idx, conn.upstream_backend_idx, success, now_us);
}
template <typename Loop>
inline void grpc_record_connect_result(Loop* loop,
                                       const Connection& conn,
                                       bool success,
                                       u64 now_us) {
    const RouteConfig* current = pinned_config_ptr(loop->config_ptr);
    if (current != conn.request_config.config_ptr()) return;
    grpc_record_connect_result(conn, success, now_us);
}
template <typename Loop>
inline void grpc_record_session_failure(Loop* loop, Connection& conn, u64 now_us) {
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2 || h2->grpc.session_failure_recorded) return;
    auto& h = *h2;
    if (h.peer_settings_seen) {
        bool accepted_unfinished = false;
        for (auto handle : h.grpc.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (x && x->request_headers_sent && !x->response_end &&
                !grpc_rejected_by_goaway(h, *x)) {
                accepted_unfinished = true;
                break;
            }
        }
        if (!accepted_unfinished) return;
    }
    grpc_record_handshake_result(loop, conn, false, now_us);
}
template <typename Loop>
inline void grpc_record_rpc_success(Loop* loop, Connection& conn, u64 now_us) {
    if (conn.h2.empty()) return;
    const RouteConfig* current = pinned_config_ptr(loop->config_ptr);
    if (current != conn.request_config.config_ptr()) return;
    grpc_record_connect_result(conn, true, now_us);
}
[[nodiscard]] inline bool grpc_parse_content_length(Str value, i64* out) {
    range_int<1, UINT32_MAX + 1LL> size;
    if (!value.ptr || !out || !size.try_set(value.len.value())) return false;
    const u8 first = byte_value(*value.ptr);
    if (first < '0' || first > '9') return false;
    return parse_integer<true>(value, out);
}
template <typename Loop>
inline void grpc_detach_upstream_exchange(Loop* loop, Http2Conn& h, GrpcExchange& x) {
    grpc_discard_buffered_response_data(h, x);
    if (x.grpc_web) x.download_len = 0;
    if (x.request_headers_sent) grpc_queue_cancel(h, x.upstream_stream);
    if (auto* stream = h.find_stream(x.upstream_stream)) stream->state = Http2StreamState::Closed;
    grpc_detach(h, &x);
    x.upstream = ConnHandle::invalid();
    grpc_release_slot(loop, x);
}
inline bool grpc_idle_upstream_should_close(
    const GrpcProxyState& g, bool peer_goaway, bool draining, u64 now_us, u64 keepalive_us) {
    const u64 kIdle = grpc_elapsed_us(now_us, g.idle_since_us);
    return g.active == 0 && (draining || peer_goaway || kIdle >= keepalive_us);
}
[[nodiscard]] inline bool grpc_json_make_headers(GrpcExchange& x, i64 status) {
    Str value = status == 200   ? Str{"200", 3}
                : status == 400 ? Str{"400", 3}
                : status == 403 ? Str{"403", 3}
                : status == 404 ? Str{"404", 3}
                : status == 429 ? Str{"429", 3}
                : status == 504 ? Str{"504", 3}
                : status == 503 ? Str{"503", 3}
                                : Str{"502", 3};
    const hpack::Header headers[] = {
        {{":status", 7}, value},
        {{"content-type", 12}, {"application/json", 16}},
        {{"cache-control", 13}, {"no-store", 8}},
    };
    x.response_headers_len = http2_write_headers(
        x.response_headers, sizeof(x.response_headers), x.downstream_stream, headers, 3, false);
    return x.response_headers_len > 0;
}

[[nodiscard]] inline bool grpc_web_make_headers(GrpcExchange& x) {
    const hpack::Header headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12},
         x.web_default_content_type ? Str{"application/grpc-web", 20}
                                    : Str{"application/grpc-web+proto", 26}},
        {{"cache-control", 13}, {"no-store", 8}},
    };
    x.response_headers_len = http2_write_headers(
        x.response_headers, sizeof(x.response_headers), x.downstream_stream, headers, 3, false);
    return x.response_headers_len > 0;
}

template <typename Loop>
void grpc_web_finish(Loop* loop, Http2Conn& h, GrpcExchange& x, const hpack::Header* hs, i64 n) {
    i64 written = 0;
    const bool length_ok =
        !x.has_response_length ||
        (x.expected_response_bytes >= 0 &&
         x.response_bytes ==
             range_int(x.expected_response_bytes).max(range_constant<0>()).to_u64());
    bool valid = false;
    if (length_ok && x.grpc_json) {
        i64 status = 502;
        valid = grpc_json_write_response(x.download,
                                         x.download_len,
                                         hs,
                                         n,
                                         x.response_trailers,
                                         sizeof(x.response_trailers),
                                         &written,
                                         &status) == GrpcJsonError::None &&
                grpc_json_make_headers(x, status);
    } else if (length_ok) {
        valid = grpc_web_write_response(hs,
                                        n,
                                        x.download,
                                        x.download_len,
                                        x.response_trailers,
                                        sizeof(x.response_trailers),
                                        &written) == GrpcWebError::None &&
                grpc_web_make_headers(x);
    }
    if (valid) {
        x.web_result_len = written;
        x.response_status = grpc_observed_status(hs, n);
        if (Connection* up = grpc_resolve_conn(loop, x.upstream))
            grpc_record_rpc_success(loop, *up, monotonic_us());
    } else {
        x.failure = 13;
    }
    grpc_discard_buffered_response_data(h, x);
    x.download_len = 0;
    x.response_end = true;
    x.deadline_us = 0;
    grpc_release_slot(loop, x);
}

[[nodiscard]] inline bool grpc_web_make_error(GrpcExchange& x) {
    if (x.grpc_json) {
        constexpr char body[] = "{\"error\":\"upstream failure\"}";
        __builtin_memcpy(x.response_trailers, body, sizeof(body) - 1);
        const i64 status = x.failure == 4    ? 504
                           : x.failure == 8  ? 429
                           : x.failure == 14 ? 503
                                             : 502;
        if (!grpc_json_make_headers(x, status)) return false;
        x.web_result_len = sizeof(body) - 1;
        x.response_end = true;
        return true;
    }
    const u8 code = x.failure == 4 ? 4 : x.failure == 8 ? 8 : x.failure == 14 ? 14 : 13;
    const char* text = code == 4 ? "4" : code == 8 ? "8" : code == 14 ? "14" : "13";
    const hpack::Header status[] = {{{"grpc-status", 11}, {text, code >= 10 ? 2 : 1}}};
    i64 written = 0;
    if (grpc_web_write_response(
            status, 1, nullptr, 0, x.response_trailers, sizeof(x.response_trailers), &written) !=
            GrpcWebError::None ||
        !grpc_web_make_headers(x))
        return false;
    x.web_result_len = written;
    x.response_end = true;
    return true;
}

template <typename Loop>
void grpc_response_headers(
    void* ctx, Http2Conn& h, Http2WireStreamId sid, const hpack::Header* hs, i64 n, bool end) {
    if (n < 0 || n > range_constant<Http2Conn::kMaxHeadersPerReq>().value()) return;
    auto* dispatch = static_cast<GrpcClientDispatch<Loop>*>(ctx);
    GrpcExchange* x = grpc_find(dispatch->loop->pool, h, sid);
    if (!x) return;
    if (x->grpc_web) {
        bool status = false, content_type = false, bad = x->web_response_headers_seen;
        bool have_status = false;
        bool have_encoding = false;
        for (GrpcHeaderCount i; i < n; grpc_advance_count(i)) {
            const auto& field = hs[i.index()];
            if (field.name.eq({":status", 7})) {
                if (status || !field.value.eq({"200", 3})) bad = true;
                status = true;
            } else if (field.name.eq({"content-type", 12})) {
                if (content_type ||
                    !(grpc_header_name(field.value, {"application/grpc", 16}) ||
                      grpc_header_name(field.value, {"application/grpc+proto", 22})))
                    bad = true;
                content_type = true;
            } else if (field.name.eq({"grpc-encoding", 13})) {
                if (have_encoding || !field.value.eq({"identity", 8})) bad = true;
                have_encoding = true;
            } else if (field.name.eq({"grpc-status", 11}) || field.name.eq({"grpc-message", 12})) {
                have_status = true;
            } else if (field.name.eq({"content-length", 14})) {
                i64 length = 0;
                if (x->has_response_length || !grpc_parse_content_length(field.value, &length))
                    bad = true;
                else {
                    x->has_response_length = true;
                    x->expected_response_bytes = length;
                }
            }
        }
        x->web_response_headers_seen = true;
        if (!status || !content_type || bad || (!end && have_status)) {
            x->failure = 13;
            x->response_end = true;
            grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        } else if (end) {
            grpc_web_finish(dispatch->loop, h, *x, hs, n);
        }
        return;
    }
    if (x->websocket) {
        char extension[256];
        Header regular[Http2Conn::kMaxHeadersPerReq];
        GrpcHeaderCount count;
        bool accepted = false;
        bool status_seen = false;
        for (::safecpp::range_int<0> i; i < n; ++i) {
            if (hs[i.index()].name.eq({":status", 7})) {
                if (hs[i.index()].value.len.value() == 3 && hs[i.index()].value.ptr[0] == '1')
                    return;
                status_seen = true;
                accepted =
                    hs[i.index()].value.len.value() == 3 && hs[i.index()].value.ptr[0] == '2';
            } else {
                grpc_append_bounded(regular, count, {hs[i.index()].name, hs[i.index()].value, {}});
            }
        }
        if (!status_seen ||
            (accepted && (end || !ws_h2_response_matches(
                                     regular, count.value(), x->ws_offers, x->ws_offers_len)))) {
            x->failure = 13;
            x->response_end = true;
            grpc_detach_upstream_exchange(dispatch->loop, h, *x);
            return;
        }
        hpack::Header filtered[Http2Conn::kMaxHeadersPerReq];
        GrpcHeaderCount filtered_n;
        for (::safecpp::range_int<0> i; i < n; ++i)
            if (grpc_response_header_allowed(hs[i.index()]))
                grpc_append_bounded(filtered, filtered_n, hs[i.index()]);
        // Preserve handshake-critical selection; user response mutations may
        // add ordinary fields but must not forge a subprotocol agreement.
        if (!grpc_apply_response_mutations(
                *x, filtered, &filtered_n, Http2Conn::kMaxHeadersPerReq)) {
            x->failure = 8;
        } else {
            count = {};
            for (::safecpp::range_int<0> i; i < filtered_n.value(); ++i)
                if (filtered[i.index()].name.ptr[0] != ':')
                    grpc_append_bounded(
                        regular, count, {filtered[i.index()].name, filtered[i.index()].value, {}});
            if (accepted &&
                !ws_h2_response_matches(regular, count.value(), x->ws_offers, x->ws_offers_len))
                x->failure = 13;
        }
        if (!x->failure && accepted && x->ws()) {
            if constexpr (requires { dispatch->loop->pool; }) {
                if (!ws_h2_accept(*x->ws(), dispatch->loop->pool, regular, count.value()))
                    x->failure = 13;
            } else
                x->failure = 13;
            for (GrpcHeaderCount i; i < filtered_n.value();) {
                range_int<0, Http2Conn::kMaxHeadersPerReq> slot;
                if (!slot.try_set(i.value()))
                    RUT_TRAP("gRPC response header slot exceeds its array");
                if (!http_header_name_eq_ci(slot.at(filtered).name.ptr,
                                            slot.at(filtered).name.len.value(),
                                            "sec-websocket-extensions",
                                            24)) {
                    grpc_advance_count(i);
                    continue;
                }
                range_int<1, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> j;
                if (!j.try_set((i + range_constant<1>()).value()))
                    RUT_TRAP("gRPC header removal position exceeds its array");
                for (; j < filtered_n.value(); grpc_advance_count(j)) {
                    range_int<0, Http2Conn::kMaxHeadersPerReq> dst, src;
                    if (!dst.try_set((j - range_constant<1>()).value()) || !src.try_set(j.value()))
                        RUT_TRAP("gRPC response header compaction slot exceeds its array");
                    dst.at(filtered) = src.at(filtered);
                }
                grpc_retreat_count(filtered_n);
            }
            if (x->ws()->callback.ws_downstream_deflate.enabled) {
                if (filtered_n == Http2Conn::kMaxHeadersPerReq)
                    x->failure = 13;
                else {
                    const i64 kLength = ws_format_deflate_agreement(
                        x->ws()->callback.ws_downstream_deflate, extension, sizeof(extension));
                    if (!kLength)
                        x->failure = 13;
                    else
                        grpc_append_bounded(
                            filtered,
                            filtered_n,
                            {{"sec-websocket-extensions", 24}, {extension, kLength}});
                }
            }
        }
        if (!x->failure) {
            if (Connection* down = grpc_resolve_conn(dispatch->loop, x->downstream); down) {
                if (const Http2Conn* down_h2 = grpc_resolve_h2(dispatch->loop, *down);
                    down_h2 && down_h2->grpc.websocket_http1_downstream) {
                    const i64 kWritten = h1ws_h2_response(*down,
                                                          filtered,
                                                          filtered_n.value(),
                                                          accepted,
                                                          x->response_headers,
                                                          sizeof(x->response_headers));
                    if (kWritten < 0 ||
                        kWritten > range_constant<sizeof(x->response_headers)>().value())
                        x->failure = 13;
                    else
                        x->response_headers_len = kWritten;
                } else {
                    const i64 kWritten = http2_write_headers(x->response_headers,
                                                             sizeof(x->response_headers),
                                                             x->downstream_stream,
                                                             filtered,
                                                             filtered_n.value(),
                                                             end);
                    if (kWritten < 0 ||
                        kWritten > range_constant<sizeof(x->response_headers)>().value())
                        x->failure = 13;
                    else
                        x->response_headers_len = kWritten;
                }
            } else {
                const i64 kWritten = http2_write_headers(x->response_headers,
                                                         sizeof(x->response_headers),
                                                         x->downstream_stream,
                                                         filtered,
                                                         filtered_n.value(),
                                                         end);
                if (kWritten < 0 ||
                    kWritten > range_constant<sizeof(x->response_headers)>().value())
                    x->failure = 13;
                else
                    x->response_headers_len = kWritten;
            }
        }
        if (!x->response_headers_len) x->failure = 13;
        x->ws_accepted = accepted && !x->failure;
        if (x->ws_accepted && !x->ws())
            x->deadline_us = 0;  // healthy quiet tunnels have no idle deadline
        x->response_end = end || x->failure;
        if (x->failure) grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    bool status = false;
    u32 http_status = 0;
    bool content_type = false;
    bool invalid_content_length = false;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (hs[i.index()].name.eq({":status", 7})) {
            if (hs[i.index()].value.len.value() == 3 && hs[i.index()].value.ptr[0] == '1') return;
            status = hs[i.index()].value.eq({"200", 3});
            if (hs[i.index()].value.len.value() == 3) {
                range_int<0, 10> d0;
                range_int<0, 10> d1;
                range_int<0, 10> d2;
                if (d0.try_set(
                        (range_int{hs[i.index()].value.ptr[0]} - range_constant<'0'>()).value()) &&
                    d1.try_set(
                        (range_int{hs[i.index()].value.ptr[1]} - range_constant<'0'>()).value()) &&
                    d2.try_set(
                        (range_int{hs[i.index()].value.ptr[2]} - range_constant<'0'>()).value()))
                    http_status =
                        (d0.scaled_by<100>() + d1.scaled_by<10>() + d2).to<decltype(http_status)>();
            }
        }
        if (hs[i.index()].name.eq({"content-type", 12}))
            content_type = grpc_content_type(hs[i.index()].value);
        if (hs[i.index()].name.eq({"content-length", 14})) {
            i64 length = 0;
            if (x->has_response_length || !grpc_parse_content_length(hs[i.index()].value, &length))
                invalid_content_length = true;
            else {
                x->has_response_length = true;
                x->expected_response_bytes = length;
            }
        }
    }
    if (!status || !content_type || invalid_content_length) {
        switch (http_status) {
            case 400:
                x->failure = 13;
                break;
            case 401:
                x->failure = 16;
                break;
            case 403:
                x->failure = 7;
                break;
            case 404:
                x->failure = 12;
                break;
            case 429:
            case 502:
            case 503:
            case 504:
                x->failure = 14;
                break;
            default:
                x->failure = 2;
                break;
        }
        x->response_end = true;
        if (invalid_content_length) x->failure = 13;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    hpack::Header filtered[Http2Conn::kMaxHeadersPerReq];
    GrpcHeaderCount filtered_n;
    const bool backend_terminal = end && grpc_has_status(hs, n);
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (!grpc_response_header_allowed(hs[i.index()])) continue;
        if (filtered_n < Http2Conn::kMaxHeadersPerReq)
            grpc_append_bounded(filtered, filtered_n, hs[i.index()]);
    }
    if (!grpc_apply_response_mutations(*x, filtered, &filtered_n, Http2Conn::kMaxHeadersPerReq)) {
        x->failure = 8;
        x->response_end = true;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    const i64 kWritten = http2_write_headers(x->response_headers,
                                             sizeof(x->response_headers),
                                             x->downstream_stream,
                                             filtered,
                                             filtered_n.value(),
                                             backend_terminal);
    if (kWritten <= 0 || kWritten > range_constant<sizeof(x->response_headers)>().value()) {
        x->failure = 8;
        x->response_end = true;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    x->response_headers_len = kWritten;
    x->response_end = end;
    // END_STREAM on the initial headers is a trailers-only response. Response
    // mutations apply to those headers, so telemetry must observe the same
    // filtered grpc-status that the downstream receives.
    if (end) x->response_status = grpc_observed_status(filtered, filtered_n.value());
    if (end && (!grpc_has_status(hs, n) || !grpc_has_status(filtered, filtered_n.value())))
        x->failure = 2;
    if (end && x->has_response_length &&
        (x->expected_response_bytes < 0 ||
         x->response_bytes !=
             range_int(x->expected_response_bytes).max(range_int(u32{0})).to_u64()))
        x->failure = 13;
    if (x->response_end && !x->failure && grpc_has_status(hs, n)) {
        if (Connection* up = grpc_resolve_conn(dispatch->loop, x->upstream))
            grpc_record_rpc_success(dispatch->loop, *up, monotonic_us());
    }
    if (x->response_end) grpc_release_slot(dispatch->loop, *x);
}
template <typename Loop>
void grpc_response_trailers(
    void* ctx, Http2Conn& h, Http2WireStreamId sid, const hpack::Header* hs, i64 n, bool end) {
    if (n < 0 || n > range_constant<Http2Conn::kMaxHeadersPerReq>().value()) return;
    auto* dispatch = static_cast<GrpcClientDispatch<Loop>*>(ctx);
    GrpcExchange* x = grpc_find(dispatch->loop->pool, h, sid);
    if (!x) return;
    if (x->grpc_web) {
        bool bad = !end || !x->web_response_headers_seen;
        for (GrpcHeaderCount i; i < n; grpc_advance_count(i)) {
            if (hs[i.index()].name.eq({"content-length", 14}) ||
                hs[i.index()].name.eq({"grpc-encoding", 13}) ||
                hs[i.index()].name.eq({"content-type", 12}))
                bad = true;
        }
        if (bad) {
            x->failure = 13;
            x->response_end = true;
            grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        } else
            grpc_web_finish(dispatch->loop, h, *x, hs, n);
        return;
    }
    if (x->websocket) {
        x->failure = 13;  // WebSocket streams close with DATA/END_STREAM, never trailers.
        x->response_end = true;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    hpack::Header filtered[Http2Conn::kMaxHeadersPerReq];
    GrpcHeaderCount filtered_n;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (hs[i.index()].name.eq({"content-length", 14})) {
            x->failure = 13;
        }
        if (!grpc_response_header_allowed(hs[i.index()])) continue;
        if (filtered_n < Http2Conn::kMaxHeadersPerReq)
            grpc_append_bounded(filtered, filtered_n, hs[i.index()]);
    }
    const i64 kWritten = http2_write_headers(x->response_trailers,
                                             sizeof(x->response_trailers),
                                             x->downstream_stream,
                                             filtered,
                                             filtered_n.value(),
                                             true);
    if (!kWritten || !range_int{kWritten}.to(&x->response_trailers_len)) {
        x->failure = 8;
        x->response_end = true;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    if (!grpc_has_status(hs, n)) x->failure = 2;
    if (x->has_response_length &&
        (x->expected_response_bytes < 0 ||
         x->response_bytes !=
             range_int(x->expected_response_bytes).max(range_int(u32{0})).to_u64()))
        x->failure = 13;
    x->response_status = grpc_observed_status(hs, n);
    x->response_end = true;
    if (!x->failure && grpc_has_status(hs, n)) {
        if (Connection* up = grpc_resolve_conn(dispatch->loop, x->upstream))
            grpc_record_rpc_success(dispatch->loop, *up, monotonic_us());
    }
    grpc_release_slot(dispatch->loop, *x);
}
template <typename Loop>
void grpc_response_data(
    void* ctx, Http2Conn& h, Http2WireStreamId sid, const u8* data, i64 len, bool end) {
    range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1> length;
    if (!length.try_set(len)) return;
    auto* dispatch = static_cast<GrpcClientDispatch<Loop>*>(ctx);
    GrpcExchange* x = grpc_find(dispatch->loop->pool, h, sid);
    if (!x) {
        grpc_discard_receive_data(h, sid, len);
        return;
    }
    constexpr i64 kCapacity = sizeof(x->download);
    range_int<0, kCapacity + 1> previous;
    const bool kValidPrevious = previous.try_set(x->download_len);
    const auto kBuffered = previous + length;
    u8 failure = 0;
    if (!kValidPrevious || kBuffered.value() > kCapacity ||
        (x->grpc_web && kBuffered.value() > kGrpcWebMaxPayload + 5)) {
        failure = 8;
    } else if (!grpc_count_bytes(&x->response_bytes, length.to_u64()) ||
               (x->has_response_length &&
                (x->expected_response_bytes < 0 ||
                 x->response_bytes >
                     range_int(x->expected_response_bytes).max(range_int(u32{0})).to_u64())) ||
               x->failure == 13) {
        failure = 13;
    }
    if (failure) {
        // HTTP/2 already counted this DATA. Detach returns credit for buffered bytes.
        grpc_discard_receive_data(h, sid, len);
        x->failure = failure;
        x->response_end = true;
        grpc_detach_upstream_exchange(dispatch->loop, h, *x);
        return;
    }
    if (len) __builtin_memcpy(x->download + previous.index(), data, length.to_u64());
    x->download_len = kBuffered.value();
    if (x->grpc_web) grpc_discard_receive_data(h, sid, length.value());
    if (x->ws() && x->ws_accepted) {
        Connection* up = grpc_resolve_conn(dispatch->loop, x->upstream);
        Http2Conn* up_h2 = up ? grpc_resolve_h2(dispatch->loop, *up) : nullptr;
        if (!ws_h2_process(*x, false, up_h2)) x->failure = 13;
        if (end) ws_h2_eof(*x, false, up_h2);
        if (Connection* down = grpc_resolve_conn(dispatch->loop, x->downstream))
            grpc_refresh_timer(dispatch->loop, *down);
        return;
    }
    if (end) {
        if (x->grpc_web) {
            x->failure = 13;
            x->response_end = true;
            grpc_detach_upstream_exchange(dispatch->loop, h, *x);
            return;
        }
        if (x->has_response_length &&
            (x->expected_response_bytes < 0 ||
             x->response_bytes !=
                 range_int(x->expected_response_bytes).max(range_int(u32{0})).to_u64()))
            x->failure = 13;
        else if (!x->failure && !x->websocket)
            x->failure = 2;
        x->response_end = true;
        if (!x->websocket || x->request_end_sent) grpc_release_slot(dispatch->loop, *x);
    }  // gRPC requires status trailers.
}
template <typename Loop>
void grpc_response_reset(void* ctx, Http2Conn& h, u32 sid, Http2Error error) {
    auto* d = reinterpret_cast<GrpcClientDispatch<Loop>*>(ctx);
    if (GrpcExchange* x = grpc_find(d->loop->pool, h, sid);
        x && (!x->response_end || (x->websocket && !x->request_end_sent))) {
        switch (error) {
            case Http2Error::Cancel:
                x->failure = 1;
                break;
            case Http2Error::RefusedStream:
                x->failure = 14;
                break;
            case Http2Error::EnhanceYourCalm:
                x->failure = 8;
                break;
            case Http2Error::InadequateSecurity:
                x->failure = 7;
                break;
            default:
                x->failure = 13;
                break;
        }
        x->response_end = true;
        grpc_discard_buffered_response_data(h, *x);
        if (x->grpc_web) x->download_len = 0;
        const ConnHandle down_handle = x->downstream;
        if (auto* stream = h.find_stream(x->upstream_stream))
            stream->state = Http2StreamState::Closed;
        grpc_detach(h, x);
        x->upstream = ConnHandle::invalid();
        grpc_release_slot(d->loop, *x);
        if (Connection* down = grpc_resolve_conn(d->loop, down_handle))
            grpc_kick_downstream(d->loop, *down);
    }
}

[[nodiscard]] inline const u8* grpc_output(GrpcExchange& x,
                                           bool from_client,
                                           i64* length,
                                           Http2Conn* owner_h2 = nullptr) {
    if (x.ws() && x.ws_accepted) {
        if (!ws_h2_process(x, from_client, owner_h2)) {
            x.failure = 13;
            *length = 0;
            return nullptr;
        }
        return ws_h2_output(x, from_client, length);
    }
    if (x.grpc_web) {
        range_int<0, __int128_t{GrpcExchange::kHeaders} + 1> total, offset;
        if (!total.try_set(from_client ? x.web_upload_len : x.web_result_len) ||
            !offset.try_set(from_client ? x.web_upload_offset : x.web_result_offset) ||
            offset.value() > total.value()) {
            x.failure = 13;
            *length = 0;
            return nullptr;
        }
        *length = (total - offset).max(range_constant<0>()).value();
        return (from_client ? x.request_trailers : x.response_trailers) + offset.index();
    }
    range_int<0, GrpcExchange::kWindow + 1> buffered;
    if (!buffered.try_set(from_client ? x.upload_len : x.download_len)) {
        x.failure = 13;
        *length = 0;
        return nullptr;
    }
    *length = buffered.value();
    return from_client ? x.upload : x.download;
}
template <typename Loop>
[[nodiscard]] inline const u8* grpc_output(Loop* loop,
                                           GrpcExchange& x,
                                           bool from_client,
                                           i64* length) {
    Connection* owner = grpc_resolve_conn(loop, from_client ? x.downstream : x.upstream);
    Http2Conn* owner_h2 = owner ? grpc_resolve_h2(loop, *owner) : nullptr;
    return grpc_output(x, from_client, length, owner_h2);
}
[[nodiscard]] inline bool grpc_output_bounded_amount(i64 length, i64 capacity, i64* out) {
    if (!out || length < 0 || capacity < 0) return false;
    *out = length < capacity ? length : capacity;
    return true;
}
[[nodiscard]] inline bool grpc_data_send_windows(decltype(Http2Stream::send_window) stream_window,
                                                 i64 connection_window,
                                                 range_int<0, __int128_t{UINT32_MAX} + 1> amount,
                                                 decltype(Http2Stream::send_window)* stream_after,
                                                 i64* connection_after) {
    range_int<0, __int128_t{INT32_MAX} + 1> next_stream;
    range_int<0, kI64ExclusiveEnd> connection, next_connection;
    if (!connection.try_set(connection_window) ||
        !next_stream.try_set((range_int{stream_window} - amount).value()) ||
        !next_connection.try_set((connection - amount).value()))
        return false;
    *stream_after = next_stream.to<decltype(Http2Stream::send_window)>();
    *connection_after = next_connection.value();
    return true;
}
inline void grpc_consume_output(GrpcExchange& x,
                                bool from_client,
                                i64 length,
                                Http2Conn* owner_h2 = nullptr) {
    if (x.grpc_web) {
        range_int<0, __int128_t{GrpcExchange::kHeaders} + 1> total, offset, amount;
        if (!total.try_set(from_client ? x.web_upload_len : x.web_result_len) ||
            !offset.try_set(from_client ? x.web_upload_offset : x.web_result_offset) ||
            !amount.try_set(length) || (offset + amount).value() > total.value()) {
            x.failure = 13;
            return;
        }
        (from_client ? x.web_upload_offset : x.web_result_offset) = (offset + amount).value();
        return;
    }
    if (x.ws() && x.ws_accepted) {
        if (!ws_h2_consume_output(x, from_client, length) ||
            !ws_h2_process(x, from_client, owner_h2))
            x.failure = 13;
    } else {
        if (!grpc_pop(from_client ? x.upload : x.download,
                      from_client ? &x.upload_len : &x.download_len,
                      length)) {
            x.failure = 13;
            return;
        }
        if (owner_h2 && !owner_h2->grpc.websocket_http1 &&
            !owner_h2->grpc.websocket_http1_downstream &&
            !owner_h2->consume_data(from_client ? x.downstream_stream : x.upstream_stream, length))
            x.failure = 13;
    }
}
template <typename Loop>
inline void grpc_consume_output(Loop* loop, GrpcExchange& x, bool from_client, i64 length) {
    Connection* owner = grpc_resolve_conn(loop, from_client ? x.downstream : x.upstream);
    Http2Conn* owner_h2 = owner ? grpc_resolve_h2(loop, *owner) : nullptr;
    grpc_consume_output(x, from_client, length, owner_h2);
}

template <typename Loop>
void grpc_on_upstream_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    const i64 progress = conn.send_progress;
    const i64 length = conn.send_buf.len();
    const i64 sent = ev.result;
    i64 next = 0;
    if (sent <= 0 || progress > length || !try_sum(progress, sent, &next) || next > length || !h2) {
        if (h2) grpc_record_session_failure(loop, conn, monotonic_us());
        loop->close_conn(conn);
        return;
    }
    if (h2->grpc.client_tls.ssl_ctx && !h2->grpc.tls_verified) {
        SSL* ssl = conn.tls_engine.ssl ? conn.tls_engine.ssl : conn.tls;
        if (!tls_client_peer_valid(ssl, !h2->grpc.websocket_http1)) {
            grpc_record_handshake_result(loop, conn, false, monotonic_us());
            loop->close_conn(conn);
            return;
        }
        h2->grpc.tls_verified = true;
    }
    if (!range_int{next}.to(&conn.send_progress)) {
        loop->close_conn(conn);
        return;
    }
    if (next < length) {
        const auto remaining =
            (range_int{length}.max(range_constant<0>()) - range_int{next}.max(range_constant<0>()))
                .value();
        if (remaining > range_constant<UINT32_MAX>().value() ||
            !loop->submit_send(conn, conn.send_buf.data() + next, remaining))
            loop->close_conn(conn);
        return;
    }
    conn.send_progress = 0;
    conn.send_buf.reset();
    for (auto handle : h2->grpc.streams)
        if (GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            x && x->ws() && x->ws_accepted)
            ws_h2_sent(*x, true);
    conn.on_send = nullptr;
    grpc_on_upstream_data<Loop>(lp, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 0});
}

template <typename Loop>
void grpc_drive_upstream(Loop* loop, Connection& conn) {
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2) return;
    if (h2->grpc.websocket_http1) {
        h2ws_h1_drive(loop, conn);
        return;
    }
    auto& h = *h2;
    auto& g = h.grpc;
    if (g.connecting || conn.on_send || g.busy) return;
    constexpr auto kControlCapacity = range_constant<sizeof(g.control)>();
    using ControlLength = range_int<0, kControlCapacity.value() + 1>;
    ControlLength offset;
    if (h.recv_credit_failed || !offset.try_set(g.control_len)) {
        loop->close_conn(conn);
        return;
    }
    // Readiness backends bootstrap SSL_connect through the preface write;
    // never send an RPC header until peer identity and h2 ALPN are verified.
    if (g.client_tls.ssl_ctx && !g.tls_verified && g.preface_sent) return;
    g.busy = true;
    grpc_flush_pending_cancels(h);
    if (!offset.try_set(g.control_len)) {
        g.busy = false;
        loop->close_conn(conn);
        return;
    }
    const auto available = kControlCapacity - offset;
    range_int<0, kControlCapacity.value()> start;
    if (h.conn_recv_credit &&
        start.try_set_at_most(offset, kControlCapacity - range_constant<26>())) {
        i64 written = 0;
        const auto result =
            h.process(nullptr, 0, g.control + start.index(), available.value(), &written);
        if (result.close) {
            g.busy = false;
            loop->close_conn(conn);
            return;
        }
        ControlLength amount, next;
        if (!amount.try_set(written) || !next.try_set_at_most(offset + amount, kControlCapacity)) {
            g.busy = false;
            loop->close_conn(conn);
            return;
        }
        g.control_len = next.value();
    }
    u8* out = conn.send_buf.write_ptr();
    i64 n = 0;
    if (!g.preface_sent) {
        constexpr auto preface = range_constant<kClientPrefaceLen>();
        __builtin_memcpy(out, kClientPreface, preface.to_u64());
        const auto settings_len = write_settings_frame(out + preface.index(), h.our_settings);
        n = (preface + settings_len).to<decltype(n)>();
        g.preface_sent = true;
    } else if (g.control_len) {
        range_int<0, range_constant<sizeof(g.control)>().value() + 1> control_len;
        if (!control_len.try_set(g.control_len)) {
            loop->close_conn(conn);
            return;
        }
        n = control_len.value();
        __builtin_memcpy(out, g.control, control_len.to_u64());
        g.control_len = 0;
    } else {
        range_int<0, GrpcProxyState::kStreamSlots + 1> opened;
        u32 next_header = 0x7fffffffu;
        for (auto handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x) continue;
            auto* stream = h.find_stream(x->upstream_stream);
            if (x->request_headers_sent) {
                if (stream && stream->state != Http2StreamState::Closed) grpc_advance_count(opened);
                continue;
            }
            if (x->failure || (x->response_end && !x->ws_accepted)) continue;
            if (x->upstream_stream < next_header) next_header = x->upstream_stream;
        }
        GrpcProxyState::Slot step;
        do {
            GrpcProxyState::Slot cursor;
            if (!g.read_cursor(&cursor)) break;
            const auto kSlot = grpc_stream_slot(cursor, step);
            step = grpc_stream_slot(step, GrpcProxyState::Slot::constant<1>());
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, kSlot.at(g.streams));
            if (!x || x->failure || (x->response_end && !x->ws_accepted)) continue;
            auto* stream = h.find_stream(x->upstream_stream);
            if (!stream) continue;
            i64 output_len = 0;
            const u8* output = grpc_output(loop, *x, true, &output_len);
            if (x->failure) continue;
            if (!x->request_headers_sent) {
                // Stream creation is ordered even when DATA is round-robin.
                if (x->upstream_stream != next_header) continue;
                if (!h.peer_settings_seen || (h.peer_settings.has_max_concurrent_streams &&
                                              opened >= h.peer_settings.max_concurrent_streams))
                    continue;
                if (x->websocket && !h.peer_settings.enable_connect_protocol) {
                    x->failure = 14;
                    x->response_end = true;
                    continue;  // no Extended CONNECT bytes sent without the peer's opt-in
                }
                range_int<0, range_constant<sizeof(x->request_headers)>().value() + 1> headers_len;
                if (!headers_len.try_set(x->request_headers_len)) {
                    x->failure = 13;
                    continue;
                }
                n = headers_len.value();
                __builtin_memcpy(out, x->request_headers, headers_len.to_u64());
                x->request_headers_sent = true;
            } else if ((!x->websocket || x->ws_accepted) && output_len && stream->send_window > 0 &&
                       h.conn_send_window > 0) {
                const auto capacity = range_int{conn.send_buf.write_avail()};
                const auto room = capacity - range_constant<kFrameHeaderSize>();
                if (room <= 0) continue;
                const auto amount = range_int{output_len}
                                        .min(room)
                                        .min(range_int{h.peer_settings.max_frame_size})
                                        .min(range_int{stream->send_window})
                                        .min(range_int{h.conn_send_window});
                range_int<0, __int128_t{UINT32_MAX} + 1> admitted_amount;
                decltype(stream->send_window) next_stream_window = 0;
                i64 next_connection_window = 0;
                if (!admitted_amount.try_set(amount.value()) ||
                    !grpc_data_send_windows(stream->send_window,
                                            h.conn_send_window,
                                            admitted_amount,
                                            &next_stream_window,
                                            &next_connection_window)) {
                    x->failure = 13;
                    continue;
                }
                if (!range_int{http2_write_data(out,
                                                capacity.value(),
                                                x->upstream_stream,
                                                output,
                                                admitted_amount.value(),
                                                false)}
                         .to(&n)) {
                    x->failure = 13;
                    continue;
                }
                if (n == 0) continue;
                grpc_consume_output(loop, *x, true, admitted_amount.value());
                stream->send_window = next_stream_window;
                h.conn_send_window = next_connection_window;
            } else if ((!x->websocket || x->ws_accepted) && !output_len && !x->upload_len &&
                       x->request_end && !x->request_end_sent) {
                if (x->request_trailers_len) {
                    n = x->request_trailers_len;
                    __builtin_memcpy(out, x->request_trailers, x->request_trailers_len);
                } else if (!range_int{http2_write_data(out,
                                                       conn.send_buf.write_avail(),
                                                       x->upstream_stream,
                                                       nullptr,
                                                       0,
                                                       true)}
                                .to(&n)) {
                    x->failure = 13;
                    continue;
                }
                if (n == 0) continue;
                x->request_end_sent = true;
                stream->state = stream->state == Http2StreamState::HalfClosedRemote
                                    ? Http2StreamState::Closed
                                    : Http2StreamState::HalfClosedLocal;
            }
            if (n) {
                g.set_cursor(grpc_stream_slot(kSlot, GrpcProxyState::Slot::constant<1>()));
                break;
            }
        } while (step.value() != 0);
    }
    if (n) {
        conn.send_buf.commit(n);
        conn.on_send = &grpc_on_upstream_sent<Loop>;
        if (!loop->submit_send(conn, conn.send_buf.data(), n)) {
            loop->close_conn(conn);
            return;
        }
    }
    // Window credit may have become available for any downstream session.
    for (auto handle : g.streams) {
        GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
        if (!x) continue;
        if (Connection* down = grpc_resolve_conn(loop, x->downstream))
            grpc_kick_downstream(loop, *down);
    }
    g.busy = false;
}

template <typename Loop>
void grpc_tls_ready(Loop* loop, Connection& conn) {
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2) return;
    h2->grpc.tls_verified = true;
    h2->grpc.connecting = false;
    grpc_drive_upstream(loop, conn);
}

template <typename Loop>
void grpc_on_upstream_data(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = reinterpret_cast<Loop*>(lp);
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (h2 && h2->grpc.websocket_http1) {
        h2ws_h1_received<Loop>(lp, conn, ev);
        return;
    }
    if (ev.result <= 0 || !h2) {
        if (h2) {
            if (h2->grpc.client_tls.ssl_ctx && !h2->grpc.tls_verified)
                grpc_record_handshake_result(loop, conn, false, monotonic_us());
            else
                grpc_record_session_failure(loop, conn, monotonic_us());
        }
        loop->close_conn(conn);
        return;
    }
    auto& h = *h2;
    auto& g = h.grpc;
    if (g.connecting) return;
    if (g.client_tls.ssl_ctx && !g.tls_verified) {
        SSL* ssl = conn.tls_engine.ssl ? conn.tls_engine.ssl : conn.tls;
        // Downstream window-credit pumps may call this without a network read.
        // An in-progress client handshake has not produced a peer verdict yet.
        if (ssl && !tls_handshake_finished(ssl)) return;
        if (!tls_client_peer_valid(ssl)) {
            grpc_record_handshake_result(loop, conn, false, monotonic_us());
            loop->close_conn(conn);
            return;
        }
        g.tls_verified = true;
    }
    GrpcClientDispatch<Loop> dispatch{loop, grpc_conn_handle_of(loop, conn)};
    ScopedH2Dispatch<Loop, Connection> dispatch_guard(loop,
                                                      conn,
                                                      &grpc_response_headers<Loop>,
                                                      &grpc_response_trailers<Loop>,
                                                      &grpc_response_data<Loop>,
                                                      &grpc_response_reset<Loop>);
    const bool settings_seen_before = h.peer_settings_seen;
    g.busy = true;
    i64 written = 0;
    struct DownstreamSnapshot {
        ConnHandle conn_handle;
        H2Handle h2_handle;
        u32 handler_gen;
    } downstreams[GrpcProxyState::kStreamSlots];
    range_int<0, GrpcProxyState::kStreamSlots + 1> downstream_count;
    for (auto handle : g.streams) {
        GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
        if (!x || !x->downstream.valid()) continue;
        bool seen = false;
        for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(downstream_count.value()))
            if (i.at(downstreams).conn_handle == x->downstream) seen = true;
        if (!seen) {
            Connection* down = grpc_resolve_conn(loop, x->downstream);
            if (!down) continue;
            GrpcProxyState::Slot slot;
            if (slot.try_set(downstream_count.value())) {
                slot.at(downstreams) = {
                    x->downstream, grpc_h2_handle_of(loop, *down), down->handler_gen};
                downstream_count = slot + range_constant<1>();
            }
        }
    }
    constexpr auto kControlCapacity = range_constant<sizeof(g.control)>();
    using ControlLength = range_int<0, kControlCapacity.value() + 1>;
    ControlLength offset;
    if (!offset.try_set(g.control_len)) {
        g.busy = false;
        loop->close_conn(conn);
        return;
    }
    const auto available = kControlCapacity - offset;
    range_int<0, kControlCapacity.value()> slot;
    u8* const output =
        slot.try_set(offset.value()) ? g.control + slot.index() : g.control + offset.index();
    const auto result = h.process(
        conn.recv_buf.data(), conn.recv_buf.len(), output, available.value(), &written, &dispatch);
    // Frame callbacks may have queued a cancel, so append to the current count.
    ControlLength amount, next;
    if (!offset.try_set(g.control_len) || !amount.try_set(written) ||
        !next.try_set_at_most(offset + amount, kControlCapacity)) {
        g.busy = false;
        loop->close_conn(conn);
        return;
    }
    g.control_len = next.value();
    grpc_flush_pending_cancels(h);
    if (result.consumed > range_int{conn.recv_buf.len()}.value()) {
        g.busy = false;
        loop->close_conn(conn);
        return;
    }
    conn.consume_request_receive_buffer(result.consumed);
    if (result.close) {
        grpc_record_session_failure(loop, conn, monotonic_us());
        g.busy = false;
        loop->close_conn(conn);
        return;
    }
    if (!settings_seen_before && h.peer_settings_seen)
        grpc_record_handshake_result(loop, conn, true, monotonic_us());
    for (const auto i : ::safecpp::checked_index_range<64>::constant<64>()) {
        GrpcExchange* x = grpc_resolve_exchange(loop->pool, g.streams[i.index()]);
        if (!x) continue;
        if (grpc_rejected_by_goaway(h, *x)) {
            x->failure = 14;
            x->response_end = true;
            grpc_detach_upstream_exchange(loop, h, *x);
        }
    }
    // RST/GOAWAY callbacks run while the H2 parser is busy. Snapshot
    // downstream connections before parsing because callbacks may detach the
    // exchange, then kick each connection once after releasing busy.
    g.busy = false;
    // A timer-arm failure can leave a downstream error parked indefinitely.
    for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(downstream_count.value())) {
        auto& snapshot = i.at(downstreams);
        Connection* resolved_conn = grpc_resolve_conn(loop, snapshot.conn_handle);
        if (!resolved_conn || resolved_conn->h2.empty() ||
            resolved_conn->handler_gen != snapshot.handler_gen)
            continue;
        if (snapshot.h2_handle.valid() && (resolved_conn->h2.handle() != snapshot.h2_handle ||
                                           !grpc_resolve_h2(loop, snapshot.h2_handle)))
            continue;
        grpc_refresh_timer(loop, *resolved_conn);
        grpc_kick_downstream(loop, *resolved_conn);
    }
    grpc_drive_upstream(loop, conn);
    if (!conn.h2.empty() && !loop->submit_recv(conn)) loop->close_conn(conn);
}

template <typename Loop>
void grpc_connected(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (ev.result < 0 || !h2) {
        grpc_record_connect_result(loop, conn, false, monotonic_us());
        loop->close_conn(conn);
        return;
    }
    // Transfer the connected socket from the backend's connect registration to
    // ordinary full-duplex I/O on this dedicated upstream Connection slot.
    if constexpr (requires { loop->backend.detach_upstream(conn, &conn.fd); }) {
        i32 fd = -1;
        if (!loop->backend.detach_upstream(conn, &fd)) {
            conn.fd = -1;
            loop->close_conn(conn);
            return;
        }
        conn.fd = fd;
    } else
        conn.upstream_fd = -1;
    const auto& target = conn.request_config.config_ptr()->upstreams[conn.upstream_idx];
    if (target.tls.enabled) {
        auto& context = h2->grpc.client_tls;
        if (!init_tls_client_context(context, target.tls, !h2->grpc.websocket_http1)) {
            grpc_record_handshake_result(loop, conn, false, monotonic_us());
            loop->close_conn(conn);
            return;
        }
        if constexpr (requires { loop->tls_setup(conn, &context, target.tls.server_name); }) {
            if (!loop->tls_setup(conn, &context, target.tls.server_name) ||
                !loop->grow_h2_tls_input(conn)) {
                grpc_record_handshake_result(loop, conn, false, monotonic_us());
                loop->close_conn(conn);
                return;
            }
            conn.tls_pending_on_recv = &grpc_on_upstream_data<Loop>;
            tls_process(loop, conn);
            return;
        } else {
            auto ssl = create_tls_client_ssl(context, conn.fd, target.tls.server_name);
            if (!ssl) {
                grpc_record_handshake_result(loop, conn, false, monotonic_us());
                loop->close_conn(conn);
                return;
            }
            conn.tls = ssl.value();
            conn.tls_active = true;
            conn.tls_handshake_complete = false;
        }
    }
    h2->grpc.connecting = false;
    conn.set_slots(&grpc_on_upstream_data<Loop>, nullptr, nullptr, nullptr);
    grpc_drive_upstream(loop, conn);
    if (!conn.h2.empty() && !loop->submit_recv(conn)) loop->close_conn(conn);
}

[[nodiscard]] inline bool grpc_upstream_reusable(const Connection& conn,
                                                 const Http2Conn* h2,
                                                 const RouteConfig* cfg,
                                                 u16 upstream_id,
                                                 i64 backend_idx) {
    return h2 != nullptr && conn.request_config.config_ptr() == cfg &&
           conn.upstream_idx == upstream_id &&
           range_int{conn.upstream_backend_idx}.value() == backend_idx && !h2->peer_goaway &&
           !h2->recv_credit_failed && h2->grpc.active < 64 && h2->last_stream_id < 0x7ffffffdu;
}

template <typename Loop>
[[nodiscard]] bool grpc_start_impl(Loop* loop,
                                   Connection& down,
                                   Http2WireStreamId sid,
                                   const RouteConfig* cfg,
                                   u16 uid,
                                   const hpack::Header* hs,
                                   i64 nh,
                                   const ParsedRequest& req,
                                   bool end,
                                   const u8* web_body = nullptr,
                                   i64 web_body_len = 0,
                                   bool web_default_type = false,
                                   bool json_mode = false) {
    if (nh < 0 || nh > range_constant<Http2Conn::kMaxHeadersPerReq>().value()) return false;
    Http2Conn* down_h2 = grpc_resolve_h2(loop, down);
    if (!down_h2) return false;
    auto* downstream_stream = down_h2->find_stream(sid);
    const bool kWebsocket =
        RUT_ENABLE_WEBSOCKET && downstream_stream && downstream_stream->websocket;
    if (!cfg || uid >= cfg->upstream_count || (!cfg->upstreams[uid].http2 && !kWebsocket) ||
        (!kWebsocket && (req.method != HttpMethod::POST || !grpc_request(req))) ||
        (kWebsocket && (req.method != HttpMethod::CONNECT || end)) || down_h2->grpc.active >= 64)
        return false;
    if (down.dynamic_endpoint_addr_len != 0 || down.dynamic_endpoint_pinned()) return false;
    if constexpr (requires {
                      loop->has_dynamic_endpoint_group(cfg, range_constant<0>().value());
                  }) {
        if (loop->has_dynamic_endpoint_group(cfg, uid)) return false;
    }
    const auto& target = cfg->upstreams[uid];
    const bool kHttp1 = kWebsocket && !target.http2;
    if (!target.addr_count || down.shard_id >= kMaxShards ||
        cfg->backend_selection.constructed() != kMaxShards ||
        !forward_load_balance_valid(down.forward_load_balance))
        return false;
    const u64 now = monotonic_us();
    u64 deadline_base = now;
    if (down_h2->async_stream == sid && down_h2->async_headers_received_us)
        deadline_base = down_h2->async_headers_received_us;
    else if (auto* stream = down_h2->find_stream(sid); stream && stream->headers_received_us)
        deadline_base = stream->headers_received_us;
    u64 deadline = 0;
    if (web_body) {
        if (add_overflow(deadline_base, u64{30'000'000}, &deadline)) return false;
    }
    if (kWebsocket) {
        u64 timeout_us = 30'000'000;
        if constexpr (requires { loop->upstream_timeout; })
            timeout_us = range_int{loop->upstream_timeout}.template scaled_by<1'000'000>().to_u64();
        if (add_overflow(deadline_base, timeout_us, &deadline)) return false;
    }
    for (::safecpp::range_int<0> i; i < nh; ++i) {
        if (kWebsocket || !hs[i.index()].name.eq({"grpc-timeout", 12})) continue;
        u64 timeout = 0;
        if (deadline || !grpc_timeout(hs[i.index()].value, &timeout)) return false;
        if (add_overflow(deadline_base, timeout, &deadline)) return false;
    }
    const u32 backend =
        (target.hc_require_initial_success || !target.failover_mask.empty()) &&
                !current_health_generation(loop, cfg)
            ? target.addr_count
            : select_forward_backend(
                  cfg, down.shard_id, down.forward_load_balance, uid, target.addr_count, now);
    range_int<0, 256> backend_idx;
    if (backend >= target.addr_count || !backend_idx.try_set(backend)) return false;
    const ConnHandle down_handle = grpc_conn_handle_of(loop, down);
    if (!down_handle.valid()) return false;
    Connection* up = nullptr;
    for (ConnHandle cur = loop->grpc_upstreams; cur.valid();) {
        if (kHttp1) break;
        Connection* c = grpc_resolve_conn(loop, cur);
        Http2Conn* c_h2 = c ? grpc_resolve_h2(loop, *c) : nullptr;
        if (!c || !c_h2) break;
        if (grpc_upstream_reusable(*c, c_h2, cfg, uid, backend)) {
            up = c;
            break;
        }
        cur = c_h2->grpc.pool_next;
    }
    GrpcExchange* x = grpc_allocate_exchange(loop->pool);
    if (!x) return false;
    x->websocket = kWebsocket;
    ParsedRequest inspected_request;
    const ParsedRequest* opening_request = &req;
    range_int<1, __int128_t{RouteConfig::kMaxRoutes} + 1> route_ref;
    const i64 route_index = route_ref.try_set(downstream_stream->websocket_route_ref)
                                ? (route_ref - range_constant<1>()).value()
                                : -1;
    const RouteEntry* ws_route = cfg ? cfg->route_at(route_index) : nullptr;
    if (kWebsocket && ws_route != nullptr && ws_route->ws_terminate) {
        if (!ws_h2_create(loop->pool, *x, *ws_route, down, cfg, route_index) ||
            !ws_h2_prepare_request(*x->ws(), req, &inspected_request)) {
            if (x->ws()) downstream_stream->websocket_open_error = 400;
            grpc_destroy_exchange(loop->pool, *x);
            return false;
        }
        opening_request = &inspected_request;
    }
    i64 offers_len = 0;
    if (kWebsocket && ws_prepare_h2_handshake(
                          *opening_request, x->ws_offers, sizeof(x->ws_offers), &offers_len) !=
                          WsHandshakeRequestResult::Ready) {
        grpc_destroy_exchange(loop->pool, *x);
        return false;
    }
    if (!grpc_snapshot_response_mutations(down, *x)) {
        grpc_release_backend_active(*x);
        grpc_destroy_exchange(loop->pool, *x);
        return false;
    }
    if (kWebsocket) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < down.resp_header_mutation_count;
             ++i) {
            const Str kName = down.resp_header_mutations[i.index()].name;
            if (http_header_name_eq_ci(
                    kName.ptr, kName.len.value(), "sec-websocket-protocol", 22) ||
                http_header_name_eq_ci(
                    kName.ptr, kName.len.value(), "sec-websocket-extensions", 24) ||
                http_header_name_eq_ci(kName.ptr, kName.len.value(), "sec-websocket-accept", 20) ||
                http_header_name_eq_ci(kName.ptr, kName.len.value(), "sec-websocket-key", 17)) {
                grpc_destroy_exchange(loop->pool, *x);
                return false;
            }
        }
    }
    if (end && req.has_content_length && req.content_length != 0) x->failure = 13;
    bool fresh = false;
    Http2Conn* up_h2 = up ? grpc_resolve_h2(loop, *up) : nullptr;
    if (!up) {
        up = loop->alloc_conn();
        if (!up) {
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            return false;
        }
        up->set_metrics_client(false);
        if (!loop->alloc_h2(*up) || !grpc_grow_recv(loop, *up)) {
            loop->close_conn(*up);
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            return false;
        }
        up_h2 = grpc_resolve_h2(loop, *up);
        if (!up_h2) {
            loop->close_conn(*up);
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            return false;
        }
        up_h2->init_client();
        up_h2->grpc.websocket_http1 = kHttp1;
        if (kHttp1) up_h2->peer_settings_seen = true;
        up->protocol = kHttp1 ? ConnProtocol::Http11 : ConnProtocol::Http2;
        up->state = ConnState::ReadingBody;
        up->keep_alive = true;
        up->request_config.set_borrowed(cfg);
        up->upstream_idx = uid;
        up->upstream_backend_idx = backend_idx.to<u8>();
        up_h2->grpc.upstream = true;
        up_h2->grpc.connecting = true;
        grpc_begin_handshake(up_h2->grpc, now);
        const ConnHandle fresh_up_handle = grpc_conn_handle_of(loop, *up);
        if (!fresh_up_handle.valid()) {
            loop->close_conn(*up);
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            return false;
        }
        if (!kHttp1) {
            up_h2->grpc.pool_next = loop->grpc_upstreams;
            loop->grpc_upstreams = fresh_up_handle;
        }
        up->on_close = &grpc_connection_closed<Loop>;
        h2_async_epoch_enter(loop, *up);
        fresh = true;
    }
    if (!up_h2) {
        grpc_release_backend_active(*x);
        grpc_destroy_exchange(loop->pool, *x);
        return false;
    }
    const Http2WireStreamId usid =
        wrap_seq<ProtocolSeqTag>(up_h2->last_stream_id)
            .next(Http2WireStreamId{2})
            .prev(up_h2->last_stream_id == 0 ? Http2WireStreamId{1} : Http2WireStreamId{0})
            .raw();
    auto* stream = up_h2->open_stream(usid);
    auto* down_stream = down_h2->find_stream(sid);
    if (!stream || !down_stream) {
        grpc_release_backend_active(*x);
        grpc_destroy_exchange(loop->pool, *x);
        if (fresh) loop->close_conn(*up);
        return false;
    }
    hpack::Header filtered[Http2Conn::kMaxHeadersPerReq];
    GrpcHeaderCount filtered_n;
    for (::safecpp::range_int<0> i; i < nh; ++i) {
        if (!grpc_request_header_allowed(hs[i.index()]) ||
            filtered_n >= Http2Conn::kMaxHeadersPerReq)
            continue;
        if (x->ws() && hs[i.index()].name.ptr[0] != ':') continue;
        auto header = hs[i.index()];
        if (header.name.eq({":scheme", 7}))
            header.value = target.tls.enabled ? Str{"https", 5} : Str{"http", 4};
        grpc_append_bounded(filtered, filtered_n, header);
    }
    char inspected_names[Http2Conn::kHeaderScratchCap];
    u32 inspected_name_bytes = 0;
    if (x->ws() && !kHttp1) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < opening_request->header_count; ++i) {
            const auto& header = opening_request->headers[i.index()];
            if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "host", 4))
                continue;
            range_int<0, __int128_t{sizeof(inspected_names)} + 1> name_length;
            u32 name_end = 0;
            if (filtered_n >= Http2Conn::kMaxHeadersPerReq ||
                !name_length.try_set(header.name.len.value()) ||
                !(range_int{inspected_name_bytes} + name_length).to(&name_end) ||
                name_end > sizeof(inspected_names)) {
                filtered_n = {};
                break;
            }
            range_int<0, sizeof(inspected_names)> start;
            char* name = start.try_set(inspected_name_bytes)
                             ? inspected_names + start.index()
                             : inspected_names + range_int{inspected_name_bytes}.index();
            for (::safecpp::range_int<0> j; j < header.name.len.value(); ++j) {
                char ch = header.name.ptr[j.index()];
                range_int<'A', 'Z' + 1> upper;
                if (upper.try_set(range_int{ch}.value()))
                    ch = (upper + range_constant<'a' - 'A'>()).to<char>();
                name[j.index()] = ch;
            }
            inspected_name_bytes = name_end;
            const hpack::Header kNormalized{{name, header.name.len.value()}, header.value};
            if (grpc_request_header_allowed(kNormalized))
                grpc_append_bounded(filtered, filtered_n, kNormalized);
        }
    }
    const i64 kWritten = kHttp1 ? ws_build_h1_handshake(*opening_request,
                                                        x->request_headers,
                                                        sizeof(x->request_headers),
                                                        x->ws_offers,
                                                        sizeof(x->ws_offers),
                                                        &offers_len)
                                : (filtered_n != 0 ? http2_write_headers(x->request_headers,
                                                                         sizeof(x->request_headers),
                                                                         usid,
                                                                         filtered,
                                                                         filtered_n.value(),
                                                                         false)
                                                   : 0);
    range_int<0, range_constant<sizeof(x->ws_offers)>().value() + 1> bounded_offers;
    if (!kWritten || !bounded_offers.try_set(offers_len) || kWritten < 0 ||
        kWritten > range_constant<sizeof(x->request_headers)>().value()) {
        stream->state = Http2StreamState::Closed;
        grpc_release_backend_active(*x);
        grpc_destroy_exchange(loop->pool, *x);
        if (fresh) loop->close_conn(*up);
        return false;
    }
    const ConnHandle up_handle = grpc_conn_handle_of(loop, *up);
    if (!up_handle.valid()) {
        stream->state = Http2StreamState::Closed;
        grpc_release_backend_active(*x);
        grpc_destroy_exchange(loop->pool, *x);
        if (fresh) loop->close_conn(*up);
        return false;
    }
    static_assert(range_constant<kGrpcWebMaxPayload + 5>().value() <=
                  range_constant<GrpcExchange::kHeaders>().value());
    range_int<0, kGrpcWebMaxPayload + 6> web_upload_size;
    if (web_body) {
        GrpcWebFrame frame;
        if (grpc_web_parse_request(web_body, web_body_len, &frame) != GrpcWebError::None ||
            !web_upload_size.try_set(web_body_len)) {
            stream->state = Http2StreamState::Closed;
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            if (fresh) loop->close_conn(*up);
            return false;
        }
        x->grpc_web = true;
        x->grpc_json = json_mode;
        x->web_default_content_type = web_default_type;
        x->web_upload_len = web_upload_size.value();
        __builtin_memcpy(x->request_trailers, web_body, web_upload_size.to_u64());
    }
    x->request_headers_len = kWritten;
    x->ws_offers_len = bounded_offers.template to<decltype(x->ws_offers_len)>();
    x->downstream = down_handle;
    x->upstream = up_handle;
    x->downstream_stream = sid;
    x->upstream_stream = usid;
    x->deadline_us = deadline;
    x->has_request_length = req.has_content_length;
    x->expected_request_bytes = req.content_length;
    x->request_end = end || x->grpc_web;
    if (x->grpc_web) {
        x->request_bytes = web_upload_size.to_u64();
        x->has_request_length = true;
        x->expected_request_bytes = web_upload_size.value();
    }
    x->upstream_id = uid;
    if (target.max_inflight) {
        if (!loop->upstream_acquire(uid, target.max_inflight)) {
            stream->state = Http2StreamState::Closed;
            grpc_release_backend_active(*x);
            grpc_destroy_exchange(loop->pool, *x);
            if (fresh) loop->close_conn(*up);
            return false;
        }
        x->slot_held = true;
    }
    x->backend_active = &cfg->backend_selection[down.shard_id].active[uid][backend];
    if (!try_add_to(x->backend_active, 1)) x->backend_active = nullptr;
    x->started_us = now;
    x->observed = !kWebsocket;
    if (!kWebsocket && loop->metrics) loop->metrics->on_grpc_start();
    auto& entry = x->log_entry;
    entry.status = 200;
    entry.method = std::to_underlying(LogHttpMethod::Post);
    entry.shard_id = down.shard_id;
    entry.addr = down.peer_addr;
    entry.target_state = AccessLogTargetState::Unavailable;
    for (::safecpp::range_int<0> i; i < nh; ++i) {
        if (!hs[i.index()].name.eq({":path", 5})) continue;
        const Str kPath = hs[i.index()].value;
        grpc_log_target(entry, kPath, loop->access_log && loop->access_log->path_only);
        break;
    }
    for (range_int<0, sizeof(entry.upstream)> i;
         (i + range_constant<1>()).value() < range_constant<sizeof(entry.upstream)>().value() &&
         i < range_constant<sizeof(target.name)>().value();
         grpc_advance_count(i)) {
        i.at(entry.upstream) = target.name[i.index()];
        if (!target.name[i.index()]) break;
    }
    grpc_attach(*down_h2, x);
    grpc_attach(*up_h2, x);
    stream->manual_window = true;
    if (!x->grpc_web) down_stream->manual_window = true;
    down.on_close = &grpc_connection_closed<Loop>;
    if (x->failure) {
        x->response_end = true;
        grpc_detach_upstream_exchange(loop, *up_h2, *x);
        grpc_refresh_timer(loop, down);
        grpc_kick_downstream(loop, down);
        if (fresh) loop->close_conn(*up);
        return true;
    }
    if (deadline && monotonic_us() >= deadline) {
        grpc_deadline_fired(loop, down);
        if (fresh) loop->close_conn(*up);
        return true;
    }
    if (fresh) {
        up->fd = up->upstream_fd = UpstreamPool::create_socket();
        up->set_slots(nullptr, nullptr, nullptr, &grpc_connected<Loop>);
        if (up->fd < 0 ||
            !loop->submit_connect(*up, &target.addrs[backend], sizeof(target.addrs[backend]))) {
            loop->close_conn(*up);
            return true;
        }
    } else
        grpc_drive_upstream(loop, *up);
    loop->timer.refresh(up, 1);
    loop->timer.refresh(&down, 1);
    grpc_refresh_timer(loop, down);
    return true;
}

template <typename Loop>
[[nodiscard]] bool grpc_start(Loop* loop,
                              Connection& down,
                              Http2WireStreamId sid,
                              const RouteConfig* cfg,
                              u16 uid,
                              const hpack::Header* hs,
                              i64 nh,
                              const ParsedRequest& req,
                              bool end) {
    if (nh < 0 || nh > range_constant<Http2Conn::kMaxHeadersPerReq>().value()) return false;
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                      loop->alloc_conn();
                      loop->disarm_yield_timer(down);
                      loop->arm_throttle_timer(down, u64{1});
                  })
        return grpc_start_impl(loop, down, sid, cfg, uid, hs, nh, req, end);
    else
        return false;
}

// Called from the ordinary H2 serving pump, with the downstream send slice idle.
template <typename Loop>
[[nodiscard]] i64 grpc_pump_downstream(Loop* loop, Connection& down, u8* out, i64 cap) {
    if constexpr (!(requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                  }))
        return 0;
    else {
        StrLength capacity;
        if (!capacity.try_set(cap)) return 0;
        Http2Conn* down_h2 = grpc_resolve_h2(loop, down);
        if (!down_h2) return 0;
        auto& h = *down_h2;
        GrpcProxyState::Slot step;
        do {
            GrpcProxyState::Slot cursor;
            if (!h.grpc.read_cursor(&cursor)) break;
            const auto kSlot = grpc_stream_slot(cursor, step);
            step = grpc_stream_slot(step, GrpcProxyState::Slot::constant<1>());
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, kSlot.at(h.grpc.streams));
            if (!x) continue;
            if (x->websocket && x->response_end_sent && !x->failure) {
                if (x->request_end_sent) grpc_release(loop, x, false);
                continue;
            }
            auto* stream = h.find_stream(x->downstream_stream);
            if (!stream) {
                grpc_release(loop, x, true);
                continue;
            }
            i64 output_len = 0;
            const u8* output = grpc_output(loop, *x, false, &output_len);
            i64 n = 0;
            bool done = false;
            auto write_error = [&] [[nodiscard]] {
                return x->websocket ? h2_websocket_error(out,
                                                         cap,
                                                         x->downstream_stream,
                                                         x->failure,
                                                         x->response_headers_sent)
                                    : grpc_error_headers(out,
                                                         cap,
                                                         x->downstream_stream,
                                                         x->failure,
                                                         x->response_headers_sent);
            };
            if (x->grpc_web && x->failure && !x->response_headers_sent && !x->web_result_len) {
                if (!grpc_web_make_error(*x)) {
                    n = write_error();
                    done = n != 0;
                }
                output = grpc_output(loop, *x, false, &output_len);
            }
            if (x->failure && (!x->grpc_web || !x->web_result_len)) {
                n = write_error();
                done = n != 0;
            } else if (!x->response_headers_sent && x->response_headers_len) {
                range_int<0, range_constant<sizeof(x->response_headers)>().value() + 1> headers_len;
                if (!headers_len.try_set(x->response_headers_len) || headers_len.value() > cap)
                    continue;
                n = headers_len.value();
                __builtin_memcpy(out, x->response_headers, headers_len.to_u64());
                x->response_headers_sent = true;
                done = !x->grpc_web && x->response_end && !x->download_len &&
                       !x->response_trailers_len &&
                       (!x->websocket || (x->response_headers[4] & http2_flag::kEndStream));
            } else if (x->response_headers_sent && output_len && stream->send_window > 0 &&
                       h.conn_send_window > 0 && cap > range_constant<kFrameHeaderSize>().value()) {
                const auto room = capacity - range_constant<kFrameHeaderSize>();
                const auto amount = range_int{output_len}
                                        .min(room)
                                        .min(range_int{h.peer_settings.max_frame_size})
                                        .min(range_int{stream->send_window})
                                        .min(range_int{h.conn_send_window});
                range_int<0, range_int{kMaxAllowedFrameSize}.value() + 1> admitted_amount;
                decltype(stream->send_window) next_stream_window = 0;
                i64 next_connection_window = 0;
                if (!admitted_amount.try_set(amount.value()) ||
                    !grpc_data_send_windows(stream->send_window,
                                            h.conn_send_window,
                                            admitted_amount,
                                            &next_stream_window,
                                            &next_connection_window)) {
                    x->failure = 13;
                    continue;
                }
                if (!grpc_count_bytes(&x->staged_response_bytes, admitted_amount.to_u64())) {
                    x->failure = 13;
                    n = write_error();
                    done = n != 0;
                } else {
                    const bool web_last = x->grpc_web && admitted_amount.value() == output_len;
                    n = http2_write_data(
                        out, cap, x->downstream_stream, output, admitted_amount.value(), web_last);
                    if (web_last && n) done = true;
                    if (n == 0) continue;
                    grpc_consume_output(loop, *x, false, admitted_amount.value());
                    stream->send_window = next_stream_window;
                    h.conn_send_window = next_connection_window;
                }
            } else if (x->websocket && x->response_headers_sent && !output_len &&
                       !x->download_len && x->response_end && !x->response_end_sent &&
                       cap >= range_constant<kFrameHeaderSize>().value()) {
                n = http2_write_data(out, cap, x->downstream_stream, nullptr, 0, true);
                done = x->request_end_sent || !x->ws_accepted;
                // Keep the mapping for a peer that has not half-closed yet.
                if (!done) {
                    h2_close_stream(&h, x->downstream_stream);
                    x->response_end_sent = true;
                }
            } else if (x->response_headers_sent && !x->download_len && x->response_trailers_len) {
                if (range_int{x->response_trailers_len}.value() > cap) continue;
                n = x->response_trailers_len;
                __builtin_memcpy(out, x->response_trailers, x->response_trailers_len);
                done = true;
            }
            const ConnHandle up_handle = x->upstream;
            if (n) h.grpc.set_cursor(grpc_stream_slot(kSlot, GrpcProxyState::Slot::constant<1>()));
            if (done) {
                x->response_end_sent = true;
                if (x->websocket && x->failure && x->response_headers_sent)
                    stream->state = Http2StreamState::Closed;  // RST has no END_STREAM ack
                else
                    h2_close_stream(&h, x->downstream_stream);
                grpc_release(loop, x, x->failure || !x->request_end_sent);
            }
            if (n) {
                if (Connection* up = grpc_resolve_conn(loop, up_handle); up) {
                    if (const Http2Conn* up_h2 = grpc_resolve_h2(loop, *up);
                        up_h2 && !up_h2->grpc.busy && !up_h2->grpc.connecting) {
                        // Flush returned response credit only after progress.
                        grpc_on_upstream_data<Loop>(
                            loop, *up, {up->id, 1, 0, 0, IoEventType::Recv, 0});
                    }
                }
                return n;
            }
        } while (step.value() != 0);
        return 0;
    }
}

template <typename Loop>
void grpc_kick_downstream(Loop* loop, Connection& down) {
    Http2Conn* down_h2 = grpc_resolve_h2(loop, down);
    if (!down_h2 || down_h2->grpc.busy || down.on_send || down_h2->async_stream) return;
    if constexpr (requires {
                      loop->pool.alloc_bulk_lease();
                      loop->upstream_release(u16{});
                  }) {
        if (down_h2->grpc.websocket_http1_downstream) {
            h1ws_h2_received<Loop>(loop, down, {down.id, 1, 0, 0, IoEventType::Recv, 0});
            return;
        }
    }
    on_h2_data<Loop>(loop, down, {down.id, 1, 0, 0, IoEventType::Recv, 0});
}

template <typename Loop>
void grpc_request_data(
    Loop* loop, Connection& down, GrpcExchange& x, const u8* data, i64 len, bool end) {
    range_int<0, range_constant<kMaxAllowedFrameSize>().value() + 1> length;
    if (!length.try_set(len)) return;
    Http2Conn* down_h2 = grpc_resolve_h2(loop, down);
    if (!down_h2) return;
    constexpr i64 kCapacity = sizeof(x.upload);
    range_int<0, kCapacity + 1> previous;
    const bool kValidPrevious = previous.try_set(x.upload_len);
    const bool kCounted = kValidPrevious && grpc_count_bytes(&x.request_bytes, length.to_u64());
    Connection* up = grpc_resolve_conn(loop, x.upstream);
    Http2Conn* up_h2 = up ? grpc_resolve_h2(loop, *up) : nullptr;
    if (x.failure || !up || !up_h2) {
        if (!kCounted && !x.failure) x.failure = 13;
        if (!down_h2->consume_data(x.downstream_stream, len) && !x.failure) x.failure = 13;
        return;
    }
    const auto kBuffered = previous + length;
    if (!kCounted || kBuffered.value() > kCapacity ||
        (x.has_request_length &&
         (x.expected_request_bytes < 0 ||
          x.request_bytes > range_int(x.expected_request_bytes).max(range_int(u32{0})).to_u64() ||
          (end && x.request_bytes !=
                      range_int(x.expected_request_bytes).max(range_int(u32{0})).to_u64())))) {
        grpc_discard_receive_data(*down_h2, x.downstream_stream, len);
        x.failure = 13;
        grpc_detach_upstream_exchange(loop, *up_h2, x);
        return;
    }
    if (len) __builtin_memcpy(x.upload + previous.index(), data, length.to_u64());
    x.upload_len = kBuffered.value();
    if (x.ws()) {
        if (!ws_h2_process(x, true, down_h2)) x.failure = 13;
        if (end) ws_h2_eof(x, true, down_h2);
        const H2Handle downstream_h2_handle = down.h2.handle();
        const u32 handler_gen = down.handler_gen;
        grpc_refresh_timer(loop, down);
        // The H1 bridge closes synchronously when a response send is pending
        // and timer arming fails. Its close callback may release this exchange.
        if (down.h2.handle() != downstream_h2_handle ||
            !grpc_resolve_h2(loop, downstream_h2_handle) || down.handler_gen != handler_gen)
            return;
    } else
        x.request_end = end;
    // A failed exchange is skipped by the driver, which still flushes controls
    // and pumps siblings. Timer-arm failure may have detached this exchange.
    if (Connection* const upstream = grpc_resolve_conn(loop, x.upstream))
        grpc_drive_upstream(loop, *upstream);
}

template <typename Loop>
void grpc_request_trailers(
    void* ctx, Http2Conn& h, Http2WireStreamId sid, const hpack::Header* hs, i64 n, bool) {
    if (n < 0 || n > range_constant<Http2Conn::kMaxHeadersPerReq>().value()) return;
    auto* d = static_cast<H2Dispatch<Loop>*>(ctx);
    if (h.pending_stream == sid && h.pending_grpc_web) {
        h2_clear_pending(h);
        if (Connection* conn = d->conn()) conn->release_gauge_leases_for_stream(sid);
        h2_emit_status(*d, sid, 400);
        return;
    }
    if constexpr (requires {
                      d->loop->grpc_upstreams;
                      d->loop->pool.alloc_bulk_lease();
                  }) {
        GrpcExchange* x = grpc_find(d->loop->pool, h, sid);
        if (!x) return;
        Connection* up = grpc_resolve_conn(d->loop, x->upstream);
        Http2Conn* up_h2 = up ? grpc_resolve_h2(d->loop, *up) : nullptr;
        if (!up || !up_h2) return;
        if (x->websocket) {
            x->failure = 13;
            grpc_detach_upstream_exchange(d->loop, *up_h2, *x);
            return;
        }
        const i64 kWritten = http2_write_headers(
            x->request_trailers, sizeof(x->request_trailers), x->upstream_stream, hs, n, true);
        if (!kWritten || !range_int{kWritten}.to(&x->request_trailers_len)) {
            x->failure = 8;
            grpc_detach_upstream_exchange(d->loop, *up_h2, *x);
            return;
        }
        if (Connection* down = d->conn()) grpc_request_data(d->loop, *down, *x, nullptr, 0, true);
    }
}

[[nodiscard]] inline bool grpc_h1_ws_expired(SlicePool& pool,
                                             const GrpcProxyState& state,
                                             u64 now) {
    if (!state.websocket_http1_downstream) return false;
    for (auto handle : state.streams)
        if (GrpcExchange* x = grpc_resolve_exchange(pool, handle);
            x && x->deadline_us && now >= x->deadline_us &&
            (x->ws_accepted || x->response_headers_sent))
            return true;
    return false;
}

template <typename Loop>
void grpc_refresh_timer(Loop* loop, Connection& conn) {
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2) return;
    auto& g = h2->grpc;
    if (g.upstream) return;
    u64 earliest = 0;
    for (auto handle : g.streams)
        if (GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            x && !x->failure && x->deadline_us && (!earliest || x->deadline_us < earliest))
            earliest = x->deadline_us;
    if (earliest == g.timer_deadline_us) return;
    if (g.timer_deadline_us) {
        if constexpr (requires { loop->disarm_yield_timer(conn); }) loop->disarm_yield_timer(conn);
    }
    g.timer_deadline_us = earliest;
    if (!earliest) return;
    const u64 now = monotonic_us();
    u64 delay = 1;
    if (earliest > now && sub_overflow(earliest, now, &delay)) {
        g.timer_deadline_us = 0;
        return;
    }
    constexpr u64 kMaxDelayUs = 3'600'000'000ull;
    if (delay > kMaxDelayUs) delay = kMaxDelayUs;
    range_int<1, __int128_t{kMaxDelayUs} + 1> bounded_delay;
    if (!bounded_delay.try_set(delay)) {
        g.timer_deadline_us = 0;
        return;
    }
    const u64 delay_ns = bounded_delay.scaled_by<1000>().to_u64();
    if constexpr (!(requires { loop->arm_throttle_timer(conn, u64{}); })) {
        g.timer_deadline_us = 0;
        return;
    } else if (!loop->arm_throttle_timer(conn, u64{delay_ns})) {
        g.timer_deadline_us = 0;
        if (g.websocket_http1_downstream && conn.on_send) {
            loop->close_conn(conn);
            return;
        }
        struct UpstreamSnapshot {
            ConnHandle conn_handle;
            H2Handle h2_handle;
            u32 handler_gen;
        } upstreams[GrpcProxyState::kStreamSlots];
        range_int<0, GrpcProxyState::kStreamSlots + 1> upstream_count;
        struct DownstreamSnapshot {
            ConnHandle conn_handle;
            H2Handle h2_handle;
            u32 handler_gen;
        } downstreams[GrpcProxyState::kStreamSlots];
        range_int<0, GrpcProxyState::kStreamSlots + 1> downstream_count;
        for (auto handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x || !x->downstream.valid()) continue;
            bool seen = false;
            for (const auto i :
                 grpc_indices<GrpcProxyState::kStreamSlots>(downstream_count.value()))
                if (i.at(downstreams).conn_handle == x->downstream) seen = true;
            if (!seen) {
                Connection* down = grpc_resolve_conn(loop, x->downstream);
                if (!down) continue;
                GrpcProxyState::Slot slot;
                if (slot.try_set(downstream_count.value())) {
                    slot.at(downstreams) = {
                        x->downstream, grpc_h2_handle_of(loop, *down), down->handler_gen};
                    downstream_count = slot + range_constant<1>();
                }
            }
        }
        for (auto handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x || !x->deadline_us) continue;
            x->failure = 8;
            const ConnHandle up_handle = x->upstream;
            Connection* up = grpc_resolve_conn(loop, up_handle);
            Http2Conn* up_h2 = up ? grpc_resolve_h2(loop, *up) : nullptr;
            if (!up || !up_h2) continue;
            auto& uh = *up_h2;
            grpc_discard_buffered_response_data(uh, *x);
            if (x->grpc_web) x->download_len = 0;
            if (auto* stream = uh.find_stream(x->upstream_stream)) {
                if (x->request_headers_sent) grpc_queue_cancel(uh, x->upstream_stream);
                stream->state = Http2StreamState::Closed;
            }
            grpc_detach(uh, x);
            x->upstream = ConnHandle::invalid();
            grpc_release_backend_active(*x);
            if (x->slot_held) {
                loop->upstream_release(x->upstream_id);
                x->slot_held = false;
            }
            bool seen_upstream = false;
            for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(upstream_count.value()))
                if (i.at(upstreams).conn_handle == up_handle) seen_upstream = true;
            if (!seen_upstream) {
                GrpcProxyState::Slot slot;
                if (slot.try_set(upstream_count.value())) {
                    slot.at(upstreams) = {up_handle, grpc_h2_handle_of(loop, *up), up->handler_gen};
                    upstream_count = slot + range_constant<1>();
                }
            }
        }
        for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(upstream_count.value())) {
            auto& snapshot = i.at(upstreams);
            Connection* resolved_up = grpc_resolve_conn(loop, snapshot.conn_handle);
            Http2Conn* resolved_up_h2 = resolved_up ? grpc_resolve_h2(loop, *resolved_up) : nullptr;
            if (!resolved_up || !resolved_up_h2 ||
                resolved_up->handler_gen != snapshot.handler_gen || resolved_up_h2->grpc.busy)
                continue;
            if (snapshot.h2_handle.valid() && resolved_up->h2.handle() != snapshot.h2_handle)
                continue;
            grpc_drive_upstream(loop, *resolved_up);
        }
        for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(downstream_count.value())) {
            auto& snapshot = i.at(downstreams);
            Connection* resolved_down = grpc_resolve_conn(loop, snapshot.conn_handle);
            if (!resolved_down || resolved_down->h2.empty() ||
                resolved_down->handler_gen != snapshot.handler_gen)
                continue;
            if (snapshot.h2_handle.valid() && (resolved_down->h2.handle() != snapshot.h2_handle ||
                                               !grpc_resolve_h2(loop, snapshot.h2_handle)))
                continue;
            grpc_kick_downstream(loop, *resolved_down);
        }
        return;
    }
    conn.yield_armed = true;
}

template <typename Loop>
void grpc_deadline_fired(Loop* loop, Connection& conn) {
    conn.yield_armed = false;
    Http2Conn* downstream_h2 = grpc_resolve_h2(loop, conn);
    if (!downstream_h2) return;
    downstream_h2->grpc.timer_deadline_us = 0;
    const u64 now = monotonic_us();
    if (grpc_h1_ws_expired(loop->pool, downstream_h2->grpc, now)) {
        loop->close_conn(conn);
        return;
    }
    const H2Handle downstream_h2_handle = conn.h2.handle();
    const u32 downstream_handler_gen = conn.handler_gen;
    struct UpstreamSnapshot {
        ConnHandle conn_handle;
        H2Handle h2_handle;
        u32 handler_gen;
    } upstreams[GrpcProxyState::kStreamSlots];
    range_int<0, GrpcProxyState::kStreamSlots + 1> upstream_count;
    for (auto handle : downstream_h2->grpc.streams) {
        GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
        if (!x || !x->deadline_us || now < x->deadline_us) continue;
        x->failure = 4;
        const ConnHandle up_handle = x->upstream;
        Connection* up = grpc_resolve_conn(loop, up_handle);
        Http2Conn* up_h2 = up ? grpc_resolve_h2(loop, *up) : nullptr;
        if (!up || !up_h2) continue;
        auto& uh = *up_h2;
        grpc_discard_buffered_response_data(uh, *x);
        if (x->grpc_web) x->download_len = 0;
        if (auto* stream = uh.find_stream(x->upstream_stream)) {
            if (x->request_headers_sent) grpc_queue_cancel(uh, x->upstream_stream);
            stream->state = Http2StreamState::Closed;
        }
        grpc_detach(uh, x);
        x->upstream = ConnHandle::invalid();
        grpc_release_backend_active(*x);
        if (x->slot_held) {
            loop->upstream_release(x->upstream_id);
            x->slot_held = false;
        }
        bool seen_upstream = false;
        for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(upstream_count.value()))
            if (i.at(upstreams).conn_handle == up_handle) seen_upstream = true;
        if (!seen_upstream) {
            GrpcProxyState::Slot slot;
            if (slot.try_set(upstream_count.value())) {
                slot.at(upstreams) = {up_handle, grpc_h2_handle_of(loop, *up), up->handler_gen};
                upstream_count = slot + range_constant<1>();
            }
        }
    }
    for (const auto i : grpc_indices<GrpcProxyState::kStreamSlots>(upstream_count.value())) {
        auto& snapshot = i.at(upstreams);
        Connection* resolved_up = grpc_resolve_conn(loop, snapshot.conn_handle);
        Http2Conn* resolved_up_h2 = resolved_up ? grpc_resolve_h2(loop, *resolved_up) : nullptr;
        if (!resolved_up || !resolved_up_h2 || resolved_up->handler_gen != snapshot.handler_gen ||
            resolved_up_h2->grpc.busy)
            continue;
        if (snapshot.h2_handle.valid() && resolved_up->h2.handle() != snapshot.h2_handle) continue;
        grpc_drive_upstream(loop, *resolved_up);
    }
    if (conn.h2.handle() != downstream_h2_handle || !grpc_resolve_h2(loop, downstream_h2_handle) ||
        conn.handler_gen != downstream_handler_gen)
        return;
    grpc_refresh_timer(loop, conn);
    if (conn.h2.handle() == downstream_h2_handle && grpc_resolve_h2(loop, downstream_h2_handle) &&
        conn.handler_gen == downstream_handler_gen)
        grpc_kick_downstream(loop, conn);
}

template <typename Loop>
void grpc_tick(Loop* loop, Connection& conn) {
    Http2Conn* h2 = grpc_resolve_h2(loop, conn);
    if (!h2) return;
    auto& h = *h2;
    const u64 now = monotonic_us();
    if (grpc_h1_ws_expired(loop->pool, h.grpc, now)) {
        loop->close_conn(conn);
        return;
    }
    if (h.grpc.upstream) {
        const u64 connected_age = grpc_elapsed_us(now, h.grpc.connected_at_us);
        const bool stale_config =
            h.grpc.active == 0 && loop->config_ptr &&
            loop->config_ptr->config_ptr() != conn.request_config.config_ptr();
        if (((h.grpc.connecting || !h.peer_settings_seen) &&
             connected_age >=
                 range_int{loop->upstream_timeout}.template scaled_by<1'000'000>().to_u64()) ||
            stale_config ||
            grpc_idle_upstream_should_close(
                h.grpc,
                h.peer_goaway,
                loop->is_draining(),
                now,
                range_int{loop->keepalive_timeout}.template scaled_by<1'000'000>().to_u64())) {
            grpc_record_session_failure(loop, conn, now);
            loop->close_conn(conn);
            return;
        }
    } else {
        for (auto handle : h.grpc.streams)
            if (GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
                x && x->deadline_us && now >= x->deadline_us)
                x->failure = 4;
        grpc_kick_downstream(loop, conn);
    }
    if (!conn.h2.empty()) loop->timer.refresh(&conn, 1);
}
inline constexpr i64 kGrpcWebAuthorityBytes = sizeof("255.255.255.255:65535") - 1;
using GrpcWebAuthorityLength = range_int<0, kGrpcWebAuthorityBytes + 1>;

[[nodiscard]] inline GrpcWebAuthorityLength grpc_web_authority(char (&out)[kGrpcWebAuthorityBytes],
                                                               const sockaddr_in& address) {
    GrpcWebAuthorityLength used;
    if (address.sin_family != AF_INET || address.sin_port == 0) return {};
    auto append = [&](i64 number, char separator) {
        char scratch[kFormatIntegerBufferSize];
        const Str digits = format_integer(number, scratch);
        range_int<1, 6> length;
        if (!length.try_set(digits.len.value())) return false;
        const auto end = used + length;
        range_int<0, kGrpcWebAuthorityBytes> start, separator_slot;
        if (!start.try_set(used.value()) || (separator && !separator_slot.try_set(end.value())) ||
            !used.try_set(separator ? (end + range_constant<1>()).value() : end.value()))
            return false;
        __builtin_memcpy(out + start.index(), digits.ptr, length.to_u64());
        if (separator) separator_slot.at(out) = separator;
        return true;
    };
    const auto* octets = reinterpret_cast<const u8*>(&address.sin_addr.s_addr);
    for (range_int<0, 4> i;;) {
        if (!append(octets[i.index()], i == 3 ? ':' : '.')) return {};
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (!append(ntohs(address.sin_port), 0)) return {};
    return used;
}

template <typename Loop>
[[nodiscard]] bool grpc_web_start_synth(H2Dispatch<Loop>& d,
                                        Http2WireStreamId sid,
                                        const RouteConfig* cfg,
                                        u16 uid,
                                        const u8* synth,
                                        i64 len,
                                        const u8* body,
                                        i64 body_len,
                                        bool json_mode) {
    Connection* down = d.conn();
    if (!down || !cfg || uid >= cfg->upstream_count || !body || cfg->upstreams[uid].tls.enabled)
        return false;
    if (cfg->upstreams[uid].addr_count != 1) return false;
    char authority[kGrpcWebAuthorityBytes];
    const auto authority_length = grpc_web_authority(authority, cfg->upstreams[uid].addrs[0]);
    if (!authority_length.value()) return false;
    GrpcWebFrame frame;
    if (grpc_web_parse_request(body, body_len, &frame) != GrpcWebError::None) return false;
    range_int<0, UINT32_MAX + 1LL> length;
    if (!length.try_set(len)) return false;
    ParsedRequest req;
    HttpParser parser;
    if (parser.parse(synth, length.to<decltype(HttpParser::header_end)>(), &req) !=
            ParseStatus::Complete ||
        req.method != HttpMethod::POST)
        return false;
    bool default_type = false;
    for (range_int<0, kMaxHeaders> i; i < req.header_count;) {
        const auto& header = req.headers[i.index()];
        if (grpc_header_name(header.name, {"content-type", 12}) &&
            grpc_header_name(header.value, {"application/grpc-web", 20}))
            default_type = true;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    const hpack::Header headers[] = {
        {{":method", 7}, {"POST", 4}},
        {{":path", 5}, req.path},
        {{":scheme", 7}, {"http", 4}},
        {{":authority", 10}, {authority, authority_length.value()}},
        {{"te", 2}, {"trailers", 8}},
        {{"content-type", 12}, {"application/grpc+proto", 22}},
    };
    req.header_count = 1;
    req.headers[0] = {{"content-type", 12}, {"application/grpc+proto", 22}, {}};
    req.has_content_length = false;
    if constexpr (requires {
                      d.loop->grpc_upstreams;
                      d.loop->pool.alloc_bulk_lease();
                      d.loop->alloc_conn();
                      d.loop->disarm_yield_timer(*down);
                      d.loop->arm_throttle_timer(*down, u64{1});
                  })
        return grpc_start_impl(d.loop,
                               *down,
                               sid,
                               cfg,
                               uid,
                               headers,
                               6,
                               req,
                               false,
                               body,
                               body_len,
                               default_type,
                               json_mode);
    else
        return false;
}

template <typename Loop>
[[nodiscard]] bool grpc_start_synth(H2Dispatch<Loop>& d,
                                    Http2WireStreamId sid,
                                    const RouteConfig* cfg,
                                    u16 uid,
                                    const u8* synth,
                                    i64 len,
                                    bool end) {
    Connection* down = d.conn();
    Http2Conn* down_h2 = down ? grpc_resolve_h2(d.loop, *down) : nullptr;
    if (!down || !down_h2) return false;
    range_int<0, UINT32_MAX + 1LL> length;
    if (!length.try_set(len)) return false;
    ParsedRequest req{};
    HttpParser parser{};
    if (parser.parse(synth, length.to<decltype(HttpParser::header_end)>(), &req) !=
        ParseStatus::Complete)
        return false;
    hpack::Header hs[Http2Conn::kMaxHeadersPerReq];
    u8 names[Http2Conn::kHeaderScratchCap];
    u32 used = 0;
    Str host{nullptr, 0};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i)
        if (grpc_header_name(req.headers[i.index()].name, {"host", 4}))
            host = req.headers[i.index()].value;
    if (!host.len.value()) return false;
    const auto* stream = down_h2->find_stream(sid);
    const bool kWebsocket = stream && stream->websocket;
    hs[0] = {{":method", 7}, kWebsocket ? Str{"CONNECT", 7} : Str{"POST", 4}};
    hs[1] = {{":path", 5}, req.path};
    hs[2] = {{":scheme", 7}, {"http", 4}};
    hs[3] = {{":authority", 10}, host};
    hs[4] = kWebsocket ? hpack::Header{{":protocol", 9}, {"websocket", 9}}
                       : hpack::Header{{"te", 2}, {"trailers", 8}};
    u32 n = 5;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
        const auto& header = req.headers[i.index()];
        if (grpc_header_name(header.name, {"host", 4}) ||
            grpc_header_name(header.name, {"te", 2}) ||
            grpc_header_name(header.name, {"connection", 10}))
            continue;
        range_int<0, __int128_t{sizeof(names)} + 1> name_length;
        u32 name_end = 0;
        if (n >= Http2Conn::kMaxHeadersPerReq || !name_length.try_set(header.name.len.value()) ||
            !(range_int{used} + name_length).to(&name_end) || name_end > sizeof(names))
            return false;
        range_int<0, sizeof(names)> start;
        auto* name = start.try_set(used) ? names + start.index() : names + range_int{used}.index();
        for (range_int<0, sizeof(names)> j; j < name_length.value();) {
            const u8 byte = byte_value(header.name.ptr[j.index()]);
            range_int<'A', 'Z' + 1> upper;
            name[j.index()] = upper.try_set(byte)
                                  ? (upper + range_constant<'a' - 'A'>()).template to<u8>()
                                  : byte;
            if (!j.try_set((j + range_constant<1>()).value())) break;
        }
        hs[n] = {{reinterpret_cast<const char*>(name), header.name.len.value()}, header.value};
        n = (range_int{n}.min(range_constant<Http2Conn::kMaxHeadersPerReq>() -
                              range_constant<1>()) +
             range_constant<1>())
                .to<decltype(n)>();
        used = name_end;
    }
    return grpc_start(d.loop, *down, sid, cfg, uid, hs, n, req, end);
}

}  // namespace rut

#include "rut/runtime/callbacks_h1_ws_h2.h"
#include "rut/runtime/callbacks_h2_ws.h"
