#include "rut/runtime/ws_h2.h"

#include "core/placement_new.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/grpc_proxy_state.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_lease.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/ws_extensions.h"
#include "rut/runtime/ws_frame.h"
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace {
bool header_is(Str name, Str expected) {
    return http_header_name_eq_ci(name.ptr, name.len.value(), expected.ptr, expected.len.value());
}
bool offered(const ParsedRequest& request, Str required) {
    if (!required.len.value()) return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < request.header_count; ++i) {
        const auto& h = request.headers[i.index()];
        if (!header_is(h.name, lit_str("sec-websocket-protocol"))) continue;
        if (ws_protocol_list_contains(h.value, required)) return true;
    }
    return false;
}
[[nodiscard]] bool begin_close(WsH2Session& session, u16 code, Str reason) {
    auto& c = session.callback;
    if (c.ws_closing) return true;
    u64 deadline = 0;
    if (add_overflow(monotonic_us(), u64{5000000}, &deadline)) return false;
    if (!c.ws_close_payload.assign(code, reason)) return false;
    c.ws_closing = true;
    c.ws_close_client_need = c.ws_close_upstream_need = true;
    session.close_deadline_us = deadline;
    return true;
}
bool fill_closes(WsH2Session& session) {
    auto& c = session.callback;
    for (const auto index : ::safecpp::checked_index_range<2>::constant<2>()) {
        bool& needed =
            index.to<unsigned>() == 0 ? c.ws_close_upstream_need : c.ws_close_client_need;
        if (!needed || session.output_length[index.index()]) continue;
        u8* output = index.to<unsigned>() == 0 ? c.ws_c2u_out.data() : c.ws_u2c_out.data();
        u64& rng = index.to<unsigned>() == 0 ? c.ws_c2u.mask_rng : c.ws_u2c.mask_rng;
        const i64 kN = ws_emit_close_payload(
            output, session.output_capacity(), index.to<unsigned>() == 0, rng, c.ws_close_payload);
        if (!kN) return false;
        session.output_length[index.index()] = kN;
        session.output_offset[index.index()] = 0;
        session.output_close[index.index()] = true;
        needed = false;
    }
    return true;
}
}  // namespace

[[nodiscard]] bool ws_h2_create(SlicePool& pool,
                                GrpcExchange& exchange,
                                const RouteEntry& route,
                                const Connection& down,
                                const RouteConfig* config,
                                i64 route_index) {
    const bool has_policies = route.ws_forward_text_count || route.ws_close_policy_count;
    if (has_policies && (!config || config->route_at(route_index) != &route)) return false;
    if (exchange.ws() || !route.ws_terminate || !route.ws_frame_handler ||
        !ws_valid_message_capacity(route.ws_max_message_size))
        return false;
    static_assert(sizeof(WsH2Session) <= SlicePool::kSliceSize);
    SliceLease storage = pool.alloc_lease();
    if (!storage) return false;
    auto* session = ::new (storage.data()) WsH2Session{};
    auto& c = session->callback;
    c.reset();
    c.peer_addr = down.peer_addr;
    c.peer_port = down.peer_port;
    c.shard_id = down.shard_id;
    c.tls_active = down.tls_active;
    if (config)
        c.request_config.set_borrowed(config);
    else
        c.request_config = down.request_config;
    if (has_policies) c.ws_policy_route_index = route_index;
    c.json_arena.backend.pool = &pool;
    c.ws_handler = route.ws_frame_handler;
    c.ws_open_handler = route.ws_open_handler;
    c.ws_close_handler = route.ws_close_handler;
    c.ws_subprotocol = route.ws_subprotocol;
    c.ws_max_message_size = route.ws_max_message_size;
    c.ws_close_code = route.ws_close_code;
    c.ws_close_reason = route.ws_close_reason;
    c.ws_forward_text = route.ws_forward_text;
    exchange.ws_storage.store_into_empty(storage.transfer());
    return true;
}

void ws_h2_destroy(SlicePool& pool, GrpcExchange& exchange) {
    SliceLease storage = exchange.ws_storage.take();
    if (!storage) return;
    auto* session = storage.as<WsH2Session>();
    auto& c = session->callback;
    if (c.ws_session_started && !c.ws_session_close_notified) {
        c.ws_session_close_notified = true;
        if (c.ws_close_handler) c.ws_close_handler(&c, WsOpcode::Text, nullptr, 0, true);
    }
    c.json_arena.destroy();
    c.free_ws_codecs(pool);
    c.ws_c2u_msg.release(pool);
    c.ws_u2c_msg.release(pool);
    c.ws_c2u_out.release(pool);
    c.ws_u2c_out.release(pool);
    c.response_header_slice.release(pool);
    session->~WsH2Session();
    storage.release(pool);
}

bool ws_h2_prepare_request(WsH2Session& session, const ParsedRequest& request, ParsedRequest* out) {
    auto& c = session.callback;
    if (request.header_count > kMaxHeaders || !offered(request, c.ws_subprotocol) ||
        !ws_select_deflate_offer(request.headers, request.header_count, &c.ws_downstream_deflate))
        return false;
    *out = request;
    out->header_count = 0;
    range_int<0, __int128_t{kMaxHeaders} + 1> count;
    auto append = [&] [[nodiscard]] (const Header& header) {
        range_int<0, kMaxHeaders> slot;
        if (!slot.try_set(count.value())) return false;
        count = slot + range_constant<1>();
        slot.at(out->headers) = header;
        out->header_count = count.to<decltype(out->header_count)>();
        return true;
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < request.header_count; ++i) {
        const auto& h = request.headers[i.index()];
        if (header_is(h.name, lit_str("sec-websocket-extensions")) ||
            (c.ws_subprotocol.len.value() && header_is(h.name, lit_str("sec-websocket-protocol"))))
            continue;
        if (!append(h)) return false;
    }
    if (!append({lit_str("sec-websocket-extensions"), kWsDeflateOffer, {}})) return false;
    return c.ws_subprotocol.empty() ||
           append({lit_str("sec-websocket-protocol"), c.ws_subprotocol, {}});
}

[[nodiscard]] bool ws_h2_accept(WsH2Session& session,
                                SlicePool& pool,
                                const Header* headers,
                                i64 count) {
    range_int<0, UINT32_MAX + 1LL> header_count;
    if (!header_count.try_set(count)) return false;
    auto& c = session.callback;
    if (session.ready || !ws_accept_deflate_response(headers, count, &c.ws_upstream_deflate))
        return false;
    range_int<1, kWsMaxMessageCapacity + 1> message_cap;
    if (!message_cap.try_set(c.ws_max_message_size)) return false;
    Str selected{};
    for (::safecpp::range_int<0> i; i < header_count.value(); ++i)
        if (header_is(headers[i.index()].name, lit_str("sec-websocket-protocol")))
            selected = headers[i.index()].value;
    if (c.ws_subprotocol.len.value() && !selected.eq(c.ws_subprotocol)) return false;
    if (selected.len.value()) {
        if (selected.len.value() > range_constant<SlicePool::kSliceSize>().value()) return false;
        SliceLease header_lease = pool.alloc_lease();
        if (!header_lease) return false;
        c.response_header_slice.store(pool, header_lease.transfer());
        __builtin_memcpy(c.response_header_slice.data(), selected.ptr, selected.len.to_u64());
        c.ws_negotiated_subprotocol = {
            reinterpret_cast<const char*>(c.response_header_slice.data()), selected.len.value()};
    }
    if (!c.alloc_ws_buffers(pool)) return false;
    const i64 output_capacity = pool.capacity_of(c.ws_c2u_out.data());
    if ((output_capacity != range_constant<SlicePool::kSliceSize>().value() &&
         output_capacity != range_constant<SlicePool::kBulkSliceSize>().value()) ||
        output_capacity != range_int{pool.capacity_of(c.ws_u2c_out.data())}.value())
        return false;
    session.output_capacity_ = output_capacity;
    session.message_capacity_ = message_cap.value();
    auto configure = [&](WsInspector& inspector, bool from_client) {
        inspector.reset();
        inspector.masked = inspector.from_client = from_client;
        inspector.max_message_size = message_cap.to_u64();
        inspector.dynamic_output = &c.ws_handler_output;
        inspector.forward_text = c.ws_forward_text;
        inspector.close_code = c.ws_close_code;
        inspector.close_reason = c.ws_close_reason;
    };
    configure(c.ws_c2u, true);
    configure(c.ws_u2c, false);
    c.is_ws_terminate = true;
    session.ready = true;
    return true;
}

void ws_h2_update_end(GrpcExchange& exchange) {
    auto& session = *exchange.ws();
    auto& c = session.callback;
    if (!c.ws_closing) return;
    exchange.deadline_us = session.close_deadline_us;
    if (c.ws_close_upstream_sent && (c.ws_close_upstream_received || c.ws_upstream_eof))
        exchange.request_end = true;
    if (c.ws_close_client_sent && (c.ws_close_client_received || c.ws_client_eof))
        exchange.response_end = true;
    c.ws_close_handshake_complete = c.ws_close_client_sent && c.ws_close_upstream_sent &&
                                    c.ws_close_client_received && c.ws_close_upstream_received;
}

bool ws_h2_open(GrpcExchange& exchange) {
    auto& session = *exchange.ws();
    auto& c = session.callback;
    if (!session.ready || c.ws_session_started) return session.ready;
    c.ws_session_started = true;
    exchange.deadline_us = 0;
    const auto kAction = c.ws_open_handler ? c.ws_open_handler(&c, WsOpcode::Text, nullptr, 0, true)
                                           : WsFrameAction::Drop;
    if (kAction == WsFrameAction::Close || kAction == WsFrameAction::CloseDynamic) {
        const auto& result = c.ws_handler_output;
        if (kAction == WsFrameAction::CloseDynamic &&
            (!result.ready || result.opcode != WsOpcode::Close))
            return false;
        if (!begin_close(
                session,
                kAction == WsFrameAction::CloseDynamic ? result.close_code : c.ws_close_code,
                kAction == WsFrameAction::CloseDynamic ? result.payload : c.ws_close_reason))
            return false;
    } else if (kAction != WsFrameAction::Drop && kAction != WsFrameAction::Forward)
        return false;
    if (!fill_closes(session)) return false;
    ws_h2_update_end(exchange);
    return true;
}

namespace {
using OutputBytes = range_int<0, __int128_t{SlicePool::kBulkSliceSize} + 1>;
struct OutputWindow {
    OutputBytes offset;
    OutputBytes remaining;
};

[[nodiscard]] bool ws_h2_valid_output(const WsH2Session& session,
                                      i64 index,
                                      OutputWindow* window = nullptr) {
    range_int<0, 2> slot;
    if (!slot.try_set(index)) return false;
    const auto capacity = session.output_capacity();
    constexpr i64 kOrdinary = SlicePool::kSliceSize;
    constexpr i64 kBulk = SlicePool::kBulkSliceSize;
    if (capacity == 0) {
        if (session.ready) return false;
    } else if (capacity != kOrdinary && capacity != kBulk) {
        return false;
    }
    OutputBytes length;
    OutputWindow current;
    if (!length.try_set(session.output_length[slot.index()]) || length > capacity ||
        !current.offset.try_set(session.output_offset[slot.index()]) ||
        !current.remaining.try_set((length - current.offset).value()))
        return false;
    const u8* buffer =
        index == 0 ? session.callback.ws_c2u_out.data() : session.callback.ws_u2c_out.data();
    if (length != 0 && !buffer) return false;
    if (window) *window = current;
    return true;
}
}  // namespace

bool ws_h2_process(GrpcExchange& exchange, bool from_client, Http2Conn* owner_h2) {
    auto& session = *exchange.ws();
    auto& c = session.callback;
    if (!ws_h2_valid_output(session, 0) || !ws_h2_valid_output(session, 1)) return false;
    auto& length = from_client ? exchange.upload_len : exchange.download_len;
    range_int<0, GrpcExchange::kWindow + 1> input_size;
    if (!input_size.try_set(length)) return false;
    if (!c.ws_session_started) return true;
    const u32 kIndex = from_client ? 0 : 1;
    u8* input = from_client ? exchange.upload : exchange.download;
    const i64 parser_length = input_size.value();
    auto& inspector = from_client ? c.ws_c2u : c.ws_u2c;
    i64 consumed = 0;
    if (!c.ws_closing) {
        if (session.output_length[kIndex]) return true;
        range_int<1, kWsMaxMessageCapacity + 1> message_cap;
        if (!message_cap.try_set(session.message_capacity())) return false;
        i64 produced = 0;
        const auto kStatus = c.ws_inspect_direction(from_client,
                                                    input,
                                                    parser_length,
                                                    session.output_capacity(),
                                                    message_cap.value(),
                                                    &c,
                                                    &consumed,
                                                    &produced);
        if (kStatus == WsInspectStatus::Error) return false;
        session.output_length[kIndex] = produced;
        session.output_offset[kIndex] = 0;
        if (inspector.received_close && !c.ws_record_peer_close(from_client, inspector))
            return false;
        if (kStatus == WsInspectStatus::Close) {
            if (!begin_close(session, inspector.echo_close_code, inspector.echo_close_reason()))
                return false;
            session.output_close[kIndex] = produced != 0;
            if (produced) (from_client ? c.ws_close_upstream_need : c.ws_close_client_need) = false;
        }
    } else if (length) {
        // Closing controls reply to their sender. Do not consume a Ping until
        // its owned reply slot is free; the fixed close deadline bounds stalls.
        const u32 kReply = from_client ? 1 : 0;
        if (session.output_length[kReply]) return true;
        u8 ping[kWsMaxControlPayload];
        i64 ping_length = 0;
        const auto kStatus = ws_read_closing(inspector,
                                             input,
                                             parser_length,
                                             ping,
                                             &ping_length,
                                             &consumed,
                                             c.ws_receive_compressed(from_client));
        if (kStatus == WsClosingRead::Error) return false;
        if (inspector.received_close && !c.ws_record_peer_close(from_client, inspector))
            return false;
        if (kStatus == WsClosingRead::Ping) {
            u64& rng = from_client ? c.ws_u2c.mask_rng : c.ws_c2u.mask_rng;
            const i64 kProduced =
                ws_emit_pong_frame(from_client ? c.ws_u2c_out.data() : c.ws_c2u_out.data(),
                                   session.output_capacity(),
                                   !from_client,
                                   rng,
                                   ping,
                                   ping_length);
            if (!kProduced) return false;
            session.output_length[kReply] = kProduced;
            session.output_offset[kReply] = 0;
        }
    }
    if (consumed) {
        if (!grpc_pop(input, &length, consumed)) return false;
        if (owner_h2 && !owner_h2->grpc.websocket_http1 &&
            !owner_h2->grpc.websocket_http1_downstream &&
            !owner_h2->consume_data(
                from_client ? exchange.downstream_stream : exchange.upstream_stream, consumed))
            return false;
    }
    if (!c.ws_closing && !session.output_length[kIndex] &&
        (from_client ? c.ws_client_eof : c.ws_upstream_eof)) {
        // END_STREAM cannot complete a partial frame or fragmented message.
        // Waiting for bytes here would strand an accepted, deadline-free stream.
        if (length || inspector.partial_data_frame || inspector.assembler.in_fragmented)
            return false;
        if (!begin_close(session, 1001, {})) return false;
    }
    if (!fill_closes(session)) return false;
    ws_h2_update_end(exchange);
    return true;
}

void ws_h2_eof(GrpcExchange& exchange, bool from_client, Http2Conn* owner_h2) {
    auto& session = *exchange.ws();
    auto& c = session.callback;
    (from_client ? c.ws_client_eof : c.ws_upstream_eof) = true;
    if (!c.ws_session_started) return;
    if (!ws_h2_process(exchange, from_client, owner_h2)) exchange.failure = 13;
}

const u8* ws_h2_output(GrpcExchange& exchange, bool from_client, i64* length) {
    if (!length) return nullptr;
    *length = 0;
    auto& session = *exchange.ws();
    const u32 kIndex = from_client ? 0 : 1;
    OutputWindow window;
    if (!ws_h2_valid_output(session, kIndex, &window)) {
        exchange.failure = 13;
        return nullptr;
    }
    if (window.remaining == 0) return nullptr;
    range_int<0, SlicePool::kBulkSliceSize> source;
    if (!source.try_set(window.offset.value())) {
        exchange.failure = 13;
        return nullptr;
    }
    *length = window.remaining.value();
    return (from_client ? session.callback.ws_c2u_out.data() : session.callback.ws_u2c_out.data()) +
           source.index();
}

bool ws_h2_consume_output(GrpcExchange& exchange, bool from_client, i64 length) {
    auto& session = *exchange.ws();
    const u32 kIndex = from_client ? 0 : 1;
    OutputWindow window;
    OutputBytes consumed;
    if (!ws_h2_valid_output(session, kIndex, &window) ||
        !ws_h2_valid_output(session, from_client ? 1 : 0) || !consumed.try_set(length) ||
        consumed > window.remaining.value())
        return false;
    session.output_offset[kIndex] = (window.offset + consumed).value();
    if (session.output_offset[kIndex] == session.output_length[kIndex]) {
        session.output_length[kIndex] = session.output_offset[kIndex] = 0;
        if (session.output_close[kIndex]) {
            session.close_staged[kIndex] = true;
            session.output_close[kIndex] = false;
        }
    }
    if (!fill_closes(session)) return false;
    ws_h2_update_end(exchange);
    return true;
}

void ws_h2_sent(GrpcExchange& exchange, bool from_client) {
    auto& session = *exchange.ws();
    const u32 kIndex = from_client ? 0 : 1;
    if (!session.close_staged[kIndex]) return;
    session.close_staged[kIndex] = false;
    (from_client ? session.callback.ws_close_upstream_sent
                 : session.callback.ws_close_client_sent) = true;
    ws_h2_update_end(exchange);
}
}  // namespace rut
