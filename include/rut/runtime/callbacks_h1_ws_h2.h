#pragma once

// Included after the bounded exchange pumps. An H1 downstream has one virtual
// stream in its metadata owner; the physical socket remains an H1/TLS socket.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/ws_handshake.h"
#include "safecpp/checked_index_range.h"

namespace rut {
template <typename Loop>
bool ws_prepare_handshake_before_forward(Loop*, Connection&);
template <typename Loop>
void h1ws_h2_drive(Loop*, Connection&);

[[nodiscard]] inline i64 h1ws_h2_response(Connection& c,
                                          const hpack::Header* headers,
                                          i64 count,
                                          bool accepted,
                                          u8* output,
                                          i64 capacity) {
    StrLength limit;
    if (!limit.try_set(capacity) || count < 0) return 0;
    auto remaining = limit;
    auto put = [&] [[nodiscard]] (Str value) {
        if (value.empty()) return true;
        range_int<0, INT64_MAX> origin;
        if (!origin.try_set((limit - remaining).value()) ||
            !remaining.try_set((remaining - value.len).value()))
            return false;
        __builtin_memcpy(output + origin.index(), value.ptr, value.len.to_u64());
        return true;
    };
    Str status{};
    for (::safecpp::range_int<0> i; i < count; ++i)
        if (headers[i.index()].name.eq(lit_str(":status"))) status = headers[i.index()].value;
    if (status.len.value() == 3) {
        range_int<0, 10> d0;
        range_int<0, 10> d1;
        range_int<0, 10> d2;
        if (d0.try_set((range_int{status.ptr[0]} - range_constant<'0'>()).value()) &&
            d1.try_set((range_int{status.ptr[1]} - range_constant<'0'>()).value()) &&
            d2.try_set((range_int{status.ptr[2]} - range_constant<'0'>()).value()))
            c.resp_status = (d0.scaled_by<100>() + d1.scaled_by<10>() + d2).to<u16>();
    }
    if (accepted) {
        if (!c.ws_handshake_slice ||
            !put(lit_str("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "
                         "websocket\r\nSec-WebSocket-Accept: ")) ||
            !put({reinterpret_cast<const char*>(c.ws_handshake_slice.data()),
                  kWsHandshakeAcceptLength}) ||
            !put(lit_str("\r\n")))
            return 0;
    } else if (!status.len.value() || !put(lit_str("HTTP/1.1 ")) || !put(status) ||
               !put(lit_str(" Upstream Response\r\nConnection: close\r\n")))
        return 0;
    for (::safecpp::range_int<0> i; i < count; ++i) {
        const auto& h = headers[i.index()];
        if (!h.name.len.value() || h.name.ptr[0] == ':' ||
            h2_is_prohibited_response_header(h.name.ptr, h.name.len.value()) ||
            http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "content-length", 14))
            continue;
        if (!put(h.name) || !put(lit_str(": ")) || !put(h.value) || !put(lit_str("\r\n"))) return 0;
    }
    return put(lit_str("\r\n")) ? (limit - remaining).value() : 0;
}

template <typename Loop>
void h1ws_h2_complete_http(Loop* loop, Connection& c, GrpcExchange& x) {
    if constexpr (requires { loop->capture_ring; }) {
        if (!c.req_start_us) return;
        c.downstream_req_size = c.req_size =
            c.ws_client_header_len ? c.ws_client_header_len : c.req_header_end;
        constexpr auto kMaxReported = range_constant<UINT32_MAX>();
        using ReportedBytes = range_int<0, __int128_t{UINT32_MAX} + 1>;
        ReportedBytes reported = kMaxReported;
        ReportedBytes body_len;
        range_int<0, __int128_t{GrpcExchange::kHeaders} + 1> headers_len;
        if (headers_len.try_set(x.response_headers_len) &&
            body_len.try_set(x.staged_response_bytes))
            reported = (headers_len + body_len).min(kMaxReported);
        on_request_complete(loop, c, c.resp_status, reported.value());
    }
}

template <typename Loop>
void h1ws_h2_sent(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const i64 progress = c.send_progress;
    const i64 length = c.send_buf.len();
    const i64 sent = ev.result;
    i64 next = 0;
    if (sent <= 0 || progress > length || !try_sum(progress, sent, &next) || next > length) {
        loop->close_conn(c);
        return;
    }
    if (!range_int{next}.to(&c.send_progress)) {
        loop->close_conn(c);
        return;
    }
    if (next < length) {
        i64 remaining = 0;
        if (!try_difference(length, next, &remaining) ||
            !client_send(loop, c, c.send_buf.data() + next, remaining))
            loop->close_conn(c);
        return;
    }
    c.on_send = nullptr;
    c.send_progress = 0;
    c.send_buf.reset();
    Http2Conn* h2 = resolve_h2(loop, c);
    auto* x = h2 ? grpc_find(loop->pool, *h2, 1) : nullptr;
    if (x && x->ws_accepted && !x->failure) {
        c.is_ws_tunnel = true;
        c.resp_status = 101;
        h1ws_h2_complete_http(loop, c, *x);
        if (x->ws()) {
            ws_h2_sent(*x, false);
            if (!ws_h2_open(*x)) x->failure = 13;
        }
    } else if (x && x->failure)
        h1ws_h2_complete_http(loop, c, *x);
    h1ws_h2_received<Loop>(lp, c, {c.id, 1, 0, 0, IoEventType::Recv, 0});
}

template <typename Loop>
void h1ws_h2_tls_sent(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result <= 0 || !h2ws_h1_tls_finished(loop, c)) {
        loop->close_conn(c);
        return;
    }
    h1ws_h2_received<Loop>(lp, c, {c.id, 1, 0, 0, IoEventType::Recv, 0});
}

template <typename Loop>
void h1ws_h2_drive(Loop* loop, Connection& c) {
    Http2Conn* h2 = resolve_h2(loop, c);
    if (!h2 || h2->grpc.busy || c.on_send) return;
    GrpcExchange* x = grpc_find(loop->pool, *h2, 1);
    if (!x || (x->failure && x->response_headers_sent)) {
        loop->close_conn(c);
        return;
    }
    auto& g = h2->grpc;
    if (x->response_end_sent && x->request_end_sent) {
        g.busy = true;
        grpc_release(loop, x, false);
        g.busy = false;
        loop->close_conn(c);
        return;
    }
    g.busy = true;
    c.send_buf.reset();
    if (!x->response_headers_sent) {
        if (x->failure) {
            const Str kStatus = x->failure == 4    ? lit_str("504")
                                : x->failure == 14 ? lit_str("503")
                                                   : lit_str("502");
            const hpack::Header kError{lit_str(":status"), kStatus};
            const i64 kWritten = h1ws_h2_response(
                c, &kError, 1, false, x->response_headers, sizeof(x->response_headers));
            if (kWritten < 0 || kWritten > range_constant<sizeof(x->response_headers)>().value()) {
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            x->response_headers_len = kWritten;
        }
        if (x->response_headers_len) {
            if (x->response_headers_len > c.send_buf.capacity()) {
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            c.send_buf.append_up_to_capacity(x->response_headers, x->response_headers_len);
            x->response_headers_sent = true;
        }
    } else {
        i64 length = 0;
        const u8* output = grpc_output(loop, *x, false, &length);
        if (length) {
            i64 kAmount = 0;
            if (!grpc_output_bounded_amount(length, c.send_buf.capacity(), &kAmount)) {
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            if (!grpc_count_bytes(&x->staged_response_bytes,
                                  range_int(kAmount).max(range_constant<0>()).to_u64())) {
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            c.send_buf.append_up_to_capacity(output, kAmount);
            grpc_consume_output(loop, *x, false, kAmount);
        } else if (!x->download_len && x->response_end && !x->response_end_sent) {
            if (!x->ws_accepted) {
                h1ws_h2_complete_http(loop, c, *x);
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            if (c.tls_active) {
                if constexpr (requires { loop->submit_ws_tls_shutdown(c); }) {
                    c.ws_closing = c.ws_tls_shutdown_pending = c.ws_upstream_send_pending = true;
                    c.on_send = &h1ws_h2_tls_sent<Loop>;
                    g.busy = false;
                    if (!loop->submit_ws_tls_shutdown(c)) loop->close_conn(c);
                    return;
                }
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            if (::shutdown(c.fd, SHUT_WR) != 0) {
                g.busy = false;
                loop->close_conn(c);
                return;
            }
            x->response_end_sent = true;
        }
    }
    if (Connection* up = grpc_resolve_conn(loop, x->upstream)) grpc_drive_upstream(loop, *up);
    if (c.send_buf.len()) {
        c.on_send = &h1ws_h2_sent<Loop>;
        if (!client_send(loop, c, c.send_buf.data(), c.send_buf.len())) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
    }
    g.busy = false;
    if (!c.on_send && x->response_end_sent && x->request_end_sent) {
        g.busy = true;
        grpc_release(loop, x, false);
        g.busy = false;
        loop->close_conn(c);
        return;
    }
    grpc_refresh_timer(loop, c);
}

template <typename Loop>
void h1ws_h2_received(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = resolve_h2(loop, c);
    if (!h2) return;
    auto& g = h2->grpc;
    if (ev.result == 0) g.websocket_http1_eof = true;
    if (g.busy) return;
    GrpcExchange* x = grpc_find(loop->pool, *h2, 1);
    if (!x || ev.result < 0) {
        loop->close_conn(c);
        return;
    }
    constexpr i64 kCapacity = sizeof(x->upload);
    range_int<0, kCapacity + 1> previous;
    if (!previous.try_set(x->upload_len)) {
        loop->close_conn(c);
        return;
    }
    const auto kAvailable = range_constant<kCapacity>() - previous;
    g.busy = true;
    const auto length = kAvailable.min(range_int{c.recv_buf.len()});
    if (length.value()) {
        const bool kEnd = g.websocket_http1_eof && length == c.recv_buf.len();
        const H2Handle h2_handle = c.h2.handle();
        const u32 handler_gen = c.handler_gen;
        const auto exchange_handle = x->handle;
        grpc_request_data(loop, c, *x, c.recv_buf.data(), length.to<u32>(), kEnd);
        // A timer-arm failure may synchronously close an H1 WebSocket bridge
        // with a response send pending. Its close callback releases the
        // exchange and clears c.h2, so do not touch either afterward.
        Http2Conn* const live_h2 = resolve_h2(loop, h2_handle);
        if (c.h2.handle() != h2_handle || !live_h2 || c.handler_gen != handler_gen) return;
        x = grpc_find(loop->pool, *live_h2, 1);
        if (!x || x->handle != exchange_handle) return;
        c.consume_request_receive_buffer(length.value());
    } else if (g.websocket_http1_eof && !c.recv_buf.len()) {
        if (x->ws())
            ws_h2_eof(*x, true, h2);
        else
            x->request_end = true;
        if (Connection* up = grpc_resolve_conn(loop, x->upstream)) grpc_drive_upstream(loop, *up);
    }
    if (g.websocket_http1_eof || c.recv_buf.len() || x->upload_len == kCapacity) {
        if (!h2ws_h1_pause(loop, c)) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
    } else {
        c.recv_paused_for_send = false;
        if (!loop->submit_recv(c)) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
    }
    g.busy = false;
    h1ws_h2_drive(loop, c);
}

inline bool h1ws_h2_hop_header(const ParsedRequest& req, Str name) {
    if (h2_is_prohibited_response_header(name.ptr, name.len.value()) ||
        http_header_name_eq_ci(name.ptr, name.len.value(), "host", 4) ||
        http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2) ||
        http_header_name_eq_ci(name.ptr, name.len.value(), "content-length", 14) ||
        http_header_name_eq_ci(name.ptr, name.len.value(), "sec-websocket-key", 17) ||
        http_header_name_eq_ci(name.ptr, name.len.value(), "sec-websocket-accept", 20))
        return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
        const auto& header = req.headers[i.index()];
        if (!http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "connection", 10))
            continue;
        if (ws_connection_list_contains(header.value, name)) return true;
    }
    return false;
}

template <typename Loop>
bool h1ws_h2_start(Loop* loop, Connection& c, const RouteEntry* route, u16 uid) {
    if constexpr (!RUT_ENABLE_WEBSOCKET || !(requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                      loop->upstream_release(u16{});
                      loop->alloc_h2(c);
                  }))
        return false;
    else {
        const RouteConfig* cfg = c.request_config.config_ptr();
        if (!RUT_ENABLE_WEBSOCKET || !c.req_wants_upgrade || !cfg || uid >= cfg->upstream_count ||
            !cfg->upstreams[uid].http2)
            return false;
        if (c.dynamic_endpoint_addr_len != 0 || c.dynamic_endpoint_pinned()) return false;
        if constexpr (requires {
                          loop->has_dynamic_endpoint_group(cfg, range_constant<0>().value());
                      }) {
            if (loop->has_dynamic_endpoint_group(cfg, uid)) return false;
        }
        auto reject = [&](u16 status) {
            hpack::Header header{lit_str(":status"), {}};
            char digits[] = {last_decimal_digit(range_int{status}.divided_by<100>().to_u64()),
                             last_decimal_digit(range_int{status}.divided_by<10>().to_u64()),
                             last_decimal_digit(range_int{status}.to_u64())};
            header.value = {digits, 3};
            c.send_buf.reset();
            const i64 kWritten = h1ws_h2_response(
                c, &header, 1, false, c.send_buf.write_ptr(), c.send_buf.write_avail());
            if (kWritten <= 0) {
                loop->close_conn(c);
                return;
            }
            c.send_buf.commit(kWritten);
            c.keep_alive = false;
            c.transition_to_sending(&on_response_sent<Loop>);
            if (!client_send(loop, c, c.send_buf.data(), kWritten)) loop->close_conn(c);
        };
        if (!h2_apply_forward_request_overrides(c)) {
            reject(400);
            return true;
        }
        ParsedRequest request{};
        HttpParser parser{};
        if (parser.parse(c.recv_buf.data(), c.recv_buf.len(), &request) != ParseStatus::Complete) {
            reject(400);
            return true;
        }
        if (!c.ws_handshake_slice) {
            const bool kWasTerminate = c.is_ws_terminate_route;
            c.is_ws_terminate_route = true;
            const bool kReady = ws_prepare_handshake_before_forward(loop, c);
            c.is_ws_terminate_route = kWasTerminate;
            if (!kReady) return true;
        }
        i64 offers = 0;
        const auto kValidation = ws_prepare_handshake(c.recv_buf.data(),
                                                      parser.header_end,
                                                      c.ws_handshake_slice.data(),
                                                      SlicePool::kSliceSize,
                                                      &offers,
                                                      c.ws_subprotocol);
        if (kValidation != WsHandshakeRequestResult::Ready) {
            reject(kValidation == WsHandshakeRequestResult::InternalError ? 503 : 400);
            return true;
        }
        Str host{};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < request.header_count; ++i)
            if (http_header_name_eq_ci(request.headers[i.index()].name.ptr,
                                       request.headers[i.index()].name.len.value(),
                                       "host",
                                       4))
                host = request.headers[i.index()].value;
        hpack::Header hs[Http2Conn::kMaxHeadersPerReq];
        char names[Http2Conn::kHeaderScratchCap];
        using NameBytes = range_int<0, __int128_t{Http2Conn::kHeaderScratchCap} + 1>;
        NameBytes used;
        range_int<5, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> n;
        hs[0] = {lit_str(":method"), lit_str("CONNECT")};
        hs[1] = {lit_str(":protocol"), lit_str("websocket")};
        hs[2] = {lit_str(":scheme"),
                 cfg->upstreams[uid].tls.enabled ? lit_str("https") : lit_str("http")};
        hs[3] = {lit_str(":authority"), host};
        hs[4] = {lit_str(":path"), request.path};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < request.header_count; ++i) {
            const auto& h = request.headers[i.index()];
            if (h1ws_h2_hop_header(request, h.name)) continue;
            range_int<6, __int128_t{Http2Conn::kMaxHeadersPerReq} + 1> next;
            const auto start = used;
            NameBytes name_len;
            if (!next.try_set((n + range_constant<1>()).value()) ||
                !name_len.try_set(h.name.len.value()) ||
                !used.try_set((start + name_len).value())) {
                reject(400);
                return true;
            }
            range_int<0, Http2Conn::kHeaderScratchCap> slot;
            char* const name =
                slot.try_set(start.value()) ? names + slot.index() : names + start.index();
            for (range_int<0, Http2Conn::kHeaderScratchCap> j; j.value() < name_len.value();) {
                char ch = h.name.ptr[j.index()];
                range_int<'A', 'Z' + 1> upper;
                if (upper.try_set(range_int{ch}.value()))
                    ch = (upper + range_constant<'a' - 'A'>()).to<char>();
                name[j.index()] = ch;
                if (!j.try_set((j + range_constant<1>()).value())) break;
            }
            const auto header_slot = next - range_constant<1>();
            n = next;
            hs[header_slot.index()] = {{name, name_len.value()}, h.value};
        }
        ParsedRequest translated{};
        Str protocol{};
        if (!host.len.value() || !h2_headers_to_request(hs, n.value(), &translated, &protocol) ||
            !c.h2.empty()) {
            reject(400);
            return true;
        }
        if (!loop->alloc_h2(c)) {
            reject(503);
            return true;
        }
        Http2Conn* h2 = resolve_h2(loop, c);
        if (!h2) {
            reject(503);
            return true;
        }
        h2->init_client();
        h2->grpc.websocket_http1_downstream = true;
        h2->grpc.busy = true;
        auto* stream = h2->open_stream(1);
        stream->websocket = true;
        stream->headers_received_us = c.req_start_us;
        stream->websocket_route_ref =
            (cfg != nullptr && route != nullptr) ? cfg->route_ref_of(route) : 0;
        c.upstream_idx = uid;
        const auto& target = cfg->upstreams[uid];
        constexpr auto kMaxNameLength = range_constant<sizeof(c.upstream_name) - 1>();
        const auto kNameLength = range_int{target.name_len}.min(kMaxNameLength);
        __builtin_memcpy(c.upstream_name, target.name, kNameLength.to_u64());
        c.upstream_name[kNameLength.index()] = '\0';
        c.set_slots(&h1ws_h2_received<Loop>, nullptr, nullptr, nullptr);
        c.on_close = &grpc_connection_closed<Loop>;
        c.state = ConnState::ReadingBody;
        const bool kStarted = grpc_start(loop, c, 1, cfg, uid, hs, n.value(), translated, false);
        stream->websocket_route_ref = 0;
        stream->manual_window = false;
        h2->grpc.busy = false;
        if (!kStarted) {
            reject(stream->websocket_open_error ? stream->websocket_open_error : 503);
            return true;
        }
        // Only a started tunnel takes over the HTTP request epoch. A failed
        // start uses ordinary HTTP completion, which releases its own epoch.
        // Recording the 101 must keep callback code/configuration pinned.
        if (c.req_start_us)
            c.epoch_held = true;
        else
            h2_async_epoch_enter(loop, c);
        c.consume_request_receive_buffer(parser.header_end);
        h1ws_h2_received<Loop>(loop, c, {c.id, 1, 0, 0, IoEventType::Recv, 0});
        return true;
    }
}
}  // namespace rut
