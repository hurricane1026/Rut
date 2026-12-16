#pragma once

// HTTP/2 WebSocket transport adapters. Included after the shared bounded
// exchange pump. HTTP/1 upstreams own a dedicated Connection and its ordinary
// send slice, so cancellation never frees bytes referenced by kernel I/O.
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/format_integer.h"

#include <sys/socket.h>

namespace rut {

template <typename Loop>
void h2ws_open_sessions(Loop* loop, Connection& down) {
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                  }) {
        Http2Conn* down_h2 = resolve_h2(loop, down);
        if (!down_h2 || down_h2->grpc.upstream) return;
        auto& g = down_h2->grpc;
        const bool kBusy = g.busy;
        g.busy = true;
        for (auto handle : g.streams) {
            GrpcExchange* x = grpc_resolve_exchange(loop->pool, handle);
            if (!x || !x->ws() || !x->ws_accepted || !x->response_headers_sent || x->failure)
                continue;
            ws_h2_sent(*x, false);
            Connection* up = grpc_resolve_conn(loop, x->upstream);
            Http2Conn* up_h2 = up ? resolve_h2(loop, *up) : nullptr;
            if (!ws_h2_open(*x) || !ws_h2_process(*x, true, down_h2) ||
                !ws_h2_process(*x, false, up_h2))
                x->failure = 13;
            if (Connection* live_up = grpc_resolve_conn(loop, x->upstream))
                grpc_drive_upstream(loop, *live_up);
        }
        g.busy = kBusy;
        grpc_refresh_timer(loop, down);
    }
}

template <typename Loop>
bool h2ws_h1_pause(Loop* loop, Connection& c) {
    if constexpr (requires { loop->pause_recv(c); })
        return loop->pause_recv(c);
    else if constexpr (requires {
                           loop->backend.pause_recv(c.id, true);
                           loop->backend.pause_recv(c.id);
                       })
        loop->backend.pause_recv(c.id, true);
    c.recv_paused_for_send = true;
    return true;
}

template <typename Loop>
bool h2ws_h1_tls_finished(Loop* loop, Connection& c) {
    c.ws_tls_shutdown_pending = c.ws_tls_shutdown_need_read = false;
    c.ws_upstream_send_pending = false;
    c.on_send = nullptr;
    if (::shutdown(c.fd, SHUT_WR) != 0) return false;
    if (Http2Conn* h2 = resolve_h2(loop, c)) {
        if (GrpcExchange* x = grpc_find(loop->pool, *h2, 1)) {
            if (h2->grpc.websocket_http1_downstream)
                x->response_end_sent = true;
            else
                x->request_end_sent = true;
        }
    }
    c.ws_client_write_shutdown = true;
    (void)loop;
    return true;
}

template <typename Loop>
void h2ws_h1_tls_sent(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result <= 0 || !h2ws_h1_tls_finished(loop, c)) {
        loop->close_conn(c);
        return;
    }
    h2ws_h1_drive(loop, c);
}

template <typename Loop>
void h2ws_h1_drive(Loop* loop, Connection& c) {
    Http2Conn* h2 = resolve_h2(loop, c);
    if (!h2) return;
    auto& g = h2->grpc;
    if (g.busy) return;
    GrpcExchange* x = grpc_find(loop->pool, *h2, 1);
    if (!x) {
        loop->close_conn(c);
        return;
    }
    if (g.connecting || c.on_send) return;
    if (g.client_tls.ssl_ctx && !g.tls_verified) {
        SSL* ssl = c.tls_engine.ssl ? c.tls_engine.ssl : c.tls;
        // Readiness TLS bootstraps SSL_connect through the opening send.
        if (x->request_headers_sent && !tls_client_peer_valid(ssl, false)) return;
    }
    g.busy = true;
    i64 n = 0;
    c.send_buf.reset();
    i64 output_len = 0;
    const u8* output = grpc_output(loop, *x, true, &output_len);
    if (!x->request_headers_sent) {
        n = x->request_headers_len;
        if (n > c.send_buf.capacity()) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
        c.send_buf.append_up_to_capacity(x->request_headers, n);
        x->request_headers_sent = true;
    } else if (x->ws_accepted && output_len) {
        i64 amount = 0;
        if (!grpc_output_bounded_amount(output_len, c.send_buf.capacity(), &amount)) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
        range_int<0, __int128_t{UINT32_MAX} + 1> send_amount;
        if (!send_amount.try_set(amount)) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
        n = send_amount.value();
        c.send_buf.append_up_to_capacity(output, amount);
        grpc_consume_output(loop, *x, true, amount);
    } else if (x->ws_accepted && !x->upload_len && x->request_end && !x->request_end_sent) {
        if (c.tls_active) {
            if constexpr (requires { loop->submit_ws_tls_shutdown(c); }) {
                c.ws_closing = c.ws_tls_shutdown_pending = c.ws_upstream_send_pending = true;
                c.on_send = &h2ws_h1_tls_sent<Loop>;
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
        x->request_end_sent = true;
    }
    const ConnHandle down_handle = x->downstream;
    if (n) {
        c.on_send = &grpc_on_upstream_sent<Loop>;
        c.send_progress = 0;
        if (!loop->submit_send(c, c.send_buf.data(), n)) {
            g.busy = false;
            loop->close_conn(c);
            return;
        }
    }
    g.busy = false;
    if (Connection* down = grpc_resolve_conn(loop, down_handle)) grpc_kick_downstream(loop, *down);
}

[[nodiscard]] inline bool h2ws_h1_response_headers(Connection& c,
                                                   GrpcExchange& x,
                                                   const ParsedResponse& response,
                                                   hpack::Header* headers,
                                                   u32* count,
                                                   char* names,
                                                   i64 capacity) {
    if (capacity < 3 || response.headers_truncated || response.content_length_count > 1 ||
        (response.chunked && response.has_content_length))
        return false;
    const bool kUpgraded = response.status_code == 101;
    if (kUpgraded &&
        !ws_handshake_response_matches(response, x.ws_offers, x.ws_offers_len, {}, nullptr, true))
        return false;
    if (!kUpgraded && response.status_code >= 200 && response.status_code < 300) return false;
    c.resp_status = kUpgraded ? 200 : response.status_code;
    char* status = names;
    status[0] = last_decimal_digit(range_int{c.resp_status}.divided_by<100>().to_u64());
    status[1] = last_decimal_digit(range_int{c.resp_status}.divided_by<10>().to_u64());
    status[2] = last_decimal_digit(range_int{c.resp_status}.to_u64());
    headers[0] = {{":status", 7}, {status, 3}};
    *count = 1;
    i64 used = 3;
    for (i64 i = 0; i < response.header_count; ++i) {
        const auto& h = response.headers[i];
        if (h2_is_prohibited_response_header(h.name.ptr, h.name.len.value()) ||
            http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "sec-websocket-accept", 20) ||
            http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "content-length", 14))
            continue;
        bool nominated = false;
        for (i64 j = 0; j < response.header_count; ++j) {
            const auto& connection = response.headers[j];
            if (!http_header_name_eq_ci(
                    connection.name.ptr, connection.name.len.value(), "connection", 10))
                continue;
            const i64 connection_len = connection.value.len.value();
            i64 start = 0;
            while (start < connection_len) {
                while (start < connection_len &&
                       (connection.value.ptr[start] == ' ' || connection.value.ptr[start] == '\t' ||
                        connection.value.ptr[start] == ','))
                    ++start;
                i64 end = start;
                while (end < connection_len && connection.value.ptr[end] != ',') ++end;
                i64 last = end;
                while (last > start && (connection.value.ptr[last - 1] == ' ' ||
                                        connection.value.ptr[last - 1] == '\t'))
                    --last;
                const i64 token_len = last - start;
                nominated |= http_header_name_eq_ci(
                    h.name.ptr, h.name.len.value(), connection.value.ptr + start, token_len);
                if (end == connection_len) break;
                start = end + 1;
            }
        }
        if (nominated && kUpgraded &&
            (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "sec-websocket-protocol", 22) ||
             http_header_name_eq_ci(
                 h.name.ptr, h.name.len.value(), "sec-websocket-extensions", 24)))
            return false;
        if (nominated) continue;
        const i64 name_len = h.name.len.value();
        if (*count >= Http2Conn::kMaxHeadersPerReq || name_len > capacity - used) return false;
        for (i64 j = 0; j < name_len; ++j) {
            const char kCh = h.name.ptr[j];
            constexpr char kLowercase[] = "abcdefghijklmnopqrstuvwxyz";
            names[used + j] = kCh >= 'A' && kCh <= 'Z' ? kLowercase[kCh - 'A'] : kCh;
        }
        headers[(*count)++] = {{names + used, name_len}, h.value};
        used += name_len;
    }
    if (!kUpgraded) {
        c.resp_body_mode = response.status_code == 304   ? BodyMode::None
                           : response.chunked            ? BodyMode::Chunked
                           : response.has_content_length ? BodyMode::ContentLength
                                                         : BodyMode::UntilClose;
        c.resp_body_remaining = response.content_length;
        c.resp_chunk_parser.reset();
    }
    return true;
}

template <typename Loop>
void h2ws_h1_received(void* lp, Connection& c, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = resolve_h2(loop, c);
    if (!h2) return;
    auto& g = h2->grpc;
    if (g.connecting || g.busy) return;
    GrpcExchange* x = grpc_find(loop->pool, *h2, 1);
    if (!x) {
        loop->close_conn(c);
        return;
    }
    if (ev.result < 0) {
        loop->close_conn(c);
        return;
    }
    if (ev.result == 0) g.websocket_http1_eof = true;
    if (g.client_tls.ssl_ctx && !g.tls_verified) {
        SSL* ssl = c.tls_engine.ssl ? c.tls_engine.ssl : c.tls;
        if (!tls_handshake_finished(ssl)) return;
        if (!tls_client_peer_valid(ssl, false)) {
            loop->close_conn(c);
            return;
        }
        g.tls_verified = true;
    }
    g.busy = true;
    while (!g.websocket_http1_headers) {
        HttpResponseParser parser{};
        ParsedResponse response{};
        const auto kStatus = parser.parse(c.recv_buf.data(), c.recv_buf.len(), &response);
        if (kStatus == ParseStatus::Incomplete && !g.websocket_http1_eof &&
            c.recv_buf.len() < GrpcExchange::kHeaders)
            break;
        if (kStatus != ParseStatus::Complete || parser.header_end > GrpcExchange::kHeaders) {
            x->failure = 13;
            x->response_end = true;
            g.busy = false;
            loop->close_conn(c);
            return;
        }
        if (response.status_code < 200 && response.status_code != 101) {
            c.consume_request_receive_buffer(parser.header_end);
            continue;
        }
        hpack::Header headers[Http2Conn::kMaxHeadersPerReq];
        char names[Http2Conn::kHeaderScratchCap];
        u32 count = 0;
        if (!h2ws_h1_response_headers(c, *x, response, headers, &count, names, sizeof(names))) {
            x->failure = 13;
            x->response_end = true;
            g.busy = false;
            loop->close_conn(c);
            return;
        }
        const bool kEnd =
            response.status_code != 101 &&
            (c.resp_body_mode == BodyMode::None ||
             (c.resp_body_mode == BodyMode::ContentLength && c.resp_body_remaining == 0));
        GrpcClientDispatch<Loop> dispatch{loop, grpc_conn_handle_of(loop, c)};
        grpc_response_headers<Loop>(&dispatch, *h2, 1, headers, count, kEnd);
        if (x->failure) {
            // Header validation may already have detached this exchange from
            // the upstream, so its close callback can no longer wake the client.
            const ConnHandle down_handle = x->downstream;
            g.busy = false;
            loop->close_conn(c);
            if (Connection* down = grpc_resolve_conn(loop, down_handle);
                down && !down->h2.empty()) {
                grpc_refresh_timer(loop, *down);
                grpc_kick_downstream(loop, *down);
            }
            return;
        }
        g.websocket_http1_headers = true;
        c.is_ws_tunnel = x->ws_accepted;
        c.consume_request_receive_buffer(parser.header_end);
    }
    constexpr i64 kDownloadCapacity = sizeof(x->download);
    if (x->download_len < 0 || x->download_len > kDownloadCapacity) x->failure = 13;
    while (g.websocket_http1_headers && !x->response_end && !x->failure && c.recv_buf.len() &&
           x->download_len < kDownloadCapacity) {
        constexpr i64 kCapacity = sizeof(x->download);
        range_int<0, kCapacity + 1> previous;
        if (!previous.try_set(x->download_len)) {
            x->failure = 13;
            break;
        }
        const auto kAvailable = range_constant<kCapacity>() - previous;
        u32 n = kAvailable.max(range_int<0, 1>{}).to<u32>();
        if (n > c.recv_buf.len()) n = c.recv_buf.len();
        i64 consumed = n, start = 0, produced = n;
        if (!x->ws_accepted) {
            if (c.resp_body_mode == BodyMode::ContentLength) {
                if (c.resp_body_remaining < 0) {
                    x->failure = 13;
                    break;
                }
                if (range_int{n}.template to<i64>() > c.resp_body_remaining)
                    n = range_int(c.resp_body_remaining)
                            .max(range_int(u32{0}))
                            .min(range_int(UINT32_MAX))
                            .to<u32>();
                consumed = produced = n;
                c.resp_body_remaining -= range_int{n}.template to<i64>();
            } else if (c.resp_body_mode == BodyMode::Chunked) {
                const auto kResult =
                    c.resp_chunk_parser.feed(c.recv_buf.data(), n, &consumed, &start, &produced);
                if (kResult == ChunkStatus::Error) {
                    x->failure = 13;
                    break;
                }
                if (kResult != ChunkStatus::Data) produced = 0;
                if (kResult == ChunkStatus::Done) x->response_end = true;
            } else if (c.resp_body_mode == BodyMode::None) {
                x->response_end = true;
                break;
            }
        }
        range_int<0, kCapacity + 1> produced_bytes;
        range_int<0, kCapacity + 1> start_bytes;
        if (!produced_bytes.try_set(produced) || !start_bytes.try_set(start) || consumed < 0 ||
            consumed > n || (start_bytes + produced_bytes).value() > consumed) {
            x->failure = 13;
            break;
        }
        const auto buffered = previous + produced_bytes;
        if (buffered.value() > kCapacity) {
            x->failure = 13;
            break;
        }
        if (produced)
            __builtin_memcpy(x->download + previous.index(),
                             c.recv_buf.data() + start_bytes.index(),
                             produced_bytes.to_u64());
        x->download_len = buffered.value();
        if (x->ws() && x->ws_accepted && !ws_h2_process(*x, false, h2)) x->failure = 13;
        c.consume_request_receive_buffer(consumed);
        if (!x->ws_accepted && c.resp_body_mode == BodyMode::ContentLength &&
            !c.resp_body_remaining)
            x->response_end = true;
        if (!consumed) break;
    }
    if (g.websocket_http1_eof && c.recv_buf.len() == 0) {
        if (!g.websocket_http1_headers ||
            (!x->ws_accepted &&
             ((c.resp_body_mode == BodyMode::ContentLength && c.resp_body_remaining) ||
              (c.resp_body_mode == BodyMode::Chunked &&
               c.resp_chunk_parser.state != ChunkedParser::State::Complete))))
            x->failure = 13;
        if (x->ws() && x->ws_accepted)
            ws_h2_eof(*x, false, h2);
        else
            x->response_end = true;
    }
    const ConnHandle down_handle = x->downstream;
    if (g.websocket_http1_eof || c.recv_buf.len() || x->response_end ||
        x->download_len == kDownloadCapacity) {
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
    h2ws_h1_drive(loop, c);
    if (Connection* down = grpc_resolve_conn(loop, down_handle); down && !down->h2.empty()) {
        grpc_refresh_timer(loop, *down);
        grpc_kick_downstream(loop, *down);
    }
}

}  // namespace rut
