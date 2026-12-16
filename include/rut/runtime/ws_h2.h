#pragma once

#include "rut/runtime/connection.h"

namespace rut {
struct GrpcExchange;
struct Http2Conn;
struct RouteEntry;
struct WsH2Session;
[[nodiscard]] bool ws_h2_accept(WsH2Session&, SlicePool&, const Header*, i64);

// A callback context belongs to one WebSocket stream, never to the multiplexed
// socket. The embedded Connection supplies the existing helper ABI, peer facts,
// owned JSON workspace, inspectors and codec storage; it performs no socket I/O.
struct WsH2Session {
    Connection callback;
    i64 output_length[2]{};  // client->upstream, upstream->client
    i64 output_offset[2]{};

private:
    i64 output_capacity_ = 0;   // physical slice capacity fixed at allocation
    i64 message_capacity_ = 0;  // accepted message limit fixed at allocation
    friend bool ws_h2_accept(WsH2Session&, SlicePool&, const Header*, i64);

public:
    [[nodiscard]] i64 output_capacity() const { return output_capacity_; }
    [[nodiscard]] i64 message_capacity() const { return message_capacity_; }
    bool output_close[2]{};
    bool close_staged[2]{};
    u64 close_deadline_us = 0;
    bool ready = false;
};

[[nodiscard]] bool ws_h2_create(SlicePool&,
                                GrpcExchange&,
                                const RouteEntry&,
                                const Connection&,
                                const RouteConfig* config = nullptr,
                                i64 route_index = -1);
void ws_h2_destroy(SlicePool&, GrpcExchange&);
bool ws_h2_prepare_request(WsH2Session&, const ParsedRequest&, ParsedRequest*);
bool ws_h2_open(GrpcExchange&);
[[nodiscard]] bool ws_h2_process(GrpcExchange&, bool from_client, Http2Conn* owner_h2 = nullptr);
void ws_h2_eof(GrpcExchange&, bool from_client, Http2Conn* owner_h2 = nullptr);
[[nodiscard]] const u8* ws_h2_output(GrpcExchange&, bool from_client, i64* length);
[[nodiscard]] bool ws_h2_consume_output(GrpcExchange&, bool from_client, i64 length);
void ws_h2_sent(GrpcExchange&, bool from_client);
void ws_h2_update_end(GrpcExchange&);
}  // namespace rut
