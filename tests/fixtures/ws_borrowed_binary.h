#pragma once

#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#if RUT_ENABLE_WEBSOCKET
#include "rut/runtime/ws_terminate.h"
#endif
#include <cstring>
#include <initializer_list>

namespace rut::test::ws_borrowed_binary {

inline constexpr char kSource[] = R"rut(upstream ws at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
func payload(_ msg: WebSocketMessage) -> Bytes => msg.payload
func maybePayload(_ msg: WebSocketMessage) -> Bytes {
    if msg.fromClient { payload(msg) } else { nil }
}
func selected(_ msg: WebSocketMessage) -> Bytes {
    if msg.fromClient { msg.payload }
    else { if msg.isText { b"\x00\xff" } else { nil } }
}
route GET "/direct" { return websocket(ws) { msg in msg.forward(msg.payload) } }
route GET "/helper" { return websocket(ws) { msg in
    let packet = identity(msg)
    let bytes: Bytes = identity(payload(packet))
    packet.forward(bytes)
} }
route GET "/optional" { return websocket(ws) { msg in
    guard let bytes = maybePayload(msg) else { msg.drop() }
    msg.forward(bytes)
} }
route GET "/choice" { return websocket(ws) { msg in
    guard let bytes = selected(msg) else { msg.drop() }
    msg.forward(bytes)
} }
route GET "/guard" { return websocket(ws) { msg in
    guard !msg.fromClient else { msg.forward(payload(msg)) }
    msg.forward("server")
} }
)rut";

#if RUT_ENABLE_WEBSOCKET
template <typename Config>
void check(TestCase* _tc, const Config& config) {
    REQUIRE_EQ(config.route_count, 5u);
    for (::safecpp::range_int<0, 5> i; i < 4; ++i)
        CHECK(config.routes[i.index()].ws_forward_text.source == WsTextSource::MessageBytes);
    REQUIRE_EQ(config.routes[3].ws_forward_text_count, 1u);
    CHECK(config.routes[3].ws_forward_texts[0].source == WsTextSource::LiteralBinary);
    REQUIRE_EQ(config.routes[4].ws_forward_text_count, 1u);
    CHECK(config.routes[4].ws_forward_texts[0].source == WsTextSource::MessageBytes);
    const Str payloads[] = {{}, {"A\0B", 3}, {"\xc3\xa9", 2}, {"\0\xff", 2}};
    for (::safecpp::range_int<0> i; i < config.route_count; ++i) {
        const auto& route = config.routes[i.index()];
        REQUIRE(route.ws_frame_handler);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                for (Str bytes : payloads) {
                    if (op == WsOpcode::Text && !ws_valid_text_payload(bytes)) continue;
                    WsInspector st;
                    st.from_client = client;
                    st.max_message_size = route.ws_max_message_size;
                    st.forward_text = route.ws_forward_text;
                    u8 payload_length = 0;
                    REQUIRE(bytes.len.to(&payload_length));
                    const u8 first_byte =
                        bounded_remainder<256>(u64{0x80} |
                                               range_int{std::to_underlying(op)}.to_u64())
                            .to<u8>();
                    u8 in[16] = {first_byte, payload_length};
                    if (bytes.len.value()) memcpy(in + 2, bytes.ptr, bytes.len.value());
                    u8 out[32], msg[16];
                    i64 used = 0, produced = 0;
                    REQUIRE(ws_inspect(st,
                                       in,
                                       checked_test_sum<i64>(2u, bytes.len.value()),
                                       out,
                                       sizeof(out),
                                       msg,
                                       sizeof(msg),
                                       route.ws_frame_handler,
                                       nullptr,
                                       &used,
                                       &produced,
                                       route.ws_forward_texts,
                                       route.ws_forward_text_count) == WsInspectStatus::Ok);
                    CHECK_EQ(used, checked_test_sum<i64>(2u, bytes.len.value()));
                    if (!client && (i == 2 || (i == 3 && op == WsOpcode::Binary))) {
                        CHECK_EQ(produced, 0u);
                        continue;
                    }
                    const Str expected = !client && i == 3   ? Str{"\0\xff", 2}
                                         : !client && i == 4 ? lit_str("server")
                                                             : bytes;
                    REQUIRE_EQ(produced, checked_test_sum<i64>(2u, expected.len.value()));
                    CHECK_EQ(out[0], !client && i == 4 ? 0x81u : 0x82u);
                    CHECK_EQ(out[1], expected.len.value());
                    // The output must remain valid after the borrowed input is overwritten.
                    memset(in, 0xee, sizeof(in));
                    memset(msg, 0xee, sizeof(msg));
                    if (expected.len.value())
                        CHECK(memcmp(out + 2, expected.ptr, expected.len.value()) == 0);
                }
            }
        }
    }
}
#endif
}  // namespace rut::test::ws_borrowed_binary
