#include "http2_test_frames.h"
// Tests for the HTTP/2 connection engine (src/runtime/http2_conn.cc): preface,
// SETTINGS handshake, frame demux, HEADERS/CONTINUATION assembly + HPACK decode,
// DATA delivery, flow control, and control-frame generation. Inbound frames are
// built with the engine's own response writers (HPACK encoder), fed through
// process(), and the decoded callbacks + emitted control frames are asserted.

#include "receive_slice_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/trap.h"
#include "rut/runtime/callbacks_grpc.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/http2_frame.h"
#include "rut/runtime/http_outbound_permit.h"
#include "rut/runtime/timer_wheel.h"
#include "test_buffer.h"
#ifdef __linux__
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

using namespace rut;

namespace rut {
template <typename Loop>
void h2_proxy_begin(Loop*, Connection&) {}
}  // namespace rut

namespace {

#if RUT_ENABLE_WEBSOCKET
struct WsH2Observations {
    u32 opened = 0, messages = 0, closed = 0;
    Connection* context = nullptr;
    WsSessionCloseContext close{};
    WsFrameAction action = WsFrameAction::Forward;
} ws_h2_seen;
WsFrameAction h2_ws_open(void* ctx, WsOpcode, const u8*, u64, bool) {
    test::add_test_count(ws_h2_seen.opened);
    ws_h2_seen.context = static_cast<Connection*>(ctx);
    return WsFrameAction::Drop;
}
WsFrameAction h2_ws_message(void* ctx, WsOpcode, const u8*, u64, bool) {
    test::add_test_count(ws_h2_seen.messages);
    auto* c = static_cast<Connection*>(ctx);
    if (ws_h2_seen.action == WsFrameAction::ForwardDynamic)
        c->ws_handler_output = {lit_str("rewritten"), 1000, WsOpcode::Text, true};
    return ws_h2_seen.action;
}
WsFrameAction h2_ws_close(void* ctx, WsOpcode, const u8*, u64, bool) {
    test::add_test_count(ws_h2_seen.closed);
    ws_h2_seen.close = static_cast<Connection*>(ctx)->ws_session_close_context();
    return WsFrameAction::Drop;
}
struct WsH2Fixture {
    SlicePool pool;
    RouteEntry route{};
    rut::MappedUnique<Connection> down = rut::make_mapped<Connection>();
    rut::MappedUnique<GrpcExchange> x = rut::make_mapped<GrpcExchange>();
    WsH2Fixture(u32 ordinary = 32, u32 bulk = 12) {
        if (!pool.init(ordinary, 0, SlicePool::kMaxCachedSlices, bulk).has_value())
            RUT_TRAP("HTTP/2 WebSocket fixture pool initialization failed");
        down->reset();
        down->peer_addr = 0x7f000001;
        down->peer_port = 3456;
        down->shard_id = 2;
        down->tls_active = true;
        route.ws_terminate = true;
        route.ws_frame_handler = &h2_ws_message;
        route.ws_open_handler = &h2_ws_open;
        route.ws_close_handler = &h2_ws_close;
        route.ws_max_message_size = 100000;
        route.ws_close_code = 1000;
        x->init();
        ws_h2_seen = {};
    }
    bool start(bool compress = false) {
        if (!ws_h2_create(pool, *x, route, *down)) return false;
        ParsedRequest req{}, normalized{};
        test::append_test_byte(req.headers, req.header_count) = {
            lit_str("sec-websocket-protocol"), lit_str("chat"), {}};
        if (compress)
            test::append_test_byte(req.headers, req.header_count) = {
                lit_str("sec-websocket-extensions"), kWsDeflateOffer, {}};
        const Header selected[] = {{lit_str("sec-websocket-protocol"), lit_str("chat"), {}}};
        return ws_h2_prepare_request(*x->ws(), req, &normalized) &&
               ws_h2_accept(*x->ws(), pool, selected, 1);
    }
    void destroy() { ws_h2_destroy(pool, *x); }
    ~WsH2Fixture() {
        destroy();
        pool.destroy();
    }
};

TEST(http2_websocket, branch_tables_require_the_matching_pinned_route) {
    WsH2Fixture f;
    auto config = rut::make_mapped<RouteConfig>();
    REQUIRE(config);
    config->route_count = 2;
    auto& route = config->routes[1];
    route.ws_terminate = true;
    route.ws_frame_handler = &h2_ws_message;
    route.ws_max_message_size = f.route.ws_max_message_size;
    route.ws_forward_text_count = 1;
    route.ws_forward_texts[0].prefix = lit_str("prefix");
    CHECK_FALSE(ws_h2_create(f.pool, *f.x, route, *f.down, config.get(), 0));
    REQUIRE(ws_h2_create(f.pool, *f.x, route, *f.down, config.get(), 1));
    auto& callback = f.x->ws()->callback;
    CHECK(callback.ws_has_nonempty_rewrite());
    callback.request_config = {};
    i64 consumed = 1;
    i64 produced = 1;
    CHECK(callback.ws_inspect_direction(true, nullptr, 0, 0, 0, nullptr, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(consumed, 0);
    CHECK_EQ(produced, 0);
    f.destroy();
}

TEST(http2_websocket, session_cannot_be_overwritten_and_releases_once) {
    WsH2Fixture f;
    const auto in_use = f.pool.in_use();
    REQUIRE(ws_h2_create(f.pool, *f.x, f.route, *f.down));
    auto* session = f.x->ws();
    CHECK_FALSE(ws_h2_create(f.pool, *f.x, f.route, *f.down));
    CHECK(f.x->ws() == session);
    f.destroy();
    CHECK(!f.x->ws());
    f.destroy();
    CHECK_EQ(f.pool.in_use(), in_use);
}

TEST(http2_websocket, accept_rejects_invalid_header_count_without_allocation) {
    WsH2Fixture f;
    REQUIRE(ws_h2_create(f.pool, *f.x, f.route, *f.down));
    REQUIRE(f.x->ws() != nullptr);
    const auto available = f.pool.available();
    CHECK_FALSE(ws_h2_accept(*f.x->ws(), f.pool, nullptr, -1));
    CHECK_FALSE(ws_h2_accept(
        *f.x->ws(), f.pool, nullptr, (range_int{UINT32_MAX} + range_constant<1>()).value()));
    CHECK_FALSE(f.x->ws()->ready);
    CHECK_EQ(f.pool.available(), available);
}

TEST(http2_websocket, stream_context_waits_for_acceptance_and_owns_peer_facts) {
    WsH2Fixture f;
    REQUIRE(f.start());
    CHECK_EQ(ws_h2_seen.opened, 0u);
    REQUIRE(ws_h2_open(*f.x));
    REQUIRE(ws_h2_open(*f.x));
    CHECK_EQ(ws_h2_seen.opened, 1u);
    CHECK(ws_h2_seen.context != f.down.get());
    CHECK_EQ(ws_h2_seen.context->peer_port, 3456u);
    CHECK_EQ(ws_h2_seen.context->shard_id, 2u);
    CHECK(ws_h2_seen.context->tls_active);
    CHECK(ws_h2_seen.context->ws_negotiated_subprotocol.eq(lit_str("chat")));
    f.destroy();
    CHECK_EQ(ws_h2_seen.closed, 1u);
    CHECK_EQ(ws_h2_seen.close.client.code, 1006u);
    CHECK(!ws_h2_seen.close.was_clean);
    CHECK_EQ(f.pool.free_top, f.pool.max_count);
    CHECK_EQ(f.pool.bulk_free_top, f.pool.bulk_max_count);
}

TEST(http2_websocket, large_messages_release_input_before_output_and_copy_dynamic_result) {
    WsH2Fixture f;
    f.route.ws_forward_text.source = WsTextSource::Dynamic;
    REQUIRE(f.start());
    REQUIRE(ws_h2_open(*f.x));
    const u8 mask[] = {1, 2, 3, 4};
    const u32 header = ws_write_header(f.x->upload, WsOpcode::Binary, true, true, mask, 90000);
    REQUIRE_LE(test::checked_test_sum(header, 60000u), sizeof(f.x->upload));
    __builtin_memset(f.x->upload + header, 'x', 60000);
    ws_unmask(f.x->upload + header, 60000, mask);
    f.x->upload_len = test::checked_test_sum(header, 60000);
    REQUIRE(ws_h2_process(*f.x, true));
    CHECK_EQ(f.x->upload_len, 0u);
    CHECK_EQ(ws_h2_seen.messages, 0u);
    static_assert(60000 % sizeof(mask) == 0);
    __builtin_memset(f.x->upload, 'x', 30000);
    ws_unmask(f.x->upload, 30000, mask);
    f.x->upload_len = 30000;
    ws_h2_seen.action = WsFrameAction::ForwardDynamic;
    REQUIRE(ws_h2_process(*f.x, true));
    CHECK_EQ(ws_h2_seen.messages, 1u);
    CHECK_EQ(f.x->upload_len, 0u);
    i64 length = 0;
    const u8* output = ws_h2_output(*f.x, true, &length);
    WsFrameHeader frame{};
    range_int<0, SlicePool::kBulkSliceSize + 1> physical_length;
    REQUIRE(physical_length.try_set(length));
    REQUIRE(ws_parse_header(output, physical_length.to<u32>(), true, &frame) ==
            ParseStatus::Complete);
    CHECK(frame.opcode == WsOpcode::Text);
    CHECK_EQ(frame.payload_len, 9u);
    u8 decoded[9];
    __builtin_memcpy(decoded, output + frame.header_len, 9);
    ws_unmask(decoded, 9, frame.mask_key);
    CHECK(__builtin_memcmp(decoded, "rewritten", 9) == 0);
    REQUIRE(ws_h2_consume_output(*f.x, true, length));
    CHECK_EQ(f.x->ws()->output_length[0], 0u);
}

TEST(http2_websocket, inspected_flow_credit_survives_messages_larger_than_a_stream_window) {
    WsH2Fixture f;
    REQUIRE(f.start());
    REQUIRE(ws_h2_open(*f.x));
    auto h2 = rut::make_mapped<Http2Conn>();
    h2->init_client();
    auto* stream = h2->open_stream(1);
    REQUIRE(stream != nullptr);
    stream->manual_window = true;
    f.x->downstream_stream = 1;
    const u8 mask[] = {1, 2, 3, 4};
    const u32 header = ws_write_header(f.x->upload, WsOpcode::Binary, true, true, mask, 90000);
    REQUIRE_LE(test::checked_test_sum(header, 60000u), sizeof(f.x->upload));
    __builtin_memset(f.x->upload + header, 'x', 60000);
    ws_unmask(f.x->upload + header, 60000, mask);
    f.x->upload_len = stream->recv_unconsumed = test::checked_test_sum(header, 60000);
    REQUIRE(ws_h2_process(*f.x, true, h2.get()));
    CHECK_EQ(stream->recv_unconsumed, 0u);
    static_assert(60000 % sizeof(mask) == 0);
    __builtin_memset(f.x->upload, 'x', 30000);
    ws_unmask(f.x->upload, 30000, mask);
    f.x->upload_len = stream->recv_unconsumed = 30000;
    REQUIRE(ws_h2_process(*f.x, true, h2.get()));
    CHECK_EQ(stream->recv_unconsumed, 0u);
    CHECK_EQ(stream->recv_credit, test::checked_test_sum(header, 90000));
    CHECK_EQ(h2->conn_recv_credit, test::checked_test_sum(header, 90000));
    i64 length = 0;
    const u8* output = ws_h2_output(*f.x, true, &length);
    WsFrameHeader frame{};
    range_int<0, SlicePool::kBulkSliceSize + 1> physical_length;
    REQUIRE(physical_length.try_set(length));
    REQUIRE(ws_parse_header(output, physical_length.to<u32>(), true, &frame) ==
            ParseStatus::Complete);
    CHECK_EQ(frame.payload_len, 90000u);
    CHECK_EQ(length, test::checked_test_sum(frame.header_len, 90000));
    const i64 total = length;
    while (length) {
        const i64 amount = length < 4000 ? length : 4000;
        REQUIRE(ws_h2_consume_output(*f.x, true, amount));
        output = ws_h2_output(*f.x, true, &length);
        if (length) CHECK_EQ(output, f.x->ws()->callback.ws_c2u_out.data() + total - length);
    }
    CHECK_EQ(ws_h2_seen.messages, 1u);
}

TEST(http2_websocket, output_cursor_rejects_out_of_range_lengths) {
    WsH2Fixture f;
    REQUIRE(f.start());
    auto& session = *f.x->ws();
    session.output_length[0] = 4;
    session.output_offset[0] = 2;

    CHECK(!ws_h2_consume_output(*f.x, true, UINT32_MAX));
    CHECK_EQ(session.output_offset[0], 2u);

    session.output_offset[0] = 5;
    i64 length = 10;
    CHECK(ws_h2_output(*f.x, true, &length) == nullptr);
    CHECK_EQ(length, 0u);
    CHECK_NE(f.x->failure, 0);
}

TEST(http2_websocket, output_before_allocation_allows_only_empty_ledger) {
    WsH2Fixture f;
    REQUIRE(ws_h2_create(f.pool, *f.x, f.route, *f.down));
    REQUIRE(f.x->ws() != nullptr);
    CHECK_EQ(f.x->ws()->output_capacity(), 0u);
    for (bool from_client : {false, true}) {
        i64 length = 99;
        CHECK(ws_h2_output(*f.x, from_client, &length) == nullptr);
        CHECK_EQ(length, 0);
        CHECK_EQ(f.x->failure, 0u);
        CHECK(ws_h2_consume_output(*f.x, from_client, 0));
        const u32 index = from_client ? 0 : 1;
        f.x->ws()->output_length[index] = 1;
        CHECK(ws_h2_output(*f.x, from_client, &length) == nullptr);
        CHECK_EQ(length, 0);
        CHECK_EQ(f.x->failure, 13u);
        CHECK_FALSE(ws_h2_consume_output(*f.x, from_client, 0));
        f.x->ws()->output_length[index] = 0;
        f.x->failure = 0;
    }
}

TEST(http2_websocket, rejects_invalid_input_lengths_before_inspection) {
    for (bool from_client : {false, true}) {
        WsH2Fixture f;
        REQUIRE(f.start());
        REQUIRE(ws_h2_open(*f.x));
        i64& length = from_client ? f.x->upload_len : f.x->download_len;
        u8* data = from_client ? f.x->upload : f.x->download;
        data[0] = 0x5a;
        length = -1;
        CHECK_FALSE(ws_h2_process(*f.x, from_client));
        CHECK_EQ(length, -1);
        CHECK_EQ(data[0], 0x5au);
        length = GrpcExchange::kWindow + 1;
        CHECK_FALSE(ws_h2_process(*f.x, from_client));
        CHECK_EQ(length, GrpcExchange::kWindow + 1);
        CHECK_EQ(data[0], 0x5au);
    }
}

TEST(http2_conn, rejects_negative_spans_before_consuming_input) {
    Http2Conn conn;
    conn.init();
    u8 output[64]{};
    i64 written = 1;
    const auto bad_input = conn.process(kClientPreface, -1, output, sizeof(output), &written);
    CHECK(bad_input.close);
    CHECK_EQ(bad_input.consumed, 0);
    CHECK_EQ(written, 0);

    const auto bad_output = conn.process(kClientPreface, kClientPrefaceLen, output, -1, &written);
    CHECK(bad_output.close);
    CHECK_EQ(bad_output.consumed, 0);
    CHECK_EQ(written, 0);
    CHECK_FALSE(conn.preface_seen);
}

TEST(http2_websocket, accepted_message_limit_cannot_be_enlarged_after_allocation) {
    for (bool from_client : {false, true}) {
        WsH2Fixture f;
        f.route.ws_max_message_size = 128;
        REQUIRE(f.start());
        REQUIRE(ws_h2_open(*f.x));
        CHECK_EQ(f.x->ws()->message_capacity(), 128);
        f.x->ws()->callback.ws_max_message_size = kWsMaxMessageCapacity;
        u8* message = from_client ? f.x->ws()->callback.ws_c2u_msg.data()
                                  : f.x->ws()->callback.ws_u2c_msg.data();
        u8* input = from_client ? f.x->upload : f.x->download;
        i64& input_length = from_client ? f.x->upload_len : f.x->download_len;
        const u32 index = from_client ? 0 : 1;
        message[0] = 0xa5;
        const u8 mask[] = {1, 2, 3, 4};
        const u32 header = ws_write_header(
            input, WsOpcode::Binary, true, from_client, from_client ? mask : nullptr, 129);
        REQUIRE(header != 0);
        input_length = header;
        CHECK_FALSE(ws_h2_process(*f.x, from_client));
        CHECK_EQ(ws_h2_seen.messages, 0u);
        CHECK_EQ(message[0], 0xa5);
        CHECK_EQ(f.x->ws()->output_length[index], 0);
        CHECK_EQ(f.x->ws()->output_offset[index], 0);
        CHECK_EQ(f.x->ws()->message_capacity(), 128);
    }
}

TEST(http2_websocket, output_ledgers_reject_invalid_spans_and_preserve_close_state) {
    WsH2Fixture f;
    f.route.ws_max_message_size = 128;
    REQUIRE(f.start());
    auto& session = *f.x->ws();
    REQUIRE_EQ(session.output_capacity(), SlicePool::kSliceSize);
    // Changing the logical setting cannot enlarge the already allocated slices.
    session.callback.ws_max_message_size = kWsMaxMessageCapacity;
    for (bool from_client : {false, true}) {
        const u32 index = from_client ? 0 : 1;
        SliceSlot& buffer = from_client ? session.callback.ws_c2u_out : session.callback.ws_u2c_out;
        const SliceSlot original = buffer;
        session.output_length[index] = 4;
        session.output_offset[index] = 2;
        session.output_close[index] = true;
        const i64 invalid_lengths[] = {INT64_MIN, -1, 3, INT64_MAX};
        for (i64 invalid : invalid_lengths) {
            CHECK_FALSE(ws_h2_consume_output(*f.x, from_client, invalid));
            CHECK_EQ(session.output_length[index], 4);
            CHECK_EQ(session.output_offset[index], 2);
            CHECK(session.output_close[index]);
            CHECK_FALSE(session.close_staged[index]);
        }
        REQUIRE(ws_h2_consume_output(*f.x, from_client, 1));
        CHECK_EQ(session.output_offset[index], 3);
        CHECK_FALSE(session.close_staged[index]);
        REQUIRE(ws_h2_consume_output(*f.x, from_client, 1));
        CHECK_EQ(session.output_length[index], 0);
        CHECK_EQ(session.output_offset[index], 0);
        CHECK(session.close_staged[index]);
        session.close_staged[index] = false;

        const i64 lengths[] = {-1, 4, 4, SlicePool::kSliceSize + 1, 1};
        const i64 offsets[] = {0, -1, 5, 0, 0};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
            session.output_length[index] = lengths[i.index()];
            session.output_offset[index] = offsets[i.index()];
            if (i.to<unsigned>() == 4) buffer = {};
            i64 length = 99;
            CHECK(ws_h2_output(*f.x, from_client, &length) == nullptr);
            CHECK_EQ(length, 0);
            CHECK_EQ(f.x->failure, 13u);
            CHECK_FALSE(ws_h2_consume_output(*f.x, from_client, 0));
            CHECK_EQ(session.output_length[index], lengths[i.index()]);
            CHECK_EQ(session.output_offset[index], offsets[i.index()]);
            f.x->failure = 0;
            buffer = original;
        }
        session.output_length[index] = session.output_offset[index] = 0;
    }
}

TEST(http2_websocket, close_acknowledgements_wait_for_send_completions_and_close_once) {
    WsH2Fixture f;
    REQUIRE(f.start());
    REQUIRE(ws_h2_open(*f.x));
    u64 rng = 1;
    f.x->upload_len =
        ws_emit_close_frame(f.x->upload, sizeof(f.x->upload), true, rng, 1000, lit_str("done"));
    REQUIRE(ws_h2_process(*f.x, true));
    CHECK(f.x->ws()->callback.ws_close_client_received);
    CHECK(f.x->deadline_us != 0);
    const u64 deadline = f.x->deadline_us;
    i64 length = 0;
    REQUIRE(ws_h2_output(*f.x, true, &length) != nullptr);
    REQUIRE(ws_h2_consume_output(*f.x, true, length));
    CHECK(!f.x->request_end);
    CHECK(!f.x->ws()->callback.ws_close_upstream_sent);
    ws_h2_sent(*f.x, true);
    REQUIRE(ws_h2_output(*f.x, false, &length) != nullptr);
    REQUIRE(ws_h2_consume_output(*f.x, false, length));
    ws_h2_sent(*f.x, false);
    CHECK(f.x->response_end);
    f.x->download_len =
        ws_emit_close_frame(f.x->download, sizeof(f.x->download), false, rng, 1001, lit_str("bye"));
    REQUIRE(ws_h2_process(*f.x, false));
    CHECK(f.x->request_end);
    CHECK_EQ(f.x->deadline_us, deadline);
    f.destroy();
    CHECK_EQ(ws_h2_seen.messages, 0u);
    CHECK_EQ(ws_h2_seen.closed, 1u);
    CHECK(ws_h2_seen.close.was_clean);
    CHECK_EQ(ws_h2_seen.close.client.code, 1000u);
    CHECK_EQ(ws_h2_seen.close.upstream.code, 1001u);
}

TEST(http2_websocket, compression_is_negotiated_per_leg_and_resources_roll_back) {
    WsH2Fixture f;
    REQUIRE(f.start(true));
    CHECK(f.x->ws()->callback.ws_downstream_codec.get() != nullptr);
    CHECK(f.x->ws()->callback.ws_upstream_codec.get() == nullptr);
    CHECK_EQ(ws_h2_seen.opened, 0u);
    f.destroy();
    CHECK_EQ(ws_h2_seen.closed, 0u);
    CHECK_EQ(f.pool.free_top, f.pool.max_count);
    CHECK_EQ(f.pool.bulk_free_top, f.pool.bulk_max_count);
    WsH2Fixture limited(2, 2);
    CHECK(!limited.start());
    limited.destroy();
    CHECK_EQ(ws_h2_seen.opened, 0u);
    CHECK_EQ(limited.pool.free_top, limited.pool.max_count);
    CHECK_EQ(limited.pool.bulk_free_top, limited.pool.bulk_max_count);
}

TEST(http2_websocket, compressed_input_is_decoded_before_callback_and_reencoded_for_destination) {
    WsH2Fixture f;
    REQUIRE(f.start(true));
    REQUIRE(ws_h2_open(*f.x));
    WsDeflateSlot slot;
    REQUIRE(slot.create(f.pool, {}));
    auto* encoder = slot.get();
    REQUIRE(encoder != nullptr);
    u8 compressed[128];
    i64 bytes = 0;
    REQUIRE(ws_deflate_payload(*encoder,
                               reinterpret_cast<const u8*>("hello"),
                               5,
                               compressed,
                               sizeof(compressed),
                               &bytes) == WsDeflateStatus::Ok);
    const u8 mask[] = {4, 3, 2, 1};
    const u32 header = ws_write_header(f.x->upload, WsOpcode::Text, true, true, mask, bytes, true);
    __builtin_memcpy(f.x->upload + header, compressed, bytes);
    ws_unmask(f.x->upload + header, bytes, mask);
    f.x->upload_len = test::checked_test_sum(header, bytes);
    REQUIRE(ws_h2_process(*f.x, true));
    CHECK_EQ(ws_h2_seen.messages, 1u);
    i64 length = 0;
    const u8* output = ws_h2_output(*f.x, true, &length);
    WsFrameHeader frame{};
    range_int<0, SlicePool::kBulkSliceSize + 1> physical_length;
    REQUIRE(physical_length.try_set(length));
    REQUIRE(ws_parse_header(output, physical_length.to<u32>(), true, &frame) ==
            ParseStatus::Complete);
    CHECK(!frame.compressed);
    CHECK_EQ(frame.payload_len, 5u);
    u8 plain[5];
    __builtin_memcpy(plain, output + frame.header_len, 5);
    ws_unmask(plain, 5, frame.mask_key);
    CHECK(__builtin_memcmp(plain, "hello", 5) == 0);
    REQUIRE(ws_h2_consume_output(*f.x, true, length));
    const u32 response_header =
        ws_write_header(f.x->download, WsOpcode::Text, true, false, nullptr, 100);
    __builtin_memset(f.x->download + response_header, 'a', 100);
    f.x->download_len = test::checked_test_sum(response_header, 100);
    REQUIRE(ws_h2_process(*f.x, false));
    output = ws_h2_output(*f.x, false, &length);
    REQUIRE(physical_length.try_set(length));
    REQUIRE(ws_parse_header(output, physical_length.to<u32>(), false, &frame, true) ==
            ParseStatus::Complete);
    CHECK(frame.compressed);
    CHECK_EQ(ws_h2_seen.messages, 2u);
    slot.destroy(f.pool);
}

TEST(http2_websocket, eof_rejects_incomplete_headers_payloads_and_fragmented_messages) {
    for (const auto mode : ::safecpp::checked_index_range<3>::constant<3>()) {
        WsH2Fixture f;
        REQUIRE(f.start());
        REQUIRE(ws_h2_open(*f.x));
        const u8 mask[] = {1, 2, 3, 4};
        const unsigned header =
            ws_write_header(f.x->upload, WsOpcode::Binary, mode.to<unsigned>() != 2, true, mask, 5);
        REQUIRE_LE(test::checked_test_sum(header, 5u), sizeof(f.x->upload));
        __builtin_memset(f.x->upload + header, 'a', 5);
        ws_unmask(f.x->upload + header, 5, mask);
        f.x->upload_len = mode.to<unsigned>() == 0   ? 1
                          : mode.to<unsigned>() == 1 ? test::checked_test_sum(header, 2)
                                                     : test::checked_test_sum(header, 5);
        REQUIRE(ws_h2_process(*f.x, true));
        CHECK_EQ(ws_h2_seen.messages, 0u);
        ws_h2_eof(*f.x, true);
        CHECK_EQ(f.x->failure, 13u);
    }
}

TEST(http2_websocket, normalization_checks_capacity_before_reading_and_appending) {
    WsH2Fixture f;
    f.route.ws_subprotocol = lit_str("chat");
    REQUIRE(ws_h2_create(f.pool, *f.x, f.route, *f.down));
    ParsedRequest req{}, normalized{};
    for (auto& h : req.headers) h = {lit_str("x"), lit_str("value"), {}};
    req.headers[0] = {lit_str("sec-websocket-protocol"), lit_str("other, \tchat \t,"), {}};
    req.header_count = kMaxHeaders - 1;
    REQUIRE(ws_h2_prepare_request(*f.x->ws(), req, &normalized));
    CHECK_EQ(normalized.header_count, kMaxHeaders);
    CHECK(normalized.headers[kMaxHeaders - 1].value.eq(lit_str("chat")));
    req.header_count = kMaxHeaders;
    CHECK_FALSE(ws_h2_prepare_request(*f.x->ws(), req, &normalized));
    CHECK_EQ(normalized.header_count, kMaxHeaders);
    req.header_count = kMaxHeaders + 1;
    CHECK_FALSE(ws_h2_prepare_request(*f.x->ws(), req, &normalized));
    req.header_count = 1;
    req.headers[0].value = lit_str("Chat");
    CHECK_FALSE(ws_h2_prepare_request(*f.x->ws(), req, &normalized));
}

TEST(http2_websocket, required_subprotocol_rejects_before_accepting_and_at_upstream_selection) {
    WsH2Fixture f;
    f.route.ws_subprotocol = lit_str("required");
    CHECK(!f.start());
    CHECK_EQ(ws_h2_seen.opened, 0u);
    f.destroy();
    CHECK_EQ(f.pool.free_top, f.pool.max_count);
}
#endif

TEST(http2_websocket, h1_response_translation_owns_accept_and_excludes_hop_fields) {
    auto connection = rut::make_mapped<Connection>();
    connection->reset();
    u8 expected[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    connection->ws_handshake_slice = SliceSlot::from_raw(expected, SlicePool::kSliceSize);
    const hpack::Header headers[] = {{lit_str(":status"), lit_str("200")},
                                     {lit_str("sec-websocket-protocol"), lit_str("chat")},
                                     {lit_str("connection"), lit_str("keep-alive")},
                                     {lit_str("content-length"), lit_str("0")}};
    u8 output[512];
    const i64 size = h1ws_h2_response(*connection, headers, 4, true, output, sizeof(output));
    REQUIRE(size != 0);
    CHECK_EQ(
        h1ws_h2_response(
            *connection, headers, 4, true, output, test::checked_test_difference<i64>(size, 1)),
        0);
    CHECK_EQ(h1ws_h2_response(*connection, headers, 4, true, output, size), size);
    CHECK_EQ(h1ws_h2_response(*connection, headers, 4, true, output, INT64_MAX), size);
    u32 parse_length;
    REQUIRE(range_int{size}.to(&parse_length));
    expected[0] = 'x';
    ParsedResponse response{};
    HttpResponseParser parser{};
    REQUIRE(parser.parse(output, parse_length, &response) == ParseStatus::Complete);
    CHECK_EQ(response.status_code, 101u);
    bool accept = false, protocol = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.header_count; ++i) {
        const auto& h = response.headers[i.index()];
        CHECK(!http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "content-length", 14));
        if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "sec-websocket-accept", 20))
            accept = h.value.eq(lit_str("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        if (http_header_name_eq_ci(h.name.ptr, h.name.len.value(), "sec-websocket-protocol", 22))
            protocol = h.value.eq(lit_str("chat"));
    }
    CHECK(accept);
    CHECK(protocol);
    CHECK_EQ(h1ws_h2_response(*connection, headers, 4, true, output, 16), 0u);
    u8 untouched = 0x5a;
    connection->resp_status = 400;
    CHECK_EQ(h1ws_h2_response(*connection, headers, 4, true, &untouched, -1), 0);
    CHECK_EQ(untouched, 0x5a);
    CHECK_EQ(connection->resp_status, 400);
    connection->ws_handshake_slice = {};
}

TEST(http2_websocket, h1_request_translation_strips_connection_nominated_fields) {
    ParsedRequest request{};
    test::append_test_byte(request.headers, request.header_count) = {
        lit_str("Connection"), lit_str("Upgrade, , \tx-hOp \t, keep-alive,"), {}};
    for (const Str name : {lit_str("connection"),
                           lit_str("Upgrade"),
                           lit_str("X-Hop"),
                           lit_str("Sec-WebSocket-Key"),
                           lit_str("Host"),
                           lit_str("TE"),
                           lit_str("Content-Length")})
        CHECK(h1ws_h2_hop_header(request, name));
    CHECK(!h1ws_h2_hop_header(request, lit_str("Origin")));
    CHECK(!h1ws_h2_hop_header(request, lit_str("Sec-WebSocket-Version")));
    CHECK(!h1ws_h2_hop_header(request, lit_str("Sec-WebSocket-Protocol")));
}

TEST(http2_websocket, extended_connect_pseudo_headers_are_explicit_and_strict) {
    const hpack::Header valid[] = {{{":method", 7}, {"CONNECT", 7}},
                                   {{":protocol", 9}, {"websocket", 9}},
                                   {{":scheme", 7}, {"https", 5}},
                                   {{":authority", 10}, {"ws.test", 7}},
                                   {{":path", 5}, {"/chat?q=1", 9}},
                                   {{"sec-websocket-version", 21}, {"13", 2}}};
    ParsedRequest request;
    Str protocol;
    CHECK(!h2_headers_to_request(valid, 6, &request));
    REQUIRE(h2_headers_to_request(valid, 6, &request, &protocol));
    CHECK(protocol.eq(lit_str("websocket")));
    CHECK(request.method == HttpMethod::CONNECT);
    CHECK(request.path.eq(lit_str("/chat?q=1")));
    const hpack::Header bad[] = {{{":method", 7}, {"GET", 3}},
                                 {{":protocol", 9}, {"other", 5}},
                                 {{":scheme", 7}, {"wss", 3}},
                                 {{":authority", 10}, {"", 0}},
                                 {{":path", 5}, {"/chat#fragment", 14}},
                                 {{"connection", 10}, {"upgrade", 7}}};
    for (const auto field : ::safecpp::checked_index_range<6>::constant<6>()) {
        hpack::Header test[7];
        for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
            test[i.index()] = valid[i.index()];
        test[field.index()] = bad[field.index()];
        CHECK(!h2_headers_to_request(test, 6, &request, &protocol));
    }
    const hpack::Header forbidden[] = {{{"content-length", 14}, {"0", 1}},
                                       {{"te", 2}, {"trailers", 8}},
                                       {{"expect", 6}, {"100-continue", 12}},
                                       {{"sec-websocket-key", 17}, {"key", 3}},
                                       {{"sec-websocket-accept", 20}, {"accept", 6}}};
    for (const auto& field : forbidden) {
        hpack::Header test[7];
        for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
            test[i.index()] = valid[i.index()];
        test[6] = field;
        CHECK(!h2_headers_to_request(test, 7, &request, &protocol));
    }
    for (const auto removed : ::safecpp::checked_index_range<5>::constant<5>()) {
        if (removed.to<unsigned>() == 1) continue;  // without :protocol this is a legacy request
        hpack::Header test[5];
        u32 n = 0;
        for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
            if (i.to<unsigned>() != removed.to<unsigned>())
                rut::test::append_test_byte(test, n) = valid[i.index()];
        CHECK(!h2_headers_to_request(test, n, &request, &protocol));
    }
}

TEST(http2_websocket, version_and_owned_subprotocol_selection) {
    const hpack::Header hs[] = {{{":method", 7}, {"CONNECT", 7}},
                                {{":protocol", 9}, {"websocket", 9}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":authority", 10}, {"ws.test", 7}},
                                {{":path", 5}, {"/chat", 5}},
                                {{"sec-websocket-version", 21}, {"13", 2}},
                                {{"sec-websocket-protocol", 22}, {"chat, superchat", 15}}};
    ParsedRequest request;
    Str protocol;
    REQUIRE(h2_headers_to_request(hs, 7, &request, &protocol));
    u8 storage[128];
    i64 offers = 0;
    REQUIRE(ws_prepare_h2_handshake(request, storage, sizeof(storage), &offers) ==
            WsHandshakeRequestResult::Ready);
    const Header selected{{"sec-websocket-protocol", 22}, {"chat", 4}, {}};
    CHECK(ws_h2_response_matches(&selected, 1, storage, offers));
    CHECK(ws_h2_response_matches(nullptr, 0, storage, offers));
    CHECK(!ws_h2_response_matches(nullptr, -1, storage, offers));
    CHECK(!ws_h2_response_matches(nullptr, 1, storage, offers));
    CHECK(!ws_h2_response_matches(&selected, 1LL << 32, storage, offers));
    CHECK(!ws_h2_response_matches(&selected, 1, storage, -1));
    CHECK(!ws_h2_response_matches(&selected, 1, storage, 1LL << 32));
    Header invalid = selected;
    invalid.value = {"Chat", 4};
    CHECK(!ws_h2_response_matches(&invalid, 1, storage, offers));
    const Header duplicate[] = {selected, selected};
    CHECK(!ws_h2_response_matches(duplicate, 2, storage, offers));
    request.headers[1].value = {"12", 2};
    CHECK(ws_prepare_h2_handshake(request, nullptr, 0, &offers) ==
          WsHandshakeRequestResult::VersionRequired);
    request.headers[1].value = {"013", 3};
    CHECK(ws_prepare_h2_handshake(request, nullptr, 0, &offers) ==
          WsHandshakeRequestResult::BadRequest);
}

struct Capture {
    u32 headers_calls;
    u32 last_stream;
    i64 nh;
    bool end_stream;
    char names[16][64];
    u32 nlen[16];
    char vals[16][256];
    u32 vlen[16];

    u32 data_calls;
    u32 data_stream;
    char data[256];
    i64 data_len;
    bool data_end;

    u32 reset_calls;
    u32 reset_stream;
    Http2Error reset_err;

    void clear() { __builtin_memset(this, 0, sizeof(*this)); }
};

void on_headers(
    void* ctx, Http2Conn&, Http2WireStreamId sid, const hpack::Header* hs, i64 n, bool end_stream) {
    auto* cap = static_cast<Capture*>(ctx);
    test::add_test_count(cap->headers_calls);
    cap->last_stream = sid;
    cap->nh = n;
    cap->end_stream = end_stream;
    for (::safecpp::range_int<0> i; i < n && i < 16; ++i) {
        cap->nlen[i.index()] = hs[i.index()].name.len.value();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
             j < hs[i.index()].name.len.value() && j < 64;
             ++j)
            cap->names[i.index()][j.index()] = hs[i.index()].name.ptr[j.index()];
        cap->vlen[i.index()] = hs[i.index()].value.len.value();
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
             j < hs[i.index()].value.len.value() && j < 256;
             ++j)
            cap->vals[i.index()][j.index()] = hs[i.index()].value.ptr[j.index()];
    }
}

void on_data(
    void* ctx, Http2Conn&, Http2WireStreamId sid, const u8* data, i64 len, bool end_stream) {
    auto* cap = static_cast<Capture*>(ctx);
    test::add_test_count(cap->data_calls);
    cap->data_stream = sid;
    cap->data_end = end_stream;
    cap->data_len = len;
    const auto copy_size = range_int{len}.max(range_constant<0>()).min(range_constant<256>());
    if (copy_size != 0) __builtin_memcpy(cap->data, data, copy_size.to_u64());
}

void on_reset(void* ctx, Http2Conn&, u32 sid, Http2Error err) {
    auto* cap = static_cast<Capture*>(ctx);
    test::add_test_count(cap->reset_calls);
    cap->reset_stream = sid;
    cap->reset_err = err;
}

struct CoalescedHeadLoop {
    Connection* bound_conn = nullptr;
    Http2Conn* bound_h2 = nullptr;
    [[nodiscard]] ConnHandle conn_handle_of(const Connection& c) {
        bound_conn = const_cast<Connection*>(&c);
        return ConnHandle{0, 1};
    }
    [[nodiscard]] Connection* resolve_conn(ConnHandle h) const {
        return h == ConnHandle{0, 1} ? bound_conn : nullptr;
    }
    [[nodiscard]] Http2Conn* resolve_h2(H2Handle h) const {
        return h == H2Handle{0, 1} ? bound_h2 : nullptr;
    }
    void bind_h2(Connection& c, Http2Conn* h) {
        bound_conn = &c;
        bound_h2 = h;
        c.h2.slot_handle = h ? H2Handle{0, 1} : H2Handle::invalid();
    }
};

void on_coalesced_head_headers(
    void* ctx, Http2Conn&, Http2WireStreamId sid, const hpack::Header* hs, i64 n, bool) {
    auto* d = static_cast<H2Dispatch<CoalescedHeadLoop>*>(ctx);
    bool is_head = false;
    for (::safecpp::range_int<0> i; i < n; ++i)
        if (hs[i.index()].name.eq({":method", 7})) is_head = hs[i.index()].value.eq({"HEAD", 4});
    JitDispatchOutcome outcome{};
    if (is_head) {
        outcome.kind = JitDispatchOutcome::Kind::ReturnStatus;
        outcome.status_code = 200;
        outcome.response_body_idx = 1;
        h2_emit_outcome(*d, sid, outcome, d->conn()->request_config.config_ptr(), true);
    } else {
        h2_emit_status(*d, sid, 204);
    }
}

void setup(Http2Conn& c, Capture& cap) {
    cap.clear();
    c.on_headers = on_headers;
    c.on_data = on_data;
    c.on_reset = on_reset;
    c.init();
}

// Build "preface + frames" by prepending the client preface to `frames`.
template <size_t Capacity>
i64 with_preface(u8 (&out)[Capacity], const u8* frames, size_t flen) {
    i64 length = 0;
    test::append_test_bytes(out, length, kClientPreface, kClientPrefaceLen);
    test::append_test_bytes(out, length, frames, flen);
    return length;
}

// Does `out[0..len)` contain a frame of the given type/flags?
bool has_frame(const u8* out, u32 len, Http2FrameType type, u8 flags_mask, u8 flags_val) {
    test::Http2TestFrames frames(out, len);
    Http2FrameHeader header{};
    const u8* payload = nullptr;
    while (frames.next(header, payload)) {
        if (header.type == std::to_underlying(type) && (header.flags & flags_mask) == flags_val)
            return true;
    }
    return false;
}

bool name_is(const Capture& cap, u32 i, const char* s) {
    const auto n = __builtin_strlen(s);
    return cap.nlen[i] == n && n <= sizeof(cap.names[i]) &&
           __builtin_memcmp(cap.names[i], s, n) == 0;
}
bool val_is(const Capture& cap, u32 i, const char* s) {
    const auto n = __builtin_strlen(s);
    return cap.vlen[i] == n && n <= sizeof(cap.vals[i]) && __builtin_memcmp(cap.vals[i], s, n) == 0;
}

}  // namespace

TEST(http2_conn, preface_incomplete_consumes_nothing) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(kClientPreface, 10, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, 0u);
    CHECK_FALSE(r.close);
    CHECK_EQ(ow, 0u);
}

TEST(http2_conn, preface_then_sends_settings) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(kClientPreface, kClientPrefaceLen, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, kClientPrefaceLen);
    CHECK_FALSE(r.close);
    // Server must emit its own SETTINGS (not an ACK).
    CHECK(has_frame(out, ow, Http2FrameType::Settings, http2_flag::kAck, 0));
}

TEST(http2_conn, bad_preface_closes_with_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 bad[kClientPrefaceLen];
    for (::safecpp::range_int<0, __int128_t{kClientPrefaceLen} + 1> i; i < kClientPrefaceLen; ++i)
        bad[i.index()] = kClientPreface[i.index()];
    bad[0] = 'X';
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(bad, sizeof(bad), out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, peer_settings_gets_ack) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    Http2Settings s;
    s.set_defaults();
    s.initial_window_size = 131072;
    u8 frame[64];
    i64 fn = write_settings_frame(frame, s).value();
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, inlen);
    CHECK_FALSE(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Settings, http2_flag::kAck, http2_flag::kAck));
    CHECK_EQ(c.peer_settings.initial_window_size, 131072u);
}

TEST(http2_conn, peer_settings_ack_waits_for_output_room) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.preface_seen = true;
    Http2Settings settings;
    settings.set_defaults();
    settings.initial_window_size = 131072;
    u8 frame[64];
    const i64 frame_size = write_settings_frame(frame, settings).value();
    u8 small[8]{};
    i64 written = 0;
    const Http2Result first = c.process(frame, frame_size, small, sizeof(small), &written, &cap);
    CHECK_FALSE(first.close);
    CHECK_EQ(first.consumed, 0u);
    CHECK_EQ(written, 0u);
    CHECK_FALSE(c.peer_settings_seen);

    u8 retry[64]{};
    const Http2Result second = c.process(frame, frame_size, retry, sizeof(retry), &written, &cap);
    CHECK_FALSE(second.close);
    CHECK_EQ(second.consumed, frame_size);
    CHECK_EQ(c.peer_settings.initial_window_size, settings.initial_window_size);
    CHECK(has_frame(retry, written, Http2FrameType::Settings, http2_flag::kAck, http2_flag::kAck));
}

TEST(http2_conn, full_stream_prefix_preserves_settings_and_credit_order) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 in[256], out[256];
    i64 written = 0;
    const auto preface =
        c.process(kClientPreface, kClientPrefaceLen, out, sizeof(out), &written, &cap);
    REQUIRE_FALSE(preface.close);
    REQUIRE_EQ(preface.consumed, kClientPrefaceLen);

    Http2Settings settings;
    settings.set_defaults();
    const auto initial = write_settings_frame(in, settings);
    const auto initial_result = c.process(in, initial.value(), out, sizeof(out), &written, &cap);
    REQUIRE_FALSE(initial_result.close);
    REQUIRE_EQ(initial_result.consumed, initial.value());

    checked_index_range<Http2Conn::kMaxStreams> slots;
    REQUIRE(decltype(slots)::try_make(Http2Conn::kMaxStreams, &slots));
    const hpack::Header headers[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    for (const auto slot : slots) {
        const auto id = (slot.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
        const i64 length = http2_write_headers(in, sizeof(in), id, headers, 2, true);
        REQUIRE_GT(length, 0);
        const auto opened = c.process(in, length, out, sizeof(out), &written, &cap);
        REQUIRE_FALSE(opened.close);
        REQUIRE_EQ(opened.consumed, length);
    }
    REQUIRE_EQ(c.nstreams, Http2Conn::kMaxStreams);
    auto& first = range_constant<0>().at(c.streams);
    auto& closed = range_constant<1>().at(c.streams);
    auto& remote_closed = range_constant<2>().at(c.streams);
    auto& last = range_constant<Http2Conn::kMaxStreams - 1>().at(c.streams);
    first.send_window = 200;
    last.send_window = 400;
    closed.state = Http2StreamState::Closed;
    closed.send_window = INT32_MAX;
    closed.recv_unconsumed = 1;

    settings.initial_window_size = kDefaultInitialWindowSize + 1;
    settings.header_table_size = 128;
    const auto length = write_settings_frame(in, settings);
    const auto deferred = c.process(in, length.value(), out, kFrameHeaderSize - 1, &written, &cap);
    CHECK_FALSE(deferred.close);
    CHECK_EQ(deferred.consumed, 0);
    CHECK_EQ(written, 0);
    CHECK_EQ(c.peer_settings.initial_window_size, kDefaultInitialWindowSize);
    CHECK_EQ(c.peer_settings.header_table_size, kDefaultHeaderTableSize);
    CHECK_EQ(c.hpack_enc.dyn.max_size, kDefaultHeaderTableSize);
    CHECK_EQ(first.send_window, 200);
    CHECK_EQ(last.send_window, 400);

    const auto applied = c.process(in, length.value(), out, sizeof(out), &written, &cap);
    CHECK_FALSE(applied.close);
    CHECK_EQ(applied.consumed, length.value());
    CHECK_EQ(written, kFrameHeaderSize);
    CHECK(has_frame(out, written, Http2FrameType::Settings, http2_flag::kAck, http2_flag::kAck));
    CHECK_EQ(c.peer_settings.initial_window_size, settings.initial_window_size);
    CHECK_EQ(c.peer_settings.header_table_size, 128u);
    CHECK_EQ(c.hpack_enc.dyn.max_size, 128u);
    CHECK_EQ(first.send_window, 201);
    CHECK_EQ(last.send_window, 401);
    CHECK_EQ(closed.send_window, INT32_MAX);
    CHECK_EQ(closed.recv_unconsumed, 1u);

    first.state = Http2StreamState::Open;
    last.state = Http2StreamState::HalfClosedLocal;
    REQUIRE(remote_closed.state == Http2StreamState::HalfClosedRemote);
    first.recv_credit = 2;
    last.recv_credit = 3;
    closed.recv_credit = 1;
    remote_closed.recv_credit = 1;
    c.conn_recv_credit = 7;
    constexpr i64 kWindowUpdateSize = kFrameHeaderSize + 4;
    REQUIRE_FALSE(c.process(nullptr, 0, out, kWindowUpdateSize, &written, &cap).close);
    REQUIRE_EQ(written, kWindowUpdateSize);
    Http2FrameHeader update;
    REQUIRE(parse_frame_header(out, written, &update) == ParseStatus::Complete);
    CHECK(Http2FrameType{update.type} == Http2FrameType::WindowUpdate);
    CHECK_EQ(update.stream_id, 0u);
    CHECK_EQ(c.conn_recv_window, kDefaultInitialWindowSize + 7);
    CHECK_EQ(c.conn_recv_credit, 0u);
    CHECK_EQ(first.recv_credit, 2u);
    CHECK_EQ(last.recv_credit, 3u);
    CHECK_EQ(closed.recv_credit, 1u);
    CHECK_EQ(remote_closed.recv_credit, 1u);

    REQUIRE_FALSE(c.process(nullptr, 0, out, sizeof(out), &written, &cap).close);
    REQUIRE_EQ(written, 2 * kWindowUpdateSize);
    REQUIRE(parse_frame_header(out, kWindowUpdateSize, &update) == ParseStatus::Complete);
    CHECK(Http2FrameType{update.type} == Http2FrameType::WindowUpdate);
    CHECK_EQ(update.stream_id, first.id);
    REQUIRE(parse_frame_header(out + kWindowUpdateSize, kWindowUpdateSize, &update) ==
            ParseStatus::Complete);
    CHECK(Http2FrameType{update.type} == Http2FrameType::WindowUpdate);
    CHECK_EQ(update.stream_id, last.id);
    CHECK_EQ(first.recv_window, kDefaultInitialWindowSize + 2);
    CHECK_EQ(last.recv_window, kDefaultInitialWindowSize + 3);
    CHECK_EQ(closed.recv_window, kDefaultInitialWindowSize);
    CHECK_EQ(remote_closed.recv_window, kDefaultInitialWindowSize);
    CHECK_EQ(first.recv_credit, 0u);
    CHECK_EQ(last.recv_credit, 0u);
    CHECK_EQ(closed.recv_credit, 0u);
    CHECK_EQ(remote_closed.recv_credit, 0u);
    CHECK_EQ(closed.recv_unconsumed, 1u);

    last.send_window = INT32_MAX;
    settings.initial_window_size = kDefaultInitialWindowSize + 2;
    settings.header_table_size = 64;
    const auto bad_length = write_settings_frame(in, settings);
    const auto overflow = c.process(in, bad_length.value(), out, sizeof(out), &written, &cap);
    CHECK(overflow.close);
    CHECK_EQ(overflow.consumed, bad_length.value());
    u8 expected[kFrameHeaderSize + 8];
    REQUIRE_EQ(written, write_goaway(expected, last.id, Http2Error::FlowControlError));
    CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
    CHECK_EQ(c.peer_settings.initial_window_size, kDefaultInitialWindowSize + 1);
    CHECK_EQ(c.peer_settings.header_table_size, 128u);
    CHECK_EQ(c.hpack_enc.dyn.max_size, 128u);
    CHECK_EQ(first.send_window, 201);
    CHECK_EQ(last.send_window, INT32_MAX);
    CHECK_EQ(closed.send_window, INT32_MAX);
}

TEST(http2_conn, invalid_stream_prefix_closes_after_connection_credit) {
    constexpr i64 kWindowUpdateSize = kFrameHeaderSize + 4;
    constexpr i64 kGoawaySize = kFrameHeaderSize + 8;
    constexpr i64 kOutputSize = kWindowUpdateSize + kGoawaySize;
    constexpr i64 kCapacities[] = {kWindowUpdateSize, kOutputSize};
    for (const i64 out_cap : kCapacities) {
        Http2Conn c{};
        c.init();
        c.our_settings_sent = true;
        c.nstreams = Http2Conn::kMaxStreams + 1;
        auto& first = range_constant<0>().at(c.streams);
        first.state = Http2StreamState::Open;
        first.recv_credit = 1;
        c.conn_recv_credit = 2;

        u8 out[kOutputSize];
        i64 written = 0;
        const auto result = c.process(kClientPreface, kClientPrefaceLen, out, out_cap, &written);
        CHECK(result.close);
        CHECK_EQ(result.consumed, kClientPrefaceLen);
        REQUIRE_EQ(written, out_cap);
        CHECK_EQ(c.conn_recv_window, kDefaultInitialWindowSize + 2);
        CHECK_EQ(c.conn_recv_credit, 0u);
        CHECK_EQ(first.recv_credit, 1u);
        CHECK_EQ(first.recv_window, 0);

        u8 expected[kOutputSize];
        REQUIRE_EQ(write_window_update(expected, 0, 2), kWindowUpdateSize);
        if (out_cap == kOutputSize) {
            CHECK(c.goaway_sent);
            REQUIRE_EQ(write_goaway(expected + kWindowUpdateSize, 0, Http2Error::InternalError),
                       kGoawaySize);
        } else {
            CHECK_FALSE(c.goaway_sent);
        }
        CHECK_EQ(memcmp(out, expected, out_cap), 0);
    }
}

TEST(http2_conn, headers_decode_and_deliver) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {
        {{":method", 7}, {"GET", 3}},
        {{":scheme", 7}, {"https", 5}},
        {{":path", 5}, {"/", 1}},
        {{":authority", 10}, {"example.com", 11}},
    };
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 4, /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, inlen);
    CHECK_FALSE(r.close);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK_EQ(cap.last_stream, 1u);
    CHECK_EQ(cap.nh, 4u);
    CHECK(cap.end_stream);
    CHECK(name_is(cap, 0, ":method"));
    CHECK(val_is(cap, 0, "GET"));
    CHECK(name_is(cap, 3, ":authority"));
    CHECK(val_is(cap, 3, "example.com"));
    // Stream recorded.
    Http2Stream* s = c.find_stream(1);
    REQUIRE(s != nullptr);
    CHECK(s->state == Http2StreamState::HalfClosedRemote);
}

TEST(http2_conn, coalesced_head_return_status_does_not_serialize_next_headers) {
    Http2Conn c;
    c.init();
    c.preface_seen = true;
    c.our_settings_sent = true;

    Connection conn;
    conn.reset();
    RouteConfig cfg;
    REQUIRE_EQ(cfg.add_response_body("representation", 14), 1u);
    conn.request_config.set_borrowed(&cfg);

    u8 responses[1024]{};
    CoalescedHeadLoop loop;
    loop.bind_h2(conn, &c);
    H2Dispatch<CoalescedHeadLoop> dispatch{&loop, &conn, responses, sizeof(responses), 0, false};
    c.on_headers = on_coalesced_head_headers;

    const hpack::Header head[] = {{{":method", 7}, {"HEAD", 4}},
                                  {{":scheme", 7}, {"https", 5}},
                                  {{":path", 5}, {"/head", 5}},
                                  {{":authority", 10}, {"example.test", 12}}};
    const hpack::Header get[] = {{{":method", 7}, {"GET", 3}},
                                 {{":scheme", 7}, {"https", 5}},
                                 {{":path", 5}, {"/get", 4}},
                                 {{":authority", 10}, {"example.test", 12}}};
    const hpack::Header head_again[] = {{{":method", 7}, {"HEAD", 4}},
                                        {{":scheme", 7}, {"https", 5}},
                                        {{":path", 5}, {"/head-again", 11}},
                                        {{":authority", 10}, {"example.test", 12}}};
    u8 input[1024]{};
    i64 input_len = http2_write_headers(input, sizeof(input), 1, head, 4, true);
    test::append_test_frame(input, input_len, http2_write_headers, 3, head_again, 4, true);
    test::append_test_frame(input, input_len, http2_write_headers, 5, get, 4, true);

    u8 control[128]{};
    i64 control_len = 0;
    const Http2Result result =
        c.process(input, input_len, control, sizeof(control), &control_len, &dispatch);
    CHECK_FALSE(result.close);
    CHECK_EQ(result.consumed, input_len);
    CHECK_FALSE(dispatch.overflow);
    CHECK_FALSE(c.response_flush_pending);
    CHECK_EQ(c.outbound_stream, 0u);
    CHECK_EQ(c.queued_stream, 0u);
    CHECK_EQ(c.outbound_body_data(), nullptr);
    CHECK_EQ(c.queued_body_data(), nullptr);

    u32 response_frames = 0;
    bool head_headers_end_stream = false;
    bool second_head_headers_end_stream = false;
    bool get_headers_end_stream = false;
    test::Http2TestFrames response_frames_reader(responses, dispatch.resp_len);
    Http2FrameHeader frame{};
    const u8* payload = nullptr;
    while (response_frames_reader.has_remaining()) {
        REQUIRE(response_frames_reader.next(frame, payload));
        if (frame.type == static_cast<u8>(Http2FrameType::Headers)) {
            test::add_test_count(response_frames);
            if (frame.stream_id == 1)
                head_headers_end_stream = (frame.flags & http2_flag::kEndStream) != 0;
            if (frame.stream_id == 3)
                second_head_headers_end_stream = (frame.flags & http2_flag::kEndStream) != 0;
            if (frame.stream_id == 5)
                get_headers_end_stream = (frame.flags & http2_flag::kEndStream) != 0;
        }
        CHECK(frame.type != static_cast<u8>(Http2FrameType::Data));
    }
    CHECK_EQ(response_frames, 3u);
    CHECK(head_headers_end_stream);
    CHECK(second_head_headers_end_stream);
    CHECK(get_headers_end_stream);
    CHECK_EQ(control_len, 0u);
}

TEST(http2_conn, data_delivered_and_window_replenished) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/up", 3}}};
    u8 frame[512];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, /*end_stream=*/false);
    test::append_test_frame(
        frame, fn, http2_write_data, 1, reinterpret_cast<const u8*>("hello"), 5, true);
    u8 in[640];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, inlen);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK_EQ(cap.data_calls, 1u);
    CHECK_EQ(cap.data_stream, 1u);
    CHECK_EQ(cap.data_len, 5u);
    CHECK(cap.data_end);
    CHECK_EQ(cap.data[0], 'h');
    // Connection-level WINDOW_UPDATE replenishes the consumed octets.
    CHECK(has_frame(out, ow, Http2FrameType::WindowUpdate, 0, 0));
}

TEST(http2_conn, ping_is_acked) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 ping[kFrameHeaderSize + 8];
    Http2FrameHeader h;
    h.length = range_constant<8>();
    h.type = static_cast<u8>(Http2FrameType::Ping);
    h.flags = 0;
    h.stream_id = 0;
    REQUIRE_EQ(write_frame_header(ping, h), kFrameHeaderSize);
    const u8 ping_payload[] = {1, 2, 3, 4, 5, 6, 7, 8};
    __builtin_memcpy(ping + kFrameHeaderSize, ping_payload, sizeof(ping_payload));
    u8 in[64];
    u32 inlen = with_preface(in, ping, sizeof(ping));
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    CHECK(has_frame(out, ow, Http2FrameType::Ping, http2_flag::kAck, http2_flag::kAck));
}

TEST(http2_conn, ping_ack_waits_for_output_room) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.preface_seen = true;
    constexpr u8 kPayload[]{1, 2, 3, 4, 5, 6, 7, 8};
    u8 ping[kFrameHeaderSize + sizeof(kPayload)];
    const Http2FrameHeader h{
        .length = range_constant<sizeof(kPayload)>(),
        .stream_id = 0,
        .type = std::to_underlying(Http2FrameType::Ping),
        .flags = 0,
    };
    REQUIRE_EQ(write_frame_header(ping, h), kFrameHeaderSize);
    memcpy(ping + kFrameHeaderSize, kPayload, sizeof(kPayload));

    u8 small[16]{};
    i64 written = 0;
    const Http2Result first = c.process(ping, sizeof(ping), small, sizeof(small), &written, &cap);
    CHECK_FALSE(first.close);
    CHECK_EQ(first.consumed, 0u);
    CHECK_EQ(written, 0u);

    u8 retry[64]{};
    const Http2Result second = c.process(ping, sizeof(ping), retry, sizeof(retry), &written, &cap);
    CHECK_FALSE(second.close);
    CHECK_EQ(second.consumed, sizeof(ping));
    REQUIRE_EQ(written, sizeof(ping));
    CHECK(has_frame(retry, written, Http2FrameType::Ping, http2_flag::kAck, http2_flag::kAck));
    CHECK_EQ(memcmp(retry + kFrameHeaderSize, kPayload, sizeof(kPayload)), 0);
}

TEST(http2_conn, window_update_grows_send_window) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Open a stream first.
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    u8 update[kFrameHeaderSize + 4];
    const i64 update_len = write_window_update(update, 1, 1000);
    REQUIRE_GT(update_len, 0);
    test::append_test_bytes(frame, fn, update, test::checked_test_integer<size_t>(update_len));
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    Http2Stream* s = c.find_stream(1);
    REQUIRE(s != nullptr);
    CHECK_EQ(s->send_window, static_cast<i32>(kDefaultInitialWindowSize) + 1000);
}

TEST(http2_conn, rst_stream_closes_and_notifies) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    u8 rst[kFrameHeaderSize + 4];
    const auto rst_len = write_rst_stream(rst, 1, Http2Error::Cancel);
    test::append_test_bytes(frame, fn, rst, rst_len.to_u64());
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    CHECK_EQ(cap.reset_calls, 1u);
    CHECK_EQ(cap.reset_stream, 1u);
    CHECK(cap.reset_err == Http2Error::Cancel);
    CHECK(c.find_stream(1) == nullptr);  // closed streams are not findable
}

// Regression: a stream we've already responded to (END_STREAM sent) while the
// peer is still sending must go half-closed(local), so the peer's trailing DATA
// is accepted & discarded — NOT answered with a spurious RST_STREAM (which used
// to happen because h2_close_stream marked the stream fully Closed too early).
TEST(http2_conn, data_after_local_response_discarded_not_reset) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Client opens a stream WITHOUT END_STREAM (a request body follows).
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/x", 2}}};
    u8 hf[256];
    i64 hn = http2_write_headers(hf, sizeof(hf), 1, hs, 2, /*end_stream=*/false);
    u8 in[384];
    u32 inlen = with_preface(in, hf, hn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    Http2Stream* s = c.find_stream(1);
    REQUIRE(s != nullptr);
    CHECK(s->state == Http2StreamState::Open);
    // Serving layer emits an END_STREAM response before the body arrives.
    h2_close_stream(&c, 1);
    CHECK(s->state == Http2StreamState::HalfClosedLocal);
    // Trailing DATA (with END_STREAM) is accepted, not RST'd, and closes the stream.
    u8 df[64];
    i64 dn = http2_write_data(
        df, sizeof(df), 1, reinterpret_cast<const u8*>("body"), 4, /*end_stream=*/true);
    ow = 0;
    CHECK_FALSE(c.process(df, dn, out, sizeof(out), &ow, &cap).close);
    CHECK(!has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
    CHECK(c.find_stream(1) == nullptr);  // HalfClosedLocal + peer END_STREAM → Closed
}

// A fully-completed request (peer sent END_STREAM) closes the slot outright when
// we respond, so a long keep-alive connection can keep reusing stream slots.
TEST(http2_conn, complete_request_closes_slot_on_response) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 hf[256];
    i64 hn = http2_write_headers(hf, sizeof(hf), 1, hs, 2, /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, hf, hn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    Http2Stream* s = c.find_stream(1);
    REQUIRE(s != nullptr);
    CHECK(s->state == Http2StreamState::HalfClosedRemote);
    h2_close_stream(&c, 1);
    CHECK(c.find_stream(1) == nullptr);  // both sides done → Closed, slot reusable
}

// Regression: a RST_STREAM coalesced behind the request that parked the async
// slot (wait/proxy) must still be processed in the same batch and cancel the
// parked work — otherwise we'd open an upstream / arm a timer and later respond
// for a stream the client already cancelled.
TEST(http2_conn, coalesced_rst_cancels_parked_stream) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.on_reset = &h2_on_reset_cb;  // serving-layer handler clears the async slot
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 hf[256];
    i64 hn = http2_write_headers(hf, sizeof(hf), 1, hs, 2, /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, hf, hn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    // Serving layer parks stream 1 on the single async slot.
    c.async_stream = 1;
    c.async_is_head = true;
    c.async_kind = H2AsyncKind::Proxy;
    // The engine owns the deferred-upload slot reset before invoking the
    // serving-layer reset callback.
    c.pending_stream = 1;
    c.pending_is_head = true;
    c.pending_grpc_web = true;
    u8 rf[kFrameHeaderSize + 4];
    i64 rn = write_rst_stream(rf, 1, Http2Error::Cancel).value();
    ow = 0;
    Http2Result r = c.process(rf, rn, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, rn);  // control frame drained past the park, not buffered
    CHECK_EQ(c.async_stream, 0u);
    CHECK_FALSE(c.async_is_head);
    CHECK(c.async_kind == H2AsyncKind::None);
    CHECK_EQ(c.pending_stream, 0u);
    CHECK_FALSE(c.pending_is_head);
    CHECK_FALSE(c.pending_grpc_web);
}

TEST(http2_conn, init_clears_pending_grpc_web_after_connection_reuse) {
    Http2Conn c;
    c.init();
    c.pending_stream = 1;
    c.pending_grpc_web = true;

    c.init();

    CHECK_EQ(c.pending_stream, 0u);
    CHECK_FALSE(c.pending_grpc_web);
}

TEST(http2_conn, resetting_other_stream_preserves_pending_grpc_web) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.on_reset = &h2_on_reset_cb;
    c.last_stream_id = 3;
    c.pending_stream = 1;
    c.pending_grpc_web = true;

    u8 out[64];
    i64 ow = 0;
    CHECK_FALSE(c.process(kClientPreface, kClientPrefaceLen, out, sizeof(out), &ow, &cap).close);
    u8 rf[kFrameHeaderSize + 4];
    const i64 rn = write_rst_stream(rf, 3, Http2Error::Cancel).value();
    const Http2Result r = c.process(rf, rn, out, sizeof(out), &ow, &cap);

    CHECK_FALSE(r.close);
    CHECK_EQ(r.consumed, rn);
    CHECK_EQ(c.pending_stream, 1u);
    CHECK(c.pending_grpc_web);
}

// Complement: a NEW request's HEADERS coalesced behind a parked stream stays
// buffered (HPACK-order-dependent, starts new work) until the parked stream
// resumes — only control frames are drained past the park.
TEST(http2_conn, parked_stream_buffers_new_request_headers) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 hf[256];
    i64 hn = http2_write_headers(hf, sizeof(hf), 1, hs, 2, /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, hf, hn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    c.async_stream = 1;
    c.async_kind = H2AsyncKind::Proxy;
    cap.headers_calls = 0;
    hpack::Header hs2[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/y", 2}}};
    u8 hf2[256];
    i64 hn2 = http2_write_headers(hf2, sizeof(hf2), 3, hs2, 2, /*end_stream=*/true);
    ow = 0;
    Http2Result r = c.process(hf2, hn2, out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, 0u);         // left buffered for resume
    CHECK_EQ(cap.headers_calls, 0u);  // not dispatched while parked
}

TEST(http2_conn, partial_frame_left_unconsumed) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}};
    u8 frame[128];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 1, true);
    u8 in[256];
    u32 inlen = with_preface(in, frame, fn);
    // Feed everything except the last 3 bytes of the HEADERS frame.
    u8 out[256];
    i64 ow = 0;
    Http2Result r =
        c.process(in, test::checked_test_difference(inlen, 3u), out, sizeof(out), &ow, &cap);
    CHECK_EQ(r.consumed, kClientPrefaceLen);  // preface only; frame is partial
    CHECK_EQ(cap.headers_calls, 0u);
    CHECK_FALSE(r.close);
}

TEST(http2_conn, continuation_assembles_header_block) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Hand-build a HEADERS without END_HEADERS carrying :method GET (static idx
    // 2 -> 0x82), then a CONTINUATION with END_HEADERS carrying :path / (0x84).
    u8 frame[64];
    u32 fn = 0;
    Http2FrameHeader hh;
    hh.length = range_constant<1>();
    hh.type = static_cast<u8>(Http2FrameType::Headers);
    hh.flags = 0;  // no END_HEADERS, no END_STREAM
    hh.stream_id = 1;
    REQUIRE_EQ(write_frame_header(frame + fn, hh), kFrameHeaderSize);
    test::add_test_count(fn, kFrameHeaderSize);
    test::append_test_byte(frame, fn) = 0x82;
    Http2FrameHeader ch;
    ch.length = range_constant<1>();
    ch.type = static_cast<u8>(Http2FrameType::Continuation);
    ch.flags = http2_flag::kEndHeaders;
    ch.stream_id = 1;
    REQUIRE_EQ(write_frame_header(frame + fn, ch), kFrameHeaderSize);
    test::add_test_count(fn, kFrameHeaderSize);
    test::append_test_byte(frame, fn) = 0x84;
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK_EQ(cap.nh, 2u);
    CHECK(name_is(cap, 0, ":method"));
    CHECK(name_is(cap, 1, ":path"));
}

TEST(http2_conn, push_promise_from_client_is_protocol_error) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 pp[kFrameHeaderSize];
    Http2FrameHeader h;
    h.length = range_constant<0>();
    h.type = static_cast<u8>(Http2FrameType::PushPromise);
    h.flags = 0;
    h.stream_id = 1;
    REQUIRE_EQ(write_frame_header(pp, h), kFrameHeaderSize);
    u8 in[64];
    u32 inlen = with_preface(in, pp, sizeof(pp));
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, response_writers_roundtrip) {
    // The server response writers must produce frames the framing layer parses.
    hpack::Header hs[] = {{{":status", 7}, {"200", 3}}, {{"content-length", 14}, {"5", 1}}};
    u8 buf[256];
    i64 n = http2_write_headers(buf, sizeof(buf), 1, hs, 2, false);
    Http2FrameHeader h;
    CHECK(parse_frame_header(buf, n, &h) == ParseStatus::Complete);
    CHECK_EQ(h.type, static_cast<u8>(Http2FrameType::Headers));
    CHECK_EQ(h.stream_id, 1u);
    CHECK((h.flags & http2_flag::kEndHeaders) != 0);
    CHECK((h.flags & http2_flag::kEndStream) == 0);

    i64 dn = http2_write_data(buf, sizeof(buf), 1, reinterpret_cast<const u8*>("hello"), 5, true);
    CHECK(parse_frame_header(buf, dn, &h) == ParseStatus::Complete);
    CHECK_EQ(h.type, static_cast<u8>(Http2FrameType::Data));
    CHECK_EQ(h.length.value(), 5u);
    CHECK((h.flags & http2_flag::kEndStream) != 0);
}

// === Request bridge: h2 headers -> ParsedRequest ===

namespace {
bool req_has_header(const ParsedRequest& r, const char* name, const char* value) {
    const auto nl = __builtin_strlen(name);
    const auto vl = __builtin_strlen(value);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < r.header_count; ++i) {
        if (r.headers[i.index()].name.eq(Str{name, nl}) &&
            r.headers[i.index()].value.eq(Str{value, vl}))
            return true;
    }
    return false;
}
}  // namespace

TEST(h2_request, negative_header_count_resets_outputs) {
    ParsedRequest req;
    req.target_has_fragment = true;
    Str protocol{"old", 3};
    CHECK_FALSE(h2_headers_to_request(nullptr, -1, &req, &protocol));
    CHECK_FALSE(req.target_has_fragment);
    CHECK_EQ(protocol.len.value(), 0);
}

TEST(h2_request, basic_get_maps_method_path_authority) {
    hpack::Header hs[] = {
        {{":method", 7}, {"GET", 3}},
        {{":scheme", 7}, {"https", 5}},
        {{":authority", 10}, {"example.com", 11}},
        {{":path", 5}, {"/", 1}},
        {{"accept", 6}, {"*/*", 3}},
    };
    ParsedRequest req;
    REQUIRE(h2_headers_to_request(hs, 5, &req));
    CHECK(req.method == HttpMethod::GET);
    CHECK(req.version == HttpVersion::Http11);
    CHECK(req.keep_alive);
    CHECK(req.transfer_encoding == RequestTransferEncoding::None);
    CHECK(req.path.eq(Str{"/", 1}));
    CHECK_EQ(req.path_canon.len.value(), 0u);  // "/" canonicalizes to empty, non-null
    CHECK(req.path_canon.ptr != nullptr);
    // :authority became a host header; :scheme dropped; accept kept.
    CHECK(req_has_header(req, "host", "example.com"));
    CHECK(req_has_header(req, "accept", "*/*"));
}

TEST(h2_request, matching_authority_and_host_deduplicates_and_mismatch_fails) {
    // RFC 9113 §8.3.1: a single matching regular Host (ASCII case-insensitive)
    // is accepted and deduplicated into :authority; mismatched Host must fail.
    hpack::Header matching[] = {{{":method", 7}, {"GET", 3}},
                                {{":scheme", 7}, {"https", 5}},
                                {{":authority", 10}, {"example.com", 11}},
                                {{":path", 5}, {"/", 1}},
                                {{"host", 4}, {"EXAMPLE.COM", 11}}};
    ParsedRequest req;
    REQUIRE(h2_headers_to_request(matching, 5, &req));
    REQUIRE_EQ(req.header_count, 1u);
    CHECK(req.headers[0].name.eq(Str{"host", 4}));
    CHECK(req.headers[0].value.eq(Str{"example.com", 11}));

    hpack::Header mismatched[] = {{{":method", 7}, {"GET", 3}},
                                  {{":scheme", 7}, {"https", 5}},
                                  {{":authority", 10}, {"example.com", 11}},
                                  {{":path", 5}, {"/", 1}},
                                  {{"host", 4}, {"legacy.example", 14}}};
    CHECK_FALSE(h2_headers_to_request(mismatched, 5, &req));
}

TEST(h2_request, authority_drives_host_scoped_route_selection) {
    RouteConfig config;
    auto* handler = reinterpret_cast<jit::HandlerFn>(uintptr_t{1});
    REQUIRE(config.add_jit_handler(
        "/scope", 'G', handler, false, ForwardPreflightMode::None, 0, Str{"authority.test", 14}));
    REQUIRE(config.add_static("/scope", 'G', 204));

    // Conflicting regular Host alongside :authority must be rejected.
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}},
                          {{":scheme", 7}, {"https", 5}},
                          {{":authority", 10}, {"authority.test", 14}},
                          {{":path", 5}, {"/scope", 6}},
                          {{"host", 4}, {"other.test", 10}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(hs, 5, &req));

    // Matching Host (case-insensitive) succeeds and selects the :authority scope.
    hs[4].value = {"AUTHORITY.TEST", 14};
    REQUIRE(h2_headers_to_request(hs, 5, &req));
    Connection conn;
    conn.reset();
    REQUIRE(conn.capture_routing_host(req));
    CHECK(conn.routing_host().eq(Str{"authority.test", 14}));
    const RouteEntry* match = config.match_canonical(req.path_canon,
                                                     route_method_key_from_legacy_char('G'),
                                                     nullptr,
                                                     nullptr,
                                                     0,
                                                     conn.routing_host());
    CHECK(match == &config.routes[0]);
}

TEST(h2_request, ignored_host_does_not_consume_request_header_capacity) {
    hpack::Header hs[kMaxHeaders + 4];
    u32 n = 0;
    test::append_test_byte(hs, n) = {{":method", 7}, {"GET", 3}};
    test::append_test_byte(hs, n) = {{":scheme", 7}, {"https", 5}};
    test::append_test_byte(hs, n) = {{":authority", 10}, {"authority.test", 14}};
    test::append_test_byte(hs, n) = {{":path", 5}, {"/", 1}};
    for (::safecpp::range_int<0> i; i < kMaxHeaders - 1; ++i)
        test::append_test_byte(hs, n) = {{"x", 1}, {"v", 1}};
    test::append_test_byte(hs, n) = {{"host", 4}, {"authority.test", 14}};
    ParsedRequest req;
    REQUIRE(h2_headers_to_request(hs, n, &req));
    CHECK_EQ(req.header_count, kMaxHeaders);
    constexpr auto kLast = range_constant<kMaxHeaders - 1>();
    CHECK(kLast.at(req.headers).name.eq(lit_str("x")));

    range_constant<kMaxHeaders + 3>().at(hs) = {lit_str("x-over"), lit_str("extra")};
    CHECK_FALSE(h2_headers_to_request(hs, n, &req));
    CHECK_EQ(req.header_count, kMaxHeaders);
    CHECK(kLast.at(req.headers).name.eq(lit_str("x")));
}

TEST(h2_request, grpc_forwarding_does_not_buffer_for_target_rewrite) {
    RouteEntry route{};
    route.h2_buffer_forward_body = true;
    ParsedRequest req{};
    req.headers[0] = {Str{"content-type", 12}, Str{"application/grpc", 16}};
    req.header_count = 1;
    CHECK_FALSE(h2_should_buffer_forward_body(route, req));
    req.headers[0].value = Str{"application/json", 16};
    CHECK(h2_should_buffer_forward_body(route, req));
}

TEST(h2_request, rejects_malformed_signed_header_carriers) {
    hpack::Header headers[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{"x-test", 6}, {"v", 1}}};
    ParsedRequest request;
    REQUIRE(h2_headers_to_request(headers, 3, &request));
    headers[2].name = {nullptr, 5};
    CHECK_FALSE(h2_headers_to_request(headers, 3, &request));
    headers[2].name = {"x-test", 6};
    headers[2].value = {nullptr, 1};
    CHECK_FALSE(h2_headers_to_request(headers, 3, &request));
    headers[2].value = {nullptr, 0};
    CHECK(h2_headers_to_request(headers, 3, &request));
    headers[1].value = {nullptr, 1};
    CHECK_FALSE(h2_headers_to_request(headers, 3, &request));
}

#ifdef __linux__
TEST(h2_request, wide_header_carriers_are_fully_validated) {
    constexpr size_t kChunk = 4 * 1024 * 1024;
    constexpr size_t kLength = size_t{UINT32_MAX} + 2;
    const long page_result = sysconf(_SC_PAGESIZE);
    REQUIRE(page_result > 0);
    range_int<1> page;
    REQUIRE(page.try_set(page_result));
    const auto remainder = bounded_remainder(kLength, page);
    const auto padding = page - remainder;
    const size_t mapped =
        remainder == 0 ? kLength : test::checked_test_sum<size_t>(kLength, padding.value());
    const long fd_result = syscall(SYS_memfd_create, "rut-h2-wide-test", 0);
    range_int<0, __int128_t{INT32_MAX} + 1> bounded_fd;
    REQUIRE(bounded_fd.try_set(fd_result));
    const int fd = bounded_fd.to<i32>();
    REQUIRE_EQ(ftruncate(fd, kChunk), 0);
    void* source = mmap(nullptr, kChunk, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(source != MAP_FAILED);
    memset(source, '0', kChunk);
    void* reserved = mmap(nullptr, mapped, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(reserved != MAP_FAILED);
    char* region = reinterpret_cast<char*>(reserved);
    size_t offset = 0;
    size_t remaining = mapped;
    while (remaining >= kChunk) {
        REQUIRE(mmap(region + offset, kChunk, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0) !=
                MAP_FAILED);
        test::add_test_count(offset, kChunk);
        test::subtract_test_count(remaining, kChunk);
    }
    REQUIRE(mmap(region + offset,
                 remaining,
                 PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                 -1,
                 0) != MAP_FAILED);
    memset(region + offset, '0', remaining);
    constexpr i64 kWideLength = i64{UINT32_MAX} + 2;
    hpack::Header headers[] = {{{":method", 7}, {"GET", 3}},
                               {{":path", 5}, {"/", 1}},
                               {{region, kWideLength}, {region, kWideLength}}};
    ParsedRequest request;
    CHECK(h2_headers_to_request(headers, 3, &request));
    region[kLength - 1] = 'A';
    headers[2].value = {"v", 1};
    CHECK_FALSE(h2_headers_to_request(headers, 3, &request));
    headers[2].name = {"x", 1};
    headers[2].value = {region, kWideLength};
    region[kLength - 1] = '\n';
    CHECK_FALSE(h2_headers_to_request(headers, 3, &request));
    CHECK_EQ(munmap(region, mapped), 0);
    CHECK_EQ(munmap(source, kChunk), 0);
    CHECK_EQ(close(fd), 0);
}
#endif

TEST(h2_request, canon_strips_query_and_trailing_slash) {
    struct PathCase {
        Str raw;
        Str canonical;
        range_int<0, 5> leading_slashes;
        bool fragment;
    };
    const PathCase paths[] = {
        {lit_str("/api/users/?id=1"), lit_str("api/users"), range_constant<1>(), false},
        {lit_str("//api///?id=1#late"), lit_str("api"), range_constant<2>(), true},
        {lit_str("/api///#first?query"), lit_str("api"), range_constant<1>(), true},
        {lit_str("////?id=1"), lit_str(""), range_constant<4>(), false},
    };
    for (const auto& path : paths) {
        const hpack::Header hs[] = {{lit_str(":method"), lit_str("GET")},
                                    {lit_str(":path"), path.raw}};
        ParsedRequest req;
        REQUIRE(h2_headers_to_request(hs, 2, &req));
        CHECK(req.path_canon.eq(path.canonical));
        CHECK(req.path_canon.ptr == path.raw.ptr + path.leading_slashes.index());
        CHECK_EQ(req.target_has_fragment, path.fragment);
    }
    // Non-origin-form ":path: ?query" must be rejected for GET (matches H1).
    const hpack::Header bad[] = {{lit_str(":method"), lit_str("GET")},
                                 {lit_str(":path"), lit_str("?query")}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(bad, 2, &req));
}

TEST(h2_request, fragment_witness_precedes_semantic_rejection) {
    hpack::Header hs[] = {{lit_str(":method"), lit_str("GET")},
                          {lit_str("X-Invalid"), lit_str("v")},
                          {lit_str(":path"), {nullptr, 1}},
                          {lit_str(":path"), lit_str("/ordinary?query#fragment")}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(hs, 4, &req));
    CHECK(req.target_has_fragment);
    CHECK(req.method == HttpMethod::GET);
    CHECK(req.path.ptr == nullptr);
    CHECK_EQ(req.header_count, 0u);

    hs[3].value = lit_str("/ordinary?query");
    CHECK_FALSE(h2_headers_to_request(hs, 4, &req));
    CHECK_FALSE(req.target_has_fragment);
}

TEST(h2_request, content_length_parsed) {
    hpack::Header hs[] = {
        {{":method", 7}, {"POST", 4}},
        {{":path", 5}, {"/u", 2}},
        {{"content-length", 14}, {"42", 2}},
    };
    ParsedRequest req;
    REQUIRE(h2_headers_to_request(hs, 3, &req));
    CHECK(req.method == HttpMethod::POST);
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 1u);
    CHECK_EQ(req.content_length, 42u);
}

TEST(h2_request, ten_digit_content_length_parsed) {
    hpack::Header hs[] = {
        {{":method", 7}, {"POST", 4}},
        {{":path", 5}, {"/u", 2}},
        {{"content-length", 14}, {"0000000000", 10}},
    };
    ParsedRequest req;
    REQUIRE(h2_headers_to_request(hs, 3, &req));
    CHECK(req.has_content_length);
    CHECK_EQ(req.content_length_count, 1u);
    CHECK_EQ(req.content_length, 0u);

    hpack::Header max[] = {
        {{":method", 7}, {"POST", 4}},
        {{":path", 5}, {"/u", 2}},
        {{"content-length", 14}, {"4294967295", 10}},
    };
    REQUIRE(h2_headers_to_request(max, 3, &req));
    CHECK_EQ(req.content_length_count, 1u);
    CHECK_EQ(req.content_length, 4294967295u);
}

TEST(h2_request, content_length_requires_unsigned_decimal_in_i64_range) {
    ParsedRequest req;
    hpack::Header headers[] = {{lit_str(":method"), lit_str("POST")},
                               {lit_str(":path"), lit_str("/")},
                               {lit_str("content-length"), lit_str("00009223372036854775807")}};
    REQUIRE(h2_headers_to_request(headers, 3, &req));
    CHECK_EQ(req.content_length, INT64_MAX);
    for (Str invalid : {lit_str("-0"), lit_str("+1"), lit_str("00009223372036854775808")}) {
        headers[2].value = invalid;
        CHECK_FALSE(h2_headers_to_request(headers, 3, &req));
    }
}

TEST(http2_conn, header_writer_bounds_literal_prefixes_and_rejects_failed_encoding) {
    char value[255];
    memset(value, 0xff, sizeof(value));  // HPACK Huffman coding cannot shorten this value.
    u8 output[280];
    for (i64 length : {126, 127, 254, 255}) {
        const hpack::Header header{lit_str("x"), {value, length}};
        // Frame header, literal marker, name length and name, then value prefix.
        const i64 prefix = length < 127 ? 1 : length < 255 ? 2 : 3;
        const i64 bound =
            test::checked_test_sum<i64>(length, test::checked_test_sum<i64>(12, prefix));
        memset(output, 0x5a, sizeof(output));
        CHECK_EQ(http2_write_headers(
                     output, test::checked_test_difference<i64>(bound, 1), 1, &header, 1, true),
                 0);
        CHECK_EQ(output[0], 0x5a);
        CHECK_EQ(output[9], 0x5a);
        CHECK_EQ(http2_write_headers(output, bound, 1, &header, 1, true), bound);
        CHECK_EQ(output[bound], 0x5a);
    }
    const hpack::Header invalid{lit_str("x"), {nullptr, 1}};
    CHECK_EQ(http2_write_headers(output, sizeof(output), 1, &invalid, 1, true), 0);
}

TEST(h2_request, invalid_or_duplicate_content_length_fails) {
    ParsedRequest req;
    hpack::Header bad[] = {{{":method", 7}, {"POST", 4}},
                           {{":path", 5}, {"/u", 2}},
                           {{"content-length", 14}, {"x", 1}}};
    CHECK_FALSE(h2_headers_to_request(bad, 3, &req));
    hpack::Header wide[] = {{{":method", 7}, {"POST", 4}},
                            {{":path", 5}, {"/u", 2}},
                            {{"content-length", 14}, {"4294967296", 10}}};
    REQUIRE(h2_headers_to_request(wide, 3, &req));
    CHECK_EQ(req.content_length, i64{UINT32_MAX} + 1);
    hpack::Header over[] = {{{":method", 7}, {"POST", 4}},
                            {{":path", 5}, {"/u", 2}},
                            {{"content-length", 14}, {"9223372036854775808", 19}}};
    CHECK_FALSE(h2_headers_to_request(over, 3, &req));
    hpack::Header dup[] = {
        {{":method", 7}, {"POST", 4}},
        {{":path", 5}, {"/u", 2}},
        {{"content-length", 14}, {"1", 1}},
        {{"content-length", 14}, {"1", 1}},
    };
    CHECK_FALSE(h2_headers_to_request(dup, 4, &req));
}

TEST(h2_request, duplicate_pseudo_headers_fail) {
    ParsedRequest req;
    hpack::Header auth[] = {
        {{":method", 7}, {"GET", 3}},
        {{":path", 5}, {"/", 1}},
        {{":authority", 10}, {"a", 1}},
        {{":authority", 10}, {"b", 1}},
    };
    CHECK_FALSE(h2_headers_to_request(auth, 4, &req));
    hpack::Header scheme[] = {
        {{":method", 7}, {"GET", 3}},
        {{":path", 5}, {"/", 1}},
        {{":scheme", 7}, {"https", 5}},
        {{":scheme", 7}, {"http", 4}},
    };
    CHECK_FALSE(h2_headers_to_request(scheme, 4, &req));
}

TEST(h2_request, missing_method_or_path_fails) {
    hpack::Header no_method[] = {{{":path", 5}, {"/", 1}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(no_method, 1, &req));
    hpack::Header no_path[] = {{{":method", 7}, {"GET", 3}}};
    CHECK_FALSE(h2_headers_to_request(no_path, 1, &req));
}

TEST(h2_request, unknown_method_and_duplicates_fail) {
    hpack::Header bad_method[] = {{{":method", 7}, {"FROBNICATE", 10}}, {{":path", 5}, {"/", 1}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(bad_method, 2, &req));
    hpack::Header dup[] = {
        {{":method", 7}, {"GET", 3}}, {{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    CHECK_FALSE(h2_headers_to_request(dup, 3, &req));
}

TEST(h2_request, crlf_in_value_rejected) {
    // A CRLF in a header value would split the synthesized HTTP/1 request and
    // inject a header the routing layer never saw (RFC 7540 §10.3).
    hpack::Header inj[] = {{{":method", 7}, {"GET", 3}},
                           {{":path", 5}, {"/", 1}},
                           {{"x-evil", 6}, {"a\r\nx-admin: 1", 13}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(inj, 3, &req));
    // Same for a CRLF smuggled into :path / :authority.
    hpack::Header bad_path[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/a\r\nb", 5}}};
    CHECK_FALSE(h2_headers_to_request(bad_path, 2, &req));
}

TEST(h2_request, uppercase_field_name_rejected) {
    hpack::Header up[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{"X-Foo", 5}, {"bar", 3}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(up, 3, &req));
}

TEST(h2_request, connection_specific_headers_rejected) {
    ParsedRequest req;
    hpack::Header conn[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{"connection", 10}, {"close", 5}}};
    CHECK_FALSE(h2_headers_to_request(conn, 3, &req));
    hpack::Header te_bad[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{"te", 2}, {"gzip", 4}}};
    CHECK_FALSE(h2_headers_to_request(te_bad, 3, &req));
    // te: trailers is the one allowed value.
    hpack::Header te_ok[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{"te", 2}, {"trailers", 8}}};
    CHECK(h2_headers_to_request(te_ok, 3, &req));
}

TEST(h2_request, pseudo_header_after_regular_rejected) {
    hpack::Header bad[] = {
        {{":method", 7}, {"GET", 3}}, {{"accept", 6}, {"*/*", 3}}, {{":path", 5}, {"/", 1}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(bad, 3, &req));
}

TEST(h2_request, unknown_pseudo_header_rejected) {
    hpack::Header bad[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{":status", 7}, {"200", 3}}};
    ParsedRequest req;
    CHECK_FALSE(h2_headers_to_request(bad, 3, &req));
}

TEST(h2_proxy_forwardable, accepts_well_formed_request) {
    hpack::Header ok[] = {{{":method", 7}, {"GET", 3}},
                          {{":scheme", 7}, {"http", 4}},
                          {{":path", 5}, {"/", 1}},
                          {{":authority", 10}, {"x", 1}}};
    CHECK(h2_proxy_request_forwardable(ok, 4));
}

TEST(h2_proxy_forwardable, rejects_missing_scheme) {
    // :method + :path + :authority but no :scheme — fine for a local handler,
    // malformed to forward upstream.
    hpack::Header no_scheme[] = {
        {{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}, {{":authority", 10}, {"x", 1}}};
    CHECK_FALSE(h2_proxy_request_forwardable(no_scheme, 3));
}

TEST(h2_proxy_forwardable, rejects_ambiguous_host_without_authority) {
    // No :authority and two regular host fields would synthesize duplicate Host
    // headers upstream.
    hpack::Header dup_host[] = {{{":method", 7}, {"GET", 3}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/", 1}},
                                {{"host", 4}, {"a", 1}},
                                {{"host", 4}, {"b", 1}}};
    CHECK_FALSE(h2_proxy_request_forwardable(dup_host, 5));
    // A single host field (no authority) is unambiguous.
    CHECK(h2_proxy_request_forwardable(dup_host, 4));
    // With :authority, conflicting or duplicate regular host fields must fail.
    hpack::Header auth_plus_dup_host[] = {{{":method", 7}, {"GET", 3}},
                                          {{":scheme", 7}, {"http", 4}},
                                          {{":path", 5}, {"/", 1}},
                                          {{":authority", 10}, {"x", 1}},
                                          {{"host", 4}, {"x", 1}},
                                          {{"host", 4}, {"x", 1}}};
    CHECK_FALSE(h2_proxy_request_forwardable(auth_plus_dup_host, 6));
    hpack::Header auth_plus_mismatch[] = {{{":method", 7}, {"GET", 3}},
                                          {{":scheme", 7}, {"http", 4}},
                                          {{":path", 5}, {"/", 1}},
                                          {{":authority", 10}, {"x", 1}},
                                          {{"host", 4}, {"y", 1}}};
    CHECK_FALSE(h2_proxy_request_forwardable(auth_plus_mismatch, 5));
    // A single matching host alongside :authority is valid.
    hpack::Header auth_plus_match[] = {{{":method", 7}, {"GET", 3}},
                                       {{":scheme", 7}, {"http", 4}},
                                       {{":path", 5}, {"/", 1}},
                                       {{":authority", 10}, {"example.com", 11}},
                                       {{"host", 4}, {"EXAMPLE.COM", 11}}};
    CHECK(h2_proxy_request_forwardable(auth_plus_match, 5));
}

// Write a raw frame (header + payload) into out; return bytes written.
namespace {
i64 put_frame(u8* out,
              Http2FrameType type,
              u8 flags,
              Http2WireStreamId stream_id,
              const u8* payload,
              i64 plen) {
    Http2FrameHeader h;
    if (!h.length.try_set(plen)) return 0;
    h.type = static_cast<u8>(type);
    h.flags = flags;
    h.stream_id = stream_id;
    const auto header_size = write_frame_header(out, h);
    if (h.length != 0) __builtin_memcpy(out + header_size.index(), payload, h.length.to_u64());
    return (header_size + h.length).value();
}

i64 put_frame_bounded(u8* out,
                      size_t capacity,
                      Http2FrameType type,
                      u8 flags,
                      Http2WireStreamId stream_id,
                      const u8* payload,
                      i64 length) {
    size_t extent = 0;
    if (length < 0 || add_overflow(kFrameHeaderSize, length, &extent) || extent > capacity)
        return 0;
    return put_frame(out, type, flags, stream_id, payload, length);
}

}  // namespace

TEST(http2_conn, continued_header_block_at_capacity_and_one_over) {
    constexpr auto kCapacity = range_constant<Http2Conn::kHeaderBlockCap>();
    constexpr auto kFirstLength = kCapacity - range_constant<1>();
    constexpr auto kValueLength = kCapacity - range_constant<8>();
    u8 block[(kCapacity + range_constant<1>()).value()];
    // Indexed :method GET and :path / followed by a non-Huffman literal x header.
    block[0] = 0x82;
    block[1] = 0x84;
    block[2] = 0;
    block[3] = 1;
    block[4] = 'x';
    REQUIRE_EQ(hpack::encode_integer(block + 5, kValueLength.value(), 7, 0), 3);
    memset(block + 8, 'a', kValueLength.to_u64());
    block[kFirstLength.index()] = 'z';
    block[kCapacity.index()] = 'b';

    constexpr Http2WireFrameLength kFinalLengths[] = {1, 2};
    for (const auto final_length : kFinalLengths) {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 out[256];
        i64 written = 0;
        REQUIRE_FALSE(
            c.process(kClientPreface, kClientPrefaceLen, out, sizeof(out), &written, &cap).close);

        u8 frame[(range_constant<kFrameHeaderSize>() + kFirstLength).value()];
        const i64 first = put_frame(frame,
                                    Http2FrameType::Headers,
                                    http2_flag::kEndStream,
                                    1,
                                    block,
                                    kFirstLength.to<Http2WireFrameLength>());
        REQUIRE_EQ(first, range_constant<sizeof(frame)>().value());
        const auto pending = c.process(frame, first, out, sizeof(out), &written, &cap);
        REQUIRE_FALSE(pending.close);
        CHECK_EQ(pending.consumed, first);
        CHECK_EQ(c.hdr_block_len, kFirstLength.value());
        CHECK_EQ(c.cont_stream, 1u);
        CHECK_EQ(cap.headers_calls, 0u);
        c.hdr_block[kFirstLength.index()] = 0;

        const i64 last = put_frame(frame,
                                   Http2FrameType::Continuation,
                                   http2_flag::kEndHeaders,
                                   1,
                                   block + kFirstLength.index(),
                                   final_length);
        const auto complete = c.process(frame, last, out, sizeof(out), &written, &cap);
        CHECK_EQ(complete.consumed, last);
        if (final_length == 1) {
            CHECK_FALSE(complete.close);
            CHECK_EQ(cap.headers_calls, 1u);
            CHECK_EQ(cap.nh, 3);
            CHECK(name_is(cap, 2, "x"));
            CHECK_EQ(cap.vlen[2], kValueLength.value());
            CHECK_EQ(c.hdr_block[kFirstLength.index()], 'z');
            CHECK_EQ(c.hdr_block_len, 0u);
            CHECK_EQ(c.cont_stream, 0u);
        } else {
            CHECK(complete.close);
            u8 expected[kFrameHeaderSize + 8];
            REQUIRE_EQ(written, write_goaway(expected, 1, Http2Error::CompressionError));
            CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
            CHECK_EQ(cap.headers_calls, 0u);
            CHECK_EQ(c.hdr_block_len, kFirstLength.value());
            CHECK_EQ(c.hdr_block[kFirstLength.index()], 0);
        }
    }
}

TEST(http2_conn, padded_data_frame) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    // PADDED DATA: [padlen=3]["hi"][3 pad bytes], END_STREAM.
    const u8 kPayload[] = {3, 'h', 'i', 0, 0, 0};
    test::append_test_frame(frame,
                            fn,
                            put_frame_bounded,
                            Http2FrameType::Data,
                            http2_flag::kPadded | http2_flag::kEndStream,
                            1,
                            kPayload,
                            sizeof(kPayload));
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(cap.data_len, 2u);  // padding stripped
    CHECK_EQ(cap.data[0], 'h');
}

TEST(http2_conn, headers_with_priority_flag) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // HEADERS with PRIORITY: 5 priority octets precede the block fragment.
    u8 block[64];
    block[0] = 0;  // exclusive(1)+stream dep(31)
    block[1] = 0;
    block[2] = 0;
    block[3] = 0;
    block[4] = 15;    // weight
    block[5] = 0x82;  // :method GET
    u8 frame[128];
    u32 fn = put_frame(frame,
                       Http2FrameType::Headers,
                       http2_flag::kEndHeaders | http2_flag::kPriority | http2_flag::kEndStream,
                       1,
                       block,
                       6);
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK(name_is(cap, 0, ":method"));
}

TEST(http2_conn, window_update_zero_increment) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Connection-level WINDOW_UPDATE with increment 0 → PROTOCOL_ERROR GOAWAY.
    const u8 kZero[4] = {0, 0, 0, 0};
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::WindowUpdate, 0, 0, kZero, 4);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, settings_initial_window_adjusts_streams) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    // SETTINGS raising INITIAL_WINDOW_SIZE to 100000.
    Http2Settings s;
    s.set_defaults();
    s.initial_window_size = 100000;
    test::append_test_http2_settings(frame, fn, s);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    Http2Stream* st = c.find_stream(1);
    REQUIRE(st != nullptr);
    // 65535 default + (100000 - 65535) delta.
    CHECK_EQ(st->send_window, 100000);
}

TEST(http2_conn, oversized_frame_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Frame header claiming a length above the default max frame size (16384):
    // process rejects on the header alone, before any payload.
    u8 fh[kFrameHeaderSize];
    Http2FrameHeader h;
    h.length = range_constant<16385>();
    h.type = static_cast<u8>(Http2FrameType::Data);
    h.flags = 0;
    h.stream_id = 1;
    REQUIRE_EQ(write_frame_header(fh, h), kFrameHeaderSize);
    u8 in[64];
    u32 inlen = with_preface(in, fh, sizeof(fh));
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, unknown_frame_type_ignored) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kBody[] = {1, 2, 3};
    u8 frame[64];
    u32 fn = put_frame(frame, static_cast<Http2FrameType>(0xfa), 0, 0, kBody, sizeof(kBody));
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(r.consumed, inlen);  // unknown frame consumed, no error
}

TEST(http2_conn, ping_bad_length_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kShort[4] = {0, 0, 0, 0};  // PING must be 8 octets
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Ping, 0, 0, kShort, 4);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, data_on_stream_zero_protocol_error) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kData[] = {'x'};
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Data, 0, 0, kData, 1);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, settings_ack_ignored) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Settings, http2_flag::kAck, 0, nullptr, 0);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(r.consumed, inlen);
}

TEST(http2_conn, settings_ack_with_payload_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kPayload[6] = {0, 4, 0, 0, 0, 0};  // ACK must be empty
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Settings, http2_flag::kAck, 0, kPayload, 6);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, settings_invalid_value_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kPayload[6] = {0, 0x02, 0, 0, 0, 0x02};  // ENABLE_PUSH=2 (invalid)
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Settings, 0, 0, kPayload, 6);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK_FALSE(c.peer_settings_seen);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, invalid_settings_with_small_output_still_closes) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.preface_seen = true;
    const u8 kSetting[]{0, 4, 0x80, 0, 0, 0};  // Invalid initial stream window.
    u8 frame[32];
    const u32 frame_size =
        put_frame(frame, Http2FrameType::Settings, 0, 0, kSetting, sizeof(kSetting));
    u8 out[8]{};
    i64 written = 0;
    const Http2Result result = c.process(frame, frame_size, out, sizeof(out), &written, &cap);
    CHECK(result.close);
    CHECK_EQ(result.consumed, frame_size);
    CHECK_FALSE(c.peer_settings_seen);
}

TEST(http2_conn, settings_invalid_length_and_window_delta_do_not_establish_peer) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[64];
    const u8 odd_payload[1] = {0};
    u32 fn = put_frame(frame, Http2FrameType::Settings, 0, 0, odd_payload, 1);
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK_FALSE(c.peer_settings_seen);

    c.init();
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    inlen = with_preface(in, frame, fn);
    ow = 0;
    r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    Http2Stream* stream = c.find_stream(1);
    REQUIRE(stream != nullptr);
    stream->send_window = i32{kMaxWindowSize};
    Http2Settings settings;
    settings.set_defaults();
    settings.initial_window_size = kMaxWindowSize;
    fn = write_settings_frame(frame, settings).value();
    ow = 0;
    r = c.process(frame, fn, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK_FALSE(c.peer_settings_seen);

    c.init_client();
    c.peer_settings_seen = false;
    Http2Settings valid_settings;
    valid_settings.set_defaults();
    u8 mixed[64]{};
    i64 mixed_len = write_settings_frame(mixed, valid_settings).value();
    const u8 malformed[1] = {0};
    test::append_test_frame(
        mixed, mixed_len, put_frame_bounded, Http2FrameType::Settings, 0, 0, malformed, 1);
    ow = 0;
    r = c.process(mixed, mixed_len, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK_EQ(r.consumed, mixed_len);
    CHECK(c.peer_settings_seen);
}

TEST(http2_conn, request_trailers_close_after_local_response) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header request[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    hpack::Header trailers[] = {{{"grpc-status", 11}, {"0", 1}}};
    u8 request_frame[256];
    u8 trailer_frame[256];
    const i64 request_len =
        http2_write_headers(request_frame, sizeof(request_frame), 1, request, 2, false);
    const i64 trailer_len =
        http2_write_headers(trailer_frame, sizeof(trailer_frame), 1, trailers, 1, true);
    u8 wire[640];
    u8 out[256];
    i64 ow = 0;
    const u32 request_wire_len = with_preface(wire, request_frame, request_len);
    CHECK_FALSE(c.process(wire, request_wire_len, out, sizeof(out), &ow, &cap).close);
    Http2Stream* stream = c.find_stream(1);
    REQUIRE(stream != nullptr);
    h2_close_stream(&c, 1);
    CHECK(stream->state == Http2StreamState::HalfClosedLocal);
    const u32 trailer_len_without_header =
        put_frame(wire,
                  Http2FrameType::Headers,
                  http2_flag::kEndHeaders | http2_flag::kEndStream,
                  1,
                  trailer_frame + kFrameHeaderSize,
                  test::checked_test_difference(trailer_len, kFrameHeaderSize));
    ow = 0;
    CHECK_FALSE(c.process(wire, trailer_len_without_header, out, sizeof(out), &ow, &cap).close);
    CHECK(stream->state == Http2StreamState::Closed);
}

TEST(http2_conn, fragmented_request_trailers_close_after_local_response) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header request[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    hpack::Header trailers[] = {{{"grpc-status", 11}, {"0", 1}}};
    u8 request_frame[256];
    u8 trailer_frame[256];
    const i64 request_len =
        http2_write_headers(request_frame, sizeof(request_frame), 1, request, 2, false);
    const i64 trailer_len =
        http2_write_headers(trailer_frame, sizeof(trailer_frame), 1, trailers, 1, true);
    const auto trailer_payload = test::checked_test_difference(trailer_len, kFrameHeaderSize);
    u8 wire[640];
    u32 wire_len = with_preface(wire, request_frame, request_len);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(wire, wire_len, out, sizeof(out), &ow, &cap).close);
    Http2Stream* stream = c.find_stream(1);
    REQUIRE(stream != nullptr);
    h2_close_stream(&c, 1);
    CHECK(stream->state == Http2StreamState::HalfClosedLocal);
    u8 in[512];
    u32 inlen = 0;
    const auto first = test::checked_test_integer<unsigned>(divide_const<2u>(trailer_payload));
    test::append_test_frame(in,
                            inlen,
                            put_frame_bounded,
                            Http2FrameType::Headers,
                            http2_flag::kEndStream,
                            1,
                            trailer_frame + kFrameHeaderSize,
                            first);
    test::append_test_frame(in,
                            inlen,
                            put_frame_bounded,
                            Http2FrameType::Continuation,
                            http2_flag::kEndHeaders,
                            1,
                            trailer_frame + kFrameHeaderSize + first,
                            test::checked_test_difference(trailer_payload, first));
    ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    CHECK(stream->state == Http2StreamState::Closed);
}

TEST(http2_client, response_end_stream_keeps_open_request_half_closed_remote) {
    const hpack::Header response[] = {{{":status", 7}, {"200", 3}},
                                      {{"content-type", 12}, {"application/grpc", 16}},
                                      {{"grpc-status", 11}, {"0", 1}}};
    u8 frame[256];
    const i64 frame_len = http2_write_headers(frame, sizeof(frame), 1, response, 3, true);
    u8 out[256];
    i64 written = 0;

    Http2Conn immediate;
    immediate.init_client();
    immediate.peer_settings_seen = true;
    immediate.on_headers = nullptr;
    REQUIRE(immediate.open_stream(1) != nullptr);
    CHECK_FALSE(immediate.process(frame, frame_len, out, sizeof(out), &written).close);
    auto* immediate_stream = immediate.find_stream(1);
    REQUIRE(immediate_stream != nullptr);
    CHECK(immediate_stream->state == Http2StreamState::HalfClosedRemote);

    Http2Conn completed;
    completed.init_client();
    completed.peer_settings_seen = true;
    completed.on_headers = nullptr;
    REQUIRE(completed.open_stream(1) != nullptr);
    completed.find_stream(1)->state = Http2StreamState::HalfClosedLocal;
    written = 0;
    CHECK_FALSE(completed.process(frame, frame_len, out, sizeof(out), &written).close);
    CHECK(completed.find_stream(1) == nullptr);

    Http2Conn fragmented;
    fragmented.init_client();
    fragmented.peer_settings_seen = true;
    fragmented.on_headers = nullptr;
    REQUIRE(fragmented.open_stream(1) != nullptr);
    const auto payload_len = test::checked_test_difference(frame_len, kFrameHeaderSize);
    const auto first = test::checked_test_integer<unsigned>(divide_const<2u>(payload_len));
    u8 fragments[256];
    u32 fragments_len = put_frame(fragments,
                                  Http2FrameType::Headers,
                                  http2_flag::kEndStream,
                                  1,
                                  frame + kFrameHeaderSize,
                                  first);
    test::append_test_frame(fragments,
                            fragments_len,
                            put_frame_bounded,
                            Http2FrameType::Continuation,
                            http2_flag::kEndHeaders,
                            1,
                            frame + kFrameHeaderSize + first,
                            test::checked_test_difference(payload_len, first));
    written = 0;
    CHECK_FALSE(fragmented.process(fragments, fragments_len, out, sizeof(out), &written).close);
    auto* fragmented_stream = fragmented.find_stream(1);
    REQUIRE(fragmented_stream != nullptr);
    CHECK(fragmented_stream->state == Http2StreamState::HalfClosedRemote);
}

TEST(http2_conn, headers_on_stream_zero_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kBlock[1] = {0x82};
    u8 frame[64];
    u32 fn = put_frame(frame,
                       Http2FrameType::Headers,
                       http2_flag::kEndHeaders | http2_flag::kEndStream,
                       0,
                       kBlock,
                       1);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, continuation_wrong_stream_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kBlock[1] = {0x82};
    u8 frame[64];
    // HEADERS on stream 1 without END_HEADERS, then CONTINUATION on stream 3.
    u32 fn = put_frame(frame, Http2FrameType::Headers, 0, 1, kBlock, 1);
    test::append_test_frame(frame,
                            fn,
                            put_frame_bounded,
                            Http2FrameType::Continuation,
                            http2_flag::kEndHeaders,
                            3,
                            kBlock,
                            1);
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, stray_continuation_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // A CONTINUATION with no HEADERS awaiting assembly is a connection error.
    const u8 kBlock[1] = {0x82};
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Continuation, http2_flag::kEndHeaders, 1, kBlock, 1);
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, window_update_on_idle_stream_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // WINDOW_UPDATE on stream 5 before it is ever opened (idle) → PROTOCOL_ERROR.
    u8 frame[64];
    u32 fn = write_window_update(frame, 5, 1000);
    u8 in[128];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, goaway_from_peer_drains) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kPayload[8] = {0, 0, 0, 0, 0, 0, 0, 0};  // last_stream_id=0, NO_ERROR
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Goaway, 0, 0, kPayload, 8);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);  // peer GOAWAY is not our error; loop drains normally
    CHECK_EQ(r.consumed, inlen);
}

TEST(http2_conn, rst_stream_on_stream_zero_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kErr[4] = {0, 0, 0, 8};  // CANCEL on stream 0 (illegal)
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::RstStream, 0, 0, kErr, 4);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, window_update_overflow_rsts_stream) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, false);
    // Increment that pushes the stream window past 2^31-1 → FLOW_CONTROL_ERROR.
    const u8 kBig[4] = {0x7f, 0xff, 0xff, 0xff};
    test::append_test_frame(
        frame, fn, put_frame_bounded, Http2FrameType::WindowUpdate, 0, 1, kBig, 4);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);  // stream-level error, connection survives
    CHECK(has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
}

TEST(http2_conn, write_response_with_body_and_headers) {
    hpack::Encoder enc;
    enc.init(4096);
    const hpack::Header hdrs[] = {{{"content-type", 12}, {"text/plain", 10}}};
    u8 out[256];
    i64 n = http2_write_response(
        out, sizeof(out), enc, 1, 200, hdrs, 1, reinterpret_cast<const u8*>("hi"), 2);
    // Decode the HEADERS frame and confirm :status, the header, content-length.
    Http2FrameHeader h;
    REQUIRE(parse_frame_header(out, n, &h) == ParseStatus::Complete);
    CHECK_EQ(h.type, static_cast<u8>(Http2FrameType::Headers));
    CHECK((h.flags & http2_flag::kEndStream) == 0);  // body follows
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header dh[16];
    u8 scratch[256];
    i64 dn = 0;
    REQUIRE(hpack::decode_header_block(
        dyn, out + kFrameHeaderSize, h.length.value(), scratch, sizeof(scratch), dh, 16, &dn));
    bool has_status = false, has_ct = false, has_cl = false;
    checked_index_range<sizeof(dh) / sizeof(dh[0])> headers;
    CHECK(decltype(headers)::try_make(dn, &headers));
    for (const auto slot : headers) {
        const auto& header = slot.at(dh);
        if (header.name.eq(Str{":status", 7}) && header.value.eq(Str{"200", 3})) has_status = true;
        if (header.name.eq(Str{"content-type", 12})) has_ct = true;
        if (header.name.eq(Str{"content-length", 14}) && header.value.eq(Str{"2", 1}))
            has_cl = true;
    }
    CHECK(has_status);
    CHECK(has_ct);
    CHECK(has_cl);
    // The trailing DATA frame carries the body with END_STREAM.
    Http2FrameHeader df;
    const i64 data_start = test::checked_test_sum<i64>(kFrameHeaderSize, h.length.value());
    CHECK_EQ(parse_frame_header(
                 out + data_start, test::checked_test_difference<i64>(n, data_start), &df),
             ParseStatus::Complete);
    CHECK_EQ(df.type, static_cast<u8>(Http2FrameType::Data));
    CHECK((df.flags & http2_flag::kEndStream) != 0);
}

TEST(http2_conn, rate_limit_retry_after_header_is_encoded) {
    hpack::Encoder enc;
    enc.init(4096);
    const hpack::Header hdrs[] = {{{"retry-after", 11}, {"60", 2}}};
    u8 out[256];
    const i64 n = http2_write_response(out, sizeof(out), enc, 1, 429, hdrs, 1, nullptr, 0);
    REQUIRE(n != 0);
    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(out, n, &frame) == ParseStatus::Complete);
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[8];
    u8 scratch[256];
    i64 decoded_count = 0;
    REQUIRE(hpack::decode_header_block(dyn,
                                       out + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       8,
                                       &decoded_count));
    bool found = false;
    checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
    CHECK(decltype(headers)::try_make(decoded_count, &headers));
    for (const auto slot : headers) {
        const auto& header = slot.at(decoded);
        if (header.name.eq(Str{"retry-after", 11}) && header.value.eq(Str{"60", 2})) found = true;
    }
    CHECK(found);
}

TEST(h2_serving, synth_request_respects_exact_and_insufficient_capacity) {
    const hpack::Header headers[] = {
        {lit_str(":method"), lit_str("GET")},
        {lit_str(":path"), lit_str("/demo")},
        {lit_str(":authority"), lit_str("example")},
        {lit_str("x-test"), lit_str("v")},
        {lit_str("cookie"), lit_str("a=1")},
        {lit_str("cookie"), lit_str("b=2")},
    };
    constexpr char expected[] =
        "GET /demo HTTP/1.1\r\nhost: example\r\nx-test: v\r\ncookie: a=1; b=2\r\n\r\n";
    u8 output[sizeof(expected) + 1];
    __builtin_memset(output, 0xa5, sizeof(output));
    CHECK_EQ(h2_synth_h1_request(headers, 6, output, sizeof(expected) - 1), sizeof(expected) - 1);
    CHECK(__builtin_memcmp(output, expected, sizeof(expected) - 1) == 0);
    CHECK_EQ(output[sizeof(expected) - 1], 0xa5);

    __builtin_memset(output, 0xa5, sizeof(output));
    CHECK_EQ(h2_synth_h1_request(headers, -1, output, sizeof(output)), 0);
    CHECK_EQ(h2_synth_h1_request(headers, 6, output, -1), 0);
    CHECK_EQ(output[0], 0xa5);
    CHECK_EQ(h2_synth_h1_request(headers, 6, output, sizeof(expected) - 2), 0);
    CHECK_EQ(output[sizeof(expected) - 2], 0xa5);
    __builtin_memset(output, 0xa5, sizeof(output));
    CHECK_EQ(h2_synth_h1_request(headers, 6, output, 7), 0);
    CHECK(__builtin_memcmp(output, "GET ", 4) == 0);
    for (::safecpp::range_int<4, 9> i; i < 8; ++i) CHECK_EQ(output[i.index()], 0xa5);
}

TEST(h2_serving, rate_limit_retry_after_header_failure_keeps_429) {
    struct RetryH2Loop {
        Http2Conn owned_h2;
        Connection* bound_conn = nullptr;
        [[nodiscard]] ConnHandle conn_handle_of(const Connection& c) {
            bound_conn = const_cast<Connection*>(&c);
            return ConnHandle{0, 1};
        }
        [[nodiscard]] Connection* resolve_conn(ConnHandle h) const {
            return h == ConnHandle{0, 1} ? bound_conn : nullptr;
        }
        [[nodiscard]] Http2Conn* resolve_h2(H2Handle h) {
            return h == H2Handle{0, 1} ? &owned_h2 : nullptr;
        }
    } loop;
    Connection conn;
    conn.reset();
    conn.h2.slot_handle = H2Handle{0, 1};
    loop.owned_h2.init();
    RateLimitDecision decision{};
    decision.allowed = false;
    decision.next_wait_us = 60'000'000;

    // This deliberately leaves enough room for status-only 429 but not for the
    // optional Retry-After field. The advisory must not turn into a 500.
    u8 response[16]{};
    H2Dispatch<RetryH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    h2_emit_rate_limit(d, 1, decision);
    CHECK_FALSE(d.overflow);
    REQUIRE_GT(d.resp_len, 0u);
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[8];
    u8 scratch[128];
    i64 decoded_count = 0;
    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(response, d.resp_len, &frame) == ParseStatus::Complete);
    REQUIRE(hpack::decode_header_block(dyn,
                                       response + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       8,
                                       &decoded_count));
    CHECK(decoded[0].name.eq(Str{":status", 7}));
    CHECK(decoded[0].value.eq(Str{"429", 3}));
    bool has_retry = false;
    checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
    CHECK(decltype(headers)::try_make(decoded_count, &headers));
    for (const auto slot : headers) {
        const auto& header = slot.at(decoded);
        if (header.name.eq(Str{"retry-after", 11})) has_retry = true;
    }
    CHECK_FALSE(has_retry);

    u8 no_room[1]{};
    H2Dispatch<RetryH2Loop> blocked{&loop, &conn, no_room, sizeof(no_room), 0, false};
    h2_emit_rate_limit(blocked, 3, decision);
    CHECK(blocked.overflow);
    CHECK_EQ(blocked.resp_len, 0u);
}

TEST(h2_serving, oversized_first_response_uses_bounded_500_fallback) {
    struct FallbackLoop {
        Connection* bound_conn = nullptr;
        Http2Conn* bound_h2 = nullptr;
        [[nodiscard]] ConnHandle conn_handle_of(const Connection& c) {
            bound_conn = const_cast<Connection*>(&c);
            return ConnHandle{0, 1};
        }
        [[nodiscard]] Connection* resolve_conn(ConnHandle h) const {
            return h == ConnHandle{0, 1} ? bound_conn : nullptr;
        }
        [[nodiscard]] Http2Conn* resolve_h2(H2Handle h) const {
            return h == H2Handle{0, 1} ? bound_h2 : nullptr;
        }
    } loop;
    Connection conn;
    conn.reset();
    Http2Conn h2;
    h2.init();
    loop.bound_h2 = &h2;
    conn.h2.slot_handle = H2Handle{0, 1};
    char value[256];
    __builtin_memset(value, 'x', sizeof(value));
    const hpack::Header oversized[] = {{{"x-test", 6}, {value, sizeof(value)}}};
    u8 response[64]{};
    H2Dispatch<FallbackLoop> d{&loop, &conn, response, sizeof(response), 0, false};
    h2_emit_response(d, 1, 200, oversized, 1, nullptr, 0);
    CHECK_FALSE(d.overflow);
    REQUIRE(d.resp_len > 0);
    CHECK(d.resp_len <= sizeof(response));
    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(response, d.resp_len, &frame) == ParseStatus::Complete);
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[4];
    u8 scratch[128];
    i64 count = 0;
    REQUIRE(hpack::decode_header_block(dyn,
                                       response + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       4,
                                       &count));
    REQUIRE(count > 0);
    CHECK(decoded[0].name.eq(Str{":status", 7}));
    CHECK(decoded[0].value.eq(Str{"500", 3}));

    u8 no_room[1]{};
    H2Dispatch<FallbackLoop> blocked{&loop, &conn, no_room, sizeof(no_room), 0, false};
    h2_emit_response(blocked, 3, 200, oversized, 1, nullptr, 0);
    CHECK(blocked.overflow);
    CHECK_EQ(blocked.resp_len, 0);
    H2Dispatch<FallbackLoop> queued{&loop, &conn, response, sizeof(response), 1, false};
    h2_emit_response(queued, 5, 200, oversized, 1, nullptr, 0);
    CHECK(queued.overflow);
    CHECK_EQ(queued.resp_len, 1);
}

TEST(http2_conn, write_head_headers_with_representation_length_is_transactional) {
    const hpack::Header hdrs[] = {{{"x-head-check", 12}, {"enabled", 7}}};
    u8 out[256];

    hpack::Encoder failed_enc;
    failed_enc.init(4096);
    const u32 failed_entries = failed_enc.dyn.nent;
    CHECK_EQ(http2_write_head_response_headers(
                 out, 1, failed_enc, 1, 200, hdrs, 1, /*representation_length=*/12),
             0u);
    CHECK_EQ(failed_enc.dyn.nent, failed_entries);
    CHECK_EQ(failed_enc.pending_size_update, -1);
    CHECK_EQ(failed_enc.pending_min_size, -1);

    u8 negative_out[8];
    for (::safecpp::range_int<0, __int128_t{sizeof(negative_out)} + 1> i; i < sizeof(negative_out);
         ++i)
        negative_out[i.index()] = 0xa5;
    hpack::Encoder negative_enc;
    negative_enc.init(4096);
    const u32 negative_entries = negative_enc.dyn.nent;
    CHECK_EQ(http2_write_head_response_headers(negative_out,
                                               sizeof(negative_out),
                                               negative_enc,
                                               1,
                                               200,
                                               hdrs,
                                               1,
                                               /*representation_length=*/-1),
             0u);
    CHECK_EQ(negative_enc.dyn.nent, negative_entries);
    CHECK_EQ(negative_enc.pending_size_update, -1);
    CHECK_EQ(negative_enc.pending_min_size, -1);
    for (::safecpp::range_int<0, __int128_t{sizeof(negative_out)} + 1> i; i < sizeof(negative_out);
         ++i)
        CHECK_EQ(negative_out[i.index()], 0xa5);

    hpack::Encoder enc;
    enc.init(4096);
    const i64 n = http2_write_head_response_headers(
        out, sizeof(out), enc, 1, 200, hdrs, 1, /*representation_length=*/12);
    REQUIRE(n != 0);
    Http2FrameHeader h;
    REQUIRE(parse_frame_header(out, n, &h) == ParseStatus::Complete);
    CHECK_EQ(h.type, static_cast<u8>(Http2FrameType::Headers));
    CHECK_EQ(n,
             ::rut::test::checked_test_sum<long>(kFrameHeaderSize,
                                                 h.length.value()));  // no trailing DATA frame
    CHECK((h.flags & http2_flag::kEndHeaders) != 0);
    CHECK((h.flags & http2_flag::kEndStream) != 0);

    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[16];
    u8 scratch[256];
    i64 decoded_count = 0;
    REQUIRE(hpack::decode_header_block(dyn,
                                       out + kFrameHeaderSize,
                                       h.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       16,
                                       &decoded_count));
    bool has_status = false;
    bool has_custom = false;
    bool has_length = false;
    checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
    CHECK(decltype(headers)::try_make(decoded_count, &headers));
    for (const auto slot : headers) {
        const auto& header = slot.at(decoded);
        if (header.name.eq(Str{":status", 7}) && header.value.eq(Str{"200", 3})) has_status = true;
        if (header.name.eq(Str{"x-head-check", 12}) && header.value.eq(Str{"enabled", 7}))
            has_custom = true;
        if (header.name.eq(Str{"content-length", 14}) && header.value.eq(Str{"12", 2}))
            has_length = true;
    }
    CHECK(has_status);
    CHECK(has_custom);
    CHECK(has_length);
    CHECK_GT(enc.dyn.nent, 0u);  // successful serialization committed HPACK state

    hpack::Encoder wide_enc;
    wide_enc.init(4096);
    const i64 wide_n = http2_write_head_response_headers(
        out, sizeof(out), wide_enc, 1, 200, hdrs, 1, i64{INT64_MAX});
    REQUIRE(wide_n != 0);
    Http2FrameHeader wide_h;
    REQUIRE(parse_frame_header(out, wide_n, &wide_h) == ParseStatus::Complete);
    hpack::DynamicTable wide_dyn;
    wide_dyn.init(4096);
    hpack::Header wide_decoded[16];
    u8 wide_scratch[256];
    i64 wide_count = 0;
    REQUIRE(hpack::decode_header_block(wide_dyn,
                                       out + kFrameHeaderSize,
                                       wide_h.length.value(),
                                       wide_scratch,
                                       sizeof(wide_scratch),
                                       wide_decoded,
                                       16,
                                       &wide_count));
    bool has_wide_length = false;
    checked_index_range<sizeof(wide_decoded) / sizeof(wide_decoded[0])> wide_headers;
    CHECK(decltype(wide_headers)::try_make(wide_count, &wide_headers));
    for (const auto slot : wide_headers) {
        const auto& header = slot.at(wide_decoded);
        if (header.name.eq(Str{"content-length", 14}) &&
            header.value.eq(Str{"9223372036854775807", 19}))
            has_wide_length = true;
    }
    CHECK(has_wide_length);
}

TEST(http2_conn, streaming_response_headers_encode_int64_max_length) {
    hpack::Encoder encoder;
    encoder.init(4096);
    u8 output[256];
    const i64 length = http2_write_response_headers(
        output, sizeof(output), encoder, 1, 200, nullptr, 0, INT64_MAX, false);
    REQUIRE(length > 0);
    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(output, length, &frame) == ParseStatus::Complete);
    CHECK_EQ(length, ::rut::test::checked_test_sum<long>(kFrameHeaderSize, frame.length.value()));
    CHECK_FALSE(frame.flags & http2_flag::kEndStream);
    hpack::DynamicTable decoder;
    decoder.init(4096);
    hpack::Header headers[8];
    u8 scratch[256];
    i64 count = 0;
    REQUIRE(hpack::decode_header_block(decoder,
                                       output + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       headers,
                                       8,
                                       &count));
    bool found = false;
    for (::safecpp::range_int<0> i; i < count; ++i)
        if (headers[i.index()].name.eq(Str{"content-length", 14}) &&
            headers[i.index()].value.eq(Str{"9223372036854775807", 19}))
            found = true;
    CHECK(found);
}

// http2_write_response must refuse (return 0) rather than overflow its fixed 8 KiB
// HPACK scratch when the (untrusted, upstream-forwarded) header block is too large.
// The bound is on raw name+value lengths, so it rejects conservatively regardless
// of Huffman — the proxy turns a 0 return into a 502 instead of smashing the stack.
TEST(http2_conn, write_response_rejects_oversized_headers) {
    hpack::Encoder enc;
    enc.init(4096);
    static char val[600];
    for (char& c : val) c = 'a';
    constexpr u32 kN = 40;  // 40 * 600 = 24 KiB raw; even best-case (~5-bit) Huffman
                            // exceeds the 8 KiB hblock, so the bound must trip.
    char names[kN][5];
    hpack::Header hdrs[kN];
    for (::safecpp::range_int<0, __int128_t{kN} + 1> i; i < kN; ++i) {
        names[i.index()][0] = 'x';
        names[i.index()][1] = '-';
        names[i.index()][2] =
            test::checked_test_sum<char>('a', divide_const<10u>(i.to<unsigned>()));
        names[i.index()][3] =
            ::rut::test::checked_test_sum<char>('a', remainder_const<10u>(i.to<unsigned>()));
        hdrs[i.index()].name = Str{names[i.index()], 4};
        hdrs[i.index()].value = Str{val, sizeof(val)};
    }
    u8 out[32768];
    i64 n = http2_write_response(out, sizeof(out), enc, 1, 200, hdrs, kN, nullptr, 0);
    CHECK_EQ(n, 0u);  // refused, not overflowed
}

TEST(http2_conn, header_writers_check_wide_bounds_before_encoding) {
    const hpack::Header method_get[] = {{{":method", 7}, {"GET", 3}}};
    u8 legacy_capacity[27];
    CHECK_EQ(http2_write_headers(legacy_capacity, sizeof(legacy_capacity), 1, method_get, 1, true),
             10u);
    const hpack::Header short_header[] = {{{"x", 1}, {"y", 1}}};
    u8 probe[128];
    const i64 needed = http2_write_headers(probe, sizeof(probe), 1, short_header, 1, true);
    REQUIRE(needed > 0);
    u8 exact[128];
    CHECK_EQ(http2_write_headers(exact, needed, 1, short_header, 1, true), needed);

    const char byte = 'x';
    const hpack::Header huge[] = {{{&byte, UINT32_MAX}, {&byte, 1}}};
    const hpack::Header huge_val[] = {{{&byte, 1}, {&byte, UINT32_MAX}}};
    const hpack::Header over_frame_name[] = {
        {{&byte, range_constant<kMaxAllowedFrameSize>().value() + 1}, {&byte, 1}}};
    const hpack::Header over_frame_val[] = {
        {{&byte, 1}, {&byte, range_constant<kMaxAllowedFrameSize>().value() + 1}}};
    const hpack::Header over_resp_block[] = {{{&byte, 1}, {&byte, kMaxH2ResponseHeaderBlockBytes}}};
    CHECK_EQ(http2_write_headers(probe, sizeof(probe), 1, huge, 1, true), 0u);
    CHECK_EQ(http2_write_headers(probe, sizeof(probe), 1, huge_val, 1, true), 0u);

    auto reject_headers = [&](const hpack::Header* hs) {
        auto permit = OutboundH2HeaderLedger::try_admit_headers(hs, 1);
        if (permit) {
            CHECK(false);
            permit.dismiss();
        }
    };
    auto reject_response = [&](const hpack::Header* hs) {
        auto permit = OutboundH2HeaderLedger::try_admit_response(200, hs, 1, 0, false);
        if (permit) {
            CHECK(false);
            permit.dismiss();
        }
    };
    reject_headers(huge);
    reject_headers(huge_val);
    reject_headers(over_frame_name);
    reject_headers(over_frame_val);
    reject_response(huge);
    reject_response(huge_val);
    reject_response(over_resp_block);

    hpack::Encoder enc;
    enc.init(4096);
    const i64 response_needed =
        http2_write_response(probe, sizeof(probe), enc, 1, 200, short_header, 1, nullptr, 0);
    REQUIRE(response_needed > 0);
    hpack::Encoder enc_exact;
    enc_exact.init(4096);
    CHECK_EQ(http2_write_response(
                 exact, response_needed, enc_exact, 1, 200, short_header, 1, nullptr, 0),
             response_needed);
    hpack::Encoder enc_huge;
    enc_huge.init(4096);
    CHECK_EQ(http2_write_response(probe, sizeof(probe), enc_huge, 1, 200, huge, 1, nullptr, 0), 0u);
    hpack::Encoder enc_headers_only;
    enc_headers_only.init(4096);
    CHECK_NE(http2_write_response_headers(
                 probe, sizeof(probe), enc_headers_only, 1, 200, nullptr, 0, UINT32_MAX, false),
             0u);
    CHECK_EQ(http2_write_data(
                 probe, sizeof(probe), 1, reinterpret_cast<const u8*>(&byte), UINT32_MAX, true),
             0u);
}

TEST(http2_conn, header_writers_keep_zero_and_last_admitted_headers_bounded) {
    u8 output[4096];
    CHECK_EQ(http2_write_headers(output, sizeof(output), 1, nullptr, 0, true), kFrameHeaderSize);
    CHECK_EQ(http2_write_headers(output, sizeof(output), 1, nullptr, -1, true), 0);

    char names[64][4];
    hpack::Header headers[64];
    static constexpr char value[] = "v";
    for (::safecpp::range_int<0, 65> i; i < 64; ++i) {
        names[i.index()][0] = (i == 0 || i == 63) ? 'X' : 'x';
        names[i.index()][1] = '-';
        names[i.index()][2] = "abcdefghijklmnopqrstuvwxyz"[remainder_const<26>(i.value())];
        names[i.index()][3] = 0;
        headers[i.index()] = {{names[i.index()], 3}, {value, 1}};
    }
    hpack::Encoder enc;
    enc.init(4096);
    const i64 response_len =
        http2_write_response(output, sizeof(output), enc, 1, 200, headers, 64, nullptr, 0);
    REQUIRE(response_len > 0);
    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(output, response_len, &frame) == ParseStatus::Complete);
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[80];
    u8 scratch[4096];
    i64 decoded_count = 0;
    REQUIRE(hpack::decode_header_block(dyn,
                                       output + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       80,
                                       &decoded_count));
    REQUIRE_EQ(decoded_count, 65);
    CHECK(decoded[1].name.eq(Str{"x-a", 3}));
    CHECK(decoded[64].name.eq(Str{"x-l", 3}));
}

TEST(http2_conn, data_writer_rejects_invalid_lengths_and_capacity_without_writes) {
    u8 out[16];
    __builtin_memset(out, 0x5a, sizeof(out));
    const u8 data[] = {1, 2, 3};
    CHECK_EQ(http2_write_data(out, sizeof(out), 1, data, -1, false), 0);
    CHECK_EQ(http2_write_data(out, 11, 1, data, 3, false), 0);
    CHECK_EQ(http2_write_data(out, -1, 1, data, 0, false), 0);
    for (u8 byte : out) CHECK_EQ(byte, 0x5a);
    CHECK_EQ(http2_write_data(out, 12, 1, data, 3, true), 12);
    CHECK_EQ(out[9], 1);
    CHECK_EQ(out[10], 2);
    CHECK_EQ(out[11], 3);
}

TEST(http2_conn, invalid_body_lengths_leave_output_and_encoder_unchanged) {
    hpack::Encoder enc;
    enc.init(4096);
    REQUIRE(enc.set_table_size(128));
    u8 original[sizeof(enc)];
    __builtin_memcpy(original, &enc, sizeof(enc));
    u8 output[128];
    __builtin_memset(output, 0x5a, sizeof(output));
    const u8 byte = 'x';
    const i64 invalid_lengths[] = {
        -1, (range_int{kMaxAllowedFrameSize} + range_constant<1>()).value(), INT64_MAX};
    for (i64 length : invalid_lengths) {
        CHECK_EQ(
            http2_write_response(output, sizeof(output), enc, 1, 200, nullptr, 0, &byte, length),
            0);
        CHECK_EQ(__builtin_memcmp(&enc, original, sizeof(enc)), 0);
        for (u8 value : output) CHECK_EQ(value, 0x5au);
    }
    CHECK_EQ(
        http2_write_response_headers(output, sizeof(output), enc, 1, 200, nullptr, 0, -1, false),
        0);
    CHECK_EQ(__builtin_memcmp(&enc, original, sizeof(enc)), 0);
    for (u8 value : output) CHECK_EQ(value, 0x5au);
}

TEST(http2_conn, negative_response_header_count_preserves_output_and_encoder) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 original[sizeof(enc)];
    __builtin_memcpy(original, &enc, sizeof(enc));
    u8 output[64];
    __builtin_memset(output, 0x5a, sizeof(output));
    CHECK_EQ(http2_write_response(output, sizeof(output), enc, 1, 200, nullptr, -1, nullptr, 0), 0);
    CHECK_EQ(
        http2_write_response_headers(output, sizeof(output), enc, 1, 200, nullptr, -1, 0, true), 0);
    CHECK_EQ(__builtin_memcmp(original, &enc, sizeof(enc)), 0);
    for (u8 value : output) CHECK_EQ(value, 0x5a);
}

// A header name too long to lowercase in http2_write_response's stack buffer must
// be rejected (return 0 → the proxy answers 502) if it contains uppercase, rather
// than forwarding an invalid uppercase HTTP/2 name. An all-lowercase long name is
// still forwarded.
TEST(http2_conn, write_response_rejects_long_uppercase_name) {
    static char longname[300];
    for (char& c : longname) c = 'x';
    const char val[] = "v";
    // All-lowercase long name: accepted (non-zero).
    {
        hpack::Encoder enc;
        enc.init(4096);
        const hpack::Header hdrs[] = {{{longname, sizeof(longname)}, {val, 1}}};
        u8 out[1024];
        i64 n = http2_write_response(out, sizeof(out), enc, 1, 200, hdrs, 1, nullptr, 0);
        CHECK(n != 0u);
    }
    // One uppercase byte in the over-long name: rejected (0).
    {
        longname[100] = 'X';
        hpack::Encoder enc;
        enc.init(4096);
        const hpack::Header hdrs[] = {{{longname, sizeof(longname)}, {val, 1}}};
        u8 out[1024];
        i64 n = http2_write_response(out, sizeof(out), enc, 1, 200, hdrs, 1, nullptr, 0);
        CHECK_EQ(n, 0u);
    }
}

// The h2 response path must drop connection-specific (hop-by-hop) header names a
// route can still carry from response(headers:) — validate_response_header only
// blocks Connection/Transfer-Encoding/Content-Length, so keep-alive / upgrade /
// proxy-connection / te would otherwise emit an h2-illegal field.
TEST(http2_conn, prohibited_response_header_filter) {
    using namespace rut;
    CHECK(h2_is_prohibited_response_header("connection", 10));
    CHECK(h2_is_prohibited_response_header("Keep-Alive", 10));  // case-insensitive
    CHECK(h2_is_prohibited_response_header("proxy-connection", 16));
    CHECK(h2_is_prohibited_response_header("transfer-encoding", 17));
    CHECK(h2_is_prohibited_response_header("Upgrade", 7));
    CHECK(h2_is_prohibited_response_header("te", 2));
    // Ordinary headers pass through.
    CHECK(!h2_is_prohibited_response_header("content-type", 12));
    CHECK(!h2_is_prohibited_response_header("x-custom", 8));
    CHECK(!h2_is_prohibited_response_header("cache-control", 13));
}

// Open stream 1 (HEADERS without END_STREAM) and return the conn/cap ready for
// more frames. Helper to reduce boilerplate in the branch tests below.
namespace {
u32 open_stream1(u8* frame, u32 cap) {
    const hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    return http2_write_headers(frame, cap, 1, hs, 2, /*end_stream=*/false);
}
}  // namespace

TEST(http2_conn, priority_frame_ignored) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kPrio[5] = {0, 0, 0, 0, 16};
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::Priority, 0, 1, kPrio, 5);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(r.consumed, inlen);
}

TEST(http2_conn, connection_window_update_accepted) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kInc[4] = {0, 0, 0x10, 0};  // +4096 on the connection
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::WindowUpdate, 0, 0, kInc, 4);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(c.conn_send_window, static_cast<i64>(kDefaultInitialWindowSize) + 4096);
}

TEST(http2_conn, stream_window_update_zero_rsts) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[256];
    u32 fn = open_stream1(frame, sizeof(frame));
    const u8 kZero[4] = {0, 0, 0, 0};
    test::append_test_frame(
        frame, fn, put_frame_bounded, Http2FrameType::WindowUpdate, 0, 1, kZero, 4);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);  // stream-level error
    CHECK(has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
}

TEST(http2_conn, data_without_end_stream_replenishes_stream_window) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[256];
    u32 fn = open_stream1(frame, sizeof(frame));
    test::append_test_frame(frame,
                            fn,
                            http2_write_data,
                            1,
                            reinterpret_cast<const u8*>("ab"),
                            2,
                            /*end_stream=*/false);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);
    CHECK_EQ(cap.data_len, 2u);
    CHECK_FALSE(cap.data_end);
    // Both connection- and stream-level WINDOW_UPDATE replenish the 2 octets.
    u32 wu = 0;
    test::Http2TestFrames frames(out, ow);
    Http2FrameHeader header{};
    const u8* payload = nullptr;
    while (frames.has_remaining()) {
        REQUIRE(frames.next(header, payload));
        if (header.type == std::to_underlying(Http2FrameType::WindowUpdate))
            test::add_test_count(wu);
    }
    CHECK_GE(wu, 2u);
}

TEST(http2_conn, data_waits_for_control_window_update_room) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[256];
    u32 fn = open_stream1(frame, sizeof(frame));
    test::append_test_frame(
        frame, fn, http2_write_data, 1, reinterpret_cast<const u8*>("x"), 1, false);
    u8 in[384];
    const u32 inlen = with_preface(in, frame, fn);
    u8 out[25]{};
    i64 ow = 0;
    const Http2Result first = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(first.close);
    CHECK_LT(first.consumed, inlen);
    CHECK_EQ(cap.data_len, 0u);
    u8 retry_out[64]{};
    i64 retry_written = 0;
    const Http2Result retry = c.process(in + first.consumed,
                                        test::checked_test_difference<i64>(inlen, first.consumed),
                                        retry_out,
                                        sizeof(retry_out),
                                        &retry_written,
                                        &cap);
    CHECK_FALSE(retry.close);
    CHECK_EQ(retry.consumed, test::checked_test_difference<i64>(inlen, first.consumed));
    CHECK_EQ(cap.data_len, 1u);
    CHECK_GE(retry_written, 2u * kFrameHeaderSize);
    CHECK(has_frame(retry_out, retry_written, Http2FrameType::WindowUpdate, 0, 0));
}

TEST(http2_conn, closed_data_waits_for_rst_and_connection_credit_room) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const hpack::Header headers[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, headers, 2, true);
    test::append_test_frame(
        frame, fn, http2_write_data, 1, reinterpret_cast<const u8*>("x"), 1, true);
    u8 in[384];
    const u32 inlen = with_preface(in, frame, fn);
    u8 out[25]{};
    i64 ow = 0;
    const Http2Result first = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(first.close);
    CHECK_LT(first.consumed, inlen);
    u8 retry_out[64]{};
    i64 retry_written = 0;
    const Http2Result retry = c.process(in + first.consumed,
                                        test::checked_test_difference<i64>(inlen, first.consumed),
                                        retry_out,
                                        sizeof(retry_out),
                                        &retry_written,
                                        &cap);
    CHECK_FALSE(retry.close);
    CHECK_EQ(retry.consumed, test::checked_test_difference<i64>(inlen, first.consumed));
    CHECK(has_frame(retry_out, retry_written, Http2FrameType::RstStream, 0, 0));
    CHECK(has_frame(retry_out, retry_written, Http2FrameType::WindowUpdate, 0, 0));
}

TEST(http2_conn, data_on_half_closed_stream_rsts) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // HEADERS with END_STREAM half-closes the stream; a following DATA is illegal.
    const hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    u8 frame[256];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, /*end_stream=*/true);
    test::append_test_frame(frame,
                            fn,
                            http2_write_data,
                            1,
                            reinterpret_cast<const u8*>("x"),
                            1,
                            /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
}

TEST(http2_conn, repeated_headers_on_open_stream_rsts) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    u8 frame[512];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, /*end_stream=*/false);
    test::append_test_frame(frame, fn, http2_write_headers, 1, hs, 2, /*end_stream=*/true);
    u8 in[640];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
    CHECK(c.find_stream(1) == nullptr);
}

TEST(http2_conn, duplicate_headers_block_is_decoded_before_reset) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);

    u8 frame[1024];
    const hpack::Header open[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, open, 2, /*end_stream=*/false);

    hpack::Encoder enc;
    enc.init(4096);
    auto append_literal = [&](auto& block, auto& used, Str name, Str value) {
        u8 encoded[128];
        const i64 content = test::checked_test_sum<i64>(name.len.value(), value.len.value());
        // The prefix and integer fields for these short literals fit in 16 bytes.
        REQUIRE_LE(content, sizeof(encoded) - 16u);
        const i64 length = enc.encode(encoded, name, value);
        REQUIRE_GT(length, 0);
        REQUIRE_LE(length, sizeof(encoded));
        test::append_test_bytes(block, used, encoded, test::checked_test_integer<size_t>(length));
    };
    u8 dup_block[128];
    u32 dup_len = 0;
    append_literal(dup_block, dup_len, lit_str("x-seen"), lit_str("v"));
    test::append_test_frame(frame,
                            fn,
                            put_frame_bounded,
                            Http2FrameType::Headers,
                            http2_flag::kEndHeaders,
                            1,
                            dup_block,
                            dup_len);

    u8 next_block[256];
    u32 next_len = 0;
    append_literal(next_block, next_len, lit_str(":method"), lit_str("GET"));
    append_literal(next_block, next_len, lit_str(":path"), lit_str("/"));
    append_literal(next_block, next_len, lit_str("x-seen"), lit_str("v"));
    test::append_test_frame(frame,
                            fn,
                            put_frame_bounded,
                            Http2FrameType::Headers,
                            http2_flag::kEndHeaders | http2_flag::kEndStream,
                            3,
                            next_block,
                            next_len);

    u8 in[1200];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[512];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::RstStream, 0, 0));
    CHECK_EQ(cap.headers_calls, 2u);
    CHECK_EQ(cap.last_stream, 3u);
}

TEST(http2_conn, request_trailers_finalize_instead_of_rst) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);

    // POST with a body (no END_STREAM) followed by a DATA frame (no END_STREAM).
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/up", 3}}};
    u8 frame[512];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, /*end_stream=*/false);
    test::append_test_frame(frame,
                            fn,
                            http2_write_data,
                            1,
                            reinterpret_cast<const u8*>("hello"),
                            5,
                            /*end_stream=*/false);
    u8 in[640];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK_EQ(cap.data_calls, 1u);
    CHECK_FALSE(cap.data_end);

    // The serving layer would have deferred this upload.
    c.pending_stream = 1;

    // Trailing HEADERS: END_STREAM, no pseudo-headers → valid request trailers.
    hpack::Header tr[] = {{{"x-checksum", 10}, {"ok", 2}}};
    u8 tframe[128];
    i64 tn = http2_write_headers(tframe, sizeof(tframe), 1, tr, 1, /*end_stream=*/true);
    u8 tout[128];
    i64 tow = 0;
    Http2Result r2 = c.process(tframe, tn, tout, sizeof(tout), &tow, &cap);
    CHECK_FALSE(r2.close);
    CHECK_FALSE(has_frame(tout, tow, Http2FrameType::RstStream, 0, 0));  // not reset
    CHECK_EQ(cap.data_calls, 2u);  // end-of-stream delivered to finalize the upload
    CHECK(cap.data_end);
    Http2Stream* s = c.find_stream(1);
    REQUIRE(s != nullptr);
    CHECK(s->state == Http2StreamState::HalfClosedRemote);
}

TEST(http2_conn, trailing_header_block_with_pseudo_header_rsts) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/up", 3}}};
    u8 frame[512];
    i64 fn = http2_write_headers(frame, sizeof(frame), 1, hs, 2, /*end_stream=*/false);
    u8 in[640];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    CHECK_FALSE(c.process(in, inlen, out, sizeof(out), &ow, &cap).close);

    // END_STREAM is set, but a pseudo-header (:path) disqualifies it as trailers
    // (RFC 7540 §8.1.2.1) → reset rather than finalize.
    hpack::Header bad[] = {{{":path", 5}, {"/x", 2}}, {{"x-t", 3}, {"1", 1}}};
    u8 bframe[128];
    i64 bn = http2_write_headers(bframe, sizeof(bframe), 1, bad, 2, /*end_stream=*/true);
    u8 bout[128];
    i64 bow = 0;
    CHECK_FALSE(c.process(bframe, bn, bout, sizeof(bout), &bow, &cap).close);
    CHECK(has_frame(bout, bow, Http2FrameType::RstStream, 0, 0));
}

TEST(h2_serving, finalizes_body_without_injecting_content_length) {
    Http2Conn h2;
    h2.init();
    const char* req = "POST /u HTTP/1.1\r\nhost: x\r\n\r\nabc";
    u32 len = 0;
    while (req[len]) {
        h2.pending_synth[len] = static_cast<u8>(req[len]);
        test::add_test_count(len);
    }
    h2.pending_body_start = test::checked_test_difference(len, 3u);
    h2.pending_synth_len = len;
    h2.pending_body_len = 3;
    REQUIRE(h2_finalize_synth_body(h2));
    ParsedRequest parsed;
    HttpParser parser;
    parser.reset();
    CHECK(parser.parse(h2.pending_synth, h2.pending_synth_len, &parsed) == ParseStatus::Complete);
    CHECK_FALSE(parsed.has_content_length);
}

TEST(h2_serving, body_content_length_mismatch_fails) {
    Http2Conn h2;
    h2.init();
    const char* req = "POST /u HTTP/1.1\r\ncontent-length: 4\r\n\r\nabc";
    u32 len = 0;
    while (req[len]) {
        h2.pending_synth[len] = static_cast<u8>(req[len]);
        test::add_test_count(len);
    }
    h2.pending_body_start = test::checked_test_difference(len, 3u);
    h2.pending_synth_len = len;
    h2.pending_body_len = 3;
    h2.pending_content_length = 4;
    h2.pending_has_content_length = true;
    CHECK_FALSE(h2_finalize_synth_body(h2));
}

TEST(h2_serving, inject_content_length_exposes_data_only_body) {
    // A DATA-only h2 body (client omitted content-length) is buffered as raw
    // bytes after the synthesized headers; injecting content-length must make
    // the HTTP/1-shaped parse expose exactly those bytes as the body.
    u8 buf[256];
    const char* req = "POST /u HTTP/1.1\r\nhost: x\r\n\r\nabcde";
    i64 len = 0;
    while (req[len]) {
        buf[len] = static_cast<u8>(req[len]);
        test::add_test_count(len);
    }
    const auto kBodyStart = test::checked_test_difference(len, 5u);  // just past "\r\n\r\n"
    REQUIRE(h2_inject_content_length(buf, &len, kBodyStart, 5, sizeof(buf)));

    ParsedRequest parsed;
    HttpParser parser;
    parser.reset();
    CHECK(parser.parse(buf, len, &parsed) == ParseStatus::Complete);
    CHECK(parsed.has_content_length);
    CHECK_EQ(parsed.content_length, 5u);
    // The 5 body octets must be the final bytes, intact, after injection.
    CHECK(Str(reinterpret_cast<const char*>(buf + test::checked_test_difference(len, 5u)), 5)
              .eq(Str{"abcde", 5}));
}

TEST(h2_serving, inject_content_length_max_digits_exact_fit) {
    constexpr char original[] = "\r\n\r\nx";
    constexpr char expected[] = "\r\ncontent-length: 4294967295\r\n\r\nx";
    u8 buf[sizeof(expected) - 1]{};
    __builtin_memcpy(buf, original, sizeof(original) - 1);
    i64 len = sizeof(original) - 1;
    CHECK_FALSE(h2_inject_content_length(buf, &len, 4, UINT32_MAX, sizeof(buf) - 1));
    CHECK_EQ(len, 5);
    CHECK_EQ(__builtin_memcmp(buf, original, sizeof(original) - 1), 0);
    REQUIRE(h2_inject_content_length(buf, &len, 4, UINT32_MAX, sizeof(buf)));
    CHECK_EQ(len, range_constant<sizeof(buf)>().value());
    CHECK_EQ(__builtin_memcmp(buf, expected, sizeof(buf)), 0);
}

TEST(h2_serving, write_window_rejects_invalid_lengths_without_advancing) {
    H2WriteWindow window;
    i64 used = INT64_MAX - 1;
    CHECK_FALSE(window.open(-1, 0));
    CHECK_FALSE(window.open(8, -1));
    CHECK_FALSE(window.open(8, 9));
    REQUIRE(window.open(INT64_MAX, used));
    CHECK_EQ(window.room.value(), 1);
    CHECK_FALSE(window.commit(-1, &used));
    CHECK_FALSE(window.commit(2, &used));
    CHECK_EQ(used, INT64_MAX - 1);
    REQUIRE(window.commit(1, &used));
    CHECK_EQ(used, i64{INT64_MAX});
}

TEST(h2_serving, inject_content_length_zero_length_body) {
    u8 buf[128];
    const char* req = "POST /u HTTP/1.1\r\nhost: x\r\n\r\n";
    i64 len = 0;
    while (req[len]) {
        buf[len] = static_cast<u8>(req[len]);
        test::add_test_count(len);
    }
    REQUIRE(h2_inject_content_length(buf, &len, len, 0, sizeof(buf)));
    ParsedRequest parsed;
    HttpParser parser;
    parser.reset();
    CHECK(parser.parse(buf, len, &parsed) == ParseStatus::Complete);
    CHECK(parsed.has_content_length);
    CHECK_EQ(parsed.content_length, 0u);
}

TEST(h2_serving, inject_content_length_rejects_overflow) {
    u8 buf[40];
    const char* req = "POST /u HTTP/1.1\r\nhost: x\r\n\r\nab";
    i64 len = 0;
    while (req[len]) {
        buf[len] = static_cast<u8>(req[len]);
        test::add_test_count(len);
    }
    // Buffer too small to fit the injected line; failure leaves the span unchanged.
    const i64 before = len;
    u8 original[sizeof(buf)];
    __builtin_memcpy(original, buf, len);
    CHECK_FALSE(h2_inject_content_length(
        buf, &len, test::checked_test_difference(len, 2u), 2, sizeof(buf)));
    CHECK_EQ(len, before);
    CHECK_EQ(__builtin_memcmp(original, buf, len), 0);
    len = -1;
    CHECK_FALSE(h2_inject_content_length(buf, &len, 4, 2, sizeof(buf)));
    CHECK_EQ(len, -1);
    CHECK_EQ(__builtin_memcmp(original, buf, before), 0);
}

namespace {
struct FakeH2Loop {
    RateLimiter rate_limiter{};
    SlicePool pool;
    Http2Conn owned_h2;
    static constexpr i64 kMaxBound = 4;
    Connection* bound_conns[kMaxBound]{};
    Http2Conn* bound_h2[kMaxBound]{};
    u8 response_headers[4096]{};
    u32 epoch_enters = 0;
    u32 epoch_leaves = 0;
    bool closed = false;
    bool recv_submitted = false;
    bool send_submitted = false;
    range_int<0, INT64_MAX> connect_calls{};
    TimerWheel timer;
    u32 keepalive_timeout = 60;
    PinnedConfigSlot* config_ptr = nullptr;
    FakeH2Loop() {
        timer.init();
        if (!pool.init(16, 0, SlicePool::kMaxCachedSlices, 2).has_value())
            RUT_TRAP("FakeH2Loop pool initialization failed");
    }
    ~FakeH2Loop() { pool.destroy(); }
    [[nodiscard]] ConnHandle conn_handle_of(const Connection& conn) {
        auto* ptr = const_cast<Connection*>(&conn);
        for (::safecpp::range_int<0, __int128_t{kMaxBound} + 1> i; i < kMaxBound; ++i) {
            if (bound_conns[i.index()] == ptr) return ConnHandle{i.value(), 1};
        }
        for (::safecpp::range_int<0, __int128_t{kMaxBound} + 1> i; i < kMaxBound; ++i) {
            if (bound_conns[i.index()] == nullptr) {
                bound_conns[i.index()] = ptr;
                return ConnHandle{i.value(), 1};
            }
        }
        RUT_TRAP("FakeH2Loop bound_conns table full");
    }
    [[nodiscard]] Connection* resolve_conn(ConnHandle h) const {
        if (!h.valid() || h.gen != 1 || h.index < 0 || h.index >= kMaxBound) return nullptr;
        return bound_conns[h.index];
    }
    void bind_h2(Connection& conn, Http2Conn* h2) {
        if (!conn_handle_of(conn).valid()) RUT_TRAP("FakeH2Loop::bind_h2 failed");
        if (h2 == nullptr) {
            conn.h2.reset();
            return;
        }
        for (::safecpp::range_int<0, __int128_t{kMaxBound} + 1> i; i < kMaxBound; ++i) {
            if (bound_h2[i.index()] == h2) {
                conn.h2.slot_handle = H2Handle{i.value(), 1};
                return;
            }
        }
        for (::safecpp::range_int<0, __int128_t{kMaxBound} + 1> i; i < kMaxBound; ++i) {
            if (bound_h2[i.index()] == nullptr) {
                bound_h2[i.index()] = h2;
                conn.h2.slot_handle = H2Handle{i.value(), 1};
                return;
            }
        }
        RUT_TRAP("FakeH2Loop bound_h2 table full");
    }
    [[nodiscard]] Http2Conn* resolve_h2(H2Handle h) const {
        if (!h.valid() || h.gen != 1 || h.index < 0 || h.index >= kMaxBound) return nullptr;
        return bound_h2[h.index];
    }
    bool alloc_h2(Connection& conn) {
        bind_h2(conn, &owned_h2);
        return true;
    }
    bool alloc_response_header_buf(Connection& conn) {
        conn.response_header_slice = SliceSlot::from_raw(response_headers, SlicePool::kSliceSize);
        conn.response_header_buf.bind(response_headers, sizeof(response_headers));
        return true;
    }
    void epoch_enter() { test::add_test_count(epoch_enters); }
    void epoch_leave() { test::add_test_count(epoch_leaves); }
    bool submit_recv(Connection&) {
        recv_submitted = true;
        return true;
    }
    bool submit_send(Connection&, const u8*, u32) {
        send_submitted = true;
        return true;
    }
    [[nodiscard]] bool submit_connect(Connection&, const void*, i64) {
        if (!connect_calls.try_increment()) RUT_TRAP("FakeH2Loop connect_calls overflow");
        return true;
    }
    bool schedule_yield_timer(Connection&, u32) { return true; }
    void close_conn(Connection&) { closed = true; }
};
}  // namespace

static bool allocate_receive_slice(SlicePool& pool, Connection& conn) {
    SliceLease storage = pool.alloc_lease();
    if (!storage) return false;
    conn.bind_request_receive_buffer(storage.transfer());
    return true;
}

TEST(h2_serving, lazy_receive_promotion_happens_after_process_releases_input) {
    FakeH2Loop loop;

    Connection small;
    small.reset();
    REQUIRE(allocate_receive_slice(loop.pool, small));
    small.send_slice = SliceSlot::from_raw(loop.pool.alloc(), SlicePool::kSliceSize);
    small.send_buf.bind(small.send_slice.data(), SlicePool::kSliceSize);
    REQUIRE(small.recv_slice.data() != nullptr);
    REQUIRE(small.send_slice.data() != nullptr);
    u8 settings[64];
    Http2Settings empty_settings;
    empty_settings.set_defaults();
    const i64 settings_len = write_settings_frame(settings, empty_settings).value();
    small.recv_buf.write(kClientPreface, kClientPrefaceLen);
    small.recv_buf.write(settings, settings_len);
    enter_h2(&loop, small, {small.id, 1, 0, 0, IoEventType::Recv, 0});
    CHECK_EQ(loop.owned_h2.our_settings.enable_connect_protocol, RUT_ENABLE_WEBSOCKET ? 1u : 0u);
    CHECK_FALSE(loop.closed);
    CHECK_FALSE(loop.pool.is_bulk(small.recv_slice.data()));
    ReceiveSliceFixture::slot(small.recv_slice).release(loop.pool);
    loop.pool.free(small.send_slice.data());

    loop.closed = false;
    loop.recv_submitted = false;
    Connection partial;
    partial.reset();
    REQUIRE(allocate_receive_slice(loop.pool, partial));
    partial.send_slice = SliceSlot::from_raw(loop.pool.alloc(), SlicePool::kSliceSize);
    partial.send_buf.bind(partial.send_slice.data(), SlicePool::kSliceSize);
    REQUIRE(partial.recv_slice.data() != nullptr);
    REQUIRE(partial.send_slice.data() != nullptr);
    REQUIRE(loop.alloc_h2(partial));
    Http2Conn* partial_h2 = resolve_h2(&loop, partial);
    REQUIRE(partial_h2 != nullptr);
    partial_h2->init();
    partial_h2->preface_seen = true;
    partial_h2->our_settings_sent = true;

    u8* input = partial.recv_buf.write_ptr();
    input[0] = 0;
    input[1] = 0x40;
    input[2] = 0;
    input[3] = 0xff;
    input[4] = 0;
    input[5] = 0;
    input[6] = 0;
    input[7] = 0;
    input[8] = 0;
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(kFrameHeaderSize);
         i < SlicePool::kSliceSize;
         ++i)
        input[i.index()] = 0;
    partial.recv_buf.commit(SlicePool::kSliceSize);
    on_h2_data<FakeH2Loop>(&loop, partial, {partial.id, 1, 0, 0, IoEventType::Recv, 0});
    CHECK_FALSE(loop.closed);
    CHECK(loop.pool.is_bulk(partial.recv_slice.data()));
    CHECK_EQ(partial.recv_buf.len(), SlicePool::kSliceSize);
    CHECK_EQ(partial.recv_buf.data()[3], 0xff);

    for (const auto i : ::safecpp::checked_index_range<9>::constant<9>())
        partial.recv_buf.write_ptr()[i.index()] = 0;
    partial.recv_buf.commit(9);
    on_h2_data<FakeH2Loop>(&loop, partial, {partial.id, 1, 0, 0, IoEventType::Recv, 0});
    CHECK_FALSE(loop.closed);
    CHECK_EQ(partial.recv_buf.len(), 0u);
    CHECK(loop.recv_submitted);
    ReceiveSliceFixture::slot(partial.recv_slice).release(loop.pool);
    loop.pool.free(partial.send_slice.data());
}

namespace {
u32 g_h2_grpc_jit_calls = 0;

u64 h2_grpc_local_status(void* conn, jit::HandlerCtx*, const u8*, u32, void*) {
    test::add_test_count(g_h2_grpc_jit_calls);
    auto* c = static_cast<Connection*>(conn);
    c->resp_header_mutations[0] = {
        {"x-local", 7}, {"kept", 4}, Connection::RespHeaderMutationMode::Set};
    c->resp_header_mutation_count = 1;
    return jit::HandlerResult::make_status(207).pack();
}

u64 h2_grpc_dynamic_local_status(void* raw_conn, jit::HandlerCtx*, const u8*, u32, void*) {
    auto* conn = static_cast<Connection*>(raw_conn);
    static constexpr char kBody[] = "{\"ok\":true}";
    if (conn->json_arena.current == nullptr &&
        !conn->json_arena.init(conn->json_arena.backend.pool))
        return jit::HandlerResult::make_status(500).pack();
    auto* storage = static_cast<char*>(conn->json_arena.alloc(sizeof(kBody) - 1));
    if (storage == nullptr) return jit::HandlerResult::make_status(500).pack();
    __builtin_memcpy(storage, kBody, sizeof(kBody) - 1);
    conn->jit_response_body = {storage, sizeof(kBody) - 1};
    conn->jit_response_body_valid = true;
    return jit::HandlerResult{
        jit::HandlerAction::ReturnStatus, 200, 0xffff, 0, jit::YieldKind::HttpGet}
        .pack();
}

u32 g_h2_resume_calls = 0;
u64 h2_resume_local_status(void* raw_conn, jit::HandlerCtx*, const u8* req, u32, void*) {
    test::add_test_count(g_h2_resume_calls);
    auto* conn = static_cast<Connection*>(raw_conn);
    conn->resp_header_mutations[0] = {{"x-resumed", 9},
                                      {reinterpret_cast<const char*>(req + 39), 4},
                                      Connection::RespHeaderMutationMode::Set};
    conn->resp_header_mutation_count = 1;
    return jit::HandlerResult::make_status(207).pack();
}
}  // namespace

TEST(h2_serving, owned_response_rejects_invalid_signed_lengths) {
    H2Dispatch<FakeH2Loop> d{nullptr, nullptr, nullptr, 0, 0, false};
    CHECK_FALSE(h2_stage_owned_response(
        d, 1, 200, nullptr, 0, nullptr, -1, H2OutboundBodySource::RouteConfig, nullptr));
    CHECK_FALSE(h2_stage_owned_response(
        d, 1, 200, nullptr, -1, nullptr, 1, H2OutboundBodySource::RouteConfig, nullptr));
    CHECK_FALSE(h2_stage_owned_response(d,
                                        1,
                                        200,
                                        nullptr,
                                        0,
                                        nullptr,
                                        (range_int{UINT32_MAX} + range_constant<1>()).value(),
                                        H2OutboundBodySource::RouteConfig,
                                        nullptr));
}

TEST(h2_serving, grpc_start_rejects_negative_header_count) {
    FakeH2Loop loop;
    Connection conn;
    conn.reset();
    ParsedRequest req{};
    CHECK_FALSE(grpc_start(&loop, conn, 1, nullptr, 0, nullptr, -1, req, false));
}

TEST(h2_serving, suspend_rejects_negative_synth_length) {
    H2Dispatch<FakeH2Loop> d{nullptr, nullptr, nullptr, 0, 0, false};
    JitDispatchOutcome outcome{};
    CHECK_FALSE(
        h2_suspend_timer(d, 1, nullptr, outcome, nullptr, nullptr, -1, false, false, false));
    CHECK_FALSE(h2_suspend_proxy(d, 1, nullptr, 0, nullptr, -1));
    CHECK_FALSE(h2_suspend_proxy(d, 1, nullptr, 0, nullptr, 0, -1, 0));
    CHECK_FALSE(h2_suspend_proxy(d, 1, nullptr, 0, nullptr, 0, 0, -1));
}

TEST(h2_serving, deferred_forward_rejects_invalid_synth_length) {
    H2Dispatch<FakeH2Loop> d{nullptr, nullptr, nullptr, 0, 0, false};
    ParsedRequest req{};
    CHECK_FALSE(h2_defer_prepared_forward(d, 1, req, nullptr, 0, nullptr, -1));
    CHECK_FALSE(h2_defer_prepared_forward(
        d,
        1,
        req,
        nullptr,
        0,
        nullptr,
        (range_constant<Http2Conn::kBodySynthCap>() + range_constant<1>()).value()));
}

TEST(h2_serving, data_callback_rejects_invalid_lengths_without_mutation) {
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    FakeH2Loop loop;
    u8 response[32]{};
    H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    loop.bind_h2(conn, &h2);
    h2.pending_stream = 1;
    h2.pending_body_len = 7;
    h2.pending_buffer_body = true;
    h2.pending_synth_len = 0;
    const u8 byte = 'x';
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, &byte, -1, true);
    h2_on_data_cb<FakeH2Loop>(
        &d, h2, 1, &byte, (range_int{kMaxAllowedFrameSize} + range_constant<1>()).value(), true);
    CHECK_EQ(h2.pending_body_len, 7);
    CHECK_EQ(h2.pending_synth_len, 0);
    CHECK_EQ(h2.pending_stream, 1);
    CHECK_FALSE(h2.pending_overflow);
}

TEST(h2_serving, timer_resume_parks_grpc_local_result_and_preserves_mutation_alias) {
    for (const u32 actual : {3u, 2u, 4u}) {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        u8 response[8192]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        loop.bind_h2(conn, &h2);
        const char* synth =
            "POST /svc HTTP/1.1\r\nhost: x\r\nx-source: on/g\r\ncontent-type: application/grpc\r\n"
            "content-length: 3\r\n\r\n";
        const u32 synth_len = static_cast<u32>(__builtin_strlen(synth));
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < synth_len; ++i)
            h2.pending_synth[i.index()] = ::rut::byte_value(synth[i.index()]);
        ParsedRequest open;
        open.reset();
        open.has_content_length = true;
        open.content_length = 3;
        open.content_length_count = 1;
        JitDispatchOutcome yielded{};
        yielded.kind = JitDispatchOutcome::Kind::TimerYield;
        yielded.timer_ms = 1;
        yielded.next_state = 1;
        REQUIRE(h2_suspend_timer(d,
                                 1,
                                 &h2_resume_local_status,
                                 yielded,
                                 nullptr,
                                 h2.pending_synth,
                                 synth_len,
                                 true,
                                 true,
                                 false,
                                 &open));
        conn.pending_handler_fn = &h2_resume_local_status;
        conn.handler_state = 1;
        g_h2_resume_calls = 0;
        h2_resume_jit_handler(&loop, conn);
        CHECK_EQ(g_h2_resume_calls, 1u);
        CHECK_EQ(h2.pending_stream, 1u);
        CHECK_EQ(h2.async_stream, 0u);
        CHECK_EQ(conn.resp_header_mutation_count, 1u);
        CHECK(conn.resp_header_mutations[0].value.ptr !=
              reinterpret_cast<const char*>(h2.pending_synth + 39));

        u8 body[4] = {'a', 'b', 'c', 'd'};
        H2Dispatch<FakeH2Loop> finish{&loop, &conn, response, sizeof(response), 0, false};
        h2_on_data_cb<FakeH2Loop>(&finish, h2, 1, body, actual, true);
        CHECK_EQ(h2.pending_stream, 0u);
        if (actual == 3) CHECK_EQ(conn.resp_header_mutation_count, 0u);
        CHECK_FALSE(loop.closed);
        Http2FrameHeader frame;
        REQUIRE(parse_frame_header(response, finish.resp_len, &frame) == ParseStatus::Complete);
        hpack::DynamicTable dyn;
        dyn.init(4096);
        hpack::Header decoded[8];
        u8 scratch[256];
        i64 count = 0;
        REQUIRE(hpack::decode_header_block(dyn,
                                           response + kFrameHeaderSize,
                                           frame.length.value(),
                                           scratch,
                                           sizeof(scratch),
                                           decoded,
                                           8,
                                           &count));
        bool status = false;
        bool resumed_header = false;
        const Str expected = actual == 3 ? Str{"207", 3} : Str{"400", 3};
        checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
        CHECK(decltype(headers)::try_make(count, &headers));
        for (const auto slot : headers) {
            const auto& header = slot.at(decoded);
            if (header.name.eq({":status", 7}) && header.value.eq(expected)) status = true;
            if (header.name.eq({"x-resumed", 9}) && header.value.eq({"on/g", 4}))
                resumed_header = true;
        }
        CHECK(status);
        CHECK_EQ(resumed_header, actual == 3);
    }
}

TEST(h2_serving, pending_body_logical_count_is_wide_and_overflow_atomic) {
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    FakeH2Loop loop;
    loop.bind_h2(conn, &h2);
    u8 response[256]{};
    H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    h2.pending_stream = 1;
    h2.pending_body_len = i64{UINT32_MAX} + 1;
    const u8 body[] = {'x'};
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, 1, false);
    CHECK_EQ(h2.pending_body_len, i64{UINT32_MAX} + 2);
    h2.pending_body_len = INT64_MAX;
    h2.pending_overflow = false;
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, 1, false);
    CHECK_EQ(h2.pending_body_len, i64{INT64_MAX});
    CHECK(h2.pending_overflow);
}

TEST(h2_serving, grpc_local_jit_validates_content_length_after_single_invoke) {
    auto run = [&](u32 expected, u32 actual, bool mutate_concurrently) {
        struct Result {
            bool status207;
            bool status400;
            bool kept;
            bool changed;
        } result{};
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[512]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        RouteEntry route{};
        route.fn = &h2_grpc_local_status;
        ParsedRequest req{};
        req.method = HttpMethod::POST;
        req.has_content_length = true;
        req.content_length = expected;
        req.headers[0] = {{"content-type", 12}, {"application/grpc", 16}};
        req.header_count = 1;
        const u8 synth[] = "POST /svc HTTP/1.1\r\n\r\n";
        g_h2_grpc_jit_calls = 0;
        h2_invoke_emit(
            d, 1, &route, nullptr, 0, nullptr, synth, sizeof(synth) - 1, true, true, false, &req);
        CHECK_EQ(g_h2_grpc_jit_calls, 1u);
        CHECK(h2.pending_local_outcome);
        CHECK_EQ(d.resp_len, 0u);
        if (mutate_concurrently) {
            h2_reset_request_mutations(conn);
            conn.resp_header_mutations[0] = {
                {"x-local", 7}, {"changed", 7}, Connection::RespHeaderMutationMode::Set};
            conn.resp_header_mutation_count = 1;
        }
        u8 body[8]{};
        h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, actual, true);
        h2_async_epoch_leave(&loop, conn);
        CHECK_FALSE(h2.pending_local_outcome);
        CHECK_FALSE(conn.epoch_held);
        CHECK_EQ(loop.epoch_enters, 1u);
        CHECK_EQ(loop.epoch_leaves, 1u);
        CHECK_EQ(g_h2_grpc_jit_calls, 1u);
        Http2FrameHeader frame;
        if (d.resp_len != 0 &&
            parse_frame_header(response, d.resp_len, &frame) == ParseStatus::Complete) {
            hpack::DynamicTable dyn;
            dyn.init(4096);
            hpack::Header decoded[16];
            u8 scratch[512];
            i64 decoded_count = 0;
            if (hpack::decode_header_block(dyn,
                                           response + kFrameHeaderSize,
                                           frame.length.value(),
                                           scratch,
                                           sizeof(scratch),
                                           decoded,
                                           16,
                                           &decoded_count)) {
                checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
                CHECK(decltype(headers)::try_make(decoded_count, &headers));
                for (const auto slot : headers) {
                    const auto& header = slot.at(decoded);
                    if (header.name.eq({":status", 7}) && header.value.eq({"207", 3}))
                        result.status207 = true;
                    if (header.name.eq({":status", 7}) && header.value.eq({"400", 3}))
                        result.status400 = true;
                    if (header.name.eq({"x-local", 7}) && header.value.eq({"kept", 4}))
                        result.kept = true;
                    if (header.name.eq({"x-local", 7}) && header.value.eq({"changed", 7}))
                        result.changed = true;
                }
            }
        }
        return result;
    };

    const auto matched = run(3, 3, true);
    CHECK(matched.status207);
    CHECK(matched.kept);
    CHECK_FALSE(matched.changed);
    const auto short_body = run(3, 2, false);
    CHECK(short_body.status400);
    CHECK_FALSE(short_body.kept);
    const auto long_body = run(3, 4, false);
    CHECK(long_body.status400);
    CHECK_FALSE(long_body.kept);
}

TEST(h2_serving, grpc_parked_dynamic_json_body_survives_until_end_stream) {
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    h2.nstreams = 1;
    h2.streams[0] = {1, Http2StreamState::Open, 0, 0, true};
    FakeH2Loop loop;
    loop.bind_h2(conn, &h2);
    REQUIRE(conn.json_arena.init(&loop.pool));
    u8 response[8192]{};
    H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    RouteEntry route{};
    route.fn = &h2_grpc_dynamic_local_status;
    ParsedRequest req{};
    req.method = HttpMethod::POST;
    req.has_content_length = true;
    req.content_length = 3;
    req.headers[0] = {{"content-type", 12}, {"application/grpc", 16}};
    req.header_count = 1;
    const u8 synth[] = "POST /svc HTTP/1.1\r\n\r\n";
    h2_invoke_emit(
        d, 1, &route, nullptr, 0, nullptr, synth, sizeof(synth) - 1, true, true, false, &req);
    CHECK(h2.pending_local_outcome);
    CHECK(conn.jit_response_body_valid);
    CHECK(conn.json_arena.current != nullptr);
    CHECK_EQ(conn.jit_response_body.len.value(), sizeof("{\"ok\":true}") - 1);
    CHECK(conn.epoch_held);
    CHECK(h2.find_stream(1) != nullptr);

    u8 body[3] = {'a', 'b', 'c'};
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, 3, true);
    h2_async_epoch_leave(&loop, conn);
    CHECK_EQ(h2.pending_stream, 0u);
    CHECK_EQ(h2.outbound_stream, 1u);
    CHECK_EQ(h2.queued_stream, 0u);
    CHECK_EQ(h2.outbound_body_len, sizeof("{\"ok\":true}") - 1);
    CHECK_EQ(memcmp(h2.outbound_body_data(), "{\"ok\":true}", h2.outbound_body_len), 0);

    Http2FrameHeader frame;
    REQUIRE(parse_frame_header(response, d.resp_len, &frame) == ParseStatus::Complete);
    hpack::DynamicTable dyn;
    dyn.init(4096);
    hpack::Header decoded[8];
    u8 scratch[256];
    i64 count = 0;
    REQUIRE(hpack::decode_header_block(dyn,
                                       response + kFrameHeaderSize,
                                       frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded,
                                       8,
                                       &count));
    bool status_ok = false;
    checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
    CHECK(decltype(headers)::try_make(count, &headers));
    for (const auto slot : headers) {
        const auto& header = slot.at(decoded);
        if (header.name.eq({":status", 7}) && header.value.eq({"200", 3})) status_ok = true;
    }
    CHECK(status_ok);
}

TEST(h2_serving, grpc_local_jit_reset_clears_parked_outcome) {
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    FakeH2Loop loop;
    loop.bind_h2(conn, &h2);
    u8 response[256]{};
    H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    h2.pending_stream = 7;
    h2.pending_local_outcome = true;
    h2.pending_has_content_length = true;
    h2_async_epoch_enter(&loop, conn);
    h2_on_reset_cb(&d, h2, 7, Http2Error::Cancel);
    h2_async_epoch_leave(&loop, conn);
    CHECK_EQ(h2.pending_stream, 0u);
    CHECK_FALSE(h2.pending_local_outcome);
    CHECK_FALSE(conn.epoch_held);
}

TEST(h2_serving, resumed_grpc_return_status_validates_declared_length) {
    for (const auto& lengths :
         {std::pair<u32, u32>{3, 3}, std::pair<u32, u32>{3, 2}, std::pair<u32, u32>{3, 4}}) {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[512]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        JitDispatchOutcome outcome{};
        outcome.kind = JitDispatchOutcome::Kind::ReturnStatus;
        outcome.status_code = 207;
        REQUIRE(h2_park_local_outcome(d, 1, outcome, nullptr, false, lengths.first));
        u8 body[8]{};
        h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, lengths.second, true);
        h2_async_epoch_leave(&loop, conn);
        Http2FrameHeader frame;
        REQUIRE(parse_frame_header(response, d.resp_len, &frame) == ParseStatus::Complete);
        hpack::DynamicTable dyn;
        dyn.init(4096);
        hpack::Header decoded[8];
        u8 scratch[256];
        i64 count = 0;
        REQUIRE(hpack::decode_header_block(dyn,
                                           response + kFrameHeaderSize,
                                           frame.length.value(),
                                           scratch,
                                           sizeof(scratch),
                                           decoded,
                                           8,
                                           &count));
        bool status = false;
        checked_index_range<sizeof(decoded) / sizeof(decoded[0])> headers;
        CHECK(decltype(headers)::try_make(count, &headers));
        for (const auto slot : headers) {
            const auto& header = slot.at(decoded);
            if (header.name.eq({":status", 7}) &&
                header.value.eq(lengths.first == lengths.second ? Str{"207", 3} : Str{"400", 3}))
                status = true;
        }
        CHECK(status);
    }
}

TEST(h2_serving, unmatched_metadata_miss_fail_closes_while_omitted_and_matched_are_unchanged) {
    auto dispatch = [](RouteConfig* cfg, const char* path) {
        struct Result {
            i64 response_len;
            bool close;
        };
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        conn.request_config.set_borrowed(cfg);
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        const hpack::Header headers[] = {{{":method", 7}, {"GET", 3}},
                                         {{":scheme", 7}, {"http", 4}},
                                         {{":authority", 10}, {"x", 1}},
                                         {{":path", 5}, {path, static_cast<u32>(strlen(path))}}};
        h2_dispatch_request(d, 1, headers, 4, true);
        return Result{d.resp_len, d.close_after_process};
    };

    auto omitted = rut::make_mapped<RouteConfig>();
    const auto legacy = dispatch(omitted.get(), "/miss");
    CHECK_GT(legacy.response_len, 0u);
    CHECK_FALSE(legacy.close);

    auto configured = rut::make_mapped<RouteConfig>();
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {"Bad", 3};
    policy.content_type = {"text/plain", 10};
    policy.server = {"rut", 3};
    policy.body = {"bad", 3};
    REQUIRE_EQ(configured->add_strict_local_response_policy(policy), 1u);
    REQUIRE(configured->set_unmatched_policy_id(kRouteMethodOptions, 1));
    REQUIRE(configured->unmatched_policy_table_is_valid());
    const auto configured_miss = dispatch(configured.get(), "/miss");
    CHECK_EQ(configured_miss.response_len, 0u);
    CHECK(configured_miss.close);

    REQUIRE(configured->add_static("/hit", kRouteMethodGet, 204));
    const auto matched = dispatch(configured.get(), "/hit");
    CHECK_GT(matched.response_len, 0u);
    CHECK_FALSE(matched.close);

    auto partial = rut::make_mapped<RouteConfig>();
    partial->unmatched_policy_ids[kRouteMethodOptions] = 1;
    const auto partial_miss = dispatch(partial.get(), "/miss");
    CHECK_EQ(partial_miss.response_len, 0u);
    CHECK(partial_miss.close);

    // H2 exact matches fail closed until a strict H2 serializer exists. A raw
    // nonmatch still reaches the existing prefix route, while invalid inventory
    // and fragments close before staging a frame.
    auto exact = rut::make_mapped<RouteConfig>();
    StrictLocalResponsePolicySpec exact_policy = policy;
    exact_policy.status_code = 200;
    exact_policy.reason = {"OK", 2};
    exact_policy.server = {"nginx/1.29.7", 12};
    exact_policy.body = {"successor-static", 16};
    exact_policy.head_mode = StrictLocalResponseHeadMode::SuppressBody;
    u16 no_unmatched[kStrictLocalResponseMethodSlots]{};
    ExactStrictLocalResponseBinding exact_bindings[kMaxExactStrictLocalResponseBindings]{};
    __builtin_memcpy(exact_bindings[0].path, "/static", 7);
    exact_bindings[0].path_len = 7;
    exact_bindings[0].method = kRouteMethodGet;
    exact_bindings[0].policy_id = 1;
    REQUIRE(exact->install_strict_local_response_table(
        &exact_policy, 1, no_unmatched, exact_bindings, 1));
    REQUIRE(exact->strict_local_response_table_is_valid());
    REQUIRE(exact->add_static("/", kRouteMethodGet, 204));
    const auto exact_match = dispatch(exact.get(), "/static");
    CHECK_EQ(exact_match.response_len, 0u);
    CHECK(exact_match.close);
    const auto exact_nonmatch = dispatch(exact.get(), "/other");
    CHECK_GT(exact_nonmatch.response_len, 0u);
    CHECK_FALSE(exact_nonmatch.close);
    const auto exact_child = dispatch(exact.get(), "/static/child");
    CHECK_GT(exact_child.response_len, 0u);
    CHECK_FALSE(exact_child.close);
    const auto exact_fragment = dispatch(exact.get(), "/other?long=query#fragment");
    CHECK_EQ(exact_fragment.response_len, 0u);
    CHECK(exact_fragment.close);

    // H2 has no checked H1 raw-target witness. Presence of normalized exact
    // inventory is therefore terminal even for a nonmatching path; it may not
    // be ignored in favor of Raw/prefix/unmatched routing.
    auto normalized_exact = rut::make_mapped<RouteConfig>();
    ExactStrictLocalResponseBinding normalized_bindings[kMaxExactStrictLocalResponseBindings]{};
    __builtin_memcpy(normalized_bindings[0].path, "/health/check/", 14);
    normalized_bindings[0].path_len = 14;
    normalized_bindings[0].method = kRouteMethodGet;
    normalized_bindings[0].path_view = ExactPathView::SlashNormalized;
    normalized_bindings[0].policy_id = 1;
    REQUIRE(normalized_exact->install_strict_local_response_table(
        &exact_policy, 1, no_unmatched, normalized_bindings, 1));
    REQUIRE(normalized_exact->add_static("/", kRouteMethodGet, 204));
    REQUIRE(normalized_exact->has_slash_normalized_exact_strict_local_response_inventory());
    const auto normalized_match = dispatch(normalized_exact.get(), "/health/check//");
    CHECK_EQ(normalized_match.response_len, 0u);
    CHECK(normalized_match.close);
    const auto normalized_miss = dispatch(normalized_exact.get(), "/other");
    CHECK_EQ(normalized_miss.response_len, 0u);
    CHECK(normalized_miss.close);

    auto exact_tail = rut::make_mapped<RouteConfig>();
    exact_tail->exact_strict_local_response_bindings[15].reserved1 = 1;
    const auto tail_result = dispatch(exact_tail.get(), "/miss");
    CHECK_EQ(tail_result.response_len, 0u);
    CHECK(tail_result.close);

    auto exact_count = rut::make_mapped<RouteConfig>();
    exact_count->exact_strict_local_response_binding_count =
        kMaxExactStrictLocalResponseBindings + 1;
    const auto count_result = dispatch(exact_count.get(), "/miss");
    CHECK_EQ(count_result.response_len, 0u);
    CHECK(count_result.close);

    auto dispatch_method = [](RouteConfig* cfg, const char* method, const char* path) {
        struct Result {
            i64 response_len;
            bool close;
        };
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        conn.request_config.set_borrowed(cfg);
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        const hpack::Header headers[] = {
            {{":method", 7}, {method, static_cast<u32>(strlen(method))}},
            {{":scheme", 7}, {"http", 4}},
            {{":authority", 10}, {"x", 1}},
            {{":path", 5}, {path, static_cast<u32>(strlen(path))}},
        };
        h2_dispatch_request(d, 1, headers, 4, true);
        return Result{d.resp_len, d.close_after_process};
    };
    auto pre_route = rut::make_mapped<RouteConfig>();
    u16 pre_route_ids[kStrictLocalResponseMethodSlots]{};
    pre_route_ids[kRouteMethodTrace] = 1;
    u16 no_unmatched_pre[kStrictLocalResponseMethodSlots]{};
    ExactStrictLocalResponseBinding no_exact_pre[kMaxExactStrictLocalResponseBindings]{};
    REQUIRE(pre_route->install_strict_local_response_table_with_pre_route(
        &policy, 1, pre_route_ids, no_unmatched_pre, no_exact_pre, 0));
    REQUIRE(pre_route->add_static("/hit", kRouteMethodGet, 204));
    const auto pre_route_match = dispatch_method(pre_route.get(), "TRACE", "/static");
    CHECK_EQ(pre_route_match.response_len, 0u);
    CHECK(pre_route_match.close);
    const auto pre_route_nonmatch = dispatch_method(pre_route.get(), "GET", "/other");
    CHECK_GT(pre_route_nonmatch.response_len, 0u);
    CHECK_FALSE(pre_route_nonmatch.close);
    const auto pre_route_fragment = dispatch_method(pre_route.get(), "TRACE", "/static#x");
    CHECK_EQ(pre_route_fragment.response_len, 0u);
    CHECK(pre_route_fragment.close);

    // A previously prepared Forward owns both the pending snapshot and the
    // connection mutation log.  Classifying a concurrent stream for pre-route
    // precedence must be read-only with respect to those owners: TRACE fences
    // with no frame, while an unconfigured GET retains the legacy 503.
    auto dispatch_while_forward_prepared = [&](const char* method, bool expect_pre_route_close) {
        Http2Conn h2;
        h2.init();
        h2.pending_stream = 3;
        h2.pending_body_start = 17;
        h2.pending_synth_len = 23;
        h2.pending_body_len = 6;
        h2.pending_content_length = 6;
        h2.pending_has_content_length = true;
        h2.pending_buffer_body = true;
        h2.pending_request_forwardable = true;
        h2.pending_prepared_forward = true;
        h2.pending_route_config = PinnedConfigSlot::borrowed(pre_route.get());
        h2.pending_route_action = RouteAction::JitHandler;
        h2.pending_static_status = 299;
        h2.pending_forward_upstream_id = 7;
        h2.pending_route_param_count = 1;
        h2.pending_synth[0] = 0x5a;

        Connection conn;
        conn.reset();
        conn.request_config.set_borrowed(pre_route.get());
        conn.req_path_overridden = true;
        conn.req_path_override = {"/owned", 6};
        conn.target_transform_id = 9;
        conn.target_transform_recorded = true;
        conn.req_header_override_count = 1;
        conn.req_header_overrides[0] = {{"X-Owned", 7}, {"yes", 3}};
        conn.req_header_append_mask = 1;
        conn.resp_header_mutation_pending_count = 1;
        conn.resp_header_mutation_count = 1;

        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        const hpack::Header headers[] = {
            {{":method", 7}, {method, static_cast<u32>(strlen(method))}},
            {{":scheme", 7}, {"http", 4}},
            {{":authority", 10}, {"x", 1}},
            {{":path", 5}, {"/next", 5}},
        };
        h2_dispatch_request(d, 5, headers, 4, true);

        CHECK_EQ(d.close_after_process, expect_pre_route_close);
        if (expect_pre_route_close)
            CHECK_EQ(d.resp_len, 0u);
        else
            CHECK_GT(d.resp_len, 0u);
        CHECK(h2.pending_prepared_forward);
        CHECK_EQ(h2.pending_stream, 3u);
        CHECK_EQ(h2.pending_body_start, 17u);
        CHECK_EQ(h2.pending_synth_len, 23u);
        CHECK_EQ(h2.pending_body_len, 6u);
        CHECK_EQ(h2.pending_content_length, 6u);
        CHECK(h2.pending_has_content_length);
        CHECK(h2.pending_buffer_body);
        CHECK(h2.pending_request_forwardable);
        CHECK_EQ(h2.pending_route_config.config_ptr(), pre_route.get());
        CHECK_EQ(h2.pending_route_action, RouteAction::JitHandler);
        CHECK_EQ(h2.pending_static_status, 299u);
        CHECK_EQ(h2.pending_forward_upstream_id, 7u);
        CHECK_EQ(h2.pending_route_param_count, 1u);
        CHECK_EQ(h2.pending_synth[0], 0x5au);
        CHECK(conn.req_path_overridden);
        CHECK(conn.req_path_override.eq({"/owned", 6}));
        CHECK_EQ(conn.target_transform_id, 9u);
        CHECK(conn.target_transform_recorded);
        CHECK_EQ(conn.req_header_override_count, 1u);
        CHECK(conn.req_header_overrides[0].name.eq({"X-Owned", 7}));
        CHECK(conn.req_header_overrides[0].value.eq({"yes", 3}));
        CHECK_EQ(conn.req_header_append_mask, 1u);
        CHECK_EQ(conn.resp_header_mutation_pending_count, 1u);
        CHECK_EQ(conn.resp_header_mutation_count, 1u);
    };
    dispatch_while_forward_prepared("TRACE", true);
    dispatch_while_forward_prepared("GET", false);

    auto forged_pre_route = rut::make_mapped<RouteConfig>();
    forged_pre_route->pre_route_policy_ids[kRouteMethodAny] = 1;
    const auto forged_pre_route_result = dispatch_method(forged_pre_route.get(), "GET", "/other");
    CHECK_EQ(forged_pre_route_result.response_len, 0u);
    CHECK(forged_pre_route_result.close);

    Http2Conn malformed_h2;
    malformed_h2.init();
    Connection malformed_conn;
    malformed_conn.reset();
    malformed_conn.request_config.set_borrowed(exact.get());
    FakeH2Loop malformed_loop;
    malformed_loop.bind_h2(malformed_conn, &malformed_h2);
    u8 malformed_response[256]{};
    H2Dispatch<FakeH2Loop> malformed_dispatch{
        &malformed_loop, &malformed_conn, malformed_response, sizeof(malformed_response), 0, false};
    const hpack::Header malformed_headers[] = {{{":method", 7}, {"GET", 3}}};
    h2_dispatch_request(malformed_dispatch, 1, malformed_headers, 1, true);
    CHECK_GT(malformed_dispatch.resp_len, 0u);
    CHECK_FALSE(malformed_dispatch.close_after_process);
}

TEST(h2_serving, reanchor_route_params_caps_and_skips_invalid_values) {
    const char path[] = "/abcd";
    hpack::Header headers[] = {{lit_str(":method"), lit_str("GET")}, {lit_str(":path"), {path, 5}}};
    const u8 synth[] = "GET /abcd";
    RouteParam input[17]{};
    RouteParam output[kMaxRouteParams]{};
    for (auto& param : input) param = {"x", 1, path + 1, 1};

    CHECK_EQ(h2_reanchor_route_params(headers, 2, input, 17, synth, output), kMaxRouteParams);
    CHECK_EQ(output[15].value, reinterpret_cast<const char*>(synth) + 5);
    input[1].value = path + 4;
    input[1].value_len = 2;
    CHECK_EQ(h2_reanchor_route_params(headers, 2, input, 3, synth, output), 2);
    CHECK_EQ(output[1].value, reinterpret_cast<const char*>(synth) + 5);
    input[1].value = path + 1;
    input[1].value_len = INT64_MAX;
    input[2].value = nullptr;
    CHECK_EQ(h2_reanchor_route_params(headers, 2, input, 3, synth, output), 1);
    input[1].value_len = -1;
    CHECK_EQ(h2_reanchor_route_params(headers, 2, input, 3, synth, output), 1);
}

TEST(h2_serving, deferred_route_params_copied_to_stable_storage) {
    // A deferred dynamic route's param VALUES point into hdr_scratch, which the
    // engine reuses for the next decoded header block. The snapshot must copy
    // those bytes into stable per-connection storage so a concurrently
    // multiplexed stream's HEADERS can't clobber req.param() for this request.
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    FakeH2Loop loop;
    loop.bind_h2(conn, &h2);
    u8 resp[256];
    H2Dispatch<FakeH2Loop> d{&loop, &conn, resp, sizeof(resp), 0, false};

    // The path value lives in a mutable buffer standing in for hdr_scratch; the
    // matched param value is a substring of it (as the real matcher produces).
    char path_buf[] = "/users/42";
    RouteParam params[1] = {{"id", 2, path_buf + 7, 2}};  // "42" within the path
    RouteEntry route{};
    route.action = RouteAction::JitHandler;
    route.fn = reinterpret_cast<jit::HandlerFn>(0x1);  // non-null, never invoked

    const hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {path_buf, 9}}};
    ParsedRequest req{};
    req.has_content_length = true;
    req.content_length_count = 1;
    req.content_length = 0;

    REQUIRE(h2_defer_until_data_end(d,
                                    1,
                                    hs,
                                    2,
                                    req,
                                    /*buffer_body=*/true,
                                    RouteAction::JitHandler,
                                    /*route_config=*/nullptr,
                                    &route,
                                    params,
                                    1,
                                    200));

    // Simulate the engine reusing hdr_scratch for another stream's headers.
    path_buf[7] = '9';
    path_buf[8] = '9';

    REQUIRE(h2.pending_route_param_count == 1u);
    const H2RouteParam& sp = h2.pending_route_params[0];
    CHECK_EQ(sp.value_len, 2u);
    CHECK(sp.value != path_buf + 7);  // not aliasing the reusable matcher source
    // Value re-anchored into the stable synth "GET /users/42 HTTP/1.1...": the
    // path follows "GET " (offset 4), so "42" sits at offset 4 + len("/users/").
    CHECK(sp.value == reinterpret_cast<const char*>(h2.pending_synth + 4 + 7));
    CHECK(sp.value[0] == '4' && sp.value[1] == '2');  // pre-clobber bytes intact
    CHECK(sp.name == params[0].name);                 // name still points into stable config
}

TEST(http2_conn, padded_data_missing_pad_length_is_error) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[256];
    u32 fn = open_stream1(frame, sizeof(frame));
    // PADDED flag set but zero-length payload → no pad-length octet → error.
    test::append_test_frame(
        frame, fn, put_frame_bounded, Http2FrameType::Data, http2_flag::kPadded, 1, nullptr, 0);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, closed_stream_slot_is_reused) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 frame[256];
    u32 fn = open_stream1(frame, sizeof(frame));  // stream 1 (slot 0)
    const u8 kErr[4] = {0, 0, 0, 8};              // RST_STREAM CANCEL on stream 1
    test::append_test_frame(frame, fn, put_frame_bounded, Http2FrameType::RstStream, 0, 1, kErr, 4);
    // A new stream (id 3) should reuse the now-Closed slot.
    const hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}, {{":path", 5}, {"/", 1}}};
    test::append_test_frame(frame, fn, http2_write_headers, 3, hs, 2, /*end_stream=*/true);
    u8 in[384];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK_FALSE(r.close);
    CHECK(c.find_stream(3) != nullptr);
    CHECK_EQ(c.nstreams, 1u);  // slot reused, not grown
}

TEST(http2_conn, headers_padded_missing_pad_length_is_error) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // HEADERS with PADDED set but zero-length payload → no pad-length octet.
    u8 frame[64];
    u32 fn = put_frame(frame,
                       Http2FrameType::Headers,
                       http2_flag::kEndHeaders | http2_flag::kPadded,
                       1,
                       nullptr,
                       0);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, bad_hpack_block_is_compression_error) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    // Indexed header field with index 0 is illegal HPACK → decode fails.
    const u8 kBlock[1] = {0x80};
    u8 frame[64];
    u32 fn = put_frame(frame,
                       Http2FrameType::Headers,
                       http2_flag::kEndHeaders | http2_flag::kEndStream,
                       1,
                       kBlock,
                       1);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
}

TEST(http2_conn, connection_window_update_overflow_goaway) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    const u8 kBig[4] = {0x7f, 0xff, 0xff, 0xff};  // +2^31-1 overflows the conn window
    u8 frame[64];
    u32 fn = put_frame(frame, Http2FrameType::WindowUpdate, 0, 0, kBig, 4);
    u8 in[64];
    u32 inlen = with_preface(in, frame, fn);
    u8 out[256];
    i64 ow = 0;
    Http2Result r = c.process(in, inlen, out, sizeof(out), &ow, &cap);
    CHECK(r.close);
    CHECK(has_frame(out, ow, Http2FrameType::Goaway, 0, 0));
    CHECK_EQ(c.conn_send_window, kDefaultInitialWindowSize);
}

TEST(http2_conn, rejects_receive_credit_that_would_overflow_connection_window) {
    Http2Conn c;
    c.init_client();
    c.conn_recv_window = kMaxWindowSize;
    c.conn_recv_credit = 1;

    u8 out[64];
    i64 written = 0;
    CHECK(c.process(nullptr, 0, out, sizeof(out), &written).close);
    CHECK(has_frame(out, written, Http2FrameType::Goaway, 0, 0));
    CHECK(!has_frame(out, written, Http2FrameType::WindowUpdate, 0, 0));
    CHECK_EQ(c.conn_recv_window, kMaxWindowSize);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(http2_client, response_data_and_fragmented_trailers) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.init_client();
    c.on_trailers = &on_headers;
    REQUIRE(c.open_stream(1));
    u8 in[1024], out[1024];
    Http2Settings settings;
    settings.set_defaults();
    i64 n = write_settings_frame(in, settings).value(), written = 0;
    const hpack::Header hs[] = {{{":status", 7}, {"200", 3}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    test::append_test_frame(in, n, http2_write_headers, 1, hs, 2, false);
    test::append_test_frame(
        in, n, http2_write_data, 1, reinterpret_cast<const u8*>("hello"), 5, false);
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.data_len, 5u);
    const hpack::Header trailer[] = {{{"grpc-status", 11}, {"0", 1}},
                                     {{"x-meta-bin", 10}, {"AAEC/w==", 8}}};
    u8 encoded[256];
    const i64 full = http2_write_headers(encoded, sizeof(encoded), 1, trailer, 2, true);
    REQUIRE(full > 10);
    n = put_frame(in, Http2FrameType::Headers, http2_flag::kEndStream, 1, encoded + 9, 1);
    test::append_test_frame(in,
                            n,
                            put_frame_bounded,
                            Http2FrameType::Continuation,
                            http2_flag::kEndHeaders,
                            1,
                            encoded + 10,
                            test::checked_test_difference(full, 10u));
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.headers_calls, 2u);
    CHECK(name_is(cap, 0, "grpc-status"));
    CHECK(cap.end_stream);
}

TEST(http2_client, decoded_header_capacity_for_response_and_trailers) {
    constexpr i64 kLimit = Http2Conn::kMaxHeadersPerReq;
    constexpr i64 kCounts[] = {kLimit, kLimit + 1};
    constexpr bool kTrailerCases[] = {false, true};
    const hpack::Header status = {{":status", 7}, {"200", 3}};
    hpack::Header fields[kLimit + 1];
    for (auto& field : fields) field = {{"x-test", 6}, {"value", 5}};

    for (const bool trailers : kTrailerCases) {
        fields[0] = trailers ? hpack::Header{{"grpc-status", 11}, {"0", 1}} : status;
        for (const i64 count : kCounts) {
            Http2Conn c;
            Capture cap;
            setup(c, cap);
            c.init_client();
            c.on_trailers = on_headers;
            REQUIRE(c.open_stream(1));
            u8 in[4096], out[128];
            i64 written = 0;
            Http2Settings settings;
            settings.set_defaults();
            const auto initial = write_settings_frame(in, settings);
            REQUIRE_FALSE(c.process(in, initial.value(), out, sizeof(out), &written, &cap).close);
            if (trailers) {
                const i64 opening = http2_write_headers(in, sizeof(in), 1, &status, 1, false);
                REQUIRE_GT(opening, 0);
                REQUIRE_FALSE(c.process(in, opening, out, sizeof(out), &written, &cap).close);
                REQUIRE_EQ(cap.headers_calls, 1u);
                cap.clear();
            }

            const i64 length = http2_write_headers(in, sizeof(in), 1, fields, count, true);
            REQUIRE_GT(length, 0);
            const auto result = c.process(in, length, out, sizeof(out), &written, &cap);
            CHECK_EQ(result.consumed, length);
            if (count == kLimit) {
                CHECK_FALSE(result.close);
                CHECK_EQ(cap.headers_calls, 1u);
                CHECK_EQ(cap.nh, kLimit);
                CHECK(cap.end_stream);
                CHECK(name_is(cap, 0, trailers ? "grpc-status" : ":status"));
                CHECK_EQ(c.hdr_block_len, 0u);
                CHECK_EQ(c.cont_stream, 0u);
            } else {
                CHECK(result.close);
                CHECK_EQ(cap.headers_calls, 0u);
                u8 expected[kFrameHeaderSize + 8];
                REQUIRE_EQ(written, write_goaway(expected, 1, Http2Error::CompressionError));
                CHECK_EQ(memcmp(out, expected, sizeof(expected)), 0);
            }
        }
    }
}

TEST(http2_client, hundred_headers_request_and_response) {
    // Verify 100 headers (matching Envoy's default max_headers_count) decode cleanly on both
    // server-side HTTP/2 requests and client-side HTTP/2 responses.
    constexpr i64 kCount = 100;
    char names[kCount][8];
    hpack::Header fields[kCount];
    for (::safecpp::range_int<0, kCount + 1> i; i < kCount; ++i) {
        names[i.index()][0] = 'x';
        names[i.index()][1] = '-';
        names[i.index()][2] =
            test::checked_test_sum<char>('a', divide_const<26u>(i.to<unsigned>()));
        names[i.index()][3] =
            test::checked_test_sum<char>('a', remainder_const<26u>(i.to<unsigned>()));
        names[i.index()][4] = '\0';
        fields[i.index()] = {{names[i.index()], 4}, {"v", 1}};
    }

    // 1. Client-side HTTP/2 response with 100 headers (:status + 99 regular headers).
    {
        fields[0] = {{":status", 7}, {"200", 3}};
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        c.init_client();
        REQUIRE(c.open_stream(1));
        u8 in[4096], out[128];
        i64 written = 0;
        Http2Settings settings;
        settings.set_defaults();
        const auto initial = write_settings_frame(in, settings);
        REQUIRE_FALSE(c.process(in, initial.value(), out, sizeof(out), &written, &cap).close);
        const i64 length = http2_write_headers(in, sizeof(in), 1, fields, kCount, true);
        REQUIRE_GT(length, 0);
        const auto result = c.process(in, length, out, sizeof(out), &written, &cap);
        CHECK_EQ(result.consumed, length);
        CHECK_FALSE(result.close);
        CHECK_EQ(cap.headers_calls, 1u);
        CHECK_EQ(cap.nh, kCount);
        CHECK(cap.end_stream);
        CHECK(name_is(cap, 0, ":status"));
    }

    // 2. Server-side HTTP/2 request with 100 headers (4 pseudo-headers + 96 regular headers)
    //    and mapping into ParsedRequest.
    {
        fields[0] = {{":method", 7}, {"GET", 3}};
        fields[1] = {{":path", 5}, {"/hundred", 8}};
        fields[2] = {{":scheme", 7}, {"https", 5}};
        fields[3] = {{":authority", 10}, {"example.com", 11}};
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 in[4096], out[256];
        i64 written = 0;
        Http2Settings settings;
        settings.set_defaults();
        u8 settings_frame[64];
        const auto settings_len = write_settings_frame(settings_frame, settings);
        const i64 hdr_len = http2_write_headers(in, sizeof(in), 1, fields, kCount, true);
        REQUIRE_GT(hdr_len, 0);
        const auto r1 =
            c.process(kClientPreface, kClientPrefaceLen, out, sizeof(out), &written, &cap);
        REQUIRE_FALSE(r1.close);
        const auto r2 =
            c.process(settings_frame, settings_len.value(), out, sizeof(out), &written, &cap);
        REQUIRE_FALSE(r2.close);
        const auto r3 = c.process(in, hdr_len, out, sizeof(out), &written, &cap);
        CHECK_EQ(r3.consumed, hdr_len);
        CHECK_FALSE(r3.close);
        CHECK_EQ(cap.headers_calls, 1u);
        CHECK_EQ(cap.nh, kCount);
        CHECK(cap.end_stream);

        ParsedRequest req{};
        REQUIRE(h2_headers_to_request(fields, kCount, &req));
        // 96 regular headers + synthesized Host from :authority = 97 headers.
        CHECK_EQ(req.header_count, 97u);
    }
}

TEST(http2_client, manual_credit_and_closed_stream_custody) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.init_client();
    auto* stream = c.open_stream(1);
    REQUIRE(stream);
    stream->manual_window = true;
    u8 in[256], out[256];
    Http2Settings settings;
    settings.set_defaults();
    i64 n = write_settings_frame(in, settings).value(), written = 0;
    const hpack::Header hs[] = {{{":status", 7}, {"200", 3}}};
    test::append_test_frame(in, n, http2_write_headers, 1, hs, 1, false);
    test::append_test_frame(
        in, n, http2_write_data, 1, reinterpret_cast<const u8*>("body"), 4, false);
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(c.conn_recv_window, 65531);
    CHECK(!has_frame(out, written, Http2FrameType::WindowUpdate, 0, 0));
    stream->state = Http2StreamState::Closed;
    auto* second = c.open_stream(3);
    REQUIRE(second);
    CHECK(second != stream);  // closed does not imply the delivered bytes were released
    CHECK(!c.consume_data(1, 5));
    CHECK_FALSE(c.consume_data(1, -1));
    CHECK_FALSE(c.consume_data(1, INT64_MAX));
    CHECK_EQ(stream->recv_unconsumed, 4u);
    CHECK_EQ(stream->recv_credit, 0u);
    CHECK_EQ(c.conn_recv_credit, 0u);
    c.conn_recv_credit = UINT32_MAX;
    CHECK_FALSE(c.consume_data(1, 1));
    CHECK_EQ(stream->recv_unconsumed, 4u);
    CHECK_EQ(stream->recv_credit, 0u);
    CHECK_EQ(c.conn_recv_credit, UINT32_MAX);
    c.conn_recv_credit = 0;
    CHECK(c.consume_data(1, 4));
    CHECK(!c.consume_data(1, 1));
    CHECK(!c.process(nullptr, 0, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(c.conn_recv_window, 65535);
    CHECK(has_frame(out, written, Http2FrameType::WindowUpdate, 0, 0));
}

TEST(http2_client, full_stream_prefix_reuses_slot_after_closed_data_is_consumed) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.init_client();
    checked_index_range<Http2Conn::kMaxStreams> slots;
    REQUIRE(decltype(slots)::try_make(Http2Conn::kMaxStreams, &slots));
    for (const auto slot : slots) {
        const auto id = slot.scaled_by<2>() + range_constant<1>();
        REQUIRE(c.open_stream(id.to<Http2WireStreamId>()) == &slot.at(c.streams));
    }
    constexpr auto kLastSlot = range_constant<Http2Conn::kMaxStreams - 1>();
    constexpr auto kLastWireId = kLastSlot.scaled_by<2>() + range_constant<1>();
    constexpr auto kLastId = kLastWireId.to<Http2WireStreamId>();
    constexpr auto kNextId = (kLastWireId + range_constant<2>()).to<Http2WireStreamId>();
    auto& slot = kLastSlot.at(c.streams);
    CHECK_EQ(c.nstreams, Http2Conn::kMaxStreams);
    CHECK(c.find_stream(kLastId) == &slot);
    CHECK(c.open_stream(kNextId) == nullptr);

    slot.manual_window = true;
    slot.state = Http2StreamState::HalfClosedLocal;
    Http2Settings settings;
    settings.set_defaults();
    u8 in[256], out[256];
    i64 written = 0;
    const auto settings_length = write_settings_frame(in, settings);
    REQUIRE(!c.process(in, settings_length.value(), out, sizeof(out), &written, &cap).close);
    const hpack::Header headers[] = {{{":status", 7}, {"200", 3}}};
    const i64 header_length = http2_write_headers(in, sizeof(in), kLastId, headers, 1, false);
    REQUIRE_GT(header_length, 0);
    REQUIRE(!c.process(in, header_length, out, sizeof(out), &written, &cap).close);
    const u8 payload[] = {'x'};
    const i64 data_length =
        http2_write_data(in, sizeof(in), kLastId, payload, sizeof(payload), true);
    REQUIRE_GT(data_length, 0);
    REQUIRE(!c.process(in, data_length, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.data_len, 1u);
    CHECK_EQ(slot.state, Http2StreamState::Closed);
    CHECK_EQ(slot.recv_unconsumed, 1u);
    CHECK(c.find_stream(kLastId) == nullptr);
    CHECK(c.open_stream(kNextId) == nullptr);

    REQUIRE(c.consume_data(kLastId, 1));
    CHECK_EQ(slot.recv_unconsumed, 0u);
    CHECK_EQ(slot.recv_credit, 1u);
    CHECK_EQ(c.conn_recv_credit, 1u);
    REQUIRE(c.open_stream(kNextId) == &slot);
    CHECK(c.find_stream(kNextId) == &slot);
    CHECK(c.find_stream(kLastId) == nullptr);
    CHECK_EQ(c.nstreams, Http2Conn::kMaxStreams);
    CHECK_EQ(slot.recv_credit, 0u);
    CHECK_EQ(c.conn_recv_credit, 1u);
}

TEST(http2_client, stream_apis_reject_an_allocated_count_past_capacity) {
    Http2Conn c{};
    c.init_client();
    auto* stream = c.open_stream(1);
    REQUIRE(stream != nullptr);
    stream->manual_window = true;
    stream->recv_unconsumed = 1;
    c.nstreams = Http2Conn::kMaxStreams + 1;

    CHECK(c.find_stream(1) == nullptr);
    CHECK_FALSE(c.consume_data(1, 1));
    CHECK_EQ(stream->recv_unconsumed, 1u);
    CHECK_EQ(stream->recv_credit, 0u);
    CHECK_EQ(c.conn_recv_credit, 0u);

    stream->state = Http2StreamState::Closed;
    stream->recv_unconsumed = 0;
    CHECK(c.open_stream(3) == nullptr);
    CHECK_EQ(c.nstreams, Http2Conn::kMaxStreams + 1);
    CHECK_EQ(c.last_stream_id, 1u);
    CHECK_EQ(stream->id, 1u);
    CHECK_EQ(stream->state, Http2StreamState::Closed);
}

TEST(http2_client, informational_response_and_goaway_drain) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.init_client();
    REQUIRE(c.open_stream(1));
    Http2Settings settings;
    settings.set_defaults();
    u8 in[512], out[512];
    i64 n = write_settings_frame(in, settings).value(), written = 0;
    const hpack::Header info[] = {{{":status", 7}, {"103", 3}}};
    const hpack::Header final[] = {{{":status", 7}, {"200", 3}}};
    test::append_test_frame(in, n, http2_write_headers, 1, info, 1, false);
    u8 goaway[kFrameHeaderSize + 8];
    const i64 goaway_len = write_goaway(goaway, 1, Http2Error::NoError);
    REQUIRE_GT(goaway_len, 0);
    test::append_test_bytes(in, n, goaway, test::checked_test_integer<size_t>(goaway_len));
    test::append_test_frame(in, n, http2_write_headers, 1, final, 1, true);
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.headers_calls, 2u);
    CHECK(c.peer_goaway);
    CHECK_EQ(c.peer_last_stream, 1u);
    CHECK(c.open_stream(3) == nullptr);
}

TEST(http2_client, peer_stream_limit_queues_local_stream_slots) {
    Http2Conn c;
    c.init_client();
    c.peer_settings_seen = true;
    c.peer_settings.has_max_concurrent_streams = true;
    c.peer_settings.max_concurrent_streams = 1;
    REQUIRE(c.open_stream(1) != nullptr);
    CHECK(c.open_stream(3) != nullptr);
}

TEST(http2_client, late_cancelled_headers_do_not_close_other_rpcs) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    c.init_client();
    auto* first = c.open_stream(1);
    REQUIRE(first);
    REQUIRE(c.open_stream(3));
    first->state = Http2StreamState::Closed;
    Http2Settings settings;
    settings.set_defaults();
    u8 in[512], out[512];
    i64 n = write_settings_frame(in, settings).value(), written = 0;
    const hpack::Header hs[] = {{{":status", 7}, {"200", 3}}};
    test::append_test_frame(in, n, http2_write_headers, 1, hs, 1, true);
    test::append_test_frame(in, n, http2_write_headers, 3, hs, 1, true);
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK_EQ(cap.last_stream, 3u);
}

TEST(http2_client, rejects_malformed_response_headers) {
    const hpack::Header bad[] = {
        {{"Connection", 10}, {"close", 5}},
        {{"connection", 10}, {"close", 5}},
        {{"x-meta", 6}, {"bad\rvalue", 9}},
        {{":path", 5}, {"/", 1}},
    };
    for (const auto& header : bad) {
        Http2Conn c;
        c.init_client();
        REQUIRE(c.open_stream(1));
        Http2Settings settings;
        settings.set_defaults();
        u8 in[512], out[512];
        i64 n = write_settings_frame(in, settings).value(), written = 0;
        const hpack::Header hs[] = {{{":status", 7}, {"200", 3}}, header};
        // OutboundH2HeaderPermit must refuse to emit malformed response headers.
        CHECK_EQ(http2_write_headers(
                     in + n, test::checked_test_difference<i64>(sizeof(in), n), 1, hs, 2, false),
                 0);
        // Also construct the raw adversarial peer frame directly to verify inbound rejection.
        u8 block[256];
        range_int<0, 256> bcount;
        range_int<0, 256> first_len;
        range_int<0, 256> second_len;
        REQUIRE(first_len.try_set(hpack::encode_header(block, hs[0].name, hs[0].value)));
        REQUIRE(second_len.try_set(
            hpack::encode_header(block + first_len.index(), hs[1].name, hs[1].value)));
        REQUIRE(bcount.try_set((first_len + second_len).value()));
        test::add_test_count(n,
                             put_frame(in + n,
                                       Http2FrameType::Headers,
                                       http2_flag::kEndHeaders,
                                       1,
                                       block,
                                       bcount.to<decltype(Http2Conn::hdr_block_len)>()));
        CHECK(c.process(in, n, out, sizeof(out), &written).close);
    }
}

TEST(http2_conn, goaway_refuses_new_stream_without_interrupting_existing_stream) {
    Http2Conn c;
    Capture cap;
    setup(c, cap);
    u8 in[512], out[512], block[256];
    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/rpc", 4}}};
    const i64 encoded = http2_write_headers(block, sizeof(block), 1, hs, 2, false);
    i64 n = with_preface(in, block, encoded), written = 0;
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.headers_calls, 1u);
    c.goaway_sent = true;
    n = http2_write_headers(in, sizeof(in), 3, hs, 2, true);
    test::append_test_frame(
        in, n, http2_write_data, 1, reinterpret_cast<const u8*>("body"), 4, true);
    CHECK(!c.process(in, n, out, sizeof(out), &written, &cap).close);
    CHECK_EQ(cap.headers_calls, 1u);
    CHECK_EQ(cap.data_len, 4u);
    CHECK(has_frame(out, written, Http2FrameType::RstStream, 3, 0));
}

TEST(h2_serving, partial_frame_promotion_handles_nonzero_sub_frame_tail_capacity) {
    FakeH2Loop loop;
    Connection conn;
    conn.reset();
    REQUIRE(allocate_receive_slice(loop.pool, conn));
    conn.send_slice = SliceSlot::from_raw(loop.pool.alloc(), SlicePool::kSliceSize);
    conn.send_buf.bind(conn.send_slice.data(), SlicePool::kSliceSize);
    REQUIRE(conn.recv_slice.data() && conn.send_slice.data());
    conn.recv_buf.write(kClientPreface, kClientPrefaceLen);
    Http2Settings settings;
    settings.set_defaults();
    u8 initial[64];
    const i64 settings_len = write_settings_frame(initial, settings).value();
    conn.recv_buf.write(initial, settings_len);
    // An unknown extension frame is legal and has the same buffering needs as
    // a maximum-size DATA frame without requiring a stream callback fixture.
    Http2FrameHeader frame{};
    frame.type = 0xff;
    CHECK(frame.length.try_set(kDefaultMaxFrameSize));
    REQUIRE_EQ(write_frame_header(conn.recv_buf.write_ptr(), frame), kFrameHeaderSize);
    conn.recv_buf.commit(kFrameHeaderSize);
    const u32 filled = conn.recv_buf.len();
    __builtin_memset(conn.recv_buf.write_ptr(), 0x5a, conn.recv_buf.write_avail());
    conn.recv_buf.commit(conn.recv_buf.write_avail());
    enter_h2(&loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 0});
    CHECK(!loop.closed);
    const auto partial =
        test::checked_test_difference(SlicePool::kSliceSize - kClientPrefaceLen, settings_len);
    CHECK_EQ(conn.recv_buf.len(), partial);
    CHECK(loop.pool.is_bulk(conn.recv_slice.data()));
    CHECK_GE(conn.recv_buf.write_avail(), kDefaultMaxFrameSize);
    CHECK_EQ(conn.recv_buf.data()[3], 0xff);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(kFrameHeaderSize); i < partial; ++i)
        CHECK_EQ(conn.recv_buf.data()[i.index()], 0x5a);
    const auto already_buffered = test::checked_test_difference(SlicePool::kSliceSize, filled);
    const auto remaining = test::checked_test_difference(kDefaultMaxFrameSize, already_buffered);
    __builtin_memset(conn.recv_buf.write_ptr(), 0x5a, remaining);
    conn.recv_buf.commit(remaining);
    on_h2_data<FakeH2Loop>(&loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 0});
    CHECK(!loop.closed);
    CHECK_EQ(conn.recv_buf.len(), 0u);
    ReceiveSliceFixture::slot(conn.recv_slice).release(loop.pool);
    loop.pool.free(conn.send_slice.data());
}

TEST(h2_serving, partial_frame_promotion_failure_preserves_owned_slice) {
    FakeH2Loop loop;
    Connection conn;
    conn.reset();
    REQUIRE(allocate_receive_slice(loop.pool, conn));
    REQUIRE(conn.recv_slice.data());
    conn.recv_buf.write(kClientPreface, kClientPrefaceLen);
    u8 partial[kFrameHeaderSize + 1];
    Http2FrameHeader frame{};
    frame.type = 0xff;
    CHECK(frame.length.try_set(kDefaultMaxFrameSize));
    REQUIRE_EQ(write_frame_header(partial, frame), kFrameHeaderSize);
    partial[kFrameHeaderSize] = 0x5a;
    conn.recv_buf.write(partial, sizeof(partial));
    u8* original = conn.recv_slice.data();
    const u32 bulk_max = loop.pool.bulk_max_count;
    loop.pool.bulk_max_count = 0;
    enter_h2(&loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 0});
    loop.pool.bulk_max_count = bulk_max;
    CHECK(loop.closed);
    CHECK(!loop.send_submitted);
    CHECK(!loop.recv_submitted);
    CHECK_EQ(conn.recv_slice.data(), original);
    CHECK_EQ(conn.recv_buf.len(), sizeof(partial));
    CHECK_EQ(__builtin_memcmp(conn.recv_buf.data(), partial, sizeof(partial)), 0);
    ReceiveSliceFixture::slot(conn.recv_slice).release(loop.pool);
}

TEST(grpc_contract, pop_rejects_invalid_lengths_without_mutation) {
    u8 data[] = {1, 2, 3, 4};
    i64 length = 4;
    CHECK_FALSE(grpc_pop(data, &length, -1));
    CHECK_FALSE(grpc_pop(data, &length, 5));
    CHECK_FALSE(grpc_pop(data, &length, INT64_MAX));
    CHECK_EQ(length, 4);
    CHECK_EQ(data[0], 1u);
    CHECK_EQ(data[3], 4u);
    length = -1;
    CHECK_FALSE(grpc_pop(data, &length, 0));
    CHECK_EQ(length, -1);
    length = GrpcExchange::kWindow + 1;
    CHECK_FALSE(grpc_pop(data, &length, 0));
    CHECK_EQ(length, GrpcExchange::kWindow + 1);
    CHECK_EQ(data[0], 1u);
    length = 4;
    CHECK(grpc_pop(data, &length, 2));
    CHECK_EQ(length, 2);
    CHECK_EQ(data[0], 3u);
    CHECK_EQ(data[1], 4u);
}

TEST(grpc_contract, bounded_output_rejects_negative_inputs) {
    i64 amount = 17;
    CHECK_FALSE(grpc_output_bounded_amount(-1, 4, &amount));
    CHECK_FALSE(grpc_output_bounded_amount(4, -1, &amount));
    CHECK_EQ(amount, 17);
    CHECK(grpc_output_bounded_amount(8, 4, &amount));
    CHECK_EQ(amount, 4);
}

TEST(grpc_contract, invalid_buffer_length_fails_before_output) {
    GrpcExchange exchange{};
    exchange.init();
    exchange.upload_len = -1;
    i64 length = 99;
    CHECK_EQ(grpc_output(exchange, true, &length), nullptr);
    CHECK_EQ(length, 0);
    CHECK_EQ(exchange.failure, 13u);
    exchange.failure = 0;
    exchange.download_len = GrpcExchange::kWindow + 1;
    length = 99;
    CHECK_EQ(grpc_output(exchange, false, &length), nullptr);
    CHECK_EQ(length, 0);
    CHECK_EQ(exchange.failure, 13u);
}

TEST(grpc_contract, invalid_output_consumption_preserves_buffer) {
    GrpcExchange exchange{};
    exchange.init();
    exchange.upload[0] = 0x11;
    exchange.upload[1] = 0x22;
    exchange.upload[2] = 0x33;
    exchange.upload[3] = 0x44;
    exchange.upload_len = 4;

    grpc_consume_output(exchange, true, 5);

    CHECK_EQ(exchange.failure, 13u);
    CHECK_EQ(exchange.upload_len, 4u);
    CHECK_EQ(exchange.upload[0], 0x11u);
    CHECK_EQ(exchange.upload[1], 0x22u);
    CHECK_EQ(exchange.upload[2], 0x33u);
    CHECK_EQ(exchange.upload[3], 0x44u);
}

// ============================================================================
// Adversarial H2 & Cross-Protocol Parser Security Suite (#1503)
// ============================================================================

namespace {

[[nodiscard]] char h2_sec_char(range_int<0, 256> value) {
    const u8 byte = value.to<u8>();
    char ch = 0;
    __builtin_memcpy(&ch, &byte, 1);
    return ch;
}

[[nodiscard]] i64 h2_sec_len_i64(size_t value) {
    StrLength len;
    if (!len.try_set(value)) RUT_TRAP("h2 test length out of range");
    return len.value();
}

[[nodiscard]] auto h2_sec_frame_len(i64 value) {
    auto out = kClientPrefaceLen;
    out = 0;
    if (!range_int{value}.to(&out)) RUT_TRAP("h2 frame length out of range");
    return out;
}

[[nodiscard]] bool h2_sec_find_goaway_error(const u8* out, i64 out_len, Http2Error* err_out) {
    StrLength total;
    if (!total.try_set(out_len)) return false;
    StrLength off{};
    while ((total - off).value() >= kFrameHeaderSize) {
        const auto avail = (total - off).max(range_constant<0>());
        Http2FrameHeader fh;
        if (parse_frame_header(out + off.index(), avail.value(), &fh) != ParseStatus::Complete)
            return false;
        const auto frame_len = range_constant<kFrameHeaderSize>() + range_int{fh.length};
        if (avail.value() < frame_len.value()) return false;
        if (fh.type == std::to_underlying(Http2FrameType::Goaway) && fh.length.value() >= 8) {
            const u8* p = out + off.index() + kFrameHeaderSize + 4;
            const auto code = (range_int{p[0]}.scaled_by<(1u << 24u)>() +
                               range_int{p[1]}.scaled_by<(1u << 16u)>() +
                               range_int{p[2]}.scaled_by<(1u << 8u)>() + range_int{p[3]})
                                  .to<std::underlying_type_t<Http2Error>>();
            *err_out = Http2Error{code};
            return true;
        }
        const auto remaining = (avail - frame_len).max(range_constant<0>());
        off = (total - remaining).max(range_constant<0>());
    }
    return false;
}

}  // namespace

TEST(h2_parser_security, exhaustive_256_byte_matrix_pseudo_and_regular_headers) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    ParsedRequest req;

    // 1. :path bytes — must match H1 kUriTable (visible ASCII 0x21..0x7E only).
    for (const auto b : kBytes) {
        char path_buf[4] = {'/', 'a', h2_sec_char(b), 'b'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {path_buf, 4}},
        };
        const bool ok = h2_headers_to_request(hs, 4, &req);
        const bool expect_ok = (b.value() >= 0x21 && b.value() <= 0x7e);
        CHECK_EQ(ok, expect_ok);
    }

    // 2. Regular header value bytes — HTAB, SP..0x7E, obs-text (0x80..0xFF).
    // Rejects NUL, CR, LF, all other C0 controls, and DEL (0x7F).
    for (const auto b : kBytes) {
        char val_buf[3] = {'a', h2_sec_char(b), 'b'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":path", 5}, {"/", 1}},
            {{"x-val", 5}, {val_buf, 3}},
        };
        const bool ok = h2_headers_to_request(hs, 3, &req);
        const bool expect_ok = (b.value() == '\t') || (b.value() >= 0x20 && b.value() != 0x7f);
        CHECK_EQ(ok, expect_ok);
    }

    // Leading/trailing SP or HTAB in H2 field values must be rejected (RFC 9113 §8.2.1).
    const char* kBadEdgeWs[] = {" v", "\tv", "v ", "v\t", " ", "\t"};
    for (const char* bad : kBadEdgeWs) {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":path", 5}, {"/", 1}},
            {{"x-ws", 4}, {bad, h2_sec_len_i64(strlen(bad))}},
        };
        CHECK_FALSE(h2_headers_to_request(hs, 3, &req));
    }

    // 3. Regular header name bytes — lowercase RFC token chars only.
    for (const auto b : kBytes) {
        char name_buf[4] = {'x', '-', h2_sec_char(b), 'a'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":path", 5}, {"/", 1}},
            {{name_buf, 4}, {"ok", 2}},
        };
        const bool ok = h2_headers_to_request(hs, 3, &req);
        const bool is_lower_tchar =
            is_http_tchar(b.to<u8>()) && !(b.value() >= 'A' && b.value() <= 'Z');
        CHECK_EQ(ok, is_lower_tchar);
    }

    // 4. :scheme bytes — RFC 3986 ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
    for (const auto b : kBytes) {
        char scheme_buf[3] = {'h', h2_sec_char(b), 'p'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {scheme_buf, 3}},
            {{":path", 5}, {"/", 1}},
        };
        const bool ok = h2_headers_to_request(hs, 3, &req);
        const i64 v = b.value();
        const bool expect_ok = (v >= 'a' && v <= 'z') || (v >= 'A' && v <= 'Z') ||
                               (v >= '0' && v <= '9') || v == '+' || v == '-' || v == '.';
        CHECK_EQ(ok, expect_ok);
    }
    // Empty or non-alpha-start :scheme must fail.
    const char* kBadSchemes[] = {"", "1http", "+http", "-http", ".http"};
    for (const char* bad : kBadSchemes) {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {bad, h2_sec_len_i64(strlen(bad))}},
            {{":path", 5}, {"/", 1}},
        };
        CHECK_FALSE(h2_headers_to_request(hs, 3, &req));
    }

    // 5. :authority syntax — rejects spaces, userinfo '@', '/', '?', '#', '\\', CTL, bad port.
    const char* kBadAuthorities[] = {
        "user@example.com",
        "example.com/admin",
        "example.com?q=1",
        "example.com#frag",
        "example.com\\evil",
        "example.com evil.com",
        "example.com:99999",
        "example.com:",
        "example.com:abc",
        "*.example.com",
        "[::1",
        "example.com\t",
    };
    for (const char* bad : kBadAuthorities) {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {bad, h2_sec_len_i64(strlen(bad))}},
            {{":path", 5}, {"/", 1}},
        };
        CHECK_FALSE(h2_headers_to_request(hs, 4, &req));
        CHECK_FALSE(h2_proxy_request_forwardable(hs, 4));
    }
}

TEST(h2_parser_security, target_form_and_h1_h2_canonicalization_equivalence) {
    ParsedRequest h2_req;

    // Non-origin-form targets for GET/POST must be rejected (no raw "api" or absolute-form).
    const char* kBadPaths[] = {"", "api", "http://evil.com/api", "*", "/a HTTP/1.1"};
    for (const char* bad : kBadPaths) {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {bad, h2_sec_len_i64(strlen(bad))}},
        };
        CHECK_FALSE(h2_headers_to_request(hs, 4, &h2_req));
    }

    // OPTIONS * is valid in both H1 and H2, with identical null path_canon.
    {
        hpack::Header hs[] = {
            {{":method", 7}, {"OPTIONS", 7}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"*", 1}},
        };
        REQUIRE(h2_headers_to_request(hs, 4, &h2_req));
        CHECK(h2_req.path.eq(Str{"*", 1}));
        CHECK(h2_req.path_canon.ptr == nullptr);
        CHECK_EQ(h2_req.path_canon.len.value(), 0);

        HttpParser h1_parser;
        ParsedRequest h1_req;
        const char* raw = "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n";
        REQUIRE_EQ(
            h1_parser.parse(reinterpret_cast<const u8*>(raw), h2_sec_len_i64(strlen(raw)), &h1_req),
            ParseStatus::Complete);
        CHECK(h1_req.path.eq(h2_req.path));
        CHECK(h1_req.path_canon.ptr == nullptr);
    }

    // H1 and H2 must produce identical path_canon and RouteConfig matches on all paths,
    // including leading multi-slashes ("//api", "///api///").
    RouteConfig config;
    REQUIRE(config.add_static("/api", 'G', 200));
    REQUIRE(config.add_static("/api/v1", 'G', 201));

    const char* kPaths[] = {
        "/",
        "//",
        "///",
        "/api",
        "//api",
        "///api///",
        "/api/v1/",
        "//api/v1?x=1",
        "/api//v1",
        "/a/../b",
        "/%2e%2e/admin",
    };
    for (const char* path : kPaths) {
        const i64 path_len = h2_sec_len_i64(strlen(path));
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {path, path_len}},
        };
        REQUIRE(h2_headers_to_request(hs, 4, &h2_req));

        char raw_h1[256];
        const int n =
            snprintf(raw_h1, sizeof(raw_h1), "GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n", path);
        REQUIRE(n > 0);
        HttpParser h1_parser;
        ParsedRequest h1_req;
        REQUIRE_EQ(h1_parser.parse(reinterpret_cast<const u8*>(raw_h1), n, &h1_req),
                   ParseStatus::Complete);

        CHECK(h1_req.path.eq(h2_req.path));
        CHECK_EQ(h1_req.path_canon.ptr != nullptr, h2_req.path_canon.ptr != nullptr);
        CHECK(h1_req.path_canon.eq(h2_req.path_canon));
        const RouteEntry* h1_route = config.match_canonical(h1_req.path_canon, kRouteMethodGet);
        const RouteEntry* h2_route = config.match_canonical(h2_req.path_canon, kRouteMethodGet);
        CHECK_EQ(h1_route, h2_route);
    }
}

TEST(h2_parser_security, h2_to_h1_synthesis_strict_round_trip_invariant) {
    struct Case {
        hpack::Header headers[8];
        i64 count;
    };
    const Case kCases[] = {
        {{{{":method", 7}, {"GET", 3}},
          {{":scheme", 7}, {"https", 5}},
          {{":authority", 10}, {"example.com:8443", 16}},
          {{":path", 5}, {"//api/v1?a=1&b=2", 16}},
          {{"host", 4}, {"EXAMPLE.COM:8443", 16}},
          {{"cookie", 6}, {"a=1", 3}},
          {{"cookie", 6}, {"b=2", 3}},
          {{"te", 2}, {"trailers", 8}}},
         8},
        {{{{":method", 7}, {"POST", 4}},
          {{":scheme", 7}, {"http", 4}},
          {{":authority", 10}, {"[::1]:8080", 10}},
          {{":path", 5}, {"/submit", 7}},
          {{"content-length", 14}, {"42", 2}},
          {{"x-trace", 7}, {"abc\t123", 7}}},
         6},
        {{{{":method", 7}, {"OPTIONS", 7}},
          {{":scheme", 7}, {"https", 5}},
          {{":authority", 10}, {"api.example.com", 15}},
          {{":path", 5}, {"*", 1}}},
         4},
    };

    for (const auto& tc : kCases) {
        ParsedRequest h2_req;
        REQUIRE(h2_headers_to_request(tc.headers, tc.count, &h2_req));
        REQUIRE(h2_proxy_request_forwardable(tc.headers, tc.count));

        u8 synth[2048];
        const i64 synth_len = h2_synth_h1_request(tc.headers, tc.count, synth, sizeof(synth));
        REQUIRE(synth_len > 0);

        HttpParser h1_parser;
        ParsedRequest h1_req;
        REQUIRE_EQ(h1_parser.parse(synth, synth_len, &h1_req), ParseStatus::Complete);
        CHECK_EQ(range_int{h1_parser.header_end}.value(), synth_len);
        CHECK(h1_req.method == h2_req.method);
        CHECK(h1_req.path.eq(h2_req.path));
        CHECK_EQ(h1_req.path_canon.ptr != nullptr, h2_req.path_canon.ptr != nullptr);
        if (h2_req.path_canon.ptr) CHECK(h1_req.path_canon.eq(h2_req.path_canon));
        CHECK_EQ(h1_req.has_content_length, h2_req.has_content_length);
        CHECK_EQ(h1_req.content_length, h2_req.content_length);
    }
}

TEST(h2_parser_security, authority_and_host_smuggling_matrix) {
    ParsedRequest req;
    // Port mismatch between :authority and host must be rejected.
    hpack::Header port_mismatch[] = {
        {{":method", 7}, {"GET", 3}},
        {{":scheme", 7}, {"https", 5}},
        {{":authority", 10}, {"example.com:8080", 16}},
        {{":path", 5}, {"/", 1}},
        {{"host", 4}, {"example.com:9090", 16}},
    };
    CHECK_FALSE(h2_headers_to_request(port_mismatch, 5, &req));
    CHECK_FALSE(h2_proxy_request_forwardable(port_mismatch, 5));

    // Duplicate regular host alongside :authority must be rejected even if values match.
    hpack::Header dup_matching_host[] = {
        {{":method", 7}, {"GET", 3}},
        {{":scheme", 7}, {"https", 5}},
        {{":authority", 10}, {"example.com", 11}},
        {{":path", 5}, {"/", 1}},
        {{"host", 4}, {"example.com", 11}},
        {{"host", 4}, {"example.com", 11}},
    };
    CHECK_FALSE(h2_headers_to_request(dup_matching_host, 6, &req));
    CHECK_FALSE(h2_proxy_request_forwardable(dup_matching_host, 6));

    // :path appearing before :method must still validate target form properly.
    hpack::Header path_before_method_bad[] = {
        {{":path", 5}, {"*", 1}},
        {{":method", 7}, {"GET", 3}},
    };
    CHECK_FALSE(h2_headers_to_request(path_before_method_bad, 2, &req));

    hpack::Header path_before_method_options[] = {
        {{":path", 5}, {"*", 1}},
        {{":method", 7}, {"OPTIONS", 7}},
    };
    CHECK(h2_headers_to_request(path_before_method_options, 2, &req));
}

TEST(h2_parser_security, exhaustive_256_byte_matrix_h2_authority) {
    constexpr auto kBytes = checked_index_range<256>::constant<256>();
    ParsedRequest req;

    // 256-byte matrix inside :authority ("ex<B>ample.com"): every control byte,
    // space, '@', '/', '?', '#', '\\', '*', '[', ']', non-ASCII, and invalid ':'
    // must be rejected by both h2_headers_to_request and h2_proxy_request_forwardable.
    for (const auto b : kBytes) {
        char auth_buf[12] = {'e', 'x', h2_sec_char(b), 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {auth_buf, 12}},
            {{":path", 5}, {"/", 1}},
        };
        const bool ok_parse = h2_headers_to_request(hs, 4, &req);
        const bool ok_fwd = h2_proxy_request_forwardable(hs, 4);
        CHECK_EQ(ok_parse, ok_fwd);

        const i64 v = b.value();
        const bool allowed_reg_name =
            (v >= 'a' && v <= 'z') || (v >= 'A' && v <= 'Z') || (v >= '0' && v <= '9') ||
            v == '-' || v == '.' || v == '_' || v == '~' || v == '!' || v == '$' || v == '&' ||
            v == '\'' || v == '(' || v == ')' || v == '+' || v == ',' || v == ';' || v == '=';
        CHECK_EQ(ok_parse, allowed_reg_name);
    }

    // 256-byte matrix at the start of :authority ("<B>example.com"): must never admit
    // leading control, space, '@', '/', '[', '*', ':', or non-ASCII bytes.
    for (const auto b : kBytes) {
        char auth_buf[12] = {h2_sec_char(b), 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {auth_buf, 12}},
            {{":path", 5}, {"/", 1}},
        };
        const bool ok_parse = h2_headers_to_request(hs, 4, &req);
        const bool ok_fwd = h2_proxy_request_forwardable(hs, 4);
        CHECK_EQ(ok_parse, ok_fwd);

        const i64 v = b.value();
        const bool allowed_reg_name =
            (v >= 'a' && v <= 'z') || (v >= 'A' && v <= 'Z') || (v >= '0' && v <= '9') ||
            v == '-' || v == '.' || v == '_' || v == '~' || v == '!' || v == '$' || v == '&' ||
            v == '\'' || v == '(' || v == ')' || v == '+' || v == ',' || v == ';' || v == '=';
        CHECK_EQ(ok_parse, allowed_reg_name);
    }
}

TEST(h2_parser_security, binary_frame_and_hpack_adversarial_corpus) {
    // 1. PADDED HEADERS where pad_length >= payload length -> connection close (PROTOCOL_ERROR).
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 bad_pad[] = {5, 0x82};  // pad_len=5 >= remaining payload (1 byte)
        u8 frame[64];
        const i64 flen = put_frame(frame,
                                   Http2FrameType::Headers,
                                   http2_flag::kEndHeaders | http2_flag::kPadded,
                                   1,
                                   bad_pad,
                                   sizeof(bad_pad));
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        CHECK_EQ(cap.headers_calls, 0u);
    }

    // 2. HEADERS with PRIORITY self-dependency (stream 1 depends on stream 1) -> rejected.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 self_dep[] = {0x00, 0x00, 0x00, 0x01, 16, 0x82, 0x84, 0x86};
        u8 frame[64];
        const i64 flen = put_frame(frame,
                                   Http2FrameType::Headers,
                                   http2_flag::kEndHeaders | http2_flag::kPriority,
                                   1,
                                   self_dep,
                                   sizeof(self_dep));
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close ||
              has_frame(out, h2_sec_frame_len(out_len), Http2FrameType::RstStream, 0, 0));
        CHECK_EQ(cap.headers_calls, 0u);
    }

    // 2b. Standalone PRIORITY frame: stream 0, wrong length, and self-dependency -> rejected.
    {
        const u8 prio_self[] = {0x80, 0x00, 0x00, 0x01, 16};  // E=1, dep=1 on stream 1
        const u8 prio_zero_dep[] = {0x00, 0x00, 0x00, 0x00, 16};
        const u8 prio_short[] = {0x00, 0x00, 0x00, 0x00};  // length 4 != 5
        struct PrioCase {
            decltype(kClientPrefaceLen) sid;
            const u8* payload;
            decltype(kClientPrefaceLen) len;
        };
        const PrioCase kPrioCases[] = {
            {0, prio_zero_dep, sizeof(prio_zero_dep)},
            {1, prio_short, sizeof(prio_short)},
            {1, prio_self, sizeof(prio_self)},
        };
        for (const auto& tc : kPrioCases) {
            Http2Conn c;
            Capture cap;
            setup(c, cap);
            u8 frame[64];
            const i64 flen =
                put_frame(frame, Http2FrameType::Priority, 0, tc.sid, tc.payload, tc.len);
            u8 wire[128];
            const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
            u8 out[256];
            i64 out_len = 0;
            const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
            CHECK(res.close);
        }
    }

    // 3. HEADERS (without END_HEADERS) followed by non-CONTINUATION (PING) -> PROTOCOL_ERROR.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 frames[128];
        range_int<0, sizeof(frames) + 1> pos;
        range_int<0, sizeof(frames) + 1> step;
        const u8 frag[] = {0x82};
        REQUIRE(step.try_set(
            put_frame(frames + pos.index(), Http2FrameType::Headers, 0, 1, frag, sizeof(frag))));
        REQUIRE(pos.try_set((pos + step).value()));
        const u8 ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        REQUIRE(step.try_set(
            put_frame(frames + pos.index(), Http2FrameType::Ping, 0, 0, ping, sizeof(ping))));
        REQUIRE(pos.try_set((pos + step).value()));
        u8 wire[256];
        const i64 wlen = with_preface(wire, frames, h2_sec_frame_len(pos.value()));
        u8 out[256];
        i64 out_len = 0;
        const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        CHECK_EQ(cap.headers_calls, 0u);
    }

    // 4. HEADERS + CONTINUATION smuggling an invalid :path (containing space) across frames.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 hblock[128];
        range_int<0, sizeof(hblock) + 1> hlen;
        range_int<0, sizeof(hblock) + 1> hstep;
        REQUIRE(hstep.try_set(
            hpack::encode_header(hblock + hlen.index(), lit_str(":method"), lit_str("GET"))));
        REQUIRE(hlen.try_set((hlen + hstep).value()));
        REQUIRE(hstep.try_set(
            hpack::encode_header(hblock + hlen.index(), lit_str(":scheme"), lit_str("https"))));
        REQUIRE(hlen.try_set((hlen + hstep).value()));
        REQUIRE(hstep.try_set(hpack::encode_header(
            hblock + hlen.index(), lit_str(":authority"), lit_str("example.com"))));
        REQUIRE(hlen.try_set((hlen + hstep).value()));
        REQUIRE(hstep.try_set(
            hpack::encode_header(hblock + hlen.index(), lit_str(":path"), lit_str("/a HTTP/1.1"))));
        REQUIRE(hlen.try_set((hlen + hstep).value()));
        const auto split = hlen.divided_by<2>();
        range_int<0, sizeof(hblock) + 1> tail_len;
        REQUIRE(tail_len.try_set((hlen - split).value()));

        u8 frames[256];
        range_int<0, sizeof(frames) + 1> pos;
        range_int<0, sizeof(frames) + 1> fstep;
        REQUIRE(fstep.try_set(put_frame(frames + pos.index(),
                                        Http2FrameType::Headers,
                                        0,
                                        1,
                                        hblock,
                                        h2_sec_frame_len(split.value()))));
        REQUIRE(pos.try_set((pos + fstep).value()));
        REQUIRE(fstep.try_set(put_frame(frames + pos.index(),
                                        Http2FrameType::Continuation,
                                        http2_flag::kEndHeaders,
                                        1,
                                        hblock + split.index(),
                                        h2_sec_frame_len(tail_len.value()))));
        REQUIRE(pos.try_set((pos + fstep).value()));
        u8 wire[384];
        const i64 wlen = with_preface(wire, frames, h2_sec_frame_len(pos.value()));
        u8 out[256];
        i64 out_len = 0;
        const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
        CHECK_FALSE(res.close);
        REQUIRE_EQ(cap.headers_calls, 1u);
        REQUIRE_EQ(cap.nh, 4);
        checked_index_range<4> captured_slots;
        REQUIRE(decltype(captured_slots)::try_make(cap.nh, &captured_slots));
        hpack::Header captured[4];
        for (const auto i : captured_slots) {
            i.at(captured) = {{i.at(cap.names), i.at(cap.nlen)}, {i.at(cap.vals), i.at(cap.vlen)}};
        }
        // Decoded header block must be rejected by h2_headers_to_request (space in :path).
        ParsedRequest parsed;
        CHECK_FALSE(h2_headers_to_request(captured, cap.nh, &parsed));
    }

    // 5. HPACK adversarial decoding: VarInt overflow, bad Huffman EOS/padding,
    // illegal Dynamic Table Size Update, out-of-range indices, and HPACK Bomb.
    {
        // VarInt overflow (>32-bit) and excessive continuation bytes.
        i64 decoded_int = 0;
        const u8 varint_overflow[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
        CHECK_EQ(
            hpack::decode_u32_integer(varint_overflow, sizeof(varint_overflow), 7, &decoded_int),
            0);
        const u8 varint_long[] = {0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01};
        CHECK_EQ(hpack::decode_u32_integer(varint_long, sizeof(varint_long), 7, &decoded_int), 0);

        // Huffman: explicit 30-bit EOS symbol, >7-bit padding, and non-1 padding.
        u8 huff_out[32];
        const u8 huff_eos[] = {0xff, 0xff, 0xff, 0xfc};
        CHECK_EQ(hpack::huffman_decode(huff_out, sizeof(huff_out), huff_eos, sizeof(huff_eos)), -1);
        const u8 huff_pad8[] = {0xff};  // 8 bits of 1-padding (>7 bits)
        CHECK_EQ(hpack::huffman_decode(huff_out, sizeof(huff_out), huff_pad8, sizeof(huff_pad8)),
                 -1);
        const u8 huff_bad_pad[] = {0x00};  // '0' (5 bits 00000) + 3 zero padding bits (must be 111)
        CHECK_EQ(
            hpack::huffman_decode(huff_out, sizeof(huff_out), huff_bad_pad, sizeof(huff_bad_pad)),
            -1);

        // Dynamic table size update exceeding negotiated limit (SETTINGS_HEADER_TABLE_SIZE=64).
        hpack::DynamicTable dyn;
        dyn.init(64);
        u8 scratch[256];
        hpack::Header hdrs[16];
        i64 hcount = 0;
        const u8 oversize_update[] = {0x3f, 0x22};  // size = 31 + 34 = 65 > 64
        CHECK_FALSE(hpack::decode_header_block(dyn,
                                               oversize_update,
                                               sizeof(oversize_update),
                                               scratch,
                                               sizeof(scratch),
                                               hdrs,
                                               16,
                                               &hcount));

        // Dynamic table size update appearing AFTER a header field (RFC 7541 §4.2 violation).
        dyn.init(4096);
        const u8 late_update[] = {0x82, 0x20};  // :method: GET, then size update 0
        CHECK_FALSE(hpack::decode_header_block(
            dyn, late_update, sizeof(late_update), scratch, sizeof(scratch), hdrs, 16, &hcount));

        // Out-of-range indices (index 0 and index 62 when dynamic table is empty).
        const u8 idx0[] = {0x80};
        CHECK_FALSE(hpack::decode_header_block(
            dyn, idx0, sizeof(idx0), scratch, sizeof(scratch), hdrs, 16, &hcount));
        const u8 idx_oob[] = {0xbe};  // 0x80 | 62
        CHECK_FALSE(hpack::decode_header_block(
            dyn, idx_oob, sizeof(idx_oob), scratch, sizeof(scratch), hdrs, 16, &hcount));

        // HPACK Bomb: repeated indexed fields exceeding max_headers or scratch budget must fail
        // closed.
        u8 bomb[128];
        constexpr auto kBombBytes = checked_index_range<sizeof(bomb)>::constant<sizeof(bomb)>();
        for (const auto i : kBombBytes) i.at(bomb) = 0x82;  // 128x ":method: GET"
        CHECK_FALSE(hpack::decode_header_block(
            dyn, bomb, sizeof(bomb), scratch, sizeof(scratch), hdrs, 16, &hcount));
    }

    // 6. h2_synth_h1_request exact capacity boundary (exact fits, -1 fails closed to 0).
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/a", 2}},
            {{"cookie", 6}, {"a=1", 3}},
            {{"cookie", 6}, {"b=2", 3}},
        };
        u8 synth[256];
        const i64 exact = h2_synth_h1_request(hs, 6, synth, sizeof(synth));
        range_int<1> exact_len;
        REQUIRE(exact_len.try_set(exact));
        CHECK_EQ(h2_synth_h1_request(hs, 6, synth, exact_len.value()), exact_len.value());
        CHECK_EQ(h2_synth_h1_request(hs, 6, synth, (exact_len - range_constant<1>()).value()), 0);
    }
}

TEST(h2_parser_security, dos_floods_and_rfc9113_idle_stream_compliance) {
    // 1. CONTINUATION Flood (CVE-2024-27316): 0-byte CONTINUATION frames without END_HEADERS
    // must be bounded by kMaxContinuationFrames -> GOAWAY(ENHANCE_YOUR_CALM).
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 frag[] = {0x82, 0x84, 0x86};
        u8 frame[64];
        const i64 flen = put_frame(frame, Http2FrameType::Headers, 0, 1, frag, sizeof(frag));
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap).close);

        u8 empty_cont[16];
        const i64 clen = put_frame(empty_cont, Http2FrameType::Continuation, 0, 1, nullptr, 0);
        constexpr auto kContLimit = checked_index_range<
            Http2Conn::kMaxContinuationFrames>::constant<Http2Conn::kMaxContinuationFrames>();
        for ([[maybe_unused]] const auto i : kContLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_cont, clen, out, sizeof(out), &out_len, &cap).close);
        }
        out_len = 0;
        const auto res = c.process(empty_cont, clen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
        CHECK_EQ(cap.headers_calls, 0u);
    }

    // Legitimate HEADERS + exact kMaxContinuationFrames (ending with END_HEADERS) succeeds.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 frag[] = {0x82, 0x84, 0x86};
        u8 frame[64];
        const i64 flen = put_frame(frame, Http2FrameType::Headers, 0, 1, frag, sizeof(frag));
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap).close);

        u8 cont[16];
        constexpr auto kContLimit = checked_index_range<
            Http2Conn::kMaxContinuationFrames>::constant<Http2Conn::kMaxContinuationFrames>();
        for (const auto i : kContLimit) {
            const u8 flags =
                ((i + range_constant<1>()).value() == Http2Conn::kMaxContinuationFrames)
                    ? http2_flag::kEndHeaders
                    : u8{0};
            const i64 clen = put_frame(cont, Http2FrameType::Continuation, flags, 1, nullptr, 0);
            out_len = 0;
            CHECK_FALSE(c.process(cont, clen, out, sizeof(out), &out_len, &cap).close);
        }
        CHECK_EQ(cap.headers_calls, 1u);
    }

    // 2. Rapid Reset (CVE-2023-44487): repeated HEADERS + immediate RST_STREAM exceeds
    // kMaxPeerRstStreams -> GOAWAY(ENHANCE_YOUR_CALM).
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 1000).close);

        const u8 req_hdrs[] = {0x82, 0x84, 0x86};
        const u8 cancel[4] = {0, 0, 0, 8};
        bool tripped = false;
        Http2Error goaway_err = Http2Error::NoError;
        constexpr auto kRstCount =
            checked_index_range<Http2Conn::kMaxPeerRstStreams +
                                1>::constant<Http2Conn::kMaxPeerRstStreams + 1>();
        for (const auto i : kRstCount) {
            const auto sid = (i.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
            u8 pair[64];
            const i64 hdr_len = put_frame(pair,
                                          Http2FrameType::Headers,
                                          http2_flag::kEndHeaders,
                                          sid,
                                          req_hdrs,
                                          sizeof(req_hdrs));
            range_int<0, 64> hdr_off;
            REQUIRE(hdr_off.try_set(hdr_len));
            const i64 rst_len =
                put_frame(pair + hdr_off.index(), Http2FrameType::RstStream, 0, sid, cancel, 4);
            range_int<0, 64> rst_sz;
            REQUIRE(rst_sz.try_set(rst_len));
            const auto plen = hdr_off + rst_sz;
            out_len = 0;
            const auto res = c.process(pair, plen.value(), out, sizeof(out), &out_len, &cap, 1000);
            if (i.value() < Http2Conn::kMaxPeerRstStreams) {
                CHECK_FALSE(res.close);
            } else {
                tripped = res.close;
                CHECK(h2_sec_find_goaway_error(out, out_len, &goaway_err));
            }
        }
        CHECK(tripped);
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 3. Empty DATA Frame Flood (CVE-2019-9518): consecutive 0-byte DATA frames without
    // END_STREAM are bounded by kMaxConsecutiveEmptyData; non-empty DATA resets counter.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 req_hdrs[] = {0x83, 0x84, 0x86};  // POST / https
        u8 frame[64];
        const i64 flen = put_frame(
            frame, Http2FrameType::Headers, http2_flag::kEndHeaders, 1, req_hdrs, sizeof(req_hdrs));
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap).close);

        u8 empty_data[16];
        const i64 elen = put_frame(empty_data, Http2FrameType::Data, 0, 1, nullptr, 0);
        constexpr auto kEmptyDataLimit = checked_index_range<
            Http2Conn::kMaxConsecutiveEmptyData>::constant<Http2Conn::kMaxConsecutiveEmptyData>();
        for ([[maybe_unused]] const auto i : kEmptyDataLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, elen, out, sizeof(out), &out_len, &cap).close);
        }
        // Non-empty DATA resets the consecutive counter.
        const u8 one_byte[] = {'a'};
        u8 non_empty[32];
        const i64 nlen = put_frame(non_empty, Http2FrameType::Data, 0, 1, one_byte, 1);
        out_len = 0;
        CHECK_FALSE(c.process(non_empty, nlen, out, sizeof(out), &out_len, &cap).close);

        // Now exceed kMaxConsecutiveEmptyData -> GOAWAY(ENHANCE_YOUR_CALM).
        for ([[maybe_unused]] const auto i : kEmptyDataLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, elen, out, sizeof(out), &out_len, &cap).close);
        }
        out_len = 0;
        const auto res = c.process(empty_data, elen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 4. PING Flood (CVE-2019-9512) and SETTINGS Flood (CVE-2019-9515).
    for (const bool test_ping : {true, false}) {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap).close);

        const u8 ping_payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        u8 ctrl[32];
        const i64 clen = test_ping ? put_frame(ctrl, Http2FrameType::Ping, 0, 0, ping_payload, 8)
                                   : put_frame(ctrl, Http2FrameType::Settings, 0, 0, nullptr, 0);
        constexpr auto kCtrlBurst = checked_index_range<
            Http2Conn::kMaxInboundControlFrames>::constant<Http2Conn::kMaxInboundControlFrames>();
        for ([[maybe_unused]] const auto i : kCtrlBurst) {
            out_len = 0;
            CHECK_FALSE(c.process(ctrl, clen, out, sizeof(out), &out_len, &cap, 1000).close);
        }
        out_len = 0;
        const auto res = c.process(ctrl, clen, out, sizeof(out), &out_len, &cap, 1000);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 5. RFC 9113 idle-stream and error-code compliance: DATA/RST_STREAM/WINDOW_UPDATE on idle
    // streams, RST_STREAM wrong length, PING non-zero stream vs wrong length.
    struct RfcCase {
        Http2FrameType type;
        decltype(kClientPrefaceLen) sid;
        const u8* payload;
        decltype(kClientPrefaceLen) len;
        Http2Error expected;
    };
    const u8 kFour[4] = {0, 0, 0, 1};
    const u8 kThree[3] = {0, 0, 1};
    const u8 kSeven[7] = {1, 2, 3, 4, 5, 6, 7};
    const u8 kEight[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const RfcCase kRfcCases[] = {
        {Http2FrameType::Data, 1, kFour, 4, Http2Error::ProtocolError},
        {Http2FrameType::Data, 2, kFour, 4, Http2Error::ProtocolError},
        {Http2FrameType::RstStream, 1, kFour, 4, Http2Error::ProtocolError},
        {Http2FrameType::RstStream, 2, kFour, 4, Http2Error::ProtocolError},
        {Http2FrameType::RstStream, 1, kThree, 3, Http2Error::FrameSizeError},
        {Http2FrameType::WindowUpdate, 2, kFour, 4, Http2Error::ProtocolError},
        {Http2FrameType::Ping, 1, kEight, 8, Http2Error::ProtocolError},
        {Http2FrameType::Ping, 0, kSeven, 7, Http2Error::FrameSizeError},
    };
    for (const auto& tc : kRfcCases) {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 frame[64];
        const i64 flen = put_frame(frame, tc.type, 0, tc.sid, tc.payload, tc.len);
        u8 wire[128];
        const i64 wlen = with_preface(wire, frame, h2_sec_frame_len(flen));
        u8 out[256];
        i64 out_len = 0;
        const auto res = c.process(wire, wlen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, tc.expected);
    }

    // 6. PRIORITY flood (CVE-2019-9513) and unknown extension frame flood:
    // bounded by kMaxNonProductiveFrames, reset by productive HEADERS.
    for (const bool test_priority : {true, false}) {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap).close);

        const u8 prio_payload[5] = {0, 0, 0, 0, 16};
        u8 frame[32];
        const i64 flen = test_priority
                             ? put_frame(frame, Http2FrameType::Priority, 0, 1, prio_payload, 5)
                             : put_frame(frame, Http2FrameType{0xff}, 0, 0, nullptr, 0);

        constexpr auto kNonProdLimit = checked_index_range<
            Http2Conn::kMaxNonProductiveFrames>::constant<Http2Conn::kMaxNonProductiveFrames>();
        for ([[maybe_unused]] const auto i : kNonProdLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(frame, flen, out, sizeof(out), &out_len, &cap).close);
        }
        // Productive HEADERS resets non_productive_frames.
        const u8 req_hdrs[] = {0x82, 0x84, 0x86};
        u8 hdr_frame[32];
        const i64 hlen = put_frame(hdr_frame,
                                   Http2FrameType::Headers,
                                   http2_flag::kEndHeaders | http2_flag::kEndStream,
                                   1,
                                   req_hdrs,
                                   sizeof(req_hdrs));
        out_len = 0;
        CHECK_FALSE(c.process(hdr_frame, hlen, out, sizeof(out), &out_len, &cap).close);

        // Now exceed kMaxNonProductiveFrames -> GOAWAY(ENHANCE_YOUR_CALM).
        for ([[maybe_unused]] const auto i : kNonProdLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(frame, flen, out, sizeof(out), &out_len, &cap).close);
        }
        out_len = 0;
        const auto res = c.process(frame, flen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }
}

TEST(h2_parser_security, control_frame_token_bucket_allows_keepalives_and_blocks_floods) {
    // 1. Healthy long-lived quiet connection sending 500 periodic keepalive PINGs
    // (1 per second, zero HEADERS/DATA) must stay open and ACK every PING.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 1000).close);

        const u8 ping_payload[8] = {'k', 'e', 'e', 'p', 'a', 'l', 'i', 'v'};
        u8 ping[32];
        const i64 plen = put_frame(ping, Http2FrameType::Ping, 0, 0, ping_payload, 8);
        constexpr auto kKeepaliveCount = checked_index_range<500>::constant<500>();
        for (const auto i : kKeepaliveCount) {
            const auto now_sec = (range_constant<1000>() + i).value();
            out_len = 0;
            const auto res = c.process(ping, plen, out, sizeof(out), &out_len, &cap, now_sec);
            CHECK_FALSE(res.close);
            Http2FrameHeader fh{};
            REQUIRE_EQ(parse_frame_header(out, out_len, &fh), ParseStatus::Complete);
            CHECK_EQ(fh.type, std::to_underlying(Http2FrameType::Ping));
            CHECK_EQ(fh.flags, http2_flag::kAck);
            CHECK_EQ(fh.length.value(), 8);
        }
    }

    // 2. Exact token-bucket refill + ACKs do not burn budget.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 2000).close);

        const u8 ping_payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        u8 ping[32];
        u8 ping_ack[32];
        u8 settings_ack[16];
        const i64 plen = put_frame(ping, Http2FrameType::Ping, 0, 0, ping_payload, 8);
        const i64 pack_len =
            put_frame(ping_ack, Http2FrameType::Ping, http2_flag::kAck, 0, ping_payload, 8);
        const i64 sack_len =
            put_frame(settings_ack, Http2FrameType::Settings, http2_flag::kAck, 0, nullptr, 0);

        // Exhaust full burst budget at t=2000.
        constexpr auto kBurst = checked_index_range<Http2Conn::kMaxInboundControlFrames>::constant<
            Http2Conn::kMaxInboundControlFrames>();
        for ([[maybe_unused]] const auto i : kBurst) {
            out_len = 0;
            CHECK_FALSE(c.process(ping, plen, out, sizeof(out), &out_len, &cap, 2000).close);
        }
        // PING ACK and SETTINGS ACK must not consume control-frame budget.
        out_len = 0;
        CHECK_FALSE(c.process(ping_ack, pack_len, out, sizeof(out), &out_len, &cap, 2000).close);
        out_len = 0;
        CHECK_FALSE(
            c.process(settings_ack, sack_len, out, sizeof(out), &out_len, &cap, 2000).close);

        // Advance by 1 second (t=2001): exactly kInboundControlRefillPerSec more PINGs succeed.
        constexpr auto kRefill =
            checked_index_range<Http2Conn::kInboundControlRefillPerSec>::constant<
                Http2Conn::kInboundControlRefillPerSec>();
        for ([[maybe_unused]] const auto i : kRefill) {
            out_len = 0;
            CHECK_FALSE(c.process(ping, plen, out, sizeof(out), &out_len, &cap, 2001).close);
        }
        out_len = 0;
        const auto res = c.process(ping, plen, out, sizeof(out), &out_len, &cap, 2001);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 3. Interleaving 1-byte DATA frames cannot bypass the control-frame flood limit.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 req_hdrs[] = {0x83, 0x84, 0x86};  // POST / https
        u8 hdr_frame[64];
        const i64 hlen =
            put_frame(hdr_frame, Http2FrameType::Headers, http2_flag::kEndHeaders, 1, req_hdrs, 3);
        u8 wire[128];
        const i64 wlen = with_preface(wire, hdr_frame, h2_sec_frame_len(hlen));
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap, 3000).close);

        const u8 ping_payload[8] = {9, 8, 7, 6, 5, 4, 3, 2};
        const u8 one_byte[1] = {'x'};
        u8 pair[64];
        const i64 data_len = put_frame(pair, Http2FrameType::Data, 0, 1, one_byte, 1);
        range_int<0, 64> data_off;
        REQUIRE(data_off.try_set(data_len));
        const i64 ping_len =
            put_frame(pair + data_off.index(), Http2FrameType::Ping, 0, 0, ping_payload, 8);
        range_int<0, 64> ping_sz;
        REQUIRE(ping_sz.try_set(ping_len));
        const auto pair_len = data_off + ping_sz;
        constexpr auto kBurst = checked_index_range<Http2Conn::kMaxInboundControlFrames>::constant<
            Http2Conn::kMaxInboundControlFrames>();
        for ([[maybe_unused]] const auto i : kBurst) {
            out_len = 0;
            CHECK_FALSE(
                c.process(pair, pair_len.value(), out, sizeof(out), &out_len, &cap, 3000).close);
        }
        out_len = 0;
        const auto res = c.process(pair, pair_len.value(), out, sizeof(out), &out_len, &cap, 3000);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }
}

TEST(h2_parser_security,
     peer_rst_token_bucket_allows_long_lived_cancellations_and_blocks_rapid_reset) {
    const u8 req_hdrs[] = {0x82, 0x84, 0x86};  // GET / https
    const u8 cancel[4] = {0, 0, 0, 8};         // CANCEL

    // 1. Long-lived connection with steady spaced-out cancellations (>100 total over time)
    // must remain open without triggering ENHANCE_YOUR_CALM.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 1000).close);

        constexpr auto kSteadyResets = checked_index_range<250>::constant<250>();
        for (const auto i : kSteadyResets) {
            const auto sid = (i.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
            const auto now_sec = (range_constant<1000>() + i).value();
            u8 pair[64];
            const i64 hdr_len = put_frame(pair,
                                          Http2FrameType::Headers,
                                          http2_flag::kEndHeaders,
                                          sid,
                                          req_hdrs,
                                          sizeof(req_hdrs));
            range_int<0, 64> hdr_off;
            REQUIRE(hdr_off.try_set(hdr_len));
            const i64 rst_len =
                put_frame(pair + hdr_off.index(), Http2FrameType::RstStream, 0, sid, cancel, 4);
            range_int<0, 64> rst_sz;
            REQUIRE(rst_sz.try_set(rst_len));
            const auto plen = hdr_off + rst_sz;
            out_len = 0;
            CHECK_FALSE(
                c.process(pair, plen.value(), out, sizeof(out), &out_len, &cap, now_sec).close);
        }
        CHECK_EQ(cap.reset_calls, 250u);

        // Subsequent normal request on the same connection still succeeds.
        u8 ok_hdr[32];
        const i64 ok_len = put_frame(ok_hdr,
                                     Http2FrameType::Headers,
                                     http2_flag::kEndHeaders | http2_flag::kEndStream,
                                     501,
                                     req_hdrs,
                                     sizeof(req_hdrs));
        out_len = 0;
        CHECK_FALSE(c.process(ok_hdr, ok_len, out, sizeof(out), &out_len, &cap, 1250).close);
        CHECK_EQ(cap.headers_calls, 251u);
    }

    // 2. Exact per-second refill rate after exhausting the rapid-reset burst budget.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 2000).close);

        constexpr auto kBurst = checked_index_range<Http2Conn::kMaxPeerRstStreams>::constant<
            Http2Conn::kMaxPeerRstStreams>();
        for (const auto i : kBurst) {
            const auto sid = (i.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
            u8 pair[64];
            const i64 hdr_len = put_frame(pair,
                                          Http2FrameType::Headers,
                                          http2_flag::kEndHeaders,
                                          sid,
                                          req_hdrs,
                                          sizeof(req_hdrs));
            range_int<0, 64> hdr_off;
            REQUIRE(hdr_off.try_set(hdr_len));
            const i64 rst_len =
                put_frame(pair + hdr_off.index(), Http2FrameType::RstStream, 0, sid, cancel, 4);
            range_int<0, 64> rst_sz;
            REQUIRE(rst_sz.try_set(rst_len));
            const auto plen = hdr_off + rst_sz;
            out_len = 0;
            CHECK_FALSE(
                c.process(pair, plen.value(), out, sizeof(out), &out_len, &cap, 2000).close);
        }

        // Advance 1 second (t=2001): exactly kPeerRstRefillPerSec more resets succeed.
        constexpr auto kRefill = checked_index_range<Http2Conn::kPeerRstRefillPerSec>::constant<
            Http2Conn::kPeerRstRefillPerSec>();
        for (const auto i : kRefill) {
            const auto stream_idx = range_constant<Http2Conn::kMaxPeerRstStreams>() + i;
            const auto sid =
                (stream_idx.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
            u8 pair[64];
            const i64 hdr_len = put_frame(pair,
                                          Http2FrameType::Headers,
                                          http2_flag::kEndHeaders,
                                          sid,
                                          req_hdrs,
                                          sizeof(req_hdrs));
            range_int<0, 64> hdr_off;
            REQUIRE(hdr_off.try_set(hdr_len));
            const i64 rst_len =
                put_frame(pair + hdr_off.index(), Http2FrameType::RstStream, 0, sid, cancel, 4);
            range_int<0, 64> rst_sz;
            REQUIRE(rst_sz.try_set(rst_len));
            const auto plen = hdr_off + rst_sz;
            out_len = 0;
            CHECK_FALSE(
                c.process(pair, plen.value(), out, sizeof(out), &out_len, &cap, 2001).close);
        }

        // Next reset in the same second (t=2001) exceeds the bucket -> ENHANCE_YOUR_CALM.
        const auto over_sid =
            ((range_constant<Http2Conn::kMaxPeerRstStreams + Http2Conn::kPeerRstRefillPerSec>())
                 .scaled_by<2>() +
             range_constant<1>())
                .to<Http2WireStreamId>();
        u8 over_pair[64];
        const i64 oh_len = put_frame(over_pair,
                                     Http2FrameType::Headers,
                                     http2_flag::kEndHeaders,
                                     over_sid,
                                     req_hdrs,
                                     sizeof(req_hdrs));
        range_int<0, 64> oh_off;
        REQUIRE(oh_off.try_set(oh_len));
        const i64 or_len = put_frame(
            over_pair + oh_off.index(), Http2FrameType::RstStream, 0, over_sid, cancel, 4);
        range_int<0, 64> or_sz;
        REQUIRE(or_sz.try_set(or_len));
        const auto over_len = oh_off + or_sz;
        out_len = 0;
        const auto res =
            c.process(over_pair, over_len.value(), out, sizeof(out), &out_len, &cap, 2001);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 3. Rapid burst (>100 within same second) still trips ENHANCE_YOUR_CALM even when
    // interleaved with non-empty DATA frames and a backward clock jump.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        const u8 post_hdrs[] = {0x83, 0x84, 0x86};  // POST / https
        u8 post_frame[64];
        const i64 post_len = put_frame(
            post_frame, Http2FrameType::Headers, http2_flag::kEndHeaders, 1, post_hdrs, 3);
        u8 init_wire[128];
        const i64 init_len = with_preface(init_wire, post_frame, h2_sec_frame_len(post_len));
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap, 3000).close);

        const u8 one_byte[1] = {'d'};
        constexpr auto kBurst = checked_index_range<Http2Conn::kMaxPeerRstStreams>::constant<
            Http2Conn::kMaxPeerRstStreams>();
        for (const auto i : kBurst) {
            // Stream IDs 3, 5, ..., 201 (stream 1 stays open for interleaved DATA).
            const auto sid = ((i + range_constant<1>()).scaled_by<2>() + range_constant<1>())
                                 .to<Http2WireStreamId>();
            const i64 t_sec = (i.value() < 50) ? 3000 : 2995;  // backward jump must not refill
            u8 batch[96];
            const i64 d_len = put_frame(batch, Http2FrameType::Data, 0, 1, one_byte, 1);
            range_int<0, 96> off1;
            REQUIRE(off1.try_set(d_len));
            const i64 h_len = put_frame(batch + off1.index(),
                                        Http2FrameType::Headers,
                                        http2_flag::kEndHeaders,
                                        sid,
                                        req_hdrs,
                                        sizeof(req_hdrs));
            range_int<0, 96> h_sz;
            REQUIRE(h_sz.try_set(h_len));
            const auto off2 = off1 + h_sz;
            range_int<0, 96> off2_bounded;
            REQUIRE(off2_bounded.try_set(off2.value()));
            const i64 r_len = put_frame(
                batch + off2_bounded.index(), Http2FrameType::RstStream, 0, sid, cancel, 4);
            range_int<0, 96> r_sz;
            REQUIRE(r_sz.try_set(r_len));
            const auto total_len = off2_bounded + r_sz;
            out_len = 0;
            CHECK_FALSE(
                c.process(batch, total_len.value(), out, sizeof(out), &out_len, &cap, t_sec).close);
        }

        const auto over_sid =
            ((range_constant<Http2Conn::kMaxPeerRstStreams + 1>()).scaled_by<2>() +
             range_constant<1>())
                .to<Http2WireStreamId>();
        u8 over_pair[64];
        const i64 oh_len = put_frame(over_pair,
                                     Http2FrameType::Headers,
                                     http2_flag::kEndHeaders,
                                     over_sid,
                                     req_hdrs,
                                     sizeof(req_hdrs));
        range_int<0, 64> oh_off;
        REQUIRE(oh_off.try_set(oh_len));
        const i64 or_len = put_frame(
            over_pair + oh_off.index(), Http2FrameType::RstStream, 0, over_sid, cancel, 4);
        range_int<0, 64> or_sz;
        REQUIRE(or_sz.try_set(or_len));
        const auto over_len = oh_off + or_sz;
        out_len = 0;
        const auto res =
            c.process(over_pair, over_len.value(), out, sizeof(out), &out_len, &cap, 2995);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }
}

TEST(h2_parser_security, empty_data_streak_resets_on_productive_headers_and_trailers) {
    const u8 post_hdrs[] = {0x83, 0x84, 0x86};  // POST / https
    const u8 get_hdrs[] = {0x82, 0x84, 0x86};   // GET / https
    // HPACK literal without indexing: x-trailer: ok (14 bytes).
    const u8 trailer_hdrs[] = {
        0x00, 0x09, 'x', '-', 't', 'r', 'a', 'i', 'l', 'e', 'r', 0x02, 'o', 'k'};

    // 1. 48 valid requests on one connection, each sending HEADERS (no END_STREAM) +
    // an empty non-final DATA frame + trailing HEADERS(END_STREAM) (alternating single-frame
    // HEADERS and fragmented HEADERS + CONTINUATION), must all succeed without ENHANCE_YOUR_CALM.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        c.on_trailers = on_headers;
        u8 init_wire[64];
        const i64 init_len = with_preface(init_wire, nullptr, 0);
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(init_wire, init_len, out, sizeof(out), &out_len, &cap).close);

        constexpr auto kRequests = checked_index_range<48>::constant<48>();
        for (const auto i : kRequests) {
            const auto sid = (i.scaled_by<2>() + range_constant<1>()).to<Http2WireStreamId>();
            u8 hdr_frame[32];
            const i64 hlen = put_frame(hdr_frame,
                                       Http2FrameType::Headers,
                                       http2_flag::kEndHeaders,
                                       sid,
                                       post_hdrs,
                                       sizeof(post_hdrs));
            out_len = 0;
            CHECK_FALSE(c.process(hdr_frame, hlen, out, sizeof(out), &out_len, &cap).close);
            CHECK_EQ(c.empty_data_frames, 0);

            u8 empty_data[16];
            const i64 dlen = put_frame(empty_data, Http2FrameType::Data, 0, sid, nullptr, 0);
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, dlen, out, sizeof(out), &out_len, &cap).close);
            CHECK_EQ(c.empty_data_frames, 1);

            if ((i.value() & 1) == 0) {
                u8 trl_frame[64];
                const i64 tlen = put_frame(trl_frame,
                                           Http2FrameType::Headers,
                                           http2_flag::kEndHeaders | http2_flag::kEndStream,
                                           sid,
                                           trailer_hdrs,
                                           sizeof(trailer_hdrs));
                out_len = 0;
                CHECK_FALSE(c.process(trl_frame, tlen, out, sizeof(out), &out_len, &cap).close);
            } else {
                u8 trl_pair[64];
                const i64 part1 = put_frame(trl_pair,
                                            Http2FrameType::Headers,
                                            http2_flag::kEndStream,
                                            sid,
                                            trailer_hdrs,
                                            4);
                range_int<0, 64> off1;
                REQUIRE(off1.try_set(part1));
                const i64 part2 = put_frame(trl_pair + off1.index(),
                                            Http2FrameType::Continuation,
                                            http2_flag::kEndHeaders,
                                            sid,
                                            trailer_hdrs + 4,
                                            10);
                range_int<0, 64> sz2;
                REQUIRE(sz2.try_set(part2));
                const auto total_len = off1 + sz2;
                out_len = 0;
                CHECK_FALSE(
                    c.process(trl_pair, total_len.value(), out, sizeof(out), &out_len, &cap).close);
            }
            CHECK_EQ(c.empty_data_frames, 0);
        }
        CHECK_EQ(cap.headers_calls, 96u);
        CHECK_EQ(cap.data_calls, 48u);
        CHECK_EQ(cap.reset_calls, 0u);
    }

    // 2. Productive HEADERS resets empty_data_frames, while 33 consecutive empty non-final
    // DATA frames with no intervening productive headers/trailers/bytes/END_STREAM still trip
    // GOAWAY(ENHANCE_YOUR_CALM) — even if a malformed (non-END_STREAM) trailer is attempted.
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 req1[32];
        const i64 r1len = put_frame(req1,
                                    Http2FrameType::Headers,
                                    http2_flag::kEndHeaders,
                                    1,
                                    post_hdrs,
                                    sizeof(post_hdrs));
        u8 wire[128];
        const i64 wlen = with_preface(wire, req1, h2_sec_frame_len(r1len));
        u8 out[512];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap).close);

        u8 empty_data[16];
        const i64 elen = put_frame(empty_data, Http2FrameType::Data, 0, 1, nullptr, 0);
        constexpr auto kEmptyLimit = checked_index_range<
            Http2Conn::kMaxConsecutiveEmptyData>::constant<Http2Conn::kMaxConsecutiveEmptyData>();
        for ([[maybe_unused]] const auto i : kEmptyLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, elen, out, sizeof(out), &out_len, &cap).close);
        }
        CHECK_EQ(c.empty_data_frames, Http2Conn::kMaxConsecutiveEmptyData);

        // Productive HEADERS on a new stream resets the streak.
        u8 req3[32];
        const i64 r3len = put_frame(req3,
                                    Http2FrameType::Headers,
                                    http2_flag::kEndHeaders,
                                    3,
                                    post_hdrs,
                                    sizeof(post_hdrs));
        out_len = 0;
        CHECK_FALSE(c.process(req3, r3len, out, sizeof(out), &out_len, &cap).close);
        CHECK_EQ(c.empty_data_frames, 0);

        // Accumulate 32 consecutive empty non-final DATA frames again.
        for ([[maybe_unused]] const auto i : kEmptyLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, elen, out, sizeof(out), &out_len, &cap).close);
        }
        CHECK_EQ(c.empty_data_frames, Http2Conn::kMaxConsecutiveEmptyData);

        // A rejected malformed trailer (missing END_STREAM) must NOT reset empty_data_frames.
        u8 bad_trl[64];
        const i64 btlen = put_frame(bad_trl,
                                    Http2FrameType::Headers,
                                    http2_flag::kEndHeaders,
                                    3,
                                    trailer_hdrs,
                                    sizeof(trailer_hdrs));
        out_len = 0;
        CHECK_FALSE(c.process(bad_trl, btlen, out, sizeof(out), &out_len, &cap).close);
        CHECK_EQ(cap.reset_calls, 1u);
        CHECK_EQ(c.empty_data_frames, Http2Conn::kMaxConsecutiveEmptyData);

        // 33rd consecutive empty non-final DATA frame trips GOAWAY(ENHANCE_YOUR_CALM).
        out_len = 0;
        const auto res = c.process(empty_data, elen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }

    // 3. Pure 33 consecutive empty non-final DATA frames on a fresh connection (no intervening
    // productive headers/trailers/bytes/END_STREAM) trip GOAWAY(ENHANCE_YOUR_CALM).
    {
        Http2Conn c;
        Capture cap;
        setup(c, cap);
        u8 req1[32];
        const i64 r1len = put_frame(
            req1, Http2FrameType::Headers, http2_flag::kEndHeaders, 1, get_hdrs, sizeof(get_hdrs));
        u8 wire[128];
        const i64 wlen = with_preface(wire, req1, h2_sec_frame_len(r1len));
        u8 out[256];
        i64 out_len = 0;
        REQUIRE_FALSE(c.process(wire, wlen, out, sizeof(out), &out_len, &cap).close);

        u8 empty_data[16];
        const i64 elen = put_frame(empty_data, Http2FrameType::Data, 0, 1, nullptr, 0);
        constexpr auto kEmptyLimit = checked_index_range<
            Http2Conn::kMaxConsecutiveEmptyData>::constant<Http2Conn::kMaxConsecutiveEmptyData>();
        for ([[maybe_unused]] const auto i : kEmptyLimit) {
            out_len = 0;
            CHECK_FALSE(c.process(empty_data, elen, out, sizeof(out), &out_len, &cap).close);
        }
        out_len = 0;
        const auto res = c.process(empty_data, elen, out, sizeof(out), &out_len, &cap);
        CHECK(res.close);
        Http2Error goaway_err = Http2Error::NoError;
        REQUIRE(h2_sec_find_goaway_error(out, out_len, &goaway_err));
        CHECK_EQ(goaway_err, Http2Error::EnhanceYourCalm);
    }
}

TEST(h2_parser_security, h2_to_h1_downgrade_seam_and_hop_by_hop_smuggling) {
    ParsedRequest req;

    // 1. All RFC 9113 §8.2.2 forbidden hop-by-hop headers and non-trailers TE must be rejected.
    struct BadHeader {
        const char* name;
        const char* value;
    };
    const BadHeader kForbiddenHopByHop[] = {
        {"connection", "close"},
        {"connection", "keep-alive"},
        {"connection", "upgrade"},
        {"keep-alive", "timeout=5"},
        {"proxy-connection", "keep-alive"},
        {"transfer-encoding", "chunked"},
        {"upgrade", "websocket"},
        {"te", "chunked"},
        {"te", "gzip"},
        {"te", "trailers, chunked"},
        {"te", ""},
        {"te", "Trailers"},
    };
    for (const auto& bh : kForbiddenHopByHop) {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/api", 4}},
            {{bh.name, h2_sec_len_i64(strlen(bh.name))},
             {bh.value, h2_sec_len_i64(strlen(bh.value))}},
        };
        CHECK_FALSE(h2_headers_to_request(hs, 5, &req));
    }

    // 2. Interleaved multiple cookie headers + matching case-insensitive host:
    // H2->H1 synthesis must join all cookies into one header and emit exactly one Host header.
    {
        hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"api.example.com:8443", 20}},
            {{":path", 5}, {"/v1/items?k=1", 13}},
            {{"cookie", 6}, {"a=1", 3}},
            {{"x-mid", 5}, {"m1", 2}},
            {{"host", 4}, {"API.EXAMPLE.COM:8443", 20}},
            {{"cookie", 6}, {"b=2", 3}},
            {{"x-tail", 6}, {"t1", 2}},
            {{"cookie", 6}, {"c=3", 3}},
        };
        REQUIRE(h2_headers_to_request(hs, 10, &req));
        REQUIRE(h2_proxy_request_forwardable(hs, 10));

        u8 synth[1024];
        const i64 synth_len = h2_synth_h1_request(hs, 10, synth, sizeof(synth));
        REQUIRE(synth_len > 0);

        HttpParser h1_parser;
        ParsedRequest h1_req;
        REQUIRE_EQ(h1_parser.parse(synth, synth_len, &h1_req), ParseStatus::Complete);
        CHECK_EQ(range_int{h1_parser.header_end}.value(), synth_len);

        range_int<0, kMaxHeaders + 1> host_count{};
        range_int<0, kMaxHeaders + 1> cookie_count{};
        Str joined_cookie{};
        checked_index_range<kMaxHeaders> hdr_range;
        REQUIRE(decltype(hdr_range)::try_make(range_int{h1_req.header_count}.value(), &hdr_range));
        for (const auto i : hdr_range) {
            const auto& h = i.at(h1_req.headers);
            if (h.name.eq(lit_str("host"))) REQUIRE(host_count.try_increment());
            if (h.name.eq(lit_str("cookie"))) {
                REQUIRE(cookie_count.try_increment());
                joined_cookie = h.value;
            }
        }
        CHECK_EQ(host_count.value(), 1);
        CHECK_EQ(cookie_count.value(), 1);
        CHECK(joined_cookie.eq(lit_str("a=1; b=2; c=3")));
    }

    // 3. Proxy forwardability seam: missing :scheme, missing both :authority and host, or empty
    // host must all fail closed before opening an upstream connection.
    {
        hpack::Header no_scheme[] = {
            {{":method", 7}, {"GET", 3}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
        };
        CHECK_FALSE(h2_proxy_request_forwardable(no_scheme, 3));

        hpack::Header no_host[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":path", 5}, {"/", 1}},
        };
        CHECK_FALSE(h2_proxy_request_forwardable(no_host, 3));

        hpack::Header empty_host[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":path", 5}, {"/", 1}},
            {{"host", 4}, {"", 0}},
        };
        CHECK_FALSE(h2_proxy_request_forwardable(empty_host, 4));
    }
}

TEST(parser_callback_gate, h2_every_invalid_header_block_rejected_before_routing_or_upstream) {
    // Structural 1-to-1 equivalence gate (issue #1507):
    // Every HTTP/2 header block that fails Http2AdmissionLedger::try_admit()
    // MUST be rejected by h2_dispatch_request() with HTTP/2 :status 400 and
    // ZERO upstream connects or prepared forwards.
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("backend", 0x7f000001, 9000).has_value());
    REQUIRE(cfg->add_proxy("/", kRouteMethodAny, 0));

    auto verify_rejected = [&](const hpack::Header* headers, i64 nheaders) {
        ParsedRequest req{};
        Str protocol{};
        auto permit = Http2AdmissionLedger::try_admit(headers, nheaders, &req, &protocol);
        if (permit) {
            CHECK(false);
            permit.dismiss();
        }

        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        conn.request_config.set_borrowed(cfg.get());
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        constexpr i64 kResponseCap = 512;
        u8 response[kResponseCap]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, kResponseCap, 0, false};
        h2_dispatch_request(d, 1, headers, nheaders, true);

        CHECK_EQ(loop.connect_calls.value(), 0);
        CHECK_FALSE(h2.pending_prepared_forward);
        REQUIRE_GT(d.resp_len, kFrameHeaderSize);

        Http2FrameHeader fh{};
        REQUIRE_EQ(parse_frame_header(response, d.resp_len, &fh), ParseStatus::Complete);
        CHECK_EQ(fh.type, 1);  // Http2FrameType::Headers
        const auto frame_end = range_constant<kFrameHeaderSize>() + range_int{fh.length};
        REQUIRE_LE(frame_end.value(), d.resp_len);
        hpack::DynamicTable dyn{};
        dyn.init(4096);
        constexpr i64 kDecodedBufCap = 256;
        constexpr i64 kDecodedCap = 16;
        u8 decoded_buf[kDecodedBufCap]{};
        hpack::Header decoded[kDecodedCap]{};
        i64 decoded_count = 0;
        REQUIRE(hpack::decode_header_block(dyn,
                                           response + kFrameHeaderSize,
                                           fh.length.value(),
                                           decoded_buf,
                                           kDecodedBufCap,
                                           decoded,
                                           kDecodedCap,
                                           &decoded_count));
        checked_index_range<kDecodedCap> decoded_range;
        REQUIRE(decltype(decoded_range)::try_make(decoded_count, &decoded_range));
        bool saw_400 = false;
        for (const auto idx : decoded_range) {
            const auto& h = idx.at(decoded);
            if (h.name.eq(lit_str(":status")) && h.value.eq(lit_str("400"))) saw_400 = true;
        }
        CHECK(saw_400);
    };

    // Missing required pseudo-headers
    {
        const hpack::Header hs[] = {{{":method", 7}, {"GET", 3}}};
        verify_rejected(hs, 1);
    }
    {
        const hpack::Header hs[] = {
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
        };
        verify_rejected(hs, 3);
    }
    // Duplicate :method
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":method", 7}, {"POST", 4}},
            {{":scheme", 7}, {"https", 5}},
            {{":path", 5}, {"/", 1}},
        };
        verify_rejected(hs, 4);
    }
    // Uppercase header name
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"X-Upper", 7}, {"1", 1}},
        };
        verify_rejected(hs, 5);
    }
    // Pseudo-header after regular header
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{"x-early", 7}, {"1", 1}},
            {{":scheme", 7}, {"https", 5}},
            {{":path", 5}, {"/", 1}},
        };
        verify_rejected(hs, 4);
    }
    // Forbidden hop-by-hop headers (RFC 9113 §8.2.2)
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"transfer-encoding", 17}, {"chunked", 7}},
        };
        verify_rejected(hs, 5);
    }
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"connection", 10}, {"keep-alive", 10}},
        };
        verify_rejected(hs, 5);
    }
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"te", 2}, {"gzip", 4}},
        };
        verify_rejected(hs, 5);
    }
    // Mismatched :authority and host
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"a.example.com", 13}},
            {{":path", 5}, {"/", 1}},
            {{"host", 4}, {"b.example.com", 13}},
        };
        verify_rejected(hs, 5);
    }
    // CRLF / NUL injection in header value
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"x-inject", 8}, {"ok\r\nEvil: 1", 11}},
        };
        verify_rejected(hs, 5);
    }
    {
        static constexpr char kNulVal[] = "a\0b";
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/", 1}},
            {{"x-nul", 5}, {kNulVal, 3}},
        };
        verify_rejected(hs, 5);
    }
    // Literal URI fragment in :path
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/admin#frag", 11}},
        };
        verify_rejected(hs, 4);
    }
    // Conflicting content-length headers
    {
        const hpack::Header hs[] = {
            {{":method", 7}, {"POST", 4}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/upload", 7}},
            {{"content-length", 14}, {"5", 1}},
            {{"content-length", 14}, {"10", 2}},
        };
        verify_rejected(hs, 6);
    }

    // Positive control: a valid HTTP/2 request mints a permit cleanly.
    {
        const hpack::Header valid[] = {
            {{":method", 7}, {"GET", 3}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"example.com", 11}},
            {{":path", 5}, {"/ok", 3}},
        };
        ParsedRequest ok_req{};
        Str ok_proto{};
        auto ok_permit = Http2AdmissionLedger::try_admit(valid, 4, &ok_req, &ok_proto);
        if (!ok_permit) {
            REQUIRE(false);
            return;
        }
        admit_http2_request_for_dispatch(ok_permit.transfer());
    }
}

TEST(http2_outbound_security, outbound_h2_serializers_enforce_rfc9113_and_ows) {
    hpack::Encoder enc;
    enc.init(4096);
    u8 out[4096];

    // Leading/trailing OWS, CRLF, NUL, DEL, forbidden hop-by-hop, pseudo-headers in response
    // header list, and duplicate content-length must all be refused by http2_write_response.
    const hpack::Header bad_resp_hdrs[] = {
        {{"x-lead-sp", 9}, {" val", 4}},
        {{"x-trail-sp", 10}, {"val ", 4}},
        {{"x-lead-tab", 10}, {"\tval", 4}},
        {{"x-trail-tab", 11}, {"val\t", 4}},
        {{"x-crlf", 6}, {"ok\r\nevil: 1", 11}},
        {{"x-del", 5},
         {"a\x7f"
          "b",
          3}},
        {{":status", 7}, {"200", 3}},
        {{"connection", 10}, {"close", 5}},
        {{"keep-alive", 10}, {"timeout=5", 9}},
        {{"proxy-connection", 16}, {"keep-alive", 10}},
        {{"proxy-authenticate", 18}, {"Basic", 5}},
        {{"proxy-authorization", 19}, {"Basic abc", 9}},
        {{"transfer-encoding", 17}, {"chunked", 7}},
        {{"trailer", 7}, {"x-foo", 5}},
        {{"upgrade", 7}, {"websocket", 9}},
        {{"te", 2}, {"trailers", 8}},
        {{"bad name", 8}, {"ok", 2}},
    };
    for (const auto& h : bad_resp_hdrs) {
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 200, &h, 1, nullptr, 0), 0);
    }

    // NUL in header value rejected.
    {
        static constexpr char kNul[] = "a\0b";
        const hpack::Header h = {{"x-nul", 5}, {kNul, 3}};
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 200, &h, 1, nullptr, 0), 0);
    }

    // Status 101 rejected; 204/1xx with body or content-length rejected; duplicate CL rejected.
    {
        const u8 body[] = {'o', 'k'};
        const hpack::Header cl = {{"content-length", 14}, {"0", 1}};
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 101, nullptr, 0, nullptr, 0), 0);
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 204, nullptr, 0, body, 2), 0);
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 204, &cl, 1, nullptr, 0), 0);
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 100, &cl, 1, nullptr, 0), 0);
        CHECK_EQ(http2_write_head_response_headers(out, sizeof(out), enc, 1, 204, nullptr, 0, 0),
                 0);
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 200, &cl, 1, body, 2), 0);
    }

    // Uppercase field name > 256 bytes rejected.
    {
        char big_upper[260];
        constexpr auto kLen = checked_index_range<260>::constant<260>();
        for (const auto i : kLen) i.at(big_upper) = 'a';
        range_constant<0>().at(big_upper) = 'X';
        const hpack::Header h = {{big_upper, 260}, {"1", 1}};
        CHECK_EQ(http2_write_response(out, sizeof(out), enc, 1, 200, &h, 1, nullptr, 0), 0);
    }

    // http2_write_headers rejects pseudo after regular, unknown pseudo, :status 101,
    // trailer with content-length, leading/trailing OWS, and uppercase regular names.
    {
        const hpack::Header after_reg[] = {{{"x-a", 3}, {"1", 1}}, {{":path", 5}, {"/", 1}}};
        CHECK_EQ(http2_write_headers(out, sizeof(out), 1, after_reg, 2, true), 0);

        const hpack::Header unknown_pseudo[] = {{{":bogus", 6}, {"1", 1}}};
        CHECK_EQ(http2_write_headers(out, sizeof(out), 1, unknown_pseudo, 1, true), 0);

        const hpack::Header status_101[] = {{{":status", 7}, {"101", 3}}};
        CHECK_EQ(http2_write_headers(out, sizeof(out), 1, status_101, 1, false), 0);

        const hpack::Header trailer_cl[] = {{{"content-length", 14}, {"5", 1}}};
        CHECK_EQ(http2_write_headers(out, sizeof(out), 1, trailer_cl, 1, true), 0);

        const hpack::Header resp_te[] = {{{":status", 7}, {"200", 3}},
                                         {{"te", 2}, {"trailers", 8}}};
        CHECK_EQ(http2_write_headers(out, sizeof(out), 1, resp_te, 2, true), 0);
    }

    // Positive controls: valid request with te: trailers, valid response with interior HTAB,
    // and valid gRPC trailer block all succeed.
    {
        const hpack::Header req[] = {
            {{":method", 7}, {"POST", 4}},
            {{":scheme", 7}, {"https", 5}},
            {{":authority", 10}, {"api.example.com:8443", 20}},
            {{":path", 5}, {"/svc/Call", 9}},
            {{"te", 2}, {"trailers", 8}},
        };
        CHECK_GT(http2_write_headers(out, sizeof(out), 1, req, 5, false), 0);

        const hpack::Header ok_hdr = {{"x-ok", 4}, {"a\tb", 3}};
        CHECK_GT(http2_write_response(out, sizeof(out), enc, 1, 200, &ok_hdr, 1, nullptr, 0), 0);

        const hpack::Header ok_trailer = {{"grpc-status", 11}, {"0", 1}};
        CHECK_GT(http2_write_headers(out, sizeof(out), 1, &ok_trailer, 1, true), 0);
    }
}

TEST(http2_outbound_security, client_1xx_flood_capped_and_counts_as_non_productive) {
    // 1. Exactly kMaxInterimResponses (16) 100 Continue frames followed by 200 OK succeeds,
    // and 1xx frames increment non_productive_frames instead of resetting it.
    {
        Http2Conn c{};
        c.init_client();
        REQUIRE(c.open_stream(1));
        Http2Settings settings;
        settings.set_defaults();
        u8 in[4096], out[512];
        i64 n = write_settings_frame(in, settings).value();
        i64 written = 0;
        const hpack::Header h100 = {{":status", 7}, {"100", 3}};
        const hpack::Header h200 = {{":status", 7}, {"200", 3}};
        constexpr auto kSixteen = checked_index_range<Http2Conn::kMaxInterimResponses>::constant<
            Http2Conn::kMaxInterimResponses>();
        for ([[maybe_unused]] const auto i : kSixteen) {
            test::append_test_frame(in, n, http2_write_headers, 1, &h100, 1, false);
        }
        CHECK_FALSE(c.process(in, n, out, sizeof(out), &written).close);
        CHECK_EQ(c.non_productive_frames, Http2Conn::kMaxInterimResponses);

        // Final 200 OK resets non_productive_frames and succeeds.
        u8 fin[128];
        const i64 fn = http2_write_headers(fin, sizeof(fin), 1, &h200, 1, true);
        REQUIRE_GT(fn, 0);
        written = 0;
        CHECK_FALSE(c.process(fin, fn, out, sizeof(out), &written).close);
        CHECK_EQ(c.non_productive_frames, 0);
    }

    // 2. 17th 1xx frame on the same stream triggers GOAWAY(EnhanceYourCalm) and closes.
    {
        Http2Conn c{};
        c.init_client();
        REQUIRE(c.open_stream(1));
        Http2Settings settings;
        settings.set_defaults();
        u8 in[4096], out[512];
        i64 n = write_settings_frame(in, settings).value();
        i64 written = 0;
        const hpack::Header h100 = {{":status", 7}, {"100", 3}};
        constexpr auto kSeventeen =
            checked_index_range<Http2Conn::kMaxInterimResponses +
                                1>::constant<Http2Conn::kMaxInterimResponses + 1>();
        for ([[maybe_unused]] const auto i : kSeventeen) {
            test::append_test_frame(in, n, http2_write_headers, 1, &h100, 1, false);
        }
        const Http2Result r = c.process(in, n, out, sizeof(out), &written);
        CHECK(r.close);
        CHECK(has_frame(out, written, Http2FrameType::Goaway, 0, 0));
    }
}

namespace {
GaugeTable* g_h2_gauge_test_table = nullptr;
void h2_test_release_gauge_hook(i64, u64, u64, i64 slot) {
    if (g_h2_gauge_test_table != nullptr) g_h2_gauge_test_table->release(slot);
}

using NativeRequestLength = u32;  // RUT_32BIT: ABI jit::HandlerFn request-length parameter.
u64 h2_gauge_acquire_status_handler(
    void* conn_ptr, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) {
    auto* conn = reinterpret_cast<Connection*>(conn_ptr);
    if (!g_h2_gauge_test_table || !g_h2_gauge_test_table->try_acquire(0, 1))
        return jit::HandlerResult::make_status(503).pack();
    if (!conn->record_gauge_lease(GaugeLeaseToken{0, 42, 1, 0})) {
        g_h2_gauge_test_table->release(0);
        return jit::HandlerResult::make_status(500).pack();
    }
    return jit::HandlerResult::make_status(200).pack();
}

u64 h2_gauge_acquire_wait_handler(
    void* conn_ptr, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) {
    auto* conn = reinterpret_cast<Connection*>(conn_ptr);
    if (!g_h2_gauge_test_table || !g_h2_gauge_test_table->try_acquire(0, 1))
        return jit::HandlerResult::make_status(503).pack();
    if (!conn->record_gauge_lease(GaugeLeaseToken{0, 42, 1, 0})) {
        g_h2_gauge_test_table->release(0);
        return jit::HandlerResult::make_status(500).pack();
    }
    return jit::HandlerResult::make_yield_payload(1, jit::YieldKind::Timer, 50).pack();
}
}  // namespace

TEST(h2_serving, gauge_leases_release_on_stream_completion_and_reset) {
    GaugeTable table{};
    REQUIRE(table.init(2));
    const GaugeLeaseReleaseFn prev_hook =
        gauge_lease_release_hook().load(std::memory_order_acquire);
    g_h2_gauge_test_table = &table;
    register_gauge_lease_release_hook(&h2_test_release_gauge_hook);
    struct HookRestore {
        GaugeLeaseReleaseFn prev;
        GaugeTable* tbl;
        ~HookRestore() {
            register_gauge_lease_release_hook(prev);
            g_h2_gauge_test_table = nullptr;
            tbl->destroy();
        }
    } restore{prev_hook, &table};

    auto count_slot = [&](i64 slot) {
        i64 v = -1;
        CHECK(table.get(slot, &v));
        return v;
    };

    const u8 synth[] = "GET /g HTTP/1.1\r\nhost: localhost\r\n\r\n";

    // 1. Immediate ReturnStatus releases the lease on stream completion while
    //    the H2 connection remains open and idle.
    {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        RouteEntry route{};
        route.fn = &h2_gauge_acquire_status_handler;
        h2_invoke_emit(d, 1, &route, nullptr, 0, nullptr, synth, sizeof(synth) - 1, false, true);
        CHECK_EQ(conn.gauge_lease_count, 0);
        CHECK_EQ(count_slot(0), 0);
        CHECK(d.resp_len != 0);
    }

    // 2. TimerYield retains the stream-tagged lease; mutation reset and reset
    //    of an unrelated stream leave it intact; RST_STREAM for the owning
    //    stream releases it immediately.
    {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        RouteEntry route{};
        route.fn = &h2_gauge_acquire_wait_handler;
        h2_invoke_emit(d, 1, &route, nullptr, 0, nullptr, synth, sizeof(synth) - 1, false, true);
        CHECK_EQ(h2.async_stream, 1u);
        CHECK_EQ(conn.gauge_lease_count, 1);
        CHECK_EQ(conn.gauge_leases[0].stream_id, 1);
        CHECK_EQ(count_slot(0), 1);

        // An untagged (stream 0) lease is released by h2_reset_request_mutations
        // without touching stream 1's active lease.
        REQUIRE(table.try_acquire(1, 1));
        REQUIRE(conn.record_gauge_lease(GaugeLeaseToken{0, 42, 1, 1, 0}));
        h2_reset_request_mutations(conn);
        CHECK_EQ(conn.gauge_lease_count, 1);
        CHECK_EQ(count_slot(1), 0);
        CHECK_EQ(count_slot(0), 1);

        // RST_STREAM for an unrelated stream must not release stream 1's lease.
        h2_on_reset_dispatch_cb<FakeH2Loop>(&d, h2, 3, Http2Error::Cancel);
        CHECK_EQ(conn.gauge_lease_count, 1);
        CHECK_EQ(count_slot(0), 1);

        // RST_STREAM for owning stream 1 releases its lease immediately.
        h2_on_reset_dispatch_cb<FakeH2Loop>(&d, h2, 1, Http2Error::Cancel);
        CHECK_EQ(h2.async_stream, 0u);
        CHECK_EQ(conn.gauge_lease_count, 0);
        CHECK_EQ(count_slot(0), 0);
    }

    // 3. Parked local gRPC outcome retains the lease until END_STREAM (both
    //    valid completion and content-length mismatch release it).
    for (i64 actual : {3, 1}) {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[512]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        RouteEntry route{};
        route.fn = &h2_gauge_acquire_status_handler;
        ParsedRequest req{};
        req.method = HttpMethod::POST;
        req.has_content_length = true;
        req.content_length = 3;
        req.headers[0] = {{"content-type", 12}, {"application/grpc", 16}, {}};
        req.header_count = 1;
        const u8 grpc_synth[] = "POST /svc HTTP/1.1\r\n\r\n";
        h2_invoke_emit(d,
                       5,
                       &route,
                       nullptr,
                       0,
                       nullptr,
                       grpc_synth,
                       sizeof(grpc_synth) - 1,
                       true,
                       true,
                       false,
                       &req);
        CHECK(h2.pending_local_outcome);
        CHECK_EQ(conn.gauge_lease_count, 1);
        CHECK_EQ(count_slot(0), 1);
        u8 body[4]{};
        h2_on_data_cb<FakeH2Loop>(&d, h2, 5, body, actual, true);
        CHECK_EQ(conn.gauge_lease_count, 0);
        CHECK_EQ(count_slot(0), 0);
    }

    // 4. on_h2_sent final DATA completion releases only the finished outbound
    //    stream's lease.
    {
        Http2Conn h2;
        h2.init();
        h2.nstreams = 1;
        h2.streams[0] = {};
        h2.streams[0].id = 1;
        h2.streams[0].state = Http2StreamState::HalfClosedRemote;
        h2.streams[0].send_window =
            range_constant<kDefaultInitialWindowSize>().to<decltype(h2.streams[0].send_window)>();
        h2.streams[0].recv_window =
            range_constant<kDefaultInitialWindowSize>().to<decltype(h2.streams[0].recv_window)>();
        h2.streams[0].got_headers = true;
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 send_storage[64]{};
        conn.send_buf.bind(send_storage, sizeof(send_storage));
        conn.send_buf.commit(1);
        conn.send_progress = 0;
        h2.outbound_stream = 1;
        h2.outbound_final_staged = true;
        REQUIRE(table.try_acquire(0, 1));
        REQUIRE(table.try_acquire(1, 1));
        REQUIRE(conn.record_gauge_lease(GaugeLeaseToken{0, 42, 1, 0, 1}));
        REQUIRE(conn.record_gauge_lease(GaugeLeaseToken{0, 42, 1, 1, 3}));
        on_h2_sent<FakeH2Loop>(&loop, conn, IoEvent{conn.id, 1, 0, 0, IoEventType::Send, 0});
        CHECK_EQ(h2.outbound_stream, 0u);
        CHECK_EQ(conn.gauge_lease_count, 1);
        CHECK_EQ(conn.gauge_leases[0].stream_id, 3);
        CHECK_EQ(count_slot(0), 0);
        CHECK_EQ(count_slot(1), 1);
        conn.release_gauge_leases_for_stream(3);
        CHECK_EQ(conn.gauge_lease_count, 0);
        CHECK_EQ(count_slot(1), 0);
    }

    // 5. pending_prepared_forward invalid pending_synth_len releases lease.
    {
        Http2Conn h2;
        h2.init();
        Connection conn;
        conn.reset();
        FakeH2Loop loop;
        loop.bind_h2(conn, &h2);
        u8 response[256]{};
        H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
        h2.pending_stream = 7;
        h2.pending_prepared_forward = true;
        h2.pending_synth_len = Http2Conn::kBodySynthCap + 1;
        REQUIRE(table.try_acquire(0, 1));
        REQUIRE(conn.record_gauge_lease(GaugeLeaseToken{0, 42, 1, 0, 7}));
        h2_finish_body(d, 7);
        CHECK_EQ(h2.pending_stream, 0u);
        CHECK_EQ(conn.gauge_lease_count, 0);
        CHECK_EQ(count_slot(0), 0);
    }
}

namespace {
i64 g_h2_gauge_slot1_calls = 0;
u64 h2_gauge_slot1_wait_handler(
    void* conn_ptr, jit::HandlerCtx*, const u8*, NativeRequestLength, void*) {
    test::add_test_count(g_h2_gauge_slot1_calls);
    auto* conn = reinterpret_cast<Connection*>(conn_ptr);
    if (!g_h2_gauge_test_table || !g_h2_gauge_test_table->try_acquire(1, 1))
        return jit::HandlerResult::make_status(503).pack();
    if (!conn->record_gauge_lease(GaugeLeaseToken{0, 42, 1, 1})) {
        g_h2_gauge_test_table->release(1);
        return jit::HandlerResult::make_status(500).pack();
    }
    return jit::HandlerResult::make_yield_payload(1, jit::YieldKind::Timer, 50).pack();
}
}  // namespace

TEST(h2_serving, gauge_resume_coalesced_stream_preserves_distinct_stream_ids) {
    GaugeTable table{};
    REQUIRE(table.init(2));
    const GaugeLeaseReleaseFn prev_hook =
        gauge_lease_release_hook().load(std::memory_order_acquire);
    g_h2_gauge_test_table = &table;
    register_gauge_lease_release_hook(&h2_test_release_gauge_hook);
    struct HookRestore {
        GaugeLeaseReleaseFn prev;
        GaugeTable* tbl;
        ~HookRestore() {
            register_gauge_lease_release_hook(prev);
            g_h2_gauge_test_table = nullptr;
            tbl->destroy();
        }
    } restore{prev_hook, &table};

    auto config = rut::make_mapped<RouteConfig>();
    REQUIRE(config != nullptr);
    REQUIRE_EQ(
        config->add_jit_handler("/wait", kRouteMethodGet, &h2_gauge_slot1_wait_handler, false), 1u);
    PinnedConfigSlot config_slot = PinnedConfigSlot::borrowed(config.get());

    Http2Conn h2;
    h2.init();
    h2.preface_seen = true;
    h2.our_settings_sent = true;
    h2.last_stream_id = 1;
    static constexpr char kGrpcSynth[] =
        "POST /svc HTTP/1.1\r\nhost: x\r\ncontent-type: application/grpc\r\ncontent-length: "
        "4\r\n\r\n";
    const i64 synth_len = sizeof(kGrpcSynth) - 1;
    memcpy(h2.pending_synth, kGrpcSynth, synth_len);
    h2.async_stream = 1;
    h2.async_kind = H2AsyncKind::Timer;
    h2.async_synth_len = synth_len;
    h2.async_request_stream_open = true;
    h2.async_request_has_content_length = true;
    h2.async_request_content_length = 4;

    Connection conn;
    conn.reset();
    FakeH2Loop loop;
    loop.config_ptr = &config_slot;
    loop.bind_h2(conn, &h2);
    conn.pending_handler_fn = &h2_gauge_acquire_status_handler;
    conn.handler_state = 1;
    conn.resume_event_kind = jit::YieldKind::Timer;
    conn.resume_event_result = 0;

    // Encode a coalesced HEADERS frame for stream 3 (GET /wait, END_HEADERS | END_STREAM).
    const hpack::Header hs[] = {
        {{":method", 7}, {"GET", 3}},
        {{":scheme", 7}, {"https", 5}},
        {{":authority", 10}, {"localhost", 9}},
        {{":path", 5}, {"/wait", 5}},
    };
    u8 frame[256]{};
    const i64 frame_len = http2_write_headers(frame, sizeof(frame), 3, hs, 4, /*end_stream=*/true);
    REQUIRE_GT(frame_len, 0);

    u8 recv_storage[512]{};
    u8 send_storage[16384]{};
    conn.recv_buf.bind(recv_storage, sizeof(recv_storage));
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    REQUIRE_EQ(conn.recv_buf.write(frame, frame_len), frame_len);

    // Resuming stream 1 acquires slot 0, parks its local gRPC outcome, and
    // synchronously calls on_h2_data() which dispatches stream 3 acquiring slot 1.
    // Stream 3 cannot suspend while pending_stream == 1, so it releases only its
    // own lease (slot 1); stream 1's lease (slot 0, stream_id 1) stays intact
    // across h2_reset_request_mutations and ~LeaseLifetime().
    g_h2_gauge_slot1_calls = 0;
    h2_resume_jit_handler(&loop, conn);

    CHECK_EQ(g_h2_gauge_slot1_calls, 1);
    REQUIRE_EQ(conn.gauge_lease_count, 1);
    CHECK_EQ(conn.gauge_leases[0].slot, 0);
    CHECK_EQ(conn.gauge_leases[0].stream_id, 1);
    CHECK_EQ(h2.pending_stream, 1u);
    CHECK_EQ(h2.async_stream, 0u);

    i64 v0 = -1;
    i64 v1 = -1;
    CHECK(table.get(0, &v0));
    CHECK(table.get(1, &v1));
    CHECK_EQ(v0, 1);
    CHECK_EQ(v1, 0);

    // tag_gauge_leases_since() must never overwrite an already-tagged stream_id.
    REQUIRE(table.try_acquire(1, 1));
    REQUIRE(conn.record_gauge_lease(GaugeLeaseToken{0, 42, 1, 1, 3}));
    conn.tag_gauge_leases_since(0, 1);
    CHECK_EQ(conn.gauge_leases[0].stream_id, 1);
    CHECK_EQ(conn.gauge_leases[1].stream_id, 3);

    conn.release_gauge_leases_for_stream(3);
    CHECK_EQ(conn.gauge_lease_count, 1);
    CHECK_EQ(conn.gauge_leases[0].stream_id, 1);
    conn.release_gauge_leases_for_stream(1);
    CHECK_EQ(conn.gauge_lease_count, 0);
    CHECK(table.get(0, &v0));
    CHECK(table.get(1, &v1));
    CHECK_EQ(v0, 0);
    CHECK_EQ(v1, 0);
}

TEST(h2_serving, pending_body_limit_uses_pinned_route_before_copy) {
    auto pinned = rut::make_mapped<RouteConfig>();
    auto refreshed = rut::make_mapped<RouteConfig>();
    REQUIRE(pinned->add_static("/limited", kRouteMethodPost, 204));
    REQUIRE(refreshed->add_static("/limited", kRouteMethodPost, 204));
    pinned->routes[0].request_body_limit = 4;
    refreshed->routes[0].request_body_limit = 100;
    Http2Conn h2;
    h2.init();
    Connection conn;
    conn.reset();
    conn.request_config.set_borrowed(refreshed.get());
    FakeH2Loop loop;
    loop.bind_h2(conn, &h2);
    u8 response[1024]{};
    H2Dispatch<FakeH2Loop> d{&loop, &conn, response, sizeof(response), 0, false};
    h2.pending_stream = 1;
    h2.pending_route_config = PinnedConfigSlot::borrowed(pinned.get());
    h2.pending_route_ref = 1;
    h2.pending_buffer_body = true;
    const u8 body[] = {'a', 'b', 'c', 'd', 'e'};
    h2.pending_synth[3] = 0xcc;
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, body, 3, false);
    CHECK_EQ(h2.pending_body_len, 3);
    CHECK_EQ(h2.pending_synth_len, 3);
    h2_on_data_cb<FakeH2Loop>(&d, h2, 1, &body[3], 2, false);
    CHECK_EQ(h2.pending_stream, 0u);
    CHECK(h2.pending_route_config.config_ptr() == nullptr);
    CHECK_EQ(h2.pending_synth[3], 0xcc);
    CHECK_GT(d.resp_len, 0);
    h2.pending_stream = 3;
    h2.pending_route_config = PinnedConfigSlot::borrowed(pinned.get());
    h2.pending_route_ref = 1;
    h2.pending_body_len = INT64_MAX;
    d.resp_len = 0;
    h2_on_data_cb<FakeH2Loop>(&d, h2, 3, body, 1, false);
    CHECK_EQ(h2.pending_stream, 0u);
    CHECK_GT(d.resp_len, 0);
}
