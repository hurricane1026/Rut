#include "mock_backend.h"
#include "rut/common/types.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/io_event.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include "test_helpers.h"

#include <stdio.h>
#include <string.h>

using namespace rut;

static bool parse_response(const char* raw, ParsedResponse* response) {
    HttpResponseParser parser{};
    parser.reset();
    return parser.parse(reinterpret_cast<const u8*>(raw),
                        static_cast<u32>(strlen(raw)),
                        response) == ParseStatus::Complete;
}

TEST(websocket_upgrade_admission, parser_truncated_header_block_is_not_admitted) {
    char raw[4096] = "HTTP/1.1 101 Switching Protocols\r\n";
    u32 length = static_cast<u32>(strlen(raw));
    for (::safecpp::range_int<0, __int128_t{kMaxHeaders} + 2> i; i <= kMaxHeaders; ++i) {
        static constexpr char kFiller[] = "X-Filler: a\r\n";
        memcpy(raw + length, kFiller, sizeof(kFiller) - 1);
        test::add_test_count(length, sizeof(kFiller) - 1);
    }
    static constexpr char kTail[] =
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    memcpy(raw + length, kTail, sizeof(kTail) - 1);
    test::add_test_count(length, sizeof(kTail) - 1);
    HttpResponseParser parser{};
    parser.reset();
    ParsedResponse response{};
    REQUIRE(parser.parse(reinterpret_cast<const u8*>(raw), length, &response) ==
            ParseStatus::Complete);
    CHECK(response.headers_truncated);
    u8 storage[SlicePool::kSliceSize]{};
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    i64 offers_len = 0;
    REQUIRE(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                                 sizeof(kRequest) - 1,
                                 storage,
                                 sizeof(storage),
                                 &offers_len) == WsHandshakeRequestResult::Ready);
    CHECK_FALSE(ws_handshake_response_matches(response, storage, offers_len));
}

TEST(websocket_upgrade_admission, request_requires_exact_comma_list_token) {
    const char* request =
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c, WebSocket\r\n\r\n";
    HttpParser parser{};
    ParsedRequest parsed{};
    parser.reset();
    REQUIRE(parser.parse(reinterpret_cast<const u8*>(request),
                         static_cast<u32>(strlen(request)),
                         &parsed) == ParseStatus::Complete);
    CHECK(parsed.upgrade);
    CHECK(parsed.has_upgrade_header);
    CHECK(parsed.upgrade_is_websocket);

    const char* invalid[] = {
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket/13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c websocket\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket /13\r\n\r\n",
    };
    for (const char* invalid_request : invalid) {
        parser.reset();
        parsed.reset();
        REQUIRE(parser.parse(reinterpret_cast<const u8*>(invalid_request),
                             static_cast<u32>(strlen(invalid_request)),
                             &parsed) == ParseStatus::Complete);
        CHECK(parsed.upgrade);
        CHECK(parsed.has_upgrade_header);
        CHECK_FALSE(parsed.upgrade_is_websocket);
    }
}

TEST(websocket_upgrade_admission, response_value_token_scan_preserves_delimiters_and_suffixes) {
    constexpr Str kToken = lit_str("websocket");
    const auto matches = [&](Str value) {
        return ws_value_has_token(value.ptr, value.len.value(), kToken.ptr, kToken.len.value());
    };
    CHECK(matches(lit_str(" \t, h2c,\tWebSocket/13 , spdy")));
    CHECK(matches(lit_str("h2c \tWEBSOCKET")));
    CHECK(matches(lit_str("websocket/")));
    CHECK_FALSE(matches(lit_str("websocket-plus/13, webs")));
    CHECK_FALSE(matches(lit_str("xwebsocket")));
    CHECK_FALSE(matches(lit_str(" ,\t,")));

    char value[SlicePool::kSliceSize];
    constexpr auto token_offset =
        range_constant<sizeof(value)>() - range_constant<kToken.len.value()>();
    memset(value, ' ', sizeof(value));
    CHECK_FALSE(matches({value, sizeof(value)}));
    memcpy(value + token_offset.index(), kToken.ptr, kToken.len.to_u64());
    CHECK(matches({value, sizeof(value)}));
    CHECK_FALSE(matches({value, sizeof(value) - 1}));
}

TEST(websocket_upgrade_admission, response_value_token_scan_preserves_empty_and_invalid_lengths) {
    CHECK_FALSE(ws_value_has_token(nullptr, 1, "a", 1));
    CHECK_FALSE(ws_value_has_token("a", 1, nullptr, 1));
    CHECK_FALSE(ws_value_has_token("a", -1, "a", 1));
    CHECK_FALSE(ws_value_has_token("a", 1, "a", -1));
    CHECK_FALSE(ws_value_has_token(nullptr, 0, "a", 1));
    CHECK_FALSE(ws_value_has_token(nullptr, 0, nullptr, 0));
    CHECK_FALSE(ws_value_has_token(" ,\t,", 4, "", 0));
    CHECK_FALSE(ws_value_has_token("a/b", 3, "", 0));
    CHECK(ws_value_has_token("/", 1, nullptr, 0));
    CHECK(ws_value_has_token("a, /13", 6, "", 0));
}

TEST(websocket_upgrade_admission, opening_request_uses_rfc_accept_and_canonical_offers) {
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: keep-alive, Upgrade\r\n"
        "Upgrade: h2c/1, WebSocket\r\nUpgrade: spdy/3\r\n"
        "Sec-WebSocket-Key: \tdGhlIHNhbXBsZSBub25jZQ== \t\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, superchat\r\n\r\n";
    u8 storage[SlicePool::kSliceSize]{};
    i64 offers_len = 0;
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               static_cast<u32>(sizeof(kRequest) - 1),
                               storage,
                               sizeof(storage),
                               &offers_len) == WsHandshakeRequestResult::Ready);
    CHECK_EQ(offers_len, 14u);
    CHECK(memcmp(storage, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", 28) == 0);
    CHECK(memcmp(storage + kWsHandshakeAcceptLength, "chat,superchat", 14) == 0);

    ParsedResponse response{};
    REQUIRE(
        parse_response("HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                       "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                       "Sec-WebSocket-Protocol: chat\r\n\r\n",
                       &response));
    CHECK(ws_handshake_response_matches(response, storage, offers_len));
    CHECK_FALSE(ws_handshake_response_matches(response, storage, -1));
    CHECK_FALSE(ws_handshake_response_matches(response, storage, 1LL << 32));
    REQUIRE(
        parse_response("HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
                       "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                       &response));
    CHECK(ws_handshake_response_matches(response, storage, offers_len));
}

TEST(websocket_upgrade_admission, accept_encoding_respects_exact_storage_capacity) {
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    u8 storage[30]{};
    storage[29] = 0x7f;
    i64 offers_len = 99;
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               storage,
                               29,
                               &offers_len) == WsHandshakeRequestResult::Ready);
    CHECK_EQ(offers_len, 0u);
    CHECK(memcmp(storage, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", 28) == 0);
    CHECK_EQ(storage[28], 0u);
    CHECK_EQ(storage[29], 0x7f);
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               storage,
                               28,
                               &offers_len) == WsHandshakeRequestResult::BadRequest);
    CHECK_EQ(storage[29], 0x7f);
}

TEST(websocket_upgrade_admission, rejects_negative_handshake_spans_without_writes) {
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    u8 storage[32]{};
    storage[0] = 0x7f;
    i64 offers_len = 99;
    CHECK(ws_prepare_handshake(
              reinterpret_cast<const u8*>(kRequest), -1, storage, sizeof(storage), &offers_len) ==
          WsHandshakeRequestResult::BadRequest);
    CHECK_EQ(offers_len, 99);
    CHECK_EQ(storage[0], 0x7f);
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               storage,
                               -1,
                               &offers_len) == WsHandshakeRequestResult::BadRequest);
    CHECK_EQ(offers_len, 99);
    CHECK_EQ(storage[0], 0x7f);
}

TEST(websocket_upgrade_admission, required_subprotocol_constrains_both_handshake_peers) {
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: old\r\nsEc-WeBsOcKeT-pRoToCoL:\tchat, other \t\r\n\r\n";
    const Str required = lit_str("chat");
    u8 storage[SlicePool::kSliceSize]{};
    i64 offers_len = 0;
    REQUIRE(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                                 sizeof(kRequest) - 1,
                                 storage,
                                 sizeof(storage),
                                 &offers_len,
                                 required) == WsHandshakeRequestResult::Ready);
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               nullptr,
                               0,
                               &offers_len,
                               lit_str("Chat")) == WsHandshakeRequestResult::BadRequest);
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               nullptr,
                               0,
                               &offers_len,
                               lit_str("missing")) == WsHandshakeRequestResult::BadRequest);
    REQUIRE(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                                 sizeof(kRequest) - 1,
                                 storage,
                                 sizeof(storage),
                                 &offers_len,
                                 required) == WsHandshakeRequestResult::Ready);
    const char* values[] = {"chat", "other", "Chat", "chat,other", ""};
    for (const char* value : values) {
        char response_bytes[512];
        snprintf(response_bytes,
                 sizeof(response_bytes),
                 "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                 "Sec-WebSocket-Protocol: %s\r\n\r\n",
                 value);
        ParsedResponse response{};
        REQUIRE(parse_response(response_bytes, &response));
        CHECK_EQ(ws_handshake_response_matches(response, storage, offers_len, required),
                 strcmp(value, "chat") == 0);
    }
    ParsedResponse omitted{};
    REQUIRE(
        parse_response("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                       "Connection: Upgrade\r\n"
                       "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                       &omitted));
    CHECK_FALSE(ws_handshake_response_matches(omitted, storage, offers_len, required));
    CHECK(ws_handshake_response_matches(omitted, storage, offers_len));

    // A matching token in a later physical field must survive compaction; the
    // coalesced first frame is opaque, even when its payload resembles a header.
    static constexpr char kTail[] =
        "\x81\x1a"
        "Sec-WebSocket-Protocol:other";
    u8 request[1024];
    memcpy(request, kRequest, sizeof(kRequest) - 1);
    memcpy(request + sizeof(kRequest) - 1, kTail, sizeof(kTail) - 1);
    const i64 header = ws_restrict_subprotocol(
        request, sizeof(kRequest) - 1, sizeof(kRequest) + sizeof(kTail) - 2, required);
    REQUIRE(header != 0);
    CHECK(memcmp(request + header, kTail, sizeof(kTail) - 1) == 0);
    HttpParser parser{};
    ParsedRequest parsed{};
    parser.reset();
    REQUIRE(parser.parse(request, header, &parsed) == ParseStatus::Complete);
    u32 count = 0;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < parsed.header_count; ++i) {
        if (!http_header_name_eq_ci(parsed.headers[i.index()].name.ptr,
                                    parsed.headers[i.index()].name.len.value(),
                                    "sec-websocket-protocol",
                                    22))
            continue;
        test::add_test_count(count);
        CHECK(parsed.headers[i.index()].value.eq(required));
    }
    CHECK_EQ(count, 1u);
    CHECK_EQ(ws_restrict_subprotocol(request,
                                     header,
                                     test::checked_test_difference<i64>(
                                         test::checked_test_sum<size_t>(header, sizeof(kTail)), 1),
                                     required),
             header);
}

TEST(websocket_upgrade_admission, opening_request_shape_and_protocol_tokens_fail_closed) {
    const char* invalid[] = {
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade /1\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade, Upgrade /1\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket garbage\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket/13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nHost: other\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat,chat\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat,\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=!\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: thirteen\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 013\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 00013\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 256\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 999\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 1234\r\n\r\n",
        "POST /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.0\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\nContent-Length: 1\r\n\r\n",
    };
    u8 storage[SlicePool::kSliceSize]{};
    for (const char* request : invalid) {
        i64 offers_len = 0;
        CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(request),
                                   static_cast<u32>(strlen(request)),
                                   storage,
                                   sizeof(storage),
                                   &offers_len) == WsHandshakeRequestResult::BadRequest);
    }
    static constexpr char kWrongVersion[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 12\r\n\r\n";
    i64 offers_len = 0;
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kWrongVersion),
                               sizeof(kWrongVersion) - 1,
                               nullptr,
                               0,
                               &offers_len) == WsHandshakeRequestResult::VersionRequired);
    static constexpr const char* kOtherVersions[] = {"0", "8", "255"};
    for (const char* version : kOtherVersions) {
        char request[256];
        const int length =
            snprintf(request,
                     sizeof(request),
                     "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
                     "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: %s\r\n\r\n",
                     version);
        REQUIRE(length > 0 && static_cast<u32>(length) < sizeof(request));
        CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(request),
                                   static_cast<u32>(length),
                                   nullptr,
                                   0,
                                   &offers_len) == WsHandshakeRequestResult::VersionRequired);
    }
}

TEST(websocket_upgrade_admission, response_requires_matching_accept_and_offered_protocol) {
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: chat\r\n\r\n";
    u8 storage[SlicePool::kSliceSize]{};
    i64 offers_len = 0;
    REQUIRE(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                                 sizeof(kRequest) - 1,
                                 storage,
                                 sizeof(storage),
                                 &offers_len) == WsHandshakeRequestResult::Ready);
    const char* invalid[] = {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: incorrect\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade /1\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade, Upgrade /1\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Protocol: Chat\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Protocol: chat, other\r\n\r\n",
    };
    for (const char* raw : invalid) {
        ParsedResponse response{};
        REQUIRE(parse_response(raw, &response));
        CHECK_FALSE(ws_handshake_response_matches(response, storage, offers_len));
    }
}

TEST(websocket_upgrade_admission, near_slice_capacity_offer_is_stored_without_a_smaller_cap) {
    static constexpr char kPrefix[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: ";
    static constexpr char kSuffix[] = "\r\n\r\n";
    char request[SlicePool::kSliceSize];
    const u32 prefix_len = sizeof(kPrefix) - 1;
    const u32 suffix_len = sizeof(kSuffix) - 1;
    const u32 token_len = SlicePool::kSliceSize - prefix_len - suffix_len - 1;
    memcpy(request, kPrefix, prefix_len);
    memset(request + prefix_len, 'a', token_len);
    memcpy(request + prefix_len + token_len, kSuffix, suffix_len);
    const u32 header_len = prefix_len + token_len + suffix_len;
    u8 storage[SlicePool::kSliceSize]{};
    i64 offers_len = 0;
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(request),
                               header_len,
                               storage,
                               sizeof(storage),
                               &offers_len) == WsHandshakeRequestResult::Ready);
    CHECK_EQ(offers_len, token_len);
    CHECK(memcmp(storage + kWsHandshakeAcceptLength, request + prefix_len, token_len) == 0);
}

TEST(websocket_upgrade_admission, sent_callback_never_falls_back_for_unqualified_terminate) {
    SmallLoop loop;
    loop.setup();
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 123;
    conn->upstream_fd = 456;
    conn->is_ws_terminate_route = true;
    conn->req_wants_upgrade = true;
    conn->req_upgrade_is_websocket = true;
    conn->resp_upgrade_is_websocket = false;
    conn->resp_status = 101;
    loop.backend.clear_ops();

    on_ws_101_sent<SmallLoop>(&loop, *conn, IoEvent{conn->id, 64, 0, 0, IoEventType::Send, 0});

    CHECK_EQ(loop.backend.count_ops(MockOp::Send), 0u);
    CHECK_EQ(loop.free_top, SmallLoop::kMaxConns);
}

TEST(websocket_upgrade_admission, handshake_slice_is_owned_and_retired_once) {
    SmallLoop loop;
    loop.setup();
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 123;
    conn->is_ws_terminate_route = true;
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    conn->req_header_end = sizeof(kRequest) - 1;

    REQUIRE(ws_prepare_handshake_before_forward(&loop, *conn));
    CHECK(conn->ws_handshake_slice.data() == loop.ws_handshake_storage);
    CHECK_EQ(conn->ws_handshake_phase, WsHandshakePhase::Prepared);
    CHECK_EQ(loop.ws_handshake_free_calls, 0u);
    CHECK(ws_retire_handshake_storage(&loop, *conn));
    CHECK(ws_retire_handshake_storage(&loop, *conn));
    CHECK_EQ(loop.ws_handshake_free_calls, 1u);
    CHECK_FALSE(loop.ws_handshake_in_use);
    loop.close_conn(*conn);

    conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 124;
    conn->is_ws_terminate_route = true;
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    conn->req_header_end = sizeof(kRequest) - 1;
    REQUIRE(ws_prepare_handshake_before_forward(&loop, *conn));
    loop.close_conn(*conn);
    CHECK_EQ(loop.ws_handshake_free_calls, 2u);
    CHECK_FALSE(loop.ws_handshake_in_use);
}

TEST(websocket_upgrade_admission, required_protocol_rejects_before_allocation_and_is_reset) {
    SmallLoop loop;
    loop.setup();
    loop.fail_ws_handshake_alloc = true;
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 123;
    conn->is_ws_terminate_route = true;
    conn->ws_subprotocol = lit_str("chat");
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    conn->req_header_end = sizeof(kRequest) - 1;
    CHECK_FALSE(ws_prepare_handshake_before_forward(&loop, *conn));
    CHECK_EQ(conn->resp_status, 400u);
    CHECK_EQ(conn->upstream_fd, -1);
    CHECK_FALSE(loop.ws_handshake_in_use);
    loop.close_conn(*conn);
    conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    CHECK_EQ(conn->ws_subprotocol.len.value(), 0u);
    CHECK_EQ(conn->ws_subprotocol.ptr, nullptr);
    loop.close_conn(*conn);
}

TEST(websocket_upgrade_admission, handshake_slice_pool_exhaustion_returns_503_before_connect) {
    SmallLoop loop;
    loop.setup();
    loop.fail_ws_handshake_alloc = true;
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 123;
    conn->is_ws_terminate_route = true;
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    conn->req_header_end = sizeof(kRequest) - 1;

    CHECK_FALSE(ws_prepare_handshake_before_forward(&loop, *conn));
    CHECK_EQ(conn->resp_status, 503u);
    CHECK(conn->ws_handshake_slice.data() == nullptr);
    CHECK_EQ(loop.backend.count_ops(MockOp::Connect), 0u);
    CHECK_EQ(loop.backend.count_ops(MockOp::Send), 1u);
    loop.close_conn(*conn);
}

TEST(websocket_upgrade_admission, rejected_handshake_reply_send_failure_closes_once) {
    static constexpr bool kCloseCases[] = {false, true};
    static constexpr bool kInvalidHeaderCases[] = {false, true};
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    for (bool invalid_header : kInvalidHeaderCases) {
        for (bool backend_closes : kCloseCases) {
            SmallLoop loop;
            loop.setup();
            loop.fail_ws_handshake_alloc = !invalid_header;
            loop.backend.fail_send = true;
            loop.close_on_failed_send = backend_closes;
            Connection* conn = loop.alloc_conn();
            REQUIRE(conn != nullptr);
            conn->fd = 123;
            conn->is_ws_terminate_route = true;
            if (!invalid_header) {
                REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest),
                                                sizeof(kRequest) - 1),
                           sizeof(kRequest) - 1);
                conn->req_header_end = sizeof(kRequest) - 1;
            }

            CHECK_FALSE(ws_prepare_handshake_before_forward(&loop, *conn));
            CHECK_EQ(loop.free_top, SmallLoop::kMaxConns);
            CHECK_EQ(loop.send_submit_attempts, 1u);
            CHECK_EQ(loop.backend.count_ops(MockOp::Connect), 0u);
            CHECK_EQ(loop.ws_handshake_free_calls, 0u);
            CHECK_EQ(conn->fd, -1);
        }
    }
}

TEST(websocket_upgrade_admission, validated_101_pending_send_close_retires_owned_slice) {
    SmallLoop loop;
    loop.setup();
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    conn->fd = 123;
    conn->upstream_fd = 456;
    conn->state = ConnState::Proxying;
    conn->on_upstream_recv = &on_upstream_response<SmallLoop>;
    conn->is_ws_terminate_route = true;
    conn->req_wants_upgrade = true;
    conn->req_upgrade_is_websocket = true;
    conn->req_method = static_cast<u8>(LogHttpMethod::Get);
    REQUIRE(loop.alloc_upstream_buf(*conn));
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kRequest), sizeof(kRequest) - 1),
               sizeof(kRequest) - 1);
    conn->req_header_end = sizeof(kRequest) - 1;
    REQUIRE(ws_prepare_handshake_before_forward(&loop, *conn));
    static constexpr char kResponseStart[] =
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    static constexpr char kFiller[] = "X-Filler: a\r\n";
    static constexpr char kUpgrade[] = "Upgrade: websocket\r\n\r\n";
    char response[sizeof(kResponseStart) + (kMaxHeaders - 3) * (sizeof(kFiller) - 1) +
                  sizeof(kUpgrade) - 1];
    i64 response_len = sizeof(kResponseStart) - 1;
    memcpy(response, kResponseStart, response_len);
    for (::safecpp::range_int<3, __int128_t{kMaxHeaders} + 1> i; i < kMaxHeaders; ++i) {
        memcpy(response + response_len, kFiller, sizeof(kFiller) - 1);
        test::add_test_count(response_len, sizeof(kFiller) - 1);
    }
    memcpy(response + response_len, kUpgrade, sizeof(kUpgrade));
    test::add_test_count(response_len, sizeof(kUpgrade) - 1);
    ParsedResponse parsed_response{};
    REQUIRE(parse_response(response, &parsed_response));
    REQUIRE_EQ(parsed_response.header_count, kMaxHeaders);
    REQUIRE_FALSE(parsed_response.headers_truncated);
    REQUIRE(parsed_response.headers[kMaxHeaders - 1].name.eq(lit_str("Upgrade")));
    REQUIRE(ws_handshake_response_matches(
        parsed_response, conn->ws_handshake_slice.data(), conn->ws_handshake_offers_len));
    REQUIRE_EQ(conn->upstream_recv_buf.write(reinterpret_cast<const u8*>(response), response_len),
               response_len);

    on_upstream_response<SmallLoop>(
        &loop, *conn, make_ev(conn->id, IoEventType::UpstreamRecv, response_len));
    CHECK_EQ(conn->ws_handshake_phase, WsHandshakePhase::Validated);
    CHECK(conn->resp_upgrade_is_websocket);
    REQUIRE(conn->ws_handshake_slice.data() != nullptr);
    CHECK(loop.ws_terminate_in_use);
    CHECK(conn->ws_c2u_msg.data() != nullptr);
    CHECK(conn->ws_u2c_msg.data() != nullptr);
    CHECK(conn->ws_c2u_out.data() != nullptr);
    CHECK(conn->ws_u2c_out.data() != nullptr);
    Connection* const unrelated = loop.alloc_conn();
    REQUIRE(unrelated != nullptr);
    loop.close_conn(*unrelated);
    CHECK(loop.ws_terminate_in_use);
    CHECK(conn->ws_c2u_msg.data() != nullptr);
    const MockOp* handshake_send = loop.backend.last_op(MockOp::Send);
    REQUIRE(handshake_send != nullptr);
    REQUIRE(handshake_send->send_len > 1);

    loop.close_conn(*conn);
    CHECK_FALSE(loop.ws_terminate_in_use);
    CHECK(conn->ws_c2u_msg.data() == nullptr);
    CHECK(conn->ws_u2c_msg.data() == nullptr);
    CHECK(conn->ws_c2u_out.data() == nullptr);
    CHECK(conn->ws_u2c_out.data() == nullptr);
    CHECK_EQ(loop.ws_handshake_free_calls, 1u);
    CHECK_FALSE(loop.ws_handshake_in_use);
    CHECK_EQ(conn->fd, -1);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(websocket_upgrade_admission, strip_extensions_preserves_coalesced_frame_and_lengths) {
    SmallLoop loop;
    loop.setup();
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    static constexpr char kHeader[] =
        "GET / HTTP/1.1\r\nHost: test\r\nSec-WebSocket-Extensions: one\r\n"
        "sEc-WebSocket-Extensions: two\r\nOther: kept\r\n\r\n";
    static constexpr char kExpected[] = "GET / HTTP/1.1\r\nHost: test\r\nOther: kept\r\n\r\n";
    static constexpr char kFrame[] = "\x81\x1aSec-WebSocket-Extensions: payload";
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kHeader), sizeof(kHeader) - 1),
               sizeof(kHeader) - 1);
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kFrame), sizeof(kFrame) - 1),
               sizeof(kFrame) - 1);
    conn->req_header_end = sizeof(kHeader) - 1;
    conn->req_initial_send_len = sizeof(kHeader) + sizeof(kFrame) - 2;
    strip_ws_extensions(*conn);
    CHECK_EQ(conn->req_header_end, sizeof(kExpected) - 1);
    CHECK_EQ(conn->recv_buf.len(), sizeof(kExpected) + sizeof(kFrame) - 2);
    CHECK_EQ(conn->req_initial_send_len, sizeof(kExpected) + sizeof(kFrame) - 2);
    CHECK(memcmp(conn->recv_buf.data(), kExpected, sizeof(kExpected) - 1) == 0);
    CHECK(memcmp(conn->recv_buf.data() + sizeof(kExpected) - 1, kFrame, sizeof(kFrame) - 1) == 0);
}

TEST(websocket_upgrade_admission, strip_extensions_never_consumes_beyond_header_limit) {
    SmallLoop loop;
    loop.setup();
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    static constexpr char kBytes[] =
        "Sec-WebSocket-Extensions: partial"
        "\nopaque frame";
    constexpr i64 kHeader = sizeof("Sec-WebSocket-Extensions: partial") - 1;
    REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(kBytes), sizeof(kBytes) - 1),
               sizeof(kBytes) - 1);
    conn->req_header_end = kHeader;
    strip_ws_extensions(*conn);
    CHECK_EQ(conn->req_header_end, kHeader);
    CHECK_EQ(conn->recv_buf.len(), sizeof(kBytes) - 1);
    CHECK(memcmp(conn->recv_buf.data(), kBytes, sizeof(kBytes) - 1) == 0);
}

TEST(websocket_upgrade_admission, request_policy_rejection_closes_after_send_failure) {
    for (bool backend_closes : {false, true}) {
        SmallLoop loop;
        loop.setup();
        loop.backend.fail_send = true;
        loop.close_on_failed_send = backend_closes;
        Connection* conn = loop.alloc_conn();
        REQUIRE(conn != nullptr);
        conn->fd = 123;
        reject_request_policy(&loop, *conn);
        CHECK_EQ(loop.send_submit_attempts, 1u);
        CHECK_EQ(loop.free_top, SmallLoop::kMaxConns);
        CHECK_EQ(conn->fd, -1);
    }
}

TEST(websocket_upgrade_admission, full_slice_protocol_compaction_preserves_binary_tail) {
    static constexpr char kPrefix[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: other\r\nsec-websocket-protocol:\tchat, extra \t\r\n"
        "X-Padding: ";
    static constexpr u8 kTail[]{0x82, 0x06, 0x00, 0xff, '\r', '\n', ':', ','};
    constexpr i64 kHeaderLength = SlicePool::kSliceSize - sizeof(kTail);
    u8 request[SlicePool::kSliceSize];
    __builtin_memset(request, 'a', sizeof(request));
    __builtin_memcpy(request, kPrefix, sizeof(kPrefix) - 1);
    __builtin_memcpy(request + kHeaderLength - 4, "\r\n\r\n", 4);
    __builtin_memcpy(request + kHeaderLength, kTail, sizeof(kTail));
    i64 offers_len = 0;
    REQUIRE_EQ(
        ws_prepare_handshake(request, kHeaderLength, nullptr, 0, &offers_len, lit_str("chat")),
        WsHandshakeRequestResult::Ready);
    const i64 result =
        ws_restrict_subprotocol(request, kHeaderLength, sizeof(request), lit_str("chat"));
    range_int<4, kHeaderLength> compacted;
    REQUIRE(compacted.try_set(result));
    CHECK_EQ(__builtin_memcmp(request + compacted.index(), kTail, sizeof(kTail)), 0);
    HttpParser parser{};
    ParsedRequest parsed{};
    parser.reset();
    REQUIRE_EQ(parser.parse(request, result, &parsed), ParseStatus::Complete);
    CHECK_EQ(parser.header_end, result);
    range_int<0, kMaxHeaders + 1> count;
    range_int<0, kMaxHeaders> index;
    while (index < parsed.header_count) {
        const auto& header = index.at(parsed.headers);
        if (http_header_name_eq_ci(
                header.name.ptr, header.name.len.value(), "sec-websocket-protocol", 22)) {
            REQUIRE(count.try_set((count + range_constant<1>()).value()));
            CHECK(header.value.eq(lit_str("chat")));
        }
        if (!index.try_set((index + range_constant<1>()).value())) break;
    }
    CHECK_EQ(count.value(), 1);
    CHECK_EQ(ws_restrict_subprotocol(request,
                                     result,
                                     (compacted + range_constant<sizeof(kTail)>()).value(),
                                     lit_str("chat")),
             result);
}

TEST(websocket_upgrade_admission, h2_protocol_list_preserves_empty_items_and_duplicate_checks) {
    ParsedRequest req{};
    req.header_count = 3;
    req.headers[0].name = lit_str("host");
    req.headers[0].value = lit_str("example");
    req.headers[1].name = lit_str("sec-websocket-version");
    req.headers[1].value = lit_str("13");
    req.headers[2].name = lit_str("sec-websocket-protocol");
    req.headers[2].value = lit_str(" chat ,\tother ");
    u8 storage[38]{};
    i64 size = 0;
    auto prepare = [&] { return ws_prepare_h2_handshake(req, storage, sizeof(storage), &size); };
    REQUIRE_EQ(prepare(), WsHandshakeRequestResult::Ready);
    CHECK_EQ(size, 10);
    CHECK_EQ(memcmp(storage + kWsHandshakeAcceptLength, "chat,other", 10), 0);
    req.headers[2].value = lit_str("other");
    CHECK(ws_h2_response_matches(&req.headers[2], 1, storage, size));
    req.headers[2].value = lit_str("othe");
    CHECK_FALSE(ws_h2_response_matches(&req.headers[2], 1, storage, size));
    req.headers[2].value = lit_str("chat,");
    CHECK_EQ(prepare(), WsHandshakeRequestResult::BadRequest);
    req.headers[2].value = lit_str("chat");
    req.header_count = 4;
    for (const auto& duplicate : {req.headers[0], req.headers[1], req.headers[2]}) {
        req.headers[3] = duplicate;
        CHECK_EQ(prepare(), WsHandshakeRequestResult::BadRequest);
    }
    req.header_count = kMaxHeaders + 1;
    CHECK_EQ(prepare(), WsHandshakeRequestResult::BadRequest);
}
