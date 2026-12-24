#include "rut/runtime/ws_extensions.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <cstring>
#include <string>
#include <vector>

using namespace rut;

namespace {
Header extension(Str value) {
    Header result{};
    result.name = lit_str("Sec-WebSocket-Extensions");
    result.value = value;
    return result;
}
}  // namespace

TEST(ws_extensions, offer_selection_retains_scalar_facts_and_honors_window_hints) {
    Header headers[] = {extension(lit_str("x-unknown; token=ok")),
                        extension(lit_str("permessage-deflate; server_max_window_bits=8; "
                                          "client_max_window_bits=\"1\\5\""))};
    WsDeflateAgreement result{};
    REQUIRE(ws_select_deflate_offer(headers, 2, &result));
    CHECK(result.enabled);
    CHECK(result.server_no_context_takeover);
    CHECK_FALSE(result.client_no_context_takeover);
    CHECK(result.server_window_present);
    CHECK(result.client_window_present);
    CHECK_EQ(result.server_window, 8u);
    CHECK_EQ(result.client_window, 15u);
    headers[0] =
        extension(lit_str("permessage-deflate; client_no_context_takeover; "
                          "client_max_window_bits"));
    REQUIRE(ws_select_deflate_offer(headers, 2, &result));
    CHECK(result.client_no_context_takeover);
    CHECK_FALSE(result.server_window_present);
    CHECK_EQ(result.client_window, 15u);
}

TEST(ws_extensions, unsupported_offers_can_fall_back_but_broken_grammar_cannot) {
    const char* unsupported[] = {
        "permessage-deflate; unknown=1",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate; client_max_window_bits=08",
        "permessage-deflate; server_no_context_takeover=1",
        "permessage-deflate; client_max_window_bits=12; client_max_window_bits=12",
    };
    for (const char* text : unsupported) {
        Header header = extension({text, static_cast<u32>(strlen(text))});
        WsDeflateAgreement result{};
        REQUIRE(ws_select_deflate_offer(&header, 1, &result));
        CHECK_FALSE(result.enabled);
        const std::string fallback = std::string(text) + ", permessage-deflate";
        header.value = {fallback.data(), static_cast<u32>(fallback.size())};
        REQUIRE(ws_select_deflate_offer(&header, 1, &result));
        CHECK(result.enabled);
    }
    const char* malformed[] = {",permessage-deflate",
                               "permessage-deflate,",
                               "permessage-deflate;",
                               "permessage-deflate; x=",
                               "permessage-deflate; x=\"\"",
                               "permessage-deflate; x=\"two words\"",
                               "permessage-deflate; x=\"15",
                               "permessage-deflate garbage"};
    for (const char* text : malformed) {
        Header headers[] = {extension(lit_str("permessage-deflate")),
                            extension({text, static_cast<u32>(strlen(text))})};
        WsDeflateAgreement result{};
        CHECK_FALSE(ws_select_deflate_offer(headers, 2, &result));
        CHECK_FALSE(result.enabled);
    }
}

TEST(ws_extensions, window_number_grammar_and_two_digit_bound_are_preserved) {
    const char* invalid[] = {
        "permessage-deflate; server_max_window_bits=0",
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; server_max_window_bits=08",
        "permessage-deflate; server_max_window_bits=015",
        "permessage-deflate; server_max_window_bits=999999999999999999999999999999999999",
        "permessage-deflate; server_max_window_bits=1a",
        "permessage-deflate; server_max_window_bits=\"1\\a\"",
    };
    for (const char* value : invalid) {
        i64 length = 0;
        while (value[length]) test::add_test_count(length);
        Header header = extension({value, length});
        WsDeflateAgreement selected{};
        REQUIRE(ws_select_deflate_offer(&header, 1, &selected));
        CHECK_FALSE(selected.enabled);
        CHECK_FALSE(ws_accept_deflate_response(&header, 1, &selected));
    }
    Header optional = extension(lit_str("permessage-deflate; client_max_window_bits"));
    WsDeflateAgreement selected{};
    REQUIRE(ws_select_deflate_offer(&optional, 1, &selected));
    CHECK(selected.enabled);
    CHECK(selected.client_window_present);
    CHECK_FALSE(ws_accept_deflate_response(&optional, 1, &selected));
}

TEST(ws_extensions, response_validation_uses_the_actual_agreement_not_the_client_hints) {
    Header header = extension(lit_str("permessage-deflate"));
    WsDeflateAgreement result{};
    REQUIRE(ws_accept_deflate_response(&header, 1, &result));
    CHECK(result.enabled);
    CHECK_FALSE(result.server_no_context_takeover);
    CHECK_FALSE(result.client_no_context_takeover);
    CHECK_EQ(result.server_window, 15u);
    CHECK_EQ(result.client_window, 15u);
    header.value = lit_str(
        "permessage-deflate; server_max_window_bits=8; "
        "client_max_window_bits=9; server_no_context_takeover");
    REQUIRE(ws_accept_deflate_response(&header, 1, &result));
    CHECK_EQ(result.server_window, 8u);
    CHECK_EQ(result.client_window, 9u);
    CHECK(result.server_no_context_takeover);
    const char* invalid[] = {
        "unknown",
        "permessage-deflate, permessage-deflate",
        "permessage-deflate; client_max_window_bits",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; client_no_context_takeover=true",
        "permessage-deflate; unknown=1",
        "permessage-deflate; server_no_context_takeover; server_no_context_takeover"};
    for (const char* text : invalid) {
        header.value = {text, static_cast<u32>(strlen(text))};
        CHECK_FALSE(ws_accept_deflate_response(&header, 1, &result));
        CHECK_FALSE(result.enabled);
    }
    Header duplicate[] = {extension(lit_str("permessage-deflate")),
                          extension(lit_str("permessage-deflate"))};
    CHECK_FALSE(ws_accept_deflate_response(duplicate, 2, &result));
    CHECK(ws_accept_deflate_response(nullptr, 0, &result));
    CHECK_FALSE(result.enabled);
}

TEST(ws_extensions, canonical_values_round_trip_every_window_pair_without_overwriting_bounds) {
    for (::safecpp::range_int<8, 17> server; server <= 15; ++server) {
        for (::safecpp::range_int<8, 17> client; client <= 15; ++client) {
            WsDeflateAgreement selected{};
            selected.enabled = true;
            selected.server_no_context_takeover = true;
            selected.client_no_context_takeover = true;
            selected.server_window_present = true;
            selected.client_window_present = true;
            selected.server_window = server.to<unsigned char>();
            selected.client_window = client.to<unsigned char>();
            char value[192]{};
            const i64 length = ws_format_deflate_agreement(selected, value, sizeof(value));
            REQUIRE(length != 0);
            Header header = extension({value, length});
            WsDeflateAgreement parsed{};
            REQUIRE(ws_accept_deflate_response(&header, 1, &parsed));
            CHECK_EQ(parsed.server_window, server);
            CHECK_EQ(parsed.client_window, client);
            CHECK(parsed.server_no_context_takeover);
            CHECK(parsed.client_no_context_takeover);
            char short_value[192];
            memset(short_value, 0x5a, sizeof(short_value));
            CHECK_EQ(ws_format_deflate_agreement(
                         selected, short_value, test::checked_test_difference<i64>(length, 1)),
                     0u);
            CHECK_EQ(short_value[test::checked_test_difference<i64>(length, 1)], 0x5a);
            CHECK_EQ(ws_format_deflate_agreement(selected, short_value, length), length);
            CHECK_EQ(memcmp(value, short_value, length), 0);
        }
    }
}

TEST(ws_extensions, header_rewrite_preserves_coalesced_frames_when_growing_or_shrinking) {
    for (::safecpp::range_int<0, 4> fields; fields <= 2; ++fields) {
        for (bool offer : {false, true}) {
            std::string header = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n";
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < fields.value(); ++i)
                header += "sEc-WebSocket-Extensions: stale; parameter=old\r\n";
            header += "Sec-WebSocket-Protocol: \tchat \t\r\nX-End: unchanged\r\n\r\n";
            static constexpr char kTail[] = "\xc1\x0a\0Sec-WebSocket-Extensions: EARLY\r\n";
            const std::string tail(kTail, sizeof(kTail) - 1);
            const auto original = header + tail;
            std::vector<u8> buffer(1024, 0x5a);
            memcpy(buffer.data(), original.data(), original.size());
            const i64 length = ws_rewrite_extensions(buffer.data(),
                                                     header.size(),
                                                     original.size(),
                                                     1024,
                                                     offer ? kWsDeflateOffer : Str{});
            REQUIRE(length != 0);
            CHECK_EQ(memcmp(buffer.data() + length, tail.data(), tail.size()), 0);
            const std::string rewritten(reinterpret_cast<const char*>(buffer.data()), length);
            CHECK(rewritten.find("stale") == std::string::npos);
            CHECK_EQ(rewritten.find("Sec-WebSocket-Extensions:") != std::string::npos, offer);
            CHECK(ws_selected_subprotocol(buffer.data(), length).eq(lit_str("chat")));
            CHECK_EQ(buffer[1023], 0x5au);
        }
    }
}

TEST(ws_extensions, failed_header_rewrites_leave_the_original_request_intact) {
    const std::string original = "GET /ws HTTP/1.1\r\nHost: test\r\n\r\nEARLY";
    std::vector<u8> buffer(original.begin(), original.end());
    const i64 total = original.size();
    const i64 header = test::checked_test_difference<i64>(total, 5);
    CHECK_EQ(ws_rewrite_extensions(buffer.data(), header, total, total, kWsDeflateOffer), 0u);
    CHECK_EQ(memcmp(buffer.data(), original.data(), original.size()), 0);
    CHECK_EQ(
        ws_rewrite_extensions(buffer.data(), header, total, total, lit_str("bad\r\nInjected: x")),
        0u);
    CHECK_EQ(memcmp(buffer.data(), original.data(), original.size()), 0);
    CHECK_EQ(ws_rewrite_extensions(
                 buffer.data(), test::checked_test_difference<i64>(header, 1), total, total, {}),
             0u);
    CHECK_EQ(memcmp(buffer.data(), original.data(), original.size()), 0);
}

TEST(ws_extensions, invalid_signed_lengths_fail_before_mutation) {
    WsDeflateAgreement selected{};
    selected.enabled = true;
    char output[] = "unchanged";
    CHECK_FALSE(ws_select_deflate_offer(nullptr, -1, &selected));
    CHECK_FALSE(ws_accept_deflate_response(nullptr, -1, &selected));
    CHECK(selected.enabled);
    CHECK_EQ(ws_format_deflate_agreement(selected, output, -1), 0);
    CHECK_EQ(strcmp(output, "unchanged"), 0);

    constexpr char kRequest[] = "GET / HTTP/1.1\r\n\r\n";
    u8 request[sizeof(kRequest)]{};
    memcpy(request, kRequest, sizeof(kRequest));
    constexpr i64 kLength = sizeof(kRequest) - 1;
    CHECK_EQ(ws_rewrite_extensions(request, -1, kLength, kLength, {}), 0);
    CHECK_EQ(ws_rewrite_extensions(request, kLength, -1, kLength, {}), 0);
    CHECK_EQ(ws_rewrite_extensions(request, kLength, kLength, -1, {}), 0);
    CHECK(ws_selected_subprotocol(request, -1).empty());
    CHECK_EQ(memcmp(request, kRequest, sizeof(kRequest)), 0);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(ws_extensions, replacement_reserves_binary_tail_before_mutation) {
    constexpr char input[] = "GET / HTTP/1.1\r\nSec-WebSocket-Extensions: x\r\n\r\n\0\xff";
    constexpr char expected[] = "GET / HTTP/1.1\r\nSec-WebSocket-Extensions: chat\r\n\r\n\0\xff";
    constexpr i64 header = sizeof(input) - 3;
    constexpr i64 total = sizeof(input) - 1;
    u8 buf[sizeof(expected)]{};
    memcpy(buf, input, total);
    CHECK_EQ(ws_rewrite_extensions(buf, header, total, sizeof(expected) - 2, lit_str("chat")), 0);
    CHECK_EQ(memcmp(buf, input, total), 0);
    CHECK_EQ(ws_rewrite_extensions(buf, header, total, INT64_MAX, {"x", INT64_MAX}), 0);
    CHECK_EQ(memcmp(buf, input, total), 0);
    CHECK_EQ(ws_rewrite_extensions(buf, header, total, sizeof(expected) - 1, lit_str("chat")),
             sizeof(expected) - 3);
    CHECK_EQ(memcmp(buf, expected, sizeof(expected) - 1), 0);
    CHECK_EQ(ws_rewrite_extensions(
                 buf, sizeof(expected) - 3, sizeof(expected) - 1, INT64_MAX, lit_str("x")),
             header);
    CHECK_EQ(memcmp(buf, input, total), 0);
}
