// Tests for the WebSocket terminate-mode inspection engine (src/runtime/ws_terminate.cc):
// reassembly + handler dispatch + re-framing, across both tunnel directions, forward/
// drop/close, fragmentation, control pass-through, partial frames, and bounds.

#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/json.h"
#include "rut/runtime/ws_frame.h"
#include "rut/runtime/ws_terminate.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include "test_buffer.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>

using namespace rut;

TEST(ws_terminate, json_string_scanner_is_synchronous_bounded_and_recovers) {
    using Result = WsJsonStringScanResult;
    struct Probe {
        u32 calls = 0;
        Str expected;
        Result result = Result::Match;
        bool correct = true;
    };
    Probe probe{0, {"a\0\xe2\x82\xac", 5}, Result::Match};
    auto scan = [](void* context, Str decoded) -> Result {
        auto& p = *reinterpret_cast<Probe*>(context);
        test::add_test_count(p.calls);
        p.correct &= decoded.eq(p.expected);
        return p.result;
    };
    const char* payload = R"({"a/b":{"\u0000":"a\u0000\u20ac"}})";
    const Str path{"/a~1b/\0", 7};
    auto inspect = [&](const char* text, u64 len, Str at) {
        return ws_json_scan_string_at_path(
            reinterpret_cast<const u8*>(text), len, at, scan, &probe);
    };
    CHECK_EQ(inspect(payload, strlen(payload), path), Result::Match);
    CHECK_EQ(probe.calls, 1u);
    probe.result = Result::NoMatch;
    CHECK_EQ(inspect(payload, strlen(payload), path), Result::NoMatch);
    probe.result = Result::Error;
    CHECK_EQ(inspect(payload, strlen(payload), path), Result::Error);
    const char* invalid[] = {
        "{", "{}", "null", "123", "false", "[]", "\"\\ud800\"", "{\"x\":1,\"x\":2}"};
    for (const char* bad : invalid) {
        CHECK_EQ(inspect(bad, strlen(bad), path), Result::Error);
    }
    CHECK_EQ(inspect(payload, strlen(payload), {nullptr, 1}), Result::Error);
    CHECK_EQ(inspect(payload, strlen(payload), {"/x", json::kMaxBytes + 1}), Result::Error);
    CHECK_EQ(inspect(nullptr, 0x100000001ULL, path), Result::Error);
    CHECK_EQ(inspect(reinterpret_cast<const char*>(1), 0x100000001ULL, path), Result::Error);
    CHECK_EQ(ws_json_scan_string_at_path(
                 reinterpret_cast<const u8*>(payload), strlen(payload), path, nullptr, &probe),
             Result::Error);
    CHECK_EQ(probe.calls, 3u);
    char oversized[json::kMaxBytes + 1]{};
    CHECK_EQ(inspect(oversized, sizeof(oversized), {}), Result::Error);
    probe.expected = {};
    probe.result = Result::Match;
    CHECK_EQ(inspect("\"\"", 2, {}), Result::Match);
    CHECK_EQ(probe.calls, 4u);
    probe.expected = {"a\0\xe2\x82\xac", 5};
    CHECK_EQ(inspect(payload, strlen(payload), path), Result::Match);
    CHECK_EQ(probe.calls, 5u);
    CHECK(probe.correct);
}

TEST(ws_terminate, json_payload_validation_bounds_and_recovery) {
    auto valid = [](const char* text, u64 len) {
        return ws_valid_json_payload(reinterpret_cast<const u8*>(text), len);
    };
    CHECK(valid("null", 4));
    CHECK_FALSE(valid("{", 1));
    CHECK(valid("[]", 2));
    CHECK_FALSE(valid(nullptr, 0x100000002ULL));
    CHECK_FALSE(valid(nullptr, 0));
    char boundary[json::kMaxBytes + 1];
    memset(boundary, ' ', sizeof(boundary));
    boundary[0] = '{';
    boundary[1] = '}';
    CHECK(valid(boundary, json::kMaxBytes));
    CHECK_FALSE(valid(boundary, sizeof(boundary)));
    char deep[2 * (json::kMaxDepth + 2)];
    memset(deep, '[', sizeof(deep) / 2);
    memset(deep + sizeof(deep) / 2, ']', sizeof(deep) / 2);
    CHECK_FALSE(valid(deep, sizeof(deep)));
    char nodes[2 * json::kMaxNodes + 1];
    size_t nodes_used = 0;
    test::append_test_byte(nodes, nodes_used) = '[';
    for (::safecpp::range_int<0, __int128_t{json::kMaxNodes} + 1> i; i < json::kMaxNodes; ++i) {
        test::append_test_byte(nodes, nodes_used) = '0';
        test::append_test_byte(nodes, nodes_used) = ',';
    }
    nodes[2 * json::kMaxNodes - 2] = ']';
    CHECK(valid(nodes, 2 * json::kMaxNodes - 1));
    nodes[2 * json::kMaxNodes - 2] = ',';
    nodes[2 * json::kMaxNodes] = ']';
    CHECK_FALSE(valid(nodes, sizeof(nodes)));
    const char bad_utf8[] = {'"', static_cast<char>(0xc0), static_cast<char>(0xaf), '"'};
    CHECK_FALSE(valid(bad_utf8, sizeof(bad_utf8)));
    CHECK(valid("true", 4));
}

TEST(ws_terminate, json_field_presence_is_bounded_and_message_scoped) {
    auto present = [](Str payload, Str path) {
        return ws_json_has_path(
            reinterpret_cast<const u8*>(payload.ptr), payload.len.value(), path);
    };
    const Str payload = lit_str(R"({"name":null,"a/b":{"~":[false,0,""]},"":{}})");
    const Str present_paths[] = {lit_str(""),
                                 lit_str("/name"),
                                 lit_str("/a~1b/~0/0"),
                                 lit_str("/a~1b/~0/1"),
                                 lit_str("/a~1b/~0/2"),
                                 lit_str("/")};
    for (Str path : present_paths) CHECK(present(payload, path));
    const Str absent_paths[] = {lit_str("/missing"),
                                lit_str("/name/child"),
                                lit_str("/a~1b/~0/3"),
                                lit_str("/a~1b/~0/01"),
                                lit_str("/a~1b/~0/-"),
                                lit_str("#"),
                                lit_str("/a~2b"),
                                lit_str("/a~"),
                                Str{nullptr, 1}};
    for (Str path : absent_paths) CHECK_FALSE(present(payload, path));
    CHECK(present(lit_str("null"), lit_str("")));
    CHECK_FALSE(present(lit_str("null"), lit_str("/name")));
    CHECK_FALSE(present(lit_str("{\"name\":"), lit_str("/name")));
    CHECK_FALSE(present(lit_str("{\"name\":1,\"name\":2}"), lit_str("/name")));
    char reused[] = "{\"name\":null}";
    const Str reused_view{reused, sizeof(reused) - 1};
    CHECK(present(reused_view, lit_str("/name")));
    memcpy(reused + 2, "gone", 4);
    CHECK_FALSE(present(reused_view, lit_str("/name")));
    CHECK(present(reused_view, lit_str("/gone")));
    CHECK(present(lit_str("{\"\\u0000\":1}"), Str{"/\0", 2}));
    CHECK_FALSE(ws_json_has_path(nullptr, 0x100000000ULL, lit_str("")));
    CHECK_FALSE(ws_json_has_path(reinterpret_cast<const u8*>(payload.ptr),
                                 payload.len.value(),
                                 {nullptr, json::kMaxBytes + 1}));
    char boundary[json::kMaxBytes + 1];
    memset(boundary, ' ', sizeof(boundary));
    memcpy(boundary, "{\"name\":0}", 10);
    CHECK(present({boundary, json::kMaxBytes}, lit_str("/name")));
    CHECK_FALSE(present({boundary, sizeof(boundary)}, lit_str("/name")));
    CHECK(present(payload, lit_str("/name")));
}

TEST(ws_terminate, json_kind_names_are_bounded_and_reparsed) {
    auto matches = [](Str payload, Str path, Str expected) {
        return ws_json_kind_equals_at_path(
            reinterpret_cast<const u8*>(payload.ptr), payload.len.value(), path, expected);
    };
    const char* const kPayloads[] = {"null", "true", "1.0", "\"x\"", "[]", "{}"};
    const char* const kKinds[] = {"null", "boolean", "number", "string", "array", "object"};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(kPayloads) / sizeof(kPayloads[0]);
         ++i) {
        CHECK(matches({kPayloads[i.index()],
                       ::rut::test::checked_test_integer<unsigned>(strlen(kPayloads[i.index()]))},
                      {},
                      {kKinds[i.index()],
                       ::rut::test::checked_test_integer<unsigned>(strlen(kKinds[i.index()]))}));
        CHECK_FALSE(
            matches({kPayloads[i.index()],
                     ::rut::test::checked_test_integer<unsigned>(strlen(kPayloads[i.index()]))},
                    {},
                    {}));
    }
    CHECK(matches(lit_str(R"({"value":null})"), lit_str("/value"), lit_str("null")));
    CHECK(matches(lit_str(R"({"value":[]})"), lit_str("/value"), lit_str("array")));
    CHECK_FALSE(matches(lit_str(R"({"value":null})"), lit_str("/missing"), lit_str("")));
    CHECK_FALSE(matches(lit_str("{"), {}, lit_str("object")));
    CHECK_FALSE(matches(lit_str("{}"), Str{nullptr, 1}, lit_str("object")));
    CHECK_FALSE(ws_json_kind_equals_at_path(
        reinterpret_cast<const u8*>("null"), 0x100000004ULL, {}, lit_str("null")));
    const char kExpectedNul[] = {'n', 'u', 'l', 'l', '\0', 'x'};
    CHECK_FALSE(matches(lit_str("null"), {}, {kExpectedNul, sizeof(kExpectedNul)}));
    CHECK_FALSE(matches(lit_str("null"), {}, lit_str("NULL")));
    const char kNulPointerPayload[] = R"({"a\u0000b":[]})";
    const char kNulPointer[] = {'/', 'a', '\0', 'b'};
    CHECK(matches({kNulPointerPayload, static_cast<u32>(strlen(kNulPointerPayload))},
                  {kNulPointer, sizeof(kNulPointer)},
                  lit_str("array")));
    CHECK_FALSE(matches(lit_str(R"({"a":[],"\u0061":[]})"), {}, lit_str("object")));

    char reused[] = R"({"value":[]})";
    const Str kReusedView{reused, static_cast<u32>(strlen(reused))};
    CHECK(matches(kReusedView, lit_str("/value"), lit_str("array")));

    char bounded[json::kMaxBytes + 1];
    memset(bounded, ' ', sizeof(bounded));
    bounded[0] = '[';
    bounded[1] = ']';
    CHECK(ws_json_kind_equals_at_path(
        reinterpret_cast<const u8*>(bounded), json::kMaxBytes, {}, lit_str("array")));
    CHECK_FALSE(ws_json_kind_equals_at_path(
        reinterpret_cast<const u8*>(bounded), sizeof(bounded), {}, lit_str("array")));
    reused[9] = '{';
    reused[10] = '}';
    CHECK(matches(kReusedView, lit_str("/value"), lit_str("object")));
    reused[9] = '[';
    reused[10] = 'x';
    CHECK_FALSE(matches(kReusedView, lit_str("/value"), lit_str("array")));
    reused[10] = ']';
    CHECK(matches(kReusedView, lit_str("/value"), lit_str("array")));
}

TEST(ws_terminate, json_count_is_direct_container_size_and_reparsed) {
    auto valid = [](Str payload, Str path) {
        return ws_json_count_at_path(
            reinterpret_cast<const u8*>(payload.ptr), payload.len.value(), path);
    };
    auto compare = [](Str payload, Str path, i32 expected, WsJsonIntComparison op) {
        return ws_json_count_compare_at_path(
            reinterpret_cast<const u8*>(payload.ptr), payload.len.value(), path, expected, op);
    };
    CHECK(valid(lit_str("[]"), {}));
    CHECK(valid(lit_str("{}"), {}));
    CHECK(compare(lit_str("[]"), {}, 0, WsJsonIntComparison::Eq));
    CHECK(compare(lit_str("{}"), {}, 0, WsJsonIntComparison::Eq));
    CHECK(compare(lit_str("[1,{\"nested\":[1,2,3]}]"), {}, 2, WsJsonIntComparison::Eq));
    CHECK(compare(lit_str(R"({"a":{"x":1,"y":2},"b":[]})"), {}, 2, WsJsonIntComparison::Eq));
    CHECK(compare(
        lit_str(R"({"a":{"x":1,"y":2},"b":[]})"), lit_str("/a"), 2, WsJsonIntComparison::Eq));
    CHECK(compare(lit_str("[1,2]"), {}, -1, WsJsonIntComparison::Gt));
    CHECK(compare(lit_str("[1,2]"), {}, 3, WsJsonIntComparison::Lt));
    CHECK(compare(lit_str("[1]"), {}, (-2147483647 - 1), WsJsonIntComparison::Gt));
    CHECK(compare(lit_str("[1]"), {}, 2147483647, WsJsonIntComparison::Lt));
    // Deliberately exercise the invalid-operation fail-closed branch.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    CHECK_FALSE(compare(lit_str("[1,2]"), {}, 2, static_cast<WsJsonIntComparison>(255)));
    const Str kScalars[] = {lit_str("null"), lit_str("true"), lit_str("1"), lit_str("\"x\"")};
    for (const Str kScalar : kScalars) {
        CHECK_FALSE(valid(kScalar, {}));
        CHECK_FALSE(compare(kScalar, {}, 0, WsJsonIntComparison::Eq));
    }
    CHECK_FALSE(valid(lit_str("{"), {}));
    CHECK_FALSE(valid(lit_str("{}"), lit_str("/missing")));
    CHECK_FALSE(ws_json_count_at_path(nullptr, 0x100000001ULL, {}));
    CHECK_FALSE(ws_json_count_at_path(reinterpret_cast<const u8*>("[]"), 0x100000002ULL, {}));
    const char kNulPointerPayload[] = R"({"a\u0000b":[]})";
    const char kNulPointer[] = {'/', 'a', '\0', 'b'};
    CHECK(compare({kNulPointerPayload, static_cast<u32>(strlen(kNulPointerPayload))},
                  {kNulPointer, sizeof(kNulPointer)},
                  0,
                  WsJsonIntComparison::Eq));
    CHECK_FALSE(valid(lit_str(R"({"a":[],"\u0061":[]})"), {}));
    char bounded[json::kMaxBytes + 1];
    memset(bounded, ' ', sizeof(bounded));
    bounded[0] = '[';
    bounded[1] = ']';
    CHECK(ws_json_count_at_path(reinterpret_cast<const u8*>(bounded), json::kMaxBytes, {}));
    CHECK_FALSE(ws_json_count_at_path(reinterpret_cast<const u8*>(bounded), sizeof(bounded), {}));

    char reused[] = "[1]";
    const Str kReusedView{reused, static_cast<u32>(strlen(reused))};
    CHECK(compare(kReusedView, {}, 1, WsJsonIntComparison::Eq));
    reused[1] = ' ';
    CHECK(compare(kReusedView, {}, 0, WsJsonIntComparison::Eq));
    reused[1] = 'x';
    CHECK_FALSE(valid(kReusedView, {}));
    reused[1] = ' ';
    CHECK(valid(kReusedView, {}));
}

TEST(ws_terminate, json_string_lookup_decodes_and_reuses_bounded_workspace) {
    const Str kPaths[] = {lit_str("/kind"), lit_str("/empty"), lit_str("/nul"), lit_str("")};
    const char* const kPayloads[] = {R"({"kind":"subscribe","empty":"","nul":"a\u0000b"})",
                                     R"({"kind":"sub\u0073cribe","empty":"","nul":"a\u0000b"})",
                                     R"({"kind":null,"empty":3,"nul":false})",
                                     R"("root")"};
    const char kExpectedNul[] = {'a', '\0', 'b'};
    CHECK(ws_json_string_at_path(
        reinterpret_cast<const u8*>(kPayloads[0]), strlen(kPayloads[0]), kPaths[0]));
    CHECK(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                        strlen(kPayloads[0]),
                                        kPaths[0],
                                        lit_str("subscribe")));
    CHECK(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[1]),
                                        strlen(kPayloads[1]),
                                        kPaths[0],
                                        lit_str("subscribe")));
    CHECK(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(kPayloads[0]), strlen(kPayloads[0]), kPaths[1], lit_str("")));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                         strlen(kPayloads[0]),
                                         kPaths[0],
                                         lit_str("sub"),
                                         WsJsonStringMatch::Prefix));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[1]),
                                         strlen(kPayloads[1]),
                                         kPaths[0],
                                         lit_str("scribe"),
                                         WsJsonStringMatch::Suffix));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                         strlen(kPayloads[0]),
                                         kPaths[0],
                                         lit_str("bscr"),
                                         WsJsonStringMatch::Contains));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                         strlen(kPayloads[0]),
                                         kPaths[2],
                                         {kExpectedNul + 1, 1},
                                         WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                               strlen(kPayloads[0]),
                                               kPaths[0],
                                               lit_str("."),
                                               WsJsonStringMatch::Contains));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                         strlen(kPayloads[0]),
                                         kPaths[0],
                                         {nullptr, 0},
                                         WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[2]),
                                               strlen(kPayloads[2]),
                                               kPaths[0],
                                               {nullptr, 0},
                                               WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                               strlen(kPayloads[0]),
                                               kPaths[0],
                                               lit_str("subscribes"),
                                               WsJsonStringMatch::Prefix));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                               strlen(kPayloads[0]),
                                               kPaths[0],
                                               lit_str("subscribes"),
                                               WsJsonStringMatch::Suffix));
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): exercise invalid enum handling.
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                               strlen(kPayloads[0]),
                                               kPaths[0],
                                               lit_str("needle"),
                                               static_cast<WsJsonStringMatch>(255)));
    const char kEuroPayload[] = R"({"kind":"\u20ac"})";
    const char kEuro[] = {char(0xe2), char(0x82), char(0xac)};
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kEuroPayload),
                                         strlen(kEuroPayload),
                                         kPaths[0],
                                         {kEuro, sizeof(kEuro)},
                                         WsJsonStringMatch::Equal));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kEuroPayload),
                                         strlen(kEuroPayload),
                                         kPaths[0],
                                         {kEuro, sizeof(kEuro)},
                                         WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                               strlen(kPayloads[0]),
                                               lit_str("/missing"),
                                               {nullptr, 0},
                                               WsJsonStringMatch::Contains));
    CHECK(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                        strlen(kPayloads[0]),
                                        kPaths[2],
                                        {kExpectedNul, sizeof(kExpectedNul)}));
    CHECK_FALSE(ws_json_string_at_path(
        reinterpret_cast<const u8*>(kPayloads[2]), strlen(kPayloads[2]), kPaths[0]));
    CHECK_FALSE(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[2]),
                                              strlen(kPayloads[2]),
                                              kPaths[0],
                                              lit_str("subscribe")));
    CHECK(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[3]),
                                        strlen(kPayloads[3]),
                                        kPaths[3],
                                        lit_str("root")));
    CHECK_FALSE(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                              0x100000002ULL,
                                              kPaths[0],
                                              lit_str("subscribe")));
    CHECK_FALSE(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(kPayloads[0]),
                                              strlen(kPayloads[0]),
                                              {nullptr, 1},
                                              lit_str("subscribe")));
    CHECK_FALSE(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(kPayloads[0]), strlen(kPayloads[0]), kPaths[0], {nullptr, 1}));

    char reused[] = R"({"type":"subscribe"})";
    const u32 kReusedLen = static_cast<u32>(strlen(reused));
    CHECK(ws_json_has_path(reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type")));
    CHECK(
        ws_json_string_at_path(reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type")));
    CHECK(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type"), lit_str("subscribe")));
    reused[9] = 'd';
    reused[10] = 'i';
    reused[11] = 'f';
    reused[12] = 'f';
    reused[13] = 'e';
    reused[14] = 'r';
    reused[15] = 'e';
    reused[16] = 'n';
    reused[17] = 't';  // Same address and size, different message.
    CHECK_FALSE(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type"), lit_str("subscribe")));
    CHECK(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type"), lit_str("different")));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(reused),
                                         kReusedLen,
                                         lit_str("/type"),
                                         lit_str("diff"),
                                         WsJsonStringMatch::Prefix));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(reused),
                                         kReusedLen,
                                         lit_str("/type"),
                                         lit_str("rent"),
                                         WsJsonStringMatch::Suffix));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(reused),
                                         kReusedLen,
                                         lit_str("/type"),
                                         lit_str("ffe"),
                                         WsJsonStringMatch::Contains));
    reused[0] = 'x';
    reused[1] = ' ';
    size_t fill = 0;
    REQUIRE(!sub_overflow(kReusedLen, 2, &fill));
    memset(reused + 2, ' ', fill);
    CHECK_FALSE(
        ws_json_string_at_path(reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type")));
    const char kValidMessage[] = R"({"type":"subscribe"})";
    memcpy(reused, kValidMessage, sizeof(kValidMessage));
    CHECK(ws_json_string_equals_at_path(
        reinterpret_cast<const u8*>(reused), kReusedLen, lit_str("/type"), lit_str("subscribe")));

    char long_payload[json::kMaxBytes];
    char long_needle[1025];
    long_payload[0] = '"';
    memset(long_payload + 1, 'a', sizeof(long_payload) - 2);
    long_payload[sizeof(long_payload) - 1] = '"';
    memset(long_needle, 'a', sizeof(long_needle) - 1);
    long_needle[sizeof(long_needle) - 1] = 'b';
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(long_payload),
                                               sizeof(long_payload),
                                               kPaths[3],
                                               {long_needle, sizeof(long_needle)},
                                               WsJsonStringMatch::Contains));
    CHECK(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(long_payload),
                                         sizeof(long_payload),
                                         kPaths[3],
                                         {long_needle, sizeof(long_needle) - 1},
                                         WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_string_matches_at_path(reinterpret_cast<const u8*>(long_payload),
                                               sizeof(long_payload),
                                               kPaths[3],
                                               {long_needle, sizeof(long_needle)},
                                               WsJsonStringMatch::Prefix));
}

TEST(ws_terminate, json_bool_lookup_accepts_false_and_reuses_bounded_workspace) {
    const char* const kTrue = R"({"enabled":true})";
    const char* const kFalse = R"({"enabled":false})";
    const char* const kWrongKinds[] = {R"({"enabled":null})",
                                       R"({"enabled":0})",
                                       R"({"enabled":"true"})",
                                       R"({"enabled":[]})",
                                       R"({"enabled":{}})",
                                       R"({})",
                                       "{"};
    CHECK(ws_json_bool_at_path(
        reinterpret_cast<const u8*>(kTrue), strlen(kTrue), lit_str("/enabled")));
    CHECK(ws_json_bool_at_path(
        reinterpret_cast<const u8*>(kFalse), strlen(kFalse), lit_str("/enabled")));
    CHECK(ws_json_bool_at_path(reinterpret_cast<const u8*>("true"), 4, {}));
    CHECK(ws_json_bool_at_path(reinterpret_cast<const u8*>("false"), 5, {}));
    CHECK_FALSE(ws_json_bool_at_path(reinterpret_cast<const u8*>("true"), 4, lit_str("/")));
    CHECK(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(kTrue), strlen(kTrue), lit_str("/enabled"), true));
    CHECK_FALSE(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(kTrue), strlen(kTrue), lit_str("/enabled"), false));
    CHECK(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(kFalse), strlen(kFalse), lit_str("/enabled"), false));
    CHECK_FALSE(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(kFalse), strlen(kFalse), lit_str("/enabled"), true));
    for (const char* payload : kWrongKinds) {
        CHECK_FALSE(ws_json_bool_at_path(
            reinterpret_cast<const u8*>(payload), strlen(payload), lit_str("/enabled")));
        CHECK_FALSE(ws_json_bool_equals_at_path(
            reinterpret_cast<const u8*>(payload), strlen(payload), lit_str("/enabled"), false));
    }
    CHECK_FALSE(ws_json_bool_at_path(
        reinterpret_cast<const u8*>(kTrue), 0x100000002ULL, lit_str("/enabled")));
    CHECK_FALSE(ws_json_bool_at_path(nullptr, 1, lit_str("/enabled")));
    CHECK_FALSE(
        ws_json_bool_at_path(reinterpret_cast<const u8*>(kTrue), strlen(kTrue), {nullptr, 1}));

    char reused[] = R"({"v":true })";
    const u32 kLen = static_cast<u32>(strlen(reused));
    CHECK(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(reused), kLen, lit_str("/v"), true));
    reused[5] = 'f';
    reused[6] = 'a';
    reused[7] = 'l';
    reused[8] = 's';
    reused[9] = 'e';  // Same address and length, opposite bool value.
    CHECK(ws_json_bool_at_path(reinterpret_cast<const u8*>(reused), kLen, lit_str("/v")));
    CHECK(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(reused), kLen, lit_str("/v"), false));
    reused[5] = 'n';
    reused[6] = 'u';
    reused[7] = 'l';
    reused[8] = 'l';
    reused[9] = ' ';
    CHECK_FALSE(ws_json_bool_at_path(reinterpret_cast<const u8*>(reused), kLen, lit_str("/v")));
    reused[5] = 't';
    reused[6] = 'r';
    reused[7] = 'u';
    reused[8] = 'e';
    reused[9] = ' ';
    CHECK(ws_json_bool_equals_at_path(
        reinterpret_cast<const u8*>(reused), kLen, lit_str("/v"), true));
}

TEST(ws_terminate, json_int_lookup_is_exact_signed64_and_reuses_bounded_workspace) {
    const char* const kMin = "-9223372036854775808";
    const char* const kMax = "9223372036854775807";
    const char* const kInvalid[] = {"1.0",
                                    "1e0",
                                    "9223372036854775808",
                                    "-9223372036854775809",
                                    "true",
                                    "null",
                                    "\"1\"",
                                    "[]",
                                    "{}",
                                    ""};
    constexpr i64 kMinValue = (-9223372036854775807LL - 1);
    constexpr i64 kMaxValue = 9223372036854775807LL;
    CHECK(ws_json_int_at_path(reinterpret_cast<const u8*>(kMin), strlen(kMin), {}));
    CHECK(ws_json_int_at_path(reinterpret_cast<const u8*>(kMax), strlen(kMax), {}));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(kMin), strlen(kMin), {}, kMinValue, WsJsonIntComparison::Eq));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(kMax), strlen(kMax), {}, kMaxValue, WsJsonIntComparison::Eq));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(kMin), strlen(kMin), {}, 0, WsJsonIntComparison::Lt));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(kMax), strlen(kMax), {}, 0, WsJsonIntComparison::Gt));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>("-0"), 2, {}, 0, WsJsonIntComparison::Eq));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>("2147483648"), 10, {}, 2147483647, WsJsonIntComparison::Gt));
    for (const char* payload : kInvalid) {
        CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>(payload), strlen(payload), {}));
        CHECK_FALSE(ws_json_int_compare_at_path(
            reinterpret_cast<const u8*>(payload), strlen(payload), {}, 0, WsJsonIntComparison::Eq));
    }
    const char* const kField = R"({"v":-9223372036854775808})";
    CHECK(ws_json_int_compare_at_path(reinterpret_cast<const u8*>(kField),
                                      strlen(kField),
                                      lit_str("/v"),
                                      kMinValue,
                                      WsJsonIntComparison::Eq));
    CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>("{}"), 2, lit_str("/v")));
    CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>(kMin), 0x100000002ULL, {}));
    CHECK_FALSE(ws_json_int_at_path(nullptr, 1, {}));
    CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>(kMin), strlen(kMin), {nullptr, 1}));

    char reused[] = R"({"v":1  })";
    const u32 kLen = static_cast<u32>(strlen(reused));
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(reused), kLen, lit_str("/v"), 1, WsJsonIntComparison::Eq));
    reused[5] = '9';
    CHECK(ws_json_int_compare_at_path(
        reinterpret_cast<const u8*>(reused), kLen, lit_str("/v"), 9, WsJsonIntComparison::Eq));
    reused[5] = 'x';
    CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>(reused), kLen, lit_str("/v")));
    reused[5] = '1';
    CHECK(ws_json_int_at_path(reinterpret_cast<const u8*>(reused), kLen, lit_str("/v")));

    char oversized[json::kMaxBytes + 1];
    memset(oversized, ' ', sizeof(oversized));
    oversized[0] = '1';
    CHECK_FALSE(ws_json_int_at_path(reinterpret_cast<const u8*>(oversized), sizeof(oversized), {}));

    char too_many_nodes[json::kMaxBytes];
    u32 at = 0;
    const char kPrefix[] = R"({"v":1,"a":[)";
    test::append_test_bytes(too_many_nodes, at, kPrefix, sizeof(kPrefix) - 1);
    for (::safecpp::range_int<0, __int128_t{json::kMaxNodes} + 1> i; i < json::kMaxNodes; ++i) {
        if (i.to<unsigned>() != 0) test::append_test_byte(too_many_nodes, at) = ',';
        test::append_test_byte(too_many_nodes, at) = '0';
    }
    test::append_test_byte(too_many_nodes, at) = ']';
    test::append_test_byte(too_many_nodes, at) = '}';
    CHECK_FALSE(
        ws_json_int_at_path(reinterpret_cast<const u8*>(too_many_nodes), at, lit_str("/v")));
}

namespace {
constexpr bool kMaskDirections[] = {false, true};

// A recording handler whose verdict is configurable.
struct Recorder {
    int calls = 0;
    WsOpcode last_op = WsOpcode::Text;
    u64 last_len = 0;
    u8 last_first = 0;
    WsFrameAction verdict = WsFrameAction::Forward;
    bool drop_text = false;
    bool close_now = false;
    bool last_from_client = false;
    bool drop_client = false;  // drop only the client→upstream leg (exercises from_client)
};
WsFrameAction record(void* c, WsOpcode op, const u8* payload, u64 len, bool from_client) {
    auto* r = static_cast<Recorder*>(c);
    test::add_test_count(r->calls);
    r->last_op = op;
    r->last_len = len;
    r->last_first = len ? payload[0] : 0;
    r->last_from_client = from_client;
    if (r->close_now) return WsFrameAction::Close;
    if (r->drop_text && op == WsOpcode::Text) return WsFrameAction::Drop;
    if (r->drop_client && from_client) return WsFrameAction::Drop;
    return r->verdict;
}

const u8 kKeyIn[4] = {0x11, 0x22, 0x33, 0x44};

// Append one frame and return the length of that frame.
template <size_t Capacity, typename Count>
size_t append_ws_frame(u8 (&buf)[Capacity],
                       Count& used,
                       WsOpcode op,
                       bool fin,
                       bool masked,
                       const u8* payload,
                       size_t len) {
    u8 header[kWsMaxHeaderSize];
    const auto header_size = ws_write_header(header, op, fin, masked, kKeyIn, len);
    size_t total = 0;
    if (header_size > sizeof(header) || add_overflow(header_size, len, &total))
        test::test_arithmetic_failure();
    test::append_test_bytes(buf, used, header, header_size);
    const auto payload_offset = used;
    test::append_test_bytes(buf, used, payload, len);
    if (masked && len != 0) ws_unmask(buf + payload_offset, len, kKeyIn);
    return total;
}

template <size_t Capacity>
size_t build_at(u8 (&buf)[Capacity],
                size_t offset,
                WsOpcode op,
                bool fin,
                bool masked,
                const u8* payload,
                size_t len) {
    return append_ws_frame(buf, offset, op, fin, masked, payload, len);
}

template <size_t Capacity>
size_t build(
    u8 (&buf)[Capacity], WsOpcode op, bool fin, bool masked, const u8* payload, size_t len) {
    return build_at(buf, 0, op, fin, masked, payload, len);
}

i64 add_ws_fixture_bytes(i64 first, i64 second) {
    i64 total = 0;
    if (add_overflow(first, second, &total)) test::test_arithmetic_failure();
    return total;
}

constexpr WsFrameAction kBranchCloseActions[] = {WsFrameAction::ClosePolicy0,
                                                 WsFrameAction::ClosePolicy1,
                                                 WsFrameAction::ClosePolicy2,
                                                 WsFrameAction::ClosePolicy3};
constexpr WsFrameAction kBranchTextActions[] = {WsFrameAction::ForwardTextPolicy0,
                                                WsFrameAction::ForwardTextPolicy1,
                                                WsFrameAction::ForwardTextPolicy2,
                                                WsFrameAction::ForwardTextPolicy3};

i64 remaining_ws_fixture_bytes(i64 length, i64 offset) {
    i64 remaining = 0;
    if (offset < 0 || sub_overflow(length, offset, &remaining) || remaining < 0)
        test::test_arithmetic_failure();
    return remaining;
}

// Parse one complete frame, copying its unmasked payload without crossing either span.
template <size_t Capacity, size_t PayloadCapacity>
size_t parse_one(const u8 (&buf)[Capacity],
                 i64 len,
                 bool masked,
                 WsFrameHeader* h,
                 u8 (&pl)[PayloadCapacity],
                 i64 offset = 0) {
    if (offset < 0 || len > Capacity || len <= offset) return 0;
    const i64 remaining = remaining_ws_fixture_bytes(len, offset);
    const u8* const frame = buf + offset;
    if (ws_parse_header(frame, remaining, masked, h) != ParseStatus::Complete) return 0;
    size_t total = 0;
    if (h->payload_len < 0 || h->payload_len > PayloadCapacity ||
        add_overflow(h->header_len, h->payload_len, &total) || total > remaining)
        return 0;
    const auto payload_size = test::checked_test_integer<size_t>(h->payload_len);
    if (payload_size != 0) {
        __builtin_memcpy(pl, frame + h->header_len, payload_size);
        if (h->masked) ws_unmask(pl, h->payload_len, h->mask_key);
    }
    return total;
}

WsInspector make_state(bool masked) {
    WsInspector st;
    st.masked = masked;
    st.from_client = masked;  // the masked leg is the client→upstream direction
    st.max_message_size = 1u << 20;
    st.mask_rng = 0xC0FFEEull;  // Legacy inspector field; mask keys come from RAND_bytes.
    return st;
}

}  // namespace

TEST(ws_terminate, json_string_rewrite_decodes_copies_and_supports_both_roles) {
    const WsTextRewrite recipe{{"<", 1}, {">", 1}, {"/a~1b/~0/name", 13}, WsTextSource::JsonString};
    const char json_payload[] = R"({"a/b":{"~":{"name":"x\u0000\uD83D\uDE00"}}})";
    const Str expected{"<x\0\xf0\x9f\x98\x80>", 8};
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.forward_text = recipe;
        st.max_message_size = 128;
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[128], out[128], msg[128], decoded[128];
        const u32 n = build(in,
                            WsOpcode::Binary,
                            true,
                            masked,
                            reinterpret_cast<const u8*>(json_payload),
                            sizeof(json_payload) - 1);
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
        CHECK_EQ(used, n);
        WsFrameHeader h{};
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(h.opcode == WsOpcode::Text);
        CHECK_EQ(h.payload_len, expected.len.value());
        CHECK(memcmp(decoded, expected.ptr, expected.len.value()) == 0);
        u8 original_output[128];
        memcpy(original_output, out, produced);
        const char overwrite[] = R"("overwrite the thread-local decoder scratch")";
        CHECK_FALSE(ws_json_string_equals_at_path(reinterpret_cast<const u8*>(overwrite),
                                                  sizeof(overwrite) - 1,
                                                  {},
                                                  lit_str("not equal")));
        CHECK(memcmp(out, original_output, produced) == 0);
    }
}

TEST(ws_terminate, json_number_text_rewrite_preserves_lexeme_and_copies_for_both_roles) {
    const char* tokens[] = {
        "-0", "1.2300", "1e+09", "1E-0002", "123456789012345678901234567890123456789"};
    for (const char* token : tokens) {
        char payload[96];
        const int payload_len = snprintf(payload, sizeof(payload), "{\"n\":%s}", token);
        REQUIRE(payload_len > 0);
        for (bool masked : kMaskDirections) {
            WsInspector st = make_state(masked);
            st.forward_text = {{"<", 1}, {">", 1}, {"/n", 2}, WsTextSource::JsonNumberText};
            st.max_message_size = 128;
            Recorder r;
            r.verdict = WsFrameAction::ForwardText;
            u8 in[128], out[128], msg[128], decoded[128];
            const u32 n = build(in,
                                WsOpcode::Binary,
                                true,
                                masked,
                                reinterpret_cast<const u8*>(payload),
                                static_cast<u32>(payload_len));
            i64 used = 0, produced = 0;
            REQUIRE(
                ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
            CHECK_EQ(used, n);
            WsFrameHeader h{};
            REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
            CHECK(h.opcode == WsOpcode::Text);
            char expected[96];
            const int expected_len = snprintf(expected, sizeof(expected), "<%s>", token);
            REQUIRE(expected_len > 0);
            CHECK_EQ(h.payload_len, expected_len);
            CHECK(memcmp(decoded, expected, static_cast<u32>(expected_len)) == 0);
            u8 stable[128];
            memcpy(stable, out, produced);
            const char clobber[] = R"({"n":2})";
            CHECK(ws_json_number_text_at_path(
                reinterpret_cast<const u8*>(clobber), sizeof(clobber) - 1, lit_str("/n")));
            CHECK(memcmp(stable, out, produced) == 0);
        }
    }
}

TEST(ws_terminate, json_number_text_fragment_with_ping_preserves_both_roles) {
    const char payload[] = R"({"n":1.2300e+999})";
    const u32 payload_len = sizeof(payload) - 1;
    const u32 split = payload_len / 2;
    const u8 ping_payload[] = {'p'};
    const char expected[] = "<1.2300e+999>";
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.forward_text = {{"<", 1}, {">", 1}, {"/n", 2}, WsTextSource::JsonNumberText};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[256], out[256], msg[128], decoded[128];
        u32 input_len =
            build(in, WsOpcode::Binary, false, masked, reinterpret_cast<const u8*>(payload), split);
        append_ws_frame(in, input_len, WsOpcode::Ping, true, masked, ping_payload, 1);
        append_ws_frame(in,
                        input_len,
                        WsOpcode::Continuation,
                        true,
                        masked,
                        reinterpret_cast<const u8*>(payload + split),
                        payload_len - split);
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           input_len,
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, input_len);
        CHECK_EQ(r.calls, 1);
        WsFrameHeader ping{};
        const u32 ping_len = parse_one(out, produced, masked, &ping, decoded);
        REQUIRE(ping_len != 0);
        CHECK(ping.opcode == WsOpcode::Ping);
        CHECK_EQ(ping.payload_len, 1u);
        CHECK_EQ(decoded[0], static_cast<u8>('p'));
        WsFrameHeader text{};
        const auto text_len = parse_one(out, produced, masked, &text, decoded, ping_len);
        REQUIRE(text_len != 0);
        CHECK_EQ(add_ws_fixture_bytes(ping_len, text_len), produced);
        CHECK(text.opcode == WsOpcode::Text);
        CHECK_EQ(text.payload_len, sizeof(expected) - 1);
        CHECK(memcmp(decoded, expected, sizeof(expected) - 1) == 0);
    }
}

TEST(ws_terminate, json_stringify_uses_compact_document_writer_semantics) {
    struct ValueCase {
        const char* input;
        const char* expected;
    };
    const ValueCase values[] = {{"null", "null"},
                                {"false", "false"},
                                {"-0", "-0"},
                                {"\"a\\u0062\"", "\"ab\""},
                                {"[]", "[]"},
                                {"{}", "{}"},
                                {"[1,{\"x\":\"y\"}]", "[1,{\"x\":\"y\"}]"}};
    for (const auto& value : values) {
        const u32 input_len = static_cast<u32>(strlen(value.input));
        const u32 expected_len = static_cast<u32>(strlen(value.expected));
        CHECK(ws_json_stringify_at_path(reinterpret_cast<const u8*>(value.input), input_len, {}));
        CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(value.input),
                                                input_len,
                                                {},
                                                {value.expected, expected_len},
                                                WsJsonStringMatch::Equal));
    }

    const char input[] =
        R"( { "k\u0065y" : [ true , null , -0, 1.2300e+999 ], "s" : "\b\u0061" } )";
    const char expected[] = R"({"key":[true,null,-0,1.2300e+999],"s":"\u0008a"})";
    const u32 input_len = sizeof(input) - 1;
    const u32 expected_len = sizeof(expected) - 1;
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(input),
                                            input_len,
                                            {},
                                            {expected, expected_len},
                                            WsJsonStringMatch::Equal));
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(input),
                                            input_len,
                                            {},
                                            lit_str("{\"key\""),
                                            WsJsonStringMatch::Prefix));
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(input),
                                            input_len,
                                            {},
                                            lit_str("}"),
                                            WsJsonStringMatch::Suffix));
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(input),
                                            input_len,
                                            {},
                                            lit_str("1.2300e+999"),
                                            WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(input),
                                                  input_len,
                                                  {},
                                                  lit_str("{}"),
                                                  WsJsonStringMatch::Equal));
    CHECK(ws_json_stringify_matches_at_path(
        reinterpret_cast<const u8*>(input), input_len, {}, {}, WsJsonStringMatch::Contains));
    // An empty needle still executes the serializer and fails on invalid or oversized output.
    CHECK_FALSE(ws_json_stringify_matches_at_path(
        reinterpret_cast<const u8*>("{\"a\":1,\"a\":2}"), 13, {}, {}, WsJsonStringMatch::Contains));
    CHECK_FALSE(ws_json_stringify_at_path(
        reinterpret_cast<const u8*>(input), input_len, lit_str("/missing")));

    const char selected[] = R"({"items":[0,{"x":1.2300}]})";
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(selected),
                                            sizeof(selected) - 1,
                                            lit_str("/items/1"),
                                            lit_str("{\"x\":1.2300}"),
                                            WsJsonStringMatch::Equal));

    char expanded[json::kMaxBytes];
    u32 expanded_len = 0;
    const char prefix[] = R"({"v":")";
    test::append_test_bytes(expanded, expanded_len, prefix, sizeof(prefix) - 1);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<1400>::constant<1400>()) {
        test::append_test_byte(expanded, expanded_len) = '\\';
        test::append_test_byte(expanded, expanded_len) = 'b';
    }
    test::append_test_byte(expanded, expanded_len) = '"';
    test::append_test_byte(expanded, expanded_len) = '}';
    CHECK_FALSE(ws_json_stringify_at_path(
        reinterpret_cast<const u8*>(expanded), expanded_len, lit_str("/v")));
    CHECK_FALSE(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(expanded),
                                                  expanded_len,
                                                  lit_str("/v"),
                                                  {},
                                                  WsJsonStringMatch::Contains));
    char oversized[json::kMaxBytes + 1];
    memcpy(oversized, "null ", 5);
    memset(oversized + 5, ' ', sizeof(oversized) - 5);
    CHECK_FALSE(
        ws_json_stringify_at_path(reinterpret_cast<const u8*>(oversized), sizeof(oversized), {}));
}

TEST(ws_terminate, json_stringify_rewrites_and_defers_fragmented_message_after_ping) {
    const char payload[] = R"( { "v" : "small", "n":1.2300e+999 } )";
    const char serialized[] = R"({"v":"small","n":1.2300e+999})";
    const u32 payload_len = sizeof(payload) - 1;
    const u32 split = payload_len / 2;
    char large_prefix[8500];
    memset(large_prefix, 'P', sizeof(large_prefix));
    const u8 ping_payload[] = {'p'};
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.max_message_size = 12000;
        st.forward_text = {
            {large_prefix, sizeof(large_prefix)}, {"!", 1}, {}, WsTextSource::JsonStringify};
        Recorder recorder;
        recorder.verdict = WsFrameAction::ForwardText;
        u8 in[256], out[SlicePool::kSliceSize], retry_out[SlicePool::kSliceSize];
        u8 message[json::kMaxBytes], decoded[SlicePool::kSliceSize];
        u32 input_len =
            build(in, WsOpcode::Binary, false, masked, reinterpret_cast<const u8*>(payload), split);
        const auto ping_len = build_at(
            in, input_len, WsOpcode::Ping, true, masked, ping_payload, sizeof(ping_payload));
        test::add_test_count(input_len, ping_len);
        const u32 continuation_offset = input_len;
        const auto continuation_len = build_at(in,
                                               continuation_offset,
                                               WsOpcode::Continuation,
                                               true,
                                               masked,
                                               reinterpret_cast<const u8*>(payload + split),
                                               payload_len - split);
        test::add_test_count(input_len, continuation_len);

        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           input_len,
                           out,
                           sizeof(out),
                           message,
                           sizeof(message),
                           record,
                           &recorder,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, continuation_offset);
        CHECK_EQ(recorder.calls, 0u);
        WsFrameHeader ping{};
        REQUIRE_EQ(parse_one(out, produced, masked, &ping, decoded), ping_len);
        CHECK(ping.opcode == WsOpcode::Ping);
        CHECK_EQ(decoded[0], static_cast<u8>('p'));

        i64 retry_used = 0, retry_produced = 0;
        REQUIRE(ws_inspect(st,
                           in + used,
                           remaining_ws_fixture_bytes(input_len, used),
                           retry_out,
                           sizeof(retry_out),
                           message,
                           sizeof(message),
                           record,
                           &recorder,
                           &retry_used,
                           &retry_produced) == WsInspectStatus::Ok);
        CHECK_EQ(retry_used, continuation_len);
        CHECK_EQ(recorder.calls, 1u);
        WsFrameHeader text{};
        REQUIRE_EQ(parse_one(retry_out, retry_produced, masked, &text, decoded), retry_produced);
        CHECK(text.opcode == WsOpcode::Text);
        CHECK_EQ(text.payload_len, sizeof(large_prefix) + sizeof(serialized) - 1 + 1);
        CHECK(memcmp(decoded, large_prefix, sizeof(large_prefix)) == 0);
        CHECK(memcmp(decoded + sizeof(large_prefix), serialized, sizeof(serialized) - 1) == 0);
        REQUIRE_GT(text.payload_len, 0);
        CHECK_EQ(decoded[remaining_ws_fixture_bytes(text.payload_len, 1)], u8{'!'});
    }
}

TEST(ws_terminate, json_number_text_binding_and_rewrite_fail_closed) {
    const char* numbers[] = {"-0", "1.2300e+999", "92233720368547758081234567890"};
    for (const char* number : numbers) {
        char payload[96];
        const int payload_len = snprintf(payload, sizeof(payload), "{\"n\":%s}", number);
        REQUIRE(payload_len > 0);
        const Str kToken{number, static_cast<u32>(strlen(number))};
        CHECK(ws_json_number_text_at_path(
            reinterpret_cast<const u8*>(payload), static_cast<u32>(payload_len), lit_str("/n")));
        CHECK(ws_json_number_text_matches_at_path(reinterpret_cast<const u8*>(payload),
                                                  static_cast<u32>(payload_len),
                                                  lit_str("/n"),
                                                  kToken,
                                                  WsJsonStringMatch::Equal));
        CHECK(ws_json_number_text_matches_at_path(reinterpret_cast<const u8*>(payload),
                                                  static_cast<u32>(payload_len),
                                                  lit_str("/n"),
                                                  {kToken.ptr, 1},
                                                  WsJsonStringMatch::Prefix));
        const auto last = ::rut::test::checked_test_difference(kToken.len.value(), 1);
        CHECK(ws_json_number_text_matches_at_path(reinterpret_cast<const u8*>(payload),
                                                  payload_len,
                                                  lit_str("/n"),
                                                  {kToken.ptr + last, 1},
                                                  WsJsonStringMatch::Suffix));
        CHECK(ws_json_number_text_matches_at_path(reinterpret_cast<const u8*>(payload),
                                                  static_cast<u32>(payload_len),
                                                  lit_str("/n"),
                                                  lit_str("."),
                                                  WsJsonStringMatch::Contains) ==
              (memchr(number, '.', kToken.len.value()) != nullptr));
    }
    const char* non_numbers[] = {
        "{", "{}", R"({"n":null})", R"({"n":"1"})", R"({"n":true})", R"({"n":[]})", R"({"n":{}})"};
    for (const char* payload : non_numbers)
        CHECK_FALSE(ws_json_number_text_at_path(
            reinterpret_cast<const u8*>(payload), strlen(payload), lit_str("/n")));
    const char invalid_pointer_payload[] = R"({"n":1})";
    CHECK_FALSE(ws_json_number_text_at_path(reinterpret_cast<const u8*>(invalid_pointer_payload),
                                            sizeof(invalid_pointer_payload) - 1,
                                            lit_str("/n~2x")));
    CHECK_FALSE(ws_json_number_text_at_path(reinterpret_cast<const u8*>(invalid_pointer_payload),
                                            sizeof(invalid_pointer_payload) - 1,
                                            {nullptr, 1}));
    char oversized[json::kMaxBytes + 1];
    oversized[0] = '1';
    memset(oversized + 1, ' ', sizeof(oversized) - 1);
    CHECK_FALSE(
        ws_json_number_text_at_path(reinterpret_cast<const u8*>(oversized), sizeof(oversized), {}));

    auto rejects_parser_bound = [&](const char* bytes, u32 len) {
        json::Document document{};
        CHECK_FALSE(document.parse({bytes, len}));
        CHECK_FALSE(
            ws_json_number_text_at_path(reinterpret_cast<const u8*>(bytes), len, lit_str("/v")));
        CHECK_FALSE(
            ws_json_stringify_at_path(reinterpret_cast<const u8*>(bytes), len, lit_str("/v")));
        CHECK_FALSE(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(bytes),
                                                      len,
                                                      lit_str("/v"),
                                                      {},
                                                      WsJsonStringMatch::Contains));

        auto bounded = make_state(false);
        bounded.forward_text = {{}, {}, lit_str("/v"), WsTextSource::JsonNumberText};
        Recorder recorder;
        recorder.verdict = WsFrameAction::ForwardText;
        u8 input[json::kMaxBytes + 128], output[json::kMaxBytes + 128], message[json::kMaxBytes];
        const u32 frame_len =
            build(input, WsOpcode::Binary, true, false, reinterpret_cast<const u8*>(bytes), len);
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(bounded,
                         input,
                         frame_len,
                         output,
                         sizeof(output),
                         message,
                         sizeof(message),
                         record,
                         &recorder,
                         &used,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);

        auto stringify = make_state(false);
        stringify.forward_text = {{}, {}, lit_str("/v"), WsTextSource::JsonStringify};
        Recorder stringify_recorder;
        stringify_recorder.verdict = WsFrameAction::ForwardText;
        CHECK(ws_inspect(stringify,
                         input,
                         frame_len,
                         output,
                         sizeof(output),
                         message,
                         sizeof(message),
                         record,
                         &stringify_recorder,
                         &used,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    };
    char too_many_nodes[json::kMaxBytes];
    u32 nodes_len = 0;
    const char kNodePrefix[] = R"({"v":1,"a":[)";
    test::append_test_bytes(too_many_nodes, nodes_len, kNodePrefix, sizeof(kNodePrefix) - 1);
    for (::safecpp::range_int<0, __int128_t{json::kMaxNodes} + 1> i; i < json::kMaxNodes; ++i) {
        if (i.to<unsigned>() != 0) test::append_test_byte(too_many_nodes, nodes_len) = ',';
        test::append_test_byte(too_many_nodes, nodes_len) = '0';
    }
    test::append_test_byte(too_many_nodes, nodes_len) = ']';
    test::append_test_byte(too_many_nodes, nodes_len) = '}';
    rejects_parser_bound(too_many_nodes, nodes_len);

    const char within_depth[] = R"({"v":1,"a":[[0]]})";
    CHECK(ws_json_number_text_at_path(
        reinterpret_cast<const u8*>(within_depth), sizeof(within_depth) - 1, lit_str("/v")));
    CHECK(ws_json_stringify_matches_at_path(reinterpret_cast<const u8*>(within_depth),
                                            sizeof(within_depth) - 1,
                                            lit_str("/v"),
                                            lit_str("1"),
                                            WsJsonStringMatch::Equal));

    char too_deep[json::kMaxBytes];
    u32 depth_len = 0;
    const char kDepthPrefix[] = R"({"v":1,"a":)";
    test::append_test_bytes(too_deep, depth_len, kDepthPrefix, sizeof(kDepthPrefix) - 1);
    for (::safecpp::range_int<0> i; i < json::kMaxDepth + 1; ++i)
        test::append_test_byte(too_deep, depth_len) = '[';
    test::append_test_byte(too_deep, depth_len) = '1';
    for (::safecpp::range_int<0> i; i < json::kMaxDepth + 1; ++i)
        test::append_test_byte(too_deep, depth_len) = ']';
    test::append_test_byte(too_deep, depth_len) = '}';
    rejects_parser_bound(too_deep, depth_len);

    auto st = make_state(false);
    st.forward_text = {{"123456", 6}, {"!", 1}, {"/n", 2}, WsTextSource::JsonNumberText};
    st.max_message_size = 7;
    Recorder r;
    r.verdict = WsFrameAction::ForwardText;
    const char payload[] = R"({"n":1})";
    u8 in[64], out[64], msg[64];
    const u32 n = build(
        in, WsOpcode::Text, true, false, reinterpret_cast<const u8*>(payload), sizeof(payload) - 1);
    i64 used = 0, produced = 0;
    CHECK(ws_inspect(st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(produced, 0u);
}

TEST(ws_terminate, json_string_rewrite_fails_closed_for_invalid_values_and_bounds) {
    const WsTextRewrite recipe{{"pre", 3}, {"!", 1}, {"/name", 5}, WsTextSource::JsonString};
    const char* invalid[] = {"{", "{}", R"({"name":null})", R"({"name":4})"};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        auto st = make_state(false);
        st.forward_text = i.to<unsigned>() == 4 ? WsTextRewrite{{"123456789012", 12},
                                                                {"!!", 2},
                                                                {"/name", 5},
                                                                WsTextSource::JsonString}
                                                : recipe;
        st.max_message_size = i.to<unsigned>() == 4 ? 16 : 64;
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        const char* payload = i.to<unsigned>() < 4 ? invalid[i.index()] : R"({"name":"abc"})";
        u8 in[64], out[64], msg[64];
        const u32 n = build(
            in, WsOpcode::Text, true, false, reinterpret_cast<const u8*>(payload), strlen(payload));
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(
                  st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
              WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, json_string_rewrite_handles_empty_root_and_fragmented_control_interleave) {
    const WsTextRewrite root{{}, {}, {}, WsTextSource::JsonString};
    for (bool masked : kMaskDirections) {
        {
            auto st = make_state(masked);
            st.forward_text = root;
            Recorder r;
            r.verdict = WsFrameAction::ForwardText;
            const char empty_json[] = "\"\"";
            u8 in[32], out[64], msg[64], decoded[8];
            const u32 n = build(in,
                                WsOpcode::Text,
                                true,
                                masked,
                                reinterpret_cast<const u8*>(empty_json),
                                sizeof(empty_json) - 1);
            i64 used = 0, produced = 0;
            REQUIRE(
                ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
            WsFrameHeader h{};
            REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
            CHECK(h.opcode == WsOpcode::Text);
            CHECK_EQ(h.payload_len, 0u);
        }
        {
            auto st = make_state(masked);
            st.forward_text = {{"<", 1}, {">", 1}, {"/name", 5}, WsTextSource::JsonString};
            Recorder r;
            r.verdict = WsFrameAction::ForwardText;
            const char json_payload[] = R"({"name":"a"})";
            const u32 split = 5;
            u8 in[64], out[128], msg[64], decoded[64];
            i64 used = 0, produced = 0;
            u32 n = build(in,
                          WsOpcode::Text,
                          false,
                          masked,
                          reinterpret_cast<const u8*>(json_payload),
                          split);
            REQUIRE(
                ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
            CHECK_EQ(produced, 0u);
            const u32 first_consumed = used;
            n = build(in, WsOpcode::Ping, true, masked, reinterpret_cast<const u8*>("p"), 1);
            append_ws_frame(in,
                            n,
                            WsOpcode::Continuation,
                            true,
                            masked,
                            reinterpret_cast<const u8*>(json_payload + split),
                            sizeof(json_payload) - 1 - split);
            used = 0;
            produced = 0;
            REQUIRE(
                ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
            CHECK_EQ(used, n);
            CHECK_GT(first_consumed, 0u);
            WsFrameHeader h{};
            const u32 ping = parse_one(out, produced, masked, &h, decoded);
            REQUIRE(ping != 0);
            CHECK(h.opcode == WsOpcode::Ping);
            REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded, ping),
                       remaining_ws_fixture_bytes(produced, ping));
            CHECK(h.opcode == WsOpcode::Text);
            CHECK_EQ(h.payload_len, 3u);
            CHECK(memcmp(decoded, "<a>", 3) == 0);
            CHECK_EQ(r.calls, 1);
        }
    }
}

TEST(ws_terminate, fixed_replacement_reassembles_and_preserves_control_frames) {
    const Str replacements[] = {{"", 0}, {"longer\0text", 11}, {"\x00\xff\x80", 3}};
    const WsTextSource sources[] = {WsTextSource::Literal, WsTextSource::LiteralBinary};
    for (WsTextSource source : sources) {
        for (bool masked : kMaskDirections) {
            for (Str replacement : replacements) {
                if (source == WsTextSource::Literal && !ws_valid_text_payload(replacement))
                    continue;
                WsInspector st = make_state(masked);
                st.forward_text = {replacement, {}, {}, source};
                Recorder r;
                r.verdict = WsFrameAction::ForwardText;
                u8 in[128], out[128], msg[128], decoded[128];
                i64 used = 0, produced = 0;
                const u8 first[] = {'x'};
                const u32 n = build(in, WsOpcode::Binary, false, masked, first, 1);
                REQUIRE(ws_inspect(st,
                                   in,
                                   n,
                                   out,
                                   sizeof(out),
                                   msg,
                                   sizeof(msg),
                                   record,
                                   &r,
                                   &used,
                                   &produced) == WsInspectStatus::Ok);
                CHECK_EQ(used, n);
                CHECK_EQ(produced, 0u);
                CHECK_EQ(r.calls, 0);
                const u32 ping = build(in, WsOpcode::Ping, true, masked, first, 1);
                const u32 continuation =
                    build_at(in, ping, WsOpcode::Continuation, true, masked, first, 1);
                REQUIRE(ws_inspect(st,
                                   in,
                                   add_ws_fixture_bytes(ping, continuation),
                                   out,
                                   sizeof(out),
                                   msg,
                                   sizeof(msg),
                                   record,
                                   &r,
                                   &used,
                                   &produced) == WsInspectStatus::Ok);
                CHECK_EQ(r.calls, 1);
                CHECK_EQ(r.last_len, 2u);
                CHECK(r.last_op == WsOpcode::Binary);
                WsFrameHeader h{};
                const u32 prefix = parse_one(out, produced, masked, &h, decoded);
                REQUIRE(prefix != 0);
                CHECK(h.opcode == WsOpcode::Ping);
                CHECK_EQ(decoded[0], 'x');
                REQUIRE(parse_one(out, produced, masked, &h, decoded, prefix) != 0);
                CHECK(h.opcode ==
                      (source == WsTextSource::LiteralBinary ? WsOpcode::Binary : WsOpcode::Text));
                CHECK_EQ(h.payload_len, replacement.len.value());
                CHECK(memcmp(decoded, replacement.ptr, replacement.len.value()) == 0);
            }
        }
    }
}

TEST(ws_terminate, fixed_replacement_retries_after_output_drain) {
    const WsTextSource sources[] = {WsTextSource::Literal, WsTextSource::LiteralBinary};
    for (WsTextSource source : sources) {
        for (bool masked : kMaskDirections) {
            WsInspector st = make_state(masked);
            st.forward_text = {{"a longer replacement", 20}, {}, {}, source};
            Recorder r;
            r.verdict = WsFrameAction::ForwardText;
            u8 in[64], out[40], msg[64], decoded[64];
            const u8 payload = 'x';
            const u32 one = build(in, WsOpcode::Text, true, masked, &payload, 1);
            const auto two = build_at(in, one, WsOpcode::Text, true, masked, &payload, 1);
            i64 used = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               add_ws_fixture_bytes(one, two),
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &used,
                               &produced) == WsInspectStatus::Ok);
            CHECK_EQ(used, one);
            CHECK_EQ(r.calls, 1);
            WsFrameHeader h{};
            REQUIRE(parse_one(out, produced, masked, &h, decoded) != 0);
            CHECK_EQ(h.payload_len, 20u);
            REQUIRE(ws_inspect(st,
                               in + used,
                               two,
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &used,
                               &produced) == WsInspectStatus::Ok);
            CHECK_EQ(used, two);
            CHECK_EQ(r.calls, 2);
            REQUIRE(parse_one(out, produced, masked, &h, decoded) != 0);
            CHECK(memcmp(decoded, st.forward_text.prefix.ptr, 20) == 0);
        }
    }
}

TEST(ws_terminate, fixed_text_rewrite_fails_closed_on_invalid_output) {
    const char invalid[] = {static_cast<char>(0xff)};
    const Str replacements[] = {{nullptr, 1}, {invalid, 1}, {"too long", 8}};
    for (Str replacement : replacements) {
        WsInspector st = make_state(false);
        st.max_message_size = 4;
        st.forward_text = {replacement};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[64], out[64], msg[64];
        const u32 n = build(in, WsOpcode::Text, true, false, nullptr, 0);
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(
                  st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
              WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, borrowed_binary_copies_payload_for_default_and_branch_recipes) {
    const Str payloads[] = {{}, {"A\0B", 3}, {"\xc3\xa9", 2}, {"\0\xff", 2}};
    for (bool masked : kMaskDirections) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            for (Str bytes : payloads) {
                for (WsFrameAction action :
                     {WsFrameAction::ForwardText, WsFrameAction::ForwardTextPolicy0}) {
                    auto st = make_state(masked);
                    st.forward_text = {{}, {}, {}, WsTextSource::MessageBytes};
                    const WsTextRewrite branch = st.forward_text;
                    Recorder r;
                    r.verdict = action;
                    u8 in[32], out[32], msg[32], decoded[32];
                    const u32 n = build(in,
                                        op,
                                        true,
                                        masked,
                                        reinterpret_cast<const u8*>(bytes.ptr),
                                        bytes.len.value());
                    i64 used = 0, produced = 0;
                    const auto status = ws_inspect(st,
                                                   in,
                                                   n,
                                                   out,
                                                   sizeof(out),
                                                   msg,
                                                   sizeof(msg),
                                                   record,
                                                   &r,
                                                   &used,
                                                   &produced,
                                                   &branch,
                                                   1);
                    if (op == WsOpcode::Text && !ws_valid_text_payload(bytes)) {
                        CHECK(status == WsInspectStatus::Error);
                        CHECK_EQ(r.calls, 0);
                        CHECK_EQ(produced, 0u);
                        continue;
                    }
                    REQUIRE(status == WsInspectStatus::Ok);
                    CHECK_EQ(used, n);
                    CHECK_EQ(r.calls, 1);
                    CHECK_EQ(r.last_len, bytes.len.value());
                    CHECK_EQ(r.last_from_client, masked);
                    memset(in, 0xee, sizeof(in));
                    memset(msg, 0xee, sizeof(msg));
                    WsFrameHeader h{};
                    REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
                    CHECK(h.opcode == WsOpcode::Binary);
                    CHECK(h.fin);
                    CHECK_EQ(h.payload_len, bytes.len.value());
                    if (bytes.len.value())
                        CHECK(memcmp(decoded, bytes.ptr, bytes.len.value()) == 0);
                }
            }
        }
    }
}

TEST(ws_terminate, borrowed_binary_reassembles_partial_frames_and_relays_controls) {
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.forward_text = {{}, {}, {}, WsTextSource::MessageBytes};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[64], out[64], msg[64], decoded[64];
        const u8 first[] = {'A'}, ping[] = {'P'}, last[] = {0, 0xc3, 0xa9};
        const u32 fragment = build(in, WsOpcode::Text, false, masked, first, sizeof(first));
        const auto control =
            build_at(in, fragment, WsOpcode::Ping, true, masked, ping, sizeof(ping));
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           add_ws_fixture_bytes(fragment, control),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, add_ws_fixture_bytes(fragment, control));
        CHECK_EQ(r.calls, 0);
        WsFrameHeader h{};
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(h.opcode == WsOpcode::Ping);
        CHECK_EQ(decoded[0], 'P');
        const u32 n = build(in, WsOpcode::Continuation, true, masked, last, sizeof(last));
        const auto split = remaining_ws_fixture_bytes(n, 2);
        REQUIRE(
            ws_inspect(
                st, in, split, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
            WsInspectStatus::Ok);
        CHECK_EQ(used, split);
        CHECK_EQ(produced, 0u);
        CHECK_EQ(r.calls, 0);
        CHECK(st.partial_data_frame);
        REQUIRE(ws_inspect(st,
                           in + split,
                           remaining_ws_fixture_bytes(n, split),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, remaining_ws_fixture_bytes(n, split));
        CHECK_EQ(r.calls, 1);
        CHECK_FALSE(st.partial_data_frame);
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(h.opcode == WsOpcode::Binary);
        CHECK_EQ(h.payload_len, 4u);
        CHECK(memcmp(decoded, "A\0\xc3\xa9", 4) == 0);
    }
}

TEST(ws_terminate, borrowed_binary_waits_for_output_drain_without_repeating_handler) {
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.forward_text = {{}, {}, {}, WsTextSource::MessageBytes};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        const u8 bytes[] = {0xff, 0, 1, 2, 3, 4, 5, 6};
        u8 in[64], out[16], msg[32], decoded[32];
        const u32 one = build(in, WsOpcode::Binary, true, masked, bytes, sizeof(bytes));
        const auto two = build_at(in, one, WsOpcode::Binary, true, masked, bytes, sizeof(bytes));
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           add_ws_fixture_bytes(one, two),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, one);
        CHECK_EQ(r.calls, 1);
        WsFrameHeader h{};
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(h.opcode == WsOpcode::Binary);
        CHECK(memcmp(decoded, bytes, sizeof(bytes)) == 0);
        REQUIRE(ws_inspect(st,
                           in + one,
                           two,
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &used,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(used, two);
        CHECK_EQ(r.calls, 2);
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(memcmp(decoded, bytes, sizeof(bytes)) == 0);
    }
}

TEST(ws_terminate, borrowed_binary_checks_metadata_capacity_and_output_bounds) {
    const WsTextRewrite invalid[] = {{{"x", 1}, {}, {}, WsTextSource::MessageBytes},
                                     {{}, {"x", 1}, {}, WsTextSource::MessageBytes},
                                     {{}, {}, {"/x", 2}, WsTextSource::MessageBytes},
                                     {{nullptr, 1}, {}, {}, WsTextSource::MessageBytes},
                                     {{}, {}, {}, static_cast<WsTextSource>(255)}};
    for (const auto& recipe : invalid) {
        CHECK_FALSE(ws_valid_text_rewrite(recipe, kWsTerminateMessageCapacity));
        auto st = make_state(false);
        st.forward_text = recipe;
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[] = {0x82, 0}, out[16], msg[16];
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(st,
                         in,
                         sizeof(in),
                         out,
                         sizeof(out),
                         msg,
                         sizeof(msg),
                         record,
                         &r,
                         &used,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
    for (bool masked : kMaskDirections) {
        u8 bytes[kWsTerminateMessageCapacity], in[SlicePool::kSliceSize];
        u8 out[SlicePool::kSliceSize], msg[sizeof(bytes)], decoded[sizeof(bytes)];
        memset(bytes, 0xff, sizeof(bytes));
        const u32 n = build(in, WsOpcode::Binary, true, masked, bytes, sizeof(bytes));
        for (const auto scenario : ::safecpp::checked_index_range<4>::constant<4>()) {
            auto st = make_state(masked);
            st.max_message_size = scenario.to<unsigned>() == 1 ? sizeof(bytes) - 1 : sizeof(bytes);
            st.forward_text = {{}, {}, {}, WsTextSource::MessageBytes};
            Recorder r;
            r.verdict = WsFrameAction::ForwardText;
            i64 used = 0, produced = 0;
            const auto status = ws_inspect(
                st,
                in,
                n,
                out,
                scenario.to<unsigned>() == 2 ? remaining_ws_fixture_bytes(n, 1) : sizeof(out),
                msg,
                scenario.to<unsigned>() == 3 ? sizeof(msg) - 1 : sizeof(msg),
                record,
                &r,
                &used,
                &produced);
            if (scenario.to<unsigned>()) {
                CHECK(status == WsInspectStatus::Error);
                CHECK_EQ(produced, 0u);
                CHECK_EQ(r.calls, scenario.to<unsigned>() == 2 ? 1 : 0);
            } else {
                REQUIRE(status == WsInspectStatus::Ok);
                CHECK_EQ(used, n);
                WsFrameHeader h{};
                REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
                CHECK(h.opcode == WsOpcode::Binary);
                CHECK_EQ(h.payload_len, sizeof(bytes));
                CHECK(memcmp(decoded, bytes, sizeof(bytes)) == 0);
            }
        }
    }
}

TEST(ws_terminate, binary_replacement_single_slice_limit_and_invalid_input) {
    char bytes[kWsTerminateMessageCapacity];
    memset(bytes, 0xff, sizeof(bytes));
    for (bool masked : kMaskDirections) {
        WsInspector st = make_state(masked);
        st.max_message_size = sizeof(bytes);
        st.forward_text = {{bytes, sizeof(bytes)}, {}, {}, WsTextSource::LiteralBinary};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 in[16], out[SlicePool::kSliceSize], msg[sizeof(bytes)], decoded[sizeof(bytes)];
        const u32 n = build(in, WsOpcode::Binary, true, masked, nullptr, 0);
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
        WsFrameHeader h{};
        REQUIRE_EQ(parse_one(out, produced, masked, &h, decoded), produced);
        CHECK(h.opcode == WsOpcode::Binary);
        CHECK_EQ(h.payload_len, sizeof(bytes));
        CHECK(memcmp(decoded, bytes, sizeof(bytes)) == 0);

        // Binary output must not make malformed Text input acceptable.
        const u32 bad_text =
            build(in, WsOpcode::Text, true, masked, reinterpret_cast<const u8*>(bytes), 1);
        CHECK(ws_inspect(st,
                         in,
                         bad_text,
                         out,
                         sizeof(out),
                         msg,
                         sizeof(msg),
                         record,
                         &r,
                         &used,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
        CHECK_EQ(r.calls, 1);
    }
}

TEST(ws_terminate, binary_replacement_rejects_invalid_metadata_and_output_bounds) {
    const char bytes[] = {'\0', static_cast<char>(0xff)};
    for (const auto invalid : ::safecpp::checked_index_range<6>::constant<6>()) {
        WsInspector st = make_state(false);
        st.max_message_size = 2;
        st.forward_text = {{bytes, sizeof(bytes)}, {}, {}, WsTextSource::LiteralBinary};
        if (invalid.to<unsigned>() == 0) st.forward_text.prefix = {nullptr, 1};
        if (invalid.to<unsigned>() == 1) st.forward_text.suffix = {nullptr, 1};
        if (invalid.to<unsigned>() == 2) st.forward_text.source_path = {"/x", 2};
        if (invalid.to<unsigned>() == 3) st.max_message_size = 1;
        if (invalid.to<unsigned>() == 4)
            st.forward_text.prefix = {bytes, kWsTerminateMessageCapacity + 1};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u8 input[] = {0x82, 0}, out[8], msg[8];
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(st,
                         input,
                         sizeof(input),
                         out,
                         invalid.to<unsigned>() == 5 ? 3 : sizeof(out),
                         msg,
                         sizeof(msg),
                         record,
                         &r,
                         &used,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, rejects_invalid_fragment_sequence_on_header) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 out[128], msg[256], hdr[kWsMaxHeaderSize];
    const u8 key[4] = {};
    i64 consumed = 0, produced = 0;
    u32 n = ws_write_header(hdr, WsOpcode::Continuation, true, false, key, 125);
    CHECK(ws_inspect(
              st, hdr, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(consumed, 0u);
    CHECK_EQ(r.calls, 0);
    const u8 payload[] = {'a'};
    u8 frame[16];
    n = build(frame, WsOpcode::Text, false, false, payload, sizeof(payload));
    REQUIRE(
        ws_inspect(
            st, frame, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
        WsInspectStatus::Ok);
    n = ws_write_header(hdr, WsOpcode::Binary, true, false, key, 125);
    CHECK(ws_inspect(
              st, hdr, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(consumed, 0u);
    CHECK_EQ(r.calls, 0);
}

// === Forward (server->client, unmasked) ===

TEST(ws_terminate, forward_unmasked_text) {
    WsInspector st = make_state(/*masked=*/false);
    Recorder r;
    u8 in[64];
    const u8 msg[] = {'h', 'e', 'l', 'l', 'o'};
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 5);

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(consumed, in_len);
    CHECK_EQ(r.calls, 1);
    CHECK(r.last_op == WsOpcode::Text);
    CHECK_EQ(r.last_len, 5u);
    // The forwarded frame parses back to the same payload.
    WsFrameHeader h;
    u8 pl[64];
    u32 fn = parse_one(out, produced, false, &h, pl);
    CHECK_EQ(fn, produced);
    CHECK(h.opcode == WsOpcode::Text);
    CHECK_EQ(h.payload_len, 5u);
    CHECK_EQ(memcmp(pl, msg, 5), 0);
}

TEST(ws_terminate, flushes_output_before_large_fragment_completion) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[128], out[32], msg[64];
    const u8 first[] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};
    u32 n = build(in, WsOpcode::Text, false, false, first, sizeof(first));
    i64 consumed = 0, produced = 0;
    REQUIRE(ws_inspect(
                st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
            WsInspectStatus::Ok);
    CHECK_EQ(produced, 0u);
    const u8 ping[] = {'p', 'i', 'n', 'g'};
    n = build(in, WsOpcode::Ping, true, false, ping, sizeof(ping));
    const u32 ping_len = n;
    append_ws_frame(in, n, WsOpcode::Continuation, true, false, first, sizeof(first));
    REQUIRE(ws_inspect(st, in, n, out, 20, msg, sizeof(msg), record, &r, &consumed, &produced) ==
            WsInspectStatus::Ok);
    CHECK_EQ(consumed, ping_len);
    CHECK_EQ(r.calls, 0);
    REQUIRE(ws_inspect(st,
                       in + consumed,
                       remaining_ws_fixture_bytes(n, consumed),
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       record,
                       &r,
                       &consumed,
                       &produced) == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);
    CHECK_EQ(r.last_len, 16u);
}

// === Forward (client->upstream, masked both ways) ===

TEST(ws_terminate, utf8_backpressure_retry_keeps_fragment_state) {
    for (bool masked : kMaskDirections) {
        WsInspector st = make_state(masked);
        Recorder r;
        u8 in[128], out[128], msg[128];
        const u8 first[] = {'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 0xe2};
        const u8 last[] = {0x82, 0xac, 'b', 'b', 'b', 'b', 'b', 'b', 'b'};
        const u8 ping[] = {'p', 'i', 'n', 'g'};
        auto n = build(in, WsOpcode::Text, false, masked, first, sizeof(first));
        range_int<0, sizeof(in) + 1> frame_len;
        REQUIRE(frame_len.try_set(n));
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           frame_len.value(),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        n = build(in, WsOpcode::Ping, true, masked, ping, sizeof(ping));
        range_int<0, sizeof(in) + 1> ping_len;
        REQUIRE(ping_len.try_set(n));
        append_ws_frame(in, n, WsOpcode::Continuation, true, masked, last, sizeof(last));
        REQUIRE(frame_len.try_set(n));
        REQUIRE(ws_inspect(st,
                           in,
                           frame_len.value(),
                           out,
                           24,
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, ping_len.value());
        CHECK_EQ(r.calls, 0);
        REQUIRE(ws_inspect(st,
                           in + consumed,
                           remaining_ws_fixture_bytes(frame_len.value(), consumed),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(r.calls, 1);
        CHECK_EQ(r.last_len, 18);
    }
}

TEST(ws_terminate, forward_masked_reframes_with_out_key) {
    WsInspector st = make_state(/*masked=*/true);
    Recorder r;
    u8 in[64];
    const u8 msg[] = {'p', 'i', 'n', 'g'};
    u32 in_len = build(in, WsOpcode::Binary, true, true, msg, 4);

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);
    CHECK(r.last_op == WsOpcode::Binary);
    // Output is masked; parsing it (require_mask=true) + unmasking with its key recovers msg.
    WsFrameHeader h;
    u8 pl[64];
    CHECK(parse_one(out, produced, true, &h, pl) == produced);
    CHECK(h.masked);
    CHECK_EQ(memcmp(pl, msg, 4), 0);
}

// The engine passes the leg to the handler as `from_client`, so a handler can police one
// direction. Same handler, same payload: dropped on the client leg, forwarded on the other.
TEST(ws_terminate, passes_direction_to_handler) {
    const u8 msg[] = {'h', 'i'};

    // Client→upstream leg (masked): drop_client fires → no output.
    {
        WsInspector st = make_state(/*masked=*/true);
        Recorder r;
        r.drop_client = true;
        u8 in[64];
        u32 in_len = build(in, WsOpcode::Text, true, true, msg, 2);
        u8 out[128], mbuf[256];
        i64 consumed = 0, produced = 0;
        WsInspectStatus s = ws_inspect(
            st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
        CHECK(s == WsInspectStatus::Ok);
        CHECK(r.last_from_client);  // engine reported the client leg
        CHECK_EQ(produced, 0u);     // dropped → nothing forwarded
        CHECK_EQ(consumed, in_len);
    }

    // Upstream→client leg (unmasked): drop_client does NOT fire → forwarded.
    {
        WsInspector st = make_state(/*masked=*/false);
        Recorder r;
        r.drop_client = true;
        u8 in[64];
        u32 in_len = build(in, WsOpcode::Text, true, false, msg, 2);
        u8 out[128], mbuf[256];
        i64 consumed = 0, produced = 0;
        WsInspectStatus s = ws_inspect(
            st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
        CHECK(s == WsInspectStatus::Ok);
        CHECK(!r.last_from_client);  // engine reported the upstream leg
        CHECK(produced > 0);         // forwarded
    }
}

// Each re-framed masked message gets a fresh mask key (RFC 6455 §5.3) — two messages in
// one chunk must not carry the same key.
TEST(ws_terminate, masked_frames_get_fresh_keys) {
    WsInspector st = make_state(/*masked=*/true);
    Recorder r;
    u8 in[64];
    const u8 m1[] = {'a', 'a', 'a', 'a'};
    const u8 m2[] = {'b', 'b', 'b', 'b'};
    u32 n = build(in, WsOpcode::Binary, true, true, m1, 4);
    append_ws_frame(in, n, WsOpcode::Binary, true, true, m2, 4);

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, n, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 2);
    WsFrameHeader h1, h2;
    u8 pl[16];
    u32 f1 = parse_one(out, produced, true, &h1, pl);
    parse_one(out, produced, true, &h2, pl, f1);
    // Different keys across the two outbound frames.
    CHECK(memcmp(h1.mask_key, h2.mask_key, 4) != 0);
}

// === UTF-8 validation (§8.1) ===

TEST(ws_terminate, valid_utf8_text_forwards) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[32];
    const u8 msg[] = {0xC3, 0xA9, 'o'};  // "éo" — valid 2-byte + ASCII
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 3);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);
}

TEST(ws_terminate, invalid_utf8_text_errors) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[32];
    const u8 msg[] = {0xFF, 0xFE};  // not valid UTF-8 lead bytes
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 2);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Error);
    CHECK_EQ(r.calls, 0);  // failed before reaching the handler
}

TEST(ws_terminate, invalid_utf8_rejected_before_fin_or_remaining_payload) {
    for (bool masked : kMaskDirections) {
        for (bool partial : kMaskDirections) {
            WsInspector st = make_state(masked);
            Recorder r;
            u8 in[32], out[64], msg[64];
            const u8 bytes[] = {0xff, 'x'};
            const auto length = build(in, WsOpcode::Text, partial, masked, bytes, sizeof(bytes));
            range_int<0, 32> visible;
            REQUIRE(visible.try_set(length));
            if (partial) REQUIRE(visible.try_set((visible - range_constant<1>()).value()));
            i64 consumed = 0, produced = 0;
            CHECK(ws_inspect(st,
                             in,
                             visible.value(),
                             out,
                             sizeof(out),
                             msg,
                             sizeof(msg),
                             record,
                             &r,
                             &consumed,
                             &produced) == WsInspectStatus::Error);
            CHECK_EQ(r.calls, 0);
            CHECK_EQ(produced, 0);
        }
    }
}

TEST(ws_terminate, utf8_scalar_split_between_fragments_and_empty_final) {
    const u8 samples[][4] = {{0xc2, 0xa2, 0, 0}, {0xe2, 0x82, 0xac, 0}, {0xf0, 0x9f, 0x98, 0x80}};
    const i64 lengths[] = {2, 3, 4};
    for (bool masked : kMaskDirections) {
        range_int<0, 3> which;
        do {
            range_int<1, 4> split{range_constant<1>()};
            do {
                if (split >= lengths[which.index()]) break;
                WsInspector st = make_state(masked);
                Recorder r;
                u8 in[64], out[128], msg[64];
                auto n = build(
                    in, WsOpcode::Text, false, masked, samples[which.index()], split.to_u64());
                range_int<0, 5> count;
                REQUIRE(count.try_set(lengths[which.index()]));
                range_int<1, 4> tail;
                REQUIRE(tail.try_set((count - split).value()));
                append_ws_frame(in,
                                n,
                                WsOpcode::Continuation,
                                false,
                                masked,
                                samples[which.index()] + split.index(),
                                tail.to_u64());
                append_ws_frame(in, n, WsOpcode::Continuation, true, masked, nullptr, 0);
                range_int<0, sizeof(in) + 1> frame_len;
                REQUIRE(frame_len.try_set(n));
                i64 consumed = 0, produced = 0;
                CHECK(ws_inspect(st,
                                 in,
                                 frame_len.value(),
                                 out,
                                 sizeof(out),
                                 msg,
                                 sizeof(msg),
                                 record,
                                 &r,
                                 &consumed,
                                 &produced) == WsInspectStatus::Ok);
                CHECK_EQ(r.calls, 1);
            } while (split.try_set((split + range_constant<1>()).value()));
        } while (which.try_set((which + range_constant<1>()).value()));
    }
}

TEST(ws_terminate, incomplete_and_invalid_continuations_fail_at_consumption) {
    for (bool masked : kMaskDirections) {
        for (bool truncated : kMaskDirections) {
            WsInspector st = make_state(masked);
            Recorder r;
            u8 in[64], out[64], msg[64];
            const u8 lead[] = {0xe0};
            const u8 bad[] = {0x9f};
            auto n = build(in, WsOpcode::Text, false, masked, lead, sizeof(lead));
            range_int<0, sizeof(in) + 1> frame_len;
            REQUIRE(frame_len.try_set(n));
            i64 consumed = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               frame_len.value(),
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &consumed,
                               &produced) == WsInspectStatus::Ok);
            CHECK_EQ(r.calls, 0);
            n = build(in,
                      WsOpcode::Continuation,
                      truncated,
                      masked,
                      truncated ? nullptr : bad,
                      truncated ? 0 : sizeof(bad));
            REQUIRE(frame_len.try_set(n));
            CHECK(ws_inspect(st,
                             in,
                             frame_len.value(),
                             out,
                             sizeof(out),
                             msg,
                             sizeof(msg),
                             record,
                             &r,
                             &consumed,
                             &produced) == WsInspectStatus::Error);
            CHECK_EQ(r.calls, 0);
            CHECK_EQ(produced, 0);
        }
    }
}

TEST(ws_terminate, utf8_restricted_lead_second_byte_bounds) {
    const u8 valid[][4] = {{0xe0, 0xa0, 0x80, 0},
                           {0xed, 0x9f, 0xbf, 0},
                           {0xf0, 0x90, 0x80, 0x80},
                           {0xf4, 0x8f, 0xbf, 0xbf}};
    const u8 invalid[][2] = {{0xe0, 0x9f}, {0xed, 0xa0}, {0xf0, 0x8f}, {0xf4, 0x90}};
    for (bool masked : kMaskDirections) {
        range_int<0, 4> i;
        do {
            WsInspector st = make_state(masked);
            Recorder r;
            u8 in[32], out[64], msg[64];
            auto n = build(in, WsOpcode::Text, false, masked, valid[i.index()], 2);
            range_int<0, sizeof(in) + 1> frame_len;
            REQUIRE(frame_len.try_set(n));
            i64 consumed = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               frame_len.value(),
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &consumed,
                               &produced) == WsInspectStatus::Ok);
            const size_t tail = i.value() < 2 ? 1 : 2;
            n = build(in, WsOpcode::Continuation, true, masked, valid[i.index()] + 2, tail);
            REQUIRE(frame_len.try_set(n));
            CHECK(ws_inspect(st,
                             in,
                             frame_len.value(),
                             out,
                             sizeof(out),
                             msg,
                             sizeof(msg),
                             record,
                             &r,
                             &consumed,
                             &produced) == WsInspectStatus::Ok);
            CHECK_EQ(r.calls, 1);
            WsInspector bad = make_state(masked);
            Recorder rejected;
            n = build(in, WsOpcode::Text, false, masked, invalid[i.index()], 2);
            REQUIRE(frame_len.try_set(n));
            CHECK(ws_inspect(bad,
                             in,
                             frame_len.value(),
                             out,
                             sizeof(out),
                             msg,
                             sizeof(msg),
                             record,
                             &rejected,
                             &consumed,
                             &produced) == WsInspectStatus::Error);
            CHECK_EQ(rejected.calls, 0);
        } while (i.try_set((i + range_constant<1>()).value()));
    }
}

TEST(ws_terminate, invalid_utf8_only_rejects_text_not_binary) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[32];
    const u8 msg[] = {0xFF, 0xFE};  // same bytes, but as Binary they're fine
    u32 in_len = build(in, WsOpcode::Binary, true, false, msg, 2);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);
}

// 3- and 4-byte UTF-8 sequences (exercises the 0xE0/0xF0 lead-byte decode paths).
TEST(ws_terminate, valid_utf8_three_and_four_byte) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[32];
    const u8 msg[] = {0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80};  // "€😀" (3-byte + 4-byte)
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 7);
    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    CHECK(ws_inspect(st,
                     in,
                     in_len,
                     out,
                     sizeof(out),
                     mbuf,
                     sizeof(mbuf),
                     record,
                     &r,
                     &consumed,
                     &produced) == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);
    // A truncated 3-byte sequence (lead with no continuations) is rejected.
    WsInspector st2 = make_state(false);
    const u8 bad[] = {0xE2, 0x82};  // 3-byte lead, only 1 continuation
    u32 n2 = build(in, WsOpcode::Text, true, false, bad, 2);
    CHECK(
        ws_inspect(
            st2, in, n2, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Error);
}

// emit_frame out-capacity failures on the control and Close-action paths.
TEST(ws_terminate, output_capacity_control_and_close) {
    Recorder r;
    u8 in[32], mbuf[64];
    i64 consumed = 0, produced = 0;
    // A forwarded Ping with an out buffer too small for its re-frame.
    WsInspector st = make_state(false);
    const u8 body[] = {1, 2, 3, 4, 5};
    u32 n = build(in, WsOpcode::Ping, true, false, body, 5);
    u8 tiny[3];  // < 2 header + 5 payload
    CHECK(
        ws_inspect(
            st, in, n, tiny, sizeof(tiny), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Error);
    // A handler-requested Close with no room for even the (4-byte) Close frame.
    WsInspector st2 = make_state(false);
    r.close_now = true;
    const u8 m[] = {'x'};
    u32 n2 = build(in, WsOpcode::Text, true, false, m, 1);
    u8 none[1];
    CHECK(ws_inspect(st2,
                     in,
                     n2,
                     none,
                     sizeof(none),
                     mbuf,
                     sizeof(mbuf),
                     record,
                     &r,
                     &consumed,
                     &produced) == WsInspectStatus::Error);
    r.close_now = false;
}

// A fragmented frame's header alone (FIN=0) must be rejected immediately in terminate mode
// — before the payload arrives — so a peer can't wedge the tunnel by sending a fragment
// header and then stalling (the whole-frame wait would otherwise leave it "incomplete").
TEST(ws_terminate, fragmented_header_rejected_before_payload) {
    WsInspector st = make_state(/*masked=*/false);
    st.reject_fragmented = true;
    Recorder r;
    u8 in[16];
    // FIN=0, Text, declares a 100-byte payload — but supply only the 2-byte header.
    u32 hl = ws_write_header(in, WsOpcode::Text, /*fin=*/false, /*masked=*/false, kKeyIn, 100);
    u8 out[64], mbuf[256];
    i64 consumed = 0, produced = 0;
    CHECK(ws_inspect(
              st, in, hl, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(r.calls, 0);  // rejected at the header, handler never reached
    // A Continuation opcode is likewise rejected up front.
    WsInspector st2 = make_state(/*masked=*/false);
    st2.reject_fragmented = true;
    u32 hl2 =
        ws_write_header(in, WsOpcode::Continuation, /*fin=*/true, /*masked=*/false, kKeyIn, 50);
    CHECK(
        ws_inspect(
            st2, in, hl2, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Error);
}

// ws_emit_close_frame builds a valid Close frame (status 1000) for the close handshake,
// in both the unmasked (server->client) and masked (client->upstream) forms.
TEST(ws_terminate, emit_close_frame_unmasked_and_masked) {
    u8 out[16];
    u64 rng = 0xC0FFEE;
    u32 n = ws_emit_close_frame(out, sizeof(out), /*masked=*/false, rng);
    WsFrameHeader h;
    u8 payload[2];
    REQUIRE_EQ(parse_one(out, n, false, &h, payload), n);
    CHECK(h.opcode == WsOpcode::Close);
    CHECK_EQ(h.payload_len, 2u);
    CHECK(payload[0] == 0x03 && payload[1] == 0xE8);  // 1000 Normal Closure

    u8 mout[16];
    u32 mn = ws_emit_close_frame(mout, sizeof(mout), /*masked=*/true, rng);
    WsFrameHeader mh;
    u8 pl[8];
    CHECK(parse_one(mout, mn, /*masked=*/true, &mh, pl) == mn);
    CHECK(mh.opcode == WsOpcode::Close);
    CHECK(mh.masked);
    CHECK(pl[0] == 0x03 && pl[1] == 0xE8);  // unmasks back to 1000

    // A custom code is encoded big-endian (1008 Policy Violation = 0x03F0).
    u8 cout[16];
    u32 cn = ws_emit_close_frame(cout, sizeof(cout), /*masked=*/false, rng, /*code=*/1008);
    WsFrameHeader ch;
    REQUIRE_EQ(parse_one(cout, cn, false, &ch, payload), cn);
    CHECK(ch.opcode == WsOpcode::Close);
    CHECK_EQ(ch.payload_len, 2u);
    CHECK(payload[0] == 0x03 && payload[1] == 0xF0);  // 1008
}

// === Drop ===

TEST(ws_terminate, drop_emits_nothing) {
    WsInspector st = make_state(false);
    Recorder r;
    r.verdict = WsFrameAction::Drop;
    u8 in[64];
    const u8 msg[] = {'x', 'y', 'z'};
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 3);

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(consumed, in_len);  // fully consumed
    CHECK_EQ(produced, 0u);      // nothing forwarded
    CHECK_EQ(r.calls, 1);
}

TEST(ws_terminate, selective_drop_text_forward_binary) {
    WsInspector st = make_state(false);
    Recorder r;
    r.drop_text = true;
    u8 in[128];
    const u8 t[] = {'t', 'x', 't'};
    const u8 b[] = {1, 2, 3, 4};
    u32 n = build(in, WsOpcode::Text, true, false, t, 3);
    append_ws_frame(in, n, WsOpcode::Binary, true, false, b, 4);

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, n, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(consumed, n);
    CHECK_EQ(r.calls, 2);  // both messages handed to the handler
    // Only the binary message is forwarded.
    WsFrameHeader h;
    u8 pl[64];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK(h.opcode == WsOpcode::Binary);
    CHECK_EQ(memcmp(pl, b, 4), 0);
}

// === Fragmentation ===

TEST(ws_terminate, fragmented_message_handler_sees_whole) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[128];
    const u8 a[] = {'A', 'A', 'A'};
    const u8 c[] = {'B', 'B'};
    auto n = build(in, WsOpcode::Text, /*fin=*/false, false, a, 3);             // first fragment
    append_ws_frame(in, n, WsOpcode::Continuation, /*fin=*/true, false, c, 2);  // final fragment

    u8 out[128], mbuf[256];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, n, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 1);  // one message, not two frames
    CHECK_EQ(r.last_len, 5u);
    CHECK(r.last_op == WsOpcode::Text);
    // Forwarded as a single coalesced frame.
    WsFrameHeader h;
    u8 pl[64];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK_EQ(h.payload_len, 5u);
    CHECK(h.fin);
    CHECK_EQ(memcmp(pl, "AAABB", 5), 0);  // "AAA" + "BB"
}

TEST(ws_terminate, fragmented_json_count_policy_sees_complete_message_both_directions) {
    auto json_count_handler = [](void*, WsOpcode, const u8* payload, u64 len, bool) {
        return ws_json_count_compare_at_path(payload, len, {}, 2, WsJsonIntComparison::Eq)
                   ? WsFrameAction::Forward
                   : WsFrameAction::Drop;
    };
    for (const bool kMasked : kMaskDirections) {
        WsInspector st = make_state(kMasked);
        st.max_message_size = 32;
        u8 in[64], out[64], msg[64];
        const u8 kFirst[] = {'[', '1', ','};
        const u8 kLast[] = {'2', ']'};
        u32 n = build(in, WsOpcode::Text, false, kMasked, kFirst, sizeof(kFirst));
        append_ws_frame(in, n, WsOpcode::Continuation, true, kMasked, kLast, sizeof(kLast));
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           n,
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           json_count_handler,
                           nullptr,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, n);
        CHECK(produced > 0);
        WsFrameHeader header{};
        u8 forwarded[16];
        CHECK(parse_one(out, produced, kMasked, &header, forwarded) == produced);
        CHECK(header.fin);
        CHECK(header.opcode == WsOpcode::Text);
        CHECK_EQ(header.payload_len, 5u);
        CHECK(memcmp(forwarded, "[1,2]", 5) == 0);
    }
}

TEST(ws_terminate, fragmented_utf8_with_interleaved_ping) {
    WsInspector st = make_state(true);
    Recorder r;
    u8 in[64], out[64], msg[64], payload[64];
    const u8 first[] = {0xe2, 0x82};
    const u8 last[] = {0xac};
    const u8 ping[] = {'p'};
    u32 n = build(in, WsOpcode::Text, false, true, first, sizeof(first));
    append_ws_frame(in, n, WsOpcode::Ping, true, true, ping, sizeof(ping));
    append_ws_frame(in, n, WsOpcode::Continuation, true, true, last, sizeof(last));
    i64 consumed = 0, produced = 0;
    REQUIRE(ws_inspect(
                st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
            WsInspectStatus::Ok);
    CHECK_EQ(consumed, n);
    CHECK_EQ(r.calls, 1);
    CHECK_EQ(r.last_len, 3u);
    WsFrameHeader h{};
    const u32 ping_len = parse_one(out, produced, true, &h, payload);
    REQUIRE(ping_len > 0);
    CHECK(h.opcode == WsOpcode::Ping);
    CHECK_EQ(payload[0], 'p');
    REQUIRE(parse_one(out, produced, true, &h, payload, ping_len) > 0);
    CHECK(h.opcode == WsOpcode::Text);
    CHECK_EQ(h.payload_len, 3u);
    CHECK(payload[0] == 0xe2 && payload[1] == 0x82 && payload[2] == 0xac);
}

TEST(ws_terminate, fragmented_message_enforces_total_size) {
    WsInspector st = make_state(false);
    st.max_message_size = 4;
    Recorder r;
    u8 in[64], out[64], msg[64];
    const u8 first[] = {'a', 'b', 'c'};
    const u8 last[] = {'d', 'e'};
    u32 n = build(in, WsOpcode::Binary, false, false, first, sizeof(first));
    i64 consumed = 0, produced = 0;
    REQUIRE(ws_inspect(
                st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
            WsInspectStatus::Ok);
    n = build(in, WsOpcode::Continuation, true, false, last, sizeof(last));
    CHECK(ws_inspect(
              st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(r.calls, 0);
}

TEST(ws_terminate, fragmented_invalid_utf8_never_reaches_handler) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[64], out[64], msg[64];
    const u8 first[] = {0xe2};
    const u8 last[] = {0x28, 0xa1};
    u32 n = build(in, WsOpcode::Text, false, false, first, sizeof(first));
    append_ws_frame(in, n, WsOpcode::Continuation, true, false, last, sizeof(last));
    i64 consumed = 0, produced = 0;
    CHECK(ws_inspect(
              st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(r.calls, 0);
}

// reject_fragmented (the in-place tunnel mode) fails closed on a fragmented message — a
// non-final data frame or a Continuation — instead of reassembling it.
TEST(ws_terminate, reject_fragmented_fails_closed) {
    WsInspector st = make_state(false);
    st.reject_fragmented = true;
    Recorder r;
    u8 in[64], out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    // First fragment (Text, FIN=0) is rejected immediately.
    const u8 a[] = {'A', 'A', 'A'};
    u32 n1 = build(in, WsOpcode::Text, /*fin=*/false, false, a, 3);
    CHECK(ws_inspect(
              st, in, n1, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
          WsInspectStatus::Error);
    CHECK_EQ(r.calls, 0);
    // A bare Continuation is rejected too.
    WsInspector st2 = make_state(false);
    st2.reject_fragmented = true;
    u32 n2 = build(in, WsOpcode::Continuation, /*fin=*/true, false, a, 3);
    CHECK(
        ws_inspect(
            st2, in, n2, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Error);
    // A single-frame (FIN=1) message is still accepted.
    WsInspector st3 = make_state(false);
    st3.reject_fragmented = true;
    u32 n3 = build(in, WsOpcode::Text, /*fin=*/true, false, a, 3);
    CHECK(
        ws_inspect(
            st3, in, n3, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Ok);
}

// === Control pass-through ===

TEST(ws_terminate, ping_passes_through_verbatim) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[16];
    const u8 body[] = {'p'};
    u32 in_len = build(in, WsOpcode::Ping, true, false, body, 1);

    u8 out[16], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(r.calls, 0);        // control frames don't reach the handler
    CHECK_EQ(produced, in_len);  // forwarded unchanged
    CHECK_EQ(memcmp(out, in, in_len), 0);
}

TEST(ws_terminate, close_frame_forwards_and_signals_close) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[16];
    const u8 code[] = {0x03, 0xE8};  // 1000
    u32 in_len = build(in, WsOpcode::Close, true, false, code, 2);

    u8 out[16], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);
    CHECK_EQ(produced, in_len);  // the Close (re-framed, unmasked → identical bytes) forwarded
}

TEST(ws_terminate, close_valid_code_with_reason_forwards) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[32];
    const u8 body[] = {0x03, 0xE8, 'b', 'y', 'e'};  // 1000 + UTF-8 reason
    u32 in_len = build(in, WsOpcode::Close, true, false, body, 5);

    u8 out[32], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);
    CHECK(produced > 0u);
}

TEST(ws_terminate, close_reserved_status_code_errors) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[16];
    const u8 body[] = {0x03, 0xEE};  // 1006 — reserved (abnormal closure, local-only)
    u32 in_len = build(in, WsOpcode::Close, true, false, body, 2);

    u8 out[16], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Error);
}

TEST(ws_terminate, close_invalid_utf8_reason_errors) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[16];
    const u8 body[] = {0x03, 0xE8, 0xFF};  // 1000 + invalid-UTF-8 reason byte
    u32 in_len = build(in, WsOpcode::Close, true, false, body, 3);

    u8 out[16], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Error);
}

// Masked control frames are re-keyed, not forwarded verbatim — the client's mask key must
// not leak onto the outbound (gateway->upstream) frame.
TEST(ws_terminate, masked_control_frame_is_rekeyed) {
    WsInspector st = make_state(/*masked=*/true);
    Recorder r;
    u8 in[16];
    const u8 body[] = {'h', 'i'};
    u32 in_len = build(in, WsOpcode::Ping, true, true, body, 2);  // masked with kKeyIn

    u8 out[16], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Ok);
    WsFrameHeader h;
    u8 pl[8];
    CHECK(parse_one(out, produced, true, &h, pl) == produced);
    CHECK(h.opcode == WsOpcode::Ping);
    CHECK(h.masked);
    CHECK(memcmp(h.mask_key, kKeyIn, 4) != 0);  // fresh key, not the client's
    CHECK_EQ(memcmp(pl, body, 2), 0);           // payload preserved
}

TEST(ws_terminate, handler_close_emits_close_and_stops) {
    WsInspector st = make_state(false);
    Recorder r;
    r.close_now = true;
    u8 in[64];
    const u8 msg[] = {'b', 'y', 'e'};
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 3);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);
    CHECK_EQ(r.calls, 1);
    // A Close frame was emitted carrying the default 1000 Normal Closure code (2-byte body),
    // and the inspector reports 1000 for the echo to the other peer.
    WsFrameHeader h;
    u8 pl[8];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK(h.opcode == WsOpcode::Close);
    CHECK_EQ(h.payload_len, 2u);
    CHECK_EQ(shift_left_bits<8u>(::safecpp::range_int{pl[0]}.to<unsigned>()) | pl[1], 1000u);
    CHECK_EQ(st.echo_close_code, 1000u);
}

// message.close(code): the handler's configured close_code is put on the wire — both the
// forward Close (emitted here) and the echo code the caller reads back for the other peer.
TEST(ws_terminate, handler_close_reason_and_echo_serialize_both_roles) {
    char reason[kWsMaxCloseReasonBytes];
    for (::safecpp::range_int<0, __int128_t{sizeof(reason)} + 1> i; i < sizeof(reason); ++i)
        reason[i.index()] = 'r';
    reason[1] = 0;
    for (bool masked : kMaskDirections) {
        WsInspector st = make_state(masked);
        st.close_code = 1008;
        st.close_reason = {reason, sizeof(reason)};
        Recorder r;
        r.close_now = true;
        const u8 msg[] = {'x'};
        u8 in[16], out[256], mbuf[64], payload[128];
        const u32 in_len = build(in, WsOpcode::Text, true, masked, msg, 1);
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           in_len,
                           out,
                           sizeof(out),
                           mbuf,
                           sizeof(mbuf),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Close);
        WsFrameHeader h;
        REQUIRE_EQ(parse_one(out, produced, masked, &h, payload), produced);
        CHECK_EQ(h.payload_len, 125u);
        CHECK_EQ(payload[0], 3u);
        CHECK_EQ(payload[1], 240u);
        CHECK(memcmp(payload + 2, reason, sizeof(reason)) == 0);
        CHECK(st.echo_close_reason().eq(st.close_reason));
        u64 rng = 0;
        produced = ws_emit_close_frame(
            out, sizeof(out), !masked, rng, st.echo_close_code, st.close_reason);
        REQUIRE(produced > 0);
        REQUIRE_EQ(parse_one(out, produced, !masked, &h, payload), produced);
        CHECK_EQ(h.payload_len, 125u);
        CHECK(memcmp(payload + 2, reason, sizeof(reason)) == 0);
    }
}

TEST(ws_terminate, branch_close_policies_select_code_reason_and_echo) {
    const WsClosePolicy policies[] = {
        {1008, {"policy\0one", 10}}, {1009, {}}, {1011, {"third", 5}}, {4001, {"fourth", 6}}};
    for (bool masked : kMaskDirections) {
        for (::safecpp::range_int<0, __int128_t{kWsMaxClosePolicies} + 1> index;
             index < kWsMaxClosePolicies;
             ++index) {
            WsInspector st = make_state(masked);
            st.close_code = 1000;
            st.close_reason = {"default", 7};
            Recorder r;
            r.verdict = kBranchCloseActions[index.index()];
            const u8 msg[] = {'x'};
            u8 in[16], out[256], mbuf[64], payload[128];
            const u32 n = build(in, WsOpcode::Text, true, masked, msg, 1);
            i64 consumed = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               n,
                               out,
                               sizeof(out),
                               mbuf,
                               sizeof(mbuf),
                               record,
                               &r,
                               &consumed,
                               &produced,
                               nullptr,
                               0,
                               policies,
                               kWsMaxClosePolicies) == WsInspectStatus::Close);
            WsFrameHeader h;
            REQUIRE_EQ(parse_one(out, produced, masked, &h, payload), produced);
            CHECK_EQ(h.payload_len,
                     add_ws_fixture_bytes(2u, policies[index.index()].reason.len.value()));
            CHECK_EQ(shift_left_bits<8u>(::rut::test::checked_test_integer<u16>(payload[0])) |
                         payload[1],
                     policies[index.index()].code);
            if (!policies[index.index()].reason.empty())
                CHECK(memcmp(payload + 2,
                             policies[index.index()].reason.ptr,
                             policies[index.index()].reason.len.value()) == 0);
            CHECK_EQ(st.echo_close_code, policies[index.index()].code);
            CHECK(st.echo_close_reason().eq(policies[index.index()].reason));
        }
    }
}

TEST(ws_terminate, invalid_branch_close_policy_fails_without_output) {
    WsClosePolicy policies[] = {{1008, {"reason", 6}}};
    for (const auto invalid : ::safecpp::checked_index_range<6>::constant<6>()) {
        WsInspector st = make_state(false);
        Recorder r;
        r.verdict = WsFrameAction::ClosePolicy0;
        if (invalid.to<unsigned>() == 0) r.verdict = WsFrameAction::ClosePolicy1;
        if (invalid.to<unsigned>() == 3) policies[0].code = 1006;
        if (invalid.to<unsigned>() == 4) {
            policies[0].code = 1008;
            policies[0].reason = {nullptr, 1};
        }
        if (invalid.to<unsigned>() == 5) r.verdict = WsFrameAction{12};
        const u8 msg[] = {'x'};
        u8 in[16], out[256], mbuf[64];
        const u32 n = build(in, WsOpcode::Text, true, false, msg, 1);
        i64 consumed = 0, produced = 0;
        CHECK(ws_inspect(st,
                         in,
                         n,
                         out,
                         sizeof(out),
                         mbuf,
                         sizeof(mbuf),
                         record,
                         &r,
                         &consumed,
                         &produced,
                         nullptr,
                         0,
                         invalid.to<unsigned>() == 1 ? nullptr : policies,
                         invalid.to<unsigned>() == 2 ? kWsMaxClosePolicies + 1 : 1) ==
              WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, close_reason_invalid_or_truncated_output_fails_closed) {
    char oversized[124];
    memset(oversized, 'x', sizeof(oversized));
    const char bad[] = {static_cast<char>(0xff)};
    u8 out[256];
    u64 rng = 0;
    const Str invalid_reasons[] = {{oversized, sizeof(oversized)}, {bad, 1}, {nullptr, 1}};
    for (Str reason : invalid_reasons) {
        CHECK_FALSE(ws_valid_close_reason(reason));
        CHECK_EQ(ws_emit_close_frame(out, sizeof(out), false, rng, 1008, reason), 0u);
    }
    CHECK_EQ(ws_emit_close_frame(out, 5, false, rng, 1008, {"why", 3}), 0u);
    WsInspector st = make_state(false);
    st.close_reason = {"why", 3};
    Recorder r;
    r.close_now = true;
    u8 in[16], mbuf[64];
    const u8 msg[] = {'x'};
    const u32 in_len = build(in, WsOpcode::Text, true, false, msg, 1);
    i64 consumed = 0, produced = 0;
    CHECK(
        ws_inspect(st, in, in_len, out, 5, mbuf, sizeof(mbuf), record, &r, &consumed, &produced) ==
        WsInspectStatus::Error);
    CHECK_EQ(produced, 0u);
}

TEST(ws_terminate, branch_close_reason_waits_for_prior_output_drain) {
    WsInspector st = make_state(false);
    char reason[123];
    memset(reason, 'r', sizeof(reason));
    const WsClosePolicy policies[] = {{1008, {reason, sizeof(reason)}}};
    auto handler = +[](void*, WsOpcode, const u8* p, u64, bool) {
        return p[0] == 'b' ? WsFrameAction::ClosePolicy0 : WsFrameAction::Forward;
    };
    u8 in[32], out[127], mbuf[64];
    const u8 a[] = {'a'}, b[] = {'b'};
    u32 n = build(in, WsOpcode::Text, true, false, a, 1);
    append_ws_frame(in, n, WsOpcode::Text, true, false, b, 1);
    i64 consumed = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       in,
                       n,
                       out,
                       sizeof(out),
                       mbuf,
                       sizeof(mbuf),
                       handler,
                       nullptr,
                       &consumed,
                       &produced,
                       nullptr,
                       0,
                       policies,
                       1) == WsInspectStatus::Ok);
    CHECK_EQ(consumed, 3u);
    CHECK_EQ(produced, 3u);
    REQUIRE(ws_inspect(st,
                       in + consumed,
                       remaining_ws_fixture_bytes(n, consumed),
                       out,
                       sizeof(out),
                       mbuf,
                       sizeof(mbuf),
                       handler,
                       nullptr,
                       &consumed,
                       &produced,
                       nullptr,
                       0,
                       policies,
                       1) == WsInspectStatus::Close);
    CHECK_EQ(produced, 127u);
}

TEST(ws_terminate, handler_close_emits_configured_code) {
    WsInspector st = make_state(false);
    st.close_code = 1008;  // Policy Violation — what message.close(1008) lowers to
    Recorder r;
    r.close_now = true;
    u8 in[64];
    const u8 msg[] = {'n', 'o'};
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 2);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);
    WsFrameHeader h;
    u8 pl[8];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK(h.opcode == WsOpcode::Close);
    CHECK_EQ(h.payload_len, 2u);
    CHECK_EQ(shift_left_bits<8u>(::safecpp::range_int{pl[0]}.to<unsigned>()) | pl[1],
             1008u);                      // forward leg carries 1008
    CHECK_EQ(st.echo_close_code, 1008u);  // echo leg will too
}

// A handler close on a message too small to hold a coded Close in the in-place out buffer
// must NOT fail (the in-place re-frame is bounded by the consumed input). It falls back to a
// no-status Close on the forward leg, but still reports the configured code for the echo leg.
TEST(ws_terminate, handler_close_tiny_message_falls_back_not_errors) {
    WsInspector st = make_state(/*masked=*/false);
    st.close_code = 1008;
    Recorder r;
    r.close_now = true;
    u8 in[16];
    const u8 msg[] = {'x'};  // 1-byte unmasked text → 3-byte frame; coded Close needs 4
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 1);

    // out_cap == consumed input (the tunnel's in-place contract): no room for a 4-byte Close.
    u8 out[3], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);   // graceful close, not Error
    CHECK_EQ(st.echo_close_code, 1008u);  // echo leg still carries the code
    WsFrameHeader h;
    u8 pl[8];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK(h.opcode == WsOpcode::Close);
    CHECK_EQ(h.payload_len, 0u);  // fell back to a no-status Close (no room for the 2-byte code)
}

// With room, the same tiny message keeps the coded body — the fallback is only when it won't fit.
TEST(ws_terminate, handler_close_tiny_message_keeps_code_when_room) {
    WsInspector st = make_state(/*masked=*/false);
    st.close_code = 1008;
    Recorder r;
    r.close_now = true;
    u8 in[16];
    const u8 msg[] = {'x'};
    u32 in_len = build(in, WsOpcode::Text, true, false, msg, 1);
    u8 out[16], mbuf[64];  // ample room
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Close);
    WsFrameHeader h;
    u8 pl[8];
    CHECK(parse_one(out, produced, false, &h, pl) == produced);
    CHECK_EQ(h.payload_len, 2u);
    CHECK_EQ(shift_left_bits<8u>(::safecpp::range_int{pl[0]}.to<unsigned>()) | pl[1], 1008u);
}

TEST(ws_terminate, peer_close_reply_owns_exact_payload_in_both_roles) {
    for (bool masked : kMaskDirections) {
        constexpr u32 kPayloadLengths[] = {0, 2, kWsMaxControlPayload};
        for (u32 body_len : kPayloadLengths) {
            const bool kNoStatus = body_len == 0;
            char reason[kWsMaxCloseReasonBytes];
            memset(reason, 'r', sizeof(reason));
            reason[0] = 0;
            reason[120] = static_cast<char>(0xe2);
            reason[121] = static_cast<char>(0x82);
            reason[122] = static_cast<char>(0xac);
            u8 body[kWsMaxControlPayload] = {0x03, 0xf1};  // 1009, distinct from route policy
            memcpy(body + 2, reason, sizeof(reason));
            u8 in[256], out[256], mbuf[64], decoded[kWsMaxControlPayload];
            const u32 in_len = build(in, WsOpcode::Close, true, masked, body, body_len);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> split; split < in_len; ++split) {
                WsInspector st = make_state(masked);
                st.close_code = 1008;
                st.close_reason = lit_str("policy");
                REQUIRE(st.set_echo_close_reason(st.close_reason));
                Recorder r;
                i64 consumed = 0, produced = 0;
                REQUIRE(ws_inspect(st,
                                   in,
                                   split.to<unsigned>(),
                                   out,
                                   sizeof(out),
                                   mbuf,
                                   sizeof(mbuf),
                                   record,
                                   &r,
                                   &consumed,
                                   &produced) == WsInspectStatus::Ok);
                CHECK_EQ(consumed, 0u);  // incomplete controls stay in the receive buffer
                CHECK_EQ(produced, 0u);
                CHECK_FALSE(st.received_close);
                REQUIRE(ws_inspect(st,
                                   in,
                                   in_len,
                                   out,
                                   sizeof(out),
                                   mbuf,
                                   sizeof(mbuf),
                                   record,
                                   &r,
                                   &consumed,
                                   &produced) == WsInspectStatus::Close);
                CHECK_EQ(consumed, in_len);
                CHECK_EQ(r.calls, 0);
                CHECK(st.received_close);
                CHECK_EQ(st.echo_close_code, kNoStatus ? 1005u : 1009u);
                WsFrameHeader header;
                REQUIRE_EQ(parse_one(out, produced, masked, &header, decoded), produced);
                CHECK_EQ(header.payload_len, body_len);
                CHECK(memcmp(decoded, body, body_len) == 0);
                WsClosePayload owned;
                REQUIRE(owned.assign(st.echo_close_code, st.echo_close_reason()));
                WsClosePayload copied = owned;
                owned = {};
                st.reset();
                memset(st.echo_close_storage, 'x', sizeof(st.echo_close_storage));
                CHECK_FALSE(st.received_close);
                CHECK_EQ(st.echo_close_code, 1000u);
                CHECK_EQ(copied.code, kNoStatus ? 1005u : 1009u);
                CHECK(copied.reason().eq(
                    kNoStatus ? Str{} : Str{reason, remaining_ws_fixture_bytes(body_len, 2)}));
                u64 rng = 0;
                produced = ws_emit_close_payload(out, sizeof(out), !masked, rng, copied);
                REQUIRE(produced > 0);
                REQUIRE_EQ(parse_one(out, produced, !masked, &header, decoded), produced);
                CHECK_EQ(header.payload_len, body_len);
                CHECK(memcmp(decoded, body, body_len) == 0);
                CHECK_EQ(ws_emit_close_payload(
                             out, remaining_ws_fixture_bytes(produced, 1), !masked, rng, copied),
                         0u);
            }
        }
    }
}

TEST(ws_terminate, close_payload_rejects_invalid_status_reason_and_forged_metadata) {
    WsClosePayload payload;
    REQUIRE(payload.assign(1008, lit_str("keep")));
    const u16 invalid[] = {0, 999, 1004, 1006, 1015, 2000, 5000};
    for (u16 code : invalid) CHECK_FALSE(payload.assign(code, {}));
    CHECK_FALSE(payload.assign(1005, lit_str("no status cannot carry a reason")));
    CHECK_FALSE(payload.assign(1000, {nullptr, 1}));
    const char bad[] = {static_cast<char>(0xff)};
    CHECK_FALSE(payload.assign(1000, {bad, sizeof(bad)}));
    char oversized[kWsMaxCloseReasonBytes + 1]{};
    CHECK_FALSE(payload.assign(1000, {oversized, sizeof(oversized)}));
    CHECK_EQ(payload.code, 1008u);
    CHECK(payload.reason().eq(lit_str("keep")));  // failed assignment cannot corrupt prior state
    u8 out[256];
    u64 rng = 0;
    CHECK_EQ(ws_emit_close_frame(out, sizeof(out), false, rng, 1005), 0u);
    payload.code = 1005;
    CHECK_EQ(ws_emit_close_payload(out, sizeof(out), false, rng, payload), 0u);
    payload.code = 1000;
    payload.reason_len = 255;
    CHECK_EQ(ws_emit_close_payload(out, sizeof(out), true, rng, payload), 0u);
    REQUIRE(payload.assign(1005, {}));
    CHECK_EQ(ws_emit_close_payload(out, sizeof(out), false, rng, payload), 2u);
    CHECK_EQ(out[0], 0x88u);
    CHECK_EQ(out[1], 0u);  // local 1005 is represented by no status bytes on wire
}

TEST(ws_terminate, closing_reader_handles_fragmented_data_controls_and_split_close) {
    for (bool masked : kMaskDirections) {
        u8 wire[256];
        const u8 first[] = {'a', 'b', 'c'}, last[] = {'d', 'e', 'f'};
        const u8 ping[] = {'p', 0, 'q'};
        const u8 close[] = {3, 241, 'w', 'h', 'y'};
        u32 length = build(wire, WsOpcode::Binary, false, masked, first, sizeof(first));
        append_ws_frame(wire, length, WsOpcode::Ping, true, masked, ping, sizeof(ping));
        append_ws_frame(wire, length, WsOpcode::Continuation, true, masked, last, sizeof(last));
        append_ws_frame(wire, length, WsOpcode::Pong, true, masked, ping, sizeof(ping));
        append_ws_frame(wire, length, WsOpcode::Close, true, masked, close, sizeof(close));
        checked_index_range<sizeof(wire)> splits;
        REQUIRE(checked_index_range<sizeof(wire)>::try_make(length, &splits));
        for (const auto split : splits) {
            const auto chunk_size = (split + range_constant<1>()).index();
            auto st = make_state(masked);
            st.max_message_size = 128;
            u8 buffered[256], control[kWsMaxControlPayload], pong[256], decoded[128];
            u32 source = 0, used = 0, pings = 0;
            bool closed = false;
            while (source < length && !closed) {
                i64 remaining = 0;
                REQUIRE(!sub_overflow(length, source, &remaining));
                const auto take = remaining < chunk_size ? remaining : chunk_size;
                test::append_test_bytes(buffered, used, wire + source, take);
                REQUIRE(try_add_to(&source, take));
                for (;;) {
                    i64 consumed = 0, ping_len = 0;
                    const WsClosingRead status =
                        ws_read_closing(st, buffered, used, control, &ping_len, &consumed);
                    REQUIRE(status != WsClosingRead::Error);
                    REQUIRE(consumed >= 0);
                    REQUIRE(try_subtract_from(&used, consumed));
                    memmove(buffered, buffered + consumed, used);
                    if (status == WsClosingRead::Ping) {
                        test::add_test_count(pings);
                        CHECK_EQ(ping_len, sizeof(ping));
                        CHECK(memcmp(control, ping, sizeof(ping)) == 0);
                        u64 rng = 0;
                        const u32 n =
                            ws_emit_pong_frame(pong, sizeof(pong), !masked, rng, control, ping_len);
                        WsFrameHeader header;
                        REQUIRE_EQ(parse_one(pong, n, !masked, &header, decoded), n);
                        CHECK(header.opcode == WsOpcode::Pong);
                        CHECK(memcmp(decoded, ping, sizeof(ping)) == 0);
                        continue;
                    }
                    closed = status == WsClosingRead::Close;
                    break;
                }
            }
            CHECK(closed);
            CHECK_EQ(pings, 1u);
            CHECK(st.received_close);
            CHECK_EQ(st.echo_close_code, 1009u);
            memset(buffered, 'x', sizeof(buffered));
            CHECK(st.echo_close_reason().eq(lit_str("why")));
            i64 consumed = 1, ping_len = 1;
            CHECK(ws_read_closing(st, buffered, sizeof(buffered), control, &ping_len, &consumed) ==
                  WsClosingRead::Close);
            CHECK_EQ(consumed, 0u);  // caller discards everything following the first Close
            CHECK_EQ(ping_len, 0u);
        }
    }
}

TEST(ws_terminate, closing_reader_continues_a_partially_inspected_data_frame) {
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        Recorder recorder;
        u8 wire[128], output[256], message[64], ping[kWsMaxControlPayload];
        const u8 data[] = {'a', 'b', 'c', 'd', 'e', 'f'};
        u32 n = build(wire, WsOpcode::Text, false, masked, data, sizeof(data));
        const auto first_len = remaining_ws_fixture_bytes(n, 3);
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           wire,
                           first_len,
                           output,
                           sizeof(output),
                           message,
                           sizeof(message),
                           record,
                           &recorder,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        REQUIRE_EQ(consumed, first_len);
        REQUIRE(st.partial_data_frame);
        append_ws_frame(wire, n, WsOpcode::Continuation, true, masked, data, sizeof(data));
        append_ws_frame(wire, n, WsOpcode::Close, true, masked, nullptr, 0);
        i64 ping_len = 0;
        REQUIRE(ws_read_closing(st,
                                wire + first_len,
                                remaining_ws_fixture_bytes(n, first_len),
                                ping,
                                &ping_len,
                                &consumed) == WsClosingRead::Close);
        CHECK_EQ(consumed, remaining_ws_fixture_bytes(n, first_len));
        CHECK_EQ(recorder.calls, 0);
        CHECK_EQ(st.echo_close_code, 1005u);
        CHECK(st.received_close);
        CHECK_FALSE(st.partial_data_frame);
    }
}

TEST(ws_terminate, closing_reader_fails_invalid_controls_and_announced_data_bounds) {
    for (bool masked : kMaskDirections) {
        const u8 bad_bodies[][3] = {{3, 238, 0}, {3, 232, 255}};
        for (const auto& body : bad_bodies) {
            auto st = make_state(masked);
            u8 wire[128], ping[kWsMaxControlPayload];
            const u32 length = build(wire, WsOpcode::Close, true, masked, body, sizeof(body));
            i64 consumed = 0, ping_len = 0;
            CHECK(ws_read_closing(st, wire, length, ping, &ping_len, &consumed) ==
                  WsClosingRead::Error);
            CHECK_FALSE(st.received_close);
        }
        for (bool fragmented : kMaskDirections) {
            auto st = make_state(masked);
            st.max_message_size = 128;
            st.assembler.in_fragmented = fragmented;
            st.assembler.accumulated_len = fragmented ? 127 : 0;
            u8 header[kWsMaxHeaderSize], ping[kWsMaxControlPayload];
            const u32 n = ws_write_header(header,
                                          fragmented ? WsOpcode::Continuation : WsOpcode::Binary,
                                          true,
                                          masked,
                                          kKeyIn,
                                          fragmented ? 2 : 129);
            i64 consumed = 0, ping_len = 0;
            CHECK(ws_read_closing(st, header, n, ping, &ping_len, &consumed) ==
                  WsClosingRead::Error);
            CHECK_EQ(consumed, 0u);  // reject using the header before reading its payload
        }
    }
}

TEST(ws_terminate, closing_reader_rejects_forged_partial_control_state_and_pong_bounds) {
    auto st = make_state(false);
    st.partial_data_frame = true;
    st.partial_header = {};
    st.partial_header.opcode = WsOpcode::Ping;
    st.partial_header.payload_len = 1;
    u8 input[1]{}, control[kWsMaxControlPayload], output[256];
    i64 consumed = 0, ping_len = 0;
    CHECK(ws_read_closing(st, input, sizeof(input), control, &ping_len, &consumed) ==
          WsClosingRead::Error);
    CHECK_EQ(consumed, 0u);
    u64 rng = 0;
    CHECK_EQ(ws_emit_pong_frame(output, sizeof(output), false, rng, nullptr, 1), 0u);
    CHECK_EQ(ws_emit_pong_frame(output, sizeof(output), true, rng, control, 126), 0u);
    CHECK_EQ(ws_emit_pong_frame(output, 1, false, rng, nullptr, 0), 0u);
    CHECK_EQ(ws_emit_pong_frame(output, sizeof(output), false, rng, nullptr, 0), 2u);
    CHECK_EQ(output[0], 0x8au);
    CHECK_EQ(output[1], 0u);
}

TEST(ws_terminate, frame_cursors_preserve_bounds_and_reject_stale_progress) {
    const u8 input[] = {0x89, 1, 'a', 0x89, 1, 'b'};
    u8 output[sizeof(input)]{}, message[64]{};
    i64 consumed = 0, produced = 0;
    Recorder recorder;
    auto st = make_state(false);
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(input),
                       output,
                       INT64_MAX,
                       message,
                       sizeof(message),
                       record,
                       &recorder,
                       &consumed,
                       &produced) == WsInspectStatus::Ok);
    CHECK_EQ(consumed, sizeof(input));
    CHECK_EQ(produced, sizeof(input));
    CHECK_EQ(memcmp(output, input, sizeof(input)), 0);

    REQUIRE(st.partial_payload_len.try_set(1));
    CHECK(ws_inspect(st,
                     input,
                     2,
                     output,
                     sizeof(output),
                     message,
                     sizeof(message),
                     record,
                     &recorder,
                     &consumed,
                     &produced) == WsInspectStatus::Error);
    CHECK_EQ(consumed, 0);
    CHECK_EQ(produced, 0);

    st.partial_data_frame = true;
    st.partial_header = {};
    st.partial_header.opcode = WsOpcode::Binary;
    st.partial_header.fin = true;
    st.partial_header.payload_len = 0;
    CHECK(ws_inspect(st,
                     input,
                     sizeof(input),
                     output,
                     sizeof(output),
                     message,
                     sizeof(message),
                     record,
                     &recorder,
                     &consumed,
                     &produced) == WsInspectStatus::Error);
    CHECK_EQ(consumed, 0);
    CHECK_EQ(produced, 0);
    i64 ping_len = 0;
    u8 ping[kWsMaxControlPayload]{};
    CHECK(ws_read_closing(st, input, sizeof(input), ping, &ping_len, &consumed) ==
          WsClosingRead::Error);
    CHECK_EQ(consumed, 0);
    CHECK_EQ(ping_len, 0);
}

// === Partial frames across chunks ===

TEST(ws_terminate, partial_data_payload_consumed_incrementally) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[64];
    const u8 msg[] = {'a', 'b', 'c', 'd', 'e', 'f'};
    u32 full = build(in, WsOpcode::Text, true, false, msg, 6);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    // Feed all but the last 2 payload bytes.
    WsInspectStatus s = ws_inspect(st,
                                   in,
                                   remaining_ws_fixture_bytes(full, 2),
                                   out,
                                   sizeof(out),
                                   mbuf,
                                   sizeof(mbuf),
                                   record,
                                   &r,
                                   &consumed,
                                   &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(consumed, remaining_ws_fixture_bytes(full, 2));
    CHECK_EQ(produced, 0u);
    CHECK_EQ(r.calls, 0);
    // Feed only the remaining bytes, preserving the message buffer.
    s = ws_inspect(st,
                   in + remaining_ws_fixture_bytes(full, 2),
                   2,
                   out,
                   sizeof(out),
                   mbuf,
                   sizeof(mbuf),
                   record,
                   &r,
                   &consumed,
                   &produced);
    CHECK(s == WsInspectStatus::Ok);
    CHECK_EQ(consumed, 2u);
    CHECK_EQ(r.calls, 1);
    CHECK_EQ(r.last_len, 6u);
}

TEST(ws_terminate, masked_payload_split_at_every_byte) {
    const u8 message[] = "split masked payload";
    u8 frame[128];
    const u32 n = build(frame, WsOpcode::Text, true, true, message, sizeof(message) - 1);
    for (::safecpp::range_int<6, UINT32_MAX + 1LL> split; split < n; ++split) {
        WsInspector st = make_state(true);
        Recorder r;
        u8 out[128], msg[128], decoded[128];
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           frame,
                           split.to<unsigned>(),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, split);
        CHECK_EQ(produced, 0u);
        REQUIRE(ws_inspect(st,
                           frame + split.to<unsigned>(),
                           remaining_ws_fixture_bytes(n, split.to<unsigned>()),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           record,
                           &r,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, remaining_ws_fixture_bytes(n, split.to<unsigned>()));
        CHECK_EQ(r.calls, 1);
        WsFrameHeader h;
        CHECK_EQ(parse_one(out, produced, true, &h, decoded), produced);
        CHECK_EQ(h.payload_len, sizeof(message) - 1);
        CHECK_EQ(memcmp(decoded, message, sizeof(message) - 1), 0);
    }
}

TEST(ws_terminate, large_frame_arrives_in_bounded_chunks) {
    constexpr u32 kLen = 70000;
    static u8 input[kLen + kWsMaxHeaderSize], message[kLen], output[kLen + kWsMaxHeaderSize];
    const u8 key[] = {0x11, 0x22, 0x33, 0x44};
    const u32 header = ws_write_header(input, WsOpcode::Binary, true, true, key, kLen);
    size_t length = 0;
    REQUIRE(!add_overflow(header, kLen, &length));
    REQUIRE_LE(length, sizeof(input));
    u8* const wire_payload = input + header;
    for (::safecpp::range_int<0, __int128_t{kLen} + 1> i; i < kLen; ++i)
        wire_payload[i.index()] = bounded_remainder<256>(i.to_u64()).to<u8>();
    ws_unmask(wire_payload, kLen, key);
    WsInspector st = make_state(true);
    Recorder recorder;
    i64 offset = 0, produced = 0;
    while (offset < length) {
        const auto left = remaining_ws_fixture_bytes(length, offset);
        const i64 chunk = left < 4093 ? left : 4093;
        i64 consumed = 0;
        REQUIRE(ws_inspect(st,
                           input + offset,
                           chunk,
                           output,
                           sizeof(output),
                           message,
                           sizeof(message),
                           record,
                           &recorder,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        REQUIRE(consumed == chunk);
        REQUIRE(try_add_to(&offset, consumed));
        if (offset < length) CHECK_EQ(produced, 0u);
    }
    CHECK_EQ(recorder.calls, 1);
    CHECK_EQ(recorder.last_len, kLen);
    WsFrameHeader h;
    REQUIRE(ws_parse_header(output, produced, true, &h) == ParseStatus::Complete);
    REQUIRE_EQ(h.payload_len, kLen);
    REQUIRE_LE(produced, sizeof(output));
    REQUIRE_GE(remaining_ws_fixture_bytes(produced, h.header_len), kLen);
    u8* const decoded_payload = output + h.header_len;
    ws_unmask(decoded_payload, h.payload_len, h.mask_key);
    for (::safecpp::range_int<0, __int128_t{kLen} + 1> i; i < kLen; ++i)
        REQUIRE_EQ(decoded_payload[i.index()], bounded_remainder<256>(i.to_u64()).to<u8>());
}

// === Bounds & errors ===

TEST(ws_terminate, max_message_size_exceeded_errors) {
    WsInspector st = make_state(false);
    st.max_message_size = 4;
    Recorder r;
    u8 in[64];
    const u8 msg[] = {1, 2, 3, 4, 5};  // 5 > 4
    u32 in_len = build(in, WsOpcode::Binary, true, false, msg, 5);

    u8 out[64], mbuf[64];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Error);
}

TEST(ws_terminate, malformed_frame_errors) {
    WsInspector st = make_state(false);
    Recorder r;
    const u8 bad[] = {0xC1, 0x00};  // RSV1 set — parser rejects
    u8 out[16], mbuf[16];
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(st,
                                   bad,
                                   sizeof(bad),
                                   out,
                                   sizeof(out),
                                   mbuf,
                                   sizeof(mbuf),
                                   record,
                                   &r,
                                   &consumed,
                                   &produced);
    CHECK(s == WsInspectStatus::Error);
}

TEST(ws_terminate, output_capacity_exceeded_errors) {
    WsInspector st = make_state(false);
    Recorder r;
    u8 in[64];
    const u8 msg[] = {1, 2, 3, 4, 5, 6, 7, 8};
    u32 in_len = build(in, WsOpcode::Binary, true, false, msg, 8);

    u8 out[4], mbuf[64];  // out too small for a 2+8 frame
    i64 consumed = 0, produced = 0;
    WsInspectStatus s = ws_inspect(
        st, in, in_len, out, sizeof(out), mbuf, sizeof(mbuf), record, &r, &consumed, &produced);
    CHECK(s == WsInspectStatus::Error);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(ws_terminate, branch_text_policies_select_independent_payloads) {
    const WsTextRewrite texts[] = {
        {{"", 0}}, {{"one\0two", 7}}, {{"\xe2\x82\xac", 3}}, {{"fourth", 6}}};
    for (bool masked : kMaskDirections) {
        for (::safecpp::range_int<0, __int128_t{kWsMaxForwardTexts} + 1> i; i < kWsMaxForwardTexts;
             ++i) {
            auto st = make_state(masked);
            st.forward_text = {{"default", 7}};
            Recorder r;
            r.verdict = kBranchTextActions[i.index()];
            const u8 data[] = {'x'};
            u8 in[32], out[128], msg[32], payload[64];
            const u32 n = build(in, WsOpcode::Binary, true, masked, data, 1);
            i64 used = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               n,
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &used,
                               &produced,
                               texts,
                               kWsMaxForwardTexts) == WsInspectStatus::Ok);
            CHECK_EQ(used, n);
            WsFrameHeader h;
            REQUIRE_EQ(parse_one(out, produced, masked, &h, payload), produced);
            CHECK(h.opcode == WsOpcode::Text);
            CHECK_EQ(h.payload_len, texts[i.index()].prefix.len.value());
            if (texts[i.index()].prefix.len.value())
                CHECK(memcmp(payload,
                             texts[i.index()].prefix.ptr,
                             texts[i.index()].prefix.len.value()) == 0);
        }
    }
}

TEST(ws_terminate, branch_table_is_borrowed_for_one_inspection) {
    auto st = make_state(false);
    Recorder r;
    r.verdict = WsFrameAction::ForwardTextPolicy0;
    const u8 data[] = {'x'};
    u8 in[32], out[128], msg[32];
    const auto n = build(in, WsOpcode::Text, true, false, data, 1);
    i64 used = 0, produced = 0;
    auto inspect = [&](const WsTextRewrite* texts, i64 count) {
        return ws_inspect(st,
                          in,
                          n,
                          out,
                          sizeof(out),
                          msg,
                          sizeof(msg),
                          record,
                          &r,
                          &used,
                          &produced,
                          texts,
                          count);
    };
    {
        const WsTextRewrite texts[] = {{{"first", 5}}};
        REQUIRE(inspect(texts, 1) == WsInspectStatus::Ok);
        CHECK_EQ(produced, 7);
    }
    CHECK(inspect(nullptr, 0) == WsInspectStatus::Error);
    CHECK_EQ(produced, 0);
    CHECK_EQ(r.calls, 2);
}

TEST(ws_terminate, invalid_branch_text_policy_fails_without_output) {
    const char bad[] = {static_cast<char>(0xff)};
    for (const auto invalid : ::safecpp::checked_index_range<7>::constant<7>()) {
        WsTextRewrite texts[] = {{{"replacement", 11}}};
        auto st = make_state(false);
        Recorder r;
        r.verdict = WsFrameAction::ForwardTextPolicy0;
        u32 capacity = 128;
        if (invalid.to<unsigned>() == 0) r.verdict = WsFrameAction::ForwardTextPolicy1;
        if (invalid.to<unsigned>() == 3) texts[0] = {{bad, 1}};
        if (invalid.to<unsigned>() == 4) texts[0] = {{nullptr, 1}};
        if (invalid.to<unsigned>() == 5) st.max_message_size = 4;
        if (invalid.to<unsigned>() == 6) capacity = 4;
        const u8 data[] = {'x'};
        u8 in[32], out[128], msg[32];
        const u32 n = build(in, WsOpcode::Text, true, false, data, 1);
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(st,
                         in,
                         n,
                         out,
                         capacity,
                         msg,
                         sizeof(msg),
                         record,
                         &r,
                         &used,
                         &produced,
                         invalid.to<unsigned>() == 1 ? nullptr : texts,
                         invalid.to<unsigned>() == 2 ? kWsMaxForwardTexts + 1 : 1) ==
              WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, branch_text_waits_for_prior_output_drain) {
    auto st = make_state(false);
    char replacement[80];
    memset(replacement, 'r', sizeof(replacement));
    const WsTextRewrite texts[] = {{{replacement, sizeof(replacement)}}};
    auto handler = +[](void*, WsOpcode, const u8* p, u64, bool) {
        return p[0] == 'b' ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::Forward;
    };
    const u8 a[] = {'a'}, b[] = {'b'};
    u8 in[32], out[82], msg[32];
    const u32 first = build(in, WsOpcode::Text, true, false, a, 1);
    auto n = first;
    append_ws_frame(in, n, WsOpcode::Text, true, false, b, 1);
    i64 used = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       in,
                       n,
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       handler,
                       nullptr,
                       &used,
                       &produced,
                       texts,
                       1) == WsInspectStatus::Ok);
    CHECK_EQ(used, first);
    CHECK_EQ(produced, 3u);
    REQUIRE(ws_inspect(st,
                       in + first,
                       remaining_ws_fixture_bytes(n, first),
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       handler,
                       nullptr,
                       &used,
                       &produced,
                       texts,
                       1) == WsInspectStatus::Ok);
    CHECK_EQ(used, remaining_ws_fixture_bytes(n, first));
    CHECK_EQ(produced, 82u);
    CHECK(memcmp(out + 2, replacement, sizeof(replacement)) == 0);
}

TEST(ws_terminate, affix_rewrite_reassembles_preserves_control_and_masks_both_roles) {
    const WsTextRewrite recipes[] = {
        {{"pre\0", 4}, {"\xe2\x82\xac", 3}, {}, WsTextSource::MessageText},
        {{}, {}, {}, WsTextSource::MessageText},
        {{}, {"end", 3}, {}, WsTextSource::MessageText}};
    for (bool masked : kMaskDirections) {
        for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
            auto st = make_state(masked);
            Recorder r;
            r.verdict = kBranchTextActions[i.index()];
            const u8 a[] = {'a'}, b[] = {0, 'b'};
            u8 in[64], out[128], msg[64], payload[64];
            u32 n = build(in, WsOpcode::Text, false, masked, a, 1);
            i64 used = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               in,
                               n,
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &used,
                               &produced,
                               recipes,
                               3) == WsInspectStatus::Ok);
            CHECK_EQ(produced, 0u);
            CHECK_EQ(r.calls, 0);
            n = build(in, WsOpcode::Ping, true, masked, a, 1);
            append_ws_frame(in, n, WsOpcode::Continuation, true, masked, b, 2);
            REQUIRE(ws_inspect(st,
                               in,
                               n,
                               out,
                               sizeof(out),
                               msg,
                               sizeof(msg),
                               record,
                               &r,
                               &used,
                               &produced,
                               recipes,
                               3) == WsInspectStatus::Ok);
            WsFrameHeader h;
            const u32 ping = parse_one(out, produced, masked, &h, payload);
            REQUIRE(ping != 0);
            CHECK(h.opcode == WsOpcode::Ping);
            REQUIRE_EQ(parse_one(out, produced, masked, &h, payload, ping),
                       remaining_ws_fixture_bytes(produced, ping));
            CHECK(h.opcode == WsOpcode::Text);
            const auto& recipe = recipes[i.index()];
            const i64 affix_bytes =
                add_ws_fixture_bytes(recipe.prefix.len.value(), recipe.suffix.len.value());
            REQUIRE_EQ(h.payload_len, add_ws_fixture_bytes(affix_bytes, 3u));
            if (recipe.prefix.len.value())
                CHECK(memcmp(payload, recipe.prefix.ptr, recipe.prefix.len.value()) == 0);
            CHECK(memcmp(payload + recipe.prefix.len.value(), "a\0b", 3) == 0);
            if (recipe.suffix.len.value())
                CHECK(memcmp(payload + recipe.prefix.len.value() + 3,
                             recipe.suffix.ptr,
                             recipe.suffix.len.value()) == 0);
            CHECK_EQ(r.calls, 1);
        }
    }
}

TEST(ws_terminate, affix_rewrite_rejects_invalid_binary_text_size_utf8_and_truncated_output) {
    const char bad[] = {static_cast<char>(0xff)};
    for (const auto invalid : ::safecpp::checked_index_range<6>::constant<6>()) {
        auto st = make_state(false);
        st.forward_text = {{"pre", 3}, {"end", 3}, {}, WsTextSource::MessageText};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        u32 cap = 128;
        WsOpcode op = WsOpcode::Text;
        if (invalid.to<unsigned>() == 0) op = WsOpcode::Binary;
        if (invalid.to<unsigned>() == 1) st.max_message_size = 6;
        if (invalid.to<unsigned>() == 2) st.forward_text.suffix = {bad, 1};
        if (invalid.to<unsigned>() == 3) st.forward_text.prefix = {nullptr, 3};
        if (invalid.to<unsigned>() == 4) cap = 8;  // payload 7 plus header 2
        char oversized[kWsTerminateMessageCapacity];
        memset(oversized, 'a', sizeof(oversized));
        if (invalid.to<unsigned>() == 5) {
            st.forward_text = {{oversized, sizeof(oversized)}, {}, {}, WsTextSource::MessageText};
        }
        const u8 input[] = {invalid.to<unsigned>() == 0 ? u8{0xff} : u8{'x'}};
        u8 in[32], out[128], msg[32];
        const u32 n = build(in, op, true, false, input, 1);
        i64 used = 0, produced = 0;
        CHECK(ws_inspect(st, in, n, out, cap, msg, sizeof(msg), record, &r, &used, &produced) ==
              WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
}

TEST(ws_terminate, affix_rewrite_accepts_exact_output_limit) {
    auto st = make_state(false);
    st.max_message_size = 5;
    st.forward_text = {{"<", 1}, {">", 1}, {}, WsTextSource::MessageText};
    Recorder r;
    r.verdict = WsFrameAction::ForwardText;
    const u8 data[] = {'a', 'b', 'c'};
    u8 in[32], out[7], msg[32];
    const u32 n = build(in, WsOpcode::Text, true, false, data, 3);
    i64 used = 0, produced = 0;
    REQUIRE(
        ws_inspect(st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
        WsInspectStatus::Ok);
    CHECK_EQ(produced, 7u);
    CHECK(memcmp(out + 2, "<abc>", 5) == 0);
}

TEST(ws_terminate, affix_growth_waits_before_consuming_next_message) {
    auto st = make_state(false);
    char suffix[70];
    memset(suffix, 'r', sizeof(suffix));
    st.forward_text = {{}, {suffix, sizeof(suffix)}, {}, WsTextSource::MessageText};
    Recorder r;
    r.verdict = WsFrameAction::ForwardText;
    const u8 data[] = {'x'};
    u8 in[32], out[80], msg[32];
    const u32 first = build(in, WsOpcode::Text, true, false, data, 1);
    auto n = first;
    append_ws_frame(in, n, WsOpcode::Text, true, false, data, 1);
    i64 used = 0, produced = 0;
    REQUIRE(
        ws_inspect(st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
        WsInspectStatus::Ok);
    CHECK_EQ(used, first);
    CHECK_EQ(produced, 73u);
    REQUIRE(ws_inspect(st,
                       in + first,
                       remaining_ws_fixture_bytes(n, first),
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       record,
                       &r,
                       &used,
                       &produced) == WsInspectStatus::Ok);
    CHECK_EQ(used, remaining_ws_fixture_bytes(n, first));
    CHECK_EQ(produced, 73u);
}

TEST(ws_terminate, affix_rewrite_accepts_single_slice_limit_both_roles) {
    char prefix[kWsTerminateMessageCapacity - 2];
    memset(prefix, 'p', sizeof(prefix));
    for (bool masked : kMaskDirections) {
        auto st = make_state(masked);
        st.max_message_size = kWsTerminateMessageCapacity;
        st.forward_text = {{prefix, sizeof(prefix)}, {"!", 1}, {}, WsTextSource::MessageText};
        Recorder r;
        r.verdict = WsFrameAction::ForwardText;
        const u8 data[] = {'x'};
        u8 in[32], out[16384], msg[32], payload[kWsTerminateMessageCapacity];
        const u32 n = build(in, WsOpcode::Text, true, masked, data, 1);
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(
                    st, in, n, out, sizeof(out), msg, sizeof(msg), record, &r, &used, &produced) ==
                WsInspectStatus::Ok);
        WsFrameHeader h;
        REQUIRE_EQ(parse_one(out, produced, masked, &h, payload), produced);
        REQUIRE_EQ(h.payload_len, kWsTerminateMessageCapacity);
        CHECK(memcmp(payload, prefix, sizeof(prefix)) == 0);
        CHECK_EQ(payload[sizeof(prefix)], static_cast<u8>('x'));
        CHECK_EQ(payload[sizeof(prefix) + 1], static_cast<u8>('!'));
    }
}

TEST(ws_terminate, dynamic_output_is_copied_and_backpressure_precedes_callback) {
    struct Output {
        WsHandlerOutput publication{};
        char bytes[100]{};
        u32 calls = 0;
    };
    auto callback = [](void* ctx, WsOpcode, const u8*, u64, bool) {
        auto& output = *static_cast<Output*>(ctx);
        test::add_test_count(output.calls);
        int fill = 0;
        if (add_overflow('a', output.calls, &fill)) test::test_arithmetic_failure();
        memset(output.bytes, fill, sizeof(output.bytes));
        output.publication = {{output.bytes, sizeof(output.bytes)}, 1000, WsOpcode::Binary, true};
        return WsFrameAction::ForwardDynamic;
    };
    for (bool masked : {false, true}) {
        Output output{};
        WsInspector st = make_state(masked);
        st.max_message_size = 128;
        st.forward_text.source = WsTextSource::Dynamic;
        st.dynamic_output = &output.publication;
        u8 in[64], out[512], msg[128], decoded[128];
        u32 size = build(in, WsOpcode::Text, true, masked, reinterpret_cast<const u8*>("x"), 1);
        append_ws_frame(
            in, size, WsOpcode::Text, true, masked, reinterpret_cast<const u8*>("y"), 1);
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           size,
                           out,
                           200,
                           msg,
                           sizeof(msg),
                           callback,
                           &output,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(output.calls, 1u);
        CHECK_LT(consumed, size);
        CHECK_FALSE(output.publication.ready);
        WsFrameHeader header{};
        REQUIRE_EQ(parse_one(out, produced, masked, &header, decoded), produced);
        CHECK(header.opcode == WsOpcode::Binary);
        CHECK_EQ(header.payload_len, 100u);
        CHECK_EQ(decoded[0], 'b');
        const u32 first = consumed;
        REQUIRE(ws_inspect(st,
                           in + first,
                           remaining_ws_fixture_bytes(size, first),
                           out,
                           200,
                           msg,
                           sizeof(msg),
                           callback,
                           &output,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(output.calls, 2u);
        CHECK_EQ(consumed, remaining_ws_fixture_bytes(size, first));
        REQUIRE_EQ(parse_one(out, produced, masked, &header, decoded), produced);
        CHECK_EQ(decoded[0], 'c');
        // Both outputs fit together. The second callback overwrites its scratch,
        // but it cannot alter the already-serialized first message.
        REQUIRE(ws_inspect(st,
                           in,
                           size,
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           callback,
                           &output,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        CHECK_EQ(output.calls, 4u);
        const u32 first_frame = parse_one(out, produced, masked, &header, decoded);
        REQUIRE(first_frame);
        CHECK_EQ(decoded[0], 'd');
        REQUIRE_EQ(parse_one(out, produced, masked, &header, decoded, first_frame),
                   remaining_ws_fixture_bytes(produced, first_frame));
        CHECK_EQ(decoded[0], 'e');
    }
}

TEST(ws_terminate, dynamic_close_owns_echo_reason_after_callback_storage_retires) {
    struct Output {
        WsHandlerOutput publication{};
        char reason[5] = {'a', 0, 'b', 'c', 'd'};
    };
    for (bool masked : {false, true}) {
        Output output{};
        WsInspector st = make_state(masked);
        st.forward_text.source = WsTextSource::Dynamic;
        st.dynamic_output = &output.publication;
        auto callback = [](void* ctx, WsOpcode, const u8*, u64, bool) {
            auto& output = *static_cast<Output*>(ctx);
            output.publication = {
                {output.reason, sizeof(output.reason)}, 1008, WsOpcode::Close, true};
            return WsFrameAction::CloseDynamic;
        };
        u8 in[32], out[160], msg[32], decoded[128];
        const u32 size =
            build(in, WsOpcode::Text, true, masked, reinterpret_cast<const u8*>("x"), 1);
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           in,
                           size,
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           callback,
                           &output,
                           &consumed,
                           &produced) == WsInspectStatus::Close);
        memset(output.reason, 'x', sizeof(output.reason));
        output.publication = {};
        CHECK_EQ(st.echo_close_code, 1008u);
        CHECK(st.echo_close_reason().eq({"a\0bcd", 5}));
        auto copied = st;
        st.reset();
        CHECK(copied.echo_close_reason().eq({"a\0bcd", 5}));
        CHECK(st.echo_close_reason().empty());
        WsFrameHeader header{};
        REQUIRE_EQ(parse_one(out, produced, masked, &header, decoded), produced);
        CHECK(header.opcode == WsOpcode::Close);
        CHECK_EQ(header.payload_len, 7u);
        CHECK_EQ(decoded[0], 3u);
        CHECK_EQ(decoded[1], 240u);
        CHECK(memcmp(decoded + 2, "a\0bcd", 5) == 0);
    }
}

TEST(ws_terminate, dynamic_output_rejects_missing_stale_or_invalid_publications) {
    for (const auto mode : ::safecpp::checked_index_range<7>::constant<7>()) {
        struct Output {
            WsHandlerOutput value{};
            u32 mode;
        } output{{}, mode.to<unsigned>()};
        WsInspector st = make_state(false);
        st.max_message_size = 32;
        st.forward_text.source = WsTextSource::Dynamic;
        st.dynamic_output = &output.value;
        output.value = {{"stale", 5}, 1000, WsOpcode::Text, true};
        auto callback = [](void* ctx, WsOpcode, const u8*, u64, bool) {
            auto& output = *static_cast<Output*>(ctx);
            if (output.mode == 0) return WsFrameAction::ForwardDynamic;
            output.value = {{"x", 1}, 1000, WsOpcode::Text, true};
            if (output.mode == 1) output.value.payload = {"\xff", 1};
            if (output.mode == 2) output.value.payload = {nullptr, 1};
            if (output.mode == 3 && !output.value.payload.try_set_len(33))
                return WsFrameAction::Close;
            if (output.mode == 4) output.value.opcode = WsOpcode::Ping;
            if (output.mode == 5) output.value.close_code = 1005;
            if (output.mode == 6 && !output.value.payload.try_set_len(124))
                return WsFrameAction::Close;
            return output.mode >= 5 ? WsFrameAction::CloseDynamic : WsFrameAction::ForwardDynamic;
        };
        u8 in[32], out[160], msg[32];
        const u32 size =
            build(in, WsOpcode::Binary, true, false, reinterpret_cast<const u8*>("x"), 1);
        i64 consumed = 0, produced = 0;
        CHECK(ws_inspect(st,
                         in,
                         size,
                         out,
                         sizeof(out),
                         msg,
                         sizeof(msg),
                         callback,
                         &output,
                         &consumed,
                         &produced) == WsInspectStatus::Error);
        CHECK_EQ(produced, 0u);
    }
    WsTextRewrite marker{};
    marker.source = WsTextSource::Dynamic;
    CHECK(ws_valid_text_rewrite(marker, 32));
    marker.prefix = lit_str("");
    CHECK_FALSE(ws_valid_text_rewrite(marker, 32));
}

TEST(ws_terminate, text_affixes_validate_and_retag_utf8_binary_input) {
    for (bool masked : {false, true}) {
        WsInspector st = make_state(masked);
        st.forward_text = {{"<", 1}, {">", 1}, {}, WsTextSource::MessageText};
        Recorder recorder;
        recorder.verdict = WsFrameAction::ForwardText;
        const u8 payload[] = {'a', 0, 0xe2, 0x82, 0xac};
        u8 input[32], output[64], message[32], decoded[32];
        const u32 size = build(input, WsOpcode::Binary, true, masked, payload, sizeof(payload));
        i64 consumed = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           input,
                           size,
                           output,
                           sizeof(output),
                           message,
                           sizeof(message),
                           record,
                           &recorder,
                           &consumed,
                           &produced) == WsInspectStatus::Ok);
        WsFrameHeader header{};
        REQUIRE_EQ(parse_one(output, produced, masked, &header, decoded), produced);
        CHECK(header.opcode == WsOpcode::Text);
        CHECK_EQ(header.payload_len, 7u);
        CHECK(memcmp(decoded, "<a\0\xe2\x82\xac>", 7) == 0);
    }
}
