#include "core/placement_new.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/json.h"
#include "rut/runtime/mapped_array.h"
#include "test_buffer.h"

#if defined(__linux__)
#include <sys/mman.h>
#endif

using namespace rut;

TEST(json, bounded_children_follow_siblings_and_stop_at_end) {
    json::Document doc;
    REQUIRE(doc.parse(lit_str("[[],[1,2],3]")));
    range_int<0, 4> seen;
    for (const auto child : doc.children(0)) {
        REQUIRE(seen < 3);
        CHECK_EQ(child.value(), doc.at(0, seen.value()));
        ++seen;
    }
    CHECK_EQ(seen.value(), 3);
    const auto empty = doc.children(doc.at(0, 0));
    CHECK_FALSE(empty.begin() != empty.end());
}

TEST(json, string_lookup_rejects_invalid_node_indices) {
    json::Document document;
    REQUIRE(document.parse(lit_str("\"ok\"")));
    char output[16];
    json::Writer writer{output, sizeof(output)};
    CHECK_FALSE(document.string(json::kNone, writer));
    CHECK_FALSE(document.string(document.count, writer));
    CHECK_FALSE(document.string(json::kMaxNodes, writer));
    CHECK_EQ(writer.len, 0u);
    CHECK(document.string(0, writer));
    CHECK((Str{output, writer.len}.eq(lit_str("ok"))));
}

TEST(json, signed_node_ids_reject_missing_values) {
    json::Document document;
    CHECK_EQ(document.pointer(lit_str("")), json::kNone);
    REQUIRE(document.parse(lit_str("[1]")));
    char output[16]{};
    json::Writer writer{output, sizeof(output)};
    CHECK_EQ(document.raw(-1).len.value(), 0);
    CHECK_FALSE(document.string(-1, writer));
    CHECK_EQ(document.size(-1), 0);
    CHECK_EQ(document.at(-1, 0), json::kNone);
    CHECK_EQ(document.at(0, -1), json::kNone);
    CHECK_FALSE(document.write(-1, writer));
    CHECK_EQ(writer.len, 0);
}

TEST(json, valid_values_and_lossless_numbers) {
    json::Document d;
    const Str values[] = {lit_str("null"),
                          lit_str("true"),
                          lit_str("false"),
                          lit_str("0"),
                          lit_str("-0"),
                          lit_str("1.25e+300"),
                          lit_str("1e999999"),
                          lit_str("9223372036854775808"),
                          lit_str("[]"),
                          lit_str("{}"),
                          lit_str(" { \"nested\": [null, false, {\"x\": -12.5e-4}] } ")};
    for (auto s : values) CHECK(d.parse(s));
    i64 value = 0;
    CHECK(json::integer(lit_str("9223372036854775807"), value));
    CHECK_EQ(value, 9223372036854775807LL);
    CHECK(json::integer(lit_str("-9223372036854775808"), value));
    CHECK_EQ(value, (-9223372036854775807LL - 1));
    CHECK(!json::integer(lit_str("9223372036854775808"), value));
    CHECK(!json::integer(lit_str("-9223372036854775809"), value));
    CHECK(!json::integer(lit_str("1e0"), value));
}

TEST(json, malformed_grammar_and_ambiguous_members) {
    json::Document d;
    const Str bad[] = {lit_str(""),
                       lit_str(" "),
                       lit_str("+1"),
                       lit_str("01"),
                       lit_str("-01"),
                       lit_str(".1"),
                       lit_str("1."),
                       lit_str("1e"),
                       lit_str("1e+"),
                       lit_str("NaN"),
                       lit_str("Infinity"),
                       lit_str("[1,]"),
                       lit_str("[,1]"),
                       lit_str("{\"a\":1,}"),
                       lit_str("{a:1}"),
                       lit_str("{}{}"),
                       lit_str("true false"),
                       lit_str("/*x*/1"),
                       lit_str("\"a\n\""),
                       lit_str("\"\\x41\""),
                       lit_str("\"\\uD800\""),
                       lit_str("\"\\uDC00\""),
                       lit_str("\"\\uD800\\u0041\""),
                       lit_str("\"\\u000\""),
                       lit_str("{\"a\":1,\"\\u0061\":2}")};
    for (auto s : bad) CHECK(!d.parse(s));
    const char invalid_utf8[][6] = {{'"', char(0xc0), char(0xaf), '"', 0},
                                    {'"', char(0xed), char(0xa0), char(0x80), '"', 0},
                                    {'"', char(0xf4), char(0x90), char(0x80), char(0x80), '"'}};
    CHECK(!d.parse({invalid_utf8[0], 4}));
    CHECK(!d.parse({invalid_utf8[1], 5}));
    CHECK(!d.parse({invalid_utf8[2], 6}));
}

TEST(json, hex4_preserves_partial_cursor_and_codepoint) {
    struct Case {
        Str input;
        i64 initial;
        bool ok;
        i64 cursor;
        u32 codepoint;
    };
    const Case cases[] = {
        {lit_str(""), 0, false, 0, 0},
        {lit_str("x123"), 0, false, 1, 0},
        {lit_str("1x34"), 0, false, 2, 1},
        {lit_str("12x4"), 0, false, 3, 0x12},
        {lit_str("123x"), 0, false, 4, 0x123},
        {lit_str("1"), 0, false, 1, 1},
        {lit_str("12"), 0, false, 2, 0x12},
        {lit_str("123"), 0, false, 3, 0x123},
        {lit_str("FFFF"), 0, true, 4, 0xffff},
        {lit_str("0000"), 0, true, 4, 0},
        {lit_str("fF00"), 0, true, 4, 0xff00},
        {lit_str("!12x4"), 1, false, 4, 0x12},
        {lit_str("!fF00"), 1, true, 5, 0xff00},
    };
    for (const auto& test : cases) {
        i64 cursor = test.initial;
        u32 codepoint = 0xdead;
        CHECK_EQ(json::hex4(test.input, &cursor, &codepoint), test.ok);
        CHECK_EQ(cursor, test.cursor);
        CHECK_EQ(codepoint, test.codepoint);
    }
}

TEST(json, unicode_escapes_and_roundtrip) {
    json::Document d;
    REQUIRE(d.parse(lit_str(" {\"x\":\"\\uD83D\\uDE00\\u0000\\n\\t\\\\\\\"\\/\", \"n\":1e999} ")));
    char output[json::kMaxBytes];
    json::Writer w{output};
    REQUIRE(d.write(0, w));
    const Str expected = lit_str("{\"x\":\"😀\\u0000\\u000a\\u0009\\\\\\\"/\",\"n\":1e999}");
    CHECK((Str{output, w.len}.eq(expected)));
    REQUIRE(d.parse({output, w.len}));
    const i64 x = d.pointer(lit_str("/x"));
    REQUIRE(x != json::kNone);
    char decoded[json::kMaxBytes];
    json::Writer text{decoded};
    REQUIRE(d.string(x, text));
    CHECK_EQ(text.len, 10u);
    CHECK_EQ(decoded[4], '\0');
}

TEST(json, pointer_null_missing_and_array_indices) {
    json::Document d;
    REQUIRE(d.parse(lit_str("{\"\":0,\"a/b\":{\"~key\":[null,false]},\"01\":7}")));
    CHECK_EQ(d.pointer(lit_str("")), 0u);
    CHECK(d.pointer(lit_str("/")) != json::kNone);
    const i64 n = d.pointer(lit_str("/a~1b/~0key/0"));
    REQUIRE(n != json::kNone);
    CHECK_EQ(d.nodes[n].kind, json::Kind::Null);
    CHECK_EQ(d.pointer(lit_str("/missing")), json::kNone);
    CHECK_EQ(d.pointer(lit_str("/a~1b/~0key/01")), json::kNone);
    CHECK_EQ(d.pointer(lit_str("/a~1b/~0key/-")), json::kNone);
    CHECK_EQ(d.pointer(lit_str("/a~1b/~0key/4294967296")), json::kNone);
    CHECK_EQ(d.pointer(lit_str("/bad~2")), json::kNone);
    CHECK_EQ(d.pointer(lit_str("#")), json::kNone);
}

TEST(json, immutable_edits_and_keys) {
    json::Document d;
    char output[json::kMaxBytes];
    Str view{};
    i64 number = 0;
    auto check = [&](json::Op op, Str a, Str b, Str c, Str expected) {
        json::Writer w{output};
        const bool ok = json::apply(d, op, a, b, c, 0, w, view, number);
        CHECK(ok);
        if (ok) CHECK((Str{output, w.len}.eq(expected)));
    };
    const Str input = lit_str("{\"x\":[1,null],\"a\":true}");
    check(json::Op::Set,
          input,
          lit_str("/x/0"),
          lit_str("2"),
          lit_str("{\"x\":[2,null],\"a\":true}"));
    check(json::Op::Remove, input, lit_str("/x/0"), {}, lit_str("{\"x\":[null],\"a\":true}"));
    check(json::Op::Append,
          input,
          lit_str("/x"),
          lit_str("false"),
          lit_str("{\"x\":[1,null,false],\"a\":true}"));
    check(json::Op::Member,
          input,
          lit_str("a"),
          lit_str("null"),
          lit_str("{\"x\":[1,null],\"a\":null}"));
    check(json::Op::Member,
          input,
          lit_str("b"),
          lit_str("{}"),
          lit_str("{\"x\":[1,null],\"a\":true,\"b\":{}}"));
    check(json::Op::Keys, input, {}, {}, lit_str("[\"x\",\"a\"]"));
    json::Writer w{output};
    CHECK(!json::apply(d, json::Op::Remove, input, lit_str(""), {}, 0, w, view, number));
}

TEST(json, resource_limits_fail_closed) {
    json::Document d;
    char nested[2 * (json::kMaxDepth + 2) + 1];
    u32 p = 0;
    for (::safecpp::range_int<0> i; i < json::kMaxDepth + 2; ++i)
        test::append_test_byte(nested, p) = '[';
    test::append_test_byte(nested, p) = '0';
    for (::safecpp::range_int<0> i; i < json::kMaxDepth + 2; ++i)
        test::append_test_byte(nested, p) = ']';
    CHECK(!d.parse({nested, p}));
    char many[json::kMaxBytes + 1];
    for (::safecpp::range_int<0, __int128_t{sizeof(many)} + 1> i; i < sizeof(many); ++i)
        many[i.index()] = ' ';
    CHECK(!d.parse({many, sizeof(many)}));
    p = 0;
    test::append_test_byte(many, p) = '[';
    for (::safecpp::range_int<0, __int128_t{json::kMaxNodes} + 1> i; i < json::kMaxNodes; ++i) {
        if (i.to<unsigned>()) test::append_test_byte(many, p) = ',';
        test::append_test_byte(many, p) = '0';
    }
    test::append_test_byte(many, p) = ']';
    CHECK(!d.parse({many, p}));
    json::Writer w{many};
    for (::safecpp::range_int<0, __int128_t{json::kMaxBytes} + 1> i; i < json::kMaxBytes; ++i)
        w.put('x');
    CHECK(w.ok);
    w.put('x');
    CHECK(!w.ok);
}

TEST(json, integer_encoding_covers_signed_limits) {
    json::Document document;
    const struct {
        i64 value;
        Str text;
    } cases[] = {{INT64_MIN, lit_str("-9223372036854775808")},
                 {INT64_MAX, lit_str("9223372036854775807")},
                 {0, lit_str("0")},
                 {-9, lit_str("-9")}};
    for (const auto& c : cases) {
        char buffer[kFormatIntegerBufferSize];
        u32 text_len = 0;
        REQUIRE(range_int(c.text.len.value()).to(&text_len));
        json::Writer writer{buffer, text_len};
        Str view;
        i64 scalar = 0;
        REQUIRE(
            json::apply(document, json::Op::Integer, {}, {}, {}, c.value, writer, view, scalar));
        CHECK((Str{buffer, writer.len}.eq(c.text)));

        i64 short_capacity = 0;
        REQUIRE(!sub_overflow(text_len, 1, &short_capacity));
        json::Writer short_writer{buffer, short_capacity};
        CHECK_FALSE(json::apply(
            document, json::Op::Integer, {}, {}, {}, c.value, short_writer, view, scalar));
        CHECK_EQ(short_writer.len, 0u);
    }
}

TEST(json, scalar_conversions_reject_coercion_and_integer_overflow) {
    json::Document document;
    char output[json::kMaxBytes];
    struct Case {
        json::Op op;
        Str input;
        bool ok;
        i64 value;
    };
    const Case cases[] = {
        {json::Op::AsI32, lit_str("-2147483648"), true, -2147483648LL},
        {json::Op::AsI32, lit_str("2147483647"), true, 2147483647LL},
        {json::Op::AsI32, lit_str("-2147483649"), false, 0},
        {json::Op::AsI32, lit_str("2147483648"), false, 0},
        {json::Op::AsInt, lit_str("-9223372036854775808"), true, -9223372036854775807LL - 1},
        {json::Op::AsInt, lit_str("9223372036854775807"), true, 9223372036854775807LL},
        {json::Op::AsInt, lit_str("9223372036854775808"), false, 0},
        {json::Op::AsInt, lit_str("-9223372036854775809"), false, 0},
        {json::Op::AsInt, lit_str("1.0"), false, 0},
        {json::Op::AsInt, lit_str("1e0"), false, 0},
        {json::Op::AsInt, lit_str("\"1\""), false, 0},
        {json::Op::AsInt, lit_str("true"), false, 0},
        {json::Op::AsBool, lit_str("false"), true, 0},
        {json::Op::AsBool, lit_str("true"), true, 1},
        {json::Op::AsBool, lit_str("0"), false, 0},
        {json::Op::AsBool, lit_str("\"false\""), false, 0},
        {json::Op::AsBool, lit_str("null"), false, 0},
        {json::Op::AsInt, lit_str("-0"), true, 0},
    };
    for (const auto& c : cases) {
        json::Writer writer{output};
        Str view{};
        i64 scalar = 123;
        const bool ok = json::apply(document, c.op, c.input, {}, {}, 0, writer, view, scalar);
        CHECK_EQ(ok, c.ok);
        if (ok) CHECK_EQ(scalar, c.value);
    }
}

TEST(json, failed_parse_does_not_poison_next_document) {
    json::Document document;
    const Str malformed[] = {lit_str("{\"old\":[1,2,"),
                             lit_str("{\"x\":1,\"x\":2}"),
                             lit_str("\"\\uD800\""),
                             lit_str("[true] trailing")};
    for (auto input : malformed) {
        REQUIRE(document.parse(lit_str("{\"old\":[1,2,3]}")));
        CHECK(!document.parse(input));
        REQUIRE(document.parse(lit_str("{\"new\":[false,null]}")));
        CHECK_EQ(document.pointer(lit_str("/old")), json::kNone);
        const i64 value = document.pointer(lit_str("/new/0"));
        REQUIRE(value != json::kNone);
        CHECK_EQ(document.nodes[value].kind, json::Kind::Boolean);
        CHECK(document.raw(value).eq(lit_str("false")));
        char output[json::kMaxBytes];
        json::Writer writer{output};
        REQUIRE(document.write(0, writer));
        CHECK((Str{output, writer.len}.eq(lit_str("{\"new\":[false,null]}"))));
    }
}
TEST(json, edits_preserve_siblings_and_escape_member_names) {
    struct Case {
        json::Op op;
        Str input;
        Str path;
        Str value;
        Str expected;
    };
    const Case cases[] = {
        {json::Op::Set,
         lit_str(R"({"a/b":{"~":[1,2,3]},"keep":true})"),
         lit_str("/a~1b/~0/1"),
         lit_str("null"),
         lit_str(R"({"a/b":{"~":[1,null,3]},"keep":true})")},
        {json::Op::Remove, lit_str("[1,2,3]"), lit_str("/0"), {}, lit_str("[2,3]")},
        {json::Op::Remove, lit_str("[1,2,3]"), lit_str("/1"), {}, lit_str("[1,3]")},
        {json::Op::Remove, lit_str("[1,2,3]"), lit_str("/2"), {}, lit_str("[1,2]")},
        {json::Op::Remove, lit_str(R"({"only":null})"), lit_str("/only"), {}, lit_str("{}")},
        {json::Op::Set,
         lit_str(R"({"old":1})"),
         lit_str(""),
         lit_str("[false]"),
         lit_str("[false]")},
        {json::Op::Append,
         lit_str(R"({"a":[],"b":2})"),
         lit_str("/a"),
         lit_str(R"({"x":1})"),
         lit_str(R"({"a":[{"x":1}],"b":2})")},
        {json::Op::Member,
         lit_str(R"({"\u0061":1,"b":2})"),
         lit_str("a"),
         lit_str("3"),
         lit_str(R"({"a":3,"b":2})")},
        {json::Op::Member,
         lit_str("{}"),
         lit_str("a\"\n"),
         lit_str("false"),
         lit_str(R"({"a\"\u000a":false})")},
        {json::Op::Element, lit_str("[]"), lit_str("null"), {}, lit_str("[null]")},
        {json::Op::Keys, lit_str(R"({"b":1,"a/b":2,"":3})"), {}, {}, lit_str(R"(["b","a/b",""])")},
    };
    json::Document document;
    for (const auto& c : cases) {
        char input[json::kMaxBytes];
        __builtin_memcpy(input, c.input.ptr, c.input.len.value());
        char output[json::kMaxBytes];
        json::Writer writer{output};
        Str view{};
        i64 scalar = 0;
        REQUIRE(json::apply(document,
                            c.op,
                            {input, c.input.len.value()},
                            c.path,
                            c.value,
                            0,
                            writer,
                            view,
                            scalar));
        CHECK((Str{output, writer.len}.eq(c.expected)));
        CHECK((Str{input, c.input.len.value()}.eq(c.input)));
        REQUIRE(document.parse({output, writer.len}));
    }
}

TEST(json, invalid_edits_and_indices_fail_without_coercion) {
    struct Case {
        json::Op op;
        Str input;
        Str path;
        Str value;
        i64 index;
    };
    const Case cases[] = {
        {json::Op::Set, lit_str("{}"), lit_str("/missing"), lit_str("0"), 0},
        {json::Op::Set, lit_str("[0]"), lit_str("/1"), lit_str("0"), 0},
        {json::Op::Set, lit_str("[0]"), lit_str("/01"), lit_str("0"), 0},
        {json::Op::Set, lit_str("[0]"), lit_str("/-"), lit_str("0"), 0},
        {json::Op::Set, lit_str("[0]"), lit_str("/0"), lit_str("{"), 0},
        {json::Op::Set, lit_str("[0]"), lit_str("/0"), lit_str(R"({"x":1,"x":2})"), 0},
        {json::Op::Append, lit_str(R"({"a":null})"), lit_str("/a"), lit_str("0"), 0},
        {json::Op::Append, lit_str("[]"), lit_str(""), lit_str("true false"), 0},
        {json::Op::Member, lit_str("[]"), lit_str("x"), lit_str("0"), 0},
        {json::Op::Element, lit_str("{}"), lit_str("0"), {}, 0},
        {json::Op::Remove, lit_str("[0]"), lit_str("/2"), {}, 0},
        {json::Op::Get, lit_str(R"({"a":0})"), lit_str("/a/child"), {}, 0},
        {json::Op::Get, lit_str(R"({"a":0})"), lit_str("/bad~"), {}, 0},
        {json::Op::At, lit_str("[1]"), {}, {}, -1},
        {json::Op::At, lit_str("[1]"), {}, {}, 1},
        {json::Op::At, lit_str("[1]"), {}, {}, 4294967296LL},
        {json::Op::At, lit_str(R"({"0":1})"), {}, {}, 0},
        {json::Op::Count, lit_str("null"), {}, {}, 0},
        {json::Op::Keys, lit_str("[1]"), {}, {}, 0},
        {json::Op::AsString, lit_str("123"), {}, {}, 0},
        {json::Op::RequireObject, lit_str("[]"), {}, {}, 0},
    };
    json::Document document;
    for (const auto& c : cases) {
        char output[json::kMaxBytes];
        json::Writer writer{output};
        Str view = lit_str("stale");
        i64 scalar = 0;
        CHECK(
            !json::apply(document, c.op, c.input, c.path, c.value, c.index, writer, view, scalar));
        CHECK(view.ptr == nullptr);
    }
}

TEST(json, exact_byte_node_and_depth_budgets) {
    json::Document document;
    char input[json::kMaxBytes + 1];
    input[0] = '"';
    for (::safecpp::range_int<1, UINT32_MAX + 1LL> i; i < json::kMaxBytes - 1; ++i)
        input[i.index()] = 'a';
    input[json::kMaxBytes - 1] = '"';
    REQUIRE(document.parse({input, json::kMaxBytes}));
    input[json::kMaxBytes] = ' ';
    CHECK(!document.parse({input, json::kMaxBytes + 1}));

    // The root array consumes one node; each scalar consumes one more.
    u32 len = 0;
    test::append_test_byte(input, len) = '[';
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < json::kMaxNodes - 1; ++i) {
        if (i.to<unsigned>()) test::append_test_byte(input, len) = ',';
        test::append_test_byte(input, len) = '0';
    }
    test::append_test_byte(input, len) = ']';
    REQUIRE(document.parse({input, len}));
    CHECK_EQ(document.count, json::kMaxNodes);
    REQUIRE(try_subtract_from(&len, 1));
    test::append_test_byte(input, len) = ',';
    test::append_test_byte(input, len) = '0';
    test::append_test_byte(input, len) = ']';
    CHECK(!document.parse({input, len}));

    for (auto depth = ::rut::checked_loop_start<UINT32_MAX + 1LL>(json::kMaxDepth);
         depth <= json::kMaxDepth + 1;
         ++depth) {
        len = 0;
        for (::safecpp::range_int<0> i; i < depth.value(); ++i)
            test::append_test_byte(input, len) = '[';
        test::append_test_byte(input, len) = '0';
        for (::safecpp::range_int<0> i; i < depth.value(); ++i)
            test::append_test_byte(input, len) = ']';
        CHECK_EQ(document.parse({input, len}), depth == json::kMaxDepth);
    }
    REQUIRE(document.parse(lit_str("null")));
}

TEST(json, configurable_limits_exceed_default_8kb_and_fail_closed_at_new_cap) {
    constexpr i64 kCustomBytes = 32768;
    constexpr i64 kCustomNodes = 4096;
    constexpr i64 kCustomDepth = 96;

    rut::MappedArray<json::Node> nodes;
    rut::MappedArray<char> scratch;
    rut::MappedArray<char> other;
    range_int<1, __int128_t{UINT32_MAX} + 1> node_count, byte_count;
    REQUIRE(node_count.try_set(kCustomNodes));
    REQUIRE(byte_count.try_set(kCustomBytes));
    REQUIRE(nodes.init(node_count.to<decltype(nodes.size())>()));
    REQUIRE(scratch.init(byte_count.to<decltype(scratch.size())>()));
    REQUIRE(other.init(byte_count.to<decltype(other.size())>()));

    json::Document document;
    document.configure(json::Limits{kCustomBytes, kCustomNodes, kCustomDepth},
                       nodes.data(),
                       scratch.data(),
                       other.data());

    // 16 KB JSON string: exceeds default 8192B but succeeds under configured 32768B.
    char large[16384];
    large[0] = '"';
    __builtin_memset(large + 1, 'x', sizeof(large) - 2);
    large[sizeof(large) - 1] = '"';
    REQUIRE(document.parse({large, sizeof(large)}));

    // Depth 80 (> default 64, <= configured 96) succeeds.
    char deep[256]{};
    i64 dlen = 0;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<80>::constant<80>())
        test::append_test_byte(deep, dlen) = '[';
    test::append_test_byte(deep, dlen) = '1';
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<80>::constant<80>())
        test::append_test_byte(deep, dlen) = ']';
    REQUIRE(document.parse({deep, dlen}));

    // Exceeding configured max_bytes fails closed.
    rut::MappedArray<char> over;
    range_int<1, __int128_t{UINT32_MAX} + 1> over_capacity;
    REQUIRE(over_capacity.try_set(kCustomBytes + 1));
    REQUIRE(over.init(over_capacity.to<decltype(over.size())>()));
    over.data()[0] = '"';
    for (::safecpp::range_int<1, __int128_t{kCustomBytes} + 1> i; i < kCustomBytes; ++i)
        over.data()[i.index()] = 'y';
    over.data()[kCustomBytes] = '"';
    CHECK(!document.parse({over.data(), kCustomBytes + 1}));
}

TEST(json, external_workspace_walks_past_default_node_cap) {
    constexpr i64 kCustomBytes = 65536;
    constexpr i64 kCustomNodes = 4096;
    constexpr i64 kMembers = 1100;
    rut::MappedArray<json::Node> nodes;
    rut::MappedArray<char> scratch;
    rut::MappedArray<char> other;
    range_int<1, __int128_t{UINT32_MAX} + 1> node_count, byte_count;
    REQUIRE(node_count.try_set(kCustomNodes));
    REQUIRE(byte_count.try_set(kCustomBytes));
    REQUIRE(nodes.init(node_count.to<decltype(nodes.size())>()));
    REQUIRE(scratch.init(byte_count.to<decltype(scratch.size())>()));
    REQUIRE(other.init(byte_count.to<decltype(other.size())>()));

    char source[16384];
    range_int<0, sizeof(source) + 1> source_len;
    checked_index_range<kMembers> member_slots;
    REQUIRE((checked_index_range<kMembers>::try_make(kMembers, &member_slots)));
    auto append_source = [&](char c) {
        range_int<0, sizeof(source)> slot;
        REQUIRE(slot.try_set(source_len.value()));
        slot.at(source) = c;
        source_len = slot + range_constant<1>();
    };
    append_source('{');
    for (const auto member_slot : member_slots) {
        if (member_slot.value() != 0) append_source(',');
        append_source('"');
        append_source('k');
        char digits[kFormatIntegerBufferSize];
        const Str name = format_unsigned_integer(member_slot.index(), digits);
        checked_index_range<11> name_slots;
        REQUIRE((checked_index_range<11>::try_make(name.len.value(), &name_slots)));
        for (const auto digit_slot : name_slots) append_source(name.ptr[digit_slot.index()]);
        append_source('"');
        append_source(':');
        append_source('0');
    }
    append_source('}');

    json::Document document;
    document.configure(json::Limits{kCustomBytes, kCustomNodes, json::kMaxDepth + 32},
                       nodes.data(),
                       scratch.data(),
                       other.data());
    REQUIRE(document.parse({source, source_len.value()}));
    CHECK_EQ(document.count, range_constant<2 * kMembers + 1>().value());
    CHECK_EQ(document.size(0), range_constant<kMembers>().value());
    const i64 first = document.pointer(lit_str("/k0"));
    const i64 last = document.pointer(lit_str("/k1099"));
    REQUIRE(first != json::kNone);
    REQUIRE(last != json::kNone);
    CHECK((document.raw(first).eq(lit_str("0"))));
    CHECK((document.raw(last).eq(lit_str("0"))));

    char output[kCustomBytes];
    json::Writer writer{output, sizeof(output)};
    REQUIRE(document.write(0, writer));
    CHECK_EQ(output[0], '{');
    range_int<1, kCustomBytes + 1> output_len;
    REQUIRE(output_len.try_set(writer.len));
    CHECK_EQ(output[(output_len - range_constant<1>()).index()], '}');

    range_int<1, sizeof(source) + 1> valid_end;
    REQUIRE(valid_end.try_set(source_len.value()));
    source[(valid_end - range_constant<1>()).index()] = ',';
    append_source('"');
    append_source('\\');
    append_source('u');
    append_source('0');
    append_source('0');
    append_source('6');
    append_source('b');
    append_source('1');
    append_source('0');
    append_source('9');
    append_source('9');
    append_source('"');
    append_source(':');
    append_source('1');
    append_source('}');
    REQUIRE_FALSE(document.parse({source, source_len.value()}));
}

TEST(json, malformed_node_links_fail_closed_without_poisoning_document) {
    json::Document document;
    REQUIRE(document.parse(lit_str("[0,1]")));
    const i64 saved_next = document.nodes[1].next;
    document.nodes[1].next = -2;
    char output[32];
    __builtin_memset(output, 0x5a, sizeof(output));
    json::Writer writer{output, sizeof(output)};
    CHECK_EQ(document.size(0), 0);
    CHECK_NE(document.at(0, 0), json::kNone);
    CHECK_EQ(document.at(0, 1), json::kNone);
    CHECK_NE(document.pointer(lit_str("/0")), json::kNone);
    CHECK_EQ(document.pointer(lit_str("/1")), json::kNone);
    CHECK_FALSE(document.write(0, writer));
    CHECK_EQ(writer.len, 2);
    CHECK((Str{output, writer.len}.eq(lit_str("[0"))));
    CHECK_EQ(output[2], 'Z');
    CHECK_EQ(output[31], 'Z');
    document.nodes[1].next = document.count;
    __builtin_memset(output, 0x5a, sizeof(output));
    writer = json::Writer{output, sizeof(output)};
    CHECK_EQ(document.size(0), 0);
    CHECK_NE(document.at(0, 0), json::kNone);
    CHECK_EQ(document.at(0, 1), json::kNone);
    CHECK_EQ(document.pointer(lit_str("/1")), json::kNone);
    CHECK_FALSE(document.write(0, writer));
    CHECK_EQ(writer.len, 2);
    CHECK((Str{output, writer.len}.eq(lit_str("[0"))));
    CHECK_EQ(output[2], 'Z');
    CHECK_EQ(output[31], 'Z');
    document.nodes[1].next = saved_next;
    const i64 saved_count = document.count;
    document.count = -1;
    CHECK_EQ(document.size(0), 0);
    CHECK_EQ(document.pointer(lit_str("/0")), json::kNone);
    document.count = saved_count;
    const i64 saved_max_nodes = document.limits.max_nodes;
    document.limits.max_nodes = 1;
    CHECK_EQ(document.size(0), 0);
    CHECK_EQ(document.at(0, 0), json::kNone);
    CHECK_EQ(document.pointer(lit_str("/0")), json::kNone);
    document.limits.max_nodes = saved_max_nodes;
    writer = json::Writer{output, sizeof(output)};
    REQUIRE(document.write(0, writer));
    CHECK((Str{output, writer.len}.eq(lit_str("[0,1]"))));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(json, null_nonempty_carrier_fails_before_writing) {
    char buffer[16]{};
    json::Writer quoted{buffer, sizeof(buffer)};
    CHECK(!json::quote({nullptr, 1}, quoted));
    CHECK_EQ(quoted.len, 0u);
    json::Document doc;
    REQUIRE(doc.parse(lit_str("{}")));
}

TEST(json, signed_cursor_and_writer_reject_negative_state) {
    i64 cursor = -1;
    u32 scalar = 77;
    CHECK_FALSE(json::hex4(lit_str("1234"), &cursor, &scalar));
    CHECK_EQ(cursor, -1);
    CHECK_EQ(scalar, 77u);
    CHECK_FALSE(json::scalar(lit_str("x"), &cursor, &scalar));
    CHECK_EQ(cursor, -1);
    CHECK_EQ(scalar, 77u);
    char bytes[] = {'z', 'z', 'z', 'z'};
    json::Writer writer{bytes, -1};
    CHECK_FALSE(json::decode(lit_str("\"a\""), &cursor, writer));
    writer.put('a');
    CHECK_FALSE(writer.ok);
    CHECK_EQ(writer.len, 0);
    for (char byte : bytes) CHECK_EQ(byte, 'z');
    json::Writer negative{bytes, 4};
    negative.len = -1;
    negative.text(lit_str("x"));
    CHECK_FALSE(negative.ok);
    for (char byte : bytes) CHECK_EQ(byte, 'z');
}

#if defined(__linux__)
TEST(json, signed_offsets_access_mapped_bytes_above_u32) {
    constexpr i64 offset = 4294967296L;
    constexpr i64 extent = offset + 4096;
    void* mapping = mmap(nullptr,
                         extent,
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                         -1,
                         0);
    if (mapping == MAP_FAILED) SKIP("large sparse mapping unavailable");
    struct Mapping {
        void* ptr;
        ~Mapping() { munmap(ptr, extent); }
    } cleanup{mapping};
    auto* bytes = ::new (mapping) char[extent];
    bytes[offset] = '0';
    bytes[offset + 1] = '0';
    bytes[offset + 2] = '4';
    bytes[offset + 3] = '1';
    bytes[offset + 4] = 'z';
    bytes[offset + 5] = '"';
    bytes[offset + 6] = 'x';
    bytes[offset + 7] = '"';
    Str input{bytes, extent};
    i64 position = offset;
    u32 scalar = 0;
    CHECK(json::hex4(input, &position, &scalar));
    CHECK_EQ(scalar, 65u);
    CHECK_EQ(position, offset + 4);
    CHECK(json::scalar(input, &position, &scalar));
    CHECK_EQ(scalar, 122u);
    char output[8]{};
    json::Writer writer{output, sizeof(output)};
    CHECK(json::decode(input, &position, writer));
    CHECK_EQ(position, offset + 8);
    CHECK((Str{output, writer.len}.eq(lit_str("x"))));
    json::Document document;
    document.source = input;
    document.count = 1;
    document.nodes[0].kind = json::Kind::String;
    document.nodes[0].start = offset + 5;
    document.nodes[0].end = offset + 8;
    CHECK((document.raw(0).eq(lit_str("\"x\""))));
    json::Writer decoded{output, sizeof(output)};
    CHECK(document.string(0, decoded));
    CHECK((Str{output, decoded.len}.eq(lit_str("x"))));
}
#endif

TEST(json, typed_codec_keeps_partial_native_cursor_and_codepoint_on_failure) {
    struct Case {
        Str input;
        i64 end;
        json::CodePoint codepoint;
    };
    const Case cases[] = {
        {lit_str("\xE2\x82"), 2, 130},
        {lit_str("\xE2"
                 "A"),
         2,
         2},
        {lit_str("\xC0"), 1, 77},
        {lit_str("\xF4\x90\x80\x80"), 4, 0x110000},
        {lit_str("\xED\xA0\x80"), 3, 0xd800},
    };
    for (const auto& c : cases) {
        i64 position = 0;
        json::CodePoint cp = 77;
        CHECK_FALSE(json::scalar(c.input, &position, &cp));
        CHECK_EQ(position, c.end);
        CHECK_EQ(cp, c.codepoint);
    }
    char output[8]{};
    const Str surrogate_cases[] = {lit_str("\"\\ud800x\""), lit_str("\"\\ud800\\x12\"")};
    for (Str input : surrogate_cases) {
        i64 position = 0;
        json::Writer writer{output, sizeof(output)};
        CHECK_FALSE(json::decode(input, &position, writer));
        CHECK_EQ(position, 7);
        CHECK_EQ(writer.len, 0);
    }
    i64 position = 0;
    json::Writer short_writer{output, 2};
    const auto input = lit_str("\"a\xC3\xA4\"");
    CHECK_FALSE(json::decode(input, &position, short_writer));
    CHECK_EQ(position, input.len.value());
    CHECK_EQ(short_writer.len, 2);
    CHECK_EQ(byte_value(output[1]), 0xc3);
}

TEST(json, writer_preserves_forward_overlap_and_terminal_signed_endpoints) {
    char bytes[] = "abcdef";
    json::Writer overlap{bytes + 1, 5};
    overlap.text({bytes, 5});
    CHECK(overlap.ok);
    CHECK_EQ(overlap.len, 5);
    CHECK((Str{bytes, 6}.eq(lit_str("aaaaaa"))));
    json::Writer terminal{nullptr, INT64_MAX, INT64_MAX};
    terminal.text({});
    CHECK(terminal.ok);
    CHECK_EQ(terminal.len, INT64_MAX);
    terminal.put('x');
    CHECK_FALSE(terminal.ok);
    CHECK_EQ(terminal.len, INT64_MAX);

    char protected_bytes[] = {'a', 'b', 'c', 'd'};
    json::Writer short_writer{protected_bytes, 4, 3};
    short_writer.text(lit_str("xx"));
    CHECK_FALSE(short_writer.ok);
    CHECK_EQ(short_writer.len, 3);
    CHECK((Str{protected_bytes, 4}.eq(lit_str("abcd"))));
}

TEST(json, document_terminal_cursor_depth_and_corrupt_child_count_fail_closed) {
    json::Document document;
    REQUIRE(document.parse(lit_str("0")));
    CHECK_EQ(document.p.value(), 1);
    CHECK_FALSE(document.p.try_set(-1));
    CHECK_EQ(document.p.value(), 1);
    REQUIRE(document.p.try_set(INT64_MAX));
    document.source = {"", INT64_MAX};
    document.whitespace();
    CHECK_FALSE(document.take('x'));
    CHECK_EQ(document.p.value(), INT64_MAX);

    document.source = lit_str("0");
    document.p = {};
    document.count = 0;
    document.valid = true;
    document.limits.max_depth = INT64_MAX;
    CHECK_EQ(document.parse_value(INT64_MAX), 0);
    CHECK_EQ(document.p.value(), 1);
    document.p = {};
    document.count = 0;
    document.valid = true;
    document.source = lit_str("[0]");
    CHECK_EQ(document.parse_value(INT64_MAX), json::kNone);
    CHECK_FALSE(document.valid);
    CHECK_EQ(document.p.value(), 1);

    document.limits = {};
    REQUIRE(document.parse(lit_str("[1]")));
    document.nodes[1].next = 1;
    CHECK_EQ(document.size(0), 0);
}
