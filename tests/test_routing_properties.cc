#include "rut/jit/runtime_helpers.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include "test_buffer.h"

using namespace rut;

TEST(routing_properties, transport_identity_and_slot_reset) {
    Connection connection{};
    connection.reset();
    connection.peer_port = 12345;
    connection.listener_context.port = 8443;
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 0), 12345);
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 1), 8443);
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 2), 0);
    connection.tls_active = true;
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 2), 0);
    connection.tls_handshake_complete = true;
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 2), 1);
    __builtin_memcpy(connection.tls_server_name, "real.example", 12);
    connection.tls_server_name_length = 12;
    u8 has = 0;
    const char* value = nullptr;
    u32 length = 0;
    rut_helper_req_routing_string(&connection, nullptr, 0, 2, &has, &value, &length);
    CHECK_EQ(has, 1);
    CHECK((Str{value, length}.eq({"real.example", 12})));
    connection.reset();
    rut_helper_req_routing_string(&connection, nullptr, 0, 2, &has, &value, &length);
    CHECK_EQ(has, 0);
    CHECK_EQ(length, 0u);
    CHECK(value == nullptr);
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 0), 0);
    CHECK_EQ(rut_helper_req_connection_scalar(&connection, 1), 0);
}

TEST(routing_properties, normalized_values_are_owned_and_fail_closed) {
    SlicePool pool;
    REQUIRE(pool.init(8));
    Connection connection{};
    connection.reset();
    connection.json_arena.backend.pool = &pool;
    u8 has = 0;
    const char* value = nullptr;
    u32 length = 0;
    char request[] = "GET /api//x/../%75sers?q=%2f HTTP/1.1\r\nHost: spoof\r\n\r\n";
    rut_helper_req_routing_string(&connection,
                                  reinterpret_cast<const u8*>(request),
                                  sizeof(request) - 1,
                                  1,
                                  &has,
                                  &value,
                                  &length);
    REQUIRE(has == 1);
    CHECK((Str{value, length}.eq({"/api/users?q=%2f", 16})));
    __builtin_memset(request, 'x', sizeof(request));
    CHECK((Str{value, length}.eq({"/api/users?q=%2f", 16})));
    const char* bad = "GET /bad%xx HTTP/1.1\r\nHost: x\r\n\r\n";
    rut_helper_req_routing_string(&connection,
                                  reinterpret_cast<const u8*>(bad),
                                  __builtin_strlen(bad),
                                  0,
                                  &has,
                                  &value,
                                  &length);
    CHECK_EQ(has, 0);
    CHECK(value == nullptr);
    connection.reset();
    CHECK_EQ(test::checked_test_difference(pool.count, pool.available()), 0u);
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

namespace {
u64 host_route_handler(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    return 0;
}
}  // namespace
TEST(routing_properties, host_indexes_preserve_precedence_and_rate_namespaces) {
    RouteConfig config;
    const auto add = [&](const char* path, Str host) {
        return config.add_jit_handler(
            path, kRouteMethodGet, &host_route_handler, false, ForwardPreflightMode::None, 0, host);
    };
    REQUIRE(add("/api", {"a.example", 9}));
    REQUIRE(add("/api", {"b.example", 9}));
    REQUIRE(add("/api", {"*.example", 9}));
    REQUIRE(add("/api", {}));
    CHECK_EQ(config.host_scope_count, 3u);
    const auto select = [&](Str host) {
        return config.match_canonical({"api/x", 5}, kRouteMethodGet, nullptr, nullptr, 0, host);
    };
    CHECK(select({"a.example", 9}) == &config.routes[0]);
    CHECK(select({"b.example", 9}) == &config.routes[1]);
    CHECK(select({"other.example", 13}) == &config.routes[2]);
    CHECK(select({"elsewhere.test", 14}) == &config.routes[3]);
    CHECK(rate_limit_route_id(config.routes[0]) != rate_limit_route_id(config.routes[1]));
    // Match mode stays segment-prefix, including ART scopes.
    CHECK(config.match_canonical(
              {"apix", 4}, kRouteMethodGet, nullptr, nullptr, 0, {"a.example", 9}) == nullptr);
}

TEST(routing_properties, host_authority_is_unambiguous_and_connection_owned) {
    Connection connection{};
    connection.reset();
    ParsedRequest request{};
    request.reset();
    char host[] = "A.EXAMPLE.:8000";
    request.headers[0] = {{"Host", 4}, {host, sizeof(host) - 1}, {}};
    request.header_count = 1;
    REQUIRE(connection.capture_routing_host(request));
    CHECK(connection.routing_host().eq({"a.example", 9}));
    __builtin_memset(host, 'x', sizeof(host));
    CHECK(connection.routing_host().eq({"a.example", 9}));
    request.headers[1] = {{"host", 4}, {"other.example", 13}, {}};
    request.header_count = 2;
    CHECK_FALSE(connection.capture_routing_host(request));
    CHECK_EQ(connection.routing_host().len.value(), 0u);
    char output[254];
    u16 length = 0;
    CHECK_FALSE(route_host_from_authority({"evil@example", 12}, output, &length));
    CHECK_FALSE(route_host_from_authority({"example:65536", 13}, output, &length));
    CHECK_FALSE(route_host_pattern_valid({"a.*.example", 11}));
}

TEST(routing_properties, host_length_and_authority_boundaries_remain_checked) {
    char label63[64];
    __builtin_memset(label63, 'a', 63);
    label63[63] = '\0';
    CHECK(route_host_pattern_valid({label63, 63}));
    char label64[65];
    __builtin_memset(label64, 'a', 64);
    label64[64] = '\0';
    CHECK_FALSE(route_host_pattern_valid({label64, 64}));

    char total253[254];
    i64 total_length = 0;
    const i64 total253_labels[] = {63, 63, 63, 61};
    for (const auto label : ::safecpp::checked_index_range<4>::constant<4>()) {
        if (label.value() != 0) test::append_test_byte(total253, total_length) = '.';
        for (::safecpp::range_int<0> byte; byte < total253_labels[label.index()]; ++byte)
            test::append_test_byte(total253, total_length) = "abcd"[label.index()];
    }
    CHECK_EQ(total_length, 253u);
    CHECK(route_host_pattern_valid({total253, total_length}));
    char total254[255];
    total_length = 0;
    const i64 total254_labels[] = {63, 63, 63, 62};
    for (const auto label : ::safecpp::checked_index_range<4>::constant<4>()) {
        if (label.value() != 0) test::append_test_byte(total254, total_length) = '.';
        for (::safecpp::range_int<0> byte; byte < total254_labels[label.index()]; ++byte)
            test::append_test_byte(total254, total_length) = "abcd"[label.index()];
    }
    CHECK_EQ(total_length, 254u);
    CHECK_FALSE(route_host_pattern_valid({total254, total_length}));

    char authority[261];
    __builtin_memcpy(authority, total253, 253);
    __builtin_memcpy(authority + 253, ":065535", 7);
    char output[254];
    u16 length = 0;
    REQUIRE(route_host_from_authority({authority, 260}, output, &length));
    CHECK_EQ(length, 253u);
    CHECK_FALSE(route_host_from_authority({"[::1", 4}, output, &length));
    REQUIRE(route_host_from_authority(
        {"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]", 41}, output, &length));
    CHECK(route_host_from_authority({"service%2fa", 11}, output, &length));
    CHECK(route_host_from_authority({"a_b", 3}, output, &length));
    CHECK_FALSE(route_host_from_authority({"service%2", 9}, output, &length));
}

TEST(routing_properties, regex_captures_are_bounded_and_preserve_participation) {
    void* program = rut_helper_regex_capture_compile("^(a+)(b)?()$", 12);
    REQUIRE(program != nullptr);
    struct Cleanup {
        void* handle;
        ~Cleanup() { rut_helper_regex_free(handle); }
    } cleanup{program};
    SlicePool pool;
    REQUIRE(pool.init(32));
    Connection connection{};
    connection.reset();
    connection.json_arena.backend.pool = &pool;
    const char* value = nullptr;
    i64 length = 0;
    constexpr i64 kInvalidLengths[] = {-1, INT64_MIN};
    for (i64 invalid : kInvalidLengths) {
        value = "stale";
        length = 42;
        CHECK_EQ(rut_helper_regex_capture(&connection, "x", invalid, program, 1, &value, &length),
                 2);
        CHECK(value == nullptr);
        CHECK_EQ(length, 0);
    }
    value = "stale";
    length = 42;
    CHECK_EQ(rut_helper_regex_capture(&connection, nullptr, 1, program, 1, &value, &length), 2);
    CHECK(value == nullptr);
    CHECK_EQ(length, 0);
    CHECK_EQ(rut_helper_regex_capture(&connection, "aaa", 3, program, 1, &value, &length), 1);
    CHECK((Str{value, length}.eq({"aaa", 3})));
    CHECK_EQ(rut_helper_regex_capture(&connection, "aaa", 3, program, 2, &value, &length), 0);
    CHECK(value == nullptr);
    CHECK_EQ(rut_helper_regex_capture(&connection, "aaa", 3, program, 3, &value, &length), 1);
    CHECK_EQ(length, i64{0});
    CHECK(value != nullptr);
    connection.reset();
    CHECK_EQ(test::checked_test_difference(pool.count, pool.available()), 0u);
    pool.destroy();
}

TEST(routing_properties, regex_capture_serialization_roundtrip_and_compile_bounds) {
    void* program = rut_helper_regex_capture_compile("([a-z]+)-([0-9]+)", 17);
    REQUIRE(program != nullptr);
    SerializedRegex bytes;
    REQUIRE(bytes.encode(program));
    rut_helper_regex_free(program);
    void* restored = rut_helper_regex_deserialize(bytes.data(), bytes.size());
    REQUIRE(restored != nullptr);
    SlicePool pool;
    REQUIRE(pool.init(32));
    Connection connection{};
    connection.reset();
    connection.json_arena.backend.pool = &pool;
    const char* value = nullptr;
    i64 length = 0;
    const char subject[] = "xx a-123 yy";
    CHECK_EQ(rut_helper_regex_capture(&connection, subject, 11, restored, 2, &value, &length), 1);
    CHECK(value == subject + 5);
    CHECK((Str{value, length}.eq({"123", 3})));
    CHECK_EQ(rut_helper_regex_capture(&connection, "", 0, restored, 9, &value, &length), 2);
    connection.reset();
    pool.destroy();
    rut_helper_regex_free(restored);
    CHECK(rut_helper_regex_capture_compile("(", 1) == nullptr);
    CHECK(rut_helper_regex_capture_compile("()()()()()()()()()", 18) == nullptr);
}

TEST(routing_properties, capture_ambiguous_nonmatch_and_missing_allocator_are_distinct) {
    const char* pattern = "^(a+)+$";
    void* program = rut_helper_regex_capture_compile(pattern, __builtin_strlen(pattern));
    REQUIRE(program != nullptr);
    SlicePool pool;
    REQUIRE(pool.init(8));
    Connection connection{};
    connection.reset();
    connection.json_arena.backend.pool = &pool;
    char subject[129];
    __builtin_memset(subject, 'a', sizeof(subject));
    subject[128] = '!';
    const char* value = nullptr;
    i64 length = 0;
    CHECK_EQ(rut_helper_regex_capture(
                 &connection, subject, i64{sizeof(subject)}, program, 1, &value, &length),
             0);
    CHECK(value == nullptr);
    CHECK_EQ(length, i64{0});
    connection.reset();
    CHECK_EQ(test::checked_test_difference(pool.count, pool.available()), 0u);
    // No request allocator is a resource error, never a normal absent capture.
    connection.json_arena.backend.pool = nullptr;
    CHECK_EQ(rut_helper_regex_capture(&connection, "a", 1, program, 1, &value, &length), 2);
    rut_helper_regex_free(program);
    pool.destroy();
}

TEST(routing_properties, host_scopes_accept_ipv6_and_missing_host_global_fallback) {
    char output[254];
    u16 length = 0;
    REQUIRE(route_host_from_authority({"[0:0:0:0:0:0:0:1]:8000", 22}, output, &length));
    CHECK((Str{output, length}.eq({"[::1]", 5})));
    CHECK(route_host_equal({"[0:0:0:0:0:0:0:1]", 17}, {"[::1]", 5}));
    CHECK(route_host_pattern_valid({"[::1]", 5}));
    Connection connection{};
    connection.reset();
    ParsedRequest request{};
    request.reset();
    REQUIRE(connection.capture_routing_host(request));
    CHECK_EQ(connection.routing_host().len.value(), 0u);
    request.header_count = 1;
    request.headers[0] = {{"Host", 4}, {"service~name", 12}, {}};
    CHECK(connection.capture_routing_host(request));
    CHECK_EQ(connection.routing_host().len.value(), 0u);
}

TEST(routing_properties, string_transform_rejects_invalid_raw_views) {
    constexpr i64 kInvalidLengths[] = {-1, INT64_MIN};
    for (i64 invalid : kInvalidLengths) {
        const char* output = "stale";
        i64 length = 42;
        CHECK_EQ(rut_helper_str_transform(
                     nullptr, nullptr, 0, "x", invalid, "", 0, "", 0, &output, &length),
                 0);
        CHECK(output == nullptr);
        CHECK_EQ(length, 0);
    }
    const char* output = "stale";
    i64 length = 42;
    CHECK_EQ(
        rut_helper_str_transform(nullptr, nullptr, 0, nullptr, 1, "", 0, "", 0, &output, &length),
        0);
    CHECK(output == nullptr);
    CHECK_EQ(length, 0);
}

TEST(routing_properties, vectorscan_compiles_long_pattern) {
    char pattern[1200];
    for (char& byte : pattern) byte = 'a';
    void* database = rut_helper_regex_compile(pattern, sizeof(pattern));
    REQUIRE(database != nullptr);
    CHECK_EQ(rut_helper_str_regex_match(pattern, sizeof(pattern), database), 1);
    CHECK_EQ(rut_helper_str_regex_match(pattern, sizeof(pattern) - 1, database), 0);
    rut_helper_regex_free(database);
}

TEST(routing_properties, vectorscan_serialized_bytes_outlive_handle) {
    void* original = rut_helper_regex_compile("ab", 2);
    REQUIRE(original != nullptr);
    SerializedRegex bytes;
    REQUIRE(bytes.encode(original));
    rut_helper_regex_free(original);

    void* restored = rut_helper_regex_deserialize(bytes.data(), bytes.size());
    REQUIRE(restored != nullptr);
    CHECK_EQ(rut_helper_str_regex_match("ab", 2, restored), 1);
    // Re-encoding releases the first allocation and replaces it.
    REQUIRE(bytes.encode(restored));
    rut_helper_regex_free(restored);
    CHECK(!bytes.encode(nullptr));
    CHECK(bytes.data() == nullptr);
    CHECK_EQ(bytes.size(), 0u);
}
