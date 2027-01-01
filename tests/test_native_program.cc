#include "deferred_preflight_fixture.h"
#include "es256_fixture.h"
#include "fixtures/integer_literals.h"
#include "fixtures/ip_parse.h"
#include "fixtures/jwt_lifetime.h"
#include "fixtures/password_loop.h"
#include "fixtures/query_all.h"
#include "fixtures/signed_request.h"
#include "fixtures/string_find.h"
#include "fixtures/string_ops.h"
#include "fixtures/string_slice.h"
#include "fixtures/string_split.h"
#include "fixtures/string_trim.h"
#include "fixtures/ws_bool_select.h"
#include "fixtures/ws_borrowed_binary.h"
#include "fixtures/ws_cache_context.h"
#include "fixtures/ws_connection_context.h"
#include "fixtures/ws_dynamic_output.h"
#include "fixtures/ws_eager_bindings.h"
#include "fixtures/ws_error_guard_match.h"
#include "fixtures/ws_error_scalars.h"
#include "fixtures/ws_error_values.h"
#include "fixtures/ws_general_expressions.h"
#include "fixtures/ws_general_json.h"
#include "fixtures/ws_general_regex.h"
#include "fixtures/ws_hash_output.h"
#include "fixtures/ws_helper_lexical.h"
#include "fixtures/ws_helper_observables.h"
#include "fixtures/ws_nominal_match.h"
#include "fixtures/ws_nominal_selector.h"
#include "fixtures/ws_optional_values.h"
#include "fixtures/ws_scalar_helpers.h"
#include "framing_selection_preflight_fixture.h"
#include "rs256_fixture.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/jit/native_helper_symbols.h"
#include "rut/jit/runtime_helpers.h"
#include "rut/native_artifact.h"
#include "rut/native_program.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/collected_values.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/ebpf_plan.h"
#include "rut/runtime/hash_table.h"
#include "rut/runtime/jwe_binding.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/password_gateway.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <filesystem>
#include <string>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

using namespace rut;
TEST(native_program, static_backend_layout_uses_version_52) {
    CHECK_EQ(native::kVersion, 52u);
    CHECK_EQ(__builtin_offsetof(native::Header, route_count), 28u);
    CHECK_EQ(sizeof(native::Header::route_count), 4u);
    CHECK_NE(43u, native::kVersion);
    CHECK_NE(44u, native::kVersion);
    CHECK_NE(45u, native::kVersion);
    CHECK_NE(46u, native::kVersion);
    CHECK_NE(47u, native::kVersion);
    CHECK_NE(48u, native::kVersion);
    CHECK_NE(49u, native::kVersion);
    CHECK_NE(50u, native::kVersion);
    CHECK_NE(51u, native::kVersion);
}

TEST(native_program, method_rewrite_metadata_rejects_invalid_route_shapes) {
    RouteEntry route{};
    route.forward_post_to_put = 2;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
    route.forward_post_to_put = 1;
    route.action = RouteAction::JitHandler;
    route.method = kRouteMethodPost;
    CHECK(forward_post_to_put_route_valid(route));
    route.method = kRouteMethodGet;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
    route.method = kRouteMethodPost;
    route.needs_jwe = 1;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
    route.needs_jwe = 0;
    route.needs_req_body = true;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
    route.needs_req_body = false;
    route.ws_terminate = true;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
    route.ws_terminate = false;
    route.forward_preflight_mode = ForwardPreflightMode::EagerDirect;
    CHECK_FALSE(forward_post_to_put_route_valid(route));
}

// native_program.cc rejects stream.version != native::kVersion before loading.
TEST(native_program, version_47_differs_from_current_abi_version) {
    native::Header header{};
    header.magic = native::kMagic;
    header.version = 47;
    CHECK(header.version != native::kVersion);
}

TEST(native_program, helper_resolver_rejects_unlisted_symbols) {
    u32 count = 0;
    const auto* symbols = native_helper_symbols(count);
    REQUIRE(symbols);
    REQUIRE(count > 0);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        const Str name{
            symbols[i.index()].name,
            ::rut::test::checked_test_integer<unsigned>(strlen(symbols[i.index()].name))};
        CHECK(find_native_helper(name) == symbols[i.index()].address);
    }
    CHECK(find_native_helper(lit_str("malloc")) == nullptr);
    CHECK(find_native_helper(lit_str("rut_helper_hash_extra")) == nullptr);
    CHECK(find_native_helper({nullptr, 1}) == nullptr);
    CHECK(find_native_helper(lit_str("rut_helper_jwt_issue_hs256")) != nullptr);
    CHECK(find_native_helper(lit_str("rut_helper_jwt_issue_hs256_with_id")) != nullptr);
}

namespace {
struct Source {
    char path[4096] = "/tmp/rut native source-XXXXXX";
    int fd = -1;
    Source() {
        const char* directory = getenv("TMPDIR");
        if (directory && snprintf(path, sizeof(path), "%s/rut native source-XXXXXX", directory) >=
                             static_cast<int>(sizeof(path)))
            return;
        fd = mkstemp(path);
    }
    bool append(const char* bytes, u32 len) {
        while (len) {
            ssize_t n = write(fd, bytes, len);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            bytes += n;
            test::subtract_test_count(len, n);
        }
        return true;
    }
    bool append(const char* text) { return append(text, static_cast<u32>(strlen(text))); }
    ~Source() {
        if (fd >= 0) close(fd);
        unlink(path);
    }
};
struct Program {
    NativeProgram* p = nullptr;
    MmapArena arena;
    Program() {
        if (arena.init(sizeof(NativeProgram) + 4096)) p = arena.alloc_t<NativeProgram>();
    }
    ~Program() {
        if (p) p->destroy();
        arena.destroy();
    }
};
struct SigchldRestore {
    struct sigaction old{};
    bool active = sigaction(SIGCHLD, nullptr, &old) == 0;
    ~SigchldRestore() {
        if (active) sigaction(SIGCHLD, &old, nullptr);
    }
};
jit::HandlerResult invoke(const RouteEntry& route, const char* request) {
    jit::HandlerCtx ctx{};
    return jit::HandlerResult::unpack(route.fn(nullptr,
                                               &ctx,
                                               reinterpret_cast<const u8*>(request),
                                               static_cast<u32>(strlen(request)),
                                               nullptr));
}
jit::HandlerResult invoke(const RouteEntry& route, const std::string& request) {
    jit::HandlerCtx ctx{};
    return jit::HandlerResult::unpack(route.fn(nullptr,
                                               &ctx,
                                               reinterpret_cast<const u8*>(request.data()),
                                               static_cast<u32>(request.size()),
                                               nullptr));
}
bool load(Source& source, NativeProgram& p, u8 opt = 2) {
    char error[512];
    bool ok = load_native_program(source.path, p, error, sizeof(error), opt);
    if (!ok) fprintf(stderr, "%s\n", error);
    return ok;
}
}  // namespace

TEST(native_program, jwe_route_metadata_and_execution) {
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(source.append(R"rut(
route GET "/fixture" {
    let pending = jweDecryptDirA256Gcm(req.header("X-Compact").or(""))
    guard let plain = pending else { return 401 }
    if plain.count == 17 && plain == b"{\"sub\":\"fixture\"}" { return 204 } else { return 403 }
}
route GET "/plain" { return 204 }
)rut"));
    constexpr char compact[] =
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAECAwQFBgcICQoL.PCClbqfH-DnrKO__xJsdT_4."
        "XtZlqpvG3GR9Dwn-LOm-vA";
    constexpr char empty[] =
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..DA0ODxAREhMUFRYX..NrSete004ormCLko4Mh23Q";
    char key[32];
    for (auto i = range_int<0, 32>::constant<0>();;) {
        key[i.index()] = i.to<char>();
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    JweThreadBinding binding;
    REQUIRE(binding.bind({key, 32}));
    for (const auto opt : {u8{0}, u8{2}}) {
        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        REQUIRE_MSG(load_native_program(source.path, *owner.p, error, sizeof(error), opt), error);
        auto& config = owner.p->config;
        REQUIRE_EQ(config.route_count, 2);
        CHECK_EQ(config.routes[0].needs_jwe, 1);
        CHECK_EQ(config.routes[1].needs_jwe, 0);
        SlicePool pool;
        REQUIRE(pool.init(4));
        ConnectionBase conn{};
        conn.json_arena.backend.pool = &pool;
        struct Case {
            const char* input;
            u16 status;
        };
        const Case cases[] = {{compact, 204}, {empty, 403}, {"bad", 401}};
        for (const auto& item : cases) {
            char request[512];
            const auto written =
                snprintf(request,
                         sizeof(request),
                         "GET /fixture HTTP/1.1\r\nHost: local\r\nX-Compact: %s\r\n\r\n",
                         item.input);
            range_int<1, sizeof(request)> length;
            REQUIRE(length.try_set(written));
            jit::HandlerCtx ctx{};
            const auto result = jit::HandlerResult::unpack(config.routes[0].fn(
                &conn, &ctx, reinterpret_cast<const u8*>(request), length.to<unsigned>(), nullptr));
            CHECK_EQ(result.status_code, item.status);
            if (item.status == 204) CHECK_EQ(conn.json_arena.space_used(), u64{24});
            conn.json_arena.reset();
        }
        conn.json_arena.destroy();
        pool.destroy();
    }
}

TEST(native_program, static_backends_and_selection_mapping_round_trip) {
    Source source;
    REQUIRE(source.append(
        "upstream api { backends: [\"127.0.0.1:9001\", \"127.0.0.1:9002\", \"127.0.0.1:9003\", "
        "\"127.0.0.1:9004\", "
        "\"127.0.0.1:9005\", \"127.0.0.1:9006\", \"127.0.0.1:9007\", \"127.0.0.1:9008\", "
        "\"127.0.0.1:9009\", \"127.0.0.1:9010\", \"127.0.0.1:9011\", \"127.0.0.1:9012\", "
        "\"127.0.0.1:9013\", \"127.0.0.1:9014\", \"127.0.0.1:9015\", \"127.0.0.1:9016\"] }\n"
        "route GET \"/\" { return forward(api, load_balance: .roundRobin) }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    auto& cfg = owner.p->config;
    REQUIRE_EQ(cfg.upstream_count, 1);
    CHECK_EQ(cfg.upstreams[0].addr_count, kMaxStaticBackends);
    REQUIRE_EQ(cfg.backend_selection.constructed(), kMaxShards);
    const auto& state = cfg.backend_selection[0];
    for (const auto slot :
         checked_index_range<kMaxStaticBackends>::constant<kMaxStaticBackends>()) {
        CHECK_EQ(slot.at(cfg.upstreams[0].weights), 1);
        CHECK_EQ(slot.at(state.active[0]), 0);
        CHECK_EQ(slot.at(state.weighted_current[0]), 0);
    }
    CHECK_EQ(state.weighted_eligible[0], BackendMask::none());
}

TEST(native_program, without_upstreams_has_no_selection_mapping) {
    Source source;
    REQUIRE(source.append("route GET \"/\" { return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    CHECK_EQ(owner.p->config.upstream_count, 0);
    CHECK_EQ(owner.p->config.backend_selection.constructed(), 0);
}

TEST(native_program, method_rewrite_flag_round_trips_through_native_config) {
    Source source;
    REQUIRE(
        source.append("upstream storage at \"127.0.0.1:9001\"\n"
                      "route POST \"/objects/:id\" { return forward(storage, load_balance: "
                      ".roundRobin, set_method: \"PUT\") }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    const auto& route = owner.p->config.routes[0];
    CHECK_EQ(route.forward_post_to_put, 1u);
    CHECK(forward_post_to_put_route_valid(route));
    REQUIRE(route.fn);
    const auto result =
        invoke(route, "POST /objects/1 HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n");
    CHECK(result.action == jit::HandlerAction::Forward);
}

TEST(native_program, rate_limit_wide_fields_round_trip_through_native_config) {
    Source source;
    REQUIRE(
        source.append("@rateLimit(limit: 4294967296, window: 4294967296s, burst: 4294967296)\n"
                      "route GET \"/wide\" { return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p, 1));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    const auto& rule = owner.p->config.routes[0].rate_limit.rules[0];
    CHECK_EQ(rule.max, 4294967296);
    CHECK_EQ(rule.window_sec, 4294967296);
    CHECK_EQ(rule.burst, 4294967296);
    CHECK_EQ(rule.emit_interval_us, 1000000u);
    CHECK_EQ(rule.tau_us, 4294967295000000ull);
    CHECK_NE(owner.p->config.routes[0].rate_limit_ids[0], 0u);
    owner.p->destroy();
}

TEST(native_program, mtls_pin_and_request_property_execute_after_source_removal) {
    const char* names[] = {"MTLS_CLIENT_PIN", "MTLS_CONSUMER_ID", "MTLS_CREDENTIAL_ID"};
    const char* values[] = {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "test-client",
                            "fixture-cert-v1"};
    const bool had_values[] = {
        getenv(names[0]) != nullptr, getenv(names[1]) != nullptr, getenv(names[2]) != nullptr};
    std::string old_values[3];
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        if (had_values[i.index()]) old_values[i.index()] = getenv(names[i.index()]);
        REQUIRE_EQ(setenv(names[i.index()], values[i.index()], 1), 0);
    }
    struct RestoreEnv {
        const char** names;
        const bool* had_values;
        const std::string* old_values;
        ~RestoreEnv() {
            for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
                if (had_values[i.index()]) [[maybe_unused]]
                    const auto ignored_result =
                        setenv(names[i.index()], old_values[i.index()].c_str(), 1);
                else [[maybe_unused]]
                    const auto ignored_result = unsetenv(names[i.index()]);
            }
        }
    } restore{names, had_values, old_values};

    const auto source_path = std::filesystem::path(__FILE__).parent_path().parent_path() /
                             "examples/mtls-pinned-auth.rut";
    FILE* input = fopen(source_path.c_str(), "rb");
    REQUIRE(input != nullptr);
    char source_bytes[4096];
    const size_t source_len = fread(source_bytes, 1, sizeof(source_bytes), input);
    const bool source_ok = !ferror(input) && feof(input);
    fclose(input);
    REQUIRE(source_ok);
    REQUIRE_LT(source_len, sizeof(source_bytes));
    std::string temp_template = source_path.parent_path().string() + "/mtls-native-XXXXXX";
    const i32 source_fd = mkstemp(temp_template.data());
    REQUIRE(source_fd >= 0);
    u32 written = 0;
    while (written < source_len) {
        const ssize_t amount = write(source_fd,
                                     source_bytes + written,
                                     test::checked_test_difference<size_t>(source_len, written));
        REQUIRE_GT(amount, 0);
        test::add_test_count(written, amount);
    }
    static constexpr char kNegativeRoutes[] =
        "\nroute GET \"/wrong-pin\" {\n"
        "    let identity = auth.pinnedMtlsIdentity(\n"
        "        \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\n"
        "        env(\"MTLS_CONSUMER_ID\"), env(\"MTLS_CREDENTIAL_ID\"))\n"
        "    let consumerId = identity.consumerId\n"
        "    return response(200, body: consumerId)\n}\n"
        "route GET \"/bad-config\" {\n"
        "    let identity = auth.pinnedMtlsIdentity(\n"
        "        \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n\",\n"
        "        env(\"MTLS_CONSUMER_ID\"), env(\"MTLS_CREDENTIAL_ID\"))\n"
        "    let consumerId = identity.consumerId\n"
        "    return response(200, body: consumerId)\n}\n";
    const ssize_t extra_written = write(source_fd, kNegativeRoutes, sizeof(kNegativeRoutes) - 1);
    REQUIRE_EQ(extra_written, static_cast<ssize_t>(sizeof(kNegativeRoutes) - 1));
    close(source_fd);
    Program owner;
    REQUIRE(owner.p != nullptr);
    char error[512]{};
    REQUIRE_MSG(
        load_native_program(temp_template.c_str(), *owner.p, error, sizeof(error), 0, false),
        error);
    REQUIRE_EQ(unlink(temp_template.c_str()), 0);
    auto& config = owner.p->config;
    REQUIRE_EQ(config.route_count, 3u);
    ConnectionBase conn{};
    conn.tls_active = true;
    conn.tls_handshake_complete = true;
    conn.tls_client_cert_sha256_valid = true;
    memset(conn.tls_client_cert_sha256, 'a', sizeof(conn.tls_client_cert_sha256));
    const char* paths[] = {"/private", "/wrong-pin", "/bad-config"};
    const u16 statuses[] = {200, 403, 503};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        REQUIRE(config.routes[i.index()].fn != nullptr);
        char request[128];
        const int request_len = snprintf(request,
                                         sizeof(request),
                                         "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n",
                                         paths[i.index()]);
        REQUIRE_GT(request_len, 0);
        jit::HandlerCtx ctx{};
        const auto result = jit::HandlerResult::unpack(
            config.routes[i.index()].fn(&conn,
                                        &ctx,
                                        reinterpret_cast<const u8*>(request),
                                        ::rut::test::checked_test_integer<unsigned>(request_len),
                                        nullptr));
        CHECK_EQ(result.status_code, statuses[i.index()]);
        if (i.to<unsigned>() == 0) {
            CHECK(conn.jit_response_body_valid);
            CHECK(conn.jit_response_body.eq(lit_str("test-client")));
        }
    }
}

#if RUT_ENABLE_WEBSOCKET

TEST(native_program, websocket_required_subprotocol_survives_source_removal) {
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend, subprotocol: \"chat\") "
                      "{ message in message.forward() } }\n"
                      "route GET \"/other\" { return websocket(backend, subprotocol: \"other\") "
                      "{ message in message.drop() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 2u);
    const RouteEntry& route = owner.p->config.routes[0];
    CHECK(route.ws_subprotocol.eq(lit_str("chat")));
    CHECK(owner.p->config.routes[1].ws_subprotocol.eq(lit_str("other")));
    CHECK(route.ws_frame_handler(nullptr, WsOpcode::Text, nullptr, 0, true) ==
          WsFrameAction::Forward);
    static constexpr char kRequest[] =
        "GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: chat,other\r\n\r\n";
    u8 storage[SlicePool::kSliceSize];
    i64 offers_len = 0;
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               storage,
                               sizeof(storage),
                               &offers_len,
                               route.ws_subprotocol) == WsHandshakeRequestResult::Ready);
    CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(kRequest),
                               sizeof(kRequest) - 1,
                               storage,
                               sizeof(storage),
                               &offers_len,
                               lit_str("missing")) == WsHandshakeRequestResult::BadRequest);
}

TEST(native_program, websocket_terminate_http_guards_and_dual_handlers_survive_source_removal) {
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { guard let origin = req.uniqueHeader(\"Origin\") "
                      "else { return 403 }\n"
                      "guard origin == \"https://allowed.example\" else { return 403 }\n"
                      "return websocket(backend) { message in message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    char error[512]{};
    REQUIRE(load_native_program(source.path, *owner.p, error, sizeof(error), 2));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& config = owner.p->config;
    REQUIRE_EQ(config.route_count, 1u);
    const RouteEntry& route = config.routes[0];
    CHECK(route.action == RouteAction::JitHandler);
    REQUIRE(route.fn);
    CHECK(route.ws_terminate);
    REQUIRE(route.ws_frame_handler);
    CHECK_EQ(route.upstream_id, 0u);
    const auto denied = invoke(route, "GET /ws HTTP/1.1\r\nHost: test\r\n\r\n");
    CHECK(denied.action == jit::HandlerAction::ReturnStatus);
    CHECK_EQ(denied.status_code, 403u);
    const auto allowed =
        invoke(route, "GET /ws HTTP/1.1\r\nHost: test\r\nOrigin: https://allowed.example\r\n\r\n");
    CHECK(allowed.action == jit::HandlerAction::Forward);
    CHECK_EQ(allowed.upstream_id, route.upstream_id);
}

TEST(native_program, websocket_terminate_http_helper_guard_survives_source_removal) {
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "func allowed() -> bool => true\n"
                      "route GET \"/ws\" { guard allowed() else { return 403 }\n"
                      "return websocket(backend) { message in message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    char error[512]{};
    REQUIRE(load_native_program(source.path, *owner.p, error, sizeof(error), 2));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    const auto& route = owner.p->config.routes[0];
    CHECK(route.ws_terminate);
    REQUIRE(route.fn);
    REQUIRE(route.ws_frame_handler);
    const auto allowed = invoke(route, "GET /ws HTTP/1.1\r\nHost: test\r\n\r\n");
    CHECK(allowed.action == jit::HandlerAction::Forward);
}

TEST(native_program, websocket_dual_handlers_keep_mixed_http_timer_ordinals) {
    Source source;
    REQUIRE(source.append(
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/before\" { return 200 }\n"
        "timer tick, every: 1s { }\n"
        "route GET \"/ws-one\" { return websocket(backend) { message in message.drop() } }\n"
        "route GET \"/middle\" { return 204 }\n"
        "route GET \"/ws-two\" { return websocket(backend) { message in message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& config = owner.p->config;
    REQUIRE_EQ(config.route_count, 4u);
    REQUIRE_EQ(config.timer_count, 1u);
    auto route_path = [&](u32 index) {
        return Str{config.routes[index].path, config.routes[index].path_len};
    };
    CHECK(route_path(0).eq(lit_str("/before")));
    CHECK_FALSE(config.routes[0].ws_terminate);
    CHECK(route_path(1).eq(lit_str("/ws-one")));
    REQUIRE(config.routes[1].fn);
    REQUIRE(config.routes[1].ws_frame_handler);
    CHECK(config.routes[1].ws_terminate);
    CHECK(route_path(2).eq(lit_str("/middle")));
    CHECK_FALSE(config.routes[2].ws_terminate);
    CHECK(route_path(3).eq(lit_str("/ws-two")));
    REQUIRE(config.routes[3].fn);
    REQUIRE(config.routes[3].ws_frame_handler);
    CHECK(config.routes[3].ws_terminate);
    CHECK(config.routes[1].ws_frame_handler(
              nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("x"), 1, true) ==
          WsFrameAction::Drop);
    CHECK(config.routes[3].ws_frame_handler(
              nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("x"), 1, true) ==
          WsFrameAction::Forward);
}
#endif

TEST(native_program, upstream_tls_configuration_is_owned_after_compiler_exit) {
    Source source;
    REQUIRE(source.append(
        "upstream secure { host: \"127.0.0.1\", port: 443, protocol: .http2, "
        "tls: { ca: \"ca.pem\", server_name: \"backend.example\", "
        "cert: \"client.pem\", key: \"client.key\" } }\n"
        "route POST \"/test.Echo/Call\" { return forward(secure, load_balance: .roundRobin) }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& target = owner.p->config.upstreams[0];
    CHECK(target.http2);
    CHECK(target.tls.enabled);
    CHECK_EQ(strcmp(target.tls.ca, "ca.pem"), 0);
    CHECK_EQ(strcmp(target.tls.server_name, "backend.example"), 0);
    CHECK_EQ(strcmp(target.tls.cert, "client.pem"), 0);
    CHECK_EQ(strcmp(target.tls.key, "client.key"), 0);
}

TEST(native_program, code_and_views_survive_compiler_exit_and_source_removal) {
    Source source;
    REQUIRE(source.append(
        "accessLog { path: \"/tmp/rut-native.log\", format: downstreamRequestBytes, publication: "
        "live }\n"
        "listen 127.0.0.1:0\n"
        "route GET \"/users/:id\" { guard req.params.id == \"42\" else { return 403 } "
        "return response(201, body: \"native body\", headers: {\"X-Native\": \"yes\"}) }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& c = owner.p->config;
    REQUIRE_EQ(c.route_count, 1u);
    CHECK(owner.p->has_listener);
    CHECK_EQ(owner.p->listener.port, 0u);
    CHECK(owner.p->access_log.present);
    CHECK_EQ(strcmp(owner.p->access_log.path, "/tmp/rut-native.log"), 0);
    RouteParam params[kMaxRouteParams];
    u32 count = 0;
    const auto* route =
        c.match_canonical(lit_str("users/42"), kRouteMethodGet, params, &count, kMaxRouteParams);
    REQUIRE(route);
    REQUIRE_EQ(count, 1u);
    // The request helper obtains captures from HandlerCtx rather than reparsing the route.
    jit::HandlerCtx ctx{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
        ctx.route_params[i.index()] = params[i.index()];
    ctx.route_param_count = count;
    const char* req = "GET /users/42 HTTP/1.1\r\nHost: test\r\n\r\n";
    auto result = jit::HandlerResult::unpack(
        route->fn(nullptr, &ctx, reinterpret_cast<const u8*>(req), strlen(req), nullptr));
    CHECK_EQ(result.status_code, 201u);
    REQUIRE_EQ(c.response_body_count, 1u);
    CHECK((Str{c.response_bodies[0].data, c.response_bodies[0].len}.eq(lit_str("native body"))));
    REQUIRE_EQ(c.header_pool_used, 1u);
    CHECK((Str{c.header_keys[0].data, c.header_keys[0].len}.eq(lit_str("X-Native"))));
    CHECK((Str{c.header_values[0].data, c.header_values[0].len}.eq(lit_str("yes"))));
}

TEST(native_program, dynamic_added_header_survives_source_mutation) {
    Source source;
    REQUIRE(source.append(R"rut(route GET "/users" {
        req.add("X-Tag", req.path)
        return 200
    })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    ConnectionBase conn{};
    conn.reset();
    char request[] = "GET /users HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        &conn, nullptr, reinterpret_cast<const u8*>(request), sizeof(request) - 1, &arena));
    CHECK_EQ(result.status_code, 200u);
    REQUIRE_EQ(conn.req_header_override_count, 1u);
    request[5] = 'X';
    CHECK(conn.req_header_overrides[0].value.eq(lit_str("/users")));
    CHECK_EQ(conn.req_header_append_mask, 1u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, password_header_suspends_after_compiler_exit_and_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(route GET "/login" {
        let result = passwordVerifyHeader("X-Password", "$rut-pbkdf2-sha256$600000$000102030405060708090a0b0c0d0e0f$3bc37118e625093e9b79ed08930ea7af7389591233fdd92dddf369371e60dbc0", 5000)
        match result {
            1 => {
                req.set("X-Authenticated", "yes")
                return 200
            }
            _ => return 401
        }
    })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE(owner.p->config.requires_password_gateway());
    PasswordGateway gateway;
    REQUIRE(gateway.start().has_value());
    rut::test::PasswordLoop password_loop;
    auto& conn = password_loop.connection;
    conn.reset();
    conn.fd = 42;
    conn.id = 1;
    conn.handler_gen = 1;
    conn.transition_to_exec_handler_wait();
    jit::HandlerCtx ctx{};
    const char request[] = "GET /login HTTP/1.1\r\nHost: test\r\nX-Password: password\r\n\r\n";
    const u64 deadline = test::checked_test_sum<size_t>(monotonic_us(), 10000000);
    bool suspended = false;
    for (;;) {
        PasswordHandlerScope binding(&gateway, password_loop, conn);
        const auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
            &conn, &ctx, reinterpret_cast<const u8*>(request), sizeof(request) - 1, nullptr));
        if (result.action != jit::HandlerAction::Yield) {
            CHECK_EQ(result.status_code, 200u);
            break;
        }
        suspended = true;
        CHECK_EQ(conn.req_header_override_count, 0u);
        REQUIRE(result.yield_kind == jit::YieldKind::Timer);
        CHECK_EQ(result.next_state, 0u);
        REQUIRE(result.yield_payload_u32() > 0 && result.yield_payload_u32() <= 10);
        REQUIRE(monotonic_us() < deadline);
        usleep(test::checked_test_product(result.yield_payload_u32(), 1000));
    }
    CHECK(suspended);
    CHECK_EQ(conn.req_header_override_count, 1u);
    CHECK_EQ(gateway.active_requests(), 0u);
}

TEST(native_program, jwt_issue_helper_survives_native_artifact_source_removal) {
    Source source;
    const char rut_source[] =
        "route GET \"/token\" { let issued = jwtIssueHs256(\"alice\", \"issuer\", "
        "\"orders\", \"01234567890123456789012345678901\", 60) "
        "guard let token = issued else { return 503 } "
        "guard let claims = jwtDecode(token, \"01234567890123456789012345678901\", \"HS256\") "
        "else { return 501 } "
        "guard jwtClaimsValid(claims, \"issuer\", \"orders\") else { return 502 } "
        "return 204 }\n";
    REQUIRE(source.append(rut_source, sizeof(rut_source) - 1));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    REQUIRE_EQ(unlink(source.path), 0);
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const char request[] = "GET /token HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        nullptr, &ctx, reinterpret_cast<const u8*>(request), sizeof(request) - 1, &arena));
    CHECK_EQ(result.status_code, 204u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, jwt_issue_with_id_helper_survives_native_artifact_source_removal) {
    Source source;
    const char rut_source[] =
        "route GET \"/token\" { let issued = jwtIssueHs256WithId(\"alice\", \"issuer\", "
        "\"orders\", \"request-42\", \"01234567890123456789012345678901\", 60) "
        "guard let token = issued else { return 503 } "
        "guard let claims = jwtDecode(token, \"01234567890123456789012345678901\", \"HS256\") "
        "else { return 501 } "
        "guard jwtClaimsValid(claims, \"issuer\", \"orders\") else { return 502 } "
        "guard let idJson = json.get(claims, \"/jti\") else { return 504 } "
        "guard let tokenId = json.string(idJson) else { return 505 } "
        "guard tokenId == \"request-42\" else { return 506 } return 204 }\n";
    REQUIRE(source.append(rut_source, sizeof(rut_source) - 1));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    REQUIRE_EQ(unlink(source.path), 0);
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const char request[] = "GET /token HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        nullptr, &ctx, reinterpret_cast<const u8*>(request), sizeof(request) - 1, &arena));
    CHECK_EQ(result.status_code, 204u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, jwt_issue_with_id_and_scope_helper_survives_source_removal) {
    Source source;
    const char rut_source[] =
        "route GET \"/token\" { let issued = jwtIssueHs256WithIdAndScope(\"alice\", \"issuer\", "
        "\"orders\", \"request-88\", \"orders:read orders:write\", "
        "\"01234567890123456789012345678901\", 60) "
        "guard let token = issued else { return 503 } "
        "guard let claims = jwtDecode(token, \"01234567890123456789012345678901\", \"HS256\") "
        "else { return 501 } "
        "guard jwtClaimsValid(claims, \"issuer\", \"orders\") else { return 502 } "
        "guard jwtHasScope(claims, \"orders:read\") else { return 504 } "
        "guard jwtHasScope(claims, \"orders:write\") else { return 505 } "
        "guard !jwtHasScope(claims, \"orders:admin\") else { return 506 } return 204 }\n";
    REQUIRE(source.append(rut_source, sizeof(rut_source) - 1));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    REQUIRE_EQ(unlink(source.path), 0);
    SlicePool pool;
    REQUIRE(pool.init(8));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const char request[] = "GET /token HTTP/1.1\r\nHost: test\r\n\r\n";
    const auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        nullptr, &ctx, reinterpret_cast<const u8*>(request), sizeof(request) - 1, &arena));
    CHECK_EQ(result.status_code, 204u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, signed_request_helper_survives_native_artifact_source_removal) {
    Source source;
    const auto auth_path = (std::filesystem::path(__FILE__).parent_path().parent_path() /
                            "examples/middleware/auth.rut")
                               .string();
    const std::string rut_source =
        "import \"" + auth_path +
        "\"\nroute POST \"/signed\" { let identity = auth.signedRequest(\"" +
        ::rut::test::signed_request::kKeyId + "\", \"" + ::rut::test::signed_request::kSecret +
        "\", \"orders\", \"key-v1\") "
        "guard identity.consumerId == \"orders\" && identity.credentialId == \"key-v1\" else { "
        "return 500 } "
        "return 204 }\n";
    REQUIRE(source.append(rut_source.data(), static_cast<u32>(rut_source.size())));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    REQUIRE_EQ(unlink(source.path), 0);

    timespec now{};
    REQUIRE(clock_gettime(CLOCK_REALTIME, &now) == 0);
    REQUIRE(now.tv_sec > 1000);
    const std::string target = "/signed?artifact=source-free";
    const std::string body("native\0body", 11);
    const auto headers =
        ::rut::test::signed_request::make_headers("POST", target, body, now.tv_sec);
    REQUIRE(!headers.authorization.empty());
    const std::string request =
        "POST " + target +
        " HTTP/1.1\r\nHost: localhost\r\nAuthorization: " + headers.authorization +
        "\r\nDate: " + headers.date + "\r\nDigest: " + headers.digest +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    const auto result = invoke(owner.p->config.routes[0], request);
    CHECK_EQ(result.status_code, 204u);
}

TEST(native_program, rotating_signed_request_survives_native_artifact_source_removal) {
    Source source;
    const auto auth_path = (std::filesystem::path(__FILE__).parent_path().parent_path() /
                            "examples/middleware/auth.rut")
                               .string();
    const std::string rut_source =
        "import \"" + auth_path +
        "\"\nroute POST \"/signed-current\" { let config = "
        "auth.SignedRequestRotation(currentKeyId: "
        "\"current-kid\", currentKey: \"current-secret\", previousKeyId: \"previous-kid\", "
        "previousKey: \"previous-secret\", consumerId: \"orders\", currentId: \"key-current\", "
        "previousId: \"key-previous\") let identity = auth.rotatingSignedRequest(config) "
        "guard identity.consumerId == \"orders\" && identity.credentialId == \"key-current\" else "
        "{ "
        "return 500 } "
        "return 204 }\n"
        "route POST \"/signed-previous\" { let config = auth.SignedRequestRotation(currentKeyId: "
        "\"current-kid\", currentKey: \"current-secret\", previousKeyId: \"previous-kid\", "
        "previousKey: \"previous-secret\", consumerId: \"orders\", currentId: \"key-current\", "
        "previousId: \"key-previous\") let identity = auth.rotatingSignedRequest(config) "
        "guard identity.consumerId == \"orders\" && identity.credentialId == \"key-previous\" else "
        "{ "
        "return 500 } "
        "return 204 }\n"
        "route POST \"/signed-revoked\" { let config = auth.SignedRequestRotation(currentKeyId: "
        "\"current-kid\", currentKey: \"current-secret\", previousKeyId: \"\", previousKey: \"\", "
        "consumerId: \"orders\", currentId: \"key-current\", previousId: \"key-previous\") let "
        "identity = auth.rotatingSignedRequest(config) return 204 }\n";
    REQUIRE(source.append(rut_source.data(), static_cast<u32>(rut_source.size())));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 3u);
    REQUIRE_EQ(unlink(source.path), 0);

    timespec now{};
    REQUIRE(clock_gettime(CLOCK_REALTIME, &now) == 0);
    REQUIRE(now.tv_sec > 1000);
    const std::string target = "/signed-current?artifact=source-free";
    const std::string body("native\0body", 11);
    const auto headers = ::rut::test::signed_request::make_headers(
        "POST", target, body, now.tv_sec, "current-kid", "current-secret");
    REQUIRE(!headers.authorization.empty());
    const std::string request =
        "POST " + target +
        " HTTP/1.1\r\nHost: localhost\r\nAuthorization: " + headers.authorization +
        "\r\nDate: " + headers.date + "\r\nDigest: " + headers.digest +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    const auto result = invoke(owner.p->config.routes[0], request);
    CHECK_EQ(result.status_code, 204u);
    const std::string previous_target = "/signed-previous?artifact=source-free";
    const auto previous_headers = ::rut::test::signed_request::make_headers(
        "POST", previous_target, body, now.tv_sec, "previous-kid", "previous-secret");
    const std::string previous_request =
        "POST " + previous_target +
        " HTTP/1.1\r\nHost: localhost\r\nAuthorization: " + previous_headers.authorization +
        "\r\nDate: " + previous_headers.date + "\r\nDigest: " + previous_headers.digest +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    CHECK_EQ(invoke(owner.p->config.routes[1], previous_request).status_code, 204u);
    const std::string revoked_target = "/signed-revoked?artifact=source-free";
    const auto revoked_headers = ::rut::test::signed_request::make_headers(
        "POST", revoked_target, body, now.tv_sec, "previous-kid", "previous-secret");
    const std::string revoked_request =
        "POST " + revoked_target +
        " HTTP/1.1\r\nHost: localhost\r\nAuthorization: " + revoked_headers.authorization +
        "\r\nDate: " + revoked_headers.date + "\r\nDigest: " + revoked_headers.digest +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    CHECK_EQ(invoke(owner.p->config.routes[2], revoked_request).status_code, 401u);
}

TEST(native_program, jwt_lifetime_policy_survives_native_artifact_source_removal) {
    Source source;
    const auto auth_path = (std::filesystem::path(__FILE__).parent_path().parent_path() /
                            "examples/middleware/auth.rut")
                               .string();
    const std::string rut_source =
        "import \"" + auth_path +
        "\"\nroute GET \"/jwt\" { let verified = auth.jwtDocumentHs256(req.authorization.or(\"\"), "
        "\"" +
        ::rut::test::jwt_lifetime::kSecret +
        "\") let identity = auth.jwtIdentityWithLifetime(verified, \"issuer\", \"gateway\", "
        "\"age-policy\", 300, 7200) "
        "guard identity.consumerId == \"alice\" && identity.credentialId == \"age-policy\" && "
        "identity.method == \"jwt\" else { return 500 } return 204 }\n";
    REQUIRE(source.append(rut_source.data(), static_cast<u32>(rut_source.size())));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    REQUIRE_EQ(unlink(source.path), 0);

    timespec now{};
    REQUIRE(clock_gettime(CLOCK_REALTIME, &now) == 0);
    REQUIRE(now.tv_sec > 1000);
    const auto claims =
        ::rut::test::jwt_lifetime::claims(test::checked_test_difference<i64>(now.tv_sec, 30),
                                          test::checked_test_sum<i64>(now.tv_sec, 1800));
    const auto token = ::rut::test::jwt_lifetime::make_token(claims);
    REQUIRE(!token.empty());
    SlicePool pool;
    REQUIRE(pool.init(32));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const auto invoke_token = [&](const std::string& compact) {
        arena.reset();
        const std::string request =
            "GET /jwt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + compact + "\r\n\r\n";
        return jit::HandlerResult::unpack(
            owner.p->config.routes[0].fn(nullptr,
                                         &ctx,
                                         reinterpret_cast<const u8*>(request.data()),
                                         static_cast<u32>(request.size()),
                                         &arena));
    };
    CHECK_EQ(invoke_token(token).status_code, 204u);
    const auto old_claims =
        ::rut::test::jwt_lifetime::claims(test::checked_test_difference<i64>(now.tv_sec, 400),
                                          test::checked_test_sum<i64>(now.tv_sec, 1800));
    const auto old_token = ::rut::test::jwt_lifetime::make_token(old_claims);
    REQUIRE(!old_token.empty());
    CHECK_EQ(invoke_token(old_token).status_code, 401u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, links_with_closed_stderr) {
    Source source;
    REQUIRE(source.append("route GET \"/\" { return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    const int saved_stderr = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    REQUIRE(saved_stderr >= 0);
    REQUIRE_EQ(close(STDERR_FILENO), 0);
    char error[512]{};
    const bool loaded = load_native_program(source.path, *owner.p, error, sizeof(error));
    const bool restored = dup2(saved_stderr, STDERR_FILENO) == STDERR_FILENO;
    close(saved_stderr);
    REQUIRE(restored);
    if (!loaded) fprintf(stderr, "closed-stderr load failed: %s\n", error);
    CHECK(loaded);
}

TEST(native_program, regex_and_independent_program_lifetimes) {
    Source source;
    REQUIRE(
        source.append("route GET \"/regex\" { guard req.path.matches(re\"/regex\") else { return "
                      "403 } return 201 }\n"));
    Program first;
    Program second;
    REQUIRE(first.p && second.p);
    REQUIRE(load(source, *first.p, 0));
    REQUIRE(load(source, *second.p, 3));
    CHECK_EQ(first.p->regex_handles.size(), 1u);
    const auto* route = first.p->config.match_canonical(lit_str("regex"), kRouteMethodGet);
    REQUIRE(route);
    CHECK_EQ(invoke(*route, "GET /regex HTTP/1.1\r\n\r\n").status_code, 201u);
    CHECK_EQ(invoke(*route, "GET /other HTTP/1.1\r\n\r\n").status_code, 403u);
    first.p->destroy();
    CHECK(!first.p->regex_handles.initialized());
    route = second.p->config.match_canonical(lit_str("regex"), kRouteMethodGet);
    REQUIRE(route);
    CHECK_EQ(invoke(*route, "GET /regex HTTP/1.1\r\n\r\n").status_code, 201u);
}

TEST(native_program, large_body_file_is_owned_by_server) {
    Source source;
    REQUIRE(source.append("route GET \"/large\" { return response(200, body: \""));
    char chunk[4096];
    memset(chunk, 'x', sizeof(chunk));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<256>::constant<256>())
        REQUIRE(source.append(chunk, sizeof(chunk)));
    REQUIRE(source.append("\") }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    unlink(source.path);
    auto& b = owner.p->config.response_bodies[0];
    CHECK_EQ(b.len, 1048576u);
    CHECK_EQ(b.data[0], 'x');
    CHECK_EQ(b.data[test::checked_test_difference(b.len, 1)], 'x');
#ifdef __linux__
    REQUIRE(b.file_ref);
    int fd = b.file_fd();
    char value = 0;
    REQUIRE_EQ(pread(fd, &value, 1, 1048575), 1);
    CHECK_EQ(value, 'x');
    CHECK((fcntl(fd, F_GET_SEALS) & F_SEAL_WRITE) != 0);
    owner.p->destroy();
    CHECK_EQ(fcntl(fd, F_GETFD), -1);
    CHECK_EQ(errno, EBADF);
#endif
}

TEST(native_program, timer_cache_activation_and_fail_closed) {
    Source source;
    REQUIRE(
        source.append("let buckets = Cache<IP, i64>(capacity: 128)\n"
                      "timer cleanup, every: 5s, shard: 0 { }\n"
                      "route GET \"/\" { let n = buckets.get(req.remoteAddr).or(0) "
                      "let next = n + 1 if next.overflow { return 200 } else { "
                      "buckets.set(req.remoteAddr, next.value) return 200 } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p, 1));
    CHECK_EQ(owner.p->config.timer_count, 1u);
    CHECK_EQ(owner.p->config.timers[0].interval_ms, 5000u);
    CHECK_EQ(owner.p->config.timers[0].shard, 0);
    REQUIRE(owner.p->config.timers[0].fn);
    jit::HandlerCtx ctx{};
    owner.p->config.timers[0].fn(nullptr, &ctx, nullptr, 0, nullptr);
    activate_native_program(*owner.p);
    CHECK_EQ(cache_registry().capacities[0].load(std::memory_order_relaxed), 128u);
    owner.p->destroy();
    CHECK_EQ(cache_registry().owner.load(std::memory_order_relaxed), uintptr_t{0});
    Source bad;
    REQUIRE(bad.append("route GET \"/\" { broken\n"));
    char error[512];
    CHECK_FALSE(load_native_program(bad.path, *owner.p, error, sizeof(error)));
    CHECK(strstr(error, "rut-compile failed") != nullptr);
    CHECK_EQ(owner.p->config.route_count, 0u);
    CHECK_EQ(owner.p->library, nullptr);
}

TEST(native_program, manual_timer_callback_metadata_and_function_survive_import) {
    Source source;
    REQUIRE(
        source.append("timer callback { return 204 }\n"
                      "timer pinned, shard: 1 { return 205 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p, 2));
    const auto& config = owner.p->config;
    REQUIRE_EQ(config.timer_count, 2u);
    CHECK_EQ(config.timers[0].interval_ms, 0u);
    CHECK_FALSE(config.timers[0].one_shot);
    CHECK_EQ(config.timers[0].shard, -1);
    CHECK_EQ(config.timers[1].interval_ms, 0u);
    CHECK_EQ(config.timers[1].shard, 1);
    REQUIRE(config.timers[0].fn);
    REQUIRE(config.timers[1].fn);
    jit::HandlerCtx context{};
    auto result =
        jit::HandlerResult::unpack(config.timers[0].fn(nullptr, &context, nullptr, 0, nullptr));
    CHECK_EQ(result.status_code, 204);
    result =
        jit::HandlerResult::unpack(config.timers[1].fn(nullptr, &context, nullptr, 0, nullptr));
    CHECK_EQ(result.status_code, 205);
}

TEST(native_program, imported_timer_generations_are_process_local) {
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(source.append("timer cleanup, every: 5s { }\n"));
    Program first;
    Program second;
    char first_error[512]{};
    char second_error[512]{};
    REQUIRE(load_native_program(source.path, *first.p, first_error, sizeof(first_error), 2));
    REQUIRE(load_native_program(source.path, *second.p, second_error, sizeof(second_error), 2));
    CHECK(first.p->config.timer_generation != 0);
    CHECK(second.p->config.timer_generation != 0);
    CHECK(first.p->config.timer_generation != second.p->config.timer_generation);
}

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_json_field_presence_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard json.get(document, "/a~1b/~0/0") != nil && json.get(document, "/\0") != nil else {
  message.close(1008)
 }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* payloads[] = {"{\"a/b\":{\"~\":[null]},\"\\u0000\":1}", "{}", "{"};
    for (const char* payload : payloads) {
        const auto expected = payload[1] == '"'   ? WsFrameAction::Forward
                              : payload[1] == '}' ? WsFrameAction::ClosePolicy1
                                                  : WsFrameAction::ClosePolicy0;
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payload),
                      strlen(payload),
                      true) == expected);
    }
}

TEST(native_program, websocket_json_string_aliases_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/type") else { message.close(1008) }
 guard let kind = json.string(field) else { message.close(1003) }
 guard kind == "subscribe" else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* accepted[] = {R"({"type":"subscribe"})", R"({"type":"sub\u0073cribe"})"};
    for (const char* payload : accepted) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payload),
                      strlen(payload),
                      true) == WsFrameAction::Forward);
    }
    CHECK(handler(nullptr,
                  WsOpcode::Text,
                  reinterpret_cast<const u8*>(R"({"type":null})"),
                  strlen(R"({"type":null})"),
                  true) == WsFrameAction::ClosePolicy2);
    CHECK(handler(nullptr,
                  WsOpcode::Text,
                  reinterpret_cast<const u8*>(R"({"type":"publish"})"),
                  strlen(R"({"type":"publish"})"),
                  true) == WsFrameAction::Drop);
    REQUIRE_EQ(owner.p->config.routes[0].ws_close_policy_count, 3u);
}

TEST(native_program, websocket_json_string_rewrite_path_and_affixes_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/data/name") else { message.close(1008) }
 guard let text = json.string(field) else { message.close(1003) }
 guard text != "drop" else { message.forward("[" + text + "]") }
 message.forward("<" + text + ">")
} }
route GET "/root" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let root = json.string(document) else { message.close(1003) }
 message.forward("(" + root + ")")
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text.source, WsTextSource::JsonString);
    CHECK(route.ws_forward_text.source_path.eq(lit_str("/data/name")));
    REQUIRE_EQ(route.ws_forward_text_count, 1u);
    const WsTextRewrite& branch = route.ws_forward_texts[0];
    CHECK_EQ(branch.source, WsTextSource::JsonString);
    CHECK(branch.source_path.eq(lit_str("/data/name")));
    const char json_payload[] = R"({"data":{"name":"x\u0000\u20ac"}})";
    u8 input[64], output[64], msg[64];
    input[0] = 0x82;
    input[1] = static_cast<u8>(sizeof(json_payload) - 1);
    memcpy(input + 2, json_payload, sizeof(json_payload) - 1);
    WsInspector st;
    st.forward_text = route.ws_forward_text;
    st.max_message_size = route.ws_max_message_size;
    i64 used = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(json_payload) + 1,
                       output,
                       sizeof(output),
                       msg,
                       sizeof(msg),
                       route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced,
                       route.ws_forward_texts,
                       route.ws_forward_text_count) == WsInspectStatus::Ok);
    const Str expected{"<x\0\xe2\x82\xac>", 7};
    REQUIRE_EQ(produced, test::checked_test_sum<i64>(expected.len.value(), 2));
    CHECK_EQ(output[0], 0x81u);
    CHECK_EQ(output[1], expected.len.value());
    CHECK(memcmp(output + 2, expected.ptr, expected.len.value()) == 0);
    const auto& root_route = owner.p->config.routes[1];
    REQUIRE_EQ(root_route.ws_forward_text.source, WsTextSource::JsonString);
    CHECK_EQ(root_route.ws_forward_text.source_path.len.value(), 0u);
    CHECK(root_route.ws_forward_text.source_path.ptr != nullptr);
    const char root_json[] = R"("\uD83D\uDE00")";
    input[0] = 0x81;
    input[1] = static_cast<u8>(sizeof(root_json) - 1);
    memcpy(input + 2, root_json, sizeof(root_json) - 1);
    WsInspector root_st;
    root_st.forward_text = root_route.ws_forward_text;
    root_st.max_message_size = root_route.ws_max_message_size;
    used = 0;
    produced = 0;
    REQUIRE(ws_inspect(root_st,
                       input,
                       sizeof(root_json) + 1,
                       output,
                       sizeof(output),
                       msg,
                       sizeof(msg),
                       root_route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced) == WsInspectStatus::Ok);
    const Str root_expected{"(\xf0\x9f\x98\x80)", 6};
    REQUIRE_EQ(produced, test::checked_test_sum<i64>(root_expected.len.value(), 2));
    CHECK(memcmp(output + 2, root_expected.ptr, root_expected.len.value()) == 0);
}

TEST(native_program, websocket_json_number_text_recipe_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/number" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/n") else { message.close(1008) }
 guard let number = json.numberText(field) else { message.close(1003) }
 guard number == "1.2300e+999" else { message.forward("[" + number + "]") }
 message.forward("<" + number + ">")
} }
route GET "/root-number" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let number = json.numberText(document) else { message.close(1003) }
 message.forward("(" + number + ")")
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text.source, WsTextSource::JsonNumberText);
    CHECK(route.ws_forward_text.source_path.eq(lit_str("/n")));
    REQUIRE_EQ(route.ws_forward_text_count, 1u);
    CHECK_EQ(route.ws_forward_texts[0].source, WsTextSource::JsonNumberText);
    const char payload[] = R"({"n":1.2300e+999})";
    u8 input[64]{}, output[128]{}, msg[64]{};
    input[0] = 0x82;
    input[1] = static_cast<u8>(sizeof(payload) - 1);
    memcpy(input + 2, payload, sizeof(payload) - 1);
    WsInspector st;
    st.forward_text = route.ws_forward_text;
    st.max_message_size = route.ws_max_message_size;
    i64 used = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(payload) + 1,
                       output,
                       sizeof(output),
                       msg,
                       sizeof(msg),
                       route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced,
                       route.ws_forward_texts,
                       route.ws_forward_text_count) == WsInspectStatus::Ok);
    const char expected[] = "<1.2300e+999>";
    REQUIRE_EQ(produced, sizeof(expected) - 1 + 2);
    CHECK_EQ(output[0], 0x81u);
    CHECK_EQ(output[1], sizeof(expected) - 1);
    CHECK(memcmp(output + 2, expected, sizeof(expected) - 1) == 0);
    const char branch_payload[] = R"({"n":2})";
    input[0] = 0x82;
    input[1] = static_cast<u8>(sizeof(branch_payload) - 1);
    memcpy(input + 2, branch_payload, sizeof(branch_payload) - 1);
    used = 0;
    produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(branch_payload) + 1,
                       output,
                       sizeof(output),
                       msg,
                       sizeof(msg),
                       route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced,
                       route.ws_forward_texts,
                       route.ws_forward_text_count) == WsInspectStatus::Ok);
    const char branch_expected[] = "[2]";
    REQUIRE_EQ(produced, sizeof(branch_expected) - 1 + 2);
    CHECK_EQ(output[0], 0x81u);
    CHECK_EQ(output[1], sizeof(branch_expected) - 1);
    CHECK(memcmp(output + 2, branch_expected, sizeof(branch_expected) - 1) == 0);
    const auto& root_route = owner.p->config.routes[1];
    REQUIRE_EQ(root_route.ws_forward_text.source, WsTextSource::JsonNumberText);
    CHECK_EQ(root_route.ws_forward_text.source_path.len.value(), 0u);
    CHECK(root_route.ws_forward_text.source_path.ptr != nullptr);
    const char root_payload[] = "1.2300e+999";
    u8 root_input[64]{}, root_output[128]{}, root_message[64]{};
    root_input[0] = 0x82;
    root_input[1] = static_cast<u8>(sizeof(root_payload) - 1);
    memcpy(root_input + 2, root_payload, sizeof(root_payload) - 1);
    WsInspector root_inspector;
    root_inspector.forward_text = root_route.ws_forward_text;
    root_inspector.max_message_size = root_route.ws_max_message_size;
    used = 0;
    produced = 0;
    REQUIRE(ws_inspect(root_inspector,
                       root_input,
                       sizeof(root_payload) + 1,
                       root_output,
                       sizeof(root_output),
                       root_message,
                       sizeof(root_message),
                       root_route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced,
                       root_route.ws_forward_texts,
                       root_route.ws_forward_text_count) == WsInspectStatus::Ok);
    const char root_expected[] = "(1.2300e+999)";
    REQUIRE_EQ(produced, sizeof(root_expected) - 1 + 2);
    CHECK_EQ(root_output[0], 0x81u);
    CHECK_EQ(root_output[1], sizeof(root_expected) - 1);
    CHECK(memcmp(root_output + 2, root_expected, sizeof(root_expected) - 1) == 0);
}

TEST(native_program, websocket_json_string_regex_survives_source_removal_and_multiple_routes) {
    Source source;
    REQUIRE(source.append(R"rut(upstream ws at "127.0.0.1:9999"
route GET "/root" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let text = json.string(document) else { message.close(1003) }
 guard text.matches(re"sub[0-9]+") && message.text.matches(re".+") else { message.drop() }
 message.forward()
} }
route GET "/selected" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/a~1b/\0") else { message.close(1008) }
 guard let text = json.string(field) else { message.close(1003) }
 guard !text.matches(re"deny[0-9]+") else { message.drop() }
 message.forward()
} }
route GET "/other" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/other") else { message.close(1008) }
 guard let text = json.string(field) else { message.close(1003) }
 guard text.matches(re"other[0-9]+") else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 3u);
    struct Case {
        u32 route;
        const char* payload;
        WsFrameAction action;
    };
    const Case cases[] = {
        {0, R"("sub12")", WsFrameAction::Forward},
        {0, R"("sub\u0031\u0032")", WsFrameAction::Forward},
        {0, R"("sub12suffix")", WsFrameAction::Drop},
        {0, R"("other7")", WsFrameAction::Drop},
        {1, R"({"a/b":{"\u0000":"deny7"}})", WsFrameAction::Drop},
        {1, R"({"a/b":{"\u0000":"xdeny7"}})", WsFrameAction::Forward},
        {1, R"({"a/b":{"\u0000":null}})", WsFrameAction::ClosePolicy2},
        {1, R"({"a/b":{}})", WsFrameAction::ClosePolicy1},
        {2, R"({"other":"other9"})", WsFrameAction::Forward},
        {2, R"({"other":"sub12"})", WsFrameAction::Drop},
    };
    for (const auto& c : cases) {
        const auto handler = owner.p->config.routes[c.route].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr,
                              op,
                              reinterpret_cast<const u8*>(c.payload),
                              strlen(c.payload),
                              client) == c.action);
            }
        }
    }
}

TEST(native_program, websocket_direct_json_scalar_guards_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream ws at "127.0.0.1:9999"
route GET "/nested" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard let parent = json.get(document, "/payload") else { message.drop() }
 guard let field = json.get(parent, "/enabled") else { message.drop() }
 guard json.bool(field) == false else { message.drop() }
 message.forward()
} }
route GET "/string" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard json.string(document) == "x\0" else { message.drop() }
 message.forward()
} }
route GET "/int" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard json.int(document) == -9223372036854775808 else { message.drop() }
 message.forward()
} }
route GET "/nil" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard json.int(document) == nil else { message.drop() }
 message.forward()
} }
route GET "/not-false" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard json.bool(document) != false else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 5u);
    struct Case {
        u32 route;
        const char* payload;
        bool accepted;
    };
    const Case cases[] = {
        {0, R"({"payload":{"enabled":false}})", true},
        {0, R"({"payload":{"enabled":true}})", false},
        {0, R"({"payload":{"enabled":null}})", false},
        {0, R"({"payload":{}})", false},
        {1, R"("x\u0000")", true},
        {1, R"("x")", false},
        {1, "null", false},
        {2, "-9223372036854775808", true},
        {2, "-9223372036854775809", false},
        {2, "-9223372036854775808.0", false},
        {2, "null", false},
        {3, "null", true},
        {3, "1.0", true},
        {3, "9223372036854775808", true},
        {3, "1", false},
        {3, "{", false},
        {4, "true", true},
        {4, "false", false},
        {4, "null", true},
        {4, "0", true},
    };
    for (const auto& c : cases) {
        const auto handler = owner.p->config.routes[c.route].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr,
                              op,
                              reinterpret_cast<const u8*>(c.payload),
                              strlen(c.payload),
                              client) ==
                      (c.accepted ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
    }
}

TEST(native_program, websocket_json_stringify_recipe_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/default" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let encoded = json.stringify(document) else { message.close(1003) }
 message.forward("<" + encoded + ">")
} }
route GET "/else" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/payload") else { message.close(1008) }
 guard let encoded = json.stringify(field) else { message.close(1003) }
 guard encoded == "never" else { message.forward("[" + encoded + "]") }
 message.forward()
} }
route GET "/root" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let encoded = json.stringify(document) else { message.close(1003) }
 message.forward("(" + encoded + ")")
} }
route GET "/second" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let parent = json.get(document, "/other") else { message.close(1008) }
 guard let field = json.get(parent, "/value") else { message.close(1008) }
 guard let encoded = json.stringify(field) else { message.close(1003) }
 message.forward(encoded)
} }
route GET "/nested-string" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let parent = json.get(document, "/a~1b") else { message.close(1008) }
 guard let field = json.get(parent, "/~0/0") else { message.close(1008) }
 guard let text = json.string(field) else { message.close(1003) }
 message.forward("<" + text + ">")
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 5u);
    REQUIRE_EQ(unlink(source.path), 0);

    CHECK_EQ(owner.p->config.routes[0].ws_forward_text.source, WsTextSource::JsonStringify);
    CHECK_EQ(owner.p->config.routes[0].ws_forward_text.source_path.len.value(), 0u);
    CHECK(owner.p->config.routes[0].ws_forward_text.source_path.ptr != nullptr);
    CHECK_EQ(owner.p->config.routes[1].ws_forward_text_count, 1u);
    CHECK_EQ(owner.p->config.routes[1].ws_forward_texts[0].source, WsTextSource::JsonStringify);
    CHECK(owner.p->config.routes[1].ws_forward_texts[0].source_path.eq(lit_str("/payload")));
    CHECK_EQ(owner.p->config.routes[3].ws_forward_text.source, WsTextSource::JsonStringify);
    CHECK(owner.p->config.routes[3].ws_forward_text.source_path.eq(lit_str("/other/value")));
    CHECK(owner.p->config.routes[4].ws_forward_text.source_path.eq(lit_str("/a~1b/~0/0")));

    auto inspect = [&](u32 route_index, const char* payload, const char* expected) {
        const RouteEntry& route = owner.p->config.routes[route_index];
        const u32 payload_len = static_cast<u32>(strlen(payload));
        u8 input[256]{}, output[512]{}, message[256]{};
        input[0] = 0x82;
        input[1] = static_cast<u8>(payload_len);
        memcpy(input + 2, payload, payload_len);
        WsInspector inspector;
        inspector.forward_text = route.ws_forward_text;
        inspector.max_message_size = route.ws_max_message_size;
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(inspector,
                           input,
                           test::checked_test_sum(payload_len, 2),
                           output,
                           sizeof(output),
                           message,
                           sizeof(message),
                           route.ws_frame_handler,
                           nullptr,
                           &used,
                           &produced,
                           route.ws_forward_texts,
                           route.ws_forward_text_count) == WsInspectStatus::Ok);
        CHECK_EQ(used, test::checked_test_sum(payload_len, 2));
        CHECK_EQ(output[0], 0x81u);
        CHECK_EQ(output[1], strlen(expected));
        CHECK(memcmp(output + 2, expected, strlen(expected)) == 0);
    };
    inspect(0, R"({"b":2,"a":1.2300})", R"(<{"b":2,"a":1.2300}>)");
    inspect(1, R"({"payload":{"x":true,"n":-0}})", R"([{"x":true,"n":-0}])");
    inspect(2, R"(null)", "(null)");
    inspect(3, R"({"other":{"value":[1,2]}})", "[1,2]");
    inspect(4, R"({"a/b":{"~":["hello"]}})", "<hello>");
}

TEST(native_program, websocket_json_string_predicates_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/topic") else { message.close(1008) }
 guard let topic = json.string(field) else { message.close(1003) }
 guard !topic.isEmpty && topic.hasPrefix("topic.") && topic.hasSuffix(":end") &&
       topic.contains("mid\0\u{20ac}") else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* kAccepted[] = {R"({"topic":"topic.mid\u0000\u20ac:end"})",
                               R"({"topic":"topic.mid\u0000€:end"})"};
    for (const char* payload : kAccepted) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payload),
                      strlen(payload),
                      true) == WsFrameAction::Forward);
    }
    CHECK(handler(nullptr,
                  WsOpcode::Text,
                  reinterpret_cast<const u8*>(R"({"topic":"topic.mid\u0000X:end"})"),
                  strlen(R"({"topic":"topic.mid\u0000X:end"})"),
                  true) == WsFrameAction::Drop);
    CHECK(handler(nullptr,
                  WsOpcode::Text,
                  reinterpret_cast<const u8*>(R"({"topic":null})"),
                  strlen(R"({"topic":null})"),
                  true) == WsFrameAction::ClosePolicy2);
}

TEST(native_program, websocket_json_false_boolean_alias_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/enabled") else { message.close(1008) }
 guard let enabled = json.bool(field) else { message.close(1003) }
 guard enabled == false else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* payloads[] = {
        R"({"enabled":false})", R"({"enabled":true})", R"({"enabled":null})", "{}", "{"};
    const WsFrameAction expected[] = {WsFrameAction::Forward,
                                      WsFrameAction::Drop,
                                      WsFrameAction::ClosePolicy2,
                                      WsFrameAction::ClosePolicy1,
                                      WsFrameAction::ClosePolicy0};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(payloads) / sizeof(payloads[0]);
         ++i) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payloads[i.index()]),
                      strlen(payloads[i.index()]),
                      true) == expected[i.index()]);
    }
    REQUIRE_EQ(owner.p->config.routes[0].ws_close_policy_count, 3u);
}

TEST(native_program, websocket_json_i64_bounds_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/count") else { message.close(1008) }
 guard let count = json.int(field) else { message.close(1003) }
 guard count == -9223372036854775808 || count == 9223372036854775807 else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* const payloads[] = {R"({"count":-9223372036854775808})",
                                    R"({"count":9223372036854775807})",
                                    R"({"count":2147483648})",
                                    R"({"count":1.0})",
                                    R"({"count":9223372036854775808})"};
    const WsFrameAction expected[] = {WsFrameAction::Forward,
                                      WsFrameAction::Forward,
                                      WsFrameAction::Drop,
                                      WsFrameAction::ClosePolicy2,
                                      WsFrameAction::ClosePolicy2};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(payloads) / sizeof(payloads[0]);
         ++i) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payloads[i.index()]),
                      strlen(payloads[i.index()]),
                      ::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0) ==
              expected[i.index()]);
    }
    REQUIRE_EQ(owner.p->config.routes[0].ws_close_policy_count, 3u);
}

TEST(native_program, websocket_json_kind_and_count_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/kind" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/value") else { message.close(1008) }
 guard let tag = json.kind(field) else { message.close(1003) }
 guard "object" == tag else { message.drop() }
 message.forward()
} }
route GET "/count" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/items") else { message.close(1008) }
 guard let amount = json.count(field) else { message.close(1003) }
 guard 1 < amount && amount <= 2 else { message.drop() }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);

    const auto kind_handler = owner.p->config.routes[0].ws_frame_handler;
    const auto count_handler = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(kind_handler);
    REQUIRE(count_handler);
    CHECK(kind_handler(nullptr,
                       WsOpcode::Text,
                       reinterpret_cast<const u8*>(R"({"value":{}})"),
                       strlen(R"({"value":{}})"),
                       true) == WsFrameAction::Forward);
    CHECK(kind_handler(nullptr,
                       WsOpcode::Text,
                       reinterpret_cast<const u8*>(R"({"value":null})"),
                       strlen(R"({"value":null})"),
                       false) == WsFrameAction::Drop);
    CHECK(count_handler(nullptr,
                        WsOpcode::Text,
                        reinterpret_cast<const u8*>(R"({"items":[1,2]})"),
                        strlen(R"({"items":[1,2]})"),
                        true) == WsFrameAction::Forward);
    CHECK(count_handler(nullptr,
                        WsOpcode::Binary,
                        reinterpret_cast<const u8*>(R"({"items":[]})"),
                        strlen(R"({"items":[]})"),
                        false) == WsFrameAction::Drop);
    CHECK(count_handler(nullptr,
                        WsOpcode::Text,
                        reinterpret_cast<const u8*>(R"({"items":null})"),
                        strlen(R"({"items":null})"),
                        true) == WsFrameAction::ClosePolicy2);
}

TEST(native_program, websocket_json_validation_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard !message.fromClient || !message.isText || json.parse(message.text) != nil else {
  message.close(1007, "invalid JSON")
 }
 message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    const auto handler = route.ws_frame_handler;
    REQUIRE(handler);
    const u8 valid[] = {'n', 'u', 'l', 'l'};
    const u8 invalid[] = {'{'};
    CHECK(handler(nullptr, WsOpcode::Text, valid, sizeof(valid), true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, invalid, sizeof(invalid), true) ==
          WsFrameAction::ClosePolicy0);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000000ULL, false) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, invalid, sizeof(invalid), true) ==
          WsFrameAction::Forward);
    REQUIRE_EQ(route.ws_close_policy_count, 1u);
    CHECK_EQ(route.ws_close_policies[0].code, 1007u);
}

TEST(native_program, websocket_rewrite_survives_compiler_exit_and_source_removal) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in "
                      "message.forward(\"native\\0text\") } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text.prefix.len.value(), 11u);
    CHECK(memcmp(route.ws_forward_text.prefix.ptr, "native\0text", 11) == 0);
    WsInspector st;
    st.forward_text = route.ws_forward_text;
    st.max_message_size = route.ws_max_message_size;
    const u8 input[] = {0x82, 0};
    u8 output[64], msg[64];
    i64 consumed = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(input),
                       output,
                       sizeof(output),
                       msg,
                       sizeof(msg),
                       route.ws_frame_handler,
                       nullptr,
                       &consumed,
                       &produced) == WsInspectStatus::Ok);
    REQUIRE_EQ(produced, 13u);
    CHECK_EQ(output[0], 0x81);
    CHECK(memcmp(output + 2, "native\0text", 11) == 0);
}

TEST(native_program, websocket_binary_replacements_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard message.text != "a" else { message.forward(b"\x00\xff") }
    guard message.text != "b" else { message.forward("text") }
    guard message.text != "c" else { message.forward() }
    guard message.text != "d" else { message.forward(b"") }
    message.forward(b"\x80\x00end")
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text_count, 3u);
    const Str expected[] = {{"\0\xff", 2}, {"text", 4}, {"c", 1}, {}, {"\x80\0end", 5}};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        WsInspector st;
        st.forward_text = route.ws_forward_text;
        st.max_message_size = route.ws_max_message_size;
        const u8 input[] = {0x82, 1, test::checked_test_sum<u8>('a', i.to<unsigned>())};
        u8 out[32], msg[32];
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           input,
                           sizeof(input),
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
        CHECK_EQ(used, sizeof(input));
        REQUIRE_EQ(produced, test::checked_test_sum<i64>(2u, expected[i.index()].len.value()));
        CHECK_EQ(out[0], i.to<unsigned>() == 1 ? 0x81u : 0x82u);
        if (expected[i.index()].len.value())
            CHECK(memcmp(out + 2, expected[i.index()].ptr, expected[i.index()].len.value()) == 0);
    }
}

TEST(native_program, websocket_affix_rewrites_survive_source_removal) {
    Source source;
    REQUIRE(source.append(
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { let prefix = \"one\\0\"\n"
        " let alias = prefix\n let suffix = \"\\u{20ac}\"\n"
        " return websocket(backend) { message in\n"
        " guard message.text != \"a\" else { message.forward(alias + message.text + "
        "suffix) }\n"
        " guard message.text != \"b\" else { message.forward(message.text + \"end\") }\n"
        " guard message.text != \"c\" else { message.forward(\"pre\" + message.text) }\n"
        " guard message.text != \"d\" else { message.forward(\"fixed\") }\n"
        " message.forward(\"[\" + message.text + \"]\") } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];

    REQUIRE_EQ(route.ws_forward_text_count, 4u);
    const Str expected[] = {
        {"one\0a\xe2\x82\xac", 8}, {"bend", 4}, {"prec", 4}, {"fixed", 5}, {"[e]", 3}};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        WsInspector st;
        st.forward_text = route.ws_forward_text;
        st.max_message_size = route.ws_max_message_size;
        const u8 input[] = {0x81, 1, test::checked_test_sum<u8>('a', i.to<unsigned>())};
        u8 out[128], msg[32];
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           input,
                           sizeof(input),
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
        REQUIRE_EQ(produced, test::checked_test_sum<i64>(2u, expected[i.index()].len.value()));
        CHECK_EQ(out[0], 0x81u);
        CHECK(memcmp(out + 2, expected[i.index()].ptr, expected[i.index()].len.value()) == 0);
    }
}

TEST(native_program, websocket_affixes_survive_source_removal) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in\n"
                      "guard !message.fromClient || (message.text.hasPrefix(\"a\\0\") && "
                      "message.text.hasSuffix(\"\\u{20ac}\")) else { message.drop() }\n"
                      "message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const u8 payload[] = {'a', 0, 'x', 0xe2, 0x82, 0xac};
    CHECK(handler(nullptr, WsOpcode::Text, payload, sizeof(payload), true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, payload, sizeof(payload), true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, payload, sizeof(payload) - 1, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, payload + 1, sizeof(payload) - 1, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 123, false) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0, true) == WsFrameAction::Drop);
}

TEST(native_program, websocket_contains_survives_source_removal) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in\n"
                      "guard !message.fromClient || (message.text.contains(\"a\\0\") && "
                      "!message.text.contains(\"\\u{20ac}\")) else { message.drop() }\n"
                      "message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const u8 payload[] = {'x', 'a', 0, 'x', 0xe2, 0x82, 0xac};
    CHECK(handler(nullptr, WsOpcode::Text, payload, 4, true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, payload, 4, true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, payload, sizeof(payload), true) == WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 123, false) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0, true) == WsFrameAction::Drop);
}

TEST(native_program, websocket_close_reason_survives_source_removal) {
    Source source;
    REQUIRE(source.append(
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { return websocket(backend) { message in message.close(1008, "
        "\"native\\0\\u{20ac}\") } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    const char expected[] = "native\0\xe2\x82\xac";
    REQUIRE_EQ(route.ws_close_reason.len.value(), sizeof(expected) - 1);
    CHECK(memcmp(route.ws_close_reason.ptr, expected, sizeof(expected) - 1) == 0);
    WsInspector st;
    st.close_code = route.ws_close_code;
    st.close_reason = route.ws_close_reason;
    const u8 input[] = {0x81, 0};
    u8 out[128], msg[32];
    i64 used = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(input),
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       route.ws_frame_handler,
                       nullptr,
                       &used,
                       &produced) == WsInspectStatus::Close);
    CHECK_EQ(produced, test::checked_test_sum<i64>(4u, route.ws_close_reason.len.value()));
    CHECK(memcmp(out + 4, expected, sizeof(expected) - 1) == 0);
}

TEST(native_program, websocket_guard_close_policies_survive_source_removal) {
    Source source;
    REQUIRE(source.append(
        "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
        "websocket(backend) { message in\n"
        "guard message.text != \"a\" else { message.close(1008, \"a\\0\\u{20ac}\") }\n"
        "guard message.text != \"b\" else { message.close(1009) }\n"
        "guard message.text != \"c\" else { message.close(1011, \"third\") }\n"
        "guard message.text != \"d\" else { message.close(4001, \"fourth\") }\n"
        "message.close(1000, \"default\") } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    REQUIRE_EQ(route.ws_close_policy_count, 4u);
    const u16 codes[] = {1008, 1009, 1011, 4001, 1000};
    const Str reasons[] = {{"a\0\xe2\x82\xac", 5}, {}, {"third", 5}, {"fourth", 6}, {"default", 7}};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        WsInspector st;
        st.close_code = route.ws_close_code;
        st.close_reason = route.ws_close_reason;
        const u8 input[] = {0x81, 1, test::checked_test_sum<u8>('a', i.to<unsigned>())};
        u8 out[128], msg[32];
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           input,
                           sizeof(input),
                           out,
                           sizeof(out),
                           msg,
                           sizeof(msg),
                           route.ws_frame_handler,
                           nullptr,
                           &used,
                           &produced,
                           nullptr,
                           0,
                           route.ws_close_policies,
                           route.ws_close_policy_count) == WsInspectStatus::Close);
        CHECK_EQ(st.echo_close_code, codes[i.index()]);
        CHECK(st.echo_close_reason().eq(reasons[i.index()]));
        CHECK_EQ(produced, test::checked_test_sum<i64>(4u, reasons[i.index()].len.value()));
        if (!reasons[i.index()].empty())
            CHECK(memcmp(out + 4, reasons[i.index()].ptr, reasons[i.index()].len.value()) == 0);
    }
}

TEST(native_program, websocket_typed_message_helpers_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func accepted(_ text: str) -> bool => text.matches(re"o.k")
func allowed(_ msg: WebSocketMessage) -> bool =>
    !msg.fromClient || (msg.isText == true && msg.len <= 3 && accepted(msg.text))
route GET "/ws" { return websocket(backend) { message in
    guard true else { message.close() }
    guard allowed(message) else { message.drop() }
    guard message.isText != message.isBinary else { message.close() }
    message.forward()
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const Str payloads[] = {{"o\0k", 3}, {"oak", 3}, {"no", 2}, {"", 0}, {"oaks", 4}};
    const bool flags[] = {false, true};
    const WsOpcode opcodes[] = {WsOpcode::Text, WsOpcode::Binary};
    for (bool client : flags) {
        for (WsOpcode op : opcodes) {
            for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
                const auto payload = payloads[i.index()];
                const bool pass = !client || (op == WsOpcode::Text && i.to<unsigned>() < 2);
                CHECK(handler(nullptr,
                              op,
                              reinterpret_cast<const u8*>(payload.ptr),
                              payload.len.value(),
                              client) == (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
    }
}

TEST(native_program, websocket_domain_types_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func same<T: Eq>(_ a: T, _ b: T) -> bool => a == b
func isText(_ kind: WebSocketMessageKind) -> bool => same(kind, WebSocketMessageKind.text)
func fromClient(_ direction: WebSocketDirection) -> bool =>
    same(direction, WebSocketDirection.clientToUpstream)
func classify(_ path: str) -> WebSocketMessageKind {
    if path == "/text" { WebSocketMessageKind.text } else { WebSocketMessageKind.binary }
}
route GET "/http" {
    let kind = classify(req.path)
    guard isText(kind) else { return 403 }
    return 200
}
route GET "/ws" { return websocket(backend) { message in
    guard !fromClient(message.direction) || isText(message.kind) else { message.drop() }
    message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 2u);
    const char* requests[] = {"GET /text HTTP/1.1\r\nHost: test\r\n\r\n",
                              "GET /binary HTTP/1.1\r\nHost: test\r\n\r\n"};
    const auto http = owner.p->config.routes[0].fn;
    REQUIRE(http);
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        const auto result = jit::HandlerResult::unpack(
            http(nullptr,
                 nullptr,
                 reinterpret_cast<const u8*>(requests[i.index()]),
                 ::rut::test::checked_test_integer<unsigned>(strlen(requests[i.index()])),
                 nullptr));
        CHECK_EQ(result.status_code, i.to<unsigned>() == 0 ? 200u : 403u);
    }
    const auto handler = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(handler);
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            CHECK(handler(nullptr, op, nullptr, 0, client) ==
                  (!client || op == WsOpcode::Text ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
    }
}

TEST(native_program, websocket_scalar_helpers_survive_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_scalar_helpers::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_scalar_helpers::check(_tc, owner.p->config);
}

TEST(native_program, websocket_bool_select_survives_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_bool_select::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_bool_select::check(_tc, owner.p->config);
}

TEST(native_program, websocket_borrowed_binary_survives_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_borrowed_binary::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_borrowed_binary::check(_tc, owner.p->config);
}

TEST(native_program, websocket_optional_values_survive_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_optional_values::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_optional_values::check(_tc, owner.p->config);
}

TEST(native_program, websocket_value_choices_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream ws at "127.0.0.1:9999"
func pick(_ msg: WebSocketMessage, _ root: Json) -> Json {
    if msg.fromClient { json.get(root, "/a") } else { json.get(root, "/b") }
}
func readChoice(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    guard let field = pick(msg, root) else { nil }
    json.string(field)
}
func fallback(_ root: Json) -> Json {
    if let field = json.get(root, "/a") { field } else { json.get(root, "/b") }
}
func readFallback(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    guard let field = fallback(root) else { nil }
    json.string(field)
}
route GET "/guard" { return websocket(ws) { msg in
    guard let text = readChoice(msg) else { msg.drop() }
    guard text.hasPrefix("ok") else { msg.close(1008) }
    msg.forward("<" + text + ">")
} }
route GET "/if" { return websocket(ws) { msg in
    if let text = readChoice(msg) { msg.forward(text) }
    else { msg.forward("absent") }
} }
route GET "/early" { return websocket(ws) { msg in
    if msg.fromClient {
        if let text = readFallback(msg) { msg.forward(text) }
        guard msg.isBinary else { msg.drop() }
        msg.forward(b"\xff")
    } else { msg.forward("server") }
} }
route GET "/fallback" { return websocket(ws) { msg in
    guard let text = readFallback(msg) else { msg.drop() }
    msg.forward(text)
} }
route GET "/bare" { return websocket(ws) { msg in
    guard let text = readChoice(msg) else { msg.close() }
    msg.close(1008, "policy")
} }
func textOrNumber(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    if let text = json.string(root) { text } else { json.numberText(root) }
}
route GET "/scalar" { return websocket(ws) { msg in
    guard let text = textOrNumber(msg) else { msg.drop() }
    msg.forward(text)
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& program = *owner.p;
    test::ws_helper_observables::choices(_tc, program.config);
}

TEST(native_program, websocket_helper_bindings_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream ws at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
func readName(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    guard let field = json.get(identity(root), "/name") else { nil }
    guard let value = json.string(field) else { nil }
    value
}
func readFlag(_ msg: WebSocketMessage) -> bool {
    if let root = json.parse(msg.text) {
        if let field = json.get(root, "/flag") {
            if let value = json.bool(field) { value } else { nil }
        } else { nil }
    } else { nil }
}
func readRoot(_ msg: WebSocketMessage) -> Json {
    guard let root = json.parse(msg.text) else { nil }
    root
}
func readNested(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    guard let child = json.get(root, "/a~1b") else { nil }
    guard let field = json.get(child, "/~0") else { nil }
    if let value = json.string(field) { value } else { nil }
}
func readSecond(_ msg: WebSocketMessage) -> str {
    guard let root = json.parse(msg.text) else { nil }
    guard let first = json.get(root, "/a") else { nil }
    guard let second = json.get(root, "/b") else { nil }
    json.string(second)
}
route GET "/name" { return websocket(ws) { msg in
    if let text = readName(msg) { msg.forward("<" + text + ">") }
    else { msg.forward("absent") }
} }
route GET "/flag" { return websocket(ws) { msg in
    if let value = readFlag(msg) {
        if value == false { msg.forward("false") } else { msg.forward("true") }
    } else { msg.forward("absent") }
} }
route GET "/root" { return websocket(ws) { msg in
    guard let root = readRoot(msg) else { msg.close(1007) }
    guard let text = json.string(root) else { msg.drop() }
    msg.forward(text)
} }
route GET "/nested" { return websocket(ws) { msg in
    guard let text = readNested(msg) else { msg.drop() }
    msg.forward(text)
} }
route GET "/different" { return websocket(ws) { msg in
    if let text = readSecond(msg) { msg.forward(text) }
    else { msg.forward("absent") }
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& program = *owner.p;
    test::ws_helper_observables::bindings(_tc, program.config);
}

TEST(native_program, websocket_optional_conditions_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream ws at "127.0.0.1:9999"
func readClient(_ msg: WebSocketMessage) -> Json {
    guard msg.fromClient else { nil }
    if msg.isText { json.parse(msg.text) } else { nil }
}
func readServer(_ msg: WebSocketMessage) -> Json {
    if msg.fromClient { nil } else { json.parse(msg.text) }
}
func selectedString(_ msg: WebSocketMessage, _ root: Json) -> str {
    if msg.fromClient { json.string(root) } else { nil }
}
route GET "/client" { return websocket(ws) { msg in
    if let root = readClient(msg) {
        guard let field = json.get(root, "/name") else { msg.close(1008) }
        guard let text = json.string(field) else { msg.close(1003) }
        msg.forward("<" + text + ">")
    } else { msg.forward() }
} }
route GET "/server" { return websocket(ws) { msg in
    if let root = readServer(msg) { msg.forward("json") }
    else { msg.forward("absent") }
} }
route GET "/scalar" { return websocket(ws) { msg in
    guard let root = json.parse(msg.text) else { msg.close(1007) }
    if let value = selectedString(msg, root) { msg.forward(value) }
    else { msg.forward("absent") }
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 3u);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    const auto server = owner.p->config.routes[1].ws_frame_handler;
    const auto scalar = owner.p->config.routes[2].ws_frame_handler;
    REQUIRE(handler);
    REQUIRE(server);
    REQUIRE(scalar);
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            const char* values[] = {"{\"name\":\"\"}", "{\"name\":null}", "{}", "broken"};
            for (const auto j : ::safecpp::checked_index_range<4>::constant<4>()) {
                const auto* data = reinterpret_cast<const u8*>(values[j.index()]);
                const unsigned size =
                    ::rut::test::checked_test_integer<unsigned>(strlen(values[j.index()]));
                CHECK(handler(nullptr, op, data, size, client) ==
                      (!client || op == WsOpcode::Binary || j.to<unsigned>() == 3
                           ? WsFrameAction::Forward
                       : j.to<unsigned>() == 0 ? WsFrameAction::ForwardTextPolicy0
                       : j.to<unsigned>() == 1 ? WsFrameAction::ClosePolicy1
                                               : WsFrameAction::ClosePolicy0));
                CHECK(server(nullptr, op, data, size, client) ==
                      (!client && j.to<unsigned>() != 3 ? WsFrameAction::ForwardTextPolicy0
                                                        : WsFrameAction::ForwardText));
            }
            const char* values2[] = {"\"\"", "\"ok\"", "null", "broken"};
            for (const auto j : ::safecpp::checked_index_range<4>::constant<4>())
                CHECK(
                    scalar(nullptr,
                           op,
                           reinterpret_cast<const u8*>(values2[j.index()]),
                           ::rut::test::checked_test_integer<unsigned>(strlen(values2[j.index()])),
                           client) == (j.to<unsigned>() == 3 ? WsFrameAction::ClosePolicy0
                                       : client && j.to<unsigned>() < 2
                                           ? WsFrameAction::ForwardTextPolicy0
                                           : WsFrameAction::ForwardText));
        }
    }
}

TEST(native_program, websocket_json_helpers_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
func document(_ msg: WebSocketMessage) -> Json => json.parse(msg.text)
func select(_ value: Json, _ pointer: str) -> Json => json.get(identity(value), pointer)
func stringValue(_ value: Json) -> str => json.string(value)
func flag(_ value: Json) -> bool => json.bool(value)
route GET "/name" { return websocket(backend) { msg in
    if msg.fromClient {
        guard let root = document(msg) else { msg.close(1007) }
        guard let field = select(root, "/a~1b") else { msg.drop() }
        guard let text = stringValue(field) else { msg.drop() }
        msg.forward("<" + text + ">")
    } else { msg.forward() }
} }
route GET "/flag" { return websocket(backend) { msg in
    if let root = document(identity(msg)) {
        if let field = select(root, "/flag") {
            if let value = flag(identity(field)) {
                guard value == false else { msg.forward("true") }
                msg.forward("false")
            } else { msg.forward("wrong") }
        } else { msg.forward("missing") }
    } else { msg.close(1007) }
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 2u);
    const auto names = owner.p->config.routes[0].ws_frame_handler;
    const auto flags = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(names);
    REQUIRE(flags);
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            const char* strings[] = {
                "{\"a/b\":\"a\\u0000b\"}", "{\"a/b\":\"\"}", "{\"a/b\":false}", "{}", "broken"};
            for (const auto j : ::safecpp::checked_index_range<5>::constant<5>())
                CHECK(names(nullptr,
                            op,
                            reinterpret_cast<const u8*>(strings[j.index()]),
                            ::rut::test::checked_test_integer<unsigned>(strlen(strings[j.index()])),
                            client) == (!client                ? WsFrameAction::Forward
                                        : j.to<unsigned>() < 2 ? WsFrameAction::ForwardTextPolicy0
                                        : j.to<unsigned>() < 4 ? WsFrameAction::Drop
                                                               : WsFrameAction::ClosePolicy0));
            const char* values[] = {
                "{\"flag\":false}", "{\"flag\":true}", "{\"flag\":null}", "{}", "broken"};
            const WsFrameAction actions[] = {WsFrameAction::ForwardTextPolicy1,
                                             WsFrameAction::ForwardTextPolicy0,
                                             WsFrameAction::ForwardTextPolicy2,
                                             WsFrameAction::ForwardTextPolicy3,
                                             WsFrameAction::Close};
            for (const auto j : ::safecpp::checked_index_range<5>::constant<5>())
                CHECK(flags(nullptr,
                            op,
                            reinterpret_cast<const u8*>(values[j.index()]),
                            ::rut::test::checked_test_integer<unsigned>(strlen(values[j.index()])),
                            client) == actions[j.index()]);
        }
    }
    const auto& route = owner.p->config.routes[0];
    CHECK(route.ws_forward_texts[0].source == WsTextSource::JsonString);
}

TEST(native_program, websocket_branch_bindings_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
route GET "/guard" { return websocket(backend) { msg in
    if msg.fromClient {
        guard let document = json.parse(msg.text) else { msg.close(1007) }
        guard let field = json.get(document, "/name") else { msg.close(1008) }
        guard let name = json.string(field) else { msg.close(1003) }
        msg.forward("<" + name + ">")
    } else { msg.forward() }
} }
route GET "/iflet" { return websocket(backend) { msg in
    if let document = json.parse(msg.text) {
        if let field = json.get(document, "/flag") {
            if let value = json.bool(field) {
                guard value == false else { msg.forward("true") }
                msg.forward("false")
            } else { msg.forward("wrong") }
        } else { msg.forward("missing") }
    } else { msg.close(1007) }
} }
route GET "/continuation" { return websocket(backend) { msg in
    if msg.fromClient {
        if let document = json.parse(msg.text) { msg.forward("json") }
        guard msg.isBinary else { msg.drop() }
        msg.forward(b"\x00\xff")
    } else { msg.forward("server") }
} }
route GET "/fallthrough" { return websocket(backend) { msg in
    if msg.fromClient {
        if msg.isText { msg.drop() }
        msg.forward(b"\x00\xff")
    } else { msg.forward("server") }
} }
route GET "/root-iflet" { return websocket(backend) { msg in
    if let document = json.parse(msg.text) {
        if let text = json.string(document) { msg.forward(text) }
        else { msg.drop() }
    }
    msg.forward(b"\xff")
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& program = *owner.p;
    REQUIRE_EQ(program.config.route_count, 5u);
    const auto guarded = program.config.routes[0].ws_frame_handler;
    const auto optional = program.config.routes[1].ws_frame_handler;
    const auto continuation = program.config.routes[2].ws_frame_handler;
    const auto fallthrough = program.config.routes[3].ws_frame_handler;
    const auto root = program.config.routes[4].ws_frame_handler;
    REQUIRE(guarded);
    REQUIRE(optional);
    REQUIRE(continuation);
    REQUIRE(fallthrough);
    REQUIRE(root);
    for (bool client : {false, true}) {
        const char* documents[] = {
            "{\"name\":\"ok\"}", "{\"name\":\"\"}", "{}", "{\"name\":false}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
            CHECK(guarded(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(documents[i.index()]),
                          ::rut::test::checked_test_integer<unsigned>(strlen(documents[i.index()])),
                          client) == (!client                 ? WsFrameAction::Forward
                                      : i.to<unsigned>() < 2  ? WsFrameAction::ForwardTextPolicy0
                                      : i.to<unsigned>() == 2 ? WsFrameAction::ClosePolicy1
                                      : i.to<unsigned>() == 3 ? WsFrameAction::ClosePolicy2
                                                              : WsFrameAction::ClosePolicy0));
        const char* flags[] = {
            "{\"flag\":false}", "{\"flag\":true}", "{\"flag\":null}", "{}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
            CHECK(optional(nullptr,
                           WsOpcode::Text,
                           reinterpret_cast<const u8*>(flags[i.index()]),
                           ::rut::test::checked_test_integer<unsigned>(strlen(flags[i.index()])),
                           client) == (i.to<unsigned>() == 0   ? WsFrameAction::ForwardTextPolicy1
                                       : i.to<unsigned>() == 1 ? WsFrameAction::ForwardTextPolicy0
                                       : i.to<unsigned>() == 2 ? WsFrameAction::ForwardTextPolicy2
                                       : i.to<unsigned>() == 3 ? WsFrameAction::ForwardTextPolicy3
                                                               : WsFrameAction::Close));
        const u8 bad[] = {0xff, 0};
        const char* json = "null";
        const char* broken = "broken";
        CHECK(continuation(nullptr, WsOpcode::Binary, bad, 2, client) ==
              (client ? WsFrameAction::ForwardTextPolicy1 : WsFrameAction::ForwardText));
        CHECK(continuation(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(json), 4, client) ==
              (client ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::ForwardText));
        CHECK(
            continuation(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(broken), 6, client) ==
            (client ? WsFrameAction::Drop : WsFrameAction::ForwardText));
        CHECK(fallthrough(nullptr, WsOpcode::Binary, bad, 2, client) ==
              (client ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::ForwardText));
        CHECK(
            fallthrough(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(broken), 6, client) ==
            (client ? WsFrameAction::Drop : WsFrameAction::ForwardText));
        const char* strings[] = {"\"\"", "null", "broken"};
        for (const auto i : ::safecpp::checked_index_range<3>::constant<3>())
            CHECK(root(nullptr,
                       WsOpcode::Text,
                       reinterpret_cast<const u8*>(strings[i.index()]),
                       ::rut::test::checked_test_integer<unsigned>(strlen(strings[i.index()])),
                       client) == (i.to<unsigned>() == 0   ? WsFrameAction::ForwardTextPolicy0
                                   : i.to<unsigned>() == 1 ? WsFrameAction::Drop
                                                           : WsFrameAction::ForwardText));
    }
    REQUIRE_EQ(program.config.routes[1].ws_forward_text_count, 4u);
    CHECK_EQ(program.config.routes[1].ws_close_code, 1007u);
}

TEST(native_program, websocket_nested_if_preserves_control_targets_after_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
route GET "/nested" { return websocket(backend) { packet in
    let msg = identity(packet)
    if msg.fromClient {
        let payload: Bytes = msg.payload
        if payload.isEmpty { msg.drop() }
        else {
            if msg.kind == WebSocketMessageKind.binary { msg.forward(b"\xff\x00") }
            else { msg.forward("<" + msg.text + ">") }
        }
    } else {
        let prefix = "["
        if msg.payload.isEmpty { msg.close() }
        else { msg.forward(prefix + msg.text + "]") }
    }
} }
route GET "/early" { return websocket(backend) { msg in
    if msg.fromClient {
        if msg.isBinary { msg.forward(b"\x00\xff") }
        else { msg.drop() }
    }
    guard let document = json.parse(msg.text) else { msg.close(1007) }
    guard let name = json.string(document) else { msg.close(1003) }
    msg.forward(name)
} }
route GET "/json" { return websocket(backend) { msg in
    guard let document = json.parse(msg.text) else { msg.close(1007) }
    if msg.fromClient {
        if json.bool(document) == false { msg.forward("false") }
        else if json.bool(document) == true { msg.forward("true") }
        else { msg.drop() }
    } else { msg.close(1008, "policy") }
} }
route GET "/close" { return websocket(backend) { msg in
    if msg.fromClient {
        if msg.isBinary { msg.close() }
        else { msg.close(1003, "text") }
    } else { msg.close(1008, "policy") }
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& program = *owner.p;
    REQUIRE_EQ(program.config.route_count, 4u);
    const auto nested = program.config.routes[0].ws_frame_handler;
    const auto early = program.config.routes[1].ws_frame_handler;
    const auto json = program.config.routes[2].ws_frame_handler;
    const auto close = program.config.routes[3].ws_frame_handler;
    REQUIRE(nested);
    REQUIRE(early);
    REQUIRE(json);
    REQUIRE(close);
    const u8 bad[] = {0xff, 0};
    const char* text = "hello";
    for (bool client : {false, true}) {
        CHECK(nested(nullptr, WsOpcode::Binary, bad, 2, client) ==
              (client ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::ForwardText));
        CHECK(nested(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(text), 5, client) ==
              (client ? WsFrameAction::ForwardTextPolicy1 : WsFrameAction::ForwardText));
        CHECK(nested(nullptr, WsOpcode::Binary, nullptr, 0, client) ==
              (client ? WsFrameAction::Drop : WsFrameAction::ClosePolicy0));
        CHECK(close(nullptr, WsOpcode::Binary, nullptr, 0, client) ==
              (client ? WsFrameAction::ClosePolicy0 : WsFrameAction::Close));
        CHECK(close(nullptr, WsOpcode::Text, nullptr, 0, client) ==
              (client ? WsFrameAction::ClosePolicy1 : WsFrameAction::Close));
        const char* values[] = {"false", "true", "null", "{}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
            CHECK(json(nullptr,
                       WsOpcode::Text,
                       reinterpret_cast<const u8*>(values[i.index()]),
                       ::rut::test::checked_test_integer<unsigned>(strlen(values[i.index()])),
                       client) == (i.to<unsigned>() == 4   ? WsFrameAction::ClosePolicy0
                                   : !client               ? WsFrameAction::Close
                                   : i.to<unsigned>() == 0 ? WsFrameAction::ForwardTextPolicy0
                                   : i.to<unsigned>() == 1 ? WsFrameAction::ForwardTextPolicy1
                                                           : WsFrameAction::Drop));
    }
    const char* allowed = "\"allow\"";
    const char* broken = "broken";
    CHECK(early(nullptr, WsOpcode::Binary, bad, 2, true) == WsFrameAction::ForwardTextPolicy0);
    CHECK(early(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(broken), 6, true) ==
          WsFrameAction::Drop);
    CHECK(early(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(allowed), 7, false) ==
          WsFrameAction::ForwardText);
    CHECK(early(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(broken), 6, false) ==
          WsFrameAction::ClosePolicy0);
    REQUIRE_EQ(program.config.routes[3].ws_close_policy_count, 2u);
    CHECK_EQ(program.config.routes[3].ws_close_policies[0].code, 1000u);
    CHECK_EQ(program.config.routes[3].ws_close_policies[1].code, 1003u);
    CHECK_EQ(program.config.routes[3].ws_close_code, 1008u);
}

TEST(native_program, websocket_if_branches_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
func allowed(_ bytes: Bytes) -> bool => bytes.count == 2 && bytes == b"\x00\xff"
route GET "/branches" { return websocket(backend) { packet in
    let msg = identity(packet)
    if msg.fromClient && !allowed(msg.payload) { msg.drop() }
    if msg.kind == WebSocketMessageKind.text {
        let copy = msg
        let text = copy.text
        copy.forward("[" + text + "]")
    } else if msg.payload == b"\x00\xff" {
        let copy = msg
        copy.forward(b"\xff\x00")
    } else {
        let copy = msg
        copy.close(1008, "policy")
    }
} }
route GET "/json" { return websocket(backend) { msg in
    guard let document = json.parse(msg.text) else { msg.close(1007) }
    guard let field = json.get(document, "/name") else { msg.close(1008) }
    guard let name = json.string(field) else { msg.close(1003) }
    if msg.fromClient && name == "deny" { msg.drop() }
    else {
        let prefix = "<"
        msg.forward(prefix + name + ">")
    }
} }
route GET "/close" { return websocket(backend) { msg in
    if msg.fromClient { msg.close() }
    else { msg.close(1008, "policy") }
} }
route GET "/optional" { return websocket(backend) { msg in
    guard let document = json.parse(msg.text) else { msg.close(1007) }
    if json.bool(document) == false { msg.forward("false") }
    else if json.bool(document) == true { msg.forward("true") }
    else if json.bool(document) == nil { msg.forward("missing") }
    else { msg.drop() }
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& program = *owner.p;
    REQUIRE_EQ(program.config.route_count, 4u);
    const auto branches = program.config.routes[0].ws_frame_handler;
    const auto json = program.config.routes[1].ws_frame_handler;
    const auto close = program.config.routes[2].ws_frame_handler;
    const auto optional = program.config.routes[3].ws_frame_handler;
    REQUIRE(branches);
    REQUIRE(json);
    REQUIRE(close);
    REQUIRE(optional);
    REQUIRE_EQ(program.config.routes[0].ws_forward_text_count, 2u);
    const Str payloads[] = {{"\0\xff", 2}, {"\xff\0", 2}, {"", 0}, {"ok", 2}};
    for (bool client : {false, true}) {
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
            const auto action = branches(nullptr,
                                         WsOpcode::Binary,
                                         reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                                         payloads[i.index()].len.value(),
                                         client);
            CHECK(action == (i.to<unsigned>() == 0 ? WsFrameAction::ForwardTextPolicy1
                             : client              ? WsFrameAction::Drop
                                                   : WsFrameAction::Close));
        }
        const char* text = "hello";
        CHECK(branches(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(text), 5, client) ==
              (client ? WsFrameAction::Drop : WsFrameAction::ForwardTextPolicy0));
        const char* documents[] = {
            "{\"name\":\"ok\"}", "{\"name\":\"deny\"}", "{}", "{\"name\":false}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
            const auto action =
                json(nullptr,
                     WsOpcode::Text,
                     reinterpret_cast<const u8*>(documents[i.index()]),
                     ::rut::test::checked_test_integer<unsigned>(strlen(documents[i.index()])),
                     client);
            CHECK(action == (i.to<unsigned>() == 0 || (i.to<unsigned>() == 1 && !client)
                                 ? WsFrameAction::ForwardText
                             : i.to<unsigned>() == 1 ? WsFrameAction::Drop
                             : i.to<unsigned>() == 2 ? WsFrameAction::ClosePolicy1
                             : i.to<unsigned>() == 3 ? WsFrameAction::ClosePolicy2
                                                     : WsFrameAction::ClosePolicy0));
        }
        CHECK(close(nullptr, WsOpcode::Binary, nullptr, 0, client) ==
              (client ? WsFrameAction::ClosePolicy0 : WsFrameAction::Close));
        const char* values[] = {"false", "true", "null", "0", "{}", "[]"};
        for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
            CHECK(optional(nullptr,
                           WsOpcode::Text,
                           reinterpret_cast<const u8*>(values[i.index()]),
                           ::rut::test::checked_test_integer<unsigned>(strlen(values[i.index()])),
                           client) == (i.to<unsigned>() == 0 ? WsFrameAction::ForwardTextPolicy0
                                       : i.to<unsigned>() == 1
                                           ? WsFrameAction::ForwardTextPolicy1
                                           : WsFrameAction::ForwardTextPolicy2));
    }
    REQUIRE_EQ(program.config.routes[2].ws_close_policy_count, 1u);
    CHECK_EQ(program.config.routes[2].ws_close_policies[0].code, 1000u);
    CHECK_EQ(program.config.routes[2].ws_close_code, 1008u);
}

TEST(native_program, websocket_callback_scope_survives_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func identity<T>(_ value: T) -> T => value
func same<T: Eq>(_ left: T, _ right: T) -> bool => left == right
func payloadSize(_ bytes: Bytes) -> i32 => bytes.count
route GET "/bytes" {
    let required: i32 = 2
    return websocket(backend) { msg in
        let alias: WebSocketMessage = identity(msg)
        let bytes: Bytes = alias.payload
        let marker: Bytes = b"\x00\xff"
        let permitted: bool = payloadSize(bytes) == required && same(bytes, marker)
        let client = alias.direction == WebSocketDirection.clientToUpstream
        guard !client || permitted else { alias.drop() }
        alias.forward()
    }
}
route GET "/json" { return websocket(backend) { event in
    let copy = identity(event)
    let text: str = copy.text
    guard let document = json.parse(text) else { copy.close(1007, "invalid JSON") }
    let client = copy.fromClient
    guard let field = json.get(document, "/name") else { copy.drop() }
    guard let name = json.string(field) else { copy.drop() }
    guard !client || name == "ok" else { copy.drop() }
    copy.forward("[" + text + "]")
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 2u);
    const auto binary = owner.p->config.routes[0].ws_frame_handler;
    const auto json = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(binary);
    REQUIRE(json);
    const Str payloads[] = {{"\0\xff", 2}, {"\xff\0", 2}, {"", 0}};
    for (bool client : {true, false}) {
        for (const auto i : ::safecpp::checked_index_range<3>::constant<3>())
            CHECK(binary(nullptr,
                         WsOpcode::Binary,
                         reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                         payloads[i.index()].len.value(),
                         client) == (!client || i.to<unsigned>() == 0 ? WsFrameAction::Forward
                                                                      : WsFrameAction::Drop));
        const char* documents[] = {"{\"name\":\"ok\"}", "{\"name\":\"no\"}", "{}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
            CHECK(json(nullptr,
                       WsOpcode::Text,
                       reinterpret_cast<const u8*>(documents[i.index()]),
                       ::rut::test::checked_test_integer<unsigned>(strlen(documents[i.index()])),
                       client) == (i.to<unsigned>() == 3 ? WsFrameAction::ClosePolicy0
                                   : (i.to<unsigned>() == 0 || (i.to<unsigned>() == 1 && !client))
                                       ? WsFrameAction::ForwardText
                                       : WsFrameAction::Drop));
    }
}

TEST(native_program, websocket_payload_bytes_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(upstream backend at "127.0.0.1:9999"
func same<T: Eq>(_ a: T, _ b: T) -> bool => a == b
func allowed(_ bytes: Bytes) -> bool =>
    !bytes.isEmpty && bytes.count == 2 && same(bytes, b"\x00\xff")
func choose(_ path: str) -> Bytes {
    if path == "/yes" { b"\x00\xff" } else { b"" }
}
route GET "/http" {
    let bytes = choose(req.path)
    guard allowed(bytes) else { return 403 }
    return 200
}
route POST "/body" {
    guard allowed(req.bodyBytes) else { return 403 }
    return 200
}
route GET "/ws" { return websocket(backend) { message in
    guard allowed(message.payload) else { message.drop() }
    message.forward()
} })rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 3u);
    const auto http = owner.p->config.routes[0].fn;
    REQUIRE(http);
    const char* requests[] = {"GET /yes HTTP/1.1\r\nHost: test\r\n\r\n",
                              "GET /no HTTP/1.1\r\nHost: test\r\n\r\n"};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        const auto result = jit::HandlerResult::unpack(
            http(nullptr,
                 nullptr,
                 reinterpret_cast<const u8*>(requests[i.index()]),
                 ::rut::test::checked_test_integer<unsigned>(strlen(requests[i.index()])),
                 nullptr));
        CHECK_EQ(result.status_code, i.to<unsigned>() == 0 ? 200u : 403u);
    }
    REQUIRE(owner.p->config.routes[1].needs_req_body);
    const auto body = owner.p->config.routes[1].fn;
    REQUIRE(body);
    const char body_request[] =
        "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n\0\xff";
    auto body_result = jit::HandlerResult::unpack(body(nullptr,
                                                       nullptr,
                                                       reinterpret_cast<const u8*>(body_request),
                                                       sizeof(body_request) - 1,
                                                       nullptr));
    CHECK_EQ(body_result.status_code, 200u);
    const auto handler = owner.p->config.routes[2].ws_frame_handler;
    REQUIRE(handler);
    const Str payloads[] = {{"\0\xff", 2}, {"\xff\0", 2}, {"", 0}};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>())
        CHECK(handler(nullptr,
                      WsOpcode::Binary,
                      reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                      payloads[i.index()].len.value(),
                      true) ==
              (i.to<unsigned>() == 0 ? WsFrameAction::Forward : WsFrameAction::Drop));
}

TEST(native_program, bytes_subscripts_preserve_octets_bounds_and_native_lifetimes) {
    for (u8 optimization : {0, 2}) {
        Source source;
        REQUIRE(source.append(R"rut(
func byteOrMissing(_ bytes: Bytes, _ index: i32) -> i32 => bytes[index].or(-1)
func marker() -> Bytes => b"\x00\xff\x80"
route POST "/body" {
    let bytes = req.bodyBytes
    guard let first = bytes[0] else { return 400 }
    guard let last = bytes[bytes.count - 1] else { return 400 }
    guard first == 0 && last == 255 else { return 403 }
    guard bytes[-1] == nil && bytes[bytes.count] == nil else { return 500 }
    guard byteOrMissing(bytes, 2147483647) == -1 else { return 500 }
    return 204
}
route GET "/literal" {
    guard let high = marker()[1] else { return 500 }
    guard high == 255 && marker()[2].or(-1) == 128 else { return 500 }
    guard b"\x00"[0].or(-1) == 0 && b""[0] == nil else { return 500 }
    guard (b"\x00\xff")[1].or(-1) == 255 else { return 500 }
    return 204
}
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let value = message.payload[0] else { message.drop() }
    guard value == 255 && message.payload[-1] == nil else { message.drop() }
    message.forward()
} }
)rut"));
        Program owner;
        REQUIRE(owner.p);
        REQUIRE(load(source, *owner.p, optimization));
        REQUIRE_EQ(unlink(source.path), 0);
        REQUIRE_EQ(owner.p->config.route_count, 3u);
        const auto& body = owner.p->config.routes[0];
        CHECK(body.needs_req_body);
        std::string request = "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n";
        request.append("\0\xff", 2);
        CHECK_EQ(invoke(body, request).status_code, 204u);
        request.back() = static_cast<char>(0x80);
        CHECK_EQ(invoke(body, request).status_code, 403u);
        CHECK_EQ(invoke(body, "POST /body HTTP/1.1\r\nHost: test\r\n\r\n").status_code, 400u);
        CHECK_EQ(invoke(owner.p->config.routes[1], "GET /literal HTTP/1.1\r\nHost: test\r\n\r\n")
                     .status_code,
                 204u);
        const auto handler = owner.p->config.routes[2].ws_frame_handler;
        REQUIRE(handler);
        const Str payloads[] = {{"\xff", 1}, {"\0", 1}, {nullptr, 0}};
        for (const auto i : ::safecpp::checked_index_range<3>::constant<3>())
            CHECK(handler(nullptr,
                          WsOpcode::Binary,
                          reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                          payloads[i.index()].len.value(),
                          true) ==
                  (i.to<unsigned>() == 0 ? WsFrameAction::Forward : WsFrameAction::Drop));
    }
}

TEST(native_program, bytes_fields_extract_protocol_values_and_preserve_binary_payloads) {
    for (u8 optimization : {0, 2}) {
        Source source;
        REQUIRE(source.append(R"rut(
func numberField(_ bytes: Bytes) -> Bytes {
    guard let end = bytes.find(b"\r\n") else { nil }
    bytes.slice(1, end)
}
route POST "/number" {
    guard let field = numberField(req.bodyBytes) else { return 400 }
    guard let number = parseInt(field) else { return 400 }
    guard number == 123 else { return 422 }
    guard b"abc".find(b"", 3).or(-1) == 3 else { return 500 }
    guard b"abc".find(b"c", 2).or(-1) == 2 else { return 500 }
    return 204
}
route GET "/bounds" {
    guard b"abc".find(b"", -1) == nil else { return 500 }
    guard let empty = b"".slice(0, 0) else { return 500 }
    guard empty.isEmpty else { return 500 }
    guard b"abc".slice(2, 1) == nil else { return 500 }
    guard b"abc".slice(-1, 1) == nil else { return 500 }
    guard b"abc".slice(0, 2147483647) == nil else { return 500 }
    return 204
}
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let end = message.payload.find(b"\x00") else { message.drop() }
    guard let field = message.payload.slice(0, end) else { message.drop() }
    guard field == b"\xff" else { message.drop() }
    message.forward()
} }
)rut"));
        Program owner;
        REQUIRE(owner.p);
        REQUIRE(load(source, *owner.p, optimization));
        REQUIRE_EQ(unlink(source.path), 0);
        REQUIRE_EQ(owner.p->config.route_count, 3u);
        const auto& route = owner.p->config.routes[0];
        CHECK_EQ(invoke(route,
                        "POST /number HTTP/1.1\r\nHost: test\r\nContent-Length: 6\r\n\r\n$123\r\n")
                     .status_code,
                 204u);
        CHECK_EQ(invoke(route,
                        "POST /number HTTP/1.1\r\nHost: test\r\nContent-Length: 6\r\n\r\n$12x\r\n")
                     .status_code,
                 400u);
        CHECK_EQ(invoke(owner.p->config.routes[1], "GET /bounds HTTP/1.1\r\nHost: test\r\n\r\n")
                     .status_code,
                 204u);
        const auto handler = owner.p->config.routes[2].ws_frame_handler;
        REQUIRE(handler);
        const Str payloads[] = {{"\xff\0", 2}, {"\xff", 1}, {"\0", 1}, {nullptr, 0}};
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
            CHECK(handler(nullptr,
                          WsOpcode::Binary,
                          reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                          payloads[i.index()].len.value(),
                          true) ==
                  (i.to<unsigned>() == 0 ? WsFrameAction::Forward : WsFrameAction::Drop));
    }
}

TEST(native_program, decimal_integer_parsing_survives_source_removal_and_handles_websockets) {
    Source source;
    REQUIRE(source.append(R"rut(
func decode(_ bytes: Bytes) { parseInt64(bytes) }
func first(_ value: i32, _ ignored: i32) -> i32 { value }
route POST "/body" {
    guard let number = decode(req.bodyBytes) else { return 400 }
    guard number == -9223372036854775808 else { return 422 }
    guard parseInt("2147483648") == nil else { return 500 }
    guard parseInt64("9223372036854775808") == nil else { return 500 }
    guard first(parseInt("+42").or(0), parseInt("bad").or(1)) == 42 else { return 500 }
    return 204
}
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let number = parseInt(message.payload) else { message.drop() }
    guard number == -2147483648 else { message.drop() }
    message.forward()
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    CHECK_EQ(
        invoke(
            owner.p->config.routes[0],
            "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 20\r\n\r\n-9223372036854775808")
            .status_code,
        204u);
    CHECK_EQ(
        invoke(
            owner.p->config.routes[0],
            "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 20\r\n\r\n-9223372036854775809")
            .status_code,
        400u);
    const auto handler = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(handler);
    const auto* number = reinterpret_cast<const u8*>("-2147483648");
    CHECK(handler(nullptr, WsOpcode::Text, number, 11, true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, number, 11, true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("2147483648"), 10, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Binary, nullptr, 0, true) == WsFrameAction::Drop);
}

TEST(native_program, builtin_bytes_integer_reads_work_in_helpers_and_websocket_callbacks) {
    Source source;
    REQUIRE(source.append(R"rut(
func decode(_ bytes: Bytes, _ offset: i32) { bytes.readU32BE(offset) }
route POST "/body" {
    guard let value = decode(req.bodyBytes, 1) else { return 400 }
    guard value == 4294967295 else { return 422 }
    guard req.bodyBytes.readI64BE(0) == nil else { return 500 }
    return 204
}
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let value = message.payload.readI64LE(0) else { message.drop() }
    guard value == i64(-1) else { message.drop() }
    message.forward()
} }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    std::string request = "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\n";
    request.append("\0\xff\xff\xff\xff", 5);
    CHECK_EQ(invoke(owner.p->config.routes[0], request).status_code, 204u);
    CHECK_EQ(
        invoke(owner.p->config.routes[0], "POST /body HTTP/1.1\r\nHost: test\r\n\r\n").status_code,
        400u);
    const auto handler = owner.p->config.routes[1].ws_frame_handler;
    REQUIRE(handler);
    const char payload[] = "\xff\xff\xff\xff\xff\xff\xff\xff";
    CHECK(handler(nullptr, WsOpcode::Binary, reinterpret_cast<const u8*>(payload), 8, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, reinterpret_cast<const u8*>(payload), 7, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Binary, nullptr, 0, true) == WsFrameAction::Drop);
}

TEST(native_program, websocket_message_type_guards_survive_compiler_exit) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in\n"
                      "guard !message.fromClient || (message.isText && message.text == \"ok\") "
                      "else { message.drop() }\nmessage.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto handler = owner.p->config.routes[0].ws_frame_handler;
    REQUIRE(handler != nullptr);
    const bool flags[] = {false, true};
    const WsOpcode opcodes[] = {WsOpcode::Text, WsOpcode::Binary};
    for (bool client : flags) {
        for (WsOpcode op : opcodes) {
            for (bool matches : flags) {
                const auto* payload = reinterpret_cast<const u8*>(matches ? "ok" : "no");
                const bool pass = !client || (op == WsOpcode::Text && matches);
                CHECK(handler(nullptr, op, payload, 2, client) ==
                      (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
    }
}

TEST(native_program, websocket_regex_handler_survives_compiler_exit) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in\n"
                      "guard !message.text.matches(re\".*badword.*\") else { message.drop() }\n"
                      "message.forward() } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    WsMessageHandlerFn handler = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < owner.p->config.route_count; ++i)
        if (owner.p->config.routes[i.index()].ws_terminate)
            handler = owner.p->config.routes[i.index()].ws_frame_handler;
    REQUIRE(handler);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("badword"), 7, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("good"), 4, true) ==
          WsFrameAction::Forward);
}
#endif

TEST(native_program, forward_policies_and_deferred_preflight_survive_relocation) {
    const char* fixtures[] = {kDeferredPreflightSource, kFramingSelectionPreflightSource};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        Source source;
        REQUIRE(source.append(fixtures[i.index()]));
        Program owner;
        REQUIRE(owner.p);
        REQUIRE(load(source, *owner.p));
        unlink(source.path);
        auto& c = owner.p->config;
        REQUIRE_EQ(c.route_count, 1u);
        CHECK(c.routes[0].forward_preflight_mode ==
              (i.to<unsigned>() == 0 ? ForwardPreflightMode::AfterCanonicalSelection
                                     : ForwardPreflightMode::AfterRequestFramingSelection));
        REQUIRE_EQ(c.policy_bundle_count, 1u);
        CHECK_EQ(c.policy_bundles[0].response_read_timeout_seconds, 1u);
        CHECK(c.response_policies[0].server.eq(lit_str("rut")));
        CHECK(c.failure_policies[0].body.eq(lit_str("bad")));
        CHECK(c.failure_policies[1].body.eq(lit_str("slow")));
        auto result = invoke(
            c.routes[0],
            i.to<unsigned>() == 0 ? "GET /old HTTP/1.1\r\n\r\n" : "HEAD /one HTTP/1.1\r\n\r\n");
        CHECK(result.action == (i.to<unsigned>() == 0 ? jit::HandlerAction::Redirect
                                                      : jit::HandlerAction::ForwardBundle));
        if (i.to<unsigned>() == 0) {
            REQUIRE_EQ(c.redirect_policy_count, 1u);
            CHECK(c.redirect_policies[0].target_path.eq(lit_str("/new")));
            CHECK(c.redirect_policies[0].body.eq(lit_str("fixed")));
        }
    }
}

TEST(native_program, exact_response_metadata_and_imported_constants_are_owned) {
    Source imported;
    REQUIRE(imported.append("func tag() -> str => \"/imported\"\n"));
    Source source;
    char text[2048];
    snprintf(
        text,
        sizeof(text),
        "import \"%s\"\n"
        "route GET \"/\" { guard req.path == tag() else { return 403 } return 202 }\n"
        "route exact GET \"/empty\" { return local_response({ version: .http11, "
        "status: 204, reason: \"No Content\", server: \"nginx/1.29.7\", date: .current, "
        "content_type: \"\", connection: .request, head_mode: .suppressBody, body: b\"\" }) }\n",
        imported.path);
    REQUIRE(source.append(text));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    unlink(source.path);
    unlink(imported.path);
    auto& c = owner.p->config;
    REQUIRE_EQ(c.route_count, 1u);
    CHECK_EQ(invoke(c.routes[0], "GET /imported HTTP/1.1\r\n\r\n").status_code, 202u);
    REQUIRE_EQ(c.strict_local_response_policy_count, 1u);
    REQUIRE_EQ(c.exact_strict_local_response_binding_count, 1u);
    CHECK(c.strict_local_response_table_is_valid());
    CHECK(c.strict_local_response_policies[0].reason.eq(lit_str("No Content")));
    CHECK(c.strict_local_response_policies[0].server.eq(lit_str("nginx/1.29.7")));
}

TEST(native_program, serving_loader_does_not_map_llvm) {
#ifdef __linux__
    FILE* maps = fopen("/proc/self/maps", "r");
    REQUIRE(maps);
    char line[8192];
    bool llvm = false;
    while (fgets(line, sizeof(line), maps)) llvm |= strstr(line, "libLLVM") != nullptr;
    fclose(maps);
    CHECK_FALSE(llvm);
#endif
}

TEST(native_program, preserves_sigchld_disposition) {
    Source source;
    REQUIRE(source.append("route GET \"/\" { return 200 }\n"));
    Source bad;
    REQUIRE(bad.append("route GET \"/\" { broken\n"));
    void (*const dispositions[])(int) = {
        SIG_IGN,
#ifdef SA_NOCLDWAIT
        SIG_DFL,
#endif
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < sizeof(dispositions) / sizeof(dispositions[0]);
         ++i) {
        SigchldRestore restore;
        REQUIRE(restore.active);
        struct sigaction requested{};
        requested.sa_handler = dispositions[i.index()];
        sigemptyset(&requested.sa_mask);
        sigaddset(&requested.sa_mask, SIGUSR1);
#ifdef SA_NOCLDWAIT
        if (i.to<unsigned>() == 1) requested.sa_flags = SA_NOCLDWAIT;
#endif
        REQUIRE_EQ(sigaction(SIGCHLD, &requested, nullptr), 0);
        struct sigaction baseline{};
        REQUIRE_EQ(sigaction(SIGCHLD, nullptr, &baseline), 0);
        Program owner;
        REQUIRE(owner.p);
        char error[512];
        REQUIRE(load_native_program(source.path, *owner.p, error, sizeof(error)));
        struct sigaction observed{};
        REQUIRE_EQ(sigaction(SIGCHLD, nullptr, &observed), 0);
        CHECK_EQ(observed.sa_handler, baseline.sa_handler);
        CHECK_EQ(observed.sa_flags, baseline.sa_flags);
        CHECK_EQ(sigismember(&observed.sa_mask, SIGUSR1), sigismember(&baseline.sa_mask, SIGUSR1));
        owner.p->destroy();
        CHECK_FALSE(load_native_program(bad.path, *owner.p, error, sizeof(error)));
        REQUIRE_EQ(sigaction(SIGCHLD, nullptr, &observed), 0);
        CHECK_EQ(observed.sa_handler, baseline.sa_handler);
        CHECK_EQ(observed.sa_flags, baseline.sa_flags);
        CHECK_EQ(sigismember(&observed.sa_mask, SIGUSR1), sigismember(&baseline.sa_mask, SIGUSR1));
    }
}
#if RUT_ENABLE_EBPF
TEST(native_program, ebpf_body_plan_survives_compiler_exit_and_is_validated) {
    Source source;
    REQUIRE(source.append(
        "upstream b at \"127.0.0.1:9999\"\n"
        "route GET \"/plain\" { return forward(b, load_balance: .roundRobin) }\n"
        "route GET \"/headers\" { return forward(b, load_balance: .roundRobin, request_policy: { "
        "version: .http11, "
        "host: .upstream, connection: .omit, strip_headers: [.connection, .keepAlive, .te, "
        ".expect, .upgrade] }) }\n"
        "route GET \"/static\" { return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    char error[512];
    REQUIRE(load_native_program(source.path, *owner.p, error, sizeof(error), 2, true));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE(owner.p->has_ebpf_plan);
    auto& plan = owner.p->ebpf_plan;
    CHECK_EQ(plan.route_count, 3u);
    CHECK_EQ(plan.candidate_count, 2u);
    CHECK_EQ(plan.routes[0].decision, ebpf::Decision::BodyCandidate);
    CHECK_EQ(plan.routes[1].request_policy_id, 1u);
    CHECK_EQ(plan.routes[2].reason, ebpf::Reason::NotForward);
    CHECK(validate_ebpf_plan(plan, owner.p->config));
    owner.p->config.upstreams[0].http2 = true;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    owner.p->config.upstreams[0].http2 = false;
    CHECK(validate_ebpf_plan(plan, owner.p->config));
    // Relocation placeholders must remain zero until an actual kernel load.
    plan.bytecode.verdict[ebpf::kSocketMapRelocation].immediate = 99;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    plan.bytecode.verdict[ebpf::kSocketMapRelocation].immediate = 0;
    plan.handoff.verdict[plan.handoff.verdict_ring_map].immediate = 99;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    plan.handoff.verdict[plan.handoff.verdict_ring_map].immediate = 0;
    plan.routes[0].upstream_id = 99;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    plan.routes[0].upstream_id = 0;
    plan.routes[0].request_policy_id = 99;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    plan.routes[0].request_policy_id = 0;
    plan.candidate_count = 0;
    CHECK_FALSE(validate_ebpf_plan(plan, owner.p->config));
    owner.p->destroy();
    CHECK_FALSE(owner.p->has_ebpf_plan);
    CHECK_EQ(owner.p->ebpf_plan.route_count, 0u);
}
#endif

TEST(native_program, constant_time_equal_is_available_after_compiler_exit) {
    const u8 levels[] = {0, 3};
    for (u8 opt : levels) {
        Source source;
        REQUIRE(source.append(
            "route GET \"/\" { guard let value = req.header(\"X-Key\") else { return 401 } "
            "guard constantTimeEqual(value, \"native-secret\") else { return 403 } return 200 "
            "}\n"));
        Program owner;
        REQUIRE(owner.p);
        REQUIRE(load(source, *owner.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        REQUIRE_EQ(owner.p->config.route_count, 1u);
        const auto& route = owner.p->config.routes[0];
        CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\nX-Key: native-secret\r\n\r\n").status_code, 200);
        CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\nX-Key: Native-secret\r\n\r\n").status_code, 403);
        CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\nX-Key: native-secreT\r\n\r\n").status_code, 403);
        CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\nX-Key: native-secret-long\r\n\r\n").status_code,
                 403);
        CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\n\r\n").status_code, 401);
    }
}

TEST(native_program, uuid_is_available_after_compiler_exit_with_request_arena) {
    Source source;
    REQUIRE(source.append(
        "route GET \"/\" { let pending = uuid() guard let id = pending else { return 503 } "
        "guard id == id else { return 500 } return 200 }\n"
        "route GET \"/two\" { let first = uuid() let second = uuid() guard let a = first else { "
        "return 503 } "
        "guard let b = second else { return 503 } "
        "guard a == a && b == b else { return 500 } return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p, 3));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\n\r\n").status_code, 503u);
    SlicePool pool;
    REQUIRE(pool.init(2));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const char req[] = "GET / HTTP/1.1\r\n\r\n";
    auto result = jit::HandlerResult::unpack(
        route.fn(nullptr, &ctx, reinterpret_cast<const u8*>(req), sizeof(req) - 1, &arena));
    CHECK_EQ(result.status_code, 200u);
    CHECK_EQ(arena.space_used(), 40u);
    REQUIRE_EQ(owner.p->config.route_count, 2u);
    result = jit::HandlerResult::unpack(owner.p->config.routes[1].fn(
        nullptr, &ctx, reinterpret_cast<const u8*>(req), sizeof(req) - 1, &arena));
    CHECK_EQ(result.status_code, 200u);
    CHECK_EQ(arena.space_used(), 120u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, hmac_uses_c_crypto_after_compiler_exit) {
    Source source;
    REQUIRE(
        source.append("import Crypto\n"
                      "route GET \"/\" { "
                      "guard Crypto.hmacSha256Valid(\"abc\", \"key\", "
                      "req.uniqueHeader(\"X-Signature\").or(\"\"), "
                      "\"sha256=\") else { return 401 } return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    CHECK_EQ(
        invoke(route,
               "GET / HTTP/1.1\r\nX-Signature: "
               "sha256=9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab\r\n\r\n")
            .status_code,
        200u);
    CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\nX-Signature: sha256=wrong\r\n\r\n").status_code,
             401u);
}

TEST(native_program, digest_uses_c_crypto_after_compiler_exit) {
    Source source;
    REQUIRE(source.append(
        "import Crypto\n"
        "route GET \"/\" { guard let digest = Crypto.digestSha256(\"abc\") else { return 503 } "
        "guard digest == \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\" "
        "else { return 500 } return 200 }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p, 3));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];
    CHECK_EQ(invoke(route, "GET / HTTP/1.1\r\n\r\n").status_code, 503u);
    SlicePool pool;
    REQUIRE(pool.init(24));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    jit::HandlerCtx ctx{};
    const char req[] = "GET / HTTP/1.1\r\n\r\n";
    const auto result = jit::HandlerResult::unpack(
        route.fn(nullptr, &ctx, reinterpret_cast<const u8*>(req), sizeof(req) - 1, &arena));
    CHECK_EQ(result.status_code, 200u);
    CHECK(arena.space_used() >= 64u);
    arena.destroy();
    REQUIRE(arena.init(&pool));
    char* preserved = nullptr;
    for (const auto i : ::safecpp::checked_index_range<16>::constant<16>()) {
        auto* bytes = static_cast<char*>(arena.alloc(16000));
        REQUIRE(bytes);
        if (i.to<unsigned>() == 0) {
            preserved = bytes;
            preserved[0] = 'x';
        }
    }
    REQUIRE(arena.alloc(6104));
    const auto exhausted = jit::HandlerResult::unpack(
        route.fn(nullptr, &ctx, reinterpret_cast<const u8*>(req), sizeof(req) - 1, &arena));
    CHECK_EQ(exhausted.status_code, 503u);
    CHECK_EQ(preserved[0], 'x');
    arena.destroy();
    pool.destroy();
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(native_program, forward_load_balance_survives_relocation_without_live_gauges) {
    Source source;
    REQUIRE(source.append(
        "upstream api at \"127.0.0.1:9001\"\n"
        "route GET \"/rr\" { return forward(api, load_balance: .roundRobin) }\n"
        "route GET \"/least\" { return forward(api, load_balance: .leastRequests) }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    ConnectionBase conn;
    conn.reset();
    jit::HandlerCtx ctx{};
    auto& cfg = owner.p->config;
    REQUIRE_EQ(cfg.route_count, 2u);
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        const auto result =
            jit::HandlerResult::unpack(cfg.routes[i.index()].fn(&conn, &ctx, nullptr, 0, nullptr));
        CHECK_EQ(result.action, jit::HandlerAction::Forward);
        CHECK_EQ(conn.forward_load_balance.site, test::checked_test_sum(i.to<unsigned>(), 1));
        CHECK_EQ(conn.forward_load_balance.policy,
                 i.to<unsigned>() == 0 ? LoadBalancePolicy::RoundRobin
                                       : LoadBalancePolicy::LeastRequests);
        CHECK_EQ(cfg.backend_selection[0].active[0][0], 0u);
        CHECK_EQ(cfg.backend_selection[0].cursor[i.index()], 0u);
    }
}

TEST(native_program, rs256_policy_survives_compiler_exit_source_removal_and_shard_activation) {
    test::Rs256Fixture fixture;
    REQUIRE(fixture.init());
    char source_bytes[8192];
    json::Writer source_text{source_bytes, sizeof(source_bytes) - 1};
    source_text.text(lit_str(R"rut(import Crypto
route GET "/" {
    guard let claims = Crypto.jwtRs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote(fixture.policy, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    guard jwtHasScope(claims, "read") else { return 403 }
    guard jwtHasGroup(claims, "read") else { return 403 }
    return 200
}
)rut"));
    char revoked_bytes[8192];
    json::Writer revoked{revoked_bytes};
    revoked.text(
        {fixture.policy.ptr, ::rut::test::checked_test_difference(fixture.policy.len.value(), 1)});
    revoked.text(lit_str(R"(,"revokedJtis":["revoked"],"issuedAfter":50})"));
    REQUIRE(revoked.ok);
    source_text.text(lit_str(R"rut(route GET "/revocation" {
    guard let claims = Crypto.jwtRs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote({revoked_bytes, revoked.len}, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    return 200
}
)rut"));
    char typed_bytes[8192];
    json::Writer typed{typed_bytes};
    typed.text(
        {fixture.policy.ptr, ::rut::test::checked_test_difference(fixture.policy.len.value(), 1)});
    typed.text(lit_str(R"(,"requiredType":"at+jwt"})"));
    REQUIRE(typed.ok);
    source_text.text(lit_str(R"rut(route GET "/typed" {
    guard let claims = Crypto.jwtRs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote({typed_bytes, typed.len}, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    return 200
}
)rut"));
    REQUIRE(source_text.ok);
    source_bytes[source_text.len] = '\0';
    Source source;
    REQUIRE(source.append(source_bytes));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& config = owner.p->config;
    REQUIRE_EQ(config.rs256_configuration_count, 3u);
    REQUIRE(config.rs256);
    auto* connection = owner.arena.alloc_t<ConnectionBase>();
    REQUIRE(connection);
    connection->request_config.set_borrowed(&config);
    connection->shard_id = 2;
    SlicePool pool;
    REQUIRE(pool.init(32));
    connection->json_arena.backend.pool = &pool;
    char token[4096];
    const auto member_claims = lit_str(
        R"({"sub":"alice","iss":"issuer","aud":"gateway","exp":4102444800,"scope":"read write","groups":["read","admin"]})");
    Str signed_token = fixture.sign(test::Rs256Fixture::header, member_claims, token);
    REQUIRE(signed_token.len.value());
    auto run = [&](u32 route = 0) {
        range_int<1, __int128_t{sizeof(token)} + 1> token_length;
        if (!token_length.try_set(signed_token.len.value())) return u16{0};
        const i32 token_precision = token_length.to<i32>();
        char request[8192];
        const int count =
            snprintf(request,
                     sizeof(request),
                     "GET / HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer %.*s\r\n\r\n",
                     token_precision,
                     signed_token.ptr);
        jit::HandlerCtx context{};
        connection->json_arena.reset();
        const auto result =
            jit::HandlerResult::unpack(config.routes[route].fn(connection,
                                                               &context,
                                                               reinterpret_cast<const u8*>(request),
                                                               static_cast<u32>(count),
                                                               nullptr));
        return result.status_code;
    };
    CHECK_EQ(run(), 401u);
    REQUIRE(config.activate_rs256(2));
    CHECK_EQ(run(), 200u);
    token[::rut::test::checked_test_difference(signed_token.len.value(), 4)] =
        token[::rut::test::checked_test_difference(signed_token.len.value(), 4)] == 'a' ? 'b' : 'a';
    CHECK_EQ(run(), 401u);
    signed_token = fixture.sign(test::Rs256Fixture::header, member_claims, token);
    CHECK_EQ(run(), 200u);
    const auto nonmember_claims = lit_str(
        R"({"sub":"alice","iss":"issuer","aud":"gateway","exp":4102444800,"scope":"read write","groups":["admin"]})");
    signed_token = fixture.sign(test::Rs256Fixture::header, nonmember_claims, token);
    CHECK_EQ(run(), 403u);
    const Str extras[] = {
        lit_str(R"(,"jti":"live","iat":51)"),
        lit_str(R"(,"jti":"revoked","iat":51)"),
        lit_str(R"(,"jti":"live","iat":50)"),
        lit_str(R"(,"jti":"live")"),
        lit_str(R"(,"iat":51)"),
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(extras) / sizeof(extras[0]); ++i) {
        char claims_bytes[1024];
        json::Writer claims{claims_bytes, sizeof(claims_bytes)};
        claims.text({member_claims.ptr,
                     ::rut::test::checked_test_difference(member_claims.len.value(), 1)});
        claims.text(extras[i.index()]);
        claims.put('}');
        REQUIRE(claims.ok);
        signed_token = fixture.sign(test::Rs256Fixture::header, {claims_bytes, claims.len}, token);
        REQUIRE(signed_token.len.value());
        CHECK_EQ(run(), 200u);  // The original policy has no revocation requirements.
        CHECK_EQ(run(1), i.to<unsigned>() == 0 ? 200u : 401u);
    }
    const Str types[] = {
        test::Rs256Fixture::header,
        lit_str(R"({"alg":"RS256","kid":"current","typ":"JWT"})"),
        lit_str(R"({"alg":"RS256","kid":"current","typ":"at+jwt"})"),
        lit_str(R"({"alg":"RS256","kid":"current","t\u0079p":"at\u002bjwt"})"),
    };
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
        signed_token = fixture.sign(types[i.index()], member_claims, token);
        REQUIRE(signed_token.len.value());
        CHECK_EQ(run(), 200u);
        CHECK_EQ(run(2), i.to<unsigned>() >= 2 ? 200u : 401u);
    }
    connection->json_arena.destroy();
    pool.destroy();
}

TEST(native_program, websocket_guard_text_policies_survive_source_removal) {
    Source source;
    REQUIRE(
        source.append("upstream backend at \"127.0.0.1:9999\"\n"
                      "route GET \"/ws\" { return websocket(backend) { message in\n"
                      " guard message.text != \"a\" else { message.forward(\"one\\0\\u{20ac}\") }\n"
                      " guard message.text != \"b\" else { message.forward(\"\") }\n"
                      " guard message.text != \"c\" else { message.forward(\"third\") }\n"
                      " guard message.text != \"d\" else { message.forward(\"fourth\") }\n"
                      " message.forward(\"default\") } }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& route = owner.p->config.routes[0];

    REQUIRE_EQ(route.ws_forward_text_count, 4u);
    const Str texts[] = {{"one\0\xe2\x82\xac", 7}, {}, {"third", 5}, {"fourth", 6}, {"default", 7}};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        WsInspector st;
        st.forward_text = route.ws_forward_text;
        st.max_message_size = route.ws_max_message_size;
        const u8 input[] = {0x82, 1, test::checked_test_sum<u8>('a', i.to<unsigned>())};
        u8 out[128], msg[32];
        i64 used = 0, produced = 0;
        REQUIRE(ws_inspect(st,
                           input,
                           sizeof(input),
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
        CHECK_EQ(used, sizeof(input));
        REQUIRE_EQ(produced, test::checked_test_sum<i64>(2u, texts[i.index()].len.value()));
        CHECK_EQ(out[0], 0x81u);
        if (texts[i.index()].len.value())
            CHECK(memcmp(out + 2, texts[i.index()].ptr, texts[i.index()].len.value()) == 0);
    }
}

TEST(native_program, es256_policy_survives_compiler_exit_source_removal_and_shard_activation) {
    test::Es256Fixture fixture;
    REQUIRE(fixture.init());
    char source_bytes[8192];
    json::Writer source_text{source_bytes, sizeof(source_bytes) - 1};
    source_text.text(lit_str(R"rut(import Crypto
route GET "/" {
    guard let claims = Crypto.jwtEs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote(fixture.policy, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    guard jwtHasScope(claims, "read") else { return 403 }
    guard jwtHasGroup(claims, "read") else { return 403 }
    return 200
}
)rut"));
    char revoked_bytes[8192];
    json::Writer revoked{revoked_bytes};
    revoked.text(
        {fixture.policy.ptr, ::rut::test::checked_test_difference(fixture.policy.len.value(), 1)});
    revoked.text(lit_str(R"(,"revokedJtis":["revoked"],"issuedAfter":50})"));
    REQUIRE(revoked.ok);
    source_text.text(lit_str(R"rut(route GET "/revocation" {
    guard let claims = Crypto.jwtEs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote({revoked_bytes, revoked.len}, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    return 200
}
)rut"));
    char typed_bytes[8192];
    json::Writer typed{typed_bytes};
    typed.text(
        {fixture.policy.ptr, ::rut::test::checked_test_difference(fixture.policy.len.value(), 1)});
    typed.text(lit_str(R"(,"requiredType":"at+jwt"})"));
    REQUIRE(typed.ok);
    source_text.text(lit_str(R"rut(route GET "/typed" {
    guard let claims = Crypto.jwtEs256(bearerToken(req.authorization.or("")).or(""), )rut"));
    REQUIRE(json::quote({typed_bytes, typed.len}, source_text));
    source_text.text(lit_str(R"rut() else { return 401 }
    return 200
}
)rut"));
    REQUIRE(source_text.ok);
    source_bytes[source_text.len] = '\0';
    Source source;
    REQUIRE(source.append(source_bytes));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    auto& config = owner.p->config;
    REQUIRE_EQ(config.es256_configuration_count, 3u);
    REQUIRE(config.es256);
    auto* connection = owner.arena.alloc_t<ConnectionBase>();
    REQUIRE(connection);
    connection->request_config.set_borrowed(&config);
    connection->shard_id = 2;
    SlicePool pool;
    REQUIRE(pool.init(32));
    connection->json_arena.backend.pool = &pool;
    char token[4096];
    const auto member_claims = lit_str(
        R"({"sub":"alice","iss":"issuer","aud":"gateway","exp":4102444800,"scope":"read write","groups":["read","admin"]})");
    Str signed_token = fixture.sign(test::Es256Fixture::header, member_claims, token);
    REQUIRE(signed_token.len.value());
    auto run = [&](u32 route = 0) {
        range_int<1, __int128_t{sizeof(token)} + 1> token_length;
        if (!token_length.try_set(signed_token.len.value())) return u16{0};
        const i32 token_precision = token_length.to<i32>();
        char request[8192];
        const int count =
            snprintf(request,
                     sizeof(request),
                     "GET / HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer %.*s\r\n\r\n",
                     token_precision,
                     signed_token.ptr);
        jit::HandlerCtx context{};
        connection->json_arena.reset();
        const auto result =
            jit::HandlerResult::unpack(config.routes[route].fn(connection,
                                                               &context,
                                                               reinterpret_cast<const u8*>(request),
                                                               static_cast<u32>(count),
                                                               nullptr));
        return result.status_code;
    };
    CHECK_EQ(run(), 401u);
    REQUIRE(config.activate_es256(2));
    CHECK_EQ(run(), 200u);
    token[::rut::test::checked_test_difference(signed_token.len.value(), 4)] =
        token[::rut::test::checked_test_difference(signed_token.len.value(), 4)] == 'a' ? 'b' : 'a';
    CHECK_EQ(run(), 401u);
    signed_token = fixture.sign(test::Es256Fixture::header, member_claims, token);
    CHECK_EQ(run(), 200u);
    const auto nonmember_claims = lit_str(
        R"({"sub":"alice","iss":"issuer","aud":"gateway","exp":4102444800,"scope":"read write","groups":["admin"]})");
    signed_token = fixture.sign(test::Es256Fixture::header, nonmember_claims, token);
    CHECK_EQ(run(), 403u);
    const Str extras[] = {
        lit_str(R"(,"jti":"live","iat":51)"),
        lit_str(R"(,"jti":"revoked","iat":51)"),
        lit_str(R"(,"jti":"live","iat":50)"),
        lit_str(R"(,"jti":"live")"),
        lit_str(R"(,"iat":51)"),
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(extras) / sizeof(extras[0]); ++i) {
        char claims_bytes[1024];
        json::Writer claims{claims_bytes, sizeof(claims_bytes)};
        claims.text({member_claims.ptr,
                     ::rut::test::checked_test_difference(member_claims.len.value(), 1)});
        claims.text(extras[i.index()]);
        claims.put('}');
        REQUIRE(claims.ok);
        signed_token = fixture.sign(test::Es256Fixture::header, {claims_bytes, claims.len}, token);
        REQUIRE(signed_token.len.value());
        CHECK_EQ(run(), 200u);  // The original policy has no revocation requirements.
        CHECK_EQ(run(1), i.to<unsigned>() == 0 ? 200u : 401u);
    }
    const Str types[] = {
        test::Es256Fixture::header,
        lit_str(R"({"alg":"ES256","kid":"current","typ":"JWT"})"),
        lit_str(R"({"alg":"ES256","kid":"current","typ":"at+jwt"})"),
        lit_str(R"({"alg":"ES256","kid":"current","t\u0079p":"at\u002bjwt"})"),
    };
    for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
        signed_token = fixture.sign(types[i.index()], member_claims, token);
        REQUIRE(signed_token.len.value());
        CHECK_EQ(run(), 200u);
        CHECK_EQ(run(2), i.to<unsigned>() >= 2 ? 200u : 401u);
    }
    connection->json_arena.destroy();
    pool.destroy();
}

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_general_expressions_survive_compiler_and_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_general_expressions::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(owner.p->config.route_count, 4u);
    const auto http = owner.p->config.routes[0];
    CHECK_EQ(
        invoke(http, "POST /http HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\n\r\nx").status_code,
        200u);
    CHECK_EQ(invoke(http, "POST /http HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\nxx")
                 .status_code,
             403u);
    const auto handler = owner.p->config.routes[1].ws_frame_handler;
    const auto guards = owner.p->config.routes[2].ws_frame_handler;
    REQUIRE(handler);
    REQUIRE(guards);
    const auto optional = owner.p->config.routes[3].ws_frame_handler;
    REQUIRE(optional);
    const u8 payload[13] = {0, 255};
    for (bool client : {false, true}) {
        for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
            for (u32 len : {0u, 1u, 2u, 5u, 9u, 12u}) {
                const auto expected = len == 12 ? WsFrameAction::Close
                                      : (client && ::safecpp::remainder_const<4>(len) != 1) ||
                                              (opcode == WsOpcode::Text && len == 5)
                                          ? WsFrameAction::Drop
                                          : WsFrameAction::Forward;
                CHECK(handler(nullptr, opcode, payload, len, client) == expected);
                CHECK(optional(nullptr, opcode, payload, len, client) ==
                      (!client || len == 1 ? WsFrameAction::Forward : WsFrameAction::Drop));
                CHECK(guards(nullptr, opcode, payload, len, client) ==
                      (len < 5 ? WsFrameAction::Drop : WsFrameAction::Forward));
            }
        }
    }
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_eager_bindings_survive_source_removal_and_pool_exhaustion) {
    Source source;
    REQUIRE(source.append(test::ws_eager_bindings::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_eager_bindings::check(owner.p->config, _tc);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_dynamic_outputs_survive_source_removal_and_pool_exhaustion) {
    Source source;
    REQUIRE(source.append(test::ws_dynamic_output::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_dynamic_output::check(owner.p->config, _tc);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_hash_bindings_evaluate_once_and_handle_pool_exhaustion) {
    Source source;
    REQUIRE(source.append(test::ws_hash_output::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_hash_output::check(owner.p->config, _tc);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_general_json_values_survive_source_removal_and_pool_exhaustion) {
    Source source;
    REQUIRE(source.append(test::ws_general_json::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_general_json::check(owner.p->config, _tc);
}

TEST(native_program, websocket_general_regex_uses_shared_values_after_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_general_regex::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_general_regex::check(owner.p->config, _tc);
}

TEST(native_program, websocket_helpers_and_arguments_evaluate_reached_producers_once) {
    Source source;
    REQUIRE(source.append(test::ws_helper_lexical::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_helper_lexical::check(owner.p->config, _tc);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_nominal_matches_keep_owned_outputs_and_single_subject_evaluation) {
    Source source;
    REQUIRE(source.append(test::ws_nominal_match::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_nominal_match::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_nominal_match_selector_is_not_elided_or_repeated) {
    Source source;
    REQUIRE(source.append(test::ws_nominal_selector::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_nominal_selector::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_error_values_bind_once_and_recover_after_source_removal) {
    Source source;
    REQUIRE(source.append(test::ws_error_values::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_error_values::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_error_guard_match_preserves_named_cases_and_single_evaluation) {
    Source source;
    REQUIRE(source.append(test::ws_error_guard_match::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_error_guard_match::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_error_scalar_bindings_keep_false_zero_and_absence_distinct) {
    Source source;
    REQUIRE(source.append(test::ws_error_scalars::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_error_scalars::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_connection_context_keeps_owned_metadata_and_helper_types) {
    Source source;
    REQUIRE(source.append(test::ws_connection_context::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    test::ws_connection_context::check(_tc, owner.p->config);
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, websocket_cache_effects_keep_identity_and_clock_across_messages) {
    Source source;
    REQUIRE(source.append(test::ws_cache_context::kSource));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    activate_native_program(*owner.p);
    Source changed_source;
    REQUIRE(changed_source.append(test::ws_cache_context::kReorderedSource));
    Program changed;
    REQUIRE(changed.p);
    REQUIRE(load(changed_source, *changed.p));
    REQUIRE_EQ(unlink(source.path), 0);
    REQUIRE_EQ(unlink(changed_source.path), 0);
    test::ws_cache_context::check(
        _tc, owner.p->config, changed.p->config, [&]() { activate_native_program(*changed.p); });
}
#endif

TEST(native_program, consumer_registry_retirement_preserves_pinned_dispatch) {
    constexpr Str kOld = lit_str(
        R"({"version":1,"consumers":[{"id":"alice","enabled":true,"groups":["staff"]}],"credentials":[{"id":"old","consumerId":"alice","method":"bearer","secret":"old-key","enabled":true},{"id":"current","consumerId":"alice","method":"bearer","secret":"current-key","enabled":true}]})");
    constexpr Str kNew = lit_str(
        R"({"version":1,"consumers":[{"id":"alice","enabled":true,"groups":[]}],"credentials":[{"id":"old","consumerId":"alice","method":"bearer","secret":"old-key","enabled":false},{"id":"current","consumerId":"alice","method":"bearer","secret":"current-key","enabled":true}]})");
    const auto append = [](Source& source, Str snapshot) {
        char quoted[8192];
        json::Writer output{quoted};
        if (!json::quote(snapshot, output)) return false;
        return source.append(
                   "route GET \"/\" { guard let identity = "
                   "consumerAuthenticate(req.authorization.or(\"\"), ") &&
               source.append(quoted, output.len) &&
               source.append(
                   ", \"bearer\") else { return 401 } guard jwtHasGroup(identity, "
                   "\"staff\") else { return 403 } return 204 }\n");
    };
    Source old_source, new_source;
    REQUIRE(old_source.fd >= 0 && new_source.fd >= 0);
    REQUIRE(append(old_source, kOld));
    REQUIRE(append(new_source, kNew));
    Program old_program, new_program;
    REQUIRE(old_program.p && new_program.p);
    REQUIRE(load(old_source, *old_program.p));
    REQUIRE(load(new_source, *new_program.p));
    REQUIRE_EQ(unlink(old_source.path), 0);
    REQUIRE_EQ(unlink(new_source.path), 0);
    SlicePool pool;
    REQUIRE(pool.init(16));
    SliceArena old_arena, new_arena;
    REQUIRE(old_arena.init(&pool));
    REQUIRE(new_arena.init(&pool));
    struct Frame {
        jit::HandlerCtx context{};
        u64 slots[ConnectionBase::kMaxJitHandlerSlots]{};
        Frame() { context.slot_count = ConnectionBase::kMaxJitHandlerSlots; }
    } old_frame, new_frame;
    const char* old_request = "GET / HTTP/1.1\r\nAuthorization: Bearer old-key\r\n\r\n";
    const char* current_request = "GET / HTTP/1.1\r\nAuthorization: Bearer current-key\r\n\r\n";
    const auto call = [](jit::HandlerFn fn, Frame& frame, const char* request, SliceArena& arena) {
        return jit::HandlerResult::unpack(fn(nullptr,
                                             &frame.context,
                                             reinterpret_cast<const u8*>(request),
                                             static_cast<u32>(strlen(request)),
                                             &arena));
    };
    const RouteConfig* active = &old_program.p->config;
    const auto pinned = active->routes[0].fn;
    // A request pins its handler/config before dispatch. Publication affects
    // subsequent dispatches, while the previous program remains a live reader.
    active = &new_program.p->config;
    CHECK_EQ(call(active->routes[0].fn, new_frame, old_request, new_arena).status_code, 401u);
    CHECK_EQ(call(active->routes[0].fn, new_frame, current_request, new_arena).status_code, 403u);
    CHECK_EQ(call(pinned, old_frame, old_request, old_arena).status_code, 204u);
    old_arena.destroy();
    new_arena.destroy();
    pool.destroy();
}

TEST(native_program, mtls_consumer_registry_pins_verified_connection_identity_across_retirement) {
    constexpr Str kOldPin =
        lit_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    constexpr Str kNewPin =
        lit_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    constexpr Str kOld = lit_str(
        R"({"version":1,"consumers":[{"id":"alice","enabled":true,"groups":["staff"]}],"credentials":[{"id":"old-cert","consumerId":"alice","method":"mtls","secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true}]})");
    constexpr Str kNew = lit_str(
        R"({"version":1,"consumers":[{"id":"alice","enabled":true,"groups":[]}],"credentials":[{"id":"old-cert","consumerId":"alice","method":"mtls","secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":false},{"id":"new-cert","consumerId":"alice","method":"mtls","secret":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true}]})");
    const auto kAppend = [](Source& source, Str snapshot) {
        char quoted[8192];
        json::Writer output{quoted};
        if (!json::quote(snapshot, output)) return false;
        return source.append("route GET \"/\" { guard let identity = consumerAuthenticateMtls(") &&
               source.append(quoted, output.len) &&
               source.append(
                   ") else { return 401 } guard jwtHasGroup(identity, \"staff\") "
                   "else { return 403 } return 204 }\n");
    };
    Source old_source, new_source;
    REQUIRE(old_source.fd >= 0 && new_source.fd >= 0);
    REQUIRE(kAppend(old_source, kOld));
    REQUIRE(kAppend(new_source, kNew));
    const Program kOldProgram, kNewProgram;
    REQUIRE(kOldProgram.p && kNewProgram.p);
    REQUIRE(load(old_source, *kOldProgram.p));
    REQUIRE(load(new_source, *kNewProgram.p));
    REQUIRE_EQ(unlink(old_source.path), 0);
    REQUIRE_EQ(unlink(new_source.path), 0);
    ConnectionBase conn{};
    conn.tls_active = true;
    conn.tls_handshake_complete = true;
    conn.tls_client_cert_sha256_valid = true;
    memset(conn.tls_client_cert_sha256, 'a', sizeof(conn.tls_client_cert_sha256));
    SlicePool pool;
    REQUIRE(pool.init(16));
    SliceArena arena;
    REQUIRE(arena.init(&pool));
    struct Frame {
        jit::HandlerCtx context{};
        u64 slots[ConnectionBase::kMaxJitHandlerSlots]{};
        Frame() { context.slot_count = ConnectionBase::kMaxJitHandlerSlots; }
    } old_ctx, new_old_ctx, new_new_ctx, old_again_ctx, new_clear_ctx, new_server_tls_ctx;
    const char* request =
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Client-Cert-Sha256: "
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"
        "X-Consumer-ID: alice\r\n\r\n";
    const auto kCall = [&](jit::HandlerFn handler, Frame& frame) {
        return jit::HandlerResult::unpack(handler(&conn,
                                                  &frame.context,
                                                  reinterpret_cast<const u8*>(request),
                                                  static_cast<u32>(strlen(request)),
                                                  &arena));
    };
    const auto kPinned = kOldProgram.p->config.routes[0].fn;
    CHECK_EQ(kCall(kPinned, old_ctx).status_code, 204u);
    // A reused TLS connection keeps its verified old certificate fingerprint.
    CHECK_EQ(kOldPin.len.value(), sizeof(conn.tls_client_cert_sha256));
    const Str kOldFingerprint{conn.tls_client_cert_sha256, sizeof(conn.tls_client_cert_sha256)};
    CHECK(kOldFingerprint.eq(kOldPin));
    CHECK_EQ(kCall(kNewProgram.p->config.routes[0].fn, new_old_ctx).status_code, 401u);
    memset(conn.tls_client_cert_sha256, 'b', sizeof(conn.tls_client_cert_sha256));
    const Str kNewFingerprint{conn.tls_client_cert_sha256, sizeof(conn.tls_client_cert_sha256)};
    CHECK(kNewFingerprint.eq(kNewPin));
    CHECK_EQ(kCall(kNewProgram.p->config.routes[0].fn, new_new_ctx).status_code, 403u);
    memset(conn.tls_client_cert_sha256, 'a', sizeof(conn.tls_client_cert_sha256));
    CHECK_EQ(kCall(kPinned, old_again_ctx).status_code, 204u);
    conn.tls_active = false;
    conn.tls_handshake_complete = false;
    conn.tls_client_cert_sha256_valid = false;
    CHECK_EQ(kCall(kNewProgram.p->config.routes[0].fn, new_clear_ctx).status_code, 401u);
    conn.tls_active = true;
    conn.tls_handshake_complete = true;
    CHECK_EQ(kCall(kNewProgram.p->config.routes[0].fn, new_server_tls_ctx).status_code, 401u);
    arena.destroy();
    pool.destroy();
}

TEST(native_program, weighted_upstream_metadata_survives_compiler_exit_and_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api { backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1, "127.0.0.1:9003": 0] }
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    owner.p->config.backend_selection[0].active[0][0] = 7;
    owner.p->config.backend_selection[0].weighted_current[0][0] = 2;
    Program replacement;
    REQUIRE(replacement.p);
    REQUIRE(load(source, *replacement.p));
    CHECK_EQ(replacement.p->config.backend_selection[0].active[0][0], 0u);
    CHECK_EQ(replacement.p->config.backend_selection[0].weighted_current[0][0], 0);
    CHECK_EQ(owner.p->config.backend_selection[0].active[0][0], 7u);
    CHECK_EQ(owner.p->config.backend_selection[0].weighted_current[0][0], 2);
    REQUIRE_EQ(unlink(source.path), 0);
    const auto& cfg = owner.p->config;
    REQUIRE_EQ(cfg.upstream_count, 1u);
    REQUIRE_EQ(cfg.upstreams[0].addr_count, 3u);
    CHECK_EQ(cfg.upstreams[0].weights[0], 3u);
    CHECK_EQ(cfg.upstreams[0].weights[1], 1u);
    CHECK_EQ(cfg.upstreams[0].weights[2], 0u);
    CHECK_EQ(cfg.backend_selection[0].weighted_eligible[0], BackendMask::none());
    activate_native_program(*owner.p);
    CHECK_EQ(cfg.upstreams[0].weights[2], 0u);
}

TEST(native_program, active_health_thresholds_survive_native_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    backends: ["127.0.0.1:9001", "127.0.0.1:9002"]
    failover: ["127.0.0.1:9002"]
    minimum_healthy_weight_percent: 50
    connect_attempts: 8
    response_header_timeout: 7s
    response_body_idle_timeout: 6s
    write_timeout: 6s
    health_check: { path: "/healthz", interval: 2s, unhealthy_interval: 7s, host: "Probe.Example:8080", headers: { "X-Probe": "a\"b", "X-Empty": "" }, failure_threshold: 3, success_threshold: 2, require_initial_success: true }
    connect_timeout: 3s
}
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    const auto& config = owner.p->config;
    REQUIRE_EQ(config.upstream_count, 1u);
    const auto& target = config.upstreams[0];
    CHECK_EQ(target.failover_mask, BackendMask{2u});
    CHECK_EQ(target.minimum_healthy_weight_percent, 50u);
    CHECK_EQ(target.connect_attempts, 8u);
    CHECK_EQ(target.connect_timeout_seconds, 3u);
    CHECK_EQ(target.response_header_timeout_seconds, 7u);
    CHECK_EQ(target.response_body_idle_timeout_seconds, 6u);
    CHECK_EQ(target.write_timeout_seconds, 6u);
    CHECK(target.hc_enabled);
    CHECK_EQ(target.hc_interval_ms, 2000u);
    CHECK((Str{target.hc_host, target.hc_host_len}.eq(lit_str("Probe.Example:8080"))));
    REQUIRE_EQ(target.hc_headers.count, 2u);
    CHECK((Str{target.hc_headers.entries[0].name, target.hc_headers.entries[0].name_len}.eq(
        lit_str("X-Probe"))));
    CHECK((Str{target.hc_headers.entries[0].value, target.hc_headers.entries[0].value_len}.eq(
        lit_str("a\"b"))));
    CHECK_EQ(target.hc_headers.entries[1].value_len, 0u);
    CHECK_EQ(target.hc_unhealthy_interval_ms, 7000u);
    CHECK_EQ(target.hc_thresholds.failures, 3u);
    CHECK_EQ(target.hc_thresholds.successes, 2u);
    CHECK(target.hc_require_initial_success);
}

TEST(native_program, active_health_tls_identity_survives_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    host: "127.0.0.1", port: 443
    tls: { ca: "ca.pem", server_name: "business.example" }
    health_check: { path: "/health", interval: 2s, https_sni: "probe.example" }
}
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    const auto& target = owner.p->config.upstreams[0];
    CHECK((Str{target.hc_https_sni, target.hc_https_sni_len}.eq(lit_str("probe.example"))));
    CHECK_EQ(strcmp(target.tls.server_name, "business.example"), 0);
}

TEST(native_program, recovery_only_health_survives_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    backends: ["127.0.0.1:9001"]
    health_check: { path: "/healthz", interval: 0s, unhealthy_interval: 2s }
    passive_health: { tcp_failures: 1, timeouts: 1, http_failures: 1, successes: 1, healthy_statuses: [200], unhealthy_statuses: [500] }
}
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    activate_native_program(*owner.p);
    const auto& target = owner.p->config.upstreams[0];
    CHECK(target.hc_enabled);
    CHECK(target.passive_health.enabled);
    CHECK_EQ(target.hc_interval_ms, 0u);
    CHECK_EQ(target.hc_unhealthy_interval_ms, 2000u);
}

TEST(native_program, consistent_hash_seed_and_key_survive_source_removal) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api at "127.0.0.1:9001"
route GET "/" { return forward(api, load_balance: .consistentHash,
    hash_key: req.header("X-Key").or(""),
    hash_seed: "0123456789abcdef0123456789abcdef") }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    ConnectionBase conn{};
    jit::HandlerCtx ctx{};
    const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Key: tenant-42\r\n\r\n";
    auto result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        &conn, &ctx, reinterpret_cast<const u8*>(request), sizeof(request) - 1, nullptr));
    CHECK_EQ(result.action, jit::HandlerAction::Forward);
    CHECK_EQ(conn.forward_load_balance.policy, LoadBalancePolicy::ConsistentHash);
    CHECK_EQ(conn.forward_load_balance.hash_status, 1u);
    CHECK_EQ(conn.forward_load_balance.hash_digest[0], 0xe9u);
    ctx = {};
    const char empty[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    result = jit::HandlerResult::unpack(owner.p->config.routes[0].fn(
        &conn, &ctx, reinterpret_cast<const u8*>(empty), sizeof(empty) - 1, nullptr));
    CHECK_EQ(result.action, jit::HandlerAction::ReturnStatus);
    CHECK_EQ(result.status_code, 400u);
}

TEST(native_program, passive_health_survives_native_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1]
    minimum_healthy_weight_percent: 25
    passive_health: {
        tcp_failures: 2, timeouts: 3, http_failures: 4, successes: 5,
        healthy_statuses: [200, 204, 302], unhealthy_statuses: [429, 503, 599]
    }
}
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    const auto& policy = owner.p->config.upstreams[0].passive_health;
    CHECK(policy.enabled);
    CHECK(policy.valid());
    CHECK_EQ(policy.tcp_failures, 2u);
    CHECK_EQ(policy.timeouts, 3u);
    CHECK_EQ(policy.http_failures, 4u);
    CHECK_EQ(policy.successes, 5u);
    CHECK(PassiveHealthPolicy::contains(policy.healthy_statuses, 302));
    CHECK_FALSE(PassiveHealthPolicy::contains(policy.healthy_statuses, 503));
    CHECK(PassiveHealthPolicy::contains(policy.unhealthy_statuses, 599));
}

TEST(native_program, active_tcp_health_survives_native_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    host: "127.0.0.1" port: 9001 protocol: .http2
    health_check: { type: .tcp interval: 2s timeout: 3s failure_threshold: 2 success_threshold: 3 }
}
route GET "/" { return 200 }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    const auto& target = owner.p->config.upstreams[0];
    CHECK(target.http2);
    CHECK(target.hc_enabled);
    CHECK_EQ(target.hc_type, ActiveHealthType::Tcp);
    CHECK_EQ(target.hc_path_len, 0u);
    CHECK_EQ(target.hc_concurrency, 0u);
    CHECK_EQ(target.hc_expected_status, 0u);
    CHECK_EQ(target.hc_timeout_ms, 3000u);
    CHECK_EQ(target.hc_interval_ms, 2000u);
    CHECK_EQ(target.hc_thresholds.failures, 2u);
    CHECK_EQ(target.hc_thresholds.successes, 3u);
}

TEST(native_program, active_http_health_timeout_survives_native_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    host: "127.0.0.1" port: 9001
    health_check: { type: .http path: "/health" interval: 2s timeout: 1s }
}
route GET "/" { return 200 }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    const auto& target = owner.p->config.upstreams[0];
    CHECK_EQ(target.hc_type, ActiveHealthType::Http);
    CHECK_EQ(target.hc_timeout_ms, 1000u);
    CHECK_EQ(target.hc_expected_status, 200u);
    CHECK_EQ(target.hc_path_len, 7u);
}

TEST(native_program, string_trim_executes_after_source_removal) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.fd >= 0);
        REQUIRE(source.append(test::string_trim::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto* route = &program.p->config.routes[0];
        REQUIRE(route->fn);
        for (const auto& scenario : test::string_trim::kCases) {
            const std::string request = std::string("GET / HTTP/1.1\r\nHost: local\r\nX-Text: ") +
                                        scenario.text + "\r\nX-Prefix: " + scenario.prefix +
                                        "\r\nX-Suffix: " + scenario.suffix +
                                        "\r\nX-Expected: " + scenario.expected + "\r\n\r\n";
            CHECK_EQ(invoke(*route, request).status_code, scenario.status);
        }
    }
}
TEST(native_program, request_query_all_survives_source_removal) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::query_all::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        SlicePool pool;
        REQUIRE(pool.init(8));
        SliceArena arena;
        REQUIRE(arena.init(&pool));
        const auto& route = program.p->config.routes[0];
        REQUIRE(route.fn);
        for (const auto& item : test::query_all::kCases) {
            arena.reset();
            const std::string request =
                std::string("GET ") + item.target +
                " HTTP/1.1\r\nHost: local\r\nX-Count: " + std::to_string(item.count) +
                "\r\nX-First: " + item.first + "\r\nX-Last: " + item.last + "\r\n\r\n";
            jit::HandlerCtx ctx{};
            const auto result =
                jit::HandlerResult::unpack(route.fn(nullptr,
                                                    &ctx,
                                                    reinterpret_cast<const u8*>(request.data()),
                                                    request.size(),
                                                    &arena));
            CHECK_EQ(result.status_code, 204u);
        }
        arena.destroy();
        CHECK_EQ(pool.in_use(), 0u);
        pool.destroy();
    }
}
TEST(native_program, string_slice_returns_checked_borrowed_text_without_arena_storage) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::string_slice::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].fn;
        jit::HandlerCtx ctx{};
        REQUIRE(handler);
        auto connection = rut::make_mapped<ConnectionBase>();
        for (const auto& item : test::string_slice::kCases) {
            std::string request =
                "POST / HTTP/1.1\r\nHost: local\r\nX-Start: " + std::to_string(item.start) +
                "\r\nX-End: " + std::to_string(item.end) +
                "\r\nContent-Length: " + std::to_string(item.input.len.value()) + "\r\n\r\n";
            const auto body_offset = request.size();
            request.append(item.input.ptr, item.input.len.value());
            connection->jit_response_body_valid = false;
            const auto result =
                jit::HandlerResult::unpack(handler(connection.get(),
                                                   &ctx,
                                                   reinterpret_cast<const u8*>(request.data()),
                                                   request.size(),
                                                   nullptr));
            CHECK_EQ(result.status_code, item.status);
            if (item.status == 200) {
                REQUIRE(connection->jit_response_body_valid);
                CHECK(connection->jit_response_body.eq(item.expected));
                if (item.expected.len.value())
                    CHECK(connection->jit_response_body.ptr ==
                          request.data() + body_offset + item.start);
            } else {
                CHECK_FALSE(connection->jit_response_body_valid);
            }
            CHECK_EQ(connection->json_arena.space_used(), 0u);
        }
    }
}

TEST(native_program, ip_parse_runs_without_source_or_arena) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::ip_parse::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto& route = program.p->config.routes[0];
        REQUIRE(route.fn);
        for (const auto& item : test::ip_parse::kCases) {
            const std::string request =
                std::string("POST / HTTP/1.1\r\nHost: local\r\nX-Expected: ") + item.expected +
                "\r\nContent-Length: " + std::to_string(strlen(item.input)) + "\r\n\r\n" +
                item.input;
            CHECK_EQ(invoke(route, request).status_code, item.status);
        }
    }
}

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, string_slice_extracts_text_in_websocket_callbacks) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(R"rut(
func field(_ text: str) -> str => text.slice(1, 3)
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let value = field(message.text) else { message.drop() }
    guard value == "12" else { message.drop() }
    message.forward()
} }
)rut"));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        const Str payloads[] = {lit_str("$12"),
                                lit_str("$12end"),
                                lit_str("$1"),
                                lit_str("$13"),
                                lit_str(""),
                                lit_str("$\0\xff")};
        for (const auto i : ::safecpp::checked_index_range<6>::constant<6>())
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                          payloads[i.index()].len.value(),
                          true) ==
                  (i.to<unsigned>() < 2 ? WsFrameAction::Forward : WsFrameAction::Drop));
    }
}

TEST(native_program, ip_parse_compares_websocket_text_with_connection_ip) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::ip_parse::kWsSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        test::ip_parse::check_ws(_tc, program.p->config);
    }
}
#endif

TEST(native_program, string_find_returns_absolute_optional_offsets_without_arena_storage) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::string_find::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].fn;
        jit::HandlerCtx ctx{};
        REQUIRE(handler);
        auto connection = rut::make_mapped<ConnectionBase>();
        for (const auto& item : test::string_find::kCases) {
            std::string request = "POST / HTTP/1.1\r\nHost: local\r\nX-Width: " +
                                  std::to_string(item.delimiter.len.value()) +
                                  "\r\nX-Start: " + std::to_string(item.start) +
                                  "\r\nX-Expected: " + std::to_string(item.expected) +
                                  "\r\nContent-Length: " +
                                  std::to_string(test::checked_test_sum<i64>(
                                      item.delimiter.len.value(), item.input.len.value())) +
                                  "\r\n\r\n";
            request.append(item.delimiter.ptr, item.delimiter.len.value());
            const auto text_offset = request.size();
            request.append(item.input.ptr, item.input.len.value());
            connection->jit_response_body_valid = false;
            const auto result =
                jit::HandlerResult::unpack(handler(connection.get(),
                                                   &ctx,
                                                   reinterpret_cast<const u8*>(request.data()),
                                                   request.size(),
                                                   nullptr));
            CHECK_EQ(result.status_code, item.expected >= 0 ? 200u : 404u);
            if (item.expected >= 0) {
                REQUIRE(connection->jit_response_body_valid);
                const u32 index = static_cast<u32>(item.expected);
                CHECK(connection->jit_response_body.eq(
                    {item.input.ptr + index,
                     ::rut::test::checked_test_difference<long>(item.input.len.value(), index)}));
                if (index < item.input.len.value())
                    CHECK(connection->jit_response_body.ptr ==
                          request.data() + text_offset + index);
            } else {
                CHECK_FALSE(connection->jit_response_body_valid);
            }
            CHECK_EQ(connection->json_arena.space_used(), 0u);
        }
    }
}
#if RUT_ENABLE_WEBSOCKET
TEST(native_program, string_find_extracts_fields_in_websocket_callbacks) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(R"rut(
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    guard let end = message.text.find(":", 1) else { message.drop() }
    guard end < message.text.len else { message.drop() }
    guard let value = message.text.slice(1, end) else { message.drop() }
    guard value == "12" else { message.drop() }
    message.forward()
} }
)rut"));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        const Str payloads[] = {lit_str(":12:"),
                                lit_str(":12:tail"),
                                lit_str(":1:"),
                                lit_str(":13:"),
                                lit_str(":12"),
                                lit_str(""),
                                lit_str(":\0\xff:")};
        for (const auto i : ::safecpp::checked_index_range<7>::constant<7>())
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                          payloads[i.index()].len.value(),
                          true) ==
                  (i.to<unsigned>() < 2 ? WsFrameAction::Forward : WsFrameAction::Drop));
    }
}
#endif

TEST(native_program, string_split_executes_owned_dynamic_fields_at_both_optimization_levels) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::string_split::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].fn;
        jit::HandlerCtx ctx{};
        REQUIRE(handler);
        SlicePool pool;
        REQUIRE(pool.init(8));
        SliceArena arena;
        REQUIRE(arena.init(&pool));
        for (const auto& item : test::string_split::kCases) {
            arena.reset();
            std::string request = "POST / HTTP/1.1\r\nHost: local\r\nX-Separator: ";
            request.append(item.separator.ptr, item.separator.len.value());
            request += "\r\nX-Count: " + std::to_string(item.count) + "\r\nX-First: ";
            request.append(item.first.ptr, item.first.len.value());
            request += "\r\nX-Last: ";
            request.append(item.last.ptr, item.last.len.value());
            request += "\r\nContent-Length: " + std::to_string(item.input.len.value()) + "\r\n\r\n";
            request.append(item.input.ptr, item.input.len.value());
            const auto result =
                jit::HandlerResult::unpack(handler(nullptr,
                                                   &ctx,
                                                   reinterpret_cast<const u8*>(request.data()),
                                                   request.size(),
                                                   &arena));
            CHECK_EQ(result.status_code, item.status);
            if (item.status == 204) {
                const u64 minimum = ::rut::test::checked_test_sum<unsigned long>(
                    sizeof(CollectedValues),
                    ::rut::test::checked_test_product<unsigned long>(item.count, sizeof(Str)));
                CHECK(arena.space_used() >= minimum);
                CHECK(arena.space_used() <= ::rut::test::checked_test_sum<unsigned long>(
                                                ::rut::test::checked_test_sum<unsigned long>(
                                                    minimum, item.input.len.value()),
                                                test::checked_test_product(7u, item.count)));
            } else {
                CHECK_EQ(arena.space_used(), 0u);
            }
        }
        const auto request =
            lit_str("POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\na,b");
        const auto failed = jit::HandlerResult::unpack(handler(
            nullptr, &ctx, reinterpret_cast<const u8*>(request.ptr), request.len.value(), nullptr));
        CHECK_EQ(failed.status_code, 503u);
        arena.destroy();
        CHECK_EQ(pool.in_use(), 0u);
        pool.destroy();
    }
}

TEST(native_program, string_core_executes_owned_and_borrowed_results_without_source) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::string_ops::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        jit::HandlerCtx ctx{};

        SlicePool pool;
        REQUIRE(pool.init(16));
        SliceArena arena;
        REQUIRE(arena.init(&pool));
        auto connection = rut::make_mapped<ConnectionBase>();
        for (const auto& item : test::string_ops::kCases) {
            arena.reset();
            std::string request = "POST / HTTP/1.1\r\nHost: local\r\nContent-Length: " +
                                  std::to_string(item.input.len.value()) + "\r\n\r\n";
            request.append(item.input.ptr, item.input.len.value());
            connection->jit_response_body_valid = false;
            const auto handler = program.p->config.routes[item.route].fn;
            REQUIRE(handler);
            const auto result =
                jit::HandlerResult::unpack(handler(connection.get(),
                                                   &ctx,
                                                   reinterpret_cast<const u8*>(request.data()),
                                                   request.size(),
                                                   &arena));
            REQUIRE_EQ(result.status_code, 200u);
            REQUIRE(connection->jit_response_body_valid);
            CHECK(connection->jit_response_body.eq(item.output));
            if (item.route != 4 && item.output.len.value()) {
                memset(request.data(), 'z', request.size());
                CHECK(connection->jit_response_body.eq(item.output));
                range_int<1, kI64ExclusiveEnd> storage_len;
                REQUIRE(storage_len.try_set(item.output.len.value()));
                const u64 storage_size = storage_len.to_u64();
                const u64 expected_storage =
                    (::rut::test::checked_test_sum<unsigned long>(storage_size, u64{7})) & ~u64{7};
                CHECK_EQ(arena.space_used(), expected_storage);
            }
        }
        arena.destroy();
        CHECK_EQ(pool.in_use(), 0u);
        pool.destroy();
    }
}

#if RUT_ENABLE_WEBSOCKET
TEST(native_program, string_core_trim_borrows_websocket_payload_without_request_storage) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(R"rut(
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
    let value = message.text.trim()
    guard value == "a" else { message.drop() }
    message.forward()
} }
)rut"));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        const auto handler = program.p->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        const Str payloads[] = {lit_str("a"),
                                lit_str(" \t\r\na\v\f"),
                                lit_str(""),
                                lit_str(" \0a "),
                                lit_str("\xc2\xa0"
                                        "a")};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>())
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                          payloads[i.index()].len.value(),
                          true) ==
                  (i.to<unsigned>() < 2 ? WsFrameAction::Forward : WsFrameAction::Drop));
    }
}
#endif

TEST(native_program, integer_literals_execute_at_both_optimization_levels) {
    for (u8 opt : {0u, 2u}) {
        Source source;
        REQUIRE(source.append(test::integer_literals::kSource));
        Program program;
        REQUIRE(program.p);
        REQUIRE(load(source, *program.p, opt));
        REQUIRE_EQ(unlink(source.path), 0);
        auto handler = program.p->config.routes[0].fn;
        REQUIRE(handler);
        jit::HandlerCtx ctx{};
        auto connection = rut::make_mapped<ConnectionBase>();
        for (const auto& item : test::integer_literals::kCases) {
            std::string request =
                std::string("GET / HTTP/1.1\r\nHost: local\r\nX-Value: ") + item.value + "\r\n\r\n";
            auto result =
                jit::HandlerResult::unpack(handler(connection.get(),
                                                   &ctx,
                                                   reinterpret_cast<const u8*>(request.data()),
                                                   request.size(),
                                                   nullptr));
            CHECK_EQ(result.status_code, item.status);
        }
    }
}

TEST(native_program, preserve_host_connection_proto_policy_survives_compilation) {
    Source source;
    REQUIRE(source.append(
        "upstream backend at \"127.0.0.1:9000\"\n"
        "route GET \"/\" { return forward(backend, load_balance: .roundRobin, request_policy: { "
        "version: .http11, host: .preserve, connection: .omit, header_names: .lowercase, "
        "forwarded_proto: .connection, strip_headers: [.connection, .keepAlive, .te, "
        ".expect, .upgrade, .proxyConnection] }) }\n"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    const auto result = invoke(owner.p->config.routes[0], "GET / HTTP/1.1\r\nHost: client\r\n\r\n");
    CHECK_EQ(result.status_code, 5u);
}

TEST(native_program, route_request_body_limit_survives_native_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
@requestBodyLimit(max: 4kb)
route POST "/" { return 200 }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    REQUIRE_EQ(unlink(source.path), 0);
    activate_native_program(*owner.p);
    REQUIRE_EQ(owner.p->config.route_count, 1u);
    CHECK_EQ(owner.p->config.routes[0].request_body_limit, 4096u);
}

TEST(native_program, active_healthy_statuses_round_trip) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api { backends: ["127.0.0.1:9001"]
    health_check: { path: "/health" interval: 1s healthy_statuses: [200, 302] unhealthy_statuses: [429, 503] concurrency: 2 } }
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    const auto& target = owner.p->config.upstreams[0];
    CHECK_EQ(target.hc_concurrency, 2u);
    CHECK_EQ(target.hc_expected_status, 0u);
    CHECK(target.hc_healthy_statuses.contains(200));
    CHECK(target.hc_healthy_statuses.contains(302));
    CHECK_FALSE(target.hc_healthy_statuses.contains(301));
    CHECK(target.hc_unhealthy_statuses.contains(429));
    CHECK(target.hc_unhealthy_statuses.contains(503));
}

TEST(native_program, active_classified_thresholds_survive_activation) {
    Source source;
    REQUIRE(source.append(R"rut(
upstream api {
    host: "127.0.0.1", port: 9001
    health_check: { path: "/healthz", interval: 2s, tcp_failures: 2, timeouts: 3, http_failures: 255, success_threshold: 4 }
}
route GET "/" { return forward(api, load_balance: .roundRobin) }
)rut"));
    Program owner;
    REQUIRE(owner.p);
    REQUIRE(load(source, *owner.p));
    activate_native_program(*owner.p);
    const auto& t = owner.p->config.upstreams[0].hc_thresholds;
    CHECK(t.valid());
    CHECK(t.classified());
    CHECK_EQ(t.tcp_failures, 2u);
    CHECK_EQ(t.timeouts, 3u);
    CHECK_EQ(t.http_failures, 255u);
    CHECK_EQ(t.successes, 4u);
}

TEST(native_program, raw_string_slots_reject_negative_before_copy) {
    auto config = rut::make_mapped<RouteConfig>();
    const u64 metadata_len = native::metadata_size(*config);
    rut::MappedArray<u8> route_bytes;
    REQUIRE(route_bytes.init(sizeof(RouteEntry)));
    rut::MappedArray<u8> metadata_bytes;
    range_int<1, __int128_t{UINT32_MAX} + 1> checked_size;
    REQUIRE(checked_size.try_set(metadata_len));
    REQUIRE(metadata_bytes.init(checked_size.to<decltype(metadata_bytes.size())>()));
    __builtin_memset(route_bytes.data(), 0, sizeof(RouteEntry));
    __builtin_memset(metadata_bytes.data(), 0, metadata_len);
    auto* metadata_dest = reinterpret_cast<u8*>(config.get()) + native::metadata_offset(*config);

    auto check_region = [&](void* destination, u64 size, u8* source, auto enumerate, u32 expected) {
        auto valid = [&] {
            return native::validate_raw_string_slots(destination, size, source, enumerate);
        };
        REQUIRE(valid());
        u32 count = 0;
        REQUIRE(enumerate([&](Str& slot) {
            u64 offset = 0;
            if (!byte_span_offset_within(destination, size, &slot, u64{sizeof(RawStr)}, &offset))
                return false;
            RawStr before{};
            __builtin_memcpy(&before, &slot, sizeof(before));
            constexpr i64 kInvalidLengths[] = {-1, INT64_MIN};
            for (i64 bad_length : kInvalidLengths) {
                RawStr invalid{nullptr, bad_length};
                __builtin_memcpy(source + offset, &invalid, sizeof(invalid));
                CHECK_FALSE(valid());
                RawStr observed{};
                __builtin_memcpy(&observed, source + offset, sizeof(observed));
                CHECK_EQ(observed.len, bad_length);
                CHECK_EQ(slot.ptr, before.ptr);
                CHECK_EQ(slot.len.value(), before.len);
            }
            __builtin_memset(source + offset, 0, sizeof(RawStr));
            test::add_test_count(count);
            return true;
        }));
        CHECK_EQ(count, expected);
        CHECK(valid());
    };
    check_region(
        &config->routes[0],
        sizeof(RouteEntry),
        route_bytes.data(),
        [&](auto visit) { return native::visit_all_route_string_slots(config->routes[0], visit); },
        21);
    check_region(
        metadata_dest,
        metadata_len,
        metadata_bytes.data(),
        [&](auto visit) { return native::visit_all_metadata_string_slots(*config, visit); },
        416);
}

TEST(native_program, routes_only_isolated_bodies_survive_source_removal) {
    Source a;
    Source b;
    REQUIRE(
        a.append("route GET \"/version\" { return response(200, body: \"blue\") }\n"
                 "route GET \"/other\" { return response(200, body: \"one\") }\n"));
    REQUIRE(
        b.append("route GET \"/other\" { return response(200, body: \"two\") }\n"
                 "route GET \"/version\" { return response(200, body: \"green\") }\n"));
    Program first;
    Program second;
    REQUIRE(first.p);
    REQUIRE(second.p);
    char error[512]{};
    REQUIRE(load_native_program(a.path, *first.p, error, sizeof(error), 2, false, 0, 53, true));
    REQUIRE(load_native_program(b.path, *second.p, error, sizeof(error), 2, false, 0, 53, true));
    REQUIRE_EQ(unlink(a.path), 0);
    REQUIRE_EQ(unlink(b.path), 0);
    range_int<0, 4> iteration;
    bool is_blue = true;
    do {
        auto& config = is_blue ? first.p->config : second.p->config;
        RouteParam params[kMaxRouteParams];
        decltype(config.route_count) count = 0;
        const auto* route = config.match_canonical(
            lit_str("version"), kRouteMethodGet, params, &count, kMaxRouteParams);
        REQUIRE(route);
        jit::HandlerCtx ctx{};
        const auto result =
            jit::HandlerResult::unpack(route->fn(nullptr, &ctx, nullptr, 0, nullptr));
        REQUIRE_EQ(result.status_code, 200u);
        REQUIRE(result.upstream_id > 0 && result.upstream_id <= config.response_body_count);
        const auto& body = config.response_bodies[result.upstream_id - 1];
        const Str expected = is_blue ? lit_str("blue") : lit_str("green");
        CHECK((Str{body.data, body.len}.eq(expected)));
        is_blue = !is_blue;
    } while (iteration.try_set((iteration + range_constant<1>()).value()));
}

TEST(native_program, routes_only_rejects_non_route_effects_before_analysis) {
    const char* rejected[] = {
        "import \"/missing/rut-profile-import\"\n",
        "import Crypto\n",
        "listen :8080\nroute GET \"/\" { return 204 }\n",
        "upstream origin at \"example.invalid:80\"\nroute GET \"/\" { return 204 }\n",
        "timer tick { return 204 }\n",
        "route GET \"/\" { let x = 1; return 204 }\n",
        "route GET \"/\" { return workload(bytes: 2) }\n",
        "route GET \"/\" { return response(200, headers: {\"X-Test\": \"a\"}) }\n",
    };
    for (const char* text : rejected) {
        Source source;
        REQUIRE(source.append(text));
        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        CHECK_FALSE(load_native_program(
            source.path, *owner.p, error, sizeof(error), 2, false, 0, 53, true));
    }
    Source source;
    REQUIRE(source.append("route GET \"/\" { return 204 }\n"));
    Program owner;
    REQUIRE(owner.p);
    char error[512]{};
    CHECK_FALSE(
        load_native_program(source.path, *owner.p, error, sizeof(error), 2, true, 0, 53, true));
}

TEST(native_program, load_native_program_from_bytes_rejects_unframed_and_build_mismatch) {
    // 1. Raw ELF .so payload without a valid StreamHeader fails closed.
    {
        u8 raw_elf[sizeof(native::StreamHeader) + 16]{};
        raw_elf[0] = 0x7fu;
        raw_elf[1] = 'E';
        raw_elf[2] = 'L';
        raw_elf[3] = 'F';
        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        CHECK_FALSE(load_native_program_from_bytes(
            raw_elf, range_constant<sizeof(raw_elf)>().value(), *owner.p, error, sizeof(error)));
        CHECK_EQ(strcmp(error, "rut and rut-compile build mismatch"), 0);
        CHECK(owner.p->library == nullptr);
        CHECK_EQ(owner.p->artifact_fd, -1);
    }

    // 2. StreamHeader-framed payload with mismatched build_id fails closed.
    {
        constexpr i64 kPayloadLen = 16;
        u8 framed[sizeof(native::StreamHeader) + kPayloadLen]{};
        native::StreamHeader hdr{};
        hdr.magic = native::kMagic;
        hdr.version = native::kVersion;
        memcpy(hdr.build_id, native::kBuildId, sizeof(hdr.build_id));
        hdr.build_id[0] ^= 0x01;
        hdr.artifact_size = kPayloadLen;
        memcpy(framed, &hdr, sizeof(hdr));
        framed[sizeof(hdr) + 0] = 0x7fu;
        framed[sizeof(hdr) + 1] = 'E';
        framed[sizeof(hdr) + 2] = 'L';
        framed[sizeof(hdr) + 3] = 'F';

        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        CHECK_FALSE(load_native_program_from_bytes(
            framed, range_constant<sizeof(framed)>().value(), *owner.p, error, sizeof(error)));
        CHECK_EQ(strcmp(error, "rut and rut-compile build mismatch"), 0);
        CHECK(owner.p->library == nullptr);
        CHECK_EQ(owner.p->artifact_fd, -1);
    }

    // 3. StreamHeader-framed payload with mismatched artifact_size framing fails closed.
    {
        constexpr i64 kPayloadLen = 16;
        u8 framed[sizeof(native::StreamHeader) + kPayloadLen]{};
        native::StreamHeader hdr{};
        hdr.magic = native::kMagic;
        hdr.version = native::kVersion;
        memcpy(hdr.build_id, native::kBuildId, sizeof(hdr.build_id));
        hdr.artifact_size = kPayloadLen + 4;
        memcpy(framed, &hdr, sizeof(hdr));
        framed[sizeof(hdr) + 0] = 0x7fu;
        framed[sizeof(hdr) + 1] = 'E';
        framed[sizeof(hdr) + 2] = 'L';
        framed[sizeof(hdr) + 3] = 'F';

        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        CHECK_FALSE(load_native_program_from_bytes(
            framed, range_constant<sizeof(framed)>().value(), *owner.p, error, sizeof(error)));
        CHECK_EQ(strcmp(error, "invalid compiler artifact framing"), 0);
        CHECK(owner.p->library == nullptr);
        CHECK_EQ(owner.p->artifact_fd, -1);
    }
}

TEST(native_program, restore_registries_preserves_hash_birth_generation_on_failed_commit) {
    Program active;
    Program candidate;
    REQUIRE(active.p && candidate.p);

    active.p->config.hash_instance_count = 1;
    memcpy(active.p->config.hash_instances[0].name, "sessions", 8);
    active.p->config.hash_instances[0].name_len = 8;
    active.p->config.hash_instances[0].capacity = 64;
    active.p->config.hash_instances[0].key_kind = hash_key_kind_to_u8(HashKeyKind::Str);
    active.p->config.hash_instances[0].max_key_bytes = 64;

    candidate.p->config.hash_instance_count = 1;
    memcpy(candidate.p->config.hash_instances[0].name, "other_hash", 10);
    candidate.p->config.hash_instances[0].name_len = 10;
    candidate.p->config.hash_instances[0].capacity = 128;
    candidate.p->config.hash_instances[0].key_kind = hash_key_kind_to_u8(HashKeyKind::Str);
    candidate.p->config.hash_instances[0].max_key_bytes = 64;

    // 1. Activate initial program and record its Hash birth generation.
    activate_native_program(*active.p);
    auto& reg = hash_registry();
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 1);
    const u64 kInitialBirth = reg.birth_generations[0].load(std::memory_order_acquire);
    CHECK(kInitialBirth != 0u);

    // 2. Snapshot registries, publish candidate, then simulate failed commit destroying candidate
    //    (which unpublishes the registry to empty).
    const NativeProgramRegistrySnapshot kSnap = snapshot_native_program_registries();
    activate_native_program(*candidate.p);
    CHECK_NE(reg.birth_generations[0].load(std::memory_order_acquire), kInitialBirth);
    candidate.p->destroy();
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 0);

    // 3. Restoring active program must preserve the exact original birth generation so existing
    //    shard Hash tables are never wiped.
    restore_native_program_registries(*active.p, kSnap);
    CHECK_EQ(reg.count.load(std::memory_order_acquire), 1);
    CHECK_EQ(reg.owner.load(std::memory_order_acquire), reinterpret_cast<uintptr_t>(active.p));
    CHECK_EQ(reg.birth_generations[0].load(std::memory_order_acquire), kInitialBirth);
}

TEST(native_program, native_program_registries_compatible_detects_schema_and_removal) {
    Program a;
    Program b;
    REQUIRE(a.p && b.p);

    // Identical Cache/Hash/Gauge/CidrSet declarations -> compatible.
    a.p->config.cache_instance_count = 1;
    memcpy(a.p->config.cache_instances[0].name, "resp_cache", 10);
    a.p->config.cache_instances[0].name_len = 10;
    a.p->config.cache_instances[0].capacity = 128;

    a.p->config.hash_instance_count = 1;
    memcpy(a.p->config.hash_instances[0].name, "sessions", 8);
    a.p->config.hash_instances[0].name_len = 8;
    a.p->config.hash_instances[0].capacity = 64;
    a.p->config.hash_instances[0].key_kind = hash_key_kind_to_u8(HashKeyKind::Str);
    a.p->config.hash_instances[0].max_key_bytes = 64;

    a.p->config.gauge_instance_count = 1;
    memcpy(a.p->config.gauge_instances[0].name, "inflight", 8);
    a.p->config.gauge_instances[0].name_len = 8;
    a.p->config.gauge_instances[0].capacity = 32;

    a.p->config.set_instance_count = 1;
    memcpy(a.p->config.set_instances[0].name, "allowlist", 9);
    a.p->config.set_instances[0].name_len = 9;
    a.p->config.set_instances[0].capacity = 256;
    a.p->config.set_instances[0].kind = 1;

    b.p->config.cache_instance_count = a.p->config.cache_instance_count;
    b.p->config.cache_instances[0] = a.p->config.cache_instances[0];
    b.p->config.hash_instance_count = a.p->config.hash_instance_count;
    b.p->config.hash_instances[0] = a.p->config.hash_instances[0];
    b.p->config.gauge_instance_count = a.p->config.gauge_instance_count;
    b.p->config.gauge_instances[0] = a.p->config.gauge_instances[0];
    b.p->config.set_instance_count = a.p->config.set_instance_count;
    b.p->config.set_instances[0] = a.p->config.set_instances[0];

    CHECK(native_program_registries_compatible(*a.p, *b.p));

    // Removing a Hash declaration -> incompatible.
    b.p->config.hash_instance_count = 0;
    CHECK_FALSE(native_program_registries_compatible(*a.p, *b.p));
    b.p->config.hash_instance_count = 1;
    CHECK(native_program_registries_compatible(*a.p, *b.p));

    // Changing Hash capacity -> incompatible.
    b.p->config.hash_instances[0].capacity = 128;
    CHECK_FALSE(native_program_registries_compatible(*a.p, *b.p));
    b.p->config.hash_instances[0].capacity = 64;

    // Changing Hash key_kind -> incompatible.
    b.p->config.hash_instances[0].key_kind = hash_key_kind_to_u8(HashKeyKind::I64);
    CHECK_FALSE(native_program_registries_compatible(*a.p, *b.p));
    b.p->config.hash_instances[0].key_kind = hash_key_kind_to_u8(HashKeyKind::Str);

    // Changing Cache name -> incompatible.
    b.p->config.cache_instances[0].name[0] = 'x';
    CHECK_FALSE(native_program_registries_compatible(*a.p, *b.p));
    b.p->config.cache_instances[0].name[0] = 'r';

    // Changing CidrSet kind -> incompatible.
    b.p->config.set_instances[0].kind = 0;
    CHECK_FALSE(native_program_registries_compatible(*a.p, *b.p));
    b.p->config.set_instances[0].kind = 1;
    CHECK(native_program_registries_compatible(*a.p, *b.p));
}

TEST(native_program, compiles_and_loads_64_upstreams_and_32_host_scopes) {
    std::string text;
    for (range_int<0, 65> i; i < 64; ++i) {
        const i64 port = (range_constant<10000>() + i).value();
        text += "upstream u" + std::to_string(i.value()) +
                " at \"127.0.0.1:" + std::to_string(port) + "\"\n";
    }
    for (range_int<0, 33> i; i < 32; ++i) {
        const i64 uid = (i + range_constant<32>()).value();
        text += "@host(\"h" + std::to_string(i.value()) +
                ".example\") route GET \"/api\" { return forward(u" + std::to_string(uid) +
                ", load_balance: .roundRobin) }\n";
    }
    Source source;
    REQUIRE(source.fd >= 0);
    REQUIRE(source.append(text.c_str()));
    Program owner;
    REQUIRE(owner.p);
    char error[512]{};
    REQUIRE_MSG(load_native_program(source.path, *owner.p, error, sizeof(error)), error);
    CHECK_EQ(owner.p->config.upstream_count, 64u);
    CHECK_EQ(owner.p->config.host_scope_count, 32u);
    CHECK_EQ(owner.p->config.route_count, 32u);
    for (range_int<0, 33> i; i < 32; ++i) {
        const std::string host = "h" + std::to_string(i.value()) + ".example";
        const RouteEntry* matched = owner.p->config.match_canonical(
            lit_str("api"),
            kRouteMethodGet,
            nullptr,
            nullptr,
            0,
            {host.data(), test::checked_test_integer<i64>(host.size())});
        REQUIRE(matched != nullptr);
    }
}

TEST(native_program, compiles_and_loads_1024_routes_and_rejects_1025) {
    // 1024 routes: 512 multi-segment literal routes + 512 :param routes.
    std::string text;
    for (range_int<0, 513> i; i < 512; ++i) {
        const std::string id = std::to_string(i.value());
        text += "route GET \"/api/v1/s" + id + "/items\" { return 200 }\n";
        text += "route GET \"/api/v1/s" + id + "/items/:id\" { return 201 }\n";
    }
    {
        Source source;
        REQUIRE(source.fd >= 0);
        REQUIRE(source.append(text.c_str()));
        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        REQUIRE_MSG(load_native_program(source.path, *owner.p, error, sizeof(error)), error);
        CHECK_EQ(owner.p->config.route_count, RouteConfig::kMaxRoutes);
        CHECK(owner.p->config.dispatch_kind() == RouteConfig::DispatchKind::SegmentTrie);

        const RouteEntry* first =
            owner.p->config.match_canonical(lit_str("api/v1/s0/items"), kRouteMethodGet);
        REQUIRE(first != nullptr);
        CHECK_EQ(first, &owner.p->config.routes[0]);

        RouteParam params[kMaxRouteParams]{};
        decltype(owner.p->config.route_count) param_count = 0;
        const RouteEntry* last =
            owner.p->config.match_canonical(lit_str("api/v1/s511/items/item-42"),
                                            kRouteMethodGet,
                                            params,
                                            &param_count,
                                            kMaxRouteParams);
        REQUIRE(last != nullptr);
        CHECK_EQ(last, &owner.p->config.routes[RouteConfig::kMaxRoutes - 1]);
        REQUIRE_EQ(param_count, 1u);
        CHECK((Str{params[0].name, params[0].name_len}.eq(lit_str("id"))));
        CHECK((Str{params[0].value, params[0].value_len}.eq(lit_str("item-42"))));
    }
    // 1025th route must fail closed cleanly in the compiler.
    text += "route GET \"/api/v1/overflow\" { return 200 }\n";
    {
        Source source;
        REQUIRE(source.fd >= 0);
        REQUIRE(source.append(text.c_str()));
        Program owner;
        REQUIRE(owner.p);
        char error[512]{};
        CHECK_FALSE(load_native_program(source.path, *owner.p, error, sizeof(error)));
    }
}
