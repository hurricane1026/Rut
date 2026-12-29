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
#include "rut/common/checked_index_range.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/modular_int.h"
// Tests for the .rut program loader (src/serve_loader.cc): the bridge that
// compiles a source file end to end (lex -> parse -> analyze -> MIR -> RIR ->
// JIT) into a RouteConfig, plus its fail-closed error reporting.

#include "deferred_preflight_fixture.h"
#include "framing_selection_preflight_fixture.h"
#include "rut/compiler/lexer.h"
#include "rut/nginx/converter.h"
#include "rut/nginx/parser.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/compile_to_config.h"
#ifdef __linux__
#include "rut/runtime/iouring_event_loop.h"
#endif
#include "rut/runtime/json.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/route_method.h"
#include "rut/serve_loader.h"
#include "test.h"
#include "test_buffer.h"
#include "test_helpers.h"
#if RUT_ENABLE_WEBSOCKET
#include "rut/runtime/ws_terminate.h"  // WsMessageHandlerFn / WsFrameAction / WsOpcode
#endif
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {

template <typename Entry, size_t Count, typename Id>
const Entry& fixture_policy_at(const Entry (&policies)[Count], Id id) {
    range_int<1, Count + 1> bounded;
    if (!bounded.try_set(id)) test::test_arithmetic_failure();
    return (bounded - range_constant<1>()).at(policies);
}

bool fixture_owns_nonempty_str(Str value, const char* pool, size_t used) {
    uintptr_t offset = 0;
    size_t remaining = 0;
    return value.ptr != nullptr && value.len.value() > 0 &&
           !sub_overflow(reinterpret_cast<uintptr_t>(value.ptr),
                         reinterpret_cast<uintptr_t>(pool),
                         &offset) &&
           !sub_overflow(used, offset, &remaining) && value.len.value() <= remaining;
}

struct ScopedLoadedProgramResources {
    LoadedProgram& program;
    explicit ScopedLoadedProgramResources(LoadedProgram& loaded) : program(loaded) {}
    ScopedLoadedProgramResources(const ScopedLoadedProgramResources&) = delete;
    ScopedLoadedProgramResources& operator=(const ScopedLoadedProgramResources&) = delete;
    ~ScopedLoadedProgramResources() { program.destroy(); }
};

// Write `contents` to a fresh file under a unique per-test directory and
// return its path. The directory is created if needed.
std::string write_file(const std::string& dir, const char* name, const char* contents) {
    std::filesystem::create_directories(dir);
    const std::string path = dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << contents;
    out.flush();
    if (!out.good()) return {};
    out.close();
    return path;
}

struct ScopedPublicSource {
    char path[64] = "/tmp/rut_public_head_activation_XXXXXX";

    bool write(const std::string& source) {
        const int fd = mkstemp(path);
        if (fd < 0) return false;
        size_t written = 0;
        while (written < source.size()) {
            const size_t available = test::checked_test_difference<size_t>(source.size(), written);
            const ssize_t n = ::write(fd, source.data() + written, available);
            if (n <= 0 || !try_add_to(&written, n) || written > source.size()) {
                close(fd);
                return false;
            }
        }
        close(fd);
        return true;
    }

    ~ScopedPublicSource() { unlink(path); }
};

#ifdef __linux__
struct ScopedPublicIoUringLoop {
    void* storage = MAP_FAILED;
    IoUringEventLoop* loop = nullptr;
    bool initialized = false;

    bool init() {
        storage = mmap(nullptr,
                       sizeof(IoUringEventLoop),
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS,
                       -1,
                       0);
        if (storage == MAP_FAILED) {
            report_unexpected_io_uring_init_failure(Error::from_errno(Error::Source::Mmap),
                                                    "public io_uring test storage mmap");
            return false;
        }
        loop = new (storage) IoUringEventLoop();
        auto result = loop->init(0, -1);
        initialized = result.has_value();
        if (!initialized && !io_uring_init_error_is_unsupported(
                                result.error(), loop->backend.init_failure_detail()))
            report_unexpected_io_uring_init_failure(result.error(), "public io_uring loop.init");
        return initialized;
    }

    ~ScopedPublicIoUringLoop() {
        if (loop != nullptr) {
            if (initialized) loop->shutdown();
            loop->~IoUringEventLoop();
        }
        if (storage != MAP_FAILED) munmap(storage, sizeof(IoUringEventLoop));
    }
};
#endif

bool contains(const char* haystack, const char* needle) {
    return std::string(haystack).find(needle) != std::string::npos;
}

std::string make_eighty_route_source() {
    std::string source;
    source.reserve(80u * 40u);
    for (::safecpp::range_int<0, 81> i; i < 80; ++i) {
        source += "route ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "GET" : "POST";
        source += " \"/capacity/";
        source += std::to_string(i.to<unsigned>());
        source += "\" { return ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "200" : "201";
        source += " }\n";
    }
    return source;
}

std::string make_653_slot_route_source() {
    std::string source = "listen :0\n";
    source.reserve(4u * 1024u);
    for (::safecpp::range_int<0, 92> i; i < 91; ++i) {
        source += "route ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "GET" : "POST";
        source += " \"/capacity/";
        source += std::to_string(i.to<unsigned>());
        source += "\" { return ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "200" : "201";
        source += " }\n";
    }
    for (::safecpp::range_int<91, 94> i; i < 93; ++i) {
        source += "route \"/capacity/";
        source += std::to_string(i.to<unsigned>());
        source += "\" { return 202 }\n";
    }
    return source;
}

std::string make_above_legacy_token_bound_source() {
    std::string source;
    source.reserve(8u * 1024u);
    for (::safecpp::range_int<0, 93> i; i < 92u; ++i) {
        source += "route ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "GET" : "POST";
        source += " \"/capacity/";
        source += std::to_string(i.to<unsigned>());
        source += "\" { return ";
        source += (::safecpp::remainder_const<2u>(i.to<unsigned>()) == 0u) ? "200" : "201";
        source += " }\n";
    }
    for (::safecpp::range_int<92, 97> i; i < 96u; ++i) {
        source += "route exact GET \"/capacity/";
        source += std::to_string(i.to<unsigned>());
        source += "\" { return local_response({ version: .http11, status: 204, ";
        source += "reason: \"No Content\", server: \"nginx/1.29.7\", date: .current, ";
        source += "content_type: \"\", connection: .request, ";
        source += "head_mode: .suppressBody, body: b\"\" }) }\n";
    }
    return source;
}

std::string make_ident_stream(u32 count) {
    std::string source;
    source.reserve(test::checked_test_product<size_t>(count, 2u));
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        if (i.to<unsigned>() != 0u) source.push_back(' ');
        source.push_back('a');
    }
    return source;
}

}  // namespace

static StrictLocalResponsePolicySpec synthetic_no_content_policy(Str content_type = {},
                                                                 Str body = {}) {
    StrictLocalResponsePolicySpec policy{};
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 204;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::SuppressBody;
    policy.reason = {"No Content", 10};
    policy.content_type = content_type;
    policy.server = {"nginx/1.29.7", 12};
    policy.body = body;
    return policy;
}

static u64 sentinel_timer_handler(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    return jit::HandlerResult::make_status(200).pack();
}

TEST(serve_loader, method_rewrite_metadata_survives_jit_registration) {
    const auto path = write_file("/tmp/rut_serve_loader_method_rewrite",
                                 "app.rut",
                                 "upstream storage at \"127.0.0.1:9001\"\n"
                                 "route POST \"/objects/:id\" { return forward(storage, "
                                 "load_balance: .roundRobin, set_method: \"PUT\") }\n");
    auto program = make_mapped<LoadedProgram>();
    REQUIRE(program);
    ScopedLoadedProgramResources cleanup(*program);
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), *program, error));
    REQUIRE_EQ(program->config.route_count, 1u);
    const auto& route = program->config.routes[0];
    CHECK_EQ(route.forward_post_to_put, 1u);
    CHECK(forward_post_to_put_route_valid(route));
    REQUIRE(route.fn);
}

TEST(serve_loader, large_response_body_borrows_the_pinned_module_storage) {
    const std::string body(1048576, 'x');
    const std::string source =
        "route GET \"/static\" { return response(200, body: \"" + body + "\") }\n";
    const std::string path =
        write_file("/tmp/rut_serve_loader_large_body", "app.rut", source.c_str());
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.response_body_count, 1u);
    CHECK_EQ(program.config.body_pool_used, 0u);
    CHECK_EQ(program.config.response_bodies[0].data, program.rir.module.response_bodies[0].ptr);
    CHECK_EQ(program.config.response_bodies[0].len, body.size());
    CHECK_EQ(memcmp(program.config.response_bodies[0].data, body.data(), body.size()), 0);
    program.destroy();
    CHECK_EQ(program.config.response_body_count, 0u);
}

TEST(serve_loader, ordinary_byte_body_rejection_publishes_no_partial_config) {
    const std::string prefix =
        "route GET \"/valid\" { return 200 }\n"
        "route GET \"/invalid\" { return response(200, body: ";
    const std::string over_capacity = "b\"" + std::string(4097, 'x') + "\"";
    for (const std::string& body : {std::string("b\"\\q\""),
                                    std::string("b\"\\x1\""),
                                    std::string("b \"x\""),
                                    over_capacity}) {
        const std::string source = prefix + body + ") }\n";
        const std::string path =
            write_file("/tmp/rut_ordinary_byte_body_rejection", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError error;
        const bool loaded = load_rut_program(path.c_str(), program, error);
        CHECK_FALSE(loaded);
        CHECK(error.stage == LoadStage::Parse);
        CHECK(error.has_diag);
        CHECK_EQ(error.diag.span.line, 2u);
        CHECK_EQ(program.config.route_count, 0u);
        CHECK_EQ(program.config.response_body_count, 0u);
        program.destroy();
    }
}

TEST(serve_loader, response_body_file_ref_decodes_only_the_descriptor_domain) {
    RouteConfig::ResponseBody body{};
    CHECK_EQ(body.file_fd(), -1);
    body.file_ref = 1;
    CHECK_EQ(body.file_fd(), 0);
    constexpr auto kMaxEncoded = range_constant<INT32_MAX>() + range_constant<1>();
    body.file_ref = kMaxEncoded.to<decltype(body.file_ref)>();
    CHECK_EQ(body.file_fd(), INT32_MAX);
    body.file_ref = (kMaxEncoded + range_constant<1>()).to<decltype(body.file_ref)>();
    CHECK_EQ(body.file_fd(), -1);
    body.file_ref = UINT32_MAX;
    CHECK_EQ(body.file_fd(), -1);
}

TEST(serve_loader, large_response_body_gets_a_sealed_file_closed_on_destroy) {
    const std::string big(RouteConfig::kFileBodyMinLen, 'q');
    const std::string small(RouteConfig::kFileBodyMinLen - 1u, 's');
    const std::string source = "route GET \"/big\" { return response(200, body: \"" + big +
                               "\") }\nroute GET \"/small\" { return response(200, body: \"" +
                               small + "\") }\n";
    const std::string path =
        write_file("/tmp/rut_serve_loader_body_files", "app.rut", source.c_str());
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.response_body_count, 2u);
    const auto& big_body = program.config.response_bodies[0].len == big.size()
                               ? program.config.response_bodies[0]
                               : program.config.response_bodies[1];
    const auto& small_body = &big_body == &program.config.response_bodies[0]
                                 ? program.config.response_bodies[1]
                                 : program.config.response_bodies[0];
#ifdef __linux__
    const int fd = big_body.file_fd();
    REQUIRE_GE(fd, 0);
    std::string file_bytes(big.size(), '\0');
    REQUIRE_EQ(pread(fd, file_bytes.data(), file_bytes.size(), 0),
               static_cast<ssize_t>(big.size()));
    CHECK(file_bytes == big);
    // Sealed: the bytes the runtime sends can never change underneath it.
    CHECK_EQ(write(fd, "x", 1), -1);
    CHECK_EQ(small_body.file_ref, 0u);  // below the threshold: memory sends
    program.destroy();
    CHECK_EQ(fcntl(fd, F_GETFD), -1);  // closed with the program
#else
    CHECK_EQ(big_body.file_ref, 0u);
    CHECK_EQ(small_body.file_ref, 0u);
    program.destroy();
#endif
}

TEST(serve_loader, all_response_body_literals_borrow_pinned_module_storage) {
    const std::string first(5u * 1024u, 'a');
    const std::string second(5u * 1024u, 'b');
    const std::string source = "route GET \"/first\" { return response(200, body: \"" + first +
                               "\") }\nroute GET \"/second\" { return response(200, body: \"" +
                               second + "\") }\n";
    const std::string path =
        write_file("/tmp/rut_serve_loader_all_body_views", "app.rut", source.c_str());
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.response_body_count, 2u);
    CHECK_EQ(program.config.body_pool_used, 0u);
    CHECK_EQ(program.config.response_bodies[0].data, program.rir.module.response_bodies[0].ptr);
    CHECK_EQ(program.config.response_bodies[1].data, program.rir.module.response_bodies[1].ptr);
    CHECK_NE(program.config.response_bodies[0].data, program.config.response_bodies[1].data);
    CHECK_EQ(program.config.response_bodies[0].len, first.size());
    CHECK_EQ(program.config.response_bodies[1].len, second.size());
    CHECK_EQ(memcmp(program.config.response_bodies[0].data, first.data(), first.size()), 0);
    CHECK_EQ(memcmp(program.config.response_bodies[1].data, second.data(), second.size()), 0);
    program.destroy();
}

TEST(serve_loader, status_routes_load) {
    const std::string dir = "/tmp/rut_serve_loader_status";
    const std::string path = write_file(dir,
                                        "app.rut",
                                        "route GET \"/\" { return 200 }\n"
                                        "route GET \"/health\" { return 204 }\n");

    LoadedProgram program;
    program.has_listener = true;
    program.listener = {ListenerAddress::IPv4Exact, ListenerTransport::Tls, 8443u, 0x7f000001u};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(!program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    // Both routes registered into the config the shards will serve.
    CHECK_EQ(program.config.route_count, 2u);
    program.destroy();
}

TEST(serve_loader, public_no_content_strict_source_and_default_activation_are_owned) {
    static constexpr char kSource[] = R"rut(
pre_route TRACE { return local_response({
  version: .http11, status: 204, reason: "No Content", server: "pre",
  date: .current, content_type: "", connection: .request,
  head_mode: .suppressBody, body: b""
}) }
route exact GET "/static" { return local_response({
  version: .http11, status: 204, reason: "No Content", server: "nginx/1.29.7",
  date: .current, content_type: "", connection: .request,
  head_mode: .suppressBody, body: b""
}) }
unmatched POST { return local_response({
  version: .http11, status: 204, reason: "No Content", server: "unmatched",
  date: .current, content_type: "", connection: .request,
  head_mode: .suppressBody, body: b""
}) }
)rut";
    const std::string path =
        write_file("/tmp/rut_serve_loader_public_no_content", "app.rut", kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(rir::verify_module(program.rir.module).ok);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    REQUIRE_EQ(program.rir.module.strict_local_response_policy_count, 3u);
    REQUIRE_EQ(program.config.strict_local_response_policy_count, 3u);
    CHECK_EQ(program.config.pre_route_policy_id(kRouteMethodTrace), 1u);
    CHECK_EQ(program.config.unmatched_policy_ids[kRouteMethodPost], 3u);
    CHECK(program.config.has_exact_strict_local_response_inventory());
    CHECK_EQ(program.config.match_exact_strict_local_response({"/static", 7}, kRouteMethodGet), 2u);
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        const auto& loaded = program.config.strict_local_response_policies[i.index()];
        CHECK_EQ(strict_local_response_policy_profile(loaded),
                 StrictLocalResponseProfile::NoContent204);
        CHECK(loaded.content_type.ptr != nullptr);
        CHECK(loaded.body.ptr != nullptr);
        CHECK_EQ(loaded.content_type.len.value(), 0u);
        CHECK_EQ(loaded.body.len.value(), 0u);
        CHECK(program.config.strict_local_response_bytes_owned(loaded.content_type));
        CHECK(program.config.strict_local_response_bytes_owned(loaded.body));
    }
    program.rir.destroy();
    REQUIRE(program.config.strict_local_response_table_is_valid());
    CHECK(program.config.strict_local_response_policies[0].server.eq({"pre", 3}));
    CHECK(program.config.strict_local_response_policies[1].server.eq({"nginx/1.29.7", 12}));
    CHECK(program.config.strict_local_response_policies[2].server.eq({"unmatched", 9}));
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        CHECK(program.config.strict_local_response_bytes_owned(
            program.config.strict_local_response_policies[i.index()].content_type));
        CHECK(program.config.strict_local_response_bytes_owned(
            program.config.strict_local_response_policies[i.index()].body));
    }
    program.destroy();
    std::filesystem::remove(path);

    rir::Module mod{};
    mod.strict_local_response_policies[0] = synthetic_no_content_policy();
    mod.strict_local_response_policy_count = 1;
    mod.unmatched_policy_ids[kRouteMethodAny] = 1;
    REQUIRE(rir::verify_module_for_internal_propagation(mod).ok);
    REQUIRE(rir::verify_module(mod).ok);

    auto public_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*public_cfg, mod));
    REQUIRE(public_cfg->strict_local_response_table_is_valid());
    REQUIRE_EQ(public_cfg->strict_local_response_policy_count, 1u);
    CHECK(public_cfg->strict_local_response_policies[0].content_type.ptr != nullptr);
    CHECK(public_cfg->strict_local_response_policies[0].body.ptr != nullptr);

    auto internal_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config_for_internal_propagation(*internal_cfg, mod));
    REQUIRE(internal_cfg->strict_local_response_table_is_valid());
    REQUIRE_EQ(internal_cfg->strict_local_response_policy_count, 1u);
    const auto& owned = internal_cfg->strict_local_response_policies[0];
    CHECK_EQ(strict_local_response_policy_profile(owned), StrictLocalResponseProfile::NoContent204);
    CHECK(owned.content_type.ptr != nullptr);
    CHECK(owned.body.ptr != nullptr);
    CHECK_EQ(owned.content_type.len.value(), 0u);
    CHECK_EQ(owned.body.len.value(), 0u);
    CHECK_EQ(internal_cfg->strict_local_response_bytes_used, 22u);

    jit::JitEngine engine;
    REQUIRE(register_jit_routes(*public_cfg, mod, engine));
    REQUIRE(register_jit_routes(*internal_cfg, mod, engine));
    REQUIRE(register_jit_routes_for_internal_propagation(*internal_cfg, mod, engine));
    CHECK_EQ(internal_cfg->route_count, 0u);
    CHECK_EQ(internal_cfg->timer_count, 0u);
    REQUIRE(internal_cfg->strict_local_response_table_is_valid());

    auto mismatched = mod;
    mismatched.strict_local_response_policies[0].server = {"rut", 3};
    REQUIRE(rir::verify_module_for_internal_propagation(mismatched).ok);
    auto mismatch_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config_for_internal_propagation(*mismatch_cfg, mod));
    std::vector<u8> mismatch_before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(
        mismatch_before.data(), &mismatch_cfg->metadata(), sizeof(RouteConfigMetadata));
    CHECK_FALSE(register_jit_routes_for_internal_propagation(*mismatch_cfg, mismatched, engine));
    CHECK_EQ(__builtin_memcmp(
                 mismatch_before.data(), &mismatch_cfg->metadata(), sizeof(RouteConfigMetadata)),
             0);

    auto forged = mod;
    forged.strict_local_response_policies[0].body = {nullptr, 1};
    auto rejected = rut::make_mapped<RouteConfig>();
    REQUIRE(rejected->add_static("/kept", kRouteMethodGet, 207));
    std::vector<u8> rejected_before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(rejected_before.data(), &rejected->metadata(), sizeof(RouteConfigMetadata));
    CHECK_FALSE(populate_route_config_for_internal_propagation(*rejected, forged));
    CHECK_EQ(__builtin_memcmp(
                 rejected_before.data(), &rejected->metadata(), sizeof(RouteConfigMetadata)),
             0);
}

TEST(serve_loader, public_no_content_source_rejections_leave_runtime_config_unmodified) {
    const std::string base =
        "route exact GET \"/static\" { return local_response({ version: .http11, "
        "status: 204, reason: \"No Content\", server: \"nginx/1.29.7\", date: .current, "
        "content_type: \"\", connection: .request, head_mode: .suppressBody, "
        "body: b\"\" }) }";
    auto replace_once = [&](std::string value, const std::string& from, const std::string& to) {
        const auto pos = value.find(from);
        CHECK(pos != std::string::npos);
        if (pos == std::string::npos) return std::string{};
        value.replace(pos, from.size(), to);
        return value;
    };
    struct Rejection {
        std::string source;
        FrontendError code;
    };
    std::vector<Rejection> rejected;
    for (const char* status : {"199", "201", "205", "206", "304", "100"})
        rejected.push_back({replace_once(base, "status: 204", std::string("status: ") + status),
                            FrontendError::InvalidStatusCode});
    const std::string mutations[] = {
        replace_once(base, "reason: \"No Content\"", "reason: \"Not Content\""),
        replace_once(base, "reason: \"No Content\", ", ""),
        replace_once(base, "server: \"nginx/1.29.7\"", "server: \"\""),
        replace_once(base, ".http11", ".http10"),
        replace_once(base, "date: .current", "date: .static"),
        replace_once(base, "content_type: \"\"", "content_type: \"text/plain\""),
        replace_once(base, "connection: .request", "connection: .close"),
        replace_once(base, "head_mode: .suppressBody", "head_mode: .reject"),
        replace_once(base, "body: b\"\"", "body: b\"x\""),
    };
    for (const auto& mutation : mutations)
        rejected.push_back({mutation, FrontendError::UnsupportedSyntax});

    const std::string dir = "/tmp/rut_serve_loader_public_no_content_rejections";
    for (const auto& test : rejected) {
        const std::string path = write_file(dir, "app.rut", test.source.c_str());
        LoadedProgram program;
        LoadError err;
        CHECK_FALSE(load_rut_program(path.c_str(), program, err));
        CHECK_EQ(err.stage, LoadStage::Parse);
        CHECK(err.has_diag);
        CHECK_EQ(err.diag.code, test.code);
        CHECK_GT(err.diag.span.end, err.diag.span.start);
        CHECK_EQ(program.config.route_count, 0u);
        CHECK_EQ(program.config.strict_local_response_policy_count, 0u);
        CHECK_FALSE(program.config.has_strict_local_response_table_inventory());
        program.destroy();
    }
    std::filesystem::remove(dir + "/app.rut");
}

TEST(serve_loader, public_and_internal_no_content_population_roll_back_late_pool_failure) {
    std::string first_body(RouteConfig::kResponseBodyPoolBytes / 2 + 1, 'a');
    std::string second_body(RouteConfig::kResponseBodyPoolBytes / 2 + 1, 'b');
    rir::Module mod{};
    mod.strict_local_response_policies[0] = synthetic_no_content_policy();
    mod.strict_local_response_policy_count = 1;
    mod.unmatched_policy_ids[kRouteMethodAny] = 1;
    mod.response_bodies[0] = {first_body.data(), static_cast<u32>(first_body.size())};
    mod.response_bodies[1] = {second_body.data(), static_cast<u32>(second_body.size())};
    mod.response_body_count = 2;
    mod.upstreams[0].name = {"sentinel", 8};
    mod.upstream_count = 1;
    REQUIRE(rir::verify_module_for_internal_propagation(mod).ok);
    REQUIRE(rir::verify_module(mod).ok);

    auto rejects_atomically = [&](bool internal_propagation) {
        auto destination = rut::make_mapped<RouteConfig>();
        REQUIRE(destination->add_upstream("sentinel", 0x7f000001u, 9000).has_value());
        REQUIRE(destination->add_timer("kept", 4, 1000, sentinel_timer_handler));
        destination->firewall_default_allow = false;
        destination->firewall_allow_ips[0] = 0x01020304u;
        destination->firewall_allow_count = 1;
        destination->body_pool[RouteConfig::kResponseBodyPoolBytes - 1] = 'z';
        destination->response_bodies[RouteConfig::kMaxResponseBodies - 1] = {
            destination->body_pool + RouteConfig::kResponseBodyPoolBytes - 1, 1};
        destination
            ->strict_local_response_bytes[RouteConfig::kStrictLocalResponseBytesPoolBytes - 1] =
            'q';

        std::vector<u8> before(sizeof(RouteConfigMetadata));
        __builtin_memcpy(before.data(), &destination->metadata(), sizeof(RouteConfigMetadata));
        const bool populated =
            internal_propagation ? populate_route_config_for_internal_propagation(*destination, mod)
                                 : populate_route_config(*destination, mod);
        CHECK_FALSE(populated);
        CHECK_EQ(
            __builtin_memcmp(before.data(), &destination->metadata(), sizeof(RouteConfigMetadata)),
            0);
        CHECK_EQ(destination->upstream_count, 1u);
        CHECK_EQ(destination->route_count, 0u);
        CHECK_EQ(destination->timer_count, 1u);
        CHECK_EQ(destination->response_body_count, 0u);
        CHECK_EQ(destination->body_pool_used, 0u);
        CHECK_EQ(destination->response_policy_count, 0u);
        CHECK_EQ(destination->failure_policy_count, 0u);
        CHECK_EQ(destination->policy_bundle_count, 0u);
        CHECK_EQ(destination->strict_local_response_policy_count, 0u);
        CHECK_EQ(destination->strict_local_response_bytes_used, 0u);
        CHECK_EQ(destination->exact_strict_local_response_binding_count, 0u);
        CHECK_EQ(destination->firewall_allow_count, 1u);
        CHECK_FALSE(destination->firewall_default_allow);
    };
    rejects_atomically(false);
    rejects_atomically(true);
}

TEST(serve_loader, forward_preflight_mode_reaches_owned_routes_and_deferred_publication_rejects) {
    static constexpr char kSource[] = R"rut(
upstream b at "127.0.0.1:9000"
route GET "/buffered" {
    return forward(b, load_balance: .roundRobin,
        response_policy: { version: .http11, framing: .contentLength,
            connection: .request, server: "s", date: .current, hide_headers: [] },
        failure_policy: { version: .http11, status: 502, reason: "Bad Gateway",
            content_type: "text/plain", server: "s", date: .current,
            connection: .request, body: b"bad" },
        timeout_failure_policy: { version: .http11, status: 504,
            reason: "Gateway Time-out", content_type: "text/plain", server: "s",
            date: .current, connection: .request, body: b"slow" },
        response_read_timeout: 1s,
        response_buffering: .completeContentLength)
}
route GET "/plain" { return 204 }
)rut";
    const std::string path =
        write_file("/tmp/rut_serve_loader_forward_preflight", "app.rut", kSource);

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.func_count, 2u);
    REQUIRE_EQ(program.config.route_count, 2u);
    CHECK_EQ(program.rir.module.functions[0].forward_preflight_mode,
             ForwardPreflightMode::EagerDirect);
    CHECK_EQ(program.rir.module.functions[0].preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(program.config.routes[0].forward_preflight_mode, ForwardPreflightMode::EagerDirect);
    CHECK_EQ(program.config.routes[0].preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(program.config.routes[1].forward_preflight_mode, ForwardPreflightMode::None);
    CHECK_EQ(program.config.routes[1].preflight_forward_policy_bundle_id, 0u);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);
    CHECK_EQ(program.config.policy_bundles[0].response_buffering,
             ForwardResponseBufferingMode::CompleteContentLength);

    auto unpublished = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*unpublished, program.rir.module));
    REQUIRE_EQ(unpublished->route_count, 0u);
    const u32 upstream_count = unpublished->upstream_count;
    const u32 policy_bundle_count = unpublished->policy_bundle_count;
    std::vector<u8> unpublished_before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(
        unpublished_before.data(), &unpublished->metadata(), sizeof(RouteConfigMetadata));
    program.rir.module.functions[0].forward_preflight_mode =
        ForwardPreflightMode::AfterCanonicalSelection;
    CHECK_FALSE(register_jit_routes(*unpublished, program.rir.module, program.engine));
    CHECK_EQ(unpublished->route_count, 0u);
    CHECK_EQ(unpublished->upstream_count, upstream_count);
    CHECK_EQ(unpublished->policy_bundle_count, policy_bundle_count);
    CHECK_EQ(__builtin_memcmp(
                 unpublished_before.data(), &unpublished->metadata(), sizeof(RouteConfigMetadata)),
             0);

    program.rir.module.functions[0].forward_preflight_mode = ForwardPreflightMode::EagerDirect;
    program.rir.destroy();
    CHECK_EQ(program.config.routes[0].forward_preflight_mode, ForwardPreflightMode::EagerDirect);
    CHECK_EQ(program.config.routes[0].preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(program.config.routes[1].forward_preflight_mode, ForwardPreflightMode::None);
    program.destroy();
}

TEST(serve_loader, eighty_route_source_registers_all_routes) {
    const std::string dir = "/tmp/rut_serve_loader_eighty_routes";
    const std::string source = make_eighty_route_source();
    const std::string path = write_file(dir, "app.rut", source.c_str());

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 80u);

    const RouteEntry& first = program.config.routes[0];
    CHECK_EQ(first.method, kRouteMethodGet);
    CHECK_EQ(first.path_len, 11u);
    CHECK(std::string(first.path, first.path_len) == "/capacity/0");

    const RouteEntry& last = program.config.routes[79];
    CHECK_EQ(last.method, kRouteMethodPost);
    CHECK_EQ(last.path_len, 12u);
    CHECK(std::string(last.path, last.path_len) == "/capacity/79");
    program.destroy();
}

TEST(serve_loader, six_hundred_fifty_three_slot_source_registers_owned_routes) {
    const std::string dir = "/tmp/rut_serve_loader_653_tokens";
    const std::string source = make_653_slot_route_source();
    const std::string path = write_file(dir, "app.rut", source.c_str());

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK_EQ(program.listener.port, 0u);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    REQUIRE_EQ(program.config.route_count, 93u);

    const RouteEntry& first = program.config.routes[0];
    CHECK_EQ(first.method, kRouteMethodGet);
    CHECK_EQ(first.path_len, 11u);
    CHECK(std::string(first.path, first.path_len) == "/capacity/0");

    const RouteEntry& last = program.config.routes[92];
    CHECK_EQ(last.method, kRouteMethodAny);
    CHECK_EQ(last.path_len, 12u);
    CHECK(std::string(last.path, last.path_len) == "/capacity/92");
    program.destroy();
}

TEST(serve_loader, above_legacy_token_bound_source_registers_all_owned_routes) {
    const std::string dir = "/tmp/rut_serve_loader_legacy_token_bound";
    const std::string source = make_above_legacy_token_bound_source();
    const auto lexed = lex({source.data(), static_cast<u32>(source.size())});
    REQUIRE(lexed);
    REQUIRE_EQ(lexed->tokens.len, 853u);
    static_assert(853u > 768u);
    REQUIRE_LE(lexed->tokens.len, LexedTokens::kMaxTokens);
    const std::string path = write_file(dir, "app.rut", source.c_str());

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 92u);
    CHECK(program.jit_inited);
    CHECK_EQ(program.rir.module.func_count, 92u);
    CHECK_EQ(program.config.routes[0].method, kRouteMethodGet);
    CHECK_EQ(program.config.routes[91].method, kRouteMethodPost);
    CHECK(std::string(program.config.routes[91].path, program.config.routes[91].path_len) ==
          "/capacity/91");
    REQUIRE_EQ(program.config.exact_strict_local_response_binding_count, 4u);
    REQUIRE_EQ(program.config.strict_local_response_policy_count, 1u);
    const auto exact = program.config.match_exact_strict_local_response_views(
        lit_str("/capacity/95"), lit_str("/capacity/95"), kRouteMethodGet);
    REQUIRE_EQ(exact.state, ExactStrictLocalResponseMatchState::Match);
    CHECK(program.config.strict_local_response_policy_id_is_owned(exact.policy_id));
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, over_token_bound_fails_lex_without_partial_publication) {
    const std::string dir = "/tmp/rut_serve_loader_over_token_bound";
    const std::string source = make_ident_stream(LexedTokens::kMaxTokens);
    const std::string path = write_file(dir, "app.rut", source.c_str());

    LoadedProgram program;
    LoadError err;
    REQUIRE_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK_EQ(err.stage, LoadStage::Lex);
    CHECK(err.has_diag);
    CHECK_EQ(err.diag.code, FrontendError::TooManyTokens);
    CHECK_EQ(err.diag.span.start, static_cast<u32>(source.size()));
    CHECK_EQ(err.diag.span.end, static_cast<u32>(source.size()));
    CHECK_EQ(err.diag.span.line, 1u);
    CHECK_EQ(err.diag.span.col,
             test::checked_test_sum<decltype(err.diag.span.col)>(source.size(), 1u));
    CHECK_FALSE(program.jit_inited);
    CHECK_EQ(program.rir.module.func_count, 0u);
    CHECK_EQ(program.config.route_count, 0u);
    CHECK_EQ(program.config.upstream_count, 0u);
    CHECK_EQ(program.config.policy_bundle_count, 0u);
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, source_listener_metadata_is_owned_by_loaded_program) {
    const std::string dir = "/tmp/rut_serve_loader_listener";
    const std::string path = write_file(dir,
                                        "app.rut",
                                        "listen :0\n"
                                        "route GET \"/\" { return 200 }\n");

    LoadedProgram program;
    program.has_listener = true;
    program.listener = {ListenerAddress::IPv4Exact, ListenerTransport::Tls, 8443u, 0x7f000001u};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK_EQ(program.listener.port, 0u);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.ipv4_host, 0u);

    // destroy() must clear address metadata just as load_rut_program() does at
    // entry; a reused owner must never retain a prior exact-address value.
    program.listener = {ListenerAddress::IPv4Exact, ListenerTransport::Tls, 8443u, 0x7f000001u};
    program.destroy();
    CHECK(!program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
}

TEST(serve_loader, source_access_log_metadata_is_owned_and_reuses_without_stale_bytes) {
    const std::string dir = "/tmp/rut_serve_loader_access_log_owned";
    std::filesystem::remove_all(dir);
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "accessLog { path: \"/var/log/rut/request-length.log\", format: "
                   "downstreamRequestBytes, publication: live }\n"
                   "route GET \"/\" { return 200 }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(program.access_log.present);
    CHECK(program.access_log.format == AccessLogFormatProfile::DownstreamRequestBytesLine);
    CHECK(program.access_log.publication == AccessLogPublicationProfile::LiveEachRecord);
    CHECK_EQ(program.access_log.path_len, 31u);
    CHECK_EQ(std::string(program.access_log.path, program.access_log.path_len),
             "/var/log/rut/request-length.log");
    CHECK_EQ(program.access_log.path[program.access_log.path_len], '\0');
    CHECK(access_log_sink_spec_valid(program.access_log));

    // AST/HIR/MIR have already been destroyed by load_rut_program. Remove the remaining source
    // and compiler owners and prove this process-start declaration is inline owned metadata.
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0;
    REQUIRE(std::filesystem::remove(path));
    CHECK_EQ(std::string(program.access_log.path, program.access_log.path_len),
             "/var/log/rut/request-length.log");
    CHECK(access_log_sink_spec_valid(program.access_log));

    program.destroy();
    CHECK_FALSE(program.access_log.present);
    CHECK(program.access_log.format == AccessLogFormatProfile::None);
    CHECK(program.access_log.publication == AccessLogPublicationProfile::None);
    CHECK_EQ(program.access_log.path_len, 0u);
    for (char byte : program.access_log.path) CHECK_EQ(byte, '\0');

    const std::string boundary_path = "/" + std::string(kAccessLogSinkPathMax - 1u, 'p');
    const std::string boundary_source = "accessLog { path: \"" + boundary_path +
                                        "\", format: downstreamRequestBytes, publication: live }\n";
    write_file(dir, "app.rut", boundary_source.c_str());
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(program.access_log.present);
    CHECK_EQ(program.access_log.path_len, kAccessLogSinkPathMax);
    CHECK_EQ(std::string(program.access_log.path, program.access_log.path_len), boundary_path);
    CHECK_EQ(program.access_log.path[kAccessLogSinkPathMax], '\0');
    CHECK(access_log_sink_spec_valid(program.access_log));
    program.destroy();

    write_file(dir,
               "app.rut",
               "accessLog { path: \"/var/log/rut/host.log\", format: downstreamHost, "
               "publication: live }\nroute GET \"/\" { return 204 }\n");
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(program.access_log.present);
    CHECK(program.access_log.format == AccessLogFormatProfile::DownstreamHost);
    CHECK(program.access_log.publication == AccessLogPublicationProfile::LiveEachRecord);
    CHECK(access_log_sink_spec_valid(program.access_log));
    program.destroy();

    // Absence on the same owner must replace, not retain, either prior declaration.
    write_file(dir, "app.rut", "route GET \"/\" { return 204 }\n");
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK_FALSE(program.access_log.present);
    CHECK(program.access_log.format == AccessLogFormatProfile::None);
    CHECK(program.access_log.publication == AccessLogPublicationProfile::None);
    CHECK_EQ(program.access_log.path_len, 0u);
    for (char byte : program.access_log.path) CHECK_EQ(byte, '\0');
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, nginx_http_profile_lowering_loads_owned_access_log_and_proxy_inventory) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_http_profile_access_log";
    std::filesystem::remove_all(dir);
    const std::string path = dir + "/app.rut";
    static constexpr char kAccessPath[] = "/var/log/rut/generated-request-length.log";
    std::string generated;
    {
        std::string nginx_source =
            "http { log_format compat \"$request_length\"; access_log " + std::string(kAccessPath) +
            " compat; server { listen 127.0.0.1:8088; location / { proxy_pass "
            "http://127.0.0.1:9002; } } }";
        const auto parsed =
            nginx::parse_http_profile({nginx_source.data(), static_cast<u32>(nginx_source.size())});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        std::fill(nginx_source.begin(), nginx_source.end(), 'x');
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8088u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    REQUIRE_EQ(program.config.upstream_count, 1u);
    REQUIRE_EQ(program.config.upstreams[0].addr_count, 1u);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 9002u);
    REQUIRE_EQ(program.config.route_count, 3u);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        CHECK_EQ(program.config.routes[i.index()].path_len, 1u);
        CHECK_EQ(program.config.routes[i.index()].path[0], '/');
    }
    REQUIRE(program.access_log.present);
    CHECK(program.access_log.format == AccessLogFormatProfile::DownstreamRequestBytesLine);
    CHECK(program.access_log.publication == AccessLogPublicationProfile::LiveEachRecord);
    CHECK_EQ(std::string(program.access_log.path, program.access_log.path_len), kAccessPath);
    CHECK_EQ(program.access_log.path[program.access_log.path_len], '\0');
    CHECK(access_log_sink_spec_valid(program.access_log));

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK_EQ(std::string(program.access_log.path, program.access_log.path_len), kAccessPath);
    CHECK(access_log_sink_spec_valid(program.access_log));

    program.destroy();
    write_file(dir, "app.rut", "route GET \"/\" { return 204 }\n");
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK_FALSE(program.access_log.present);
    CHECK_EQ(program.access_log.path_len, 0u);
    for (char byte : program.access_log.path) CHECK_EQ(byte, '\0');
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, nginx_retained_header_lowering_executes_owned_framing_selection) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_retained_header_selection";
    std::filesystem::remove_all(dir);
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        std::string nginx_source =
            "server { listen 127.0.0.1:8080; location / { proxy_pass "
            "http://127.0.0.1:9000; } }";
        const auto parsed =
            nginx::parse({nginx_source.data(), static_cast<u32>(nginx_source.size())});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        write_file(dir, "app.rut", generated.c_str());
        std::fill(nginx_source.begin(), nginx_source.end(), 'x');
    }
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE(program.jit_inited);
    REQUIRE_EQ(program.config.upstream_count, 1u);
    CHECK_EQ(program.config.upstreams[0].addr_count, 1u);
    CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0x7f000001u);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 9000u);

    static constexpr u8 kRoot[] = {'/'};
    const RouteEntry* get = program.config.match(kRoot, 1u, kRouteMethodGet);
    REQUIRE(get != nullptr);
    REQUIRE_EQ(get->action, RouteAction::JitHandler);
    REQUIRE_EQ(get->upstream_id, 0u);
    REQUIRE(get->fn != nullptr);
    CHECK_EQ(get->forward_preflight_mode, ForwardPreflightMode::AfterRequestFramingSelection);
    REQUIRE(program.config.policy_bundle_id_is_valid(get->preflight_forward_policy_bundle_id));
    const u16 bundle_id = get->preflight_forward_policy_bundle_id;
    const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
    CHECK_EQ(bundle.response_read_timeout_seconds, 60u);
    CHECK_EQ(bundle.response_buffering, ForwardResponseBufferingMode::CompleteContentLength);
    REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
    REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
    REQUIRE(program.config.timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id));

    const auto& response =
        fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
    CHECK(response_policy_spec_valid(response));
    CHECK_EQ(response.version, ResponsePolicyVersion::Http11);
    CHECK_EQ(response.framing, ResponsePolicyFraming::ContentLength);
    CHECK_EQ(response.connection, ResponsePolicyConnection::Request);
    CHECK_EQ(response.date, ResponsePolicyDate::Current);
    CHECK_EQ(response.head_mode, ResponsePolicyHeadMode::Reject);
    CHECK(response.server.eq({"nginx/1.29.7", 12u}));
    CHECK_EQ(response.hide_header_count, 3u);
    CHECK(response_policy_hides_header(response, {"Date", 4u}));
    CHECK(response_policy_hides_header(response, {"Server", 6u}));
    CHECK(response_policy_hides_header(response, {"X-Pad", 5u}));

    const auto& failure =
        fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
    const auto& timeout =
        fixture_policy_at(program.config.failure_policies, bundle.timeout_failure_policy_id);
    CHECK(forward_failure_policy_spec_valid(failure));
    CHECK(forward_timeout_failure_policy_spec_valid(timeout));
    CHECK_EQ(failure.status_code, 502u);
    CHECK_EQ(timeout.status_code, 504u);
    CHECK(failure.reason.eq({"Bad Gateway", 11u}));
    CHECK(timeout.reason.eq({"Gateway Time-out", 16u}));
    CHECK(failure.server.eq({"nginx/1.29.7", 12u}));
    CHECK(timeout.server.eq({"nginx/1.29.7", 12u}));
    CHECK_GT(failure.body.len.value(), 0u);
    CHECK_GT(timeout.body.len.value(), 0u);

    // RIR, mapped source, and the converter/parser owners can all disappear
    // after publication; the JIT function and copied RouteConfig remain live.
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));

    const auto invoke = [&](const char* request, RequestPolicyId expected_policy) {
        const u32 request_len = static_cast<u32>(strlen(request));
        const u64 packed =
            get->fn(nullptr, nullptr, reinterpret_cast<const u8*>(request), request_len, nullptr);
        const auto result = jit::HandlerResult::unpack(packed);
        REQUIRE_EQ(result.action, jit::HandlerAction::ForwardBundle);
        CHECK_EQ(result.status_code, static_cast<u16>(expected_policy));
        CHECK_EQ(result.upstream_id, 0u);
        CHECK_EQ(result.next_state, bundle_id);
    };
    invoke("GET / HTTP/1.1\r\nHost: client.example\r\n\r\n",
           RequestPolicyId::Http11FixedTrimSpPreserveHtab);
    invoke("GET / HTTP/1.1\r\nHost: client.example\r\nContent-Length: 0\r\n\r\n",
           RequestPolicyId::Http11FixedStrip);
    invoke("GET / HTTP/1.1\r\nHost: client.example\r\nContent-Length: 4\r\n\r\nbody",
           RequestPolicyId::Http11FixedStrip);

    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, failed_access_log_frontend_clears_poisoned_owned_metadata) {
    const std::string dir = "/tmp/rut_serve_loader_access_log_failed";
    std::filesystem::remove_all(dir);
    const auto poison = [](LoadedProgram& program) {
        program.access_log.present = true;
        program.access_log.format = AccessLogFormatProfile::DownstreamRequestBytesLine;
        program.access_log.publication = AccessLogPublicationProfile::LiveEachRecord;
        program.access_log.path_len = 255u;
        for (char& byte : program.access_log.path) byte = 'X';
    };
    const auto check_clear = [&](const LoadedProgram& program) {
        CHECK_FALSE(program.access_log.present);
        CHECK(program.access_log.format == AccessLogFormatProfile::None);
        CHECK(program.access_log.publication == AccessLogPublicationProfile::None);
        CHECK_EQ(program.access_log.path_len, 0u);
        for (char byte : program.access_log.path) CHECK_EQ(byte, '\0');
    };

    LoadedProgram program;
    LoadError err;
    poison(program);
    std::string path =
        write_file(dir,
                   "app.rut",
                   "accessLog { path: \"/var/log/rut/a.log\", format: downstreamRequestBytes, "
                   "publication: live, }\n");
    REQUIRE_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK(err.stage == LoadStage::Parse);
    check_clear(program);
    program.destroy();

    poison(program);
    write_file(dir,
               "app.rut",
               "accessLog { path: \"/var/log/rut/a.log\", format: downstreamRequestBytes, "
               "publication: live }\n"
               "accessLog { path: \"/var/log/rut/b.log\", format: downstreamRequestBytes, "
               "publication: live }\n");
    REQUIRE_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK(err.stage == LoadStage::Analyze);
    check_clear(program);
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, failed_listener_parse_resets_poisoned_endpoint_and_owner_is_reusable) {
    const std::string dir = "/tmp/rut_serve_loader_failed_listener_reset";
    const std::string path =
        write_file(dir, "app.rut", "listen 127.0.0.1 :80\nroute GET \"/\" { return 200 }\n");

    LoadedProgram program;
    program.has_listener = true;
    program.listener = {ListenerAddress::IPv4Exact, ListenerTransport::Tls, 9443u, 0xcb007109u};
    LoadError err;
    CHECK_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK(err.stage == LoadStage::Parse);
    CHECK(err.has_diag);
    REQUIRE(program.src_map != nullptr);
    CHECK_GT(program.src_map_len, 0u);
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);

    // A failed load owns its mapped source until the caller releases the
    // partial program. Clean it before reusing the same owner.
    program.destroy();
    CHECK(program.src_map == nullptr);
    CHECK_EQ(program.src_map_len, 0u);

    write_file(dir,
               "app.rut",
               "listen 203.0.113.9:65535\n"
               "route GET \"/\" { return 200 }\n");
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 65535u);
    CHECK_EQ(program.listener.ipv4_host, 0xcb007109u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, exact_ipv4_listener_metadata_survives_frontend_and_source_lifetimes) {
    const std::string dir = "/tmp/rut_serve_loader_exact_listener";
    const std::string path = write_file(dir,
                                        "app.rut",
                                        "listen 127.0.0.1:0\n"
                                        "route GET \"/\" { return 200 }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 0u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    REQUIRE_EQ(program.config.route_count, 1u);

    // load_rut_program has already destroyed AST/HIR/MIR. Remove every remaining
    // compiler/source owner and prove the process-start endpoint is an inline,
    // owned ListenerSpec rather than a view into any of them.
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 0u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);

    program.destroy();
    CHECK(!program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);

    // Reuse the same owner for the legacy spelling. Load entry and HIR copy must
    // replace, not retain, the prior exact address metadata.
    write_file(dir,
               "app.rut",
               "listen :0\n"
               "route GET \"/\" { return 200 }\n");
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 0u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, nginx_exact_loopback_generated_source_owns_listener_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_listener";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8080; "
            "location / { proxy_pass http://127.0.0.1:9000; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    REQUIRE_EQ(program.config.route_count, 3u);
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    program.destroy();

    {
        char nginx_source[] =
            "server { listen *:8081; "
            "location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'z');
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8081u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, nginx_exact_loopback_no_content_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_no_content";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8080; "
            "location = /static { return 204; } "
            "location / { proxy_pass http://127.0.0.1:9000; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError err;
    const auto check_root_forward_inventory = [&](u16 expected_backend_port) {
        REQUIRE_EQ(program.config.route_count, 3u);
        u32 head_count = 0u;
        u32 get_count = 0u;
        u32 any_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            const RouteEntry& route = program.config.routes[i.index()];
            CHECK_EQ(route.path_len, 1u);
            CHECK_EQ(route.path[0], '/');
            CHECK(route.action == RouteAction::JitHandler);
            CHECK_FALSE(route.needs_req_body);
            if (route.method == kRouteMethodHead) test::add_test_count(head_count);
            if (route.method == kRouteMethodGet) test::add_test_count(get_count);
            if (route.method == kRouteMethodAny) test::add_test_count(any_count);
        }
        CHECK_EQ(head_count, 1u);
        CHECK_EQ(get_count, 1u);
        CHECK_EQ(any_count, 1u);

        static constexpr u8 kRoot[] = {'/'};
        const RouteEntry* head = program.config.match(kRoot, 1u, kRouteMethodHead);
        const RouteEntry* get = program.config.match(kRoot, 1u, kRouteMethodGet);
        const RouteEntry* post = program.config.match(kRoot, 1u, kRouteMethodPost);
        REQUIRE(head != nullptr);
        REQUIRE(get != nullptr);
        REQUIRE(post != nullptr);
        CHECK_NE(head, get);
        CHECK_NE(head, post);
        CHECK_NE(get, post);
        CHECK_EQ(head->method, kRouteMethodHead);
        CHECK_EQ(get->method, kRouteMethodGet);
        CHECK_EQ(post->method, kRouteMethodAny);
        CHECK(head->action == RouteAction::JitHandler);
        CHECK(get->action == RouteAction::JitHandler);
        CHECK(post->action == RouteAction::JitHandler);

        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_backend_port);
    };
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_root_forward_inventory(9000u);
    REQUIRE_EQ(program.config.exact_strict_local_response_binding_count, 1u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    CHECK_NE(program.config.pre_route_policy_id(kRouteMethodTrace), 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodOptions], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodConnect], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodAny], 0u);
    const auto exact = program.config.match_exact_strict_local_response_views(
        lit_str("/static"), lit_str("/static"), kRouteMethodGet);
    REQUIRE(exact.state == ExactStrictLocalResponseMatchState::Match);
    REQUIRE(program.config.strict_local_response_policy_id_is_owned(exact.policy_id));
    const auto& policy =
        fixture_policy_at(program.config.strict_local_response_policies, exact.policy_id);
    CHECK_EQ(strict_local_response_policy_profile(policy),
             StrictLocalResponseProfile::NoContent204);
    CHECK_EQ(policy.status_code, 204u);
    CHECK(policy.reason.eq(lit_str("No Content")));
    CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
    CHECK_EQ(policy.content_type.len.value(), 0u);
    CHECK_EQ(policy.body.len.value(), 0u);
    CHECK(program.config.strict_local_response_bytes_owned(policy.content_type));
    CHECK(program.config.strict_local_response_bytes_owned(policy.body));

    // Remove every source/frontend owner while preserving the process-owned
    // endpoint, routing table and normalized exact action.
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_root_forward_inventory(9000u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    const auto retained = program.config.match_exact_strict_local_response_views(
        lit_str("/static"), lit_str("/static"), kRouteMethodGet);
    REQUIRE(retained.state == ExactStrictLocalResponseMatchState::Match);
    REQUIRE(program.config.strict_local_response_policy_id_is_owned(retained.policy_id));
    CHECK_EQ(strict_local_response_policy_profile(fixture_policy_at(
                 program.config.strict_local_response_policies, retained.policy_id)),
             StrictLocalResponseProfile::NoContent204);

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.exact_strict_local_response_binding_count, 0u);

    // Reuse the same owner for a converter-generated wildcard root proxy with
    // no exact action; neither address nor action inventory may survive.
    {
        char nginx_source[] =
            "server { listen *:8081; "
            "location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8081u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.exact_strict_local_response_binding_count, 0u);
    CHECK_FALSE(program.config.has_exact_strict_local_response_inventory());
    check_root_forward_inventory(9001u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, nginx_exact_loopback_max_body_output_is_owned_and_reuses_cleanly) {
    constexpr u32 kBodyLen = nginx::kMaxLocalReturnBodyLen;
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_max_body";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        const std::string body(kBodyLen, 'a');
        std::string nginx_source =
            "server { listen 127.0.0.1:8082; location / { "
            "proxy_pass http://127.0.0.1:9000; } location = /static { return 200 \"" +
            body + "\"; } }";
        const auto parsed =
            nginx::parse({nginx_source.data(), static_cast<u32>(nginx_source.size())});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        std::fill(nginx_source.begin(), nginx_source.end(), 'x');
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError err;
    const auto check_root_inventory = [&](u16 expected_backend_port) {
        REQUIRE_EQ(program.config.route_count, 3u);
        u32 head_count = 0u;
        u32 get_count = 0u;
        u32 any_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            const RouteEntry& route = program.config.routes[i.index()];
            CHECK_EQ(route.path_len, 1u);
            CHECK_EQ(route.path[0], '/');
            CHECK(route.action == RouteAction::JitHandler);
            CHECK_FALSE(route.needs_req_body);
            if (route.method == kRouteMethodHead) test::add_test_count(head_count);
            if (route.method == kRouteMethodGet) test::add_test_count(get_count);
            if (route.method == kRouteMethodAny) test::add_test_count(any_count);
        }
        CHECK_EQ(head_count, 1u);
        CHECK_EQ(get_count, 1u);
        CHECK_EQ(any_count, 1u);
        static constexpr u8 kRoot[] = {'/'};
        const RouteEntry* head = program.config.match(kRoot, 1u, kRouteMethodHead);
        const RouteEntry* get = program.config.match(kRoot, 1u, kRouteMethodGet);
        const RouteEntry* post = program.config.match(kRoot, 1u, kRouteMethodPost);
        REQUIRE(head != nullptr);
        REQUIRE(get != nullptr);
        REQUIRE(post != nullptr);
        CHECK_EQ(head->method, kRouteMethodHead);
        CHECK_EQ(get->method, kRouteMethodGet);
        CHECK_EQ(post->method, kRouteMethodAny);
        CHECK_NE(head, get);
        CHECK_NE(head, post);
        CHECK_NE(get, post);

        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_backend_port);
    };
    const auto check_exact_bodyful = [&] {
        REQUIRE_EQ(program.config.exact_strict_local_response_binding_count, 1u);
        REQUIRE(program.config.strict_local_response_table_is_valid());
        const auto exact = program.config.match_exact_strict_local_response_views(
            lit_str("/static"), lit_str("/static"), kRouteMethodGet);
        REQUIRE(exact.state == ExactStrictLocalResponseMatchState::Match);
        REQUIRE(program.config.strict_local_response_policy_id_is_owned(exact.policy_id));
        const auto& binding = program.config.exact_strict_local_response_bindings[0];
        CHECK_EQ(binding.method, kRouteMethodAny);
        CHECK_EQ(binding.path_view, ExactPathView::SlashNormalized);
        CHECK((Str{binding.path, binding.path_len}.eq(lit_str("/static"))));
        const auto& policy =
            fixture_policy_at(program.config.strict_local_response_policies, exact.policy_id);
        CHECK_EQ(strict_local_response_policy_profile(policy),
                 StrictLocalResponseProfile::Representation200);
        CHECK_EQ(policy.status_code, 200u);
        CHECK(policy.version == StrictLocalResponseVersion::Http11);
        CHECK(policy.reason.eq(lit_str("OK")));
        CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
        CHECK(policy.date == StrictLocalResponseDate::Current);
        CHECK(policy.content_type.eq(lit_str("text/plain")));
        CHECK(policy.connection == StrictLocalResponseConnection::Request);
        CHECK(policy.head_mode == StrictLocalResponseHeadMode::SuppressBody);
        REQUIRE_EQ(policy.body.len.value(), kBodyLen);
        REQUIRE(program.config.strict_local_response_bytes_owned(policy.body));
        CHECK(std::all_of(policy.body.ptr,
                          policy.body.ptr + policy.body.len.value(),
                          [](char byte) { return byte == 'a'; }));
        CHECK(program.config.strict_local_response_bytes_owned(policy.reason));
        CHECK(program.config.strict_local_response_bytes_owned(policy.server));
        CHECK(program.config.strict_local_response_bytes_owned(policy.content_type));
        CHECK(program.config.strict_local_response_bytes_owned(policy.body));
        CHECK(program.config
                  .match_exact_strict_local_response_views(
                      lit_str("/"), lit_str("/"), kRouteMethodGet)
                  .state == ExactStrictLocalResponseMatchState::Miss);
    };

    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8082u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_NE(program.config.pre_route_policy_id(kRouteMethodTrace), 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodOptions], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodConnect], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodAny], 0u);
    check_root_inventory(9000u);
    check_exact_bodyful();

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8082u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_root_inventory(9000u);
    check_exact_bodyful();

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.exact_strict_local_response_binding_count, 0u);

    {
        char nginx_source[] =
            "server { listen *:8083; "
            "location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8083u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.exact_strict_local_response_binding_count, 0u);
    CHECK_FALSE(program.config.has_exact_strict_local_response_inventory());
    // TRACE and CONNECT share the same owned 405 policy; OPTIONS and the
    // method-omitted fallback own the two distinct 400 profiles.
    REQUIRE_EQ(program.config.strict_local_response_policy_count, 3u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < program.config.strict_local_response_policy_count;
         ++i) {
        const auto& policy = program.config.strict_local_response_policies[i.index()];
        CHECK_NE(strict_local_response_policy_profile(policy),
                 StrictLocalResponseProfile::Representation200);
        CHECK_FALSE(policy.body.eq(lit_str("successor-static")));
    }
    check_root_inventory(9001u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, nginx_exact_loopback_fixed_302_output_is_owned_and_reuses_cleanly) {
    static constexpr char kRedirectBody[] =
        "<html>\r\n"
        "<head><title>302 Found</title></head>\r\n"
        "<body>\r\n"
        "<center><h1>302 Found</h1></center>\r\n"
        "<hr><center>nginx/1.29.7</center>\r\n"
        "</body>\r\n"
        "</html>\r\n";
    static_assert(sizeof(kRedirectBody) - 1u == 145u);
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_302";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8084; "
            "location = /old { return 302 http://redirect.example/new; } "
            "location / { proxy_pass http://127.0.0.1:9000; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 5878u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    const auto check_root_inventory = [&](u16 expected_backend_port) {
        REQUIRE_EQ(program.config.route_count, 3u);
        u32 head_count = 0u;
        u32 get_count = 0u;
        u32 any_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            const RouteEntry& route = program.config.routes[i.index()];
            CHECK_EQ(route.path_len, 1u);
            CHECK_EQ(route.path[0], '/');
            CHECK(route.action == RouteAction::JitHandler);
            CHECK_FALSE(route.needs_req_body);
            if (route.method == kRouteMethodHead) test::add_test_count(head_count);
            if (route.method == kRouteMethodGet) test::add_test_count(get_count);
            if (route.method == kRouteMethodAny) test::add_test_count(any_count);
        }
        CHECK_EQ(head_count, 1u);
        CHECK_EQ(get_count, 1u);
        CHECK_EQ(any_count, 1u);
        static constexpr u8 kRoot[] = {'/'};
        const RouteEntry* head = program.config.match(kRoot, 1u, kRouteMethodHead);
        const RouteEntry* get = program.config.match(kRoot, 1u, kRouteMethodGet);
        const RouteEntry* post = program.config.match(kRoot, 1u, kRouteMethodPost);
        REQUIRE(head != nullptr);
        REQUIRE(get != nullptr);
        REQUIRE(post != nullptr);
        CHECK_EQ(head->method, kRouteMethodHead);
        CHECK_EQ(get->method, kRouteMethodGet);
        CHECK_EQ(post->method, kRouteMethodAny);
        CHECK_NE(head, get);
        CHECK_NE(head, post);
        CHECK_NE(get, post);

        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_backend_port);
    };
    const auto find_linked_redirect_policy_id = [&](u16& policy_id) {
        policy_id = 0u;
        u32 redirect_returns = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.rir.module.func_count; ++i) {
            const auto& function = program.rir.module.functions[i.index()];
            if (function.http_method != kRouteMethodGet || !function.route_pattern.eq(lit_str("/")))
                continue;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
                 ++block) {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                     instruction < function.blocks[block.index()].inst_count;
                     ++instruction) {
                    const auto& inst = function.blocks[block.index()].insts[instruction.index()];
                    if (inst.op != rir::Opcode::RetRedirect) continue;
                    test::add_test_count(redirect_returns);
                    REQUIRE_GT(inst.imm.i32_val, 0);
                    REQUIRE_LE(static_cast<u32>(inst.imm.i32_val),
                               program.rir.module.redirect_policy_count);
                    policy_id = static_cast<u16>(inst.imm.i32_val);
                }
            }
        }
        REQUIRE_EQ(redirect_returns, 1u);
        REQUIRE_NE(policy_id, 0u);
        REQUIRE(program.config.redirect_policy_id_is_valid(policy_id));
    };
    const auto check_redirect = [&](u16 policy_id) {
        REQUIRE(program.config.redirect_policy_id_is_valid(policy_id));
        const auto& policy = fixture_policy_at(program.config.redirect_policies, policy_id);
        CHECK(program.config.redirect_policy_strings_are_owned(policy));
        CHECK(policy.scheme == RedirectPolicyScheme::Http);
        CHECK(policy.authority == RedirectPolicyAuthority::Static);
        CHECK(policy.port == RedirectPolicyPort::Omit);
        CHECK(policy.path == RedirectPolicyPath::Static);
        CHECK(policy.query == RedirectPolicyQuery::Discard);
        CHECK(policy.date == RedirectPolicyDate::Current);
        CHECK(policy.connection == RedirectPolicyConnection::Close);
        CHECK(policy.header_order == RedirectPolicyHeaderOrder::ConnectionThenLocation);
        CHECK_EQ(policy.status_code, 302u);
        CHECK(policy.reason.eq(lit_str("Moved Temporarily")));
        CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
        CHECK(policy.content_type.eq(lit_str("text/html")));
        CHECK(policy.static_authority.eq(lit_str("redirect.example")));
        CHECK(policy.target_path.eq(lit_str("/new")));
        CHECK(policy.body.eq({kRedirectBody, sizeof(kRedirectBody) - 1u}));
    };

    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8084u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_NE(program.config.pre_route_policy_id(kRouteMethodTrace), 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodOptions], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodConnect], 0u);
    CHECK_NE(program.config.unmatched_policy_ids[kRouteMethodAny], 0u);
    REQUIRE_EQ(program.rir.module.redirect_policy_count, 1u);
    REQUIRE_EQ(program.config.redirect_policy_count, 1u);
    check_root_inventory(9000u);
    u16 redirect_policy_id = 0u;
    find_linked_redirect_policy_id(redirect_policy_id);
    check_redirect(redirect_policy_id);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8084u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_root_inventory(9000u);
    check_redirect(redirect_policy_id);

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);

    {
        char nginx_source[] =
            "server { listen *:8085; "
            "location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8085u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.rir.module.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        CHECK(stale.reason.ptr == nullptr);
        CHECK_EQ(stale.reason.len.value(), 0u);
        CHECK(stale.server.ptr == nullptr);
        CHECK_EQ(stale.server.len.value(), 0u);
        CHECK(stale.content_type.ptr == nullptr);
        CHECK_EQ(stale.content_type.len.value(), 0u);
        CHECK(stale.static_authority.ptr == nullptr);
        CHECK_EQ(stale.static_authority.len.value(), 0u);
        CHECK(stale.target_path.ptr == nullptr);
        CHECK_EQ(stale.target_path.len.value(), 0u);
        CHECK(stale.body.ptr == nullptr);
        CHECK_EQ(stale.body.len.value(), 0u);
    }
    check_root_inventory(9001u);
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, issue351_exact_5945_byte_redirect_output_is_owned_and_reuses_cleanly) {
    static constexpr char kRedirectBody[] =
        "<html>\r\n"
        "<head><title>301 Moved Permanently</title></head>\r\n"
        "<body>\r\n"
        "<center><h1>301 Moved Permanently</h1></center>\r\n"
        "<hr><center>nginx/1.29.7</center>\r\n"
        "</body>\r\n"
        "</html>\r\n";
    static_assert(sizeof(kRedirectBody) - 1u == 169u);
    char nginx_source[] =
        "server { listen 127.0.0.1:65535; location / { proxy_pass "
        "http://255.255.255.255:65535; } "
        "location = /old { return 301 http://redirect.example/new; } }";
    const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
    REQUIRE(parsed);
    auto lowered = nginx::lower_to_rut(parsed.value());
    REQUIRE(lowered);
    REQUIRE_EQ(lowered.value().len, 5910u);
    REQUIRE_EQ(lowered.value().len, 5910u);
    REQUIRE_EQ(lowered.value().data[lowered.value().len], '\0');
    std::string generated(lowered.value().data, lowered.value().len);
    REQUIRE_EQ(generated.rfind("listen 127.0.0.1:65535\n", 0u), 0u);
    memset(nginx_source, 'x', sizeof(nginx_source) - 1u);

    const std::string dir = "/tmp/rut_serve_loader_issue351_exact_301";
    const std::string path = write_file(dir, "app.rut", generated.c_str());
    REQUIRE_EQ(std::filesystem::file_size(path), 5910u);
    std::fill(generated.begin(), generated.end(), 'y');
    memset(lowered.value().data, 'z', lowered.value().len);
    lowered.value().len = 0u;
    LoadedProgram program;
    LoadError error;
    const auto check_root_inventory = [&](u32 expected_address, u16 expected_port) {
        REQUIRE_EQ(program.config.route_count, 3u);
        u32 head_count = 0u;
        u32 get_count = 0u;
        u32 any_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            const RouteEntry& route = program.config.routes[i.index()];
            CHECK_EQ(route.path_len, 1u);
            CHECK_EQ(route.path[0], '/');
            CHECK(route.action == RouteAction::JitHandler);
            CHECK_FALSE(route.needs_req_body);
            if (route.method == kRouteMethodHead) test::add_test_count(head_count);
            if (route.method == kRouteMethodGet) test::add_test_count(get_count);
            if (route.method == kRouteMethodAny) test::add_test_count(any_count);
        }
        CHECK_EQ(head_count, 1u);
        CHECK_EQ(get_count, 1u);
        CHECK_EQ(any_count, 1u);
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), expected_address);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_port);
    };
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_EQ(program.listener.port, 65535u);
    CHECK(rir::verify_module(program.rir.module).ok);
    check_root_inventory(0xffffffffu, 65535u);
    REQUIRE_EQ(program.config.redirect_policy_count, 1u);

    u16 redirect_id = 0u;
    u32 redirect_returns = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> function;
         function < program.rir.module.func_count;
         ++function) {
        const auto& rir_function = program.rir.module.functions[function.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < rir_function.block_count;
             ++block) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < rir_function.blocks[block.index()].inst_count;
                 ++instruction) {
                const auto& inst = rir_function.blocks[block.index()].insts[instruction.index()];
                if (inst.op != rir::Opcode::RetRedirect) continue;
                REQUIRE_GT(inst.imm.i32_val, 0);
                test::add_test_count(redirect_returns);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
        }
    }
    REQUIRE_EQ(redirect_returns, 1u);
    REQUIRE(program.config.redirect_policy_id_is_valid(redirect_id));
    const auto redirect_is_owned_and_canonical = [&]() {
        if (!program.config.redirect_policy_id_is_valid(redirect_id)) return false;
        const auto& policy = fixture_policy_at(program.config.redirect_policies, redirect_id);
        return program.config.redirect_policy_strings_are_owned(policy) &&
               policy.scheme == RedirectPolicyScheme::Http &&
               policy.authority == RedirectPolicyAuthority::Static &&
               policy.port == RedirectPolicyPort::Omit &&
               policy.path == RedirectPolicyPath::Static &&
               policy.query == RedirectPolicyQuery::Discard &&
               policy.date == RedirectPolicyDate::Current &&
               policy.connection == RedirectPolicyConnection::Close &&
               policy.header_order == RedirectPolicyHeaderOrder::ConnectionThenLocation &&
               policy.status_code == 301u && policy.reason.eq(lit_str("Moved Permanently")) &&
               policy.server.eq(lit_str("nginx/1.29.7")) &&
               policy.content_type.eq(lit_str("text/html")) &&
               policy.static_authority.eq(lit_str("redirect.example")) &&
               policy.target_path.eq(lit_str("/new")) &&
               policy.body.eq({kRedirectBody, sizeof(kRedirectBody) - 1u});
    };
    REQUIRE(redirect_is_owned_and_canonical());

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_EQ(program.listener.port, 65535u);
    CHECK(redirect_is_owned_and_canonical());
    check_root_inventory(0xffffffffu, 65535u);
    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);

    {
        char wildcard_source[] =
            "server { listen *:8085; location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto wildcard_parsed = nginx::parse({wildcard_source, sizeof(wildcard_source) - 1u});
        REQUIRE(wildcard_parsed);
        const auto wildcard_lowered = nginx::lower_to_rut(wildcard_parsed.value());
        REQUIRE(wildcard_lowered);
        generated.assign(wildcard_lowered.value().data, wildcard_lowered.value().len);
        memset(wildcard_source, 'w', sizeof(wildcard_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'q');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.listener.port, 8085u);
    CHECK_EQ(program.rir.module.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK(value.ptr == nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    check_root_inventory(0x7f000001u, 9001u);
    program.destroy();
    std::filesystem::remove(path);
    std::filesystem::remove(dir);
}

TEST(serve_loader,
     nginx_exact_loopback_prefix_root_replacement_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_prefix_root_replacement";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8086; location /service/ { proxy_pass "
            "http://127.0.0.1:9000/; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3327u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    const auto check_upstream = [&](u16 expected_port) {
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_port);
    };
    const auto check_prefix_route = [&]() {
        REQUIRE_EQ(program.config.route_count, 1u);
        const RouteEntry& route = program.config.routes[0];
        CHECK_EQ(route.method, kRouteMethodAny);
        CHECK_EQ(route.path_len, 8u);
        CHECK((Str{reinterpret_cast<const char*>(route.path), route.path_len}.eq(
            lit_str("/service"))));
        CHECK(route.action == RouteAction::JitHandler);
        CHECK_FALSE(route.needs_req_body);
        static constexpr u8 kService[] = {'/', 's', 'e', 'r', 'v', 'i', 'c', 'e'};
        const RouteEntry* matched =
            program.config.match(kService, sizeof(kService), kRouteMethodGet);
        REQUIRE(matched != nullptr);
        CHECK_EQ(matched, &route);
    };
    const auto check_transform = [&](u16 transform_id) {
        REQUIRE(program.config.target_transform_id_is_valid(transform_id));
        const auto& transform = fixture_policy_at(program.config.target_transforms, transform_id);
        CHECK(transform.strip_prefix.eq(lit_str("/service/")));
        CHECK(transform.replace_prefix.eq(lit_str("/")));
        const uintptr_t pool = reinterpret_cast<uintptr_t>(program.config.target_transform_bytes);
        uintptr_t pool_end = 0;
        REQUIRE(!add_overflow(pool, program.config.target_transform_bytes_used, &pool_end));
        for (Str value : {transform.strip_prefix, transform.replace_prefix}) {
            const uintptr_t address = reinterpret_cast<uintptr_t>(value.ptr);
            CHECK_GE(address, pool);
            CHECK_LE(address, pool_end);
            uintptr_t remaining = 0;
            REQUIRE(!sub_overflow(pool_end, address, &remaining));
            CHECK_LE(value.len.value(), remaining);
        }
    };
    const auto check_redirect = [&](u16 policy_id) {
        REQUIRE(program.config.redirect_policy_id_is_valid(policy_id));
        const auto& policy = fixture_policy_at(program.config.redirect_policies, policy_id);
        CHECK(program.config.redirect_policy_strings_are_owned(policy));
        CHECK(policy.scheme == RedirectPolicyScheme::Http);
        CHECK(policy.authority == RedirectPolicyAuthority::RequestHost);
        CHECK(policy.port == RedirectPolicyPort::ActualListener);
        CHECK(policy.path == RedirectPolicyPath::Static);
        CHECK(policy.query == RedirectPolicyQuery::PreserveRaw);
        CHECK(policy.date == RedirectPolicyDate::Current);
        CHECK(policy.connection == RedirectPolicyConnection::Close);
        CHECK(policy.header_order == RedirectPolicyHeaderOrder::LocationThenConnection);
        CHECK_EQ(policy.status_code, 301u);
        CHECK(policy.reason.eq(lit_str("Moved Permanently")));
        CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
        CHECK(policy.content_type.eq(lit_str("text/html")));
        CHECK_EQ(policy.static_authority.len.value(), 0u);
        CHECK(policy.target_path.eq(lit_str("/service/")));
        CHECK_EQ(policy.body.len.value(), 169u);
    };
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8086u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9000u);
    check_prefix_route();
    REQUIRE_EQ(program.config.target_transform_count, 1u);
    REQUIRE_EQ(program.config.target_transform_bytes_used, 10u);
    REQUIRE_EQ(program.config.redirect_policy_count, 1u);
    u16 transform_id = 0u;
    u16 redirect_id = 0u;
    u32 forward_count = 0u;
    u32 redirect_count = 0u;
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK(program.rir.module.functions[0].route_pattern.eq(lit_str("/service")));
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            const auto& inst = rir_block.insts[instruction.index()];
            if (inst.op == rir::Opcode::RetRedirect) {
                test::add_test_count(redirect_count);
                REQUIRE_GT(inst.imm.i32_val, 0);
                REQUIRE_LE(static_cast<u32>(inst.imm.i32_val),
                           program.rir.module.redirect_policy_count);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
            if (inst.op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forward_count);
            REQUIRE_GT(instruction.to<unsigned>(), 0u);
            const auto& transform =
                rir_block.insts[test::checked_test_difference(instruction.to<unsigned>(), 1u)];
            REQUIRE(transform.op == rir::Opcode::ReqSetTargetTransform);
            REQUIRE_GT(transform.imm.i32_val, 0);
            REQUIRE_LE(static_cast<u32>(transform.imm.i32_val),
                       program.rir.module.target_transform_count);
            transform_id = static_cast<u16>(transform.imm.i32_val);
        }
    }
    REQUIRE_EQ(redirect_count, 1u);
    REQUIRE_EQ(forward_count, 1u);
    REQUIRE_NE(redirect_id, 0u);
    REQUIRE_NE(transform_id, 0u);
    check_transform(transform_id);
    check_redirect(redirect_id);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8086u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9000u);
    check_prefix_route();
    check_transform(transform_id);
    check_redirect(redirect_id);

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);

    {
        char nginx_source[] =
            "server { listen *:8087; location / { proxy_pass http://127.0.0.1:9001; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8087u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    REQUIRE_EQ(program.config.route_count, 3u);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        CHECK_EQ(program.config.routes[i.index()].path_len, 1u);
        CHECK_EQ(program.config.routes[i.index()].path[0], '/');
    }
    check_upstream(9001u);
    CHECK_EQ(program.rir.module.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK(stale.strip_prefix.ptr == nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK(stale.replace_prefix.ptr == nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }
    CHECK_EQ(program.rir.module.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK(value.ptr == nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, nginx_exact_loopback_fixed_replacement_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_fixed_replacement";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8088; location /api/ { proxy_pass "
            "http://127.0.0.1:9002/v1/; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3314u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    const auto check_upstream = [&](u16 expected_port) {
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_port);
    };
    const auto check_prefix_route = [&]() {
        REQUIRE_EQ(program.config.route_count, 1u);
        const RouteEntry& route = program.config.routes[0];
        CHECK_EQ(route.method, kRouteMethodAny);
        CHECK_EQ(route.path_len, 4u);
        CHECK((Str{reinterpret_cast<const char*>(route.path), route.path_len}.eq(lit_str("/api"))));
        CHECK(route.action == RouteAction::JitHandler);
        CHECK_FALSE(route.needs_req_body);
        static constexpr u8 kApi[] = {'/', 'a', 'p', 'i'};
        const RouteEntry* matched = program.config.match(kApi, sizeof(kApi), kRouteMethodGet);
        REQUIRE(matched != nullptr);
        CHECK_EQ(matched, &route);
    };
    const auto check_transform = [&](u16 transform_id) {
        REQUIRE(program.config.target_transform_id_is_valid(transform_id));
        const auto& transform = fixture_policy_at(program.config.target_transforms, transform_id);
        CHECK(transform.strip_prefix.eq(lit_str("/api/")));
        CHECK(transform.replace_prefix.eq(lit_str("/v1/")));
        const uintptr_t pool = reinterpret_cast<uintptr_t>(program.config.target_transform_bytes);
        uintptr_t pool_end = 0;
        REQUIRE(!add_overflow(pool, program.config.target_transform_bytes_used, &pool_end));
        for (Str value : {transform.strip_prefix, transform.replace_prefix}) {
            const uintptr_t address = reinterpret_cast<uintptr_t>(value.ptr);
            CHECK_GE(address, pool);
            CHECK_LE(address, pool_end);
            uintptr_t remaining = 0;
            REQUIRE(!sub_overflow(pool_end, address, &remaining));
            CHECK_LE(value.len.value(), remaining);
        }
    };
    const auto check_redirect = [&](u16 policy_id) {
        REQUIRE(program.config.redirect_policy_id_is_valid(policy_id));
        const auto& policy = fixture_policy_at(program.config.redirect_policies, policy_id);
        CHECK(program.config.redirect_policy_strings_are_owned(policy));
        CHECK(policy.scheme == RedirectPolicyScheme::Http);
        CHECK(policy.authority == RedirectPolicyAuthority::RequestHost);
        CHECK(policy.port == RedirectPolicyPort::ActualListener);
        CHECK(policy.path == RedirectPolicyPath::Static);
        CHECK(policy.query == RedirectPolicyQuery::PreserveRaw);
        CHECK(policy.date == RedirectPolicyDate::Current);
        CHECK(policy.connection == RedirectPolicyConnection::Close);
        CHECK(policy.header_order == RedirectPolicyHeaderOrder::LocationThenConnection);
        CHECK_EQ(policy.status_code, 301u);
        CHECK(policy.reason.eq(lit_str("Moved Permanently")));
        CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
        CHECK(policy.content_type.eq(lit_str("text/html")));
        CHECK_EQ(policy.static_authority.len.value(), 0u);
        CHECK(policy.target_path.eq(lit_str("/api/")));
        CHECK_EQ(policy.body.len.value(), 169u);
    };
    const auto check_forward_policies = [&](u16 request_policy_id, u16 bundle_id) {
        CHECK_EQ(request_policy_id, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(request_policy_id));
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        CHECK_EQ(bundle.timeout_failure_policy_id, 0u);
        CHECK_EQ(bundle.response_read_timeout_seconds, 0u);
        CHECK(bundle.response_buffering == ForwardResponseBufferingMode::None);
        REQUIRE_EQ(program.config.response_policy_count, 1u);
        REQUIRE_EQ(program.config.failure_policy_count, 1u);

        const auto& response =
            fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
        CHECK(response.version == ResponsePolicyVersion::Http11);
        CHECK(response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(response.connection == ResponsePolicyConnection::Request);
        CHECK(response.date == ResponsePolicyDate::Current);
        CHECK(response.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK(response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.hide_header_count; ++i) {
            CHECK(response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }
        for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(response.hide_header_count);
             i < kMaxResponsePolicyHideHeaders;
             ++i) {
            CHECK(response.hide_headers[i.index()].ptr == nullptr);
            CHECK_EQ(response.hide_headers[i.index()].len.value(), 0u);
        }

        const auto& failure =
            fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
        CHECK(failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(failure.status_code, 502u);
        CHECK(failure.date == ForwardFailurePolicyDate::Current);
        CHECK(failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(failure.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(failure.content_type.eq(lit_str("text/html")));
        CHECK(failure.server.eq(lit_str("nginx/1.29.7")));
        static constexpr char kFailureBody[] =
            "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n"
            "<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n"
            "<hr><center>nginx/1.29.7</center>\r\n</body>\r\n</html>\r\n";
        CHECK(failure.body.eq({kFailureBody, sizeof(kFailureBody) - 1u}));
        for (Str value : {failure.reason, failure.content_type, failure.server, failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };

    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8088u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9002u);
    check_prefix_route();
    REQUIRE_EQ(program.config.target_transform_count, 1u);
    REQUIRE_EQ(program.config.target_transform_bytes_used, 9u);
    REQUIRE_EQ(program.config.redirect_policy_count, 1u);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);
    u16 transform_id = 0u;
    u16 redirect_id = 0u;
    u16 request_policy_id = 0u;
    u16 bundle_id = 0u;
    u32 forward_count = 0u;
    u32 redirect_count = 0u;
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK(program.rir.module.functions[0].route_pattern.eq(lit_str("/api")));
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            const auto& inst = rir_block.insts[instruction.index()];
            if (inst.op == rir::Opcode::RetRedirect) {
                test::add_test_count(redirect_count);
                REQUIRE_GT(inst.imm.i32_val, 0);
                REQUIRE_LE(static_cast<u32>(inst.imm.i32_val),
                           program.rir.module.redirect_policy_count);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
            if (inst.op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forward_count);
            REQUIRE_EQ(inst.operand_count, 3u);
            const auto find_const_i32 = [&](rir::ValueId value, i32& result) {
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> candidate_block;
                     candidate_block < program.rir.module.functions[0].block_count;
                     ++candidate_block) {
                    const auto& block_to_search =
                        program.rir.module.functions[0].blocks[candidate_block.index()];
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> candidate_inst;
                         candidate_inst < block_to_search.inst_count;
                         ++candidate_inst) {
                        const auto& candidate = block_to_search.insts[candidate_inst.index()];
                        if (candidate.op != rir::Opcode::ConstI32 || candidate.result != value)
                            continue;
                        result = candidate.imm.i32_val;
                        return true;
                    }
                }
                return false;
            };
            i32 upstream_id = -1;
            i32 request_id = -1;
            i32 actual_bundle_id = -1;
            REQUIRE(find_const_i32(inst.operand(0), upstream_id));
            REQUIRE(find_const_i32(inst.operand(1), request_id));
            REQUIRE(find_const_i32(inst.operand(2), actual_bundle_id));
            CHECK_EQ(upstream_id, 0);
            REQUIRE_GT(request_id, 0);
            REQUIRE_LE(request_id, 0xffff);
            REQUIRE_GT(actual_bundle_id, 0);
            REQUIRE_LE(static_cast<u32>(actual_bundle_id), program.rir.module.policy_bundle_count);
            request_policy_id = static_cast<u16>(request_id);
            bundle_id = static_cast<u16>(actual_bundle_id);
            REQUIRE_GT(instruction.to<unsigned>(), 0u);
            const auto& transform =
                rir_block.insts[test::checked_test_difference(instruction.to<unsigned>(), 1u)];
            REQUIRE(transform.op == rir::Opcode::ReqSetTargetTransform);
            REQUIRE_GT(transform.imm.i32_val, 0);
            REQUIRE_LE(static_cast<u32>(transform.imm.i32_val),
                       program.rir.module.target_transform_count);
            transform_id = static_cast<u16>(transform.imm.i32_val);
        }
    }
    REQUIRE_EQ(redirect_count, 1u);
    REQUIRE_EQ(forward_count, 1u);
    REQUIRE_NE(redirect_id, 0u);
    REQUIRE_NE(transform_id, 0u);
    REQUIRE_NE(request_policy_id, 0u);
    REQUIRE_NE(bundle_id, 0u);
    check_transform(transform_id);
    check_redirect(redirect_id);
    check_forward_policies(request_policy_id, bundle_id);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8088u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9002u);
    check_prefix_route();
    check_transform(transform_id);
    check_redirect(redirect_id);
    check_forward_policies(request_policy_id, bundle_id);

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);

    {
        char nginx_source[] =
            "server { listen *:8089; location / { proxy_pass http://127.0.0.1:9003; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8089u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    REQUIRE_EQ(program.config.route_count, 3u);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        CHECK_EQ(program.config.routes[i.index()].path_len, 1u);
        CHECK_EQ(program.config.routes[i.index()].path[0], '/');
    }
    check_upstream(9003u);
    CHECK_EQ(program.rir.module.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK(stale.strip_prefix.ptr == nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK(stale.replace_prefix.ptr == nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }
    CHECK_EQ(program.rir.module.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK(value.ptr == nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    program.destroy();
    std::filesystem::remove(path);
}

TEST(serve_loader, issue372_root_empty_query_transform_is_owned_and_reload_clears_slots) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_issue372_root_empty_query";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char source[] =
            "server { listen 127.0.0.1:8088; location /api/ { proxy_pass "
            "http://127.0.0.1:9002/?; } }";
        const auto parsed = nginx::parse({source, sizeof(source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3312u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(source, 'x', sizeof(source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8088u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    REQUIRE_EQ(program.config.route_count, 1u);
    CHECK((Str{reinterpret_cast<const char*>(program.config.routes[0].path),
               program.config.routes[0].path_len}
               .eq(lit_str("/api"))));
    REQUIRE_EQ(program.config.target_transform_count, 1u);
    REQUIRE_EQ(program.config.target_transform_bytes_used, 7u);
    REQUIRE_EQ(program.rir.module.target_transform_count, 1u);
    CHECK(program.rir.module.target_transforms[0].strip_prefix.eq(lit_str("/api/")));
    CHECK(program.rir.module.target_transforms[0].replace_prefix.eq(lit_str("/?")));
    u16 transform_id = 0u;
    u32 forwards = 0u;
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            if (rir_block.insts[instruction.index()].op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forwards);
            REQUIRE_GT(instruction.to<unsigned>(), 0u);
            const auto& set_transform =
                rir_block.insts[test::checked_test_difference(instruction.to<unsigned>(), 1u)];
            REQUIRE(set_transform.op == rir::Opcode::ReqSetTargetTransform);
            REQUIRE_GT(set_transform.imm.i32_val, 0);
            transform_id = static_cast<u16>(set_transform.imm.i32_val);
        }
    }
    REQUIRE_EQ(forwards, 1u);
    REQUIRE(program.config.target_transform_id_is_valid(transform_id));
    const auto check_owned_transform = [&]() {
        const auto& transform = fixture_policy_at(program.config.target_transforms, transform_id);
        CHECK(transform.strip_prefix.eq(lit_str("/api/")));
        CHECK(transform.replace_prefix.eq(lit_str("/?")));
        const uintptr_t pool = reinterpret_cast<uintptr_t>(program.config.target_transform_bytes);
        uintptr_t pool_end = 0;
        REQUIRE(!add_overflow(pool, program.config.target_transform_bytes_used, &pool_end));
        for (Str value : {transform.strip_prefix, transform.replace_prefix}) {
            const uintptr_t address = reinterpret_cast<uintptr_t>(value.ptr);
            REQUIRE_GE(address, pool);
            REQUIRE_LE(address, pool_end);
            uintptr_t remaining = 0;
            REQUIRE(!sub_overflow(pool_end, address, &remaining));
            CHECK_LE(value.len.value(), remaining);
        }
    };
    check_owned_transform();

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    check_owned_transform();
    program.destroy();
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK(stale.strip_prefix.ptr == nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK(stale.replace_prefix.ptr == nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }

    {
        char source[] =
            "server { listen 127.0.0.1:8089; location /api/ { proxy_pass "
            "http://127.0.0.1:9003; } }";
        const auto parsed = nginx::parse({source, sizeof(source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(source, 'z', sizeof(source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK_EQ(program.rir.module.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK(stale.strip_prefix.ptr == nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK(stale.replace_prefix.ptr == nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }
    program.destroy();
    std::filesystem::remove(path);
    std::filesystem::remove(dir);
}

TEST(serve_loader, issue373_hide_headers_are_owned_and_same_owner_reload_clears_name) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_issue373_hide_headers";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char source[] =
            "server { listen 127.0.0.1:8088; location / { proxy_hide_header "
            "X-Compat-Hidden; proxy_pass http://127.0.0.1:9002; } }";
        const auto parsed = nginx::parse({source, sizeof(source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 5341u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(source, 'x', sizeof(source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    const auto check_owned_response_policies = [&](u32 expected_count, u32 expected_bytes) {
        REQUIRE_EQ(program.config.response_policy_count, 2u);
        REQUIRE_EQ(program.config.failure_policy_count, 3u);
        REQUIRE_EQ(program.config.policy_bundle_count, 3u);
        REQUIRE_EQ(program.config.response_policy_bytes_used, expected_bytes);
        for (::safecpp::range_int<0, 3> policy_id; policy_id < 2u; ++policy_id) {
            const auto& policy = program.config.response_policies[policy_id.index()];
            REQUIRE_EQ(policy.hide_header_count, expected_count);
            CHECK(fixture_owns_nonempty_str(policy.server,
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
            static constexpr Str kHeaders[] = {
                lit_str("Date"), lit_str("Server"), lit_str("X-Pad"), lit_str("X-Compat-Hidden")};
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> header; header < expected_count;
                 ++header) {
                CHECK(policy.hide_headers[header.index()].eq(kHeaders[header.index()]));
                CHECK(fixture_owns_nonempty_str(policy.hide_headers[header.index()],
                                                program.config.response_policy_bytes,
                                                program.config.response_policy_bytes_used));
            }
            for (auto header = ::rut::checked_loop_start<UINT32_MAX + 1LL>(expected_count);
                 header < kMaxResponsePolicyHideHeaders;
                 ++header) {
                CHECK(policy.hide_headers[header.index()].ptr == nullptr);
                CHECK_EQ(policy.hide_headers[header.index()].len.value(), 0u);
            }
        }
    };
    const auto check_root_mapping = [&](bool conditional_get) {
        REQUIRE_EQ(program.rir.module.func_count, 3u);
        struct MethodMapping {
            u32 functions = 0u;
            u32 forwards = 0u;
            struct ForwardIds {
                i32 request = -1;
                i32 bundle = -1;
            } ids[2]{};
        } methods[3]{};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> function_index;
             function_index < program.rir.module.func_count;
             ++function_index) {
            const auto& rir_function = program.rir.module.functions[function_index.index()];
            MethodMapping* mapping = nullptr;
            if (rir_function.http_method == kRouteMethodHead) mapping = &methods[0];
            if (rir_function.http_method == kRouteMethodGet) mapping = &methods[1];
            if (rir_function.http_method == kRouteMethodAny) mapping = &methods[2];
            REQUIRE(mapping != nullptr);
            REQUIRE(rir_function.route_pattern.eq(lit_str("/")));
            test::add_test_count(mapping->functions);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < rir_function.block_count;
                 ++block) {
                const auto& rir_block = rir_function.blocks[block.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                     instruction < rir_block.inst_count;
                     ++instruction) {
                    const auto& inst = rir_block.insts[instruction.index()];
                    if (inst.op != rir::Opcode::RetForwardBundle) continue;
                    REQUIRE_LT(mapping->forwards, 2u);
                    const auto forward_index = mapping->forwards;
                    test::add_test_count(mapping->forwards);
                    REQUIRE_EQ(inst.operand_count, 3u);
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> scan_block;
                         scan_block < rir_function.block_count;
                         ++scan_block) {
                        const auto& constants = rir_function.blocks[scan_block.index()];
                        for (::safecpp::range_int<0, UINT32_MAX + 1LL> scan;
                             scan < constants.inst_count;
                             ++scan) {
                            const auto& candidate = constants.insts[scan.index()];
                            if (candidate.op != rir::Opcode::ConstI32) continue;
                            if (candidate.result == inst.operand(1))
                                mapping->ids[forward_index].request = candidate.imm.i32_val;
                            if (candidate.result == inst.operand(2))
                                mapping->ids[forward_index].bundle = candidate.imm.i32_val;
                        }
                    }
                }
            }
        }
        CHECK_EQ(methods[0].functions, 1u);
        CHECK_EQ(methods[1].functions, 1u);
        CHECK_EQ(methods[2].functions, 1u);
        const u32 expected_get_forwards = conditional_get ? 2u : 1u;
        CHECK_EQ(methods[0].forwards, 1u);
        CHECK_EQ(methods[1].forwards, expected_get_forwards);
        CHECK_EQ(methods[2].forwards, 1u);
        CHECK_EQ(methods[0].ids[0].request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
        CHECK_EQ(methods[2].ids[0].request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
        CHECK_EQ(methods[1].ids[0].request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
        if (conditional_get) {
            CHECK_EQ(methods[1].ids[1].request,
                     static_cast<i32>(RequestPolicyId::Http11FixedTrimSpPreserveHtab));
            CHECK_EQ(methods[1].ids[0].bundle, methods[1].ids[1].bundle);
        }
        for (const MethodMapping& mapping : methods) {
            REQUIRE_GT(mapping.ids[0].bundle, 0);
            CHECK(
                program.config.policy_bundle_id_is_valid(static_cast<u16>(mapping.ids[0].bundle)));
        }
        CHECK_NE(methods[0].ids[0].bundle, methods[1].ids[0].bundle);
        CHECK_NE(methods[0].ids[0].bundle, methods[2].ids[0].bundle);
        CHECK_NE(methods[1].ids[0].bundle, methods[2].ids[0].bundle);
        const auto& head_bundle =
            fixture_policy_at(program.config.policy_bundles, methods[0].ids[0].bundle);
        const auto& get_bundle =
            fixture_policy_at(program.config.policy_bundles, methods[1].ids[0].bundle);
        const auto& any_bundle =
            fixture_policy_at(program.config.policy_bundles, methods[2].ids[0].bundle);
        CHECK_NE(head_bundle.response_policy_id, get_bundle.response_policy_id);
        CHECK_EQ(get_bundle.response_policy_id, any_bundle.response_policy_id);
    };
    check_owned_response_policies(4u, 84u);
    CHECK(
        std::string(program.config.response_policy_bytes, program.config.response_policy_bytes_used)
            .find("X-Compat-Hidden") != std::string::npos);
    check_root_mapping(false);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    program.destroy();

    {
        char source[] =
            "server { listen 127.0.0.1:8088; location / { proxy_pass "
            "http://127.0.0.1:9002; } }";
        const auto parsed = nginx::parse({source, sizeof(source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 6942u);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(source, 'z', sizeof(source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    check_owned_response_policies(3u, 54u);
    CHECK(
        std::string(program.config.response_policy_bytes, program.config.response_policy_bytes_used)
            .find("X-Compat-Hidden") == std::string::npos);
    check_root_mapping(true);
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    program.destroy();
    REQUIRE(std::filesystem::remove(dir));
}

TEST(serve_loader, nginx_exact_loopback_api_no_uri_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_exact_api_no_uri";
    const std::string path = dir + "/app.rut";
    std::string generated;
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8090; location /api/ { proxy_pass "
            "http://127.0.0.1:9004; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3213u);
        generated.assign(lowered.value().data, lowered.value().len);
        CHECK(generated.find("target_transform") == std::string::npos);
        CHECK(generated.find("strip_prefix") == std::string::npos);
        CHECK(generated.find("replace_prefix") == std::string::npos);
        memset(nginx_source, 'x', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    const auto check_upstream = [&](u16 expected_port) {
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0x7f000001u);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), expected_port);
    };
    const auto check_prefix_route = [&]() {
        REQUIRE_EQ(program.config.route_count, 1u);
        const RouteEntry& route = program.config.routes[0];
        CHECK_EQ(route.method, kRouteMethodAny);
        CHECK_EQ(route.path_len, 4u);
        CHECK((Str{reinterpret_cast<const char*>(route.path), route.path_len}.eq(lit_str("/api"))));
        CHECK(route.action == RouteAction::JitHandler);
        CHECK_FALSE(route.needs_req_body);
        static constexpr u8 kApi[] = {'/', 'a', 'p', 'i'};
        const RouteEntry* matched = program.config.match(kApi, sizeof(kApi), kRouteMethodGet);
        REQUIRE(matched != nullptr);
        CHECK_EQ(matched, &route);
    };
    const auto check_root_routes = [&]() {
        REQUIRE_EQ(program.config.route_count, 3u);
        u32 head_count = 0u;
        u32 get_count = 0u;
        u32 any_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            const RouteEntry& route = program.config.routes[i.index()];
            CHECK_EQ(route.path_len, 1u);
            CHECK_EQ(route.path[0], '/');
            CHECK(route.action == RouteAction::JitHandler);
            CHECK_FALSE(route.needs_req_body);
            if (route.method == kRouteMethodHead) test::add_test_count(head_count);
            if (route.method == kRouteMethodGet) test::add_test_count(get_count);
            if (route.method == kRouteMethodAny) test::add_test_count(any_count);
        }
        CHECK_EQ(head_count, 1u);
        CHECK_EQ(get_count, 1u);
        CHECK_EQ(any_count, 1u);

        static constexpr u8 kRoot[] = {'/'};
        const RouteEntry* head = program.config.match(kRoot, 1u, kRouteMethodHead);
        const RouteEntry* get = program.config.match(kRoot, 1u, kRouteMethodGet);
        const RouteEntry* post = program.config.match(kRoot, 1u, kRouteMethodPost);
        REQUIRE(head != nullptr);
        REQUIRE(get != nullptr);
        REQUIRE(post != nullptr);
        CHECK_NE(head, get);
        CHECK_NE(head, post);
        CHECK_NE(get, post);
        CHECK_EQ(head->method, kRouteMethodHead);
        CHECK_EQ(get->method, kRouteMethodGet);
        CHECK_EQ(post->method, kRouteMethodAny);
        CHECK(head->action == RouteAction::JitHandler);
        CHECK(get->action == RouteAction::JitHandler);
        CHECK(post->action == RouteAction::JitHandler);
        CHECK_FALSE(head->needs_req_body);
        CHECK_FALSE(get->needs_req_body);
        CHECK_FALSE(post->needs_req_body);
    };
    const auto check_no_transform = [&]() {
        CHECK_EQ(program.config.target_transform_count, 0u);
        CHECK_EQ(program.config.target_transform_bytes_used, 0u);
        for (const auto& stale : program.config.target_transforms) {
            CHECK(stale.strip_prefix.ptr == nullptr);
            CHECK_EQ(stale.strip_prefix.len.value(), 0u);
            CHECK(stale.replace_prefix.ptr == nullptr);
            CHECK_EQ(stale.replace_prefix.len.value(), 0u);
        }
    };
    const auto check_redirect = [&](u16 policy_id) {
        REQUIRE(program.config.redirect_policy_id_is_valid(policy_id));
        const auto& policy = fixture_policy_at(program.config.redirect_policies, policy_id);
        CHECK(program.config.redirect_policy_strings_are_owned(policy));
        CHECK(policy.scheme == RedirectPolicyScheme::Http);
        CHECK(policy.authority == RedirectPolicyAuthority::RequestHost);
        CHECK(policy.port == RedirectPolicyPort::ActualListener);
        CHECK(policy.path == RedirectPolicyPath::Static);
        CHECK(policy.query == RedirectPolicyQuery::PreserveRaw);
        CHECK(policy.date == RedirectPolicyDate::Current);
        CHECK(policy.connection == RedirectPolicyConnection::Close);
        CHECK(policy.header_order == RedirectPolicyHeaderOrder::LocationThenConnection);
        CHECK_EQ(policy.status_code, 301u);
        CHECK(policy.reason.eq(lit_str("Moved Permanently")));
        CHECK(policy.server.eq(lit_str("nginx/1.29.7")));
        CHECK(policy.content_type.eq(lit_str("text/html")));
        CHECK_EQ(policy.static_authority.len.value(), 0u);
        CHECK(policy.target_path.eq(lit_str("/api/")));
        CHECK_EQ(policy.body.len.value(), 169u);
    };
    const auto check_forward_policies = [&](u16 request_policy_id, u16 bundle_id) {
        CHECK_EQ(request_policy_id, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(request_policy_id));
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        CHECK_EQ(bundle.timeout_failure_policy_id, 0u);
        CHECK_EQ(bundle.response_read_timeout_seconds, 0u);
        CHECK(bundle.response_buffering == ForwardResponseBufferingMode::None);
        REQUIRE_EQ(program.config.response_policy_count, 1u);
        REQUIRE_EQ(program.config.failure_policy_count, 1u);

        const auto& response =
            fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
        CHECK(response.version == ResponsePolicyVersion::Http11);
        CHECK(response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(response.connection == ResponsePolicyConnection::Request);
        CHECK(response.date == ResponsePolicyDate::Current);
        CHECK(response.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK(response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.hide_header_count; ++i) {
            CHECK(response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }

        const auto& failure =
            fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
        CHECK(failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(failure.status_code, 502u);
        CHECK(failure.date == ForwardFailurePolicyDate::Current);
        CHECK(failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(failure.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(failure.content_type.eq(lit_str("text/html")));
        CHECK(failure.server.eq(lit_str("nginx/1.29.7")));
        static constexpr char kFailureBody[] =
            "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n"
            "<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n"
            "<hr><center>nginx/1.29.7</center>\r\n</body>\r\n</html>\r\n";
        CHECK(failure.body.eq({kFailureBody, sizeof(kFailureBody) - 1u}));
        for (Str value : {failure.reason, failure.content_type, failure.server, failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };
    const auto check_inactive_forward_storage = [&](u32 expected_response_count,
                                                    u32 expected_failure_count,
                                                    u32 expected_bundle_count) {
        REQUIRE_EQ(program.config.response_policy_count, expected_response_count);
        REQUIRE_EQ(program.config.failure_policy_count, expected_failure_count);
        REQUIRE_EQ(program.config.policy_bundle_count, expected_bundle_count);
        u32 expected_response_bytes = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
             policy < program.config.response_policy_count;
             ++policy) {
            const auto& active_response = program.config.response_policies[policy.index()];
            test::add_test_count(expected_response_bytes, active_response.server.len.value());
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < active_response.hide_header_count;
                 ++i)
                test::add_test_count(expected_response_bytes,
                                     active_response.hide_headers[i.index()].len.value());
        }
        CHECK_EQ(program.config.response_policy_bytes_used, expected_response_bytes);
        u32 expected_failure_bytes = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
             policy < program.config.failure_policy_count;
             ++policy) {
            const auto& active_failure = program.config.failure_policies[policy.index()];
            test::add_test_count(expected_failure_bytes, active_failure.reason.len.value());
            test::add_test_count(expected_failure_bytes, active_failure.content_type.len.value());
            test::add_test_count(expected_failure_bytes, active_failure.server.len.value());
            test::add_test_count(expected_failure_bytes, active_failure.body.len.value());
        }
        CHECK_EQ(program.config.failure_policy_bytes_used, expected_failure_bytes);

        for (auto i =
                 ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.response_policy_count);
             i < kMaxResponsePolicies;
             ++i) {
            const auto& stale = program.config.response_policies[i.index()];
            CHECK(stale.version == ResponsePolicyVersion::Invalid);
            CHECK(stale.framing == ResponsePolicyFraming::Invalid);
            CHECK(stale.connection == ResponsePolicyConnection::Invalid);
            CHECK(stale.date == ResponsePolicyDate::Invalid);
            CHECK(stale.head_mode == ResponsePolicyHeadMode::Reject);
            CHECK(stale.server.ptr == nullptr);
            CHECK_EQ(stale.server.len.value(), 0u);
            CHECK_EQ(stale.hide_header_count, 0u);
            for (const Str value : stale.hide_headers) {
                CHECK(value.ptr == nullptr);
                CHECK_EQ(value.len.value(), 0u);
            }
        }
        for (auto i =
                 ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.failure_policy_count);
             i < kMaxForwardFailurePolicies;
             ++i) {
            const auto& stale = program.config.failure_policies[i.index()];
            CHECK(stale.version == ForwardFailurePolicyVersion::Invalid);
            CHECK_EQ(stale.status_code, 0u);
            CHECK(stale.date == ForwardFailurePolicyDate::Invalid);
            CHECK(stale.connection == ForwardFailurePolicyConnection::Invalid);
            CHECK(stale.head_mode == FailurePolicyHeadMode::Reject);
            for (const Str value : {stale.reason, stale.content_type, stale.server, stale.body}) {
                CHECK(value.ptr == nullptr);
                CHECK_EQ(value.len.value(), 0u);
            }
        }
        for (auto i =
                 ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.policy_bundle_count);
             i < RouteConfig::kMaxForwardPolicyBundles;
             ++i) {
            const auto& stale = program.config.policy_bundles[i.index()];
            CHECK_EQ(stale.response_policy_id, 0u);
            CHECK_EQ(stale.failure_policy_id, 0u);
            CHECK_EQ(stale.timeout_failure_policy_id, 0u);
            CHECK_EQ(stale.response_read_timeout_seconds, 0u);
            CHECK(stale.response_buffering == ForwardResponseBufferingMode::None);
        }
    };
    const auto check_root_forward_bundle = [&](u16 request_policy_id,
                                               u16 bundle_id,
                                               bool suppress_body,
                                               bool buffered) {
        CHECK_EQ(request_policy_id, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(request_policy_id));
        REQUIRE(request_policy_version(request_policy_id) != nullptr);
        CHECK_EQ(std::string(request_policy_version(request_policy_id)), "HTTP/1.1");
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        CHECK_EQ(bundle.response_read_timeout_seconds, buffered ? 60u : 0u);
        CHECK(bundle.response_buffering ==
              (buffered ? ForwardResponseBufferingMode::CompleteContentLength
                        : ForwardResponseBufferingMode::None));

        const auto& response =
            fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
        CHECK(response.version == ResponsePolicyVersion::Http11);
        CHECK(response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(response.connection == ResponsePolicyConnection::Request);
        CHECK(response.date == ResponsePolicyDate::Current);
        CHECK(response.head_mode == (suppress_body ? ResponsePolicyHeadMode::SuppressBody
                                                   : ResponsePolicyHeadMode::Reject));
        CHECK(response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.hide_header_count; ++i) {
            CHECK(response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }

        static constexpr char kBadGatewayBody[] =
            "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n"
            "<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n"
            "<hr><center>nginx/1.29.7</center>\r\n</body>\r\n</html>\r\n";
        const auto& failure =
            fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
        CHECK(failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(failure.status_code, 502u);
        CHECK(failure.date == ForwardFailurePolicyDate::Current);
        CHECK(failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(failure.head_mode == (suppress_body ? FailurePolicyHeadMode::SuppressBody
                                                  : FailurePolicyHeadMode::Reject));
        CHECK(failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(failure.content_type.eq(lit_str("text/html")));
        CHECK(failure.server.eq(lit_str("nginx/1.29.7")));
        CHECK(failure.body.eq({kBadGatewayBody, sizeof(kBadGatewayBody) - 1u}));
        for (const Str value : {failure.reason, failure.content_type, failure.server, failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));

        if (!buffered) {
            CHECK_EQ(bundle.timeout_failure_policy_id, 0u);
            return;
        }
        REQUIRE(
            program.config.timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id));
        static constexpr char kGatewayTimeoutBody[] =
            "<html>\r\n<head><title>504 Gateway Time-out</title></head>\r\n"
            "<body>\r\n<center><h1>504 Gateway Time-out</h1></center>\r\n"
            "<hr><center>nginx/1.29.7</center>\r\n</body>\r\n</html>\r\n";
        const auto& timeout =
            fixture_policy_at(program.config.failure_policies, bundle.timeout_failure_policy_id);
        CHECK(timeout.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(timeout.status_code, 504u);
        CHECK(timeout.date == ForwardFailurePolicyDate::Current);
        CHECK(timeout.connection == ForwardFailurePolicyConnection::Request);
        CHECK(timeout.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(timeout.reason.eq(lit_str("Gateway Time-out")));
        CHECK(timeout.content_type.eq(lit_str("text/html")));
        CHECK(timeout.server.eq(lit_str("nginx/1.29.7")));
        CHECK(timeout.body.eq({kGatewayTimeoutBody, sizeof(kGatewayTimeoutBody) - 1u}));
        for (const Str value : {timeout.reason, timeout.content_type, timeout.server, timeout.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };

    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.port, 8090u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9004u);
    check_prefix_route();
    REQUIRE_EQ(program.rir.module.target_transform_count, 0u);
    check_no_transform();
    REQUIRE_EQ(program.config.redirect_policy_count, 1u);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);

    u16 redirect_id = 0u;
    u16 request_policy_id = 0u;
    u16 bundle_id = 0u;
    u32 redirect_count = 0u;
    u32 forward_count = 0u;
    bool saw_transform = false;
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK(program.rir.module.functions[0].route_pattern.eq(lit_str("/api")));
    const auto find_const_i32 = [&](rir::ValueId value, i32& result) {
        const auto& function = program.rir.module.functions[0];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& candidate_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < candidate_block.inst_count;
                 ++instruction) {
                const auto& candidate = candidate_block.insts[instruction.index()];
                if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                    result = candidate.imm.i32_val;
                    return true;
                }
            }
        }
        return false;
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            const auto& inst = rir_block.insts[instruction.index()];
            if (inst.op == rir::Opcode::ReqSetTargetTransform) saw_transform = true;
            if (inst.op == rir::Opcode::RetRedirect) {
                test::add_test_count(redirect_count);
                REQUIRE_GT(inst.imm.i32_val, 0);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
            if (inst.op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forward_count);
            REQUIRE_EQ(inst.operand_count, 3u);
            i32 upstream_id = -1;
            i32 request_id = -1;
            i32 actual_bundle_id = -1;
            REQUIRE(find_const_i32(inst.operand(0), upstream_id));
            REQUIRE(find_const_i32(inst.operand(1), request_id));
            REQUIRE(find_const_i32(inst.operand(2), actual_bundle_id));
            CHECK_EQ(upstream_id, 0);
            REQUIRE_GT(request_id, 0);
            REQUIRE_LE(request_id, 0xffff);
            REQUIRE_GT(actual_bundle_id, 0);
            REQUIRE_LE(static_cast<u32>(actual_bundle_id), program.rir.module.policy_bundle_count);
            request_policy_id = static_cast<u16>(request_id);
            bundle_id = static_cast<u16>(actual_bundle_id);
        }
    }
    REQUIRE_EQ(redirect_count, 1u);
    REQUIRE_EQ(forward_count, 1u);
    REQUIRE_FALSE(saw_transform);
    REQUIRE_NE(redirect_id, 0u);
    REQUIRE_NE(request_policy_id, 0u);
    REQUIRE_NE(bundle_id, 0u);
    check_redirect(redirect_id);
    check_forward_policies(request_policy_id, bundle_id);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.port, 8090u);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    check_upstream(9004u);
    check_prefix_route();
    check_no_transform();
    check_redirect(redirect_id);
    check_forward_policies(request_policy_id, bundle_id);

    program.destroy();
    CHECK_FALSE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK_EQ(program.listener.port, 8080u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    check_no_transform();
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);

    {
        char nginx_source[] =
            "server { listen *:8091; location / { proxy_pass http://127.0.0.1:9005; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK_EQ(program.listener.port, 8091u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    check_upstream(9005u);
    check_root_routes();
    CHECK_EQ(program.rir.module.target_transform_count, 0u);
    check_no_transform();
    CHECK_EQ(program.rir.module.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK(value.ptr == nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.route_count);
         i < RouteConfig::kMaxRoutes;
         ++i) {
        CHECK_EQ(program.config.routes[i.index()].path_len, 0u);
        CHECK_EQ(program.config.routes[i.index()].path[0], '\0');
    }

    REQUIRE_EQ(program.rir.module.func_count, 3u);
    u32 root_head_count = 0u;
    u32 root_get_count = 0u;
    u32 root_any_count = 0u;
    u32 root_forward_count = 0u;
    u16 root_request_policy_id = 0u;
    u16 root_head_bundle_id = 0u;
    u16 root_get_bundle_id = 0u;
    u16 root_any_bundle_id = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> function_index;
         function_index < program.rir.module.func_count;
         ++function_index) {
        const auto& function = program.rir.module.functions[function_index.index()];
        CHECK(function.route_pattern.eq(lit_str("/")));
        if (function.http_method == kRouteMethodHead) test::add_test_count(root_head_count);
        if (function.http_method == kRouteMethodGet) test::add_test_count(root_get_count);
        if (function.http_method == kRouteMethodAny) test::add_test_count(root_any_count);
        const auto find_root_const_i32 = [&](rir::ValueId value, i32& result) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
                 ++block) {
                const auto& candidate_block = function.blocks[block.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                     instruction < candidate_block.inst_count;
                     ++instruction) {
                    const auto& candidate = candidate_block.insts[instruction.index()];
                    if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                        result = candidate.imm.i32_val;
                        return true;
                    }
                }
            }
            return false;
        };
        u32 function_forward_count = 0u;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& rir_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < rir_block.inst_count;
                 ++instruction) {
                const auto& inst = rir_block.insts[instruction.index()];
                CHECK(inst.op != rir::Opcode::ReqSetTargetTransform);
                if (inst.op != rir::Opcode::RetForwardBundle) continue;
                test::add_test_count(function_forward_count);
                test::add_test_count(root_forward_count);
                REQUIRE_EQ(inst.operand_count, 3u);
                i32 upstream_id = -1;
                i32 request_id = -1;
                i32 actual_bundle_id = -1;
                REQUIRE(find_root_const_i32(inst.operand(0), upstream_id));
                REQUIRE(find_root_const_i32(inst.operand(1), request_id));
                REQUIRE(find_root_const_i32(inst.operand(2), actual_bundle_id));
                CHECK_EQ(upstream_id, 0);
                CHECK_EQ(request_id, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
                REQUIRE_GT(actual_bundle_id, 0);
                REQUIRE_LE(static_cast<u32>(actual_bundle_id),
                           program.rir.module.policy_bundle_count);
                if (root_request_policy_id == 0u) {
                    root_request_policy_id = static_cast<u16>(request_id);
                } else {
                    CHECK_EQ(request_id, root_request_policy_id);
                }
                u16* method_bundle_id = nullptr;
                if (function.http_method == kRouteMethodHead)
                    method_bundle_id = &root_head_bundle_id;
                if (function.http_method == kRouteMethodGet) method_bundle_id = &root_get_bundle_id;
                if (function.http_method == kRouteMethodAny) method_bundle_id = &root_any_bundle_id;
                REQUIRE(method_bundle_id != nullptr);
                REQUIRE_EQ(*method_bundle_id, 0u);
                *method_bundle_id = static_cast<u16>(actual_bundle_id);
            }
        }
        REQUIRE_EQ(function_forward_count, 1u);
    }
    CHECK_EQ(root_head_count, 1u);
    CHECK_EQ(root_get_count, 1u);
    CHECK_EQ(root_any_count, 1u);
    REQUIRE_EQ(root_forward_count, 3u);
    REQUIRE_NE(root_request_policy_id, 0u);
    REQUIRE_NE(root_head_bundle_id, 0u);
    REQUIRE_NE(root_get_bundle_id, 0u);
    REQUIRE_NE(root_any_bundle_id, 0u);
    CHECK_NE(root_head_bundle_id, root_get_bundle_id);
    CHECK_NE(root_head_bundle_id, root_any_bundle_id);
    CHECK_NE(root_get_bundle_id, root_any_bundle_id);
    check_root_forward_bundle(root_request_policy_id, root_head_bundle_id, true, false);
    check_root_forward_bundle(root_request_policy_id, root_get_bundle_id, false, true);
    check_root_forward_bundle(root_request_policy_id, root_any_bundle_id, false, false);
    check_inactive_forward_storage(2u, 3u, 3u);

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    CHECK(program.listener.valid());
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK_EQ(program.listener.port, 8091u);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    check_upstream(9005u);
    check_root_routes();
    check_no_transform();
    check_root_forward_bundle(root_request_policy_id, root_head_bundle_id, true, false);
    check_root_forward_bundle(root_request_policy_id, root_get_bundle_id, false, true);
    check_root_forward_bundle(root_request_policy_id, root_any_bundle_id, false, false);
    check_inactive_forward_storage(2u, 3u, 3u);
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    program.destroy();
}

TEST(serve_loader, nginx_issue356_p63_no_uri_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_issue356_p63_no_uri";
    const std::string path = dir + "/app.rut";
    std::string prefix = "/" + std::string(61u, 'p') + "/";
    const std::string route =
        prefix.substr(0u, test::checked_test_difference<size_t>(prefix.size(), 1u));
    REQUIRE_EQ(prefix.size(), 63u);
    REQUIRE_EQ(route.size(), 62u);
    std::string generated;
    {
        std::string nginx_source = "server { listen 127.0.0.1:8092; location " + prefix +
                                   " { proxy_pass http://255.255.255.255:65535; } }";
        const auto parsed =
            nginx::parse({nginx_source.data(), static_cast<u32>(nginx_source.size())});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3394u);
        generated.assign(lowered.value().data, lowered.value().len);
        CHECK(generated.find("target_transform") == std::string::npos);
        CHECK(generated.find("strip_prefix") == std::string::npos);
        CHECK(generated.find("replace_prefix") == std::string::npos);
        std::fill(nginx_source.begin(), nginx_source.end(), 'x');
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_EQ(program.listener.port, 8092u);
    REQUIRE_EQ(program.config.upstream_count, 1u);
    REQUIRE_EQ(program.config.upstreams[0].addr_count, 1u);
    CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0xffffffffu);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 65535u);
    REQUIRE_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.config.routes[0].path_len, route.size());
    CHECK((Str{reinterpret_cast<const char*>(program.config.routes[0].path),
               program.config.routes[0].path_len}
               .eq({route.data(), static_cast<u32>(route.size())})));
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    REQUIRE_EQ(program.rir.module.target_transform_count, 0u);
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK_EQ(program.rir.module.functions[0].http_method, kRouteMethodAny);
    CHECK(program.rir.module.functions[0].route_pattern.eq(
        {route.data(), static_cast<u32>(route.size())}));
    REQUIRE_EQ(program.rir.module.redirect_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.response_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.failure_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.policy_bundle_count, 1u);
    CHECK(program.rir.module.redirect_policies[0].target_path.eq(
        {prefix.data(), static_cast<u32>(prefix.size())}));

    const auto find_const = [&](rir::ValueId value, i32& result) {
        const auto& function = program.rir.module.functions[0];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& candidate_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < candidate_block.inst_count;
                 ++instruction) {
                const auto& candidate = candidate_block.insts[instruction.index()];
                if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                    result = candidate.imm.i32_val;
                    return true;
                }
            }
        }
        return false;
    };
    u16 redirect_id = 0u;
    u16 request_policy_id = 0u;
    u16 bundle_id = 0u;
    u32 redirect_count = 0u;
    u32 forward_count = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            const auto& inst = rir_block.insts[instruction.index()];
            CHECK(inst.op != rir::Opcode::ReqSetTargetTransform);
            if (inst.op == rir::Opcode::RetRedirect) {
                test::add_test_count(redirect_count);
                REQUIRE_GT(inst.imm.i32_val, 0);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
            if (inst.op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forward_count);
            REQUIRE_EQ(inst.operand_count, 3u);
            i32 upstream = -1;
            i32 request = -1;
            i32 bundle = -1;
            REQUIRE(find_const(inst.operand(0), upstream));
            REQUIRE(find_const(inst.operand(1), request));
            REQUIRE(find_const(inst.operand(2), bundle));
            CHECK_EQ(upstream, 0);
            CHECK_EQ(request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
            REQUIRE_GT(bundle, 0);
            request_policy_id = static_cast<u16>(request);
            bundle_id = static_cast<u16>(bundle);
        }
    }
    REQUIRE_EQ(forward_count, 1u);
    REQUIRE_EQ(redirect_count, 1u);
    REQUIRE_NE(redirect_id, 0u);
    REQUIRE_NE(request_policy_id, 0u);
    REQUIRE_NE(bundle_id, 0u);
    const auto check_exact_owned_state = [&]() {
        REQUIRE(program.has_listener);
        CHECK(program.listener.address == ListenerAddress::IPv4Exact);
        CHECK(program.listener.transport == ListenerTransport::Cleartext);
        CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
        CHECK_EQ(program.listener.port, 8092u);
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0xffffffffu);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), 65535u);
        REQUIRE_EQ(program.config.route_count, 1u);
        const RouteEntry& loaded_route = program.config.routes[0];
        CHECK_EQ(loaded_route.method, kRouteMethodAny);
        CHECK_EQ(loaded_route.path_len, route.size());
        CHECK((Str{loaded_route.path, loaded_route.path_len}.eq(
            {route.data(), static_cast<u32>(route.size())})));
        CHECK(loaded_route.action == RouteAction::JitHandler);
        CHECK_FALSE(loaded_route.needs_req_body);
        REQUIRE_EQ(program.config.target_transform_count, 0u);
        REQUIRE_EQ(program.config.redirect_policy_count, 1u);
        REQUIRE(program.config.redirect_policy_id_is_valid(redirect_id));
        const auto& redirect = fixture_policy_at(program.config.redirect_policies, redirect_id);
        CHECK(program.config.redirect_policy_strings_are_owned(redirect));
        CHECK(redirect.scheme == RedirectPolicyScheme::Http);
        CHECK(redirect.authority == RedirectPolicyAuthority::RequestHost);
        CHECK(redirect.port == RedirectPolicyPort::ActualListener);
        CHECK(redirect.path == RedirectPolicyPath::Static);
        CHECK(redirect.query == RedirectPolicyQuery::PreserveRaw);
        CHECK(redirect.date == RedirectPolicyDate::Current);
        CHECK(redirect.connection == RedirectPolicyConnection::Close);
        CHECK(redirect.header_order == RedirectPolicyHeaderOrder::LocationThenConnection);
        CHECK_EQ(redirect.status_code, 301u);
        CHECK(redirect.reason.eq(lit_str("Moved Permanently")));
        CHECK(redirect.server.eq(lit_str("nginx/1.29.7")));
        CHECK(redirect.content_type.eq(lit_str("text/html")));
        CHECK_EQ(redirect.static_authority.len.value(), 0u);
        CHECK(redirect.target_path.eq({prefix.data(), static_cast<u32>(prefix.size())}));
        CHECK_EQ(redirect.body.len.value(), 169u);
        for (Str value : {redirect.reason,
                          redirect.server,
                          redirect.content_type,
                          redirect.target_path,
                          redirect.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.redirect_policy_bytes,
                                            program.config.redirect_policy_bytes_used));

        CHECK_EQ(request_policy_id, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(request_policy_id));
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        CHECK_EQ(bundle.timeout_failure_policy_id, 0u);
        CHECK_EQ(bundle.response_read_timeout_seconds, 0u);
        CHECK(bundle.response_buffering == ForwardResponseBufferingMode::None);
        REQUIRE_EQ(program.config.response_policy_count, 1u);
        REQUIRE_EQ(program.config.failure_policy_count, 1u);
        REQUIRE_EQ(program.config.policy_bundle_count, 1u);

        const auto& response =
            fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
        CHECK(response.version == ResponsePolicyVersion::Http11);
        CHECK(response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(response.connection == ResponsePolicyConnection::Request);
        CHECK(response.date == ResponsePolicyDate::Current);
        CHECK(response.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK(response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.hide_header_count; ++i) {
            CHECK(response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }

        const auto& failure =
            fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
        CHECK(failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(failure.status_code, 502u);
        CHECK(failure.date == ForwardFailurePolicyDate::Current);
        CHECK(failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(failure.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(failure.content_type.eq(lit_str("text/html")));
        CHECK(failure.server.eq(lit_str("nginx/1.29.7")));
        static constexpr char kFailureBody[] =
            "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n"
            "<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n"
            "<hr><center>nginx/1.29.7</center>\r\n</body>\r\n</html>\r\n";
        CHECK(failure.body.eq({kFailureBody, sizeof(kFailureBody) - 1u}));
        for (Str value : {failure.reason, failure.content_type, failure.server, failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };
    check_exact_owned_state();

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    check_exact_owned_state();

    program.destroy();
    {
        char nginx_source[] =
            "server { listen *:8093; location / { proxy_pass http://127.0.0.1:9007; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK_EQ(program.listener.port, 8093u);
    REQUIRE_EQ(program.config.route_count, 3u);
    u32 root_head_routes = 0u;
    u32 root_get_routes = 0u;
    u32 root_any_routes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        const RouteEntry& loaded_route = program.config.routes[i.index()];
        CHECK_EQ(loaded_route.path_len, 1u);
        CHECK_EQ(loaded_route.path[0], '/');
        for (::safecpp::range_int<1, __int128_t{RouteEntry::kMaxPathLen} + 1> byte;
             byte < RouteEntry::kMaxPathLen;
             ++byte)
            CHECK_EQ(loaded_route.path[byte.index()], '\0');
        CHECK(loaded_route.action == RouteAction::JitHandler);
        CHECK_FALSE(loaded_route.needs_req_body);
        if (loaded_route.method == kRouteMethodHead) test::add_test_count(root_head_routes);
        if (loaded_route.method == kRouteMethodGet) test::add_test_count(root_get_routes);
        if (loaded_route.method == kRouteMethodAny) test::add_test_count(root_any_routes);
    }
    CHECK_EQ(root_head_routes, 1u);
    CHECK_EQ(root_get_routes, 1u);
    CHECK_EQ(root_any_routes, 1u);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.route_count);
         i < RouteConfig::kMaxRoutes;
         ++i) {
        CHECK_EQ(program.config.routes[i.index()].path_len, 0u);
        for (char byte : program.config.routes[i.index()].path) CHECK_EQ(byte, '\0');
    }
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK_EQ(stale.strip_prefix.ptr, nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK_EQ(stale.replace_prefix.ptr, nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }
    REQUIRE_EQ(program.rir.module.func_count, 3u);
    REQUIRE_EQ(program.rir.module.target_transform_count, 0u);
    u32 root_forward_count = 0u;
    u32 root_head_functions = 0u;
    u32 root_get_functions = 0u;
    u32 root_any_functions = 0u;
    u16 root_head_bundle = 0u;
    u16 root_get_bundle = 0u;
    u16 root_any_bundle = 0u;
    u16 root_request_policy = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> function_index;
         function_index < program.rir.module.func_count;
         ++function_index) {
        const auto& function = program.rir.module.functions[function_index.index()];
        CHECK(function.route_pattern.eq(lit_str("/")));
        if (function.http_method == kRouteMethodHead) test::add_test_count(root_head_functions);
        if (function.http_method == kRouteMethodGet) test::add_test_count(root_get_functions);
        if (function.http_method == kRouteMethodAny) test::add_test_count(root_any_functions);
        const auto find_root_const = [&](rir::ValueId value, i32& result) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
                 ++block) {
                const auto& candidate_block = function.blocks[block.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                     instruction < candidate_block.inst_count;
                     ++instruction) {
                    const auto& candidate = candidate_block.insts[instruction.index()];
                    if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                        result = candidate.imm.i32_val;
                        return true;
                    }
                }
            }
            return false;
        };
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& rir_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < rir_block.inst_count;
                 ++instruction) {
                const auto& inst = rir_block.insts[instruction.index()];
                CHECK(inst.op != rir::Opcode::ReqSetTargetTransform);
                if (inst.op != rir::Opcode::RetForwardBundle) continue;
                test::add_test_count(root_forward_count);
                REQUIRE_EQ(inst.operand_count, 3u);
                i32 upstream = -1;
                i32 request = -1;
                i32 root_bundle = -1;
                REQUIRE(find_root_const(inst.operand(0), upstream));
                REQUIRE(find_root_const(inst.operand(1), request));
                REQUIRE(find_root_const(inst.operand(2), root_bundle));
                CHECK_EQ(upstream, 0);
                CHECK_EQ(request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
                REQUIRE_GT(root_bundle, 0);
                CHECK(program.config.policy_bundle_id_is_valid(static_cast<u16>(root_bundle)));
                if (root_request_policy == 0u)
                    root_request_policy = static_cast<u16>(request);
                else
                    CHECK_EQ(request, root_request_policy);
                u16* selected_bundle = nullptr;
                if (function.http_method == kRouteMethodHead) selected_bundle = &root_head_bundle;
                if (function.http_method == kRouteMethodGet) selected_bundle = &root_get_bundle;
                if (function.http_method == kRouteMethodAny) selected_bundle = &root_any_bundle;
                REQUIRE(selected_bundle != nullptr);
                REQUIRE_EQ(*selected_bundle, 0u);
                *selected_bundle = static_cast<u16>(root_bundle);
            }
        }
    }
    CHECK_EQ(root_forward_count, 3u);
    CHECK_EQ(root_head_functions, 1u);
    CHECK_EQ(root_get_functions, 1u);
    CHECK_EQ(root_any_functions, 1u);
    REQUIRE_NE(root_request_policy, 0u);
    REQUIRE_NE(root_head_bundle, 0u);
    REQUIRE_NE(root_get_bundle, 0u);
    REQUIRE_NE(root_any_bundle, 0u);
    CHECK_NE(root_head_bundle, root_get_bundle);
    CHECK_NE(root_head_bundle, root_any_bundle);
    CHECK_NE(root_get_bundle, root_any_bundle);
    REQUIRE_EQ(program.config.response_policy_count, 2u);
    REQUIRE_EQ(program.config.failure_policy_count, 3u);
    REQUIRE_EQ(program.config.policy_bundle_count, 3u);

    const auto check_root_bundle = [&](u16 bundle_id, bool suppress_body, bool buffered) {
        CHECK_EQ(root_request_policy, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(root_request_policy));
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& root_bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(root_bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(root_bundle.failure_policy_id));
        CHECK_EQ(root_bundle.response_read_timeout_seconds, buffered ? 60u : 0u);
        CHECK(root_bundle.response_buffering ==
              (buffered ? ForwardResponseBufferingMode::CompleteContentLength
                        : ForwardResponseBufferingMode::None));
        const auto& root_response =
            fixture_policy_at(program.config.response_policies, root_bundle.response_policy_id);
        CHECK(root_response.version == ResponsePolicyVersion::Http11);
        CHECK(root_response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(root_response.connection == ResponsePolicyConnection::Request);
        CHECK(root_response.date == ResponsePolicyDate::Current);
        CHECK(root_response.head_mode == (suppress_body ? ResponsePolicyHeadMode::SuppressBody
                                                        : ResponsePolicyHeadMode::Reject));
        CHECK(root_response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(root_response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(root_response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < root_response.hide_header_count;
             ++i) {
            CHECK(root_response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(root_response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }
        const auto& root_failure =
            fixture_policy_at(program.config.failure_policies, root_bundle.failure_policy_id);
        CHECK(root_failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(root_failure.status_code, 502u);
        CHECK(root_failure.date == ForwardFailurePolicyDate::Current);
        CHECK(root_failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(root_failure.head_mode == (suppress_body ? FailurePolicyHeadMode::SuppressBody
                                                       : FailurePolicyHeadMode::Reject));
        CHECK(root_failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(root_failure.content_type.eq(lit_str("text/html")));
        CHECK(root_failure.server.eq(lit_str("nginx/1.29.7")));
        for (Str value : {root_failure.reason,
                          root_failure.content_type,
                          root_failure.server,
                          root_failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
        if (!buffered) {
            CHECK_EQ(root_bundle.timeout_failure_policy_id, 0u);
            return;
        }
        REQUIRE(program.config.timeout_failure_policy_id_is_valid(
            root_bundle.timeout_failure_policy_id));
        const auto& timeout = fixture_policy_at(program.config.failure_policies,
                                                root_bundle.timeout_failure_policy_id);
        CHECK(timeout.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(timeout.status_code, 504u);
        CHECK(timeout.date == ForwardFailurePolicyDate::Current);
        CHECK(timeout.connection == ForwardFailurePolicyConnection::Request);
        CHECK(timeout.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(timeout.reason.eq(lit_str("Gateway Time-out")));
        CHECK(timeout.content_type.eq(lit_str("text/html")));
        CHECK(timeout.server.eq(lit_str("nginx/1.29.7")));
        for (Str value : {timeout.reason, timeout.content_type, timeout.server, timeout.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };
    check_root_bundle(root_head_bundle, true, false);
    check_root_bundle(root_get_bundle, false, true);
    check_root_bundle(root_any_bundle, false, false);

    u32 expected_response_bytes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
         policy < program.config.response_policy_count;
         ++policy) {
        const auto& active = program.config.response_policies[policy.index()];
        test::add_test_count(expected_response_bytes, active.server.len.value());
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < active.hide_header_count; ++i)
            test::add_test_count(expected_response_bytes,
                                 active.hide_headers[i.index()].len.value());
    }
    CHECK_EQ(program.config.response_policy_bytes_used, expected_response_bytes);
    u32 expected_failure_bytes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
         policy < program.config.failure_policy_count;
         ++policy) {
        const auto& active = program.config.failure_policies[policy.index()];
        test::add_test_count(expected_failure_bytes, active.reason.len.value());
        test::add_test_count(expected_failure_bytes, active.content_type.len.value());
        test::add_test_count(expected_failure_bytes, active.server.len.value());
        test::add_test_count(expected_failure_bytes, active.body.len.value());
    }
    CHECK_EQ(program.config.failure_policy_bytes_used, expected_failure_bytes);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.response_policy_count);
         i < kMaxResponsePolicies;
         ++i) {
        const auto& stale = program.config.response_policies[i.index()];
        CHECK(stale.version == ResponsePolicyVersion::Invalid);
        CHECK(stale.framing == ResponsePolicyFraming::Invalid);
        CHECK(stale.connection == ResponsePolicyConnection::Invalid);
        CHECK(stale.date == ResponsePolicyDate::Invalid);
        CHECK(stale.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK_EQ(stale.server.ptr, nullptr);
        CHECK_EQ(stale.server.len.value(), 0u);
        CHECK_EQ(stale.hide_header_count, 0u);
        for (Str value : stale.hide_headers) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.failure_policy_count);
         i < kMaxForwardFailurePolicies;
         ++i) {
        const auto& stale = program.config.failure_policies[i.index()];
        CHECK(stale.version == ForwardFailurePolicyVersion::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        CHECK(stale.date == ForwardFailurePolicyDate::Invalid);
        CHECK(stale.connection == ForwardFailurePolicyConnection::Invalid);
        CHECK(stale.head_mode == FailurePolicyHeadMode::Reject);
        for (Str value : {stale.reason, stale.content_type, stale.server, stale.body}) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.policy_bundle_count);
         i < RouteConfig::kMaxForwardPolicyBundles;
         ++i) {
        const auto& stale = program.config.policy_bundles[i.index()];
        CHECK_EQ(stale.response_policy_id, 0u);
        CHECK_EQ(stale.failure_policy_id, 0u);
        CHECK_EQ(stale.timeout_failure_policy_id, 0u);
        CHECK_EQ(stale.response_read_timeout_seconds, 0u);
        CHECK(stale.response_buffering == ForwardResponseBufferingMode::None);
    }
    CHECK(
        std::string(program.config.redirect_policy_bytes, program.config.redirect_policy_bytes_used)
            .find(prefix) == std::string::npos);
    CHECK(
        std::string(program.config.response_policy_bytes, program.config.response_policy_bytes_used)
            .find(prefix) == std::string::npos);
    CHECK(std::string(program.config.failure_policy_bytes, program.config.failure_policy_bytes_used)
              .find(prefix) == std::string::npos);
    CHECK(program.config.upstreams[0].name_len != 0u);
    CHECK((Str{program.config.upstreams[0].name, program.config.upstreams[0].name_len}.eq(
        lit_str("nginx_upstream"))));
    CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0x7f000001u);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 9007u);
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    program.destroy();
    REQUIRE(std::filesystem::remove(dir));
}

TEST(serve_loader, nginx_issue357_wildcard_p63_no_uri_output_is_owned_and_reuses_cleanly) {
    const std::string dir = "/tmp/rut_serve_loader_nginx_issue357_wildcard_p63_no_uri";
    const std::string path = dir + "/app.rut";
    const std::string prefix = "/" + std::string(61u, 'p') + "/";
    const std::string route =
        prefix.substr(0u, test::checked_test_difference<size_t>(prefix.size(), 1u));
    REQUIRE_EQ(prefix.size(), 63u);
    REQUIRE_EQ(route.size(), 62u);
    std::string generated;
    {
        std::string nginx_source = "server { listen 0.0.0.0:65535; location " + prefix +
                                   " { proxy_pass http://255.255.255.255:65535; } }";
        const auto parsed =
            nginx::parse({nginx_source.data(), static_cast<u32>(nginx_source.size())});
        REQUIRE(parsed);
        REQUIRE(parsed.value().listen.address == ListenerAddress::IPv4Wildcard);
        CHECK_EQ(parsed.value().listen.ipv4_host, 0u);
        CHECK_EQ(parsed.value().listen.port, 65535u);
        CHECK_FALSE(parsed.value().location.proxy_pass.has_uri);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        REQUIRE_EQ(lowered.value().len, 3386u);
        CHECK_EQ(lowered.value().data[lowered.value().len], '\0');
        CHECK_EQ(
            test::checked_test_difference<i64>(nginx::RutSource::kCapacity, lowered.value().len),
            9501u);
        generated.assign(lowered.value().data, lowered.value().len);
        REQUIRE_EQ(generated.rfind("listen :65535\n", 0u), 0u);
        CHECK(generated.find("target_transform") == std::string::npos);
        CHECK(generated.find("strip_prefix") == std::string::npos);
        CHECK(generated.find("replace_prefix") == std::string::npos);
        CHECK(generated.find("nginx_compat") == std::string::npos);
        std::fill(nginx_source.begin(), nginx_source.end(), 'x');
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'y');

    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE(program.has_listener);
    CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
    CHECK(program.listener.transport == ListenerTransport::Cleartext);
    CHECK_EQ(program.listener.ipv4_host, 0u);
    CHECK_EQ(program.listener.port, 65535u);
    REQUIRE_EQ(program.config.upstream_count, 1u);
    REQUIRE_EQ(program.config.upstreams[0].addr_count, 1u);
    CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0xffffffffu);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 65535u);
    REQUIRE_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.config.routes[0].method, kRouteMethodAny);
    CHECK_EQ(program.config.routes[0].path_len, route.size());
    CHECK((Str{program.config.routes[0].path, program.config.routes[0].path_len}.eq(
        {route.data(), static_cast<u32>(route.size())})));
    CHECK(program.config.routes[0].action == RouteAction::JitHandler);
    CHECK_FALSE(program.config.routes[0].needs_req_body);
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    REQUIRE_EQ(program.rir.module.target_transform_count, 0u);
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK(program.rir.module.functions[0].route_pattern.eq(
        {route.data(), static_cast<u32>(route.size())}));
    REQUIRE_EQ(program.rir.module.redirect_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.response_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.failure_policy_count, 1u);
    REQUIRE_EQ(program.rir.module.policy_bundle_count, 1u);

    const auto find_const = [&](rir::ValueId value, i32& result) {
        const auto& function = program.rir.module.functions[0];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& candidate_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < candidate_block.inst_count;
                 ++instruction) {
                const auto& candidate = candidate_block.insts[instruction.index()];
                if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                    result = candidate.imm.i32_val;
                    return true;
                }
            }
        }
        return false;
    };
    u16 redirect_id = 0u;
    u16 request_policy_id = 0u;
    u16 bundle_id = 0u;
    u32 redirect_count = 0u;
    u32 forward_count = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> block;
         block < program.rir.module.functions[0].block_count;
         ++block) {
        const auto& rir_block = program.rir.module.functions[0].blocks[block.index()];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
             instruction < rir_block.inst_count;
             ++instruction) {
            const auto& inst = rir_block.insts[instruction.index()];
            CHECK(inst.op != rir::Opcode::ReqSetTargetTransform);
            if (inst.op == rir::Opcode::RetRedirect) {
                test::add_test_count(redirect_count);
                REQUIRE_GT(inst.imm.i32_val, 0);
                redirect_id = static_cast<u16>(inst.imm.i32_val);
            }
            if (inst.op != rir::Opcode::RetForwardBundle) continue;
            test::add_test_count(forward_count);
            REQUIRE_EQ(inst.operand_count, 3u);
            i32 upstream = -1;
            i32 request = -1;
            i32 bundle = -1;
            REQUIRE(find_const(inst.operand(0), upstream));
            REQUIRE(find_const(inst.operand(1), request));
            REQUIRE(find_const(inst.operand(2), bundle));
            CHECK_EQ(upstream, 0);
            CHECK_EQ(request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
            REQUIRE_GT(bundle, 0);
            request_policy_id = static_cast<u16>(request);
            bundle_id = static_cast<u16>(bundle);
        }
    }
    REQUIRE_EQ(redirect_count, 1u);
    REQUIRE_EQ(forward_count, 1u);
    REQUIRE_NE(redirect_id, 0u);
    REQUIRE_NE(request_policy_id, 0u);
    REQUIRE_NE(bundle_id, 0u);

    const auto check_owned = [&]() {
        REQUIRE(program.has_listener);
        CHECK(program.listener.address == ListenerAddress::IPv4Wildcard);
        CHECK(program.listener.transport == ListenerTransport::Cleartext);
        CHECK_EQ(program.listener.ipv4_host, 0u);
        CHECK_EQ(program.listener.port, 65535u);
        REQUIRE_EQ(program.config.upstream_count, 1u);
        const UpstreamTarget& upstream = program.config.upstreams[0];
        CHECK((Str{upstream.name, upstream.name_len}.eq(lit_str("nginx_upstream"))));
        REQUIRE_EQ(upstream.addr_count, 1u);
        CHECK_EQ(upstream.addrs[0].sin_family, AF_INET);
        CHECK_EQ(ntohl(upstream.addrs[0].sin_addr.s_addr), 0xffffffffu);
        CHECK_EQ(ntohs(upstream.addrs[0].sin_port), 65535u);
        REQUIRE_EQ(program.config.route_count, 1u);
        const RouteEntry& loaded_route = program.config.routes[0];
        CHECK_EQ(loaded_route.method, kRouteMethodAny);
        CHECK_EQ(loaded_route.path_len, route.size());
        CHECK((Str{loaded_route.path, loaded_route.path_len}.eq(
            {route.data(), static_cast<u32>(route.size())})));
        CHECK(loaded_route.action == RouteAction::JitHandler);
        CHECK_FALSE(loaded_route.needs_req_body);
        REQUIRE_EQ(program.config.redirect_policy_count, 1u);
        REQUIRE_EQ(program.config.response_policy_count, 1u);
        REQUIRE_EQ(program.config.failure_policy_count, 1u);
        REQUIRE_EQ(program.config.policy_bundle_count, 1u);
        REQUIRE(program.config.redirect_policy_id_is_valid(redirect_id));
        const auto& redirect = fixture_policy_at(program.config.redirect_policies, redirect_id);
        CHECK(program.config.redirect_policy_strings_are_owned(redirect));
        CHECK(redirect.scheme == RedirectPolicyScheme::Http);
        CHECK(redirect.authority == RedirectPolicyAuthority::RequestHost);
        CHECK(redirect.port == RedirectPolicyPort::ActualListener);
        CHECK(redirect.path == RedirectPolicyPath::Static);
        CHECK(redirect.query == RedirectPolicyQuery::PreserveRaw);
        CHECK(redirect.date == RedirectPolicyDate::Current);
        CHECK(redirect.connection == RedirectPolicyConnection::Close);
        CHECK(redirect.header_order == RedirectPolicyHeaderOrder::LocationThenConnection);
        CHECK_EQ(redirect.status_code, 301u);
        CHECK(redirect.reason.eq(lit_str("Moved Permanently")));
        CHECK(redirect.server.eq(lit_str("nginx/1.29.7")));
        CHECK(redirect.content_type.eq(lit_str("text/html")));
        CHECK_EQ(redirect.static_authority.len.value(), 0u);
        CHECK(redirect.target_path.eq({prefix.data(), static_cast<u32>(prefix.size())}));
        CHECK_EQ(redirect.body.len.value(), 169u);
        for (Str value : {redirect.reason,
                          redirect.server,
                          redirect.content_type,
                          redirect.target_path,
                          redirect.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.redirect_policy_bytes,
                                            program.config.redirect_policy_bytes_used));
        CHECK_EQ(request_policy_id, static_cast<u16>(RequestPolicyId::Http11FixedStrip));
        CHECK(request_policy_is_supported(request_policy_id));
        REQUIRE(program.config.policy_bundle_id_is_valid(bundle_id));
        const auto& bundle = fixture_policy_at(program.config.policy_bundles, bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        CHECK_EQ(bundle.timeout_failure_policy_id, 0u);
        CHECK_EQ(bundle.response_read_timeout_seconds, 0u);
        CHECK(bundle.response_buffering == ForwardResponseBufferingMode::None);
        const auto& response =
            fixture_policy_at(program.config.response_policies, bundle.response_policy_id);
        CHECK(response.version == ResponsePolicyVersion::Http11);
        CHECK(response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(response.connection == ResponsePolicyConnection::Request);
        CHECK(response.date == ResponsePolicyDate::Current);
        CHECK(response.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK(response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.hide_header_count; ++i) {
            CHECK(response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }
        const auto& failure =
            fixture_policy_at(program.config.failure_policies, bundle.failure_policy_id);
        CHECK(failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(failure.status_code, 502u);
        CHECK(failure.date == ForwardFailurePolicyDate::Current);
        CHECK(failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(failure.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(failure.content_type.eq(lit_str("text/html")));
        CHECK(failure.server.eq(lit_str("nginx/1.29.7")));
        for (Str value : {failure.reason, failure.content_type, failure.server, failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
        CHECK_EQ(program.config.target_transform_count, 0u);
        CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    };
    check_owned();

    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    check_owned();

    program.destroy();
    {
        char nginx_source[] =
            "server { listen 127.0.0.1:8094; location / { proxy_pass http://127.0.0.1:9008; } }";
        const auto parsed = nginx::parse({nginx_source, sizeof(nginx_source) - 1u});
        REQUIRE(parsed);
        const auto lowered = nginx::lower_to_rut(parsed.value());
        REQUIRE(lowered);
        generated.assign(lowered.value().data, lowered.value().len);
        memset(nginx_source, 'z', sizeof(nginx_source) - 1u);
    }
    write_file(dir, "app.rut", generated.c_str());
    std::fill(generated.begin(), generated.end(), 'w');
    REQUIRE(load_rut_program(path.c_str(), program, error));
    CHECK(program.listener.address == ListenerAddress::IPv4Exact);
    CHECK_EQ(program.listener.ipv4_host, 0x7f000001u);
    CHECK_EQ(program.listener.port, 8094u);
    REQUIRE_EQ(program.config.route_count, 3u);
    u32 root_head_routes = 0u;
    u32 root_get_routes = 0u;
    u32 root_any_routes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        const RouteEntry& root_route = program.config.routes[i.index()];
        CHECK_EQ(root_route.path_len, 1u);
        CHECK_EQ(root_route.path[0], '/');
        for (::safecpp::range_int<1, __int128_t{RouteEntry::kMaxPathLen} + 1> byte;
             byte < RouteEntry::kMaxPathLen;
             ++byte)
            CHECK_EQ(root_route.path[byte.index()], '\0');
        CHECK(root_route.action == RouteAction::JitHandler);
        CHECK_FALSE(root_route.needs_req_body);
        if (root_route.method == kRouteMethodHead) test::add_test_count(root_head_routes);
        if (root_route.method == kRouteMethodGet) test::add_test_count(root_get_routes);
        if (root_route.method == kRouteMethodAny) test::add_test_count(root_any_routes);
    }
    CHECK_EQ(root_head_routes, 1u);
    CHECK_EQ(root_get_routes, 1u);
    CHECK_EQ(root_any_routes, 1u);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.route_count);
         i < RouteConfig::kMaxRoutes;
         ++i) {
        CHECK_EQ(program.config.routes[i.index()].method, 0u);
        CHECK(program.config.routes[i.index()].action == RouteAction::Static);
        CHECK_FALSE(program.config.routes[i.index()].needs_req_body);
        CHECK_EQ(program.config.routes[i.index()].path_len, 0u);
        for (char byte : program.config.routes[i.index()].path) CHECK_EQ(byte, '\0');
    }
    CHECK_EQ(program.config.redirect_policy_count, 0u);
    CHECK_EQ(program.config.redirect_policy_bytes_used, 0u);
    for (const auto& stale : program.config.redirect_policies) {
        CHECK(stale.scheme == RedirectPolicyScheme::Invalid);
        CHECK(stale.authority == RedirectPolicyAuthority::Invalid);
        CHECK(stale.port == RedirectPolicyPort::Invalid);
        CHECK(stale.path == RedirectPolicyPath::Invalid);
        CHECK(stale.query == RedirectPolicyQuery::Invalid);
        CHECK(stale.date == RedirectPolicyDate::Invalid);
        CHECK(stale.connection == RedirectPolicyConnection::Invalid);
        CHECK(stale.header_order == RedirectPolicyHeaderOrder::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        for (Str value : {stale.reason,
                          stale.server,
                          stale.content_type,
                          stale.static_authority,
                          stale.target_path,
                          stale.body}) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    CHECK_EQ(program.config.target_transform_count, 0u);
    CHECK_EQ(program.config.target_transform_bytes_used, 0u);
    for (const auto& stale : program.config.target_transforms) {
        CHECK_EQ(stale.strip_prefix.ptr, nullptr);
        CHECK_EQ(stale.strip_prefix.len.value(), 0u);
        CHECK_EQ(stale.replace_prefix.ptr, nullptr);
        CHECK_EQ(stale.replace_prefix.len.value(), 0u);
    }
    REQUIRE_EQ(program.rir.module.func_count, 3u);
    REQUIRE_EQ(program.rir.module.target_transform_count, 0u);
    REQUIRE_EQ(program.rir.module.redirect_policy_count, 0u);
    u32 root_redirect_count = 0u;
    u32 root_forward_count = 0u;
    u32 root_head_functions = 0u;
    u32 root_get_functions = 0u;
    u32 root_any_functions = 0u;
    u16 root_head_bundle = 0u;
    u16 root_get_bundle = 0u;
    u16 root_any_bundle = 0u;
    u32 root_get_forwards = 0u;
    i32 root_get_request_ids[2] = {-1, -1};
    i32 root_get_bundle_ids[2] = {-1, -1};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> function_index;
         function_index < program.rir.module.func_count;
         ++function_index) {
        const auto& function = program.rir.module.functions[function_index.index()];
        REQUIRE(function.route_pattern.eq(lit_str("/")));
        if (function.http_method == kRouteMethodHead) test::add_test_count(root_head_functions);
        if (function.http_method == kRouteMethodGet) test::add_test_count(root_get_functions);
        if (function.http_method == kRouteMethodAny) test::add_test_count(root_any_functions);
        const auto find_root_const = [&](rir::ValueId value, i32& result) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
                 ++block) {
                const auto& candidate_block = function.blocks[block.index()];
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                     instruction < candidate_block.inst_count;
                     ++instruction) {
                    const auto& candidate = candidate_block.insts[instruction.index()];
                    if (candidate.op == rir::Opcode::ConstI32 && candidate.result == value) {
                        result = candidate.imm.i32_val;
                        return true;
                    }
                }
            }
            return false;
        };
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            const auto& rir_block = function.blocks[block.index()];
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> instruction;
                 instruction < rir_block.inst_count;
                 ++instruction) {
                const auto& inst = rir_block.insts[instruction.index()];
                CHECK(inst.op != rir::Opcode::ReqSetTargetTransform);
                if (inst.op == rir::Opcode::RetRedirect) test::add_test_count(root_redirect_count);
                if (inst.op != rir::Opcode::RetForwardBundle) continue;
                test::add_test_count(root_forward_count);
                REQUIRE_EQ(inst.operand_count, 3u);
                i32 upstream = -1;
                i32 request = -1;
                i32 root_bundle = -1;
                REQUIRE(find_root_const(inst.operand(0), upstream));
                REQUIRE(find_root_const(inst.operand(1), request));
                REQUIRE(find_root_const(inst.operand(2), root_bundle));
                CHECK_EQ(upstream, 0);
                REQUIRE_GT(root_bundle, 0);
                CHECK(program.config.policy_bundle_id_is_valid(static_cast<u16>(root_bundle)));
                if (function.http_method == kRouteMethodHead) {
                    CHECK_EQ(request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
                    REQUIRE_EQ(root_head_bundle, 0u);
                    root_head_bundle = static_cast<u16>(root_bundle);
                } else if (function.http_method == kRouteMethodGet) {
                    REQUIRE_LT(root_get_forwards, 2u);
                    root_get_request_ids[root_get_forwards] = request;
                    root_get_bundle_ids[root_get_forwards] = root_bundle;
                    test::add_test_count(root_get_forwards);
                } else if (function.http_method == kRouteMethodAny) {
                    CHECK_EQ(request, static_cast<i32>(RequestPolicyId::Http11FixedStrip));
                    REQUIRE_EQ(root_any_bundle, 0u);
                    root_any_bundle = static_cast<u16>(root_bundle);
                } else {
                    CHECK(false);
                }
            }
        }
    }
    CHECK_EQ(root_redirect_count, 0u);
    CHECK_EQ(root_forward_count, 4u);
    CHECK_EQ(root_head_functions, 1u);
    CHECK_EQ(root_get_functions, 1u);
    CHECK_EQ(root_any_functions, 1u);
    CHECK_EQ(root_get_forwards, 2u);
    CHECK_EQ(root_get_request_ids[0], static_cast<i32>(RequestPolicyId::Http11FixedStrip));
    CHECK_EQ(root_get_request_ids[1],
             static_cast<i32>(RequestPolicyId::Http11FixedTrimSpPreserveHtab));
    CHECK_EQ(root_get_bundle_ids[0], root_get_bundle_ids[1]);
    REQUIRE_NE(root_get_bundle_ids[0], 0);
    root_get_bundle = static_cast<u16>(root_get_bundle_ids[0]);
    REQUIRE_NE(root_head_bundle, 0u);
    REQUIRE_NE(root_any_bundle, 0u);
    CHECK_NE(root_head_bundle, root_get_bundle);
    CHECK_NE(root_head_bundle, root_any_bundle);
    CHECK_NE(root_get_bundle, root_any_bundle);
    REQUIRE_EQ(program.config.response_policy_count, 2u);
    REQUIRE_EQ(program.config.failure_policy_count, 3u);
    REQUIRE_EQ(program.config.policy_bundle_count, 3u);

    const auto check_root_bundle = [&](u16 root_bundle_id, bool suppress_body, bool buffered) {
        CHECK(request_policy_is_supported(static_cast<u16>(RequestPolicyId::Http11FixedStrip)));
        REQUIRE(program.config.policy_bundle_id_is_valid(root_bundle_id));
        const auto& root_bundle = fixture_policy_at(program.config.policy_bundles, root_bundle_id);
        REQUIRE(program.config.response_policy_id_is_valid(root_bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(root_bundle.failure_policy_id));
        CHECK_EQ(root_bundle.response_read_timeout_seconds, buffered ? 60u : 0u);
        CHECK(root_bundle.response_buffering ==
              (buffered ? ForwardResponseBufferingMode::CompleteContentLength
                        : ForwardResponseBufferingMode::None));
        const auto& root_response =
            fixture_policy_at(program.config.response_policies, root_bundle.response_policy_id);
        CHECK(root_response.version == ResponsePolicyVersion::Http11);
        CHECK(root_response.framing == ResponsePolicyFraming::ContentLength);
        CHECK(root_response.connection == ResponsePolicyConnection::Request);
        CHECK(root_response.date == ResponsePolicyDate::Current);
        CHECK(root_response.head_mode == (suppress_body ? ResponsePolicyHeadMode::SuppressBody
                                                        : ResponsePolicyHeadMode::Reject));
        CHECK(root_response.server.eq(lit_str("nginx/1.29.7")));
        CHECK(fixture_owns_nonempty_str(root_response.server,
                                        program.config.response_policy_bytes,
                                        program.config.response_policy_bytes_used));
        REQUIRE_EQ(root_response.hide_header_count, 3u);
        static constexpr Str kHidden[] = {lit_str("Date"), lit_str("Server"), lit_str("X-Pad")};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < root_response.hide_header_count;
             ++i) {
            CHECK(root_response.hide_headers[i.index()].eq(kHidden[i.index()]));
            CHECK(fixture_owns_nonempty_str(root_response.hide_headers[i.index()],
                                            program.config.response_policy_bytes,
                                            program.config.response_policy_bytes_used));
        }
        const auto& root_failure =
            fixture_policy_at(program.config.failure_policies, root_bundle.failure_policy_id);
        CHECK(root_failure.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(root_failure.status_code, 502u);
        CHECK(root_failure.date == ForwardFailurePolicyDate::Current);
        CHECK(root_failure.connection == ForwardFailurePolicyConnection::Request);
        CHECK(root_failure.head_mode == (suppress_body ? FailurePolicyHeadMode::SuppressBody
                                                       : FailurePolicyHeadMode::Reject));
        CHECK(root_failure.reason.eq(lit_str("Bad Gateway")));
        CHECK(root_failure.content_type.eq(lit_str("text/html")));
        CHECK(root_failure.server.eq(lit_str("nginx/1.29.7")));
        for (Str value : {root_failure.reason,
                          root_failure.content_type,
                          root_failure.server,
                          root_failure.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
        if (!buffered) {
            CHECK_EQ(root_bundle.timeout_failure_policy_id, 0u);
            return;
        }
        REQUIRE(program.config.timeout_failure_policy_id_is_valid(
            root_bundle.timeout_failure_policy_id));
        const auto& timeout = fixture_policy_at(program.config.failure_policies,
                                                root_bundle.timeout_failure_policy_id);
        CHECK(timeout.version == ForwardFailurePolicyVersion::Http11);
        CHECK_EQ(timeout.status_code, 504u);
        CHECK(timeout.date == ForwardFailurePolicyDate::Current);
        CHECK(timeout.connection == ForwardFailurePolicyConnection::Request);
        CHECK(timeout.head_mode == FailurePolicyHeadMode::Reject);
        CHECK(timeout.reason.eq(lit_str("Gateway Time-out")));
        CHECK(timeout.content_type.eq(lit_str("text/html")));
        CHECK(timeout.server.eq(lit_str("nginx/1.29.7")));
        for (Str value : {timeout.reason, timeout.content_type, timeout.server, timeout.body})
            CHECK(fixture_owns_nonempty_str(value,
                                            program.config.failure_policy_bytes,
                                            program.config.failure_policy_bytes_used));
    };
    check_root_bundle(root_head_bundle, true, false);
    check_root_bundle(root_get_bundle, false, true);
    check_root_bundle(root_any_bundle, false, false);

    u32 expected_response_bytes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
         policy < program.config.response_policy_count;
         ++policy) {
        const auto& active = program.config.response_policies[policy.index()];
        test::add_test_count(expected_response_bytes, active.server.len.value());
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < active.hide_header_count; ++i)
            test::add_test_count(expected_response_bytes,
                                 active.hide_headers[i.index()].len.value());
    }
    CHECK_EQ(program.config.response_policy_bytes_used, expected_response_bytes);
    u32 expected_failure_bytes = 0u;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> policy;
         policy < program.config.failure_policy_count;
         ++policy) {
        const auto& active = program.config.failure_policies[policy.index()];
        test::add_test_count(expected_failure_bytes, active.reason.len.value());
        test::add_test_count(expected_failure_bytes, active.content_type.len.value());
        test::add_test_count(expected_failure_bytes, active.server.len.value());
        test::add_test_count(expected_failure_bytes, active.body.len.value());
    }
    CHECK_EQ(program.config.failure_policy_bytes_used, expected_failure_bytes);
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.response_policy_count);
         i < kMaxResponsePolicies;
         ++i) {
        const auto& stale = program.config.response_policies[i.index()];
        CHECK(stale.version == ResponsePolicyVersion::Invalid);
        CHECK(stale.framing == ResponsePolicyFraming::Invalid);
        CHECK(stale.connection == ResponsePolicyConnection::Invalid);
        CHECK(stale.date == ResponsePolicyDate::Invalid);
        CHECK(stale.head_mode == ResponsePolicyHeadMode::Reject);
        CHECK_EQ(stale.server.ptr, nullptr);
        CHECK_EQ(stale.server.len.value(), 0u);
        CHECK_EQ(stale.hide_header_count, 0u);
        for (Str value : stale.hide_headers) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.failure_policy_count);
         i < kMaxForwardFailurePolicies;
         ++i) {
        const auto& stale = program.config.failure_policies[i.index()];
        CHECK(stale.version == ForwardFailurePolicyVersion::Invalid);
        CHECK_EQ(stale.status_code, 0u);
        CHECK(stale.date == ForwardFailurePolicyDate::Invalid);
        CHECK(stale.connection == ForwardFailurePolicyConnection::Invalid);
        CHECK(stale.head_mode == FailurePolicyHeadMode::Reject);
        for (Str value : {stale.reason, stale.content_type, stale.server, stale.body}) {
            CHECK_EQ(value.ptr, nullptr);
            CHECK_EQ(value.len.value(), 0u);
        }
    }
    for (auto i = ::rut::checked_loop_start<UINT32_MAX + 1LL>(program.config.policy_bundle_count);
         i < RouteConfig::kMaxForwardPolicyBundles;
         ++i) {
        const auto& stale = program.config.policy_bundles[i.index()];
        CHECK_EQ(stale.response_policy_id, 0u);
        CHECK_EQ(stale.failure_policy_id, 0u);
        CHECK_EQ(stale.timeout_failure_policy_id, 0u);
        CHECK_EQ(stale.response_read_timeout_seconds, 0u);
        CHECK(stale.response_buffering == ForwardResponseBufferingMode::None);
    }
    CHECK(
        std::string(program.config.redirect_policy_bytes, program.config.redirect_policy_bytes_used)
            .find(prefix) == std::string::npos);
    CHECK(
        std::string(program.config.response_policy_bytes, program.config.response_policy_bytes_used)
            .find(prefix) == std::string::npos);
    CHECK(std::string(program.config.failure_policy_bytes, program.config.failure_policy_bytes_used)
              .find(prefix) == std::string::npos);
    for (const auto& root_route : program.config.routes)
        CHECK(
            std::string(root_route.path, root_route.path + RouteEntry::kMaxPathLen).find(prefix) ==
            std::string::npos);
    REQUIRE_EQ(program.config.upstream_count, 1u);
    CHECK(program.config.upstreams[0].name_len != 0u);
    CHECK((Str{program.config.upstreams[0].name, program.config.upstreams[0].name_len}.eq(
        lit_str("nginx_upstream"))));
    REQUIRE_EQ(program.config.upstreams[0].addr_count, 1u);
    CHECK_EQ(program.config.upstreams[0].addrs[0].sin_family, AF_INET);
    CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0x7f000001u);
    CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 9008u);
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0u;
    REQUIRE(std::filesystem::remove(path));
    program.destroy();
    REQUIRE(std::filesystem::remove(dir));
}

TEST(serve_loader, omitted_method_route_registers_any_key_and_preserves_specific_precedence) {
    const struct {
        const char* name;
        const char* source;
    } cases[] = {
        {"any_first",
         "route \"/\" { return 200 }\n"
         "route GET \"/\" { return 201 }\n"},
        {"get_first",
         "route GET \"/\" { return 201 }\n"
         "route \"/\" { return 200 }\n"},
    };
    for (const auto& tc : cases) {
        const std::string dir = std::string("/tmp/rut_serve_loader_any_method/") + tc.name;
        const std::string path = write_file(dir, "app.rut", tc.source);

        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        REQUIRE_EQ(program.config.route_count, 2u);

        const char root[] = "/";
        const RouteEntry* get =
            program.config.match(reinterpret_cast<const u8*>(root), 1, kRouteMethodGet);
        const RouteEntry* post =
            program.config.match(reinterpret_cast<const u8*>(root), 1, kRouteMethodPost);
        const RouteEntry* trace =
            program.config.match(reinterpret_cast<const u8*>(root), 1, kRouteMethodTrace);
        const RouteEntry* connect =
            program.config.match(reinterpret_cast<const u8*>(root), 1, kRouteMethodConnect);
        REQUIRE(get != nullptr);
        REQUIRE(post != nullptr);
        REQUIRE(trace != nullptr);
        REQUIRE(connect != nullptr);
        CHECK_EQ(get->method, kRouteMethodGet);
        CHECK_EQ(post->method, kRouteMethodAny);
        CHECK_EQ(trace->method, kRouteMethodAny);
        CHECK_EQ(connect->method, kRouteMethodAny);
        program.destroy();
    }
}

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_terminate_admission_accepts_normal_helper_guard) {
    const std::string dir = "/tmp/rut_serve_loader_ws_prelude";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "func allowed() -> bool => true\n"
                   "chain secure { before allowed() else 403 }\n"
                   "@rateLimit(limit: 10, window: 1m)\n"
                   "route GET \"/ws\" use chain secure { guard allowed() else { return 403 }\n"
                   "return websocket(backend) { message in message.forward() } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 1u);
    CHECK(program.config.routes[0].ws_terminate);
    CHECK_EQ(program.config.routes[0].rate_limit.count, 1u);
    CHECK(program.config.routes[0].action == RouteAction::JitHandler);
    CHECK(program.config.routes[0].fn != nullptr);
    CHECK(program.config.routes[0].ws_frame_handler != nullptr);
    program.destroy();
}

TEST(serve_loader, websocket_subprotocol_is_owned_after_compiler_state_is_retired) {
    const std::string dir =
        (std::filesystem::temp_directory_path() / "rut_serve_loader_ws_subprotocol").string();
    const std::string path = write_file(dir,
                                        "app.rut",
                                        "upstream backend at \"127.0.0.1:9999\"\n"
                                        "route GET \"/ws\" { return websocket(backend, "
                                        "subprotocol: \"graphql\\u{2d}transport-ws\") "
                                        "{ message in message.forward() } }\n");
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(program.config.route_count, 1u);
    // load_rut_program has already retired its frontend AST/HIR storage. The
    // handshake policy must be copied into the serving configuration's arena.
    CHECK(program.config.routes[0].ws_subprotocol.eq(lit_str("graphql-transport-ws")));
    CHECK(program.config.routes[0].ws_terminate);
    program.destroy();
    REQUIRE(std::filesystem::remove(path));
    REQUIRE(std::filesystem::remove(dir));
}

TEST(serve_loader, websocket_terminate_route_registers_and_runs) {
    // End-to-end (Phase 4 D/E): a `websocket(x){ message in message.drop() }` route compiles, its
    // constant verdict is JIT'd, and it's published as a terminate route whose frame handler — when
    // called — returns the compiled verdict.
    const std::string dir = "/tmp/rut_serve_loader_ws";
    const std::string path = write_file(
        dir,
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { return websocket(backend) { message in message.drop() } }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    bool found = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        const auto& r = program.config.routes[i.index()];
        if (!r.ws_terminate) continue;
        found = true;
        REQUIRE(r.ws_frame_handler != nullptr);
        CHECK(r.ws_frame_handler(nullptr, WsOpcode::Text, nullptr, 0, false) ==
              WsFrameAction::Drop);
    }
    CHECK(found);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_len_guard_branches_on_length) {
    // Conditional verdict end-to-end: `guard message.len < 4096 else { message.drop() }` then
    // forward. The JIT'd handler must branch on the message length — drop at/over the cap,
    // forward under it. Proves parser -> analyze -> HIR guards -> branching codegen -> serve all
    // wire up and the compiled function actually computes the right verdict per length. (Rut has
    // no <= operator, so the cap is exclusive: len < 4096.)
    const std::string dir = "/tmp/rut_serve_loader_ws_guard";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  guard message.len < 4096 else { message.drop() }\n"
                   "  message.forward()\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    WsMessageHandlerFn h = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (program.config.routes[i.index()].ws_terminate) {
            h = program.config.routes[i.index()].ws_frame_handler;
            break;
        }
    }
    REQUIRE(h != nullptr);
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 5000, false) == WsFrameAction::Drop);  // over cap
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 4096, false) ==
          WsFrameAction::Drop);  // at cap (excl)
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 4095, false) ==
          WsFrameAction::Forward);                                                     // just under
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 100, false) == WsFrameAction::Forward);  // under cap
    program.destroy();
}

TEST(serve_loader, websocket_terminate_opcode_guard_drops_binary) {
    // Opcode discrimination end-to-end: `guard message.isText else { message.drop() }` then forward
    // — a text-only handler. The JIT'd handler must branch on the opcode param: forward Text,
    // drop Binary.
    const std::string dir = "/tmp/rut_serve_loader_ws_opcode";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  guard message.isText else { message.drop() }\n"
                   "  message.forward()\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    WsMessageHandlerFn h = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (program.config.routes[i.index()].ws_terminate) {
            h = program.config.routes[i.index()].ws_frame_handler;
            break;
        }
    }
    REQUIRE(h != nullptr);
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 100, false) == WsFrameAction::Forward);  // text->fwd
    CHECK(h(nullptr, WsOpcode::Binary, nullptr, 100, false) == WsFrameAction::Drop);   // bin->drop
    program.destroy();
}

TEST(serve_loader, websocket_terminate_direction_guard_polices_client_leg) {
    // Direction discrimination end-to-end: `guard message.fromClient else { message.forward() }`
    // then `message.drop()`. The handler should drop only the client→upstream leg and forward the
    // upstream→client leg. Proves the from_client param threads through analyze -> HIR -> codegen
    // ABI (param 4) -> serve.
    const std::string dir = "/tmp/rut_serve_loader_ws_dir";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  guard message.fromClient else { message.forward() }\n"
                   "  message.drop()\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    WsMessageHandlerFn h = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (program.config.routes[i.index()].ws_terminate) {
            h = program.config.routes[i.index()].ws_frame_handler;
            break;
        }
    }
    REQUIRE(h != nullptr);
    // from_client=true  -> guard passes -> falls through to default drop
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 100, true) == WsFrameAction::Drop);
    // from_client=false -> guard fails  -> else verdict forward
    CHECK(h(nullptr, WsOpcode::Text, nullptr, 100, false) == WsFrameAction::Forward);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_negated_boolean_guards) {
    const char* conditions[] = {"!message.fromClient", "!message.isText", "!message.isBinary"};
    for (const auto c : ::safecpp::checked_index_range<3>::constant<3>()) {
        const std::string source =
            std::string(
                "upstream backend at \"127.0.0.1:9999\"\n"
                "route GET \"/ws\" { return websocket(backend) { message in\n  guard ") +
            conditions[c.index()] + " else { message.drop() }\n  message.forward()\n} }\n";
        const std::string path =
            write_file("/tmp/rut_serve_loader_ws_negated", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        WsMessageHandlerFn handler = nullptr;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
            if (program.config.routes[i.index()].ws_terminate)
                handler = program.config.routes[i.index()].ws_frame_handler;
        }
        REQUIRE(handler != nullptr);
        for (bool from_client : {false, true}) {
            for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                const bool passes = c.to<unsigned>() == 0
                                        ? !from_client
                                        : (c.to<unsigned>() == 1 ? opcode == WsOpcode::Binary
                                                                 : opcode == WsOpcode::Text);
                CHECK(handler(nullptr, opcode, nullptr, 0, from_client) ==
                      (passes ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_terminate_compound_guard_truth_tables) {
    const char* conditions[] = {
        "message.fromClient || message.isText && message.len < 4",
        "!(message.fromClient || message.isBinary) && message.len >= 3",
        "!message.fromClient && message.isText",
        "!(message.len < 3)",
        "message.len != 3",
        "3 <= message.len && message.len <= 4",
    };
    const u64 lengths[] = {0, 2, 3, 4, 5, 0xffffffffULL, 0x100000000ULL};
    for (const auto c : ::safecpp::checked_index_range<6>::constant<6>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\n"
            "route GET \"/ws\" { return websocket(backend) { message in\n guard ";
        source += conditions[c.index()];
        source += " else { message.drop() }\n message.forward()\n} }\n";
        const auto path =
            write_file("/tmp/rut_serve_loader_ws_compound", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        REQUIRE_EQ(program.config.route_count, 1u);
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler != nullptr);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                for (u64 len : lengths) {
                    const bool text = op == WsOpcode::Text;
                    const bool expected[] = {client || (text && len < 4),
                                             !client && text && len >= 3,
                                             !client && text,
                                             len >= 3,
                                             len != 3,
                                             3 <= len && len <= 4};
                    CHECK(handler(nullptr, op, nullptr, len, client) ==
                          (expected[c.index()] ? WsFrameAction::Forward : WsFrameAction::Drop));
                }
            }
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_terminate_compound_regex_short_circuits) {
    const auto path = write_file("/tmp/rut_serve_loader_ws_short_circuit", "app.rut", R"(
upstream backend at "127.0.0.1:9999"
route GET "/or" { return websocket(backend) { message in
    guard !message.fromClient || !message.isText || !message.text.matches(re".*spam.*") else { message.drop() }
    guard message.len <= 16 else { message.close() }
    message.forward()
} }
route GET "/and" { return websocket(backend) { message in
    guard message.fromClient && message.isText && message.text.matches(re".*spam.*") else { message.forward() }
    message.drop()
} }
)");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 2u);
    const auto or_handler = program.config.routes[0].ws_frame_handler;
    const auto and_handler = program.config.routes[1].ws_frame_handler;
    REQUIRE(or_handler != nullptr);
    REQUIRE(and_handler != nullptr);
    // An unreadable payload detects an accidental RHS regex scan on bypassed branches.
    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* unreadable = mmap(nullptr, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(unreadable != MAP_FAILED);
    for (auto handler : {or_handler, and_handler}) {
        CHECK(handler(nullptr, WsOpcode::Text, static_cast<const u8*>(unreadable), 4, false) ==
              WsFrameAction::Forward);
        CHECK(handler(nullptr, WsOpcode::Binary, static_cast<const u8*>(unreadable), 4, true) ==
              WsFrameAction::Forward);
        const char* clean = "hello";
        const char* spam = "spam";
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(clean), 5, true) ==
              WsFrameAction::Forward);
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(spam), 4, true) ==
              WsFrameAction::Drop);
    }
    // Source guard order: blocklisted text drops before the length guard can close.
    const char* long_spam = "spam spam spam spam";
    CHECK(or_handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(long_spam), 19, true) ==
          WsFrameAction::Drop);
    CHECK(or_handler(nullptr, WsOpcode::Text, static_cast<const u8*>(unreadable), 19, false) ==
          WsFrameAction::Close);
    CHECK_EQ(munmap(unreadable, page_size), 0);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_rewrites_fixed_text) {
    const auto path = write_file("/tmp/rut_serve_loader_ws_rewrite",
                                 "app.rut",
                                 "upstream backend at \"127.0.0.1:9999\"\n"
                                 "route GET \"/ws\" { return websocket(backend) { message in\n"
                                 " guard message.fromClient else { message.forward() }\n"
                                 " guard message.isText else { message.drop() }\n"
                                 " message.forward(\"rewritten\\0text\")\n} }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text.prefix.len.value(), 14u);
    CHECK(memcmp(route.ws_forward_text.prefix.ptr, "rewritten\0text", 14) == 0);
    const auto handler = route.ws_frame_handler;
    REQUIRE(handler != nullptr);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0, true) == WsFrameAction::ForwardText);
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0, false) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, nullptr, 0, true) == WsFrameAction::Drop);
    // Go through actual frame serialization using the route's retained view.
    WsInspector st;
    st.forward_text = route.ws_forward_text;
    st.from_client = true;
    st.max_message_size = route.ws_max_message_size;
    const u8 input[] = {0x81, 0};
    u8 out[64], msg[64];
    i64 used = 0, produced = 0;
    REQUIRE(ws_inspect(st,
                       input,
                       sizeof(input),
                       out,
                       sizeof(out),
                       msg,
                       sizeof(msg),
                       handler,
                       nullptr,
                       &used,
                       &produced) == WsInspectStatus::Ok);
    CHECK_EQ(used, 2u);
    REQUIRE_EQ(produced, 16u);
    CHECK_EQ(out[0], 0x81);
    CHECK(memcmp(out + 2, "rewritten\0text", 14) == 0);
    program->destroy();
}

TEST(serve_loader, websocket_binary_replacements_retain_bytes_and_select_mixed_branch_types) {
    const std::string dir =
        (std::filesystem::temp_directory_path() / "rut_ws_binary_replacement").string();
    const auto path = write_file(dir, "app.rut", R"rut(
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend, maxMessageSize: 4b) { message in
    guard message.text != "a" else { message.forward(b"\x00\xFF") }
    guard message.text != "b" else { message.forward("text") }
    guard message.text != "c" else { message.forward() }
    guard message.text != "d" else { message.forward(b"") }
    message.forward(b"\x80\x00end")
} }
)rut");
    // The default must fit the route limit too.
    auto invalid = rut::make_mapped<LoadedProgram>();
    LoadError err;
    CHECK_FALSE(load_rut_program(path.c_str(), *invalid, err));
    invalid->destroy();
    const auto valid_path = write_file(dir, "valid.rut", R"rut(
upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend, maxMessageSize: 5b) { message in
    guard message.text != "a" else { message.forward(b"\x00\xFF") }
    guard message.text != "b" else { message.forward("text") }
    guard message.text != "c" else { message.forward() }
    guard message.text != "d" else { message.forward(b"") }
    message.forward(b"\x80\x00end")
} }
)rut");
    auto program = rut::make_mapped<LoadedProgram>();
    REQUIRE(load_rut_program(valid_path.c_str(), *program, err));
    REQUIRE_EQ(unlink(valid_path.c_str()), 0);
    const auto& route = program->config.routes[0];
    REQUIRE_EQ(route.ws_forward_text_count, 3u);
    CHECK(route.ws_forward_text.source == WsTextSource::LiteralBinary);
    const Str expected[] = {{"\0\xff", 2}, {"text", 4}, {"c", 1}, {}, {"\x80\0end", 5}};
    for (::safecpp::range_int<0, 6> i; i < 5; ++i) {
        WsInspector st;
        st.forward_text = route.ws_forward_text;
        st.max_message_size = route.ws_max_message_size;
        // Both Text and Binary inputs can be replaced by either output type.
        const u8 input[] = {::safecpp::remainder_const<2>(i.to<unsigned>()) ? u8{0x82} : u8{0x81},
                            1,
                            test::checked_test_sum<u8>('a', i.to<unsigned>())};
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
        CHECK_EQ(out[0], i == 1 || i == 2 ? 0x81u : 0x82u);
        if (expected[i.index()].len.value())
            CHECK(memcmp(out + 2, expected[i.index()].ptr, expected[i.index()].len.value()) == 0);
    }
    program->destroy();
}

TEST(serve_loader, websocket_affix_rewrites_retain_independent_branch_and_default_views) {
    const auto path =
        write_file("/tmp/rut_ws_affix",
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { let prefix = \"one\\0\"\n"
                   " let alias = prefix\n let suffix = \"\\u{20ac}\"\n"
                   " return websocket(backend) { message in\n"
                   " guard message.text != \"a\" else { message.forward(alias + message.text + "
                   "suffix) }\n"
                   " guard message.text != \"b\" else { message.forward(message.text + \"end\") }\n"
                   " guard message.text != \"c\" else { message.forward(\"pre\" + message.text) }\n"
                   " guard message.text != \"d\" else { message.forward(\"fixed\") }\n"
                   " message.forward(\"[\" + message.text + \"]\") } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];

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

    RouteConfig config;
    const auto id = config.add_upstream("b", 0x7f000001, 9999);
    REQUIRE(id.has_value());
    const char bad[] = {static_cast<char>(0xff)};
    const WsTextRewrite invalid[] = {{{"abc", 3}, {"de", 2}, {}, WsTextSource::MessageText},
                                     {{}, {bad, 1}, {}, WsTextSource::MessageText},
                                     {{}, {nullptr, 1}, {}, WsTextSource::MessageText}};
    for (auto rewrite : invalid) {
        CHECK_FALSE(config.add_ws_terminate(
            "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, rewrite));
        CHECK_FALSE(config.add_ws_terminate("/bad",
                                            0,
                                            id.value(),
                                            route.ws_frame_handler,
                                            4,
                                            1000,
                                            {},
                                            {},
                                            nullptr,
                                            0,
                                            &rewrite,
                                            1));
    }
    CHECK_EQ(config.route_count, 0u);
    program->destroy();
}

TEST(serve_loader, websocket_terminate_empty_rewrite_and_invalid_config) {
    const auto path = write_file(
        "/tmp/rut_serve_loader_ws_empty_rewrite",
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { return websocket(backend) { message in message.forward(\"\") } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];
    CHECK_EQ(route.ws_forward_text.prefix.len.value(), 0u);
    CHECK(route.ws_frame_handler(nullptr, WsOpcode::Text, nullptr, 0, true) ==
          WsFrameAction::ForwardText);
    RouteConfig config;
    const auto id = config.add_upstream("b", 0x7f000001, 9999);
    REQUIRE(id.has_value());
    CHECK_FALSE(config.add_ws_terminate(
        "/a", 0, id.value(), route.ws_frame_handler, 4, 1000, {{"too long", 8}}));
    const char invalid[] = {static_cast<char>(0xff)};
    CHECK_FALSE(config.add_ws_terminate(
        "/b", 0, id.value(), route.ws_frame_handler, 4, 1000, {{invalid, 1}}));
    CHECK_FALSE(config.add_ws_terminate(
        "/c", 0, id.value(), route.ws_frame_handler, 4, 1000, {{nullptr, 1}}));
    CHECK_EQ(config.route_count, 0u);
    program->destroy();
}

TEST(serve_loader, attach_ws_terminate_to_jit_is_exact_and_fail_atomic) {
    const auto path = write_file(
        "/tmp/rut_serve_loader_ws_attach_atomic",
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { return websocket(backend) { message in message.forward() } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const RouteEntry& source_route = program->config.routes[0];
    REQUIRE(source_route.fn);
    REQUIRE(source_route.ws_frame_handler);

    RouteConfig config;
    const auto upstream = config.add_upstream("backend", 0x7f000001u, 9999);
    REQUIRE(upstream.has_value());
    REQUIRE(config.add_jit_handler(
        "/ws", kRouteMethodGet, source_route.fn, false, ForwardPreflightMode::None, 0));
    REQUIRE(config.add_proxy("/proxy", 'G', upstream.value()));
    const auto handler = source_route.ws_frame_handler;
    const u32 capacity = kWsMaxMessageCapacity;
    CHECK_FALSE(
        config.attach_ws_terminate_to_jit(0, "/wrong", 'G', upstream.value(), handler, capacity));
    CHECK_FALSE(
        config.attach_ws_terminate_to_jit(0, "/ws", 'P', upstream.value(), handler, capacity));
    CHECK_FALSE(
        config.attach_ws_terminate_to_jit(1, "/proxy", 'G', upstream.value(), handler, capacity));
    CHECK_FALSE(
        config.attach_ws_terminate_to_jit(2, "/ws", 'G', upstream.value(), handler, capacity));
    CHECK_FALSE(
        config.attach_ws_terminate_to_jit(0, "/ws", 'G', upstream.value(), handler, capacity + 1));
    constexpr i64 invalid_counts[] = {-1, i64{UINT32_MAX} + 1};
    const WsClosePolicy close_policy{1000, {}};
    const WsTextRewrite rewrite{};
    for (i64 count : invalid_counts) {
        CHECK_FALSE(config.add_ws_terminate("/proxy",
                                            'G',
                                            upstream.value(),
                                            handler,
                                            capacity,
                                            1000,
                                            {},
                                            {},
                                            &close_policy,
                                            count));
        CHECK_FALSE(config.attach_ws_terminate_to_jit(0,
                                                      "/ws",
                                                      'G',
                                                      upstream.value(),
                                                      handler,
                                                      capacity,
                                                      1000,
                                                      {},
                                                      {},
                                                      nullptr,
                                                      0,
                                                      &rewrite,
                                                      count));
    }
    CHECK_EQ(config.route_count, 2u);
    CHECK_FALSE(config.routes[0].ws_terminate);
    CHECK(config.routes[0].ws_frame_handler == nullptr);
    CHECK(config.add_ws_terminate("/proxy", 'G', upstream.value(), handler, capacity));
    REQUIRE_EQ(config.route_count, 3u);
    CHECK(config.routes[2].action == RouteAction::Proxy);
    CHECK(config.routes[2].ws_terminate);
    CHECK(config.attach_ws_terminate_to_jit(0, "/ws", 'G', upstream.value(), handler, capacity));
    CHECK(config.routes[0].ws_terminate);
    CHECK(config.routes[0].ws_frame_handler == handler);
    program->destroy();
}

TEST(serve_loader, websocket_json_string_regex_matches_decoded_whole_values) {
    const char* conditions[] = {"text.matches(re\"topic[.][0-9]+\")",
                                "!text.matches(re\"topic[.][0-9]+\")",
                                "!message.fromClient || text.matches(re\"topic[.][0-9]+\")"};
    const char* values[] = {R"("topic.12")",
                            R"("topic\u002e12")",
                            R"("x topic.12")",
                            R"("topic.12x")",
                            R"("")",
                            "null",
                            "false",
                            "12"};
    for (bool selected : {false, true}) {
        for (const auto c : ::safecpp::checked_index_range<3>::constant<3>()) {
            std::string source =
                "upstream ws at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(ws) { "
                "message in\n"
                "guard let document = json.parse(message.text) else { message.close(1007) }\n";
            if (selected)
                source +=
                    "guard let field = json.get(document, \"/a~1b/\\0\") else { "
                    "message.close(1008) }\n";
            source += selected
                          ? "guard let text = json.string(field) else { message.close(1003) }\n"
                          : "guard let text = json.string(document) else { message.close(1003) }\n";
            source += "guard ";
            source += conditions[c.index()];
            source += " else { message.drop() }\nmessage.forward() } }\n";
            const auto path =
                write_file((std::filesystem::temp_directory_path() / "rut_ws_json_regex").string(),
                           "app.rut",
                           source.c_str());
            LoadedProgram program;
            LoadError err;
            REQUIRE(load_rut_program(path.c_str(), program, err));
            REQUIRE_EQ(unlink(path.c_str()), 0);
            const auto handler = program.config.routes[0].ws_frame_handler;
            REQUIRE(handler);
            for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
                const std::string payload =
                    selected ? std::string("{\"a/b\":{\"\\u0000\":") + values[i.index()] + "}}"
                             : std::string(values[i.index()]);
                for (bool client : {false, true}) {
                    for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                        const bool matches = i.to<unsigned>() < 2;
                        const bool accepts = c.to<unsigned>() == 0   ? matches
                                             : c.to<unsigned>() == 1 ? !matches
                                                                     : !client || matches;
                        const auto expected = i.to<unsigned>() >= 5
                                                  ? (selected ? WsFrameAction::ClosePolicy2
                                                              : WsFrameAction::ClosePolicy1)
                                              : accepts ? WsFrameAction::Forward
                                                        : WsFrameAction::Drop;
                        CHECK(handler(nullptr,
                                      op,
                                      reinterpret_cast<const u8*>(payload.data()),
                                      payload.size(),
                                      client) == expected);
                    }
                }
            }
            const char* malformed = "{";
            CHECK(
                handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(malformed), 1, true) ==
                WsFrameAction::ClosePolicy0);
            program.destroy();
        }
    }
}

TEST(serve_loader, websocket_json_string_regex_handles_nul_unicode_and_raw_regex_together) {
    const auto path = write_file("/tmp/rut_ws_json_regex_binary", "app.rut", R"rut(
upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard let text = json.string(document) else { message.drop() }
 guard message.text.matches(re".+") && text.matches(re"a\x00€b") else { message.drop() }
 message.forward(text)
} })rut");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto handler = program->config.routes[0].ws_frame_handler;
    for (const char* payload : {R"("a\u0000\u20acb")", R"("a\u0000€b")"}) {
        CHECK(handler(nullptr,
                      WsOpcode::Binary,
                      reinterpret_cast<const u8*>(payload),
                      strlen(payload),
                      false) == WsFrameAction::ForwardText);
    }
    for (const char* payload : {R"("a€b")", R"("a\u0000€bc")", R"("a\u0000")"}) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(payload),
                      strlen(payload),
                      true) == WsFrameAction::Drop);
    }
    program->destroy();
}

TEST(serve_loader, websocket_direct_json_scalar_comparisons_preserve_optional_truth_tables) {
    // Every payload is valid JSON. Failed extraction is nil, not false or zero.
    const char* payloads[] = {R"("ok")",
                              R"("bad")",
                              R"("")",
                              "true",
                              "false",
                              "42",
                              "-7",
                              "1.0",
                              "1e0",
                              "9223372036854775807",
                              "9223372036854775808",
                              "null",
                              "{}",
                              "[]",
                              R"("x\u0000\u20ac")"};
    constexpr u32 kAll = (1u << 15) - 1;
    constexpr u32 kStrings = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 14);
    constexpr u32 kBools = (1u << 3) | (1u << 4);
    constexpr u32 kInts = (1u << 5) | (1u << 6) | (1u << 9);
    struct Case {
        const char* condition;
        u32 accepted;
    };
    const Case cases[] = {
        {"json.string(document) == \"ok\"", 1u << 0},
        {"\"ok\" != json.string(document)", kAll ^ (1u << 0)},
        {"json.string(document) == \"\"", 1u << 2},
        {"json.string(document) == \"x\\0\\u{20ac}\"", 1u << 14},
        {"json.string(document) != nil", kStrings},
        {"nil == json.string(document)", kAll ^ kStrings},
        {"json.bool(document) == true", 1u << 3},
        {"json.bool(document) == false", 1u << 4},
        {"false == json.bool(document)", 1u << 4},
        {"json.bool(document) != false", kAll ^ (1u << 4)},
        {"false != json.bool(document)", kAll ^ (1u << 4)},
        {"!(json.bool(document) == false)", kAll ^ (1u << 4)},
        {"!(false == json.bool(document))", kAll ^ (1u << 4)},
        {"!(json.bool(document) != false)", 1u << 4},
        {"json.bool(document) == nil", kAll ^ kBools},
        {"nil != json.bool(document)", kBools},
        {"json.bool(document) != nil && json.bool(document) == false", 1u << 4},
        {"json.bool(document) == nil || json.bool(document) == false", kAll ^ (1u << 3)},
        {"json.int(document) == 42", 1u << 5},
        {"-7 == json.int(document)", 1u << 6},
        {"json.int(document) != 42", kAll ^ (1u << 5)},
        {"json.int(document) == 9223372036854775807", 1u << 9},
        {"json.int(document) == nil", kAll ^ kInts},
        {"nil != json.int(document)", kInts},
    };
    for (const auto& c : cases) {
        std::string source =
            "upstream ws at \"127.0.0.1:9999\"\n"
            "route GET \"/ws\" { return websocket(ws) { message in\n"
            "guard let document = json.parse(message.text) else { message.close(1007) }\nguard ";
        source += c.condition;
        source += " else { message.drop() }\nmessage.forward() } }\n";
        const auto path = write_file("/tmp/rut_ws_scalar_comparison", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (const auto i : checked_index_range<15>::constant<15>()) {
            for (bool from_client : {false, true}) {
                for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                    CHECK(handler(nullptr,
                                  opcode,
                                  reinterpret_cast<const u8*>(i.at(payloads)),
                                  strlen(i.at(payloads)),
                                  from_client) == ((c.accepted & bit_mask_at<unsigned>(i))
                                                       ? WsFrameAction::Forward
                                                       : WsFrameAction::Drop));
                }
            }
        }
        for (const char* malformed : {"{", "{}x", "{\"a\":1,\"a\":2}"}) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(malformed),
                          strlen(malformed),
                          true) == WsFrameAction::ClosePolicy0);
        }
        const std::string oversized = "\"" + std::string(8192, 'x') + "\"";
        CHECK(handler(nullptr,
                      WsOpcode::Binary,
                      reinterpret_cast<const u8*>(oversized.data()),
                      oversized.size(),
                      false) == WsFrameAction::ClosePolicy0);
        program.destroy();
    }
}

TEST(serve_loader, websocket_direct_scalar_guards_use_nested_values_without_extra_bindings) {
    const auto path =
        write_file((std::filesystem::temp_directory_path() / "rut_ws_nested_scalar").string(),
                   "app.rut",
                   R"rut(
upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let parent = json.get(document, "/a~1b") else { message.close(1008) }
 guard let field = json.get(parent, "/~0/0") else { message.close(1008) }
 guard !message.fromClient || (json.bool(field) != nil && json.bool(field) == false)
       || json.string(field) == "subscribe" || json.int(field) == -7 else { message.drop() }
 message.forward()
} })rut");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    const auto handler = program.config.routes[0].ws_frame_handler;
    for (const char* value : {"false", "true", "null", "\"subscribe\"", "-7", "-7.0", "{}"}) {
        const std::string payload = std::string("{\"a/b\":{\"~\":[") + value + "]}}";
        const bool accepted = strcmp(value, "false") == 0 || strcmp(value, "-7") == 0 ||
                              strcmp(value, "\"subscribe\"") == 0;
        for (bool from_client : {false, true}) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payload.data()),
                          payload.size(),
                          from_client) ==
                  (!from_client || accepted ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
    }
    // An absent child is handled by its presence guard before optional inequality.
    const char* missing = R"({"a/b":{"~":[]}})";
    CHECK(handler(nullptr,
                  WsOpcode::Text,
                  reinterpret_cast<const u8*>(missing),
                  strlen(missing),
                  false) == WsFrameAction::ClosePolicy2);
    program.destroy();
}

TEST(serve_loader, websocket_nested_json_lookup_preserves_relative_pointer_semantics) {
    struct Case {
        const char* parent;
        const char* child;
        const char* payload;
        bool present;
    };
    const Case cases[] = {
        {"/payload", "/name", R"({"payload":{"name":null}})", true},
        {"/payload", "/name", R"({"payload":{},"name":"sibling"})", false},
        {"/payload", "", R"({"payload":null})", true},
        {"", "/name", R"({"name":false})", true},
        {"/items/0", "/name", R"({"items":[{"name":0}]})", true},
        {"/items", "/01", R"({"items":[1,2]})", false},
        {"/a~1b", "/~0/0/\\0", R"({"a/b":{"~":[{"\u0000":0}]}})", true},
        {"/payload", "name", R"({"payload":{},"payloadname":1})", false},
        {"/payload", "/~2", R"({"payload":{"~2":1}})", false},
        {"/payload", "/", R"({"payload":{"":[]}})", true},
        {"/payload", "/name", R"({"payload":null,"name":1})", false},
        {"/payload", "/name", R"({"payload":"text"})", false},
        {"/payload", "/name", R"({"payload":{"name":1},"payload":{}})", false},
        {"/payload", "/name", "{", false},
    };
    for (const auto& c : cases) {
        for (bool bind : {false, true}) {
            std::string source =
                "upstream ws at \"127.0.0.1:9999\"\n"
                "route GET \"/ws\" { return websocket(ws) { message in\n"
                "guard let document = json.parse(message.text) else { message.drop() }\n"
                "guard let parent = json.get(document, \"";
            source += c.parent;
            source += "\") else { message.drop() }\nguard ";
            if (bind) source += "let child = ";
            source += "json.get(parent, \"";
            source += c.child;
            source +=
                bind ? "\") else { message.drop() }\n" : "\") != nil else { message.drop() }\n";
            source += "message.forward() } }\n";
            const auto path = write_file(
                (std::filesystem::temp_directory_path() / "rut_ws_nested_json_lookup").string(),
                "app.rut",
                source.c_str());
            LoadedProgram program;
            LoadError err;
            REQUIRE(load_rut_program(path.c_str(), program, err));
            REQUIRE_EQ(unlink(path.c_str()), 0);
            const auto handler = program.config.routes[0].ws_frame_handler;
            REQUIRE(handler);
            for (bool client : {false, true}) {
                for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                    CHECK(handler(nullptr,
                                  op,
                                  reinterpret_cast<const u8*>(c.payload),
                                  strlen(c.payload),
                                  client) ==
                          (c.present ? WsFrameAction::Forward : WsFrameAction::Drop));
                }
            }
            program.destroy();
        }
    }
}

TEST(serve_loader, websocket_nested_json_typed_rewrites_retain_composed_paths) {
    const char* accessors[] = {"string", "numberText", "stringify"};
    const char* payloads[] = {R"({"a/b":{"\u0000":"x\u0000\u20ac"}})",
                              R"({"a/b":{"\u0000":-0.1200e+03}})",
                              R"({"a/b":{"\u0000":{"x":true,"n":null}}})"};
    const Str expected[] = {
        {"[x\0\xe2\x82\xac]", 7}, lit_str("[-0.1200e+03]"), lit_str(R"([{"x":true,"n":null}])")};
    for (const auto i : ::safecpp::checked_index_range<3>::constant<3>()) {
        std::string source = R"rut(upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let parent = json.get(document, "/a~1b") else { message.close(1008) }
 guard let child = json.get(parent, "/\0") else { message.close(1008) }
 guard let text = json.)rut";
        source += accessors[i.index()];
        source +=
            "(child) else { message.close(1003) }\nmessage.forward(\"[\" + text + \"]\") } }\n";
        const auto path = write_file(
            (std::filesystem::temp_directory_path() / "rut_ws_nested_json_rewrite").string(),
            "app.rut",
            source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        REQUIRE_EQ(unlink(path.c_str()), 0);
        const auto& route = program.config.routes[0];
        CHECK(route.ws_forward_text.source_path.eq({"/a~1b/\0", 7}));
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            const auto len = strlen(payloads[i.index()]);
            const auto frame_len = test::checked_test_sum(len, 2u);
            u8 input[128]{}, output[128]{}, message[128]{};
            input[0] = 0x80 | static_cast<u8>(op);
            REQUIRE_LE(frame_len, sizeof(input));
            input[1] = test::checked_test_integer<u8>(len);
            memcpy(input + 2, payloads[i.index()], len);
            WsInspector inspector;
            inspector.forward_text = route.ws_forward_text;
            i64 used = 0, produced = 0;
            CHECK(ws_inspect(inspector,
                             input,
                             frame_len,
                             output,
                             sizeof(output),
                             message,
                             sizeof(message),
                             route.ws_frame_handler,
                             nullptr,
                             &used,
                             &produced,
                             nullptr,
                             0,
                             route.ws_close_policies,
                             route.ws_close_policy_count) == WsInspectStatus::Ok);
            CHECK_EQ(used, frame_len);
            REQUIRE_EQ(produced, test::checked_test_sum<i64>(expected[i.index()].len.value(), 2u));
            CHECK_EQ(output[0], 0x81u);
            CHECK_EQ(output[1], expected[i.index()].len.value());
            CHECK(memcmp(output + 2, expected[i.index()].ptr, expected[i.index()].len.value()) ==
                  0);
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_json_fields_use_bound_document_and_pointer) {
    const char* conditions[] = {"json.get(document, \"/name\") != nil",
                                "nil != json.get(document, \"/name\")",
                                "!(json.get(document, \"/name\") == nil)",
                                "json.get(document, \"/name\") == nil",
                                "json.get(document, \"/a~1b/~0/0\") != nil",
                                "json.get(document, \"\") != nil",
                                "!message.fromClient || (json.get(document, \"/name\") != nil && "
                                "json.get(document, \"/a~1b/~0/0\") != nil)",
                                "json.get(document, \"/\\0\") != nil"};
    const char* payloads[] = {"{\"name\":null,\"a/b\":{\"~\":[false]},\"\\u0000\":0}",
                              "{\"name\":false}",
                              "{\"name\":0}",
                              "{}",
                              "null",
                              "[]",
                              "{",
                              "{}x"};
    for (const auto c : ::safecpp::checked_index_range<8>::constant<8>()) {
        std::string source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard )rut";
        source += conditions[c.index()];
        source += " else { message.close(1008) }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_json_fields", "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        const auto& route = program->config.routes[0];
        const auto handler = route.ws_frame_handler;
        REQUIRE(handler);
        for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
            for (bool client : {false, true}) {
                for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                    const bool present = c.to<unsigned>() < 3    ? i.to<unsigned>() < 3
                                         : c.to<unsigned>() == 3 ? i.to<unsigned>() >= 3
                                         : c.to<unsigned>() == 4 || c.to<unsigned>() == 7
                                             ? i.to<unsigned>() == 0
                                         : c.to<unsigned>() == 5 ? true
                                                                 : !client || i.to<unsigned>() == 0;
                    const auto expected = i.to<unsigned>() >= 6 ? WsFrameAction::ClosePolicy0
                                          : present             ? WsFrameAction::Forward
                                                                : WsFrameAction::ClosePolicy1;
                    CHECK(handler(nullptr,
                                  opcode,
                                  reinterpret_cast<const u8*>(payloads[i.index()]),
                                  strlen(payloads[i.index()]),
                                  client) == expected);
                }
            }
        }
        CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000002ULL, true) ==
              WsFrameAction::ClosePolicy0);
        REQUIRE_EQ(route.ws_close_policy_count, 2u);
        CHECK_EQ(route.ws_close_policies[0].code, 1007u);
        CHECK_EQ(route.ws_close_policies[1].code, 1008u);
        if (c.to<unsigned>() == 0) {
            for (const char* payload : {"{\"name\":null}", "{}"}) {
                WsInspector st;
                u8 frames[64], out[64], message[64];
                const u32 size = static_cast<u32>(strlen(payload));
                frames[0] = 0x01;
                frames[1] = 1;
                frames[2] = static_cast<u8>(payload[0]);
                frames[3] = 0x89;
                frames[4] = 1;
                frames[5] = 'p';
                frames[6] = 0x80;
                const u8 last_fragment = test::checked_test_difference<u8>(size, 1u);
                const auto frame_len = test::checked_test_sum(size, 7u);
                REQUIRE_LE(frame_len, sizeof(frames));
                frames[7] = last_fragment;
                memcpy(frames + 8, payload + 1, last_fragment);
                i64 consumed = 0, produced = 0;
                const auto status = ws_inspect(st,
                                               frames,
                                               frame_len,
                                               out,
                                               sizeof(out),
                                               message,
                                               sizeof(message),
                                               handler,
                                               nullptr,
                                               &consumed,
                                               &produced,
                                               nullptr,
                                               0,
                                               route.ws_close_policies,
                                               route.ws_close_policy_count);
                CHECK_EQ(consumed, frame_len);
                CHECK(out[0] == 0x89 && out[2] == 'p');
                if (size > 2) {
                    CHECK(status == WsInspectStatus::Ok);
                    CHECK_EQ(produced, test::checked_test_sum<i64>(size, 5u));
                    CHECK(memcmp(out + 5, payload, size) == 0);
                } else {
                    CHECK(status == WsInspectStatus::Close);
                    CHECK_EQ(st.echo_close_code, 1008u);
                }
            }
        }
        program->destroy();
    }
}

TEST(serve_loader, websocket_json_string_policy_reparses_and_compares_decoded_bytes) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/type") else { message.close(1008) }
 guard let kind = json.string(field) else { message.close(1003) }
 guard !message.fromClient || ((! ("subscribe" != kind) && kind == "subscribe") || kind == "publish") else {
  message.drop()
 }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_string_policy", "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    const auto handler = route.ws_frame_handler;
    REQUIRE(handler);
    const char* payloads[] = {R"({"type":"subscribe"})",
                              R"({"type":"sub\u0073cribe"})",
                              R"({"type":"publish"})",
                              R"({"type":""})",
                              R"({"type":null})",
                              R"({"type":42})",
                              R"({"type":true})",
                              R"({"type":{}})",
                              R"({"type":[]})",
                              R"({})",
                              "null",
                              "{",
                              R"({"type":"subscribe","type":"subscribe"})"};
    const WsFrameAction kExpectedClient[] = {WsFrameAction::Forward,
                                             WsFrameAction::Forward,
                                             WsFrameAction::Forward,
                                             WsFrameAction::Drop,
                                             WsFrameAction::ClosePolicy2,
                                             WsFrameAction::ClosePolicy2,
                                             WsFrameAction::ClosePolicy2,
                                             WsFrameAction::ClosePolicy2,
                                             WsFrameAction::ClosePolicy2,
                                             WsFrameAction::ClosePolicy1,
                                             WsFrameAction::ClosePolicy1,
                                             WsFrameAction::ClosePolicy0,
                                             WsFrameAction::ClosePolicy0};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(payloads) / sizeof(payloads[0]);
         ++i) {
        for (bool from_client : {false, true}) {
            for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr,
                              opcode,
                              reinterpret_cast<const u8*>(payloads[i.index()]),
                              strlen(payloads[i.index()]),
                              from_client) == (i.to<unsigned>() == 3 && !from_client
                                                   ? WsFrameAction::Forward
                                                   : kExpectedClient[i.index()]));
            }
        }
    }
    CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000002ULL, true) ==
          WsFrameAction::ClosePolicy0);
    REQUIRE_EQ(route.ws_close_policy_count, 3u);
    CHECK_EQ(route.ws_close_policies[0].code, 1007u);
    CHECK_EQ(route.ws_close_policies[1].code, 1008u);
    CHECK_EQ(route.ws_close_policies[2].code, 1003u);
    {
        WsInspector inspector;
        const char* fragmented = R"({"type":"subscribe"})";
        const auto size = test_cstr_length(fragmented);
        const auto split = ::safecpp::divide_const<2>(size);
        size_t remaining = 0;
        REQUIRE(!sub_overflow(size, split, &remaining));
        u8 frames[128];
        u32 at = 0;
        test::append_test_byte(frames, at) = 0x01;  // non-final Text
        test::append_test_byte(frames, at) = test::checked_test_integer<u8>(split);
        test::append_test_bytes(frames, at, fragmented, split);
        const u8 ping[] = {0x89, 1, 'p'};
        test::append_test_bytes(frames, at, ping, sizeof(ping));
        test::append_test_byte(frames, at) = 0x80;  // final continuation
        test::append_test_byte(frames, at) = test::checked_test_integer<u8>(remaining);
        test::append_test_bytes(frames, at, fragmented + split, remaining);
        u8 output[128], message[128];
        i64 consumed = 0, produced = 0;
        CHECK(ws_inspect(inspector,
                         frames,
                         at,
                         output,
                         sizeof(output),
                         message,
                         sizeof(message),
                         handler,
                         nullptr,
                         &consumed,
                         &produced,
                         nullptr,
                         0,
                         route.ws_close_policies,
                         route.ws_close_policy_count) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, at);
        CHECK_EQ(produced, test::checked_test_sum<i64>(size, 5u));
        CHECK(output[0] == 0x89 && output[2] == 'p');
        CHECK(output[3] == 0x81 && output[4] == size);
        CHECK(memcmp(output + 5, fragmented, size) == 0);
    }
    program.destroy();

    // JSON escape decoding and Rut string escape decoding both preserve embedded NUL bytes.
    const char* nul_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.drop() }
 guard let field = json.get(document, "/type") else { message.drop() }
 guard let kind = json.string(field) else { message.drop() }
 guard kind == "a\0b" else { message.drop() }
 message.forward()
} }
)rut";
    path = write_file("/tmp/rut_ws_json_string_policy_nul", "app.rut", nul_source);
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto nul_handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(nul_handler);
    const char* nul_payload = R"({"type":"a\u0000b"})";
    const char* mismatch_payload = R"({"type":"a\u0000c"})";
    CHECK(nul_handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(nul_payload),
                      strlen(nul_payload),
                      true) == WsFrameAction::Forward);
    CHECK(nul_handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(mismatch_payload),
                      strlen(mismatch_payload),
                      true) == WsFrameAction::Drop);
    program.destroy();
}

TEST(serve_loader, websocket_json_string_predicates_match_decoded_bytes) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/topic") else { message.close(1008) }
 guard let topic = json.string(field) else { message.close(1003) }
 guard topic.isEmpty || (!topic.isEmpty && topic.hasPrefix("topic.") &&
                         topic.hasSuffix(":end") && topic.contains("mid\0\u{20ac}")) else {
  message.drop()
 }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_string_predicates", "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    const auto handler = route.ws_frame_handler;
    REQUIRE(handler);
    const char* kPayloads[] = {
        R"({"topic":""})",
        R"({"topic":"topic.mid\u0000\u20ac:end"})",
        R"({"topic":"topic.mid\u0000€:end"})",
        R"({"topic":"topicXmid\u0000\u20ac:end"})",
        R"({"topic":"topic.mid\u0000\u20ac:enx"})",
        R"({"topic":"topic.mid\u0000X:end"})",
        R"({"topic":"mid"})",
        R"({"topic":"\u0000"})",
        R"({"topic":null})",
        R"({})",
    };
    const WsFrameAction kExpected[] = {WsFrameAction::Forward,
                                       WsFrameAction::Forward,
                                       WsFrameAction::Forward,
                                       WsFrameAction::Drop,
                                       WsFrameAction::Drop,
                                       WsFrameAction::Drop,
                                       WsFrameAction::Drop,
                                       WsFrameAction::Drop,
                                       WsFrameAction::ClosePolicy2,
                                       WsFrameAction::ClosePolicy1};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(kPayloads) / sizeof(kPayloads[0]);
         ++i) {
        for (bool from_client : {false, true}) {
            for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr,
                              opcode,
                              reinterpret_cast<const u8*>(kPayloads[i.index()]),
                              strlen(kPayloads[i.index()]),
                              from_client) == kExpected[i.index()]);
            }
        }
    }
    program.destroy();

    const char* empty_needle_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/topic") else { message.close(1008) }
 guard let topic = json.string(field) else { message.close(1003) }
 guard topic.contains("") else { message.drop() }
 message.forward()
} }
)rut";
    path = write_file("/tmp/rut_ws_json_string_empty_needle", "app.rut", empty_needle_source);
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto empty_needle_handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(empty_needle_handler);
    for (const char* payload : {R"({"topic":""})", R"({"topic":"value"})"}) {
        CHECK(empty_needle_handler(nullptr,
                                   WsOpcode::Text,
                                   reinterpret_cast<const u8*>(payload),
                                   strlen(payload),
                                   true) == WsFrameAction::Forward);
    }
    CHECK(empty_needle_handler(nullptr,
                               WsOpcode::Text,
                               reinterpret_cast<const u8*>(R"({"topic":3})"),
                               strlen(R"({"topic":3})"),
                               true) == WsFrameAction::ClosePolicy2);
    program.destroy();
}

TEST(serve_loader, websocket_json_bool_alias_comparison_truth_table) {
    struct Case {
        const char* condition;
        bool accepts_true;
        bool accepts_false;
    };
    const Case kCases[] = {{"enabled == true", true, false},
                           {"true == enabled", true, false},
                           {"enabled == false", false, true},
                           {"false == enabled", false, true},
                           {"enabled != true", false, true},
                           {"true != enabled", false, true},
                           {"enabled != false", true, false},
                           {"false != enabled", true, false},
                           {"enabled", true, false},
                           {"!enabled", false, true},
                           {"!!enabled", true, false},
                           {"!(enabled == true)", false, true},
                           {"enabled && !enabled", false, false},
                           {"enabled || !enabled", true, true}};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sizeof(kCases) / sizeof(kCases[0]); ++i) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(backend) "
            "{ message in\nguard let document = json.parse(message.text) else { "
            "message.close(1007) }\n"
            "guard let field = json.get(document, \"/enabled\") else { message.close(1008) }\n"
            "guard let enabled = json.bool(field) else { message.close(1003) }\nguard ";
        source += kCases[i.index()].condition;
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_json_bool_truth_table", "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        const auto& route = program->config.routes[0];
        const auto handler = route.ws_frame_handler;
        REQUIRE(handler);
        for (const auto& [payload, expected] :
             {std::pair{"{\"enabled\":true}", kCases[i.index()].accepts_true},
              std::pair{"{\"enabled\":false}", kCases[i.index()].accepts_false}}) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payload),
                          strlen(payload),
                          true) == (expected ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
        for (const char* payload : {R"({"enabled":null})",
                                    R"({"enabled":0})",
                                    R"({"enabled":"false"})",
                                    R"({"enabled":[]})",
                                    R"({"enabled":{}})"}) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(payload),
                          strlen(payload),
                          true) == WsFrameAction::ClosePolicy2);
        }
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{}"), 2, true) ==
              WsFrameAction::ClosePolicy1);
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{"), 1, true) ==
              WsFrameAction::ClosePolicy0);
        REQUIRE_EQ(route.ws_close_policy_count, 3u);
        program->destroy();
    }

    const char* root_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let enabled = json.bool(document) else { message.close(1003) }
 guard enabled else { message.drop() }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_bool_root", "app.rut", root_source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("true"), 4, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("false"), 5, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("null"), 4, true) ==
          WsFrameAction::ClosePolicy1);
    program.destroy();
}

TEST(serve_loader, websocket_json_int_alias_uses_exact_signed64_comparisons) {
    struct Case {
        const char* condition;
        bool accepts_min;
        bool accepts_negative;
        bool accepts_zero;
        bool accepts_positive;
        bool accepts_max;
    };
    const Case kCases[] = {{"count < 0", true, true, false, false, false},
                           {"0 > count", true, true, false, false, false},
                           {"count > 0", false, false, false, true, true},
                           {"0 < count", false, false, false, true, true},
                           {"count == 0", false, false, true, false, false},
                           {"0 == count", false, false, true, false, false},
                           {"count <= 0", true, true, true, false, false},
                           {"0 >= count", true, true, true, false, false},
                           {"count >= 0", false, false, true, true, true},
                           {"0 <= count", false, false, true, true, true},
                           {"count != 0", true, true, false, true, true},
                           {"0 != count", true, true, false, true, true}};
    const char* const kPayloads[] = {R"({"count":-9223372036854775808})",
                                     R"({"count":-1})",
                                     R"({"count":-0})",
                                     R"({"count":1})",
                                     R"({"count":9223372036854775807})"};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> c; c < sizeof(kCases) / sizeof(kCases[0]); ++c) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(backend) "
            "{ message in\nguard let document = json.parse(message.text) else { "
            "message.close(1007) }\n"
            "guard let field = json.get(document, \"/count\") else { message.close(1008) }\n"
            "guard let count = json.int(field) else { message.close(1003) }\nguard ";
        source += kCases[c.index()].condition;
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_json_int_comparisons", "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        const auto& route = program->config.routes[0];
        const auto handler = route.ws_frame_handler;
        REQUIRE(handler);
        const bool expected[] = {kCases[c.index()].accepts_min,
                                 kCases[c.index()].accepts_negative,
                                 kCases[c.index()].accepts_zero,
                                 kCases[c.index()].accepts_positive,
                                 kCases[c.index()].accepts_max};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
             i < sizeof(kPayloads) / sizeof(kPayloads[0]);
             ++i) {
            for (bool from_client : {false, true}) {
                for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                    CHECK(handler(nullptr,
                                  opcode,
                                  reinterpret_cast<const u8*>(kPayloads[i.index()]),
                                  strlen(kPayloads[i.index()]),
                                  from_client) ==
                          (expected[i.index()] ? WsFrameAction::Forward : WsFrameAction::Drop));
                }
            }
        }
        for (const char* invalid : {R"({"count":1.0})",
                                    R"({"count":1e0})",
                                    R"({"count":9223372036854775808})",
                                    R"({"count":-9223372036854775809})",
                                    R"({"count":false})",
                                    R"({"count":null})",
                                    R"({"count":"1"})"}) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(invalid),
                          strlen(invalid),
                          true) == WsFrameAction::ClosePolicy2);
        }
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{}"), 2, true) ==
              WsFrameAction::ClosePolicy1);
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{"), 1, true) ==
              WsFrameAction::ClosePolicy0);
        REQUIRE_EQ(route.ws_close_policy_count, 3u);
        program->destroy();
    }

    const char* range_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/count") else { message.close(1008) }
 guard let count = json.int(field) else { message.close(1003) }
 guard count >= 1 && count <= 1000 else { message.drop() }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_int_range", "app.rut", range_source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* const kRangePayloads[] = {R"({"count":0})",
                                          R"({"count":1})",
                                          R"({"count":1000})",
                                          R"({"count":1001})",
                                          R"({"count":2147483648})",
                                          R"({"count":9223372036854775807})"};
    const WsFrameAction kRangeExpected[] = {WsFrameAction::Drop,
                                            WsFrameAction::Forward,
                                            WsFrameAction::Forward,
                                            WsFrameAction::Drop,
                                            WsFrameAction::Drop,
                                            WsFrameAction::Drop};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < sizeof(kRangePayloads) / sizeof(kRangePayloads[0]);
         ++i) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(kRangePayloads[i.index()]),
                      strlen(kRangePayloads[i.index()]),
                      true) == kRangeExpected[i.index()]);
    }
    char reused[] = R"({"count":1 })";
    const u32 kReusedLen = static_cast<u32>(strlen(reused));
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(reused), kReusedLen, true) ==
          WsFrameAction::Forward);
    reused[9] = '9';
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(reused), kReusedLen, true) ==
          WsFrameAction::Forward);
    reused[9] = 'x';
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(reused), kReusedLen, true) ==
          WsFrameAction::ClosePolicy0);
    {
        WsInspector inspector;
        const char* fragmented = R"({"count":42})";
        const auto size = test_cstr_length(fragmented);
        const auto split = ::safecpp::divide_const<2>(size);
        size_t remaining = 0;
        REQUIRE(!sub_overflow(size, split, &remaining));
        u8 frames[128];
        u32 at = 0;
        test::append_test_byte(frames, at) = 0x01;  // non-final Text
        test::append_test_byte(frames, at) = test::checked_test_integer<u8>(split);
        test::append_test_bytes(frames, at, fragmented, split);
        const u8 ping[] = {0x89, 1, 'p'};
        test::append_test_bytes(frames, at, ping, sizeof(ping));
        test::append_test_byte(frames, at) = 0x80;  // final continuation
        test::append_test_byte(frames, at) = test::checked_test_integer<u8>(remaining);
        test::append_test_bytes(frames, at, fragmented + split, remaining);
        u8 output[128], message[128];
        i64 consumed = 0, produced = 0;
        CHECK(ws_inspect(inspector,
                         frames,
                         at,
                         output,
                         sizeof(output),
                         message,
                         sizeof(message),
                         handler,
                         nullptr,
                         &consumed,
                         &produced,
                         nullptr,
                         0,
                         program.config.routes[0].ws_close_policies,
                         program.config.routes[0].ws_close_policy_count) == WsInspectStatus::Ok);
        CHECK_EQ(consumed, at);
        CHECK_EQ(produced, test::checked_test_sum<i64>(size, 5u));
        CHECK(output[0] == 0x89 && output[2] == 'p');
        CHECK(output[3] == 0x81 && output[4] == size);
        CHECK(memcmp(output + 5, fragmented, size) == 0);
    }
    program.destroy();
}

TEST(serve_loader, websocket_json_kind_and_count_guards_use_exact_types) {
    struct KindCase {
        const char* literal;
        const char* payload;
        bool matches;
    };
    const bool kDirections[] = {false, true};
    const WsOpcode kOpcodes[] = {WsOpcode::Text, WsOpcode::Binary};
    const KindCase kKinds[] = {{"null", R"({"value":null})", true},
                               {"boolean", R"({"value":false})", true},
                               {"number", R"({"value":1.5})", true},
                               {"string", R"({"value":"x"})", true},
                               {"array", R"({"value":[]})", true},
                               {"object", R"({"value":{}})", true},
                               {"\\u{6f}bject", R"({"value":{}})", true},
                               {"", R"({"value":{}})", false},
                               {"x\\0y", R"({"value":{}})", false},
                               {"Object", R"({"value":{}})", false},
                               {"other", R"({"value":null})", false}};
    for (const KindCase& test : kKinds) {
        const char* const kConditions[] = {
            "tag == \"TARGET\"", "\"TARGET\" == tag", "tag != \"TARGET\"", "\"TARGET\" != tag"};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> condition_index;
             condition_index < sizeof(kConditions) / sizeof(kConditions[0]);
             ++condition_index) {
            const char* condition = kConditions[condition_index.index()];
            const bool invert = condition_index.to<unsigned>() >= 2;
            std::string source =
                "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { "
                "return websocket(backend) { message in\n"
                "guard let document = json.parse(message.text) else { message.close(1007) }\n"
                "guard let field = json.get(document, \"/value\") else { message.close(1008) }\n"
                "guard let tag = json.kind(field) else { message.close(1003) }\nguard ";
            source += condition;
            size_t pos = source.find("TARGET");
            REQUIRE(pos != std::string::npos);
            source.replace(pos, 6, test.literal);
            source += " else { message.drop() }\nmessage.forward() } }\n";
            auto path = write_file("/tmp/rut_ws_json_kind_policy", "app.rut", source.c_str());
            auto program = rut::make_mapped<LoadedProgram>();
            LoadError err;
            REQUIRE(load_rut_program(path.c_str(), *program, err));
            const auto handler = program->config.routes[0].ws_frame_handler;
            REQUIRE(handler);
            for (bool from_client : kDirections) {
                for (WsOpcode opcode : kOpcodes) {
                    CHECK(handler(nullptr,
                                  opcode,
                                  reinterpret_cast<const u8*>(test.payload),
                                  strlen(test.payload),
                                  from_client) == ((test.matches != invert) ? WsFrameAction::Forward
                                                                            : WsFrameAction::Drop));
                }
            }
            CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{}"), 2, true) ==
                  WsFrameAction::ClosePolicy1);
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(R"({"value":null})"),
                          strlen(R"({"value":null})"),
                          true) == ((strcmp(test.literal, "null") == 0) != invert
                                        ? WsFrameAction::Forward
                                        : WsFrameAction::Drop));
            REQUIRE_EQ(program->config.routes[0].ws_close_policy_count, 3u);
            program->destroy();
        }
    }

    const char* kind_or_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let field = json.get(document, "/value") else { message.close(1008) }
 guard let tag = json.kind(field) else { message.close(1003) }
 guard tag == "array" || tag == "object" else { message.drop() }
 message.forward()
} }
)rut";
    auto kind_or_path = write_file("/tmp/rut_ws_json_kind_or", "app.rut", kind_or_source);
    auto kind_or_program = rut::make_mapped<LoadedProgram>();
    LoadError kind_or_err;
    REQUIRE(load_rut_program(kind_or_path.c_str(), *kind_or_program, kind_or_err));
    const auto kind_or_handler = kind_or_program->config.routes[0].ws_frame_handler;
    REQUIRE(kind_or_handler);
    struct KindOrCase {
        const char* payload;
        WsFrameAction expected;
    };
    const KindOrCase kKindOrCases[] = {{R"({"value":[]})", WsFrameAction::Forward},
                                       {R"({"value":{}})", WsFrameAction::Forward},
                                       {R"({"value":null})", WsFrameAction::Drop},
                                       {R"({"value":1})", WsFrameAction::Drop}};
    for (const KindOrCase& test : kKindOrCases) {
        CHECK(kind_or_handler(nullptr,
                              WsOpcode::Text,
                              reinterpret_cast<const u8*>(test.payload),
                              strlen(test.payload),
                              true) == test.expected);
    }
    kind_or_program->destroy();

    struct CountCase {
        const char* condition;
        bool zero;
        bool one;
        bool two;
    };
    const CountCase kComparisons[] = {{"amount < 1", true, false, false},
                                      {"1 < amount", false, false, true},
                                      {"amount > 1", false, false, true},
                                      {"1 > amount", true, false, false},
                                      {"amount == 1", false, true, false},
                                      {"1 == amount", false, true, false},
                                      {"amount <= 1", true, true, false},
                                      {"1 >= amount", true, true, false},
                                      {"amount >= 1", false, true, true},
                                      {"1 <= amount", false, true, true},
                                      {"amount != 1", true, false, true},
                                      {"1 != amount", true, false, true},
                                      {"amount == 0 || 2 <= amount", true, false, true},
                                      {"!(amount < 1) && amount <= 2", false, true, true}};
    const char* const kPayloads[] = {R"({"value":[]})",
                                     R"({"value":[0]})",
                                     R"({"value":[0,{"nested":[1,2]}]})",
                                     R"({"value":{}})",
                                     R"({"value":{"a":1,"b":2}})"};
    for (const CountCase& test : kComparisons) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { "
            "return websocket(backend) { message in\n"
            "guard let document = json.parse(message.text) else { message.close(1007) }\n"
            "guard let field = json.get(document, \"/value\") else { message.close(1008) }\n"
            "guard let amount = json.count(field) else { message.close(1003) }\nguard ";
        source += test.condition;
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_json_count_policy", "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        const auto handler = program->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        const bool expected[] = {test.zero, test.one, test.two, test.zero, test.two};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
             i < sizeof(kPayloads) / sizeof(kPayloads[0]);
             ++i) {
            for (bool from_client : kDirections) {
                for (WsOpcode opcode : kOpcodes) {
                    CHECK(handler(nullptr,
                                  opcode,
                                  reinterpret_cast<const u8*>(kPayloads[i.index()]),
                                  strlen(kPayloads[i.index()]),
                                  from_client) ==
                          (expected[i.index()] ? WsFrameAction::Forward : WsFrameAction::Drop));
                }
            }
        }
        const char* const kNonContainers[] = {
            R"({"value":null})", R"({"value":false})", R"({"value":1})", R"({"value":"x"})"};
        for (const char* non_container : kNonContainers) {
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(non_container),
                          strlen(non_container),
                          true) == WsFrameAction::ClosePolicy2);
        }
        CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{}"), 2, true) ==
              WsFrameAction::ClosePolicy1);
        REQUIRE_EQ(program->config.routes[0].ws_close_policy_count, 3u);
        program->destroy();
    }

    const char* root_count_source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let amount = json.count(document) else { message.close(1003) }
 guard amount == 0 else { message.drop() }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_count_root", "app.rut", root_count_source);
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto handler = program->config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("[]"), 2, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("{}"), 2, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("null"), 4, true) ==
          WsFrameAction::ClosePolicy1);
    program->destroy();
}

TEST(serve_loader, websocket_typed_message_helpers_share_scalar_predicates_with_http) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
func accepted(_ text: str) -> bool => text.matches(re"o.k")
func allowed(_ msg: WebSocketMessage) -> bool =>
    !msg.fromClient || (true == msg.isText && msg.len <= 3 && accepted(msg.text))
route GET "/http" { guard accepted(req.path) else { return 403 } return 200 }
route GET "/ws" { return websocket(backend) { message in
    guard allowed(message) == true else { message.drop() }
    guard false == (message.isText == message.isBinary) else { message.drop() }
    message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_typed_helpers", "app.rut", source);
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    REQUIRE_EQ(program->config.route_count, 2u);
    const auto handler = program->config.routes[1].ws_frame_handler;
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
    program->destroy();
}

TEST(serve_loader, websocket_typed_boolean_comparisons_and_constants) {
    const char* conditions[] = {"message.isText == true",
                                "true == message.isText",
                                "false == message.isBinary",
                                "(message.isText == true) != false",
                                "message.isText == message.fromClient",
                                "true",
                                "false",
                                "message.len > -1",
                                "message.len < -1",
                                "(message.fromClient && message.isText) == "
                                "(message.isBinary || message.fromClient)"};
    const bool flags[] = {false, true};
    const WsOpcode opcodes[] = {WsOpcode::Text, WsOpcode::Binary};
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
            "websocket(backend) { message in\nguard ";
        source += conditions[i.index()];
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_typed_bools", "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        const auto handler = program->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : flags) {
            for (WsOpcode op : opcodes) {
                const bool text = op == WsOpcode::Text;
                const bool pass = i.to<unsigned>() < 4    ? text
                                  : i.to<unsigned>() == 4 ? text == client
                                  : i.to<unsigned>() == 9
                                      ? (client && text) == (!text || client)
                                      : i.to<unsigned>() == 5 || i.to<unsigned>() == 7;
                CHECK(handler(nullptr, op, nullptr, 0, client) ==
                      (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
        program->destroy();
    }
}

TEST(serve_loader, websocket_domain_types_share_predicates_with_dynamic_http_values) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
func same<T: Eq>(_ a: T, _ b: T) -> bool => a == b
func identity<T>(_ value: T) -> T => value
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
    guard !fromClient(message.direction) || isText(identity(message).kind) else { message.drop() }
    guard same(message.kind, message.kind) else { message.close() }
    message.forward()
} })rut";
    auto path = write_file("/tmp/rut_ws_domain_types", "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 2u);
    const auto http = program.config.routes[0].fn;
    const auto message = program.config.routes[1].ws_frame_handler;
    REQUIRE(http);
    REQUIRE(message);
    const char* requests[] = {"GET /text HTTP/1.1\r\nHost: test\r\n\r\n",
                              "GET /binary HTTP/1.1\r\nHost: test\r\n\r\n"};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        const auto result = jit::HandlerResult::unpack(
            http(nullptr,
                 nullptr,
                 reinterpret_cast<const u8*>(requests[i.index()]),
                 ::rut::test::checked_test_integer<unsigned>(strlen(requests[i.index()])),
                 nullptr));
        CHECK_EQ(result.status_code, i.to<unsigned>() == 0 ? 200u : 403u);
    }
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            CHECK(message(nullptr, op, reinterpret_cast<const u8*>("\0"), 1, client) ==
                  (!client || op == WsOpcode::Text ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
    }
    program.destroy();
}

TEST(serve_loader, websocket_domain_types_compare_cases_in_both_operand_orders) {
    const char* conditions[] = {"message.kind == WebSocketMessageKind.text",
                                "WebSocketMessageKind.binary != message.kind",
                                "message.direction == WebSocketDirection.clientToUpstream",
                                "WebSocketDirection.upstreamToClient == message.direction",
                                "message.kind == message.kind",
                                "message.direction != message.direction",
                                "WebSocketMessageKind.text != WebSocketMessageKind.binary",
                                "WebSocketDirection.clientToUpstream == "
                                "WebSocketDirection.upstreamToClient"};
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
            "websocket(backend) { message in guard ";
        source += conditions[i.index()];
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_domain_cases", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                const bool pass = i.to<unsigned>() < 2    ? op == WsOpcode::Text
                                  : i.to<unsigned>() == 2 ? client
                                  : i.to<unsigned>() == 3
                                      ? !client
                                      : i.to<unsigned>() == 4 || i.to<unsigned>() == 6;
                CHECK(handler(nullptr, op, nullptr, 0, client) ==
                      (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_branch_bindings_preserve_optional_presence_and_continuations) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_branch_bindings").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove_all(dir);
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
    program.destroy();
}

TEST(serve_loader, websocket_optional_values_import_any_or_and_literal_pointer_proofs) {
    struct Case {
        const char* expression;
        const char* comparison;
        const char* present;
        const char* different;
        const char* absent;
    };
    const Case cases[] = {
        {"json.bool(root).or(false)", "value == false", "false", "true", "null"},
        {"any(json.bool(root), false)", "value == false", "false", "true", "null"},
        {"json.int(root).or(0)", "value == 0", "0", "1", "null"},
        {"json.count(root).or(0)", "value == 0", "[]", "[1]", "null"},
        {"json.string(root).or(\"\")", "value == \"\"", "\"\"", "\"x\"", "null"},
        {"json.numberText(root).or(\"0\")", "value == \"0\"", "0", "1", "null"},
        {"any(json.string(root), input)", "value == \"null\"", "\"null\"", "false", "null"}};
    test::WsCallbackProbe probe;
    REQUIRE(probe.init());
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_optional_defaults").string();
    for (const auto& test : cases) {
        std::string helper = "func read(_ input: str) {\n";
        helper += "guard let root = json.parse(input) else { nil }\n";
        helper += test.expression;
        helper += "\n}\n";
        auto helper_path = write_file(dir, "values.rut", helper.c_str());
        std::string source = R"rut(import "values"
upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { msg in
    guard let value = values.read(msg.text) else { msg.drop() }
    guard )rut";
        source += test.comparison;
        source += R"rut( else { msg.drop() }
    msg.forward()
} }
route POST "/http" {
    guard let value = values.read(req.body) else { return 400 }
    guard )rut";
        source += test.comparison;
        source += " else { return 403 }\nreturn 200\n}\n";
        auto path = write_file(dir, "app.rut", source.c_str());
        auto program = rut::make_mapped<LoadedProgram>();
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), *program, err));
        std::filesystem::remove(path);
        std::filesystem::remove(helper_path);
        REQUIRE_EQ(program->config.route_count, 2u);
        const auto handler = program->config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                const auto run = [&](const char* payload) {
                    return handler(probe.conn.get(),
                                   op,
                                   reinterpret_cast<const u8*>(payload),
                                   static_cast<u32>(strlen(payload)),
                                   client);
                };
                CHECK(run(test.present) == WsFrameAction::Forward);
                CHECK(run(test.different) == WsFrameAction::Drop);
                CHECK(run(test.absent) == WsFrameAction::Forward);
                CHECK(run("broken") == WsFrameAction::Drop);
            }
        }
    }
    const char* source = R"rut(upstream ws at "127.0.0.1:9999"
func pointer(_ msg: WebSocketMessage) -> str {
    if msg.fromClient { "/a~1b" } else { nil }
}
func read(_ msg: WebSocketMessage) -> str {
    guard let path = pointer(msg) else { nil }
    guard let root = json.parse(msg.text) else { nil }
    guard let field = json.get(root, path) else { nil }
    json.string(field)
}
route GET "/ws" { return websocket(ws) { msg in
    guard let text = read(msg) else { msg.drop() }
    msg.forward(text)
} })rut";
    auto path = write_file(dir, "pointer.rut", source);
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    std::filesystem::remove(path);
    const auto& route = program->config.routes[0];
    REQUIRE(route.ws_frame_handler);
    CHECK(route.ws_forward_text.source == WsTextSource::Dynamic);
    for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
        for (bool client : {false, true}) {
            const char* payload = "{\"a/b\":\"ok\"}";
            probe.expect(_tc,
                         route.ws_frame_handler,
                         op,
                         Str{payload, static_cast<u32>(strlen(payload))},
                         client,
                         client ? WsFrameAction::ForwardText : WsFrameAction::Drop,
                         lit_str("ok"));
        }
    }
}

TEST(serve_loader, websocket_scalar_helpers_survive_source_removal) {
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_scalar_helpers").string();
    auto path = write_file(dir, "app.rut", test::ws_scalar_helpers::kSource);
    LoadedProgram program;
    const ScopedLoadedProgramResources kCleanup{program};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_scalar_helpers::check(_tc, program.config);
}

TEST(serve_loader, websocket_scalar_helpers_import_decoded_values_into_shared_http_predicates) {
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_scalar_import").string();
    auto helper = write_file(dir, "scalar.rut", R"rut(
func allowed(_ value: str) -> bool => value.matches(re"^ok$")
)rut");
    auto path = write_file(dir, "app.rut", R"rut(import "scalar"
upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { msg in
    guard let root = json.parse(msg.text) else { msg.drop() }
    guard let field = json.get(root, "/a~1b/~0") else { msg.drop() }
    guard let text = json.string(field) else { msg.drop() }
    guard scalar.allowed(text) else { msg.drop() }
    msg.forward()
} }
route POST "/http" { guard scalar.allowed(req.body) else { return 403 } return 200 }
)rut");
    LoadedProgram program;
    const ScopedLoadedProgramResources kCleanup{program};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    std::filesystem::remove(helper);
    REQUIRE_EQ(program.config.route_count, 2u);
    const auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const char* payloads[] = {
        "{\"a/b\":{\"~\":\"o\\u006b\"}}", "{\"a/b\":{\"~\":\"no\"}}", "{}", "broken"};
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
                CHECK(handler(
                          nullptr,
                          op,
                          reinterpret_cast<const u8*>(payloads[i.index()]),
                          ::rut::test::checked_test_integer<unsigned>(strlen(payloads[i.index()])),
                          client) ==
                      (i.to<unsigned>() == 0 ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
    }
}

TEST(serve_loader, websocket_bool_select_survives_source_removal) {
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_bool_select").string();
    auto path = write_file(dir, "app.rut", test::ws_bool_select::kSource);
    LoadedProgram program;
    const ScopedLoadedProgramResources kCleanup{program};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_bool_select::check(_tc, program.config);
}

TEST(serve_loader, websocket_borrowed_binary_survives_source_removal) {
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_borrowed_binary").string();
    auto path = write_file(dir, "app.rut", test::ws_borrowed_binary::kSource);
    LoadedProgram program;
    const ScopedLoadedProgramResources kCleanup{program};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_borrowed_binary::check(_tc, program.config);
}

TEST(serve_loader, websocket_optional_values_survive_source_removal) {
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_optional_values").string();
    auto path = write_file(dir, "app.rut", test::ws_optional_values::kSource);
    LoadedProgram program;
    const ScopedLoadedProgramResources kCleanup{program};
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_optional_values::check(_tc, program.config);
}

TEST(serve_loader, websocket_value_choices_keep_selected_paths_defaults_and_joins) {
    const char* source = R"rut(upstream ws at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_value_choices").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_helper_observables::choices(_tc, program.config);
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_helper_bindings_keep_scopes_presence_and_distinct_paths) {
    const char* source = R"rut(upstream ws at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_helper_bindings").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    test::ws_helper_observables::bindings(_tc, program.config);
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_optional_conditions_select_reached_projection_only) {
    const char* source = R"rut(upstream ws at "127.0.0.1:9999"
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
)rut";
    const auto dir =
        (std::filesystem::temp_directory_path() / "rut_ws_optional_conditions").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove(path);
    REQUIRE_EQ(program.config.route_count, 3u);
    const auto client_doc = program.config.routes[0].ws_frame_handler;
    const auto server_doc = program.config.routes[1].ws_frame_handler;
    const auto scalar = program.config.routes[2].ws_frame_handler;
    REQUIRE(client_doc);
    REQUIRE(server_doc);
    REQUIRE(scalar);
    const char* names[] = {
        "{\"name\":\"a\\u0000b\"}", "{\"name\":\"\"}", "{}", "{\"name\":false}", "broken"};
    for (bool client : {false, true}) {
        for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
            for (const auto j : ::safecpp::checked_index_range<5>::constant<5>()) {
                const auto* data = reinterpret_cast<const u8*>(names[j.index()]);
                const unsigned size =
                    ::rut::test::checked_test_integer<unsigned>(strlen(names[j.index()]));
                CHECK(client_doc(nullptr, op, data, size, client) ==
                      (!client || op == WsOpcode::Binary || j.to<unsigned>() == 4
                           ? WsFrameAction::Forward
                       : j.to<unsigned>() < 2  ? WsFrameAction::ForwardTextPolicy0
                       : j.to<unsigned>() == 2 ? WsFrameAction::ClosePolicy0
                                               : WsFrameAction::ClosePolicy1));
                CHECK(server_doc(nullptr, op, data, size, client) ==
                      (!client && j.to<unsigned>() != 4 ? WsFrameAction::ForwardTextPolicy0
                                                        : WsFrameAction::ForwardText));
            }
            const char* values[] = {"\"\"", "\"a\\u0000b\"", "null", "false", "broken"};
            for (const auto j : ::safecpp::checked_index_range<5>::constant<5>())
                CHECK(scalar(nullptr,
                             op,
                             reinterpret_cast<const u8*>(values[j.index()]),
                             ::rut::test::checked_test_integer<unsigned>(strlen(values[j.index()])),
                             client) == (j.to<unsigned>() == 4 ? WsFrameAction::ClosePolicy0
                                         : client && j.to<unsigned>() < 2
                                             ? WsFrameAction::ForwardTextPolicy0
                                             : WsFrameAction::ForwardText));
        }
    }
    CHECK(program.config.routes[0].ws_forward_texts[0].source_path.eq(lit_str("/name")));
    program.destroy();
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_json_helpers_imported_projections_keep_presence_and_paths) {
    struct Case {
        const char* operation;
        const char* type;
        const char* value;
        bool present;
    };
    const Case cases[] = {{"string", "str", "\"\"", true},
                          {"string", "str", "null", false},
                          {"bool", "bool", "false", true},
                          {"bool", "bool", "0", false},
                          {"int", "", "0", true},
                          {"int", "", "1.5", false},
                          {"numberText", "str", "0", true},
                          {"numberText", "str", "false", false},
                          {"stringify", "str", "null", true},
                          {"kind", "str", "null", true},
                          {"count", "i32", "[]", true},
                          {"count", "i32", "0", false}};
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_json_helpers").string();
    for (const auto& test : cases) {
        std::string helpers = R"rut(func identity<T>(_ value: T) -> T => value
func document(_ msg: WebSocketMessage) -> Json => json.parse(identity(msg).text)
func field(_ root: Json, _ pointer: str) -> Json => json.get(identity(root), pointer)
func extract(_ value: Json))rut";
        if (test.type[0] != '\0') {
            helpers += " -> ";
            helpers += test.type;
        }
        helpers += " => json.";
        helpers += test.operation;
        helpers += "(value)\n";
        write_file(dir, "policy.rut", helpers.c_str());
        const char* source = R"rut(import "policy.rut"
upstream ws at "127.0.0.1:9999"
route GET "/ws" { return websocket(ws) { msg in
    guard let root = policy.document(msg) else { msg.close(1007) }
    guard let child = policy.field(root, "/a~1b") else { msg.drop() }
    guard let nested = policy.field(child, "/~0") else { msg.drop() }
    if let value = policy.extract(policy.identity(nested)) { msg.forward("present") }
    else { msg.forward("absent") }
} })rut";
        auto path = write_file(dir, "app.rut", source);
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        // Handler code and retained paths outlive both source files.
        std::filesystem::remove(path);
        std::filesystem::remove(dir + "/policy.rut");
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        std::string payload = "{\"a/b\":{\"~\":";
        payload += test.value;
        payload += "}}";
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr,
                              op,
                              reinterpret_cast<const u8*>(payload.data()),
                              static_cast<u32>(payload.size()),
                              client) == (test.present ? WsFrameAction::ForwardTextPolicy0
                                                       : WsFrameAction::ForwardText));
                const char* invalid[] = {"broken", "{}", "{\"a/b\":{}}"};
                for (const auto j : ::safecpp::checked_index_range<3>::constant<3>())
                    CHECK(handler(nullptr,
                                  op,
                                  reinterpret_cast<const u8*>(invalid[j.index()]),
                                  ::rut::test::checked_test_integer<unsigned>(
                                      strlen(invalid[j.index()])),
                                  client) == (j.to<unsigned>() == 0 ? WsFrameAction::ClosePolicy0
                                                                    : WsFrameAction::Drop));
            }
        }
        program.destroy();
    }
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_optional_conditions_keep_false_zero_empty_and_null_presence) {
    struct Case {
        const char* operation;
        const char* value;
        bool present;
    };
    const Case cases[] = {{"string", "\"\"", true},
                          {"string", "null", false},
                          {"bool", "false", true},
                          {"bool", "0", false},
                          {"int", "0", true},
                          {"int", "1.5", false},
                          {"numberText", "0", true},
                          {"numberText", "false", false},
                          {"stringify", "null", true},
                          {"kind", "null", true},
                          {"count", "[]", true},
                          {"count", "0", false},
                          {"get", "{\"v\":null}", true},
                          {"get", "{}", false},
                          {"parse", "null", true},
                          {"parse", "broken", false}};
    const auto dir =
        (std::filesystem::temp_directory_path() / "rut_ws_optional_extractors").string();
    for (const auto& test : cases) {
        for (bool guard_binding : {false, true}) {
            const bool parse = strcmp(test.operation, "parse") == 0;
            std::string source =
                "upstream ws at \"127.0.0.1:9999\"\nfunc conditional(_ msg: WebSocketMessage";
            if (!parse) source += ", _ document: Json";
            source += ") { if msg.fromClient { json.";
            source += test.operation;
            source += parse                                ? "(msg.text)"
                      : strcmp(test.operation, "get") == 0 ? "(document, \"/v\")"
                                                           : "(document)";
            source += " } else { nil } }\nroute GET \"/ws\" { return websocket(ws) { msg in\n";
            if (!parse)
                source += "guard let document = json.parse(msg.text) else { msg.close(1007) }\n";
            source += guard_binding ? "guard let value = " : "if let value = ";
            source += parse ? "conditional(msg)" : "conditional(msg, document)";
            source += guard_binding
                          ? " else { msg.forward(\"missing\") }\nmsg.forward(\"present\") } }\n"
                          : " { msg.forward(\"present\") } else { msg.forward(\"missing\") } } }\n";
            auto path = write_file(dir, "app.rut", source.c_str());
            LoadedProgram program;
            LoadError err;
            REQUIRE(load_rut_program(path.c_str(), program, err));
            const auto handler = program.config.routes[0].ws_frame_handler;
            REQUIRE(handler);
            for (bool client : {false, true})
                CHECK(handler(nullptr,
                              WsOpcode::Text,
                              reinterpret_cast<const u8*>(test.value),
                              static_cast<u32>(strlen(test.value)),
                              client) == ((client && test.present) != guard_binding
                                              ? WsFrameAction::ForwardTextPolicy0
                                              : WsFrameAction::ForwardText));
            program.destroy();
        }
    }
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_helper_bindings_imported_extractors_preserve_optional_values) {
    struct Case {
        const char* operation;
        const char* value;
        bool present;
    };
    const Case cases[] = {{"string", "\"\"", true},
                          {"string", "null", false},
                          {"bool", "false", true},
                          {"bool", "0", false},
                          {"int", "0", true},
                          {"int", "1.5", false},
                          {"numberText", "0", true},
                          {"numberText", "false", false},
                          {"stringify", "null", true},
                          {"kind", "null", true},
                          {"count", "[]", true},
                          {"count", "0", false},
                          {"get", "{\"v\":null}", true},
                          {"get", "{}", false},
                          {"parse", "null", true},
                          {"parse", "broken", false}};
    test::WsCallbackProbe probe;
    REQUIRE(probe.init());
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_helper_extractors").string();
    for (const auto& test : cases) {
        const bool parse = strcmp(test.operation, "parse") == 0;
        std::string helpers = "func extract(_ msg: WebSocketMessage) {\n";
        helpers += "guard let document = json.parse(msg.text) else { nil }\n";
        if (!parse) {
            helpers += "guard let selected = json.";
            helpers += test.operation;
            helpers += strcmp(test.operation, "get") == 0 ? "(document, \"/v\")" : "(document)";
            helpers += " else { nil }\nselected\n";
        } else {
            helpers += "document\n";
        }
        helpers += "}\n";
        write_file(dir, "policy.rut", helpers.c_str());
        std::string source =
            "import \"policy.rut\"\nupstream ws at \"127.0.0.1:9999\"\n"
            "route GET \"/ws\" { return websocket(ws) { msg in\n"
            "if let value = policy.extract(msg) { msg.forward(\"present\") } "
            "else { msg.forward(\"missing\") } } }\n";
        auto path = write_file(dir, "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        std::filesystem::remove(path);
        std::filesystem::remove(dir + "/policy.rut");
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true})
            probe.expect(
                _tc,
                handler,
                WsOpcode::Text,
                Str{test.value, static_cast<u32>(strlen(test.value))},
                client,
                test.present ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::ForwardText,
                test.present ? lit_str("present") : lit_str("missing"));
        program.destroy();
    }
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_branch_bindings_optional_extractors_test_presence_not_truthiness) {
    struct Case {
        const char* operation;
        const char* value;
        bool present;
    };
    const Case cases[] = {{"string", "\"\"", true},
                          {"string", "null", false},
                          {"bool", "false", true},
                          {"bool", "0", false},
                          {"int", "0", true},
                          {"int", "1.5", false},
                          {"numberText", "0", true},
                          {"numberText", "false", false},
                          {"stringify", "null", true},
                          {"kind", "null", true},
                          {"count", "[]", true},
                          {"count", "0", false},
                          {"get", "{\"v\":null}", true},
                          {"get", "{}", false},
                          {"parse", "null", true},
                          {"parse", "broken", false}};
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_if_let_extractors").string();
    for (const auto& test : cases) {
        const bool parse = strcmp(test.operation, "parse") == 0;
        std::string source =
            "upstream ws at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(ws) { msg "
            "in\n";
        if (!parse)
            source += "guard let document = json.parse(msg.text) else { msg.close(1007) }\n";
        source += "if let value = json.";
        source += test.operation;
        source += parse                                ? "(msg.text)"
                  : strcmp(test.operation, "get") == 0 ? "(document, \"/v\")"
                                                       : "(document)";
        source += " { msg.forward(\"present\") } else { msg.forward(\"missing\") } } }\n";
        auto path = write_file(dir, "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (bool client : {false, true})
            CHECK(handler(nullptr,
                          WsOpcode::Text,
                          reinterpret_cast<const u8*>(test.value),
                          static_cast<u32>(strlen(test.value)),
                          client) ==
                  (test.present ? WsFrameAction::ForwardTextPolicy0 : WsFrameAction::ForwardText));
        program.destroy();
    }
    std::filesystem::remove_all(dir);
}

TEST(serve_loader, websocket_nested_if_routes_each_arm_and_skips_unreached_json) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_nested_if").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove_all(dir);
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
    program.destroy();
}

TEST(serve_loader, websocket_if_branches_preserve_order_scope_and_optional_equality) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_if_branches").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    std::filesystem::remove_all(dir);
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
    program.destroy();
}

TEST(serve_loader, websocket_callback_scope_uses_helpers_and_borrowed_aliases) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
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
)rut";
    const auto dir = (std::filesystem::temp_directory_path() / "rut_ws_callback_scope").string();
    auto path = write_file(dir, "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 2u);
    std::filesystem::remove_all(dir);
    const auto binary = program.config.routes[0].ws_frame_handler;
    const auto json = program.config.routes[1].ws_frame_handler;
    REQUIRE(binary);
    REQUIRE(json);
    const Str payloads[] = {{"\0\xff", 2}, {"\xff\0", 2}, {"", 0}, {"\0\xff\0", 3}};
    for (bool client : {true, false}) {
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>())
            CHECK(binary(nullptr,
                         WsOpcode::Binary,
                         reinterpret_cast<const u8*>(payloads[i.index()].ptr),
                         payloads[i.index()].len.value(),
                         client) == (!client || i.to<unsigned>() == 0 ? WsFrameAction::Forward
                                                                      : WsFrameAction::Drop));
        const char* documents[] = {
            "{\"name\":\"ok\"}", "{\"name\":\"no\"}", "{}", "{\"name\":1}", "broken"};
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
            const auto verdict =
                json(nullptr,
                     WsOpcode::Text,
                     reinterpret_cast<const u8*>(documents[i.index()]),
                     ::rut::test::checked_test_integer<unsigned>(strlen(documents[i.index()])),
                     client);
            CHECK(verdict == (i.to<unsigned>() == 4 ? WsFrameAction::ClosePolicy0
                              : (i.to<unsigned>() == 0 || (i.to<unsigned>() == 1 && !client))
                                  ? WsFrameAction::ForwardText
                                  : WsFrameAction::Drop));
        }
    }
    CHECK_EQ(program.config.routes[0].needs_req_body, false);
    program.destroy();
}

TEST(serve_loader, websocket_payload_bytes_share_helpers_with_dynamic_http_values) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
func same<T: Eq>(_ a: T, _ b: T) -> bool => a == b
func allowed(_ bytes: Bytes) -> bool =>
    !bytes.isEmpty && bytes.count == 2 && (same(bytes, b"\x00\xff") || bytes == b"ok")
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
    guard !message.fromClient || allowed(message.payload) else { message.drop() }
    guard same(message.payload, message.payload) else { message.close() }
    message.forward()
} })rut";
    auto path = write_file("/tmp/rut_ws_payload_bytes", "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 3u);
    const auto http = program.config.routes[0].fn;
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
    REQUIRE(program.config.routes[1].needs_req_body);
    const auto body = program.config.routes[1].fn;
    REQUIRE(body);
    const char body_request[] =
        "POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n\0\xff";
    auto body_result = jit::HandlerResult::unpack(body(nullptr,
                                                       nullptr,
                                                       reinterpret_cast<const u8*>(body_request),
                                                       sizeof(body_request) - 1,
                                                       nullptr));
    CHECK_EQ(body_result.status_code, 200u);
    const auto handler = program.config.routes[2].ws_frame_handler;
    REQUIRE(handler);
    struct Case {
        WsOpcode op;
        Str payload;
        bool pass;
    };
    const Case cases[] = {{WsOpcode::Text, {"ok", 2}, true},
                          {WsOpcode::Binary, {"\0\xff", 2}, true},
                          {WsOpcode::Binary, {"\xff\0", 2}, false},
                          {WsOpcode::Text, {"\0\0", 2}, false},
                          {WsOpcode::Binary, {"", 0}, false},
                          {WsOpcode::Text, {"okay", 4}, false}};
    for (bool client : {false, true}) {
        for (const auto& test : cases) {
            CHECK(handler(nullptr,
                          test.op,
                          reinterpret_cast<const u8*>(test.payload.ptr),
                          test.payload.len.value(),
                          client) ==
                  (!client || test.pass ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
    }
    program.destroy();
}

TEST(serve_loader, websocket_payload_bytes_count_and_equality_cover_empty_and_large_values) {
    const char* conditions[] = {"message.payload.isEmpty",
                                "message.payload == b\"\"",
                                "2 < message.payload.count",
                                "message.payload.count >= 16370",
                                "b\"\\x00\\xff\" != message.payload"};
    char large[16370];
    memset(large, 0xff, sizeof(large));
    const Str payloads[] = {{"", 0}, {"\0\xff", 2}, {large, sizeof(large)}};
    for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(backend) "
            "{ message in guard ";
        source += conditions[i.index()];
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_payload_bytes_count", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (const auto j : ::safecpp::checked_index_range<3>::constant<3>()) {
            const bool pass = i.to<unsigned>() < 2   ? j.to<unsigned>() == 0
                              : i.to<unsigned>() < 4 ? j.to<unsigned>() == 2
                                                     : j.to<unsigned>() != 1;
            const auto payload = payloads[j.index()];
            CHECK(handler(nullptr,
                          WsOpcode::Binary,
                          reinterpret_cast<const u8*>(payload.ptr),
                          payload.len.value(),
                          true) == (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_json_root_kind_and_count_compose_within_guard_limit) {
    const char* source = R"rut(upstream backend at "127.0.0.1:9999"
route GET "/ws" { return websocket(backend) { message in
 guard let document = json.parse(message.text) else { message.close(1007) }
 guard let tag = json.kind(document) else { message.close(1003) }
 guard let amount = json.count(document) else { message.close(1003) }
 guard tag == "array" && amount <= 2 else { message.drop() }
 message.forward()
} }
)rut";
    auto path = write_file("/tmp/rut_ws_json_root_kind_count", "app.rut", source);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    struct RootCase {
        const char* payload;
        WsFrameAction expected;
    };
    const RootCase kCases[] = {{"[]", WsFrameAction::Forward},
                               {"[1,2]", WsFrameAction::Forward},
                               {"[1,2,3]", WsFrameAction::Drop},
                               {"{}", WsFrameAction::Drop},
                               {"null", WsFrameAction::ClosePolicy2}};
    for (const RootCase& test : kCases) {
        CHECK(handler(nullptr,
                      WsOpcode::Text,
                      reinterpret_cast<const u8*>(test.payload),
                      strlen(test.payload),
                      true) == test.expected);
    }
    program.destroy();
}

TEST(serve_loader, websocket_json_validation_uses_complete_payloads) {
    const char* conditions[] = {"json.parse(message.text) != nil",
                                "nil != json.parse(message.text)",
                                "!(json.parse(message.text) == nil)",
                                "json.parse(message.text) == nil"};
    const char* payloads[] = {
        "{}", "null", "[1,true,\"x\"]", "{\"name\":", "{} trailing", "", "{\"x\":1,\"x\":2}"};
    for (const auto c : ::safecpp::checked_index_range<4>::constant<4>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(backend) "
            "{ message in\nguard ";
        source += conditions[c.index()];
        source += " else { message.drop() }\nmessage.forward() } }\n";
        auto path = write_file("/tmp/rut_ws_json", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler);
        for (const auto i : ::safecpp::checked_index_range<7>::constant<7>()) {
            const bool valid = i.to<unsigned>() < 3;
            for (WsOpcode opcode : {WsOpcode::Text, WsOpcode::Binary}) {
                const auto result = handler(nullptr,
                                            opcode,
                                            reinterpret_cast<const u8*>(payloads[i.index()]),
                                            strlen(payloads[i.index()]),
                                            true);
                CHECK(result == ((valid != (c.to<unsigned>() == 3)) ? WsFrameAction::Forward
                                                                    : WsFrameAction::Drop));
            }
        }
        CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000002ULL, true) ==
              (c.to<unsigned>() == 3 ? WsFrameAction::Forward : WsFrameAction::Drop));
        if (c.to<unsigned>() == 0) {
            WsInspector st;
            u8 out[64], message[64];
            const u8 frames[] = {0x01, 1, '{', 0x89, 1, 'p', 0x80, 1, '}'};
            i64 consumed = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               frames,
                               sizeof(frames),
                               out,
                               sizeof(out),
                               message,
                               sizeof(message),
                               handler,
                               nullptr,
                               &consumed,
                               &produced) == WsInspectStatus::Ok);
            CHECK_EQ(consumed, sizeof(frames));
            REQUIRE_EQ(produced, 7u);
            const u8 expected[] = {0x89, 1, 'p', 0x81, 2, '{', '}'};
            CHECK(memcmp(out, expected, sizeof(expected)) == 0);
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_message_type_comparisons_execute_for_both_directions) {
    const char* conditions[] = {"message.isText",
                                "message.isText",
                                "!message.isBinary",
                                "!message.isBinary",
                                "!(message.isBinary)",
                                "!(!message.isText)",
                                "message.isBinary",
                                "!message.isText",
                                "message.isBinary",
                                "!message.isText"};
    for (const auto i : ::safecpp::checked_index_range<10>::constant<10>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\n"
            "route GET \"/ws\" { return websocket(backend) { message in\n guard ";
        source += conditions[i.index()];
        source += " else { message.drop() }\n message.forward() } }\n";
        const auto path = write_file("/tmp/rut_ws_opcode_guards", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler != nullptr);
        for (bool client : {false, true}) {
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                const bool pass = (op == WsOpcode::Text) == (i.to<unsigned>() < 6);
                CHECK(handler(nullptr, op, nullptr, 0, client) ==
                      (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
        program.destroy();
    }
}

TEST(serve_loader, websocket_compound_opcode_guards_reach_wire_after_reassembly) {
    const auto path =
        write_file("/tmp/rut_ws_opcode_compound",
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "guard !message.fromClient || (message.isText && message.text == \"ok\") "
                   "else { message.close(1008, \"text only\") }\nmessage.forward() } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    for (bool client : {false, true}) {
        for (bool text : {false, true}) {
            WsInspector st;
            st.from_client = client;
            st.max_message_size = route.ws_max_message_size;
            const u8 first[] = {static_cast<u8>(text ? 0x01 : 0x02), 1, 'o'};
            const u8 last[] = {0x80, 1, 'k'};
            u8 out[128], msg[32];
            i64 used = 0, produced = 0;
            REQUIRE(ws_inspect(st,
                               first,
                               sizeof(first),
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
                               route.ws_close_policy_count) == WsInspectStatus::Ok);
            CHECK_EQ(produced, 0u);
            const bool rejected = client && !text;
            REQUIRE(ws_inspect(st,
                               last,
                               sizeof(last),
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
                               route.ws_close_policy_count) ==
                    (rejected ? WsInspectStatus::Close : WsInspectStatus::Ok));
            if (rejected) {
                CHECK_EQ(st.echo_close_code, 1008u);
                CHECK(st.echo_close_reason().eq({"text only", 9}));
            } else {
                REQUIRE_EQ(produced, 4u);
                CHECK_EQ(out[0], text ? 0x81u : 0x82u);
                CHECK(memcmp(out + 2, "ok", 2) == 0);
            }
        }
    }
    program.destroy();
}

TEST(serve_loader, websocket_terminate_text_literal_conditions) {
    const char* conditions[] = {
        "message.text == \"ping\"",
        "\"ping\" != message.text",
        "message.text == \"a\\0b\\n\"",
        "message.text == \"\"",
        "message.text.isEmpty",
        "!message.text.isEmpty",
        "(message.text == \"ping\" || message.text == \"pong\") && !message.text.isEmpty",
        "message.text == \"\\u{20ac}\""};
    const u8 embedded[] = {'a', 0, 'b', '\n'};
    const u8 other[] = {'a', 0, 'x', '\n'};
    const u8 unicode[] = {0xe2, 0x82, 0xac};
    const u8* payloads[] = {nullptr,
                            reinterpret_cast<const u8*>("ping"),
                            reinterpret_cast<const u8*>("pings"),
                            embedded,
                            other,
                            unicode};
    const u64 lengths[] = {0, 4, 5, 4, 4, 3};
    for (const auto c : ::safecpp::checked_index_range<8>::constant<8>()) {
        std::string source =
            "upstream backend at \"127.0.0.1:9999\"\n"
            "route GET \"/ws\" { return websocket(backend) { message in\n guard ";
        source += conditions[c.index()];
        source += " else { message.drop() }\n message.forward()\n} }\n";
        const auto path = write_file("/tmp/rut_serve_loader_ws_literal", "app.rut", source.c_str());
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        const auto handler = program.config.routes[0].ws_frame_handler;
        REQUIRE(handler != nullptr);
        for (const auto p : ::safecpp::checked_index_range<6>::constant<6>()) {
            const bool pass = c.to<unsigned>() == 0 || c.to<unsigned>() == 6 ? p.to<unsigned>() == 1
                              : c.to<unsigned>() == 1                        ? p.to<unsigned>() != 1
                              : c.to<unsigned>() == 2                        ? p.to<unsigned>() == 3
                              : c.to<unsigned>() == 5                        ? p.to<unsigned>() != 0
                              : c.to<unsigned>() == 7 ? p.to<unsigned>() == 5
                                                      : p.to<unsigned>() == 0;
            // Like text.matches(), raw payload predicates do not imply opcode gating.
            for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                CHECK(handler(nullptr, op, payloads[p.index()], lengths[p.index()], true) ==
                      (pass ? WsFrameAction::Forward : WsFrameAction::Drop));
            }
        }
        // No u64 -> u32 truncation may turn a huge length into a matching literal.
        CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000004ULL, false) ==
              ((c.to<unsigned>() == 1 || c.to<unsigned>() == 5) ? WsFrameAction::Forward
                                                                : WsFrameAction::Drop));
        program.destroy();
    }
}

TEST(serve_loader, websocket_terminate_text_prefix_suffix) {
    const u8 embedded[] = {'a', 0, 'b'};
    const u8 middle[] = {'x', 'a', 0, 'b', 'y'};
    const u8 prefix[] = {'a', 0, 'b', 'x'};
    const u8 suffix[] = {'x', 'a', 0, 'b'};
    const u8* payloads[] = {nullptr, embedded, middle, prefix, suffix, embedded};
    const u64 lengths[] = {0, 3, 5, 4, 4, 2};
    for (const char* method : {"hasPrefix", "hasSuffix"}) {
        for (bool empty : {false, true}) {
            for (bool negate : {false, true}) {
                std::string source =
                    "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
                    "websocket(backend) { message in\n guard ";
                if (negate) source += "!";
                source += "message.text.";
                source += method;
                source += empty ? "(\"\")" : "(\"a\\0b\")";
                source += " else { message.drop() }\n message.forward()\n} }\n";
                const auto path = write_file("/tmp/rut_ws_affix", "app.rut", source.c_str());
                LoadedProgram program;
                LoadError err;
                REQUIRE(load_rut_program(path.c_str(), program, err));
                const auto handler = program.config.routes[0].ws_frame_handler;
                REQUIRE(handler);
                for (const auto i : ::safecpp::checked_index_range<6>::constant<6>()) {
                    const bool matches =
                        empty || i.to<unsigned>() == 1 ||
                        (method[3] == 'P' ? i.to<unsigned>() == 3 : i.to<unsigned>() == 4);
                    for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                        for (bool from_client : {false, true}) {
                            CHECK(handler(nullptr,
                                          op,
                                          payloads[i.index()],
                                          lengths[i.index()],
                                          from_client) == ((matches != negate)
                                                               ? WsFrameAction::Forward
                                                               : WsFrameAction::Drop));
                        }
                    }
                }
                // Short messages must fail before dereferencing payload, including suffix offsets.
                CHECK(handler(nullptr, WsOpcode::Text, nullptr, 2, true) ==
                      (empty ? WsFrameAction::Close
                             : (negate ? WsFrameAction::Forward : WsFrameAction::Drop)));
                CHECK(handler(nullptr, WsOpcode::Text, nullptr, 3, true) == WsFrameAction::Close);
                program.destroy();
            }
        }
    }
}

TEST(serve_loader, websocket_terminate_text_contains) {
    const u8 needle[] = {'a', 0, 'b'};
    const u8 middle[] = {'x', 'a', 0, 'b', 'y'};
    const u8 mismatch[] = {'a', 0, 'x', 'b'};
    const u8* payloads[] = {nullptr, needle, middle, middle + 1, middle + 2, mismatch};
    const u64 lengths[] = {0, 3, 5, 4, 3, 4};
    for (bool empty : {false, true}) {
        for (bool negate : {false, true}) {
            std::string source =
                "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
                "websocket(backend) { message in\n guard ";
            if (negate) source += "!";
            source += empty ? "message.text.contains(\"\")" : "message.text.contains(\"a\\0b\")";
            source += " else { message.drop() }\n message.forward()\n} }\n";
            const auto path = write_file("/tmp/rut_ws_contains", "app.rut", source.c_str());
            LoadedProgram program;
            LoadError err;
            REQUIRE(load_rut_program(path.c_str(), program, err));
            const auto handler = program.config.routes[0].ws_frame_handler;
            REQUIRE(handler);
            for (const auto i : ::safecpp::checked_index_range<6>::constant<6>()) {
                const bool matches = empty || (i.to<unsigned>() >= 1 && i.to<unsigned>() <= 3);
                for (WsOpcode op : {WsOpcode::Text, WsOpcode::Binary}) {
                    for (bool from_client : {false, true}) {
                        CHECK(handler(nullptr,
                                      op,
                                      payloads[i.index()],
                                      lengths[i.index()],
                                      from_client) ==
                              ((matches != negate) ? WsFrameAction::Forward : WsFrameAction::Drop));
                    }
                }
            }
            CHECK(handler(nullptr, WsOpcode::Text, nullptr, 2, true) ==
                  (empty ? WsFrameAction::Close
                         : (negate ? WsFrameAction::Forward : WsFrameAction::Drop)));
            CHECK(handler(nullptr, WsOpcode::Text, nullptr, 0x100000003ULL, true) ==
                  WsFrameAction::Close);
            program.destroy();
        }
    }
}

TEST(serve_loader, websocket_terminate_text_literal_short_circuit) {
    const auto path = write_file(
        "/tmp/rut_serve_loader_ws_literal_short_circuit",
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\n"
        "route GET \"/ws\" { return websocket(backend) { message in\n"
        " guard !message.fromClient || !message.isText || message.text != \"ping\" else { "
        "message.drop() }\n"
        " guard message.len < 10 else { message.close() }\n message.forward()\n} }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler != nullptr);
    const long page_size = sysconf(_SC_PAGESIZE);
    REQUIRE(page_size > 0);
    void* unreadable = mmap(nullptr, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(unreadable != MAP_FAILED);
    CHECK(handler(nullptr, WsOpcode::Text, static_cast<const u8*>(unreadable), 4, false) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, static_cast<const u8*>(unreadable), 4, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("ping"), 4, true) ==
          WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Text, static_cast<const u8*>(unreadable), 11, true) ==
          WsFrameAction::Close);
    CHECK_EQ(munmap(unreadable, page_size), 0);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_close_code_reaches_route) {
    // close(code) end-to-end: `message.close(1008)` must publish the route with ws_close_code
    // == 1008 (the runtime puts that on the wire), and the JIT'd handler still returns Close.
    // Proves close_code threads analyze -> HIR -> add_ws_terminate -> RouteEntry.
    const std::string dir = "/tmp/rut_serve_loader_ws_close_code";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  message.close(1008)\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    bool found = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        const auto& r = program.config.routes[i.index()];
        if (!r.ws_terminate) continue;
        found = true;
        CHECK_EQ(r.ws_close_code, 1008u);
        REQUIRE(r.ws_frame_handler != nullptr);
        CHECK(r.ws_frame_handler(nullptr, WsOpcode::Text, nullptr, 0, false) ==
              WsFrameAction::Close);
    }
    CHECK(found);
    program.destroy();
}

TEST(serve_loader, websocket_close_reason_is_owned_and_validated) {
    const auto path = write_file("/tmp/rut_ws_close_reason",
                                 "app.rut",
                                 "upstream backend at \"127.0.0.1:9999\"\n"
                                 "route GET \"/ws\" { return websocket(backend) { message in "
                                 "message.close(1008, \"policy\\0\\u{20ac}\") } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];
    const char expected[] = "policy\0\xe2\x82\xac";
    REQUIRE_EQ(route.ws_close_reason.len.value(), sizeof(expected) - 1);
    CHECK(memcmp(route.ws_close_reason.ptr, expected, sizeof(expected) - 1) == 0);
    CHECK_EQ(route.ws_close_code, 1008u);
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
    RouteConfig cfg;
    const auto id = cfg.add_upstream("b", 0x7f000001, 9999);
    REQUIRE(id.has_value());
    char long_reason[124];
    memset(long_reason, 'x', sizeof(long_reason));
    const char bad[] = {static_cast<char>(0xff)};
    for (Str reason : {Str{long_reason, sizeof(long_reason)}, Str{bad, 1}, Str{nullptr, 1}}) {
        CHECK_FALSE(cfg.add_ws_terminate(
            "/bad", 0, id.value(), route.ws_frame_handler, 4, 1008, {}, reason));
    }
    CHECK_EQ(cfg.route_count, 0u);
    program->destroy();
}

TEST(serve_loader, websocket_guard_close_policies_reach_wire) {
    const auto path = write_file(
        "/tmp/rut_ws_guard_close",
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return websocket(backend) { "
        "message in\n"
        "guard !message.fromClient || !message.text.hasPrefix(\"a\") else { message.close(1008, "
        "\"one\\0\\u{20ac}\") }\n"
        "guard !message.fromClient || !message.text.hasPrefix(\"b\") else { message.close(1009) }\n"
        "guard !message.fromClient || !message.text.hasPrefix(\"c\") else { message.close(1011, "
        "\"third\") }\n"
        "guard !message.fromClient || !message.text.hasPrefix(\"d\") else { message.close(4001, "
        "\"fourth\") }\n"
        "message.close(1000, \"default\") } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];
    REQUIRE_EQ(route.ws_close_policy_count, 4u);
    const u16 codes[] = {1008, 1009, 1011, 4001, 1000};
    const Str reasons[] = {
        {"one\0\xe2\x82\xac", 7}, {}, {"third", 5}, {"fourth", 6}, {"default", 7}};
    for (bool from_client : {false, true}) {
        for (const auto i : ::safecpp::checked_index_range<5>::constant<5>()) {
            WsInspector st;
            st.from_client = from_client;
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
            const unsigned policy = from_client ? i.to<unsigned>() : 4;
            CHECK_EQ(st.echo_close_code, codes[policy]);
            CHECK(st.echo_close_reason().eq(reasons[policy]));
            CHECK_EQ(produced, test::checked_test_sum<i64>(4u, reasons[policy].len.value()));
            CHECK_EQ(::safecpp::shift_left_bits<8>(::safecpp::range_int{out[2]}.to<u16>()) | out[3],
                     codes[policy]);
            if (!reasons[policy].empty())
                CHECK(memcmp(out + 4, reasons[policy].ptr, reasons[policy].len.value()) == 0);
        }
    }
    RouteConfig cfg;
    auto id = cfg.add_upstream("b", 0x7f000001, 9999);
    REQUIRE(id.has_value());
    WsClosePolicy invalid[] = {{1006, {}}};
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, invalid, 1));
    invalid[0].code = 1008;
    invalid[0].reason = {nullptr, 1};
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, invalid, 1));
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, nullptr, 1));
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, invalid, 5));
    CHECK_EQ(cfg.route_count, 0u);
    program->destroy();
}

TEST(serve_loader, websocket_guard_close_first_failure_and_bare_default) {
    const auto path = write_file("/tmp/rut_ws_guard_close_order",
                                 "app.rut",
                                 "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { "
                                 "return websocket(backend) { message in\n"
                                 "guard message.len < 1 else { message.close(1008, \"first\") }\n"
                                 "guard message.isText else { message.close(1011, \"second\") }\n"
                                 "guard message.fromClient else { message.close() }\n"
                                 "message.close(4001, \"default\") } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    REQUIRE_EQ(route.ws_close_policy_count, 2u);
    const u8 payload[] = {'x'};
    CHECK(route.ws_frame_handler(nullptr, WsOpcode::Binary, payload, 1, true) ==
          WsFrameAction::ClosePolicy0);
    CHECK(route.ws_frame_handler(nullptr, WsOpcode::Binary, nullptr, 0, true) ==
          WsFrameAction::ClosePolicy1);
    CHECK(route.ws_frame_handler(nullptr, WsOpcode::Text, nullptr, 0, false) ==
          WsFrameAction::Close);
    CHECK_EQ(route.ws_close_code, 4001u);
    CHECK(route.ws_close_reason.eq({"default", 7}));
    program.destroy();
}

TEST(serve_loader, websocket_guard_close_coexists_with_default_text_rewrite) {
    const auto path = write_file(
        "/tmp/rut_ws_guard_close_rewrite",
        "app.rut",
        "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { return "
        "websocket(backend) { message in\n"
        "guard !message.text.contains(\"bad\") else { message.close(1008, \"blocked\") }\n"
        "message.forward(\"safe\") } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    for (bool blocked : {false, true}) {
        WsInspector st;
        st.forward_text = route.ws_forward_text;
        const u8 input[] = {
            0x81, 3, 'b', 'a', blocked ? static_cast<u8>('d') : static_cast<u8>('r')};
        u8 out[128], msg[32];
        i64 used = 0, produced = 0;
        const auto status = ws_inspect(st,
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
                                       route.ws_close_policy_count);
        if (blocked) {
            CHECK(status == WsInspectStatus::Close);
            CHECK_EQ(out[0], 0x88u);
            CHECK_EQ(st.echo_close_code, 1008u);
            CHECK(st.echo_close_reason().eq({"blocked", 7}));
        } else {
            CHECK(status == WsInspectStatus::Ok);
            CHECK_EQ(out[0], 0x81u);
            REQUIRE_EQ(produced, 6u);
            CHECK(memcmp(out + 2, "safe", 4) == 0);
        }
    }
    program.destroy();
}

TEST(serve_loader, websocket_terminate_default_close_code_is_1000) {
    // A bare message.close() (or any non-close default) leaves ws_close_code at the 1000 default.
    const std::string dir = "/tmp/rut_serve_loader_ws_close_default";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  message.close()\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    bool found = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (!program.config.routes[i.index()].ws_terminate) continue;
        found = true;
        CHECK_EQ(program.config.routes[i.index()].ws_close_code, 1000u);
    }
    CHECK(found);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_max_message_size_kwarg_reaches_route) {
    // `maxMessageSize: 4kb` end-to-end: the published terminate route carries 4096 as its cap
    // (proves the kwarg threads parser → HIR → add_ws_terminate → RouteEntry). Omitting it
    // falls back to the engine default (~16 KB), checked separately.
    const std::string dir = "/tmp/rut_serve_loader_ws_maxmsg";
    const std::string path = write_file(dir,
                                        "app.rut",
                                        "upstream backend at \"127.0.0.1:9999\"\n"
                                        "route GET \"/ws\" { return websocket(backend, "
                                        "maxMessageSize: 4kb) { message in\n"
                                        "  message.forward()\n"
                                        "} }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    bool found = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (!program.config.routes[i.index()].ws_terminate) continue;
        found = true;
        CHECK_EQ(program.config.routes[i.index()].ws_max_message_size, 4096u);
    }
    CHECK(found);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_default_max_message_size) {
    // No kwarg → the route gets the exact single-slice payload cap.
    const std::string dir = "/tmp/rut_serve_loader_ws_maxmsg_default";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  message.forward()\n"
                   "} }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    bool found = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (!program.config.routes[i.index()].ws_terminate) continue;
        found = true;
        CHECK_EQ(program.config.routes[i.index()].ws_max_message_size, kWsTerminateMessageCapacity);
    }
    CHECK(found);
    program.destroy();
}

TEST(serve_loader, websocket_terminate_max_message_size_capacity_boundaries_load) {
    const char* values[] = {"1b", "16370b"};
    const char* dirs[] = {"/tmp/rut_serve_loader_ws_maxmsg_boundary_one",
                          "/tmp/rut_serve_loader_ws_maxmsg_boundary_max"};
    const u32 expected[] = {1, kWsTerminateMessageCapacity};
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        char contents[256];
        const int length = snprintf(contents,
                                    sizeof(contents),
                                    "upstream backend at \"127.0.0.1:9999\"\n"
                                    "route GET \"/ws\" { return websocket(backend, "
                                    "maxMessageSize: %s) { message in message.forward() } }\n",
                                    values[i.index()]);
        REQUIRE(length > 0 && static_cast<u32>(length) < sizeof(contents));
        const std::string path = write_file(dirs[i.index()], "app.rut", contents);
        LoadedProgram program;
        LoadError err;
        REQUIRE(load_rut_program(path.c_str(), program, err));
        bool found = false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> route; route < program.config.route_count;
             ++route) {
            if (!program.config.routes[route.index()].ws_terminate) continue;
            found = true;
            CHECK_EQ(program.config.routes[route.index()].ws_max_message_size, expected[i.index()]);
        }
        CHECK(found);
        program.destroy();
    }
}

TEST(serve_loader, add_ws_terminate_rejects_invalid_message_limits_without_route_changes) {
    RouteConfig cfg;
    auto up = cfg.add_upstream("backend", 0x7F000001u, 9999);
    REQUIRE(up.has_value());
    const u16 uid = static_cast<u16>(up.value());
    WsMessageHandlerFn handler = [](void*, WsOpcode, const u8*, u64, bool) {
        return WsFrameAction::Forward;
    };
    const i64 invalid[] = {INT64_MIN, -1, 0, kWsMaxMessageCapacity + 1, INT64_MAX};
    for (i64 size : invalid) {
        CHECK_FALSE(cfg.add_ws_terminate("/ws", 0, uid, handler, size));
        CHECK_EQ(cfg.route_count, 0u);
        CHECK_FALSE(cfg.routes[0].ws_terminate);
    }
    CHECK(cfg.add_ws_terminate("/ws", 0, uid, handler, kWsTerminateMessageCapacity));
    CHECK_EQ(cfg.route_count, 1u);
    CHECK_EQ(cfg.routes[0].ws_max_message_size, kWsTerminateMessageCapacity);
    CHECK(cfg.add_ws_terminate("/ws-max", 0, uid, handler, kWsMaxMessageCapacity));
    CHECK_EQ(cfg.routes[1].ws_max_message_size, kWsMaxMessageCapacity);
}

TEST(serve_loader, add_ws_terminate_rejects_invalid_close_code) {
    // Defense-in-depth on the C++ route surface: a close code the runtime would never put on
    // the wire (reserved/local-only or out of range) must be refused at registration, not
    // serialized into a Close frame later. (The .rut analyze path already rejects these; this
    // guards direct callers of add_ws_terminate.)
    RouteConfig cfg;
    auto up = cfg.add_upstream("backend", 0x7F000001u, 9999);
    REQUIRE(up.has_value());
    const u16 uid = static_cast<u16>(up.value());
    WsMessageHandlerFn h = [](void*, WsOpcode, const u8*, u64, bool) {
        return WsFrameAction::Forward;
    };
    CHECK_FALSE(cfg.add_ws_terminate("/a", 0, uid, h, 4096, 1005));  // reserved local-only
    CHECK_FALSE(cfg.add_ws_terminate("/b", 0, uid, h, 4096, 1006));  // reserved local-only
    CHECK_FALSE(cfg.add_ws_terminate("/c", 0, uid, h, 4096, 999));   // below range
    CHECK_FALSE(cfg.add_ws_terminate("/d", 0, uid, h, 4096, 5000));  // above range
    CHECK_FALSE(cfg.add_ws_terminate("/g", 0, uid, h, 4096, 2000));  // reserved 1016–2999
    // Valid application codes are accepted.
    CHECK(cfg.add_ws_terminate("/e", 0, uid, h, 4096, 1000));
    CHECK(cfg.add_ws_terminate("/f", 0, uid, h, 4096, 1008));
    CHECK(cfg.add_ws_terminate("/h", 0, uid, h, 4096, 4000));  // private-use range
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_terminate_text_match_guard_filters_content) {
    // Content blocklist end-to-end: `guard !message.text.matches(re".*badword.*") else { drop }`
    // then forward. The JIT'd handler runs the compiled regex over the payload — drop a message
    // that matches, forward one that doesn't. Proves the regex pattern/db globals emitted by
    // emit_ws_handler are compiled + back-patched by JIT finalization and called at runtime.
    // matches() is full-string (the helper wraps the pattern as ^(?:…)$), so a substring filter
    // needs the explicit `.*….*`.
    const std::string dir = "/tmp/rut_serve_loader_ws_text_match";
    const std::string path =
        write_file(dir,
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "  guard !message.text.matches(re\".*badword.*\") else { message.drop() }\n"
                   "  message.forward()\n"
                   "} }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    WsMessageHandlerFn h = nullptr;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < program.config.route_count; ++i) {
        if (program.config.routes[i.index()].ws_terminate) {
            h = program.config.routes[i.index()].ws_frame_handler;
            break;
        }
    }
    REQUIRE(h != nullptr);
    const char* clean = "hello world";
    const char* dirty = "you said badword again";
    // contains badword -> matches -> `not match` false -> guard fails -> Drop
    CHECK(h(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(dirty), strlen(dirty), true) ==
          WsFrameAction::Drop);
    // no match -> `not match` true -> guard passes -> default Forward
    CHECK(h(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>(clean), strlen(clean), true) ==
          WsFrameAction::Forward);
    program.destroy();
}
#endif

TEST(serve_loader, missing_file_fails_at_read) {
    LoadedProgram program;
    LoadError err;
    CHECK_FALSE(load_rut_program("/tmp/rut_serve_loader_does_not_exist.rut", program, err));
    CHECK(err.stage == LoadStage::Read);
    CHECK_FALSE(err.has_diag);
    program.destroy();
}

TEST(serve_loader, empty_program_loads_routeless) {
    // Zero-byte file: must load (no null-pointer arithmetic in lex) and
    // produce an empty route table.
    const std::string path = write_file("/tmp/rut_serve_loader_empty", "empty.rut", "");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK_EQ(program.config.route_count, 0u);
    program.destroy();
}

TEST(serve_loader, cache_registry_changes_only_at_activation) {
    cache_registry_set_seed(0x5EEDu);
    const i64 old_caps[1] = {64};
    const u64 old_ids[1] = {cache_instance_identity("old", 3)};
    cache_registry_publish(old_caps, old_ids, 1);

    const std::string path =
        write_file("/tmp/rut_serve_loader_cache_activation",
                   "app.rut",
                   "let buckets = Cache<IP, i64>(capacity: 128)\n"
                   "route GET \"/\" { let n = buckets.get(req.remoteAddr).or(0) "
                   "let next = n + 1 if next.overflow { return 500 } else { "
                   "buckets.set(req.remoteAddr, next.value) return 200 } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));

    auto& reg = cache_registry();
    CHECK_EQ(reg.capacities[0].load(std::memory_order_relaxed), 64u);
    CHECK_EQ(reg.identities[0].load(std::memory_order_relaxed), old_ids[0]);

    activate_rut_program(program);
    CHECK_EQ(reg.capacities[0].load(std::memory_order_relaxed), 128u);
    CHECK_EQ(reg.identities[0].load(std::memory_order_relaxed),
             cache_instance_identity("buckets", 7));
    program.destroy();
}

TEST(serve_loader, parse_error_reports_stage_and_message) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_parse", "bad.rut", "route GET \"/\" { this is broken\n");

    LoadedProgram program;
    LoadError err;
    CHECK_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK(err.stage == LoadStage::Parse);
    CHECK(err.has_diag);

    char msg[256];
    const u32 n = format_load_error(err, msg, sizeof(msg));
    CHECK_GT(n, 0u);
    CHECK(contains(msg, "parse"));
    CHECK(contains(msg, "failed"));
    program.destroy();
}

TEST(serve_loader, import_resolves_relative_to_program) {
    const std::string dir = "/tmp/rut_serve_loader_import";
    write_file(dir, "auth.rut", "func jwtAuth() -> i32 => 200\n");
    const std::string path = write_file(
        dir,
        "main.rut",
        "import \"auth.rut\"\n"
        "route GET \"/users\" { if jwtAuth() == 200 { return 200 } else { return 500 } }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK_EQ(program.config.route_count, 1u);
    program.destroy();
}

TEST(serve_loader, unknown_import_reports_copied_detail) {
    // The diagnostic detail (the imported name) lives in analyzer storage
    // that is freed when load_rut_program returns; format_load_error must
    // still read it (the loader copies it into LoadError).
    const std::string path = write_file("/tmp/rut_serve_loader_badimport",
                                        "main.rut",
                                        "import \"missing.rut\"\n"
                                        "route GET \"/\" { return 200 }\n");

    LoadedProgram program;
    LoadError err;
    CHECK_FALSE(load_rut_program(path.c_str(), program, err));
    CHECK(err.has_diag);

    char msg[256];
    format_load_error(err, msg, sizeof(msg));
    // Detail names the unresolved import — proves the copy survived return.
    CHECK(contains(msg, "missing.rut"));
    program.destroy();
}

TEST(serve_loader, format_read_stage_without_diag) {
    LoadError err;
    err.stage = LoadStage::Read;
    err.has_diag = false;

    char msg[128];
    const u32 n = format_load_error(err, msg, sizeof(msg));
    CHECK_GT(n, 0u);
    CHECK(contains(msg, "read source file"));
    CHECK(contains(msg, "failed"));
}

TEST(serve_loader, format_verification_failure_keeps_counterexample_detail) {
    LoadError err{};
    err.stage = LoadStage::Verify;
    err.has_verification_failure = true;
    const char detail[] = "rir verifier: HandlerLivelock function=1 block=0 path=cycle:0->1->0";
    __builtin_memcpy(err.detail_buf, detail, sizeof(detail));
    char message[512]{};
    format_load_error(err, message, sizeof(message));
    CHECK(contains(message, "state-machine verification failed"));
    CHECK(contains(message, "HandlerLivelock"));
    CHECK(contains(message, "cycle:0->1->0"));
}

TEST(serve_loader, unmatched_source_loads_into_owned_runtime_table) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_unmatched_guard",
                   "app.rut",
                   "unmatched OPTIONS { return local_response({ version: .http11, status: 400, "
                   "reason: \"Bad Request\", server: \"rut\", date: .current, content_type: "
                   "\"text/plain\", connection: .request, head_mode: .reject, body: b\"x\" }) }\n"
                   "route GET \"/\" { return 200 }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK_EQ(program.rir.module.strict_local_response_policy_count, 1u);
    CHECK_EQ(program.rir.module.unmatched_policy_ids[kRouteMethodOptions], 1u);
    CHECK_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.config.upstream_count, 0u);
    CHECK_EQ(program.config.strict_local_response_policy_count, 1u);
    CHECK_EQ(program.config.unmatched_policy_ids[kRouteMethodOptions], 1u);
    CHECK(program.config.unmatched_policy_table_is_valid());
    CHECK(program.config.strict_local_response_policy_id_is_owned(1));
    program.destroy();
}

TEST(serve_loader, unmatched_representation200_is_deep_owned_and_copyable) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_unmatched_representation200",
                   "app.rut",
                   "unmatched { return local_response({ version: .http11, status: 200, "
                   "reason: \"OK\", server: \"nginx/1.29.7\", date: .current, content_type: "
                   "\"text/plain\", connection: .request, head_mode: .suppressBody, "
                   "body: b\"successor-static\" }) }\n"
                   "route GET \"/\" { return 204 }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.strict_local_response_policy_count, 1u);
    REQUIRE_EQ(program.config.strict_local_response_policy_count, 1u);
    CHECK_EQ(program.rir.module.unmatched_policy_ids[kRouteMethodAny], 1u);
    CHECK_EQ(program.config.unmatched_policy_ids[kRouteMethodAny], 1u);
    const auto& rir_policy = program.rir.module.strict_local_response_policies[0];
    const auto& owned = program.config.strict_local_response_policies[0];
    CHECK(strict_local_response_policy_spec_valid(rir_policy));
    CHECK(strict_local_response_policy_spec_valid(owned));
    CHECK_EQ(strict_local_response_profile(owned.status_code),
             StrictLocalResponseProfile::Representation200);
    CHECK(owned.reason.eq({"OK", 2}));
    CHECK(owned.content_type.eq({"text/plain", 10}));
    CHECK(owned.server.eq({"nginx/1.29.7", 12}));
    CHECK(owned.body.eq({"successor-static", 16}));
    CHECK(owned.reason.ptr != rir_policy.reason.ptr);
    CHECK(owned.content_type.ptr != rir_policy.content_type.ptr);
    CHECK(owned.server.ptr != rir_policy.server.ptr);
    CHECK(owned.body.ptr != rir_policy.body.ptr);
    CHECK(program.config.strict_local_response_policy_id_is_owned(1));
    CHECK(program.config.unmatched_policy_table_is_valid());

    auto copied = rut::make_mapped<RouteConfig>();
    REQUIRE(copied->copy_unmatched_policy_table_from_owned(program.config));
    REQUIRE(copied->unmatched_policy_table_is_valid());
    const auto& copied_policy = copied->strict_local_response_policies[0];
    CHECK(copied_policy.body.eq({"successor-static", 16}));
    CHECK(copied_policy.reason.ptr != owned.reason.ptr);
    CHECK(copied_policy.content_type.ptr != owned.content_type.ptr);
    CHECK(copied_policy.server.ptr != owned.server.ptr);
    CHECK(copied_policy.body.ptr != owned.body.ptr);

    copied->strict_local_response_policies[0].reason = {"Created", 7};
    CHECK_FALSE(copied->unmatched_policy_table_is_valid());
    CHECK_FALSE(copied->strict_local_response_policy_id_is_owned(1));
    program.destroy();
}

TEST(serve_loader, unmatched_population_owns_valid_table_and_rejects_forgery_before_mutation) {
    static constexpr char kReason[] = "Bad Request";
    static constexpr char kType[] = "text/plain";
    static constexpr char kServer[] = "rut";
    static constexpr char kBody[] = "x";
    rir::Module mod{};
    auto& policy = mod.strict_local_response_policies[0];
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {kReason, sizeof(kReason) - 1};
    policy.content_type = {kType, sizeof(kType) - 1};
    policy.server = {kServer, sizeof(kServer) - 1};
    policy.body = {kBody, sizeof(kBody) - 1};
    mod.strict_local_response_policy_count = 1;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 1;
    mod.upstream_count = 1;
    mod.upstreams[0].name = {"would_mutate", 12};
    mod.upstreams[0].has_address = true;
    mod.upstreams[0].ip = 0x7f000001u;
    mod.upstreams[0].port = 9000;
    REQUIRE(rir::verify_module(mod).ok);

    auto valid_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*valid_cfg, mod));
    CHECK_EQ(valid_cfg->route_count, 0u);
    CHECK_EQ(valid_cfg->upstream_count, 1u);
    CHECK_EQ(valid_cfg->response_body_count, 0u);
    CHECK(valid_cfg->unmatched_policy_table_is_valid());
    CHECK(valid_cfg->strict_local_response_policies[0].reason.ptr != kReason);
    CHECK(valid_cfg->strict_local_response_policies[0].body.ptr != kBody);
    CHECK(valid_cfg->strict_local_response_policies[0].reason.eq(policy.reason));
    CHECK(valid_cfg->strict_local_response_policies[0].body.eq(policy.body));
    const StrictLocalResponsePolicySpec valid_policy = policy;

    mod.strict_local_response_policy_count = 0;
    auto forged_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*forged_cfg, mod));
    CHECK_EQ(forged_cfg->route_count, 0u);
    CHECK_EQ(forged_cfg->upstream_count, 0u);
    CHECK_EQ(forged_cfg->response_body_count, 0u);
    CHECK_FALSE(forged_cfg->has_unmatched_metadata());

    mod.strict_local_response_policy_count = 1;
    mod.strict_local_response_policies[0].reason = {nullptr, 1};
    auto null_pointer_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*null_pointer_cfg, mod));
    CHECK_EQ(null_pointer_cfg->upstream_count, 0u);
    CHECK_FALSE(null_pointer_cfg->has_unmatched_metadata());
    mod.strict_local_response_policies[0].reason = valid_policy.reason;

    mod.strict_local_response_policies[0].head_mode = static_cast<StrictLocalResponseHeadMode>(255);
    auto enum_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*enum_cfg, mod));
    CHECK_EQ(enum_cfg->upstream_count, 0u);
    CHECK_FALSE(enum_cfg->has_unmatched_metadata());
    mod.strict_local_response_policies[0].head_mode = StrictLocalResponseHeadMode::Reject;

    mod.strict_local_response_policy_count = kMaxStrictLocalResponsePolicies + 1;
    auto count_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*count_cfg, mod));
    CHECK_EQ(count_cfg->upstream_count, 0u);
    CHECK_FALSE(count_cfg->has_unmatched_metadata());

    // Aggregate pool overflow is rejected before the declared upstream can be
    // appended to the destination.
    const std::string body1(4096, 'a');
    const std::string body2(4070, 'b');
    mod.strict_local_response_policy_count = 2;
    mod.strict_local_response_policies[0] = valid_policy;
    mod.strict_local_response_policies[0].body = {body1.data(), static_cast<u32>(body1.size())};
    auto& second = mod.strict_local_response_policies[1];
    second = valid_policy;
    second.status_code = 405;
    second.reason = {"x", 1};
    second.content_type = {"x", 1};
    second.server = {"x", 1};
    second.body = {body2.data(), static_cast<u32>(body2.size())};
    mod.unmatched_policy_ids[kRouteMethodConnect] = 2;
    auto capacity_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*capacity_cfg, mod));
    CHECK_EQ(capacity_cfg->upstream_count, 0u);
    CHECK_FALSE(capacity_cfg->has_unmatched_metadata());

    mod.strict_local_response_policy_count = 0;
    mod.unmatched_policy_ids[kRouteMethodOptions] = 0;
    mod.unmatched_policy_ids[kRouteMethodConnect] = 0;
    mod.upstream_count = 0;
    auto omitted_cfg = rut::make_mapped<RouteConfig>();
    CHECK(populate_route_config(*omitted_cfg, mod));
    CHECK_EQ(omitted_cfg->route_count, 0u);
    CHECK_EQ(omitted_cfg->upstream_count, 0u);
}

TEST(serve_loader, exact_strict_local_response_metadata_installs_atomically) {
    rir::Module mod{};
    auto& policy = mod.strict_local_response_policies[0];
    policy.version = StrictLocalResponseVersion::Http11;
    policy.status_code = 400;
    policy.date = StrictLocalResponseDate::Current;
    policy.connection = StrictLocalResponseConnection::Request;
    policy.head_mode = StrictLocalResponseHeadMode::Reject;
    policy.reason = {"Bad Request", 11};
    policy.content_type = {"text/plain", 10};
    policy.server = {"rut", 3};
    policy.body = {"x", 1};
    mod.strict_local_response_policy_count = 1;
    auto& binding = mod.exact_strict_local_response_bindings[0];
    const Str path{"/static", 7};
    REQUIRE_LE(path.len.to_u64(), sizeof(binding.path));
    memcpy(binding.path, path.ptr, path.len.to_u64());
    REQUIRE(path.len.to(&binding.path_len));
    binding.method = kRouteMethodGet;
    binding.policy_id = 1;
    mod.exact_strict_local_response_binding_count = 1;
    mod.upstream_count = 1;
    mod.upstreams[0].name = {"would_mutate", 12};
    mod.upstreams[0].has_address = true;
    mod.upstreams[0].ip = 0x7f000001u;
    mod.upstreams[0].port = 9000;
    REQUIRE(rir::verify_module(mod).ok);

    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*cfg, mod));
    CHECK_EQ(cfg->upstream_count, 1u);
    CHECK_EQ(cfg->route_count, 0u);
    REQUIRE(cfg->strict_local_response_table_is_valid());
    CHECK(cfg->has_exact_strict_local_response_inventory());
    CHECK_EQ(cfg->exact_strict_local_response_binding_count, 1u);
    CHECK_EQ(cfg->match_exact_strict_local_response({"/static?x=1", 11}, kRouteMethodGet), 1u);
    CHECK_EQ(cfg->match_exact_strict_local_response({"/static/", 8}, kRouteMethodGet), 0u);

    rir::Module hidden{};
    hidden.exact_strict_local_response_bindings[7].reserved1 = 1;
    auto hidden_cfg = rut::make_mapped<RouteConfig>();
    CHECK_FALSE(populate_route_config(*hidden_cfg, hidden));
    CHECK_EQ(hidden_cfg->upstream_count, 0u);
    CHECK_EQ(hidden_cfg->route_count, 0u);

    rir::Module normalized = mod;
    normalized.strict_local_response_policies[1] = policy;
    normalized.strict_local_response_policy_count = 2;
    normalized.exact_strict_local_response_bindings[1] = binding;
    normalized.exact_strict_local_response_bindings[1].path_view = ExactPathView::SlashNormalized;
    normalized.exact_strict_local_response_bindings[1].policy_id = 2;
    normalized.exact_strict_local_response_binding_count = 2;
    REQUIRE(rir::verify_module(normalized).ok);
    auto normalized_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*normalized_cfg, normalized));
    REQUIRE(normalized_cfg->strict_local_response_table_is_valid());
    CHECK_EQ(normalized_cfg->upstream_count, 1u);
    CHECK_EQ(normalized_cfg->exact_strict_local_response_binding_count, 2u);
    CHECK_EQ(normalized_cfg->strict_local_response_policy_count, 1u);
    CHECK_EQ(normalized_cfg->exact_strict_local_response_bindings[0].policy_id, 1u);
    CHECK_EQ(normalized_cfg->exact_strict_local_response_bindings[1].policy_id, 1u);
    CHECK_EQ(normalized_cfg->exact_strict_local_response_bindings[1].path_view,
             ExactPathView::SlashNormalized);
}

TEST(serve_loader, slash_normalized_exact_source_loads_and_owns_runtime_inventory) {
    static constexpr char kSource[] = R"rut(
route exact slash_normalized GET "/health/check" { return local_response({
  version: .http11, status: 400, reason: "Bad Request", server: "rut",
  date: .current, content_type: "text/plain", connection: .request,
  head_mode: .reject, body: b"get"
}) }
route exact slash_normalized "/health/any" { return local_response({
  version: .http11, status: 401, reason: "Unauthorized", server: "rut",
  date: .current, content_type: "text/plain", connection: .request,
  head_mode: .suppressBody, body: b"any"
}) }
)rut";
    const std::string path =
        write_file("/tmp/rut_serve_loader_slash_normalized_stage2", "app.rut", kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(rir::verify_module(program.rir.module).ok);
    REQUIRE_EQ(program.rir.module.exact_strict_local_response_binding_count, 2u);
    const auto& get = program.rir.module.exact_strict_local_response_bindings[0];
    const auto& any = program.rir.module.exact_strict_local_response_bindings[1];
    CHECK_EQ(get.path_view, ExactPathView::SlashNormalized);
    CHECK_EQ(get.method, kRouteMethodGet);
    CHECK((Str{get.path, get.path_len}.eq({"/health/check", 13})));
    CHECK_EQ(any.path_view, ExactPathView::SlashNormalized);
    CHECK_EQ(any.method, kRouteMethodAny);
    CHECK((Str{any.path, any.path_len}.eq({"/health/any", 11})));
    CHECK_EQ(program.config.route_count, 0u);
    CHECK_EQ(program.config.upstream_count, 0u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    CHECK(program.config.has_strict_local_response_table_inventory());
    CHECK_EQ(program.config.exact_strict_local_response_binding_count, 2u);
    CHECK_EQ(program.config.exact_strict_local_response_bindings[0].path_view,
             ExactPathView::SlashNormalized);
    CHECK_EQ(program.config.exact_strict_local_response_bindings[1].path_view,
             ExactPathView::SlashNormalized);
    CHECK(program.config.has_slash_normalized_exact_strict_local_response_inventory());

    // Both public activation paths admit the verified owned table.
    REQUIRE_EQ(program.rir.module.func_count, 0u);
    auto direct_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*direct_cfg, program.rir.module));
    REQUIRE(register_jit_routes(*direct_cfg, program.rir.module, program.engine));
    CHECK_EQ(direct_cfg->route_count, 0u);
    CHECK_EQ(direct_cfg->timer_count, 0u);
    CHECK(direct_cfg->has_slash_normalized_exact_strict_local_response_inventory());

    // load_rut_program has already destroyed AST/HIR/MIR. End every remaining
    // compiler/source lifetime and prove the prepared RouteConfig owns both
    // normalized inline paths and the GET/ANY policies independently.
    program.engine.shutdown();
    program.jit_inited = false;
    program.rir.destroy();
    REQUIRE(program.src_map != nullptr);
    REQUIRE_EQ(munmap(program.src_map, program.src_map_len), 0);
    program.src_map = nullptr;
    program.src_map_len = 0;
    std::filesystem::remove(path);
    REQUIRE(direct_cfg->strict_local_response_table_is_valid());
    const auto owned_get = direct_cfg->match_exact_strict_local_response_views(
        {"/health//check", 14}, {"/health/check", 13}, kRouteMethodGet);
    CHECK_EQ(owned_get.state, ExactStrictLocalResponseMatchState::Match);
    CHECK_EQ(owned_get.policy_id, 1u);
    const auto owned_any = direct_cfg->match_exact_strict_local_response_views(
        {"/health//any", 12}, {"/health/any", 11}, kRouteMethodPost);
    CHECK_EQ(owned_any.state, ExactStrictLocalResponseMatchState::Match);
    CHECK_EQ(owned_any.policy_id, 2u);
    CHECK(direct_cfg->strict_local_response_policies[0].body.eq({"get", 3}));
    CHECK(direct_cfg->strict_local_response_policies[1].body.eq({"any", 3}));
    program.destroy();
}

TEST(serve_loader, slash_normalized_exact_and_jit_route_activate_together) {
    static constexpr char kSource[] = R"rut(
route exact slash_normalized GET "/health/check" { return local_response({
  version: .http11, status: 400, reason: "Bad Request", server: "rut",
  date: .current, content_type: "text/plain", connection: .request,
  head_mode: .reject, body: b"get"
}) }
route GET "/sentinel" { return 204 }
)rut";
    const std::string path =
        write_file("/tmp/rut_serve_loader_slash_normalized_direct_jit_stage2", "app.rut", kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE(rir::verify_module(program.rir.module).ok);
    REQUIRE_EQ(program.rir.module.exact_strict_local_response_binding_count, 1u);
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    CHECK_EQ(program.rir.module.exact_strict_local_response_bindings[0].path_view,
             ExactPathView::SlashNormalized);
    CHECK((program.rir.module.functions[0].route_pattern.eq({"/sentinel", 9})));
    REQUIRE(program.engine.lookup("handler_route_0") != nullptr);

    // Direct registration cannot omit or substitute the module's verified
    // strict inventory. Both failures precede lookup/replay and leave every
    // destination byte unchanged.
    auto omitted_cfg = rut::make_mapped<RouteConfig>();
    std::vector<u8> omitted_before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(omitted_before.data(), &omitted_cfg->metadata(), sizeof(RouteConfigMetadata));
    CHECK_FALSE(register_jit_routes(*omitted_cfg, program.rir.module, program.engine));
    CHECK_EQ(__builtin_memcmp(
                 omitted_before.data(), &omitted_cfg->metadata(), sizeof(RouteConfigMetadata)),
             0);

    auto mismatched_module = program.rir.module;
    mismatched_module.strict_local_response_policies[0].body = {"different", 9};
    REQUIRE(rir::verify_module(mismatched_module).ok);
    auto mismatched_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*mismatched_cfg, mismatched_module));
    std::vector<u8> mismatched_before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(
        mismatched_before.data(), &mismatched_cfg->metadata(), sizeof(RouteConfigMetadata));
    CHECK_FALSE(register_jit_routes(*mismatched_cfg, program.rir.module, program.engine));
    CHECK_EQ(
        __builtin_memcmp(
            mismatched_before.data(), &mismatched_cfg->metadata(), sizeof(RouteConfigMetadata)),
        0);

    // A separately populated destination activates the normalized selector and
    // ordinary route in the same transactional registration step.
    auto direct_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*direct_cfg, program.rir.module));
    REQUIRE(register_jit_routes(*direct_cfg, program.rir.module, program.engine));
    CHECK_EQ(direct_cfg->route_count, 1u);
    CHECK_EQ(direct_cfg->timer_count, 0u);
    CHECK(direct_cfg->has_slash_normalized_exact_strict_local_response_inventory());
    program.destroy();
}

TEST(serve_loader, exact_strict_local_response_source_reaches_runtime_config) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_exact_strict_foundation",
                   "app.rut",
                   "route exact GET \"/static\" { return local_response({ version: .http11, "
                   "status: 400, reason: \"Bad Request\", server: \"rut\", date: .current, "
                   "content_type: \"text/plain\", connection: .request, head_mode: .reject, "
                   "body: b\"x\" }) }\n"
                   "route GET \"/sentinel\" { return 204 }\n");

    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    CHECK_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.config.upstream_count, 0u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    CHECK(program.config.has_exact_strict_local_response_inventory());
    CHECK_EQ(program.config.match_exact_strict_local_response({"/static", 7}, kRouteMethodGet), 1u);

    // Raw exact metadata remains admissible through both public activation
    // steps, including a direct register_jit_routes call on an independently
    // populated destination.
    auto direct_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(populate_route_config(*direct_cfg, program.rir.module));
    REQUIRE(register_jit_routes(*direct_cfg, program.rir.module, program.engine));
    CHECK_EQ(direct_cfg->route_count, 1u);
    CHECK_EQ(direct_cfg->timer_count, 0u);
    CHECK_EQ(direct_cfg->match_exact_strict_local_response({"/static", 7}, kRouteMethodGet), 1u);
    program.destroy();
}

TEST(serve_loader, pre_route_source_installs_full_owned_deduplicated_selector_table) {
    static constexpr char kSource[] = R"rut(
upstream backend at "127.0.0.1:9000"
pre_route TRACE { return local_response({
  version: .http11, status: 405, reason: "Not Allowed", server: "nginx/1.29.7",
  date: .current, content_type: "text/html", connection: .request,
  head_mode: .reject, body: b"trace-rejected"
}) }
pre_route OPTIONS { return local_response({
  version: .http11, status: 405, reason: "Not Allowed", server: "nginx/1.29.7",
  date: .current, content_type: "text/html", connection: .request,
  head_mode: .reject, body: b"trace-rejected"
}) }
route exact "/static" { return local_response({
  version: .http11, status: 200, reason: "OK", server: "nginx/1.29.7",
  date: .current, content_type: "text/plain", connection: .request,
  head_mode: .suppressBody, body: b"successor-static"
}) }
route "/" { return forward(backend, load_balance: .roundRobin) }
unmatched TRACE { return local_response({
  version: .http11, status: 405, reason: "Not Allowed", server: "nginx/1.29.7",
  date: .current, content_type: "text/html", connection: .request,
  head_mode: .reject, body: b"trace-rejected"
}) }
)rut";
    const std::string path =
        write_file("/tmp/rut_serve_loader_pre_route_source", "app.rut", kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.strict_local_response_policy_count, 4u);
    CHECK_EQ(program.rir.module.pre_route_policy_ids[kRouteMethodTrace], 1u);
    CHECK_EQ(program.rir.module.pre_route_policy_ids[kRouteMethodOptions], 2u);
    CHECK_EQ(program.rir.module.exact_strict_local_response_bindings[0].policy_id, 3u);
    CHECK_EQ(program.rir.module.unmatched_policy_ids[kRouteMethodTrace], 4u);
    REQUIRE(program.config.strict_local_response_table_is_valid());
    REQUIRE(program.config.has_pre_route_metadata());
    REQUIRE(program.config.has_unmatched_metadata());
    REQUIRE(program.config.has_exact_strict_local_response_inventory());
    CHECK_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.config.upstream_count, 1u);
    // Stable semantic dedup collapses the three equal 405 source policies.
    REQUIRE_EQ(program.config.strict_local_response_policy_count, 2u);
    CHECK_EQ(program.config.pre_route_policy_ids[kRouteMethodTrace], 1u);
    CHECK_EQ(program.config.pre_route_policy_ids[kRouteMethodOptions], 1u);
    CHECK_EQ(program.config.unmatched_policy_ids[kRouteMethodTrace], 1u);
    CHECK_EQ(program.config.exact_strict_local_response_bindings[0].policy_id, 2u);
    CHECK_EQ(program.config.pre_route_policy_id(kRouteMethodTrace), 1u);
    CHECK_EQ(program.config.pre_route_policy_id(kRouteMethodOptions), 1u);
    CHECK_EQ(program.config.match_exact_strict_local_response({"/static", 7}, kRouteMethodGet), 2u);
    const auto& source_policy = program.rir.module.strict_local_response_policies[0];
    const auto& owned = program.config.strict_local_response_policies[0];
    CHECK(owned.reason.ptr != source_policy.reason.ptr);
    CHECK(owned.server.ptr != source_policy.server.ptr);
    CHECK(owned.content_type.ptr != source_policy.content_type.ptr);
    CHECK(owned.body.ptr != source_policy.body.ptr);
    CHECK(owned.reason.eq({"Not Allowed", 11}));
    CHECK(owned.server.eq({"nginx/1.29.7", 12}));
    CHECK(owned.content_type.eq({"text/html", 9}));
    CHECK(owned.body.eq({"trace-rejected", 14}));

    auto copied = rut::make_mapped<RouteConfig>();
    REQUIRE(copied->copy_strict_local_response_table_from_owned(program.config));
    REQUIRE(copied->strict_local_response_table_is_valid());
    CHECK(copied->strict_local_response_policies[0].body.ptr != owned.body.ptr);
    CHECK(copied->strict_local_response_policies[0].body.eq({"trace-rejected", 14}));
    CHECK((Str{copied->exact_strict_local_response_bindings[0].path,
               copied->exact_strict_local_response_bindings[0].path_len}
               .eq({"/static", 7})));

    // A forged full-table transaction is rejected before any destination byte
    // changes, even though the module also contains an upstream and route.
    auto forged = program.rir.module;
    forged.pre_route_policy_ids[kRouteMethodAny] = 1;
    auto destination = rut::make_mapped<RouteConfig>();
    REQUIRE(destination->add_static("/kept", kRouteMethodGet, 207));
    std::vector<u8> before(sizeof(RouteConfigMetadata));
    __builtin_memcpy(before.data(), &destination->metadata(), sizeof(RouteConfigMetadata));
    CHECK_FALSE(populate_route_config(*destination, forged));
    CHECK_EQ(__builtin_memcmp(before.data(), &destination->metadata(), sizeof(RouteConfigMetadata)),
             0);

    // Compiler arena storage can disappear while the installed RouteConfig
    // remains valid and independently owned.
    program.rir.destroy();
    REQUIRE(program.config.strict_local_response_table_is_valid());
    CHECK_EQ(program.config.pre_route_policy_id(kRouteMethodTrace), 1u);
    CHECK(program.config.strict_local_response_policies[0].reason.eq({"Not Allowed", 11}));
    CHECK(program.config.strict_local_response_policies[0].body.eq({"trace-rejected", 14}));
    CHECK((Str{program.config.exact_strict_local_response_bindings[0].path,
               program.config.exact_strict_local_response_bindings[0].path_len}
               .eq({"/static", 7})));

    // The independently copied table likewise survives all LoadedProgram
    // compiler/config storage destruction.
    program.destroy();
    REQUIRE(copied->strict_local_response_table_is_valid());
    CHECK_EQ(copied->pre_route_policy_id(kRouteMethodTrace), 1u);
    CHECK(copied->strict_local_response_policies[0].reason.eq({"Not Allowed", 11}));
    CHECK(copied->strict_local_response_policies[0].body.eq({"trace-rejected", 14}));
    CHECK((Str{copied->exact_strict_local_response_bindings[0].path,
               copied->exact_strict_local_response_bindings[0].path_len}
               .eq({"/static", 7})));
}

TEST(serve_loader, no_pre_route_source_keeps_pre_route_table_neutral) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_pre_route_neutral",
                   "app.rut",
                   "unmatched OPTIONS { return local_response({ version: .http11, status: 400, "
                   "reason: \"Bad Request\", server: \"rut\", date: .current, content_type: "
                   "\"text/plain\", connection: .request, head_mode: .reject, body: b\"x\" }) }\n"
                   "route exact GET \"/static\" { return local_response({ version: .http11, "
                   "status: 400, reason: \"Bad Request\", server: \"rut\", date: .current, "
                   "content_type: \"text/plain\", connection: .request, head_mode: .reject, "
                   "body: b\"y\" }) }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
         slot < kStrictLocalResponseMethodSlots;
         ++slot) {
        CHECK_EQ(program.rir.module.pre_route_policy_ids[slot.index()], 0u);
        CHECK_EQ(program.config.pre_route_policy_ids[slot.index()], 0u);
    }
    CHECK_FALSE(program.config.has_pre_route_metadata());
    REQUIRE(program.config.strict_local_response_table_is_valid());
    program.destroy();
}

TEST(serve_loader, verified_deferred_preflight_route_owns_identity_after_compiler_destruction) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_deferred_preflight", "app.rut", kDeferredPreflightSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    REQUIRE_EQ(program.config.route_count, 1u);
    CHECK_EQ(program.rir.module.functions[0].forward_preflight_mode,
             ForwardPreflightMode::AfterCanonicalSelection);
    CHECK_EQ(program.rir.module.functions[0].preflight_forward_policy_bundle_id, 1u);
    const auto& route = program.config.routes[0];
    CHECK_EQ(route.forward_preflight_mode, ForwardPreflightMode::AfterCanonicalSelection);
    CHECK_EQ(route.preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(route.method, kRouteMethodGet);
    REQUIRE(route.fn != nullptr);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);
    CHECK_EQ(program.config.policy_bundles[0].response_buffering,
             ForwardResponseBufferingMode::CompleteContentLength);

    // Native/legacy APIs cannot opt into deferred execution even when handed a
    // superficially valid bundle. Only verified RIR publication can do so.
    auto native = rut::make_mapped<RouteConfig>();
    REQUIRE(native->add_response_policy(program.config.response_policies[0]) == 1u);
    REQUIRE(native->add_failure_policy(program.config.failure_policies[0]) == 1u);
    REQUIRE(native->add_failure_policy(program.config.failure_policies[1]) == 2u);
    REQUIRE(native->add_policy_bundle(
                1, 1, 2, 1, ForwardResponseBufferingMode::CompleteContentLength) == 1u);
    CHECK_FALSE(native->add_jit_handler(
        "/", kRouteMethodGet, route.fn, false, ForwardPreflightMode::AfterCanonicalSelection, 1));

    program.rir.destroy();
    CHECK_EQ(program.config.routes[0].forward_preflight_mode,
             ForwardPreflightMode::AfterCanonicalSelection);
    CHECK_EQ(program.config.routes[0].preflight_forward_policy_bundle_id, 1u);
    CHECK(program.config.redirect_policies[0].static_authority.eq({"redirect.example", 16}));
    CHECK(program.config.redirect_policies[0].target_path.eq({"/new", 4}));
    CHECK(program.config.redirect_policies[0].body.eq({"fixed", 5}));
    program.destroy();
}

TEST(serve_loader, verified_request_framing_selection_publishes_only_through_public_jit) {
    const std::string path = write_file(
        "/tmp/rut_serve_loader_framing_selection", "app.rut", kFramingSelectionPreflightSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    REQUIRE_EQ(program.config.route_count, 1u);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);
    const auto& function = program.rir.module.functions[0];
    const auto& route = program.config.routes[0];
    CHECK_EQ(function.forward_preflight_mode, ForwardPreflightMode::AfterRequestFramingSelection);
    CHECK_EQ(function.preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(route.forward_preflight_mode, ForwardPreflightMode::AfterRequestFramingSelection);
    CHECK_EQ(route.preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(route.method, kRouteMethodHead);
    REQUIRE(route.fn != nullptr);
    CHECK_EQ(program.config.policy_bundles[0].response_buffering,
             ForwardResponseBufferingMode::None);

    auto native = rut::make_mapped<RouteConfig>();
    REQUIRE(native->add_response_policy(program.config.response_policies[0]) == 1u);
    REQUIRE(native->add_failure_policy(program.config.failure_policies[0]) == 1u);
    REQUIRE(native->add_failure_policy(program.config.failure_policies[1]) == 2u);
    REQUIRE(native->add_policy_bundle(1, 1, 2, 1, ForwardResponseBufferingMode::None) == 1u);
    CHECK_FALSE(native->add_jit_handler("/one",
                                        kRouteMethodHead,
                                        route.fn,
                                        false,
                                        ForwardPreflightMode::AfterRequestFramingSelection,
                                        1));

    static constexpr u8 kNoContentLengthRequest[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: client.example\r\nX-Test: one\r\n\r\n";
    static constexpr char kNoContentLengthUpstream[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nX-Test: one\r\n\r\n";
    static constexpr u8 kContentLengthPrefix[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: client.example\r\n"
        "Content-Type: application/octet-stream\r\nContent-Length: 12\r\n\r\n";
    static constexpr u8 kBody[] = {
        0x00, 0x61, 0x0d, 0x0a, 0xff, 0x7f, 0x78, 0x00, 0x4e, 0x47, 0x49, 0x58};
    static constexpr char kContentLengthUpstream[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: 12\r\n"
        "Content-Type: application/octet-stream\r\n\r\n";

#ifdef __linux__
    const auto run_runtime_case = [&](const u8* prefix,
                                      u32 prefix_len,
                                      const u8* body,
                                      u32 initial_body_len,
                                      const char* expected_head,
                                      u32 expected_head_len,
                                      RequestPolicyId expected_policy,
                                      ResponseReadDeadlineProfile expected_profile) {
        ScopedPublicIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        PinnedConfigSlot active = PinnedConfigSlot::borrowed(&program.config);
        loop->config_ptr = &active;
        Connection* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        i32 downstream[2] = {-1, -1};
        REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, downstream), 0);
        conn->fd = downstream[0];
        REQUIRE_EQ(conn->recv_buf.write(prefix, prefix_len), prefix_len);
        if (body != nullptr && initial_body_len != 0)
            REQUIRE_EQ(conn->recv_buf.write(body, initial_body_len), initial_body_len);
        const u32 free_top_before = loop->free_top;
        const u32 sq_tail_before = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
        const u32 backend_pending_before = loop->backend.pending;
        const auto restore_ring = [&]() {
            __atomic_store_n(loop->backend.sq_tail, sq_tail_before, __ATOMIC_RELEASE);
            loop->backend.pending = backend_pending_before;
        };

        on_header_received<IoUringEventLoop>(
            loop,
            *conn,
            {conn->id, static_cast<i32>(conn->recv_buf.len()), 0, 0, IoEventType::Recv, 1});
        REQUIRE_EQ(conn->request_policy_id, static_cast<u16>(expected_policy));
        REQUIRE_EQ(conn->response_read_deadline_profile, expected_profile);
        if (body != nullptr && initial_body_len < sizeof(kBody)) {
            REQUIRE(conn->request_policy_body_pending);
            REQUIRE_EQ(conn->req_body_remaining,
                       test::checked_test_difference(sizeof(kBody), initial_body_len));
            REQUIRE(conn->recv_armed);
            REQUIRE_EQ(conn->pending_ops, 1u);
            REQUIRE_EQ(conn->upstream_fd, -1);
            REQUIRE_FALSE(conn->upstream_connect_armed);
            REQUIRE_FALSE(conn->upstream_send_armed);
            REQUIRE_EQ(conn->send_buf.len(), 0u);
            REQUIRE_EQ(conn->recv_buf.write(
                           body + initial_body_len,
                           test::checked_test_difference(sizeof(kBody), initial_body_len)),
                       test::checked_test_difference(sizeof(kBody), initial_body_len));
            restore_ring();
            loop->dispatch(make_recv_target_event(
                *conn, test::checked_test_difference(sizeof(kBody), initial_body_len)));
        }

        REQUIRE_FALSE(conn->request_policy_body_pending);
        REQUIRE(conn->upstream_connect_armed);
        REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Validated);
        const u32 body_len = body == nullptr ? 0u : static_cast<u32>(sizeof(kBody));
        REQUIRE_EQ(conn->recv_buf.len(), test::checked_test_sum(expected_head_len, body_len));
        CHECK_EQ(__builtin_memcmp(conn->recv_buf.data(), expected_head, expected_head_len), 0);
        if (body != nullptr)
            CHECK_EQ(__builtin_memcmp(conn->recv_buf.data() + expected_head_len, body, body_len),
                     0);

        const u32 episode = conn->upstream_episode;
        restore_ring();
        loop->dispatch(make_connect_event(*conn, 0, episode, 0));
        REQUIRE(conn->upstream_send_armed);
        const auto& send = loop->backend.upstream_send_state[conn->id];
        REQUIRE_EQ(send.remaining, test::checked_test_sum(expected_head_len, body_len));
        CHECK_EQ(__builtin_memcmp(send.src.data(), conn->recv_buf.data(), send.remaining), 0);
        loop->backend.upstream_send_state[conn->id].offset = send.remaining;
        loop->backend.upstream_send_state[conn->id].remaining = 0;
        restore_ring();
        loop->dispatch(make_upstream_send_event(
            *conn, test::checked_test_sum(expected_head_len, body_len), episode, 0));
        REQUIRE(conn->upstream_recv_armed);
        REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Armed);

        const u32 conn_id = conn->id;
        const bool downstream_recv_armed = conn->recv_armed;
        const bool precise_timer_armed =
            conn->response_read_timer_phase == ResponseReadTimerPhase::Armed;
        const u32 precise_timer_generation = conn->response_read_timer_owner_generation;
        loop->close_conn(*conn);
        restore_ring();
        loop->dispatch(make_upstream_recv_event(*conn, -ECANCELED, episode, 0));
        loop->dispatch(
            make_upstream_recv_event(*conn, -ECANCELED, episode, kUpstreamCloseCancelAux));
        if (downstream_recv_armed) {
            loop->dispatch(make_recv_target_event(*conn, -ECANCELED));
            loop->dispatch(make_recv_close_cancel_event(*conn, -ENOENT));
        }
        if (precise_timer_armed) {
            IoEvent target{};
            target.conn_id = conn_id;
            target.type = IoEventType::ResponseReadTimer;
            target.result = -ECANCELED;
            target.non_upstream_generation = precise_timer_generation;
            loop->dispatch(target);
            IoEvent cancel = target;
            cancel.result = 0;
            cancel.non_upstream_generation = precise_timer_generation | kResponseReadTimerCancelBit;
            loop->dispatch(cancel);
        }
        REQUIRE_EQ(loop->conns[conn_id].pending_ops, 0u);
        REQUIRE_EQ(loop->free_top, test::checked_test_sum(free_top_before, 1u));
        close(downstream[1]);
    };

    run_runtime_case(kNoContentLengthRequest,
                     sizeof(kNoContentLengthRequest) - 1u,
                     nullptr,
                     0,
                     kNoContentLengthUpstream,
                     sizeof(kNoContentLengthUpstream) - 1u,
                     RequestPolicyId::Http11FixedStrip,
                     ResponseReadDeadlineProfile::HeaderOnlyHead);
    run_runtime_case(kContentLengthPrefix,
                     sizeof(kContentLengthPrefix) - 1u,
                     kBody,
                     5,
                     kContentLengthUpstream,
                     sizeof(kContentLengthUpstream) - 1u,
                     RequestPolicyId::Http11FixedStripContentLengthAfterHost,
                     ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead);

    program.rir.destroy();
    CHECK_EQ(program.config.routes[0].forward_preflight_mode,
             ForwardPreflightMode::AfterRequestFramingSelection);
#endif
    program.destroy();
}

TEST(serve_loader, verified_get_framing_selection_owns_complete_buffering_after_source_destroy) {
    const std::string path = write_file("/tmp/rut_serve_loader_get_framing_selection",
                                        "app.rut",
                                        kCompleteContentLengthFramingSelectionSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.rir.module.func_count, 1u);
    REQUIRE_EQ(program.config.route_count, 1u);
    REQUIRE_EQ(program.config.policy_bundle_count, 1u);
    const auto& function = program.rir.module.functions[0];
    const auto& route = program.config.routes[0];
    CHECK_EQ(function.forward_preflight_mode, ForwardPreflightMode::AfterRequestFramingSelection);
    CHECK_EQ(function.preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(route.forward_preflight_mode, ForwardPreflightMode::AfterRequestFramingSelection);
    CHECK_EQ(route.preflight_forward_policy_bundle_id, 1u);
    CHECK_EQ(route.method, kRouteMethodGet);
    REQUIRE(route.fn != nullptr);
    CHECK_EQ(program.config.policy_bundles[0].response_read_timeout_seconds, 60u);
    CHECK_EQ(program.config.policy_bundles[0].response_buffering,
             ForwardResponseBufferingMode::CompleteContentLength);

    static constexpr char kNoClRequest[] =
        "GET /one?q=1 HTTP/1.1\r\nHost: client.example\r\n"
        "X-Test:\t keep \t\r\n\r\n";
    static constexpr char kNoClWire[] =
        "GET /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n"
        "X-Test: \t keep \t\r\n\r\n";
    static constexpr char kPositivePrefix[] =
        "GET /one?q=1 HTTP/1.1\r\nHost: client.example\r\n"
        "Content-Length: 4\r\nX-Test: keep\r\n\r\nab";
    static constexpr char kPositiveWire[] =
        "GET /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n"
        "Content-Length: 4\r\nX-Test: keep\r\n\r\nabcd";
    static_assert(sizeof(kNoClWire) - 1u == 65u);

    // The RIR owner is no longer needed by the public RouteConfig. Exercise
    // the published JIT route after destroying it, through the real io_uring
    // request path rather than a forged native RouteConfig.
    program.rir.destroy();
    REQUIRE(std::filesystem::remove(path));
#ifdef __linux__
    const auto run_runtime_case = [&](const char* prefix,
                                      u32 prefix_len,
                                      const char* expected_wire,
                                      u32 expected_wire_len,
                                      bool positive_body) {
        ScopedPublicIoUringLoop guard;
        if (!guard.init()) SKIP("io_uring unavailable");
        auto* loop = guard.loop;
        PinnedConfigSlot active = PinnedConfigSlot::borrowed(&program.config);
        loop->config_ptr = &active;
        Connection* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        i32 downstream[2] = {-1, -1};
        REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, downstream), 0);
        conn->fd = downstream[0];
        REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>(prefix), prefix_len),
                   prefix_len);
        const u32 free_top_before = loop->free_top;
        const u32 sq_tail_before = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
        const u32 pending_before = loop->backend.pending;
        const auto restore_ring = [&]() {
            __atomic_store_n(loop->backend.sq_tail, sq_tail_before, __ATOMIC_RELEASE);
            loop->backend.pending = pending_before;
        };
        on_header_received<IoUringEventLoop>(
            loop, *conn, {conn->id, static_cast<i32>(prefix_len), 0, 0, IoEventType::Recv, 1});
        REQUIRE_EQ(
            conn->request_policy_id,
            static_cast<u16>(positive_body ? RequestPolicyId::Http11FixedStrip
                                           : RequestPolicyId::Http11FixedTrimSpPreserveHtab));
        REQUIRE_EQ(conn->response_read_deadline_upload.request_policy_id, conn->request_policy_id);
        if (positive_body) {
            REQUIRE(conn->request_policy_body_pending);
            REQUIRE_EQ(conn->req_body_remaining, 2u);
            REQUIRE_FALSE(conn->upstream_connect_armed);
            REQUIRE_FALSE(conn->upstream_send_armed);
            REQUIRE_EQ(conn->upstream_fd, -1);
            REQUIRE_EQ(conn->recv_buf.write(reinterpret_cast<const u8*>("cd"), 2u), 2u);
            restore_ring();
            loop->dispatch(make_recv_target_event(*conn, 2));
        }
        REQUIRE_FALSE(conn->request_policy_body_pending);
        REQUIRE(conn->upstream_connect_armed);
        REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Validated);
        const u32 episode = conn->upstream_episode;
        restore_ring();
        loop->dispatch(make_connect_event(*conn, 0, episode, 0));
        REQUIRE(conn->upstream_send_armed);
        auto& send = loop->backend.upstream_send_state[conn->id];
        REQUIRE_EQ(send.remaining, expected_wire_len);
        REQUIRE_EQ(send.src.data(), conn->recv_buf.data());
        CHECK_EQ(__builtin_memcmp(send.src.data(), expected_wire, expected_wire_len), 0);
        send.offset = send.remaining;
        send.remaining = 0;
        restore_ring();
        loop->dispatch(make_upstream_send_event(*conn, expected_wire_len, episode, 0));
        REQUIRE(conn->request_upload_complete);
        REQUIRE(conn->upstream_recv_armed);
        REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Armed);

        const u32 conn_id = conn->id;
        const bool recv_armed = conn->recv_armed;
        const bool timer_armed = conn->response_read_timer_phase == ResponseReadTimerPhase::Armed;
        const u32 timer_generation = conn->response_read_timer_owner_generation;
        loop->close_conn(*conn);
        restore_ring();
        loop->dispatch(make_upstream_recv_event(*conn, -ECANCELED, episode, 0));
        loop->dispatch(
            make_upstream_recv_event(*conn, -ECANCELED, episode, kUpstreamCloseCancelAux));
        if (recv_armed) {
            loop->dispatch(make_recv_target_event(*conn, -ECANCELED));
            loop->dispatch(make_recv_close_cancel_event(*conn, -ENOENT));
        }
        if (timer_armed) {
            IoEvent timer_target{};
            timer_target.conn_id = conn_id;
            timer_target.result = -ECANCELED;
            timer_target.type = IoEventType::ResponseReadTimer;
            timer_target.non_upstream_generation = timer_generation;
            IoEvent timer_cancel = timer_target;
            timer_cancel.result = 0;
            timer_cancel.non_upstream_generation = timer_generation | kResponseReadTimerCancelBit;
            const IoEvent timer_events[2] = {timer_target, timer_cancel};
            loop->dispatch_batch(timer_events, 2);
        }
        REQUIRE_EQ(loop->conns[conn_id].pending_ops, 0u);
        REQUIRE_EQ(loop->free_top, test::checked_test_sum(free_top_before, 1u));
        close(downstream[1]);
    };
    run_runtime_case(
        kNoClRequest, sizeof(kNoClRequest) - 1u, kNoClWire, sizeof(kNoClWire) - 1u, false);
    run_runtime_case(kPositivePrefix,
                     sizeof(kPositivePrefix) - 1u,
                     kPositiveWire,
                     sizeof(kPositiveWire) - 1u,
                     true);

    CHECK_EQ(program.config.routes[0].forward_preflight_mode,
             ForwardPreflightMode::AfterRequestFramingSelection);
    CHECK_EQ(program.config.routes[0].preflight_forward_policy_bundle_id, 1u);
#endif
    program.destroy();
}

TEST(serve_loader, fixed_302_source_deletion_preserves_owned_policy_and_jit_route) {
    const char source[] = R"rut(
route GET "/old" { return redirect({scheme: .http, authority: .static,
  static_authority: "redirect.example", port: .omit, path: .static,
  query: .discard, date: .current, connection: .close,
  header_order: .connectionThenLocation, status: 302,
  reason: "Moved Temporarily", server: "wire-test", content_type: "text/html",
  target_path: "/new", body: b"fixed-302"}) }
)rut";
    const std::string path = write_file("/tmp/rut_serve_loader_fixed_302", "app.rut", source);
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    REQUIRE(std::filesystem::remove(path));
    CHECK_FALSE(std::filesystem::exists(path));
    REQUIRE_EQ(program->rir.module.redirect_policy_count, 1u);
    REQUIRE_EQ(program->config.redirect_policy_count, 1u);
    REQUIRE_EQ(program->config.route_count, 1u);
    REQUIRE(program->config.redirect_policy_id_is_valid(1));
    const auto& lowered = program->rir.module.redirect_policies[0];
    const auto& owned = program->config.redirect_policies[0];
    CHECK_EQ(owned.status_code, 302u);
    CHECK(owned.reason.eq({"Moved Temporarily", 17}));
    CHECK(owned.static_authority.eq({"redirect.example", 16}));
    CHECK(owned.body.eq({"fixed-302", 9}));
    CHECK_NE(owned.reason.ptr, lowered.reason.ptr);
    CHECK_NE(owned.static_authority.ptr, lowered.static_authority.ptr);
    CHECK_NE(owned.body.ptr, lowered.body.ptr);
    REQUIRE_EQ(program->config.routes[0].action, RouteAction::JitHandler);
    REQUIRE(program->config.routes[0].fn != nullptr);
    program->rir.destroy();
    REQUIRE(program->config.redirect_policy_id_is_valid(1));
    CHECK(program->config.redirect_policies[0].reason.eq({"Moved Temporarily", 17}));
    CHECK(program->config.redirect_policies[0].body.eq({"fixed-302", 9}));
    program->destroy();

    const char invalid_source[] = R"rut(
route GET "/old" { return redirect({scheme: .http, authority: .static,
  static_authority: "redirect.example", port: .omit, path: .static,
  query: .discard, date: .current, connection: .close,
  header_order: .connectionThenLocation, status: 303,
  reason: "See Other", server: "wire-test", content_type: "text/html",
  target_path: "/new", body: b"fixed-303"}) }
)rut";
    const std::string invalid_path =
        write_file("/tmp/rut_serve_loader_fixed_303", "app.rut", invalid_source);
    auto rejected = rut::make_mapped<LoadedProgram>();
    LoadError rejected_error;
    CHECK_FALSE(load_rut_program(invalid_path.c_str(), *rejected, rejected_error));
    CHECK_EQ(rejected->config.redirect_policy_count, 0u);
    CHECK_EQ(rejected->config.route_count, 0u);
    CHECK_FALSE(rejected->jit_inited);
    CHECK_EQ(rejected->rir.module.redirect_policy_count, 0u);
    rejected->destroy();
}

TEST(serve_loader, public_fixed_upload_head_jit_reaches_normal_dispatch) {
    static constexpr u8 kPrefix[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: client.example\r\n"
        "Content-Type: application/octet-stream\r\nContent-Length: 12\r\n\r\n";
    static constexpr u8 kBody[] = {
        0x00, 0x61, 0x0d, 0x0a, 0xff, 0x7f, 0x78, 0x00, 0x4e, 0x47, 0x49, 0x58};
    static constexpr char kRewrittenHead[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n"
        "Content-Type: application/octet-stream\r\nContent-Length: 12\r\n\r\n";
    static constexpr char kRewrittenHeadAfterHost[] =
        "HEAD /one?q=1 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: 12\r\n"
        "Content-Type: application/octet-stream\r\n\r\n";

    struct Case {
        u8 route_method;
        RequestPolicyId request_policy_id;
    };
    static constexpr Case kCases[] = {
        {kRouteMethodHead, RequestPolicyId::Http11FixedStrip},
        {kRouteMethodAny, RequestPolicyId::Http11FixedStrip},
        {kRouteMethodHead, RequestPolicyId::Http11FixedStripContentLengthAfterHost},
        {kRouteMethodAny, RequestPolicyId::Http11FixedStripContentLengthAfterHost},
    };
    for (const Case& test : kCases) {
        const bool content_length_after_host =
            test.request_policy_id == RequestPolicyId::Http11FixedStripContentLengthAfterHost;
        const bool precise_fixed_upload =
            content_length_after_host && test.route_method == kRouteMethodHead;
        const std::string route =
            test.route_method == kRouteMethodHead ? "route HEAD \"/one\"" : "route \"/one\"";
        const std::string content_length_position =
            content_length_after_host ? "content_length_position: .afterHost, " : "";
        const std::string source =
            "upstream backend at \"127.0.0.1:9000\"\n" + route + R"rut( {
    return forward(backend, load_balance: .roundRobin,
        request_policy: { version: .http11, host: .upstream, connection: .omit,
            )rut" +
            content_length_position +
            R"rut(strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade] },
        response_policy: { version: .http11, framing: .contentLength,
            connection: .request, server: "source-test", date: .current,
            head_mode: .suppressBody, hide_headers: [] },
        failure_policy: { version: .http11, status: 502, reason: "Bad Gateway",
            content_type: "text/plain", server: "source-test", date: .current,
            connection: .request, head_mode: .suppressBody, body: b"bad" },
        timeout_failure_policy: { version: .http11, status: 504,
            reason: "Gateway Time-out", content_type: "text/plain", server: "source-test",
            date: .current, connection: .request, head_mode: .suppressBody, body: b"slow" },
        response_read_timeout: 5s)
}
)rut";
        ScopedPublicSource source_file;
        REQUIRE(source_file.write(source));
        LoadedProgram program;
        LoadError load_error;
        REQUIRE(load_rut_program(source_file.path, program, load_error));
        REQUIRE_EQ(program.config.route_count, 1u);
        REQUIRE_EQ(program.config.upstream_count, 1u);
        REQUIRE_EQ(program.config.policy_bundle_count, 1u);

        const RouteEntry& route_entry = program.config.routes[0];
        REQUIRE_EQ(route_entry.method, test.route_method);
        REQUIRE_EQ(route_entry.upstream_id, 0u);
        REQUIRE_EQ(route_entry.action, RouteAction::JitHandler);
        REQUIRE(route_entry.fn != nullptr);
        REQUIRE_EQ(program.config.upstreams[0].addr_count, 1u);
        CHECK_EQ(ntohl(program.config.upstreams[0].addrs[0].sin_addr.s_addr), 0x7F000001u);
        CHECK_EQ(ntohs(program.config.upstreams[0].addrs[0].sin_port), 9000u);
        REQUIRE_EQ(program.rir.module.functions[0].forward_preflight_mode,
                   ForwardPreflightMode::EagerDirect);
        REQUIRE_EQ(program.rir.module.functions[0].preflight_forward_policy_bundle_id, 1u);

        const auto& bundle = program.config.policy_bundles[0];
        REQUIRE_EQ(bundle.response_read_timeout_seconds, 5u);
        REQUIRE_EQ(bundle.response_buffering, ForwardResponseBufferingMode::None);
        REQUIRE(program.config.response_policy_id_is_valid(bundle.response_policy_id));
        REQUIRE(program.config.failure_policy_id_is_valid(bundle.failure_policy_id));
        REQUIRE(
            program.config.timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id));
        CHECK_EQ(program.config
                     .response_policies[::rut::test::checked_test_difference<int>(
                         bundle.response_policy_id, 1)]
                     .head_mode,
                 ResponsePolicyHeadMode::SuppressBody);
        CHECK_EQ(program.config
                     .failure_policies[::rut::test::checked_test_difference<int>(
                         bundle.failure_policy_id, 1)]
                     .head_mode,
                 FailurePolicyHeadMode::SuppressBody);
        CHECK_EQ(program.config
                     .failure_policies[::rut::test::checked_test_difference<int>(
                         bundle.timeout_failure_policy_id, 1)]
                     .head_mode,
                 FailurePolicyHeadMode::SuppressBody);

        i32 request_policy = -1;
        const auto& function = program.rir.module.functions[0];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> block; block < function.block_count;
             ++block) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
                 i < function.blocks[block.index()].inst_count;
                 ++i) {
                const auto& inst = function.blocks[block.index()].insts[i.index()];
                if (inst.op != rir::Opcode::RetForwardBundle || inst.operand_count < 2) continue;
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
                     j < function.blocks[block.index()].inst_count;
                     ++j) {
                    const auto& candidate = function.blocks[block.index()].insts[j.index()];
                    if (candidate.op == rir::Opcode::ConstI32 &&
                        candidate.result == inst.operand(1))
                        request_policy = candidate.imm.i32_val;
                }
            }
        }
        REQUIRE_EQ(request_policy, static_cast<i32>(test.request_policy_id));

#ifdef __linux__
        for (const u32 initial_body_len : {5u, 12u}) {
            ScopedPublicIoUringLoop guard;
            if (!guard.init()) {
                program.destroy();
                SKIP("io_uring unavailable");
            }
            auto* loop = guard.loop;
            PinnedConfigSlot active = PinnedConfigSlot::borrowed(&program.config);
            loop->config_ptr = &active;
            Connection* conn = loop->alloc_conn();
            REQUIRE(conn != nullptr);
            i32 downstream[2] = {-1, -1};
            REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, downstream), 0);
            conn->fd = downstream[0];
            REQUIRE_EQ(conn->recv_buf.write(kPrefix, sizeof(kPrefix) - 1u), sizeof(kPrefix) - 1u);
            REQUIRE_EQ(conn->recv_buf.write(kBody, initial_body_len), initial_body_len);
            const u32 free_top_before = loop->free_top;
            const u32 sq_tail_before = __atomic_load_n(loop->backend.sq_tail, __ATOMIC_ACQUIRE);
            const u32 backend_pending_before = loop->backend.pending;
            const auto restore_ring = [&]() {
                __atomic_store_n(loop->backend.sq_tail, sq_tail_before, __ATOMIC_RELEASE);
                loop->backend.pending = backend_pending_before;
            };
            on_header_received<IoUringEventLoop>(
                loop,
                *conn,
                {conn->id, static_cast<i32>(conn->recv_buf.len()), 0, 0, IoEventType::Recv, 1});
            REQUIRE_EQ(conn->response_read_deadline_profile,
                       ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead);
            REQUIRE_EQ(conn->response_read_deadline_upload.route_fn, route_entry.fn);
            REQUIRE_EQ(conn->request_policy_id, static_cast<u16>(test.request_policy_id));
            if (initial_body_len == 5u) {
                REQUIRE(conn->request_policy_body_pending);
                REQUIRE_EQ(conn->req_body_remaining, 7u);
                REQUIRE(conn->recv_armed);
                REQUIRE_EQ(conn->pending_ops, 1u);
                REQUIRE_EQ(conn->upstream_fd, -1);
                REQUIRE_EQ(conn->send_buf.len(), 0u);
                u8 byte = 0;
                errno = 0;
                CHECK_EQ(recv(downstream[1], &byte, 1, MSG_DONTWAIT), -1);
                CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
                REQUIRE_EQ(conn->recv_buf.write(kBody + initial_body_len, 7u), 7u);
                REQUIRE_EQ(loop->backend.pending,
                           test::checked_test_sum(backend_pending_before, 1u));
                restore_ring();
                loop->dispatch(make_recv_target_event(*conn, 7));
            }

            REQUIRE_FALSE(conn->request_policy_body_pending);
            REQUIRE_EQ(conn->req_body_remaining, 0u);
            REQUIRE(conn->request_body_fully_buffered);
            REQUIRE(conn->upstream_connect_armed);
            REQUIRE_EQ(conn->pending_ops, 1u);
            REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Validated);
            const char* rewritten_head =
                content_length_after_host ? kRewrittenHeadAfterHost : kRewrittenHead;
            const u32 rewritten_head_len =
                static_cast<u32>(content_length_after_host ? sizeof(kRewrittenHeadAfterHost) - 1u
                                                           : sizeof(kRewrittenHead) - 1u);
            REQUIRE_EQ(
                conn->recv_buf.len(),
                ::rut::test::checked_test_sum<unsigned long>(rewritten_head_len, sizeof(kBody)));
            CHECK_EQ(__builtin_memcmp(conn->recv_buf.data(), rewritten_head, rewritten_head_len),
                     0);
            CHECK_EQ(
                __builtin_memcmp(conn->recv_buf.data() + rewritten_head_len, kBody, sizeof(kBody)),
                0);
            REQUIRE_EQ(conn->response_read_deadline_upload.expected_upload_length,
                       conn->recv_buf.len());
            REQUIRE_EQ(conn->response_read_deadline_upload.request_policy_id,
                       static_cast<u16>(test.request_policy_id));

            const u32 episode = conn->upstream_episode;
            REQUIRE_EQ(loop->backend.pending, test::checked_test_sum(backend_pending_before, 1u));
            restore_ring();
            loop->dispatch(make_connect_event(*conn, 0, episode, 0));
            REQUIRE(conn->upstream_send_armed);
            REQUIRE_EQ(conn->pending_ops, 1u);
            REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Validated);
            const auto proof = conn->response_read_deadline_upload;
            const auto& send = loop->backend.upstream_send_state[conn->id];
            REQUIRE_EQ(send.remaining, proof.expected_upload_length);
            REQUIRE_EQ(send.upstream_episode, episode);
            CHECK_EQ(__builtin_memcmp(send.src.data(), conn->recv_buf.data(), send.remaining), 0);
            loop->backend.upstream_send_state[conn->id].offset = send.remaining;
            loop->backend.upstream_send_state[conn->id].remaining = 0;
            REQUIRE_EQ(loop->backend.pending, test::checked_test_sum(backend_pending_before, 1u));
            restore_ring();
            loop->dispatch(
                make_upstream_send_event(*conn, proof.expected_upload_length, episode, 0));
            REQUIRE(conn->request_upload_complete);
            REQUIRE_FALSE(conn->upstream_send_armed);
            REQUIRE(conn->upstream_recv_armed);
            REQUIRE_EQ(conn->response_read_deadline_state, ResponseReadDeadlineState::Armed);
            REQUIRE_EQ(conn->response_read_deadline_upload.upload_episode, episode);
            REQUIRE_EQ(conn->pending_ops, 1u);
            REQUIRE_EQ(
                loop->backend.pending,
                test::checked_test_sum(backend_pending_before, precise_fixed_upload ? 2u : 1u));
            if (precise_fixed_upload) {
                REQUIRE_EQ(conn->response_read_timer_phase, ResponseReadTimerPhase::Armed);
                REQUIRE(conn->response_read_timer_target_owned);
                REQUIRE_FALSE(conn->response_read_timer_cancel_owned);
                REQUIRE_EQ(conn->response_read_timer_deadline_generation,
                           conn->response_read_deadline_generation);
                REQUIRE_EQ(conn->response_read_timer_upstream_episode, episode);
                REQUIRE_EQ(conn->timer_node.next, &conn->timer_node);
                REQUIRE_EQ(conn->timer_node.prev, &conn->timer_node);
            } else {
                REQUIRE(conn->response_read_timer_owner_is_neutral());
                REQUIRE_NE(conn->timer_node.next, &conn->timer_node);
                REQUIRE_NE(conn->timer_node.prev, &conn->timer_node);
            }
            const u32 conn_id = conn->id;
            const u32 timer_generation = conn->response_read_timer_owner_generation;
            loop->close_conn(*conn);
            REQUIRE_EQ(conn->pending_ops, 2u);
            REQUIRE_EQ(conn->upstream_close_target_owned, kUpstreamOpRecv);
            REQUIRE_EQ(conn->upstream_close_cancel_owned, kUpstreamOpRecv);
            if (precise_fixed_upload) {
                REQUIRE_EQ(conn->response_read_timer_phase, ResponseReadTimerPhase::CancelPending);
                REQUIRE(conn->response_read_timer_target_owned);
                REQUIRE(conn->response_read_timer_cancel_owned);
            }
            restore_ring();
            loop->dispatch(make_upstream_recv_event(*conn, -ECANCELED, episode, 0));
            loop->dispatch(
                make_upstream_recv_event(*conn, -ECANCELED, episode, kUpstreamCloseCancelAux));
            REQUIRE_EQ(loop->conns[conn_id].pending_ops, 0u);
            if (precise_fixed_upload) {
                REQUIRE_EQ(loop->pending_free_count, 1u);
                REQUIRE_EQ(loop->free_top, free_top_before);
                IoEvent timer_target{};
                timer_target.conn_id = conn_id;
                timer_target.type = IoEventType::ResponseReadTimer;
                timer_target.result = -ECANCELED;
                timer_target.non_upstream_generation = timer_generation;
                loop->dispatch(timer_target);
                REQUIRE_EQ(loop->pending_free_count, 1u);
                REQUIRE_EQ(loop->free_top, free_top_before);
                IoEvent timer_cancel = timer_target;
                timer_cancel.result = 0;
                timer_cancel.non_upstream_generation =
                    timer_generation | kResponseReadTimerCancelBit;
                loop->dispatch(timer_cancel);
            }
            REQUIRE(loop->conns[conn_id].response_read_timer_owner_is_neutral());
            REQUIRE_EQ(loop->pending_free_count, 0u);
            REQUIRE_EQ(loop->free_top, test::checked_test_sum(free_top_before, 1u));
            close(downstream[1]);
        }
#endif
        program.destroy();
    }
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_guard_text_policies_reach_wire) {
    const auto path =
        write_file("/tmp/rut_ws_guard_text",
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   " guard message.text != \"a\" else { message.forward(\"one\\0\\u{20ac}\") }\n"
                   " guard message.text != \"b\" else { message.forward(\"\") }\n"
                   " guard message.text != \"c\" else { message.forward(\"third\") }\n"
                   " guard message.text != \"d\" else { message.forward(\"fourth\") }\n"
                   " message.forward(\"default\") } }\n");
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), *program, err));
    const auto& route = program->config.routes[0];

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

    RouteConfig cfg;
    auto id = cfg.add_upstream("b", 0x7f000001, 9999);
    REQUIRE(id.has_value());
    const char bad[] = {static_cast<char>(0xff)};
    for (Str text : {Str{bad, 1}, Str{nullptr, 1}, Str{"large", 5}}) {
        const WsTextRewrite rewrite{text};
        CHECK_FALSE(cfg.add_ws_terminate("/bad",
                                         0,
                                         id.value(),
                                         route.ws_frame_handler,
                                         4,
                                         1000,
                                         {},
                                         {},
                                         nullptr,
                                         0,
                                         &rewrite,
                                         1));
    }
    const WsTextRewrite invalid_recipes[] = {
        {{}, {}, {}, static_cast<WsTextSource>(255)},
        {{}, {}, {nullptr, 1}, WsTextSource::JsonString},
        {{}, {}, {"x", json::kMaxBytes + 1}, WsTextSource::JsonString},
        {{}, {}, {nullptr, 1}, WsTextSource::JsonNumberText},
        {{}, {}, {"x", json::kMaxBytes + 1}, WsTextSource::JsonNumberText},
        {{}, {}, {nullptr, 1}, WsTextSource::JsonStringify},
        {{}, {}, {"x", json::kMaxBytes + 1}, WsTextSource::JsonStringify},
        {{}, {}, {"x", 1}, WsTextSource::Literal},
        {{}, {}, {"x", 1}, WsTextSource::MessageText},
        {{"x", 1}, {}, {}, WsTextSource::MessageBytes},
        {{}, {"x", 1}, {}, WsTextSource::MessageBytes},
        {{}, {}, {"x", 1}, WsTextSource::MessageBytes},
    };
    for (const WsTextRewrite& rewrite : invalid_recipes) {
        CHECK_FALSE(cfg.add_ws_terminate("/bad",
                                         0,
                                         id.value(),
                                         route.ws_frame_handler,
                                         4,
                                         1000,
                                         {},
                                         {},
                                         nullptr,
                                         0,
                                         &rewrite,
                                         1));
    }
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, nullptr, 0, nullptr, 1));
    CHECK_FALSE(cfg.add_ws_terminate(
        "/bad", 0, id.value(), route.ws_frame_handler, 4, 1000, {}, {}, nullptr, 0, nullptr, 5));
    CHECK_EQ(cfg.route_count, 0u);
    program->destroy();
}

TEST(serve_loader, websocket_mixed_guard_text_and_close_policies) {
    const auto path =
        write_file("/tmp/rut_ws_guard_text_mixed",
                   "app.rut",
                   "upstream backend at \"127.0.0.1:9999\"\n"
                   "route GET \"/ws\" { return websocket(backend) { message in\n"
                   "guard !message.text.hasPrefix(\"a\") else { message.forward(\"first\") }\n"
                   "guard message.text != \"b\" else { message.close(1008, \"blocked\") }\n"
                   "guard message.text != \"aa\" else { message.forward(\"unreachable\") }\n"
                   "guard message.text != \"c\" else { message.forward() }\n"
                   "message.forward(\"default\") } }\n");
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    const auto& route = program.config.routes[0];
    REQUIRE_EQ(route.ws_forward_text_count, 2u);
    REQUIRE_EQ(route.ws_close_policy_count, 1u);
    const auto handler = route.ws_frame_handler;
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("aa"), 2, true) ==
          WsFrameAction::ForwardTextPolicy0);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("b"), 1, true) ==
          WsFrameAction::ClosePolicy0);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("c"), 1, true) ==
          WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Text, reinterpret_cast<const u8*>("d"), 1, true) ==
          WsFrameAction::ForwardText);
    program.destroy();
}

#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_general_expressions_share_http_helpers_and_own_code) {
    auto path = write_file("/tmp/rut_ws_general", "app.rut", test::ws_general_expressions::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    REQUIRE_EQ(program.config.route_count, 4u);
    const auto http = program.config.routes[0].fn;
    REQUIRE(http);
    for (const char* body : {"x", "xx", "xxxxx"}) {
        std::string request = "POST /http HTTP/1.1\r\nHost: test\r\nContent-Length: ";
        request += std::to_string(strlen(body));
        request += "\r\n\r\n";
        request += body;
        auto result = jit::HandlerResult::unpack(http(nullptr,
                                                      nullptr,
                                                      reinterpret_cast<const u8*>(request.data()),
                                                      static_cast<u32>(request.size()),
                                                      nullptr));
        CHECK_EQ(result.status_code, strlen(body) == 2 ? 403u : 200u);
    }
    const auto handler = program.config.routes[1].ws_frame_handler;
    const auto guards = program.config.routes[2].ws_frame_handler;
    REQUIRE(handler);
    REQUIRE(guards);
    const auto optional = program.config.routes[3].ws_frame_handler;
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
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_general_branches_grow_ir_maps_without_route_slots) {
    std::string source = "upstream backend at \"127.0.0.1:9999\"\nroute GET \"/ws\" { ";
    source += "return websocket(backend) { msg in guard msg.len + 0 == 1 && (";
    for (const auto i : ::safecpp::checked_index_range<40>::constant<40>()) {
        if (i.to<unsigned>() != 0) source += " || ";
        source += "msg.fromClient";
    }
    source += ") else { msg.drop() } msg.forward() } }";
    auto path = write_file("/tmp/rut_ws_branch_growth", "app.rut", source.c_str());
    auto storage = rut::make_mapped<LoadedProgram>();
    REQUIRE(storage);
    auto& program = *storage;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(program.config.route_count, 1u);
    REQUIRE(program.rir.module.func_count == 1u);
    auto handler = program.config.routes[0].ws_frame_handler;
    REQUIRE(handler);
    const u8 byte = 42;
    CHECK(handler(nullptr, WsOpcode::Binary, &byte, 1, true) == WsFrameAction::Forward);
    CHECK(handler(nullptr, WsOpcode::Binary, &byte, 1, false) == WsFrameAction::Drop);
    CHECK(handler(nullptr, WsOpcode::Binary, nullptr, 0, true) == WsFrameAction::Drop);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_eager_bindings_survive_source_removal_and_pool_exhaustion) {
    auto path =
        write_file("/tmp/rut_ws_eager_bindings", "app.rut", test::ws_eager_bindings::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_eager_bindings::check(program.config, _tc);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_dynamic_outputs_survive_source_removal_and_pool_exhaustion) {
    auto path =
        write_file("/tmp/rut_ws_dynamic_output", "app.rut", test::ws_dynamic_output::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_dynamic_output::check(program.config, _tc);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_hash_bindings_evaluate_once_and_handle_pool_exhaustion) {
    auto path = write_file("/tmp/rut_ws_hash_output", "app.rut", test::ws_hash_output::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_hash_output::check(program.config, _tc);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_general_json_values_survive_source_removal_and_pool_exhaustion) {
    auto path = write_file("/tmp/rut_ws_general_json", "app.rut", test::ws_general_json::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_general_json::check(program.config, _tc);
    program.destroy();
}

TEST(serve_loader, websocket_general_regex_uses_shared_values_after_source_removal) {
    auto path = write_file("/tmp/rut_ws_general_regex", "app.rut", test::ws_general_regex::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_general_regex::check(program.config, _tc);
    program.destroy();
}

TEST(serve_loader, websocket_helpers_and_arguments_evaluate_reached_producers_once) {
    auto path =
        write_file("/tmp/rut_ws_helper_lexical", "app.rut", test::ws_helper_lexical::kSource);
    LoadedProgram program;
    LoadError err;
    REQUIRE(load_rut_program(path.c_str(), program, err));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_helper_lexical::check(program.config, _tc);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_nominal_matches_keep_owned_outputs_and_single_subject_evaluation) {
    auto path = write_file("/tmp/rut_ws_nominal_match", "app.rut", test::ws_nominal_match::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_nominal_match::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_nominal_match_selector_is_not_elided_or_repeated) {
    auto path =
        write_file("/tmp/rut_ws_nominal_selector", "app.rut", test::ws_nominal_selector::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_nominal_selector::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_error_values_bind_once_and_recover_after_source_removal) {
    auto path = write_file("/tmp/rut_ws_error_values", "app.rut", test::ws_error_values::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_error_values::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_error_guard_match_preserves_named_cases_and_single_evaluation) {
    auto path =
        write_file("/tmp/rut_ws_error_guard_match", "app.rut", test::ws_error_guard_match::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_error_guard_match::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_error_scalar_bindings_keep_false_zero_and_absence_distinct) {
    auto path = write_file("/tmp/rut_ws_error_scalars", "app.rut", test::ws_error_scalars::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_error_scalars::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_connection_context_keeps_owned_metadata_and_helper_types) {
    const auto path = write_file(
        "/tmp/rut_ws_connection_context", "app.rut", test::ws_connection_context::kSource);
    LoadedProgram program;
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), program, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    test::ws_connection_context::check(_tc, program.config);
    program.destroy();
}
#endif

#if RUT_ENABLE_WEBSOCKET
TEST(serve_loader, websocket_cache_effects_keep_identity_and_clock_across_messages) {
    const auto path =
        write_file("/tmp/rut_ws_cache_context", "app.rut", test::ws_cache_context::kSource);
    auto program = rut::make_mapped<LoadedProgram>();
    LoadError error;
    REQUIRE(load_rut_program(path.c_str(), *program, error));
    activate_rut_program(*program);
    const auto changed_path = write_file(
        "/tmp/rut_ws_cache_context", "changed.rut", test::ws_cache_context::kReorderedSource);
    auto changed = rut::make_mapped<LoadedProgram>();
    REQUIRE(load_rut_program(changed_path.c_str(), *changed, error));
    REQUIRE_EQ(unlink(path.c_str()), 0);
    REQUIRE_EQ(unlink(changed_path.c_str()), 0);
    test::ws_cache_context::check(
        _tc, program->config, changed->config, [&]() { activate_rut_program(*changed); });
    changed->destroy();
    program->destroy();
}
#endif

TEST(serve_loader, unresolved_dns_is_rejected_by_in_process_source_loader) {
    const std::string path =
        write_file("/tmp/rut_serve_loader_unresolved_dns",
                   "app.rut",
                   "upstream api { host: \"service.test\" port: 8080 }\n"
                   "route GET \"/\" { return forward(api, load_balance: .roundRobin) }\n");
    LoadedProgram program;
    LoadError err;
    CHECK_FALSE(load_rut_program(path.c_str(), program, err));
    program.destroy();
    CHECK_FALSE(load_rut_program(path.c_str(), program, err, jit::OptLevel::O0, ~u64{0}, true));
    program.destroy();
}

TEST(serve_loader, routes_only_reports_profile_rejection_before_analysis) {
    const char* rejected[] = {
        "import \"missing-profile-test.rut\"\n",
        "import Crypto\n",
        "listen :8080\nroute GET \"/\" { return 204 }\n",
        "accessLog { path: \"/tmp/rut.log\", format: downstreamRequestBytes, publication: live }\n",
        "upstream backend at \"example.invalid:80\"\nroute GET \"/\" { return 204 }\n",
        "timer tick { return 204 }\n",
        "let buckets = Cache<IP, i64>(capacity: 128)\n",
        "@rateLimit(limit: 10, window: 1m)\nroute GET \"/\" { return 204 }\n",
        "route GET \"/\" { let x = 1\n return 204 }\n",
        "route GET \"/\" { return workload(bytes: 2) }\n",
        "route GET \"/\" { return response(200, body: local) }\n",
        R"rut(route GET "/old" { return redirect({scheme: .http, authority: .static,
          static_authority: "redirect.example", port: .omit, path: .static,
          query: .discard, date: .current, connection: .close,
          header_order: .connectionThenLocation, status: 302,
          reason: "Moved Temporarily", server: "wire-test", content_type: "text/html",
          target_path: "/new", body: b"fixed-302"}) })rut",
        "route GET \"/\" { return response(200, headers: {\"X-Test\": \"a\"}) }\n",
    };
    for (const char* source : rejected) {
        const auto path = write_file("/tmp/rut_routes_only_profile", "app.rut", source);
        LoadedProgram program;
        LoadError error;
        CHECK_FALSE(load_rut_program(
            path.c_str(), program, error, jit::OptLevel::O0, ~u64{0}, false, false, true));
        CHECK(error.routes_only_rejected);
        CHECK_FALSE(error.has_diag);
        program.destroy();
    }
}

TEST(serve_loader, routes_only_bounds_source_before_mapping) {
    static char oversized[65538];
    memset(oversized, ' ', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = '\0';
    const char* sources[] = {"", oversized};
    for (const char* source : sources) {
        const auto path = write_file("/tmp/rut_routes_only_size", "app.rut", source);
        LoadedProgram program;
        LoadError error;
        CHECK_FALSE(load_rut_program(
            path.c_str(), program, error, jit::OptLevel::O0, ~u64{0}, false, false, true));
        CHECK(error.routes_only_rejected);
        CHECK(program.src_map == nullptr);
        program.destroy();
    }
}
