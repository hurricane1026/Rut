// Real HTTP shard adoption while an old TLS JWKS refresh is in flight.
#include "es256_fixture.h"
#include "format_precision.h"
#include "rs256_fixture.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/shard.h"
#include "rut/runtime/tls.h"
#ifdef __linux__
#include "rut/runtime/iouring_event_loop.h"
#endif
#include "test.h"
#include "test_helpers.h"
#include <atomic>

#include <fcntl.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace rut;
using HandlerByteCount = u32;  // RUT_32BIT: ABI HandlerFn request length and send_all argument.

struct ReloadOrigin {
    TlsServerContext* context = nullptr;
    int listener = -1;
    pthread_t thread{};
    bool started = false;
    i64 hold_request = 0;
    std::atomic<bool> stopping{false};
    std::atomic<bool> release{false};
    std::atomic<bool> disconnected{false};
    std::atomic<bool> control_error{false};
    std::atomic<bool> holding{false};
    std::atomic<i64> requests{0};
    std::atomic<bool> extra_waiting{false};
    char response[8192]{};
    int response_length = 0;

    bool init(Str jwks, i64 hold) {
        hold_request = hold;
        range_int<0, 8193> body_length;
        if (!body_length.try_set(jwks.len.value())) return false;
        const intmax_t printed_length = body_length.value();
        const int header = snprintf(response,
                                    sizeof(response),
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                    "Content-Length: %jd\r\n\r\n",
                                    printed_length);
        range_int<0, 8193> header_length;
        if (header <= 0 || !header_length.try_set(header) ||
            body_length.value() > 8192 - header_length.value() ||
            !(header_length + body_length).to(&response_length))
            return false;
        memcpy(response + header_length.index(), jwks.ptr, body_length.to_u64());
        auto tls = create_tls_server_context(RUT_TESTDATA_DIR "/localhost_cert.pem",
                                             RUT_TESTDATA_DIR "/localhost_key.pem");
        if (!tls) return false;
        context = tls.value();
        auto result = create_listen_socket(0);
        if (!result) return false;
        listener = result.value();
        started = pthread_create(&thread, nullptr, run, this) == 0;
        return started;
    }
    u16 port() const { return get_port(listener); }
    static void* run(void* raw) {
        auto& self = *reinterpret_cast<ReloadOrigin*>(raw);
        while (!self.stopping.load(std::memory_order_acquire)) {
            pollfd ready{self.listener, POLLIN, 0};
            if (poll(&ready, 1, 10) <= 0) continue;
            const int fd = accept(self.listener, nullptr, nullptr);
            if (fd < 0) continue;
            timeval timeout{2, 0};
            if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
                self.control_error.store(true, std::memory_order_release);
                close(fd);
                continue;
            }
            auto session = create_tls_server_ssl(self.context, fd);
            SSL* ssl = session ? session.value() : nullptr;
            if (ssl && SSL_accept(ssl) == 1) {
                constexpr i64 kLast = 2047;
                char request[kLast + 1]{};
                i64 used = 0;
                while (used < kLast) {
                    range_int<0, 2048> remaining;
                    if (!remaining.try_set(kLast - used)) break;
                    const int room = remaining.to<int>();
                    const int count = SSL_read(ssl, request + used, room);
                    if (count <= 0 || count > room) break;
                    used += count;
                    request[used] = 0;
                    if (strstr(request, "\r\n\r\n")) break;
                }
                if (strstr(request, "GET /keys ")) {
                    const i64 number = self.requests.fetch_add(1, std::memory_order_acq_rel) + 1;
                    if (number == self.hold_request) {
                        const int flags = fcntl(fd, F_GETFL, 0);
                        const bool nonblocking =
                            flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
                        if (!nonblocking) self.control_error.store(true, std::memory_order_release);
                        if (nonblocking) self.holding.store(true, std::memory_order_release);
                        while (nonblocking && !self.stopping.load(std::memory_order_acquire) &&
                               !self.release.load(std::memory_order_acquire)) {
                            char byte;
                            const int count = SSL_read(ssl, &byte, 1);
                            if (count <= 0) {
                                const int error = SSL_get_error(ssl, count);
                                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
                                    self.disconnected.store(true, std::memory_order_release);
                                    break;
                                }
                            }
                            pollfd waiting{self.listener, POLLIN, 0};
                            if (poll(&waiting, 1, 0) > 0)
                                self.extra_waiting.store(true, std::memory_order_release);
                            usleep(1000);
                        }
                        self.holding.store(false, std::memory_order_release);
                        if (flags >= 0) fcntl(fd, F_SETFL, flags);
                    }
                    if (!self.disconnected.load(std::memory_order_acquire) &&
                        !self.stopping.load(std::memory_order_acquire)) {
                        i64 sent = 0;
                        while (sent < self.response_length) {
                            range_int<0, 8193> remaining;
                            if (!remaining.try_set(self.response_length - sent)) break;
                            const int room = remaining.to<int>();
                            const int count = SSL_write(ssl, self.response + sent, room);
                            if (count <= 0 || count > room) break;
                            sent += count;
                        }
                    }
                }
            }
            destroy_tls_server_ssl(ssl);
            close(fd);
        }
        return nullptr;
    }
    ~ReloadOrigin() {
        stopping.store(true, std::memory_order_release);
        if (started) pthread_join(thread, nullptr);
        if (listener >= 0) close(listener);
        destroy_tls_server_context(context);
    }
};

template <typename Fixture>
Str jwks_from(Fixture& fixture, json::Document& document) {
    if (!document.parse(fixture.policy)) return {};
    const i64 node = document.pointer(lit_str("/jwks"));
    return node == json::kNone ? Str{} : document.raw(node);
}

template <typename Policies>
struct HandlerState {
    Policies* old_owner = nullptr;
    Policies* new_owner = nullptr;
    Str old_policy{}, new_policy{}, old_token{}, new_token{}, unknown_token{};
};
template <typename Policies>
HandlerState<Policies>* handler_state = nullptr;

template <typename Policies, bool New>
u64 verify_handler(void*, jit::HandlerCtx*, const u8* request, HandlerByteCount length, void*) {
    auto& state = *handler_state<Policies>;
    const bool old = length >= 9 && memcmp(request, "GET /old ", 9) == 0;
    const bool unknown = length >= 13 && memcmp(request, "GET /unknown ", 13) == 0;
    const Str token = old ? state.old_token : (unknown ? state.unknown_token : state.new_token);
    auto* owner = New ? state.new_owner : state.old_owner;
    const Str policy = New ? state.new_policy : state.old_policy;
    json::Document document;
    char payload[8192];
    i64 payload_length = 0;
    const bool ok = owner->verify(
        0, policy, document, token, 2000000000, payload, sizeof(payload), &payload_length);
    return jit::HandlerResult::make_status(ok ? 200 : 401).pack();
}

struct OpenFds {
    int fds[8]{-1, -1, -1, -1, -1, -1, -1, -1};
    ~OpenFds() {
        for (int fd : fds)
            if (fd >= 0) close(fd);
    }
};

int response_status(int fd) {
    char response[1024]{};
    const auto count = recv_timeout(fd, response, sizeof(response) - 1, 3000);
    int status = 0;
    if (count <= 0 || sscanf(response, "HTTP/%*s %d", &status) != 1) return -1;
    return status;
}

int http_status(u16 port, const char* path) {
    int fd = connect_to(port);
    if (fd < 0) return -1;
    char request[256];
    const int size = snprintf(
        request, sizeof(request), "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path);
    HandlerByteCount length = 0;
    const bool sent = size > 0 && range_int{size}.to(&length) && length < sizeof(request) &&
                      send_all(fd, request, length);
    const auto status = sent ? response_status(fd) : -1;
    close(fd);
    return status;
}

template <typename Loop>
struct RunningShard {
    Shard<Loop> shard;
    int listener = -1;
    bool initialized = false;
    ~RunningShard() {
        if (initialized) {
            shard.stop();
            shard.join();
            shard.shutdown();
        }
        if (listener >= 0) close(listener);
    }
};

bool configure(RouteConfig& before,
               RouteConfig& after,
               Rs256Policies& old_owner,
               Rs256Policies& new_owner,
               Str old_policy,
               Str new_policy) {
    before.rs256 = &old_owner;
    after.rs256 = &new_owner;
    return before.add_rs256_configuration(old_policy) && after.add_rs256_configuration(new_policy);
}
bool configure(RouteConfig& before,
               RouteConfig& after,
               Es256Policies& old_owner,
               Es256Policies& new_owner,
               Str old_policy,
               Str new_policy) {
    before.es256 = &old_owner;
    after.es256 = &new_owner;
    return before.add_es256_configuration(old_policy) && after.add_es256_configuration(new_policy);
}

template <typename Fixture, typename Policies, typename Loop>
void exercise_reload(rut::test::TestCase* _tc, bool may_skip) {
    Fixture old_key, new_key;
    REQUIRE(old_key.init());
    REQUIRE(new_key.init());
    json::Document document;
    const Str old_jwks = jwks_from(old_key, document);
    const Str new_jwks = jwks_from(new_key, document);
    REQUIRE(old_jwks.len.value() > 0 && new_jwks.len.value() > 0);
    ReloadOrigin old_origin, new_origin;
    REQUIRE(old_origin.init(old_jwks, 2));
    REQUIRE(new_origin.init(new_jwks, 1));
    char old_config[8192], new_config[8192];
    auto config = [](Fixture& key, u16 port, char* out, size_t capacity) -> Str {
        const int size = snprintf(out,
                                  capacity,
                                  "%.*s,\"remoteJwks\":{\"address\":\"127.0.0.1\",\"port\":%u,"
                                  "\"serverName\":\"localhost\",\"ca\":\"%s\",\"path\":\"/keys\","
                                  "\"refreshSeconds\":1,\"maxAgeSeconds\":30,\"timeoutSeconds\":10,"
                                  "\"admitNewKids\":true}}",
                                  test::format_precision(key.policy.len.value() - 1),
                                  key.policy.ptr,
                                  port,
                                  RUT_TESTDATA_DIR "/localhost_cert.pem");
        Str value;
        range_int<0, 8193> bound;
        if (size <= 0 || !bound.try_set(capacity) || !Str::try_make(out, size, &value) ||
            value.len.value() >= bound.value())
            return {};
        return value;
    };
    const Str old_policy = config(old_key, old_origin.port(), old_config, sizeof(old_config));
    const Str new_policy = config(new_key, new_origin.port(), new_config, sizeof(new_config));
    REQUIRE(old_policy.len.value() && new_policy.len.value());
    Policies old_owner, new_owner;
    REQUIRE(old_owner.load(&old_policy, 1));
    REQUIRE(new_owner.load(&new_policy, 1));
    char old_token[4096], new_token[4096], unknown_token[4096];
    HandlerState<Policies> state;
    state.old_owner = &old_owner;
    state.new_owner = &new_owner;
    state.old_policy = old_policy;
    state.new_policy = new_policy;
    state.old_token = old_key.sign(Fixture::header, Fixture::claims, old_token);
    state.new_token = new_key.sign(Fixture::header, Fixture::claims, new_token);
    state.unknown_token =
        old_key.sign(Fixture::unapproved_access_header, Fixture::claims, unknown_token);
    REQUIRE(state.old_token.len.value() && state.new_token.len.value() &&
            state.unknown_token.len.value());
    handler_state<Policies> = &state;
    MappedArray<RouteConfig> before_storage, after_storage;
    REQUIRE(before_storage.init(1));
    REQUIRE(after_storage.init(1));
    auto* before = before_storage.data();
    auto* after = after_storage.data();
    REQUIRE(configure(*before, *after, old_owner, new_owner, old_policy, new_policy));
    REQUIRE(before->add_static("/generation", kRouteMethodGet, 200));
    REQUIRE(after->add_static("/generation", kRouteMethodGet, 204));
    const char* paths[] = {"/old", "/new", "/unknown"};
    for (const char* path : paths) {
        REQUIRE(before->add_jit_handler(path, 'G', &verify_handler<Policies, false>));
        REQUIRE(after->add_jit_handler(path, 'G', &verify_handler<Policies, true>));
    }
    RunningShard<Loop> running;
    auto listen = create_listen_socket(0);
    REQUIRE(listen);
    running.listener = listen.value();
    auto initialized = running.shard.init(0, running.listener, 0, 128);
    if (!initialized && may_skip && initialized.error().source == Error::Source::IoUring &&
        (initialized.error().code == ENOSYS || initialized.error().code == EPERM ||
         initialized.error().code == EACCES || initialized.error().code == EOPNOTSUPP ||
         running.shard.init_failure_detail() ==
             IoUringInitFailureDetail::QueueSetupFeatureFlagsUnsupported))
        SKIP("io_uring unavailable");
    REQUIRE(initialized);
    running.initialized = true;
    REQUIRE(running.shard.reload_config(before, 1));
    REQUIRE(running.shard.spawn());
    const u16 port = get_port(running.listener);
    bool first_ready = false;
    for (i64 i = 0; i < 500 && !first_ready; ++i) {
        first_ready = http_status(port, "/old") == 200;
        if (!first_ready) usleep(10000);
    }
    REQUIRE(first_ready);
    CHECK_EQ(http_status(port, "/new"), 401);
    for (i64 i = 0; i < 500 && old_origin.requests.load(std::memory_order_acquire) < 2; ++i)
        usleep(10000);
    REQUIRE_EQ(old_origin.requests.load(std::memory_order_acquire), 2);
    for (i64 i = 0; i < 500 && !old_origin.holding.load(std::memory_order_acquire); ++i)
        usleep(10000);
    REQUIRE(old_origin.holding.load(std::memory_order_acquire));
    // Multiple simultaneous unknown-kid HTTP requests run on the real shard
    // while its scheduled refresh is held at the first endpoint.
    OpenFds clients;
    constexpr char kUnknown[] = "GET /unknown HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    for (i64 i = 0; i < 8; ++i) {
        clients.fds[i] = connect_to(port);
        REQUIRE(clients.fds[i] >= 0);
        REQUIRE(send_all(clients.fds[i], kUnknown, sizeof(kUnknown) - 1));
    }
    for (i64 i = 0; i < 8; ++i) {
        CHECK_EQ(response_status(clients.fds[i]), 401);
        close(clients.fds[i]);
        clients.fds[i] = -1;
    }
    usleep(50000);  // Give the held origin time to detect any queued connection.
    CHECK_EQ(old_origin.requests.load(std::memory_order_acquire), 2);
    CHECK_FALSE(old_origin.extra_waiting.load(std::memory_order_acquire));
    REQUIRE(running.shard.reload_config(after, 1));
    bool adopted = false;
    for (i64 i = 0; i < 500 && !adopted; ++i) {
        adopted = http_status(port, "/generation") == 204;
        if (!adopted) usleep(10000);
    }
    REQUIRE(adopted);
    for (i64 i = 0; i < 500 && !old_origin.disconnected.load(std::memory_order_acquire); ++i)
        usleep(10000);
    REQUIRE(old_origin.disconnected.load(std::memory_order_acquire));
    CHECK_FALSE(old_origin.control_error.load(std::memory_order_acquire));
    for (i64 i = 0; i < 500 && new_origin.requests.load(std::memory_order_acquire) < 1; ++i)
        usleep(10000);
    REQUIRE_EQ(new_origin.requests.load(std::memory_order_acquire), 1);
    for (i64 i = 0; i < 500 && !new_origin.holding.load(std::memory_order_acquire); ++i)
        usleep(10000);
    REQUIRE(new_origin.holding.load(std::memory_order_acquire));
    CHECK_FALSE(new_origin.control_error.load(std::memory_order_acquire));
    CHECK_EQ(http_status(port, "/new"), 401);  // New remote generation starts cold.
    CHECK_EQ(http_status(port, "/old"), 401);
    new_origin.release.store(true, std::memory_order_release);
    bool new_ready = false;
    for (i64 i = 0; i < 500 && !new_ready; ++i) {
        new_ready = http_status(port, "/new") == 200;
        if (!new_ready) usleep(10000);
    }
    REQUIRE(new_ready);
    CHECK_EQ(http_status(port, "/old"), 401);
    CHECK_EQ(http_status(port, "/unknown"), 401);
    // Join the shard before reclaiming the old generation. Receiving a reply
    // does not itself prove that the server has completed all close callbacks.
    // This establishes shutdown quiescence, not a general online RCU proof.
    running.shard.stop();
    running.shard.join();
    old_owner.destroy();
    before_storage.destroy();
    i64 payload_length = 0;
    char payload[8192];
    CHECK(new_owner.verify(0,
                           new_policy,
                           document,
                           state.new_token,
                           2000000000,
                           payload,
                           sizeof(payload),
                           &payload_length));
}
}  // namespace

TEST(shard_control, rs256_remote_reload_running_epoll) {
    exercise_reload<test::Rs256Fixture, Rs256Policies, RealLoop>(_tc, false);
}
TEST(shard_control, es256_remote_reload_running_epoll) {
    exercise_reload<test::Es256Fixture, Es256Policies, RealLoop>(_tc, false);
}
#ifdef __linux__
TEST(shard_control, rs256_remote_reload_running_iouring) {
    exercise_reload<test::Rs256Fixture, Rs256Policies, IoUringEventLoop>(_tc, true);
}
TEST(shard_control, es256_remote_reload_running_iouring) {
    exercise_reload<test::Es256Fixture, Es256Policies, IoUringEventLoop>(_tc, true);
}
#endif
