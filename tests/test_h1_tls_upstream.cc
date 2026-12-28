#include "iouring_storage_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/iouring_event_loop.h"
#include "rut/runtime/shard.h"
#include "test_buffer.h"
#include "test_helpers.h"
#include <new>

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {
struct Origin {
    SSL_CTX* context = nullptr;
    i32 fd = -1;
    u16 port = 0;
    pthread_t thread{};
    bool started = false;
    bool mtls = false;
    bool stall = false;
    bool hold_after_response = false;
    bool reject_early = false;
    u32 stopping = 0;
    u32 requests = 0;
    u32 uploaded = 0;
    u32 headers = 0;
    u32 response_started = 0;
    u32 body_size = 256 * 1024;
    char request[1024]{};
    bool start() {
        context = SSL_CTX_new(TLS_server_method());
        if (!context ||
            SSL_CTX_use_certificate_chain_file(context, RUT_TLS_FIXTURES "/localhost_cert.pem") !=
                1 ||
            SSL_CTX_use_PrivateKey_file(
                context, RUT_TLS_FIXTURES "/localhost_key.pem", SSL_FILETYPE_PEM) != 1)
            return false;
        if (mtls) {
            if (SSL_CTX_load_verify_locations(
                    context, RUT_TLS_FIXTURES "/localhost_cert.pem", nullptr) != 1)
                return false;
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        }
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (fd < 0 || bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(fd, 8) != 0)
            return false;
        socklen_t n = sizeof(addr);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &n) != 0) return false;
        port = ntohs(addr.sin_port);
        started = pthread_create(&thread, nullptr, run, this) == 0;
        return started;
    }
    static void* run(void* arg) {
        auto& s = *static_cast<Origin*>(arg);
        while (!__atomic_load_n(&s.stopping, __ATOMIC_ACQUIRE)) {
            pollfd event{s.fd, POLLIN, 0};
            if (poll(&event, 1, 20) <= 0) continue;
            const i32 client = accept(s.fd, nullptr, nullptr);
            if (client < 0) continue;
            timeval timeout{2, 0};
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            SSL* ssl = SSL_new(s.context);
            if (ssl && SSL_set_fd(ssl, client) == 1 && SSL_accept(ssl) == 1) {
                u32 used = 0;
                while (used < sizeof(s.request) - 1) {
                    const auto n =
                        SSL_read(ssl,
                                 s.request + used,
                                 test::checked_test_difference<int>(sizeof(s.request) - 1, used));
                    if (n <= 0) break;
                    test::add_test_count(used, n);
                    s.request[used] = 0;
                    if (strstr(s.request, "\r\n\r\n")) break;
                }
                if (const char* end = strstr(s.request, "\r\n\r\n")) {
                    __atomic_fetch_add(&s.headers, 1u, __ATOMIC_RELEASE);
                    if (s.reject_early) {
                        static constexpr char kRejected[] =
                            "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n"
                            "Connection: close\r\n\r\n";
                        __atomic_fetch_add(&s.requests, 1u, __ATOMIC_RELEASE);
                        if (SSL_write(ssl, kRejected, sizeof(kRejected) - 1) > 0)
                            (void)SSL_shutdown(ssl);
                        if (ssl) SSL_free(ssl);
                        close(client);
                        continue;
                    }
                    if (const char* length = strstr(s.request, "Content-Length: ")) {
                        u32 expected = 0;
                        for (length += 16; *length >= '0' && *length <= '9'; ++length)
                            expected = test::checked_test_sum(
                                test::checked_test_product(expected, 10),
                                test::checked_test_difference<u8>(*length, '0'));
                        auto received = test::checked_test_difference<size_t>(
                            used, test::checked_test_byte_distance<size_t>(end + 4, s.request));
                        char input[4096];
                        while (received < expected) {
                            const i32 n = SSL_read(ssl, input, sizeof(input));
                            if (n <= 0) break;
                            test::add_test_count(received, n);
                        }
                        __atomic_store_n(&s.uploaded, received, __ATOMIC_RELEASE);
                    }
                    __atomic_fetch_add(&s.requests, 1u, __ATOMIC_RELEASE);
                    if (!s.stall) {
                        char header[128];
                        const i32 length = snprintf(header,
                                                    sizeof(header),
                                                    "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n"
                                                    "Connection: %s\r\n\r\n",
                                                    s.body_size,
                                                    s.hold_after_response ? "keep-alive" : "close");
                        if (SSL_write(ssl, header, length) > 0) {
                            char body[16384];
                            memset(body, 'x', sizeof(body));
                            for (range_int<0, __int128_t{UINT32_MAX} + 1> offset;
                                 offset < s.body_size;) {
                                const size_t n =
                                    test::checked_test_difference(
                                        s.body_size, offset.to<unsigned>()) < sizeof(body)
                                        ? test::checked_test_difference(s.body_size,
                                                                        offset.to<unsigned>())
                                        : sizeof(body);
                                const i32 written = SSL_write(ssl, body, static_cast<int>(n));
                                if (written <= 0) break;
                                if (!offset.try_set(test::checked_test_sum<unsigned>(
                                        offset.to<unsigned>(), written)))
                                    test::test_arithmetic_failure();
                                __atomic_store_n(&s.response_started, 1u, __ATOMIC_RELEASE);
                            }
                            if (s.hold_after_response) {
                                while (!__atomic_load_n(&s.stopping, __ATOMIC_ACQUIRE))
                                    usleep(1000);
                            } else {
                                (void)SSL_shutdown(ssl);
                            }
                        }
                    } else {
                        while (!__atomic_load_n(&s.stopping, __ATOMIC_ACQUIRE)) {
                            pollfd wait{client, POLLIN, 0};
                            if (poll(&wait, 1, 20) > 0) break;
                        }
                    }
                }
            }
            if (ssl) SSL_free(ssl);
            close(client);
        }
        return nullptr;
    }
    ~Origin() {
        __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
        if (started) pthread_join(thread, nullptr);
        if (fd >= 0) close(fd);
        if (context) SSL_CTX_free(context);
    }
};

u32 g_h1_tls_plaintext_len = 0;
u8 g_h1_tls_plaintext[256]{};

void h1_tls_plaintext_probe(void*, Connection& owner, IoEvent ev) {
    g_h1_tls_plaintext_len = ev.result > 0 ? static_cast<u32>(ev.result) : 0;
    const u32 n = owner.upstream_recv_buf.len() < sizeof(g_h1_tls_plaintext)
                      ? owner.upstream_recv_buf.len()
                      : sizeof(g_h1_tls_plaintext);
    if (n) memcpy(g_h1_tls_plaintext, owner.upstream_recv_buf.data(), n);
    owner.on_upstream_recv = nullptr;
}

bool g_h1_tls_close_send_failed = false;
bool g_h1_tls_close_response_preserved = false;
bool g_h1_tls_close_local_failure = false;
void h1_tls_close_send_probe(void*, Connection& owner, IoEvent ev) {
    static constexpr char kExpected[] = "HTTP/1.1 413 Payload Too Large\r\n\r\n";
    g_h1_tls_close_send_failed = ev.type == IoEventType::UpstreamSend && ev.result < 0;
    g_h1_tls_close_response_preserved =
        owner.upstream_recv_buf.len() == sizeof(kExpected) - 1 &&
        memcmp(owner.upstream_recv_buf.data(), kExpected, sizeof(kExpected) - 1) == 0;
    g_h1_tls_close_local_failure = ev.aux == kLocalSubmitFailureAux;
    owner.on_upstream_send = nullptr;
}

bool finish_memory_tls_handshake(TlsEngine& engine, SSL* client) {
    u8 client_to_server[16384];
    u8 server_to_client[16384];
    bool client_done = false;
    for (::safecpp::range_int<0, 65> attempt;
         attempt < 64 && !(client_done && engine.handshake_done);
         ++attempt) {
        if (!client_done) {
            const int rc = SSL_do_handshake(client);
            if (rc == 1) {
                client_done = true;
            } else {
                const int error = SSL_get_error(client, rc);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) return false;
            }
        }
        int client_len = BIO_read(SSL_get_wbio(client), client_to_server, sizeof(client_to_server));
        if (client_len < 0) client_len = 0;
        tls_engine_set_input(engine, client_to_server, static_cast<u32>(client_len));
        tls_engine_set_output(engine, server_to_client, sizeof(server_to_client));
        if (tls_engine_handshake(engine) == TlsOp::Error) return false;
        const i64 server_len = tls_engine_output_len(engine);
        if (server_len > 0 &&
            BIO_write(SSL_get_rbio(client), server_to_client, static_cast<int>(server_len)) !=
                static_cast<int>(server_len))
            return false;
    }
    return client_done && engine.handshake_done;
}

u16 socket_port(i32 fd) {
    sockaddr_in addr{};
    socklen_t n = sizeof(addr);
    return getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &n) == 0 ? ntohs(addr.sin_port) : 0;
}

template <typename Loop>
void exercise(rut::test::TestCase* _tc,
              bool bad_name = false,
              bool mtls = false,
              bool downstream_tls = false,
              bool cancel = false,
              u32 upload = 0,
              bool invalid_ca = false,
              bool response_timeout = false,
              bool hold_after_response = false,
              bool slow_client = false,
              bool reject_early = false,
              bool tls_reuse = false) {
    signal(SIGPIPE, SIG_IGN);
    Origin origin;
    origin.mtls = mtls;
    origin.stall = cancel || response_timeout;
    origin.hold_after_response = hold_after_response;
    origin.reject_early = reject_early;
    if (hold_after_response) origin.body_size = 16384;
    if (slow_client) origin.body_size = 2 * 1024 * 1024;
    REQUIRE(origin.start());
    auto shard = make_mapped<Shard<Loop>>();
    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(shard && cfg);
    const i32 listener = create_listen_socket(0).value_or(-1);
    REQUIRE(listener >= 0);
    if (slow_client) {
        int send_buffer = 4096;
        setsockopt(listener, SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer));
    }
    if (!shard->init(0, listener).has_value()) {
        close(listener);
        SKIP("backend unavailable");
    }
    shard->loop->h1_tls_reuse_enabled = tls_reuse;
    REQUIRE(cfg->add_upstream("origin", 0x7f000001, origin.port).has_value());
    auto& spec = cfg->upstreams[0].tls;
    spec.enabled = true;
    snprintf(
        spec.ca,
        sizeof(spec.ca),
        "%s",
        invalid_ca ? "/nonexistent/rut-upstream-ca.pem" : RUT_TLS_FIXTURES "/localhost_cert.pem");
    snprintf(
        spec.server_name, sizeof(spec.server_name), "%s", bad_name ? "wrong.example" : "localhost");
    if (mtls) {
        snprintf(spec.cert, sizeof(spec.cert), "%s", RUT_TLS_FIXTURES "/localhost_cert.pem");
        snprintf(spec.key, sizeof(spec.key), "%s", RUT_TLS_FIXTURES "/localhost_key.pem");
    }
    REQUIRE(cfg->add_proxy("/", upload ? 'P' : 'G', 0));
    shard->route_config = PinnedConfigSlot::borrowed(cfg.get());
    if (response_timeout) shard->loop->upstream_timeout = 1;
    TlsServerOwner inbound;
    if (downstream_tls) {
        auto context = create_tls_server_context(RUT_TLS_FIXTURES "/localhost_cert.pem",
                                                 RUT_TLS_FIXTURES "/localhost_key.pem");
        REQUIRE(context.has_value());
        inbound = context.value().take();
        shard->loop->tls_server = inbound.get();
    }
    REQUIRE(shard->spawn(-1).has_value());
    const i32 client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (slow_client && client >= 0) {
        int receive_buffer = 4096;
        setsockopt(client, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer));
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socket_port(listener));
    const bool connected =
        client >= 0 && connect(client, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    CHECK(connected);
    timeval timeout{5, 0};
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    SSL_CTX* client_context = nullptr;
    SSL* ssl = nullptr;
    if (downstream_tls && connected) {
        client_context = SSL_CTX_new(TLS_client_method());
        ssl = SSL_new(client_context);
        CHECK(SSL_set_fd(ssl, client) == 1 && SSL_connect(ssl) == 1);
    }
    constexpr char request[] =
        "GET /hello?query=yes HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n";
    if (connected) {
        char post[160];
        const i32 post_length =
            snprintf(post,
                     sizeof(post),
                     "POST /hello?query=yes HTTP/1.1\r\nHost: example\r\nContent-Length: "
                     "%u\r\nConnection: close\r\n\r\n",
                     upload);
        const char* header = upload ? post : request;
        ::safecpp::range_int<0, sizeof(post)> length;
        const bool valid_length =
            upload ? length.try_set(post_length) : length.try_set(sizeof(request) - 1);
        CHECK(valid_length && (ssl ? SSL_write(ssl, header, length.to<int>())
                                   : send(client, header, length.index(), MSG_NOSIGNAL)) > 0);
        if (hold_after_response) {
            for (::safecpp::range_int<0, 501> i;
                 i < 500 && !__atomic_load_n(&origin.response_started, __ATOMIC_ACQUIRE);
                 ++i)
                usleep(1000);
            CHECK_EQ(__atomic_load_n(&origin.response_started, __ATOMIC_ACQUIRE), 1u);
        }
        if (slow_client) {
            for (::safecpp::range_int<0, 501> i;
                 i < 500 && !__atomic_load_n(&origin.response_started, __ATOMIC_ACQUIRE);
                 ++i)
                usleep(1000);
            CHECK_EQ(__atomic_load_n(&origin.response_started, __ATOMIC_ACQUIRE), 1u);
            usleep(100000);
        }
        if (upload) {
            // Deliberately exercise streaming after header admission; request
            // admission overflow is covered by the existing HTTP tests.
            for (::safecpp::range_int<0, 201> i;
                 i < 200 && __atomic_load_n(&origin.headers, __ATOMIC_ACQUIRE) == 0;
                 ++i)
                usleep(10000);
            CHECK_EQ(__atomic_load_n(&origin.headers, __ATOMIC_ACQUIRE), 1u);
        }
        char body[4096];
        memset(body, 'b', sizeof(body));
        for (range_int<0, __int128_t{UINT32_MAX} + 1> sent; sent < upload;) {
            const size_t n =
                test::checked_test_difference(upload, sent.to<unsigned>()) < sizeof(body)
                    ? test::checked_test_difference(upload, sent.to<unsigned>())
                    : sizeof(body);
            const auto written = ssl ? SSL_write(ssl, body, static_cast<int>(n))
                                     : send(client, body, n, MSG_NOSIGNAL);
            if (written <= 0) {
                if (!reject_early) CHECK(false);
                break;
            }
            if (!sent.try_set(test::checked_test_sum<unsigned>(sent.to<unsigned>(), written)))
                test::test_arithmetic_failure();
            usleep(2000);  // Stream beyond one receive slice without overflowing request admission.
        }
    }
    if (cancel) {
        for (::safecpp::range_int<0, 201> i;
             i < 200 && __atomic_load_n(&origin.requests, __ATOMIC_ACQUIRE) == 0;
             ++i)
            usleep(10000);
        CHECK_EQ(__atomic_load_n(&origin.requests, __ATOMIC_ACQUIRE), 1u);
    } else {
        char block[8192];
        char prefix[512]{};
        size_t total = 0;
        bool body_valid = true;
        for (;;) {
            const auto n =
                ssl ? SSL_read(ssl, block, sizeof(block)) : recv(client, block, sizeof(block), 0);
            if (n <= 0) break;
            const auto room = test::checked_test_difference<size_t>(
                sizeof(prefix) - 1, (total < sizeof(prefix) - 1 ? total : sizeof(prefix) - 1));
            const auto read_size = test::checked_test_integer<size_t>(n);
            const auto take = read_size < room ? read_size : room;
            if (take) memcpy(prefix + total, block, take);
            if (const char* start = strstr(prefix, "\r\n\r\n")) {
                const auto offset = test::checked_test_byte_distance<size_t>(start + 4, prefix);
                for (auto i = ::rut::checked_loop_start(
                         total < offset ? test::checked_test_difference(offset, total) : 0);
                     i < read_size;
                     ++i)
                    if (block[i.index()] != 'x') body_valid = false;
            }
            test::add_test_count(total, n);
            if (hold_after_response) {
                const char* response_body = strstr(prefix, "\r\n\r\n");
                if (response_body &&
                    total >= test::checked_test_sum(test::checked_test_byte_distance<size_t>(
                                                        response_body + 4, prefix),
                                                    origin.body_size))
                    break;
            }
        }
        if (bad_name || invalid_ca) {
            CHECK(strstr(prefix, " 502 ") || strstr(prefix, " 503 "));
            CHECK_EQ(__atomic_load_n(&origin.requests, __ATOMIC_ACQUIRE), 0u);
        } else if (reject_early) {
            CHECK(strstr(prefix, " 413 "));
            CHECK_EQ(__atomic_load_n(&origin.requests, __ATOMIC_ACQUIRE), 1u);
        } else if (response_timeout) {
            CHECK(strstr(prefix, " 504 "));
        } else {
            CHECK(strstr(prefix, " 200 "));
            CHECK(body_valid);
            const char* body = strstr(prefix, "\r\n\r\n");
            CHECK(body);
            if (body) {
                if (test::checked_test_difference(
                        total, test::checked_test_byte_distance<size_t>(body + 4, prefix)) !=
                    origin.body_size)
                    fprintf(stderr,
                            "body bytes: %zu expected %u prefix %.90s\n",
                            test::checked_test_difference(
                                total, test::checked_test_byte_distance<size_t>(body + 4, prefix)),
                            origin.body_size,
                            prefix);
                CHECK_EQ(test::checked_test_difference(
                             total, test::checked_test_byte_distance<size_t>(body + 4, prefix)),
                         origin.body_size);
            }
            CHECK(strstr(
                origin.request,
                upload ? "POST /hello?query=yes HTTP/1.1" : "GET /hello?query=yes HTTP/1.1"));
            CHECK_EQ(__atomic_load_n(&origin.uploaded, __ATOMIC_ACQUIRE), upload);
        }
    }
    if (ssl) SSL_free(ssl);
    if (client_context) SSL_CTX_free(client_context);
    if (client >= 0) close(client);
    shard->stop();
    shard->join();
    shard->loop->force_close_all();
    if constexpr (requires { shard->loop->backend.failure_code(); }) {
        auto& loop = *shard->loop;
        typename Loop::CompletionBatch batch(loop);
        for (::safecpp::range_int<0, 101> attempt;
             attempt < 100 && loop.free_top < loop.connection_capacity;
             ++attempt) {
            [[maybe_unused]] const auto count = batch.wait(false, 0);
            if (loop.backend.failure_code()) {
                batch.discard_failed();
                FAIL("io_uring drain failed");
                break;
            }
            batch.dispatch();
            usleep(1000);
        }
        for (::safecpp::range_int<0> i; i < loop.slots_initialized; ++i)
            if (loop.conns.data()[i.index()].pending_ops)
                fprintf(stderr,
                        "retained conn %zu pending %u fd %d upstream %d\n",
                        i.to_u64(),
                        loop.conns.data()[i.index()].pending_ops,
                        loop.conns.data()[i.index()].fd,
                        loop.conns.data()[i.index()].upstream_fd);
    }
    // Both the accepted client and dedicated TLS transport must be retired.
    CHECK_EQ(shard->loop->free_top, shard->loop->connection_capacity);
    if (inbound) {
        shard->loop->tls_server = nullptr;
        inbound.reset();
    }
}

struct VoidQuiesceBackend {
    bool called = false;
    void quiesce_recv(u32, bool, u32) { called = true; }
};

struct VoidQuiesceLoop {
    VoidQuiesceBackend backend;
    Connection* transport_ptr = nullptr;
    ConnHandle transport_handle = ConnHandle{0, 1};

    [[nodiscard]] Connection* resolve_conn(ConnHandle handle) {
        return handle == transport_handle ? transport_ptr : nullptr;
    }
};

TEST(h1_tls_upstream, void_quiesce_backend_pause_contract) {
    Connection owner{};
    Connection transport{};
    VoidQuiesceLoop loop{};
    loop.transport_ptr = &transport;
    H1TlsUpstream state{};
    state.owner_handle = ConnHandle{1, 1};
    state.transport_handle = loop.transport_handle;
    state.receiving = true;
    SliceLease state_lease = SliceLease::adopt_raw(reinterpret_cast<u8*>(&state), sizeof(state));
    REQUIRE(state_lease);
    transport.h1_tls_transport.store_into_empty(state_lease.transfer());
    owner.h1_tls_upstream = loop.transport_handle;
    CHECK(h1_tls_pause(&loop, owner));
    CHECK(loop.backend.called);
    CHECK_FALSE(state.receiving);
    owner.h1_tls_upstream = ConnHandle::invalid();
    SliceLease cleanup = transport.h1_tls_transport.take();
    if (cleanup) CHECK_EQ(cleanup.release_ownership(), reinterpret_cast<u8*>(&state));
}

struct MinimalH1TlsLoop {};

TEST(h1_tls_upstream, minimal_loop_without_handle_methods_fails_closed) {
    MinimalH1TlsLoop loop{};
    Connection owner{};
    owner.upstream_fd = 9;
    H1TlsUpstream state{};
    state.owner_handle = ConnHandle{0, 1};
    state.transport_handle = ConnHandle{1, 1};
    owner.h1_tls_upstream = state.transport_handle;

    CHECK_FALSE(h1_tls_conn_handle_of(&loop, owner).valid());
    CHECK_FALSE(h1_tls_conn_handle_of<MinimalH1TlsLoop>(nullptr, owner).valid());
    CHECK(h1_tls_resolve_conn(&loop, state.transport_handle) == nullptr);
    CHECK(h1_tls_resolve_conn<MinimalH1TlsLoop>(nullptr, state.transport_handle) == nullptr);

    h1_tls_detach(&loop, owner);
    CHECK_FALSE(owner.h1_tls_upstream.valid());
    CHECK_EQ(owner.upstream_fd, -1);
    h1_tls_close_if_live(&loop, state.transport_handle);
}

TEST(h1_tls_upstream, exhausted_transport_retires_before_tls_setup) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped);
    auto& loop = *mapped;
    REQUIRE(loop.init(0, -1, 0, 3));
    auto* owner = loop.alloc_conn();
    REQUIRE(owner != nullptr);
    RouteConfig config{};
    REQUIRE(config.add_upstream("origin", 0x7f000001, 443));
    auto& spec = config.upstreams[0].tls;
    spec.enabled = true;
    snprintf(spec.ca, sizeof(spec.ca), "%s", RUT_TLS_FIXTURES "/localhost_cert.pem");
    snprintf(spec.server_name, sizeof(spec.server_name), "%s", "localhost");
    owner->request_config.set_borrowed(&config);
    owner->upstream_idx = 0;

    REQUIRE_EQ(loop.free_conn_slots(), 2u);
    const auto transport_id = loop.free_stack[1];
    auto& transport = loop.conns.data()[transport_id.index()];
    transport.handler_gen = UINT32_MAX;
    const auto allocated_slices = loop.pool.in_use();
    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK_FALSE(h1_tls_connect(&loop, *owner, &destination, sizeof(destination)));
    CHECK_FALSE(owner->h1_tls_upstream.valid());
    CHECK_EQ(owner->upstream_fd, -1);
    CHECK_EQ(transport.handler_gen, UINT32_MAX);
    CHECK_EQ(transport.fd, -1);
    CHECK(transport.h1_tls_transport.empty());
    CHECK(transport.recv_slice.empty());
    CHECK_EQ(loop.pool.in_use(), allocated_slices);
    CHECK_EQ(loop.handler_retired_count.value(), 1);
    CHECK_EQ(loop.active_count(), 1u);
    CHECK_EQ(loop.free_conn_slots(), 1u);

    auto* reused = loop.alloc_conn();
    REQUIRE(reused != nullptr);
    CHECK_NE(transport_id, reused->id);
    const auto available_id = reused->id;
    loop.free_conn(*reused);
    reused = loop.alloc_conn();
    REQUIRE(reused != nullptr);
    CHECK_EQ(reused->id, available_id);
    loop.free_conn(*reused);
    loop.free_conn(*owner);
    CHECK_EQ(loop.handler_retired_count.value(), 1);
    CHECK_EQ(loop.active_count(), 0u);
    CHECK_EQ(loop.free_conn_slots(), 2u);
    loop.shutdown();
}

TEST(h1_tls_upstream, close_preserves_tls_response_before_send_failure) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 4, 8).has_value());

    Connection* owner = loop.alloc_conn();
    Connection* transport = loop.alloc_conn();
    REQUIRE(owner != nullptr);
    REQUIRE(transport != nullptr);
    owner->upstream_fd = 7;
    static constexpr char kResponse[] = "HTTP/1.1 413 Payload Too Large\r\n\r\n";
    REQUIRE_EQ(
        transport->recv_buf.write(reinterpret_cast<const u8*>(kResponse), sizeof(kResponse) - 1),
        sizeof(kResponse) - 1);
    SliceLease state_lease = loop.pool.alloc_lease();
    REQUIRE(state_lease);
    H1TlsUpstream* state = state_lease.as<H1TlsUpstream>();
    ::new (state) H1TlsUpstream{};
    state->owner_handle = loop.conn_handle_of(*owner);
    state->transport_handle = loop.conn_handle_of(*transport);
    state->ready = true;
    owner->h1_tls_upstream = state->transport_handle;
    owner->on_upstream_send = &h1_tls_close_send_probe;
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    transport->on_send = &h1_tls_sent<EpollEventLoop>;
    g_h1_tls_close_send_failed = false;
    g_h1_tls_close_response_preserved = false;

    h1_tls_closed<EpollEventLoop>(&loop, *transport);
    CHECK(g_h1_tls_close_send_failed);
    CHECK(g_h1_tls_close_response_preserved);
    CHECK_FALSE(owner->h1_tls_upstream.valid());
    CHECK(transport->h1_tls_transport.empty());
    CHECK_EQ(owner->upstream_recv_buf.len(), sizeof(kResponse) - 1);
    owner->upstream_fd = -1;
    loop.free_conn(*transport);
    loop.free_conn(*owner);
    loop.shutdown();
}

TEST(h1_tls_upstream, local_setup_failure_is_forwarded_as_local_event) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 4, 8).has_value());
    Connection* owner = loop.alloc_conn();
    Connection* transport = loop.alloc_conn();
    REQUIRE(owner != nullptr);
    REQUIRE(transport != nullptr);
    owner->on_upstream_send = &h1_tls_close_send_probe;
    SliceLease state_lease = loop.pool.alloc_lease();
    REQUIRE(state_lease);
    auto* state = state_lease.as<H1TlsUpstream>();
    ::new (state) H1TlsUpstream{};
    state->owner_handle = loop.conn_handle_of(*owner);
    state->transport_handle = loop.conn_handle_of(*transport);
    state->local_setup_failure = true;
    owner->h1_tls_upstream = state->transport_handle;
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    g_h1_tls_close_local_failure = false;

    h1_tls_closed<EpollEventLoop>(&loop, *transport);
    CHECK(g_h1_tls_close_local_failure);
    loop.free_conn(*transport);
    loop.free_conn(*owner);
    loop.shutdown();
}

bool g_reentrant_close_triggered = false;
u8* g_reused_slice_after_detach = nullptr;
bool g_reentrant_on_close_ran = false;

void h1_tls_reentrant_close_on_recv(void* lp, Connection& owner, IoEvent) {
    auto* loop = reinterpret_cast<EpollEventLoop*>(lp);
    g_reentrant_close_triggered = true;
    // Close owner reentrantly: detaches & closes transport and frees H1TlsUpstream.
    loop->close_conn(owner);
    // Immediately reallocate the freed H1TlsUpstream slice and fill with sentinel
    // bytes so any post-callback UAF write (such as state->driving = false)
    // would visibly corrupt this buffer.
    g_reused_slice_after_detach = loop->pool.alloc();
    if (g_reused_slice_after_detach != nullptr)
        memset(g_reused_slice_after_detach, 0xA5, sizeof(H1TlsUpstream));
}

void reentrant_self_close_callback(void* lp, Connection& c) {
    auto* loop = reinterpret_cast<EpollEventLoop*>(lp);
    g_reentrant_on_close_ran = true;
    loop->close_conn(c);
}

TEST(h1_tls_upstream, reentrant_owner_close_during_recv_does_not_uaf_state) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 8, 8).has_value());

    Connection* owner = loop.alloc_conn();
    Connection* transport = loop.alloc_conn();
    REQUIRE(owner != nullptr);
    REQUIRE(transport != nullptr);
    REQUIRE(loop.alloc_upstream_buf(*owner));

    SliceLease state_lease = loop.pool.alloc_lease();
    REQUIRE(state_lease);
    auto* state = state_lease.as<H1TlsUpstream>();
    ::new (state) H1TlsUpstream{};
    state->owner_handle = loop.conn_handle_of(*owner);
    state->transport_handle = loop.conn_handle_of(*transport);
    state->ready = true;
    owner->h1_tls_upstream = state->transport_handle;
    owner->on_upstream_recv = &h1_tls_reentrant_close_on_recv;
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    transport->on_close = &h1_tls_closed<EpollEventLoop>;

    static constexpr char kBody[] = "HTTP/1.1 200 OK\r\n\r\nhello";
    REQUIRE_EQ(transport->recv_buf.write(reinterpret_cast<const u8*>(kBody), sizeof(kBody) - 1),
               sizeof(kBody) - 1);

    g_reentrant_close_triggered = false;
    g_reused_slice_after_detach = nullptr;
    const i64 free_before = range_int{loop.free_top}.value();

    CHECK(h1_tls_recv(&loop, *owner));
    CHECK(g_reentrant_close_triggered);
    // Both owner and transport must be closed exactly once (no double free).
    CHECK_EQ(range_int{loop.free_top}.value(), test::checked_test_sum<i64>(free_before, 2));
    REQUIRE(g_reused_slice_after_detach != nullptr);
    // Verify not a single byte of the reallocated slice was clobbered after free.
    for (const auto i :
         ::safecpp::checked_index_range<sizeof(H1TlsUpstream)>::constant<sizeof(H1TlsUpstream)>())
        CHECK_EQ(g_reused_slice_after_detach[i.index()], u8{0xA5});

    loop.pool.free(g_reused_slice_after_detach);
    g_reused_slice_after_detach = nullptr;
    loop.shutdown();
}

TEST(h1_tls_upstream, stale_handles_rejected_after_slot_reallocation) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 8, 8).has_value());

    Connection* owner = loop.alloc_conn();
    Connection* transport = loop.alloc_conn();
    REQUIRE(owner != nullptr);
    REQUIRE(transport != nullptr);

    const ConnHandle stale_transport_handle = loop.conn_handle_of(*transport);
    REQUIRE(stale_transport_handle.valid());

    // Close and reallocate transport: same slot index, newer generation.
    const auto old_transport_id = transport->id;
    loop.free_conn(*transport);
    Connection* fresh_transport = loop.alloc_conn();
    REQUIRE(fresh_transport != nullptr);
    CHECK_EQ(fresh_transport->id, old_transport_id);

    owner->h1_tls_upstream = stale_transport_handle;
    static constexpr u8 kBytes[] = {'o', 'k'};
    CHECK_FALSE(h1_tls_send(&loop, *owner, kBytes, 2));
    CHECK_FALSE(h1_tls_recv(&loop, *owner));
    CHECK_FALSE(h1_tls_pause(&loop, *owner));
    CHECK(h1_tls_owner_transport(&loop, *owner) == nullptr);
    CHECK(h1_tls_owner_state(&loop, *owner) == nullptr);
    // Reallocated slot must remain untouched (still live).
    CHECK(loop.conn_handle_of(*fresh_transport).valid());
    owner->h1_tls_upstream = ConnHandle::invalid();

    loop.free_conn(*fresh_transport);
    loop.free_conn(*owner);
    loop.shutdown();
}

TEST(h1_tls_upstream, idle_expiration_rejects_clock_errors_and_boundary) {
    CHECK(h1_tls_idle_expired(0, 1));
    CHECK(h1_tls_idle_expired(UINT64_MAX, 1));
    CHECK(h1_tls_idle_expired(1, 0));
    CHECK(h1_tls_idle_expired(1, 2));
    CHECK_FALSE(h1_tls_idle_expired(1'000'000, 1));
    CHECK(h1_tls_idle_expired(1'000'001, 1));
}

TEST(h1_tls_upstream, stale_idle_handle_does_not_close_reallocated_connection) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 4, 8).has_value());
    Connection* child = loop.alloc_conn();
    REQUIRE(child != nullptr);
    const ConnHandle stale = loop.conn_handle_of(*child);
    loop.free_conn(*child);
    Connection* replacement = loop.alloc_conn();
    REQUIRE(replacement != nullptr);
    const ConnHandle current = loop.conn_handle_of(*replacement);
    REQUIRE(current.valid());
    loop.h1_tls_idle = stale;
    loop.h1_tls_idle_borrowable = true;
    loop.clear_h1_tls_idle();
    CHECK_FALSE(loop.h1_tls_idle.valid());
    CHECK_FALSE(loop.h1_tls_idle_borrowable);
    CHECK(loop.resolve_conn(current) == replacement);
    loop.free_conn(*replacement);
    loop.shutdown();
}

template <typename Loop>
void exercise_idle_lifecycle(rut::test::TestCase* _tc, bool reload, bool drain) {
    auto shard = make_mapped<Shard<Loop>>();
    auto config = make_mapped<RouteConfig>();
    REQUIRE(shard && config);
    const auto listener = create_listen_socket(0).value_or(-1);
    REQUIRE(listener >= 0);
    if (!shard->init(0, listener, 8, 8).has_value()) {
        close(listener);
        SKIP("backend unavailable");
    }
    decltype(pollfd::fd) sockets[2] = {-1, -1};
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
    auto& loop = *shard->loop;
    Connection* child = loop.alloc_conn();
    REQUIRE(child != nullptr);
    const ConnHandle handle = loop.conn_handle_of(*child);
    SliceLease lease = loop.pool.alloc_lease();
    REQUIRE(lease);
    auto* state = lease.as<H1TlsUpstream>();
    ::new (state) H1TlsUpstream{};
    state->transport_handle = handle;
    state->parked_at_us = monotonic_us();
    child->fd = sockets[0];
    child->on_close = &h1_tls_closed<Loop>;
    child->h1_tls_transport.store_into_empty(lease.transfer());
    loop.h1_tls_idle = handle;
    loop.h1_tls_idle_borrowable = true;
    if (reload) {
        REQUIRE(shard->reload_config(config.get(), 1));
    } else if (drain) {
        shard->drain(0);
        // The control thread must leave the shard-owned connection intact.
        CHECK(loop.h1_tls_idle.valid());
        REQUIRE(shard->spawn(-1).has_value());
        shard->join();
    } else {
        loop.close_conn(*child);
    }
    CHECK_FALSE(loop.h1_tls_idle.valid());
    CHECK_FALSE(loop.h1_tls_idle_borrowable);
    CHECK(loop.resolve_conn(handle) == nullptr);
    char byte = 0;
    CHECK_EQ(recv(sockets[1], &byte, 1, MSG_DONTWAIT), 0);
    close(sockets[1]);
    shard->shutdown();
}

TEST(h1_tls_upstream, epoll_idle_reload_close_and_drain) {
    exercise_idle_lifecycle<EpollEventLoop>(_tc, true, false);
    exercise_idle_lifecycle<EpollEventLoop>(_tc, false, false);
    exercise_idle_lifecycle<EpollEventLoop>(_tc, false, true);
}
TEST(h1_tls_upstream, iouring_idle_reload_close_and_drain) {
    exercise_idle_lifecycle<IoUringEventLoop>(_tc, true, false);
    exercise_idle_lifecycle<IoUringEventLoop>(_tc, false, false);
    exercise_idle_lifecycle<IoUringEventLoop>(_tc, false, true);
}

TEST(h1_tls_upstream, reentrant_close_conn_in_on_close_does_not_double_free) {
    auto mapped = make_mapped<EpollEventLoop>();
    REQUIRE(mapped != nullptr);
    EpollEventLoop& loop = *mapped;
    REQUIRE(loop.init(0, -1, 4, 8).has_value());

    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    const i64 free_before = range_int{loop.free_top}.value();
    const i64 slices_before = range_int{loop.pool.in_use()}.value();
    conn->on_close = &reentrant_self_close_callback;
    g_reentrant_on_close_ran = false;

    loop.close_conn(*conn);
    CHECK(g_reentrant_on_close_ran);
    // Slot must be returned to free_stack exactly once (not twice).
    CHECK_EQ(range_int{loop.free_top}.value(), test::checked_test_sum<i64>(free_before, 1));
    CHECK_EQ(range_int{loop.pool.in_use()}.value(),
             test::checked_test_difference<i64>(slices_before, 2));
    loop.shutdown();
}
}  // namespace

TEST(h1_tls_upstream, epoll_large_response) {
    exercise<EpollEventLoop>(_tc);
}
TEST(h1_tls_upstream, iouring_large_response) {
    exercise<IoUringEventLoop>(_tc);
}
TEST(h1_tls_upstream, iouring_keepalive_response_has_no_followup_origin_read) {
    exercise<IoUringEventLoop>(_tc, false, false, false, false, 0, false, false, true);
}
TEST(h1_tls_upstream, iouring_ssl_pending_resume_drains_plaintext_without_ciphertext) {
    auto context_result = create_tls_server_context(RUT_TLS_FIXTURES "/localhost_cert.pem",
                                                    RUT_TLS_FIXTURES "/localhost_key.pem");
    REQUIRE(context_result.has_value());
    auto& server_context = context_result.value();
    REQUIRE_EQ(SSL_CTX_set_min_proto_version(server_context->ssl_ctx.get(), TLS1_2_VERSION), 1);
    REQUIRE_EQ(SSL_CTX_set_max_proto_version(server_context->ssl_ctx.get(), TLS1_2_VERSION), 1);

    auto mapped = make_mapped<IoUringEventLoop>();
    REQUIRE(mapped != nullptr);
    IoUringEventLoop& loop = *mapped;
    REQUIRE(IoUringStorageFixture::init_slots(loop, 2).has_value());
    test_initialize_slots(loop, 2);
    REQUIRE(loop.pool.init(12).has_value());
    loop.timer.init();
    loop.tls_server = server_context.get();
    Connection* owner = loop.alloc_conn();
    Connection* transport = loop.alloc_conn();
    REQUIRE(owner && transport);
    REQUIRE(loop.alloc_upstream_buf(*owner));
    REQUIRE(loop.tls_setup(*transport));

    SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
    REQUIRE(client_context != nullptr);
    REQUIRE_EQ(SSL_CTX_set_min_proto_version(client_context, TLS1_2_VERSION), 1);
    REQUIRE_EQ(SSL_CTX_set_max_proto_version(client_context, TLS1_2_VERSION), 1);
    SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
    SSL* client = SSL_new(client_context);
    REQUIRE(client != nullptr);
    BIO* client_read = BIO_new(BIO_s_mem());
    BIO* client_write = BIO_new(BIO_s_mem());
    REQUIRE(client_read && client_write);
    SSL_set_bio(client, client_read, client_write);
    SSL_set_connect_state(client);
    REQUIRE(finish_memory_tls_handshake(transport->tls_engine, client));
    transport->tls_handshake_complete = true;

    static constexpr u32 kPayloadLen = 256;
    static constexpr u32 kFirstReadLen = 156;
    u8 source[kPayloadLen];
    for (::safecpp::range_int<0, __int128_t{kPayloadLen} + 1> i; i < kPayloadLen; ++i)
        source[i.index()] = ::rut::test::checked_test_integer<u8>(i.to<unsigned>() ^ 0xA5u);
    REQUIRE_EQ(SSL_write(client, source, sizeof(source)), static_cast<int>(sizeof(source)));
    u8 ciphertext[1024];
    const int ciphertext_len = BIO_read(SSL_get_wbio(client), ciphertext, sizeof(ciphertext));
    REQUIRE_GT(ciphertext_len, 0);
    REQUIRE_EQ(transport->tls_in_buf.write(ciphertext, static_cast<u32>(ciphertext_len)),
               static_cast<u32>(ciphertext_len));

    u8 first_plaintext[kFirstReadLen];
    u8 tls_output[1024];
    tls_engine_set_input(
        transport->tls_engine, transport->tls_in_buf.data(), transport->tls_in_buf.len());
    tls_engine_set_output(transport->tls_engine, tls_output, sizeof(tls_output));
    TlsOp status = TlsOp::Error;
    REQUIRE_EQ(
        tls_engine_read(transport->tls_engine, first_plaintext, sizeof(first_plaintext), &status),
        static_cast<i32>(kFirstReadLen));
    transport->tls_in_buf.consume(tls_engine_input_consumed(transport->tls_engine));
    CHECK_EQ(transport->tls_in_buf.len(), 0u);
    CHECK_EQ(SSL_pending(transport->tls_engine.ssl), 100);

    SliceLease sidecar_lease = loop.pool.alloc_lease();
    REQUIRE(sidecar_lease);
    auto* sidecar = sidecar_lease.as<H1TlsUpstream>();
    ::new (sidecar) H1TlsUpstream{};
    sidecar->owner_handle = loop.conn_handle_of(*owner);
    sidecar->transport_handle = loop.conn_handle_of(*transport);
    sidecar->ready = true;
    owner->h1_tls_upstream = sidecar->transport_handle;
    transport->h1_tls_transport.store_into_empty(sidecar_lease.transfer());
    owner->on_upstream_recv = &h1_tls_plaintext_probe;
    u8 delivered[kPayloadLen]{};
    owner->upstream_recv_buf.bind(delivered, sizeof(delivered));
    u8 transport_plaintext[SlicePool::kSliceSize]{};
    transport->recv_buf.bind(transport_plaintext, sizeof(transport_plaintext));
    g_h1_tls_plaintext_len = 0;
    const auto sq_tail_before = IoUringStorageFixture::submission_tail(loop.backend);
    REQUIRE(h1_tls_recv(&loop, *owner));
    CHECK_EQ(g_h1_tls_plaintext_len, 100u);
    CHECK_EQ(memcmp(g_h1_tls_plaintext, source + kFirstReadLen, 100), 0);
    CHECK_EQ(transport->tls_in_buf.len(), 0u);
    CHECK_FALSE(transport->recv_armed);
    CHECK_EQ(IoUringStorageFixture::submission_tail(loop.backend), sq_tail_before);

    // Delivery stops at owner capacity and leaves the remaining plaintext with
    // the transport for a later receive; the event reports only copied bytes.
    static constexpr u8 kBuffered[] = {'a', 'b', 'c', 'd', 'e'};
    owner->upstream_recv_buf.bind(delivered, 3);
    REQUIRE_EQ(transport->recv_buf.write(kBuffered, sizeof(kBuffered)), sizeof(kBuffered));
    owner->on_upstream_recv = &h1_tls_plaintext_probe;
    g_h1_tls_plaintext_len = 0;
    REQUIRE(h1_tls_recv(&loop, *owner));
    CHECK_EQ(g_h1_tls_plaintext_len, 3u);
    CHECK_EQ(memcmp(delivered, kBuffered, 3), 0);
    CHECK_EQ(transport->recv_buf.len(), 2u);
    CHECK_EQ(memcmp(transport->recv_buf.data(), kBuffered + 3, 2), 0);

    owner->h1_tls_upstream = ConnHandle::invalid();
    transport->h1_tls_transport.release(loop.pool);
    owner->on_upstream_recv = nullptr;
    loop.timer.remove(owner);
    loop.timer.remove(transport);
    loop.free_conn(*transport);
    loop.free_conn(*owner);
    loop.tls_server = nullptr;
    loop.pool.destroy();
    IoUringStorageFixture::destroy_slots(loop);
    SSL_free(client);
    SSL_CTX_free(client_context);
}
TEST(h1_tls_upstream, epoll_slow_client_drains_large_response_after_upstream_fin) {
    exercise<EpollEventLoop>(_tc, false, false, false, false, 0, false, false, false, true);
}
TEST(h1_tls_upstream, epoll_verify_name_before_request) {
    exercise<EpollEventLoop>(_tc, true);
}
TEST(h1_tls_upstream, iouring_verify_name_before_request) {
    exercise<IoUringEventLoop>(_tc, true);
}
TEST(h1_tls_upstream, epoll_mtls) {
    exercise<EpollEventLoop>(_tc, false, true);
}
TEST(h1_tls_upstream, iouring_mtls) {
    exercise<IoUringEventLoop>(_tc, false, true);
}
TEST(h1_tls_upstream, epoll_tls_downstream) {
    exercise<EpollEventLoop>(_tc, false, false, true);
}
TEST(h1_tls_upstream, iouring_tls_downstream) {
    exercise<IoUringEventLoop>(_tc, false, false, true);
}
TEST(h1_tls_upstream, epoll_cancel) {
    exercise<EpollEventLoop>(_tc, false, false, false, true);
}
TEST(h1_tls_upstream, iouring_cancel) {
    exercise<IoUringEventLoop>(_tc, false, false, false, true);
}

TEST(h1_tls_upstream, epoll_cancel_with_reuse_enabled) {
    exercise<EpollEventLoop>(
        _tc, false, false, false, true, 0, false, false, false, false, false, true);
}
TEST(h1_tls_upstream, iouring_cancel_with_reuse_enabled) {
    exercise<IoUringEventLoop>(
        _tc, false, false, false, true, 0, false, false, false, false, false, true);
}
TEST(h1_tls_upstream, epoll_backpressure_with_reuse_enabled) {
    exercise<EpollEventLoop>(
        _tc, false, false, false, false, 0, false, false, false, true, false, true);
}
TEST(h1_tls_upstream, iouring_backpressure_with_reuse_enabled) {
    exercise<IoUringEventLoop>(
        _tc, false, false, false, false, 0, false, false, false, true, false, true);
}

TEST(h1_tls_upstream, epoll_post_upload) {
    exercise<EpollEventLoop>(_tc, false, false, false, false, 48000);
}
TEST(h1_tls_upstream, iouring_post_upload) {
    exercise<IoUringEventLoop>(_tc, false, false, false, false, 48000);
}
TEST(h1_tls_upstream, epoll_tls_early_413_during_upload) {
    exercise<EpollEventLoop>(
        _tc, false, false, false, false, 2 * 1024 * 1024, false, false, false, false, true);
}
TEST(h1_tls_upstream, iouring_tls_early_413_during_upload) {
    exercise<IoUringEventLoop>(
        _tc, false, false, false, false, 2 * 1024 * 1024, false, false, false, false, true);
}
TEST(h1_tls_upstream, epoll_bad_ca) {
    exercise<EpollEventLoop>(_tc, false, false, false, false, 0, true);
}
TEST(h1_tls_upstream, iouring_bad_ca) {
    exercise<IoUringEventLoop>(_tc, false, false, false, false, 0, true);
}

TEST(h1_tls_upstream, epoll_response_timeout) {
    exercise<EpollEventLoop>(_tc, false, false, false, false, 0, false, true);
}
TEST(h1_tls_upstream, iouring_response_timeout) {
    exercise<IoUringEventLoop>(_tc, false, false, false, false, 0, false, true);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
