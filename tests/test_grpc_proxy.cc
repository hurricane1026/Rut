#include "posix.h"
#include "receive_slice_fixture.h"
#include "route_config_fixture.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/types.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/iouring_event_loop.h"
#include "rut/runtime/shard.h"
#include "test.h"
#include "test_helpers.h"

#include <nghttp2/nghttp2.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#if RUT_GRPC_NATIVE
#include "rut/native_program.h"

#include <link.h>
#elif RUT_GRPC_JIT
#include "rut/serve_loader.h"
#endif
#include <atomic>
#include <cstdlib>

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

using namespace rut;

TEST(grpc_proxy, grpc_timeout_parser_typed_units_and_failures) {
    auto expect = [&](const char* text, i64 length, u64 expected) {
        u64 parsed = UINT64_MAX;
        REQUIRE(grpc_timeout({text, length}, &parsed));
        CHECK_EQ(parsed, expected);
    };
    expect("0S", 2, 0);
    expect("1S", 2, 1'000'000);
    expect("99999999S", 9, 99'999'999'000'000);
    expect("1n", 2, 1);
    expect("999n", 4, 1);
    expect("1000n", 5, 1);
    expect("1001n", 5, 2);
    expect("2m", 2, 2'000);
    expect("3u", 2, 3);
    expect("5M", 2, 300'000'000);
    expect("4H", 2, 14'400'000'000ull);
    expect("99999999H", 9, 359'999'996'400'000'000ull);

    for (const Str invalid : {Str{"", 0},
                              Str{"1", 1},
                              Str{"123456789S", 10},
                              Str{"1x", 2},
                              Str{"xS", 2},
                              Str{"1SS", 3}}) {
        u64 parsed = 0x123456789abcdef0ull;
        CHECK_FALSE(grpc_timeout(invalid, &parsed));
        CHECK_EQ(parsed, 0x123456789abcdef0ull);
    }
}

TEST(grpc_accounting, overflow_leaves_the_last_exact_total) {
    u64 bytes = 0;
    CHECK(grpc_count_bytes(&bytes, u64{UINT32_MAX} + 1));
    CHECK_EQ(bytes, u64{UINT32_MAX} + 1);
    bytes = UINT64_MAX - 1;
    CHECK(grpc_count_bytes(&bytes, 1));
    CHECK_EQ(bytes, UINT64_MAX);
    CHECK(!grpc_count_bytes(&bytes, 1));
    CHECK_EQ(bytes, UINT64_MAX);
}

static_assert(grpc_stream_slot(GrpcProxyState::Slot::constant<63>(),
                               GrpcProxyState::Slot::constant<1>())
                  .value() == 0);
static_assert([] {
    GrpcProxyState::Slot slot;
    return !slot.try_set(UINT32_MAX) && slot.value() == 0;
}());

TEST(grpc_proxy, stream_slot_visits_all_positions) {
    for (i64 cursor = 0; cursor < GrpcProxyState::kStreamSlots; ++cursor) {
        GrpcProxyState::Slot start;
        REQUIRE(start.try_set(cursor));
        GrpcProxyState::Slot step;
        i64 visits = 0;
        do {
            const auto slot = grpc_stream_slot(start, step);
            CHECK_EQ(slot.value(), (cursor + visits) % GrpcProxyState::kStreamSlots);
            step = grpc_stream_slot(step, GrpcProxyState::Slot::constant<1>());
            ++visits;
        } while (step.value() != 0);
        CHECK_EQ(visits, GrpcProxyState::kStreamSlots);
    }
}

static_assert(grpc_elapsed_us(UINT64_MAX, 0) == UINT64_MAX);
static_assert(grpc_elapsed_us(0, UINT64_MAX) == 0);

namespace {
bool grpc_temp_template(char* path, size_t capacity, const char* name) {
    const char* directory = std::getenv("TMPDIR");
    if (!directory || !directory[0]) directory = "/tmp";
    const int length = snprintf(path, capacity, "%s/%s", directory, name);
    return length >= 0 && static_cast<size_t>(length) < capacity;
}

#if RUT_GRPC_JIT || RUT_GRPC_NATIVE
struct WebSocketWireProgram {
#if RUT_GRPC_NATIVE
    using Program = NativeProgram;
    static constexpr bool kNative = true;
#else
    using Program = LoadedProgram;
    static constexpr bool kNative = false;
#endif
    rut::MappedUnique<Program> program = rut::make_mapped<Program>();
    ~WebSocketWireProgram() { program->destroy(); }
    bool load(const char* source, u32 length) {
        char path[256];
        if (!grpc_temp_template(path, sizeof(path), "rut-websocket-wire-XXXXXX")) return false;
        const int kFile = mkstemp(path);
        if (kFile < 0) return false;
        u32 written = 0;
        while (written < length) {
            const ssize_t kAmount = write(kFile, source + written, length - written);
            if (kAmount < 0 && errno == EINTR) continue;
            if (kAmount <= 0) break;
            written += static_cast<u32>(kAmount);
        }
        close(kFile);
#if RUT_GRPC_NATIVE
        char error[512]{};
        const bool kLoaded =
            written == length && load_native_program(path, *program, error, sizeof(error));
        if (!kLoaded) fprintf(stderr, "Native WebSocket config failed: %s\n", error);
#else
        LoadError error{};
        const bool kLoaded = written == length && load_rut_program(path, *program, error);
        if (!kLoaded)
            fprintf(stderr,
                    "WebSocket config failed: stage=%u detail=%s\n",
                    static_cast<u32>(error.stage),
                    error.detail_buf);
#endif
        // load_native_program reaps the compiler before returning. Every socket
        // and callback below must work using the artifact after source removal.
        const bool kRemoved = unlink(path) == 0 && access(path, F_OK) < 0 && errno == ENOENT;
        if (!kLoaded || !kRemoved) return false;
#if RUT_GRPC_NATIVE
        bool llvm_loaded = false;
        dl_iterate_phdr(
            [](dl_phdr_info* image, size_t, void* raw) {
                if (strstr(image->dlpi_name, "libLLVM")) *static_cast<bool*>(raw) = true;
                return 0;
            },
            &llvm_loaded);
        if (llvm_loaded || !program->library || program->artifact_fd < 0) {
            fprintf(stderr, "Native wire harness must own an artifact without loading LLVM\n");
            return false;
        }
        activate_native_program(*program);
#else
        activate_rut_program(*program);
#endif
        return true;
    }
};
#endif

template <typename Call>
inline bool grpc_test_ssl_call(SSL* ssl,
                               int fd,
                               u64 deadline_us,
                               int* result,
                               int* error_number,
                               int* ssl_error,
                               unsigned long* openssl_error,
                               std::atomic<u32>* retry_count,
                               Call&& call) {
    for (;;) {
        const u64 now = monotonic_us();
        if (now >= deadline_us) {
            *error_number = ETIMEDOUT;
            *ssl_error = SSL_ERROR_SYSCALL;
            *openssl_error = ERR_peek_error();
            *result = -1;
            return false;
        }
        const u64 remaining = deadline_us - now;
        timeval timeout{static_cast<time_t>(remaining / 1000000),
                        static_cast<suseconds_t>(remaining % 1000000)};
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
            *error_number = errno;
            *ssl_error = SSL_ERROR_SYSCALL;
            *openssl_error = ERR_peek_error();
            *result = -1;
            return false;
        }
        ERR_clear_error();
        errno = 0;
        *result = call();
        if (*result > 0) return true;
        *error_number = errno;
        *ssl_error = SSL_get_error(ssl, *result);
        *openssl_error = ERR_peek_error();
        const bool interrupted = *error_number == EINTR && (*ssl_error == SSL_ERROR_WANT_READ ||
                                                            *ssl_error == SSL_ERROR_WANT_WRITE ||
                                                            *ssl_error == SSL_ERROR_SYSCALL);
        if (!interrupted) return false;
        if (retry_count) retry_count->fetch_add(1, std::memory_order_relaxed);
    }
}

volatile sig_atomic_t grpc_test_signal_count = 0;
void grpc_test_signal_handler(int) {
    grpc_test_signal_count = grpc_test_signal_count + 1;
}

u64 grpc_jit_forward(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    return jit::HandlerResult::make_forward(0).pack();
}
u64 grpc_jit_mutating_forward(void* conn, jit::HandlerCtx* ctx, const u8*, u32, void*) {
    if (ctx->state == 0) {
        auto* c = static_cast<Connection*>(conn);
        c->resp_header_mutations[0] = {
            {"x-jit", 5}, {"first", 5}, Connection::RespHeaderMutationMode::Set};
        c->resp_header_mutations[1] = {
            {"x-remove", 8}, {nullptr, 0}, Connection::RespHeaderMutationMode::Remove};
        c->resp_header_mutation_count = 2;
        return jit::HandlerResult::make_yield_payload(1, jit::YieldKind::Timer, 1).pack();
    }
    return jit::HandlerResult::make_forward(0).pack();
}
u64 grpc_jit_timer_forward(void*, jit::HandlerCtx* ctx, const u8*, u32, void*) {
    if (ctx->state == 0)
        return jit::HandlerResult::make_yield_payload(1, jit::YieldKind::Timer, 100).pack();
    return jit::HandlerResult::make_forward(0).pack();
}

struct GrpcBackendHealthReset {
    GrpcBackendHealthReset() { reset(); }
    ~GrpcBackendHealthReset() { reset(); }
    static void reset() {
        for (u16 uid = 0; uid < RouteConfig::kMaxUpstreams; uid++)
            for (u32 bid = 0; bid < UpstreamTarget::kMaxBackends; bid++) {
                auto* h = backend_health(uid, bid);
                h->fails = 0;
                h->eject_until_us = 0;
                h->active_down = false;
            }
    }
};

void set_socket_timeouts(int fd, int secs) {
    timeval timeout{secs, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}
bool write_all_fd(int fd, const u8* data, u32 n) {
    while (n) {
        const ssize_t sent = send(fd, data, n, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return false;
        data += sent;
        n -= static_cast<u32>(sent);
    }
    return true;
}
nghttp2_nv nv(const char* name, const char* value) {
    return {reinterpret_cast<uint8_t*>(const_cast<char*>(name)),
            reinterpret_cast<uint8_t*>(const_cast<char*>(value)),
            strlen(name),
            strlen(value),
            NGHTTP2_NV_FLAG_NONE};
}
bool flush_session(nghttp2_session* session, int fd, SSL* ssl = nullptr) {
    const uint8_t* data;
    ssize_t n;
    while ((n = nghttp2_session_mem_send(session, &data)) > 0) {
        if (!ssl) {
            if (!write_all_fd(fd, data, static_cast<u32>(n))) return false;
        } else {
            ssize_t offset = 0;
            while (offset < n) {
                const int sent = SSL_write(ssl, data + offset, static_cast<int>(n - offset));
                if (sent <= 0) return false;
                offset += sent;
            }
        }
    }
    return n >= 0;
}
struct EchoServer {
    bool websocket = false;
    bool http1 = false;
    bool connect_protocol = true;
    struct H1Peer {
        EchoServer* server = nullptr;
        int fd = -1;
        pthread_t thread{};
        bool started = false;
    } h1_peers[64];
    u32 h1_count = 0;
    struct Stream {
        int id;
        u32 len;
        bool end;
        bool trailer;
        bool discard;
        bool websocket;
        bool wire_message;
        bool reset_on_data;
        bool websocket_controls;
        u8 data[65535];
    } streams[64]{};
    int listen_fd = -1;
    int fd = -1;
    pthread_t thread{};
    std::atomic<bool> stop{false};
    std::atomic<u32> requests{0};
    std::atomic<u32> resets{0};
    std::atomic<u32> accepts{0};
    std::atomic<u32> reply_mode{0};
    std::atomic<u32> bad_websocket_headers{0};
    std::atomic<u32> request_trailers{0};
    bool started = false;
    TlsServerOwner tls_context;
    std::atomic<u32> handshake_failures{0};
    std::atomic<bool> saw_sni{false};
    std::atomic<bool> saw_client_cert{false};
    std::atomic<u32> bad_schemes{0};
    std::atomic<bool> pause_handshake{false};
    std::atomic<bool> handshake_waiting{false};
    int handshake_gate[2] = {-1, -1};
    static void* run_http1(void* raw) {
        auto& peer = *static_cast<H1Peer*>(raw);
        auto* server = peer.server;
        SSL* ssl = nullptr;
        if (server->tls_context) {
            auto created = create_tls_server_ssl(server->tls_context.get(), peer.fd);
            if (created) ssl = created.value();
            if (!ssl || SSL_accept(ssl) != 1) {
                if (ssl) SSL_free(ssl);
                close(peer.fd);
                return nullptr;
            }
        }
        auto send_bytes = [&](const u8* p, u32 n) {
            while (n) {
                const int sent = ssl ? SSL_write(ssl, p, n) : send(peer.fd, p, n, MSG_NOSIGNAL);
                if (sent <= 0) return false;
                p += sent;
                n -= sent;
            }
            return true;
        };
        u8 bytes[16384];
        u32 used = 0;
        HttpParser parser{};
        ParsedRequest request{};
        bool ready = false;
        bool reset_peer = false;
        while (!server->stop.load() && used < sizeof(bytes)) {
            const int n = ssl ? SSL_read(ssl, bytes + used, sizeof(bytes) - used)
                              : recv(peer.fd, bytes + used, sizeof(bytes) - used, 0);
            if (n <= 0) break;
            used += n;
            if (parser.parse(bytes, used, &request) == ParseStatus::Complete) {
                ready = true;
                break;
            }
        }
        u8 accept[16384];
        i64 offers = 0;
        if (ready && request.path.eq(lit_str("/ordinary"))) {
            static constexpr char reply[] =
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            (void)send_bytes(reinterpret_cast<const u8*>(reply), sizeof(reply) - 1);
        } else if (ready && ws_prepare_handshake(
                                bytes, parser.header_end, accept, sizeof(accept), &offers) ==
                                WsHandshakeRequestResult::Ready) {
            server->requests++;
            const u32 mode = server->reply_mode.exchange(0);
            char response[512];
            const int size =
                mode == 12 ? snprintf(response,
                                      sizeof(response),
                                      "HTTP/1.1 101 Switching Protocols\r\nConnection: "
                                      "Upgrade\r\nUpgrade: websocket\r\n"
                                      "Sec-WebSocket-Accept: %.*s\r\n\r\n",
                                      28,
                                      reinterpret_cast<char*>(accept))
                : mode >= 9
                    ? snprintf(
                          response,
                          sizeof(response),
                          mode == 10
                              ? "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n"
                                "%c%c%c\r\n0\r\nx-finished: yes\r\n\r\n"
                          : mode == 11
                              ? "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n%c%c%c"
                              : "HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\n\r\n%c%c%c",
                          0,
                          17,
                          34)
                : mode == 3 ? snprintf(response,
                                       sizeof(response),
                                       "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: "
                                       "close\r\n\r\n")
                            : snprintf(response,
                                       sizeof(response),
                                       "HTTP/1.1 101 Switching Protocols\r\nConnection: "
                                       "Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "
                                       "%.*s\r\nSec-WebSocket-Protocol: %s\r\n\r\n",
                                       28,
                                       reinterpret_cast<char*>(accept),
                                       mode == 1 ? "unoffered" : "chat");
            bool okay = mode != 6;
            if (mode == 7) {
                static constexpr char hints[] = "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n";
                okay = send_bytes(reinterpret_cast<const u8*>(hints), sizeof(hints) - 1);
            }
            if (okay) okay = send_bytes(reinterpret_cast<const u8*>(response), size);
            if (mode == 4) {
                if (ssl) SSL_shutdown(ssl);
                shutdown(peer.fd, SHUT_WR);
            }
            u32 held = used - parser.header_end;
            memmove(bytes, bytes + parser.header_end, held);
            while (!server->stop.load() && mode != 3 && mode < 9) {
                if (!held) {
                    pollfd poller{peer.fd, POLLIN, 0};
                    if ((!ssl || !SSL_pending(ssl)) && poll(&poller, 1, 20) <= 0) continue;
                    const int n = ssl ? SSL_read(ssl, bytes, sizeof(bytes))
                                      : recv(peer.fd, bytes, sizeof(bytes), 0);
                    if (n <= 0) break;
                    held = n;
                }
                if (mode == 6 || mode == 4) {
                    held = 0;
                    continue;
                }
                if (mode == 8) {
                    reset_peer = true;
                    linger reset{1, 0};
                    setsockopt(peer.fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset));
                    break;
                }
                if (mode == 5) {
                    static constexpr u8 wire[] = {0x82, 5, 'h', 'e', 'l', 'l', 'o'};
                    if (held < 11) {
                        const int n = ssl ? SSL_read(ssl, bytes + held, sizeof(bytes) - held)
                                          : recv(peer.fd, bytes + held, sizeof(bytes) - held, 0);
                        if (n <= 0) break;
                        held += n;
                        continue;
                    }
                    if (!send_bytes(wire, sizeof(wire))) break;
                } else if (!send_bytes(bytes, held))
                    break;
                held = 0;
            }
        }
        if (ssl) {
            if (!reset_peer) SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(peer.fd);
        return nullptr;
    }
    Stream* get(int id) {
        for (auto& s : streams)
            if (s.id == id) return &s;
        for (auto& s : streams)
            if (!s.id) {
                s.id = id;
                return &s;
            }
        return nullptr;
    }
    static ssize_t read_data(nghttp2_session* session,
                             int32_t id,
                             uint8_t* buf,
                             size_t len,
                             uint32_t* flags,
                             nghttp2_data_source* source,
                             void*) {
        auto* s = static_cast<Stream*>(source->ptr);
        if (s->websocket_controls && s->len && (s->data[0] & 15u) == 8u) {
            WsFrameHeader header{};
            const auto parsed = ws_parse_header(s->data, s->len, true, &header);
            if (parsed == ParseStatus::Incomplete ||
                (parsed == ParseStatus::Complete &&
                 s->len < header.header_len + static_cast<u64>(header.payload_len)))
                return NGHTTP2_ERR_DEFERRED;
            if (parsed != ParseStatus::Complete || header.opcode != WsOpcode::Close || len < 127)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            const u32 amount = header.header_len + static_cast<u32>(header.payload_len);
            const u32 out_header =
                ws_write_header(buf, WsOpcode::Close, true, false, nullptr, header.payload_len);
            memcpy(buf + out_header, s->data + header.header_len, header.payload_len);
            ws_unmask(buf + out_header, header.payload_len, header.mask_key);
            s->len = 0;
            s->end = true;
            if (nghttp2_session_consume(session, id, amount) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return out_header + static_cast<ssize_t>(header.payload_len);
        }
        if (s->wire_message) {
            static constexpr u8 request[] = {0x82, 0x85, 1, 2, 3, 4, 0x69, 0x67, 0x6f, 0x68, 0x6e};
            static constexpr u8 response[] = {0x82, 5, 'h', 'e', 'l', 'l', 'o'};
            if (s->len < sizeof(request)) return NGHTTP2_ERR_DEFERRED;
            WsFrameHeader frame{};
            if (ws_parse_header(s->data, s->len, true, &frame) != ParseStatus::Complete ||
                frame.opcode != WsOpcode::Binary || frame.payload_len != 5 ||
                s->len != frame.header_len + 5 || len < sizeof(response))
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            ws_unmask(s->data + frame.header_len, 5, frame.mask_key);
            if (memcmp(s->data + frame.header_len, "hello", 5) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            memcpy(buf, response, sizeof(response));
            s->len = 0;
            s->wire_message = false;
            if (nghttp2_session_consume(session, id, sizeof(request)) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            return sizeof(response);
        }
        const u32 n = s->len < len ? s->len : static_cast<u32>(len);
        if (!n && !s->end) return NGHTTP2_ERR_DEFERRED;
        memcpy(buf, s->data, n);
        s->len -= n;
        memmove(s->data, s->data + n, s->len);
        // Release upload credit only after response flow control lets us echo.
        if (n && nghttp2_session_consume(session, id, n) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
        if (!s->len && s->end) {
            if (s->websocket) {
                *flags |= NGHTTP2_DATA_FLAG_EOF;
                return n;
            }
            *flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
            nghttp2_nv trailers[] = {nv("grpc-status", "0"), nv("x-trailer", "present")};
            if (nghttp2_submit_trailer(session, id, trailers, 2) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            s->trailer = true;
        }
        return n;
    }
    static int frame(nghttp2_session* session, const nghttp2_frame* f, void* user) {
        auto* self = static_cast<EchoServer*>(user);
        if (!f->hd.stream_id) return 0;
        auto* s = self->get(f->hd.stream_id);
        if (!s) return NGHTTP2_ERR_CALLBACK_FAILURE;
        if (f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_REQUEST) {
            self->requests++;
            const u32 mode = self->reply_mode.exchange(0);
            if (self->websocket) {
                s->websocket = true;
                s->wire_message = mode == 5 || mode == 13;
                s->websocket_controls = mode == 13;
                s->reset_on_data = mode == 8;
                if (mode == 6) return 0;  // opening response never arrives
                if (mode == 7) {
                    const nghttp2_nv hints[] = {nv(":status", "103"), nv("x-hint", "present")};
                    if (nghttp2_submit_headers(session, 0, s->id, nullptr, hints, 2, nullptr) != 0)
                        return NGHTTP2_ERR_CALLBACK_FAILURE;
                }
                if (mode == 4) {
                    s->end = true;
                    s->discard = true;  // peer keeps sending after our END_STREAM
                }
                nghttp2_nv headers[] = {
                    nv(":status", mode == 3 ? "403" : "200"),
                    nv("sec-websocket-protocol", mode == 1 ? "unoffered" : "chat")};
                nghttp2_data_provider provider{};
                provider.source.ptr = s;
                provider.read_callback = &read_data;
                return nghttp2_submit_response(
                    session, s->id, headers, 2, mode == 3 ? nullptr : &provider);
            }
            if (mode == 2) return NGHTTP2_ERR_CALLBACK_FAILURE;
            if (mode == 1) {
                s->discard = true;
                nghttp2_nv error[] = {nv(":status", "200"),
                                      nv("content-type", "application/grpc"),
                                      nv("grpc-status", "7"),
                                      nv("grpc-message", "denied")};
                return nghttp2_submit_response(session, s->id, error, 4, nullptr);
            }
            if (mode == 3) {
                s->discard = true;
                static char large_value[12000];
                static bool initialized = false;
                if (!initialized) {
                    for (u32 i = 0; i < sizeof(large_value); i++)
                        large_value[i] = static_cast<char>('!' + ((i * 37u) % 94u));
                    initialized = true;
                }
                nghttp2_nv large[] = {nv(":status", "200"),
                                      nv("content-type", "application/grpc"),
                                      nv("grpc-status", "0"),
                                      {reinterpret_cast<uint8_t*>(const_cast<char*>("x-large")),
                                       reinterpret_cast<uint8_t*>(large_value),
                                       7,
                                       sizeof(large_value),
                                       NGHTTP2_NV_FLAG_NONE}};
                return nghttp2_submit_response(session, s->id, large, 4, nullptr);
            }
            if (mode == 4) nghttp2_submit_goaway(session, 0, s->id, NGHTTP2_NO_ERROR, nullptr, 0);
            nghttp2_nv headers[] = {nv(":status", "200"),
                                    nv("content-type", "application/grpc"),
                                    nv("x-meta-bin", "AAEC/w==")};
            nghttp2_data_provider provider{};
            provider.source.ptr = s;
            provider.read_callback = &read_data;
            if (nghttp2_submit_response(session, s->id, headers, 3, &provider) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (f->hd.type == NGHTTP2_RST_STREAM) self->resets++;
        if (f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_HEADERS)
            self->request_trailers++;
        if ((f->hd.type == NGHTTP2_HEADERS || f->hd.type == NGHTTP2_DATA) &&
            (f->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
            s->end = true;
            nghttp2_session_resume_data(session, s->id);
        }
        return 0;
    }
    static int header(nghttp2_session*,
                      const nghttp2_frame*,
                      const uint8_t* name,
                      size_t name_len,
                      const uint8_t* value,
                      size_t value_len,
                      uint8_t,
                      void* user) {
        auto* server = static_cast<EchoServer*>(user);
        if (server->websocket) {
            const Str field{reinterpret_cast<const char*>(name), static_cast<u32>(name_len)};
            if (field.eq(lit_str("connection")) || field.eq(lit_str("upgrade")) ||
                field.eq(lit_str("host")) || field.eq(lit_str("sec-websocket-key")) ||
                field.eq(lit_str("sec-websocket-accept")) || field.eq(lit_str("x-hop")))
                server->bad_websocket_headers++;
        }
        if (name_len != 7 || memcmp(name, ":scheme", 7) != 0) return 0;
        const char* expected = server->tls_context ? "https" : "http";
        if (value_len != strlen(expected) || memcmp(value, expected, value_len) != 0)
            server->bad_schemes++;
        return 0;
    }
    static int data(nghttp2_session* session,
                    uint8_t,
                    int32_t id,
                    const uint8_t* data,
                    size_t len,
                    void* user) {
        auto* s = static_cast<EchoServer*>(user)->get(id);
        if (s && s->reset_on_data) {
            s->reset_on_data = false;
            if (nghttp2_session_consume(session, id, len) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
            return nghttp2_submit_rst_stream(session, 0, id, NGHTTP2_CANCEL);
        }
        if (s && s->discard)
            return nghttp2_session_consume(session, id, len) == 0 ? 0
                                                                  : NGHTTP2_ERR_CALLBACK_FAILURE;
        if (!s || len > sizeof(s->data) - s->len) {
            fprintf(stderr,
                    "echo buffer exhausted: stream=%d buffered=%u incoming=%zu\n",
                    id,
                    s ? s->len : 0,
                    len);
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        memcpy(s->data + s->len, data, len);
        s->len += static_cast<u32>(len);
        nghttp2_session_resume_data(session, id);
        return 0;
    }
    static int closed(nghttp2_session* session, int32_t id, uint32_t, void* user) {
        // A reset may abandon buffered data before read_data can consume it.
        for (auto& stream : static_cast<EchoServer*>(user)->streams) {
            if (stream.id == id && stream.len != 0) {
                const u32 pending = stream.len;
                stream.len = 0;
                return nghttp2_session_consume_connection(session, pending) == 0
                           ? 0
                           : NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }
    nghttp2_session* create_session() {
        nghttp2_session_callbacks* cb = nullptr;
        if (nghttp2_session_callbacks_new(&cb) != 0) return nullptr;
        nghttp2_session_callbacks_set_on_frame_recv_callback(cb, &frame);
        nghttp2_session_callbacks_set_on_header_callback(cb, &header);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, &data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cb, &closed);
        nghttp2_option* option = nullptr;
        if (nghttp2_option_new(&option) != 0) {
            nghttp2_session_callbacks_del(cb);
            return nullptr;
        }
        // Auto WINDOW_UPDATE would acknowledge data still occupying our bounded
        // echo buffer. Couple request credit to actual consumption instead.
        nghttp2_option_set_no_auto_window_update(option, 1);
        nghttp2_session* session = nullptr;
        const int rc = nghttp2_session_server_new2(&session, cb, this, option);
        nghttp2_option_del(option);
        nghttp2_session_callbacks_del(cb);
        if (rc != 0) return nullptr;
        const nghttp2_settings_entry connect{NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1};
        if (nghttp2_submit_settings(session,
                                    0,
                                    websocket && connect_protocol ? &connect : nullptr,
                                    websocket && connect_protocol ? 1 : 0) != 0) {
            nghttp2_session_del(session);
            return nullptr;
        }
        return session;
    }
    static void* run(void* ptr) {
        auto* self = static_cast<EchoServer*>(ptr);
        while (!self->stop.load()) {
            pollfd p{self->listen_fd, POLLIN, 0};
            if (poll(&p, 1, 20) <= 0) continue;
            self->fd = accept(self->listen_fd, nullptr, nullptr);
            if (self->fd < 0) continue;
            self->accepts++;
            if (self->http1) {
                if (self->h1_count == 64) {
                    close(self->fd);
                    continue;
                }
                auto& peer = self->h1_peers[self->h1_count++];
                peer.server = self;
                peer.fd = self->fd;
                set_socket_timeouts(peer.fd, 3);
                peer.started = pthread_create(&peer.thread, nullptr, &run_http1, &peer) == 0;
                if (!peer.started) close(peer.fd);
                self->fd = -1;
                continue;
            }
            for (auto& stream : self->streams) stream = {};
            set_socket_timeouts(self->fd, 2);
            SSL* ssl = nullptr;
            if (self->tls_context) {
                if (self->pause_handshake.load(std::memory_order_acquire)) {
                    self->handshake_waiting.store(true, std::memory_order_release);
                    u8 release = 0;
                    while (read(self->handshake_gate[0], &release, 1) < 0 && errno == EINTR) {
                    }
                    self->handshake_waiting.store(false, std::memory_order_release);
                }
                auto created = create_tls_server_ssl(self->tls_context.get(), self->fd);
                if (created) ssl = created.value();
                if (!ssl || SSL_accept(ssl) != 1) {
                    self->handshake_failures++;
                    if (ssl) SSL_free(ssl);
                    close(self->fd);
                    self->fd = -1;
                    continue;
                }
                const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
                self->saw_sni = name && strcmp(name, "localhost") == 0;
                X509* peer = SSL_get1_peer_certificate(ssl);
                self->saw_client_cert = peer != nullptr;
                if (peer) X509_free(peer);
            }
            nghttp2_session* session = self->create_session();
            if (!session) {
                if (ssl) SSL_free(ssl);
                close(self->fd);
                self->fd = -1;
                continue;
            }
            flush_session(session, self->fd, ssl);
            while (!self->stop.load()) {
                pollfd r{self->fd, POLLIN, 0};
                if ((!ssl || !SSL_has_pending(ssl)) && poll(&r, 1, 20) <= 0) continue;
                u8 bytes[16384];
                const ssize_t n = ssl ? SSL_read(ssl, bytes, sizeof(bytes))
                                      : recv(self->fd, bytes, sizeof(bytes), 0);
                if (n <= 0 || nghttp2_session_mem_recv(session, bytes, n) != n ||
                    !flush_session(session, self->fd, ssl))
                    break;
            }
            nghttp2_session_del(session);
            if (ssl) SSL_free(ssl);
            close(self->fd);
            self->fd = -1;
        }
        return nullptr;
    }
    bool start(bool tls = false, bool mutual = false, bool h2 = true) {
        if (tls) {
            auto context = create_tls_server_context(RUT_GRPC_FIXTURES "/localhost_cert.pem",
                                                     RUT_GRPC_FIXTURES "/localhost_key.pem",
                                                     h2);
            if (!context) return false;
            tls_context = context.value().take();
            if (mutual) {
                if (SSL_CTX_load_verify_locations(tls_context->ssl_ctx.get(),
                                                  RUT_GRPC_FIXTURES "/localhost_cert.pem",
                                                  nullptr) != 1)
                    return false;
                SSL_CTX_set_verify(tls_context->ssl_ctx.get(),
                                   SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                                   nullptr);
            }
        }
        listen_fd = create_listen_socket(0).value_or(-1);
        if (listen_fd < 0) return false;
        if (pause_handshake.load(std::memory_order_relaxed) && pipe(handshake_gate) != 0)
            return false;
        started = pthread_create(&thread, nullptr, &run, this) == 0;
        return started;
    }
    ~EchoServer() {
        stop = true;
        if (handshake_gate[1] >= 0) {
            const u8 release = 1;
            (void)write(handshake_gate[1], &release, 1);
        }
        if (started) pthread_join(thread, nullptr);
        for (auto& peer : h1_peers)
            if (peer.started) pthread_join(peer.thread, nullptr);
        if (handshake_gate[0] >= 0) close(handshake_gate[0]);
        if (handshake_gate[1] >= 0) close(handshake_gate[1]);
        if (listen_fd >= 0) close(listen_fd);
    }
};
struct Client {
    SSL_CTX* tls_context = nullptr;
    SSL* ssl = nullptr;
    std::atomic<u32> tls_connect_retries{0};
    std::atomic<bool> tls_connecting{false};
    struct Rpc {
        u32 sent = 0, received = 0, size = 0;
        u32 status = 99;
        u32 http_status = 0;
        u32 reset_error = 0;
        bool wire_message = false;
        bool request_trailer = false, end = true, response_end = false, closed = false, ok = false,
             meta = false, trailer = false;
    } rpcs[18];
    nghttp2_session* session = nullptr;
    bool goaway = false;
    int fd = -1;
    static u8 byte_at(u32 i) { return static_cast<u8>((i * 17 + i / 256) & 255); }
    static ssize_t data(nghttp2_session* session,
                        int32_t sid,
                        uint8_t* out,
                        size_t cap,
                        uint32_t* flags,
                        nghttp2_data_source* source,
                        void*) {
        auto* rpc = static_cast<Rpc*>(source->ptr);
        u32 n = rpc->size - rpc->sent;
        if (n > cap) n = static_cast<u32>(cap);
        if (!n && !rpc->end) return NGHTTP2_ERR_DEFERRED;
        static constexpr u8 wire[] = {0x82, 0x85, 1, 2, 3, 4, 0x69, 0x67, 0x6f, 0x68, 0x6e};
        for (u32 i = 0; i < n; i++)
            out[i] = rpc->wire_message ? wire[rpc->sent + i] : byte_at(rpc->sent + i);
        rpc->sent += n;
        if (rpc->sent == rpc->size && rpc->end) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            if (rpc->request_trailer) {
                *flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
                nghttp2_nv trailer[] = {nv("x-request-end", "present")};
                if (nghttp2_submit_trailer(session, sid, trailer, 1) != 0)
                    return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        return n;
    }
    static int receive(
        nghttp2_session*, uint8_t, int32_t sid, const uint8_t* data, size_t len, void* ctx) {
        auto& rpc = static_cast<Client*>(ctx)->rpcs[(sid - 1) / 2];
        static constexpr u8 wire[] = {0x82, 5, 'h', 'e', 'l', 'l', 'o'};
        for (u32 i = 0; i < len; i++) {
            const u32 at = rpc.received + i;
            if (rpc.wire_message && at >= sizeof(wire)) return NGHTTP2_ERR_CALLBACK_FAILURE;
            if (data[i] != (rpc.wire_message ? wire[at] : byte_at(at)))
                return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        rpc.received += static_cast<u32>(len);
        return 0;
    }
    static int header(nghttp2_session*,
                      const nghttp2_frame* f,
                      const uint8_t* name,
                      size_t n,
                      const uint8_t* value,
                      size_t v,
                      uint8_t,
                      void* ctx) {
        auto& rpc = static_cast<Client*>(ctx)->rpcs[(f->hd.stream_id - 1) / 2];
        if (n == 7 && memcmp(name, ":status", n) == 0) {
            rpc.http_status = 0;
            for (size_t i = 0; i < v; ++i) rpc.http_status = rpc.http_status * 10 + value[i] - '0';
        }
        if (n == 11 && memcmp(name, "grpc-status", n) == 0) {
            rpc.ok = v == 1 && *value == '0';
            rpc.status = 0;
            for (size_t i = 0; i < v; i++) rpc.status = rpc.status * 10 + value[i] - '0';
        }
        if (n == 10 && memcmp(name, "x-meta-bin", n) == 0)
            rpc.meta = v == 8 && memcmp(value, "AAEC/w==", 8) == 0;
        if (n == 9 && memcmp(name, "x-trailer", n) == 0)
            rpc.trailer = v == 7 && memcmp(value, "present", 7) == 0;
        return 0;
    }
    static int frame(nghttp2_session*, const nghttp2_frame* f, void* ctx) {
        if (f->hd.type == NGHTTP2_GOAWAY) static_cast<Client*>(ctx)->goaway = true;
        if ((f->hd.type == NGHTTP2_HEADERS || f->hd.type == NGHTTP2_DATA) &&
            (f->hd.flags & NGHTTP2_FLAG_END_STREAM))
            static_cast<Client*>(ctx)->rpcs[(f->hd.stream_id - 1) / 2].response_end = true;
        return 0;
    }
    static int closed(nghttp2_session*, int32_t sid, uint32_t error, void* ctx) {
        static_cast<Client*>(ctx)->rpcs[(sid - 1) / 2].closed = true;
        static_cast<Client*>(ctx)->rpcs[(sid - 1) / 2].reset_error = error;
        return 0;
    }
    bool init(u16 port, bool tls = false, const char* client_name = "client") {
        auto report_init_failure = [&](const char* stage, int result, int tls_error = 0) {
            const int saved_errno = errno;
            const unsigned long openssl_error = ERR_get_error();
            char openssl_message[256]{};
            if (openssl_error != 0)
                ERR_error_string_n(openssl_error, openssl_message, sizeof(openssl_message));
            fprintf(stderr,
                    "grpc test client %s init failed at %s: port=%u fd=%d result=%d "
                    "tls_error=%d errno=%d retries=%u openssl_error=%s\n",
                    client_name,
                    stage,
                    port,
                    fd,
                    result,
                    tls_error,
                    saved_errno,
                    tls_connect_retries.load(std::memory_order_relaxed),
                    openssl_message[0] ? openssl_message : "none");
            return false;
        };
        ERR_clear_error();
        fd = connect_to(port);
        if (fd < 0) return report_init_failure("connect", fd);
        set_socket_timeouts(fd, 5);
        if (tls) {
            tls_context = SSL_CTX_new(TLS_client_method());
            if (!tls_context) return report_init_failure("SSL_CTX_new", 0);
            ssl = SSL_new(tls_context);
            const u8 alpn[] = {2, 'h', '2'};
            if (!ssl) return report_init_failure("SSL_new", 0);
            if (!SSL_set_fd(ssl, fd)) return report_init_failure("SSL_set_fd", 0);
            const int alpn_rc = SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
            if (alpn_rc != 0) return report_init_failure("SSL_set_alpn_protos", alpn_rc);
            const u64 tls_deadline = monotonic_us() + 5000000;
            int connect_rc = 0, connect_errno = 0, tls_error = 0;
            unsigned long openssl_error = 0;
            tls_connecting.store(true, std::memory_order_release);
            const bool connected = grpc_test_ssl_call(ssl,
                                                      fd,
                                                      tls_deadline,
                                                      &connect_rc,
                                                      &connect_errno,
                                                      &tls_error,
                                                      &openssl_error,
                                                      &tls_connect_retries,
                                                      [&] { return SSL_connect(ssl); });
            tls_connecting.store(false, std::memory_order_release);
            if (!connected) {
                errno = connect_errno;
                return report_init_failure("SSL_connect", connect_rc, tls_error);
            }
            set_socket_timeouts(fd, 5);
        }
        if (!init_session()) return report_init_failure("nghttp2_session", 0);
        return true;
    }
    bool init_session() {
        nghttp2_session_callbacks* cb = nullptr;
        if (nghttp2_session_callbacks_new(&cb) != 0) return false;
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, &receive);
        nghttp2_session_callbacks_set_on_header_callback(cb, &header);
        nghttp2_session_callbacks_set_on_stream_close_callback(cb, &closed);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cb, &frame);
        const int rc = nghttp2_session_client_new(&session, cb, this);
        nghttp2_session_callbacks_del(cb);
        return rc == 0 && nghttp2_submit_settings(session, 0, nullptr, 0) == 0;
    }
    int request(u32 index,
                u32 bytes,
                bool end,
                const char* timeout = nullptr,
                bool jit_forward = false,
                bool jit_timer_forward = false,
                const char* path_override = nullptr) {
        rpcs[index].size = bytes;
        rpcs[index].end = end;
        static thread_local char content_length[16];
        nghttp2_nv headers[8] = {nv(":method", "POST"),
                                 nv(":scheme", "http"),
                                 nv(":authority", "grpc.test"),
                                 nv(":path",
                                    path_override       ? path_override
                                    : jit_timer_forward ? "/jitwait.Echo/Call"
                                    : jit_forward       ? "/jit.Echo/Call"
                                                        : "/test.Echo/Call"),
                                 nv("content-type", "application/grpc+proto"),
                                 nv("te", "trailers"),
                                 nv("grpc-timeout", timeout ? timeout : "1H")};
        if (jit_forward) {
            snprintf(content_length, sizeof(content_length), "%u", bytes);
            headers[7] = nv("content-length", content_length);
        }
        nghttp2_data_provider provider{};
        provider.source.ptr = &rpcs[index];
        provider.read_callback = &data;
        return nghttp2_submit_request(session, nullptr, headers, 7, &provider, nullptr);
    }
    int websocket_request(u32 index,
                          u32 bytes,
                          const char* path = "/ws",
                          const char* protocol = "chat") {
        rpcs[index].size = bytes;
        rpcs[index].end = false;
        const nghttp2_nv headers[] = {nv(":method", "CONNECT"),
                                      nv(":protocol", "websocket"),
                                      nv(":scheme", ssl ? "https" : "http"),
                                      nv(":authority", "ws.test"),
                                      nv(":path", path),
                                      nv("sec-websocket-version", "13"),
                                      nv("sec-websocket-protocol", protocol)};
        nghttp2_data_provider provider{};
        provider.source.ptr = &rpcs[index];
        provider.read_callback = &data;
        return nghttp2_submit_request(session, nullptr, headers, 7, &provider, nullptr);
    }
    bool connect_settings() {
        const u64 deadline = monotonic_us() + 2000000;
        while (monotonic_us() < deadline) {
            if (nghttp2_session_get_remote_settings(session,
                                                    NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL))
                return true;
            if (!step()) return false;
        }
        return false;
    }
    bool step() {
        if (!flush_session(session, fd, ssl)) return false;
        pollfd p{fd, POLLIN, 0};
        const int ready = ssl && SSL_pending(ssl) ? 1 : poll(&p, 1, 100);
        if (ready == 0) return true;
        if (ready < 0) return errno == EINTR;
        u8 bytes[32768];
        const i32 n = ssl ? SSL_read(ssl, bytes, sizeof(bytes))
                          : recv_timeout(fd, reinterpret_cast<char*>(bytes), sizeof(bytes), 1000);
        const ssize_t processed = n > 0 ? nghttp2_session_mem_recv(session, bytes, n) : -999;
        if (!(n > 0 && processed == n))
            fprintf(stderr,
                    "step n=%d processed=%zd tls_error=%d errno=%d\n",
                    n,
                    processed,
                    ssl ? SSL_get_error(ssl, n) : 0,
                    errno);
        return n > 0 && processed == n;
    }
    bool until(u32 index, bool complete) {
        const u64 deadline = monotonic_us() + 5000000;
        while (monotonic_us() < deadline) {
            const auto& rpc = rpcs[index];
            if (complete ? rpc.response_end : rpc.received == (rpc.wire_message ? 7 : rpc.size))
                return true;
            if (!step()) {
                fprintf(stderr,
                        "rpc %u failed: received=%u status=%u end=%d goaway=%d\n",
                        index,
                        rpc.received,
                        rpc.status,
                        rpc.response_end,
                        goaway);
                return false;
            }
        }
        fprintf(stderr, "rpc %u timed out\n", index);
        return false;
    }
    ~Client() {
        if (session) nghttp2_session_del(session);
        if (ssl) SSL_free(ssl);
        if (tls_context) SSL_CTX_free(tls_context);
        if (fd >= 0) close(fd);
    }
};

[[maybe_unused]] u64 websocket_denied(void*, jit::HandlerCtx*, const u8*, u32, void*) {
    return jit::HandlerResult::make_status(403).pack();
}
[[maybe_unused]] WsFrameAction websocket_forward_message(void*, WsOpcode, const u8*, u64, bool) {
    return WsFrameAction::Forward;
}

// Test the opaque transport with byte-exact DATA spanning several flow-control
// windows. Codec/inspection tests separately validate the WebSocket frames.
template <typename Loop>
void websocket_h2_case(rut::test::TestCase* _tc,
                       bool tls,
                       bool upstream_support = true,
                       bool opening_timeout = false,
                       bool http1 = false) {
#if RUT_ENABLE_WEBSOCKET
    auto server = rut::make_mapped<EchoServer>();
    server->websocket = true;
    server->http1 = http1;
    server->connect_protocol = upstream_support;
    if (opening_timeout) server->reply_mode = 6;
    REQUIRE(server->start(tls, false, !http1));
    auto shard = rut::make_mapped<Shard<Loop>>();
    const int lfd = create_listen_socket(0).value_or(-1);
    REQUIRE(lfd >= 0);
    if (!shard->init(0, lfd).has_value()) {
        close(lfd);
        SKIP("backend unavailable");
    }
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("chat", 0x7f000001, get_port(server->listen_fd)).has_value());
    cfg->upstreams[0].http2 = !http1;
    if (tls) {
        cfg->upstreams[0].tls.enabled = true;
        strcpy(cfg->upstreams[0].tls.ca, RUT_GRPC_FIXTURES "/localhost_cert.pem");
        strcpy(cfg->upstreams[0].tls.server_name, "localhost");
    }
    REQUIRE(cfg->add_proxy("/ws", 'C', 0));
    REQUIRE(cfg->add_proxy("/ordinary", 'G', 0));
    REQUIRE(cfg->add_jit_handler("/jit", 'C', &grpc_jit_forward, false));
    REQUIRE(cfg->add_jit_handler("/deny", 'C', &websocket_denied, false));
    REQUIRE(cfg->add_ws_terminate("/inspect", 'C', 0, &websocket_forward_message, 1024));
    REQUIRE(cfg->add_ws_terminate("/required", 'C', 0, &websocket_forward_message, 1024));
    cfg->routes[cfg->route_count - 1].ws_subprotocol = lit_str("chat");
    REQUIRE(cfg->add_static("/health", 'G', 204));
    shard->route_config = PinnedConfigSlot::borrowed(cfg.get());
    if (opening_timeout) shard->loop->upstream_timeout = 1;
#if RUT_GRPC_JIT || RUT_GRPC_NATIVE
    WebSocketWireProgram compiled;
    if (!tls || WebSocketWireProgram::kNative) {
        char source[4096];
        const int len = snprintf(
            source,
            sizeof(source),
            "let closedCounts = Cache<IP, i64>(capacity: 64)\n"
            "upstream chat { host: \"127.0.0.1\", port: %u%s%s }\n"
            "route \"/ws\" { return websocket(chat) }\n"
            "route \"/jit\" { guard req.header(\"x-deny\").or(\"no\") == \"no\" "
            "else { return 403 } return websocket(chat) }\n"
            "route \"/deny\" { return 403 }\n"
            "route \"/inspect\" { return websocket(chat) { message in "
            "guard message.connection.subprotocol == \"chat\" else { message.close(1008) } "
            "message.forward(message.payload) } onOpen: { connection in "
            "guard connection.remotePort > 0 else { connection.close(1008) } } "
            "onClose: { closed in "
            "guard closed.code == 1006 && !closed.wasClean else { return } "
            "let key = closed.connection.remoteAddr "
            "closedCounts.set(key, closedCounts.get(key).or(0) &+ 1) } }\n"
            "route \"/required\" { return websocket(chat, subprotocol: \"chat\") "
            "{ message in message.forward() } }\n"
            "route GET \"/health\" { return 204 }\n"
            "route GET \"/ordinary\" { return forward(chat, load_balance: .roundRobin) }\n"
            "route GET \"/closed\" { if closedCounts.get(req.remoteAddr).or(0) == 1 "
            "{ return 204 } else { return 500 } }\n",
            get_port(server->listen_fd),
            http1 ? "" : ", protocol: .http2",
            tls ? ", tls: { ca: \"" RUT_GRPC_FIXTURES
                  "/localhost_cert.pem\", "
                  "server_name: \"localhost\" }"
                : "");
        REQUIRE(len > 0 && static_cast<u32>(len) < sizeof(source));
        REQUIRE(compiled.load(source, static_cast<u32>(len)));
        shard->route_config = PinnedConfigSlot::borrowed(&compiled.program->config);
    }
#endif
    TlsServerOwner tls_server;
    if (tls) {
        auto context = create_tls_server_context(
            RUT_GRPC_FIXTURES "/localhost_cert.pem", RUT_GRPC_FIXTURES "/localhost_key.pem", true);
        REQUIRE(context);
        tls_server = context.value().take();
        shard->loop->tls_server = tls_server.get();
    }
    REQUIRE(shard->spawn(-1).has_value());
    {
        Client client;
        const bool connected = client.init(get_port(lfd), tls) && client.connect_settings();
        CHECK(connected);
        if (connected) {
            CHECK_EQ(client.websocket_request(0, 200000), 1);
            if (opening_timeout) {
                CHECK(client.until(0, true));
                CHECK_EQ(client.rpcs[0].http_status, 504u);
                CHECK_EQ(server->requests.load(), 1u);
                const nghttp2_nv health[] = {nv(":method", "GET"),
                                             nv(":scheme", "http"),
                                             nv(":authority", "ws.test"),
                                             nv(":path", "/health")};
                CHECK_EQ(
                    nghttp2_submit_request(client.session, nullptr, health, 4, nullptr, nullptr),
                    3);
                CHECK(client.until(1, true));
                CHECK_EQ(client.rpcs[1].http_status, 204u);
                CHECK(!client.goaway);
            } else if (!upstream_support) {
                CHECK(client.until(0, true));
                CHECK_EQ(client.rpcs[0].http_status, 503u);
                CHECK_EQ(server->requests.load(), 0u);
            } else {
                const bool echo = client.until(0, false);
                CHECK(echo);
                CHECK_EQ(client.rpcs[0].http_status, 200u);
                CHECK(!client.rpcs[0].response_end);
                if (echo) {
                    // A local HTTP response must not wait for the live tunnel.
                    const nghttp2_nv health[] = {nv(":method", "GET"),
                                                 nv(":scheme", "http"),
                                                 nv(":authority", "ws.test"),
                                                 nv(":path", "/health")};
                    CHECK_EQ(nghttp2_submit_request(
                                 client.session, nullptr, health, 4, nullptr, nullptr),
                             3);
                    CHECK(client.until(1, true));
                    CHECK_EQ(client.rpcs[1].http_status, 204u);
                    CHECK_EQ(client.websocket_request(2, 80000, "/jit"), 5);
                    CHECK(client.until(2, false));
                    CHECK_EQ(client.rpcs[2].http_status, 200u);
                    CHECK_EQ(server->accepts.load(), http1 ? 2u : 1u);
                    CHECK_EQ(nghttp2_submit_rst_stream(client.session, 0, 1, NGHTTP2_CANCEL), 0);
                    CHECK(flush_session(client.session, client.fd, client.ssl));
                    client.rpcs[2].size = 160000;
                    client.rpcs[2].end = true;
                    CHECK_EQ(nghttp2_session_resume_data(client.session, 5), 0);
                    CHECK(client.until(2, true));
                    CHECK_EQ(client.rpcs[2].received, 160000u);
                    CHECK_EQ(client.rpcs[2].reset_error, 0u);
                    server->reply_mode = 1;  // unoffered selected subprotocol
                    CHECK_EQ(client.websocket_request(3, 0), 7);
                    CHECK(client.until(3, true));
                    CHECK_EQ(client.rpcs[3].http_status, 502u);
                    server->reply_mode = 3;
                    CHECK_EQ(client.websocket_request(4, 0), 9);
                    CHECK(client.until(4, true));
                    CHECK_EQ(client.rpcs[4].http_status, 403u);
                    const u32 requests = server->requests.load();
                    CHECK_EQ(client.websocket_request(5, 0, "/deny"), 11);
                    CHECK(client.until(5, true));
                    CHECK_EQ(client.rpcs[5].http_status, 403u);
                    server->reply_mode = 5;
                    client.rpcs[6].wire_message = true;
                    CHECK_EQ(client.websocket_request(6, 11, "/inspect"), 13);
                    CHECK(client.until(6, false));
                    CHECK_EQ(client.rpcs[6].http_status, 200u);
                    CHECK_EQ(server->requests.load(), requests + 1);
                    CHECK_EQ(nghttp2_submit_rst_stream(client.session, 0, 13, NGHTTP2_CANCEL), 0);
                    CHECK(flush_session(client.session, client.fd, client.ssl));
                    // Server half-closes first; the client can still finish its
                    // upload. Only this stream gets END_STREAM, not TCP FIN.
                    server->reply_mode = 4;
                    CHECK_EQ(client.websocket_request(7, 0), 15);
                    CHECK(client.until(7, true));
                    CHECK_EQ(client.rpcs[7].http_status, 200u);
                    CHECK(!client.rpcs[7].closed);
                    client.rpcs[7].size = 32;
                    client.rpcs[7].end = true;
                    CHECK_EQ(nghttp2_session_resume_data(client.session, 15), 0);
                    const u64 until_closed = monotonic_us() + 2000000;
                    while (!client.rpcs[7].closed && monotonic_us() < until_closed)
                        if (!client.step()) break;
                    CHECK(client.rpcs[7].closed);
                    CHECK_EQ(client.rpcs[7].reset_error, 0u);
                    server->reply_mode = 5;
                    client.rpcs[8].wire_message = true;
                    CHECK_EQ(client.websocket_request(8, 11), 17);
                    CHECK(client.until(8, false));
                    CHECK_EQ(client.rpcs[8].http_status, 200u);
                    CHECK_EQ(client.rpcs[8].received, 7u);
                    CHECK_EQ(nghttp2_submit_rst_stream(client.session, 0, 17, NGHTTP2_CANCEL), 0);
                    CHECK(flush_session(client.session, client.fd, client.ssl));
                    server->reply_mode = 7;
                    CHECK_EQ(client.websocket_request(9, 32), 19);
                    CHECK(client.until(9, false));
                    CHECK_EQ(client.rpcs[9].http_status, 200u);
                    CHECK_EQ(nghttp2_submit_rst_stream(client.session, 0, 19, NGHTTP2_CANCEL), 0);
                    CHECK(flush_session(client.session, client.fd, client.ssl));
                    server->reply_mode = 8;
                    CHECK_EQ(client.websocket_request(10, 32), 21);
                    const u64 reset_until = monotonic_us() + 2000000;
                    while (!client.rpcs[10].closed && monotonic_us() < reset_until)
                        if (!client.step()) break;
                    CHECK(client.rpcs[10].closed);
                    CHECK_EQ(client.rpcs[10].http_status, 200u);
                    CHECK_EQ(client.rpcs[10].reset_error, static_cast<u32>(NGHTTP2_CANCEL));
                    const u32 before_missing_offer = server->requests.load();
                    CHECK_EQ(client.websocket_request(11, 0, "/required", "other"), 23);
                    CHECK(client.until(11, true));
                    CHECK_EQ(client.rpcs[11].http_status, 400u);
                    CHECK_EQ(server->requests.load(), before_missing_offer);
                    if (http1) {
                        for (u32 mode = 9; mode <= 11; ++mode) {
                            const u32 index = mode + 3;
                            server->reply_mode = mode;
                            CHECK_EQ(client.websocket_request(index, 3),
                                     static_cast<i32>(2 * index + 1));
                            CHECK(client.until(index, true));
                            CHECK_EQ(client.rpcs[index].http_status, 403u);
                            CHECK_EQ(client.rpcs[index].received, 3u);
                            CHECK_EQ(client.rpcs[index].reset_error, 0u);
                        }
                        server->reply_mode = 12;  // required selection omitted by upstream
                        CHECK_EQ(client.websocket_request(15, 0, "/required"), 31);
                        CHECK(client.until(15, true));
                        CHECK_EQ(client.rpcs[15].http_status, 502u);
                        if (tls) {
                            const u32 accepted = server->accepts.load();
                            const nghttp2_nv ordinary[] = {nv(":method", "GET"),
                                                           nv(":scheme", "https"),
                                                           nv(":authority", "ws.test"),
                                                           nv(":path", "/ordinary")};
                            CHECK_EQ(nghttp2_submit_request(
                                         client.session, nullptr, ordinary, 4, nullptr, nullptr),
                                     33);
                            CHECK(client.until(16, true));
                            CHECK_EQ(client.rpcs[16].http_status, 200u);
                            CHECK_EQ(server->accepts.load(), accepted + 1);
                        }
                    }
#if RUT_GRPC_JIT || RUT_GRPC_NATIVE
                    if (!tls || WebSocketWireProgram::kNative) {
                        const nghttp2_nv kClosed[] = {nv(":method", "GET"),
                                                      nv(":scheme", tls ? "https" : "http"),
                                                      nv(":authority", "ws.test"),
                                                      nv(":path", "/closed")};
                        const u32 kObserver = http1 ? (tls ? 17u : 16u) : 12u;
                        CHECK_EQ(nghttp2_submit_request(
                                     client.session, nullptr, kClosed, 4, nullptr, nullptr),
                                 static_cast<i32>(kObserver * 2 + 1));
                        CHECK(client.until(kObserver, true));
                        CHECK_EQ(client.rpcs[kObserver].http_status, 204u);
                    }
#endif
                    CHECK(!client.goaway);
                }
            }
        }
    }
    shard->stop();
    shard->join();
    shard->loop->force_close_all();
    if (shard->loop->listen_fd >= 0) {
        close(shard->loop->listen_fd);
        shard->loop->listen_fd = -1;
    }
    shard->shutdown();
#else
    (void)tls;
    (void)upstream_support;
    (void)opening_timeout;
    (void)http1;
    SKIP("WebSocket disabled");
#endif
}

TEST(http2_websocket, opaque_duplex_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, false);
}
TEST(http2_websocket, opaque_duplex_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, false);
}
TEST(http2_websocket, tls_duplex_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, true);
}
TEST(http2_websocket, tls_duplex_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, true);
}
TEST(http2_websocket, missing_upstream_setting_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, false, false);
}
TEST(http2_websocket, missing_upstream_setting_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, false, false);
}
TEST(http2_websocket, opening_timeout_preserves_siblings_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, false, true, true);
}
TEST(http2_websocket, opening_timeout_preserves_siblings_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, false, true, true);
}
TEST(http2_websocket, http1_bridge_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, false, true, false, true);
}
TEST(http2_websocket, http1_bridge_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, false, true, false, true);
}
TEST(http2_websocket, http1_tls_bridge_epoll) {
    websocket_h2_case<EpollEventLoop>(_tc, true, true, false, true);
}
TEST(http2_websocket, http1_tls_bridge_iouring) {
    websocket_h2_case<IoUringEventLoop>(_tc, true, true, false, true);
}

TEST(http2_websocket, http1_response_header_slots_and_name_scratch) {
    constexpr char kWire[] =
        "HTTP/1.1 403 Forbidden\r\n"
        "X: value\r\n"
        "X-LaSt: tail\r\n"
        "Connection: close\r\n\r\n";
    ParsedResponse response{};
    HttpResponseParser parser{};
    REQUIRE(parser.parse(reinterpret_cast<const u8*>(kWire), sizeof(kWire) - 1, &response) ==
            ParseStatus::Complete);
    REQUIRE(response.header_count == 3);

    constexpr auto kRepeatedCount = range_constant<Http2Conn::kMaxHeadersPerReq - 2>();
    constexpr auto kConnectionSlot = kRepeatedCount + range_constant<1>();
    constexpr auto kTailOffset = range_constant<3>() + kRepeatedCount;
    constexpr auto kScratchSize = kTailOffset + range_constant<lit_str("X-LaSt").len.value()>();
    const auto repeated = response.headers[0];
    const auto tail = response.headers[1];
    const auto connection = response.headers[2];
    checked_index_range<kMaxHeaders> repeated_slots;
    REQUIRE(decltype(repeated_slots)::try_make(kRepeatedCount.value(), &repeated_slots));
    for (const auto slot : repeated_slots) slot.at(response.headers) = repeated;
    kRepeatedCount.at(response.headers) = tail;
    kConnectionSlot.at(response.headers) = connection;
    response.header_count = kMaxHeaders;

    Connection c{};
    GrpcExchange x{};
    hpack::Header headers[Http2Conn::kMaxHeadersPerReq]{};
    char names[(kScratchSize + range_constant<1>()).value()];
    i64 count = 0;
    memset(names, '#', sizeof(names));
    REQUIRE(h2ws_h1_response_headers(c, x, response, headers, &count, names, kScratchSize.value()));
    CHECK_EQ(count, Http2Conn::kMaxHeadersPerReq);
    CHECK(headers[0].name.eq(lit_str(":status")));
    CHECK(headers[0].value.eq(lit_str("403")));
    CHECK(kConnectionSlot.at(headers).name.eq(lit_str("x-last")));
    CHECK(kConnectionSlot.at(headers).value.eq(lit_str("tail")));
    CHECK_EQ(kScratchSize.at(names), '#');

    memset(names, '#', sizeof(names));
    kConnectionSlot.at(headers) = {lit_str("sentinel"), {}};
    CHECK_FALSE(h2ws_h1_response_headers(
        c, x, response, headers, &count, names, (kScratchSize - range_constant<1>()).value()));
    CHECK_EQ(count, kConnectionSlot.value());
    CHECK(kConnectionSlot.at(headers).name.eq(lit_str("sentinel")));
    CHECK_EQ(kTailOffset.at(names), '#');

    kConnectionSlot.at(response.headers) = repeated;
    CHECK_FALSE(h2ws_h1_response_headers(c, x, response, headers, &count, names, sizeof(names)));
    CHECK_EQ(count, Http2Conn::kMaxHeadersPerReq);
    CHECK(kConnectionSlot.at(headers).name.eq(lit_str("x-last")));
    CHECK_EQ(kScratchSize.at(names), '#');

    c.resp_status = 418;
    names[0] = '#';
    count = 0;
    response.header_count = kMaxHeaders + 1;
    CHECK_FALSE(h2ws_h1_response_headers(c, x, response, headers, &count, names, sizeof(names)));
    CHECK_EQ(c.resp_status, 418);
    CHECK_EQ(count, 0u);
    CHECK_EQ(names[0], '#');
}

TEST(http2_websocket, http1_response_connection_nomination_matches_exact_tokens) {
    constexpr char kWire[] =
        "HTTP/1.1 403 Forbidden\r\n"
        "X-ExAcT: hidden\r\n"
        "X-VeRsIoN: forwarded\r\n"
        "Connection: , \tX-EXACT \t, x-version/1, \t\r\n"
        "Content-Length: 0\r\n\r\n";
    ParsedResponse response{};
    HttpResponseParser parser{};
    REQUIRE(parser.parse(reinterpret_cast<const u8*>(kWire), sizeof(kWire) - 1, &response) ==
            ParseStatus::Complete);
    Connection c{};
    GrpcExchange x{};
    hpack::Header headers[Http2Conn::kMaxHeadersPerReq]{};
    char names[16];
    i64 count = 0;
    REQUIRE(h2ws_h1_response_headers(c, x, response, headers, &count, names, sizeof(names)));
    REQUIRE(count == 2);
    CHECK(headers[1].name.eq(lit_str("x-version")));
    CHECK(headers[1].value.eq(lit_str("forwarded")));
    CHECK(c.resp_body_mode == BodyMode::ContentLength);
    CHECK_EQ(c.resp_body_remaining, 0);
}

struct H1WebSocketClient {
    int fd = -1;
    bool eof = false;
    int last_ssl_error = SSL_ERROR_NONE;
    template <typename Call>
    int tls_io(Call&& call) {
        int result = -1, error_number = 0;
        unsigned long openssl_error = 0;
        (void)grpc_test_ssl_call(ssl,
                                 fd,
                                 monotonic_us() + 3000000,
                                 &result,
                                 &error_number,
                                 &last_ssl_error,
                                 &openssl_error,
                                 nullptr,
                                 call);
        errno = error_number;
        return result;
    }
    SSL_CTX* context = nullptr;
    SSL* ssl = nullptr;
    u8 bytes[16384]{};
    u32 used = 0, offset = 0;
    bool init(u16 port, bool tls) {
        fd = connect_to(port);
        if (fd < 0) return false;
        set_socket_timeouts(fd, 3);
        if (tls) {
            context = SSL_CTX_new(TLS_client_method());
            if (!context) return false;
            SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
            ssl = SSL_new(context);
            if (!ssl || SSL_set_fd(ssl, fd) != 1 || tls_io([&] { return SSL_connect(ssl); }) != 1)
                return false;
        }
        return true;
    }
    bool send_bytes(const u8* data, u32 length) {
        if (!ssl) return write_all_fd(fd, data, length);
        while (length) {
            const int n = tls_io([&] { return SSL_write(ssl, data, length); });
            if (n <= 0) return false;
            data += n;
            length -= n;
        }
        return true;
    }
    bool read_more() {
        if (used == sizeof(bytes)) return false;
        int n;
        if (ssl)
            n = tls_io([&] { return SSL_read(ssl, bytes + used, sizeof(bytes) - used); });
        else {
            do {
                n = recv(fd, bytes + used, sizeof(bytes) - used, 0);
            } while (n < 0 && errno == EINTR);
        }
        if (n <= 0) {
            eof = n == 0 && (!ssl || last_ssl_error == SSL_ERROR_ZERO_RETURN);
            return false;
        }
        used += n;
        return true;
    }
    bool header(ParsedResponse* out) {
        HttpResponseParser parser{};
        for (;;) {
            const auto parsed = parser.parse(bytes, used, out);
            if (parsed == ParseStatus::Complete) {
                offset = parser.header_end;
                return true;
            }
            if (parsed != ParseStatus::Incomplete || !read_more()) return false;
        }
    }
    bool body(const u8* expected, u32 length) {
        while (used - offset < length)
            if (!read_more()) return false;
        const bool matches = memcmp(bytes + offset, expected, length) == 0;
        offset += length;
        return matches;
    }
    ~H1WebSocketClient() {
        if (ssl) SSL_free(ssl);
        if (context) SSL_CTX_free(context);
        if (fd >= 0) close(fd);
    }
};

template <typename Loop>
void h1_websocket_h2_case(rut::test::TestCase* _tc,
                          bool tls,
                          bool inspect,
                          bool upstream_support = true,
                          bool opening_timeout = false) {
#if RUT_ENABLE_WEBSOCKET
    auto server = rut::make_mapped<EchoServer>();
    server->websocket = true;
    server->connect_protocol = upstream_support;
    REQUIRE(server->start(tls));
    auto shard = rut::make_mapped<Shard<Loop>>();
    const int lfd = create_listen_socket(0).value_or(-1);
    REQUIRE(lfd >= 0);
    if (!shard->init(0, lfd).has_value()) {
        close(lfd);
        SKIP("backend unavailable");
    }
    UpstreamConcurrency concurrency{};
    concurrency.reset();
    shard->loop->upstream_cc = &concurrency;
    auto config = rut::make_mapped<RouteConfig>();
    REQUIRE(config->add_upstream("chat", 0x7f000001, get_port(server->listen_fd)).has_value());
    config->upstreams[0].http2 = true;
    config->upstreams[0].max_inflight = 2;
    if (tls) {
        config->upstreams[0].tls.enabled = true;
        strcpy(config->upstreams[0].tls.ca, RUT_GRPC_FIXTURES "/localhost_cert.pem");
        strcpy(config->upstreams[0].tls.server_name, "localhost");
    }
    REQUIRE(config->add_proxy("/ws", 'G', 0));
    REQUIRE(config->add_ws_terminate("/inspect", 'G', 0, &websocket_forward_message, 100000));
    REQUIRE(config->add_static("/deny", 'G', 403));
    shard->route_config = PinnedConfigSlot::borrowed(config.get());
    if (opening_timeout) shard->loop->upstream_timeout = 1;
#if RUT_GRPC_JIT || RUT_GRPC_NATIVE
    WebSocketWireProgram compiled;
    if (!tls || WebSocketWireProgram::kNative) {
        char source[4096];
        const int length = snprintf(
            source,
            sizeof(source),
            "let closedCounts = Cache<IP, i64>(capacity: 64)\n"
            "upstream chat { host: \"127.0.0.1\", port: %u, protocol: .http2%s }\n"
            "route GET \"/ws\" { return websocket(chat) }\n"
            "route GET \"/inspect\" { return websocket(chat) { message in "
            "guard message.connection.subprotocol == \"chat\" else { message.close(1008) } "
            "message.forward(message.payload) } onOpen: { connection in "
            "guard connection.remotePort > 0 else { connection.close(1008) } } "
            "onClose: { closed in "
            "guard closed.code == 1000 && closed.upstreamCode == 1000 && closed.wasClean "
            "else { return } let key = closed.connection.remoteAddr "
            "closedCounts.set(key, closedCounts.get(key).or(0) &+ 1) } }\n"
            "route GET \"/deny\" { return 403 }\n"
            "route GET \"/closed\" { if closedCounts.get(req.remoteAddr).or(0) == 1 "
            "{ return 204 } else { return 500 } }\n",
            get_port(server->listen_fd),
            tls ? ", tls: { ca: \"" RUT_GRPC_FIXTURES
                  "/localhost_cert.pem\", "
                  "server_name: \"localhost\" }"
                : "");
        REQUIRE(length > 0 && static_cast<u32>(length) < sizeof(source));
        REQUIRE(compiled.load(source, static_cast<u32>(length)));
        compiled.program->config.upstreams[0].max_inflight = 2;
        shard->route_config = PinnedConfigSlot::borrowed(&compiled.program->config);
    }
#endif
    TlsServerOwner tls_server;
    if (tls) {
        auto result = create_tls_server_context(
            RUT_GRPC_FIXTURES "/localhost_cert.pem", RUT_GRPC_FIXTURES "/localhost_key.pem", false);
        REQUIRE(result);
        tls_server = result.value().take();
        shard->loop->tls_server = tls_server.get();
    }
    REQUIRE(shard->spawn(-1).has_value());
    auto shutdown_shard = [&] {
        shard->stop();
        shard->join();
        shard->loop->force_close_all();
        CHECK_FALSE(shard->loop->grpc_upstreams.valid());
        CHECK_EQ(concurrency.inflight[0].load(std::memory_order_acquire), 0u);
        CHECK_EQ(shard->epoch.epoch.load(std::memory_order_acquire) % 2, 0u);
        if (shard->loop->listen_fd >= 0) {
            close(shard->loop->listen_fd);
            shard->loop->listen_fd = -1;
        }
        shard->shutdown();
        tls_server.reset();
    };
    {
        H1WebSocketClient client;
        const bool connected = client.init(get_port(lfd), tls);
        CHECK(connected);
        if (!connected) {
            shutdown_shard();
            return;
        }
        char request[512];
        const int length =
            snprintf(request,
                     sizeof(request),
                     "GET %s HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade, X-Hop\r\nX-Hop: "
                     "secret\r\nUpgrade: websocket\r\n"
                     "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Protocol: chat\r\n\r\n",
                     inspect ? "/inspect" : "/ws");
        server->reply_mode = opening_timeout ? 6 : 13;
        CHECK(client.send_bytes(reinterpret_cast<const u8*>(request), length));
        // Data arriving before 101 must survive translation and opening backpressure.
        static constexpr u8 message[] = {0x82, 0x85, 1, 2, 3, 4, 0x69, 0x67, 0x6f, 0x68, 0x6e};
        CHECK(client.send_bytes(message, sizeof(message)));
        ParsedResponse response{};
        const bool opened = client.header(&response);
        if (!opened)
            fprintf(stderr,
                    "reverse opening failed: tls=%d inspect=%d bytes=%u eof=%d errno=%d "
                    "accepts=%u requests=%u handshake_failures=%u\n",
                    tls,
                    inspect,
                    client.used,
                    client.eof,
                    errno,
                    server->accepts.load(),
                    server->requests.load(),
                    server->handshake_failures.load());
        CHECK(opened);
        if (opened) {
            if (!upstream_support || opening_timeout) {
                CHECK_EQ(response.status_code, opening_timeout ? 504u : 503u);
                CHECK_EQ(server->requests.load(), opening_timeout ? 1u : 0u);
            } else {
                CHECK_EQ(response.status_code, 101u);
                u8 expected[16384];
                i64 offers = 0;
                CHECK(ws_prepare_handshake(reinterpret_cast<const u8*>(request),
                                           length,
                                           expected,
                                           sizeof(expected),
                                           &offers) == WsHandshakeRequestResult::Ready);
                CHECK(ws_handshake_response_matches(response, expected, offers));
                static constexpr u8 echoed[] = {0x82, 5, 'h', 'e', 'l', 'l', 'o'};
                CHECK(client.body(echoed, sizeof(echoed)));
                CHECK_EQ(server->requests.load(), 1u);
                H1WebSocketClient sibling;
                const bool sibling_connected = sibling.init(get_port(lfd), tls);
                CHECK(sibling_connected);
                server->reply_mode = 13;
                CHECK(sibling.send_bytes(reinterpret_cast<const u8*>(request), length));
                ParsedResponse sibling_response{};
                CHECK(sibling.header(&sibling_response));
                CHECK_EQ(sibling_response.status_code, 101u);
                CHECK_EQ(server->accepts.load(), 1u);
                // A rejected third stream must release the original HTTP epoch
                // once, without opening CONNECT or disturbing either live stream.
                {
                    H1WebSocketClient saturated;
                    CHECK(saturated.init(get_port(lfd), tls));
                    CHECK(saturated.send_bytes(reinterpret_cast<const u8*>(request), length));
                    ParsedResponse unavailable{};
                    CHECK(saturated.header(&unavailable));
                    CHECK_EQ(unavailable.status_code, 503u);
                    CHECK_EQ(server->requests.load(), 2u);
                }
                if (inspect) {
                    const u8 close[] = {0x88, 0x82, 1, 2, 3, 4, 2, 0xea};
                    CHECK(client.send_bytes(close, sizeof(close)));
                    const u8 acknowledged[] = {0x88, 2, 3, 0xe8};
                    CHECK(client.body(acknowledged, sizeof(acknowledged)));
                } else {
                    if (client.ssl)
                        CHECK(SSL_shutdown(client.ssl) >= 0);
                    else
                        CHECK_EQ(shutdown(client.fd, SHUT_WR), 0);
                }
                CHECK(!client.read_more());
                CHECK(client.eof);
#if RUT_GRPC_JIT || RUT_GRPC_NATIVE
                if (inspect && (!tls || WebSocketWireProgram::kNative)) {
                    static constexpr char kClosed[] =
                        "GET /closed HTTP/1.1\r\nHost: ws.test\r\nConnection: close\r\n\r\n";
                    u32 observed_status = 0u;
                    bool closed_callback_observed = false;
                    const u64 close_callback_deadline = monotonic_us() + 1000000u;
                    do {
                        H1WebSocketClient observer;
                        const bool observer_connected = observer.init(get_port(lfd), tls);
                        CHECK(observer_connected);
                        if (!observer_connected) break;
                        const bool request_sent = observer.send_bytes(
                            reinterpret_cast<const u8*>(kClosed), sizeof(kClosed) - 1);
                        CHECK(request_sent);
                        if (!request_sent) break;
                        ParsedResponse observed{};
                        const bool response_received = observer.header(&observed);
                        CHECK(response_received);
                        if (!response_received) break;
                        observed_status = observed.status_code;
                        if (observed_status == 204u) {
                            closed_callback_observed = true;
                            break;
                        }
                        if (observed_status != 500u) break;
                        usleep(1000);
                    } while (monotonic_us() < close_callback_deadline);
                    CHECK(closed_callback_observed);
                    CHECK_EQ(observed_status, 204u);
                }
#endif
                // The first stream's FIN/Close must not cancel its sibling.
                CHECK(sibling.send_bytes(message, sizeof(message)));
                CHECK(sibling.body(echoed, sizeof(echoed)));
                CHECK_EQ(server->requests.load(), 2u);
                CHECK_EQ(server->bad_websocket_headers.load(), 0u);
                for (u32 mode = 0; mode < 3; ++mode) {
                    H1WebSocketClient rejected;
                    CHECK(rejected.init(get_port(lfd), tls));
                    char denied[512];
                    const int size =
                        snprintf(denied,
                                 sizeof(denied),
                                 "GET %s HTTP/1.1\r\nHost: ws.test\r\nConnection: "
                                 "Upgrade\r\nUpgrade: websocket\r\n"
                                 "Sec-WebSocket-Version: %s\r\nSec-WebSocket-Key: %s\r\n\r\n",
                                 mode == 0 ? "/deny" : "/ws",
                                 mode == 2 ? "12" : "13",
                                 mode == 1 ? "invalid" : "dGhlIHNhbXBsZSBub25jZQ==");
                    CHECK(rejected.send_bytes(reinterpret_cast<const u8*>(denied), size));
                    ParsedResponse rejected_response{};
                    CHECK(rejected.header(&rejected_response));
                    CHECK_EQ(rejected_response.status_code,
                             mode == 0   ? 403u
                             : mode == 1 ? 400u
                                         : 426u);
                    CHECK_EQ(server->requests.load(), 2u);
                }
                server->reply_mode = 1;
                H1WebSocketClient bad_selection;
                CHECK(bad_selection.init(get_port(lfd), tls));
                CHECK(bad_selection.send_bytes(reinterpret_cast<const u8*>(request), length));
                ParsedResponse invalid_response{};
                CHECK(bad_selection.header(&invalid_response));
                CHECK_EQ(invalid_response.status_code, 502u);
            }
        }
    }
    shutdown_shard();
#else
    (void)tls;
    (void)inspect;
    (void)upstream_support;
    (void)opening_timeout;
    SKIP("WebSocket disabled");
#endif
}
TEST(http2_websocket, reverse_opaque_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, false, false);
}
TEST(http2_websocket, reverse_opaque_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, false, false);
}
TEST(http2_websocket, reverse_inspected_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, false, true);
}
TEST(http2_websocket, reverse_inspected_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, false, true);
}
TEST(http2_websocket, reverse_tls_opaque_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, true, false);
}
TEST(http2_websocket, reverse_tls_opaque_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, true, false);
}
TEST(http2_websocket, reverse_tls_inspected_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, true, true);
}
TEST(http2_websocket, reverse_tls_inspected_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, true, true);
}
TEST(http2_websocket, reverse_missing_setting_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, false, false, false);
}
TEST(http2_websocket, reverse_missing_setting_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, false, false, false);
}
TEST(http2_websocket, reverse_opening_timeout_epoll) {
    h1_websocket_h2_case<EpollEventLoop>(_tc, false, false, true, true);
}
TEST(http2_websocket, reverse_opening_timeout_iouring) {
    h1_websocket_h2_case<IoUringEventLoop>(_tc, false, false, true, true);
}

template <typename Loop>
void streaming_case(rut::test::TestCase* _tc,
                    bool tls = false,
                    bool large_first = false,
                    bool upstream_tls = false,
                    bool mutual = false) {
    auto server = rut::make_mapped<EchoServer>();
    REQUIRE(server->start(upstream_tls, mutual));
    auto shard = rut::make_mapped<Shard<Loop>>();
    const int lfd = create_listen_socket(0).value_or(-1);
    REQUIRE(lfd >= 0);
    if (!shard->init(0, lfd).has_value()) {
        close(lfd);
        SKIP("backend unavailable");
    }
    REQUIRE(shard->init_access_log().has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, get_port(server->listen_fd)).has_value());
    cfg.upstreams[0].http2 = true;
    CHECK_EQ(cfg.upstreams[0].addr_count, 1u);
    if (upstream_tls) {
        auto& spec = cfg.upstreams[0].tls;
        spec.enabled = true;
        strcpy(spec.ca, RUT_GRPC_FIXTURES "/localhost_cert.pem");
        strcpy(spec.server_name, "localhost");
        if (mutual) {
            strcpy(spec.cert, RUT_GRPC_FIXTURES "/localhost_cert.pem");
            strcpy(spec.key, RUT_GRPC_FIXTURES "/localhost_key.pem");
        }
    }
    REQUIRE(cfg.add_proxy("/test.Echo/", 'P', 0));
    REQUIRE(cfg.add_jit_handler("/jit.Echo/", 'P', &grpc_jit_forward, false));
    REQUIRE(cfg.add_jit_handler("/jitwait.Echo/", 'P', &grpc_jit_timer_forward, false));
    shard->route_config = PinnedConfigSlot::borrowed(&cfg);
#if RUT_GRPC_JIT
    struct Program {
        LoadedProgram program;
        ~Program() { program.destroy(); }
    };
    auto compiled = rut::make_mapped<Program>();
    if (tls || upstream_tls) {
        char path[256];
        REQUIRE(grpc_temp_template(path, sizeof(path), "rut-grpc-XXXXXX"));
        const int file = mkstemp(path);
        REQUIRE(file >= 0);
        char source[2048];
        char tls_fields[1024]{};
        if (upstream_tls) {
            snprintf(tls_fields,
                     sizeof(tls_fields),
                     ", tls: { ca: \"%s\", server_name: \"localhost\"%s }",
                     RUT_GRPC_FIXTURES "/localhost_cert.pem",
                     mutual ? ", cert: \"" RUT_GRPC_FIXTURES
                              "/localhost_cert.pem\", key: \"" RUT_GRPC_FIXTURES
                              "/localhost_key.pem\""
                            : "");
        }
        const int len = snprintf(
            source,
            sizeof(source),
            "upstream grpc { host: \"127.0.0.1\", port: %u, protocol: .http2%s }\n"
            "route POST \"/test.Echo/Call\" { return forward(grpc, load_balance: .roundRobin) }\n"
            "route POST \"/jit.Echo/Call\" { return forward(grpc, load_balance: .roundRobin, "
            "set_path: req.pathOnly) }\n"
            "route POST \"/jitwait.Echo/Call\" { wait(100) return forward(grpc, load_balance: "
            ".roundRobin) }\n",
            get_port(server->listen_fd),
            tls_fields);
        const bool written = write(file, source, len) == len;
        close(file);
        LoadError error;
        const bool loaded = written && load_rut_program(path, compiled->program, error);
        unlink(path);
        REQUIRE(loaded);
        CHECK(compiled->program.config.upstreams[0].http2);
        bool found_rewritten_route = false;
        for (u32 i = 0; i < compiled->program.config.route_count; i++) {
            const RouteEntry& route = compiled->program.config.routes[i];
            if (Str{route.path, route.path_len}.eq(lit_str("/jit.Echo/Call"))) {
                CHECK(route.h2_buffer_forward_body);
                found_rewritten_route = true;
            }
        }
        CHECK(found_rewritten_route);
        shard->route_config = PinnedConfigSlot::borrowed(&compiled->program.config);
    }
#endif
    TlsServerOwner tls_server;
    if (tls) {
        auto context = create_tls_server_context(
            RUT_GRPC_FIXTURES "/localhost_cert.pem", RUT_GRPC_FIXTURES "/localhost_key.pem", true);
        REQUIRE(context);
        tls_server = context.value().take();
        shard->loop->tls_server = tls_server.get();
    }
    REQUIRE(shard->spawn(-1).has_value());
    // No REQUIRE after spawning: always stop/join before destroying config.
    {
        Client a, b;
        const bool connected = a.init(get_port(lfd), tls, "a") && b.init(get_port(lfd), tls, "b");
        CHECK(connected);
        if (connected) {
            CHECK_EQ(a.request(0, large_first ? 200000 : 128, false), 1);
            const bool echoed = a.until(0, false);
            CHECK(echoed);  // response DATA arrives before request END_STREAM
            if (echoed) {
                const u32 resets_before_completed_rpc = server->resets.load();
                CHECK_EQ(a.request(1, 200000, true), 3);
                CHECK(a.until(1, true));  // multiplex while stream 1 stays open
                CHECK(a.rpcs[1].ok && a.rpcs[1].meta && a.rpcs[1].trailer);
                CHECK_EQ(a.rpcs[1].received, 200000u);
                CHECK_EQ(server->resets.load(), resets_before_completed_rpc);
                CHECK_EQ(b.request(0, 64, true), 1);
                CHECK(b.until(0, true));  // a second downstream shares the same upstream
                CHECK(b.rpcs[0].ok);
                a.rpcs[0].size = large_first ? 300000 : 100000;
                a.rpcs[0].end = true;
                CHECK_EQ(nghttp2_session_resume_data(a.session, 1), 0);
                CHECK(a.until(0, true));
                CHECK(a.rpcs[0].ok && a.rpcs[0].trailer);
                CHECK_EQ(a.rpcs[0].received, large_first ? 300000u : 100000u);
                CHECK_EQ(server->accepts.load(), 1u);
                CHECK_EQ(server->requests.load(), 3u);
                CHECK_EQ(a.request(2, 32, false), 5);
                CHECK(a.until(2, false));
                CHECK_EQ(nghttp2_submit_rst_stream(a.session, 0, 5, NGHTTP2_CANCEL), 0);
                CHECK(flush_session(a.session, a.fd, a.ssl));
                const u64 deadline_start = monotonic_us();
                CHECK_EQ(a.request(3, 32, false, "100m"), 7);
                CHECK(a.until(3, true));
                CHECK(monotonic_us() - deadline_start < 900000u);
                CHECK_EQ(a.rpcs[3].status, 4u);
                a.rpcs[4].request_trailer = true;
                CHECK_EQ(a.request(4, 160000, true), 9);
                CHECK(a.until(4, true));
                CHECK(a.rpcs[4].ok);
                CHECK_EQ(a.rpcs[4].received, 160000u);
                CHECK(server->resets.load() >= 2u);
                CHECK_EQ(server->accepts.load(), 1u);
                CHECK_EQ(server->request_trailers.load(), 1u);
                server->reply_mode = 1;
                CHECK_EQ(a.request(5, 0, true), 11);
                CHECK(a.until(5, true));
                CHECK_EQ(a.rpcs[5].status, 7u);
                server->reply_mode = 2;
                CHECK_EQ(a.request(6, 0, true), 13);
                CHECK(a.until(6, true));
                CHECK_EQ(a.rpcs[6].status, 14u);
                CHECK_EQ(a.request(7, 1024, true), 15);
                CHECK(a.until(7, true));
                CHECK(a.rpcs[7].ok);
                CHECK_EQ(server->accepts.load(), 2u);
                server->reply_mode = 4;
                CHECK_EQ(a.request(8, 1024, true), 17);
                CHECK(a.until(8, true));
                CHECK(a.rpcs[8].ok);
                CHECK_EQ(a.request(9, 1024, true), 19);
                CHECK(a.until(9, true));
                CHECK(a.rpcs[9].ok);
                CHECK_EQ(server->accepts.load(), 3u);
                // A response with no stream window must not block another client.
                nghttp2_settings_entry window{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0};
                CHECK_EQ(nghttp2_submit_settings(a.session, 0, &window, 1), 0);
                CHECK_EQ(a.request(10, 8192, true), 21);
                const u64 stall_deadline = monotonic_us() + 1000000;
                while (!a.rpcs[10].meta && monotonic_us() < stall_deadline) {
                    if (!a.step()) break;
                }
                CHECK(a.rpcs[10].meta);
                CHECK_EQ(a.rpcs[10].received, 0u);
                CHECK_EQ(b.request(1, 2048, true), 3);
                CHECK(b.until(1, true));
                CHECK(b.rpcs[1].ok);
                window.value = 65535;
                CHECK_EQ(nghttp2_submit_settings(a.session, 0, &window, 1), 0);
                CHECK(a.until(10, true));
                CHECK(a.rpcs[10].ok);
                CHECK_EQ(a.rpcs[10].received, 8192u);
                // A successful early response must cancel the still-open
                // upstream request stream so the server does not retain it.
                server->reply_mode = 1;
                const u32 resets_before_early_response = server->resets.load();
                CHECK_EQ(a.request(11, 1024, false), 23);
                CHECK(a.until(11, true));
                const u64 reset_deadline = monotonic_us() + 500000;
                while (server->resets.load() < resets_before_early_response + 1 &&
                       monotonic_us() < reset_deadline)
                    CHECK(a.step());
                CHECK_EQ(server->resets.load(), resets_before_early_response + 1);
                server->reply_mode = 3;
                CHECK_EQ(a.request(12, 0, true), 25);
                CHECK(a.until(12, true));
                CHECK(a.rpcs[12].ok);
                // A client disconnect retires its open RPC as CANCELLED.
                {
                    Client disconnected;
                    CHECK(disconnected.init(get_port(lfd), tls, "disconnected"));
                    CHECK_EQ(disconnected.request(0, 32, false), 1);
                    CHECK(disconnected.until(0, false));
                }
                // Draining sends GOAWAY but lets a bidirectional RPC finish.
                CHECK_EQ(a.request(13, 4096, true, nullptr, true), 27);
                CHECK(a.until(13, true));
                CHECK(a.rpcs[13].ok);
                CHECK_EQ(a.rpcs[13].received, 4096u);
                CHECK_EQ(a.request(14, 0, true, nullptr, true, true), 29);
                CHECK(a.until(14, true));
                CHECK(a.rpcs[14].ok);
                CHECK_EQ(a.request(15, 128, false, nullptr, true, true), 31);
                CHECK(a.until(15, false));
                a.rpcs[15].size = 128;
                a.rpcs[15].end = true;
                CHECK_EQ(nghttp2_session_resume_data(a.session, 31), 0);
                CHECK(a.until(15, true));
                CHECK(a.rpcs[15].ok);
                CHECK_EQ(a.rpcs[15].received, 128u);
                CHECK_EQ(a.request(16, 128, false), 33);
                CHECK(a.until(16, false));
                shard->loop->drain(5);
                const u64 drain_deadline = monotonic_us() + 2500000;
                while (!a.goaway && monotonic_us() < drain_deadline) {
                    if (!a.step()) break;
                }
                CHECK(a.goaway);
                a.rpcs[16].size = 32768;
                a.rpcs[16].end = true;
                CHECK_EQ(nghttp2_session_resume_data(a.session, 33), 0);
                CHECK(a.until(16, true));
                CHECK(a.rpcs[16].ok);
                CHECK_EQ(a.rpcs[16].received, 32768u);
            }
        }
    }
    shard->stop();
    shard->join();
    CHECK_EQ(shard->shard_metrics.connections_total, 3u);
    shard->loop->force_close_all();
    CHECK_EQ(shard->shard_metrics.connections_active, 0u);
    CHECK_EQ(shard->shard_metrics.connections_closed, 3u);
    const auto& metrics = shard->shard_metrics;
    CHECK_EQ(metrics.grpc_started, 20u);
    CHECK_EQ(metrics.grpc_active, 0u);
    CHECK_EQ(metrics.grpc_completed[0], 14u);
    CHECK_EQ(metrics.grpc_completed[1], 2u);
    CHECK_EQ(metrics.grpc_completed[4], 1u);
    CHECK_EQ(metrics.grpc_completed[7], 2u);
    CHECK_EQ(metrics.grpc_completed[14], 1u);
    CHECK_EQ(metrics.grpc_latency.count, 20u);
    CHECK_EQ(server->bad_schemes.load(), 0u);
    if (upstream_tls) {
        CHECK(server->saw_sni.load());
        CHECK_EQ(server->saw_client_cert.load(), mutual);
    }
    AccessLogEntry entry;
    u32 logs = 0;
    u32 statuses[17]{};
    bool large_call = false;
    while (shard->log_ring->pop(entry)) {
        logs++;
        CHECK_EQ(entry.status, 200u);
        CHECK_EQ(entry.method, static_cast<u8>(LogHttpMethod::Post));
        CHECK_EQ(entry.target_state, AccessLogTargetState::Complete);
        const Str path{entry.path, entry.target_length};
        CHECK(path.eq(lit_str("/test.Echo/Call")) || path.eq(lit_str("/jit.Echo/Call")) ||
              path.eq(lit_str("/jitwait.Echo/Call")));
        CHECK(strcmp(entry.upstream, "grpc") == 0);
        CHECK(entry.grpc_status_plus_one >= 1 && entry.grpc_status_plus_one <= 17);
        if (entry.grpc_status_plus_one >= 1 && entry.grpc_status_plus_one <= 17)
            statuses[entry.grpc_status_plus_one - 1]++;
        if (entry.req_size == 200000 && entry.resp_size == 200000) large_call = true;
    }
    CHECK_EQ(logs, 20u);
    CHECK(large_call);
    for (u32 code = 0; code < 17; code++) CHECK_EQ(statuses[code], metrics.grpc_completed[code]);
    if (shard->loop->listen_fd >= 0) {
        close(shard->loop->listen_fd);
        shard->loop->listen_fd = -1;
    }
    shard->shutdown();
}

TEST(grpc_proxy, echo_reference_backpressures_upload_until_response_window_opens) {
    auto server = rut::make_mapped<EchoServer>();
    auto upstream = rut::UniquePtr<nghttp2_session, [](nghttp2_session* session) noexcept {
        nghttp2_session_del(session);
    }>::adopt(server->create_session());
    REQUIRE(upstream != nullptr);
    Client client;
    REQUIRE(client.init_session());
    nghttp2_settings_entry blocked_window{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0};
    REQUIRE_EQ(nghttp2_submit_settings(client.session, 0, &blocked_window, 1), 0);
    REQUIRE_EQ(client.request(0, 200000, true), 1);

    auto transfer = [](nghttp2_session* from, nghttp2_session* to, bool& progress) {
        const u8* bytes = nullptr;
        ssize_t n;
        while ((n = nghttp2_session_mem_send(from, &bytes)) > 0) {
            const ssize_t received = nghttp2_session_mem_recv(to, bytes, n);
            if (received != n) return false;
            progress = true;
        }
        return n == 0;
    };
    auto pump = [&]() {
        for (u32 round = 0; round < 128; ++round) {
            bool progress = false;
            if (!transfer(client.session, upstream.get(), progress) ||
                !transfer(upstream.get(), client.session, progress))
                return false;
            if (!progress) return true;
        }
        return false;
    };
    REQUIRE(pump());
    CHECK_EQ(client.rpcs[0].sent, 65535u);
    CHECK_EQ(client.rpcs[0].received, 0u);
    CHECK(!client.rpcs[0].closed);
    const auto* buffered = server->get(1);
    REQUIRE(buffered != nullptr);
    CHECK_EQ(buffered->len, 65535u);

    // Reopen the response window: draining echoes must release upload credit.
    nghttp2_settings_entry open_window{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 65535};
    REQUIRE_EQ(nghttp2_submit_settings(client.session, 0, &open_window, 1), 0);
    REQUIRE(pump());
    CHECK_EQ(client.rpcs[0].sent, 200000u);
    CHECK_EQ(client.rpcs[0].received, 200000u);
    CHECK(client.rpcs[0].response_end);
    CHECK(client.rpcs[0].ok && client.rpcs[0].meta && client.rpcs[0].trailer);
    CHECK_EQ(buffered->len, 0u);

    // Cancelling a blocked echo must release connection credit for the next RPC.
    REQUIRE_EQ(nghttp2_submit_settings(client.session, 0, &blocked_window, 1), 0);
    REQUIRE_EQ(client.request(1, 200000, true), 3);
    REQUIRE(pump());
    REQUIRE_GT(client.rpcs[1].sent, 0u);
    CHECK_EQ(client.rpcs[1].received, 0u);
    REQUIRE_EQ(nghttp2_submit_rst_stream(client.session, 0, 3, NGHTTP2_CANCEL), 0);
    REQUIRE(pump());
    REQUIRE_EQ(nghttp2_submit_settings(client.session, 0, &open_window, 1), 0);
    REQUIRE_EQ(client.request(2, 200000, true), 5);
    REQUIRE(pump());
    CHECK_EQ(client.rpcs[2].received, 200000u);
    CHECK(client.rpcs[2].response_end && client.rpcs[2].ok && client.rpcs[2].trailer);

    // Early trailers-only replies discard uploads rather than retaining credit.
    server->reply_mode = 1;
    REQUIRE_EQ(client.request(3, 200000, true), 7);
    REQUIRE(pump());
    CHECK_EQ(client.rpcs[3].status, 7u);
    CHECK(client.rpcs[3].response_end);
    REQUIRE_EQ(client.request(4, 200000, true), 9);
    REQUIRE(pump());
    CHECK_EQ(client.rpcs[4].received, 200000u);
    CHECK(client.rpcs[4].response_end && client.rpcs[4].ok && client.rpcs[4].trailer);
}

struct GrpcDriveFixture {
    [[nodiscard]] GrpcExchange& allocate_exchange() {
        auto* x = grpc_allocate_exchange(pool);
        if (!x) RUT_TRAP("test exchange allocation failed");
        return *x;
    }
    void allocate_session(GrpcExchange& x) {
        SliceLease storage = pool.alloc_lease();
        if (!storage) RUT_TRAP("test session allocation failed");
        ::new (storage.data()) WsH2Session{};
        x.ws_storage.store_into_empty(storage.transfer());
    }

    RateLimiter rate_limiter{};
    ShardMetrics* metrics = nullptr;
    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;
    ConnHandle grpc_upstreams = ConnHandle::invalid();
    static constexpr i64 kMaxTrackedConns = 64;
    Connection* tracked_conns[kMaxTrackedConns]{};
    i64 tracked_gens[kMaxTrackedConns]{};
    static constexpr i64 kMaxTrackedH2 = 64;
    Http2Conn* tracked_h2[kMaxTrackedH2]{};
    i64 tracked_h2_gens[kMaxTrackedH2]{};
    void bind_h2(Connection& conn, Http2Conn* h2) {
        unbind_h2(conn);
        if (!h2) return;
        for (i64 i = 0; i < kMaxTrackedH2; ++i) {
            if (!tracked_h2[i]) {
                tracked_h2[i] = h2;
                ++tracked_h2_gens[i];
                conn.h2.slot_handle = H2Handle{i, tracked_h2_gens[i]};
                return;
            }
        }
        RUT_TRAP("GrpcDriveFixture::bind_h2 table full");
    }
    void unbind_h2(Connection& conn) {
        const H2Handle h = conn.h2.handle();
        if (h.valid() && h.index >= 0 && h.index < kMaxTrackedH2 &&
            tracked_h2_gens[h.index] == h.gen) {
            tracked_h2[h.index] = nullptr;
            ++tracked_h2_gens[h.index];
        }
        conn.h2.reset();
    }
    [[nodiscard]] H2Handle h2_handle_of(const Connection& conn) const { return conn.h2.handle(); }
    [[nodiscard]] Http2Conn* resolve_h2(H2Handle handle) const {
        if (!handle.valid() || handle.index < 0 || handle.index >= kMaxTrackedH2) return nullptr;
        if (!tracked_h2[handle.index] || tracked_h2_gens[handle.index] != handle.gen)
            return nullptr;
        return tracked_h2[handle.index];
    }
    [[nodiscard]] Http2Conn* resolve_h2(const Connection& conn) const {
        return resolve_h2(conn.h2.handle());
    }
    ConnHandle conn_handle_of(const Connection& conn) {
        for (i64 i = 0; i < kMaxTrackedConns; ++i) {
            if (tracked_conns[i] == &conn) return ConnHandle{i, tracked_gens[i]};
        }
        for (i64 i = 0; i < kMaxTrackedConns; ++i) {
            if (!tracked_conns[i]) {
                tracked_conns[i] = const_cast<Connection*>(&conn);
                ++tracked_gens[i];
                return ConnHandle{i, tracked_gens[i]};
            }
        }
        return ConnHandle::invalid();
    }
    void unregister_conn(const Connection& conn) {
        for (i64 i = 0; i < kMaxTrackedConns; ++i) {
            if (tracked_conns[i] == &conn) {
                tracked_conns[i] = nullptr;
                ++tracked_gens[i];
            }
        }
    }
    Connection* resolve_conn(ConnHandle handle) {
        if (!handle.valid() || handle.index >= kMaxTrackedConns) return nullptr;
        if (!tracked_conns[handle.index] || tracked_gens[handle.index] != handle.gen)
            return nullptr;
        return tracked_conns[handle.index];
    }
    PinnedConfigSlot* config_ptr = nullptr;
    TimerWheel timer;
    SlicePool pool;
    bool pool_ready = false;
    u32 keepalive_timeout = 60;
    u32 upstream_timeout = 1;
    u32 sends = 0;
    u32 last_send_len = 0;
    u32 downstream_sends = 0;
    u32 downstream_last_send_len = 0;
    bool saw_downstream_stream3 = false;
    bool saw_window_update = false;
    u32 released = 0;
    bool closed = false;
    GrpcDriveFixture() {
        timer.init();
        pool_ready = pool.init(128, 0, SlicePool::kMaxCachedSlices, 8).has_value();
    }
    ~GrpcDriveFixture() {
        if (pool_ready) pool.destroy();
    }
    bool submit_send(Connection& conn, const u8* data, u32 len) {
        sends++;
        last_send_len = len;
        Http2Conn* h2 = resolve_h2(conn);
        if (h2 && !h2->grpc.upstream) {
            downstream_sends++;
            downstream_last_send_len = len;
            for (u32 off = 0; off + kFrameHeaderSize <= len;) {
                const u32 frame_len = (static_cast<u32>(data[off]) << 16) |
                                      (static_cast<u32>(data[off + 1]) << 8) | data[off + 2];
                const u32 sid = (static_cast<u32>(data[off + 5]) << 24) |
                                (static_cast<u32>(data[off + 6]) << 16) |
                                (static_cast<u32>(data[off + 7]) << 8) | data[off + 8];
                if ((sid & 0x7fffffffu) == 3u) saw_downstream_stream3 = true;
                if (data[off + 3] == static_cast<u8>(Http2FrameType::WindowUpdate))
                    saw_window_update = true;
                if (off + kFrameHeaderSize + frame_len > len) break;
                off += kFrameHeaderSize + frame_len;
            }
        } else if (len >= kFrameHeaderSize &&
                   data[3] == static_cast<u8>(Http2FrameType::WindowUpdate)) {
            saw_window_update = true;
        }
        return true;
    }
    bool submit_recv(Connection&) { return true; }
    bool submit_connect(Connection&, const void*, u32) { return true; }
    bool submit_send_upstream(Connection&, const u8*, u32) { return true; }
    bool submit_recv_upstream(Connection&) { return true; }
    bool arm_throttle_timer(Connection&, u64) { return false; }
    void disarm_yield_timer(Connection& conn) { conn.yield_armed = false; }
    bool alloc_upstream_buf(Connection&) { return true; }
    void clear_upstream_fd(u32) {}
    bool alloc_response_header_buf(Connection&) { return true; }
    bool schedule_yield_timer(Connection&, u32) { return true; }
    bool is_draining() const { return false; }
    void epoch_enter() {}
    void epoch_leave() {}
    void close_conn(Connection&) { closed = true; }
    bool upstream_acquire(u16, u32) { return true; }
    void upstream_release(u16) { released++; }
};

TEST(grpc_proxy, released_exchange_handle_stays_invalid_after_slot_reuse) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    auto& first = loop.allocate_exchange();
    const auto stale = first.handle;
    CHECK(grpc_resolve_exchange(loop.pool, stale) == &first);
    grpc_destroy_exchange(loop.pool, first);
    CHECK(!grpc_resolve_exchange(loop.pool, stale));
    auto& next = loop.allocate_exchange();
    REQUIRE(next.handle.index == stale.index);
    CHECK(!grpc_resolve_exchange(loop.pool, stale));
    CHECK(grpc_resolve_exchange(loop.pool, next.handle) == &next);
    const auto previous = next.handle;
    grpc_destroy_exchange(loop.pool, next);
    loop.pool.destroy();
    CHECK(!grpc_resolve_exchange(loop.pool, previous));
    REQUIRE(loop.pool.init(128, 0, SlicePool::kMaxCachedSlices, 8).has_value());
    auto& fresh = loop.allocate_exchange();
    CHECK(!grpc_resolve_exchange(loop.pool, stale));
    CHECK(!grpc_resolve_exchange(loop.pool, previous));
    grpc_destroy_exchange(loop.pool, fresh);
    CHECK_EQ(loop.pool.bulk_available(), loop.pool.bulk_max_count);
}

struct SyncCloseGrpcDriveFixture : GrpcDriveFixture {
    bool submit_send(Connection&, const u8*, u32) { return false; }
    void close_conn(Connection& conn) {
        if (conn.on_close) conn.on_close(this, conn);
        conn.on_close = nullptr;
        unbind_h2(conn);
        conn.handler_gen++;
        unregister_conn(conn);
        closed = true;
    }
};
void pending_send(void*, Connection&, IoEvent) {}
}  // namespace

TEST(grpc_proxy, pumps_preserve_cursor_without_output_and_advance_after_skips) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection upstream;
    upstream.reset();
    u8 send[SlicePool::kSliceSize];
    upstream.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
    upstream.send_buf.bind(send, sizeof(send));
    Http2Conn up_h2;
    up_h2.init_client();
    up_h2.grpc.upstream = true;
    up_h2.grpc.preface_sent = true;
    up_h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &up_h2);
    up_h2.grpc.set_cursor(GrpcProxyState::Slot::constant<63>());
    grpc_drive_upstream(&loop, upstream);
    GrpcProxyState::Slot cursor;
    REQUIRE(up_h2.grpc.read_cursor(&cursor));
    CHECK_EQ(cursor.value(), 63);

    auto& exchange = loop.allocate_exchange();
    exchange.upstream_stream = 1;
    exchange.request_headers_len = 1;
    exchange.request_headers[0] = 42;
    REQUIRE(up_h2.open_stream(1) != nullptr);
    up_h2.grpc.streams[1] = exchange.handle;
    grpc_drive_upstream(&loop, upstream);
    REQUIRE(up_h2.grpc.read_cursor(&cursor));
    CHECK_EQ(cursor.value(), 2);
    CHECK_EQ(loop.last_send_len, 1u);

    Connection downstream;
    downstream.reset();
    Http2Conn down_h2;
    down_h2.init_client();
    loop.bind_h2(downstream, &down_h2);
    down_h2.grpc.set_cursor(GrpcProxyState::Slot::constant<63>());
    u8 output[64]{};
    CHECK_EQ(grpc_pump_downstream(&loop, downstream, output, sizeof(output)), 0u);
    REQUIRE(down_h2.grpc.read_cursor(&cursor));
    CHECK_EQ(cursor.value(), 63);
    exchange.downstream_stream = 1;
    exchange.response_headers_len = 1;
    exchange.response_headers[0] = 73;
    REQUIRE(down_h2.open_stream(1) != nullptr);
    down_h2.grpc.streams[1] = exchange.handle;
    CHECK_EQ(grpc_pump_downstream(&loop, downstream, output, -1), 0);
    CHECK_FALSE(exchange.response_headers_sent);
    CHECK_EQ(output[0], 0);
    CHECK_EQ(grpc_pump_downstream(&loop, downstream, output, sizeof(output)), 1u);
    REQUIRE(down_h2.grpc.read_cursor(&cursor));
    CHECK_EQ(cursor.value(), 2);
    CHECK_EQ(output[0], 73);
}

TEST(grpc_proxy, data_pumps_debit_the_emitted_payload_from_both_windows) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    constexpr i64 kTail = 3;
    constexpr i64 kPayload = kDefaultMaxFrameSize + kTail;
    auto check_direction = [&](bool from_client) {
        Connection connection;
        connection.reset();
        Http2Conn h2;
        h2.init_client();
        h2.grpc.upstream = from_client;
        h2.grpc.preface_sent = h2.peer_settings_seen = true;
        loop.bind_h2(connection, &h2);
        auto* stream = h2.open_stream(1);
        REQUIRE(stream != nullptr);
        stream->send_window = kPayload;
        h2.conn_send_window = 0;

        auto* allocated = grpc_allocate_exchange(loop.pool);
        REQUIRE(allocated);
        auto& exchange = *allocated;
        exchange.upstream_stream = exchange.downstream_stream = 1;
        exchange.request_headers_sent = exchange.response_headers_sent = true;
        REQUIRE(grpc_attach(h2, &exchange));
        i64& buffered = from_client ? exchange.upload_len : exchange.download_len;
        u8* payload = from_client ? exchange.upload : exchange.download;
        buffered = kPayload;
        memset(payload, 'v', kDefaultMaxFrameSize);
        memcpy(payload + kDefaultMaxFrameSize, "end", kTail);

        u8 frame[kFrameHeaderSize + kPayload]{};
        auto pump = [&](i64 capacity) -> i64 {
            if (!from_client) return grpc_pump_downstream(&loop, connection, frame, capacity);
            connection.send_buf.bind(frame, capacity);
            grpc_drive_upstream(&loop, connection);
            const i64 written = connection.send_buf.len();
            connection.on_send = nullptr;
            connection.send_buf.reset();
            return written;
        };
        auto check_frame = [&](i64 length) {
            Http2FrameHeader header{};
            REQUIRE(parse_frame_header(frame, sizeof(frame), &header) == ParseStatus::Complete);
            CHECK_EQ(Http2FrameType{header.type}, Http2FrameType::Data);
            CHECK_EQ(header.length.value(), length);
            CHECK_EQ(header.stream_id, 1u);
        };

        CHECK_EQ(pump(sizeof(frame)), 0);
        CHECK_EQ(stream->send_window, kPayload);
        CHECK_EQ(h2.conn_send_window, 0);
        CHECK_EQ(buffered, kPayload);
        CHECK_EQ(exchange.staged_response_bytes, 0u);

        h2.conn_send_window = kMaxWindowSize;
        REQUIRE_EQ(pump(sizeof(frame)), kFrameHeaderSize + kDefaultMaxFrameSize);
        check_frame(kDefaultMaxFrameSize);
        CHECK_EQ(frame[kFrameHeaderSize], 'v');
        CHECK_EQ(stream->send_window, kTail);
        CHECK_EQ(h2.conn_send_window, kMaxWindowSize - kDefaultMaxFrameSize);
        CHECK_EQ(buffered, kTail);

        h2.conn_send_window = 1;
        REQUIRE_EQ(pump(sizeof(frame)), kFrameHeaderSize + 1);
        check_frame(1);
        CHECK_EQ(frame[kFrameHeaderSize], 'e');
        CHECK_EQ(stream->send_window, kTail - 1);
        CHECK_EQ(h2.conn_send_window, 0);
        CHECK_EQ(buffered, kTail - 1);

        stream->send_window = 1;
        h2.conn_send_window = kTail - 1;
        REQUIRE_EQ(pump(sizeof(frame)), kFrameHeaderSize + 1);
        check_frame(1);
        CHECK_EQ(frame[kFrameHeaderSize], 'n');
        CHECK_EQ(stream->send_window, 0);
        CHECK_EQ(h2.conn_send_window, 1);
        CHECK_EQ(buffered, 1);

        stream->send_window = 1;
        CHECK_EQ(pump(kFrameHeaderSize), 0);
        CHECK_EQ(stream->send_window, 1);
        CHECK_EQ(h2.conn_send_window, 1);
        CHECK_EQ(buffered, 1);
        REQUIRE_EQ(pump(kFrameHeaderSize + 1), kFrameHeaderSize + 1);
        check_frame(1);
        CHECK_EQ(frame[kFrameHeaderSize], 'd');
        CHECK_EQ(stream->send_window, 0);
        CHECK_EQ(h2.conn_send_window, 0);
        CHECK_EQ(buffered, 0);
        CHECK_EQ(exchange.staged_response_bytes, from_client ? 0u : kPayload);
        CHECK_EQ(exchange.failure, 0u);
        grpc_detach(h2, &exchange);
        grpc_destroy_exchange(loop.pool, exchange);
        loop.unbind_h2(connection);
    };
    check_direction(true);
    check_direction(false);
}

TEST(http2_websocket, h1_closing_deadline_cancels_blocked_send_and_reclaims_session) {
    SyncCloseGrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    auto down = rut::make_mapped<Connection>();
    down->reset();
    auto h2 = rut::make_mapped<Http2Conn>();
    h2->init_client();
    h2->grpc.websocket_http1_downstream = true;
    REQUIRE(h2->open_stream(1) != nullptr);
    loop.bind_h2(*down, h2.get());
    down->on_send = &pending_send;
    down->on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->websocket = x->ws_accepted = x->response_headers_sent = true;
    x->downstream = loop.conn_handle_of(*down);
    x->downstream_stream = 1;
    x->deadline_us = monotonic_us() - 1;
    REQUIRE(grpc_attach(*h2, x));
    grpc_deadline_fired(&loop, *down);
    CHECK(loop.closed);
    CHECK(down->h2.empty());
    CHECK_EQ(h2->grpc.active, 0u);
    CHECK_EQ(loop.pool.bulk_free_top, loop.pool.bulk_max_count);
}

TEST(http2_websocket, reset_releases_stream_slot_and_all_buffered_credit) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    auto h2 = rut::make_mapped<Http2Conn>();
    h2->init_client();
    h2->grpc.busy = true;
    Connection down;
    down.reset();
    loop.bind_h2(down, h2.get());
    for (u32 round = 0; round < Http2Conn::kMaxStreams * 3; ++round) {
        const u32 sid = round * 2 + 1;
        auto* stream = h2->open_stream(sid);
        REQUIRE(stream != nullptr);
        stream->manual_window = true;
        stream->recv_unconsumed = 23;
        auto* exchange = grpc_allocate_exchange(loop.pool);
        REQUIRE(exchange != nullptr);
        exchange->downstream = loop.conn_handle_of(down);
        exchange->downstream_stream = sid;
        exchange->websocket = exchange->ws_accepted = exchange->response_headers_sent = true;
        exchange->failure = 13;
        exchange->upload_len = 23;
        REQUIRE(grpc_attach(*h2, exchange));
        u8 output[64];
        REQUIRE_EQ(grpc_pump_downstream(&loop, down, output, sizeof(output)), 13u);
        Http2FrameHeader frame;
        REQUIRE(parse_frame_header(output, sizeof(output), &frame) == ParseStatus::Complete);
        CHECK_EQ(frame.stream_id, sid);
        CHECK_EQ(frame.type, static_cast<u8>(Http2FrameType::RstStream));
        CHECK(stream->state == Http2StreamState::Closed);
        CHECK_EQ(h2->grpc.active, 0u);
        CHECK_EQ(h2->conn_recv_credit, (round + 1) * 23u);
        CHECK_EQ(h2->nstreams, 1u);
    }
}

TEST(grpc_proxy, deadline_releases_upstream_while_downstream_send_is_pending) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 up_storage[SlicePool::kSliceSize];
    upstream.send_slice = SliceSlot::from_raw(up_storage, SlicePool::kSliceSize);
    upstream.send_buf.bind(up_storage, sizeof(up_storage));
    Http2Conn up_h2;
    up_h2.init_client();
    up_h2.grpc.upstream = true;
    up_h2.grpc.preface_sent = true;
    up_h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &up_h2);
    Connection downstream;
    downstream.reset();
    Http2Conn down_h2;
    down_h2.init_client();
    loop.bind_h2(downstream, &down_h2);
    downstream.on_send = &pending_send;
    auto* down_stream = down_h2.open_stream(1);
    REQUIRE(down_stream != nullptr);
    auto* up_stream = up_h2.open_stream(1);
    REQUIRE(up_stream != nullptr);
    auto& x = loop.allocate_exchange();
    x.downstream = loop.conn_handle_of(downstream);
    x.upstream = loop.conn_handle_of(upstream);
    x.downstream_stream = 1;
    x.upstream_stream = 1;
    x.request_headers_sent = true;
    x.deadline_us = monotonic_us() - 1;
    u32 active = 1;
    x.backend_active = &active;
    x.slot_held = true;
    x.upstream_id = 7;
    down_h2.grpc.streams[0] = x.handle;
    down_h2.grpc.active = 1;
    up_h2.grpc.streams[0] = x.handle;
    up_h2.grpc.active = 1;
    grpc_deadline_fired(&loop, downstream);
    CHECK_EQ(x.failure, 4u);
    CHECK_EQ(active, 0u);
    CHECK_FALSE(x.upstream.valid());
    CHECK_FALSE(x.slot_held);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(down_h2.grpc.active, 1u);
    CHECK_EQ(up_h2.grpc.active, 0u);
    CHECK_EQ(up_stream->state, Http2StreamState::Closed);
    CHECK_GT(loop.sends, 0u);
    CHECK(downstream.on_send == &pending_send);
}

TEST(grpc_proxy, rst_failure_drains_other_exchange_when_deadline_arm_fails) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection upstream;
    upstream.reset();
    u8 upstream_send[SlicePool::kSliceSize];
    u8 upstream_recv[SlicePool::kSliceSize];
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(upstream_recv, SlicePool::kSliceSize);
    upstream.recv_slice_capacity = sizeof(upstream_recv);
    upstream.recv_buf.bind(upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.grpc.preface_sent = true;
    upstream_h2.peer_settings_seen = true;
    upstream_h2.preface_seen = true;
    upstream_h2.our_settings_sent = true;
    loop.bind_h2(upstream, &upstream_h2);

    Connection downstream;
    downstream.reset();
    u8 downstream_send[SlicePool::kSliceSize];
    u8 downstream_recv[SlicePool::kSliceSize];
    downstream.send_slice = SliceSlot::from_raw(downstream_send, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send, sizeof(downstream_send));
    bind_test_receive_buffer(downstream, downstream_recv, sizeof(downstream_recv));
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(3) != nullptr);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    auto* reset_exchange = grpc_allocate_exchange(loop.pool);
    auto* pending_exchange = grpc_allocate_exchange(loop.pool);
    REQUIRE(reset_exchange != nullptr);
    REQUIRE(pending_exchange != nullptr);
    reset_exchange->downstream = pending_exchange->downstream = loop.conn_handle_of(downstream);
    reset_exchange->upstream = pending_exchange->upstream = loop.conn_handle_of(upstream);
    reset_exchange->downstream_stream = reset_exchange->upstream_stream = 1;
    pending_exchange->downstream_stream = pending_exchange->upstream_stream = 3;
    pending_exchange->deadline_us = monotonic_us() + 1000000;
    pending_exchange->request_headers_sent = true;
    pending_exchange->slot_held = true;
    pending_exchange->upstream_id = 7;
    downstream_h2.grpc.streams[0] = reset_exchange->handle;
    downstream_h2.grpc.streams[1] = pending_exchange->handle;
    downstream_h2.grpc.active = 2;
    upstream_h2.grpc.streams[0] = reset_exchange->handle;
    upstream_h2.grpc.streams[1] = pending_exchange->handle;
    upstream_h2.grpc.active = 2;

    // Feed an actual upstream RST_STREAM through the production callback. The
    // callback's first downstream kick is suppressed while the H2 parser is
    // busy; the post-parser refresh must drain both exchanges when arming the
    // deadline timer fails, without another caller pump.
    bind_test_receive_buffer(upstream, upstream_recv, sizeof(upstream_recv));
    const i64 rst_len = write_rst_stream(upstream_recv, 1, Http2Error::Cancel).value();
    upstream.recv_buf.commit(rst_len);
    grpc_on_upstream_data<GrpcDriveFixture>(
        &loop, upstream, {upstream.id, 1, 0, 0, IoEventType::Recv, 1});

    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(downstream_h2.grpc.active, 1u);
    CHECK_EQ(pending_exchange->failure, 8u);
    CHECK_FALSE(pending_exchange->upstream.valid());
    CHECK_FALSE(pending_exchange->slot_held);
    CHECK_EQ(downstream_h2.grpc.timer_deadline_us, 0u);
    CHECK_GT(loop.sends, loop.downstream_sends);
    CHECK(loop.downstream_sends > 0);
    CHECK_GT(loop.downstream_last_send_len, 0u);
}

TEST(grpc_proxy, client_reset_restores_keepalive_after_grpc_release) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    auto run = [&](bool precise) {
        Connection downstream;
        downstream.reset();
        u8 send[SlicePool::kSliceSize];
        u8 recv[SlicePool::kSliceSize];
        downstream.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
        downstream.send_buf.bind(send, sizeof(send));
        bind_test_receive_buffer(downstream, recv, sizeof(recv));
        Http2Conn h2;
        h2.init_client();
        h2.preface_seen = true;
        h2.our_settings_sent = true;
        h2.peer_settings_seen = true;
        loop.bind_h2(downstream, &h2);
        auto* stream = h2.open_stream(1);
        REQUIRE(stream != nullptr);
        stream->state = Http2StreamState::Open;
        auto* x = grpc_allocate_exchange(loop.pool);
        REQUIRE(x != nullptr);
        x->downstream = loop.conn_handle_of(downstream);
        x->downstream_stream = 1;
        h2.grpc.streams[0] = x->handle;
        h2.grpc.active = 1;
        if (precise) {
            h2.grpc.timer_deadline_us = monotonic_us() + 1000000;
            downstream.yield_armed = true;
        } else {
            loop.timer.refresh(&downstream, 1);
        }
        const i64 rst_len = write_rst_stream(recv, 1, Http2Error::Cancel).value();
        downstream.recv_buf.commit(rst_len);
        on_h2_data<GrpcDriveFixture>(
            &loop, downstream, {downstream.id, 1, 0, 0, IoEventType::Recv, 1});
        CHECK_EQ(h2.grpc.active, 0u);
        CHECK_EQ(h2.grpc.timer_deadline_us, 0u);
        CHECK_FALSE(downstream.yield_armed);
        CHECK(downstream.timer_node.next != &downstream.timer_node);
        u32 timer_slot = TimerWheel::kSlots;
        for (u32 i = 0; i < TimerWheel::kSlots; i++)
            for (auto* node = loop.timer.slots[i].next; node != &loop.timer.slots[i];
                 node = node->next)
                if (node == &downstream.timer_node) timer_slot = i;
        CHECK_EQ(timer_slot, loop.timer.slot_after(loop.keepalive_timeout));
        loop.timer.remove(&downstream);
    };
    run(false);
    run(true);
}

TEST(grpc_proxy, backend_reset_releases_slot_while_downstream_send_is_pending) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection upstream;
    upstream.reset();
    u8 upstream_send[SlicePool::kSliceSize];
    u8 upstream_recv[SlicePool::kSliceSize];
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    bind_test_receive_buffer(upstream, upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.grpc.preface_sent = true;
    upstream_h2.peer_settings_seen = true;
    upstream_h2.preface_seen = true;
    upstream_h2.our_settings_sent = true;
    loop.bind_h2(upstream, &upstream_h2);

    Connection downstream;
    downstream.reset();
    u8 downstream_send[SlicePool::kSliceSize];
    u8 downstream_recv[SlicePool::kSliceSize];
    downstream.send_slice = SliceSlot::from_raw(downstream_send, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send, sizeof(downstream_send));
    bind_test_receive_buffer(downstream, downstream_recv, sizeof(downstream_recv));
    downstream.on_send = &pending_send;
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);

    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->downstream = loop.conn_handle_of(downstream);
    x->upstream = loop.conn_handle_of(upstream);
    x->downstream_stream = x->upstream_stream = 1;
    x->request_headers_sent = true;
    x->download_len = 17;
    x->slot_held = true;
    x->upstream_id = 7;
    downstream_h2.grpc.streams[0] = x->handle;
    downstream_h2.grpc.active = 1;
    upstream_h2.grpc.streams[0] = x->handle;
    upstream_h2.grpc.active = 1;
    auto* upstream_stream = upstream_h2.find_stream(1);
    REQUIRE(upstream_stream != nullptr);
    upstream_stream->manual_window = true;
    upstream_stream->recv_unconsumed = x->download_len;

    const i64 rst_len = write_rst_stream(upstream_recv, 1, Http2Error::Cancel).value();
    upstream.recv_buf.commit(rst_len);
    grpc_on_upstream_data<GrpcDriveFixture>(
        &loop, upstream, {upstream.id, 1, 0, 0, IoEventType::Recv, 1});

    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(downstream_h2.grpc.active, 1u);
    CHECK_EQ(x->failure, 1u);
    CHECK(x->response_end);
    CHECK_FALSE(x->upstream.valid());
    CHECK_FALSE(x->slot_held);
    CHECK_EQ(upstream_h2.grpc.control_len, 0u);
    CHECK(loop.saw_window_update);
    CHECK_EQ(downstream_h2.grpc.timer_deadline_us, 0u);
    grpc_detach(downstream_h2, x);
    grpc_destroy_exchange(loop.pool, *x);
}

TEST(grpc_proxy, direct_http2_proxy_rejects_missing_scheme_before_upstream) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 50051).has_value());
    cfg.upstreams[0].http2 = true;
    REQUIRE(cfg.add_proxy("/svc", static_cast<u8>('P'), 0));
    Connection downstream;
    downstream.reset();
    Http2Conn h2;
    h2.init_client();
    loop.bind_h2(downstream, &h2);
    REQUIRE(h2.open_stream(1) != nullptr);
    downstream.request_config.set_borrowed(&cfg);
    u8 response[4096];
    H2Dispatch<GrpcDriveFixture> d{&loop, &downstream, response, sizeof(response), 0, false};
    const hpack::Header headers[] = {{{":method", 7}, {"POST", 4}},
                                     {{":path", 5}, {"/svc", 4}},
                                     {{":authority", 10}, {"backend", 7}},
                                     {{"content-type", 12}, {"application/grpc", 16}}};
    h2_dispatch_request(d, 1, headers, 4, true);
    CHECK_GT(d.resp_len, 0u);
    CHECK_EQ(h2.grpc.active, 0u);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK_EQ(downstream.send_buf.len(), 0u);
}

TEST(grpc_proxy, grpc_pump_is_not_blocked_by_ordinary_outbound_window) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection downstream;
    downstream.reset();
    u8 send[SlicePool::kSliceSize];
    u8 recv[SlicePool::kSliceSize];
    downstream.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
    downstream.send_buf.bind(send, sizeof(send));
    bind_test_receive_buffer(downstream, recv, sizeof(recv));
    Http2Conn h2;
    h2.init_client();
    h2.preface_seen = true;
    h2.our_settings_sent = true;
    h2.peer_settings_seen = true;
    loop.bind_h2(downstream, &h2);
    auto* ordinary = h2.open_stream(1);
    auto* grpc_stream = h2.open_stream(3);
    REQUIRE(ordinary != nullptr);
    REQUIRE(grpc_stream != nullptr);
    ordinary->state = Http2StreamState::Open;
    ordinary->send_window = 0;
    h2.outbound_stream = 1;
    h2.jit_outbound_body[0] = 'x';
    h2.outbound_source = H2OutboundBodySource::JitDynamic;
    h2.outbound_body_len = 1;
    h2.outbound_body_offset = 0;
    h2.conn_send_window = 65535;
    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->downstream = loop.conn_handle_of(downstream);
    x->downstream_stream = 3;
    x->failure = 1;
    x->response_end = true;
    h2.grpc.streams[0] = x->handle;
    h2.grpc.active = 1;
    on_h2_data<GrpcDriveFixture>(&loop, downstream, {downstream.id, 1, 0, 0, IoEventType::Recv, 1});
    CHECK(loop.saw_downstream_stream3);
    CHECK_EQ(h2.outbound_stream, 1u);
    CHECK_EQ(ordinary->send_window, 0);
}

TEST(grpc_proxy, pooled_session_respects_peer_stream_limit_while_exchange_retires) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 send_storage[SlicePool::kSliceSize];
    upstream.send_slice = SliceSlot::from_raw(send_storage, SlicePool::kSliceSize);
    upstream.send_buf.bind(send_storage, sizeof(send_storage));
    Http2Conn h2;
    h2.init();
    h2.client = true;
    h2.grpc.upstream = true;
    h2.grpc.preface_sent = true;
    h2.preface_seen = true;
    h2.our_settings_sent = true;
    h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &h2);

    Connection downstream;
    downstream.reset();
    auto& retained = loop.allocate_exchange();
    auto& queued = loop.allocate_exchange();
    auto& newest = loop.allocate_exchange();
    retained.downstream = queued.downstream = newest.downstream = loop.conn_handle_of(downstream);
    retained.upstream = queued.upstream = newest.upstream = loop.conn_handle_of(upstream);
    retained.upstream_stream = 1;
    queued.upstream_stream = 3;
    newest.upstream_stream = 5;
    retained.request_headers_sent = true;
    queued.request_headers_len = newest.request_headers_len = 1;
    queued.request_headers[0] = newest.request_headers[0] = 0;
    REQUIRE(h2.open_stream(1) != nullptr);
    REQUIRE(h2.open_stream(3) != nullptr);
    REQUIRE(h2.open_stream(5) != nullptr);
    h2.peer_settings.has_max_concurrent_streams = true;
    h2.peer_settings.max_concurrent_streams = 1;
    h2.grpc.streams[0] = retained.handle;
    h2.grpc.streams[1] = queued.handle;
    h2.grpc.streams[2] = newest.handle;
    h2.grpc.active = 3;
    loop.grpc_upstreams = loop.conn_handle_of(upstream);
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    upstream.request_config.set_borrowed(&cfg);
    upstream.upstream_idx = 0;
    upstream.upstream_backend_idx = 0;

    CHECK(grpc_upstream_reusable(upstream, &h2, &cfg, 0, 0));
    CHECK_FALSE(grpc_upstream_reusable(upstream, &h2, nullptr, 0, 0));
    CHECK_FALSE(grpc_upstream_reusable(upstream, &h2, &cfg, 0, 1));
    h2.grpc.active = 64;
    CHECK_FALSE(grpc_upstream_reusable(upstream, &h2, &cfg, 0, 0));
    h2.grpc.active = 3;
    h2.peer_goaway = true;
    CHECK_FALSE(grpc_upstream_reusable(upstream, &h2, &cfg, 0, 0));
    h2.peer_goaway = false;
    h2.last_stream_id = 0x7ffffffd;
    CHECK_FALSE(grpc_upstream_reusable(upstream, &h2, &cfg, 0, 0));
    h2.last_stream_id = 5;

    auto* retained_stream = h2.find_stream(1);
    REQUIRE(retained_stream != nullptr);
    retained.failure = 14;
    retained.response_end = true;
    retained_stream->state = Http2StreamState::HalfClosedRemote;
    downstream.on_send = &pending_send;
    // The response on stream 1 has ended, but its exchange remains attached
    // while the blocked downstream drains it. The half-closed upstream stream
    // still counts against the peer limit until the stream is closed locally.
    CHECK_EQ(h2.grpc.control_len, 0u);
    CHECK_EQ(h2.conn_recv_credit, 0u);
    CHECK(h2.peer_settings_seen);
    grpc_drive_upstream(&loop, upstream);
    CHECK_EQ(loop.sends, 0u);
    CHECK_FALSE(queued.request_headers_sent);
    CHECK_FALSE(newest.request_headers_sent);
    CHECK_EQ(loop.resolve_conn(loop.grpc_upstreams), &upstream);

    retained_stream->state = Http2StreamState::Closed;
    grpc_drive_upstream(&loop, upstream);
    CHECK_GT(loop.sends, 0u);
    CHECK(queued.request_headers_sent);
    CHECK_FALSE(newest.request_headers_sent);
    CHECK_EQ(h2.grpc.active, 3u);
    CHECK_EQ(h2.peer_settings.max_concurrent_streams, 1u);
}

TEST(grpc_proxy, timer_resume_forward_uses_http2_exchange_and_replays_buffered_data) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init();
    down_h2->client = true;
    down->protocol = ConnProtocol::Http2;
    down->request_config.set_borrowed(&cfg);
    REQUIRE(down_h2->open_stream(1) != nullptr);
    constexpr char synth[] =
        "POST /svc HTTP/1.1\r\nhost: x\r\ncontent-type: application/grpc\r\ncontent-length: "
        "3\r\n\r\n";
    const i64 synth_len = range_constant<sizeof(synth) - 1>().value();
    __builtin_memcpy(down_h2->pending_synth, synth, sizeof(synth) - 1);
    ParsedRequest open;
    open.reset();
    open.has_content_length = true;
    open.content_length = 3;
    open.content_length_count = 1;
    u8 response[8192]{};
    H2Dispatch<EpollEventLoop> d{&loop, down, response, sizeof(response), 0, false};
    JitDispatchOutcome yielded{};
    yielded.kind = JitDispatchOutcome::Kind::TimerYield;
    yielded.next_state = 1;
    yielded.timer_ms = 100;
    REQUIRE(h2_suspend_timer(d,
                             1,
                             &grpc_jit_forward,
                             yielded,
                             &cfg,
                             down_h2->pending_synth,
                             synth_len,
                             true,
                             true,
                             false,
                             &open));
    down->pending_handler_fn = &grpc_jit_forward;
    down->handler_state = 1;
    const i64 frame_len = http2_write_data(down->recv_buf.write_ptr(),
                                           down->recv_buf.write_avail(),
                                           1,
                                           reinterpret_cast<const u8*>("abc"),
                                           3,
                                           true);
    down->recv_buf.commit(frame_len);
    h2_resume_jit_handler(&loop, *down);
    CHECK_EQ(down_h2->async_stream, 0u);
    CHECK_EQ(down_h2->grpc.active, 1u);
    CHECK(loop.grpc_upstreams.valid());
    GrpcExchange* exchange = nullptr;
    for (u32 i = 0; i < 64; i++)
        if (down_h2->grpc.streams[i])
            exchange = grpc_resolve_exchange(loop.pool, down_h2->grpc.streams[i]);
    REQUIRE(exchange != nullptr);
    Connection* resolved_up = loop.resolve_conn(exchange->upstream);
    REQUIRE(resolved_up != nullptr);
    Http2Conn* resolved_up_h2 = loop.resolve_h2(*resolved_up);
    REQUIRE(resolved_up_h2 != nullptr);
    CHECK(resolved_up_h2->grpc.upstream);
    loop.force_close_all();
    loop.shutdown();
}

struct FailConnectLoop : EpollEventLoop {
    u32 recv_submits = 0;
    bool submit_connect(Connection&, const void*, u32) { return false; }
    bool submit_recv(Connection& conn) {
        recv_submits++;
        return EpollEventLoop::submit_recv(conn);
    }
};

TEST(grpc_proxy, resumed_forward_immediate_connect_failure_emits_without_client_input) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    FailConnectLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init();
    down_h2->client = true;
    down->protocol = ConnProtocol::Http2;
    down->request_config.set_borrowed(&cfg);
    REQUIRE(down_h2->open_stream(1) != nullptr);
    constexpr char synth[] =
        "POST /svc HTTP/1.1\r\nhost: x\r\ncontent-type: application/grpc\r\n\r\n";
    const i64 synth_len = range_constant<sizeof(synth) - 1>().value();
    __builtin_memcpy(down_h2->pending_synth, synth, sizeof(synth) - 1);
    ParsedRequest open;
    open.reset();
    u8 response[8192]{};
    H2Dispatch<FailConnectLoop> d{&loop, down, response, sizeof(response), 0, false};
    JitDispatchOutcome yielded{};
    yielded.kind = JitDispatchOutcome::Kind::TimerYield;
    yielded.next_state = 1;
    yielded.timer_ms = 100;
    REQUIRE(h2_suspend_timer(d,
                             1,
                             &grpc_jit_forward,
                             yielded,
                             &cfg,
                             down_h2->pending_synth,
                             synth_len,
                             true,
                             true,
                             false,
                             &open));
    down->pending_handler_fn = &grpc_jit_forward;
    down->handler_state = 1;
    h2_resume_jit_handler(&loop, *down);
    CHECK_EQ(down_h2->async_stream, 0u);
    CHECK_EQ(down_h2->grpc.active, 0u);
    CHECK_GT(down->send_buf.len(), 0u);
    CHECK(!down_h2->grpc.streams[0]);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK_EQ(loop.recv_submits, 0u);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK_EQ(health->fails, 0u);
    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, resumed_jit_forward_snapshots_response_mutations) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init();
    down_h2->client = true;
    down->protocol = ConnProtocol::Http2;
    down->request_config.set_borrowed(&cfg);
    REQUIRE(down_h2->open_stream(1) != nullptr);
    constexpr char synth[] =
        "POST /svc HTTP/1.1\r\nhost: x\r\ncontent-type: application/grpc\r\n\r\n";
    const i64 synth_len = range_constant<sizeof(synth) - 1>().value();
    __builtin_memcpy(down_h2->pending_synth, synth, sizeof(synth) - 1);
    ParsedRequest open;
    open.reset();
    u8 response[8192]{};
    H2Dispatch<EpollEventLoop> d{&loop, down, response, sizeof(response), 0, false};
    auto* initial_ctx = down->reset_jit_ctx();
    grpc_jit_mutating_forward(down, initial_ctx, nullptr, 0, nullptr);
    JitDispatchOutcome yielded{};
    yielded.kind = JitDispatchOutcome::Kind::TimerYield;
    yielded.next_state = 1;
    yielded.timer_ms = 1;
    REQUIRE(h2_suspend_timer(d,
                             1,
                             &grpc_jit_mutating_forward,
                             yielded,
                             &cfg,
                             down_h2->pending_synth,
                             synth_len,
                             true,
                             true,
                             false,
                             &open));
    down->pending_handler_fn = &grpc_jit_mutating_forward;
    down->handler_state = 1;
    h2_resume_jit_handler(&loop, *down);
    CHECK_EQ(down_h2->async_stream, 0u);
    CHECK_EQ(down_h2->grpc.active, 1u);
    auto* x = grpc_resolve_exchange(loop.pool, down_h2->grpc.streams[0]);
    REQUIRE(x != nullptr);
    CHECK_EQ(x->response_mutation_count, 2u);
    CHECK(x->response_mutations[0].mode ==
          static_cast<u8>(Connection::RespHeaderMutationMode::Set));
    CHECK(x->response_mutations[1].mode ==
          static_cast<u8>(Connection::RespHeaderMutationMode::Remove));
    const char* first_name = reinterpret_cast<const char*>(
        x->response_mutation_storage + x->response_mutations[0].name_offset.index());
    const char* first_value = reinterpret_cast<const char*>(
        x->response_mutation_storage + x->response_mutations[0].value_offset.index());
    const Str first_name_str{first_name, x->response_mutations[0].name_len};
    const Str first_value_str{first_value, x->response_mutations[0].value_len};
    CHECK(first_name_str.eq({"x-jit", 5}));
    CHECK(first_value_str.eq({"first", 5}));
    loop.force_close_all();
    loop.shutdown();
}

TEST(http2_websocket, upstream_failure_after_response_half_close_releases_live_upload) {
    for (u32 mode = 0; mode < 3; ++mode) {
        GrpcDriveFixture loop;
        REQUIRE(loop.pool_ready);
        auto upstream = rut::make_mapped<Connection>();
        upstream->reset();
        auto h2 = rut::make_mapped<Http2Conn>();
        h2->init_client();
        h2->grpc.upstream = true;
        loop.bind_h2(*upstream, h2.get());
        loop.grpc_upstreams = loop.conn_handle_of(*upstream);
        REQUIRE(h2->open_stream(1) != nullptr);
        auto* x = grpc_allocate_exchange(loop.pool);
        REQUIRE(x != nullptr);
        x->websocket = x->ws_accepted = x->response_end = true;
        x->upstream = loop.conn_handle_of(*upstream);
        x->upstream_stream = 1;
        x->slot_held = true;
        x->request_end_sent = mode == 2;
        REQUIRE(grpc_attach(*h2, x));
        if (mode == 0) {
            GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(*upstream)};
            grpc_response_reset<GrpcDriveFixture>(&dispatch, *h2, 1, Http2Error::Cancel);
        } else
            grpc_connection_closed<GrpcDriveFixture>(&loop, *upstream);
        CHECK_EQ(x->failure, mode == 0 ? 1u : mode == 1 ? 14u : 0u);
        CHECK_FALSE(x->upstream.valid());
        CHECK(!x->slot_held);
        CHECK_EQ(h2->grpc.active, 0u);
        CHECK_EQ(loop.released, 1u);
    }
}

TEST(grpc_proxy, upstream_session_close_releases_slots_with_blocked_downstream) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection upstream;
    upstream.reset();
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    loop.grpc_upstreams = loop.conn_handle_of(upstream);
    Connection downstream;
    downstream.reset();
    u8 downstream_send[SlicePool::kSliceSize];
    u8 downstream_recv[SlicePool::kSliceSize];
    downstream.send_slice = SliceSlot::from_raw(downstream_send, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send, sizeof(downstream_send));
    bind_test_receive_buffer(downstream, downstream_recv, sizeof(downstream_recv));
    downstream.on_send = &pending_send;
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(3) != nullptr);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    GrpcExchange* exchanges[2];
    for (u32 i = 0; i < 2; i++) {
        exchanges[i] = grpc_allocate_exchange(loop.pool);
        REQUIRE(exchanges[i] != nullptr);
        exchanges[i]->downstream = loop.conn_handle_of(downstream);
        exchanges[i]->upstream = loop.conn_handle_of(upstream);
        exchanges[i]->downstream_stream = exchanges[i]->upstream_stream = 1 + i * 2;
        exchanges[i]->slot_held = true;
        exchanges[i]->upstream_id = 7 + i;
        downstream_h2.grpc.streams[i] = exchanges[i]->handle;
        upstream_h2.grpc.streams[i] = exchanges[i]->handle;
    }
    downstream_h2.grpc.active = upstream_h2.grpc.active = 2;
    grpc_connection_closed<GrpcDriveFixture>(&loop, upstream);
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK_EQ(loop.released, 2u);
    for (auto* x : exchanges) {
        CHECK_FALSE(x->upstream.valid());
        CHECK_FALSE(x->slot_held);
        CHECK_EQ(x->failure, 14u);
        CHECK(x->response_end);
    }
    CHECK_EQ(downstream_h2.grpc.active, 2u);
    grpc_connection_closed<GrpcDriveFixture>(&loop, upstream);
    CHECK_EQ(loop.released, 2u);
    for (auto* x : exchanges) {
        grpc_detach(downstream_h2, x);
        grpc_destroy_exchange(loop.pool, *x);
    }
}

TEST(grpc_proxy, terminal_response_releases_slot_while_downstream_send_is_blocked) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    Connection downstream;
    downstream.reset();
    u8 downstream_send[SlicePool::kSliceSize];
    downstream.send_slice = SliceSlot::from_raw(downstream_send, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send, sizeof(downstream_send));
    downstream.on_send = &pending_send;
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(3) != nullptr);
    auto& trailers = loop.allocate_exchange();
    trailers.downstream = loop.conn_handle_of(downstream);
    trailers.upstream = loop.conn_handle_of(upstream);
    trailers.downstream_stream = trailers.upstream_stream = 1;
    trailers.slot_held = true;
    trailers.upstream_id = 7;
    upstream_h2.grpc.streams[0] = trailers.handle;
    downstream_h2.grpc.streams[0] = trailers.handle;
    auto& headers = loop.allocate_exchange();
    headers.downstream = loop.conn_handle_of(downstream);
    headers.upstream = loop.conn_handle_of(upstream);
    headers.downstream_stream = headers.upstream_stream = 3;
    headers.slot_held = true;
    headers.upstream_id = 7;
    upstream_h2.grpc.streams[1] = headers.handle;
    downstream_h2.grpc.streams[1] = headers.handle;
    upstream_h2.grpc.active = downstream_h2.grpc.active = 2;
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    const hpack::Header trailer_headers[] = {
        {Str{"grpc-status", 11}, Str{"0", 1}},
    };
    grpc_response_trailers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, trailer_headers, 1, true);
    CHECK_FALSE(trailers.slot_held);
    CHECK_EQ(loop.released, 1u);
    CHECK(trailers.response_end);
    CHECK_GT(trailers.response_trailers_len, 0u);
    CHECK_EQ(grpc_resolve_exchange(loop.pool, upstream_h2.grpc.streams[0]), &trailers);
    CHECK_EQ(grpc_resolve_exchange(loop.pool, downstream_h2.grpc.streams[0]), &trailers);
    CHECK_EQ(upstream_h2.grpc.active, 2u);
    CHECK_EQ(downstream_h2.grpc.active, 2u);
    grpc_response_trailers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, trailer_headers, 1, true);
    CHECK_EQ(loop.released, 1u);

    const hpack::Header terminal_headers[] = {
        {Str{":status", 7}, Str{"200", 3}},
        {Str{"content-type", 12}, Str{"application/grpc", 16}},
        {Str{"grpc-status", 11}, Str{"0", 1}},
        {Str{"X-Old", 5}, Str{"gone", 4}},
        {Str{"x-trace", 7}, Str{"upstream", 8}},
    };
    downstream.resp_header_mutations[0] = {
        {"X-Trace", 7}, {"jit", 3}, Connection::RespHeaderMutationMode::Set};
    downstream.resp_header_mutations[1] = {
        {"X-Old", 5}, {nullptr, 0}, Connection::RespHeaderMutationMode::Remove};
    downstream.resp_header_mutations[2] = {
        {"grpc-status", 11}, {nullptr, 0}, Connection::RespHeaderMutationMode::Remove};
    downstream.resp_header_mutation_count = 3;
    REQUIRE(grpc_snapshot_response_mutations(downstream, headers));
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 3, terminal_headers, 5, true);
    CHECK_FALSE(headers.slot_held);
    CHECK_EQ(loop.released, 2u);
    CHECK_EQ(headers.failure, 2u);
    CHECK(headers.response_end);
    CHECK_GT(headers.response_headers_len, 0u);
    CHECK((headers.response_headers[4] & 0x1u) != 0);
    Http2FrameHeader response_frame;
    REQUIRE(parse_frame_header(headers.response_headers,
                               headers.response_headers_len,
                               &response_frame) == ParseStatus::Complete);
    hpack::DynamicTable response_dyn;
    response_dyn.init(4096);
    hpack::Header decoded_headers[16];
    u8 response_scratch[512];
    i64 decoded_count = 0;
    REQUIRE(hpack::decode_header_block(response_dyn,
                                       headers.response_headers + kFrameHeaderSize,
                                       response_frame.length.value(),
                                       response_scratch,
                                       sizeof(response_scratch),
                                       decoded_headers,
                                       16,
                                       &decoded_count));
    bool saw_trace = false;
    bool saw_old = false;
    for (u32 i = 0; i < decoded_count; i++) {
        if (decoded_headers[i].name.eq({"x-trace", 7}) && decoded_headers[i].value.eq({"jit", 3}))
            saw_trace = true;
        if (decoded_headers[i].name.eq({"x-old", 5})) saw_old = true;
    }
    CHECK(saw_trace);
    CHECK_FALSE(saw_old);
    CHECK_EQ(grpc_resolve_exchange(loop.pool, upstream_h2.grpc.streams[1]), &headers);
    CHECK_EQ(grpc_resolve_exchange(loop.pool, downstream_h2.grpc.streams[1]), &headers);
    CHECK_EQ(upstream_h2.grpc.active, 2u);
    CHECK_EQ(downstream_h2.grpc.active, 2u);
    CHECK(downstream.on_send == &pending_send);
}

TEST(grpc_proxy, nonzero_grpc_status_clears_backend_health) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    health->fails = 2;
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    upstream.upstream_idx = 0;
    upstream.upstream_backend_idx = 0;
    Connection downstream;
    downstream.reset();
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    auto& x = loop.allocate_exchange();
    x.upstream = loop.conn_handle_of(upstream);
    x.downstream = loop.conn_handle_of(downstream);
    x.upstream_stream = x.downstream_stream = 1;
    x.slot_held = true;
    x.upstream_id = 0;
    REQUIRE(grpc_attach(upstream_h2, &x));
    REQUIRE(grpc_attach(downstream_h2, &x));
    upstream_h2.grpc.active = downstream_h2.grpc.active = 1;
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    const hpack::Header response[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"grpc-status", 11}, {"7", 1}},
    };
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, response, 3, true);
    CHECK_EQ(health->fails, 0u);
    CHECK_FALSE(x.failure);
    CHECK(x.response_end);
    CHECK_FALSE(x.slot_held);
}

TEST(grpc_proxy, trailers_only_status_observes_response_mutations) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    Connection downstream;
    downstream.reset();
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    auto& x = loop.allocate_exchange();
    x.upstream = loop.conn_handle_of(upstream);
    x.downstream = loop.conn_handle_of(downstream);
    x.upstream_stream = x.downstream_stream = 1;
    REQUIRE(grpc_attach(upstream_h2, &x));
    REQUIRE(grpc_attach(downstream_h2, &x));
    upstream_h2.grpc.active = downstream_h2.grpc.active = 1;
    downstream.resp_header_mutations[0] = {
        {"grpc-status", 11}, {"7", 1}, Connection::RespHeaderMutationMode::Set};
    downstream.resp_header_mutation_count = 1;
    REQUIRE(grpc_snapshot_response_mutations(downstream, x));
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    const hpack::Header response[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"grpc-status", 11}, {"0", 1}},
    };
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, response, 3, true);
    CHECK_EQ(x.response_status, 7u);
    CHECK_EQ(x.failure, 0u);

    // Snapshot a second Add mutation through the public mutation path so a
    // duplicate grpc-status is classified as UNKNOWN after filtering.
    downstream.resp_header_mutations[0] = {
        {"grpc-status", 11}, {"0", 1}, Connection::RespHeaderMutationMode::Add};
    REQUIRE(grpc_snapshot_response_mutations(downstream, x));
    hpack::Header filtered[8];
    i64 filtered_n = 1;
    filtered[0] = response[2];
    REQUIRE(grpc_apply_response_mutations(x, filtered, &filtered_n, 8));
    CHECK_EQ(grpc_observed_status(filtered, filtered_n), 2u);
}

TEST(grpc_proxy, parser_failure_records_active_session_once) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    Connection conn;
    conn.reset();
    u8 recv[32]{};
    bind_test_receive_buffer(conn, recv, sizeof(recv));
    conn.recv_buf.commit(sizeof(recv));
    Http2Conn h2;
    h2.init_client();
    h2.grpc.upstream = true;
    h2.grpc.active = 1;
    loop.bind_h2(conn, &h2);
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    grpc_on_upstream_data<GrpcDriveFixture>(&loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 1});
    CHECK(loop.closed);
    CHECK_EQ(health->fails, 1u);
    grpc_record_session_failure(&loop, conn, monotonic_us());
    CHECK_EQ(health->fails, 1u);
}

TEST(grpc_proxy, rejected_tls_identity_ejects_backend_once) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    rut::test::RouteConfigFixture cfg_owner;
    REQUIRE(cfg_owner.config);
    RouteConfig& cfg = *cfg_owner.config;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&cfg);
    loop.config_ptr = &active;
    Connection conn;
    conn.reset();
    conn.request_config.set_borrowed(&cfg);
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    Http2Conn h2;
    h2.init_client();
    h2.grpc.upstream = true;
    h2.grpc.client_tls.ssl_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(h2.grpc.client_tls.ssl_ctx != nullptr);
    loop.bind_h2(conn, &h2);
    conn.tls = SSL_new(h2.grpc.client_tls.ssl_ctx);
    REQUIRE(conn.tls != nullptr);
    u8 send_bytes[] = {0};
    conn.send_buf.bind(send_bytes, sizeof(send_bytes));
    conn.send_buf.commit(1);
    grpc_on_upstream_sent<GrpcDriveFixture>(&loop, conn, {conn.id, 1, 0, 0, IoEventType::Send, 0});
    CHECK(loop.closed);
    CHECK_EQ(health->fails, 1u);
    grpc_record_handshake_result(&loop, conn, false, monotonic_us());
    CHECK_EQ(health->fails, 1u);
    SSL_free(conn.tls);
    conn.tls = nullptr;
    SSL_CTX_free(h2.grpc.client_tls.ssl_ctx);
    h2.grpc.client_tls.ssl_ctx = nullptr;

    health->fails = 0;
    rut::test::RouteConfigFixture bad_tls_cfg_owner;
    REQUIRE(bad_tls_cfg_owner.config);
    RouteConfig& bad_tls_cfg = *bad_tls_cfg_owner.config;
    REQUIRE(bad_tls_cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    bad_tls_cfg.upstreams[0].http2 = true;
    bad_tls_cfg.upstreams[0].tls.enabled = true;
    active = PinnedConfigSlot::borrowed(&bad_tls_cfg);
    Connection setup_failure;
    setup_failure.reset();
    setup_failure.request_config.set_borrowed(&bad_tls_cfg);
    setup_failure.upstream_idx = 0;
    setup_failure.upstream_backend_idx = 0;
    Http2Conn setup_h2;
    setup_h2.init_client();
    setup_h2.grpc.upstream = true;
    loop.bind_h2(setup_failure, &setup_h2);
    grpc_connected<GrpcDriveFixture>(
        &loop, setup_failure, {setup_failure.id, 0, 0, 0, IoEventType::UpstreamConnect, 0});
    CHECK(loop.closed);
    CHECK_EQ(health->fails, 1u);
}

TEST(grpc_proxy, timer_resume_expired_grpc_timeout_is_cancelled_before_forward) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init();
    down_h2->client = true;
    down->protocol = ConnProtocol::Http2;
    down->request_config.set_borrowed(&cfg);
    auto* stream = down_h2->open_stream(1);
    REQUIRE(stream != nullptr);
    stream->headers_received_us = monotonic_us() - 1000;
    constexpr char synth[] =
        "POST /svc HTTP/1.1\r\nhost: x\r\ncontent-type: application/grpc\r\n"
        "grpc-timeout: 1u\r\ncontent-length: 3\r\n\r\n";
    const i64 synth_len = range_constant<sizeof(synth) - 1>().value();
    __builtin_memcpy(down_h2->pending_synth, synth, sizeof(synth) - 1);
    ParsedRequest open;
    open.reset();
    open.has_content_length = true;
    open.content_length = 3;
    open.content_length_count = 1;
    u8 response[8192]{};
    H2Dispatch<EpollEventLoop> d{&loop, down, response, sizeof(response), 0, false};
    JitDispatchOutcome yielded{};
    yielded.kind = JitDispatchOutcome::Kind::TimerYield;
    yielded.next_state = 1;
    yielded.timer_ms = 100;
    REQUIRE(h2_suspend_timer(d,
                             1,
                             &grpc_jit_forward,
                             yielded,
                             &cfg,
                             down_h2->pending_synth,
                             synth_len,
                             true,
                             true,
                             false,
                             &open));
    down->pending_handler_fn = &grpc_jit_forward;
    down->handler_state = 1;
    h2_resume_jit_handler(&loop, *down);
    CHECK_EQ(down_h2->async_stream, 0u);
    CHECK_EQ(down_h2->grpc.active, 0u);
    CHECK_GT(down->send_buf.len(), 0u);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, h2_receive_promotion_replaces_full_ordinary_slice) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    const u32 ordinary = conn->recv_buf.capacity();
    REQUIRE(ordinary < kDefaultMaxFrameSize + kFrameHeaderSize);
    for (u32 i = 0; i < ordinary; i++) conn->recv_buf.write_ptr()[i] = static_cast<u8>(i);
    conn->recv_buf.commit(ordinary);
    u8* old = conn->recv_slice.data();
    REQUIRE(grpc_grow_recv(&loop, *conn));
    CHECK(conn->recv_slice.data() != old);
    CHECK(loop.pool.is_bulk(conn->recv_slice.data()));
    CHECK_EQ(conn->recv_buf.len(), ordinary);
    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, streaming_and_pooling_epoll) {
    streaming_case<EpollEventLoop>(_tc);
}
TEST(grpc_proxy, streaming_and_pooling_iouring) {
    streaming_case<IoUringEventLoop>(_tc);
}
TEST(grpc_proxy, first_large_streaming_rpc_epoll) {
    streaming_case<EpollEventLoop>(_tc, false, true);
}
TEST(grpc_proxy, first_large_streaming_rpc_iouring) {
    streaming_case<IoUringEventLoop>(_tc, false, true);
}
TEST(grpc_proxy, failed_connect_ejects_selected_backend) {
    GrpcBackendHealthReset health_reset{};
    auto loop = rut::make_mapped<EventLoop<MockBackend>>();
    REQUIRE(loop->init(0, -1).has_value());
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    const u64 now = monotonic_us();
    for (u32 i = 0; i < kBackendFailThreshold; i++) {
        Connection* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->upstream_idx = 0;
        conn->upstream_backend_idx = 0;
        grpc_connected<EventLoop<MockBackend>>(
            loop.get(), *conn, {conn->id, -ECONNREFUSED, 0, 0, IoEventType::UpstreamConnect, 0});
    }
    CHECK_EQ(health->fails, kBackendFailThreshold);
    CHECK_EQ(select_backend(0, 2, now + 3), 1u);
    loop->shutdown();
}
TEST(grpc_proxy, successful_rpc_clears_consecutive_failures) {
    GrpcBackendHealthReset health_reset{};
    auto loop = rut::make_mapped<EpollEventLoop>();
    REQUIRE(loop->init(0, -1).has_value());
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    for (u32 i = 0; i < 2; i++) {
        Connection* conn = loop->alloc_conn();
        REQUIRE(conn != nullptr);
        conn->upstream_idx = 0;
        conn->upstream_backend_idx = 0;
        grpc_connected<EpollEventLoop>(
            loop.get(), *conn, {conn->id, -ECONNREFUSED, 0, 0, IoEventType::UpstreamConnect, 0});
    }
    CHECK_EQ(health->fails, 2u);
    Connection* connected = loop->alloc_conn();
    REQUIRE(connected != nullptr);
    connected->upstream_idx = 0;
    connected->upstream_backend_idx = 0;
    REQUIRE(loop->alloc_h2(*connected));
    Http2Conn* connected_h2 = loop->resolve_h2(*connected);
    REQUIRE(connected_h2 != nullptr);
    connected_h2->grpc.connecting = true;
    connected_h2->peer_settings_seen = true;
    grpc_record_handshake_result(*connected, connected_h2, true, monotonic_us());
    grpc_connected<EpollEventLoop>(
        loop.get(), *connected, {connected->id, 1, 0, 0, IoEventType::UpstreamConnect, 0});
    CHECK_EQ(health->fails, 2u);
    Connection* final_attempt = loop->alloc_conn();
    REQUIRE(final_attempt != nullptr);
    final_attempt->upstream_idx = 0;
    final_attempt->upstream_backend_idx = 0;
    grpc_connected<EpollEventLoop>(
        loop.get(),
        *final_attempt,
        {final_attempt->id, -ECONNREFUSED, 0, 0, IoEventType::UpstreamConnect, 0});
    CHECK_EQ(health->fails, 3u);
    loop->shutdown();
}
TEST(grpc_proxy, deferred_cancel_flushes_after_full_control_buffer) {
    Http2Conn h{};
    h.grpc.init();
    h.grpc.control_len = sizeof(h.grpc.control) - 6;
    grpc_queue_cancel(h, 17);
    CHECK_EQ(h.grpc.pending_cancel_count, 1u);
    CHECK_EQ(h.grpc.control_len, sizeof(h.grpc.control) - 6);
    grpc_queue_cancel(h, 17);
    CHECK_EQ(h.grpc.pending_cancel_count, 1u);
    h.grpc.control_len = 0;
    grpc_flush_pending_cancels(h);
    CHECK_EQ(h.grpc.pending_cancel_count, 0u);
    CHECK_EQ(h.grpc.control_len, 13u);
    CHECK_EQ(h.grpc.control[3], 0x3u);
    CHECK_EQ(h.grpc.control[8], 17u);
    CHECK_EQ(h.grpc.control[12], static_cast<u8>(Http2Error::Cancel));
    h.grpc.init();
    CHECK_EQ(h.grpc.pending_cancel_count, 0u);
}
TEST(grpc_proxy, request_header_filter_preserves_only_trailers_te) {
    const hpack::Header allowed[] = {{Str{"te", 2}, Str{"trailers", 8}},
                                     {Str{"x-meta", 6}, Str{"value", 5}}};
    const hpack::Header blocked[] = {{Str{"connection", 10}, Str{"close", 5}},
                                     {Str{"keep-alive", 10}, Str{"timeout=5", 8}},
                                     {Str{"proxy-connection", 16}, Str{"keep-alive", 10}},
                                     {Str{"transfer-encoding", 17}, Str{"chunked", 7}},
                                     {Str{"upgrade", 7}, Str{"h2c", 3}},
                                     {Str{"te", 2}, Str{"gzip", 4}}};
    for (const auto& h : allowed) CHECK(grpc_request_header_allowed(h));
    for (const auto& h : blocked) CHECK(!grpc_request_header_allowed(h));
}
TEST(grpc_proxy, content_type_prefix_is_ascii_case_insensitive) {
    CHECK(grpc_content_type({"Application/GRPC", 16}));
    CHECK(grpc_content_type({"APPLICATION/grpc+proto", 22}));
    CHECK(grpc_content_type({"application/grpc; charset=utf-8", 32}));
    CHECK(!grpc_content_type({"application/grpcx", 17}));
}
TEST(grpc_proxy, response_header_filter_strips_content_length_only) {
    const hpack::Header headers[] = {{Str{"content-length", 14}, Str{"0", 1}},
                                     {Str{"grpc-status", 11}, Str{"0", 1}},
                                     {Str{"x-meta", 6}, Str{"ok", 2}}};
    CHECK(!grpc_response_header_allowed(headers[0]));
    CHECK(grpc_response_header_allowed(headers[1]));
    CHECK(grpc_response_header_allowed(headers[2]));
}
TEST(grpc_proxy, goaway_rejects_unsent_and_above_last_stream) {
    Http2Conn h{};
    h.init();
    h.peer_goaway = true;
    h.peer_last_stream = 5;
    GrpcExchange x{};
    x.init();
    x.upstream_stream = 5;
    CHECK(grpc_rejected_by_goaway(h, x));
    h.peer_last_stream = 0x7fffffffu;
    CHECK(grpc_rejected_by_goaway(h, x));
    x.request_headers_sent = true;
    CHECK(!grpc_rejected_by_goaway(h, x));
    h.peer_last_stream = 5;
    x.upstream_stream = 7;
    CHECK(grpc_rejected_by_goaway(h, x));
}
TEST(grpc_proxy, encoded_goaway_detaches_rejected_exchange_before_client_wakeup) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 send_storage[512]{};
    upstream.send_slice = SliceSlot::from_raw(send_storage, SlicePool::kSliceSize);
    upstream.send_buf.bind(send_storage, sizeof(send_storage));
    u8 recv_storage[64]{};
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(recv_storage, SlicePool::kSliceSize);
    upstream.recv_buf.bind(recv_storage, sizeof(recv_storage));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.preface_seen = true;
    upstream_h2.our_settings_sent = true;
    upstream_h2.peer_settings_seen = true;
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Connection downstream;
    downstream.reset();
    u8 downstream_send_storage[512]{};
    downstream.send_slice = SliceSlot::from_raw(downstream_send_storage, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send_storage, sizeof(downstream_send_storage));
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    downstream.on_send = &pending_send;
    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->upstream = loop.conn_handle_of(upstream);
    x->downstream = loop.conn_handle_of(downstream);
    x->upstream_stream = x->downstream_stream = 1;
    x->upstream_id = 0;
    x->slot_held = true;
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(grpc_attach(upstream_h2, x));
    REQUIRE(grpc_attach(downstream_h2, x));
    const u32 frame_len = write_goaway(recv_storage, 0, Http2Error::NoError);
    upstream.recv_buf.commit(frame_len);
    grpc_on_upstream_data<GrpcDriveFixture>(
        &loop, upstream, {upstream.id, static_cast<i32>(frame_len), 0, 0, IoEventType::Recv, 0});
    CHECK_EQ(x->failure, 14u);
    CHECK(x->response_end);
    CHECK_FALSE(x->upstream.valid());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(downstream_h2.grpc.active, 1u);
}
TEST(grpc_proxy, encoded_reset_skips_stale_downstream_snapshot_after_sync_close) {
    SyncCloseGrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 send_storage[512]{};
    upstream.send_slice = SliceSlot::from_raw(send_storage, SlicePool::kSliceSize);
    upstream.send_buf.bind(send_storage, sizeof(send_storage));
    u8 recv_storage[64]{};
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(recv_storage, SlicePool::kSliceSize);
    upstream.recv_buf.bind(recv_storage, sizeof(recv_storage));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.preface_seen = true;
    upstream_h2.our_settings_sent = true;
    upstream_h2.peer_settings_seen = true;
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Connection downstream;
    downstream.reset();
    u8 downstream_send_storage[512]{};
    auto* downstream_recv_storage = loop.pool.alloc();
    REQUIRE(downstream_recv_storage != nullptr);
    downstream.send_slice = SliceSlot::from_raw(downstream_send_storage, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send_storage, sizeof(downstream_send_storage));
    bind_test_receive_buffer(downstream, downstream_recv_storage, SlicePool::kSliceSize);
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    downstream.on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->upstream = loop.conn_handle_of(upstream);
    x->downstream = loop.conn_handle_of(downstream);
    x->upstream_stream = x->downstream_stream = 1;
    x->upstream_id = 0;
    x->slot_held = true;
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(grpc_attach(upstream_h2, x));
    REQUIRE(grpc_attach(downstream_h2, x));
    const i64 frame_len = write_rst_stream(recv_storage, 1, Http2Error::Cancel).value();
    upstream.recv_buf.commit(frame_len);
    grpc_on_upstream_data<SyncCloseGrpcDriveFixture>(
        &loop, upstream, {upstream.id, static_cast<i32>(frame_len), 0, 0, IoEventType::Recv, 0});
    CHECK(loop.closed);
    CHECK(downstream.h2.empty());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
}
TEST(grpc_proxy, deadline_cascade_handles_upstream_sync_close_safely) {
    SyncCloseGrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 upstream_send[512]{};
    u8 upstream_recv[512]{};
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(upstream_recv, SlicePool::kSliceSize);
    upstream.recv_buf.bind(upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.grpc.preface_sent = true;
    upstream_h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &upstream_h2);
    upstream.on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
    Connection downs[2];
    Http2Conn down_h2[2];
    u8 down_send[2][512]{};
    for (u32 i = 0; i < 2; i++) {
        downs[i].reset();
        downs[i].send_slice = SliceSlot::from_raw(down_send[i], SlicePool::kSliceSize);
        downs[i].send_buf.bind(down_send[i], sizeof(down_send[i]));
        auto* recv = loop.pool.alloc();
        REQUIRE(recv != nullptr);
        bind_test_receive_buffer(downs[i], recv, SlicePool::kSliceSize);
        down_h2[i].init_client();
        loop.bind_h2(downs[i], &down_h2[i]);
        downs[i].on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
        REQUIRE(down_h2[i].open_stream(1) != nullptr);
        if (i == 0) REQUIRE(down_h2[i].open_stream(3) != nullptr);
    }
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    auto* expired = grpc_allocate_exchange(loop.pool);
    auto* active = grpc_allocate_exchange(loop.pool);
    REQUIRE(expired != nullptr);
    REQUIRE(active != nullptr);
    GrpcExchange* exchanges[] = {expired, active};
    for (u32 i = 0; i < 2; i++) {
        auto* x = exchanges[i];
        x->upstream = loop.conn_handle_of(upstream);
        x->downstream = loop.conn_handle_of(downs[0]);
        x->upstream_stream = i ? 3 : 1;
        x->downstream_stream = i ? 3 : 1;
        x->upstream_id = i;
        x->slot_held = true;
        x->request_headers_sent = true;
        REQUIRE(grpc_attach(upstream_h2, x));
        REQUIRE(grpc_attach(down_h2[0], x));
    }
    expired->deadline_us = monotonic_us() - 1;
    active->deadline_us = monotonic_us() + 1000000;
    grpc_deadline_fired(&loop, downs[0]);
    CHECK(loop.closed);
    CHECK(downs[0].h2.empty());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 2u);
}
TEST(grpc_proxy, timer_arm_failure_cascade_handles_upstream_sync_close_safely) {
    SyncCloseGrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 upstream_send[512]{};
    u8 upstream_recv[512]{};
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(upstream_recv, SlicePool::kSliceSize);
    upstream.recv_buf.bind(upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.grpc.preface_sent = true;
    upstream_h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &upstream_h2);
    upstream.on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
    Connection downs[2];
    Http2Conn down_h2[2];
    u8 down_send[2][512]{};
    for (u32 i = 0; i < 2; i++) {
        downs[i].reset();
        downs[i].send_slice = SliceSlot::from_raw(down_send[i], SlicePool::kSliceSize);
        downs[i].send_buf.bind(down_send[i], sizeof(down_send[i]));
        auto* recv = loop.pool.alloc();
        REQUIRE(recv != nullptr);
        bind_test_receive_buffer(downs[i], recv, SlicePool::kSliceSize);
        down_h2[i].init_client();
        loop.bind_h2(downs[i], &down_h2[i]);
        downs[i].on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
        REQUIRE(down_h2[i].open_stream(1) != nullptr);
        if (i == 0) REQUIRE(down_h2[i].open_stream(3) != nullptr);
    }
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    auto* expired = grpc_allocate_exchange(loop.pool);
    auto* active = grpc_allocate_exchange(loop.pool);
    REQUIRE(expired != nullptr);
    REQUIRE(active != nullptr);
    GrpcExchange* exchanges[] = {expired, active};
    for (u32 i = 0; i < 2; i++) {
        auto* x = exchanges[i];
        x->upstream = loop.conn_handle_of(upstream);
        x->downstream = loop.conn_handle_of(downs[0]);
        x->upstream_stream = i ? 3 : 1;
        x->downstream_stream = i ? 3 : 1;
        x->upstream_id = i;
        x->slot_held = true;
        x->request_headers_sent = true;
        REQUIRE(grpc_attach(upstream_h2, x));
        REQUIRE(grpc_attach(down_h2[0], x));
    }
    expired->deadline_us = monotonic_us() + 1000000;
    active->deadline_us = monotonic_us() + 1000000;
    grpc_refresh_timer(&loop, downs[0]);
    CHECK(loop.closed);
    CHECK(downs[0].h2.empty());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 2u);
}
TEST(grpc_proxy, idle_since_refreshes_after_long_active_session) {
    Http2Conn h{};
    h.init();
    GrpcDriveFixture loop;
    auto& x = loop.allocate_exchange();
    h.grpc.active = 1;
    h.grpc.streams[0] = x.handle;
    h.grpc.idle_since_us = 10;
    grpc_detach(h, &x);
    CHECK_EQ(h.grpc.active, 0u);
    CHECK_GT(h.grpc.idle_since_us, 10u);
    CHECK(!grpc_idle_upstream_should_close(h.grpc, false, false, h.grpc.idle_since_us + 999, 1000));
    CHECK(grpc_idle_upstream_should_close(h.grpc, false, false, h.grpc.idle_since_us + 1000, 1000));
}
TEST(grpc_proxy, handshake_timestamp_is_immutable_when_joining) {
    GrpcProxyState g{};
    g.init();
    grpc_begin_handshake(g, 100);
    grpc_begin_handshake(g, 200);
    CHECK_EQ(g.connected_at_us, 100u);
}
TEST(grpc_proxy, repeated_settings_success_does_not_clear_active_rpc_failures) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    Connection conn;
    conn.reset();
    Http2Conn h2;
    h2.init();
    h2.grpc.upstream = true;
    h2.grpc.active = 1;
    GrpcDriveFixture loop;
    loop.bind_h2(conn, &h2);
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    for (u32 i = 0; i < kBackendFailThreshold; i++) {
        h2.grpc.session_failure_recorded = false;
        h2.peer_settings_seen = false;
        h2.grpc.connected_at_us = 1;
        loop.closed = false;
        grpc_tick(&loop, conn);
        CHECK(loop.closed);
    }
    CHECK_EQ(health->fails, kBackendFailThreshold);
    CHECK(backend_ejected(0, 0, monotonic_us()));
    h2.peer_settings_seen = true;
    grpc_record_handshake_result(conn, &h2, true, monotonic_us());
    grpc_record_handshake_result(conn, &h2, true, monotonic_us());
    CHECK_EQ(health->fails, kBackendFailThreshold);
}
TEST(grpc_proxy, upstream_send_failure_records_handshake_health_once) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    for (u32 i = 0; i < kBackendFailThreshold; i++) {
        Connection conn;
        conn.reset();
        Http2Conn h2;
        h2.init_client();
        h2.grpc.upstream = true;
        h2.grpc.active = 1;
        h2.peer_settings_seen = false;
        loop.bind_h2(conn, &h2);
        conn.upstream_idx = 0;
        conn.upstream_backend_idx = 0;
        loop.closed = false;
        grpc_on_upstream_sent<GrpcDriveFixture>(
            &loop, conn, {conn.id, -EPIPE, 0, 0, IoEventType::Send, 0});
        CHECK(loop.closed);
        CHECK_EQ(health->fails, i + 1);
        CHECK(backend_ejected(0, 0, monotonic_us()) == (i + 1 >= kBackendFailThreshold));
        grpc_on_upstream_sent<GrpcDriveFixture>(
            &loop, conn, {conn.id, -EPIPE, 0, 0, IoEventType::Send, 0});
        CHECK_EQ(health->fails, i + 1);
    }
    CHECK_EQ(health->fails, kBackendFailThreshold);
    CHECK(backend_ejected(0, 0, monotonic_us()));

    Connection settings_conn;
    settings_conn.reset();
    Http2Conn settings_h2;
    settings_h2.init_client();
    settings_h2.grpc.upstream = true;
    settings_h2.peer_settings_seen = true;
    loop.bind_h2(settings_conn, &settings_h2);
    settings_conn.upstream_idx = 0;
    settings_conn.upstream_backend_idx = 0;
    loop.closed = false;
    grpc_on_upstream_sent<GrpcDriveFixture>(
        &loop, settings_conn, {settings_conn.id, -EPIPE, 0, 0, IoEventType::Send, 0});
    CHECK(loop.closed);
    CHECK_EQ(health->fails, kBackendFailThreshold);
}

TEST(grpc_proxy, stale_handshake_result_does_not_touch_reloaded_backend) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    rut::test::RouteConfigFixture old_config_owner;
    REQUIRE(old_config_owner.config);
    RouteConfig& old_config = *old_config_owner.config;
    rut::test::RouteConfigFixture current_config_owner;
    REQUIRE(current_config_owner.config);
    RouteConfig& current_config = *current_config_owner.config;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&current_config);
    GrpcDriveFixture loop;
    loop.config_ptr = &active;
    Connection conn;
    conn.reset();
    Http2Conn h2;
    h2.init_client();
    h2.grpc.upstream = true;
    loop.bind_h2(conn, &h2);
    conn.request_config.set_borrowed(&old_config);
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    grpc_record_handshake_result(&loop, conn, false, monotonic_us());
    CHECK_EQ(health->fails, 0u);
    active = PinnedConfigSlot::borrowed(&old_config);
    grpc_record_handshake_result(&loop, conn, false, monotonic_us());
    CHECK_EQ(health->fails, 1u);
}

TEST(grpc_proxy, stale_connect_failure_does_not_touch_reloaded_backend) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    rut::test::RouteConfigFixture old_config_owner;
    REQUIRE(old_config_owner.config);
    RouteConfig& old_config = *old_config_owner.config;
    rut::test::RouteConfigFixture current_config_owner;
    REQUIRE(current_config_owner.config);
    RouteConfig& current_config = *current_config_owner.config;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&current_config);
    GrpcDriveFixture loop;
    loop.config_ptr = &active;
    Connection conn;
    conn.reset();
    Http2Conn h2;
    h2.init_client();
    h2.grpc.upstream = true;
    loop.bind_h2(conn, &h2);
    conn.request_config.set_borrowed(&old_config);
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    grpc_connected<GrpcDriveFixture>(&loop, conn, {conn.id, -111, 0, 0, IoEventType::Recv, 0});
    CHECK_EQ(health->fails, 0u);
    active = PinnedConfigSlot::borrowed(&old_config);
    loop.closed = false;
    grpc_connected<GrpcDriveFixture>(&loop, conn, {conn.id, -111, 0, 0, IoEventType::Recv, 0});
    CHECK_EQ(health->fails, 1u);
}
TEST(grpc_proxy, stale_idle_upstream_closes_but_active_old_config_drains) {
    rut::test::RouteConfigFixture old_config_owner;
    REQUIRE(old_config_owner.config);
    RouteConfig& old_config = *old_config_owner.config;
    rut::test::RouteConfigFixture current_config_owner;
    REQUIRE(current_config_owner.config);
    RouteConfig& current_config = *current_config_owner.config;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&current_config);
    GrpcDriveFixture loop;
    loop.config_ptr = &active;
    Connection conn;
    conn.reset();
    Http2Conn h2;
    h2.init_client();
    h2.grpc.upstream = true;
    h2.grpc.idle_since_us = monotonic_us();
    h2.grpc.connected_at_us = h2.grpc.idle_since_us;
    loop.bind_h2(conn, &h2);
    conn.request_config.set_borrowed(&old_config);
    grpc_tick(&loop, conn);
    CHECK(loop.closed);

    loop.closed = false;
    h2.grpc.active = 1;
    grpc_tick(&loop, conn);
    CHECK_FALSE(loop.closed);
}

TEST(grpc_proxy, invalid_initial_response_headers_detach_upstream_exchange) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Connection downstream;
    downstream.reset();
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    auto& x = loop.allocate_exchange();
    x.upstream = loop.conn_handle_of(upstream);
    x.downstream = loop.conn_handle_of(downstream);
    x.upstream_stream = 1;
    x.downstream_stream = 1;
    x.slot_held = true;
    x.upstream_id = 7;
    x.request_headers_sent = true;
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(grpc_attach(upstream_h2, &x));
    REQUIRE(grpc_attach(downstream_h2, &x));
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    const hpack::Header headers[] = {
        {{":status", 7}, {"503", 3}},
        {{"content-type", 12}, {"text/plain", 10}},
    };
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, headers, 2, false);
    CHECK_EQ(x.failure, 14u);
    CHECK(x.response_end);
    CHECK_FALSE(x.upstream.valid());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(upstream_h2.grpc.control_len, 13u);
    u8 out[512];
    const i64 sent = grpc_pump_downstream(&loop, downstream, out, sizeof(out));
    CHECK_GT(sent, 0u);
}

TEST(grpc_proxy, response_header_staging_failure_detaches_exchange) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    Connection downstream;
    downstream.reset();
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    downstream.on_send = &pending_send;
    auto& x = loop.allocate_exchange();
    x.upstream = loop.conn_handle_of(upstream);
    x.downstream = loop.conn_handle_of(downstream);
    x.upstream_stream = x.downstream_stream = 1;
    x.slot_held = true;
    x.request_headers_sent = true;
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(grpc_attach(upstream_h2, &x));
    REQUIRE(grpc_attach(downstream_h2, &x));

    hpack::Header headers[2];
    headers[0] = {{":status", 7}, {"200", 3}};
    headers[1] = {{"content-type", 12}, {"application/grpc", 16}};
    static constexpr char alphabet[] = "!#$%&'()*+,-./:;<=>?@[]^_`{|}~";
    x.response_mutation_count = 16;
    for (u32 i = 0; i < x.response_mutation_count; i++) {
        const u32 offset = i * 1024;
        for (u32 j = 0; j < 14; j++)
            x.response_mutation_storage[offset + j] = static_cast<u8>('a' + ((j + i) % 26));
        u32 state = i + 1;
        for (u32 j = 0; j < 1010; j++) {
            state = state * 1664525u + 1013904223u;
            x.response_mutation_storage[offset + 14 + j] = alphabet[state % (sizeof(alphabet) - 1)];
        }
        auto& mutation = x.response_mutations[i];
        REQUIRE(mutation.name_offset.try_set(offset));
        mutation.name_len = range_constant<14>();
        REQUIRE(mutation.value_offset.try_set(offset + 14));
        mutation.value_len = range_constant<1010>();
        mutation.mode = u8(Connection::RespHeaderMutationMode::Add);
    }
    hpack::Header validated[64];
    validated[0] = headers[0];
    validated[1] = headers[1];
    i64 validated_count = 2;
    REQUIRE(grpc_apply_response_mutations(x, validated, &validated_count, 64));
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, headers, 2, false);
    CHECK_EQ(x.failure, 8u);
    CHECK(x.response_end);
    CHECK_FALSE(x.upstream.valid());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
    CHECK_EQ(loop.released, 1u);
    CHECK_EQ(upstream_h2.grpc.control_len, 13u);
}

TEST(grpc_proxy, response_content_length_is_validated_across_grpc_end_states) {
    auto run = [&_tc](const hpack::Header* headers,
                      u32 header_count,
                      bool header_end,
                      const u8* data,
                      u32 data_len,
                      bool data_end,
                      const hpack::Header* trailers,
                      u32 trailer_count,
                      u8 expected_failure,
                      bool expect_detached) {
        GrpcDriveFixture loop;
        Connection upstream;
        upstream.reset();
        Http2Conn upstream_h2;
        upstream_h2.init_client();
        upstream_h2.grpc.upstream = true;
        loop.bind_h2(upstream, &upstream_h2);
        Connection downstream;
        downstream.reset();
        Http2Conn downstream_h2;
        downstream_h2.init_client();
        loop.bind_h2(downstream, &downstream_h2);
        auto& x = loop.allocate_exchange();
        x.upstream = loop.conn_handle_of(upstream);
        x.downstream = loop.conn_handle_of(downstream);
        x.upstream_stream = x.downstream_stream = 1;
        x.slot_held = true;
        x.upstream_id = 7;
        REQUIRE(upstream_h2.open_stream(1) != nullptr);
        REQUIRE(downstream_h2.open_stream(1) != nullptr);
        REQUIRE(grpc_attach(upstream_h2, &x));
        REQUIRE(grpc_attach(downstream_h2, &x));
        GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
        grpc_response_headers<GrpcDriveFixture>(
            &dispatch, upstream_h2, 1, headers, header_count, header_end);
        if (data_len)
            grpc_response_data<GrpcDriveFixture>(
                &dispatch, upstream_h2, 1, data, data_len, data_end);
        if (trailers)
            grpc_response_trailers<GrpcDriveFixture>(
                &dispatch, upstream_h2, 1, trailers, trailer_count, true);
        CHECK_EQ(x.failure, expected_failure);
        if (expect_detached) CHECK_FALSE(x.upstream.valid());
    };
    const hpack::Header exact_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"3", 1}},
    };
    const hpack::Header status_trailers[] = {{{"grpc-status", 11}, {"0", 1}}};
    const u8 abc[] = {'a', 'b', 'c'};
    run(exact_headers, 3, false, abc, 3, false, status_trailers, 1, 0, false);
    run(exact_headers, 3, false, abc, 3, false, nullptr, 0, 0, false);
    run(exact_headers, 3, false, abc, 3, true, nullptr, 0, 2, false);

    const hpack::Header wide_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"4294967296", 10}},
    };
    run(wide_headers, 3, false, nullptr, 0, false, nullptr, 0, 0, false);

    const hpack::Header short_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"4", 1}},
    };
    run(short_headers, 3, false, abc, 3, false, status_trailers, 1, 13, false);

    const hpack::Header long_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"2", 1}},
    };
    run(long_headers, 3, false, abc, 3, false, nullptr, 0, 13, false);

    const hpack::Header malformed_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"nope", 4}},
    };
    run(malformed_headers, 3, false, nullptr, 0, false, nullptr, 0, 13, true);

    const hpack::Header duplicate_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"3", 1}},
        {{"content-length", 14}, {"3", 1}},
    };
    run(duplicate_headers, 4, false, nullptr, 0, false, nullptr, 0, 13, true);

    const hpack::Header overflow_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"9223372036854775808", 19}},
    };
    run(overflow_headers, 3, false, nullptr, 0, false, nullptr, 0, 13, true);

    const hpack::Header terminal_headers[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"content-length", 14}, {"1", 1}},
        {{"grpc-status", 11}, {"0", 1}},
    };
    run(terminal_headers, 4, true, nullptr, 0, false, nullptr, 0, 13, false);
}

TEST(grpc_proxy, invalid_upload_buffer_does_not_count_or_copy) {
    for (i64 invalid : {i64{-1}, i64{GrpcExchange::kWindow + 1}}) {
        GrpcDriveFixture loop;
        Connection down;
        Connection up;
        down.reset();
        up.reset();
        Http2Conn downstream;
        Http2Conn upstream;
        downstream.init();
        upstream.init_client();
        loop.bind_h2(down, &downstream);
        loop.bind_h2(up, &upstream);
        GrpcExchange exchange;
        exchange.init();
        exchange.upstream = loop.conn_handle_of(up);
        exchange.upload_len = invalid;
        exchange.request_bytes = 7;
        exchange.upload[0] = 0x5a;
        const u8 byte = 0x7f;
        grpc_request_data(&loop, down, exchange, &byte, 1, false);
        CHECK_EQ(exchange.failure, 13u);
        CHECK_EQ(exchange.request_bytes, 7u);
        CHECK_EQ(exchange.upload_len, invalid);
        CHECK_EQ(exchange.upload[0], 0x5au);
    }
}

TEST(grpc_proxy, rejected_response_data_returns_connection_credit) {
    auto run = [&_tc](u32 buffered, bool corrupt_accounting) {
        GrpcDriveFixture loop;
        Connection upstream;
        upstream.reset();
        Http2Conn h;
        h.init_client();
        h.peer_settings_seen = true;
        h.grpc.upstream = true;
        loop.bind_h2(upstream, &h);
        auto& x = loop.allocate_exchange();
        x.upstream = loop.conn_handle_of(upstream);
        x.upstream_stream = 1;
        x.request_headers_sent = true;
        x.slot_held = true;
        auto* stream = h.open_stream(1);
        REQUIRE(stream != nullptr);
        stream->manual_window = true;
        REQUIRE(grpc_attach(h, &x));

        GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
        h.on_headers = &grpc_response_headers<GrpcDriveFixture>;
        h.on_data = &grpc_response_data<GrpcDriveFixture>;
        const hpack::Header headers[] = {
            {{":status", 7}, {"200", 3}},
            {{"content-type", 12}, {"application/grpc", 16}},
            {{"content-length", 14}, buffered ? Str{"1", 1} : Str{"0", 1}},
        };
        u8 input[128];
        u8 output[128];
        i64 written = 0;
        const i64 kInitialWindow = h.conn_recv_window;
        const i64 kHeaderLength = http2_write_headers(input, sizeof(input), 1, headers, 3, false);
        REQUIRE_GT(kHeaderLength, 0u);
        REQUIRE_FALSE(
            h.process(input, kHeaderLength, output, sizeof(output), &written, &dispatch).close);
        REQUIRE(x.has_response_length);

        const u8 byte = 'x';
        const i64 kFrameLength = http2_write_data(input, sizeof(input), 1, &byte, 1, false);
        if (buffered) {
            REQUIRE_FALSE(
                h.process(input, kFrameLength, output, sizeof(output), &written, &dispatch).close);
            REQUIRE_EQ(x.download_len, buffered);
            REQUIRE_EQ(stream->recv_unconsumed, buffered);
        }

        if (corrupt_accounting) stream->recv_unconsumed = 0;
        const auto kResult =
            h.process(input, kFrameLength, output, sizeof(output), &written, &dispatch);
        CHECK_EQ(kResult.close, corrupt_accounting);
        CHECK_EQ(x.failure, 13u);
        CHECK(x.response_end);
        CHECK_FALSE(x.upstream.valid());
        CHECK_EQ(loop.released, 1u);
        CHECK_EQ(x.download_len, buffered);
        CHECK_EQ(stream->recv_unconsumed, 0u);
        Http2FrameHeader update{};
        if (corrupt_accounting) {
            REQUIRE_EQ(parse_frame_header(output, written, &update), ParseStatus::Complete);
            CHECK_EQ(Http2FrameType{update.type}, Http2FrameType::Goaway);
            CHECK(h.goaway_sent);
            return;
        }
        CHECK_EQ(h.conn_recv_window, kInitialWindow);
        REQUIRE_EQ(parse_frame_header(output, written, &update), ParseStatus::Complete);
        CHECK_EQ(Http2FrameType{update.type}, Http2FrameType::WindowUpdate);
        CHECK_EQ(update.stream_id, 0u);
        CHECK(h.open_stream(3) == stream);
    };

    run(0, false);
    run(1, false);
    run(1, true);
}

TEST(grpc_proxy, encoded_terminal_response_releases_stream_slot_for_queued_rpc) {
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    u8 recv[512]{};
    u8 send[512]{};
    bind_test_receive_buffer(upstream, recv, sizeof(recv));
    upstream.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
    upstream.send_buf.bind(send, sizeof(send));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.peer_settings_seen = true;
    upstream_h2.peer_settings.has_max_concurrent_streams = true;
    upstream_h2.peer_settings.max_concurrent_streams = 1;
    loop.bind_h2(upstream, &upstream_h2);

    Connection downstream;
    downstream.reset();
    u8 downstream_send[512]{};
    downstream.send_slice = SliceSlot::from_raw(downstream_send, SlicePool::kSliceSize);
    downstream.send_buf.bind(downstream_send, sizeof(downstream_send));
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(3) != nullptr);

    upstream_h2.find_stream(1)->state = Http2StreamState::HalfClosedLocal;
    downstream.on_send = &pending_send;
    auto* terminal = grpc_allocate_exchange(loop.pool);
    auto* queued = grpc_allocate_exchange(loop.pool);
    REQUIRE(terminal != nullptr);
    REQUIRE(queued != nullptr);
    terminal->upstream = queued->upstream = loop.conn_handle_of(upstream);
    terminal->downstream = queued->downstream = loop.conn_handle_of(downstream);
    terminal->upstream_stream = terminal->downstream_stream = 1;
    queued->upstream_stream = queued->downstream_stream = 3;
    terminal->slot_held = queued->slot_held = true;
    terminal->request_end_sent = true;
    terminal->request_headers_sent = true;
    const hpack::Header request[] = {{{":method", 7}, {"POST", 4}}, {{":path", 5}, {"/", 1}}};
    const i64 queued_header_length = http2_write_headers(
        queued->request_headers, sizeof(queued->request_headers), 3, request, 2, false);
    REQUIRE(queued_header_length > 0);
    REQUIRE(range_int{queued_header_length}.to(&queued->request_headers_len));
    REQUIRE(grpc_attach(upstream_h2, terminal));
    REQUIRE(grpc_attach(upstream_h2, queued));
    REQUIRE(grpc_attach(downstream_h2, terminal));
    REQUIRE(grpc_attach(downstream_h2, queued));

    const hpack::Header response[] = {{{":status", 7}, {"200", 3}},
                                      {{"content-type", 12}, {"application/grpc", 16}},
                                      {{"grpc-status", 11}, {"0", 1}}};
    const i64 response_len = http2_write_headers(recv, sizeof(recv), 1, response, 3, true);
    upstream.recv_buf.commit(response_len);
    const u8 partial_frame[] = {0, 0, 8};
    REQUIRE_EQ(upstream.recv_buf.write(partial_frame, sizeof(partial_frame)),
               sizeof(partial_frame));
    grpc_on_upstream_data<GrpcDriveFixture>(
        &loop, upstream, {upstream.id, static_cast<i32>(response_len), 0, 0, IoEventType::Recv, 1});
    CHECK_EQ(upstream.recv_buf.len(), sizeof(partial_frame));
    CHECK_EQ(memcmp(upstream.recv_buf.data(), partial_frame, sizeof(partial_frame)), 0);
    CHECK(upstream_h2.find_stream(1) == nullptr);
    CHECK_EQ(upstream_h2.grpc.active, 2u);
    CHECK_GT(loop.sends, 0u);
    grpc_on_upstream_sent<GrpcDriveFixture>(
        &loop,
        upstream,
        {upstream.id, static_cast<i32>(upstream.send_buf.len()), 0, 0, IoEventType::Send, 0});
    CHECK(queued->request_headers_sent);
}

TEST(grpc_proxy, upstream_settings_health_uses_actual_h2_processing_order) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    auto run = [&](u8* bytes, u32 len, bool expect_close, bool expect_settings_seen) {
        Connection conn;
        conn.reset();
        u8 recv[512]{};
        u8 send[512]{};
        REQUIRE(len <= sizeof(recv));
        for (u32 i = 0; i < len; i++) recv[i] = bytes[i];
        bind_test_receive_buffer(conn, recv, sizeof(recv));
        conn.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
        conn.send_buf.bind(send, sizeof(send));
        conn.recv_buf.commit(len);
        Http2Conn h2;
        h2.init_client();
        h2.preface_seen = true;
        h2.our_settings_sent = true;
        h2.grpc.upstream = true;
        h2.grpc.active = 1;
        h2.grpc.preface_sent = true;
        loop.bind_h2(conn, &h2);
        conn.upstream_idx = 0;
        conn.upstream_backend_idx = 0;
        loop.closed = false;
        grpc_on_upstream_data<GrpcDriveFixture>(
            &loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 1});
        for (u32 pass = 0; pass < 2 && conn.recv_buf.len() && !loop.closed; pass++)
            grpc_on_upstream_data<GrpcDriveFixture>(
                &loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 1});
        CHECK_EQ(loop.closed, expect_close);
        CHECK_EQ(h2.peer_settings_seen, expect_settings_seen);
    };
    Http2FrameHeader invalid{};
    invalid.length = range_constant<1>();
    invalid.type = static_cast<u8>(Http2FrameType::Settings);
    u8 bad[64]{};
    write_frame_header(bad, invalid);
    bad[9] = 0;
    run(bad, 10, true, false);
    CHECK_EQ(health->fails, 1u);
    u8 bad_value[64]{};
    Http2FrameHeader bad_value_header{};
    bad_value_header.length = range_constant<6>();
    bad_value_header.type = static_cast<u8>(Http2FrameType::Settings);
    write_frame_header(bad_value, bad_value_header);
    bad_value[9] = 0;
    bad_value[10] = 2;
    bad_value[14] = 2;
    run(bad_value, 15, true, false);
    run(bad, 10, true, false);
    CHECK_EQ(health->fails, kBackendFailThreshold);
    CHECK(backend_ejected(0, 0, monotonic_us()));

    Http2Settings settings;
    settings.set_defaults();
    u8 mixed[128]{};
    i64 mixed_len = write_settings_frame(mixed, settings).value();
    write_frame_header(mixed + mixed_len, invalid);
    mixed[mixed_len + 9] = 0;
    mixed_len += 10;
    run(mixed, mixed_len, true, true);
    CHECK_EQ(health->fails, kBackendFailThreshold);

    u8 good[64]{};
    const i64 good_len = write_settings_frame(good, settings).value();
    run(good, good_len, false, true);
    CHECK_EQ(health->fails, kBackendFailThreshold);
}

TEST(grpc_proxy, accepted_unfinished_rpc_eof_ejects_fresh_sessions) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    Http2Settings settings;
    settings.set_defaults();

    for (u32 attempt = 0; attempt < kBackendFailThreshold; attempt++) {
        Connection conn;
        conn.reset();
        u8 recv[128]{};
        u8 send[512]{};
        bind_test_receive_buffer(conn, recv, sizeof(recv));
        conn.send_slice = SliceSlot::from_raw(send, SlicePool::kSliceSize);
        conn.send_buf.bind(send, sizeof(send));
        const i64 settings_len = write_settings_frame(recv, settings).value();
        conn.recv_buf.commit(settings_len);
        Http2Conn h2;
        h2.init_client();
        h2.preface_seen = true;
        h2.our_settings_sent = true;
        h2.grpc.upstream = true;
        h2.grpc.preface_sent = true;
        loop.bind_h2(conn, &h2);
        conn.upstream_idx = 0;
        conn.upstream_backend_idx = 0;
        REQUIRE(h2.open_stream(1) != nullptr);
        auto& exchange = loop.allocate_exchange();
        exchange.upstream = loop.conn_handle_of(conn);
        exchange.upstream_stream = 1;
        exchange.request_headers_sent = true;
        REQUIRE(grpc_attach(h2, &exchange));

        loop.closed = false;
        grpc_on_upstream_data<GrpcDriveFixture>(
            &loop, conn, {conn.id, static_cast<i32>(settings_len), 0, 0, IoEventType::Recv, 1});
        CHECK_FALSE(loop.closed);
        CHECK(h2.peer_settings_seen);
        grpc_on_upstream_data<GrpcDriveFixture>(
            &loop, conn, {conn.id, 0, 0, 0, IoEventType::Recv, 0});
        CHECK(loop.closed);
        CHECK_EQ(health->fails, attempt + 1);
    }
    CHECK_EQ(health->fails, kBackendFailThreshold);
    CHECK(backend_ejected(0, 0, monotonic_us()));
}

TEST(grpc_proxy, terminal_rpc_clears_then_accepted_eof_counts_once) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    health->fails = 2;
    GrpcDriveFixture loop;
    Connection upstream;
    upstream.reset();
    upstream.upstream_idx = 0;
    upstream.upstream_backend_idx = 0;
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    upstream_h2.peer_settings_seen = true;
    loop.bind_h2(upstream, &upstream_h2);
    Connection downstream;
    downstream.reset();
    Http2Conn downstream_h2;
    downstream_h2.init_client();
    loop.bind_h2(downstream, &downstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    REQUIRE(downstream_h2.open_stream(1) != nullptr);
    auto* first = grpc_allocate_exchange(loop.pool);
    REQUIRE(first != nullptr);
    first->upstream = loop.conn_handle_of(upstream);
    first->downstream = loop.conn_handle_of(downstream);
    first->upstream_stream = first->downstream_stream = 1;
    first->request_headers_sent = true;
    REQUIRE(grpc_attach(upstream_h2, first));
    REQUIRE(grpc_attach(downstream_h2, first));
    GrpcClientDispatch<GrpcDriveFixture> dispatch{&loop, loop.conn_handle_of(upstream)};
    const hpack::Header terminal[] = {
        {{":status", 7}, {"200", 3}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"grpc-status", 11}, {"7", 1}},
    };
    grpc_response_headers<GrpcDriveFixture>(&dispatch, upstream_h2, 1, terminal, 3, true);
    CHECK_EQ(health->fails, 0u);
    CHECK(first->response_end);

    REQUIRE(upstream_h2.open_stream(3) != nullptr);
    auto* second = grpc_allocate_exchange(loop.pool);
    REQUIRE(second != nullptr);
    second->upstream = loop.conn_handle_of(upstream);
    second->upstream_stream = 3;
    second->request_headers_sent = true;
    REQUIRE(grpc_attach(upstream_h2, second));
    loop.closed = false;
    grpc_on_upstream_data<GrpcDriveFixture>(
        &loop, upstream, {upstream.id, 0, 0, 0, IoEventType::Recv, 0});
    CHECK(loop.closed);
    CHECK_EQ(health->fails, 1u);
}

TEST(grpc_proxy, session_failure_excludes_idle_goaway_and_stale_config) {
    GrpcBackendHealthReset health_reset{};
    auto* health = backend_health(0, 0);
    REQUIRE(health != nullptr);
    GrpcDriveFixture loop;
    rut::test::RouteConfigFixture current_config_owner;
    REQUIRE(current_config_owner.config);
    RouteConfig& current_config = *current_config_owner.config;
    rut::test::RouteConfigFixture stale_config_owner;
    REQUIRE(stale_config_owner.config);
    RouteConfig& stale_config = *stale_config_owner.config;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(&current_config);
    loop.config_ptr = &active;

    Connection idle;
    idle.reset();
    Http2Conn idle_h2;
    idle_h2.init_client();
    idle_h2.grpc.upstream = true;
    idle_h2.peer_settings_seen = true;
    loop.bind_h2(idle, &idle_h2);
    idle.request_config.set_borrowed(&current_config);
    idle.upstream_idx = 0;
    idle.upstream_backend_idx = 0;
    grpc_record_session_failure(&loop, idle, monotonic_us());
    CHECK_EQ(health->fails, 0u);

    Connection rejected;
    rejected.reset();
    Http2Conn rejected_h2;
    rejected_h2.init_client();
    rejected_h2.grpc.upstream = true;
    rejected_h2.peer_settings_seen = true;
    loop.bind_h2(rejected, &rejected_h2);
    rejected.request_config.set_borrowed(&current_config);
    rejected.upstream_idx = 0;
    rejected.upstream_backend_idx = 0;
    REQUIRE(rejected_h2.open_stream(3) != nullptr);
    rejected_h2.peer_goaway = true;
    rejected_h2.peer_last_stream = 1;
    auto& rejected_exchange = loop.allocate_exchange();
    rejected_exchange.upstream = loop.conn_handle_of(rejected);
    rejected_exchange.upstream_stream = 3;
    rejected_exchange.request_headers_sent = true;
    REQUIRE(grpc_attach(rejected_h2, &rejected_exchange));
    grpc_record_session_failure(&loop, rejected, monotonic_us());
    CHECK_EQ(health->fails, 0u);

    Connection stale;
    stale.reset();
    Http2Conn stale_h2;
    stale_h2.init_client();
    stale_h2.grpc.upstream = true;
    stale_h2.peer_settings_seen = true;
    loop.bind_h2(stale, &stale_h2);
    stale.request_config.set_borrowed(&stale_config);
    stale.upstream_idx = 0;
    stale.upstream_backend_idx = 0;
    REQUIRE(stale_h2.open_stream(1) != nullptr);
    auto& stale_exchange = loop.allocate_exchange();
    stale_exchange.upstream = loop.conn_handle_of(stale);
    stale_exchange.upstream_stream = 1;
    stale_exchange.request_headers_sent = true;
    REQUIRE(grpc_attach(stale_h2, &stale_exchange));
    grpc_record_session_failure(&loop, stale, monotonic_us());
    CHECK_EQ(health->fails, 0u);
}
TEST(grpc_proxy, header_ended_positive_content_length_stays_local_failure) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down_h2->open_stream(1);
    down->request_config.set_borrowed(&cfg);
    ParsedRequest req;
    req.reset();
    req.method = HttpMethod::POST;
    req.headers[0] = {Str{"content-type", 12}, Str{"application/grpc", 16}};
    req.header_count = 1;
    req.has_content_length = true;
    req.content_length = 5;
    req.content_length_count = 1;
    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"x", 1}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    REQUIRE(grpc_start_impl(&loop, *down, 1, &cfg, 0, hs, 5, req, true));
    CHECK_EQ(down_h2->grpc.active, 0u);
    CHECK_GT(down->send_buf.len(), 0u);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    loop.force_close_all();
    loop.shutdown();
}
TEST(grpc_proxy, grpc_response_mutations_snapshot_per_exchange) {
    Connection downstream;
    downstream.reset();
    GrpcExchange first;
    first.init();
    downstream.resp_header_mutations[0] = {
        {"x-first", 7}, {"one", 3}, Connection::RespHeaderMutationMode::Set};
    downstream.resp_header_mutations[1] = {
        {"x-remove", 8}, {nullptr, 0}, Connection::RespHeaderMutationMode::Remove};
    downstream.resp_header_mutation_count = 2;
    REQUIRE(grpc_snapshot_response_mutations(downstream, first));
    downstream.resp_header_mutations[0] = {
        {"x-first", 7}, {"two", 3}, Connection::RespHeaderMutationMode::Set};
    GrpcExchange second;
    second.init();
    REQUIRE(grpc_snapshot_response_mutations(downstream, second));

    hpack::Header headers[8] = {
        {{"x-first", 7}, {"upstream", 8}},
        {{"x-remove", 8}, {"gone", 4}},
        {{"content-type", 12}, {"application/grpc", 16}},
        {{"grpc-status", 11}, {"0", 1}},
    };
    i64 count = 4;
    for (i64 invalid_count : {-1, 9}) {
        CHECK_FALSE(grpc_apply_response_mutations(first, headers, &invalid_count, 8));
        CHECK(headers[0].name.eq({"x-first", 7}));
    }
    const i64 invalid_capacities[] = {-1, 9, INT64_MAX};
    for (const auto invalid_capacity : invalid_capacities) {
        i64 unchanged_count = 4;
        CHECK_FALSE(
            grpc_apply_response_mutations(first, headers, &unchanged_count, invalid_capacity));
        CHECK_EQ(unchanged_count, 4);
        CHECK(headers[0].name.eq({"x-first", 7}));
    }
    REQUIRE(grpc_apply_response_mutations(first, headers, &count, 8));
    CHECK_EQ(count, 3u);
    CHECK(headers[0].name.eq({"content-type", 12}));
    CHECK(headers[1].name.eq({"grpc-status", 11}));
    CHECK(headers[2].name.eq({"x-first", 7}));
    CHECK(headers[2].value.eq({"one", 3}));
    count = 4;
    headers[0].value = {"upstream", 8};
    headers[1].value = {"gone", 4};
    REQUIRE(grpc_apply_response_mutations(second, headers, &count, 8));
    CHECK_EQ(count, 3u);
    CHECK(headers[2].value.eq({"two", 3}));

    char snapshot_bytes[GrpcExchange::kHeaders];
    memset(snapshot_bytes, 'a', sizeof(snapshot_bytes));
    downstream.resp_header_mutation_count = 1;
    auto& mutation = downstream.resp_header_mutations[0];
    mutation.name = {"x", 1};
    mutation.value = {snapshot_bytes, GrpcExchange::kHeaders - 1};
    first.init();
    REQUIRE(grpc_snapshot_response_mutations(downstream, first));
    CHECK_EQ(first.response_mutation_bytes, GrpcExchange::kHeaders);
    CHECK_EQ(first.response_mutations[0].value_len, GrpcExchange::kHeaders - 1);

    mutation.value = {snapshot_bytes, GrpcExchange::kHeaders};
    first.init();
    CHECK_FALSE(grpc_snapshot_response_mutations(downstream, first));
    CHECK(first.response_mutation_overflow);
}

TEST(grpc_proxy, expired_headers_deadline_is_cancelled_before_upstream_headers) {
    EpollEventLoop loop;
    REQUIRE(loop.init(0, -1).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, 1).has_value());
    cfg.upstreams[0].http2 = true;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(&cfg);
    auto* down_stream = down_h2->open_stream(1);
    REQUIRE(down_stream != nullptr);
    down_stream->headers_received_us = monotonic_us() - 1000;
    ParsedRequest req;
    req.reset();
    req.method = HttpMethod::POST;
    req.headers[0] = {Str{"content-type", 12}, Str{"application/grpc", 16}};
    req.header_count = 1;
    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"x", 1}},
                                {{"grpc-timeout", 12}, {"1u", 2}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    REQUIRE(grpc_start_impl(&loop, *down, 1, &cfg, 0, hs, 6, req, true));
    CHECK_EQ(down_h2->grpc.active, 0u);
    CHECK(!down_h2->grpc.streams[0]);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK(down->send_buf.len() > 0);
    loop.force_close_all();
    loop.shutdown();
}
TEST(grpc_proxy, io_uring_tls_h2_bulk_input_is_bounded_and_released) {
    IoUringEventLoop loop;
    auto initialized = loop.init(0, -1);
    if (!initialized.has_value()) SKIP("io_uring unavailable");
    Connection* conn = loop.alloc_conn();
    REQUIRE(conn != nullptr);
    REQUIRE(conn->tls_in_slice.map_anonymous(17408));
    conn->tls_in_buf.bind(conn->tls_in_slice.data(), 17408);
    for (u32 i = 0; i < 64; i++) conn->tls_in_buf.write_ptr()[i] = static_cast<u8>(i ^ 0x5a);
    conn->tls_in_buf.commit(64);
    const u32 before = loop.pool.bulk_available();
    REQUIRE_GT(before, 0u);
    REQUIRE(loop.grow_h2_tls_input(*conn));
    CHECK(loop.pool.is_bulk(conn->tls_in_slice.data()));
    CHECK_EQ(loop.pool.bulk_available(), before - 1);
    CHECK_EQ(conn->tls_in_buf.len(), 64u);
    for (u32 i = 0; i < 64; i++) CHECK_EQ(conn->tls_in_buf.data()[i], static_cast<u8>(i ^ 0x5a));
    loop.free_tls_in_buf(*conn);
    CHECK_EQ(loop.pool.bulk_available(), before);
    CHECK(conn->tls_in_slice.data() == nullptr);

    Connection exhausted;
    exhausted.reset();
    REQUIRE(exhausted.tls_in_slice.map_anonymous(17408));
    auto* original = exhausted.tls_in_slice.data();
    exhausted.tls_in_buf.bind(exhausted.tls_in_slice.data(), 17408);
    exhausted.tls_in_buf.write_ptr()[0] = 0xa7;
    exhausted.tls_in_buf.commit(1);
    static u8* loans[65536];
    u32 loan_count = 0;
    while (loop.pool.bulk_available() != 0 && loan_count < 65536)
        loans[loan_count++] = loop.pool.alloc_bulk();
    CHECK_FALSE(loop.grow_h2_tls_input(exhausted));
    CHECK_EQ(exhausted.tls_in_slice.data(), original);
    CHECK_EQ(exhausted.tls_in_buf.capacity(), 17408u);
    CHECK_EQ(exhausted.tls_in_buf.data()[0], 0xa7u);
    loop.free_tls_in_buf(exhausted);
    CHECK(exhausted.tls_in_slice.empty());
    for (u32 i = 0; i < loan_count; i++) loop.pool.free(loans[i]);
    loop.force_close_all();
    loop.shutdown();
}
TEST(grpc_proxy, io_uring_deferred_tls_reclaim_preserves_input_capacity) {
    IoUringEventLoop loop;
    auto initialized = loop.init(0, -1);
    if (!initialized.has_value()) SKIP("io_uring unavailable");

    Connection* normal = loop.alloc_conn();
    REQUIRE(normal != nullptr);
    REQUIRE(normal->tls_in_slice.map_anonymous(16384));
    auto* normal_region = normal->tls_in_slice.data();
    normal->tls_in_buf.bind(normal->tls_in_slice.data(), 16384);
    normal->pending_ops = 1;
    normal->fd = -1;
    const u32 normal_id = normal->id;
    loop.free_conn(*normal);
    Connection& deferred_normal = loop.conns[normal->id];
    CHECK_EQ(deferred_normal.tls_in_buf.capacity(), 16384u);
    deferred_normal.pending_ops = 0;
    loop.reclaim_pending();
#ifdef __linux__
    unsigned char normal_residency = 0;
    errno = 0;
    CHECK_EQ(mincore(normal_region, 4096, &normal_residency), -1);
    CHECK_EQ(errno, ENOMEM);
#endif
    Connection* normal_reused = loop.alloc_conn();
    REQUIRE(normal_reused != nullptr);
    CHECK_EQ(normal_reused->id, normal_id);
    loop.free_conn(*normal_reused);

    const u32 bulk_before = loop.pool.bulk_available();
    Connection* bulk = loop.alloc_conn();
    REQUIRE(bulk != nullptr);
    u8* bulk_region = loop.pool.alloc_bulk();
    REQUIRE(bulk_region != nullptr);
    bulk->tls_in_slice = SliceSlot::from_raw(bulk_region, SlicePool::kSliceSize);
    bulk->tls_in_buf.bind(bulk_region, SlicePool::kBulkSliceSize);
    bulk->pending_ops = 1;
    bulk->fd = -1;
    loop.free_conn(*bulk);
    Connection& deferred_bulk = loop.conns[bulk->id];
    CHECK_EQ(deferred_bulk.tls_in_buf.capacity(), SlicePool::kBulkSliceSize);
    deferred_bulk.pending_ops = 0;
    loop.reclaim_pending();
    CHECK_EQ(loop.pool.bulk_available(), bulk_before);
    loop.shutdown();
}
TEST(grpc_proxy, idle_upstream_close_policy_respects_drain_and_activity) {
    GrpcProxyState g{};
    g.init();
    g.connected_at_us = 100;
    g.idle_since_us = 5000;
    CHECK(grpc_idle_upstream_should_close(g, false, true, 101, 1000));
    g.active = 1;
    CHECK(!grpc_idle_upstream_should_close(g, false, true, 101, 1000));
    g.active = 0;
    CHECK(!grpc_idle_upstream_should_close(g, false, false, 5001, 1000));
    CHECK(grpc_idle_upstream_should_close(g, false, false, 6000, 1000));
}
TEST(grpc_proxy, tls_client_init_retries_handshake_eintr) {
    EchoServer server;
    server.pause_handshake = true;
    REQUIRE(server.start(true));

    Client client;
    struct ClientCall {
        u16 port;
        Client* client;
        std::atomic<bool> initialized{false};
    } call{get_port(server.listen_fd), &client};
    auto run_client = +[](void* ptr) -> void* {
        auto* call = static_cast<ClientCall*>(ptr);
        call->initialized.store(call->client->init(call->port, true, "signal-test"),
                                std::memory_order_release);
        return nullptr;
    };

    struct sigaction action{}, old_action{};
    action.sa_handler = grpc_test_signal_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    grpc_test_signal_count = 0;
    REQUIRE(sigaction(SIGUSR1, &action, &old_action) == 0);

    pthread_t client_thread{};
    const int thread_result = pthread_create(&client_thread, nullptr, run_client, &call);
    if (thread_result != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        CHECK_EQ(thread_result, 0);
        return;
    }

    const u64 ready_deadline = monotonic_us() + 3000000;
    while ((!server.handshake_waiting.load(std::memory_order_acquire) ||
            !client.tls_connecting.load(std::memory_order_acquire)) &&
           monotonic_us() < ready_deadline)
        sched_yield();
    const bool ready = server.handshake_waiting.load(std::memory_order_acquire) &&
                       client.tls_connecting.load(std::memory_order_acquire);
    CHECK(ready);

    const u64 signal_deadline = monotonic_us() + 2000000;
    while (ready && client.tls_connect_retries.load(std::memory_order_relaxed) == 0 &&
           monotonic_us() < signal_deadline) {
        CHECK_EQ(pthread_kill(client_thread, SIGUSR1), 0);
        sched_yield();
    }
    CHECK_GT(client.tls_connect_retries.load(std::memory_order_relaxed), 0u);

    const u8 release = 1;
    CHECK_EQ(write(server.handshake_gate[1], &release, 1), 1);
    pthread_join(client_thread, nullptr);
    CHECK_GT(grpc_test_signal_count, 0);
    CHECK(call.initialized.load(std::memory_order_acquire));
    sigaction(SIGUSR1, &old_action, nullptr);
}
TEST(grpc_proxy, tls_client_init_rejects_non_eintr_without_retry) {
    SSL_CTX* context = SSL_CTX_new(TLS_client_method());
    REQUIRE(context != nullptr);
    SSL* ssl = SSL_new(context);
    REQUIRE(ssl != nullptr);
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    std::atomic<u32> retries{0};
    int result = 0, error_number = 0, ssl_error = 0;
    unsigned long openssl_error = 0;
    u32 calls = 0;
    const bool connected = grpc_test_ssl_call(ssl,
                                              fd,
                                              monotonic_us() + 1000000,
                                              &result,
                                              &error_number,
                                              &ssl_error,
                                              &openssl_error,
                                              &retries,
                                              [&] {
                                                  calls++;
                                                  errno = ECONNRESET;
                                                  return -1;
                                              });
    CHECK(!connected);
    CHECK_EQ(calls, 1u);
    CHECK_EQ(retries.load(std::memory_order_relaxed), 0u);
    CHECK_EQ(error_number, ECONNRESET);
    calls = 0;
    result = 0;
    error_number = 0;
    ssl_error = 0;
    const bool would_block = grpc_test_ssl_call(ssl,
                                                fd,
                                                monotonic_us() + 1000000,
                                                &result,
                                                &error_number,
                                                &ssl_error,
                                                &openssl_error,
                                                &retries,
                                                [&] {
                                                    calls++;
                                                    errno = EAGAIN;
                                                    return -1;
                                                });
    CHECK(!would_block);
    CHECK_EQ(calls, 1u);
    CHECK_EQ(retries.load(std::memory_order_relaxed), 0u);
    CHECK_EQ(error_number, EAGAIN);
    calls = 0;
    result = 0;
    error_number = 0;
    ssl_error = 0;
    const bool expired = grpc_test_ssl_call(ssl,
                                            fd,
                                            monotonic_us() - 1,
                                            &result,
                                            &error_number,
                                            &ssl_error,
                                            &openssl_error,
                                            &retries,
                                            [&] {
                                                calls++;
                                                return -1;
                                            });
    CHECK(!expired);
    CHECK_EQ(calls, 0u);
    CHECK_EQ(retries.load(std::memory_order_relaxed), 0u);
    CHECK_EQ(error_number, ETIMEDOUT);
    close(fd);
    SSL_free(ssl);
    SSL_CTX_free(context);
}
TEST(grpc_proxy, tls_downstream_jit_epoll) {
    streaming_case<EpollEventLoop>(_tc, true);
}
TEST(grpc_proxy, tls_downstream_jit_iouring) {
    streaming_case<IoUringEventLoop>(_tc, true);
}
TEST(grpc_proxy, upstream_tls_epoll) {
    streaming_case<EpollEventLoop>(_tc, false, false, true);
}
TEST(grpc_proxy, upstream_tls_iouring) {
    streaming_case<IoUringEventLoop>(_tc, false, false, true);
}
TEST(grpc_proxy, upstream_mtls_epoll) {
    streaming_case<EpollEventLoop>(_tc, true, false, true, true);
}
TEST(grpc_proxy, upstream_mtls_iouring) {
    streaming_case<IoUringEventLoop>(_tc, true, false, true, true);
}

namespace {
// mode: hostname mismatch, missing client identity, ALPN mismatch, untrusted CA,
// missing CA file, or a mismatched client key.
template <typename Loop>
void tls_rejection_case(rut::test::TestCase* _tc, u32 mode) {
    auto server = rut::make_mapped<EchoServer>();
    REQUIRE(server->start(true, mode == 1, mode != 2));
    struct TemporaryCa {
        char path[256]{};
        bool created = false;
        ~TemporaryCa() {
            if (created) unlink(path);
        }
    } temporary_ca;
    REQUIRE(grpc_temp_template(
        temporary_ca.path, sizeof(temporary_ca.path), "rut-grpc-untrusted-XXXXXX"));
    if (mode == 3) {
        EVP_PKEY* key = nullptr;
        {
            EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            if (ec && EC_KEY_generate_key(ec) == 1) {
                key = EVP_PKEY_new();
                if (!key || EVP_PKEY_assign_EC_KEY(key, ec) != 1) {
                    EVP_PKEY_free(key);
                    key = nullptr;
                    EC_KEY_free(ec);
                }
            } else {
                EC_KEY_free(ec);
            }
        }
        REQUIRE(key);
        X509* cert = X509_dup(SSL_CTX_get0_certificate(server->tls_context->ssl_ctx.get()));
        REQUIRE(cert);
        const bool signed_cert =
            X509_set_pubkey(cert, key) == 1 && X509_sign(cert, key, EVP_sha256()) > 0;
        EVP_PKEY_free(key);
        const i32 file = mkstemp(temporary_ca.path);
        temporary_ca.created = file >= 0;
        FILE* output = file >= 0 ? fdopen(file, "w") : nullptr;
        const bool written = output && PEM_write_X509(output, cert) == 1;
        if (output)
            fclose(output);
        else if (file >= 0)
            close(file);
        X509_free(cert);
        REQUIRE(signed_cert && written);
    } else if (mode == 5 || mode == 6) {
        EVP_PKEY* key = nullptr;
        if (mode == 6) {
            FILE* input = fopen(RUT_GRPC_FIXTURES "/localhost_key.pem", "r");
            REQUIRE(input);
            key = PEM_read_PrivateKey(input, nullptr, nullptr, nullptr);
            fclose(input);
        } else {
            EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            if (ec && EC_KEY_generate_key(ec) == 1) {
                key = EVP_PKEY_new();
                if (!key || EVP_PKEY_assign_EC_KEY(key, ec) != 1) {
                    EVP_PKEY_free(key);
                    key = nullptr;
                    EC_KEY_free(ec);
                }
            } else {
                EC_KEY_free(ec);
            }
        }
        REQUIRE(key);
        const i32 file = mkstemp(temporary_ca.path);
        temporary_ca.created = file >= 0;
        FILE* output = file >= 0 ? fdopen(file, "w") : nullptr;
        const bool written =
            output && PEM_write_PrivateKey(
                          output,
                          key,
                          mode == 6 ? EVP_aes_256_cbc() : nullptr,
                          mode == 6 ? reinterpret_cast<const unsigned char*>("secret") : nullptr,
                          mode == 6 ? 6 : 0,
                          nullptr,
                          nullptr) == 1;
        if (output)
            fclose(output);
        else if (file >= 0)
            close(file);
        EVP_PKEY_free(key);
        REQUIRE(written);
    }
    auto shard = rut::make_mapped<Shard<Loop>>();
    const i32 listener = create_listen_socket(0).value_or(-1);
    REQUIRE(listener >= 0);
    if (!shard->init(0, listener)) {
        close(listener);
        SKIP("backend unavailable");
    }
    RouteConfig config;
    REQUIRE(config.add_upstream("secure", 0x7f000001, get_port(server->listen_fd)));
    auto& target = config.upstreams[0];
    target.http2 = true;
    target.tls.enabled = true;
    strcpy(target.tls.ca, mode == 3 ? temporary_ca.path : RUT_GRPC_FIXTURES "/localhost_cert.pem");
    strcpy(target.tls.server_name, mode == 0 ? "wrong.example" : "localhost");
    if (mode == 4) strcpy(target.tls.ca, "/nonexistent/rut-grpc-ca.pem");
    if (mode == 5 || mode == 6) {
        strcpy(target.tls.cert, RUT_GRPC_FIXTURES "/localhost_cert.pem");
        strcpy(target.tls.key, temporary_ca.path);
    }
    REQUIRE(config.add_proxy("/test.Echo/", 'P', 0));
    shard->route_config = PinnedConfigSlot::borrowed(&config);
    REQUIRE(shard->spawn(-1));
    {
        Client client;
        CHECK(client.init(get_port(listener)));
        if (client.session) {
            CHECK_EQ(client.request(0, 1024, true), 1);
            CHECK(client.until(0, true));
            CHECK_EQ(client.rpcs[0].status, 14u);
        }
    }
    shard->stop();
    shard->join();
    shard->loop->force_close_all();
    CHECK_EQ(server->requests.load(), 0u);
    CHECK_EQ(shard->shard_metrics.grpc_active, 0u);
    CHECK_EQ(shard->shard_metrics.grpc_completed[14], 1u);
    if (shard->loop->listen_fd >= 0) {
        close(shard->loop->listen_fd);
        shard->loop->listen_fd = -1;
    }
    shard->shutdown();
}
}  // namespace
TEST(grpc_proxy, upstream_tls_rejections_epoll) {
    for (u32 mode = 0; mode < 7; mode++) tls_rejection_case<EpollEventLoop>(_tc, mode);
}
TEST(grpc_proxy, upstream_tls_rejections_iouring) {
    for (u32 mode = 0; mode < 7; mode++) tls_rejection_case<IoUringEventLoop>(_tc, mode);
}

TEST(grpc_proxy, content_length_preserves_output_on_invalid_input) {
    i64 length = 0;
    REQUIRE(
        grpc_parse_content_length(lit_str("0000000000000000000000000000000000000000"), &length));
    CHECK_EQ(length, 0);
    REQUIRE(grpc_parse_content_length(lit_str("0004294967295"), &length));
    CHECK_EQ(length, i64{UINT32_MAX});
    REQUIRE(grpc_parse_content_length(lit_str("4294967296"), &length));
    CHECK_EQ(length, i64{UINT32_MAX} + 1);
    REQUIRE(grpc_parse_content_length(lit_str("9223372036854775807"), &length));
    CHECK_EQ(length, INT64_MAX);
    REQUIRE(
        grpc_parse_content_length(lit_str("0000000000000000000000009223372036854775807"), &length));
    CHECK_EQ(length, INT64_MAX);
    for (const Str invalid : {lit_str("9223372036854775808"),
                              lit_str("12x"),
                              lit_str("+12"),
                              lit_str("-0"),
                              lit_str(" 12"),
                              lit_str("12\t"),
                              lit_str(""),
                              Str{nullptr, 1},
                              Str{"1", i64{UINT32_MAX} + 1}}) {
        CHECK_FALSE(grpc_parse_content_length(invalid, &length));
        CHECK_EQ(length, INT64_MAX);
    }
    CHECK_FALSE(grpc_parse_content_length(lit_str("1"), nullptr));
}

TEST(grpc_proxy, observed_status_metadata) {
    const hpack::Header ok[] = {{{"grpc-status", 11}, {"0", 1}}};
    const hpack::Header denied[] = {{{"grpc-status", 11}, {"7", 1}}};
    const hpack::Header unauthenticated[] = {{{"grpc-status", 11}, {"16", 2}}};
    const hpack::Header invalid[] = {{{"grpc-status", 11}, {"17", 2}}};
    const hpack::Header nonnumeric[] = {{{"grpc-status", 11}, {"x", 1}}};
    const hpack::Header duplicate[] = {ok[0], denied[0]};
    const hpack::Header leading_zero[] = {{{"grpc-status", 11}, {"00", 2}}};
    CHECK_EQ(grpc_observed_status(ok, 1), 0u);
    CHECK_EQ(grpc_observed_status(leading_zero, 1), 0u);
    CHECK_EQ(grpc_observed_status(denied, 1), 7u);
    CHECK_EQ(grpc_observed_status(unauthenticated, 1), 16u);
    CHECK_EQ(grpc_observed_status(invalid, 1), 2u);
    CHECK_EQ(grpc_observed_status(nonnumeric, 1), 2u);
    CHECK_EQ(grpc_observed_status(duplicate, 2), 2u);
    CHECK_EQ(grpc_observed_status(nullptr, 0), 2u);
}
TEST(grpc_proxy, log_target_snapshot_and_bounds) {
    AccessLogEntry entry{};
    char path[] = "/service/Method";
    grpc_log_target(entry, {path, sizeof(path) - 1});
    path[1] = 'x';
    CHECK_EQ(entry.target_state, AccessLogTargetState::Complete);
    CHECK(memcmp(entry.path, "/service/Method", sizeof(path) - 1) == 0);
    char long_path[kAccessLogCompleteTargetMax + 1];
    memset(long_path, 'x', sizeof(long_path));
    long_path[0] = '/';
    grpc_log_target(entry, {long_path, sizeof(long_path)});
    CHECK_EQ(entry.target_state, AccessLogTargetState::OverLimit);
    CHECK_EQ(entry.target_length, sizeof(long_path));
    grpc_log_target(entry, {"/bad\npath", 9});
    CHECK_EQ(entry.target_state, AccessLogTargetState::Invalid);
    grpc_log_target(entry, {});
    CHECK_EQ(entry.target_state, AccessLogTargetState::Invalid);
}

TEST(grpc_proxy, path_only_log_validates_the_complete_target_before_redaction) {
    AccessLogEntry entry{};
    const Str target = lit_str("/service%3F/Method?private=not-logged");
    grpc_log_target(entry, target, true);
    CHECK_EQ(entry.target_state, AccessLogTargetState::Complete);
    CHECK((Str{entry.path, entry.target_length}.eq(lit_str("/service%3F/Method"))));
    CHECK(memchr(entry.path, '?', sizeof(entry.path)) == nullptr);

    entry = {};
    constexpr char kPrefix[] = "/service/Method?private=";
    char long_query[sizeof(kPrefix) - 1 + 256];
    memcpy(long_query, kPrefix, sizeof(kPrefix) - 1);
    memset(long_query + sizeof(kPrefix) - 1, 'q', 256);
    grpc_log_target(entry, {long_query, sizeof(long_query)}, true);
    CHECK_EQ(entry.target_state, AccessLogTargetState::Complete);
    CHECK((Str{entry.path, entry.target_length}.eq(lit_str("/service/Method"))));

    entry = {};
    constexpr char kSuffix[] = "?private=fixture";
    char long_path[129 + sizeof(kSuffix) - 1];
    memset(long_path, 'p', 129);
    long_path[0] = '/';
    memcpy(long_path + 129, kSuffix, sizeof(kSuffix) - 1);
    grpc_log_target(entry, {long_path, sizeof(long_path)}, true);
    CHECK_EQ(entry.target_state, AccessLogTargetState::OverLimit);
    CHECK_EQ(entry.target_length, 129u);
    CHECK_EQ(entry.path[0], '\0');

    entry = {};
    grpc_log_target(entry, lit_str("/service/Method?invalid=\n"), true);
    CHECK_EQ(entry.target_state, AccessLogTargetState::Invalid);
    CHECK_EQ(entry.target_length, 0u);
    CHECK_EQ(entry.path[0], '\0');
    grpc_log_target(entry, {nullptr, 7}, true);
    CHECK_EQ(entry.target_state, AccessLogTargetState::Invalid);
    CHECK_EQ(entry.target_length, 0u);
}

template <typename Loop>
static void grpc_path_only_log_case(rut::test::TestCase* _tc) {
    auto server = rut::make_mapped<EchoServer>();
    REQUIRE(server->start());
    auto shard = rut::make_mapped<Shard<Loop>>();
    const int lfd = create_listen_socket(0).value_or(-1);
    REQUIRE(lfd >= 0);
    if (!shard->init(0, lfd).has_value()) {
        close(lfd);
        SKIP("backend unavailable");
    }
    REQUIRE(shard->init_access_log(true).has_value());
    RouteConfig cfg;
    REQUIRE(cfg.add_upstream("grpc", 0x7f000001, get_port(server->listen_fd)).has_value());
    cfg.upstreams[0].http2 = true;
    REQUIRE(cfg.add_proxy("/test.Echo/", 'P', 0));
    shard->route_config = PinnedConfigSlot::borrowed(&cfg);
    REQUIRE(shard->spawn(-1).has_value());
    {
        Client client;
        const bool connected = client.init(get_port(lfd));
        CHECK(connected);
        if (connected) {
            CHECK_EQ(
                client.request(
                    0, 32, true, nullptr, false, false, "/test.Echo/Call?private=fixture-secret"),
                1);
            CHECK(client.until(0, true));
            CHECK(client.rpcs[0].ok);
        }
    }
    shard->stop();
    shard->join();
    shard->loop->force_close_all();
    CHECK_EQ(server->requests.load(), 1u);
    AccessLogEntry entry{};
    if (shard->log_ring->pop(entry)) {
        CHECK_EQ(entry.target_state, AccessLogTargetState::Complete);
        CHECK((Str{entry.path, entry.target_length}.eq(lit_str("/test.Echo/Call"))));
        CHECK(memchr(entry.path, '?', sizeof(entry.path)) == nullptr);
        CHECK_EQ(entry.grpc_status_plus_one, 1u);
    } else {
        CHECK(false);
    }
    CHECK_EQ(shard->log_ring->available(), 0u);
    if (shard->loop->listen_fd >= 0) {
        close(shard->loop->listen_fd);
        shard->loop->listen_fd = -1;
    }
    shard->shutdown();
}

TEST(grpc_proxy, path_only_legacy_log_epoll) {
    grpc_path_only_log_case<EpollEventLoop>(_tc);
}
TEST(grpc_proxy, path_only_legacy_log_iouring) {
    grpc_path_only_log_case<IoUringEventLoop>(_tc);
}

TEST(grpc_proxy, log_overflow_does_not_duplicate_or_lose_rpc_accounting) {
    ShardMetrics metrics;
    metrics.init();
    auto ring = rut::make_mapped<AccessLogRing>();
    ring->init();
    AccessLogEntry entry{};
    for (u32 i = 0; i < AccessLogRing::kCapacity; i++) CHECK(ring->push(entry));
    struct Loop {
        ShardMetrics* metrics;
        AccessLogRing* access_log;
        SourceLiveAccessLogProducer* live_access_log;
    } loop{&metrics, ring.get(), nullptr};
    auto exchange = rut::make_mapped<GrpcExchange>();
    exchange->init();
    exchange->observed = true;
    exchange->started_us = monotonic_us();
    exchange->failure = 4;
    exchange->response_end_sent = true;
    metrics.on_grpc_start();
    grpc_observe(&loop, *exchange);
    grpc_observe(&loop, *exchange);
    CHECK_EQ(metrics.grpc_active, 0u);
    CHECK_EQ(metrics.grpc_completed[4], 1u);
    CHECK_EQ(metrics.grpc_latency.count, 1u);
    CHECK_EQ(ring->available(), AccessLogRing::kCapacity);
}

TEST(grpc_proxy, late_failed_upload_data_is_included_in_access_log) {
    auto transport = rut::make_mapped<EpollEventLoop>();
    REQUIRE(transport->init(0, -1).has_value());
    Connection* down = transport->alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(transport->alloc_h2(*down));
    Http2Conn* h2 = transport->resolve_h2(*down);
    REQUIRE(h2 != nullptr);
    h2->init();
    auto exchange = rut::make_mapped<GrpcExchange>();
    exchange->init();
    exchange->request_bytes = 100;
    exchange->failure = 14;
    grpc_request_data(transport.get(), *down, *exchange, nullptr, 77, false);
    exchange->failure = 0;  // upstream already detached; late DATA is discarded
    grpc_request_data(transport.get(), *down, *exchange, nullptr, 23, false);
    exchange->failure = 14;
    exchange->observed = true;
    exchange->response_end_sent = true;
    exchange->started_us = monotonic_us();
    auto ring = rut::make_mapped<AccessLogRing>();
    ring->init();
    struct LogLoop {
        ShardMetrics* metrics;
        AccessLogRing* access_log;
        SourceLiveAccessLogProducer* live_access_log;
    } logs{nullptr, ring.get(), nullptr};
    grpc_observe(&logs, *exchange);
    AccessLogEntry entry{};
    REQUIRE(ring->pop(entry));
    CHECK_EQ(entry.req_size, 200u);
    CHECK_EQ(entry.grpc_status_plus_one, 15u);
    CHECK_EQ(transport->backend.pending_count, 0u);
    transport->force_close_all();
    transport->shutdown();
}

TEST(grpc_proxy, timer_arm_failure_during_websocket_upload_detaches_safely) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection down;
    down.reset();
    Http2Conn down_h2;
    down_h2.init_client();
    loop.bind_h2(down, &down_h2);
    Connection upstream;
    upstream.reset();
    u8 upstream_send[512]{};
    u8 upstream_recv[512]{};
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(upstream_recv, SlicePool::kSliceSize);
    upstream.recv_buf.bind(upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    REQUIRE(down_h2.open_stream(1) != nullptr);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);
    auto* exchange = grpc_allocate_exchange(loop.pool);
    REQUIRE(exchange != nullptr);
    loop.allocate_session(*exchange);
    exchange->downstream = loop.conn_handle_of(down);
    exchange->upstream = loop.conn_handle_of(upstream);
    exchange->downstream_stream = 1;
    exchange->upstream_stream = 1;
    exchange->deadline_us = monotonic_us() + 1000000;
    REQUIRE(grpc_attach(down_h2, exchange));
    REQUIRE(grpc_attach(upstream_h2, exchange));

    // The parser callback runs while the downstream grpc state is busy, as it
    // does for an H2 DATA frame. Failed timer arming detaches the upstream.
    down_h2.grpc.busy = true;
    grpc_request_data(&loop, down, *exchange, nullptr, 0, false);

    CHECK_EQ(exchange->failure, 8u);
    CHECK_FALSE(exchange->upstream.valid());
    CHECK_EQ(upstream_h2.grpc.active, 0u);
}

TEST(http2_websocket, h1_receive_returns_after_pending_send_timer_close) {
    SyncCloseGrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);
    Connection down;
    down.reset();
    Http2Conn down_h2;
    down_h2.init_client();
    down_h2.grpc.websocket_http1_downstream = true;
    loop.bind_h2(down, &down_h2);
    down.on_close = &grpc_connection_closed<SyncCloseGrpcDriveFixture>;
    down.on_send = &pending_send;
    u8 recv[8]{};
    bind_test_receive_buffer(down, recv, sizeof(recv));
    const u8 input[] = {0x82};
    down.recv_buf.write(input, sizeof(input));
    REQUIRE(down_h2.open_stream(1) != nullptr);

    Connection upstream;
    upstream.reset();
    u8 upstream_send[512]{};
    u8 upstream_recv[512]{};
    upstream.send_slice = SliceSlot::from_raw(upstream_send, SlicePool::kSliceSize);
    upstream.send_buf.bind(upstream_send, sizeof(upstream_send));
    ReceiveSliceFixture::slot(upstream.recv_slice) =
        SliceSlot::from_raw(upstream_recv, SlicePool::kSliceSize);
    upstream.recv_buf.bind(upstream_recv, sizeof(upstream_recv));
    Http2Conn upstream_h2;
    upstream_h2.init_client();
    upstream_h2.grpc.upstream = true;
    loop.bind_h2(upstream, &upstream_h2);
    REQUIRE(upstream_h2.open_stream(1) != nullptr);

    auto* exchange = grpc_allocate_exchange(loop.pool);
    REQUIRE(exchange != nullptr);
    exchange->websocket = true;
    loop.allocate_session(*exchange);
    exchange->downstream = loop.conn_handle_of(down);
    exchange->upstream = loop.conn_handle_of(upstream);
    exchange->downstream_stream = 1;
    exchange->upstream_stream = 1;
    exchange->deadline_us = monotonic_us() + 1000000;
    REQUIRE(grpc_attach(down_h2, exchange));
    REQUIRE(grpc_attach(upstream_h2, exchange));

    h1ws_h2_received<SyncCloseGrpcDriveFixture>(
        &loop, down, {down.id, 1, 0, 0, IoEventType::Recv, 0});

    CHECK(loop.closed);
    CHECK(down.h2.empty());
    CHECK_NE(down.handler_gen, 0u);
}

TEST(grpc_proxy, live_log_keeps_bytes_only_output) {
    auto ring = rut::make_mapped<LiveAccessLogRing>();
    ring->init();
    i32 fds[2];
    REQUIRE(rut::test::nonblocking_pipe(fds) == 0);
    struct Reader {
        i32 fd;
        ~Reader() { close(fd); }
    } reader{fds[0]};
    LiveAccessLogRing* rings[] = {ring.get()};
    SourceLiveAccessLogSession session;
    REQUIRE(session.start(SourceAccessLogFd(fds[1]), rings, 1u));
    SourceLiveAccessLogProducer producer;
    REQUIRE(producer.init(ring.get(), &session, 0u));
    ShardMetrics metrics;
    metrics.init();
    struct Loop {
        ShardMetrics* metrics;
        AccessLogRing* access_log;
        SourceLiveAccessLogProducer* live_access_log;
    } loop{&metrics, nullptr, &producer};
    auto exchange = rut::make_mapped<GrpcExchange>();
    exchange->init();
    exchange->observed = true;
    exchange->started_us = monotonic_us();
    exchange->response_end_sent = true;
    exchange->response_status = 0;
    exchange->request_bytes = 123;
    metrics.on_grpc_start();
    grpc_observe(&loop, *exchange);
    const auto finished = session.finish();
    CHECK_EQ(finished.status, SourceLiveAccessLogFinishStatus::Success);
    char bytes[32];
    const ssize_t n = read(reader.fd, bytes, sizeof(bytes));
    CHECK_EQ(n, 4);
    if (n == 4) CHECK(memcmp(bytes, "123\n", 4) == 0);
    CHECK_EQ(metrics.grpc_completed[0], 1u);
    CHECK_EQ(metrics.grpc_active, 0u);
}

TEST(grpc_proxy, live_host_log_skips_http2_publication) {
    LiveAccessLogRing ring;
    ring.init();
    SourceLiveAccessLogLeaseSlot lease{nullptr};
    SourceLiveAccessLogHostRing hosts;
    hosts.init(&ring, &lease);
    SourceLiveAccessLogHostRingBinding binding{&ring, &hosts, &lease};
    i32 fds[2];
    REQUIRE(rut::test::nonblocking_pipe(fds) == 0);
    SourceLiveAccessLogSession session;
    REQUIRE(session.start_host(SourceAccessLogFd(fds[1]), &binding, 1));
    SourceLiveAccessLogProducer producer;
    REQUIRE(producer.init_host(&ring, &hosts, &session, 0, &lease));

    ShardMetrics metrics;
    metrics.init();
    metrics.on_grpc_start();
    struct Loop {
        ShardMetrics* metrics;
        AccessLogRing* access_log;
        SourceLiveAccessLogProducer* live_access_log;
    } loop{&metrics, nullptr, &producer};
    auto exchange = rut::make_mapped<GrpcExchange>();
    exchange->init();
    exchange->observed = true;
    exchange->started_us = monotonic_us();
    exchange->response_end_sent = true;
    exchange->response_status = 0;
    grpc_observe(&loop, *exchange);

    CHECK_FALSE(exchange->observed);
    CHECK_EQ(metrics.grpc_completed[0], 1u);
    CHECK_EQ(metrics.grpc_active, 0u);
    CHECK(session.fatal().kind == SourceLiveAccessLogFatalKind::None);
    CHECK_EQ(ring.published_pos.load(std::memory_order_acquire), 0u);
    CHECK_EQ(session.finish().status, SourceLiveAccessLogFinishStatus::Success);
    producer.reset();
    close(fds[0]);
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    return rut::test::run_all(argc, argv);
}

TEST(load_balance, sites_shards_shared_load_and_config_lifetimes) {
    auto cfg = rut::make_mapped<RouteConfig>();
    auto next = rut::make_mapped<RouteConfig>();
    // Selection now reads endpoint weights from the declared upstream metadata.
    for (auto* snapshot : {cfg.get(), next.get()}) {
        REQUIRE(snapshot->add_upstream("api", 0x7f000001, 9001));
        REQUIRE(snapshot->add_upstream_backend(0, 0x7f000001, 9002));
    }
    GrpcBackendHealthReset reset;
    const ForwardLoadBalance a{1, LoadBalancePolicy::RoundRobin};
    const ForwardLoadBalance b{2, LoadBalancePolicy::RoundRobin};
    const ForwardLoadBalance least{3, LoadBalancePolicy::LeastRequests};
    CHECK_EQ(select_forward_backend(cfg.get(), 0, a, 0, 2, 0), 0u);
    CHECK_EQ(select_forward_backend(cfg.get(), 0, a, 0, 2, 0), 1u);
    CHECK_EQ(select_forward_backend(cfg.get(), 0, b, 0, 2, 0), 0u);
    CHECK_EQ(select_forward_backend(cfg.get(), 1, b, 0, 2, 0), 0u);
    Connection conn;
    conn.reset();
    conn.request_config.set_borrowed(cfg.get());
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    conn.shard_id = 0;
    hold_backend_active(conn);
    CHECK_EQ(select_forward_backend(cfg.get(), 0, least, 0, 2, 0), 1u);
    // A failed connect can release its active count before retry selection. Keep
    // that endpoint out of this request's retry candidates even when it now
    // appears to have the fewest active requests.
    auto retry_cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(retry_cfg->add_upstream("api", 0x7f000001, 9001));
    REQUIRE(retry_cfg->add_upstream_backend(0, 0x7f000001, 9002));
    retry_cfg->backend_selection[0].active[0][1] = 1;
    CHECK_EQ(select_forward_backend(retry_cfg.get(), 0, least, 0, 2, 0, 1u), 1u);
    CHECK_EQ(select_forward_backend(cfg.get(), 1, least, 0, 2, 0), 0u);
    CHECK_EQ(select_forward_backend(next.get(), 0, least, 0, 2, 0), 0u);
    // An old request retains its old config's gauge even after publication.
    conn.request_config.set_borrowed(next.get());
    conn.release_backend_active();
    conn.release_backend_active();
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 0u);
    CHECK_EQ(next->backend_selection[0].active[0][0], 0u);
    // Health filtering takes precedence; the all-ejected case is explicitly fail-open.
    backend_health(0, 1)->active_down = true;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, a, 0, 2, 0), 0u);
    backend_health(0, 0)->active_down = true;
    CHECK_LT(select_forward_backend(cfg.get(), 0, least, 0, 2, 0), 2u);
    CHECK_EQ(select_forward_backend(retry_cfg.get(), 0, least, 0, 2, 0, 1u), 1u);
    CHECK_EQ(select_forward_backend(retry_cfg.get(), 0, least, 0, 2, 0, 3u), 2u);
}

TEST(load_balance, grpc_rpc_count_is_independent_of_connection_and_optional_cap) {
    GrpcDriveFixture loop;
    u32 active = 2;
    auto x = rut::make_mapped<GrpcExchange>();
    auto y = rut::make_mapped<GrpcExchange>();
    x->init();
    y->init();
    x->backend_active = y->backend_active = &active;
    // Neither RPC acquired a max_inflight slot, but both own a selection gauge.
    grpc_release_slot(&loop, *x);
    CHECK_EQ(active, 1u);
    grpc_release_slot(&loop, *x);
    CHECK_EQ(active, 1u);
    grpc_release_slot(&loop, *y);
    CHECK_EQ(active, 0u);
    CHECK_EQ(loop.released, 0u);
}

TEST(load_balance, grpc_dispatch_balances_independent_rpcs_and_releases_on_close) {
    struct PendingConnectLoop : EpollEventLoop {
        bool submit_connect(Connection&, const void*, u32) { return true; }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    REQUIRE(cfg->upstreams[0].add_addr(0x7f000001, 9002));
    cfg->upstreams[0].http2 = true;
    cfg->upstreams[0].weights[0] = 3;
    GrpcBackendHealthReset health_reset;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(cfg.get());
    ParsedRequest req;
    req.reset();
    req.method = HttpMethod::POST;
    req.headers[0] = {Str{"content-type", 12}, Str{"application/grpc", 16}};
    req.header_count = 1;
    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"x", 1}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    for (u16 i = 0; i < 4; ++i) {
        const u32 sid = 2u * i + 1u;
        REQUIRE(down_h2->open_stream(sid) != nullptr);
        down->forward_load_balance = {
            static_cast<u16>(i + 1),
            i == 2 ? LoadBalancePolicy::RoundRobin : LoadBalancePolicy::LeastRequests};
        REQUIRE(grpc_start_impl(&loop, *down, sid, cfg.get(), 0, hs, 5, req, false));
        auto* rpc = grpc_find(loop.pool, *down_h2, sid);
        REQUIRE(rpc != nullptr);
        Connection* resolved_up = loop.resolve_conn(rpc->upstream);
        REQUIRE(resolved_up != nullptr);
        CHECK_EQ(resolved_up->upstream_backend_idx, i == 1 ? 1u : 0u);
    }
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 3u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1], 1u);
    auto* first = grpc_find(loop.pool, *down_h2, 1);
    REQUIRE(first != nullptr);
    grpc_release_slot(&loop, *first);
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 2u);
    // Weight zero also rejects a new gRPC exchange, without touching live RPCs.
    cfg->upstreams[0].weights[0] = 0;
    cfg->upstreams[0].weights[1] = 0;
    REQUIRE(down_h2->open_stream(9) != nullptr);
    down->forward_load_balance = {5, LoadBalancePolicy::RoundRobin};
    CHECK_FALSE(grpc_start_impl(&loop, *down, 9, cfg.get(), 0, hs, 5, req, false));
    CHECK(grpc_find(loop.pool, *down_h2, 9) == nullptr);
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 2u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1], 1u);
    loop.force_close_all();
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 0u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1], 0u);
    loop.shutdown();
}

TEST(load_balance, failed_http_attempt_releases_before_downstream_drain) {
    struct Loop {
        void clear_upstream_fd(u32) {}
    } loop;
    Connection conn;
    conn.reset();
    u32 active = 1;
    conn.backend_active = &active;
    REQUIRE(detach_upstream_close(&loop, conn));
    CHECK_EQ(active, 0u);
    CHECK(conn.backend_active == nullptr);
    REQUIRE(detach_upstream_close(&loop, conn));
    CHECK_EQ(active, 0u);
    active = 1;
    conn.backend_active = &active;
    REQUIRE(detach_upstream_close_only(&loop, conn));
    CHECK_EQ(active, 0u);
}

TEST(load_balance, consistent_hash_grpc_rpc_affinity_ignores_active_counts_and_releases) {
    struct PendingConnectLoop : EpollEventLoop {
        bool submit_connect(Connection&, const void*, u32) { return true; }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    REQUIRE(cfg->upstreams[0].add_addr(0x7f000001, 9002));
    cfg->upstreams[0].http2 = true;
    cfg->upstreams[0].weights[0] = 3;
    GrpcBackendHealthReset health_reset;
    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(cfg.get());
    ParsedRequest req;
    req.reset();
    req.method = HttpMethod::POST;
    req.headers[0] = {Str{"content-type", 12}, Str{"application/grpc", 16}};
    req.header_count = 1;
    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"x", 1}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    ForwardLoadBalance hash{1, LoadBalancePolicy::ConsistentHash};
    hash.hash_status = 1;
    REQUIRE(consistent_hash_digest(
        lit_str("tenant"), 1, lit_str("0123456789abcdef0123456789abcdef"), hash.hash_digest));
    const u32 selected = select_forward_backend(cfg.get(), 0, hash, 0, 2, 0, 0);
    REQUIRE(selected < 2);
    for (u16 i = 0; i < 4; ++i) {
        const u32 sid = 2u * i + 1u;
        REQUIRE(down_h2->open_stream(sid) != nullptr);
        down->forward_load_balance = hash;
        down->forward_load_balance.site = i + 1;
        REQUIRE(grpc_start_impl(&loop, *down, sid, cfg.get(), 0, hs, 5, req, false));
        auto* rpc = grpc_find(loop.pool, *down_h2, sid);
        REQUIRE(rpc != nullptr);
        Connection* resolved_up = loop.resolve_conn(rpc->upstream);
        REQUIRE(resolved_up != nullptr);
        CHECK_EQ(resolved_up->upstream_backend_idx, selected);
    }
    CHECK_EQ(cfg->backend_selection[0].active[0][selected], 4u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1 - selected], 0u);
    auto* first = grpc_find(loop.pool, *down_h2, 1);
    REQUIRE(first != nullptr);
    grpc_release_slot(&loop, *first);
    CHECK_EQ(cfg->backend_selection[0].active[0][selected], 3u);
    // Weight zero also rejects a new gRPC exchange, without touching live RPCs.
    cfg->upstreams[0].weights[0] = 0;
    cfg->upstreams[0].weights[1] = 0;
    REQUIRE(down_h2->open_stream(9) != nullptr);
    down->forward_load_balance = hash;
    CHECK_FALSE(grpc_start_impl(&loop, *down, 9, cfg.get(), 0, hs, 5, req, false));
    CHECK(grpc_find(loop.pool, *down_h2, 9) == nullptr);
    CHECK_EQ(cfg->backend_selection[0].active[0][selected], 3u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1 - selected], 0u);
    loop.force_close_all();
    CHECK_EQ(cfg->backend_selection[0].active[0][0], 0u);
    CHECK_EQ(cfg->backend_selection[0].active[0][1], 0u);
    loop.shutdown();
}

TEST(grpc_proxy, stale_conn_handles_fail_closed_across_slot_reuse) {
    GrpcDriveFixture loop;
    REQUIRE(loop.pool_ready);

    Connection downstream_old;
    downstream_old.reset();
    Connection upstream_old;
    upstream_old.reset();
    Http2Conn up_h2;
    up_h2.init_client();
    up_h2.grpc.upstream = true;
    up_h2.grpc.preface_sent = true;
    up_h2.peer_settings_seen = true;
    loop.bind_h2(upstream_old, &up_h2);
    REQUIRE(up_h2.open_stream(1) != nullptr);

    const ConnHandle stale_down = loop.conn_handle_of(downstream_old);
    const ConnHandle stale_up = loop.conn_handle_of(upstream_old);
    REQUIRE(stale_down.valid());
    REQUIRE(stale_up.valid());

    // Retire downstream_old and reuse its slot for an unrelated connection.
    loop.unregister_conn(downstream_old);
    Connection reused_down;
    reused_down.reset();
    Http2Conn reused_down_h2;
    reused_down_h2.init_client();
    loop.bind_h2(reused_down, &reused_down_h2);
    const ConnHandle fresh_down = loop.conn_handle_of(reused_down);
    CHECK_EQ(fresh_down.index, stale_down.index);
    CHECK_NE(fresh_down.gen, stale_down.gen);
    CHECK(loop.resolve_conn(stale_down) == nullptr);
    CHECK_EQ(loop.resolve_conn(fresh_down), &reused_down);

    auto* x = grpc_allocate_exchange(loop.pool);
    REQUIRE(x != nullptr);
    x->downstream = stale_down;
    x->upstream = stale_up;
    x->downstream_stream = x->upstream_stream = 1;
    REQUIRE(grpc_attach(up_h2, x));
    loop.grpc_upstreams = stale_up;

    // Closing upstream with a stale downstream handle must detach without touching reused_down.
    grpc_connection_closed<GrpcDriveFixture>(&loop, upstream_old);
    CHECK_FALSE(loop.grpc_upstreams.valid());
    CHECK_FALSE(x->upstream.valid());
    CHECK_EQ(loop.downstream_sends, 0u);
    CHECK_EQ(up_h2.grpc.active, 0u);

    // Releasing an exchange with both stale handles frees it cleanly without touching reused slots.
    loop.unregister_conn(upstream_old);
    x->upstream = stale_up;
    grpc_release(&loop, x, true);
    CHECK_EQ(loop.downstream_sends, 0u);
    CHECK_EQ(loop.pool.bulk_free_top, loop.pool.bulk_max_count);
}

TEST(grpc_proxy, received_bytes_limit_enforced_and_held_before_forwarding) {
    struct LocalLoop : EpollEventLoop {
        bool submit_connect(Connection&, const void*, size_t) { return true; }
        bool submit_send(Connection&, const u8*, i64) { return true; }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/Echo", 'P', 0));
    cfg->routes[0].request_body_limit = 4;
    cfg->routes[0].request_body_limit_received_bytes = true;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(cfg.get());
    loop.config_ptr = &active;

    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(cfg.get());

    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"localhost", 9}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    u8 dispatch_buf[1024]{};
    H2Dispatch<LocalLoop> dispatch{&loop, down, dispatch_buf, sizeof(dispatch_buf), 0, false};

    // 1. In-limit open stream (2 + 2 = 4 bytes): held before END_STREAM, then sent.
    auto* ok_stream = down_h2->open_stream(1);
    REQUIRE(ok_stream != nullptr);
    h2_dispatch_request(dispatch, 1, hs, 5, false);
    auto* ok_rpc = grpc_find(loop.pool, *down_h2, 1);
    REQUIRE(ok_rpc != nullptr);
    CHECK_EQ(ok_rpc->request_body_limit, 4u);
    Connection* up = loop.resolve_conn(ok_rpc->upstream);
    REQUIRE(up != nullptr);
    Http2Conn* up_h2 = loop.resolve_h2(*up);
    REQUIRE(up_h2 != nullptr);
    up_h2->grpc.connecting = false;
    up_h2->grpc.preface_sent = true;
    up_h2->peer_settings_seen = true;
    up_h2->conn_send_window = 65535;
    auto* up_stream = up_h2->find_stream(ok_rpc->upstream_stream);
    if (up_stream) up_stream->send_window = 65535;
    ok_stream->recv_unconsumed = 2;
    down_h2->conn_recv_window -= 2;
    grpc_request_data(&loop, *down, *ok_rpc, reinterpret_cast<const u8*>("ab"), 2, false);
    CHECK_FALSE(ok_rpc->request_headers_sent);
    ok_stream->recv_unconsumed = 4;
    down_h2->conn_recv_window -= 2;
    grpc_request_data(&loop, *down, *ok_rpc, reinterpret_cast<const u8*>("cd"), 2, true);
    CHECK(ok_rpc->request_headers_sent);
    CHECK_FALSE(ok_rpc->body_limit_exceeded);

    // 2. Over-limit open stream (2 + 3 = 5 bytes > 4): rejected with HTTP 413 and never forwarded.
    auto* over_stream = down_h2->open_stream(3);
    REQUIRE(over_stream != nullptr);
    h2_dispatch_request(dispatch, 3, hs, 5, false);
    auto* over_rpc = grpc_find(loop.pool, *down_h2, 3);
    REQUIRE(over_rpc != nullptr);
    over_stream->recv_unconsumed = 2;
    down_h2->conn_recv_window -= 2;
    grpc_request_data(&loop, *down, *over_rpc, reinterpret_cast<const u8*>("ab"), 2, false);
    CHECK_FALSE(over_rpc->request_headers_sent);
    over_stream->recv_unconsumed = 5;
    down_h2->conn_recv_window -= 3;
    grpc_request_data(&loop, *down, *over_rpc, reinterpret_cast<const u8*>("cde"), 3, false);
    CHECK(over_rpc->body_limit_exceeded);
    CHECK_FALSE(over_rpc->request_headers_sent);

    u8 out[1024]{};
    const i64 written = grpc_pump_downstream(&loop, *down, out, sizeof(out));
    REQUIRE(written > kFrameHeaderSize);
    Http2FrameHeader response_frame{};
    REQUIRE(parse_frame_header(out, written, &response_frame) == ParseStatus::Complete);
    CHECK_EQ(out[3], 1u);           // HEADERS frame
    CHECK((out[4] & 0x01u) != 0u);  // END_STREAM
    CHECK_EQ(response_frame.stream_id, 3u);
    hpack::DynamicTable response_dyn;
    response_dyn.init(4096);
    hpack::Header decoded_headers[8]{};
    u8 scratch[128]{};
    i64 decoded_count = 0;
    REQUIRE(hpack::decode_header_block(response_dyn,
                                       out + kFrameHeaderSize,
                                       response_frame.length.value(),
                                       scratch,
                                       sizeof(scratch),
                                       decoded_headers,
                                       8,
                                       &decoded_count));
    REQUIRE(decoded_count >= 1);
    CHECK(decoded_headers[0].name.eq({":status", 7}));
    CHECK(decoded_headers[0].value.eq({"413", 3}));

    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, concurrent_received_bytes_uploads_replenish_conn_credit_without_double_credit) {
    struct LocalLoop : EpollEventLoop {
        Connection* tracked_down = nullptr;
        i64 conn_window_updates = 0;
        i64 stream1_window_updates = 0;
        i64 stream3_window_updates = 0;
        bool submit_connect(Connection&, const void*, size_t) { return true; }
        bool submit_send(Connection& conn, const u8* data, i64 len) {
            if (&conn == tracked_down && data != nullptr && len >= kFrameHeaderSize) {
                range_int<0, 1048576> total;
                if (total.try_set(len)) {
                    for (range_int<0, 1048576> pos;
                         (pos + range_constant<kFrameHeaderSize>()).value() <= total.value();) {
                        Http2FrameHeader fh{};
                        if (parse_frame_header(data + pos.index(), (total - pos).value(), &fh) !=
                            ParseStatus::Complete)
                            break;
                        const auto next = pos + range_constant<kFrameHeaderSize>() + fh.length;
                        if (next.value() > total.value()) break;
                        if (data[(pos + range_constant<3>()).index()] == 8u &&
                            fh.length.value() == 4) {
                            const auto p = pos + range_constant<kFrameHeaderSize>();
                            const i64 inc = (range_int{data[p.index()]}.scaled_by<16777216>() +
                                             range_int{data[(p + range_constant<1>()).index()]}
                                                 .scaled_by<65536>() +
                                             range_int{data[(p + range_constant<2>()).index()]}
                                                 .scaled_by<256>() +
                                             range_int{data[(p + range_constant<3>()).index()]})
                                                .value();
                            if (fh.stream_id == 0u) conn_window_updates += inc;
                            if (fh.stream_id == 1u) stream1_window_updates += inc;
                            if (fh.stream_id == 3u) stream3_window_updates += inc;
                        }
                        if (!pos.try_set(next.value())) break;
                    }
                }
            }
            return true;
        }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/Echo", 'P', 0));
    constexpr i64 kLimit = 48 * 1024;
    constexpr i64 kFirstChunk = 32 * 1024;
    constexpr i64 kSecondChunk = 8 * 1024;
    cfg->routes[0].request_body_limit = kLimit;
    cfg->routes[0].request_body_limit_received_bytes = true;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(cfg.get());
    loop.config_ptr = &active;

    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    loop.tracked_down = down;
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(cfg.get());

    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"localhost", 9}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    u8 dispatch_buf[1024]{};
    H2Dispatch<LocalLoop> dispatch{&loop, down, dispatch_buf, sizeof(dispatch_buf), 0, false};

    auto* s1 = down_h2->open_stream(1);
    auto* s3 = down_h2->open_stream(3);
    REQUIRE(s1 != nullptr);
    REQUIRE(s3 != nullptr);
    h2_dispatch_request(dispatch, 1, hs, 5, false);
    h2_dispatch_request(dispatch, 3, hs, 5, false);
    auto* rpc1 = grpc_find(loop.pool, *down_h2, 1);
    auto* rpc3 = grpc_find(loop.pool, *down_h2, 3);
    REQUIRE(rpc1 != nullptr);
    REQUIRE(rpc3 != nullptr);
    Connection* up = loop.resolve_conn(rpc1->upstream);
    REQUIRE(up != nullptr);
    Http2Conn* up_h2 = loop.resolve_h2(*up);
    REQUIRE(up_h2 != nullptr);
    up_h2->grpc.connecting = false;
    up_h2->grpc.preface_sent = true;
    up_h2->peer_settings_seen = true;
    up_h2->conn_send_window = 262144;
    if (auto* us1 = up_h2->find_stream(rpc1->upstream_stream)) us1->send_window = 262144;
    if (auto* us3 = up_h2->find_stream(rpc3->upstream_stream)) us3->send_window = 262144;

    u8 payload[kFirstChunk]{};
    // Simulate incoming DATA accounting on the downstream HTTP/2 connection.
    s1->recv_unconsumed = kFirstChunk;
    down_h2->conn_recv_window -= kFirstChunk;
    grpc_request_data(&loop, *down, *rpc1, payload, kFirstChunk, false);
    s3->recv_unconsumed = kFirstChunk;
    down_h2->conn_recv_window -= kFirstChunk;
    grpc_request_data(&loop, *down, *rpc3, payload, kFirstChunk, false);
    CHECK_FALSE(rpc1->request_headers_sent);
    CHECK_FALSE(rpc3->request_headers_sent);
    CHECK_EQ(loop.conn_window_updates + range_int{down_h2->conn_recv_credit}.value(),
             2 * kFirstChunk);
    CHECK_EQ(down_h2->conn_recv_window + range_int{down_h2->conn_recv_credit}.value(), 65535);
    CHECK_EQ(loop.stream1_window_updates, 0);
    CHECK_EQ(loop.stream3_window_updates, 0);
    CHECK_EQ(s1->recv_credit, 0u);
    CHECK_EQ(s3->recv_credit, 0u);
    CHECK_EQ(rpc1->upload_conn_credited, kFirstChunk);
    CHECK_EQ(rpc3->upload_conn_credited, kFirstChunk);

    // Finish both 40 KiB uploads; headers send once END_STREAM arrives and
    // forwarding returns only the stream credit (no double connection credit).
    s1->recv_unconsumed = kFirstChunk + kSecondChunk;
    down_h2->conn_recv_window -= kSecondChunk;
    grpc_request_data(&loop, *down, *rpc1, payload, kSecondChunk, true);
    s3->recv_unconsumed = kFirstChunk + kSecondChunk;
    down_h2->conn_recv_window -= kSecondChunk;
    grpc_request_data(&loop, *down, *rpc3, payload, kSecondChunk, true);
    for (range_int<0, 16> step; up->send_buf.len() > 0 && step.value() < 16;) {
        range_int<0, INT32_MAX> send_len;
        REQUIRE(send_len.try_set(up->send_buf.len()));
        grpc_on_upstream_sent<LocalLoop>(
            &loop, *up, {up->id, send_len.to<IoEvent::Result>(), 0, 0, IoEventType::Send, 0});
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    CHECK(rpc1->request_headers_sent);
    CHECK(rpc3->request_headers_sent);
    CHECK_FALSE(rpc1->body_limit_exceeded);
    CHECK_FALSE(rpc3->body_limit_exceeded);
    CHECK_EQ(loop.conn_window_updates + range_int{down_h2->conn_recv_credit}.value(),
             2 * (kFirstChunk + kSecondChunk));
    // Drain any remaining upload bytes and ensure total connection credit
    // never exceeds the 80 KiB actually received.
    const i64 before_conn_credit =
        loop.conn_window_updates + range_int{down_h2->conn_recv_credit}.value();
    if (rpc1->upload_len > 0) grpc_consume_output(&loop, *rpc1, true, rpc1->upload_len);
    if (rpc3->upload_len > 0) grpc_consume_output(&loop, *rpc3, true, rpc3->upload_len);
    CHECK_EQ(loop.conn_window_updates + range_int{down_h2->conn_recv_credit}.value(),
             before_conn_credit);
    CHECK_EQ(rpc1->upload_conn_credited, 0);
    CHECK_EQ(rpc3->upload_conn_credited, 0);

    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, received_bytes_limit_at_full_window_does_not_hold_headers) {
    struct LocalLoop : EpollEventLoop {
        bool submit_connect(Connection&, const void*, size_t) { return true; }
        bool submit_send(Connection&, const u8*, i64) { return true; }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/Echo", 'P', 0));
    cfg->routes[0].request_body_limit = GrpcExchange::kWindow;
    cfg->routes[0].request_body_limit_received_bytes = true;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(cfg.get());
    loop.config_ptr = &active;

    Connection* down = loop.alloc_conn();
    REQUIRE(down != nullptr);
    REQUIRE(loop.alloc_h2(*down));
    Http2Conn* down_h2 = loop.resolve_h2(*down);
    REQUIRE(down_h2 != nullptr);
    down_h2->init_client();
    down->request_config.set_borrowed(cfg.get());

    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"localhost", 9}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    u8 dispatch_buf[1024]{};
    H2Dispatch<LocalLoop> dispatch{&loop, down, dispatch_buf, sizeof(dispatch_buf), 0, false};

    auto* s1 = down_h2->open_stream(1);
    REQUIRE(s1 != nullptr);
    h2_dispatch_request(dispatch, 1, hs, 5, false);
    auto* rpc = grpc_find(loop.pool, *down_h2, 1);
    REQUIRE(rpc != nullptr);
    Connection* up = loop.resolve_conn(rpc->upstream);
    REQUIRE(up != nullptr);
    Http2Conn* up_h2 = loop.resolve_h2(*up);
    REQUIRE(up_h2 != nullptr);
    up_h2->grpc.connecting = false;
    up_h2->grpc.preface_sent = true;
    up_h2->peer_settings_seen = true;
    up_h2->conn_send_window = 65535;
    if (auto* us1 = up_h2->find_stream(rpc->upstream_stream)) us1->send_window = 65535;

    u8 byte = 'x';
    s1->recv_unconsumed = 1;
    down_h2->conn_recv_window -= 1;
    grpc_request_data(&loop, *down, *rpc, &byte, 1, false);
    CHECK(rpc->request_headers_sent);
    CHECK_EQ(rpc->upload_conn_credited, 0);

    loop.force_close_all();
    loop.shutdown();
}

TEST(grpc_proxy, held_admission_upload_does_not_block_pooled_request) {
    struct LocalLoop : EpollEventLoop {
        bool submit_connect(Connection&, const void*, size_t) { return true; }
        bool submit_send(Connection&, const u8*, i64) { return true; }
    } loop;
    REQUIRE(loop.init(0, -1).has_value());
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("grpc", 0x7f000001, 9001).has_value());
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/Echo", 'P', 0));
    cfg->routes[0].request_body_limit = 64;
    cfg->routes[0].request_body_limit_received_bytes = true;
    PinnedConfigSlot active = PinnedConfigSlot::borrowed(cfg.get());
    loop.config_ptr = &active;

    Connection* down1 = loop.alloc_conn();
    Connection* down2 = loop.alloc_conn();
    REQUIRE(down1 != nullptr);
    REQUIRE(down2 != nullptr);
    REQUIRE(loop.alloc_h2(*down1));
    REQUIRE(loop.alloc_h2(*down2));
    Http2Conn* h2_1 = loop.resolve_h2(*down1);
    Http2Conn* h2_2 = loop.resolve_h2(*down2);
    REQUIRE(h2_1 != nullptr);
    REQUIRE(h2_2 != nullptr);
    h2_1->init_client();
    h2_2->init_client();
    down1->request_config.set_borrowed(cfg.get());
    down2->request_config.set_borrowed(cfg.get());

    const hpack::Header hs[] = {{{":method", 7}, {"POST", 4}},
                                {{":scheme", 7}, {"http", 4}},
                                {{":path", 5}, {"/Echo", 5}},
                                {{":authority", 10}, {"localhost", 9}},
                                {{"content-type", 12}, {"application/grpc", 16}}};
    u8 dispatch_buf[1024]{};
    H2Dispatch<LocalLoop> d1{&loop, down1, dispatch_buf, sizeof(dispatch_buf), 0, false};
    H2Dispatch<LocalLoop> d2{&loop, down2, dispatch_buf, sizeof(dispatch_buf), 0, false};

    auto* s1 = h2_1->open_stream(1);
    REQUIRE(s1 != nullptr);
    h2_dispatch_request(d1, 1, hs, 5, false);
    auto* held = grpc_find(loop.pool, *h2_1, 1);
    REQUIRE(held != nullptr);
    CHECK_EQ(held->upstream_stream, 0u);
    CHECK_FALSE(held->request_headers_sent);

    Connection* up = loop.resolve_conn(held->upstream);
    REQUIRE(up != nullptr);
    Http2Conn* up_h2 = loop.resolve_h2(*up);
    REQUIRE(up_h2 != nullptr);
    up_h2->grpc.connecting = false;
    up_h2->grpc.preface_sent = true;
    up_h2->peer_settings_seen = true;
    up_h2->conn_send_window = 65535;

    // A second completed request sharing the same pooled upstream connection
    // must allocate upstream stream 1 and send its headers immediately without
    // being blocked by the paused held upload.
    auto* s2 = h2_2->open_stream(1);
    REQUIRE(s2 != nullptr);
    h2_dispatch_request(d2, 1, hs, 5, true);
    auto* fast = grpc_find(loop.pool, *h2_2, 1);
    REQUIRE(fast != nullptr);
    CHECK_EQ(fast->upstream_stream, 1u);
    CHECK(fast->request_headers_sent);
    CHECK_FALSE(held->request_headers_sent);
    CHECK_EQ(held->upstream_stream, 0u);

    for (range_int<0, 8> step; up->send_buf.len() > 0 && step.value() < 8;) {
        range_int<0, INT32_MAX> send_len;
        REQUIRE(send_len.try_set(up->send_buf.len()));
        grpc_on_upstream_sent<LocalLoop>(
            &loop, *up, {up->id, send_len.to<IoEvent::Result>(), 0, 0, IoEventType::Send, 0});
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }

    // Finishing the held upload allocates the next monotonic stream ID (3) and sends.
    s1->recv_unconsumed = 2;
    h2_1->conn_recv_window -= 2;
    grpc_request_data(&loop, *down1, *held, reinterpret_cast<const u8*>("ok"), 2, true);
    CHECK_EQ(held->upstream_stream, 3u);
    CHECK(held->request_headers_sent);
    CHECK_FALSE(held->body_limit_exceeded);

    loop.force_close_all();
    loop.shutdown();
}
