#include "rut/runtime/shard_control.h"
#include "rut/runtime/tls.h"
#include "rut/runtime/tls_engine.h"

#include <fcntl.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;
#define REQUIRE(x)                                                  \
    do {                                                            \
        if (!(x)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
            abort();                                                \
        }                                                           \
    } while (false)

static SSL_CTX* client_context(int version) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    REQUIRE(SSL_CTX_set_min_proto_version(ctx, version) == 1);
    REQUIRE(SSL_CTX_set_max_proto_version(ctx, version) == 1);
    return ctx;
}

static SSL* client(SSL_CTX* ctx) {
    SSL* ssl = SSL_new(ctx);
    REQUIRE(ssl);
    const unsigned char protocols[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    REQUIRE(SSL_set_alpn_protos(ssl, protocols, sizeof(protocols)) == 0);
    SSL_set_connect_state(ssl);
    return ssl;
}

static void verify_peer(SSL* ssl, const char* path) {
    FILE* f = fopen(path, "r");
    REQUIRE(f);
    X509* expected = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    X509* actual = SSL_get_peer_certificate(ssl);
    REQUIRE(expected && actual && X509_cmp(expected, actual) == 0);
    X509_free(actual);
    X509_free(expected);
    const unsigned char* selected = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &selected, &len);
    REQUIRE(len == 2 && memcmp(selected, "h2", 2) == 0);
    REQUIRE(SSL_session_reused(ssl) == 0);
}

static void socket_handshake(SSL* server, int fd, int peer_fd, const char* cert, int version) {
    SSL_CTX* ctx = client_context(version);
    SSL* peer = client(ctx);
    REQUIRE(SSL_set_fd(peer, peer_fd) == 1);
    bool sd = false, cd = false;
    range_int<0, 64> attempt;
    do {
        if (!cd) cd = SSL_do_handshake(peer) == 1;
        if (!sd) sd = SSL_do_handshake(server) == 1;
    } while (!(sd && cd) && attempt.try_set((attempt + range_constant<1>()).value()));
    REQUIRE(sd && cd);
    verify_peer(peer, cert);
    REQUIRE(SSL_write(peer, "ping", 4) == 4);
    char buf[4];
    REQUIRE(SSL_read(server, buf, sizeof(buf)) == 4 && memcmp(buf, "ping", 4) == 0);
    SSL_free(peer);
    SSL_CTX_free(ctx);
    SSL_free(server);
    close(fd);
    close(peer_fd);
}

static void bridge_handshake(TlsEngine& engine, const char* cert, int version) {
    SSL_CTX* ctx = client_context(version);
    SSL* peer = client(ctx);
    BIO* read_bio = BIO_new(BIO_s_mem());
    BIO* write_bio = BIO_new(BIO_s_mem());
    REQUIRE(read_bio && write_bio);
    SSL_set_bio(peer, read_bio, write_bio);
    unsigned char in[16384], out[16384];
    bool cd = false;
    range_int<0, 64> attempt;
    do {
        if (!cd) cd = SSL_do_handshake(peer) == 1;
        int n = BIO_read(write_bio, in, sizeof(in));
        if (n < 0) n = 0;
        tls_engine_set_input(engine, in, n);
        tls_engine_set_output(engine, out, sizeof(out));
        REQUIRE(tls_engine_handshake(engine) != TlsOp::Error);
        auto count = tls_engine_output_len(engine);
        if (count) {
            range_int<0, 16385> bounded_count;
            REQUIRE(bounded_count.try_set(count));
            REQUIRE(BIO_write(read_bio, out, bounded_count.to<int>()) == count);
        }
    } while (!(cd && engine.handshake_done) &&
             attempt.try_set((attempt + range_constant<1>()).value()));
    REQUIRE(cd && engine.handshake_done);
    verify_peer(peer, cert);
    REQUIRE(engine.deferred_session_tickets == 0);
    tls_engine_set_output(engine, out, sizeof(out));
    TlsOp status = TlsOp::Error;
    REQUIRE(tls_engine_write(engine, reinterpret_cast<const u8*>("pong"), 4, &status) == 4);
    REQUIRE(engine.deferred_session_tickets == 0);
    auto count = tls_engine_output_len(engine);
    range_int<0, 16385> bounded_count;
    REQUIRE(bounded_count.try_set(count));
    REQUIRE(BIO_write(read_bio, out, bounded_count.to<int>()) == count);
    char buf[4];
    REQUIRE(SSL_read(peer, buf, sizeof(buf)) == 4 && memcmp(buf, "pong", 4) == 0);
    SSL_free(peer);
    SSL_CTX_free(ctx);
    tls_engine_free(engine);
}

static void run(const char* first, const char* second, int version) {
    auto owner = create_tls_server_context_from_identity_file(first, true);
    REQUIRE(owner.has_value());
    auto& context = *owner.value().get();
    REQUIRE(SSL_CTX_get_session_cache_mode(context.ssl_ctx.get()) == SSL_SESS_CACHE_OFF);
    REQUIRE((SSL_CTX_get_options(context.ssl_ctx.get()) & SSL_OP_NO_TICKET) != 0);
    REQUIRE(SSL_CTX_get_num_tickets(context.ssl_ctx.get()) == 0);
    int sockets[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    REQUIRE(fcntl(sockets[0], F_SETFL, O_NONBLOCK) == 0);
    REQUIRE(fcntl(sockets[1], F_SETFL, O_NONBLOCK) == 0);
    auto socket_ssl = create_tls_server_ssl(&context, sockets[0]);
    REQUIRE(socket_ssl.has_value());
    TlsEngine old_engine;
    REQUIRE(tls_engine_init(old_engine, &context).has_value());
    // Model a worker paused between its acquire load and SSL_new.
    SSL_CTX* paused = context.active_ctx.load(std::memory_order_acquire);
    auto candidate = prepare_tls_identity_context(context, second);
    REQUIRE(candidate.has_value());
    REQUIRE(publish_tls_identity_context(context, candidate.value().take()));
    ShardControlBlock first_shard, second_shard;
    first_shard.tls_barrier_pending.store(true, std::memory_order_release);
    second_shard.tls_barrier_pending.store(true, std::memory_order_release);
    first_shard.acknowledge_tls_barrier();
    REQUIRE(!first_shard.tls_barrier_pending.load(std::memory_order_acquire));
    REQUIRE(second_shard.tls_barrier_pending.load(std::memory_order_acquire));
    REQUIRE(context.retired_ctx.get() == paused);
    SSL* paused_ssl = SSL_new(paused);
    REQUIRE(paused_ssl);
    second_shard.acknowledge_tls_barrier();
    REQUIRE(!second_shard.tls_barrier_pending.load(std::memory_order_acquire));
    context.retired_ctx.reset();
    REQUIRE(SSL_get_SSL_CTX(paused_ssl) == paused);
    SSL_free(paused_ssl);
    REQUIRE(SSL_CTX_get_num_tickets(context.ssl_ctx.get()) == 0);
    TlsEngine new_engine;
    REQUIRE(tls_engine_init(new_engine, &context).has_value());
    socket_handshake(socket_ssl.value(), sockets[0], sockets[1], first, version);
    bridge_handshake(old_engine, first, version);
    bridge_handshake(new_engine, second, version);
}

int main(int argc, char** argv) {
    REQUIRE(argc == 3);
    run(argv[1], argv[2], TLS1_2_VERSION);
    run(argv[1], argv[2], TLS1_3_VERSION);
    return 0;
}
