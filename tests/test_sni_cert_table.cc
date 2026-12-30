#include "rut/common/range_int.h"
#include "rut/runtime/tls.h"

#include <fcntl.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace rut;

#define REQUIRE(x)                                                  \
    do {                                                            \
        if (!(x)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
            abort();                                                \
        }                                                           \
    } while (false)

namespace {

[[nodiscard]] EVP_PKEY* make_key() {
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!ec || EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        return nullptr;
    }
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey || EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        EVP_PKEY_free(pkey);
        EC_KEY_free(ec);
        return nullptr;
    }
    return pkey;
}

[[nodiscard]] bool add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
    const bool ok = ext && X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

[[nodiscard]] X509* make_cert(EVP_PKEY* pubkey,
                              X509* issuer,
                              EVP_PKEY* signing_key,
                              long serial,
                              long not_before_offset,
                              long not_after_offset,
                              const char* cn,
                              const char* san_dns,
                              bool is_ca) {
    X509* cert = X509_new();
    char san_buf[300]{};
    if (san_dns) {
        range_int<1, sizeof(san_buf)> n;
        REQUIRE(n.try_set(snprintf(san_buf, sizeof(san_buf), "DNS:%.*s", 253, san_dns)));
    }
    const bool ok =
        cert && X509_set_version(cert, 2) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
        X509_set_pubkey(cert, pubkey) == 1 &&
        X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),
                                   "CN",
                                   MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn),
                                   -1,
                                   -1,
                                   0) == 1 &&
        X509_set_issuer_name(cert, X509_get_subject_name(issuer ? issuer : cert)) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), not_before_offset) &&
        X509_gmtime_adj(X509_getm_notAfter(cert), not_after_offset) &&
        add_ext(cert, issuer, NID_subject_key_identifier, "hash") &&
        add_ext(cert, issuer, NID_authority_key_identifier, "keyid:always") &&
        add_ext(cert,
                nullptr,
                NID_basic_constraints,
                is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
        add_ext(cert,
                nullptr,
                NID_key_usage,
                is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature") &&
        (is_ca || (add_ext(cert, nullptr, NID_ext_key_usage, "serverAuth") &&
                   add_ext(cert, nullptr, NID_subject_alt_name, san_buf))) &&
        X509_sign(cert, signing_key, EVP_sha256()) > 0;
    if (!ok) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

void write_cert_file(const char* path, X509* cert) {
    FILE* f = fopen(path, "w");
    REQUIRE(f);
    REQUIRE(PEM_write_X509(f, cert) == 1);
    REQUIRE(fclose(f) == 0);
    REQUIRE(chmod(path, 0600) == 0);
}

void write_key_file(const char* path, EVP_PKEY* pkey) {
    FILE* f = fopen(path, "w");
    REQUIRE(f);
    PKCS8_PRIV_KEY_INFO* info = EVP_PKEY2PKCS8(pkey);
    REQUIRE(info);
    REQUIRE(PEM_write_PKCS8_PRIV_KEY_INFO(f, info) == 1);
    PKCS8_PRIV_KEY_INFO_free(info);
    REQUIRE(fclose(f) == 0);
    REQUIRE(chmod(path, 0600) == 0);
}

void write_identity_file(const char* path, X509* cert, EVP_PKEY* pkey) {
    FILE* f = fopen(path, "w");
    REQUIRE(f);
    REQUIRE(PEM_write_X509(f, cert) == 1);
    PKCS8_PRIV_KEY_INFO* info = EVP_PKEY2PKCS8(pkey);
    REQUIRE(info);
    REQUIRE(PEM_write_PKCS8_PRIV_KEY_INFO(f, info) == 1);
    PKCS8_PRIV_KEY_INFO_free(info);
    REQUIRE(fclose(f) == 0);
    REQUIRE(chmod(path, 0600) == 0);
}

struct TestCertPaths {
    char dir[256]{};
    char ca_cert[512]{};
    char default_cert[512]{};
    char default_key[512]{};
    char default_id[512]{};
    char api_cert[512]{};
    char api_key[512]{};
    char api_id[512]{};
    char wild_cert[512]{};
    char wild_key[512]{};
    char wild_id[512]{};
    char rotated_cert[512]{};
    char rotated_key[512]{};
    char rotated_id[512]{};
    char expired_cert[512]{};
    char expired_key[512]{};
    char expired_id[512]{};
    char mismatch_id[512]{};
    char corrupt_file[512]{};

    X509* cert_default = nullptr;
    X509* cert_api = nullptr;
    X509* cert_wild = nullptr;
    X509* cert_rotated = nullptr;

    void init() {
        umask(0077);
        memcpy(dir, "/tmp/rut_sni_test_XXXXXX", 25);
        REQUIRE(mkdtemp(dir) != nullptr);

        auto fmt = [this](char dst[512], const char* name) {
            range_int<1, 512> n;
            REQUIRE(n.try_set(snprintf(dst, 512, "%s/%s", dir, name)));
        };
        fmt(ca_cert, "ca.crt");
        fmt(default_cert, "default.crt");
        fmt(default_key, "default.key");
        fmt(default_id, "default.pem");
        fmt(api_cert, "api.crt");
        fmt(api_key, "api.key");
        fmt(api_id, "api.pem");
        fmt(wild_cert, "wild.crt");
        fmt(wild_key, "wild.key");
        fmt(wild_id, "wild.pem");
        fmt(rotated_cert, "rotated.crt");
        fmt(rotated_key, "rotated.key");
        fmt(rotated_id, "rotated.pem");
        fmt(expired_cert, "expired.crt");
        fmt(expired_key, "expired.key");
        fmt(expired_id, "expired.pem");
        fmt(mismatch_id, "mismatch.pem");
        fmt(corrupt_file, "corrupt.pem");

        EVP_PKEY* ca_key = make_key();
        EVP_PKEY* k_default = make_key();
        EVP_PKEY* k_api = make_key();
        EVP_PKEY* k_wild = make_key();
        EVP_PKEY* k_rotated = make_key();
        REQUIRE(ca_key && k_default && k_api && k_wild && k_rotated);

        X509* ca = make_cert(ca_key, nullptr, ca_key, 1, -60, 86400, "Test CA", nullptr, true);
        cert_default =
            make_cert(k_default, ca, ca_key, 2, -60, 86400, "default.test", "default.test", false);
        cert_api = make_cert(
            k_api, ca, ca_key, 3, -60, 86400, "api.example.com", "api.example.com", false);
        cert_wild =
            make_cert(k_wild, ca, ca_key, 4, -60, 86400, "*.example.com", "*.example.com", false);
        cert_rotated = make_cert(k_rotated,
                                 ca,
                                 ca_key,
                                 5,
                                 -60,
                                 86400,
                                 "rotated.example.com",
                                 "rotated.example.com",
                                 false);
        X509* cert_expired = make_cert(
            k_api, ca, ca_key, 6, -120, -60, "expired.example.com", "expired.example.com", false);
        REQUIRE(ca && cert_default && cert_api && cert_wild && cert_rotated && cert_expired);

        write_cert_file(ca_cert, ca);
        write_cert_file(default_cert, cert_default);
        write_key_file(default_key, k_default);
        write_identity_file(default_id, cert_default, k_default);

        write_cert_file(api_cert, cert_api);
        write_key_file(api_key, k_api);
        write_identity_file(api_id, cert_api, k_api);

        write_cert_file(wild_cert, cert_wild);
        write_key_file(wild_key, k_wild);
        write_identity_file(wild_id, cert_wild, k_wild);

        write_cert_file(rotated_cert, cert_rotated);
        write_key_file(rotated_key, k_rotated);
        write_identity_file(rotated_id, cert_rotated, k_rotated);

        write_cert_file(expired_cert, cert_expired);
        write_key_file(expired_key, k_api);
        write_identity_file(expired_id, cert_expired, k_api);

        write_identity_file(mismatch_id, cert_api, k_rotated);

        FILE* cf = fopen(corrupt_file, "w");
        REQUIRE(cf);
        REQUIRE(fputs("not a valid pem certificate\n", cf) >= 0);
        REQUIRE(fclose(cf) == 0);
        REQUIRE(chmod(corrupt_file, 0600) == 0);

        X509_free(ca);
        X509_free(cert_expired);
        EVP_PKEY_free(ca_key);
        EVP_PKEY_free(k_default);
        EVP_PKEY_free(k_api);
        EVP_PKEY_free(k_wild);
        EVP_PKEY_free(k_rotated);
    }

    void cleanup() {
        X509_free(cert_default);
        X509_free(cert_api);
        X509_free(cert_wild);
        X509_free(cert_rotated);
        unlink(ca_cert);
        unlink(default_cert);
        unlink(default_key);
        unlink(default_id);
        unlink(api_cert);
        unlink(api_key);
        unlink(api_id);
        unlink(wild_cert);
        unlink(wild_key);
        unlink(wild_id);
        unlink(rotated_cert);
        unlink(rotated_key);
        unlink(rotated_id);
        unlink(expired_cert);
        unlink(expired_key);
        unlink(expired_id);
        unlink(mismatch_id);
        unlink(corrupt_file);
        rmdir(dir);
    }
};

struct HandshakePair {
    i64 server_fd = -1;
    i64 client_fd = -1;
    SSL_CTX* client_ctx = nullptr;
    SSL* client_ssl = nullptr;
    SSL* server_ssl = nullptr;
};

[[nodiscard]] HandshakePair start_pair(TlsServerContext& server_ctx,
                                       const char* sni,
                                       int tls_version) {
    HandshakePair pair{};
    int fds[2]{-1, -1};
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    REQUIRE(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
    REQUIRE(fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0);
    pair.server_fd = fds[0];
    pair.client_fd = fds[1];

    auto server_ssl = create_tls_server_ssl(&server_ctx, fds[0]);
    REQUIRE(server_ssl.has_value());
    pair.server_ssl = server_ssl.value();

    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(pair.client_ctx);
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_NONE, nullptr);
    REQUIRE(SSL_CTX_set_min_proto_version(pair.client_ctx, tls_version) == 1);
    REQUIRE(SSL_CTX_set_max_proto_version(pair.client_ctx, tls_version) == 1);

    pair.client_ssl = SSL_new(pair.client_ctx);
    REQUIRE(pair.client_ssl);
    const unsigned char protocols[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    REQUIRE(SSL_set_alpn_protos(pair.client_ssl, protocols, sizeof(protocols)) == 0);
    if (sni) {
        REQUIRE(SSL_set_tlsext_host_name(pair.client_ssl, sni) == 1);
    }
    REQUIRE(SSL_set_fd(pair.client_ssl, fds[1]) == 1);
    SSL_set_connect_state(pair.client_ssl);
    return pair;
}

void complete_handshake_and_verify(HandshakePair& pair, X509* expected_cert, bool expect_h2) {
    bool server_done = false;
    bool client_done = false;
    range_int<0, 128> attempt;
    do {
        if (!client_done) client_done = SSL_do_handshake(pair.client_ssl) == 1;
        if (!server_done) server_done = SSL_do_handshake(pair.server_ssl) == 1;
    } while (!(server_done && client_done) &&
             attempt.try_set((attempt + range_constant<1>()).value()));
    REQUIRE(server_done && client_done);

    X509* actual = SSL_get_peer_certificate(pair.client_ssl);
    REQUIRE(actual != nullptr);
    REQUIRE(X509_cmp(expected_cert, actual) == 0);
    X509_free(actual);

    const unsigned char* selected = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(pair.client_ssl, &selected, &len);
    if (expect_h2) {
        REQUIRE(len == 2 && memcmp(selected, "h2", 2) == 0);
    } else {
        REQUIRE(len == 8 && memcmp(selected, "http/1.1", 8) == 0);
    }
}

void exchange_and_close(HandshakePair& pair) {
    REQUIRE(SSL_write(pair.client_ssl, "ping", 4) == 4);
    char buf[4]{};
    REQUIRE(SSL_read(pair.server_ssl, buf, sizeof(buf)) == 4 && memcmp(buf, "ping", 4) == 0);
    REQUIRE(SSL_write(pair.server_ssl, "pong", 4) == 4);
    REQUIRE(SSL_read(pair.client_ssl, buf, sizeof(buf)) == 4 && memcmp(buf, "pong", 4) == 0);

    SSL_free(pair.client_ssl);
    SSL_CTX_free(pair.client_ctx);
    destroy_tls_session(pair.server_ssl);
    int sfd = -1;
    int cfd = -1;
    REQUIRE(range_int{pair.server_fd}.to(&sfd));
    REQUIRE(range_int{pair.client_fd}.to(&cfd));
    close(sfd);
    close(cfd);
}

void handshake_expect_cert(TlsServerContext& server_ctx,
                           const char* sni,
                           X509* expected_cert,
                           int tls_version,
                           bool expect_h2) {
    HandshakePair pair = start_pair(server_ctx, sni, tls_version);
    complete_handshake_and_verify(pair, expected_cert, expect_h2);
    exchange_and_close(pair);
}

void test_sni_match_hostname_unit() {
    // Exact matching & case folding
    REQUIRE(sni_match_hostname("api.example.com", "api.example.com"));
    REQUIRE(sni_match_hostname("API.Example.COM", "api.example.com"));
    REQUIRE(sni_match_hostname("api.example.com", "API.EXAMPLE.COM"));
    REQUIRE(sni_match_hostname("api.example.com", "api.example.com."));
    REQUIRE(!sni_match_hostname("api.example.com", "foo.example.com"));
    REQUIRE(!sni_match_hostname("api.example.com", "example.com"));
    REQUIRE(!sni_match_hostname("api.example.com", "sub.api.example.com"));

    // Single-label wildcard matching (RFC 6125 / K8s Gateway API)
    REQUIRE(sni_match_hostname("*.example.com", "foo.example.com"));
    REQUIRE(sni_match_hostname("*.EXAMPLE.com", "BAR-1.example.COM"));
    REQUIRE(sni_match_hostname("*.example.com", "foo.example.com."));
    REQUIRE(!sni_match_hostname("*.example.com", "a.b.example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "other.org"));
    REQUIRE(!sni_match_hostname("*.example.com", "localhost"));

    // Invalid patterns rejected
    REQUIRE(!sni_match_hostname(nullptr, "api.example.com"));
    REQUIRE(!sni_match_hostname("", "api.example.com"));
    REQUIRE(!sni_match_hostname("*", "api.example.com"));
    REQUIRE(!sni_match_hostname("*.", "api.example.com"));
    REQUIRE(!sni_match_hostname("*.*.example.com", "a.b.example.com"));
    REQUIRE(!sni_match_hostname("foo*.example.com", "foobar.example.com"));
    REQUIRE(!sni_match_hostname("*foo.example.com", "barfoo.example.com"));
    REQUIRE(!sni_match_hostname("a.*.example.com", "a.b.example.com"));
    REQUIRE(!sni_match_hostname("api.example.com.", "api.example.com"));
    REQUIRE(!sni_match_hostname(".example.com", "a.example.com"));
    REQUIRE(!sni_match_hostname("a..example.com", "a.example.com"));
    REQUIRE(!sni_match_hostname("-a.example.com", "-a.example.com"));
    REQUIRE(!sni_match_hostname("a-.example.com", "a-.example.com"));
    REQUIRE(!sni_match_hostname("a_b.example.com", "a_b.example.com"));

    // Invalid SNIs rejected
    REQUIRE(!sni_match_hostname("api.example.com", nullptr));
    REQUIRE(!sni_match_hostname("api.example.com", ""));
    REQUIRE(!sni_match_hostname("api.example.com", "."));
    REQUIRE(!sni_match_hostname("api.example.com", "api.example.com.."));
    REQUIRE(!sni_match_hostname("*.example.com", ".example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "a..example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "*.example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "-bad.example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "bad-.example.com"));
    REQUIRE(!sni_match_hostname("*.example.com", "bad_host.example.com"));

    // Boundary lengths: 63-byte label OK, 64-byte label rejected
    char label63[80]{};
    memset(label63, 'a', 63);
    memcpy(label63 + 63, ".test", 6);
    REQUIRE(sni_match_hostname("*.test", label63));
    REQUIRE(sni_match_hostname(label63, label63));

    char label64[80]{};
    memset(label64, 'a', 64);
    memcpy(label64 + 64, ".test", 6);
    REQUIRE(!sni_match_hostname("*.test", label64));
    REQUIRE(!sni_match_hostname(label64, label64));

    // Boundary lengths: 253-byte hostname OK (with or without trailing dot),
    // 254-byte non-dot and 255-byte double-dot rejected.
    char host253[260]{};
    // 4 labels of 62 chars + 3 dots = 251, + ".a" = 253
    memset(host253, 'a', 62);
    host253[62] = '.';
    memset(host253 + 63, 'b', 62);
    host253[125] = '.';
    memset(host253 + 126, 'c', 62);
    host253[188] = '.';
    memset(host253 + 189, 'd', 62);
    host253[251] = '.';
    host253[252] = 'e';
    host253[253] = '\0';
    REQUIRE(strlen(host253) == 253);
    REQUIRE(sni_match_hostname(host253, host253));

    char host253_dot[260]{};
    memcpy(host253_dot, host253, 253);
    host253_dot[253] = '.';
    host253_dot[254] = '\0';
    REQUIRE(strlen(host253_dot) == 254);
    REQUIRE(sni_match_hostname(host253, host253_dot));
    REQUIRE(!sni_match_hostname(host253_dot, host253));

    char host253_dotdot[260]{};
    memcpy(host253_dotdot, host253_dot, 254);
    host253_dotdot[254] = '.';
    host253_dotdot[255] = '\0';
    REQUIRE(strlen(host253_dotdot) == 255);
    REQUIRE(!sni_match_hostname(host253, host253_dotdot));

    char host254[260]{};
    memcpy(host254, host253, 253);
    host254[253] = 'f';
    host254[254] = '\0';
    REQUIRE(strlen(host254) == 254);
    REQUIRE(!sni_match_hostname(host254, host254));
    REQUIRE(!sni_match_hostname(host253, host254));
}

void test_handshakes_and_rotation(const TestCertPaths& paths, int tls_version, bool identity_mode) {
    auto owner = identity_mode
                     ? create_tls_server_context_from_identity_file(paths.default_id, true)
                     : create_tls_server_context(paths.default_cert, paths.default_key, true);
    REQUIRE(owner.has_value());
    TlsServerContext& ctx = *owner.value().get();

    // Generation 1: default.test + api.example.com + *.example.com
    SniCertEntrySpec gen1_entries[2]{};
    gen1_entries[0].hostname = "api.example.com";
    gen1_entries[1].hostname = "*.example.com";
    if (identity_mode) {
        gen1_entries[0].identity_path = paths.api_id;
        gen1_entries[1].identity_path = paths.wild_id;
    } else {
        gen1_entries[0].cert_path = paths.api_cert;
        gen1_entries[0].key_path = paths.api_key;
        gen1_entries[1].cert_path = paths.wild_cert;
        gen1_entries[1].key_path = paths.wild_key;
    }

    auto gen1 = identity_mode ? prepare_sni_cert_table(ctx, 1, paths.default_id, gen1_entries, 2)
                              : prepare_sni_cert_table_from_files(
                                    ctx, 1, paths.default_cert, paths.default_key, gen1_entries, 2);
    REQUIRE(gen1.has_value());
    REQUIRE(gen1.value()->generation == 1);
    REQUIRE(gen1.value()->exact_count == 1);
    REQUIRE(gen1.value()->wildcard_count == 1);
    REQUIRE(publish_sni_cert_table(ctx, gen1.value().take()));

    // Verify SNI selection precedence and fallbacks
    handshake_expect_cert(ctx, nullptr, paths.cert_default, tls_version, true);
    handshake_expect_cert(ctx, "api.example.com", paths.cert_api, tls_version, true);
    handshake_expect_cert(ctx, "API.EXAMPLE.COM", paths.cert_api, tls_version, true);
    handshake_expect_cert(ctx, "foo.example.com", paths.cert_wild, tls_version, true);
    handshake_expect_cert(ctx, "a.b.example.com", paths.cert_default, tls_version, true);
    handshake_expect_cert(ctx, "example.com", paths.cert_default, tls_version, true);
    handshake_expect_cert(ctx, "other.org", paths.cert_default, tls_version, true);

    // Keep an active generation-1 connection open across live rotation
    HandshakePair inflight_gen1 = start_pair(ctx, "api.example.com", tls_version);
    complete_handshake_and_verify(inflight_gen1, paths.cert_api, true);

    // Generation 2: rotate api.example.com to rotated.example.com cert
    SniCertEntrySpec gen2_entries[2]{};
    gen2_entries[0].hostname = "api.example.com";
    gen2_entries[1].hostname = "*.example.com";
    if (identity_mode) {
        gen2_entries[0].identity_path = paths.rotated_id;
        gen2_entries[1].identity_path = paths.wild_id;
    } else {
        gen2_entries[0].cert_path = paths.rotated_cert;
        gen2_entries[0].key_path = paths.rotated_key;
        gen2_entries[1].cert_path = paths.wild_cert;
        gen2_entries[1].key_path = paths.wild_key;
    }
    auto gen2 = identity_mode ? prepare_sni_cert_table(ctx, 2, paths.default_id, gen2_entries, 2)
                              : prepare_sni_cert_table_from_files(
                                    ctx, 2, paths.default_cert, paths.default_key, gen2_entries, 2);
    REQUIRE(gen2.has_value());
    REQUIRE(publish_sni_cert_table(ctx, gen2.value().take()));
    REQUIRE(ctx.retired_sni_table.get() != nullptr);

    // Publishing generation 3 before reclaiming retired table must fail closed
    auto gen3_early = identity_mode
                          ? prepare_sni_cert_table(ctx, 3, paths.default_id, gen2_entries, 2)
                          : prepare_sni_cert_table_from_files(
                                ctx, 3, paths.default_cert, paths.default_key, gen2_entries, 2);
    REQUIRE(gen3_early.has_value());
    REQUIRE(!publish_sni_cert_table(ctx, gen3_early.value().take()));

    // New handshakes immediately see generation 2's rotated cert
    handshake_expect_cert(ctx, "api.example.com", paths.cert_rotated, tls_version, true);
    handshake_expect_cert(ctx, "foo.example.com", paths.cert_wild, tls_version, true);
    handshake_expect_cert(ctx, nullptr, paths.cert_default, tls_version, true);

    // Generation-1 connection completes data exchange cleanly before reclaim
    exchange_and_close(inflight_gen1);

    // Reclaim retired table and verify generation 3 can now be published
    reclaim_retired_sni_cert_table(ctx);
    REQUIRE(ctx.retired_sni_table.get() == nullptr);

    auto gen3 = identity_mode ? prepare_sni_cert_table(ctx, 3, paths.default_id, gen1_entries, 2)
                              : prepare_sni_cert_table_from_files(
                                    ctx, 3, paths.default_cert, paths.default_key, gen1_entries, 2);
    REQUIRE(gen3.has_value());
    REQUIRE(publish_sni_cert_table(ctx, gen3.value().take()));
    reclaim_retired_sni_cert_table(ctx);
    handshake_expect_cert(ctx, "api.example.com", paths.cert_api, tls_version, true);
}

void test_fail_closed_negatives(const TestCertPaths& paths) {
    auto owner = create_tls_server_context_from_identity_file(paths.default_id, false);
    REQUIRE(owner.has_value());
    TlsServerContext& ctx = *owner.value().get();

    // Publish valid generation 1 first
    SniCertEntrySpec valid[1]{};
    valid[0].hostname = "api.example.com";
    valid[0].identity_path = paths.api_id;
    auto gen1 = prepare_sni_cert_table(ctx, 1, paths.default_id, valid, 1);
    REQUIRE(gen1.has_value());
    REQUIRE(publish_sni_cert_table(ctx, gen1.value().take()));
    const SniCertTable* active_before = ctx.active_sni_table.load(std::memory_order_acquire);

    // 1. Expired cert (identity mode and cert+key mode)
    SniCertEntrySpec expired_id_spec[1]{};
    expired_id_spec[0].hostname = "expired.example.com";
    expired_id_spec[0].identity_path = paths.expired_id;
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, expired_id_spec, 1).has_value());

    SniCertEntrySpec expired_file_spec[1]{};
    expired_file_spec[0].hostname = "expired.example.com";
    expired_file_spec[0].cert_path = paths.expired_cert;
    expired_file_spec[0].key_path = paths.expired_key;
    REQUIRE(!prepare_sni_cert_table_from_files(
                 ctx, 2, paths.default_cert, paths.default_key, expired_file_spec, 1)
                 .has_value());

    // 2. Mismatched private key (identity mode and cert+key mode)
    SniCertEntrySpec mismatch_id_spec[1]{};
    mismatch_id_spec[0].hostname = "api.example.com";
    mismatch_id_spec[0].identity_path = paths.mismatch_id;
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, mismatch_id_spec, 1).has_value());

    SniCertEntrySpec mismatch_file_spec[1]{};
    mismatch_file_spec[0].hostname = "api.example.com";
    mismatch_file_spec[0].cert_path = paths.api_cert;
    mismatch_file_spec[0].key_path = paths.rotated_key;
    REQUIRE(!prepare_sni_cert_table_from_files(
                 ctx, 2, paths.default_cert, paths.default_key, mismatch_file_spec, 1)
                 .has_value());

    // 3. Corrupt / missing cert file
    SniCertEntrySpec corrupt_spec[1]{};
    corrupt_spec[0].hostname = "api.example.com";
    corrupt_spec[0].identity_path = paths.corrupt_file;
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, corrupt_spec, 1).has_value());

    SniCertEntrySpec missing_spec[1]{};
    missing_spec[0].hostname = "api.example.com";
    missing_spec[0].identity_path = "/tmp/nonexistent_rut_sni_cert_file.pem";
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, missing_spec, 1).has_value());

    // 4. Duplicate hostnames (case-insensitive exact and wildcard)
    SniCertEntrySpec dup_exact[2]{};
    dup_exact[0].hostname = "api.example.com";
    dup_exact[0].identity_path = paths.api_id;
    dup_exact[1].hostname = "API.EXAMPLE.COM";
    dup_exact[1].identity_path = paths.rotated_id;
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, dup_exact, 2).has_value());

    SniCertEntrySpec dup_wild[2]{};
    dup_wild[0].hostname = "*.example.com";
    dup_wild[0].identity_path = paths.wild_id;
    dup_wild[1].hostname = "*.EXAMPLE.COM";
    dup_wild[1].identity_path = paths.rotated_id;
    REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, dup_wild, 2).has_value());

    // 5. Invalid wildcard patterns
    const char* bad_patterns[] = {
        "*.*.example.com", "a*.example.com", "*", "*.", "a.*.example.com"};
    for (const char* bad : bad_patterns) {
        SniCertEntrySpec bad_spec[1]{};
        bad_spec[0].hostname = bad;
        bad_spec[0].identity_path = paths.api_id;
        REQUIRE(!prepare_sni_cert_table(ctx, 2, paths.default_id, bad_spec, 1).has_value());
    }

    // 6. Generation 0 and non-monotonic generation
    REQUIRE(!prepare_sni_cert_table(ctx, 0, paths.default_id, valid, 1).has_value());
    auto same_gen = prepare_sni_cert_table(ctx, 1, paths.default_id, valid, 1);
    REQUIRE(same_gen.has_value());
    REQUIRE(!publish_sni_cert_table(ctx, same_gen.value().take()));

    // 7. Table prepared for a different TlsServerContext must be rejected on publish
    auto other_owner = create_tls_server_context_from_identity_file(paths.default_id, false);
    REQUIRE(other_owner.has_value());
    TlsServerContext& other_ctx = *other_owner.value().get();
    REQUIRE(ctx.context_id != 0 && other_ctx.context_id != 0 &&
            ctx.context_id != other_ctx.context_id);
    auto foreign_table = prepare_sni_cert_table(ctx, 2, paths.default_id, valid, 1);
    REQUIRE(foreign_table.has_value());
    REQUIRE(foreign_table.value()->owner_context_id == ctx.context_id);
    REQUIRE(!publish_sni_cert_table(other_ctx, foreign_table.value().take()));
    REQUIRE(other_ctx.active_sni_table.load(std::memory_order_acquire) == nullptr);

    // Active table must remain completely untouched and continue serving
    REQUIRE(ctx.active_sni_table.load(std::memory_order_acquire) == active_before);
    handshake_expect_cert(ctx, "api.example.com", paths.cert_api, TLS1_3_VERSION, false);
    handshake_expect_cert(ctx, nullptr, paths.cert_default, TLS1_3_VERSION, false);
}

void test_mtls_rejects_sni_table(const TestCertPaths& paths) {
    auto mtls_owner =
        create_tls_server_context(paths.default_cert, paths.default_key, false, paths.ca_cert);
    REQUIRE(mtls_owner.has_value());
    TlsServerContext& mtls_ctx = *mtls_owner.value().get();
    REQUIRE(mtls_ctx.require_client_certificate);

    SniCertEntrySpec spec[1]{};
    spec[0].hostname = "api.example.com";
    spec[0].cert_path = paths.api_cert;
    spec[0].key_path = paths.api_key;
    REQUIRE(!prepare_sni_cert_table_from_files(
                 mtls_ctx, 1, paths.default_cert, paths.default_key, spec, 1)
                 .has_value());

    SniCertEntrySpec id_spec[1]{};
    id_spec[0].hostname = "api.example.com";
    id_spec[0].identity_path = paths.api_id;
    REQUIRE(!prepare_sni_cert_table(mtls_ctx, 1, paths.default_id, id_spec, 1).has_value());

    // Even a table prepared against a non-mTLS context must be rejected on publish.
    auto plain_owner = create_tls_server_context_from_identity_file(paths.default_id, false);
    REQUIRE(plain_owner.has_value());
    auto candidate =
        prepare_sni_cert_table(*plain_owner.value().get(), 1, paths.default_id, id_spec, 1);
    REQUIRE(candidate.has_value());
    REQUIRE(!publish_sni_cert_table(mtls_ctx, candidate.value().take()));
    REQUIRE(mtls_ctx.active_sni_table.load(std::memory_order_acquire) == nullptr);

    // Verify mTLS client-certificate enforcement remains intact (handshake without
    // a client cert must fail on the server side).
    HandshakePair pair = start_pair(mtls_ctx, "api.example.com", TLS1_3_VERSION);
    bool server_failed = false;
    bool server_done = false;
    bool client_done = false;
    range_int<0, 128> attempt;
    do {
        if (!client_done) {
            const int rc = SSL_do_handshake(pair.client_ssl);
            if (rc == 1) client_done = true;
        }
        if (!server_done && !server_failed) {
            const int rc = SSL_do_handshake(pair.server_ssl);
            if (rc == 1) {
                server_done = true;
            } else {
                const int err = SSL_get_error(pair.server_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    server_failed = true;
                }
            }
        }
    } while (!server_failed && !(server_done && client_done) &&
             attempt.try_set((attempt + range_constant<1>()).value()));
    REQUIRE(server_failed && !server_done);

    SSL_free(pair.client_ssl);
    SSL_CTX_free(pair.client_ctx);
    destroy_tls_session(pair.server_ssl);
    int sfd = -1;
    int cfd = -1;
    REQUIRE(range_int{pair.server_fd}.to(&sfd));
    REQUIRE(range_int{pair.client_fd}.to(&cfd));
    close(sfd);
    close(cfd);
}

}  // namespace

int main() {
    test_sni_match_hostname_unit();

    TestCertPaths paths;
    paths.init();

    test_handshakes_and_rotation(paths, TLS1_2_VERSION, true);
    test_handshakes_and_rotation(paths, TLS1_3_VERSION, true);
    test_handshakes_and_rotation(paths, TLS1_2_VERSION, false);
    test_handshakes_and_rotation(paths, TLS1_3_VERSION, false);
    test_fail_closed_negatives(paths);
    test_mtls_rejects_sni_table(paths);

    paths.cleanup();
    return 0;
}
