#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/spiffe.h"
#include "test.h"

#include <fcntl.h>
#include <openssl/asn1.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {

[[nodiscard]] bool parse_cstr(const char* uri, SpiffeId& out) {
    if (uri == nullptr) return parse_spiffe_id(nullptr, 0, out);
    range_int<0, kSpiffeMaxUriLen + 1024> len;
    if (!len.try_set(strlen(uri))) return false;
    return parse_spiffe_id(uri, len.value(), out);
}

[[nodiscard]] EVP_PKEY* make_ec_key() {
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (ec == nullptr) return nullptr;
    if (EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        return nullptr;
    }
    EVP_PKEY* key = EVP_PKEY_new();
    if (key == nullptr || EVP_PKEY_assign_EC_KEY(key, ec) != 1) {
        EVP_PKEY_free(key);
        EC_KEY_free(ec);
        return nullptr;
    }
    return key;
}

[[nodiscard]] bool add_ext(X509* issuer, X509* subject, int nid, const char* value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
    if (ext == nullptr) return false;
    const bool ok = X509_add_ext(subject, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

[[nodiscard]] X509* make_ca_cert(EVP_PKEY* ca_key) {
    X509* cert = X509_new();
    if (cert == nullptr) return nullptr;
    const bool ok =
        X509_set_version(cert, 2) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
        X509_set_pubkey(cert, ca_key) == 1 &&
        X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),
                                   "CN",
                                   MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("spiffe-test-ca"),
                                   -1,
                                   -1,
                                   0) == 1 &&
        X509_set_issuer_name(cert, X509_get_subject_name(cert)) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) != nullptr &&
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != nullptr &&
        add_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE") &&
        add_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign") &&
        X509_sign(cert, ca_key, EVP_sha256()) > 0;
    if (!ok) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

[[nodiscard]] X509* make_leaf_cert(X509* ca_cert,
                                   EVP_PKEY* ca_key,
                                   EVP_PKEY* leaf_key,
                                   long serial,
                                   const char* cn,
                                   const char* eku,
                                   const char* san) {
    X509* cert = X509_new();
    if (cert == nullptr) return nullptr;
    bool ok = X509_set_version(cert, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
              X509_set_issuer_name(cert, X509_get_subject_name(ca_cert)) == 1 &&
              X509_set_pubkey(cert, leaf_key) == 1 &&
              X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),
                                         "CN",
                                         MBSTRING_ASC,
                                         reinterpret_cast<const unsigned char*>(cn),
                                         -1,
                                         -1,
                                         0) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(cert), -60) != nullptr &&
              X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != nullptr &&
              add_ext(ca_cert, cert, NID_basic_constraints, "critical,CA:FALSE") &&
              add_ext(ca_cert, cert, NID_key_usage, "critical,digitalSignature") &&
              add_ext(ca_cert, cert, NID_ext_key_usage, eku);
    if (ok && san != nullptr) ok = add_ext(ca_cert, cert, NID_subject_alt_name, san);
    if (ok) ok = X509_sign(cert, ca_key, EVP_sha256()) > 0;
    if (!ok) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

[[nodiscard]] bool set_nonblocking(int fd) {
    const int kFlags = fcntl(fd, F_GETFL, 0);
    return kFlags >= 0 && fcntl(fd, F_SETFL, kFlags | O_NONBLOCK) == 0;
}

[[nodiscard]] bool drive_handshake(SSL* server_ssl, SSL* client_ssl) {
    constexpr i64 kMaxSteps = 256;
    const auto steps = checked_index_range<kMaxSteps>::constant<kMaxSteps>();
    bool server_done = false;
    bool client_done = false;
    for ([[maybe_unused]] const auto step : steps) {
        if (!client_done) {
            const int rc = SSL_connect(client_ssl);
            if (rc == 1) {
                client_done = true;
            } else {
                const int err = SSL_get_error(client_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
            }
        }
        if (!server_done) {
            const int rc = SSL_accept(server_ssl);
            if (rc == 1) {
                server_done = true;
            } else {
                const int err = SSL_get_error(server_ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
            }
        }
        if (server_done && client_done) return true;
    }
    return false;
}

struct MtlsFixture {
    EVP_PKEY* ca_key = nullptr;
    X509* ca_cert = nullptr;
    EVP_PKEY* server_key = nullptr;
    X509* server_cert = nullptr;
    EVP_PKEY* client_key = nullptr;

    [[nodiscard]] bool init() {
        if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1) return false;
        ca_key = make_ec_key();
        server_key = make_ec_key();
        client_key = make_ec_key();
        if (ca_key == nullptr || server_key == nullptr || client_key == nullptr) return false;
        ca_cert = make_ca_cert(ca_key);
        if (ca_cert == nullptr) return false;
        server_cert = make_leaf_cert(
            ca_cert, ca_key, server_key, 2, "spiffe-test-server", "serverAuth", "DNS:localhost");
        return server_cert != nullptr;
    }

    ~MtlsFixture() {
        X509_free(server_cert);
        X509_free(ca_cert);
        EVP_PKEY_free(client_key);
        EVP_PKEY_free(server_key);
        EVP_PKEY_free(ca_key);
    }

    [[nodiscard]] bool run_handshake_and_extract(X509* client_cert,
                                                 int server_verify_mode,
                                                 SpiffeId& out_id,
                                                 bool* out_handshake_ok) const {
        if (out_handshake_ok != nullptr) *out_handshake_ok = false;
        SSL_CTX* server_ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX* client_ctx = SSL_CTX_new(TLS_client_method());
        int fds[2]{-1, -1};
        SSL* server_ssl = nullptr;
        SSL* client_ssl = nullptr;
        bool extracted = false;

        bool setup_ok = server_ctx != nullptr && client_ctx != nullptr &&
                        SSL_CTX_set_min_proto_version(server_ctx, TLS1_2_VERSION) == 1 &&
                        SSL_CTX_set_min_proto_version(client_ctx, TLS1_2_VERSION) == 1 &&
                        SSL_CTX_use_certificate(server_ctx, server_cert) == 1 &&
                        SSL_CTX_use_PrivateKey(server_ctx, server_key) == 1 &&
                        X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca_cert) == 1 &&
                        X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca_cert) == 1 &&
                        socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0 && set_nonblocking(fds[0]) &&
                        set_nonblocking(fds[1]);

        if (setup_ok) {
            SSL_CTX_set_verify(server_ctx, server_verify_mode, nullptr);
            SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, nullptr);
            if (client_cert != nullptr) {
                setup_ok = SSL_CTX_use_certificate(client_ctx, client_cert) == 1 &&
                           SSL_CTX_use_PrivateKey(client_ctx, client_key) == 1;
            }
        }

        if (setup_ok) {
            server_ssl = SSL_new(server_ctx);
            client_ssl = SSL_new(client_ctx);
            setup_ok = server_ssl != nullptr && client_ssl != nullptr &&
                       SSL_set_fd(server_ssl, fds[0]) == 1 && SSL_set_fd(client_ssl, fds[1]) == 1;
        }

        if (setup_ok) {
            const bool kHandshakeOk = drive_handshake(server_ssl, client_ssl);
            if (out_handshake_ok != nullptr) *out_handshake_ok = kHandshakeOk;
            if (kHandshakeOk) {
                extracted = extract_verified_peer_spiffe_id(server_ssl, out_id);
            }
        }

        SSL_free(client_ssl);
        SSL_free(server_ssl);
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        SSL_CTX_free(client_ctx);
        SSL_CTX_free(server_ctx);
        ERR_clear_error();
        return extracted;
    }
};

}  // namespace

TEST(spiffe, parse_valid_k8s_workload) {
    SpiffeId id{};
    REQUIRE(parse_cstr("spiffe://cluster.local/ns/payments/sa/checkout", id));
    CHECK_EQ(id.trust_domain_len, 13);
    CHECK_EQ(strcmp(id.trust_domain, "cluster.local"), 0);
    CHECK_EQ(id.path_len, 24);
    CHECK_EQ(strcmp(id.path, "/ns/payments/sa/checkout"), 0);
    CHECK(id.is_k8s_workload);
    CHECK_EQ(id.k8s_namespace_len, 8);
    CHECK_EQ(strcmp(id.k8s_namespace, "payments"), 0);
    CHECK_EQ(id.k8s_service_account_len, 8);
    CHECK_EQ(strcmp(id.k8s_service_account, "checkout"), 0);
}

TEST(spiffe, parse_valid_non_k8s_paths) {
    SpiffeId id{};
    REQUIRE(parse_cstr("spiffe://prod.example.org/workload/api-v1", id));
    CHECK_EQ(id.trust_domain_len, 16);
    CHECK_EQ(strcmp(id.trust_domain, "prod.example.org"), 0);
    CHECK_EQ(id.path_len, 16);
    CHECK_EQ(strcmp(id.path, "/workload/api-v1"), 0);
    CHECK_FALSE(id.is_k8s_workload);
    CHECK_EQ(id.k8s_namespace_len, 0);
    CHECK_EQ(id.k8s_service_account_len, 0);

    // Extra 5th segment is valid SPIFFE path, not K8s 4-segment workload.
    REQUIRE(parse_cstr("spiffe://cluster.local/ns/payments/sa/checkout/extra", id));
    CHECK_FALSE(id.is_k8s_workload);
    CHECK_EQ(strcmp(id.path, "/ns/payments/sa/checkout/extra"), 0);

    // Dots inside non-dot segments are allowed by SPIFFE spec.
    REQUIRE(parse_cstr("spiffe://td_1-2.org/v1.2/..hidden/.dot/A_Z-0", id));
    CHECK_FALSE(id.is_k8s_workload);
    CHECK_EQ(strcmp(id.trust_domain, "td_1-2.org"), 0);
}

TEST(spiffe, parse_trust_domain_length_boundary) {
    // 255-byte trust domain must succeed; 256-byte trust domain must fail.
    char uri_255[300]{};
    char uri_256[300]{};
    static constexpr char kScheme[] = "spiffe://";
    const auto kSchemeIdx = checked_index_range<9>::constant<9>();
    for (const auto i : kSchemeIdx) {
        uri_255[i.index()] = kScheme[i.index()];
        uri_256[i.index()] = kScheme[i.index()];
    }

    const auto kTd255 = checked_index_range<255>::constant<255>();
    for (const auto i : kTd255) {
        uri_255[(i + range_constant<9>()).index()] = 'a';
        uri_256[(i + range_constant<9>()).index()] = 'a';
    }
    uri_255[9 + 255] = '/';
    uri_255[9 + 256] = 'w';
    uri_256[9 + 255] = 'a';
    uri_256[9 + 256] = '/';
    uri_256[9 + 257] = 'w';

    SpiffeId id{};
    REQUIRE(parse_spiffe_id(uri_255, 9 + 255 + 2, id));
    CHECK_EQ(id.trust_domain_len, 255);
    CHECK_EQ(id.path_len, 2);

    CHECK_FALSE(parse_spiffe_id(uri_256, 9 + 256 + 2, id));
    CHECK_EQ(id.trust_domain_len, 0);
}

TEST(spiffe, parse_rejects_invalid_spiffe_vectors) {
    static constexpr const char* kInvalid[] = {
        nullptr,
        "",
        "spiffe://",
        "SPIFFE://cluster.local/ns/payments/sa/checkout",
        "Spiffe://cluster.local/ns/payments/sa/checkout",
        "https://cluster.local/ns/payments/sa/checkout",
        "spiffe://Cluster.Local/ns/payments/sa/checkout",
        "spiffe://cluster.local:443/ns/payments/sa/checkout",
        "spiffe://user@cluster.local/ns/payments/sa/checkout",
        "spiffe:///ns/payments/sa/checkout",
        "spiffe://cluster.local",
        "spiffe://cluster.local/",
        "spiffe://cluster.local/ns/payments/sa/checkout/",
        "spiffe://cluster.local/ns//sa/checkout",
        "spiffe://cluster.local//ns/payments/sa/checkout",
        "spiffe://cluster.local/ns/./sa/checkout",
        "spiffe://cluster.local/ns/../sa/checkout",
        "spiffe://cluster.local/.",
        "spiffe://cluster.local/..",
        "spiffe://cluster.local/ns/payments/sa/checkout?foo=bar",
        "spiffe://cluster.local/ns/payments/sa/checkout#frag",
        "spiffe://cluster.local/ns/pay%20ments/sa/checkout",
        "spiffe://cluster.local/ns/pay ments/sa/checkout",
        "spiffe://cluster.local/ns/payments\t/sa/checkout",
        "spiffe://cluster.local/ns/payments\n/sa/checkout",
    };

    const auto cases = checked_index_range<sizeof(kInvalid) / sizeof(kInvalid[0])>::constant<
        sizeof(kInvalid) / sizeof(kInvalid[0])>();
    for (auto i : cases) {
        SpiffeId id{};
        CHECK_FALSE(parse_cstr(kInvalid[i.index()], id));
        CHECK_EQ(id.trust_domain_len, 0);
        CHECK_EQ(id.path_len, 0);
        CHECK_FALSE(id.is_k8s_workload);
    }

    // Embedded NUL byte inside explicit length must be rejected.
    static constexpr char kEmbeddedNul[] = "spiffe://cluster.local/ns/pay\0ments/sa/checkout";
    SpiffeId id{};
    CHECK_FALSE(parse_spiffe_id(kEmbeddedNul, sizeof(kEmbeddedNul) - 1, id));
    CHECK_FALSE(parse_spiffe_id("spiffe://cluster.local/a", 0, id));
    CHECK_FALSE(parse_spiffe_id("spiffe://cluster.local/a", -5, id));
}

TEST(spiffe, x509_direct_extraction_and_fail_closed) {
    MtlsFixture fx;
    REQUIRE(fx.init());

    SpiffeId id{};
    CHECK_FALSE(extract_x509_spiffe_id(nullptr, id));
    CHECK_FALSE(extract_verified_peer_spiffe_id(nullptr, id));

    // Valid X.509-SVID with 1 SPIFFE URI SAN (+ an unrelated DNS SAN).
    X509* valid_cert = make_leaf_cert(
        fx.ca_cert,
        fx.ca_key,
        fx.client_key,
        10,
        "client-valid",
        "clientAuth",
        "DNS:checkout.payments.svc,URI:spiffe://cluster.local/ns/payments/sa/checkout");
    REQUIRE(valid_cert != nullptr);
    CHECK(extract_x509_spiffe_id(valid_cert, id));
    CHECK_EQ(strcmp(id.trust_domain, "cluster.local"), 0);
    CHECK_EQ(strcmp(id.k8s_namespace, "payments"), 0);
    CHECK_EQ(strcmp(id.k8s_service_account, "checkout"), 0);
    X509_free(valid_cert);

    // Non-SPIFFE URI SAN fails closed.
    X509* bad_uri_cert = make_leaf_cert(fx.ca_cert,
                                        fx.ca_key,
                                        fx.client_key,
                                        11,
                                        "client-bad-uri",
                                        "clientAuth",
                                        "URI:https://cluster.local/ns/payments/sa/checkout");
    REQUIRE(bad_uri_cert != nullptr);
    CHECK_FALSE(extract_x509_spiffe_id(bad_uri_cert, id));
    X509_free(bad_uri_cert);

    // Cert with embedded NUL byte in URI SAN fails closed.
    X509* nul_cert = make_leaf_cert(
        fx.ca_cert, fx.ca_key, fx.client_key, 12, "client-nul", "clientAuth", nullptr);
    REQUIRE(nul_cert != nullptr);
    GENERAL_NAMES* gens = GENERAL_NAMES_new();
    GENERAL_NAME* gen = GENERAL_NAME_new();
    ASN1_IA5STRING* ia5 = ASN1_IA5STRING_new();
    static constexpr char kNulUri[] = "spiffe://cluster.local/ns/a\0b/sa/c";
    REQUIRE(gens != nullptr && gen != nullptr && ia5 != nullptr);
    REQUIRE(ASN1_STRING_set(ia5, kNulUri, sizeof(kNulUri) - 1) == 1);
    gen->type = GEN_URI;
    gen->d.uniformResourceIdentifier = ia5;
    REQUIRE(sk_GENERAL_NAME_push(gens, gen) != 0);
    REQUIRE(X509_add1_ext_i2d(nul_cert, NID_subject_alt_name, gens, 0, 0) == 1);
    CHECK_FALSE(extract_x509_spiffe_id(nul_cert, id));
    GENERAL_NAMES_free(gens);
    X509_free(nul_cert);
}

TEST(spiffe, mtls_handshake_verified_peer_extraction) {
    MtlsFixture fx;
    REQUIRE(fx.init());

    // 1. Valid CA-signed client X.509-SVID with 1 SPIFFE URI SAN -> succeeds!
    X509* valid_client = make_leaf_cert(fx.ca_cert,
                                        fx.ca_key,
                                        fx.client_key,
                                        100,
                                        "checkout-svid",
                                        "clientAuth",
                                        "URI:spiffe://cluster.local/ns/payments/sa/checkout");
    REQUIRE(valid_client != nullptr);
    SpiffeId id{};
    bool handshake_ok = false;
    const bool extracted = fx.run_handshake_and_extract(
        valid_client, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, id, &handshake_ok);
    REQUIRE(handshake_ok);
    CHECK(extracted);
    CHECK_EQ(strcmp(id.trust_domain, "cluster.local"), 0);
    CHECK_EQ(strcmp(id.path, "/ns/payments/sa/checkout"), 0);
    CHECK(id.is_k8s_workload);
    CHECK_EQ(strcmp(id.k8s_namespace, "payments"), 0);
    CHECK_EQ(strcmp(id.k8s_service_account, "checkout"), 0);

    // 2. Server without SSL_VERIFY_FAIL_IF_NO_PEER_CERT -> fails closed!
    id = {};
    handshake_ok = false;
    CHECK_FALSE(fx.run_handshake_and_extract(valid_client, SSL_VERIFY_PEER, id, &handshake_ok));
    REQUIRE(handshake_ok);
    CHECK_EQ(id.trust_domain_len, 0);
    X509_free(valid_client);

    // 3. Client cert with 0 URI SANs -> fails closed!
    X509* zero_uri_client = make_leaf_cert(fx.ca_cert,
                                           fx.ca_key,
                                           fx.client_key,
                                           101,
                                           "no-uri-client",
                                           "clientAuth",
                                           "DNS:checkout.payments.svc.cluster.local");
    REQUIRE(zero_uri_client != nullptr);
    id = {};
    handshake_ok = false;
    CHECK_FALSE(fx.run_handshake_and_extract(
        zero_uri_client, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, id, &handshake_ok));
    REQUIRE(handshake_ok);
    CHECK_EQ(id.trust_domain_len, 0);
    X509_free(zero_uri_client);

    // 4. Client cert with 2 URI SANs -> fails closed (SPIFFE X.509-SVID violation)!
    X509* two_uri_client = make_leaf_cert(fx.ca_cert,
                                          fx.ca_key,
                                          fx.client_key,
                                          102,
                                          "two-uri-client",
                                          "clientAuth",
                                          "URI:spiffe://cluster.local/ns/payments/sa/checkout,"
                                          "URI:spiffe://cluster.local/ns/payments/sa/other");
    REQUIRE(two_uri_client != nullptr);
    id = {};
    handshake_ok = false;
    CHECK_FALSE(fx.run_handshake_and_extract(
        two_uri_client, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, id, &handshake_ok));
    REQUIRE(handshake_ok);
    CHECK_EQ(id.trust_domain_len, 0);
    X509_free(two_uri_client);
}

TEST(spiffe, authz_policy_matcher) {
    SpiffeId k8s_id{};
    REQUIRE(parse_cstr("spiffe://cluster.local/ns/payments/sa/checkout", k8s_id));

    SpiffeId non_k8s_id{};
    REQUIRE(parse_cstr("spiffe://cluster.local/workload/api-v1", non_k8s_id));

    // Exact K8s match.
    SpiffeAuthzRule exact_k8s{};
    exact_k8s.trust_domain = "cluster.local";
    exact_k8s.trust_domain_len = 13;
    exact_k8s.k8s_namespace = "payments";
    exact_k8s.k8s_namespace_len = 8;
    exact_k8s.k8s_service_account = "checkout";
    exact_k8s.k8s_service_account_len = 8;
    CHECK(spiffe_authz_matches(k8s_id, exact_k8s));
    CHECK_FALSE(spiffe_authz_matches(non_k8s_id, exact_k8s));

    // Namespace wildcard.
    SpiffeAuthzRule ns_wild = exact_k8s;
    ns_wild.k8s_namespace = "*";
    ns_wild.k8s_namespace_len = 1;
    CHECK(spiffe_authz_matches(k8s_id, ns_wild));
    CHECK_FALSE(spiffe_authz_matches(non_k8s_id, ns_wild));

    // Service-account wildcard.
    SpiffeAuthzRule sa_wild = exact_k8s;
    sa_wild.k8s_service_account = "*";
    sa_wild.k8s_service_account_len = 1;
    CHECK(spiffe_authz_matches(k8s_id, sa_wild));
    CHECK_FALSE(spiffe_authz_matches(non_k8s_id, sa_wild));

    // Exact full path match.
    SpiffeAuthzRule exact_path{};
    exact_path.trust_domain = "cluster.local";
    exact_path.trust_domain_len = 13;
    exact_path.path = "/workload/api-v1";
    exact_path.path_len = 16;
    CHECK(spiffe_authz_matches(non_k8s_id, exact_path));
    CHECK_FALSE(spiffe_authz_matches(k8s_id, exact_path));

    // Cross-trust-domain denied even with wildcards.
    SpiffeAuthzRule other_td = ns_wild;
    other_td.trust_domain = "other.local";
    other_td.trust_domain_len = 11;
    other_td.k8s_service_account = "*";
    other_td.k8s_service_account_len = 1;
    CHECK_FALSE(spiffe_authz_matches(k8s_id, other_td));

    // Wildcard trust domain denied.
    SpiffeAuthzRule wild_td = ns_wild;
    wild_td.trust_domain = "*";
    wild_td.trust_domain_len = 1;
    CHECK_FALSE(spiffe_authz_matches(k8s_id, wild_td));

    // Invalid empty rule fails closed.
    SpiffeAuthzRule empty_rule{};
    CHECK_FALSE(spiffe_authz_matches(k8s_id, empty_rule));

    // Conflicting path + K8s selectors fail closed.
    SpiffeAuthzRule conflict = exact_k8s;
    conflict.path = "/ns/payments/sa/checkout";
    conflict.path_len = 24;
    CHECK_FALSE(spiffe_authz_matches(k8s_id, conflict));

    // Partial wildcard fails closed.
    SpiffeAuthzRule partial_wild = exact_k8s;
    partial_wild.k8s_namespace = "pay*";
    partial_wild.k8s_namespace_len = 4;
    CHECK_FALSE(spiffe_authz_matches(k8s_id, partial_wild));

    // Empty/uninitialized SpiffeId fails closed.
    SpiffeId empty_id{};
    CHECK_FALSE(spiffe_authz_matches(empty_id, exact_k8s));
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
