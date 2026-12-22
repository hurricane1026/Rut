#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/event_loop.h"
#include "rut/runtime/live_dns.h"
#include "rut/runtime/tls.h"
#include "test.h"

#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

using namespace rut;

struct FakeLiveDnsLoop : EventLoopCRTP<FakeLiveDnsLoop> {
    u32 shard_id = 0;
    const sockaddr_in* submitted = nullptr;

    bool submit_connect_impl(Connection&, const void* address, u32 length) {
        if (length != sizeof(sockaddr_in)) return false;
        submitted = static_cast<const sockaddr_in*>(address);
        return true;
    }
};

TEST(live_dns_dispatch, destinations_drain_independently) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(2));
    ShardWakeChannel wake0;
    ShardWakeChannel wake1;
    dispatch.attach(0, wake0);
    dispatch.attach(1, wake1);
    RouteConfig config{};
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 3};
    const u32 ips[] = {0x0100007fu};
    REQUIRE(message.snapshot.set(ips, 1, 100));
    REQUIRE(dispatch.publish(message));
    LiveDnsMessage received{};
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
    CHECK(dispatch.has_incoming(1));
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
    CHECK(!dispatch.has_incoming(0));
    CHECK(!dispatch.has_incoming(1));
}

TEST(live_dns_dispatch, full_destination_has_no_partial_publish_and_retries) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(2));
    ShardWakeChannel wake0;
    ShardWakeChannel wake1;
    dispatch.attach(0, wake0);
    dispatch.attach(1, wake1);
    RouteConfig config{};
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 1};
    message.snapshot.count = 1;
    for (u32 i = 0; i < RouteConfig::kMaxUpstreams; ++i) {
        message.snapshot.addresses[0] = static_cast<u32>(i + 1);
        REQUIRE(dispatch.publish(message));
        LiveDnsMessage received{};
        REQUIRE(dispatch.consume(0, received));
    }
    message.snapshot.addresses[0] = 0x0200007fu;
    CHECK(!dispatch.publish(message));
    CHECK(!dispatch.has_incoming(0));
    LiveDnsMessage received{};
    for (u32 i = 0; i < RouteConfig::kMaxUpstreams; ++i) REQUIRE(dispatch.consume(1, received));
    REQUIRE(dispatch.publish(message));
    REQUIRE(dispatch.consume(0, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
    REQUIRE(dispatch.consume(1, received));
    CHECK_EQ(received.snapshot.addresses[0], message.snapshot.addresses[0]);
}

TEST(live_dns_dispatch, last_shard_and_unattached_publish_are_fail_closed) {
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(kMaxShards));
    ShardWakeChannel wakes[kMaxShards];
    for (i64 shard = 0; shard < kMaxShards; ++shard) dispatch.attach(shard, wakes[shard]);
    dispatch.attach(kMaxShards, wakes[0]);
    CHECK_FALSE(dispatch.has_incoming(kMaxShards));

    RouteConfig config{};
    LiveDnsMessage message{LiveDnsConfigToken::from_config(&config), 1};
    const decltype(in_addr::s_addr) ip = 0x0100007fu;
    REQUIRE(message.snapshot.set(&ip, 1, 100));
    REQUIRE(dispatch.publish(message));
    LiveDnsMessage received{};
    REQUIRE(dispatch.consume(kMaxShards - 1, received));
    CHECK_EQ(received.snapshot.addresses[0], ip);
    CHECK_FALSE(dispatch.consume(kMaxShards, received));

    LiveDnsDispatch unattached;
    REQUIRE(unattached.init(1));
    CHECK_FALSE(unattached.publish(message));
    ShardWakeChannel wake;
    unattached.attach(0, wake);
    REQUIRE(unattached.publish(message));
    CHECK(unattached.has_incoming(0));
}

TEST(live_dns_snapshot, canonical_and_owned) {
    LiveDnsSnapshot snapshot{};
    const u32 ips[] = {htonl(0x7f000002), htonl(0x7f000001)};
    REQUIRE(snapshot.set(ips, 2, 1000));
    CHECK_EQ(snapshot.addresses[0], ips[1]);
    CHECK_EQ(snapshot.addresses[1], ips[0]);
    LiveDnsSnapshot copy = snapshot;
    REQUIRE(snapshot.set(ips, 1, 10));
    CHECK_EQ(copy.count, 2u);
    CHECK_EQ(copy.addresses[0], ips[1]);
    const u32 duplicate[] = {ips[0], ips[0]};
    CHECK(!snapshot.set(duplicate, 2, 10));
}

TEST(live_dns_connection, selection_and_pin_survive_refresh) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    ShardWakeChannel wake;
    dispatch.attach(0, wake);
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = htons(8080);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    auto& slot = loop.live_dns_slots[0];
    slot.enabled = true;
    const u32 ips[] = {htonl(0x7f000002), htonl(0x7f000001)};
    REQUIRE(slot.snapshot.set(ips, 2, ~u64{0}));
    Connection connection{};
    connection.request_config.set_borrowed(&config);
    connection.upstream_idx = 0;
    connection.upstream_backend_idx = 0;
    connection.protocol = ConnProtocol::Http11;
    connection.forward_load_balance.policy = LoadBalancePolicy::RoundRobin;
    connection.forward_load_balance.site = 1;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, ips[1]);
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, ips[0]);
    connection.set_live_dns_pinned(true);
    REQUIRE(slot.snapshot.set(ips + 1, 1, 1));
    REQUIRE(loop.submit_connect(connection, nullptr, 0));
    CHECK_EQ(loop.submitted->sin_addr.s_addr, ips[0]);
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    REQUIRE(slot.snapshot.set(ips, 2, ~u64{0}));
    connection.forward_load_balance.site = 0;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.site = kMaxForwardSites + 1;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.site = kMaxForwardSites;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.policy = LoadBalancePolicy::LeastRequests;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    REQUIRE(slot.snapshot.set(ips, 1, ~u64{0}));
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
}

TEST(live_dns_snapshot, eight_address_boundary) {
    LiveDnsSnapshot snapshot{};
    u32 ips[9]{};
    for (u32 i = 0; i < 9; ++i) ips[i] = htonl(0x7f000001 + i);
    REQUIRE(snapshot.set(ips, 8, 42));
    CHECK_EQ(snapshot.count, 8u);
    CHECK(!snapshot.set(ips, 9, 99));
    CHECK(!snapshot.set(ips, 0, 99));
    const decltype(in_addr::s_addr) duplicate[] = {ips[0], ips[0]};
    CHECK(!snapshot.set(duplicate, 2, 99));
    ips[0] = 0;
    CHECK(!snapshot.set(ips, 1, 99));
    CHECK_EQ(snapshot.count, 8u);
    CHECK_EQ(snapshot.stale_until, 42u);
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstreams[0].addrs[0].sin_port = htons(8080);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    loop.live_dns_slots[0].enabled = true;
    snapshot.stale_until = ~u64{0};
    loop.live_dns_slots[0].snapshot = snapshot;
    Connection connection{};
    connection.forward_load_balance.policy = LoadBalancePolicy::RoundRobin;
    connection.forward_load_balance.site = 1;
    for (u32 i = 0; i < 8; ++i) {
        REQUIRE(loop.pin_live_dns(connection, &config, 0));
        CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, snapshot.addresses[i]);
    }
}

TEST(live_dns_connection, hash_matches_static_selector) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = htons(8181);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    auto& slot = loop.live_dns_slots[0];
    slot.enabled = true;
    const decltype(in_addr::s_addr) ips[] = {
        htonl(0x7f000003), htonl(0x7f000001), htonl(0x7f000002)};
    REQUIRE(slot.snapshot.set(ips, 3, ~u64{0}));
    sockaddr_in addresses[3]{};
    const u16 weights[] = {1, 1, 1};
    for (u32 i = 0; i < 3; ++i) {
        addresses[i].sin_family = AF_INET;
        addresses[i].sin_port = htons(8181);
        addresses[i].sin_addr.s_addr = slot.snapshot.addresses[i];
    }
    Connection connection{};
    connection.forward_load_balance.policy = LoadBalancePolicy::ConsistentHash;
    connection.forward_load_balance.site = 1;
    connection.forward_load_balance.hash_status = 1;
    for (u32 i = 0; i < 16; ++i) {
        connection.forward_load_balance.hash_digest[0] = static_cast<u8>(i);
        const u32 expected =
            select_consistent_hash(connection.forward_load_balance, addresses, weights, 3, 7);
        REQUIRE(expected < 3);
        REQUIRE(loop.pin_live_dns(connection, &config, 0));
        CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, addresses[expected].sin_addr.s_addr);
        CHECK_EQ(connection.live_dns_address.sin_port, htons(8181));
    }
    connection.forward_load_balance.hash_status = 400;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
}

TEST(live_dns_connection, explicit_backend_honors_index_and_bounds) {
    FakeLiveDnsLoop loop;
    LiveDnsDispatch dispatch;
    REQUIRE(dispatch.init(1));
    loop.live_dns_dispatch = &dispatch;
    RouteConfig config{};
    config.upstream_count = 1;
    config.upstreams[0].addrs[0].sin_port = htons(8282);
    loop.live_dns_config = PinnedConfigSlot::borrowed(&config);
    auto& slot = loop.live_dns_slots[0];
    slot.enabled = true;
    const decltype(in_addr::s_addr) ips[] = {
        htonl(0x7f000003), htonl(0x7f000001), htonl(0x7f000002)};
    REQUIRE(slot.snapshot.set(ips, 3, ~u64{0}));

    Connection connection{};
    connection.forward_load_balance.policy = LoadBalancePolicy::ExplicitBackend;
    connection.forward_load_balance.site = 1;
    connection.forward_load_balance.hash_status = 1;
    connection.forward_load_balance.backend_index = 2;
    for (range_int<0, 5> step; step.value() < 4;) {
        REQUIRE(loop.pin_live_dns(connection, &config, 0));
        CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, slot.snapshot.addresses[2]);
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    connection.forward_load_balance.backend_index = 0;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, slot.snapshot.addresses[0]);
    connection.forward_load_balance.backend_index = 3;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
    connection.forward_load_balance.backend_index = 0;
    connection.forward_load_balance.hash_status = 503;
    CHECK(!loop.pin_live_dns(connection, &config, 0));

    // Single-address live-DNS snapshot must also bounds-check the explicit index.
    REQUIRE(slot.snapshot.set(ips, 1, ~u64{0}));
    connection.forward_load_balance.hash_status = 1;
    connection.forward_load_balance.backend_index = 0;
    REQUIRE(loop.pin_live_dns(connection, &config, 0));
    CHECK_EQ(connection.live_dns_address.sin_addr.s_addr, slot.snapshot.addresses[0]);
    connection.forward_load_balance.backend_index = 1;
    CHECK(!loop.pin_live_dns(connection, &config, 0));
}

TEST(explicit_backend, honors_health_ejection_and_minimum_healthy_capacity) {
    auto cfg = rut::make_mapped<RouteConfig>();
    REQUIRE(cfg->add_upstream("api", 0x7f000001, 9001));
    REQUIRE(cfg->add_upstream_backend(0, 0x7f000001, 9002));
    *backend_health(0, 0) = {};
    *backend_health(0, 1) = {};

    ForwardLoadBalance spec{};
    spec.site = 1;
    spec.policy = LoadBalancePolicy::ExplicitBackend;
    spec.hash_status = 1;
    spec.backend_index = 1;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, spec, 0, 2, 0, 0), 1u);

    // Actively ejected backend must not be selected explicitly.
    backend_health(0, 1)->active_down = true;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, spec, 0, 2, 0, 0), 2u);

    // Healthy backend 0 is still rejected when upstream falls below minimum_healthy_weight_percent.
    spec.backend_index = 0;
    cfg->upstreams[0].minimum_healthy_weight_percent = 80;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, spec, 0, 2, 0, 0), 2u);

    // Once healthy weight (50%) meets threshold (40%), healthy backend 0 succeeds while ejected 1
    // remains rejected.
    cfg->upstreams[0].minimum_healthy_weight_percent = 40;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, spec, 0, 2, 0, 0), 0u);
    spec.backend_index = 1;
    CHECK_EQ(select_forward_backend(cfg.get(), 0, spec, 0, 2, 0, 0), 2u);

    *backend_health(0, 0) = {};
    *backend_health(0, 1) = {};
}

namespace {

[[nodiscard]] bool make_self_signed_cert_with_san(const char* san_ext_value,
                                                  EVP_PKEY** out_key,
                                                  X509** out_cert) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!kctx) return false;
    const bool key_ok = EVP_PKEY_keygen_init(kctx) == 1 &&
                        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1 &&
                        EVP_PKEY_keygen(kctx, out_key) == 1;
    EVP_PKEY_CTX_free(kctx);
    if (!key_ok || !*out_key) return false;
    *out_cert = X509_new();
    if (!*out_cert) return false;
    X509_set_version(*out_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(*out_cert), 1);
    X509_gmtime_adj(X509_get_notBefore(*out_cert), -60);
    X509_gmtime_adj(X509_get_notAfter(*out_cert), 3600);
    X509_set_pubkey(*out_cert, *out_key);
    X509_NAME* name = X509_get_subject_name(*out_cert);
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("san-test"), -1, -1, 0);
    X509_set_issuer_name(*out_cert, name);
    if (san_ext_value) {
        X509V3_CTX v3ctx;
        X509V3_set_ctx_nodb(&v3ctx);
        X509V3_set_ctx(&v3ctx, *out_cert, *out_cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext =
            X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_subject_alt_name, san_ext_value);
        if (!ext) return false;
        const int added = X509_add_ext(*out_cert, ext, -1);
        X509_EXTENSION_free(ext);
        if (added != 1) return false;
    }
    return X509_sign(*out_cert, *out_key, EVP_sha256()) > 0;
}

}  // namespace

TEST(tls_client_identity, san_capacity_exhaustion_never_publishes_partial_entry) {
    const auto run_mtls_san_capture_case =
        [&](const char* san_ext_value, const char* expected_san, u16 expected_len) {
            EVP_PKEY* key = nullptr;
            X509* cert = nullptr;
            REQUIRE(make_self_signed_cert_with_san(san_ext_value, &key, &cert));

            SSL_CTX* sctx = SSL_CTX_new(TLS_server_method());
            SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
            REQUIRE(sctx != nullptr);
            REQUIRE(cctx != nullptr);
            REQUIRE_EQ(SSL_CTX_use_certificate(sctx, cert), 1);
            REQUIRE_EQ(SSL_CTX_use_PrivateKey(sctx, key), 1);
            REQUIRE_EQ(X509_STORE_add_cert(SSL_CTX_get_cert_store(sctx), cert), 1);
            SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);

            REQUIRE_EQ(SSL_CTX_use_certificate(cctx, cert), 1);
            REQUIRE_EQ(SSL_CTX_use_PrivateKey(cctx, key), 1);
            REQUIRE_EQ(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), cert), 1);

            SSL* server = SSL_new(sctx);
            SSL* client = SSL_new(cctx);
            BIO* s_bio = nullptr;
            BIO* c_bio = nullptr;
            REQUIRE_EQ(BIO_new_bio_pair(&s_bio, 0, &c_bio, 0), 1);
            SSL_set_bio(server, s_bio, s_bio);
            SSL_set_bio(client, c_bio, c_bio);
            SSL_set_accept_state(server);
            SSL_set_connect_state(client);

            for (range_int<0, 65> step; step.value() < 64;) {
                const int cr = SSL_do_handshake(client);
                const int sr = SSL_do_handshake(server);
                if (cr == 1 && sr == 1) break;
                if (!step.try_set((step + range_constant<1>()).value())) break;
            }
            REQUIRE(SSL_is_init_finished(server));

            char subject[256]{};
            char issuer[256]{};
            char san[512]{};
            u16 subject_len = 0;
            u16 issuer_len = 0;
            u16 san_len = 0;
            tls_capture_verified_client_identity(
                server, subject, &subject_len, issuer, &issuer_len, san, &san_len);
            CHECK_EQ(san_len, expected_len);
            if (expected_len > 0) CHECK_EQ(__builtin_memcmp(san, expected_san, expected_len), 0);

            SSL_free(server);
            SSL_free(client);
            SSL_CTX_free(sctx);
            SSL_CTX_free(cctx);
            X509_free(cert);
            EVP_PKEY_free(key);
        };

    // First SAN alone exceeds 512 bytes ("URI:" + 509 chars = 513 bytes) -> must publish empty,
    // never partial "URI:".
    char oversized_only[560]{};
    const char prefix[] = "URI:https://";
    __builtin_memcpy(oversized_only, prefix, sizeof(prefix) - 1);
    __builtin_memset(oversized_only + sizeof(prefix) - 1, 'a', 501);
    run_mtls_san_capture_case(oversized_only, "", 0);

    // First SAN fits ("DNS:a.example" = 13 bytes), second SAN overflows remaining capacity ->
    // must retain only the complete first entry without trailing comma or partial "URI:".
    char mixed[600]{};
    const char mixed_prefix[] = "DNS:a.example,URI:https://";
    __builtin_memcpy(mixed, mixed_prefix, sizeof(mixed_prefix) - 1);
    __builtin_memset(mixed + sizeof(mixed_prefix) - 1, 'b', 501);
    run_mtls_san_capture_case(mixed, "DNS:a.example", 13);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
