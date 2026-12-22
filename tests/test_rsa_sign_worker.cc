#include "rs256_reissue_fixtures.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/jwt_rs256.h"
#include "rut/runtime/jwt_rs256_issue.h"
#include "rut/runtime/jwt_sign_config.h"
#include "rut/runtime/jwt_sign_gateway.h"
#include "rut/runtime/password_gateway.h"
#include "rut/runtime/public_key.h"
#include "rut/runtime/rs256_policy.h"
#include "rut/runtime/rsa_sign_worker.h"
#include "test.h"

#include <fcntl.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

using namespace rut;
namespace {
struct Fixture {
    char path[64] = "/tmp/rut-rsa-sign-XXXXXX";
    bool ready = false;
    Fixture() {
        int out = mkstemp(path);
        int in = open(RUT_TESTDATA_DIR "/localhost_key.pem", O_RDONLY);
        char bytes[4096];
        ssize_t count = in >= 0 ? read(in, bytes, sizeof(bytes)) : -1;
        range_int<1, 4097> size;
        ready = out >= 0 && size.try_set(count) && write(out, bytes, size.to_u64()) == count;
        if (out >= 0) close(out);
        if (in >= 0) close(in);
    }
    ~Fixture() { unlink(path); }
};
RsaSignStatus await(RsaSignWorker& worker, RsaSignTask task, u8* result, i64& length) {
    for (int i = 0; i < 5000; ++i) {
        const auto status = worker.poll(task, result, RsaSignWorker::kMaxSignatureBytes, &length);
        if (status != RsaSignStatus::Pending) return status;
        const timespec pause{0, 1000000};
        nanosleep(&pause, nullptr);
    }
    return RsaSignStatus::Pending;
}
bool verify(Str message, const u8* signature, i64 length) {
    FILE* file = fopen(RUT_TESTDATA_DIR "/localhost_cert.pem", "r");
    X509* certificate = file ? PEM_read_X509(file, nullptr, nullptr, nullptr) : nullptr;
    if (file) fclose(file);
    EVP_PKEY* key = certificate ? X509_get_pubkey(certificate) : nullptr;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    range_int<1, RsaSignWorker::kMaxMessageBytes + 1> size;
    range_int<1, RsaSignWorker::kMaxSignatureBytes + 1> signature_size;
    const bool valid = signature_size.try_set(length) && size.try_set(message.len.value()) && key &&
                       context &&
                       EVP_DigestVerifyInit(context, nullptr, EVP_sha256(), nullptr, key) == 1 &&
                       EVP_DigestVerifyUpdate(context, message.ptr, size.to_u64()) == 1 &&
                       EVP_DigestVerifyFinal(context, signature, signature_size.to_u64()) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    X509_free(certificate);
    return valid;
}
}  // namespace

TEST(rsa_sign_worker, verifies_and_consumes) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(worker.start(fixture.path));
    CHECK(!worker.submit({"x", RsaSignWorker::kMaxMessageBytes + 1}).owner);
    auto task = worker.submit(lit_str("hello"));
    REQUIRE(task.owner);
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    i64 length = 9;
    CHECK(worker.poll(task, signature, 1, &length) == RsaSignStatus::Invalid);
    CHECK_EQ(length, 0u);
    CHECK(await(worker, task, signature, length) == RsaSignStatus::Signed);
    CHECK_EQ(length, 256u);
    CHECK(verify(lit_str("hello"), signature, length));
    CHECK(!verify(lit_str("other"), signature, length));
    CHECK(worker.poll(task, signature, sizeof(signature), &length) == RsaSignStatus::Invalid);
    CHECK_EQ(length, 0u);
    worker.stop();
}

TEST(rsa_sign_worker, reject_ec_signing_keys) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    const int curves[] = {NID_X9_62_prime256v1, NID_secp384r1};
    for (const int curve : curves) {
        EC_KEY* ec = EC_KEY_new_by_curve_name(curve);
        REQUIRE(ec && EC_KEY_generate_key(ec) == 1);
        EVP_PKEY* key = EVP_PKEY_new();
        REQUIRE(key && EVP_PKEY_assign_EC_KEY(key, ec) == 1);
        FILE* file = fopen(fixture.path, "w");
        const bool written =
            file && PEM_write_PrivateKey(file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
        EVP_PKEY_free(key);
        REQUIRE(file);
        REQUIRE(fclose(file) == 0);
        REQUIRE(written);
        RsaSigningKey signer;
        CHECK(!signer.load(fixture.path));
    }
}

TEST(rsa_sign_worker, admission_cancel_and_key_permissions) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(chmod(fixture.path, 0644) == 0);
    CHECK(!worker.start(fixture.path));
    REQUIRE(chmod(fixture.path, 0600) == 0);
    char link_path[80];
    REQUIRE(snprintf(link_path, sizeof(link_path), "%s.link", fixture.path) > 0);
    REQUIRE(symlink(fixture.path, link_path) == 0);
    CHECK(!worker.start(link_path));
    REQUIRE(unlink(link_path) == 0);
    REQUIRE(worker.start(fixture.path));
    RsaSignTask tasks[RsaSignWorker::kCapacity];
    for (i64 i = 0; i < RsaSignWorker::kCapacity; ++i) {
        tasks[i] = worker.submit(lit_str("message"));
        REQUIRE(tasks[i].owner);
    }
    CHECK(!worker.submit(lit_str("overflow")).owner);
    CHECK(!worker.submit({}).owner);
    for (auto task : tasks) CHECK(worker.cancel(task));
    RsaSignTask next;
    for (int i = 0; i < 5000 && !next.owner; ++i) {
        next = worker.submit(lit_str("recovered"));
        const timespec pause{0, 1000000};
        if (!next.owner) nanosleep(&pause, nullptr);
    }
    REQUIRE(next.owner);
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    i64 length = 0;
    CHECK(await(worker, next, signature, length) == RsaSignStatus::Signed);
    CHECK(verify(lit_str("recovered"), signature, length));
    worker.stop();
    CHECK(!worker.cancel(tasks[0]));
    REQUIRE(worker.start(fixture.path));
    CHECK(!worker.cancel(tasks[0]));
    worker.stop();
}
int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(jwt_rs256_issue, fixed_profile_and_deadlines) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(worker.start(fixture.path));
    JwtRs256IssuePolicy policy{
        lit_str("issuer"), lit_str("gateway"), lit_str("key-1"), lit_str("read write"), 60};
    JwtRs256IssueRequest request;
    char token[JwtRs256IssueRequest::kMaxTokenBytes];
    i64 length = 0;
    REQUIRE(request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 1000));
    JwtRs256IssueStatus status = JwtRs256IssueStatus::Pending;
    for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
        status = request.poll(1700000000, 100, token, sizeof(token), &length);
        if (status == JwtRs256IssueStatus::Pending) {
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    FILE* file = fopen(RUT_TESTDATA_DIR "/localhost_cert.pem", "r");
    REQUIRE(file);
    X509* cert = PEM_read_X509(file, nullptr, nullptr, nullptr);
    fclose(file);
    REQUIRE(cert);
    EVP_PKEY* key = X509_get_pubkey(cert);
    REQUIRE(key);
    const RSA* rsa = EVP_PKEY_get0_RSA(key);
    REQUIRE(rsa);
    const BIGNUM* modulus = nullptr;
    RSA_get0_key(rsa, &modulus, nullptr, nullptr);
    REQUIRE(modulus);
    u8 raw_modulus[512];
    const size_t modulus_len = BN_num_bytes(modulus);
    REQUIRE(modulus_len > 0 && modulus_len <= 512);
    REQUIRE(BN_bn2bin(modulus, raw_modulus) == modulus_len);
    u8 encoded_modulus[700];
    size_t encoded_len = EVP_EncodeBlock(encoded_modulus, raw_modulus, modulus_len);
    REQUIRE(encoded_len > 0);
    while (encoded_len > 0 && encoded_modulus[encoded_len - 1] == '=') --encoded_len;
    for (size_t i = 0; i < encoded_len; ++i) {
        if (encoded_modulus[i] == '+') encoded_modulus[i] = '-';
        if (encoded_modulus[i] == '/') encoded_modulus[i] = '_';
    }
    encoded_modulus[encoded_len] = 0;
    char jwks[1024];
    int jwks_len = snprintf(jwks,
                            sizeof(jwks),
                            "{\"keys\":[{\"kid\":\"key-1\",\"kty\":\"RSA\",\"alg\":\"RS256\",\"n\":"
                            "\"%s\",\"e\":\"AQAB\"}]}",
                            encoded_modulus);
    REQUIRE(jwks_len > 0 && jwks_len < range_constant<sizeof(jwks)>().value());
    char policy_text[1600], no_type_text[1600], revoked_text[1600], external_text[1600];
    int policy_len = snprintf(policy_text,
                              sizeof(policy_text),
                              "{\"issuer\":\"issuer\",\"audience\":\"gateway\",\"requiredType\":"
                              "\"JWT\",\"kids\":[\"key-1\"],\"jwks\":%s}",
                              jwks);
    int no_type_len = snprintf(
        no_type_text,
        sizeof(no_type_text),
        "{\"issuer\":\"issuer\",\"audience\":\"gateway\",\"kids\":[\"key-1\"],\"jwks\":%s}",
        jwks);
    int revoked_len =
        snprintf(revoked_text,
                 sizeof(revoked_text),
                 "{\"issuer\":\"issuer\",\"audience\":\"gateway\",\"requiredType\":\"JWT\","
                 "\"issuedAfter\":1700000000,\"kids\":[\"key-1\"],\"jwks\":%s}",
                 jwks);
    REQUIRE(policy_len > 0 && policy_len < range_constant<sizeof(policy_text)>().value());
    REQUIRE(no_type_len > 0 && no_type_len < range_constant<sizeof(no_type_text)>().value());
    REQUIRE(revoked_len > 0 && revoked_len < range_constant<sizeof(revoked_text)>().value());
    int external_len =
        snprintf(external_text,
                 sizeof(external_text),
                 "{\"issuer\":\"issuer\",\"audience\":\"gateway\",\"requiredType\":\"JWT\","
                 "\"kids\":[\"current\"],\"jwks\":{\"keys\":[{\"kid\":\"current\",\"kty\":\"RSA\","
                 "\"alg\":\"RS256\",\"n\":\"%s\",\"e\":\"AQAB\"}]}}",
                 kReissueModulus);
    REQUIRE(external_len > 0 && external_len < range_constant<sizeof(external_text)>().value());
    Str configurations[] = {{policy_text, policy_len},
                            {no_type_text, no_type_len},
                            {revoked_text, revoked_len},
                            {external_text, external_len}};
    Rs256Policies source_policies;
    REQUIRE(source_policies.load(configurations, 4));
    REQUIRE(source_policies.activate(0));
    u8 der[8192];
    u8* cursor = der;
    int der_len = i2d_PUBKEY(key, &cursor);
    EVP_PKEY_free(key);
    X509_free(cert);
    REQUIRE(der_len > 0);
    RsaPublicKey public_key;
    REQUIRE(public_key.load({reinterpret_cast<const char*>(der), der_len}));
    RsaSha256Verifier verifier;
    REQUIRE(verifier.init(public_key));
    json::Document document;
    char payload[8192];
    i64 payload_len = 0;
    REQUIRE(jwt_rs256_validate(verifier,
                               document,
                               {token, length},
                               policy.issuer,
                               policy.audience,
                               1700000001,
                               payload,
                               sizeof(payload),
                               &payload_len));
    CHECK(jwt_has_all_scopes(document, {payload, payload_len}, policy.scope));
    CHECK(!jwt_rs256_validate(verifier,
                              document,
                              {token, length},
                              policy.issuer,
                              policy.audience,
                              1700000060,
                              payload,
                              sizeof(payload),
                              &payload_len));
    JwtRs256IssuePolicy target{
        lit_str("target"), lit_str("service"), lit_str("key-1"), lit_str("read"), 300};
    JwtRs256IssueRequest resign;
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[1],
                               target,
                               1700000010,
                               200,
                               1000));
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[2],
                               target,
                               1700000010,
                               200,
                               1000));
    const char original = token[length - 1];
    token[length - 1] = original == 'A' ? 'B' : 'A';
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[0],
                               target,
                               1700000010,
                               200,
                               1000));
    token[length - 1] = original;
    target.scope = lit_str("admin");
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[0],
                               target,
                               1700000010,
                               200,
                               1000));
    target.scope = lit_str("read");
    target.ttl_seconds = 90000;
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[0],
                               target,
                               1700000010,
                               200,
                               1000));
    target.ttl_seconds = 300;
    REQUIRE(resign.begin_resign(worker,
                                source_policies,
                                0,
                                {token, length},
                                configurations[0],
                                target,
                                1700000010,
                                200,
                                1000));
    char target_token[JwtRs256IssueRequest::kMaxTokenBytes];
    i64 target_length = 0;
    status = JwtRs256IssueStatus::Pending;
    for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
        status = resign.poll(1700000010, 200, target_token, sizeof(target_token), &target_length);
        if (status == JwtRs256IssueStatus::Pending) {
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    REQUIRE(jwt_rs256_validate(verifier,
                               document,
                               {target_token, target_length},
                               target.issuer,
                               target.audience,
                               1700000059,
                               payload,
                               sizeof(payload),
                               &payload_len));
    CHECK(jwt_has_all_scopes(document, {payload, payload_len}, target.scope));
    CHECK(!jwt_has_scope(document, {payload, payload_len}, lit_str("write")));
    CHECK(!jwt_rs256_validate(verifier,
                              document,
                              {target_token, target_length},
                              target.issuer,
                              target.audience,
                              1700000060,
                              payload,
                              sizeof(payload),
                              &payload_len));
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               {token, length},
                               configurations[0],
                               target,
                               1700000060,
                               200,
                               1000));
    CHECK(!resign.begin_resign(worker,
                               source_policies,
                               0,
                               lit_str(kReissueBoundSource),
                               configurations[3],
                               target,
                               1700000010,
                               200,
                               1000));
    REQUIRE(resign.begin_resign(worker,
                                source_policies,
                                0,
                                lit_str(kReissueSource),
                                configurations[3],
                                target,
                                1700000010,
                                200,
                                1000));
    status = JwtRs256IssueStatus::Pending;
    for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
        status = resign.poll(1700000010, 200, target_token, sizeof(target_token), &target_length);
        if (status == JwtRs256IssueStatus::Pending) {
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    REQUIRE(jwt_rs256_validate(verifier,
                               document,
                               {target_token, target_length},
                               target.issuer,
                               target.audience,
                               1700000010,
                               payload,
                               sizeof(payload),
                               &payload_len));
    bool found_id = false;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer key_name{document.scratch};
        REQUIRE(document.string(document.nodes[node].key, key_name));
        if (!Str{document.scratch, key_name.len}.eq(lit_str("jti"))) continue;
        json::Writer id{document.other};
        REQUIRE(document.string(node, id));
        CHECK_EQ(id.len, 36);
        CHECK((!Str{document.other, id.len}.eq(lit_str("source-id"))));
        found_id = true;
    }
    CHECK(found_id);
    CHECK(!jwt_rs256_validate(verifier,
                              document,
                              {target_token, target_length},
                              target.issuer,
                              target.audience,
                              1700000060,
                              payload,
                              sizeof(payload),
                              &payload_len));
    REQUIRE(request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 1000));
    CHECK(request.poll(1700000060, 101, token, sizeof(token), &length) ==
          JwtRs256IssueStatus::Failed);
    CHECK_EQ(length, 0u);
    REQUIRE(request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 1000));
    CHECK(request.poll(1700000000, 1100, token, sizeof(token), &length) ==
          JwtRs256IssueStatus::Failed);
    CHECK_EQ(length, 0u);
    policy.scope = lit_str("read  write");
    CHECK(!request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 1000));
}

TEST(jwt_sign_gateway, owns_independent_streams_and_cancels) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    JwtSignGateway gateway;
    REQUIRE(gateway.start(fixture.path, lit_str("key-1")));
    JwtRs256IssuePolicy policy{
        lit_str("issuer"), lit_str("gateway"), lit_str("wrong"), lit_str("read"), 60};
    char output[JwtRs256IssueRequest::kMaxTokenBytes];
    i64 length = 0;
    CHECK(gateway.issue(5,
                        1,
                        policy,
                        lit_str("alice"),
                        1700000000,
                        100,
                        1000,
                        output,
                        sizeof(output),
                        &length) == JwtRs256IssueStatus::Failed);
    policy.kid = lit_str("key-1");
    auto first = gateway.issue(
        5, 1, policy, lit_str("alice"), 1700000000, 100, 1000, output, sizeof(output), &length);
    CHECK(first == JwtRs256IssueStatus::Pending || first == JwtRs256IssueStatus::Issued);
    auto second = gateway.issue(
        5, 2, policy, lit_str("bob"), 1700000000, 100, 1000, output, sizeof(output), &length);
    gateway.cancel(5, 1);
    for (int i = 0; i < 5000 && second == JwtRs256IssueStatus::Pending; ++i) {
        const timespec wait{0, 1000000};
        nanosleep(&wait, nullptr);
        second = gateway.issue(5,
                               2,
                               policy,
                               lit_str("ignored"),
                               1700000000,
                               100,
                               1000,
                               output,
                               sizeof(output),
                               &length);
    }
    CHECK(second == JwtRs256IssueStatus::Issued);
    CHECK(length > 0);
    gateway.cancel(5);
    gateway.stop();
    CHECK(gateway.issue(5,
                        3,
                        policy,
                        lit_str("alice"),
                        1700000000,
                        100,
                        1000,
                        output,
                        sizeof(output),
                        &length) == JwtRs256IssueStatus::Invalid);
}

TEST(rsa_sign_worker, shared_startup_key_survives_owner_release) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSigningKey key;
    REQUIRE(key.load(fixture.path));
    RsaSignWorker first, second;
    REQUIRE(first.start(key));
    REQUIRE(second.start(key));
    key.reset();
    auto one = first.submit(lit_str("first"));
    auto two = second.submit(lit_str("second"));
    u8 signature[RsaSignWorker::kMaxSignatureBytes];
    i64 length = 0;
    REQUIRE(await(first, one, signature, length) == RsaSignStatus::Signed);
    CHECK(verify(lit_str("first"), signature, length));
    REQUIRE(await(second, two, signature, length) == RsaSignStatus::Signed);
    CHECK(verify(lit_str("second"), signature, length));
}

TEST(jwt_sign_config, validates_fixed_policy) {
    JwtSignConfig config;
    CHECK(config.parse(
        lit_str(R"({"issuer":"i","audience":"a","kid":"k","scope":"read write","ttl":60})"),
        false,
        true));
    CHECK(config.policy().issuer.eq(lit_str("i")));
    CHECK(!config.parse(
        lit_str(R"({"issuer":"i","audience":"a","kid":"k","scope":"read","ttl":86401})"),
        false,
        true));
    CHECK(!config.parse(
        lit_str(R"({"issuer":"i","audience":"a","kid":"k","scope":"read","ttl":60})"), true, true));
    CHECK(!config.parse(
        lit_str(R"({"issuer":"i","audience":"a","kid":"bad key","scope":"read","ttl":60})"),
        false,
        true));
}
TEST(jwt_sign_gateway, attaches_to_existing_auth_host) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSigningKey key;
    REQUIRE(key.load(fixture.path));
    PasswordGateway host;
    host.configure_signer(&key, lit_str("key-1"));
    REQUIRE(host.start());
    REQUIRE(host.signing_gateway());
    host.stop();
    CHECK(!host.signing_gateway());
}

TEST(jwt_sign_gateway, publication_rejects_clock_rollback_and_expiry) {
    CHECK(jwt_sign_publication_valid(100, 200, 1000, 2000, 100, 1000));
    CHECK(jwt_sign_publication_valid(100, 200, 1000, 2000, 199, 1999));
    CHECK(!jwt_sign_publication_valid(100, 200, 1000, 2000, 99, 1500));
    CHECK(!jwt_sign_publication_valid(100, 200, 1000, 2000, 150, 999));
    CHECK(!jwt_sign_publication_valid(100, 200, 1000, 2000, 200, 1500));
    CHECK(!jwt_sign_publication_valid(100, 200, 1000, 2000, 150, 2000));
    CHECK(!jwt_sign_publication_valid(100, 200, 1000, 2000, 150, 0));
}

TEST(jwt_sign_gateway, polls_within_short_and_remaining_deadlines) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    RsaSignWorker worker;
    REQUIRE(worker.start(fixture.path));
    JwtRs256IssuePolicy policy{
        lit_str("issuer"), lit_str("gateway"), lit_str("key-1"), lit_str("read"), 60};
    JwtRs256IssueRequest request;
    CHECK_EQ(request.retry_delay_ms(100), 0);
    REQUIRE(request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 5));
    CHECK_EQ(request.retry_delay_ms(99), 0);
    CHECK_EQ(request.retry_delay_ms(100), 1);
    CHECK_EQ(request.retry_delay_ms(103), 1);
    CHECK_EQ(request.retry_delay_ms(104), 1);
    CHECK_EQ(request.retry_delay_ms(105), 0);
    CHECK_EQ(request.retry_delay_ms(106), 0);
    char token[JwtRs256IssueRequest::kMaxTokenBytes];
    i64 length = 0;
    JwtRs256IssueStatus status = JwtRs256IssueStatus::Pending;
    for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
        const u64 sample_ms = i == 0 ? 100 : 101;
        status = request.poll(1700000000, sample_ms, token, sizeof(token), &length);
        if (status == JwtRs256IssueStatus::Pending) {
            CHECK_EQ(request.retry_delay_ms(sample_ms), 1);
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    CHECK(length > 0);
    CHECK_EQ(request.retry_delay_ms(101), 0);

    REQUIRE(request.begin(worker, policy, lit_str("alice"), 1700000000, 100, 1));
    CHECK_EQ(request.retry_delay_ms(100), 1);
    CHECK_EQ(request.retry_delay_ms(101), 0);
    request.cancel();
    CHECK_EQ(request.retry_delay_ms(100), 0);
    worker.stop();

    JwtSignGateway gateway;
    REQUIRE(gateway.start(fixture.path, lit_str("key-1")));
    status = gateway.issue(
        7, 1, policy, lit_str("alice"), 1700000000, 100, 5, token, sizeof(token), &length);
    if (status == JwtRs256IssueStatus::Pending) {
        CHECK_EQ(gateway.last_retry_ms(), 1);
        for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
            status = gateway.issue(7,
                                   1,
                                   policy,
                                   lit_str("ignored"),
                                   1700000000,
                                   101,
                                   5,
                                   token,
                                   sizeof(token),
                                   &length);
            if (status == JwtRs256IssueStatus::Pending) CHECK_EQ(gateway.last_retry_ms(), 1);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    CHECK(length > 0);
    CHECK_EQ(gateway.last_retry_ms(), 0);

    // Near-deadline poll on a longer timeout stays strictly within the remaining budget.
    status = gateway.issue(
        7, 2, policy, lit_str("bob"), 1700000000, 100, 15, token, sizeof(token), &length);
    if (status == JwtRs256IssueStatus::Pending) {
        CHECK_EQ(gateway.last_retry_ms(), 1);
        for (int i = 0; i < 5000 && status == JwtRs256IssueStatus::Pending; ++i) {
            const u64 sample_ms = i == 0 ? 113 : 114;
            const timespec wait{0, 1000000};
            nanosleep(&wait, nullptr);
            status = gateway.issue(7,
                                   2,
                                   policy,
                                   lit_str("ignored"),
                                   1700000000,
                                   sample_ms,
                                   15,
                                   token,
                                   sizeof(token),
                                   &length);
            if (status == JwtRs256IssueStatus::Pending) CHECK_EQ(gateway.last_retry_ms(), 1);
        }
    }
    REQUIRE(status == JwtRs256IssueStatus::Issued);
    CHECK(length > 0);
    CHECK_EQ(gateway.last_retry_ms(), 0);
    gateway.stop();
}

namespace {
[[nodiscard]] bool read_bio_all(BIO* bio, char* out, i64 cap, i64* len) {
    if (!bio || !out || !len || cap <= 0) return false;
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    if (!mem || !mem->data) return false;
    range_int<1, 16385> size;
    if (!size.try_set(mem->length) || size.value() > cap) return false;
    __builtin_memcpy(out, mem->data, size.to_u64());
    *len = size.value();
    return true;
}

[[nodiscard]] RsaCryptoStatus run_rsa_crypto(RsaCryptoWorker& worker,
                                             PasswordGateway::ConnectionId conn_id,
                                             u64 gen,
                                             RsaCryptoOp op,
                                             Str pem,
                                             Str input,
                                             u8* output,
                                             i64 output_cap,
                                             i64* output_len) {
    i64 retry_ms = 0;
    auto status = worker.call(
        true, conn_id, gen, op, pem, input, 1000, output, output_cap, output_len, &retry_ms);
    if (status == RsaCryptoStatus::Pending && retry_ms != 1) return RsaCryptoStatus::Invalid;
    using Polls = range_int<0, 5000>;
    Polls poll;
    for (;;) {
        if (status != RsaCryptoStatus::Pending) return status;
        const timespec pause{0, 1000000};
        nanosleep(&pause, nullptr);
        status = worker.call(false,
                             conn_id,
                             gen,
                             op,
                             {},
                             {},
                             1001 + poll.value(),
                             output,
                             output_cap,
                             output_len,
                             &retry_ms);
        if (!poll.try_set((poll + range_constant<1>()).value())) break;
    }
    return status;
}
}  // namespace

TEST(rsa_crypto_worker, roundtrip_limits_cancel_and_encrypted_pem_rejection) {
    Fixture fixture;
    REQUIRE(fixture.ready);
    FILE* key_file = fopen(fixture.path, "r");
    EVP_PKEY* priv_key =
        key_file ? PEM_read_PrivateKey(key_file, nullptr, nullptr, nullptr) : nullptr;
    if (key_file) fclose(key_file);
    REQUIRE(priv_key != nullptr);

    FILE* cert_file = fopen(RUT_TESTDATA_DIR "/localhost_cert.pem", "r");
    X509* cert = cert_file ? PEM_read_X509(cert_file, nullptr, nullptr, nullptr) : nullptr;
    if (cert_file) fclose(cert_file);
    EVP_PKEY* pub_key = cert ? X509_get_pubkey(cert) : nullptr;
    X509_free(cert);
    REQUIRE(pub_key != nullptr);

    char priv_pem[16384]{};
    i64 priv_pem_len = 0;
    char pub_pem[16384]{};
    i64 pub_pem_len = 0;
    char enc_priv_pem[16384]{};
    i64 enc_priv_pem_len = 0;
    BIO* priv_bio = BIO_new(BIO_s_mem());
    BIO* pub_bio = BIO_new(BIO_s_mem());
    BIO* enc_bio = BIO_new(BIO_s_mem());
    REQUIRE(priv_bio && pub_bio && enc_bio);
    REQUIRE(PEM_write_bio_PrivateKey(priv_bio, priv_key, nullptr, nullptr, 0, nullptr, nullptr) ==
            1);
    REQUIRE(PEM_write_bio_PUBKEY(pub_bio, pub_key) == 1);
    REQUIRE(PEM_write_bio_PrivateKey(
                enc_bio,
                priv_key,
                EVP_aes_256_cbc(),
                const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>("secret-pass")),
                11,
                nullptr,
                nullptr) == 1);
    REQUIRE(read_bio_all(priv_bio, priv_pem, sizeof(priv_pem), &priv_pem_len));
    REQUIRE(read_bio_all(pub_bio, pub_pem, sizeof(pub_pem), &pub_pem_len));
    REQUIRE(read_bio_all(enc_bio, enc_priv_pem, sizeof(enc_priv_pem), &enc_priv_pem_len));
    BIO_free(priv_bio);
    BIO_free(pub_bio);
    BIO_free(enc_bio);
    EVP_PKEY_free(priv_key);
    EVP_PKEY_free(pub_key);

    // Generate a weak 1024-bit RSA key via OpenSSL C API (no system CLI).
    BIGNUM* exp = BN_new();
    RSA* rsa_weak = RSA_new();
    REQUIRE(exp && rsa_weak && BN_set_word(exp, RSA_F4) == 1 &&
            RSA_generate_key_ex(rsa_weak, 1024, exp, nullptr) == 1);
    EVP_PKEY* weak_key = EVP_PKEY_new();
    REQUIRE(weak_key && EVP_PKEY_assign_RSA(weak_key, rsa_weak) == 1);
    BN_free(exp);
    char weak_pub_pem[16384]{};
    i64 weak_pub_len = 0;
    BIO* weak_bio = BIO_new(BIO_s_mem());
    REQUIRE(weak_bio && PEM_write_bio_PUBKEY(weak_bio, weak_key) == 1);
    REQUIRE(read_bio_all(weak_bio, weak_pub_pem, sizeof(weak_pub_pem), &weak_pub_len));
    BIO_free(weak_bio);
    EVP_PKEY_free(weak_key);

    PasswordGateway gateway;
    REQUIRE(gateway.start());
    auto& worker = gateway.rsa_crypto;

    static u8 buf_a[RsaCryptoWorker::kMaxOutputBytes]{};
    static u8 buf_b[RsaCryptoWorker::kMaxOutputBytes]{};
    i64 out_a = 0;
    i64 out_b = 0;

    // 1. RSA-OAEP-256 non-empty and empty round-trip.
    const Str pt_samples[2] = {lit_str("worker-oaep-cek-0123456789abcdef"), lit_str("")};
    range_int<0, 2> pi;
    for (;;) {
        const Str sample = pi.at(pt_samples);
        REQUIRE(run_rsa_crypto(worker,
                               1,
                               1 + pi.value(),
                               RsaCryptoOp::OaepEncrypt,
                               {pub_pem, pub_pem_len},
                               sample,
                               buf_a,
                               RsaCryptoWorker::kMaxOaepOutputBytes,
                               &out_a) == RsaCryptoStatus::Succeeded);
        CHECK_EQ(out_a, 256);
        REQUIRE(run_rsa_crypto(worker,
                               1,
                               10 + pi.value(),
                               RsaCryptoOp::OaepDecrypt,
                               {priv_pem, priv_pem_len},
                               {reinterpret_cast<const char*>(buf_a), out_a},
                               buf_b,
                               RsaCryptoWorker::kMaxOaepOutputBytes,
                               &out_b) == RsaCryptoStatus::Succeeded);
        CHECK_EQ(out_b, sample.len.value());
        if (sample.len.value() > 0) {
            range_int<1, 1024> cmp_len;
            REQUIRE(cmp_len.try_set(sample.len.value()));
            CHECK_EQ(__builtin_memcmp(buf_b, sample.ptr, cmp_len.to_u64()), 0);
        }
        if (!pi.try_set((pi + range_constant<1>()).value())) break;
    }

    // 2. Encrypted private key PEM fails closed without prompting stdin.
    REQUIRE(run_rsa_crypto(worker,
                           1,
                           20,
                           RsaCryptoOp::OaepDecrypt,
                           {enc_priv_pem, enc_priv_pem_len},
                           {reinterpret_cast<const char*>(buf_a), out_a},
                           buf_b,
                           RsaCryptoWorker::kMaxOaepOutputBytes,
                           &out_b) == RsaCryptoStatus::Failed);
    CHECK_EQ(out_b, 0);

    // 3. Weak 1024-bit RSA key rejected for OAEP and JWE.
    REQUIRE(run_rsa_crypto(worker,
                           1,
                           21,
                           RsaCryptoOp::OaepEncrypt,
                           {weak_pub_pem, weak_pub_len},
                           lit_str("weak"),
                           buf_a,
                           RsaCryptoWorker::kMaxOaepOutputBytes,
                           &out_a) == RsaCryptoStatus::Failed);
    REQUIRE(run_rsa_crypto(worker,
                           1,
                           22,
                           RsaCryptoOp::JweEncrypt,
                           {weak_pub_pem, weak_pub_len},
                           lit_str("weak"),
                           buf_a,
                           RsaCryptoWorker::kMaxOutputBytes,
                           &out_a) == RsaCryptoStatus::Failed);

    // 4. JWE A256GCM round-trip (non-empty + empty).
    range_int<0, 2> ji;
    for (;;) {
        const Str sample = ji.at(pt_samples);
        REQUIRE(run_rsa_crypto(worker,
                               2,
                               1 + ji.value(),
                               RsaCryptoOp::JweEncrypt,
                               {pub_pem, pub_pem_len},
                               sample,
                               buf_a,
                               RsaCryptoWorker::kMaxOutputBytes,
                               &out_a) == RsaCryptoStatus::Succeeded);
        REQUIRE(out_a > 0);
        REQUIRE(run_rsa_crypto(worker,
                               2,
                               10 + ji.value(),
                               RsaCryptoOp::JweDecrypt,
                               {priv_pem, priv_pem_len},
                               {reinterpret_cast<const char*>(buf_a), out_a},
                               buf_b,
                               RsaCryptoWorker::kMaxJwePlaintextBytes,
                               &out_b) == RsaCryptoStatus::Succeeded);
        CHECK_EQ(out_b, sample.len.value());
        if (sample.len.value() > 0) {
            range_int<1, 1024> cmp_len;
            REQUIRE(cmp_len.try_set(sample.len.value()));
            CHECK_EQ(__builtin_memcmp(buf_b, sample.ptr, cmp_len.to_u64()), 0);
        }
        if (!ji.try_set((ji + range_constant<1>()).value())) break;
    }

    // 5. Bounded capacity exhaustion and cancel by (connection_id, generation) + connection_id.
    range_int<0, RsaCryptoWorker::kCapacity> si;
    i64 retry_ms = 0;
    for (;;) {
        const auto st = worker.call(true,
                                    10 + si.to<PasswordGateway::ConnectionId>(),
                                    100 + si.value(),
                                    RsaCryptoOp::JweEncrypt,
                                    {pub_pem, pub_pem_len},
                                    lit_str("fill"),
                                    2000,
                                    buf_a,
                                    RsaCryptoWorker::kMaxOutputBytes,
                                    &out_a,
                                    &retry_ms);
        REQUIRE(st == RsaCryptoStatus::Pending);
        if (!si.try_set((si + range_constant<1>()).value())) break;
    }
    CHECK(worker.call(true,
                      99,
                      999,
                      RsaCryptoOp::JweEncrypt,
                      {pub_pem, pub_pem_len},
                      lit_str("overflow"),
                      2000,
                      buf_a,
                      RsaCryptoWorker::kMaxOutputBytes,
                      &out_a,
                      &retry_ms) == RsaCryptoStatus::Failed);
    gateway.cancel_request(10, 100);
    range_int<1, RsaCryptoWorker::kCapacity> ci;
    for (;;) {
        gateway.cancel(10 + ci.to<PasswordGateway::ConnectionId>());
        if (!ci.try_set((ci + range_constant<1>()).value())) break;
    }
    // Wait briefly for canceled running slots to drain, then confirm reuse.
    RsaCryptoStatus recovered = RsaCryptoStatus::Failed;
    range_int<0, 5000> ri;
    for (;;) {
        recovered = worker.call(true,
                                50,
                                500,
                                RsaCryptoOp::OaepEncrypt,
                                {pub_pem, pub_pem_len},
                                lit_str("ok"),
                                3000,
                                buf_a,
                                RsaCryptoWorker::kMaxOaepOutputBytes,
                                &out_a,
                                &retry_ms);
        if (recovered == RsaCryptoStatus::Pending) break;
        const timespec pause{0, 1000000};
        nanosleep(&pause, nullptr);
        if (!ri.try_set((ri + range_constant<1>()).value())) break;
    }
    REQUIRE(recovered == RsaCryptoStatus::Pending);
    gateway.cancel_request(50, 500);
    gateway.stop();
}
