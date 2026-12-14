#include "jwe_nested_fixtures.h"
#include "rut/runtime/jwe_gcm.h"
#include "rut/runtime/jwe_nested.h"
#include "rut/runtime/jwe_policy.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/public_key.h"
#include "rut/runtime/route_table.h"
#include "test.h"

#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
using namespace rut;
static bool tracking = false;
static i64 allocations = 0;
static void* counted_malloc(size_t n, const char*, int) {
    if (tracking) ++allocations;
    return malloc(n);
}
static void* counted_realloc(void* p, size_t n, const char*, int) {
    if (tracking) ++allocations;
    return realloc(p, n);
}
static void counted_free(void* p, const char*, int) {
    free(p);
}

TEST(jwe_nested, verified_identity_only_and_rejection_matrix) {
    const Str approved[] = {lit_str("current")};
    Rs256KeySet source;
    REQUIRE(source.load(lit_str(kJweJwks), approved, 1));
    Rs256VerifierSet keys;
    REQUIRE(keys.init(source));
    unsigned char material[32] = {0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                                  16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    JweGcmDecryptor cipher;
    REQUIRE(cipher.init({reinterpret_cast<const char*>(material), sizeof(material)}));
    char output[256];
    i64 length = 0;
    allocations = 0;
    tracking = true;
    REQUIRE(jwe_nested_identity(cipher,
                                keys,
                                lit_str(kJwe_valid),
                                lit_str("issuer"),
                                lit_str("gateway"),
                                100,
                                output,
                                sizeof(output),
                                &length));
    CHECK((Str{output, length}.eq(lit_str("alice"))));
    const Str rejected[] = {lit_str(kJwe_wrong_issuer),
                            lit_str(kJwe_wrong_audience),
                            lit_str(kJwe_expired),
                            lit_str(kJwe_wrong_type),
                            lit_str(kJwe_wrong_inner_alg),
                            lit_str(kJwe_wrong_kid),
                            lit_str(kJwe_wrong_header),
                            lit_str(kJwe_wrong_encryption),
                            lit_str(kJwe_missing_cty),
                            lit_str(kJwe_extra_header),
                            lit_str(kJwe_duplicate_header),
                            lit_str(kJwe_bad_signature)};
    for (Str item : rejected) {
        output[0] = 'X';
        length = 99;
        CHECK(!jwe_nested_identity(cipher,
                                   keys,
                                   item,
                                   lit_str("issuer"),
                                   lit_str("gateway"),
                                   100,
                                   output,
                                   sizeof(output),
                                   &length));
        CHECK_EQ(length, 0);
        CHECK_EQ(output[0], 'X');
    }
    tracking = false;
    CHECK_EQ(allocations, 0);
    // Authenticated input is never released on tag or ciphertext tampering.
    char modified[4096];
    constexpr Str valid = lit_str(kJwe_valid);
    for (i64 i = 0; i < valid.len.value(); ++i) modified[i] = valid.ptr[i];
    modified[valid.len.value() - 22] = modified[valid.len.value() - 22] == 'A' ? 'B' : 'A';
    length = 99;
    output[0] = 'X';
    CHECK(!jwe_nested_identity(cipher,
                               keys,
                               {modified, valid.len},
                               lit_str("issuer"),
                               lit_str("gateway"),
                               100,
                               output,
                               sizeof(output),
                               &length));
    CHECK_EQ(length, 0);
    CHECK_EQ(output[0], 'X');
    // Tamper each authenticated segment, and malformed framing/padding.
    i64 dots[4]{};
    i64 found = 0;
    for (i64 i = 0; i < valid.len.value(); ++i)
        if (valid.ptr[i] == '.' && found < 4) dots[found++] = i;
    REQUIRE(found == 4);
    const i64 positions[] = {0, dots[1] + 1, dots[2] + 1, dots[3] + 1};
    for (i64 position : positions) {
        for (i64 i = 0; i < valid.len.value(); ++i) modified[i] = valid.ptr[i];
        modified[position] = modified[position] == 'A' ? 'B' : 'A';
        output[0] = 'X';
        CHECK(!jwe_nested_identity(cipher,
                                   keys,
                                   {modified, valid.len},
                                   lit_str("issuer"),
                                   lit_str("gateway"),
                                   100,
                                   output,
                                   sizeof(output),
                                   &length));
        CHECK_EQ(length, 0);
        CHECK_EQ(output[0], 'X');
    }
    CHECK(!jwe_nested_identity(cipher,
                               keys,
                               {valid.ptr, valid.len.value() - 1},
                               lit_str("issuer"),
                               lit_str("gateway"),
                               100,
                               output,
                               sizeof(output),
                               &length));
    material[0] ^= 1;
    JweGcmDecryptor wrong;
    REQUIRE(wrong.init({reinterpret_cast<const char*>(material), sizeof(material)}));
    CHECK(!jwe_nested_identity(wrong,
                               keys,
                               valid,
                               lit_str("issuer"),
                               lit_str("gateway"),
                               100,
                               output,
                               sizeof(output),
                               &length));
    CHECK_EQ(length, 0);
}
TEST(jwe_nested, cold_file_load_and_shard_owned_generations) {
    char path[] = "/tmp/rut-jwe-policy-XXXXXX";
    const int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    const unsigned char key[32] = {0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                                   16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    REQUIRE(write(fd, key, sizeof(key)) == sizeof(key));
    REQUIRE(close(fd) == 0);
    char configuration[4096];
    const int count = snprintf(
        configuration,
        sizeof(configuration),
        R"({"keyFile":"%s","signing":{"issuer":"issuer","audience":"gateway","kids":["current"],"jwks":%s,"requiredType":"JWT"}})",
        path,
        kJweJwks);
    REQUIRE(count > 0 &&
            range_int{count}.value() < range_constant<sizeof(configuration)>().value());
    JwePolicy parsed;
    REQUIRE(parsed.parse({configuration, count}));
    JwePolicies policies;
    const Str views[] = {{configuration, count}};
    REQUIRE(policies.load(views, 1));
    REQUIRE(policies.activate(0));
    MappedArray<RouteConfig> configs;
    REQUIRE(configs.init(1).has_value());
    RouteConfig& mixed = configs[0];
    mixed.rs256_configuration_count = 1;  // Independent verifier unavailable.
    mixed.jwe = &policies;
    REQUIRE(mixed.add_jwe_configuration(views[0]));
    CHECK(!mixed.activate_rs256(1));
    // The aggregate result is false but shard 1 can still serve JWE.
    REQUIRE(unlink(path) == 0);
    char subject[64];
    i64 length = 0;
    allocations = 0;
    tracking = true;
    REQUIRE(
        policies.verify(0, views[0], lit_str(kJwe_valid), 100, subject, sizeof(subject), &length));
    CHECK((Str{subject, length}.eq(lit_str("alice"))));
    REQUIRE(
        policies.verify(1, views[0], lit_str(kJwe_valid), 100, subject, sizeof(subject), &length));
    CHECK(
        !policies.verify(2, views[0], lit_str(kJwe_valid), 100, subject, sizeof(subject), &length));
    tracking = false;
    CHECK_EQ(allocations, 0);
    JwePolicies missing;
    CHECK(!missing.load(views, 1));
}
int main(int argc, char** argv) {
    if (!CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free)) return 2;
    return rut::test::run_all(argc, argv);
}
