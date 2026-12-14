#include "jwe_nested_fixtures.h"
#include "rut/runtime/jwe_gcm.h"
#include "rut/runtime/jwe_nested.h"
#include "rut/runtime/public_key.h"
#include "test.h"

#include <openssl/crypto.h>
#include <stdlib.h>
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
    unsigned char material[32];
    for (i64 i = 0; i < 32; ++i) material[i] = static_cast<unsigned char>(i);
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
                            lit_str(kJwe_wrong_header),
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
    modified[valid.len.value() - 1] = modified[valid.len.value() - 1] == 'A' ? 'B' : 'A';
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
}
int main(int argc, char** argv) {
    if (!CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free)) return 2;
    return rut::test::run_all(argc, argv);
}
