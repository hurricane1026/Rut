#include "rut/runtime/jwe_gcm.h"
#include "rut/runtime/jwe_key_file.h"
#include "test.h"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <sys/stat.h>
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

// RFC 7516 Appendix A.1 AES-256-GCM component vector. The outer key transport
// in that example is RSA-OAEP; this test exercises only its common GCM step.
TEST(jwe_gcm, rfc7516_authenticated_decryption_and_no_hot_allocations) {
    static const unsigned char key[] = {177, 161, 244, 128, 84,  143, 225, 115, 63, 180, 3,
                                        255, 107, 154, 212, 246, 138, 7,   110, 91, 112, 46,
                                        34,  105, 47,  130, 203, 46,  122, 234, 64, 252};
    static const unsigned char iv[] = {227, 197, 117, 252, 2, 219, 233, 68, 180, 225, 77, 219};
    static const unsigned char cipher[] = {
        229, 236, 166, 241, 53,  191, 115, 196, 174, 43,  73,  109, 39,  122, 233, 96,
        140, 206, 120, 52,  51,  237, 48,  11,  190, 219, 186, 80,  111, 104, 50,  142,
        47,  167, 59,  61,  181, 127, 196, 21,  40,  82,  242, 32,  123, 143, 168, 226,
        73,  216, 176, 144, 138, 247, 106, 60,  16,  205, 160, 109, 64,  63,  192};
    unsigned char tag[] = {
        92, 80, 104, 49, 133, 25, 161, 215, 173, 101, 219, 211, 136, 91, 210, 145};
    constexpr Str aad = lit_str("eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ");
    constexpr Str plain =
        lit_str("The true sign of intelligence is not knowledge but imagination.");
    JweGcmDecryptor decryptor;
    REQUIRE(decryptor.init({reinterpret_cast<const char*>(key), sizeof(key)}));
    char output[256];
    i64 length = -1;
    allocations = 0;
    tracking = true;
    for (i64 i = 0; i < 100; ++i) {
        CHECK(decryptor.decrypt({reinterpret_cast<const char*>(iv), sizeof(iv)},
                                aad,
                                {reinterpret_cast<const char*>(cipher), sizeof(cipher)},
                                {reinterpret_cast<const char*>(tag), sizeof(tag)},
                                output,
                                sizeof(output),
                                &length));
        CHECK((Str{output, length}.eq(plain)));
        tag[0] ^= 1;
        output[0] = 'X';
        CHECK(!decryptor.decrypt({reinterpret_cast<const char*>(iv), sizeof(iv)},
                                 aad,
                                 {reinterpret_cast<const char*>(cipher), sizeof(cipher)},
                                 {reinterpret_cast<const char*>(tag), sizeof(tag)},
                                 output,
                                 sizeof(output),
                                 &length));
        CHECK_EQ(length, 0);
        CHECK_EQ(output[0], 'X');
        tag[0] ^= 1;
    }
    tracking = false;
    CHECK_EQ(allocations, 0);
}
TEST(jwe_gcm, warmed_maximum_size_and_varying_aad_do_not_allocate) {
    unsigned char key[32]{};
    unsigned char iv[12]{};
    unsigned char aad[JweGcmDecryptor::kMaxAad]{};
    unsigned char plain[JweGcmDecryptor::kMaxCiphertext]{};
    unsigned char encrypted[JweGcmDecryptor::kMaxCiphertext + 16]{};
    unsigned char tag[16]{};
    EVP_CIPHER_CTX* encoder = EVP_CIPHER_CTX_new();
    REQUIRE(encoder);
    REQUIRE(EVP_EncryptInit_ex(encoder, EVP_aes_256_gcm(), nullptr, key, iv) == 1);
    int produced = 0;
    REQUIRE(EVP_EncryptUpdate(encoder, nullptr, &produced, aad, sizeof(aad)) == 1);
    REQUIRE(EVP_EncryptUpdate(encoder, encrypted, &produced, plain, sizeof(plain)) == 1);
    REQUIRE(produced == sizeof(plain));
    int final = 0;
    REQUIRE(EVP_EncryptFinal_ex(encoder, encrypted + produced, &final) == 1);
    REQUIRE(final == 0);
    REQUIRE(EVP_CIPHER_CTX_ctrl(encoder, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag) == 1);
    EVP_CIPHER_CTX_free(encoder);
    JweGcmDecryptor decoder;
    REQUIRE(decoder.init({reinterpret_cast<const char*>(key), sizeof(key)}));
    char output[sizeof(plain)];
    i64 length = 0;
    allocations = 0;
    tracking = true;
    REQUIRE(decoder.decrypt({reinterpret_cast<const char*>(iv), sizeof(iv)},
                            {reinterpret_cast<const char*>(aad), sizeof(aad)},
                            {reinterpret_cast<const char*>(encrypted), sizeof(plain)},
                            {reinterpret_cast<const char*>(tag), sizeof(tag)},
                            output,
                            sizeof(output),
                            &length));
    CHECK_EQ(length, sizeof(plain));
    CHECK(__builtin_memcmp(output, plain, sizeof(plain)) == 0);
    tag[0] ^= 1;
    output[0] = 'X';
    CHECK(!decoder.decrypt({reinterpret_cast<const char*>(iv), sizeof(iv)},
                           {reinterpret_cast<const char*>(aad), sizeof(aad)},
                           {reinterpret_cast<const char*>(encrypted), sizeof(plain)},
                           {reinterpret_cast<const char*>(tag), sizeof(tag)},
                           output,
                           sizeof(output),
                           &length));
    CHECK_EQ(length, 0);
    CHECK_EQ(output[0], 'X');
    CHECK(!decoder.decrypt({reinterpret_cast<const char*>(iv), sizeof(iv)},
                           lit_str("short"),
                           {reinterpret_cast<const char*>(encrypted), 1},
                           {reinterpret_cast<const char*>(tag), sizeof(tag)},
                           output,
                           sizeof(output),
                           &length));
    tracking = false;
    CHECK_EQ(allocations, 0);
}
TEST(jwe_gcm, private_file_exact_size_and_permissions) {
    char path[] = "/tmp/rut-jwe-key-XXXXXX";
    const int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    unsigned char data[33]{};
    REQUIRE(write(fd, data, 32) == 32);
    REQUIRE(close(fd) == 0);
    JweKeyFile key;
    REQUIRE(key.load({path, __builtin_strlen(path)}));
    JweGcmDecryptor context;
    REQUIRE(key.activate(context));
    CHECK(!key.load({path, __builtin_strlen(path)}));
    key.reset();
    char link[] = "/tmp/rut-jwe-link-XXXXXX";
    const int link_fd = mkstemp(link);
    REQUIRE(link_fd >= 0);
    REQUIRE(close(link_fd) == 0);
    REQUIRE(unlink(link) == 0);
    REQUIRE(symlink(path, link) == 0);
    CHECK(!key.load({link, __builtin_strlen(link)}));
    REQUIRE(unlink(link) == 0);
    REQUIRE(chmod(path, 0644) == 0);
    CHECK(!key.load({path, __builtin_strlen(path)}));
    REQUIRE(chmod(path, 0600) == 0);
    const int fd2 = open(path, O_WRONLY | O_APPEND);
    REQUIRE(fd2 >= 0);
    REQUIRE(write(fd2, data, 1) == 1);
    REQUIRE(close(fd2) == 0);
    CHECK(!key.load({path, __builtin_strlen(path)}));
    REQUIRE(unlink(path) == 0);
}
int main(int argc, char** argv) {
    if (!CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free)) return 2;
    return rut::test::run_all(argc, argv);
}
