#include "crypto_rsa_math_internal.h"
#include "rut/common/checked_step_c.h"
#include "rut/runtime/crypto_c.h"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

_Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1),
               "OpenSSL int must match rut_crypto_size_v1");

/* Copy a validated nonnegative int into rut_crypto_size_v1 without a cast. */
__attribute__((warn_unused_result)) static rut_crypto_size_v1 nonneg_int_to_size(int value) {
    rut_crypto_size_v1 out = 0;
    __builtin_memcpy(&out, &value, sizeof(out));
    return out;
}

/* Copy a validated [0, INT_MAX] rut_crypto_size_v1 into int without a cast. */
__attribute__((warn_unused_result)) static int bounded_size_to_int(rut_crypto_size_v1 value) {
    int out = 0;
    __builtin_memcpy(&out, &value, sizeof(out));
    return out;
}

uint32_t rut_crypto_error_scope_begin_internal(void) {
    return ERR_set_mark() != 0;
}
void rut_crypto_error_scope_end_internal(uint32_t marked) {
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
}

void rut_crypto_rsa_key_free_internal(EVP_PKEY* key) {
    EVP_PKEY_free(key);
}
uint32_t rut_crypto_rsa_key_bits_internal(const EVP_PKEY* key) {
    const int bits = key ? EVP_PKEY_bits(key) : 0;
    return bits > 0 ? nonneg_int_to_size(bits) : 0u;
}

EVP_PKEY* rut_crypto_rsa_load_der_internal(const uint8_t* der, uint32_t length) {
    if (!der || !length || length > 8192) return 0;
    const int64_t der_length = length;
    const uint8_t* cursor = der;
    EVP_PKEY* candidate = d2i_PUBKEY(0, &cursor, der_length);
    if (!candidate) return 0;
    if (cursor != der + der_length || EVP_PKEY_id(candidate) != EVP_PKEY_RSA) goto fail;
    const int bits = EVP_PKEY_bits(candidate);
    if (bits < 2048 || bits > 4096) goto fail;
    const RSA* rsa = EVP_PKEY_get0_RSA(candidate);
    if (!rsa) goto fail;
    const BIGNUM* modulus = 0;
    const BIGNUM* exponent = 0;
    RSA_get0_key(rsa, &modulus, &exponent, 0);
    if (!modulus || !exponent || !BN_is_odd(modulus) || !BN_is_word(exponent, 65537)) goto fail;
    const int64_t canonical_size = i2d_PUBKEY(candidate, 0);
    if (canonical_size <= 0 || canonical_size != der_length) goto fail;
    uint8_t canonical[8192];
    uint8_t* output = canonical;
    if (i2d_PUBKEY(candidate, &output) != canonical_size) goto fail;
    uint32_t identical = 1;
    for (int64_t i = 0; i < der_length; rut_advance_i64(&i))
        if (canonical[i] != der[i]) identical = 0;
    if (!identical) goto fail;
    return candidate;
fail:
    EVP_PKEY_free(candidate);
    return 0;
}

EVP_PKEY* rut_crypto_rsa_from_modulus_internal(const uint8_t* modulus, uint32_t length) {
    if (!modulus || length < 256 || length > 512) return 0;
    RSA* rsa = RSA_new();
    BIGNUM* n = BN_bin2bn(modulus, length, 0);
    BIGNUM* e = BN_new();
    EVP_PKEY* owner = EVP_PKEY_new();
    EVP_PKEY* accepted = 0;
    if (rsa && n && e && owner && BN_set_word(e, 65537) && RSA_set0_key(rsa, n, e, 0)) {
        n = 0;
        e = 0;
        if (EVP_PKEY_set1_RSA(owner, rsa)) {
            uint8_t der[8192];
            const int size = i2d_PUBKEY(owner, 0);
            const int der_capacity = sizeof(der);
            if (size > 0 && size <= der_capacity) {
                const rut_crypto_size_v1 der_length = nonneg_int_to_size(size);
                uint8_t* cursor = der;
                if (i2d_PUBKEY(owner, &cursor) == size)
                    accepted = rut_crypto_rsa_load_der_internal(der, der_length);
            }
        }
    }
    BN_free(n);
    BN_free(e);
    RSA_free(rsa);
    EVP_PKEY_free(owner);
    return accepted;
}

void rut_crypto_rsa_workspace_reset_internal(EVP_PKEY** key,
                                             const BIGNUM** modulus,
                                             const BIGNUM** exponent,
                                             BIGNUM** input,
                                             BIGNUM** output,
                                             BN_CTX** scratch,
                                             BN_MONT_CTX** mont,
                                             uint32_t* bytes) {
    BN_free(*input);
    BN_free(*output);
    BN_CTX_free(*scratch);
    BN_MONT_CTX_free(*mont);
    EVP_PKEY_free(*key);
    *key = 0;
    *modulus = 0;
    *exponent = 0;
    *input = 0;
    *output = 0;
    *scratch = 0;
    *mont = 0;
    *bytes = 0;
}

__attribute__((warn_unused_result)) static rut_crypto_flag_v1 rsa_workspace_fail(
    EVP_PKEY** key,
    const BIGNUM** modulus,
    const BIGNUM** exponent,
    BIGNUM** input,
    BIGNUM** output,
    BN_CTX** scratch,
    BN_MONT_CTX** mont,
    rut_crypto_size_v1* bytes) {
    rut_crypto_rsa_workspace_reset_internal(
        key, modulus, exponent, input, output, scratch, mont, bytes);
    return 0;
}

uint32_t rut_crypto_rsa_workspace_init_internal(EVP_PKEY* source,
                                                EVP_PKEY** key,
                                                const BIGNUM** modulus,
                                                const BIGNUM** exponent,
                                                BIGNUM** input,
                                                BIGNUM** output,
                                                BN_CTX** scratch,
                                                BN_MONT_CTX** mont,
                                                uint32_t* bytes) {
    if (!source || *key || !EVP_PKEY_up_ref(source)) return 0;
    *key = source;
    const RSA* rsa = EVP_PKEY_get0_RSA(source);
    RSA_get0_key(rsa, modulus, exponent, 0);
    *input = BN_new();
    *output = BN_new();
    *scratch = BN_CTX_new();
    *mont = BN_MONT_CTX_new();
    if (!*input || !*output || !*scratch || !*mont || !BN_MONT_CTX_set(*mont, *modulus, *scratch))
        return rsa_workspace_fail(key, modulus, exponent, input, output, scratch, mont, bytes);
    const unsigned int bits_u = BN_num_bits(*modulus);
    if (bits_u < 2048u || bits_u > 4096u)
        return rsa_workspace_fail(key, modulus, exponent, input, output, scratch, mont, bytes);
    const int bits = bounded_size_to_int(bits_u);
    if (bits < 2048 || bits > 4096)
        return rsa_workspace_fail(key, modulus, exponent, input, output, scratch, mont, bytes);
    int workspace_bit, rounded_bits;
    if (SAFECPP_ADD_OVERFLOW(bits, 64, &workspace_bit) ||
        SAFECPP_ADD_OVERFLOW(bits, 7, &rounded_bits) || !BN_set_bit(*input, workspace_bit) ||
        !BN_set_bit(*output, workspace_bit) || !BN_copy(*input, *modulus) ||
        !BN_sub_word(*input, 1) ||
        !BN_mod_exp_mont(*output, *input, *exponent, *modulus, *scratch, *mont))
        return rsa_workspace_fail(key, modulus, exponent, input, output, scratch, mont, bytes);
    BN_zero(*input);
    BN_zero(*output);
    /* The loaded RSA modulus has between 2048 and 4096 bits. */
    *bytes = nonneg_int_to_size(SAFECPP_DIV_CONST(rounded_bits, 8));
    return 1;
}

uint32_t rut_crypto_rsa_verify_internal(const BIGNUM* modulus,
                                        const BIGNUM* exponent,
                                        BIGNUM* input,
                                        BIGNUM* output,
                                        BN_CTX* scratch,
                                        BN_MONT_CTX* mont,
                                        uint32_t bytes,
                                        const uint8_t* message,
                                        uint32_t message_len,
                                        const uint8_t* signature,
                                        uint32_t signature_len) {
    if (!modulus || !exponent || !input || !output || !scratch || !mont || bytes < 256 ||
        bytes > 512 || !signature || signature_len != bytes || (!message && message_len) ||
        message_len > 1024u * 1024u)
        return 0;
    const int signature_size =
        bounded_size_to_int(bytes); /* Validated to be 256 through 512 bytes. */
    if (signature_size < 256 || signature_size > 512) return 0;
    if (!BN_bin2bn(signature, bytes, input) || BN_cmp(input, modulus) >= 0 ||
        !BN_mod_exp_mont(output, input, exponent, modulus, scratch, mont))
        return 0;
    uint8_t actual[512];
    if (BN_bn2binpad(output, actual, signature_size) != signature_size) return 0;
    /* RFC 8017 9.2: compare the complete fixed SHA-256 encoded message. */
    static const uint8_t digest_info[] = {0x30,
                                          0x31,
                                          0x30,
                                          0x0d,
                                          0x06,
                                          0x09,
                                          0x60,
                                          0x86,
                                          0x48,
                                          0x01,
                                          0x65,
                                          0x03,
                                          0x04,
                                          0x02,
                                          0x01,
                                          0x05,
                                          0x00,
                                          0x04,
                                          0x20};
    uint8_t expected[512];
    const int digest_info_size = sizeof(digest_info);
    int hash_offset, digest_info_offset, padding_end;
    if (SAFECPP_SUB_OVERFLOW(signature_size, 32, &hash_offset) ||
        SAFECPP_SUB_OVERFLOW(hash_offset, digest_info_size, &digest_info_offset) ||
        SAFECPP_SUB_OVERFLOW(digest_info_offset, 1, &padding_end) || padding_end < 2)
        return 0;
    expected[0] = 0;
    expected[1] = 1;
    for (int64_t i = 2; i < padding_end; rut_advance_i64(&i)) expected[i] = 0xff;
    expected[padding_end] = 0;
    uint8_t* dst_digest = expected + digest_info_offset;
    for (int64_t i = 0; i < digest_info_size; rut_advance_i64(&i)) dst_digest[i] = digest_info[i];
    uint32_t digest_len = 0;
    if (!rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1,
                              message,
                              message_len,
                              0,
                              0,
                              0,
                              expected + hash_offset,
                              32,
                              &digest_len) ||
        digest_len != 32)
        return 0;
    return rut_crypto_equal_v1(actual, expected, bytes);
}
