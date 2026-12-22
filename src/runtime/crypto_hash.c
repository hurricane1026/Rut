#include "crypto_hash_internal.h"

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <string.h>

typedef union {
    MD5_CTX md5;
    SHA_CTX sha1;
    SHA256_CTX sha256;
    SHA512_CTX sha512;
} HashContext;

static const rut_crypto_digest_id_v1 kSha384Algorithm = RUT_CRYPTO_SHA384_V1;
static const rut_crypto_digest_id_v1 kSha512Algorithm = RUT_CRYPTO_SHA512_V1;

static uint32_t digest_size(uint32_t algorithm) {
    static const uint8_t sizes[] = {16, 20, 28, 32, 48, 64};
    return algorithm <= kSha512Algorithm ? sizes[algorithm] : 0;
}
static void hash_init(HashContext* ctx, uint32_t algorithm) {
    switch (algorithm) {
        case RUT_CRYPTO_MD5_V1:
            MD5_Init(&ctx->md5);
            break;
        case RUT_CRYPTO_SHA1_V1:
            SHA1_Init(&ctx->sha1);
            break;
        case RUT_CRYPTO_SHA224_V1:
            SHA224_Init(&ctx->sha256);
            break;
        case RUT_CRYPTO_SHA256_V1:
            SHA256_Init(&ctx->sha256);
            break;
        case RUT_CRYPTO_SHA384_V1:
            SHA384_Init(&ctx->sha512);
            break;
        case RUT_CRYPTO_SHA512_V1:
            SHA512_Init(&ctx->sha512);
            break;
        default:
            break;
    }
}
static void hash_update(HashContext* ctx, uint32_t algorithm, const void* data, uint32_t length) {
    if (!length) return;
    switch (algorithm) {
        case RUT_CRYPTO_MD5_V1:
            MD5_Update(&ctx->md5, data, length);
            break;
        case RUT_CRYPTO_SHA1_V1:
            SHA1_Update(&ctx->sha1, data, length);
            break;
        case RUT_CRYPTO_SHA224_V1:
        case RUT_CRYPTO_SHA256_V1:
            SHA256_Update(&ctx->sha256, data, length);
            break;
        case RUT_CRYPTO_SHA384_V1:
        case RUT_CRYPTO_SHA512_V1:
            SHA512_Update(&ctx->sha512, data, length);
            break;
        default:
            break;
    }
}
static void hash_finish(HashContext* ctx, uint32_t algorithm, uint8_t* output) {
    switch (algorithm) {
        case RUT_CRYPTO_MD5_V1:
            MD5_Final(output, &ctx->md5);
            break;
        case RUT_CRYPTO_SHA1_V1:
            SHA1_Final(output, &ctx->sha1);
            break;
        case RUT_CRYPTO_SHA224_V1:
            SHA224_Final(output, &ctx->sha256);
            break;
        case RUT_CRYPTO_SHA256_V1:
            SHA256_Final(output, &ctx->sha256);
            break;
        case RUT_CRYPTO_SHA384_V1:
            SHA384_Final(output, &ctx->sha512);
            break;
        case RUT_CRYPTO_SHA512_V1:
            SHA512_Final(output, &ctx->sha512);
            break;
        default:
            break;
    }
}

/* Internal core: legacy callers enforce their own input and key size limits. */
uint32_t rut_crypto_digest_unbounded_internal(uint32_t algorithm,
                                              const rut_crypto_span_v1* parts,
                                              uint32_t count,
                                              const uint8_t* key,
                                              uint32_t key_len,
                                              uint32_t keyed,
                                              uint8_t* output,
                                              uint32_t capacity,
                                              uint32_t* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    const uint32_t size = digest_size(algorithm);
    if (!size || !output || capacity < size || (!parts && count) || count > 16 ||
        (keyed && !key && key_len))
        return 0;
    for (uint32_t i = 0; i < count; ++i)
        if (!parts[i].data && parts[i].len) return 0;
    HashContext ctx = {0};
    uint8_t result[64] = {0};
    if (!keyed) {
        hash_init(&ctx, algorithm);
        for (uint32_t i = 0; i < count; ++i)
            hash_update(&ctx, algorithm, parts[i].data, parts[i].len);
        hash_finish(&ctx, algorithm, result);
    } else {
        const rut_crypto_size_v1 block_size = algorithm >= kSha384Algorithm ? 128 : 64;
        const int64_t block_bytes = block_size;
        const int64_t key_bytes = key_len;
        uint8_t block[128] = {0};
        uint8_t inner[64] = {0};
        if (key_len > block_size) {
            hash_init(&ctx, algorithm);
            hash_update(&ctx, algorithm, key, key_len);
            hash_finish(&ctx, algorithm, block);
        } else {
            for (int64_t i = 0; i < key_bytes; ++i) block[i] = key[i];
        }
        for (int64_t i = 0; i < block_bytes; ++i) block[i] ^= 0x36;
        hash_init(&ctx, algorithm);
        hash_update(&ctx, algorithm, block, block_size);
        for (uint32_t i = 0; i < count; ++i)
            hash_update(&ctx, algorithm, parts[i].data, parts[i].len);
        hash_finish(&ctx, algorithm, inner);
        for (int64_t i = 0; i < block_bytes; ++i) block[i] ^= 0x36 ^ 0x5c;
        hash_init(&ctx, algorithm);
        hash_update(&ctx, algorithm, block, block_size);
        hash_update(&ctx, algorithm, inner, size);
        hash_finish(&ctx, algorithm, result);
        OPENSSL_cleanse(block, sizeof(block));
        OPENSSL_cleanse(inner, sizeof(inner));
    }
    const int64_t digest_bytes = size;
    for (int64_t i = 0; i < digest_bytes; ++i) output[i] = result[i];
    *output_len = size;
    OPENSSL_cleanse(result, sizeof(result));
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    return 1;
}

rut_crypto_flag_v1 rut_crypto_digest_v1(rut_crypto_digest_id_v1 algorithm,
                                        const uint8_t* data,
                                        rut_crypto_size_v1 data_len,
                                        const uint8_t* key,
                                        rut_crypto_size_v1 key_len,
                                        rut_crypto_flag_v1 keyed,
                                        uint8_t* output,
                                        rut_crypto_size_v1 capacity,
                                        rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (algorithm > kSha512Algorithm || keyed > 1 || data_len > 1024u * 1024u || key_len > 4096 ||
        (!data && data_len) || (!key && key_len))
        return 0;
    const rut_crypto_span_v1 part = {data, data_len};
    return rut_crypto_digest_unbounded_internal(
        algorithm, &part, 1, key, key_len, keyed, output, capacity, output_len);
}

rut_crypto_flag_v1 rut_crypto_digest_parts_v1(rut_crypto_digest_id_v1 algorithm,
                                              const rut_crypto_span_v1* parts,
                                              rut_crypto_size_v1 count,
                                              const uint8_t* key,
                                              rut_crypto_size_v1 key_len,
                                              rut_crypto_flag_v1 keyed,
                                              uint8_t* output,
                                              rut_crypto_size_v1 capacity,
                                              rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (algorithm > kSha512Algorithm || keyed > 1 || count > 16 || (!parts && count) ||
        key_len > 4096 || (!key && key_len))
        return 0;
    int64_t total = 0;
    const int64_t max_total = 1024 * 1024 + 4096;
    for (uint32_t i = 0; i < count; ++i) {
        const int64_t current = total;
        const int64_t part_size = parts[i].len;
        if (!parts[i].data && part_size) return 0;
        if (current < 0 || current > max_total) return 0;
        if (part_size < 0 || part_size > max_total) return 0;
        const int64_t next_total = current + part_size;
        if (next_total > max_total) return 0;
        total = next_total;
    }
    return rut_crypto_digest_unbounded_internal(
        algorithm, parts, count, key, key_len, keyed, output, capacity, output_len);
}

rut_crypto_flag_v1 rut_crypto_hmac_long_key_v1(rut_crypto_digest_id_v1 algorithm,
                                               const uint8_t* data,
                                               rut_crypto_size_v1 data_len,
                                               const uint8_t* key,
                                               rut_crypto_size_v1 key_len,
                                               uint8_t* output,
                                               rut_crypto_size_v1 capacity,
                                               rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (algorithm > kSha512Algorithm || data_len > 1024u * 1024u || key_len > 0x7fffffffu ||
        (!data && data_len) || (!key && key_len))
        return 0;
    const rut_crypto_span_v1 part = {data, data_len};
    return rut_crypto_digest_unbounded_internal(
        algorithm, &part, 1, key, key_len, 1, output, capacity, output_len);
}

static __attribute__((warn_unused_result)) const EVP_AEAD* rut_aes_gcm_aead(
    rut_crypto_size_v1 key_len) {
    if (key_len == 16) return EVP_aead_aes_128_gcm();
    if (key_len == 32) return EVP_aead_aes_256_gcm();
    return NULL;
}

rut_crypto_flag_v1 rut_crypto_aes_gcm_seal_v1(const uint8_t* key,
                                              rut_crypto_size_v1 key_len,
                                              const uint8_t* nonce,
                                              rut_crypto_size_v1 nonce_len,
                                              const uint8_t* plaintext,
                                              rut_crypto_size_v1 plaintext_len,
                                              const uint8_t* aad,
                                              rut_crypto_size_v1 aad_len,
                                              uint8_t* output,
                                              rut_crypto_size_v1 output_cap,
                                              rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    const EVP_AEAD* aead = rut_aes_gcm_aead(key_len);
    if (!aead || !key || !nonce || nonce_len != 12 || !output) return 0;
    if (plaintext_len > 65536 || aad_len > 16384) return 0;
    if ((plaintext_len > 0 && !plaintext) || (aad_len > 0 && !aad)) return 0;
    _Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1), "int must match rut_crypto_size_v1");
    int raw_plain_len = 0;
    __builtin_memcpy(&raw_plain_len, &plaintext_len, sizeof(raw_plain_len));
    const int plain_bytes = raw_plain_len;
    if (plain_bytes < 0 || plain_bytes > 65536) return 0;
    const int needed = plain_bytes + 16;
    if (needed < 16 || needed > 65552) return 0;
    rut_crypto_size_v1 expected_len = 0;
    __builtin_memcpy(&expected_len, &needed, sizeof(expected_len));
    if (output_cap < expected_len) return 0;
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (!EVP_AEAD_CTX_init(&ctx, aead, key, key_len, 16, NULL)) return 0;
    size_t written = 0;
    const int ok = EVP_AEAD_CTX_seal(&ctx,
                                     output,
                                     &written,
                                     output_cap,
                                     nonce,
                                     nonce_len,
                                     plaintext,
                                     plaintext_len,
                                     aad,
                                     aad_len);
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    if (!ok || written != expected_len) {
        OPENSSL_cleanse(output, output_cap);
        return 0;
    }
    *output_len = expected_len;
    return 1;
}

rut_crypto_flag_v1 rut_crypto_aes_gcm_open_v1(const uint8_t* key,
                                              rut_crypto_size_v1 key_len,
                                              const uint8_t* nonce,
                                              rut_crypto_size_v1 nonce_len,
                                              const uint8_t* ciphertext,
                                              rut_crypto_size_v1 ciphertext_len,
                                              const uint8_t* aad,
                                              rut_crypto_size_v1 aad_len,
                                              uint8_t* output,
                                              rut_crypto_size_v1 output_cap,
                                              rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    const EVP_AEAD* aead = rut_aes_gcm_aead(key_len);
    if (!aead || !key || !nonce || nonce_len != 12 || !ciphertext) return 0;
    if (ciphertext_len < 16 || ciphertext_len > 65552 || aad_len > 16384) return 0;
    if (aad_len > 0 && !aad) return 0;
    _Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1), "int must match rut_crypto_size_v1");
    int raw_cipher_len = 0;
    __builtin_memcpy(&raw_cipher_len, &ciphertext_len, sizeof(raw_cipher_len));
    const int cipher_bytes = raw_cipher_len;
    if (cipher_bytes < 16 || cipher_bytes > 65552) return 0;
    const int plain_bytes = cipher_bytes - 16;
    if (plain_bytes < 0 || plain_bytes > 65536) return 0;
    rut_crypto_size_v1 plain_len = 0;
    __builtin_memcpy(&plain_len, &plain_bytes, sizeof(plain_len));
    if (output_cap < plain_len || (plain_len > 0 && !output)) return 0;
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (!EVP_AEAD_CTX_init(&ctx, aead, key, key_len, 16, NULL)) return 0;
    size_t written = 0;
    uint8_t dummy = 0;
    const int ok = EVP_AEAD_CTX_open(&ctx,
                                     plain_len > 0 ? output : &dummy,
                                     &written,
                                     plain_len > 0 ? output_cap : 0,
                                     nonce,
                                     nonce_len,
                                     ciphertext,
                                     ciphertext_len,
                                     aad,
                                     aad_len);
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    if (!ok || written != plain_len) {
        if (output && output_cap > 0) OPENSSL_cleanse(output, output_cap);
        return 0;
    }
    *output_len = plain_len;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_no_password(char* buf __attribute__((unused)),
                                                               int size __attribute__((unused)),
                                                               int rwflag __attribute__((unused)),
                                                               void* userdata
                                                               __attribute__((unused))) {
    return 0;
}

static __attribute__((warn_unused_result)) int rut_add_i64(int64_t a,
                                                           int64_t b,
                                                           int64_t max_val,
                                                           int64_t* out) {
    if (max_val < 0 || max_val > 65536 || a < 0 || b < 0 || a > 65536 || b > 65536) return 0;
    const int64_t result = a + b;
    if (result > max_val) return 0;
    *out = result;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_sub_i64(int64_t a,
                                                           int64_t b,
                                                           int64_t max_val,
                                                           int64_t* out) {
    if (max_val < 0 || a < 0 || b < 0 || b > a) return 0;
    const int64_t result = a - b;
    if (result > max_val) return 0;
    *out = result;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_mul_i64(int64_t a,
                                                           int64_t b,
                                                           int64_t max_val,
                                                           int64_t* out) {
    if (max_val < 0 || max_val > 65536 || a < 0 || a > 65536) return 0;
    if (b == 0) {
        *out = 0;
        return 1;
    }
    if (b == 1) {
        if (a > max_val) return 0;
        *out = a;
        return 1;
    }
    int64_t doubled = 0;
    if (!rut_add_i64(a, a, max_val, &doubled)) return 0;
    if (b == 2) {
        *out = doubled;
        return 1;
    }
    if (b == 3) return rut_add_i64(doubled, a, max_val, out);
    if (b == 4) return rut_add_i64(doubled, doubled, max_val, out);
    return 0;
}

static __attribute__((warn_unused_result)) int rut_rsa_pem_len_to_int(rut_crypto_size_v1 pem_len,
                                                                      int* out) {
    _Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1), "int must match rut_crypto_size_v1");
    if (pem_len == 0 || pem_len > 16384) return 0;
    int raw = 0;
    __builtin_memcpy(&raw, &pem_len, sizeof(raw));
    if (raw <= 0 || raw > 16384) return 0;
    *out = raw;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_size_to_crypto_size(size_t value,
                                                                       rut_crypto_size_v1 cap,
                                                                       rut_crypto_size_v1* out) {
    _Static_assert(sizeof(rut_crypto_size_v1) == 4, "rut_crypto_size_v1 must be 32 bits");
    _Static_assert(sizeof(size_t) >= sizeof(rut_crypto_size_v1), "size_t too narrow");
    if (value > cap) return 0;
    uint8_t bytes[sizeof(value)];
    __builtin_memcpy(bytes, &value, sizeof(bytes));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    __builtin_memcpy(out, bytes, sizeof(*out));
#else
    __builtin_memcpy(out, &bytes[sizeof(value) - sizeof(*out)], sizeof(*out));
#endif
    return 1;
}

static __attribute__((warn_unused_result)) int rut_rsa_key_valid(const EVP_PKEY* pkey) {
    if (!pkey || EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) return 0;
    const int bits = EVP_PKEY_bits(pkey);
    return bits >= 2048 && bits <= 4096;
}

rut_crypto_flag_v1 rut_crypto_rsa_oaep_encrypt_v1(const uint8_t* pub_pem,
                                                  rut_crypto_size_v1 pub_pem_len,
                                                  const uint8_t* plaintext,
                                                  rut_crypto_size_v1 plaintext_len,
                                                  uint8_t* output,
                                                  rut_crypto_size_v1 output_cap,
                                                  rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    int pem_bytes = 0;
    if (!pub_pem || !rut_rsa_pem_len_to_int(pub_pem_len, &pem_bytes) || !output || output_cap == 0)
        return 0;
    if (plaintext_len > 512 || (plaintext_len > 0 && !plaintext)) return 0;
    BIO* bio = BIO_new_mem_buf(pub_pem, pem_bytes);
    if (!bio) {
        ERR_clear_error();
        return 0;
    }
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, NULL, rut_no_password, NULL);
    BIO_free(bio);
    if (!pkey) {
        ERR_clear_error();
        return 0;
    }
    rut_crypto_flag_v1 ok = 0;
    EVP_PKEY_CTX* ctx = NULL;
    if (rut_rsa_key_valid(pkey)) {
        ctx = EVP_PKEY_CTX_new(pkey, NULL);
        if (ctx && EVP_PKEY_encrypt_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
            EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1 &&
            EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) == 1) {
            size_t out_sz = output_cap;
            uint8_t dummy = 0;
            if (EVP_PKEY_encrypt(
                    ctx, output, &out_sz, plaintext_len > 0 ? plaintext : &dummy, plaintext_len) ==
                    1 &&
                rut_size_to_crypto_size(out_sz, output_cap, output_len)) {
                ok = 1;
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    if (!ok) OPENSSL_cleanse(output, output_cap);
    return ok;
}

rut_crypto_flag_v1 rut_crypto_rsa_oaep_decrypt_v1(const uint8_t* priv_pem,
                                                  rut_crypto_size_v1 priv_pem_len,
                                                  const uint8_t* ciphertext,
                                                  rut_crypto_size_v1 ciphertext_len,
                                                  uint8_t* output,
                                                  rut_crypto_size_v1 output_cap,
                                                  rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    int pem_bytes = 0;
    if (!priv_pem || !rut_rsa_pem_len_to_int(priv_pem_len, &pem_bytes) || !ciphertext ||
        ciphertext_len < 256 || ciphertext_len > 512 || !output || output_cap == 0)
        return 0;
    BIO* bio = BIO_new_mem_buf(priv_pem, pem_bytes);
    if (!bio) {
        ERR_clear_error();
        return 0;
    }
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, NULL, rut_no_password, NULL);
    BIO_free(bio);
    if (!pkey) {
        ERR_clear_error();
        return 0;
    }
    rut_crypto_flag_v1 ok = 0;
    EVP_PKEY_CTX* ctx = NULL;
    if (rut_rsa_key_valid(pkey)) {
        const int key_bytes_i = EVP_PKEY_size(pkey);
        const int64_t ct_i64 = ciphertext_len;
        const int64_t kb_i64 = key_bytes_i;
        if (key_bytes_i >= 256 && key_bytes_i <= 512 && ct_i64 == kb_i64) {
            ctx = EVP_PKEY_CTX_new(pkey, NULL);
            if (ctx && EVP_PKEY_decrypt_init(ctx) == 1 &&
                EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
                EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) == 1) {
                size_t out_sz = output_cap;
                if (EVP_PKEY_decrypt(ctx, output, &out_sz, ciphertext, ciphertext_len) == 1 &&
                    rut_size_to_crypto_size(out_sz, output_cap, output_len)) {
                    ok = 1;
                }
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    if (!ok) OPENSSL_cleanse(output, output_cap);
    return ok;
}

static __attribute__((warn_unused_result)) int rut_b64u_encode(
    const uint8_t* in, int64_t in_len, uint8_t* out, int64_t out_cap, int64_t* out_len) {
    static const uint8_t kAlpha[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (in_len < 0 || in_len > 49152 || out_cap < 0 || out_cap > 49152) return 0;
    const int64_t full = in_len / 3;
    const int64_t rem = in_len % 3;
    int64_t full_out = 0;
    int64_t rem_out = 0;
    int64_t need = 0;
    if (!rut_mul_i64(full, 4, 65536, &full_out)) return 0;
    if (rem > 0 && !rut_add_i64(rem, 1, 3, &rem_out)) return 0;
    if (!rut_add_i64(full_out, rem_out, out_cap, &need)) return 0;
    int64_t o = 0;
    for (int64_t i = 0; i < full; ++i) {
        int64_t base = 0;
        int64_t b1 = 0;
        int64_t b2 = 0;
        int64_t o1 = 0;
        int64_t o2 = 0;
        int64_t o3 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(i, 3, in_len, &base) || !rut_add_i64(base, 1, in_len, &b1) ||
            !rut_add_i64(base, 2, in_len, &b2) || !rut_add_i64(o, 1, out_cap, &o1) ||
            !rut_add_i64(o, 2, out_cap, &o2) || !rut_add_i64(o, 3, out_cap, &o3) ||
            !rut_add_i64(o, 4, out_cap, &next_o))
            return 0;
        const uint64_t v0 = in[base];
        const uint64_t v1 = in[b1];
        const uint64_t v2 = in[b2];
        const uint64_t v = (v0 << 16) | (v1 << 8) | v2;
        out[o] = kAlpha[(v >> 18) & 63u];
        out[o1] = kAlpha[(v >> 12) & 63u];
        out[o2] = kAlpha[(v >> 6) & 63u];
        out[o3] = kAlpha[v & 63u];
        o = next_o;
    }
    if (rem == 1) {
        int64_t base = 0;
        int64_t o1 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(full, 3, in_len, &base) || !rut_add_i64(o, 1, out_cap, &o1) ||
            !rut_add_i64(o, 2, out_cap, &next_o))
            return 0;
        const uint64_t v0 = in[base];
        const uint64_t v = v0 << 16;
        out[o] = kAlpha[(v >> 18) & 63u];
        out[o1] = kAlpha[(v >> 12) & 63u];
        o = next_o;
    } else if (rem == 2) {
        int64_t base = 0;
        int64_t b1 = 0;
        int64_t o1 = 0;
        int64_t o2 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(full, 3, in_len, &base) || !rut_add_i64(base, 1, in_len, &b1) ||
            !rut_add_i64(o, 1, out_cap, &o1) || !rut_add_i64(o, 2, out_cap, &o2) ||
            !rut_add_i64(o, 3, out_cap, &next_o))
            return 0;
        const uint64_t v0 = in[base];
        const uint64_t v1 = in[b1];
        const uint64_t v = (v0 << 16) | (v1 << 8);
        out[o] = kAlpha[(v >> 18) & 63u];
        out[o1] = kAlpha[(v >> 12) & 63u];
        out[o2] = kAlpha[(v >> 6) & 63u];
        o = next_o;
    }
    *out_len = o;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_b64u_val(uint8_t c, uint64_t* out) {
    const int ch = c;
    int val = -1;
    if (ch >= 'A' && ch <= 'Z')
        val = ch - 'A';
    else if (ch >= 'a' && ch <= 'z')
        val = ch - 'a' + 26;
    else if (ch >= '0' && ch <= '9')
        val = ch - '0' + 52;
    else if (ch == '-')
        val = 62;
    else if (ch == '_')
        val = 63;
    if (val < 0 || val > 63) return 0;
    uint8_t byte_val = 0;
    __builtin_memcpy(&byte_val, &val, 1);
    *out = byte_val;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_b64u_decode(
    const uint8_t* in, int64_t in_len, uint8_t* out, int64_t out_cap, int64_t* out_len) {
    if (in_len < 0 || in_len > 49152 || out_cap < 0 || out_cap > 49152) return 0;
    const int64_t rem = in_len % 4;
    if (rem == 1) return 0;
    const int64_t full = in_len / 4;
    int64_t full_out = 0;
    int64_t rem_out = 0;
    int64_t need = 0;
    if (!rut_mul_i64(full, 3, 49152, &full_out)) return 0;
    if (rem > 0 && !rut_sub_i64(rem, 1, 2, &rem_out)) return 0;
    if (!rut_add_i64(full_out, rem_out, out_cap, &need)) return 0;
    int64_t o = 0;
    for (int64_t i = 0; i < full; ++i) {
        int64_t base = 0;
        int64_t b1 = 0;
        int64_t b2 = 0;
        int64_t b3 = 0;
        int64_t o1 = 0;
        int64_t o2 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(i, 4, in_len, &base) || !rut_add_i64(base, 1, in_len, &b1) ||
            !rut_add_i64(base, 2, in_len, &b2) || !rut_add_i64(base, 3, in_len, &b3) ||
            !rut_add_i64(o, 1, out_cap, &o1) || !rut_add_i64(o, 2, out_cap, &o2) ||
            !rut_add_i64(o, 3, out_cap, &next_o))
            return 0;
        uint64_t ua = 0;
        uint64_t ub = 0;
        uint64_t uc = 0;
        uint64_t ud = 0;
        if (!rut_b64u_val(in[base], &ua) || !rut_b64u_val(in[b1], &ub) ||
            !rut_b64u_val(in[b2], &uc) || !rut_b64u_val(in[b3], &ud))
            return 0;
        if (ua > 63u || ub > 63u || uc > 63u || ud > 63u) return 0;
        const uint64_t v = ((ua & 63u) << 18) | ((ub & 63u) << 12) | ((uc & 63u) << 6) | (ud & 63u);
        const uint8_t out0 = (v >> 16) & 0xffu;
        const uint8_t out1 = (v >> 8) & 0xffu;
        const uint8_t out2 = v & 0xffu;
        out[o] = out0;
        out[o1] = out1;
        out[o2] = out2;
        o = next_o;
    }
    if (rem == 2) {
        int64_t base = 0;
        int64_t b1 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(full, 4, in_len, &base) || !rut_add_i64(base, 1, in_len, &b1) ||
            !rut_add_i64(o, 1, out_cap, &next_o))
            return 0;
        uint64_t ua = 0;
        uint64_t ub = 0;
        if (!rut_b64u_val(in[base], &ua) || !rut_b64u_val(in[b1], &ub) || (ub & 0x0fu) != 0)
            return 0;
        if (ua > 63u || ub > 63u) return 0;
        const uint8_t out0 = (((ua & 63u) << 2) | ((ub & 63u) >> 4)) & 0xffu;
        out[o] = out0;
        o = next_o;
    } else if (rem == 3) {
        int64_t base = 0;
        int64_t b1 = 0;
        int64_t b2 = 0;
        int64_t o1 = 0;
        int64_t next_o = 0;
        if (!rut_mul_i64(full, 4, in_len, &base) || !rut_add_i64(base, 1, in_len, &b1) ||
            !rut_add_i64(base, 2, in_len, &b2) || !rut_add_i64(o, 1, out_cap, &o1) ||
            !rut_add_i64(o, 2, out_cap, &next_o))
            return 0;
        uint64_t ua = 0;
        uint64_t ub = 0;
        uint64_t uc = 0;
        if (!rut_b64u_val(in[base], &ua) || !rut_b64u_val(in[b1], &ub) ||
            !rut_b64u_val(in[b2], &uc) || (uc & 0x03u) != 0)
            return 0;
        if (ua > 63u || ub > 63u || uc > 63u) return 0;
        const uint64_t v = ((ua & 63u) << 10) | ((ub & 63u) << 4) | ((uc & 63u) >> 2);
        const uint8_t out0 = (v >> 8) & 0xffu;
        const uint8_t out1 = v & 0xffu;
        out[o] = out0;
        out[o1] = out1;
        o = next_o;
    }
    *out_len = o;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_jwe_skip_ws(const uint8_t* hdr,
                                                               int64_t limit,
                                                               int64_t* idx) {
    int64_t i = *idx;
    while (i < limit && (hdr[i] == ' ' || hdr[i] == '\t' || hdr[i] == '\r' || hdr[i] == '\n')) {
        if (!rut_add_i64(i, 1, limit, &i)) return 0;
    }
    *idx = i;
    return 1;
}

static __attribute__((warn_unused_result)) int rut_jwe_header_matches_profile(const uint8_t* hdr,
                                                                              int64_t len) {
    /* Strict RFC 7516 header check: must be a flat JSON object containing
     * "alg":"RSA-OAEP-256" and "enc":"A256GCM", and MUST NOT contain "crit" or "zip". */
    if (len < 2 || len > 512) return 0;
    int64_t limit = 0;
    if (!rut_sub_i64(len, 1, 511, &limit) || hdr[0] != '{' || hdr[limit] != '}') return 0;
    int has_alg = 0;
    int has_enc = 0;
    int need_pair = 0;
    int64_t i = 1;
    while (i < limit) {
        if (!rut_jwe_skip_ws(hdr, limit, &i)) return 0;
        if (i >= limit) break;
        if (hdr[i] != '"') return 0;
        need_pair = 0;
        if (!rut_add_i64(i, 1, limit, &i)) return 0;
        const int64_t kstart = i;
        while (i < limit && hdr[i] != '"') {
            if (hdr[i] == '\\' || hdr[i] < 0x20) return 0;
            if (!rut_add_i64(i, 1, limit, &i)) return 0;
        }
        int64_t klen = 0;
        if (i >= limit || !rut_sub_i64(i, kstart, limit, &klen) || !rut_add_i64(i, 1, limit, &i))
            return 0;
        if (!rut_jwe_skip_ws(hdr, limit, &i) || i >= limit || hdr[i] != ':' ||
            !rut_add_i64(i, 1, limit, &i))
            return 0;
        if (!rut_jwe_skip_ws(hdr, limit, &i) || i >= limit || hdr[i] != '"' ||
            !rut_add_i64(i, 1, limit, &i))
            return 0;
        const int64_t vstart = i;
        while (i < limit && hdr[i] != '"') {
            if (hdr[i] == '\\' || hdr[i] < 0x20) return 0;
            if (!rut_add_i64(i, 1, limit, &i)) return 0;
        }
        int64_t vlen = 0;
        if (i >= limit || !rut_sub_i64(i, vstart, limit, &vlen) || !rut_add_i64(i, 1, limit, &i))
            return 0;
        if (klen == 3 && memcmp(hdr + kstart, "alg", 3) == 0) {
            if (has_alg || vlen != 12 || memcmp(hdr + vstart, "RSA-OAEP-256", 12) != 0) return 0;
            has_alg = 1;
        } else if (klen == 3 && memcmp(hdr + kstart, "enc", 3) == 0) {
            if (has_enc || vlen != 7 || memcmp(hdr + vstart, "A256GCM", 7) != 0) return 0;
            has_enc = 1;
        } else if ((klen == 4 && memcmp(hdr + kstart, "crit", 4) == 0) ||
                   (klen == 3 && memcmp(hdr + kstart, "zip", 3) == 0)) {
            return 0;
        }
        if (!rut_jwe_skip_ws(hdr, limit, &i)) return 0;
        if (i < limit) {
            if (hdr[i] != ',') return 0;
            need_pair = 1;
            if (!rut_add_i64(i, 1, limit, &i)) return 0;
        }
    }
    return has_alg && has_enc && !need_pair;
}

static __attribute__((warn_unused_result)) int rut_i64_to_crypto_size(int64_t value,
                                                                      int64_t max_allowed,
                                                                      rut_crypto_size_v1* out) {
    _Static_assert(sizeof(rut_crypto_size_v1) == 4, "rut_crypto_size_v1 must be 32 bits");
    _Static_assert(sizeof(int64_t) == 8, "int64_t must be 64 bits");
    if (value < 0 || value > max_allowed || value > 49152) return 0;
    uint8_t bytes[sizeof(value)];
    __builtin_memcpy(bytes, &value, sizeof(bytes));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    __builtin_memcpy(out, bytes, sizeof(*out));
#else
    __builtin_memcpy(out, &bytes[sizeof(value) - sizeof(*out)], sizeof(*out));
#endif
    return 1;
}

static __attribute__((warn_unused_result)) int rut_jwe_append_part(const uint8_t* src,
                                                                   int64_t src_len,
                                                                   uint8_t* output,
                                                                   int64_t cap_i64,
                                                                   int64_t* pos,
                                                                   int with_dot) {
    int64_t cur = *pos;
    if (with_dot) {
        int64_t after_dot = 0;
        if (cur < 0 || cur >= cap_i64 || !rut_add_i64(cur, 1, cap_i64, &after_dot)) return 0;
        output[cur] = '.';
        cur = after_dot;
    }
    int64_t avail = 0;
    int64_t part_len = 0;
    int64_t next_pos = 0;
    if (!rut_sub_i64(cap_i64, cur, cap_i64, &avail) ||
        !rut_b64u_encode(src, src_len, output + cur, avail, &part_len) ||
        !rut_add_i64(cur, part_len, cap_i64, &next_pos))
        return 0;
    *pos = next_pos;
    return 1;
}

rut_crypto_flag_v1 rut_crypto_jwe_encrypt_with_scratch_v1(const uint8_t* pub_pem,
                                                          rut_crypto_size_v1 pub_pem_len,
                                                          const uint8_t* plaintext,
                                                          rut_crypto_size_v1 plaintext_len,
                                                          uint8_t* scratch,
                                                          rut_crypto_size_v1 scratch_cap,
                                                          uint8_t* output,
                                                          rut_crypto_size_v1 output_cap,
                                                          rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (!pub_pem || pub_pem_len == 0 || pub_pem_len > 16384 || !output || output_cap == 0 ||
        output_cap > 49152 || !scratch || scratch_cap < 32784)
        return 0;
    if (plaintext_len > 32768 || (plaintext_len > 0 && !plaintext)) return 0;

    static const uint8_t kHeader[] = "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}";
    _Static_assert(sizeof(kHeader) - 1 == 38, "JWE protected header length mismatch");
    const int64_t kHeaderLen = 38;
    const int64_t plain_i64 = plaintext_len;
    const int64_t cap_i64 = output_cap;

    uint8_t cek[32];
    uint8_t iv[12];
    uint8_t enc_key[512];
    rut_crypto_size_v1 enc_key_len = 0;
    rut_crypto_size_v1 ct_tag_len = 0;
    rut_crypto_flag_v1 ok = 0;

    if (RAND_bytes(cek, sizeof(cek)) == 1 && RAND_bytes(iv, sizeof(iv)) == 1 &&
        rut_crypto_rsa_oaep_encrypt_v1(
            pub_pem, pub_pem_len, cek, sizeof(cek), enc_key, sizeof(enc_key), &enc_key_len)) {
        int64_t pos = 0;
        rut_crypto_size_v1 b64_hdr_u32 = 0;
        int64_t expected_ct_tag = 0;
        if (rut_jwe_append_part(kHeader, kHeaderLen, output, cap_i64, &pos, 0) &&
            rut_i64_to_crypto_size(pos, 49152, &b64_hdr_u32) &&
            rut_add_i64(plain_i64, 16, 32784, &expected_ct_tag) &&
            rut_crypto_aes_gcm_seal_v1(cek,
                                       sizeof(cek),
                                       iv,
                                       sizeof(iv),
                                       plaintext,
                                       plaintext_len,
                                       output,
                                       b64_hdr_u32,
                                       scratch,
                                       32784,
                                       &ct_tag_len)) {
            const int64_t ct_tag_i64 = ct_tag_len;
            const int64_t enc_key_i64 = enc_key_len;
            if (ct_tag_i64 == expected_ct_tag &&
                rut_jwe_append_part(enc_key, enc_key_i64, output, cap_i64, &pos, 1) &&
                rut_jwe_append_part(iv, sizeof(iv), output, cap_i64, &pos, 1) &&
                rut_jwe_append_part(scratch, plain_i64, output, cap_i64, &pos, 1) &&
                rut_jwe_append_part(scratch + plain_i64, 16, output, cap_i64, &pos, 1) &&
                rut_i64_to_crypto_size(pos, cap_i64, output_len)) {
                ok = 1;
            }
        }
    }
    ERR_clear_error();
    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(scratch, 32784);
    if (!ok) OPENSSL_cleanse(output, output_cap);
    return ok;
}

static __attribute__((warn_unused_result)) int rut_jwe_segment_len(int64_t start,
                                                                   int64_t end,
                                                                   int64_t limit,
                                                                   int64_t* out_len) {
    int64_t span = 0;
    if (start < 0 || start > limit || end < start || end > limit) return 0;
    if (!rut_sub_i64(end, start, limit, &span)) return 0;
    *out_len = span;
    return 1;
}

rut_crypto_flag_v1 rut_crypto_jwe_decrypt_with_scratch_v1(const uint8_t* priv_pem,
                                                          rut_crypto_size_v1 priv_pem_len,
                                                          const uint8_t* token,
                                                          rut_crypto_size_v1 token_len,
                                                          uint8_t* scratch,
                                                          rut_crypto_size_v1 scratch_cap,
                                                          uint8_t* output,
                                                          rut_crypto_size_v1 output_cap,
                                                          rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (!priv_pem || priv_pem_len == 0 || priv_pem_len > 16384 || !token || token_len == 0 ||
        token_len > 49152 || !output || !scratch || scratch_cap < 32784)
        return 0;

    const int64_t tok_len = token_len;
    /* Locate exact 4 dots (5 compact JWE segments). */
    int64_t dots[4] = {0, 0, 0, 0};
    int64_t dot_count = 0;
    for (int64_t i = 0; i < tok_len; ++i) {
        if (token[i] == '.') {
            if (dot_count == 4) return 0;
            dots[dot_count] = i;
            if (!rut_add_i64(dot_count, 1, 4, &dot_count)) return 0;
        }
    }
    if (dot_count != 4) return 0;

    int64_t s1 = 0;
    int64_t s2 = 0;
    int64_t s3 = 0;
    int64_t s4 = 0;
    int64_t l1 = 0;
    int64_t l2 = 0;
    int64_t l3 = 0;
    int64_t l4 = 0;
    const int64_t l0 = dots[0];
    if (!rut_add_i64(dots[0], 1, tok_len, &s1) || !rut_add_i64(dots[1], 1, tok_len, &s2) ||
        !rut_add_i64(dots[2], 1, tok_len, &s3) || !rut_add_i64(dots[3], 1, tok_len, &s4) ||
        !rut_jwe_segment_len(s1, dots[1], tok_len, &l1) ||
        !rut_jwe_segment_len(s2, dots[2], tok_len, &l2) ||
        !rut_jwe_segment_len(s3, dots[3], tok_len, &l3) ||
        !rut_jwe_segment_len(s4, tok_len, tok_len, &l4) || l0 <= 0 || l1 <= 0 || l2 <= 0 ||
        l3 < 0 || l4 <= 0)
        return 0;

    const uint8_t* p0 = token;
    const uint8_t* p1 = token + s1;
    const uint8_t* p2 = token + s2;
    const uint8_t* p3 = token + s3;
    const uint8_t* p4 = token + s4;

    uint8_t hdr[512];
    int64_t hdr_len = 0;
    if (!rut_b64u_decode(p0, l0, hdr, sizeof(hdr), &hdr_len) ||
        !rut_jwe_header_matches_profile(hdr, hdr_len))
        return 0;

    uint8_t enc_key[512];
    int64_t enc_key_len = 0;
    uint8_t iv[16];
    int64_t iv_len = 0;
    uint8_t tag[32];
    int64_t tag_len = 0;
    uint8_t cek[512];
    rut_crypto_size_v1 cek_len = 0;
    int64_t ct_len = 0;
    int64_t ct_tag_i64 = 0;
    rut_crypto_size_v1 enc_key_u32 = 0;
    rut_crypto_size_v1 ct_tag_u32 = 0;
    rut_crypto_size_v1 aad_u32 = 0;
    rut_crypto_flag_v1 ok = 0;

    if (rut_b64u_decode(p1, l1, enc_key, sizeof(enc_key), &enc_key_len) &&
        rut_i64_to_crypto_size(enc_key_len, 512, &enc_key_u32) &&
        rut_b64u_decode(p2, l2, iv, sizeof(iv), &iv_len) && iv_len == 12 &&
        rut_b64u_decode(p4, l4, tag, sizeof(tag), &tag_len) && tag_len == 16 &&
        rut_b64u_decode(p3, l3, scratch, 32768, &ct_len) &&
        rut_add_i64(ct_len, 16, 32784, &ct_tag_i64) &&
        rut_i64_to_crypto_size(ct_tag_i64, 32784, &ct_tag_u32) &&
        rut_i64_to_crypto_size(l0, 49152, &aad_u32) &&
        rut_crypto_rsa_oaep_decrypt_v1(
            priv_pem, priv_pem_len, enc_key, enc_key_u32, cek, sizeof(cek), &cek_len) &&
        cek_len == 32) {
        memcpy(scratch + ct_len, tag, 16);
        ok = rut_crypto_aes_gcm_open_v1(
            cek, 32, iv, 12, scratch, ct_tag_u32, p0, aad_u32, output, output_cap, output_len);
    }

    ERR_clear_error();
    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(tag, sizeof(tag));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(scratch, 32784);
    if (!ok && output_cap > 0) OPENSSL_cleanse(output, output_cap);
    return ok;
}

rut_crypto_flag_v1 rut_crypto_jwe_encrypt_v1(const uint8_t* pub_pem,
                                             rut_crypto_size_v1 pub_pem_len,
                                             const uint8_t* plaintext,
                                             rut_crypto_size_v1 plaintext_len,
                                             uint8_t* output,
                                             rut_crypto_size_v1 output_cap,
                                             rut_crypto_size_v1* output_len) {
    uint8_t scratch[32784];
    const rut_crypto_flag_v1 ok = rut_crypto_jwe_encrypt_with_scratch_v1(pub_pem,
                                                                         pub_pem_len,
                                                                         plaintext,
                                                                         plaintext_len,
                                                                         scratch,
                                                                         sizeof(scratch),
                                                                         output,
                                                                         output_cap,
                                                                         output_len);
    OPENSSL_cleanse(scratch, sizeof(scratch));
    return ok;
}

rut_crypto_flag_v1 rut_crypto_jwe_decrypt_v1(const uint8_t* priv_pem,
                                             rut_crypto_size_v1 priv_pem_len,
                                             const uint8_t* token,
                                             rut_crypto_size_v1 token_len,
                                             uint8_t* output,
                                             rut_crypto_size_v1 output_cap,
                                             rut_crypto_size_v1* output_len) {
    uint8_t scratch[32784];
    const rut_crypto_flag_v1 ok = rut_crypto_jwe_decrypt_with_scratch_v1(priv_pem,
                                                                         priv_pem_len,
                                                                         token,
                                                                         token_len,
                                                                         scratch,
                                                                         sizeof(scratch),
                                                                         output,
                                                                         output_cap,
                                                                         output_len);
    OPENSSL_cleanse(scratch, sizeof(scratch));
    return ok;
}
