#include "crypto_hash_internal.h"

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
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

static int rut_rsa_key_valid(const EVP_PKEY* pkey) {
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
    if (!pub_pem || pub_pem_len == 0 || pub_pem_len > 16384 || !output || output_cap == 0) return 0;
    if (plaintext_len > 512 || (plaintext_len > 0 && !plaintext)) return 0;
    BIO* bio = BIO_new_mem_buf(pub_pem, (int)pub_pem_len);
    if (!bio) return 0;
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    rut_crypto_flag_v1 ok = 0;
    EVP_PKEY_CTX* ctx = NULL;
    if (rut_rsa_key_valid(pkey)) {
        ctx = EVP_PKEY_CTX_new(pkey, NULL);
        if (ctx && EVP_PKEY_encrypt_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
            EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1 &&
            EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) == 1) {
            size_t out_sz = (size_t)output_cap;
            uint8_t dummy = 0;
            if (EVP_PKEY_encrypt(ctx,
                                 output,
                                 &out_sz,
                                 plaintext_len > 0 ? plaintext : &dummy,
                                 (size_t)plaintext_len) == 1 &&
                out_sz <= (size_t)output_cap) {
                *output_len = (rut_crypto_size_v1)out_sz;
                ok = 1;
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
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
    if (!priv_pem || priv_pem_len == 0 || priv_pem_len > 16384 || !ciphertext ||
        ciphertext_len < 256 || ciphertext_len > 512 || !output || output_cap == 0)
        return 0;
    BIO* bio = BIO_new_mem_buf(priv_pem, (int)priv_pem_len);
    if (!bio) return 0;
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return 0;
    rut_crypto_flag_v1 ok = 0;
    EVP_PKEY_CTX* ctx = NULL;
    if (rut_rsa_key_valid(pkey)) {
        const size_t key_bytes = (size_t)EVP_PKEY_size(pkey);
        if (ciphertext_len == key_bytes) {
            ctx = EVP_PKEY_CTX_new(pkey, NULL);
            if (ctx && EVP_PKEY_decrypt_init(ctx) == 1 &&
                EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
                EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) == 1) {
                size_t out_sz = (size_t)output_cap;
                if (EVP_PKEY_decrypt(ctx, output, &out_sz, ciphertext, (size_t)ciphertext_len) ==
                        1 &&
                    out_sz <= (size_t)output_cap) {
                    *output_len = (rut_crypto_size_v1)out_sz;
                    ok = 1;
                }
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    if (!ok) OPENSSL_cleanse(output, output_cap);
    return ok;
}

static int rut_b64u_encode(const uint8_t* in,
                           rut_crypto_size_v1 in_len,
                           uint8_t* out,
                           rut_crypto_size_v1 out_cap,
                           rut_crypto_size_v1* out_len) {
    static const char kAlpha[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const rut_crypto_size_v1 full = in_len / 3;
    const rut_crypto_size_v1 rem = in_len % 3;
    const rut_crypto_size_v1 need = full * 4 + (rem ? rem + 1 : 0);
    if (need > out_cap) return 0;
    rut_crypto_size_v1 o = 0;
    for (rut_crypto_size_v1 i = 0; i < full; ++i) {
        const uint32_t v =
            ((uint32_t)in[i * 3] << 16) | ((uint32_t)in[i * 3 + 1] << 8) | (uint32_t)in[i * 3 + 2];
        out[o++] = (uint8_t)kAlpha[(v >> 18) & 63];
        out[o++] = (uint8_t)kAlpha[(v >> 12) & 63];
        out[o++] = (uint8_t)kAlpha[(v >> 6) & 63];
        out[o++] = (uint8_t)kAlpha[v & 63];
    }
    if (rem == 1) {
        const uint32_t v = (uint32_t)in[full * 3] << 16;
        out[o++] = (uint8_t)kAlpha[(v >> 18) & 63];
        out[o++] = (uint8_t)kAlpha[(v >> 12) & 63];
    } else if (rem == 2) {
        const uint32_t v = ((uint32_t)in[full * 3] << 16) | ((uint32_t)in[full * 3 + 1] << 8);
        out[o++] = (uint8_t)kAlpha[(v >> 18) & 63];
        out[o++] = (uint8_t)kAlpha[(v >> 12) & 63];
        out[o++] = (uint8_t)kAlpha[(v >> 6) & 63];
    }
    *out_len = o;
    return 1;
}

static int rut_b64u_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static int rut_b64u_decode(const uint8_t* in,
                           rut_crypto_size_v1 in_len,
                           uint8_t* out,
                           rut_crypto_size_v1 out_cap,
                           rut_crypto_size_v1* out_len) {
    const rut_crypto_size_v1 rem = in_len % 4;
    if (rem == 1) return 0;
    const rut_crypto_size_v1 full = in_len / 4;
    const rut_crypto_size_v1 need = full * 3 + (rem ? rem - 1 : 0);
    if (need > out_cap) return 0;
    rut_crypto_size_v1 o = 0;
    for (rut_crypto_size_v1 i = 0; i < full; ++i) {
        const int a = rut_b64u_val(in[i * 4]);
        const int b = rut_b64u_val(in[i * 4 + 1]);
        const int c = rut_b64u_val(in[i * 4 + 2]);
        const int d = rut_b64u_val(in[i * 4 + 3]);
        if ((a | b | c | d) < 0) return 0;
        const uint32_t v =
            ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)(v >> 8);
        out[o++] = (uint8_t)v;
    }
    if (rem == 2) {
        const int a = rut_b64u_val(in[full * 4]);
        const int b = rut_b64u_val(in[full * 4 + 1]);
        if ((a | b) < 0 || (b & 0x0f) != 0) return 0;
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (rem == 3) {
        const int a = rut_b64u_val(in[full * 4]);
        const int b = rut_b64u_val(in[full * 4 + 1]);
        const int c = rut_b64u_val(in[full * 4 + 2]);
        if ((a | b | c) < 0 || (c & 0x03) != 0) return 0;
        const uint32_t v = ((uint32_t)a << 10) | ((uint32_t)b << 4) | ((uint32_t)c >> 2);
        out[o++] = (uint8_t)(v >> 8);
        out[o++] = (uint8_t)v;
    }
    *out_len = o;
    return 1;
}

static int rut_jwe_header_matches_profile(const uint8_t* hdr, rut_crypto_size_v1 len) {
    /* Strict RFC 7516 header check: must be a flat JSON object containing
     * "alg":"RSA-OAEP-256" and "enc":"A256GCM", and MUST NOT contain "crit" or "zip". */
    if (len < 2 || len > 512 || hdr[0] != '{' || hdr[len - 1] != '}') return 0;
    int has_alg = 0;
    int has_enc = 0;
    rut_crypto_size_v1 i = 1;
    while (i < len - 1) {
        while (i < len - 1 && (hdr[i] == ' ' || hdr[i] == '\t' || hdr[i] == '\r' || hdr[i] == '\n'))
            ++i;
        if (i >= len - 1) break;
        if (hdr[i] != '"') return 0;
        ++i;
        const rut_crypto_size_v1 kstart = i;
        while (i < len - 1 && hdr[i] != '"') {
            if (hdr[i] == '\\' || hdr[i] < 0x20) return 0;
            ++i;
        }
        if (i >= len - 1) return 0;
        const rut_crypto_size_v1 klen = i - kstart;
        ++i;
        while (i < len - 1 && (hdr[i] == ' ' || hdr[i] == '\t' || hdr[i] == '\r' || hdr[i] == '\n'))
            ++i;
        if (i >= len - 1 || hdr[i] != ':') return 0;
        ++i;
        while (i < len - 1 && (hdr[i] == ' ' || hdr[i] == '\t' || hdr[i] == '\r' || hdr[i] == '\n'))
            ++i;
        if (i >= len - 1 || hdr[i] != '"') return 0;
        ++i;
        const rut_crypto_size_v1 vstart = i;
        while (i < len - 1 && hdr[i] != '"') {
            if (hdr[i] == '\\' || hdr[i] < 0x20) return 0;
            ++i;
        }
        if (i >= len - 1) return 0;
        const rut_crypto_size_v1 vlen = i - vstart;
        ++i;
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
        while (i < len - 1 && (hdr[i] == ' ' || hdr[i] == '\t' || hdr[i] == '\r' || hdr[i] == '\n'))
            ++i;
        if (i < len - 1) {
            if (hdr[i] != ',') return 0;
            ++i;
        }
    }
    return has_alg && has_enc;
}

rut_crypto_flag_v1 rut_crypto_jwe_encrypt_v1(const uint8_t* pub_pem,
                                             rut_crypto_size_v1 pub_pem_len,
                                             const uint8_t* plaintext,
                                             rut_crypto_size_v1 plaintext_len,
                                             uint8_t* output,
                                             rut_crypto_size_v1 output_cap,
                                             rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (!pub_pem || pub_pem_len == 0 || pub_pem_len > 16384 || !output || output_cap == 0) return 0;
    if (plaintext_len > 32768 || (plaintext_len > 0 && !plaintext)) return 0;

    static const uint8_t kHeader[] = "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}";
    const rut_crypto_size_v1 kHeaderLen = (rut_crypto_size_v1)(sizeof(kHeader) - 1);

    uint8_t cek[32];
    uint8_t iv[12];
    uint8_t enc_key[512];
    rut_crypto_size_v1 enc_key_len = 0;
    uint8_t ct_tag[32768 + 16];
    rut_crypto_size_v1 ct_tag_len = 0;
    rut_crypto_flag_v1 ok = 0;

    if (RAND_bytes(cek, sizeof(cek)) == 1 && RAND_bytes(iv, sizeof(iv)) == 1 &&
        rut_crypto_rsa_oaep_encrypt_v1(
            pub_pem, pub_pem_len, cek, sizeof(cek), enc_key, sizeof(enc_key), &enc_key_len)) {
        rut_crypto_size_v1 pos = 0;
        rut_crypto_size_v1 part_len = 0;
        if (rut_b64u_encode(kHeader, kHeaderLen, output, output_cap, &part_len)) {
            const rut_crypto_size_v1 b64_hdr_len = part_len;
            pos += part_len;
            if (rut_crypto_aes_gcm_seal_v1(cek,
                                           sizeof(cek),
                                           iv,
                                           sizeof(iv),
                                           plaintext,
                                           plaintext_len,
                                           output,
                                           b64_hdr_len,
                                           ct_tag,
                                           sizeof(ct_tag),
                                           &ct_tag_len) &&
                ct_tag_len == plaintext_len + 16 && pos < output_cap) {
                output[pos++] = '.';
                if (rut_b64u_encode(
                        enc_key, enc_key_len, output + pos, output_cap - pos, &part_len)) {
                    pos += part_len;
                    if (pos < output_cap) {
                        output[pos++] = '.';
                        if (rut_b64u_encode(
                                iv, sizeof(iv), output + pos, output_cap - pos, &part_len)) {
                            pos += part_len;
                            if (pos < output_cap) {
                                output[pos++] = '.';
                                if (rut_b64u_encode(ct_tag,
                                                    plaintext_len,
                                                    output + pos,
                                                    output_cap - pos,
                                                    &part_len)) {
                                    pos += part_len;
                                    if (pos < output_cap) {
                                        output[pos++] = '.';
                                        if (rut_b64u_encode(ct_tag + plaintext_len,
                                                            16,
                                                            output + pos,
                                                            output_cap - pos,
                                                            &part_len)) {
                                            pos += part_len;
                                            *output_len = pos;
                                            ok = 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(ct_tag, sizeof(ct_tag));
    if (!ok) OPENSSL_cleanse(output, output_cap);
    return ok;
}

rut_crypto_flag_v1 rut_crypto_jwe_decrypt_v1(const uint8_t* priv_pem,
                                             rut_crypto_size_v1 priv_pem_len,
                                             const uint8_t* token,
                                             rut_crypto_size_v1 token_len,
                                             uint8_t* output,
                                             rut_crypto_size_v1 output_cap,
                                             rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    if (!priv_pem || priv_pem_len == 0 || priv_pem_len > 16384 || !token || token_len == 0 ||
        token_len > 49152 || !output)
        return 0;

    /* Locate exact 4 dots (5 compact JWE segments). */
    rut_crypto_size_v1 dots[4];
    rut_crypto_size_v1 dot_count = 0;
    for (rut_crypto_size_v1 i = 0; i < token_len; ++i) {
        if (token[i] == '.') {
            if (dot_count == 4) return 0;
            dots[dot_count++] = i;
        }
    }
    if (dot_count != 4) return 0;

    const uint8_t* p0 = token;
    const rut_crypto_size_v1 l0 = dots[0];
    const uint8_t* p1 = token + dots[0] + 1;
    const rut_crypto_size_v1 l1 = dots[1] - dots[0] - 1;
    const uint8_t* p2 = token + dots[1] + 1;
    const rut_crypto_size_v1 l2 = dots[2] - dots[1] - 1;
    const uint8_t* p3 = token + dots[2] + 1;
    const rut_crypto_size_v1 l3 = dots[3] - dots[2] - 1;
    const uint8_t* p4 = token + dots[3] + 1;
    const rut_crypto_size_v1 l4 = token_len - dots[3] - 1;
    if (l0 == 0 || l1 == 0 || l2 == 0 || l4 == 0) return 0;

    uint8_t hdr[512];
    rut_crypto_size_v1 hdr_len = 0;
    if (!rut_b64u_decode(p0, l0, hdr, sizeof(hdr), &hdr_len) ||
        !rut_jwe_header_matches_profile(hdr, hdr_len))
        return 0;

    uint8_t enc_key[512];
    rut_crypto_size_v1 enc_key_len = 0;
    uint8_t iv[16];
    rut_crypto_size_v1 iv_len = 0;
    uint8_t tag[32];
    rut_crypto_size_v1 tag_len = 0;
    uint8_t cek[512];
    rut_crypto_size_v1 cek_len = 0;
    uint8_t ct_tag[32768 + 16];
    rut_crypto_size_v1 ct_len = 0;
    rut_crypto_flag_v1 ok = 0;

    if (rut_b64u_decode(p1, l1, enc_key, sizeof(enc_key), &enc_key_len) &&
        rut_b64u_decode(p2, l2, iv, sizeof(iv), &iv_len) && iv_len == 12 &&
        rut_b64u_decode(p4, l4, tag, sizeof(tag), &tag_len) && tag_len == 16 &&
        rut_b64u_decode(p3, l3, ct_tag, 32768, &ct_len) &&
        rut_crypto_rsa_oaep_decrypt_v1(
            priv_pem, priv_pem_len, enc_key, enc_key_len, cek, sizeof(cek), &cek_len) &&
        cek_len == 32) {
        memcpy(ct_tag + ct_len, tag, 16);
        ok = rut_crypto_aes_gcm_open_v1(
            cek, 32, iv, 12, ct_tag, ct_len + 16, p0, l0, output, output_cap, output_len);
    }

    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(iv, sizeof(iv));
    OPENSSL_cleanse(tag, sizeof(tag));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(ct_tag, sizeof(ct_tag));
    if (!ok && output_cap > 0) OPENSSL_cleanse(output, output_cap);
    return ok;
}
