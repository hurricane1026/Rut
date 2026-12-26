#include "crypto_hash_internal.h"
#include "rut/common/checked_step_c.h"

#include <openssl/crypto.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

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
    for (size_t i = 0; i < count; rut_advance_index(&i))
        if (!parts[i].data && parts[i].len) return 0;
    HashContext ctx = {0};
    uint8_t result[64] = {0};
    if (!keyed) {
        hash_init(&ctx, algorithm);
        for (size_t i = 0; i < count; rut_advance_index(&i))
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
            for (int64_t i = 0; i < key_bytes; rut_advance_i64(&i)) block[i] = key[i];
        }
        for (int64_t i = 0; i < block_bytes; rut_advance_i64(&i)) block[i] ^= 0x36;
        hash_init(&ctx, algorithm);
        hash_update(&ctx, algorithm, block, block_size);
        for (size_t i = 0; i < count; rut_advance_index(&i))
            hash_update(&ctx, algorithm, parts[i].data, parts[i].len);
        hash_finish(&ctx, algorithm, inner);
        for (int64_t i = 0; i < block_bytes; rut_advance_i64(&i)) block[i] ^= 0x36 ^ 0x5c;
        hash_init(&ctx, algorithm);
        hash_update(&ctx, algorithm, block, block_size);
        hash_update(&ctx, algorithm, inner, size);
        hash_finish(&ctx, algorithm, result);
        OPENSSL_cleanse(block, sizeof(block));
        OPENSSL_cleanse(inner, sizeof(inner));
    }
    const int64_t digest_bytes = size;
    for (int64_t i = 0; i < digest_bytes; rut_advance_i64(&i)) output[i] = result[i];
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
    for (size_t i = 0; i < count; rut_advance_index(&i)) {
        const int64_t current = total;
        const int64_t part_size = parts[i].len;
        if (!parts[i].data && part_size) return 0;
        if (current < 0 || current > max_total) return 0;
        if (part_size < 0 || part_size > max_total) return 0;
        int64_t next_total;
        if (SAFECPP_ADD_OVERFLOW(current, part_size, &next_total) || next_total > max_total)
            return 0;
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
