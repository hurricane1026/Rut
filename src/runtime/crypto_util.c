#include "rut/common/checked_step_c.h"
#include "rut/runtime/crypto_c.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

rut_crypto_flag_v1 rut_crypto_digest_hex_v1(rut_crypto_digest_id_v1 algorithm,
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
    uint8_t digest[64];
    uint32_t length = 0;
    if (!rut_crypto_digest_v1(
            algorithm, data, data_len, key, key_len, keyed, digest, sizeof(digest), &length))
        return 0;
    _Static_assert(sizeof(int) == sizeof(length), "digest length must match int size");
    _Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1),
                   "encoded length must match rut_crypto_size_v1");
    enum { kMaxDigestSize = sizeof(digest) };
    _Static_assert(INT_MAX >= kMaxDigestSize * 2, "hex digest length must fit int");
    if (length <= sizeof(digest)) {
        int raw_digest_len = 0;
        __builtin_memcpy(&raw_digest_len, &length, sizeof(raw_digest_len));
        const int digest_len = raw_digest_len;
        if (digest_len >= 0 && digest_len <= kMaxDigestSize) {
            const int encoded_size = digest_len + digest_len;
            rut_crypto_size_v1 encoded_len = 0;
            __builtin_memcpy(&encoded_len, &encoded_size, sizeof(encoded_len));
            if (output && capacity >= encoded_len) {
                static const uint8_t hex[] = "0123456789abcdef";
                const int64_t digest_length = digest_len;
                for (int64_t i = 0; i < digest_length; rut_advance_i64(&i)) {
                    *output++ = hex[digest[i] >> 4];
                    *output++ = hex[digest[i] & 15];
                }
                OPENSSL_cleanse(digest, sizeof(digest));
                *output_len = encoded_len;
                return 1;
            }
        }
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return 0;
}

rut_crypto_flag_v1 rut_crypto_equal_v1(const uint8_t* a,
                                       const uint8_t* b,
                                       rut_crypto_size_v1 length) {
    if (length == 0) return 1;
    if (!a || !b) return 0;
    return CRYPTO_memcmp(a, b, length) == 0;
}

rut_crypto_flag_v1 rut_crypto_equal_bounded_v1(const uint8_t* a,
                                               rut_crypto_size_v1 a_len,
                                               const uint8_t* b,
                                               rut_crypto_size_v1 b_len) {
    if (a_len != b_len || a_len > 16u * 1024u) return 0;
    return rut_crypto_equal_v1(a, b, a_len);
}

rut_crypto_flag_v1 rut_crypto_hmac_sha256_matches_v1(const uint8_t* message,
                                                     rut_crypto_size_v1 message_len,
                                                     const uint8_t* key,
                                                     rut_crypto_size_v1 key_len,
                                                     const uint8_t* signature,
                                                     rut_crypto_size_v1 signature_len,
                                                     const uint8_t* prefix,
                                                     rut_crypto_size_v1 prefix_len) {
    const int64_t prefix_size = prefix_len;
    const int64_t signature_size = signature_len;
    if ((!message && message_len) || message_len > 1024u * 1024u || !key || !key_len ||
        key_len > 4096 || !signature || prefix_size > 64 || (!prefix && prefix_size) ||
        signature_size != prefix_size + 64)
        return 0;
    for (int64_t i = 0; i < prefix_size; rut_advance_i64(&i))
        if (signature[i] != prefix[i]) return 0;
    uint8_t encoded[128];
    uint32_t length = 0;
    const uint32_t computed = rut_crypto_digest_hex_v1(RUT_CRYPTO_SHA256_V1,
                                                       message,
                                                       message_len,
                                                       key,
                                                       key_len,
                                                       1,
                                                       encoded,
                                                       sizeof(encoded),
                                                       &length);
    const uint32_t matches =
        computed && length == 64 && rut_crypto_equal_v1(encoded, signature + prefix_size, length);
    rut_crypto_clear_v1(encoded, sizeof(encoded));
    return matches;
}

void rut_crypto_clear_v1(void* data, rut_crypto_size_v1 length) {
    if (data && length) OPENSSL_cleanse(data, length);
}

rut_crypto_flag_v1 rut_crypto_base64_encode_v1(const uint8_t* input,
                                               rut_crypto_size_v1 length,
                                               uint8_t* output,
                                               rut_crypto_size_v1 capacity,
                                               rut_crypto_size_v1* output_len) {
    if (!output_len) return 0;
    *output_len = 0;
    enum { kMaxInputSize = 1024 * 1024 };
    _Static_assert(INT_MAX >= (kMaxInputSize + 2) / 3 * 4, "Base64 length must fit OpenSSL int");
    if ((!input && length) || !output) return 0;
    _Static_assert(sizeof(int) == sizeof(rut_crypto_size_v1),
                   "OpenSSL int must match rut_crypto_size_v1");
    if (length > 1024u * 1024u) return 0;
    int raw_input_len = 0;
    __builtin_memcpy(&raw_input_len, &length, sizeof(raw_input_len));
    const int input_len = raw_input_len;
    if (input_len < 0 || input_len > 1024 * 1024) return 0;
    const int groups = (input_len + 2) / 3;
    if (groups < 0 || groups > 1024 * 1024) return 0;
    const int groups2 = groups + groups;
    if (groups2 < 0 || groups2 > 2 * 1024 * 1024) return 0;
    const int needed = groups2 + groups2;
    if (needed < 0 || needed > 4 * 1024 * 1024) return 0;
    rut_crypto_size_v1 expected_len = 0;
    __builtin_memcpy(&expected_len, &needed, sizeof(expected_len));
    if (capacity <= expected_len) return 0;
    static const uint8_t empty = 0;
    const size_t written = EVP_EncodeBlock(output, input ? input : &empty, length);
    if (written != expected_len) return 0;
    *output_len = expected_len;
    return 1;
}
