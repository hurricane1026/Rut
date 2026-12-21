#include "rut/runtime/crypto_c.h"

#include <stddef.h>

/* The v1 descriptor crosses the C/C++ boundary by address, including in arrays. */
_Static_assert(offsetof(rut_crypto_span_v1, data) == 0, "crypto v1 data offset");
_Static_assert(offsetof(rut_crypto_span_v1, len) == sizeof(const uint8_t*),
               "crypto v1 length offset");
_Static_assert(sizeof(rut_crypto_span_v1) == 2 * sizeof(const uint8_t*), "crypto v1 array stride");
_Static_assert(_Alignof(rut_crypto_span_v1) == _Alignof(const uint8_t*), "crypto v1 alignment");

int main(void) {
    static const uint8_t expected[] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                       0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                       0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                       0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    static const uint8_t input[] = {'a', 'b', 'c'};
    uint8_t out[64] = {0};
    uint32_t len = 999;
    if (!rut_crypto_digest_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 0, out, sizeof(out), &len) ||
        len != sizeof(expected))
        return 1;
    for (uint32_t i = 0; i < sizeof(expected); ++i)
        if (out[i] != expected[i]) return 2;
    out[0] = 0xa5;
    len = 999;
    if (rut_crypto_digest_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 0, out, 31, &len) ||
        len != 0 || out[0] != 0xa5)
        return 3;
    len = 999;
    if (rut_crypto_digest_v1(999, input, sizeof(input), NULL, 0, 0, out, sizeof(out), &len) ||
        len != 0 || out[0] != 0xa5)
        return 4;
    if (rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1, NULL, 1, NULL, 0, 0, out, sizeof(out), &len) ||
        len != 0 || out[0] != 0xa5)
        return 5;
    if (rut_crypto_digest_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 2, out, sizeof(out), &len) ||
        len != 0 || out[0] != 0xa5)
        return 6;
    if (rut_crypto_digest_v1(
            RUT_CRYPTO_SHA256_V1, input, 1024u * 1024u + 1, NULL, 0, 0, out, sizeof(out), &len) ||
        len != 0 || out[0] != 0xa5)
        return 7;
    if (rut_crypto_digest_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 0, out, sizeof(out), NULL) ||
        out[0] != 0xa5)
        return 8;
    static const uint8_t hmac_key[20] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                         0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                         0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    static const uint8_t message[] = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
    static const uint8_t hmac_expected[32] = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                                              0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                                              0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                                              0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};
    if (!rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1,
                              message,
                              sizeof(message),
                              hmac_key,
                              sizeof(hmac_key),
                              1,
                              out,
                              sizeof(out),
                              &len) ||
        len != sizeof(hmac_expected))
        return 9;
    for (uint32_t i = 0; i < sizeof(hmac_expected); ++i)
        if (out[i] != hmac_expected[i]) return 10;
    const rut_crypto_span_v1 parts[] = {{message, 3}, {message + 3, sizeof(message) - 3}};
    if (!rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                    parts,
                                    2,
                                    hmac_key,
                                    sizeof(hmac_key),
                                    1,
                                    out,
                                    sizeof(out),
                                    &len) ||
        len != sizeof(hmac_expected))
        return 11;
    for (uint32_t i = 0; i < sizeof(hmac_expected); ++i)
        if (out[i] != hmac_expected[i]) return 12;
    out[0] = 0xa5;
    if (rut_crypto_digest_parts_v1(
            RUT_CRYPTO_SHA256_V1, NULL, 1, hmac_key, sizeof(hmac_key), 1, out, sizeof(out), &len) ||
        len != 0 || out[0] != 0xa5)
        return 13;
    const rut_crypto_span_v1 invalid[] = {{NULL, 1}};
    if (rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                   invalid,
                                   1,
                                   hmac_key,
                                   sizeof(hmac_key),
                                   1,
                                   out,
                                   sizeof(out),
                                   &len) ||
        len != 0 || out[0] != 0xa5)
        return 14;
    uint8_t long_key[4097];
    for (uint32_t i = 0; i < sizeof(long_key); ++i) long_key[i] = 'k';
    static const uint8_t jwt[] = {'j', 'w', 't'};
    static const uint8_t long_expected[32] = {0xce, 0xae, 0x45, 0xc6, 0xee, 0xa0, 0x33, 0x30,
                                              0x44, 0xd2, 0xfd, 0x01, 0x48, 0x68, 0xf8, 0x18,
                                              0x7b, 0x44, 0x69, 0x1f, 0x97, 0x3c, 0xbb, 0xaa,
                                              0x07, 0x07, 0x4e, 0x55, 0x25, 0x2f, 0x7b, 0xaf};
    if (!rut_crypto_hmac_long_key_v1(RUT_CRYPTO_SHA256_V1,
                                     jwt,
                                     sizeof(jwt),
                                     long_key,
                                     sizeof(long_key),
                                     out,
                                     sizeof(out),
                                     &len) ||
        len != 32)
        return 15;
    for (uint32_t i = 0; i < sizeof(long_expected); ++i)
        if (out[i] != long_expected[i]) return 16;
    out[0] = 0xa5;
    if (rut_crypto_hmac_long_key_v1(RUT_CRYPTO_SHA256_V1,
                                    jwt,
                                    sizeof(jwt),
                                    long_key,
                                    0x80000000u,
                                    out,
                                    sizeof(out),
                                    &len) ||
        len != 0 || out[0] != 0xa5)
        return 17;
    _Alignas(max_align_t) unsigned char key_storage[256];
    if (rut_crypto_rsa_key_size_v1() > sizeof(key_storage) ||
        rut_crypto_rsa_key_align_v1() > _Alignof(max_align_t))
        return 18;
    rut_crypto_rsa_key_v1* rsa_key = rut_crypto_rsa_key_init_v1(key_storage, sizeof(key_storage));
    if (!rsa_key || rut_crypto_rsa_key_load_der_v1(rsa_key, NULL, 1)) return 19;
    rut_crypto_rsa_key_destroy_v1(rsa_key);
    if (!rut_crypto_equal_v1(input, input, sizeof(input)) ||
        rut_crypto_equal_v1(input, out, sizeof(input)) || !rut_crypto_equal_v1(NULL, NULL, 0) ||
        rut_crypto_equal_v1(NULL, input, 1))
        return 20;
    out[0] = 0xa5;
    if (rut_crypto_base64_encode_v1(input, sizeof(input), out, 4, &len) || len || out[0] != 0xa5)
        return 21;
    if (!rut_crypto_base64_encode_v1(input, sizeof(input), out, sizeof(out), &len) || len != 4 ||
        out[0] != 'Y' || out[1] != 'W' || out[2] != 'J' || out[3] != 'j' || out[4] != 0)
        return 22;
    rut_crypto_clear_v1(out, sizeof(out));
    for (uint32_t i = 0; i < sizeof(out); ++i)
        if (out[i] != 0) return 23;
    out[0] = 0xa5;
    if (rut_crypto_digest_hex_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 0, out, 63, &len) ||
        len || out[0] != 0xa5)
        return 24;
    static const char hex_expected[] =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    if (!rut_crypto_digest_hex_v1(
            RUT_CRYPTO_SHA256_V1, input, sizeof(input), NULL, 0, 0, out, sizeof(out), &len) ||
        len != 64)
        return 25;
    for (uint32_t i = 0; i < len; ++i)
        if (out[i] != (uint8_t)hex_expected[i]) return 26;
    /* AES-256-GCM large payload round-trip above the 16,352-byte ordinary slice boundary
     * and up to the 65,536-byte limit, plus tamper and over-limit checks. */
    static const uint8_t gcm_key[32] = {0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
                                        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
                                        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
                                        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08};
    static const uint8_t gcm_nonce[12] = {
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};
    static const uint8_t gcm_aad[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    static uint8_t gcm_plain[65537];
    static uint8_t gcm_sealed[65552];
    static uint8_t gcm_opened[65536];
    for (size_t i = 0; i < sizeof(gcm_plain); ++i) {
        const size_t byte_val = (i * 37u + 11u) & 0xffu;
        gcm_plain[i] = byte_val;
    }
    static const rut_crypto_size_v1 kLargeSizes[] = {16384u, 65536u};
    for (size_t s = 0; s < 2; ++s) {
        const rut_crypto_size_v1 plen = kLargeSizes[s];
        rut_crypto_size_v1 slen = 0;
        rut_crypto_size_v1 olen = 0;
        if (!rut_crypto_aes_gcm_seal_v1(gcm_key,
                                        sizeof(gcm_key),
                                        gcm_nonce,
                                        sizeof(gcm_nonce),
                                        gcm_plain,
                                        plen,
                                        gcm_aad,
                                        sizeof(gcm_aad),
                                        gcm_sealed,
                                        sizeof(gcm_sealed),
                                        &slen) ||
            slen != plen + 16u)
            return 27;
        if (!rut_crypto_aes_gcm_open_v1(gcm_key,
                                        sizeof(gcm_key),
                                        gcm_nonce,
                                        sizeof(gcm_nonce),
                                        gcm_sealed,
                                        slen,
                                        gcm_aad,
                                        sizeof(gcm_aad),
                                        gcm_opened,
                                        sizeof(gcm_opened),
                                        &olen) ||
            olen != plen)
            return 28;
        for (size_t i = 0; i < plen; ++i)
            if (gcm_opened[i] != gcm_plain[i]) return 29;
        gcm_sealed[slen - 1u] ^= 0x01u;
        if (rut_crypto_aes_gcm_open_v1(gcm_key,
                                       sizeof(gcm_key),
                                       gcm_nonce,
                                       sizeof(gcm_nonce),
                                       gcm_sealed,
                                       slen,
                                       gcm_aad,
                                       sizeof(gcm_aad),
                                       gcm_opened,
                                       sizeof(gcm_opened),
                                       &olen) ||
            olen != 0)
            return 30;
    }
    rut_crypto_size_v1 over_len = 999;
    if (rut_crypto_aes_gcm_seal_v1(gcm_key,
                                   sizeof(gcm_key),
                                   gcm_nonce,
                                   sizeof(gcm_nonce),
                                   gcm_plain,
                                   sizeof(gcm_plain),
                                   gcm_aad,
                                   sizeof(gcm_aad),
                                   gcm_sealed,
                                   sizeof(gcm_sealed),
                                   &over_len) ||
        over_len != 0)
        return 31;
    return 0;
}
