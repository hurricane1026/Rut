#include "rut/runtime/hash.h"

#include "crypto_hash_internal.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/crypto_c.h"
#include <utility>

namespace rut {
[[nodiscard]] static bool try_legacy_len(i64 length, u32* out) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked;
    return checked.try_set(length) && checked.to(out);
}
static_assert(std::to_underlying(HashAlgorithm::Md5) == RUT_CRYPTO_MD5_V1);
static_assert(std::to_underlying(HashAlgorithm::Sha1) == RUT_CRYPTO_SHA1_V1);
static_assert(std::to_underlying(HashAlgorithm::Sha224) == RUT_CRYPTO_SHA224_V1);
static_assert(std::to_underlying(HashAlgorithm::Sha256) == RUT_CRYPTO_SHA256_V1);
static_assert(std::to_underlying(HashAlgorithm::Sha384) == RUT_CRYPTO_SHA384_V1);
static_assert(std::to_underlying(HashAlgorithm::Sha512) == RUT_CRYPTO_SHA512_V1);
bool hash_digest(HashAlgorithm algorithm,
                 Str data,
                 Str key,
                 bool keyed,
                 u8* output,
                 u32 capacity,
                 u32& output_len) {
    return hash_digest_parts(algorithm, &data, 1, key, keyed, output, capacity, output_len);
}

bool hash_digest_parts(HashAlgorithm algorithm,
                       const Str* parts,
                       u32 count,
                       Str key,
                       bool keyed,
                       u8* output,
                       u32 capacity,
                       u32& output_len) {
    output_len = 0;
    checked_index_range<16> slots;
    if ((!parts && count) || !checked_index_range<16>::try_make(count, &slots)) return false;
    rut_crypto_span_v1 spans[16]{};
    for (const auto slot : slots) {
        u32 length = 0;
        if (!try_legacy_len(parts[slot.index()].len.value(), &length)) return false;
        spans[slot.index()] = {reinterpret_cast<const u8*>(parts[slot.index()].ptr), length};
    }
    u32 key_len = 0;
    if (!try_legacy_len(key.len.value(), &key_len)) return false;
    return rut_crypto_digest_unbounded_internal(std::to_underlying(algorithm),
                                                spans,
                                                count,
                                                reinterpret_cast<const u8*>(key.ptr),
                                                key_len,
                                                keyed ? 1u : 0u,
                                                output,
                                                capacity,
                                                &output_len);
}

bool hash_hex(HashAlgorithm algorithm,
              Str data,
              Str key,
              bool keyed,
              char (&output)[kMaxHashHexBytes],
              u32& output_len) {
    u32 data_len = 0;
    u32 key_len = 0;
    if (!try_legacy_len(data.len.value(), &data_len) || !try_legacy_len(key.len.value(), &key_len))
        return false;
    return rut_crypto_digest_hex_v1(std::to_underlying(algorithm),
                                    reinterpret_cast<const u8*>(data.ptr),
                                    data_len,
                                    keyed ? reinterpret_cast<const u8*>(key.ptr) : nullptr,
                                    keyed ? key_len : 0,
                                    keyed ? 1u : 0u,
                                    reinterpret_cast<u8*>(output),
                                    sizeof(output),
                                    &output_len);
}

}  // namespace rut
