#include "rut/runtime/password.h"

#include "password_internal.h"
#include "rut/common/types.h"
#include "rut/runtime/hash.h"

#include <openssl/crypto.h>
#include <stddef.h>
#ifdef __linux__
#include <sys/random.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#else
#include <unistd.h>
#endif

namespace rut {
namespace {
constexpr auto kPrefix = lit_str("$rut-pbkdf2-sha256$600000$");
constexpr char kHex[] = "0123456789abcdef";
constexpr auto kPrefixBytes = range_int<26, 27>{};
static_assert(kPrefix.len.value() == kPrefixBytes.value());
static_assert(
    kPasswordRecordBytes ==
    (kPrefixBytes + range_int<32, 33>{} + range_int<1, 2>{} + range_int<64, 65>{}).value());

bool valid_password(Str password) {
    return password.ptr && password.len.value() > 0 && password.len.value() <= kPasswordMaxBytes;
}

// RFC 8018 PBKDF2, one 32-byte block, using the existing allocation-free HMAC.
// Intermediate keys and the HMAC implementation's internal scratch are wiped.
bool derive(Str password, Str salt, u8 (&result)[32]) {
    const char kCounter[4] = {0, 0, 0, 1};
    const Str kParts[] = {salt, {kCounter, 4}};
    u8 u[32]{};
    u32 length = 0;
    bool ok = hash_digest_parts(HashAlgorithm::Sha256, kParts, 2, password, true, u, 32, length);
    if (ok) {
        for (i64 j = 0; j < 32; ++j) result[j] = u[j];
        for (u32 i = 1; i < kPasswordIterations; ++i) {
            // hash_digest stages its result before writing output, allowing the
            // previous U value to be consumed before replacement.
            if (!hash_digest(HashAlgorithm::Sha256,
                             {reinterpret_cast<const char*>(u), 32},
                             password,
                             true,
                             u,
                             32,
                             length)) {
                ok = false;
                break;
            }
            for (i64 j = 0; j < 32; ++j) result[j] ^= u[j];
        }
    }
    OPENSSL_cleanse(u, sizeof(u));
    return ok;
}

void hex(const u8* bytes, i64 count, char* output) {
    if (count < 0 || (count > 0 && (!bytes || !output))) return;
    for (i64 i = 0; i < count; ++i) {
        const i64 offset = i * 2;
        output[offset] = kHex[bytes[i] >> 4];
        output[offset + 1] = kHex[bytes[i] & 15];
    }
}

int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

[[nodiscard]] bool unhex(const char* input, i64 count, u8* output) {
    if (count < 0 || (count > 0 && (!input || !output))) return false;
    for (i64 i = 0; i < count; ++i) {
        const i64 offset = i * 2;
        const int kA = nibble(input[offset]);
        const int kB = nibble(input[offset + 1]);
        if (kA < 0 || kB < 0) return false;
        output[i] = static_cast<u8>((kA << 4) | kB);
    }
    return true;
}
}  // namespace

bool password_hash(Str password, Str salt, char* output, u32 capacity, u32& output_len) {
    output_len = 0;
    if (!valid_password(password) || !salt.ptr || salt.len.value() != kPasswordSaltBytes ||
        !output || capacity < kPasswordRecordBytes)
        return false;
    u8 key[32]{};
    // Stage the record so even overlapping input/output cannot overwrite salt.
    char record[kPasswordRecordBytes];
    const bool kOk = derive(password, salt, key);
    if (kOk) {
        for (i64 i = 0; i < kPrefix.len.value(); ++i) record[i] = kPrefix.ptr[i];
        hex(reinterpret_cast<const u8*>(salt.ptr),
            kPasswordSaltBytes,
            record + kPrefixBytes.index());
        record[(kPrefixBytes + range_int<32, 33>{}).index()] = '$';
        hex(key, 32, record + (kPrefixBytes + range_int<33, 34>{}).index());
        constexpr i64 kRecordBytes = range_constant<kPasswordRecordBytes>().value();
        for (i64 i = 0; i < kRecordBytes; ++i) output[i] = record[i];
        output_len = kPasswordRecordBytes;
    }
    OPENSSL_cleanse(key, sizeof(key));
    return kOk;
}

bool password_hash(Str password, char* output, u32 capacity, u32& output_len) {
    return detail::password_hash_random(
        password, output, capacity, output_len, [](u8* bytes, u32 count) -> i32 {
#ifdef __linux__
            return static_cast<i32>(getrandom(bytes, count, GRND_NONBLOCK));
#else
            return getentropy(bytes, count) == 0 ? static_cast<i32>(count) : -1;
#endif
        });
}

bool password_verify(Str password, Str record) {
    if (!valid_password(password) || !record.ptr || record.len.value() != kPasswordRecordBytes ||
        !Str{record.ptr, kPrefix.len.value()}.eq(kPrefix) ||
        record.ptr[(kPrefixBytes + range_int<32, 33>{}).index()] != '$')
        return false;
    u8 salt[kPasswordSaltBytes]{};
    u8 expected[32]{};
    if (!unhex(record.ptr + kPrefixBytes.index(), kPasswordSaltBytes, salt) ||
        !unhex(record.ptr + (kPrefixBytes + range_int<33, 34>{}).index(), 32, expected))
        return false;
    u8 key[32]{};
    const bool kOk = derive(password, {reinterpret_cast<const char*>(salt), sizeof(salt)}, key) &&
                     CRYPTO_memcmp(key, expected, sizeof(key)) == 0;
    OPENSSL_cleanse(key, sizeof(key));
    return kOk;
}
}  // namespace rut
