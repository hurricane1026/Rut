#include "rut/runtime/password.h"

#include "password_internal.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/hash.h"
#include "safecpp/checked_index_range.h"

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
    range_constant<kPasswordRecordBytes>().value() ==
    (kPrefixBytes + range_int<32, 33>{} + range_int<1, 2>{} + range_int<64, 65>{}).value());

bool valid_password(Str password) {
    return password.ptr && password.len.value() > 0 &&
           password.len.value() <= range_constant<kPasswordMaxBytes>().value();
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
        for (const auto j : ::safecpp::checked_index_range<32>::constant<32>())
            result[j.index()] = u[j.index()];
        for (::safecpp::range_int<1, __int128_t{kPasswordIterations} + 1> i;
             i < kPasswordIterations;
             ++i) {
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
            for (const auto j : ::safecpp::checked_index_range<32>::constant<32>())
                result[j.index()] ^= u[j.index()];
        }
    }
    OPENSSL_cleanse(u, sizeof(u));
    return ok;
}

[[nodiscard]] bool hex(const u8* bytes, i64 count, char* output) {
    checked_index_range<32> slots;
    if ((count > 0 && (!bytes || !output)) || !checked_index_range<32>::try_make(count, &slots))
        return false;
    for (const auto index : slots) {
        const auto offset = index.scaled_by<2>();
        const auto byte = range_int{bytes[index.index()]};
        output[offset.index()] = byte.divided_by<16>().at(kHex);
        output[(offset + range_constant<1>()).index()] =
            bounded_remainder<16>(byte.to_u64()).at(kHex);
    }
    return true;
}

using HexNibble = range_int<0, 16>;

[[nodiscard]] bool nibble(char c, HexNibble& output) {
    const auto ascii = range_int{c};
    if (c >= '0' && c <= '9') return output.try_set((ascii - range_constant<'0'>()).value());
    if (c >= 'a' && c <= 'f')
        return output.try_set((ascii - range_constant<'a'>() + range_constant<10>()).value());
    return false;
}

[[nodiscard]] bool unhex(const char* input, i64 count, u8* output) {
    checked_index_range<32> slots;
    if ((count > 0 && (!input || !output)) || !checked_index_range<32>::try_make(count, &slots))
        return false;
    for (const auto index : slots) {
        const auto offset = index.scaled_by<2>();
        HexNibble high;
        HexNibble low;
        if (!nibble(input[offset.index()], high) ||
            !nibble(input[(offset + range_constant<1>()).index()], low))
            return false;
        output[index.index()] = (high.scaled_by<16>() + low).to<u8>();
    }
    return true;
}
}  // namespace

bool password_hash(Str password, Str salt, char* output, u32 capacity, u32& output_len) {
    output_len = 0;
    if (!valid_password(password) || !salt.ptr ||
        salt.len.value() != range_constant<kPasswordSaltBytes>().value() || !output ||
        capacity < kPasswordRecordBytes)
        return false;
    u8 key[32]{};
    // Stage the record so even overlapping input/output cannot overwrite salt.
    char record[kPasswordRecordBytes];
    const bool kOk = derive(password, salt, key) &&
                     hex(reinterpret_cast<const u8*>(salt.ptr),
                         kPasswordSaltBytes,
                         record + kPrefixBytes.index()) &&
                     hex(key, 32, record + (kPrefixBytes + range_int<33, 34>{}).index());
    if (kOk) {
        for (::safecpp::range_int<0> i; i < kPrefix.len.value(); ++i)
            record[i.index()] = kPrefix.ptr[i.index()];
        record[(kPrefixBytes + range_int<32, 33>{}).index()] = '$';
        constexpr i64 kRecordBytes = range_constant<kPasswordRecordBytes>().value();
        for (::safecpp::range_int<0, __int128_t{kRecordBytes} + 1> i; i < kRecordBytes; ++i)
            output[i.index()] = record[i.index()];
        output_len = kPasswordRecordBytes;
    }
    OPENSSL_cleanse(key, sizeof(key));
    return kOk;
}

bool password_hash(Str password, char* output, u32 capacity, u32& output_len) {
    return detail::password_hash_random(
        password, output, capacity, output_len, [](u8* bytes, u32 count) -> i32 {
#ifdef __linux__
            int written = -1;
            return range_int{getrandom(bytes, count, GRND_NONBLOCK)}.to(&written) ? written : -1;
#else
            int result = -1;
            return getentropy(bytes, count) == 0 && range_int{count}.to(&result) ? result : -1;
#endif
        });
}

bool password_verify(Str password, Str record) {
    if (!valid_password(password) || !record.ptr ||
        record.len.value() != range_constant<kPasswordRecordBytes>().value() ||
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
