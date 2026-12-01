#include "rut/runtime/signed_request.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"

namespace rut {
namespace {

constexpr u32 kMaxAuth = 4096;
constexpr u32 kMaxTarget = 8192;
constexpr u32 kMaxBody = 1024 * 1024;
constexpr u32 kDigestSize = 32;
constexpr u32 kBase64Size = 44;

[[nodiscard]] bool crypto_len(i64 value, u32* out) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked;
    return checked.try_set(value) && checked.to(out);
}

bool equal(Str a, const char* b, u32 length) {
    return a.ptr && a.len.value() == length && __builtin_memcmp(a.ptr, b, length) == 0;
}

bool valid_key_id(Str id) {
    if (!id.ptr || id.len.value() <= 0 || id.len.value() > 128) return false;
    for (u32 i = 0; i < id.len.value(); ++i) {
        const u8 kC = static_cast<u8>(id.ptr[i]);
        if (kC < 0x21 || kC > 0x7e || kC == '"' || kC == '\\' || kC == ',') return false;
    }
    return true;
}

bool supported_method(Str method) {
    return equal(method, "GET", 3) || equal(method, "POST", 4) || equal(method, "PUT", 3) ||
           equal(method, "DELETE", 6) || equal(method, "PATCH", 5) || equal(method, "HEAD", 4) ||
           equal(method, "OPTIONS", 7) || equal(method, "TRACE", 5);
}

bool valid_target(Str target) {
    if (!target.ptr || target.len.value() <= 0 || target.len.value() > kMaxTarget ||
        target.ptr[0] != '/')
        return false;
    for (u32 i = 0; i < target.len.value(); ++i) {
        const u8 kC = static_cast<u8>(target.ptr[i]);
        if (kC <= 0x20 || kC == 0x7f || kC == '#') return false;
    }
    return true;
}

struct AuthFields {
    Str key_id{};
    Str algorithm{};
    Str headers{};
    Str signature{};
    u8 seen = 0;
};

bool parse_authorization(Str auth, AuthFields& out) {
    if (!auth.ptr || auth.len.value() <= 0 || auth.len.value() > kMaxAuth ||
        auth.len.value() < 10 || !equal({auth.ptr, 10}, "Signature ", 10))
        return false;
    for (u32 i = 0; i < auth.len.value(); ++i) {
        const u8 kC = static_cast<u8>(auth.ptr[i]);
        if (kC == '\r' || kC == '\n' || kC == 0) return false;
    }

    u32 pos = 10;
    u32 count = 0;
    while (pos < auth.len.value()) {
        if (count != 0) {
            while (pos < auth.len.value() && (auth.ptr[pos] == ' ' || auth.ptr[pos] == '\t')) ++pos;
        }
        const u32 kNameBegin = pos;
        while (pos < auth.len.value() && ((auth.ptr[pos] >= 'a' && auth.ptr[pos] <= 'z') ||
                                          (auth.ptr[pos] >= 'A' && auth.ptr[pos] <= 'Z')))
            ++pos;
        if (kNameBegin == pos || pos >= auth.len.value() || auth.ptr[pos] != '=') return false;
        ++pos;
        if (pos >= auth.len.value() || auth.ptr[pos] != '"') return false;
        ++pos;
        const Str kName{
            auth.ptr + range_int{kNameBegin}.template to<i64>(),
            u32(range_int{pos}.template to<i64>() - range_int{kNameBegin}.template to<i64>() - 2)};
        const u32 kValueBegin = pos;
        while (pos < auth.len.value() && auth.ptr[pos] != '"') {
            const u8 kC = static_cast<u8>(auth.ptr[pos]);
            if (kC < 0x20 || kC > 0x7e || kC == '\\' || kC == ',') return false;
            ++pos;
        }
        if (pos >= auth.len.value()) return false;
        const Str kValue{
            auth.ptr + range_int{kValueBegin}.template to<i64>(),
            u32(range_int{pos}.template to<i64>() - range_int{kValueBegin}.template to<i64>())};
        ++pos;

        u8 bit = 0;
        Str* target = nullptr;
        if (equal(kName, "keyId", 5)) {
            bit = 1;
            target = &out.key_id;
        } else if (equal(kName, "algorithm", 9)) {
            bit = 2;
            target = &out.algorithm;
        } else if (equal(kName, "headers", 7)) {
            bit = 4;
            target = &out.headers;
        } else if (equal(kName, "signature", 9)) {
            bit = 8;
            target = &out.signature;
        } else {
            return false;
        }
        if ((out.seen & bit) != 0) return false;
        out.seen |= bit;
        *target = kValue;
        ++count;

        if (pos == auth.len.value()) break;
        if (auth.ptr[pos] != ',') return false;
        ++pos;
        if (pos == auth.len.value()) return false;
    }
    return count == 4 && out.seen == 15;
}

bool parse_http_date(Str value, u64& seconds) {
    if (!value.ptr || value.len.value() != 29 || value.ptr[3] != ',' || value.ptr[4] != ' ' ||
        value.ptr[7] != ' ' || value.ptr[11] != ' ' || value.ptr[16] != ' ' ||
        value.ptr[19] != ':' || value.ptr[22] != ':' || value.ptr[25] != ' ' ||
        !equal({value.ptr + 26, 3}, "GMT", 3))
        return false;
    const char* p = value.ptr;
    auto number = [&](u32 start, u32 count, u32& result) {
        range_int<0, 10000> parsed;
        for (u32 i = 0; i < count; ++i) {
            const char kC =
                p[range_int{start}.template to<i64>() + range_int{i}.template to<i64>()];
            if (kC < '0' || kC > '9') return false;
            range_int<0, 256> digit;
            if (!digit.try_set(kC - '0')) return false;
            const auto kNext = parsed.scaled_by<10>() + digit;
            if (!parsed.try_set(kNext.value())) return false;
        }
        result = parsed.to<u32>();
        return true;
    };
    u32 day, year, hour, minute, second;
    if (!number(5, 2, day) || !number(12, 4, year) || !number(17, 2, hour) ||
        !number(20, 2, minute) || !number(23, 2, second) || year < 1970 || hour > 23 ||
        minute > 59 || second > 59)
        return false;
    constexpr char kMonths[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    constexpr u32 kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    u32 month = 0;
    while (month < 12 && !equal({p + 8, 3}, kMonths + range_int{month}.template to<i64>() * 3, 3))
        ++month;
    if (month == 12) return false;
    const bool kLeap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (day == 0 || range_int{day}.template to<i64>() >
                        range_int{kDays[month]}.template to<i64>() + (month == 1 && kLeap ? 1 : 0))
        return false;
    auto leap_years = [](u32 y) -> i64 {
        return (range_int{y / 4} - range_int{y / 100} + range_int{y / 400}).template to<i64>();
    };
    i64 days = (range_int{year}.template to<i64>() - 1970) * 365 +
               leap_years(u32(range_int{year}.template to<i64>() - 1)) - leap_years(1969);
    for (u32 i = 0; i < month; ++i)
        days += range_int{kDays[i]}.template to<i64>() + (i == 1 && kLeap ? 1 : 0);
    days += range_int{day}.template to<i64>() - 1;
    constexpr char kWeekdays[] = "SunMonTueWedThuFriSat";
    if (!equal({p, 3}, kWeekdays + range_int{(days + 4) % 7}.template to<i64>() * 3, 3))
        return false;
    const i64 seconds_wide = days * 86400 + range_int{hour}.template to<i64>() * 3600 +
                             range_int{minute}.template to<i64>() * 60 +
                             range_int{second}.template to<i64>();
    seconds = static_cast<u64>(seconds_wide);
    return true;
}

bool fresh_enough(u64 timestamp, i64 now) {
    if (now <= 0) return false;
    // RUT_INTEGER_RANGE: the untrusted timestamp can use the full u64 range.
    const auto kDelta = __int128_t{timestamp} - __int128_t{now};
    return kDelta >= -300 && kDelta <= 300;
}

bool matches_canonical_base64(Str value, const u8* bytes, u32 length) {
    u8 expected[size_t{range_int{kBase64Size}.template to<i64>() + 1}]{};
    u32 expected_len = 0;
    const bool kEncoded =
        rut_crypto_base64_encode_v1(bytes, length, expected, sizeof(expected), &expected_len) != 0;
    const bool kMatches =
        kEncoded && expected_len == value.len.value() &&
        rut_crypto_equal_v1(reinterpret_cast<const u8*>(value.ptr), expected, expected_len) != 0;
    rut_crypto_clear_v1(expected, sizeof(expected));
    return kMatches;
}

}  // namespace

bool signed_request_hmac_sha256_valid(Str method,
                                      Str request_target,
                                      Str authorization,
                                      Str date,
                                      Str digest,
                                      Str raw_body,
                                      Str trusted_key_id,
                                      Str trusted_secret,
                                      i64 unix_seconds) {
    if (!supported_method(method) || !valid_target(request_target) || !trusted_key_id.ptr ||
        !valid_key_id(trusted_key_id) || !trusted_secret.ptr || trusted_secret.len.value() <= 0 ||
        trusted_secret.len.value() > 4096 || (!raw_body.ptr && raw_body.len.value()) ||
        raw_body.len.value() > kMaxBody)
        return false;

    u32 body_len = 0;
    u32 secret_len = 0;
    if (!crypto_len(raw_body.len.value(), &body_len) ||
        !crypto_len(trusted_secret.len.value(), &secret_len))
        return false;

    AuthFields fields{};
    if (!parse_authorization(authorization, fields) || !valid_key_id(fields.key_id) ||
        !fields.key_id.eq(trusted_key_id) || !equal(fields.algorithm, "hmac-sha256", 11) ||
        !equal(fields.headers, "@request-target date digest", 27))
        return false;
    if (!fields.signature.ptr || fields.signature.len.value() != kBase64Size) return false;

    u64 date_seconds = 0;
    if (!parse_http_date(date, date_seconds) || !fresh_enough(date_seconds, unix_seconds))
        return false;

    u8 body_hash[kDigestSize]{};
    u32 body_hash_len = 0;
    if (!rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1,
                              reinterpret_cast<const u8*>(raw_body.ptr),
                              body_len,
                              nullptr,
                              0,
                              0,
                              body_hash,
                              sizeof(body_hash),
                              &body_hash_len) ||
        body_hash_len != sizeof(body_hash))
        return false;
    u8 expected_digest[size_t{range_int{kBase64Size}.template to<i64>() + 1}]{};
    u32 expected_digest_len = 0;
    const bool kDigestEncoded = rut_crypto_base64_encode_v1(body_hash,
                                                            sizeof(body_hash),
                                                            expected_digest,
                                                            sizeof(expected_digest),
                                                            &expected_digest_len) != 0;
    static constexpr char kDigestPrefix[] = "SHA-256=";
    const bool kDigestMatches =
        digest.ptr && kDigestEncoded && expected_digest_len == kBase64Size &&
        digest.len.value() == u32(range_int<(sizeof(kDigestPrefix) - 1),
                                            __int128_t{(sizeof(kDigestPrefix) - 1)} + 1>{}
                                      .template to<i64>() +
                                  range_int{kBase64Size}.template to<i64>()) &&
        __builtin_memcmp(digest.ptr, kDigestPrefix, sizeof(kDigestPrefix) - 1) == 0 &&
        rut_crypto_equal_v1(
            reinterpret_cast<const u8*>(digest.ptr +
                                        range_int<(sizeof(kDigestPrefix) - 1),
                                                  __int128_t{(sizeof(kDigestPrefix) - 1)} + 1>{}
                                            .template to<i64>()),
            expected_digest,
            kBase64Size);
    rut_crypto_clear_v1(body_hash, sizeof(body_hash));
    rut_crypto_clear_v1(expected_digest, sizeof(expected_digest));
    if (!kDigestMatches) return false;

    static constexpr u8 kLf[] = {'\n'};
    static constexpr u8 kSpace[] = {' '};
    static constexpr u8 kDatePrefix[] = {'d', 'a', 't', 'e', ':', ' '};
    static constexpr u8 kDigestLinePrefix[] = {'d', 'i', 'g', 'e', 's', 't', ':', ' '};
    static constexpr u8 kDigestPrefixBytes[] = "SHA-256=";
    u32 key_id_len = 0;
    u32 method_len = 0;
    u32 target_len = 0;
    u32 date_len = 0;
    if (!crypto_len(trusted_key_id.len.value(), &key_id_len) ||
        !crypto_len(method.len.value(), &method_len) ||
        !crypto_len(request_target.len.value(), &target_len) ||
        !crypto_len(date.len.value(), &date_len))
        return false;
    const rut_crypto_span_v1 kParts[] = {
        {reinterpret_cast<const u8*>(trusted_key_id.ptr), key_id_len},
        {kLf, sizeof(kLf)},
        {reinterpret_cast<const u8*>(method.ptr), method_len},
        {kSpace, sizeof(kSpace)},
        {reinterpret_cast<const u8*>(request_target.ptr), target_len},
        {kLf, sizeof(kLf)},
        {kDatePrefix, sizeof(kDatePrefix)},
        {reinterpret_cast<const u8*>(date.ptr), date_len},
        {kLf, sizeof(kLf)},
        {kDigestLinePrefix, sizeof(kDigestLinePrefix)},
        {kDigestPrefixBytes, sizeof(kDigestPrefixBytes) - 1},
        {reinterpret_cast<const u8*>(digest.ptr + sizeof(kDigestPrefix) - 1), kBase64Size},
        {kLf, sizeof(kLf)},
    };
    u8 mac[kDigestSize]{};
    u32 mac_len = 0;
    const bool kComputed =
        rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                   kParts,
                                   sizeof(kParts) / sizeof(kParts[0]),
                                   reinterpret_cast<const u8*>(trusted_secret.ptr),
                                   secret_len,
                                   1,
                                   mac,
                                   sizeof(mac),
                                   &mac_len) != 0 &&
        mac_len == sizeof(mac);
    const bool kValid = kComputed && matches_canonical_base64(fields.signature, mac, mac_len);
    rut_crypto_clear_v1(mac, sizeof(mac));
    return kValid;
}

}  // namespace rut
