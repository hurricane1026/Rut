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

[[nodiscard]] bool equal(Str a, const char* b, i64 length) {
    StrLength size;
    return a.ptr && b && size.try_set(length) && a.len.value() == length &&
           __builtin_memcmp(a.ptr, b, size.to_u64()) == 0;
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
    for (i64 i = 0; i < target.len.value(); ++i) {
        const u8 kC = byte_value(target.ptr[i]);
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
    for (i64 i = 0; i < auth.len.value(); ++i) {
        const u8 kC = byte_value(auth.ptr[i]);
        if (kC == '\r' || kC == '\n' || kC == 0) return false;
    }

    i64 pos = 10;
    i64 count = 0;
    while (pos < auth.len.value()) {
        if (count != 0) {
            while (pos < auth.len.value() && (auth.ptr[pos] == ' ' || auth.ptr[pos] == '\t')) ++pos;
        }
        const i64 kNameBegin = pos;
        while (pos < auth.len.value() && ((auth.ptr[pos] >= 'a' && auth.ptr[pos] <= 'z') ||
                                          (auth.ptr[pos] >= 'A' && auth.ptr[pos] <= 'Z')))
            ++pos;
        if (kNameBegin == pos || pos >= auth.len.value() || auth.ptr[pos] != '=') return false;
        ++pos;
        if (pos >= auth.len.value() || auth.ptr[pos] != '"') return false;
        ++pos;
        const Str kName = auth.slice(kNameBegin, pos - 2);
        const i64 kValueBegin = pos;
        while (pos < auth.len.value() && auth.ptr[pos] != '"') {
            const u8 kC = byte_value(auth.ptr[pos]);
            if (kC < 0x20 || kC > 0x7e || kC == '\\' || kC == ',') return false;
            ++pos;
        }
        if (pos >= auth.len.value()) return false;
        const Str kValue = auth.slice(kValueBegin, pos);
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
    auto leap_years = [](auto y) -> i64 {
        return (y.template divided_by<4>() - y.template divided_by<100>() +
                y.template divided_by<400>())
            .value();
    };
    range_int<1970, __int128_t{UINT32_MAX} + 1> bounded_year;
    if (!bounded_year.try_set(year)) return false;
    i64 days = (bounded_year - range_constant<1970>()).scaled_by<365>().value() +
               leap_years(bounded_year - range_constant<1>()) - leap_years(range_constant<1969>());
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

[[nodiscard]] bool matches_canonical_base64(Str value, const u8* bytes, i64 length) {
    using CryptoSpanSize = decltype(rut_crypto_span_v1::len);
    range_int<0, range_constant<kDigestSize>().value() + 1> bounded_length;
    if (!bounded_length.try_set(length)) return false;
    u8 expected[range_constant<kBase64Size>().value() + 1]{};
    CryptoSpanSize expected_len = 0;
    const bool kEncoded = rut_crypto_base64_encode_v1(bytes,
                                                      bounded_length.to<CryptoSpanSize>(),
                                                      expected,
                                                      sizeof(expected),
                                                      &expected_len) != 0;
    const bool kMatches =
        kEncoded && expected_len == value.len.value() &&
        rut_crypto_equal_v1(reinterpret_cast<const u8*>(value.ptr), expected, expected_len) != 0;
    rut_crypto_clear_v1(expected, sizeof(expected));
    return kMatches;
}

}  // namespace

[[nodiscard]] bool signed_request_key_id_valid(Str id) {
    if (!id.ptr || id.len.value() <= 0 || id.len.value() > 128) return false;
    for (i64 i = 0; i < id.len.value(); ++i) {
        const u8 kC = byte_value(id.ptr[i]);
        if (kC < 0x21 || kC > 0x7e || kC == '"' || kC == '\\' || kC == ',') return false;
    }
    return true;
}

bool signed_request_hmac_sha256_valid(Str method,
                                      Str request_target,
                                      Str authorization,
                                      Str date,
                                      Str digest,
                                      Str raw_body,
                                      Str trusted_key_id,
                                      Str trusted_secret,
                                      i64 unix_seconds) {
    using CryptoSpanSize = decltype(rut_crypto_span_v1::len);
    range_int<0, range_constant<kMaxBody>().value() + 1> body_len;
    range_int<1, 4097> secret_len;
    if (!supported_method(method) || !valid_target(request_target) || !trusted_key_id.ptr ||
        !signed_request_key_id_valid(trusted_key_id) || !trusted_secret.ptr ||
        !secret_len.try_set(trusted_secret.len.value()) ||
        (!raw_body.ptr && raw_body.len.value()) || !body_len.try_set(raw_body.len.value()))
        return false;

    AuthFields fields{};
    if (!parse_authorization(authorization, fields) ||
        !signed_request_key_id_valid(fields.key_id) || !fields.key_id.eq(trusted_key_id) ||
        !equal(fields.algorithm, "hmac-sha256", 11) ||
        !equal(fields.headers, "@request-target date digest", 27))
        return false;
    if (!fields.signature.ptr || fields.signature.len.value() != kBase64Size) return false;

    u64 date_seconds = 0;
    if (!parse_http_date(date, date_seconds) || !fresh_enough(date_seconds, unix_seconds))
        return false;

    u8 body_hash[kDigestSize]{};
    CryptoSpanSize body_hash_len = 0;
    if (!rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1,
                              reinterpret_cast<const u8*>(raw_body.ptr),
                              body_len.to<CryptoSpanSize>(),
                              nullptr,
                              0,
                              0,
                              body_hash,
                              sizeof(body_hash),
                              &body_hash_len) ||
        body_hash_len != sizeof(body_hash))
        return false;
    u8 expected_digest[range_constant<kBase64Size>().value() + 1]{};
    CryptoSpanSize expected_digest_len = 0;
    const bool kDigestEncoded = rut_crypto_base64_encode_v1(body_hash,
                                                            sizeof(body_hash),
                                                            expected_digest,
                                                            sizeof(expected_digest),
                                                            &expected_digest_len) != 0;
    static constexpr char kDigestPrefix[] = "SHA-256=";
    const bool kDigestMatches =
        digest.ptr && kDigestEncoded && expected_digest_len == kBase64Size &&
        digest.len.value() ==
            (range_constant<sizeof(kDigestPrefix) - 1>() + range_constant<kBase64Size>()).value() &&
        __builtin_memcmp(digest.ptr, kDigestPrefix, sizeof(kDigestPrefix) - 1) == 0 &&
        rut_crypto_equal_v1(reinterpret_cast<const u8*>(
                                digest.ptr + range_constant<sizeof(kDigestPrefix) - 1>().index()),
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
    range_int<1, 129> key_id_len;
    range_int<1, 8> method_len;
    range_int<1, range_constant<kMaxTarget>().value() + 1> target_len;
    range_int<29, 30> date_len;
    if (!key_id_len.try_set(trusted_key_id.len.value()) ||
        !method_len.try_set(method.len.value()) ||
        !target_len.try_set(request_target.len.value()) || !date_len.try_set(date.len.value()))
        return false;
    const rut_crypto_span_v1 kParts[] = {
        {reinterpret_cast<const u8*>(trusted_key_id.ptr), key_id_len.to<CryptoSpanSize>()},
        {kLf, sizeof(kLf)},
        {reinterpret_cast<const u8*>(method.ptr), method_len.to<CryptoSpanSize>()},
        {kSpace, sizeof(kSpace)},
        {reinterpret_cast<const u8*>(request_target.ptr), target_len.to<CryptoSpanSize>()},
        {kLf, sizeof(kLf)},
        {kDatePrefix, sizeof(kDatePrefix)},
        {reinterpret_cast<const u8*>(date.ptr), date_len.to<CryptoSpanSize>()},
        {kLf, sizeof(kLf)},
        {kDigestLinePrefix, sizeof(kDigestLinePrefix)},
        {kDigestPrefixBytes, sizeof(kDigestPrefixBytes) - 1},
        {reinterpret_cast<const u8*>(digest.ptr +
                                     range_constant<sizeof(kDigestPrefix) - 1>().index()),
         kBase64Size},
        {kLf, sizeof(kLf)},
    };
    u8 mac[kDigestSize]{};
    CryptoSpanSize mac_len = 0;
    const bool kComputed =
        rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                   kParts,
                                   sizeof(kParts) / sizeof(kParts[0]),
                                   reinterpret_cast<const u8*>(trusted_secret.ptr),
                                   secret_len.to<CryptoSpanSize>(),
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
