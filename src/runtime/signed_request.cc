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

bool valid_key_id(Str id) {
    range_int<1, 129> length;
    if (!id.ptr || !length.try_set(id.len.value())) return false;
    range_int<0, 129> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, 128> body;
        if (!body.try_set(cursor.value())) return false;
        const u8 kC = byte_value(id.ptr[body.index()]);
        if (kC < 0x21 || kC > 0x7e || kC == '"' || kC == '\\' || kC == ',') return false;
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }
    return true;
}

bool supported_method(Str method) {
    return equal(method, "GET", 3) || equal(method, "POST", 4) || equal(method, "PUT", 3) ||
           equal(method, "DELETE", 6) || equal(method, "PATCH", 5) || equal(method, "HEAD", 4) ||
           equal(method, "OPTIONS", 7) || equal(method, "TRACE", 5);
}

bool valid_target(Str target) {
    using TargetLength = range_int<1, __int128_t{kMaxTarget} + 1>;
    TargetLength length;
    if (!target.ptr || !length.try_set(target.len.value()) || target.ptr[0] != '/') return false;
    range_int<0, __int128_t{kMaxTarget} + 1> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, kMaxTarget> body;
        if (!body.try_set(cursor.value())) return false;
        const u8 kC = byte_value(target.ptr[body.index()]);
        if (kC <= 0x20 || kC == 0x7f || kC == '#') return false;
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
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
    using AuthLength = range_int<1, __int128_t{kMaxAuth} + 1>;
    using Cursor = range_int<0, __int128_t{kMaxAuth} + 1>;
    AuthLength length;
    if (!auth.ptr || !length.try_set(auth.len.value()) || length.value() < 10 ||
        !equal({auth.ptr, 10}, "Signature ", 10))
        return false;
    Cursor cursor;
    while (cursor.value() < length.value()) {
        range_int<0, kMaxAuth> body;
        if (!body.try_set(cursor.value())) return false;
        const u8 kC = byte_value(auth.ptr[body.index()]);
        if (kC == '\r' || kC == '\n' || kC == 0) return false;
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }

    if (!cursor.try_set(10)) return false;
    range_int<0, 5> count;
    auto advance = [&](Cursor& position) {
        range_int<0, kMaxAuth> body;
        if (!body.try_set(position.value())) return false;
        const auto next = body + range_constant<1>();
        return position.try_set(next.value());
    };
    while (cursor.value() < length.value()) {
        if (count.value() != 0) {
            while (cursor.value() < length.value()) {
                range_int<0, kMaxAuth> body;
                if (!body.try_set(cursor.value())) return false;
                if (auth.ptr[body.index()] != ' ' && auth.ptr[body.index()] != '\t') break;
                if (!advance(cursor)) return false;
            }
        }
        const Cursor kNameBegin = cursor;
        while (cursor.value() < length.value()) {
            range_int<0, kMaxAuth> body;
            if (!body.try_set(cursor.value())) return false;
            const u8 kC = byte_value(auth.ptr[body.index()]);
            if (!((kC >= 'a' && kC <= 'z') || (kC >= 'A' && kC <= 'Z'))) break;
            if (!advance(cursor)) return false;
        }
        if (kNameBegin.value() == cursor.value() || cursor.value() >= length.value()) return false;
        range_int<0, kMaxAuth> name_end;
        if (!name_end.try_set(cursor.value())) return false;
        if (auth.ptr[name_end.index()] != '=') return false;
        if (!advance(cursor) || cursor.value() >= length.value()) return false;
        range_int<0, kMaxAuth> quote;
        if (!quote.try_set(cursor.value()) || auth.ptr[quote.index()] != '"') return false;
        if (!advance(cursor)) return false;
        const Str kName = auth.slice(kNameBegin.value(), name_end.value());
        const Cursor kValueBegin = cursor;
        while (cursor.value() < length.value()) {
            range_int<0, kMaxAuth> body;
            if (!body.try_set(cursor.value())) return false;
            if (auth.ptr[body.index()] == '"') break;
            const u8 kC = byte_value(auth.ptr[body.index()]);
            if (kC < 0x20 || kC > 0x7e || kC == '\\' || kC == ',') return false;
            if (!advance(cursor)) return false;
        }
        if (cursor.value() >= length.value()) return false;
        const Str kValue = auth.slice(kValueBegin.value(), cursor.value());
        if (!advance(cursor)) return false;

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
        const auto next_count = count + range_constant<1>();
        if (!count.try_set(next_count.value())) return false;

        if (cursor.value() == length.value()) break;
        range_int<0, kMaxAuth> separator;
        if (!separator.try_set(cursor.value()) || auth.ptr[separator.index()] != ',') return false;
        if (!advance(cursor) || cursor.value() == length.value()) return false;
    }
    return count.value() == 4 && out.seen == 15;
}

bool parse_http_date(Str value, u64& seconds) {
    if (!value.ptr || value.len.value() != 29 || value.ptr[3] != ',' || value.ptr[4] != ' ' ||
        value.ptr[7] != ' ' || value.ptr[11] != ' ' || value.ptr[16] != ' ' ||
        value.ptr[19] != ':' || value.ptr[22] != ':' || value.ptr[25] != ' ' ||
        !equal({value.ptr + 26, 3}, "GMT", 3))
        return false;
    const char* p = value.ptr;
    auto number = [&](u32 start, u32 count, u32& result) {
        using DatePosition = range_int<0, 30>;
        DatePosition kStart;
        DatePosition kCount;
        DatePosition kEnd;
        if (!kStart.try_set(start) || !kCount.try_set(count) ||
            !kEnd.try_set((kStart + kCount).value())) {
            return false;
        }
        range_int<0, 10000> parsed;
        DatePosition cursor;
        if (!cursor.try_set(kStart.value())) return false;
        while (cursor.value() < kEnd.value()) {
            range_int<0, 29> body_cursor;
            if (!body_cursor.try_set(cursor.value())) return false;
            const char kC = p[body_cursor.index()];
            if (kC < '0' || kC > '9') return false;
            using AsciiDigit = range_int<'0', '9' + 1>;
            AsciiDigit ascii_digit;
            if (!ascii_digit.try_set(byte_value(kC))) return false;
            const auto digit = ascii_digit - range_constant<'0'>();
            const auto kNext = parsed.scaled_by<10>() + digit;
            if (!parsed.try_set(kNext.value())) return false;
            const auto kCursor = cursor + range_constant<1>();
            if (kCursor.value() == kEnd.value()) break;
            if (!cursor.try_set(kCursor.value())) return false;
        }
        result = parsed.to<u32>();
        return true;
    };
    u32 day, year, hour, minute, second;
    day = 0;
    year = 0;
    hour = 0;
    minute = 0;
    second = 0;
    if (!number(5, 2, day) || !number(12, 4, year) || !number(17, 2, hour) ||
        !number(20, 2, minute) || !number(23, 2, second) || year < 1970 || hour > 23 ||
        minute > 59 || second > 59)
        return false;
    constexpr char kMonths[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    constexpr u32 kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    using Year = range_int<1970, 10000>;
    using MonthCursor = range_int<0, 13>;
    using Month = range_int<0, 12>;
    Year bounded_year;
    MonthCursor month_cursor;
    while (month_cursor.value() < 12) {
        Month month_body;
        if (!month_body.try_set(month_cursor.value())) return false;
        const auto kMonthOffset = month_body * range_constant<3>();
        if (equal({p + 8, 3}, kMonths + kMonthOffset.index(), 3)) break;
        const auto kNext = month_cursor + range_constant<1>();
        if (!month_cursor.try_set(kNext.value())) return false;
    }
    if (!bounded_year.try_set(year) || month_cursor.value() == 12) return false;
    Month month;
    if (!month.try_set(month_cursor.value())) return false;
    range_int<1, 32> bounded_day;
    range_int<0, 24> bounded_hour;
    range_int<0, 60> bounded_minute;
    range_int<0, 60> bounded_second;
    if (!bounded_day.try_set(day) || !bounded_hour.try_set(hour) ||
        !bounded_minute.try_set(minute) || !bounded_second.try_set(second))
        return false;
    const bool kLeap = bounded_remainder<4>(bounded_year.to_u64()).value() == 0 &&
                       (bounded_remainder<100>(bounded_year.to_u64()).value() != 0 ||
                        bounded_remainder<400>(bounded_year.to_u64()).value() == 0);
    range_int<28, 32> base_month_days;
    if (!base_month_days.try_set(kDays[month.index()])) return false;
    range_int<0, 2> leap_extra;
    if (!leap_extra.try_set(kLeap ? 1 : 0)) return false;
    const auto kMonthDaysWide = base_month_days + leap_extra;
    range_int<1, 32> month_days;
    if (!month_days.try_set((month.value() == 1 ? kMonthDaysWide : base_month_days).value()) ||
        bounded_day.value() > month_days.value())
        return false;
    auto leap_years = [](auto y) {
        return y.template divided_by<4>() - y.template divided_by<100>() +
               y.template divided_by<400>();
    };
    range_int<0, 2932897> days;
    const auto kYearDays = (bounded_year - range_constant<1970>()).scaled_by<365>();
    range_int<0, 2930586> year_days;
    if (!year_days.try_set(kYearDays.value()) || !days.try_set(year_days.value())) return false;
    const auto kLeapDifference =
        leap_years(bounded_year - range_constant<1>()) - leap_years(range_constant<1969>());
    range_int<0, 1948> leap_days;
    if (!leap_days.try_set(kLeapDifference.value()) || !days.try_set((days + leap_days).value()))
        return false;
    range_int<0, 336> month_days_before;
    for (MonthCursor cursor; cursor.value() < month.value();) {
        Month month_index;
        if (!month_index.try_set(cursor.value())) return false;
        range_int<28, 32> base_days_in_month;
        if (!base_days_in_month.try_set(kDays[month_index.index()])) return false;
        const auto kDaysInMonthWide =
            base_days_in_month + (month_index.value() == 1 ? leap_extra : range_constant<0>());
        range_int<0, 32> kDaysInMonth;
        if (!kDaysInMonth.try_set(kDaysInMonthWide.value()) ||
            !month_days_before.try_set((month_days_before + kDaysInMonth).value()))
            return false;
        const auto kNext = cursor + range_constant<1>();
        if (kNext.value() == month.value()) break;
        if (!cursor.try_set(kNext.value())) return false;
    }
    if (!days.try_set((days + month_days_before).value())) return false;
    range_int<0, 32> day_offset;
    if (!day_offset.try_set((bounded_day - range_constant<1>()).value()) ||
        !days.try_set((days + day_offset).value()))
        return false;
    constexpr char kWeekdays[] = "SunMonTueWedThuFriSat";
    const auto kWeekday = bounded_remainder<7>((days + range_constant<4>()).to_u64());
    const auto kWeekdayOffset = kWeekday * range_constant<3>();
    if (!equal({p, 3}, kWeekdays + kWeekdayOffset.index(), 3)) return false;
    using Seconds = range_int<0, 253402300800LL>;
    const auto kSecondsWide = days.scaled_by<86400>() + bounded_hour.scaled_by<3600>() +
                              bounded_minute.scaled_by<60>() + bounded_second;
    Seconds bounded_seconds;
    if (!bounded_seconds.try_set(kSecondsWide.value())) return false;
    seconds = bounded_seconds.to_u64();
    return true;
}

[[nodiscard]] bool fresh_enough(u64 timestamp, i64 now) {
    if (now <= 0) return false;
    const u64 kNow = range_int{now}.max(range_constant<0>()).to_u64();
    u64 delta = 0;
    if (timestamp >= kNow) return !sub_overflow(timestamp, kNow, &delta) && delta <= 300;
    return !sub_overflow(kNow, timestamp, &delta) && delta <= 300;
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
        kEncoded && range_int{expected_len}.value() == value.len.value() &&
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
    using CryptoSpanSize = decltype(rut_crypto_span_v1::len);
    range_int<0, range_constant<kMaxBody>().value() + 1> body_len;
    range_int<1, 4097> secret_len;
    if (!supported_method(method) || !valid_target(request_target) || !trusted_key_id.ptr ||
        !valid_key_id(trusted_key_id) || !trusted_secret.ptr ||
        !secret_len.try_set(trusted_secret.len.value()) ||
        (!raw_body.ptr && raw_body.len.value()) || !body_len.try_set(raw_body.len.value()))
        return false;

    AuthFields fields{};
    if (!parse_authorization(authorization, fields) || !valid_key_id(fields.key_id) ||
        !fields.key_id.eq(trusted_key_id) || !equal(fields.algorithm, "hmac-sha256", 11) ||
        !equal(fields.headers, "@request-target date digest", 27))
        return false;
    if (!fields.signature.ptr ||
        fields.signature.len.value() != range_constant<kBase64Size>().value())
        return false;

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
