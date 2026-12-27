#include "rut/runtime/http_cache.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"
#include "safecpp/checked_index_range.h"

#include <time.h>

namespace rut {
namespace {

constexpr i64 kMaxBufferedResponse =
    (range_int<HttpCachePolicy::kMaxResponse, __int128_t{HttpCachePolicy::kMaxResponse} + 1>{} -
     range_int<256, 257>{})
        .to<i64>();

[[nodiscard]] u8 ascii_lower(char byte) {
    const u8 c = byte_value(byte);
    using Uppercase = range_int<'A', 'Z' + 1>;
    Uppercase upper;
    if (!upper.try_set(c)) return c;
    return (upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
}

[[nodiscard]] bool valid_name(Str name) {
    if (!name.ptr || !name.len.value()) return false;
    for (::safecpp::range_int<0> i; i < name.len.value(); ++i)
        if (!is_http_tchar(byte_value(name.ptr[i.index()]))) return false;
    return true;
}
[[nodiscard]] bool eq(Str value, const char* text, i64 length) {
    return http_header_name_eq_ci(value.ptr, value.len.value(), text, length);
}
[[nodiscard]] Str trim(Str text) {
    while (text.len.value() && (*text.ptr == ' ' || *text.ptr == '\t')) {
        ++text.ptr;
        if (!text.try_set_len((text.len - ::rut::range_constant<1>()).value())) return text;
    }
    range_int<1, kI64ExclusiveEnd> text_len;
    while (text_len.try_set(text.len.value())) {
        const auto last_slot = text_len - range_constant<1>();
        const char last = text.ptr[last_slot.index()];
        if (last != ' ' && last != '\t') break;
        text.len = last_slot;
    }
    return text;
}
[[nodiscard]] bool decimal(Str text, CacheDeltaSeconds* value) {
    text = trim(text);
    range_int<2, __int128_t{INT64_MAX} + 1> text_len;
    if (text.len.value() >= 2 && text.ptr[0] == '"' && text_len.try_set(text.len.value()) &&
        text.ptr[(text_len - range_constant<1>()).index()] == '"') {
        ++text.ptr;
        text.len = text_len - range_constant<2>();
    }
    if (!text.len.value()) return false;
    CacheDeltaSeconds result;
    constexpr auto kMax = range_constant<UINT32_MAX>();
    for (::safecpp::range_int<0> i; i < text.len.value(); ++i) {
        const char byte = text.ptr[i.index()];
        if (byte < '0' || byte > '9') return false;
        static_assert('0' == 0x30 && '9' == 0x39);
        const auto digit = bounded_remainder<16>(byte_value(byte));
        result = (result.scaled_by<10>() + digit).min(kMax);
    }
    *value = result;
    return true;
}
struct Controls {
    bool blocked = false;
    bool only_cached = false;
    bool max_seen = false;
    bool shared_seen = false;
    bool min_seen = false;
    CacheDeltaSeconds max_age = CacheDeltaSeconds::constant<UINT32_MAX>();
    CacheDeltaSeconds shared_age = CacheDeltaSeconds::constant<UINT32_MAX>();
    CacheDeltaSeconds min_fresh;
};
[[nodiscard]] bool controls(Str text, Controls& out, bool response) {
    using StrByteIndex = range_int<0, INT64_MAX>;
    const auto text_last = text.len - range_constant<1>();
    StrLength begin;
    while (begin < text.len.value()) {
        StrLength end = begin;
        StrByteIndex end_byte;
        bool quoted = false;
        while (end_byte.try_set_at_most(end, text_last)) {
            const char byte = text.ptr[end_byte.index()];
            if (byte == '"') quoted = !quoted;
            if (!quoted && byte == ',') break;
            if (byte == '\\') return false;  // conservative on escaped extension values
            end = end_byte + range_constant<1>();
        }
        if (quoted) return false;
        const Str item = trim(text.slice(begin.value(), end.value()));
        if (!item.len.value()) return false;
        const auto item_last = item.len - range_constant<1>();
        StrLength separator;
        StrByteIndex sep_byte;
        while (sep_byte.try_set_at_most(separator, item_last) && item.ptr[sep_byte.index()] != '=')
            separator = sep_byte + range_constant<1>();
        const Str name = trim({item.ptr, separator});
        if (!valid_name(name)) return false;
        const bool valued = sep_byte.try_set_at_most(separator, item_last);
        if (valued) separator = sep_byte + range_constant<1>();
        const Str value = valued ? trim(item.slice(separator.value(), item.len.value())) : Str{};
        if (eq(name, "no-store", 8) || eq(name, "no-cache", 8) ||
            (response && eq(name, "private", 7)))
            out.blocked = true;
        if (!response && eq(name, "only-if-cached", 14)) {
            if (valued) return false;
            out.only_cached = true;
        }
        CacheDeltaSeconds* target = nullptr;
        bool* seen = nullptr;
        if (eq(name, "max-age", 7)) {
            target = &out.max_age;
            seen = &out.max_seen;
        } else if (response && eq(name, "s-maxage", 8)) {
            target = &out.shared_age;
            seen = &out.shared_seen;
        } else if (!response && eq(name, "min-fresh", 9)) {
            target = &out.min_fresh;
            seen = &out.min_seen;
        }
        if (target) {
            if (!valued || *seen || !decimal(value, target)) return false;
            *seen = true;
        }
        if (!end_byte.try_set_at_most(end, text_last)) break;
        begin = end_byte + range_constant<1>();
        if (begin == text.len.value()) return false;
    }
    return true;
}
[[nodiscard]] bool entity_tag(Str text, Str* opaque) {
    text = trim(text);
    if (text.len.value() >= 2 && text.ptr[0] == 'W' && text.ptr[1] == '/')
        text = text.slice(2, text.len.value());
    range_int<2, kI64ExclusiveEnd> length;
    if (!length.try_set(text.len.value()) || text.ptr[0] != '"' ||
        text.ptr[(length - range_constant<1>()).index()] != '"')
        return false;
    const auto inner = text.slice(1, (length - range_constant<1>()).value());
    checked_index_range<HttpCacheStorage::kMaxResponse> bytes;
    if (!checked_index_range<HttpCacheStorage::kMaxResponse>::try_make(inner.len.value(), &bytes))
        return false;
    for (const auto i : bytes) {
        const auto c = byte_value(inner.ptr[i.index()]);
        if (c == 0x22 || c < 0x21 || c == 0x7f) return false;
    }
    *opaque = inner;
    return true;
}

bool ignored_key_header(Str name) {
    return eq(name, "if-none-match", 13) || eq(name, "cache-control", 13) ||
           eq(name, "pragma", 6) || eq(name, "connection", 10) ||
           eq(name, "proxy-connection", 16) || eq(name, "keep-alive", 10);
}
bool hop_header(Str name) {
    return eq(name, "connection", 10) || eq(name, "proxy-connection", 16) ||
           eq(name, "keep-alive", 10) || eq(name, "transfer-encoding", 17) || eq(name, "te", 2) ||
           eq(name, "trailer", 7) || eq(name, "upgrade", 7);
}
[[nodiscard]] bool token_list(Str text, bool vary) {
    using StrByteIndex = range_int<0, INT64_MAX>;
    const auto text_last = text.len - range_constant<1>();
    StrLength begin;
    while (begin < text.len.value()) {
        StrLength end = begin;
        StrByteIndex end_byte;
        while (end_byte.try_set_at_most(end, text_last) && text.ptr[end_byte.index()] != ',')
            end = end_byte + range_constant<1>();
        const Str name = trim(text.slice(begin.value(), end.value()));
        if (!valid_name(name)) return false;
        if (vary) {
            if (eq(name, "*", 1) || ignored_key_header(name) || hop_header(name)) return false;
        } else if (!eq(name, "close", 5) && !eq(name, "keep-alive", 10))
            return false;
        if (!end_byte.try_set_at_most(end, text_last)) return true;
        begin = end_byte + range_constant<1>();
    }
    return false;
}
[[nodiscard]] u64 hash_bytes(u64 hash, const void* bytes, i64 size) {
    const auto* data = static_cast<const u8*>(bytes);
    for (::safecpp::range_int<0> i; i < size; ++i)
        hash = (ModularBits{hash ^ data[i.index()]} * ModularBits{u64{1099511628211ull}}).bits();
    return hash;
}
[[nodiscard]] bool append(HttpCachePolicy::Key& key, const void* bytes, i64 size) {
    using KeyLength = range_int<0, __int128_t{HttpCachePolicy::kMaxKey} + 1>;
    KeyLength start, length, end;
    if ((size != 0 && !bytes) || !start.try_set(key.len) || !length.try_set(size) ||
        !end.try_set((start + length).value()))
        return false;
    if (size != 0) {
        const auto origin = start.min(range_constant<__int128_t{HttpCachePolicy::kMaxKey} - 1>());
        __builtin_memcpy(key.bytes + origin.index(), bytes, length.to_u64());
    }
    key.len = end.to<u32>();
    return true;
}

using HttpDateSeconds = range_int<0, 1ULL << 40u>;

[[nodiscard]] bool date_pair(const char* text, range_int<0, 100>* out) {
    using Digit = range_int<0, 10>;
    constexpr auto kZeroByte = range_int<'0', '0' + 1>{};
    Digit first, second;
    if (!first.try_set((range_int{byte_value(text[0])} - kZeroByte).value()) ||
        !second.try_set((range_int{byte_value(text[1])} - kZeroByte).value()))
        return false;
    *out = first.scaled_by<10>() + second;
    return true;
}

// IMF-fixdate only. Unsupported/invalid date syntax is a cache bypass, never a
// guess at freshness. No locale, timezone configuration or wall-clock mutation.
[[nodiscard]] bool http_date(Str value, HttpDateSeconds* seconds) {
    if (value.len.value() != 29 || value.ptr[3] != ',' || value.ptr[4] != ' ' ||
        value.ptr[7] != ' ' || value.ptr[11] != ' ' || value.ptr[16] != ' ' ||
        value.ptr[19] != ':' || value.ptr[22] != ':' || value.ptr[25] != ' ' ||
        !Str{value.ptr + 26, 3}.eq(lit_str("GMT")))
        return false;
    const char* p = value.ptr;
    range_int<0, 100> day, century, year_suffix, hour, minute, second;
    if (!date_pair(p + 5, &day) || !date_pair(p + 12, &century) ||
        !date_pair(p + 14, &year_suffix) || !date_pair(p + 17, &hour) ||
        !date_pair(p + 20, &minute) || !date_pair(p + 23, &second) || hour.value() > 23 ||
        minute.value() > 59 || second.value() > 59)
        return false;
    const auto year = century.scaled_by<100>() + year_suffix;
    if (year.value() < 1970) return false;

    constexpr char kMonths[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    constexpr i32 kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    constexpr u16 kDaysBeforeMonth[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    range_int<0, 13> month;
    while (month < 12 && !Str{p + 8, 3}.eq({kMonths + month.scaled_by<3>().index(), 3})) ++month;
    if (month == 12) return false;
    const bool kLeap =
        remainder_const<4>(year.value()) == 0 &&
        (remainder_const<100>(year.value()) != 0 || remainder_const<400>(year.value()) == 0);
    if (day.value() == 0 ||
        day.value() >
            (range_int{kDays[month.index()]} + range_int{u8{month == 1 && kLeap}}).value())
        return false;

    constexpr range_int<0, 1> kZero{};
    constexpr range_int<1, 2> kOne{};
    constexpr range_int<1970, 1971> kEpochYear{};
    auto leap_years = [](auto y) {
        return y.template divided_by<4>() - y.template divided_by<100>() +
               y.template divided_by<400>();
    };
    const auto year_days = (year - kEpochYear).max(kZero).scaled_by<365>();
    const auto leap_days =
        leap_years((year - kOne).max(kZero)) - leap_years(range_int<1969, 1970>{});
    const auto month_days =
        range_int(kDaysBeforeMonth[month.index()]) + range_int(u8{month > 1 && kLeap}) + day - kOne;
    const auto days = (year_days + leap_days + month_days).max(kZero);
    constexpr char kWeekdays[] = "SunMonTueWedThuFriSat";
    const auto weekday = bounded_remainder<7>((days + range_constant<4>()).to_u64()).scaled_by<3>();
    if (!Str{p, 3}.eq({kWeekdays + weekday.index(), 3})) return false;
    *seconds = days.scaled_by<86400>() + hour.scaled_by<3600>() + minute.scaled_by<60>() + second;
    return true;
}
struct ResponseInfo {
    ParsedResponse parsed;
    u32 header_end = 0;
    u64 remaining_us = 0;
    u64 age_us = 0;
};
[[nodiscard]] bool response_info(
    const u8* wire, i64 length, i64 cap, u64 wall, u64 delay, ResponseInfo& info) {
    range_int<0, __int128_t{UINT32_MAX} + 1> parser_length;
    if (!parser_length.try_set(length)) return false;
    HttpResponseParser parser{};
    parser.reset();
    info.parsed.reset();
    auto& response = info.parsed;
    if (parser.parse(wire, parser_length.to<decltype(parser.header_end)>(), &response) !=
            ParseStatus::Complete ||
        response.status_code != 200 || response.headers_truncated || response.chunked ||
        !response.has_content_length || response.content_length_count != 1 ||
        response.content_length < 0 ||
        range_int{parser.header_end}.value() > kMaxBufferedResponse ||
        response.content_length >
            (range_constant<kMaxBufferedResponse>() - range_int{parser.header_end}).value())
        return false;
    info.header_end = parser.header_end;
    Controls policy;
    CacheDeltaSeconds age;
    bool age_seen = false, date_seen = false, expires_seen = false;
    HttpDateSeconds date, expires;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response.header_count; ++i) {
        const auto& header = response.headers[i.index()];
        const Str name = header.name;
        if (!valid_name(name)) return false;
        for (::safecpp::range_int<0> j; j < header.value.len.value(); ++j) {
            const u8 c = byte_value(header.value.ptr[j.index()]);
            if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
        }
        if (eq(name, "cache-control", 13)) {
            if (!controls(header.value, policy, true)) return false;
        } else if (eq(name, "vary", 4)) {
            if (!token_list(header.value, true)) return false;
        } else if (eq(name, "connection", 10)) {
            if (!token_list(header.value, false)) return false;
        } else if (eq(name, "age", 3)) {
            if (age_seen || !decimal(header.value, &age)) return false;
            age_seen = true;
        } else if (eq(name, "date", 4)) {
            if (date_seen || !http_date(header.value, &date)) return false;
            date_seen = true;
        } else if (eq(name, "expires", 7)) {
            if (expires_seen || !http_date(header.value, &expires)) return false;
            expires_seen = true;
        } else if (eq(name, "set-cookie", 10) || eq(name, "set-cookie2", 11) ||
                   eq(name, "content-range", 13) || eq(name, "trailer", 7) ||
                   eq(name, "transfer-encoding", 17) || eq(name, "upgrade", 7))
            return false;
    }
    // A Date is necessary to account for upstream age without synthesizing
    // origin metadata. Date-less responses continue through the ordinary proxy.
    range_int<1, __int128_t{HttpCachePolicy::kMaxTtl} + 1> bounded_cap;
    if (policy.blocked || !date_seen || wall == 0 || !bounded_cap.try_set(cap)) return false;
    i64 lifetime = cap;
    if (policy.shared_seen)
        lifetime = policy.shared_age.value();
    else if (policy.max_seen)
        lifetime = policy.max_age.value();
    else if (expires_seen)
        lifetime = (expires - date).value();
    const auto ttl = range_int(lifetime).max(range_int<0, 1>{}).min(bounded_cap);
    const u64 kLifetimeUs = ttl.scaled_by<1'000'000>().to_u64();
    const u64 kDateUs = date.scaled_by<1'000'000>().to_u64();
    u64 kApparent = 0;
    if (wall > kDateUs && sub_overflow(wall, kDateUs, &kApparent)) return false;
    const u64 age_us = age.scaled_by<1'000'000>().to_u64();
    u64 max_delay = 0;
    if (sub_overflow(~u64{0}, age_us, &max_delay) || delay > max_delay) return false;
    u64 kAge = 0;
    if (add_overflow(age_us, delay, &kAge)) return false;
    const u64 kInitial = kApparent > kAge ? kApparent : kAge;
    if (sub_overflow(kLifetimeUs, kInitial, &info.remaining_us) || info.remaining_us == 0)
        return false;
    info.age_us = kInitial;
    return true;
}
[[nodiscard]] bool copy_response(const HttpCacheStorage::Record& entry,
                                 u64 now,
                                 bool keep_alive,
                                 bool http10,
                                 u8* out,
                                 i64 capacity,
                                 i64* written,
                                 const HttpCachePolicy::Key& key,
                                 bool* not_modified) {
    constexpr i64 kMaxResponse = range_constant<HttpCacheStorage::kMaxResponse>().value();
    range_int<0, kMaxResponse + 1> response_len;
    if (!entry.response.valid() || !response_len.try_set(entry.response.len())) return false;
    HttpResponseParser parser{};
    ParsedResponse response{};
    parser.reset();
    response.reset();
    if (parser.parse(entry.response.data(), response_len.value(), &response) !=
            ParseStatus::Complete ||
        response.status_code != 200 || response.headers_truncated || response.chunked ||
        !response.has_content_length || response.content_length_count != 1 ||
        range_int{parser.header_end}.value() > response_len.value() ||
        response.content_length != (response_len - range_int(parser.header_end)).value())
        return false;
    bool matched = false;
    if (key.conditional) {
        Str requested;
        if (!entity_tag({key.validator, key.validator_len}, &requested)) return false;
        Str stored;
        bool seen = false;
        checked_index_range<kMaxHeaders> fields;
        if (!checked_index_range<kMaxHeaders>::try_make(response.header_count, &fields))
            return false;
        for (const auto i : fields) {
            const auto& header = response.headers[i.index()];
            if (!eq(header.name, "etag", 4)) continue;
            if (seen || !entity_tag(header.value, &stored)) return false;
            seen = true;
        }
        if (!seen) return false;
        matched = requested.eq(stored);
    }
    if (not_modified) *not_modified = matched;
    using ResponseSize = range_int<0, kI64ExclusiveEnd>;
    using ResponseSlot = range_int<0, INT64_MAX>;
    ResponseSize capacity_size;
    if (!capacity_size.try_set(capacity)) return false;
    ResponseSize remaining = capacity_size;
    auto add = [&] [[nodiscard]] (const void* p, i64 n) {
        ResponseSize count;
        if (!count.try_set(n) || count.value() > remaining.value() || (n != 0 && !p)) return false;
        if (count == 0) return true;
        const auto next_remaining_wide = remaining - count;
        ResponseSize next_remaining;
        if (!next_remaining.try_set(next_remaining_wide.value())) return false;
        const auto offset_wide = capacity_size - remaining;
        ResponseSlot offset;
        if (!offset.try_set(offset_wide.value())) return false;
        __builtin_memcpy(out + offset.index(), p, count.to_u64());
        remaining = next_remaining;
        return true;
    };
    if (matched) {
        if (!add(http10 ? "HTTP/1.0 304 Not Modified\r\n" : "HTTP/1.1 304 Not Modified\r\n", 27))
            return false;
    } else if (!add(http10 ? "HTTP/1.0 200 OK\r\n" : "HTTP/1.1 200 OK\r\n", 17))
        return false;
    checked_index_range<kMaxHeaders> headers;
    if (!checked_index_range<kMaxHeaders>::try_make(response.header_count, &headers)) return false;
    for (const auto header_index : headers) {
        const auto& header = response.headers[header_index.index()];
        if (hop_header(header.name) || eq(header.name, "age", 3)) continue;
        if (matched && !eq(header.name, "date", 4) && !eq(header.name, "content-location", 16) &&
            !eq(header.name, "etag", 4) && !eq(header.name, "vary", 4) &&
            !eq(header.name, "cache-control", 13) && !eq(header.name, "expires", 7))
            continue;
        if (!add(header.name.ptr, header.name.len.value()) || !add(": ", 2) ||
            !add(header.value.ptr, header.value.len.value()) || !add("\r\n", 2))
            return false;
    }
    u64 elapsed = 0;
    if (now >= entry.stored_us && sub_overflow(now, entry.stored_us, &elapsed)) return false;
    u64 age_total = 0;
    if (add_overflow(entry.initial_age_us, elapsed, &age_total)) return false;
    const u64 kAge = bounded_quotient<1'000'000>(age_total).to_u64();
    char digits[20];
    const Str age = format_unsigned_integer(kAge, digits);
    if (!add("Age: ", 5) || !add(age.ptr, age.len.value())) return false;
    const Str connection = keep_alive ? lit_str("\r\nConnection: keep-alive\r\n\r\n")
                                      : lit_str("\r\nConnection: close\r\n\r\n");
    if (!add(connection.ptr, connection.len.value()) ||
        (!matched && !add(entry.response.data() + range_int(parser.header_end).index(),
                          response.content_length)))
        return false;
    range_int<1, kI64ExclusiveEnd> written_size;
    if (!written_size.try_set((capacity_size - remaining).value())) return false;
    *written = written_size.to<i64>();
    return true;
}
}  // namespace

[[nodiscard]] bool HttpCachePolicy::make_key(const u8* request,
                                             i64 length,
                                             u64 config,
                                             CacheIdentityWord route,
                                             bool tls,
                                             CacheIdentityWord peer,
                                             Key& key) {
    key = {};
    key.config = config;
    HttpParser parser{};
    ParsedRequest req{};
    parser.reset();
    req.reset();
    range_int<0, __int128_t{UINT32_MAX} + 1> parser_length;
    if (!request || config == 0 || !parser_length.try_set(length) ||
        parser.parse(request, parser_length.to<decltype(parser.header_end)>(), &req) !=
            ParseStatus::Complete ||
        req.header_count >= kMaxHeaders)
        return false;
    key.http10 = req.version == HttpVersion::Http10;
    Str host{};
    range_int<0, __int128_t{kMaxHeaders} + 1> hosts;
    Controls policy;
    bool validator_seen = false;
    bool blocked = req.method != HttpMethod::GET || req.chunked || req.content_length_count > 1 ||
                   (req.has_content_length && req.content_length != 0);
    key.unsafe = req.method != HttpMethod::GET && req.method != HttpMethod::HEAD &&
                 req.method != HttpMethod::OPTIONS && req.method != HttpMethod::TRACE;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
        const auto& header = req.headers[i.index()];
        const Str name = header.name;
        if (eq(name, "host", 4)) {
            host = header.value;
            ++hosts;
        }
        if (eq(name, "if-none-match", 13)) {
            Str opaque;
            const Str value = trim(header.value);
            if (validator_seen || !entity_tag(value, &opaque) ||
                !key.validator_len.try_set(value.len.value())) {
                blocked = true;
            } else {
                __builtin_memcpy(key.validator, value.ptr, key.validator_len.to_u64());
                key.conditional = true;
            }
            validator_seen = true;
        }
        if (eq(name, "authorization", 13) || eq(name, "proxy-authorization", 19) ||
            eq(name, "x-api-key", 9) || eq(name, "cookie", 6) || eq(name, "cookie2", 7) ||
            eq(name, "range", 5) || eq(name, "upgrade", 7) || eq(name, "transfer-encoding", 17) ||
            (name.len.value() >= 3 && eq({name.ptr, 3}, "if-", 3) &&
             !eq(name, "if-none-match", 13)))
            blocked = true;
        if (eq(name, "pragma", 6)) blocked = true;
        if (eq(name, "cache-control", 13) && !controls(header.value, policy, false)) blocked = true;
    }
    key.only_cached = policy.only_cached;
    key.max_age = policy.max_age;
    key.min_fresh = policy.min_fresh;
    if (hosts != 1 || host.len.value() == 0 || req.path.len.value() == 0 || req.path.ptr[0] != '/')
        return false;
    u64 host_hash = hash_bytes(1469598103934665603ull, &tls, sizeof(tls));
    for (::safecpp::range_int<0> i; i < host.len.value(); ++i) {
        const u8 c = ascii_lower(host.ptr[i.index()]);
        host_hash = hash_bytes(host_hash, &c, 1);
    }
    key.host = host_hash;
    if (blocked || policy.blocked) return true;
    if (!append(key, &route, sizeof(route)) || !append(key, &req.version, sizeof(req.version)) ||
        !append(key, &tls, sizeof(tls)) || !append(key, &peer, sizeof(peer)) ||
        !append(key, req.path.ptr, req.path.len.value()) || !append(key, "\n", 1))
        return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < req.header_count; ++i) {
        const auto& header = req.headers[i.index()];
        if (ignored_key_header(header.name)) continue;
        for (::safecpp::range_int<0> j; j < header.name.len.value(); ++j) {
            const u8 c = ascii_lower(header.name.ptr[j.index()]);
            if (!append(key, &c, 1)) return true;
        }
        if (!append(key, ":", 1) || !append(key, header.value.ptr, header.value.len.value()) ||
            !append(key, "\n", 1))
            return true;
    }
    key.hash = hash_bytes(1469598103934665603ull, key.bytes, key.len);
    key.eligible = true;
    return true;
}

[[nodiscard]] bool HttpCachePolicy::read_response(const Key& key,
                                                  const Record& record,
                                                  u64 now_us,
                                                  bool keep_alive,
                                                  u8* output,
                                                  i64 capacity,
                                                  i64* written,
                                                  bool* not_modified) {
    if (not_modified) *not_modified = false;
    if (!written) return false;
    *written = 0;
    if (!output || capacity <= 0) return false;
    u64 kElapsed = ~u64{0};
    if (now_us >= record.stored_us && sub_overflow(now_us, record.stored_us, &kElapsed))
        return false;
    u64 kAgeUs = ~u64{0};
    u64 max_age = 0;
    if (sub_overflow(~u64{0}, record.initial_age_us, &max_age)) return false;
    if (kElapsed <= max_age && add_overflow(kElapsed, record.initial_age_us, &kAgeUs)) return false;
    u64 remaining = 0;
    if (now_us >= record.expires_us || sub_overflow(record.expires_us, now_us, &remaining))
        return false;
    const bool kFresh =
        now_us >= record.stored_us && kAgeUs <= key.max_age.scaled_by<1'000'000>().to_u64() &&
        key.min_fresh <= kMaxTtl && key.min_fresh.scaled_by<1'000'000>().to_u64() < remaining;
    return kFresh && copy_response(record,
                                   now_us,
                                   keep_alive,
                                   key.http10,
                                   output,
                                   capacity,
                                   written,
                                   key,
                                   not_modified);
}
[[nodiscard]] bool HttpCachePolicy::response_can_buffer(const u8* response,
                                                        i64 length,
                                                        i64* total) {
    if (!total) return false;
    ResponseInfo info{};
    // Eligibility that does not depend on the live clock; policy is checked at commit.
    range_int<0, __int128_t{UINT32_MAX} + 1> parser_length;
    if (!parser_length.try_set(length)) return false;
    HttpResponseParser parser{};
    parser.reset();
    info.parsed.reset();
    if (parser.parse(response, parser_length.to<decltype(parser.header_end)>(), &info.parsed) !=
            ParseStatus::Complete ||
        info.parsed.status_code != 200 || info.parsed.headers_truncated || info.parsed.chunked ||
        !info.parsed.has_content_length || info.parsed.content_length_count != 1)
        return false;
    using BufferedLength = range_int<0, kMaxBufferedResponse + 1>;
    BufferedLength header_length, body_length, checked;
    if (!header_length.try_set(parser.header_end) ||
        !body_length.try_set(info.parsed.content_length) ||
        !checked.try_set((header_length + body_length).value()))
        return false;
    *total = checked.value();
    return true;
}
bool HttpCachePolicy::prepare_record(
    const Fill& fill, const u8* response, i64 length, u64 now_us, u64 wall_us, Record& record) {
    range_int<0, __int128_t{kMaxResponse} + 1> response_length;
    if (!response || !response_length.try_set(length) || now_us < fill.started_us) return false;
    u64 kElapsed = 0;
    if (sub_overflow(now_us, fill.started_us, &kElapsed)) return false;
    ResponseInfo info{};
    if (!response_info(response, length, fill.ttl, wall_us, kElapsed, info) ||
        range_int{info.header_end}.value() > length || info.parsed.content_length < 0 ||
        info.parsed.content_length != (response_length - range_int{info.header_end}).value())
        return false;
    const u64 kRemainingUs = info.remaining_us;
    u64 max_remaining = 0;
    if (sub_overflow(~u64{0}, kRemainingUs, &max_remaining) || now_us > max_remaining) return false;
    u64 expires_us = 0;
    if (add_overflow(now_us, kRemainingUs, &expires_us)) return false;
    record = {View::borrowed(response, response_length.value()), now_us, expires_us, info.age_us};
    return true;
}
namespace {
thread_local HttpCache* bound_http_cache = nullptr;
}
void bind_local_http_cache(HttpCache* cache) {
    bound_http_cache = cache;
}
HttpCache& local_http_cache() {
    if (bound_http_cache) return *bound_http_cache;
    [[clang::no_destroy]] static thread_local HttpCache cache;
    return cache;
}
u64 http_cache_config_identity() {
    static u64 next = 0;
    return __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
}
[[nodiscard]] u64 http_cache_wall_us() {
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) return 0;
    constexpr u64 kMicrosPerSecond = 1'000'000;
    constexpr i64 kMaxWholeSeconds = UINT64_MAX / kMicrosPerSecond;
    range_int<1, kMaxWholeSeconds + 1> seconds;
    range_int<0, 1'000'000'000> nanos;
    if (!seconds.try_set(now.tv_sec) || !nanos.try_set(now.tv_nsec)) return 0;
    u64 whole;
    if (mul_overflow(seconds.to_u64(), kMicrosPerSecond, &whole)) return 0;
    const u64 fractional = nanos.divided_by<1000>().to_u64();
    u64 result;
    if (add_overflow(whole, fractional, &result)) return 0;
    return result;
}
}  // namespace rut
