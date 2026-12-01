#include "rut/runtime/webhook.h"

#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/parse_integer.h"

#include <time.h>

namespace rut {
namespace {
int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
}  // namespace

bool standard_webhook_valid(Str id,
                            Str timestamp,
                            Str signature,
                            Str body,
                            Str raw_key,
                            i64 unix_seconds,
                            u32 tolerance_seconds) {
    if (!id.ptr || id.len.value() <= 0 || id.len.value() > 256 || !timestamp.ptr ||
        timestamp.len.value() <= 0 || timestamp.len.value() > 19 || !signature.ptr ||
        signature.len.value() <= 0 || signature.len.value() > 4096 ||
        (!body.ptr && body.len.value() != 0) || body.len.value() > kMaxHashInputBytes ||
        !raw_key.ptr || raw_key.len.value() <= 0 || raw_key.len.value() > kMaxHashKeyBytes ||
        tolerance_seconds > 300)
        return false;
    range_int<1> now;
    if (!now.try_set(unix_seconds)) return false;
    for (u32 i = 0; i < id.len.value(); ++i)
        if (id.ptr[i] < 0x21 || id.ptr[i] > 0x7e || id.ptr[i] == '.') return false;
    if (timestamp.ptr[0] < '1' || timestamp.ptr[0] > '9') return false;
    i64 parsed_seconds;
    range_int<1> seconds;
    if (!parse_integer64(timestamp, &parsed_seconds) || !seconds.try_set(parsed_seconds))
        return false;
    const i64 delta = (seconds - now).value();
    const i64 tolerance = tolerance_seconds;
    if (delta < -tolerance || delta > tolerance) return false;

    static constexpr u8 kDot[] = {'.'};
    auto legacy_len = [](i64 value, u32* out) {
        range_int<0, __int128_t{UINT32_MAX} + 1> checked;
        return checked.try_set(value) && checked.to(out);
    };
    u32 id_len = 0;
    u32 timestamp_len = 0;
    u32 body_len = 0;
    u32 key_len = 0;
    if (!legacy_len(id.len.value(), &id_len) ||
        !legacy_len(timestamp.len.value(), &timestamp_len) ||
        !legacy_len(body.len.value(), &body_len) || !legacy_len(raw_key.len.value(), &key_len))
        return false;
    const rut_crypto_span_v1 parts[] = {
        {reinterpret_cast<const u8*>(id.ptr), id_len},
        {kDot, sizeof(kDot)},
        {reinterpret_cast<const u8*>(timestamp.ptr), timestamp_len},
        {kDot, sizeof(kDot)},
        {reinterpret_cast<const u8*>(body.ptr), body_len},
    };
    u8 digest[32];
    u32 digest_len = 0;
    if (!rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                    parts,
                                    5,
                                    reinterpret_cast<const u8*>(raw_key.ptr),
                                    key_len,
                                    1,
                                    digest,
                                    sizeof(digest),
                                    &digest_len))
        return false;
    u8 encoded[45];
    u32 encoded_len = 0;
    bool valid =
        digest_len == sizeof(digest) &&
        rut_crypto_base64_encode_v1(digest, digest_len, encoded, sizeof(encoded), &encoded_len) &&
        encoded_len == 44;
    rut_crypto_clear_v1(digest, sizeof(digest));
    bool matches = false;
    u32 begin = 0;
    u32 count = 0;
    while (valid && begin < signature.len.value()) {
        if (++count > 16) {
            valid = false;
            break;
        }
        u32 end = begin;
        while (end < signature.len.value() && signature.ptr[end] != ' ') ++end;
        u32 comma = begin;
        while (comma < end && signature.ptr[comma] != ',') {
            const char c = signature.ptr[comma];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
                valid = false;
            ++comma;
        }
        if (comma == begin || comma == end ||
            range_int{comma}.template to<i64>() + 1 == range_int{end}.template to<i64>()) {
            valid = false;
            break;
        }
        for (u32 i = u32(range_int{comma}.template to<i64>() + 1); i < end; ++i)
            if (signature.ptr[i] < 0x21 || signature.ptr[i] > 0x7e || signature.ptr[i] == ',')
                valid = false;
        if (Str{signature.ptr + range_int{begin}.template to<i64>(),
                u32(range_int{comma}.template to<i64>() - range_int{begin}.template to<i64>())}
                .eq(lit_str("v1"))) {
            const Str value{
                signature.ptr + range_int{comma}.template to<i64>() + 1,
                u32(range_int{end}.template to<i64>() - range_int{comma}.template to<i64>() - 1)};
            if (value.len.value() != 44 || value.ptr[43] != '=') {
                valid = false;
                break;
            }
            for (u32 i = 0; i < 43; ++i)
                if (base64_value(value.ptr[i]) < 0) valid = false;
            if ((base64_value(value.ptr[42]) & 3) != 0) valid = false;
            matches |=
                rut_crypto_equal_v1(reinterpret_cast<const u8*>(value.ptr), encoded, 44) != 0;
        }
        if (end == signature.len.value()) break;
        begin = u32(range_int{end}.template to<i64>() + 1);
        if (begin == signature.len.value()) valid = false;
    }
    rut_crypto_clear_v1(encoded, sizeof(encoded));
    return valid && matches;
}

bool standard_webhook_valid_now(Str id, Str timestamp, Str signature, Str body, Str raw_key) {
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000)
        return false;
    return standard_webhook_valid(
        id, timestamp, signature, body, raw_key, range_int{now.tv_sec}.template to<i64>(), 300);
}
}  // namespace rut
