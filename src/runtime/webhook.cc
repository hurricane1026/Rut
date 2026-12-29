#include "rut/runtime/webhook.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/parse_integer.h"

#include <time.h>

namespace rut {
namespace {
int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return (range_int{c} - range_constant<'A'>()).to<int>();
    if (c >= 'a' && c <= 'z')
        return (range_int{c} - range_constant<'a'>() + range_constant<26>()).to<int>();
    if (c >= '0' && c <= '9')
        return (range_int{c} - range_constant<'0'>() + range_constant<52>()).to<int>();
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
}  // namespace

[[nodiscard]] bool standard_webhook_valid(Str id,
                                          Str timestamp,
                                          Str signature,
                                          Str body,
                                          Str raw_key,
                                          i64 unix_seconds,
                                          i64 tolerance_seconds) {
    if (!id.ptr || id.len.value() <= 0 || id.len.value() > 256 || !timestamp.ptr ||
        timestamp.len.value() <= 0 || timestamp.len.value() > 19 || !signature.ptr ||
        signature.len.value() <= 0 || signature.len.value() > 4096 ||
        (!body.ptr && body.len.value() != 0) ||
        body.len.value() > range_constant<kMaxHashInputBytes>().value() || !raw_key.ptr ||
        raw_key.len.value() <= 0 ||
        raw_key.len.value() > range_constant<kMaxHashKeyBytes>().value() || tolerance_seconds < 0 ||
        tolerance_seconds > 300)
        return false;
    range_int<1> now;
    if (!now.try_set(unix_seconds)) return false;
    for (::safecpp::range_int<0> i; i < id.len.value(); ++i)
        if (id.ptr[i.index()] < 0x21 || id.ptr[i.index()] > 0x7e || id.ptr[i.index()] == '.')
            return false;
    if (timestamp.ptr[0] < '1' || timestamp.ptr[0] > '9') return false;
    i64 parsed_seconds = 0;
    range_int<1> seconds;
    if (!parse_integer64(timestamp, &parsed_seconds) || !seconds.try_set(parsed_seconds))
        return false;
    const i64 delta = (seconds - now).value();
    range_int<0, 301> tolerance;
    if (!tolerance.try_set(tolerance_seconds) ||
        delta < (range_constant<0>() - tolerance).value() || delta > tolerance.value())
        return false;

    const Str parts[] = {id, lit_str("."), timestamp, lit_str("."), body};
    u8 digest[32];
    u32 digest_len = 0;
    if (!hash_digest_parts(HashAlgorithm::Sha256,
                           parts,
                           sizeof(parts) / sizeof(parts[0]),
                           raw_key,
                           true,
                           digest,
                           sizeof(digest),
                           digest_len))
        return false;
    u8 encoded[45];
    u32 encoded_len = 0;
    bool valid =
        digest_len == sizeof(digest) &&
        rut_crypto_base64_encode_v1(digest, digest_len, encoded, sizeof(encoded), &encoded_len) &&
        encoded_len == 44;
    rut_crypto_clear_v1(digest, sizeof(digest));
    bool matches = false;
    range_int<0, 4097> sig_len;
    if (!sig_len.try_set(signature.len.value())) {
        rut_crypto_clear_v1(encoded, sizeof(encoded));
        return false;
    }
    range_int<0, 4097> begin;
    range_int<0, 18> count;
    while (valid && begin.value() < sig_len.value()) {
        if ((++count).value() > 16) {
            valid = false;
            break;
        }
        range_int<0, 4097> end = begin;
        while (end.value() < sig_len.value() && signature.ptr[end.index()] != ' ') {
            if (!end.try_set((end + range_constant<1>()).value())) break;
        }
        range_int<0, 4097> comma = begin;
        while (comma.value() < end.value() && signature.ptr[comma.index()] != ',') {
            const char c = signature.ptr[comma.index()];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
                valid = false;
            if (!comma.try_set((comma + range_constant<1>()).value())) break;
        }
        const auto after_comma = comma + range_constant<1>();
        if (comma.value() == begin.value() || comma.value() == end.value() ||
            after_comma.value() == end.value()) {
            valid = false;
            break;
        }
        for (auto i = ::rut::checked_loop_start(after_comma.value()); i < end.value(); ++i)
            if (signature.ptr[i.index()] < 0x21 || signature.ptr[i.index()] > 0x7e ||
                signature.ptr[i.index()] == ',')
                valid = false;
        if (signature.slice(begin.value(), comma.value()).eq(lit_str("v1"))) {
            const Str value = signature.slice(after_comma.value(), end.value());
            if (value.len.value() != 44 || value.ptr[43] != '=') {
                valid = false;
                break;
            }
            for (const auto i : ::safecpp::checked_index_range<43>::constant<43>())
                if (base64_value(value.ptr[i.index()]) < 0) valid = false;
            range_int<0, 64> last_digit;
            if (!last_digit.try_set(base64_value(value.ptr[42])) || (last_digit.to_u64() & 3u) != 0)
                valid = false;
            matches |=
                rut_crypto_equal_v1(reinterpret_cast<const u8*>(value.ptr), encoded, 44) != 0;
        }
        if (end.value() == sig_len.value()) break;
        if (!begin.try_set((end + range_constant<1>()).value())) {
            valid = false;
            break;
        }
        if (begin.value() == sig_len.value()) valid = false;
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
