#include "rut/runtime/jwt_hs256.h"

#include "rut/common/byte_span.h"
#include "rut/common/integer_types.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "safecpp/checked_index_range.h"

#include <stdint.h>

namespace rut {
namespace {

[[nodiscard]] bool ranges_overlap(const void* left,
                                  i64 left_length,
                                  const void* right,
                                  i64 right_length) {
    if (!left || !right || left_length == 0 || right_length == 0) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> left_bytes, right_bytes;
    if (!left_bytes.try_set(left_length) || !right_bytes.try_set(right_length)) return true;
    const auto kLeftStart = reinterpret_cast<uintptr_t>(left);
    const auto kRightStart = reinterpret_cast<uintptr_t>(right);
    uintptr_t left_end = 0, right_end = 0;
    if (!raw_byte_span_address_end(
            left, left_bytes.to<decltype(rut_crypto_span_v1::len)>(), &left_end) ||
        !raw_byte_span_address_end(
            right, right_bytes.to<decltype(rut_crypto_span_v1::len)>(), &right_end))
        return true;
    return kLeftStart < right_end && kRightStart < left_end;
}

bool valid_claim_string(Str value) {
    if (!value.ptr || value.len.value() <= 0 || value.len.value() > json::kMaxBytes) return false;
    i64 position = 0;
    while (position < value.len.value()) {
        u32 codepoint = 0;
        if (!json::scalar(value, &position, &codepoint) || codepoint <= 0x1f || codepoint == 0x7f)
            return false;
    }
    return true;
}

bool append_positive_integer(json::Writer& output, i64 value) {
    if (value <= 0) return false;
    char digits[kFormatIntegerBufferSize];
    output.text(format_integer(value, digits));
    return output.ok;
}

[[nodiscard]] bool base64url_encode(
    const u8* input, i64 input_length, char* output, i64 capacity, i64* length) {
    *length = 0;
    decltype(rut_crypto_span_v1::len) physical_input_length = 0, physical_capacity = 0;
    if (!range_int{input_length}.to(&physical_input_length) ||
        !range_int{capacity}.to(&physical_capacity))
        return false;
    decltype(rut_crypto_span_v1::len) encoded_length = 0;
    if (!rut_crypto_base64_encode_v1(input,
                                     physical_input_length,
                                     reinterpret_cast<u8*>(output),
                                     physical_capacity,
                                     &encoded_length))
        return false;
    const i64 kCount = range_int{encoded_length}.value();
    for (::safecpp::range_int<0> i; i < kCount; ++i) {
        if (output[i.index()] == '+')
            output[i.index()] = '-';
        else if (output[i.index()] == '/')
            output[i.index()] = '_';
    }
    const char* end = output + range_int{encoded_length}.index();
    while (end > output && *(end - range_constant<1>().index()) == '=')
        end -= range_constant<1>().index();
    *length = end - output;
    return true;
}

}  // namespace

namespace {
bool issue(Str key,
           Str subject,
           Str issuer,
           Str audience,
           Str token_id,
           bool include_id,
           Str scope,
           bool include_scope,
           i64 unix_seconds,
           i64 ttl_seconds,
           char* output,
           u32 capacity,
           u32& output_len) {
    output_len = 0;
    i64 expiration = 0;
    if (!key.ptr || key.len.value() < 32 ||
        key.len.value() > range_constant<kMaxJwtHs256KeyBytes>().value() ||
        !valid_claim_string(subject) || !valid_claim_string(issuer) ||
        !valid_claim_string(audience) || (include_id && !valid_claim_string(token_id)) ||
        (include_scope && !jwt_scope_list_valid(scope)) || unix_seconds <= 0 || ttl_seconds <= 0 ||
        ttl_seconds > 86400 || !try_sum(unix_seconds, ttl_seconds, &expiration) || !output)
        return false;
    using InputLength = range_int<0, __int128_t{json::kMaxBytes} + 1>;
    InputLength key_length, subject_length, issuer_length, audience_length, id_length, scope_length;
    if (!key_length.try_set(key.len.value()) || !subject_length.try_set(subject.len.value()) ||
        !issuer_length.try_set(issuer.len.value()) ||
        !audience_length.try_set(audience.len.value()) ||
        (include_id && !id_length.try_set(token_id.len.value())) ||
        (include_scope && !scope_length.try_set(scope.len.value())))
        return false;
    if (ranges_overlap(output, capacity, key.ptr, key_length.value()) ||
        ranges_overlap(output, capacity, subject.ptr, subject_length.value()) ||
        ranges_overlap(output, capacity, issuer.ptr, issuer_length.value()) ||
        ranges_overlap(output, capacity, audience.ptr, audience_length.value()) ||
        (include_id && ranges_overlap(output, capacity, token_id.ptr, id_length.value())) ||
        (include_scope && ranges_overlap(output, capacity, scope.ptr, scope_length.value())) ||
        ranges_overlap(&output_len, sizeof(output_len), output, capacity) ||
        ranges_overlap(&output_len, sizeof(output_len), key.ptr, key_length.value()) ||
        ranges_overlap(&output_len, sizeof(output_len), subject.ptr, subject_length.value()) ||
        ranges_overlap(&output_len, sizeof(output_len), issuer.ptr, issuer_length.value()) ||
        ranges_overlap(&output_len, sizeof(output_len), audience.ptr, audience_length.value()) ||
        (include_id &&
         ranges_overlap(&output_len, sizeof(output_len), token_id.ptr, id_length.value())) ||
        (include_scope &&
         ranges_overlap(&output_len, sizeof(output_len), scope.ptr, scope_length.value())))
        return false;

    char payload[kMaxJwtHs256PayloadBytes];
    json::Writer claims{payload, sizeof(payload)};
    claims.text(lit_str("{\"sub\":"));
    if (!json::quote(subject, claims)) return false;
    claims.text(lit_str(",\"iss\":"));
    if (!json::quote(issuer, claims)) return false;
    claims.text(lit_str(",\"aud\":"));
    if (!json::quote(audience, claims)) return false;
    if (include_id) {
        claims.text(lit_str(",\"jti\":"));
        if (!json::quote(token_id, claims)) return false;
    }
    if (include_scope) {
        claims.text(lit_str(",\"scope\":"));
        if (!json::quote(scope, claims)) return false;
    }
    claims.text(lit_str(",\"iat\":"));
    if (!append_positive_integer(claims, unix_seconds)) return false;
    claims.text(lit_str(",\"exp\":"));
    if (!append_positive_integer(claims, expiration)) return false;
    claims.put('}');
    if (!claims.ok || claims.len == 0) return false;

    static constexpr char kHeader[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    constexpr i64 kMaxEncodedPayloadBytes =
        ((range_int<kMaxJwtHs256PayloadBytes, __int128_t{kMaxJwtHs256PayloadBytes} + 1>{} +
          range_int<2, 3>{})
             .divided_by<3>()
             .scaled_by<4>() +
         range_int<1, 2>{})
            .value();
    char encoded_payload[kMaxEncodedPayloadBytes];
    i64 encoded_payload_length = 0;
    if (!base64url_encode(reinterpret_cast<const u8*>(payload),
                          claims.len,
                          encoded_payload,
                          sizeof(encoded_payload),
                          &encoded_payload_length))
        return false;

    range_int<0, kMaxEncodedPayloadBytes + 1> encoded_payload_size;
    if (!encoded_payload_size.try_set(encoded_payload_length)) return false;
    constexpr auto kHeaderB64Length = range_constant<sizeof(kHeader) - 1>();
    constexpr auto kEncodedMacLength = range_constant<43>();
    const auto kSigningInputLength = kHeaderB64Length + range_constant<1>() + encoded_payload_size;
    const auto kFinalTokenLength = kSigningInputLength + range_constant<1>() + kEncodedMacLength;
    if (kFinalTokenLength > capacity || kFinalTokenLength > kMaxJwtHs256TokenBytes) return false;

    static constexpr char kSeparator[] = ".";
    const rut_crypto_span_v1 kSigningInput[] = {
        {reinterpret_cast<const u8*>(kHeader),
         kHeaderB64Length.to<decltype(rut_crypto_span_v1::len)>()},
        {reinterpret_cast<const u8*>(kSeparator), 1},
        {reinterpret_cast<const u8*>(encoded_payload),
         encoded_payload_size.to<decltype(rut_crypto_span_v1::len)>()},
    };

    u8 mac[32];
    decltype(rut_crypto_span_v1::len) mac_length = 0;
    if (!rut_crypto_digest_parts_v1(RUT_CRYPTO_SHA256_V1,
                                    kSigningInput,
                                    sizeof(kSigningInput) / sizeof(kSigningInput[0]),
                                    reinterpret_cast<const u8*>(key.ptr),
                                    key_length.to<u32>(),
                                    1,
                                    mac,
                                    sizeof(mac),
                                    &mac_length) ||
        mac_length != sizeof(mac))
        return false;

    char encoded_mac[45];
    i64 encoded_mac_length = 0;
    if (!base64url_encode(mac, mac_length, encoded_mac, sizeof(encoded_mac), &encoded_mac_length) ||
        encoded_mac_length != kEncodedMacLength.value())
        return false;

    __builtin_memcpy(output, kHeader, kHeaderB64Length.to_u64());
    output[kHeaderB64Length.index()] = '.';
    __builtin_memcpy(output + (kHeaderB64Length + range_constant<1>()).index(),
                     encoded_payload,
                     encoded_payload_size.to_u64());
    output[kSigningInputLength.index()] = '.';
    __builtin_memcpy(output + (kSigningInputLength + range_constant<1>()).index(),
                     encoded_mac,
                     kEncodedMacLength.to_u64());
    output_len = kFinalTokenLength.to<decltype(rut_crypto_span_v1::len)>();
    return true;
}
}  // namespace

bool jwt_hs256_issue(Str key,
                     Str subject,
                     Str issuer,
                     Str audience,
                     i64 unix_seconds,
                     i64 ttl_seconds,
                     char* output,
                     u32 capacity,
                     u32& output_len) {
    return issue(key,
                 subject,
                 issuer,
                 audience,
                 {},
                 false,
                 {},
                 false,
                 unix_seconds,
                 ttl_seconds,
                 output,
                 capacity,
                 output_len);
}

bool jwt_hs256_issue_with_id(Str key,
                             Str subject,
                             Str issuer,
                             Str audience,
                             Str token_id,
                             i64 unix_seconds,
                             i64 ttl_seconds,
                             char* output,
                             u32 capacity,
                             u32& output_len) {
    return issue(key,
                 subject,
                 issuer,
                 audience,
                 token_id,
                 true,
                 {},
                 false,
                 unix_seconds,
                 ttl_seconds,
                 output,
                 capacity,
                 output_len);
}

bool jwt_hs256_issue_with_id_and_scope(Str key,
                                       Str subject,
                                       Str issuer,
                                       Str audience,
                                       Str token_id,
                                       Str scope,
                                       i64 unix_seconds,
                                       i64 ttl_seconds,
                                       char* output,
                                       u32 capacity,
                                       u32& output_len) {
    return issue(key,
                 subject,
                 issuer,
                 audience,
                 token_id,
                 true,
                 scope,
                 true,
                 unix_seconds,
                 ttl_seconds,
                 output,
                 capacity,
                 output_len);
}

}  // namespace rut
