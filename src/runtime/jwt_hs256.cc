#include "rut/runtime/jwt_hs256.h"

#include "rut/common/byte_span.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"

#include <stdint.h>

namespace rut {
namespace {

bool ranges_overlap(const void* left, u32 left_length, const void* right, u32 right_length) {
    if (!left || !right || left_length == 0 || right_length == 0) return false;
    const auto kLeftStart = reinterpret_cast<uintptr_t>(left);
    const auto kRightStart = reinterpret_cast<uintptr_t>(right);
    uintptr_t left_end = 0, right_end = 0;
    if (!raw_byte_span_address_end(left, left_length, &left_end) ||
        !raw_byte_span_address_end(right, right_length, &right_end))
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
    char reversed[20];
    u32 length = 0;
    while (value > 0) {
        reversed[length++] = static_cast<char>('0' + value % 10);
        value /= 10;
    }
    while (length > 0) output.put(reversed[--length]);
    return output.ok;
}

[[nodiscard]] bool base64url_encode(
    const u8* input, i64 input_length, char* output, u32 capacity, u32* length) {
    *length = 0;
    u32 physical_input_length;
    if (!range_int{input_length}.to(&physical_input_length)) return false;
    u32 encoded_length = 0;
    if (!rut_crypto_base64_encode_v1(
            input, physical_input_length, reinterpret_cast<u8*>(output), capacity, &encoded_length))
        return false;
    for (u32 i = 0; i < encoded_length; ++i) {
        if (output[i] == '+')
            output[i] = '-';
        else if (output[i] == '/')
            output[i] = '_';
    }
    while (encoded_length > 0 && output[range_int{encoded_length}.template to<i64>() - 1] == '=')
        --encoded_length;
    *length = encoded_length;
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
    if (!key.ptr || key.len.value() < 32 || key.len.value() > kMaxJwtHs256KeyBytes ||
        !valid_claim_string(subject) || !valid_claim_string(issuer) ||
        !valid_claim_string(audience) || (include_id && !valid_claim_string(token_id)) ||
        (include_scope && !jwt_scope_list_valid(scope)) || unix_seconds <= 0 || ttl_seconds <= 0 ||
        ttl_seconds > 86400 || unix_seconds > 0x7fffffffffffffffLL - ttl_seconds || !output)
        return false;
    using InputLength = range_int<0, __int128_t{json::kMaxBytes} + 1>;
    InputLength key_length, subject_length, issuer_length, audience_length, id_length, scope_length;
    if (!key_length.try_set(key.len.value()) || !subject_length.try_set(subject.len.value()) ||
        !issuer_length.try_set(issuer.len.value()) ||
        !audience_length.try_set(audience.len.value()) ||
        (include_id && !id_length.try_set(token_id.len.value())) ||
        (include_scope && !scope_length.try_set(scope.len.value())))
        return false;
    if (ranges_overlap(output, capacity, key.ptr, key_length.to<u32>()) ||
        ranges_overlap(output, capacity, subject.ptr, subject_length.to<u32>()) ||
        ranges_overlap(output, capacity, issuer.ptr, issuer_length.to<u32>()) ||
        ranges_overlap(output, capacity, audience.ptr, audience_length.to<u32>()) ||
        (include_id && ranges_overlap(output, capacity, token_id.ptr, id_length.to<u32>())) ||
        (include_scope && ranges_overlap(output, capacity, scope.ptr, scope_length.to<u32>())) ||
        ranges_overlap(&output_len, sizeof(output_len), output, capacity) ||
        ranges_overlap(&output_len, sizeof(output_len), key.ptr, key_length.to<u32>()) ||
        ranges_overlap(&output_len, sizeof(output_len), subject.ptr, subject_length.to<u32>()) ||
        ranges_overlap(&output_len, sizeof(output_len), issuer.ptr, issuer_length.to<u32>()) ||
        ranges_overlap(&output_len, sizeof(output_len), audience.ptr, audience_length.to<u32>()) ||
        (include_id &&
         ranges_overlap(&output_len, sizeof(output_len), token_id.ptr, id_length.to<u32>())) ||
        (include_scope &&
         ranges_overlap(&output_len, sizeof(output_len), scope.ptr, scope_length.to<u32>())))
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
    if (!append_positive_integer(claims, unix_seconds + ttl_seconds)) return false;
    claims.put('}');
    if (!claims.ok || claims.len == 0) return false;

    static constexpr char kHeader[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    constexpr u32 kMaxEncodedPayloadBytes =
        ((range_int<kMaxJwtHs256PayloadBytes, __int128_t{kMaxJwtHs256PayloadBytes} + 1>{} +
          range_int<2, 3>{})
             .divided_by<3>()
             .scaled_by<4>() +
         range_int<1, 2>{})
            .to<u32>();
    char encoded_payload[kMaxEncodedPayloadBytes];
    u32 encoded_payload_length = 0;
    if (!base64url_encode(reinterpret_cast<const u8*>(payload),
                          claims.len,
                          encoded_payload,
                          sizeof(encoded_payload),
                          &encoded_payload_length))
        return false;

    if (capacity == 0) return false;
    const u32 kTokenCapacity =
        capacity < kMaxJwtHs256TokenBytes ? capacity : kMaxJwtHs256TokenBytes;
    constexpr u32 kHeaderB64Length = sizeof(kHeader) - 1;
    constexpr u32 kEncodedMacLength = 43;
    const u32 kSigningInputLength =
        wrapping_add(wrapping_add(range_int{kHeaderB64Length}.template to<u32>(), u32{1}),
                     range_int{encoded_payload_length}.template to<u32>());
    const u32 kFinalTokenLength =
        wrapping_add(wrapping_add(range_int{kSigningInputLength}.template to<u32>(), u32{1}),
                     range_int{kEncodedMacLength}.template to<u32>());
    if (kFinalTokenLength > kTokenCapacity) return false;

    static constexpr char kSeparator[] = ".";
    const rut_crypto_span_v1 kSigningInput[] = {
        {reinterpret_cast<const u8*>(kHeader), kHeaderB64Length},
        {reinterpret_cast<const u8*>(kSeparator), 1},
        {reinterpret_cast<const u8*>(encoded_payload), encoded_payload_length},
    };

    u8 mac[32];
    u32 mac_length = 0;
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
    u32 encoded_mac_length = 0;
    if (!base64url_encode(mac, mac_length, encoded_mac, sizeof(encoded_mac), &encoded_mac_length) ||
        encoded_mac_length != kEncodedMacLength)
        return false;

    u32 token_length = 0;
    for (u32 i = 0; i < kHeaderB64Length; ++i) output[token_length++] = kHeader[i];
    output[token_length++] = '.';
    for (u32 i = 0; i < encoded_payload_length; ++i) output[token_length++] = encoded_payload[i];
    output[token_length++] = '.';
    for (u32 i = 0; i < encoded_mac_length; ++i) output[token_length++] = encoded_mac[i];
    output_len = token_length;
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
