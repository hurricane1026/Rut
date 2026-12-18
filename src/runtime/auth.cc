#include "rut/runtime/auth.h"

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/hash.h"

namespace rut {
namespace {

// HTTP authentication schemes are case-insensitive and use 1*SP before data.
// Field-level OWS is handled by the HTTP parser, not by this credential parser.
Str auth_payload(Str authorization, Str scheme) {
    range_int<0, 7> scheme_length;
    range_int<0, kI64ExclusiveEnd> authorization_length;
    if (!scheme_length.try_set(scheme.len.value()) ||
        !authorization_length.try_set(authorization.len.value()) || authorization.ptr == nullptr ||
        scheme.ptr == nullptr ||
        (!http_header_name_eq_ci(scheme.ptr, scheme_length.value(), "Basic", 5) &&
         !http_header_name_eq_ci(scheme.ptr, scheme_length.value(), "Bearer", 6)) ||
        authorization_length.value() <= scheme_length.value() ||
        !http_header_name_eq_ci(
            authorization.ptr, scheme_length.value(), scheme.ptr, scheme_length.value()) ||
        authorization.ptr[scheme_length.index()] != ' ')
        return {nullptr, 0};
    range_int<0, kI64ExclusiveEnd> begin;
    if (!begin.try_set((scheme_length + range_constant<1>()).value())) return {nullptr, 0};
    range_int<0, INT64_MAX> body;
    const auto last = authorization_length - range_constant<1>();
    while (body.try_set_at_most(begin, last)) {
        if (authorization.ptr[body.index()] != ' ') {
            const auto payload_length = authorization_length - body;
            return {authorization.ptr + body.index(), payload_length.value()};
        }
        const auto next = body + range_constant<1>();
        if (next.value() == authorization_length.value()) {
            begin = authorization_length;
            break;
        }
        if (!begin.try_set(next.value())) return {nullptr, 0};
    }
    return {authorization.ptr + begin.index(), 0};
}

}  // namespace

[[nodiscard]] static bool bearer_bytes_valid(Str key, i64 maximum) {
    range_int<1, __int128_t{kMaxBearerTokenBytes} + 1> length;
    if (maximum < 0 || key.ptr == nullptr || !length.try_set(key.len.value()) ||
        length.value() > maximum)
        return false;
    bool padding = false;
    range_int<0, __int128_t{kMaxBearerTokenBytes} + 1> data_count;
    range_int<0, __int128_t{kMaxBearerTokenBytes} + 1> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, kMaxBearerTokenBytes> body;
        if (!body.try_set(cursor.value())) return false;
        const auto kByte = byte_value(key.ptr[body.index()]);
        if (kByte == '=') {
            padding = true;
        } else {
            const bool kDataByte = (kByte >= 'A' && kByte <= 'Z') ||
                                   (kByte >= 'a' && kByte <= 'z') ||
                                   (kByte >= '0' && kByte <= '9') || kByte == '-' || kByte == '.' ||
                                   kByte == '_' || kByte == '~' || kByte == '+' || kByte == '/';
            if (padding || !kDataByte) return false;
            const auto next_data = data_count + range_constant<1>();
            if (!data_count.try_set(next_data.value())) return false;
        }
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }
    return data_count.value() != 0;
}

bool bearer_key_valid(Str key) {
    return bearer_bytes_valid(key, kMaxBearerKeyBytes);
}

Str bearer_token(Str authorization) {
    const Str kToken = auth_payload(authorization, lit_str("Bearer"));
    return bearer_bytes_valid(kToken, kMaxBearerTokenBytes) ? kToken : Str{nullptr, 0};
}

bool bearer_matches(Str authorization, Str key) {
    if (!bearer_key_valid(key)) return false;
    const Str kToken = auth_payload(authorization, lit_str("Bearer"));
    range_int<1, __int128_t{kMaxBearerKeyBytes} + 1> key_length;
    return key_length.try_set(key.len.value()) && kToken.len.value() == key.len.value() &&
           kToken.ptr != nullptr &&
           rut_crypto_equal_v1(reinterpret_cast<const u8*>(kToken.ptr),
                               reinterpret_cast<const u8*>(key.ptr),
                               key_length.to<u32>());
}

bool basic_credentials_valid(Str credentials) {
    range_int<1, __int128_t{kMaxBasicCredentialBytes} + 1> length;
    if (credentials.ptr == nullptr || !length.try_set(credentials.len.value())) return false;
    range_int<0, __int128_t{kMaxBasicCredentialBytes} + 1> separator = length;
    range_int<0, __int128_t{kMaxBasicCredentialBytes} + 1> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, kMaxBasicCredentialBytes> body;
        if (!body.try_set(cursor.value())) return false;
        const auto kByte = byte_value(credentials.ptr[body.index()]);
        if (kByte < 0x20 || kByte == 0x7f) return false;
        if (kByte == ':' && separator.value() == length.value()) separator = body;
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }
    return separator.value() != 0 && separator.value() != length.value();
}

bool basic_matches(Str authorization, Str credentials) {
    if (!basic_credentials_valid(credentials)) return false;
    const Str kToken = auth_payload(authorization, lit_str("Basic"));
    range_int<0, __int128_t{kMaxBasicCredentialBytes} + 1> credential_length;
    if (!credential_length.try_set(credentials.len.value())) return false;
    const auto kExpectedLength =
        ((credential_length + range_constant<2>()).divided_by<3>() * range_constant<4>());
    if (kToken.ptr == nullptr || kToken.len.value() != kExpectedLength.value()) return false;
    // Encode the trusted credential instead of decoding attacker-controlled data.
    // Exact comparison also rejects malformed/noncanonical padding and pad bits.
    constexpr auto kEncodedCapacity =
        ((range_constant<kMaxBasicCredentialBytes>() + range_constant<2>()).divided_by<3>() *
         range_constant<4>()) +
        range_constant<1>();
    u8 encoded[kEncodedCapacity.value()];
    u32 written = 0;
    const bool encoded_ok =
        rut_crypto_base64_encode_v1(reinterpret_cast<const u8*>(credentials.ptr),
                                    credential_length.to<u32>(),
                                    encoded,
                                    sizeof(encoded),
                                    &written);
    const bool kMatches =
        encoded_ok && range_int{written} == kExpectedLength.value() &&
        rut_crypto_equal_v1(reinterpret_cast<const u8*>(kToken.ptr), encoded, written);
    rut_crypto_clear_v1(encoded, sizeof(encoded));
    return kMatches;
}

bool hmac_sha256_matches(Str message, Str key, Str signature, Str prefix) {
    if (message.len.value() > range_constant<kMaxHmacMessageBytes>().value() ||
        (!message.ptr && message.len.value()) || !key.ptr || key.len.value() <= 0 ||
        key.len.value() > range_constant<kMaxHmacKeyBytes>().value() || !signature.ptr ||
        (!prefix.ptr && prefix.len.value()))
        return false;
    range_int<0, __int128_t{kMaxHmacMessageBytes} + 1> message_size;
    range_int<1, __int128_t{kMaxHmacKeyBytes} + 1> key_size;
    range_int<0, 129> signature_size;
    range_int<0, 65> prefix_size;
    if (!message_size.try_set(message.len.value()) || !key_size.try_set(key.len.value()) ||
        !signature_size.try_set(signature.len.value()) || !prefix_size.try_set(prefix.len.value()))
        return false;
    const auto expected_signature_size = prefix_size + range_constant<64>();
    if (signature_size.value() != expected_signature_size.value()) return false;
    return rut_crypto_hmac_sha256_matches_v1(reinterpret_cast<const u8*>(message.ptr),
                                             message_size.to<u32>(),
                                             reinterpret_cast<const u8*>(key.ptr),
                                             key_size.to<u32>(),
                                             reinterpret_cast<const u8*>(signature.ptr),
                                             signature_size.to<u32>(),
                                             reinterpret_cast<const u8*>(prefix.ptr),
                                             prefix_size.to<u32>()) != 0;
}

bool sha256_hex_format_valid(Str value) {
    if (value.ptr == nullptr || value.len.value() != 64) return false;
    range_int<0, 65> length;
    if (!length.try_set(value.len.value())) return false;
    range_int<0, 65> cursor;
    while (cursor.value() < length.value()) {
        range_int<0, 64> body;
        if (!body.try_set(cursor.value())) return false;
        const auto kByte = byte_value(value.ptr[body.index()]);
        if ((kByte < '0' || kByte > '9') && (kByte < 'a' || kByte > 'f')) return false;
        const auto next = body + range_constant<1>();
        if (next.value() == length.value()) break;
        if (!cursor.try_set(next.value())) return false;
    }
    return true;
}

}  // namespace rut
