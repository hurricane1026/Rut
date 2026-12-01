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
    if (authorization.ptr == nullptr || authorization.len.value() <= scheme.len.value() ||
        !http_header_name_eq_ci(
            authorization.ptr, scheme.len.value(), scheme.ptr, scheme.len.value()) ||
        authorization.ptr[scheme.len.index()] != ' ')
        return {nullptr, 0};
    i64 begin = scheme.len.value() + 1;
    while (begin < authorization.len.value() && authorization.ptr[begin] == ' ') ++begin;
    return {authorization.ptr + begin, authorization.len.value() - begin};
}

}  // namespace

[[nodiscard]] static bool bearer_bytes_valid(Str key, i64 maximum) {
    if (maximum < 0 || key.ptr == nullptr || key.len.value() <= 0 || key.len.value() > maximum)
        return false;
    bool padding = false;
    i64 data_len = 0;
    for (i64 i = 0; i < key.len.value(); ++i) {
        const auto kByte = byte_value(key.ptr[i]);
        if (kByte == '=') {
            padding = true;
            continue;
        }
        const bool kDataByte = (kByte >= 'A' && kByte <= 'Z') || (kByte >= 'a' && kByte <= 'z') ||
                               (kByte >= '0' && kByte <= '9') || kByte == '-' || kByte == '.' ||
                               kByte == '_' || kByte == '~' || kByte == '+' || kByte == '/';
        if (padding || !kDataByte) return false;
        ++data_len;
    }
    return data_len != 0;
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
    if (credentials.ptr == nullptr || credentials.len.value() <= 0 ||
        credentials.len.value() > kMaxBasicCredentialBytes)
        return false;
    i64 separator = credentials.len.value();
    for (i64 i = 0; i < credentials.len.value(); ++i) {
        const auto kByte = byte_value(credentials.ptr[i]);
        if (kByte < 0x20 || kByte == 0x7f) return false;
        if (kByte == ':' && separator == credentials.len.value()) separator = i;
    }
    return separator != 0 && separator != credentials.len.value();
}

bool basic_matches(Str authorization, Str credentials) {
    if (!basic_credentials_valid(credentials)) return false;
    const Str kToken = auth_payload(authorization, lit_str("Basic"));
    range_int<0, __int128_t{kMaxBasicCredentialBytes} + 1> credential_length;
    if (!credential_length.try_set(credentials.len.value())) return false;
    const u32 kExpectedLen =
        ((credential_length + range_int<2, 3>{}).divided_by<3>() * range_int<4, 5>{}).to<u32>();
    if (kToken.ptr == nullptr || kToken.len.value() != kExpectedLen) return false;
    // Encode the trusted credential instead of decoding attacker-controlled data.
    // Exact comparison also rejects malformed/noncanonical padding and pad bits.
    u8 encoded[(((range_int{kMaxBasicCredentialBytes}.template to<i64>() + 2) / 3) * 4 + 1)];
    u32 written = 0;
    const bool encoded_ok =
        rut_crypto_base64_encode_v1(reinterpret_cast<const u8*>(credentials.ptr),
                                    credential_length.to<u32>(),
                                    encoded,
                                    sizeof(encoded),
                                    &written);
    const bool kMatches =
        encoded_ok && written == kExpectedLen &&
        rut_crypto_equal_v1(reinterpret_cast<const u8*>(kToken.ptr), encoded, kExpectedLen);
    rut_crypto_clear_v1(encoded, sizeof(encoded));
    return kMatches;
}

bool hmac_sha256_matches(Str message, Str key, Str signature, Str prefix) {
    if (message.len.value() > kMaxHmacMessageBytes || (!message.ptr && message.len.value()) ||
        !key.ptr || key.len.value() <= 0 || key.len.value() > kMaxHmacKeyBytes || !signature.ptr ||
        prefix.len.value() > 64 || (!prefix.ptr && prefix.len.value()) ||
        signature.len.value() != prefix.len.value() + 64)
        return false;
    range_int<0, __int128_t{kMaxHmacMessageBytes} + 1> message_size;
    range_int<1, __int128_t{kMaxHmacKeyBytes} + 1> key_size;
    range_int<0, 129> signature_size;
    range_int<0, 65> prefix_size;
    if (!message_size.try_set(message.len.value()) || !key_size.try_set(key.len.value()) ||
        !signature_size.try_set(signature.len.value()) || !prefix_size.try_set(prefix.len.value()))
        return false;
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
    for (i64 i = 0; i < value.len.value(); ++i) {
        const auto kByte = byte_value(value.ptr[i]);
        if ((kByte < '0' || kByte > '9') && (kByte < 'a' || kByte > 'f')) return false;
    }
    return true;
}

}  // namespace rut
