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
    if (authorization.ptr == nullptr || authorization.len <= scheme.len ||
        !http_header_name_eq_ci(authorization.ptr, scheme.len, scheme.ptr, scheme.len) ||
        authorization.ptr[scheme.len] != ' ')
        return {nullptr, 0};
    i64 begin = scheme.len + 1;
    while (begin < authorization.len && authorization.ptr[begin] == ' ')
        ++begin;
    return {authorization.ptr + begin, authorization.len - begin};
}

}  // namespace

static bool bearer_bytes_valid(Str key, u32 maximum) {
    if (key.ptr == nullptr || key.len <= 0 || key.len > maximum) return false;
    bool padding = false;
    u32 data_len = 0;
    for (u32 i = 0; i < key.len; ++i) {
        const auto kByte = static_cast<u8>(key.ptr[i]);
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
    return kToken.len == key.len && kToken.ptr != nullptr &&
           rut_crypto_equal_v1(reinterpret_cast<const u8*>(kToken.ptr),
                               reinterpret_cast<const u8*>(key.ptr),
                               key.len);
}

bool basic_credentials_valid(Str credentials) {
    if (credentials.ptr == nullptr || credentials.len <= 0 ||
        credentials.len > kMaxBasicCredentialBytes)
        return false;
    u32 separator = credentials.len;
    for (u32 i = 0; i < credentials.len; ++i) {
        const auto kByte = static_cast<u8>(credentials.ptr[i]);
        if (kByte < 0x20 || kByte == 0x7f) return false;
        if (kByte == ':' && separator == credentials.len) separator = i;
    }
    return separator != 0 && separator != credentials.len;
}

bool basic_matches(Str authorization, Str credentials) {
    if (!basic_credentials_valid(credentials)) return false;
    const Str kToken = auth_payload(authorization, lit_str("Basic"));
    const u32 kExpectedLen = static_cast<u32>(((static_cast<i64>(credentials.len) + 2) / 3) * 4);
    if (kToken.ptr == nullptr || kToken.len != kExpectedLen) return false;
    // Encode the trusted credential instead of decoding attacker-controlled data.
    // Exact comparison also rejects malformed/noncanonical padding and pad bits.
    u8 encoded[static_cast<i64>(
        ((range_int{kMaxBasicCredentialBytes}.template to<i64>() + 2) / 3) * 4 + 1)];
    u32 written = 0;
    const bool encoded_ok =
        rut_crypto_base64_encode_v1(reinterpret_cast<const u8*>(credentials.ptr),
                                    credentials.len,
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
    if (message.len < 0 || message.len > kMaxHmacMessageBytes || (!message.ptr && message.len) ||
        !key.ptr || key.len <= 0 || key.len > kMaxHmacKeyBytes || !signature.ptr ||
        prefix.len < 0 || prefix.len > 64 || (!prefix.ptr && prefix.len) ||
        signature.len != prefix.len + 64)
        return false;
    range_int<0, __int128_t{kMaxHmacMessageBytes} + 1> message_size;
    range_int<1, __int128_t{kMaxHmacKeyBytes} + 1> key_size;
    range_int<0, 129> signature_size;
    range_int<0, 65> prefix_size;
    if (!message_size.try_set(message.len) || !key_size.try_set(key.len) ||
        !signature_size.try_set(signature.len) || !prefix_size.try_set(prefix.len))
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
    if (value.ptr == nullptr || value.len != 64) return false;
    for (u32 i = 0; i < value.len; ++i) {
        const auto kByte = static_cast<u8>(value.ptr[i]);
        if ((kByte < '0' || kByte > '9') && (kByte < 'a' || kByte > 'f')) return false;
    }
    return true;
}

}  // namespace rut
