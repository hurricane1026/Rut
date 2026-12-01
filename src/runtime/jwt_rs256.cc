#include "rut/runtime/jwt_rs256.h"

#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/public_key.h"

namespace rut {
namespace {
constexpr i64 kMaxEncodedTokenBytes = 3LL * json::kMaxBytes;

bool decode(Str in, char* out, u32 capacity, u32& length) {
    length = 0;
    range_int<0, __int128_t{kMaxEncodedTokenBytes} + 1> input_size;
    if (!input_size.try_set(in.len.value()) || (in.len.value() != 0 && in.ptr == nullptr) ||
        in.len.value() % 4 == 1)
        return false;
    const u32 input_len = input_size.to<u32>();
    u32 accumulator = 0;
    u32 bits = 0;
    for (u32 i = 0; i < input_len; ++i) {
        const char c = in.ptr[i];
        u32 value = 0;
        if (c >= 'A' && c <= 'Z')
            value = static_cast<u32>(c - 'A');
        else if (c >= 'a' && c <= 'z')
            value = static_cast<u32>(c - 'a' + 26);
        else if (c >= '0' && c <= '9')
            value = static_cast<u32>(c - '0' + 52);
        else if (c == '-')
            value = 62;
        else if (c == '_')
            value = 63;
        else
            return false;
        accumulator = (accumulator << 6) | value;
        if (!(range_int{bits} + range_int<6, 7>{}).to(&bits)) return false;
        if (bits >= 8) {
            if (!(range_int{bits} - range_int<8, 9>{}).to(&bits)) return false;
            if (length == capacity) return false;
            out[length++] = static_cast<char>((accumulator >> bits) & 255);
        }
    }
    if (bits == 0) return true;
    range_int<0, 8> tail_bits;
    if (!tail_bits.try_set(bits)) return false;
    range_int<1, 129> mask_limit;
    if (!mask_limit.try_set(1 << tail_bits.to<u32>())) return false;
    const u32 mask = (mask_limit - range_int<1, 2>{}).to<u32>();
    return (accumulator & mask) == 0;
}
struct Publication {
    json::Document& document;
    bool committed = false;
    ~Publication() {
        if (!committed) {
            document.source = {};
            document.count = 0;
            document.valid = false;
        }
    }
};
bool decode_with_key(RsaSha256Verifier* verifier,
                     Rs256VerifierSet* keys,
                     json::Document& document,
                     Str token,
                     char* payload_out,
                     u32 capacity,
                     u32& payload_len,
                     Str& selected_kid,
                     Str required_type = {}) {
    payload_len = 0;
    selected_kid = {};
    Publication publication{document};
    if (required_type.len.value() > kMaxJwtTypeBytes ||
        (required_type.len.value() && !required_type.ptr))
        return false;
    for (u32 i = 0; i < required_type.len.value(); ++i)
        if (required_type.ptr[i] < 0x21 || required_type.ptr[i] > 0x7e) return false;
    if ((verifier == nullptr) == (keys == nullptr) || (verifier && !verifier->valid()) ||
        (keys && !keys->valid()) || !token.ptr || !payload_out ||
        token.len.value() > kMaxEncodedTokenBytes)
        return false;
    range_int<0, __int128_t{kMaxEncodedTokenBytes} + 1> checked_token;
    if (!checked_token.try_set(token.len.value())) return false;
    const u32 token_len = checked_token.to<u32>();
    u32 first = token_len;
    u32 second = token_len;
    for (u32 i = 0; i < token_len; ++i) {
        if (token.ptr[i] != '.') continue;
        if (first == token_len)
            first = i;
        else if (second == token_len)
            second = i;
        else
            return false;
    }
    if (first == 0 || first == token_len ||
        range_int{second}.template to<i64>() <= range_int{first}.template to<i64>() + 1 ||
        range_int{second}.template to<i64>() >= range_int{token_len}.template to<i64>() - 1)
        return false;
    char header[1024];
    u32 length = 0;
    if (!decode({token.ptr, first}, header, sizeof(header), length) ||
        !document.parse({header, length}) || document.nodes[0].kind != json::Kind::Object)
        return false;
    bool has_algorithm = false;
    bool has_kid = false;
    bool has_type = false;
    char kid[Rs256KeySet::kMaxKidBytes];
    u32 kid_length = 0;
    for (u32 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[node].key, key)) return false;
        const Str kName{document.scratch, key.len};
        if (kName.eq(lit_str("crit")) || kName.eq(lit_str("b64"))) return false;
        if (required_type.len.value() && kName.eq(lit_str("typ"))) {
            json::Writer value{document.other, kMaxJwtTypeBytes};
            if (!document.string(node, value) || !value.ok ||
                !Str{document.other, value.len}.eq(required_type))
                return false;
            has_type = true;
        }
        if (keys && kName.eq(lit_str("kid"))) {
            if (has_kid || document.nodes[node].kind != json::Kind::String) return false;
            json::Writer value{kid, sizeof(kid)};
            if (!document.string(node, value) || value.len == 0) return false;
            kid_length = value.len;
            has_kid = true;
        }
        if (!kName.eq(lit_str("alg"))) continue;
        if (has_algorithm || document.nodes[node].kind != json::Kind::String) return false;
        json::Writer value{document.other};
        if (!document.string(node, value) || !Str{document.other, value.len}.eq(lit_str("RS256")))
            return false;
        has_algorithm = true;
    }
    if (!has_algorithm) return false;
    if (required_type.len.value() && !has_type) return false;
    Str candidate_id{};
    if (keys) {
        if (!has_kid) return false;
        const uint8_t* canonical_id = nullptr;
        u32 canonical_len = 0;
        auto* selected = rut_crypto_rsa_verifier_set_select_id_v1(
            reinterpret_cast<rut_crypto_rsa_verifier_set_v1*>(keys),
            reinterpret_cast<const uint8_t*>(kid),
            kid_length,
            &canonical_id,
            &canonical_len);
        if (!selected) return false;
        verifier = reinterpret_cast<RsaSha256Verifier*>(selected);
        candidate_id = {reinterpret_cast<const char*>(canonical_id), canonical_len};
    }
    char signature[512];
    if (!decode(
            {token.ptr + range_int{second}.template to<i64>() + 1,
             range_int{token_len}.template to<i64>() - range_int{second}.template to<i64>() - 1},
            signature,
            sizeof(signature),
            length) ||
        !rut_crypto_rsa_verify_sha256_v1(reinterpret_cast<rut_crypto_rsa_verifier_v1*>(verifier),
                                         reinterpret_cast<const uint8_t*>(token.ptr),
                                         second,
                                         reinterpret_cast<const uint8_t*>(signature),
                                         length))
        return false;
    const u32 limit = capacity < json::kMaxBytes ? capacity : json::kMaxBytes;
    if (!decode({token.ptr + range_int{first}.template to<i64>() + 1,
                 range_int{second}.template to<i64>() - range_int{first}.template to<i64>() - 1},
                payload_out,
                limit,
                length) ||
        !document.parse({payload_out, length}) || document.nodes[0].kind != json::Kind::Object)
        return false;
    payload_len = length;
    selected_kid = candidate_id;
    publication.committed = true;
    return true;
}
}  // namespace

bool jwt_rs256_decode(RsaSha256Verifier& verifier,
                      json::Document& document,
                      Str token,
                      char* payload_out,
                      u32 capacity,
                      u32& payload_len) {
    Str ignored;
    return decode_with_key(
        &verifier, nullptr, document, token, payload_out, capacity, payload_len, ignored);
}

bool jwt_rs256_validate(RsaSha256Verifier& verifier,
                        json::Document& document,
                        Str token,
                        Str issuer,
                        Str audience,
                        i64 unix_seconds,
                        char* payload_out,
                        u32 capacity,
                        u32& payload_len) {
    payload_len = 0;
    Publication publication{document};
    if (!issuer.ptr || issuer.len.value() <= 0 || !audience.ptr || audience.len.value() <= 0 ||
        unix_seconds <= 0)
        return false;
    u32 decoded_length = 0;
    if (!jwt_rs256_decode(verifier, document, token, payload_out, capacity, decoded_length) ||
        !jwt_claims_valid(document, {payload_out, decoded_length}, issuer, audience, unix_seconds))
        return false;
    payload_len = decoded_length;
    publication.committed = true;
    return true;
}
bool jwt_rs256_validate_set(Rs256VerifierSet& keys,
                            json::Document& document,
                            Str token,
                            Str issuer,
                            Str audience,
                            i64 unix_seconds,
                            char* payload_out,
                            u32 capacity,
                            u32& payload_len,
                            Str& verified_kid,
                            Str required_type) {
    payload_len = 0;
    verified_kid = {};
    Publication publication{document};
    if (!issuer.ptr || issuer.len.value() <= 0 || !audience.ptr || audience.len.value() <= 0 ||
        unix_seconds <= 0)
        return false;
    u32 decoded_length = 0;
    Str selected_id;
    if (!decode_with_key(nullptr,
                         &keys,
                         document,
                         token,
                         payload_out,
                         capacity,
                         decoded_length,
                         selected_id,
                         required_type) ||
        !jwt_claims_valid(document, {payload_out, decoded_length}, issuer, audience, unix_seconds))
        return false;
    payload_len = decoded_length;
    verified_kid = selected_id;
    publication.committed = true;
    return true;
}
}  // namespace rut
