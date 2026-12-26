#include "rut/runtime/jwt_rs256.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/public_key.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace {
constexpr i64 kMaxEncodedTokenBytes = 3LL * json::kMaxBytes;

[[nodiscard]] bool decode(Str in, char* out, i64 capacity, i64* result_length) {
    if (!result_length) return false;
    *result_length = 0;
    if (capacity < 0 || (capacity && !out)) return false;
    range_int<0, kMaxEncodedTokenBytes + 1> length;
    range_int<0, __int128_t{kMaxEncodedTokenBytes} + 1> input_size;
    if (!input_size.try_set(in.len.value()) || (in.len.value() != 0 && in.ptr == nullptr) ||
        remainder_const<4>(in.len.value()) == 1)
        return false;
    const i64 input_len = input_size.value();
    range_int<0, __int128_t{UINT32_MAX} + 1> accumulator;
    range_int<0, 8> bits;
    for (::safecpp::range_int<0> i; i < input_len; ++i) {
        const char c = in.ptr[i.index()];
        range_int<0, 64> value;
        const i64 ch = range_int{c}.value();
        range_int<'A', 'Z' + 1> upper;
        range_int<'a', 'z' + 1> lower;
        range_int<'0', '9' + 1> digit;
        if (upper.try_set(ch))
            value = (upper - range_constant<'A'>());
        else if (lower.try_set(ch))
            value = (lower - range_constant<'a'>() + range_constant<26>());
        else if (digit.try_set(ch))
            value = (digit - range_constant<'0'>() + range_constant<52>());
        else if (c == '-')
            value = range_constant<62>();
        else if (c == '_')
            value = range_constant<63>();
        else
            return false;
        accumulator =
            bounded_remainder<(1ULL << 32u)>(accumulator.scaled_by<64>().to_u64() | value.to_u64());
        const auto incoming_bits = bits + range_constant<6>();
        bits = bounded_remainder<8>(incoming_bits.to_u64());
        if (incoming_bits >= 8) {
            if (length == capacity) return false;
            reinterpret_cast<u8*>(out)[(length++).index()] =
                bounded_remainder<256>(bounded_shift_right(accumulator.to_u64(), bits)).to<u8>();
        }
    }
    if (bits == 0) {
        *result_length = length.value();
        return true;
    }
    range_int<0, 8> tail_bits;
    if (!tail_bits.try_set(bits.value())) return false;
    range_int<1, 129> mask_limit;
    if (!mask_limit.try_set(bit_mask_at<u64>(tail_bits))) return false;
    const u32 mask = (mask_limit - range_int<1, 2>{}).to<u32>();
    if ((accumulator.to_u64() & mask) != 0) return false;
    *result_length = length.value();
    return true;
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
[[nodiscard]] bool decode_with_key(RsaSha256Verifier* verifier,
                                   Rs256VerifierSet* keys,
                                   json::Document& document,
                                   Str token,
                                   char* payload_out,
                                   i64 capacity,
                                   i64* payload_len,
                                   Str& selected_kid,
                                   Str required_type = {}) {
    if (!payload_len) return false;
    *payload_len = 0;
    selected_kid = {};
    Publication publication{document};
    if (required_type.len.value() > range_constant<kMaxJwtTypeBytes>().value() ||
        (required_type.len.value() && !required_type.ptr))
        return false;
    for (::safecpp::range_int<0> i; i < required_type.len.value(); ++i)
        if (required_type.ptr[i.index()] < 0x21 || required_type.ptr[i.index()] > 0x7e)
            return false;
    if (capacity < 0 || (verifier == nullptr) == (keys == nullptr) ||
        (verifier && !verifier->valid()) || (keys && !keys->valid()) || !token.ptr ||
        !payload_out || token.len.value() > kMaxEncodedTokenBytes)
        return false;
    range_int<0, __int128_t{kMaxEncodedTokenBytes} + 1> checked_token;
    if (!checked_token.try_set(token.len.value())) return false;
    const i64 token_len = checked_token.value();
    auto first = checked_token;
    auto second = checked_token;
    for (range_int<0, __int128_t{kMaxEncodedTokenBytes} + 1> i; i < token_len; ++i) {
        range_int<0, kMaxEncodedTokenBytes> byte_idx;
        if (!byte_idx.try_set(i.value())) return false;
        if (token.ptr[byte_idx.index()] != '.') continue;
        if (first == token_len)
            first = byte_idx;
        else if (second == token_len)
            second = byte_idx;
        else
            return false;
    }
    if (first == 0 || first == token_len || second <= (first + range_constant<1>()).value() ||
        second >= (checked_token - range_constant<1>()).value())
        return false;
    char header[1024];
    i64 length = 0;
    if (!decode({token.ptr, first}, header, sizeof(header), &length) ||
        !document.parse({header, length}) || document.nodes[0].kind != json::Kind::Object)
        return false;
    bool has_algorithm = false;
    bool has_kid = false;
    bool has_type = false;
    char kid[Rs256KeySet::kMaxKidBytes];
    i64 kid_length = 0;
    for (auto node : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[node.index()].key, key)) return false;
        const Str kName{document.scratch, key.len};
        if (kName.eq(lit_str("crit")) || kName.eq(lit_str("b64"))) return false;
        if (required_type.len.value() && kName.eq(lit_str("typ"))) {
            json::Writer value{document.other, kMaxJwtTypeBytes};
            if (!document.string(node.value(), value) || !value.ok ||
                !Str{document.other, value.len}.eq(required_type))
                return false;
            has_type = true;
        }
        if (keys && kName.eq(lit_str("kid"))) {
            if (has_kid || document.nodes[node.index()].kind != json::Kind::String) return false;
            json::Writer value{kid, sizeof(kid)};
            if (!document.string(node.value(), value) || value.len == 0) return false;
            kid_length = value.len;
            has_kid = true;
        }
        if (!kName.eq(lit_str("alg"))) continue;
        if (has_algorithm || document.nodes[node.index()].kind != json::Kind::String) return false;
        json::Writer value{document.other};
        if (!document.string(node.value(), value) ||
            !Str{document.other, value.len}.eq(lit_str("RS256")))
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
        u32 physical_kid_length;
        if (!range_int{kid_length}.to(&physical_kid_length)) return false;
        auto* selected = rut_crypto_rsa_verifier_set_select_id_v1(
            reinterpret_cast<rut_crypto_rsa_verifier_set_v1*>(keys),
            reinterpret_cast<const uint8_t*>(kid),
            physical_kid_length,
            &canonical_id,
            &canonical_len);
        if (!selected) return false;
        verifier = reinterpret_cast<RsaSha256Verifier*>(selected);
        candidate_id = {reinterpret_cast<const char*>(canonical_id), canonical_len};
    }
    char signature[512];
    if (!decode(token.slice((second + range_constant<1>()).value(), checked_token.value()),
                signature,
                sizeof(signature),
                &length))
        return false;
    u32 physical_signature_length;
    u32 physical_message_length;
    if (!range_int{length}.to(&physical_signature_length) ||
        !range_int{second}.to(&physical_message_length) ||
        !rut_crypto_rsa_verify_sha256_v1(reinterpret_cast<rut_crypto_rsa_verifier_v1*>(verifier),
                                         reinterpret_cast<const uint8_t*>(token.ptr),
                                         physical_message_length,
                                         reinterpret_cast<const uint8_t*>(signature),
                                         physical_signature_length))
        return false;
    const i64 limit = capacity < json::kMaxBytes ? capacity : json::kMaxBytes;
    if (!decode(token.slice((first + range_constant<1>()).value(), second.value()),
                payload_out,
                limit,
                &length) ||
        !document.parse({payload_out, length}) || document.nodes[0].kind != json::Kind::Object)
        return false;
    *payload_len = length;
    selected_kid = candidate_id;
    publication.committed = true;
    return true;
}
}  // namespace

[[nodiscard]] bool jwt_rs256_decode(RsaSha256Verifier& verifier,
                                    json::Document& document,
                                    Str token,
                                    char* payload_out,
                                    i64 capacity,
                                    i64* payload_len) {
    Str ignored;
    return decode_with_key(
        &verifier, nullptr, document, token, payload_out, capacity, payload_len, ignored);
}

[[nodiscard]] bool jwt_rs256_validate(RsaSha256Verifier& verifier,
                                      json::Document& document,
                                      Str token,
                                      Str issuer,
                                      Str audience,
                                      i64 unix_seconds,
                                      char* payload_out,
                                      i64 capacity,
                                      i64* payload_len) {
    if (!payload_len) return false;
    *payload_len = 0;
    Publication publication{document};
    if (!issuer.ptr || issuer.len.value() <= 0 || !audience.ptr || audience.len.value() <= 0 ||
        unix_seconds <= 0)
        return false;
    i64 decoded_length = 0;
    if (!jwt_rs256_decode(verifier, document, token, payload_out, capacity, &decoded_length) ||
        !jwt_claims_valid(document, {payload_out, decoded_length}, issuer, audience, unix_seconds))
        return false;
    *payload_len = decoded_length;
    publication.committed = true;
    return true;
}
[[nodiscard]] bool jwt_rs256_validate_set(Rs256VerifierSet& keys,
                                          json::Document& document,
                                          Str token,
                                          Str issuer,
                                          Str audience,
                                          i64 unix_seconds,
                                          char* payload_out,
                                          i64 capacity,
                                          i64* payload_len,
                                          Str& verified_kid,
                                          Str required_type) {
    if (!payload_len) return false;
    *payload_len = 0;
    verified_kid = {};
    Publication publication{document};
    if (!issuer.ptr || issuer.len.value() <= 0 || !audience.ptr || audience.len.value() <= 0 ||
        unix_seconds <= 0)
        return false;
    i64 decoded_length = 0;
    Str selected_id;
    if (!decode_with_key(nullptr,
                         &keys,
                         document,
                         token,
                         payload_out,
                         capacity,
                         &decoded_length,
                         selected_id,
                         required_type) ||
        !jwt_claims_valid(document, {payload_out, decoded_length}, issuer, audience, unix_seconds))
        return false;
    *payload_len = decoded_length;
    verified_kid = selected_id;
    publication.committed = true;
    return true;
}
}  // namespace rut
