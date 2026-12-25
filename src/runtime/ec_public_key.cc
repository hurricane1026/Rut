#include "rut/runtime/ec_public_key.h"

#include "crypto_ec_math_internal.h"
#include "crypto_rsa_math_internal.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace {
constexpr i64 kMaxVerifyMessageBytes = 1024LL * 1024LL;

struct ErrorScope {
    u32 marked = rut_crypto_error_scope_begin_internal();
    ~ErrorScope() { rut_crypto_error_scope_end_internal(marked); }
};

[[nodiscard]] bool jwk_string(json::Document& document, i64 node, Str expected) {
    if (node < 0 || node >= document.count || document.nodes[node].kind != json::Kind::String)
        return false;
    json::Writer writer{document.other};
    return document.string(node, writer) && Str{document.other, writer.len}.eq(expected);
}

// A P-256 coordinate is exactly 32 octets, including leading zero bytes;
// RFC 7518 6.2.1.2/3 uses base64url, not RSA's minimal Base64urlUInt profile.
bool coordinate(Str input, u8 (&output)[32]) {
    constexpr auto kEncodedSize = range_constant<43>();
    constexpr auto kOutputSize = range_constant<sizeof(output)>();
    checked_index_range<kEncodedSize.value()> characters;
    if (!input.ptr || !decltype(characters)::try_make(input.len.value(), &characters) ||
        characters.size() != kEncodedSize.value())
        return false;
    u64 accumulator = 0;
    range_int<0, 8> pending;
    range_int<0, kOutputSize.value() + 1> written;
    for (const auto i : characters) {
        const char kC = input.ptr[i.index()];
        u32 value;
        const i64 ch = range_int{kC}.value();
        range_int<'A', 'Z' + 1> upper;
        range_int<'a', 'z' + 1> lower;
        range_int<'0', '9' + 1> digit;
        if (upper.try_set(ch))
            value = (upper - range_constant<'A'>()).to<u8>();
        else if (lower.try_set(ch))
            value = (lower - range_constant<'a'>() + range_constant<26>()).to<u8>();
        else if (digit.try_set(ch))
            value = (digit - range_constant<'0'>() + range_constant<52>()).to<u8>();
        else if (kC == '-')
            value = 62;
        else if (kC == '_')
            value = 63;
        else
            return false;
        accumulator = ModularBits{accumulator}.shift_left<6>().bits() | value;
        const auto appended = pending + range_constant<6>();
        pending = bounded_remainder<8>(appended.to_u64());
        if (appended >= 8) {
            range_int<0, kOutputSize.value()> index;
            if (!index.try_set(written.value())) return false;
            output[index.index()] =
                bounded_remainder<256>(bounded_shift_right(accumulator, pending)).to<u8>();
            written = index + range_constant<1>();
        }
    }
    return written == kOutputSize.value() && (accumulator & 3u) == 0;
}
}  // namespace

EcP256PublicKey::~EcP256PublicKey() {
    reset();
}

void EcP256PublicKey::reset() {
    rut_crypto_rsa_key_free_internal(key);
    key = nullptr;
}

bool EcP256PublicKey::load(Str der) {
    if (key || !der.ptr || der.len.value() <= 0 ||
        der.len.value() > range_constant<kMaxDerBytes>().value())
        return false;
    const ErrorScope kErrors;
    range_int<1, __int128_t{kMaxDerBytes} + 1> der_size;
    if (!der_size.try_set(der.len.value())) return false;
    key = rut_crypto_ec_load_der_internal(reinterpret_cast<const u8*>(der.ptr), der_size.to<u32>());
    return key != nullptr;
}

bool EcP256PublicKey::load_es256_jwk(Str jwk) {
    if (key || !jwk.ptr || jwk.len.value() <= 0 ||
        jwk.len.value() > range_constant<kMaxDerBytes>().value())
        return false;
    const ErrorScope kErrors;
    json::Document document;
    if (!document.parse(jwk) || document.nodes[0].kind != json::Kind::Object) return false;
    u32 required = 0;
    u8 x[32], y[32];
    for (auto node : document.children(0)) {
        json::Writer writer{document.scratch};
        if (!document.string(document.nodes[node.index()].key, writer)) return false;
        const Str kName{document.scratch, writer.len};
        if (kName.eq(lit_str("kty"))) {
            if (!jwk_string(document, node.value(), lit_str("EC"))) return false;
            required |= 1u;
        } else if (kName.eq(lit_str("alg"))) {
            if (!jwk_string(document, node.value(), lit_str("ES256"))) return false;
            required |= 2u;
        } else if (kName.eq(lit_str("crv"))) {
            if (!jwk_string(document, node.value(), lit_str("P-256"))) return false;
            required |= 4u;
        } else if (kName.eq(lit_str("x")) || kName.eq(lit_str("y"))) {
            const bool kIsX = kName.eq(lit_str("x"));
            json::Writer value{document.other};
            if (!document.string(node.value(), value) ||
                !coordinate({document.other, value.len}, kIsX ? x : y))
                return false;
            required |= kIsX ? 8u : 16u;
        } else if (kName.eq(lit_str("use"))) {
            if (!jwk_string(document, node.value(), lit_str("sig"))) return false;
        } else if (kName.eq(lit_str("key_ops"))) {
            const i64 kChild = document.nodes[node.index()].child;
            if (document.nodes[node.index()].kind != json::Kind::Array ||
                (kChild < 0 || kChild >= document.count) ||
                document.nodes[kChild].next != json::kNone ||
                !jwk_string(document, kChild, lit_str("verify")))
                return false;
        } else if (kName.eq(lit_str("d")) || kName.eq(lit_str("p")) || kName.eq(lit_str("q")) ||
                   kName.eq(lit_str("dp")) || kName.eq(lit_str("dq")) || kName.eq(lit_str("qi")) ||
                   kName.eq(lit_str("oth")))
            return false;
    }
    if (required != 31) return false;
    key = rut_crypto_ec_from_coordinates_internal(x, y);
    return key != nullptr;
}

bool EcP256PublicKey::load_es256_jwks(Str jwks, Str configured_kid) {
    if (key || !jwks.ptr || jwks.len.value() <= 0 ||
        jwks.len.value() > range_constant<kMaxDerBytes>().value() || !configured_kid.ptr ||
        configured_kid.len.value() <= 0 ||
        configured_kid.len.value() > range_constant<Es256KeySet::kMaxKidBytes>().value())
        return false;
    json::Document document;
    if (!document.parse(jwks) || document.nodes[0].kind != json::Kind::Object) return false;
    i64 keys = json::kNone;
    for (auto node : document.children(0)) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[node.index()].key, name)) return false;
        if (Str{document.scratch, name.len}.eq(lit_str("keys"))) keys = node.value();
    }
    if (keys == json::kNone || document.nodes[keys].kind != json::Kind::Array) return false;
    char ids[Es256KeySet::kMaxKeys][Es256KeySet::kMaxKidBytes];
    i64 lengths[Es256KeySet::kMaxKeys];
    range_int<0, Es256KeySet::kMaxKeys + 1> count;
    i64 selected = json::kNone;
    for (auto node : document.children(keys)) {
        range_int<0, Es256KeySet::kMaxKeys> slot;
        if (!slot.try_set(count.value()) || document.nodes[node.index()].kind != json::Kind::Object)
            return false;
        i64 kid = json::kNone;
        for (auto member : document.children(node.index())) {
            json::Writer name{document.scratch};
            if (!document.string(document.nodes[member.index()].key, name)) return false;
            if (Str{document.scratch, name.len}.eq(lit_str("kid"))) kid = member.value();
        }
        if (kid == json::kNone) return false;
        json::Writer id{slot.at(ids), sizeof(slot.at(ids))};
        if (!document.string(kid, id) || !id.ok || !id.len) return false;
        const Str kValue{slot.at(ids), id.len};
        for (::safecpp::range_int<0> i; i < count.value(); ++i)
            if (kValue.eq({ids[i.index()], lengths[i.index()]})) return false;
        count = slot + range_constant<1>();
        slot.at(lengths) = id.len;
        if (kValue.eq(configured_kid)) selected = node.value();
    }
    if (selected == json::kNone) return false;
    json::Writer output{document.other};
    return document.write(selected, output) && load_es256_jwk({document.other, output.len});
}

EcP256Sha256Verifier::~EcP256Sha256Verifier() {
    reset();
}

void EcP256Sha256Verifier::reset() {
    rut_crypto_ec_workspace_reset_internal(&key, points, values, &scratch);
}

bool EcP256Sha256Verifier::init(const EcP256PublicKey& source) {
    if (key || !source.key) return false;
    const ErrorScope kErrors;
    return rut_crypto_ec_workspace_init_internal(source.key, &key, points, values, &scratch) != 0;
}

bool EcP256Sha256Verifier::verify(Str message, Str signature) {
    if (!valid() || !signature.ptr || signature.len != 64 ||
        (!message.ptr && message.len.value()) || message.len.value() > kMaxVerifyMessageBytes)
        return false;
    range_int<0, __int128_t{kMaxVerifyMessageBytes} + 1> message_size;
    if (!message_size.try_set(message.len.value())) return false;
    const ErrorScope kErrors;
    return rut_crypto_ec_verify_internal(key,
                                         points,
                                         values,
                                         scratch,
                                         reinterpret_cast<const u8*>(message.ptr),
                                         message_size.to<u32>(),
                                         reinterpret_cast<const u8*>(signature.ptr),
                                         u32{64}) != 0;
}

bool Es256KeySet::load(Str jwks, const Str* approved_ids, i64 approved_count) {
    range_int<1, kMaxKeys + 1> admitted;
    if (valid() || !approved_ids || !admitted.try_set(approved_count) || !jwks.ptr ||
        jwks.len.value() <= 0 ||
        jwks.len.value() > range_constant<EcP256PublicKey::kMaxDerBytes>().value())
        return false;
    for (::safecpp::range_int<0> i; i < admitted.value(); ++i) {
        if (!approved_ids[i.index()].ptr || approved_ids[i.index()].len.value() <= 0 ||
            approved_ids[i.index()].len.value() > range_constant<kMaxKidBytes>().value())
            return false;
        for (::safecpp::range_int<0> j; j < i.value(); ++j)
            if (approved_ids[i.index()].eq(approved_ids[j.index()])) return false;
    }
    for (::safecpp::range_int<0> i; i < admitted.value(); ++i) {
        if (!keys[i.index()].load_es256_jwks(jwks, approved_ids[i.index()])) {
            reset();
            return false;
        }
        range_int<1, __int128_t{kMaxKidBytes} + 1> id_length;
        if (!id_length.try_set(approved_ids[i.index()].len.value())) {
            reset();
            return false;
        }
        lengths[i.index()] = id_length.value();
        __builtin_memcpy(ids[i.index()], approved_ids[i.index()].ptr, id_length.to_u64());
    }
    count = admitted;
    return true;
}

void Es256KeySet::reset() {
    count = {};
    for (::safecpp::range_int<0, __int128_t{kMaxKeys} + 1> i; i < kMaxKeys; ++i) {
        keys[i.index()].reset();
        lengths[i.index()] = 0;
    }
}

bool Es256VerifierSet::init(const Es256KeySet& keys) {
    if (valid() || !keys.valid()) return false;
    for (::safecpp::range_int<0> i; i < keys.count.value(); ++i) {
        if (!verifiers[i.index()].init(keys.keys[i.index()])) {
            reset();
            return false;
        }
        lengths[i.index()] = keys.lengths[i.index()];
        range_int<0, __int128_t{Es256KeySet::kMaxKidBytes} + 1> id_length;
        if (!id_length.try_set(lengths[i.index()])) {
            reset();
            return false;
        }
        __builtin_memcpy(ids[i.index()], keys.ids[i.index()], id_length.to_u64());
    }
    count = keys.count;
    return true;
}

void Es256VerifierSet::reset() {
    count = {};
    for (::safecpp::range_int<0, __int128_t{Es256KeySet::kMaxKeys} + 1> i;
         i < Es256KeySet::kMaxKeys;
         ++i) {
        verifiers[i.index()].reset();
        lengths[i.index()] = 0;
    }
}

Es256VerifierSet::Selection Es256VerifierSet::select(Str kid) {
    if (!kid.ptr || kid.len.value() <= 0 ||
        kid.len.value() > range_constant<Es256KeySet::kMaxKidBytes>().value())
        return {};
    for (::safecpp::range_int<0> i; i < count.value(); ++i)
        if (kid.eq({ids[i.index()], lengths[i.index()]}))
            return {&verifiers[i.index()], {ids[i.index()], lengths[i.index()]}};
    return {};
}

}  // namespace rut
