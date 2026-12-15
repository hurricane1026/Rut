#include "rut/runtime/public_key.h"

#include "crypto_rsa_math_internal.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/json.h"

namespace rut {
namespace {
struct ErrorScope {
    u32 marked = rut_crypto_error_scope_begin_internal();
    ~ErrorScope() { rut_crypto_error_scope_end_internal(marked); }
};
}  // namespace

RsaPublicKey::~RsaPublicKey() {
    reset();
}

void RsaPublicKey::reset() {
    rut_crypto_rsa_key_free_internal(key_);
    key_ = nullptr;
}

u32 RsaPublicKey::bits() const {
    return rut_crypto_rsa_key_bits_internal(key_);
}

bool RsaPublicKey::load(Str der) {
    if (key_ || !der.ptr || der.len.value() <= 0 || der.len.value() > kMaxDerBytes) return false;
    ErrorScope errors;
    range_int<1, __int128_t{kMaxDerBytes} + 1> der_size;
    if (!der_size.try_set(der.len.value())) return false;
    key_ =
        rut_crypto_rsa_load_der_internal(reinterpret_cast<const u8*>(der.ptr), der_size.to<u32>());
    return key_ != nullptr;
}

namespace {
[[nodiscard]] bool jwk_string(json::Document& document, i64 node, Str expected) {
    if (node < 0 || node >= document.count || document.nodes[node].kind != json::Kind::String)
        return false;
    json::Writer writer{document.other};
    return document.string(node, writer) && Str{document.other, writer.len}.eq(expected);
}

// RFC 7518 Base64urlUInt is unsigned and minimally encoded, with no ASN.1
// sign-padding byte. Decode only bounded RSA moduli; exponent is fixed below.
[[nodiscard]] bool jwk_modulus(Str input, unsigned char (&output)[512], i64* length) {
    if (!length) return false;
    *length = 0;
    constexpr i64 kMaxEncodedSize = 683;
    constexpr i64 kModulusCapacity = sizeof(output);
    range_int<1, kMaxEncodedSize + 1> input_length;
    checked_index_range<kMaxEncodedSize> characters;
    if (!input.ptr || !input_length.try_set(input.len.value()) ||
        bounded_remainder<4>(input_length.to_u64()) == 1 ||
        !decltype(characters)::try_make(input_length.value(), &characters))
        return false;
    u32 accumulator = 0;
    range_int<0, 8> pending;
    range_int<0, kModulusCapacity + 1> written;
    for (const auto i : characters) {
        const char c = input.ptr[i.index()];
        u32 value = 0;
        const i64 ch = range_int{c}.value();
        range_int<'A', 'Z' + 1> upper;
        range_int<'a', 'z' + 1> lower;
        range_int<'0', '9' + 1> digit;
        if (upper.try_set(ch))
            value = (upper - range_constant<'A'>()).to<u8>();
        else if (lower.try_set(ch))
            value = (lower - range_constant<'a'>() + range_constant<26>()).to<u8>();
        else if (digit.try_set(ch))
            value = (digit - range_constant<'0'>() + range_constant<52>()).to<u8>();
        else if (c == '-')
            value = 62;
        else if (c == '_')
            value = 63;
        else
            return false;
        accumulator = (accumulator << 6) | value;
        const auto appended = pending + range_constant<6>();
        pending = bounded_remainder<8>(appended.to_u64());
        if (appended >= 8) {
            range_int<0, kModulusCapacity> index;
            if (!index.try_set(written.value())) return false;
            output[index.index()] =
                bounded_remainder<256>(accumulator >> pending.to_u64()).to<u8>();
            written = index + range_constant<1>();
            *length = written.value();
        }
    }
    constexpr u32 kUnusedBitMasks[] = {0, 1, 3, 7, 15, 31, 63, 127};
    return written >= 256 && output[0] != 0 && (accumulator & pending.at(kUnusedBitMasks)) == 0;
}
}  // namespace

bool RsaPublicKey::load_rs256_jwk(Str jwk) {
    if (key_ || !jwk.ptr || jwk.len.value() <= 0 || jwk.len.value() > kMaxDerBytes) return false;
    ErrorScope errors;
    json::Document document;
    if (!document.parse(jwk) || document.nodes[0].kind != json::Kind::Object) return false;
    bool has_type = false, has_algorithm = false, has_modulus = false, has_exponent = false;
    unsigned char modulus[512];
    i64 modulus_length = 0;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer writer{document.scratch};
        if (!document.string(document.nodes[node].key, writer)) return false;
        const Str name{document.scratch, writer.len};
        if (name.eq(lit_str("kty"))) {
            if (!jwk_string(document, node, lit_str("RSA"))) return false;
            has_type = true;
        } else if (name.eq(lit_str("alg"))) {
            if (!jwk_string(document, node, lit_str("RS256"))) return false;
            has_algorithm = true;
        } else if (name.eq(lit_str("n"))) {
            if (node < 0 || node >= document.count ||
                document.nodes[node].kind != json::Kind::String)
                return false;
            json::Writer value{document.other};
            if (!document.string(node, value) ||
                !jwk_modulus({document.other, value.len}, modulus, &modulus_length))
                return false;
            has_modulus = true;
        } else if (name.eq(lit_str("e"))) {
            if (!jwk_string(document, node, lit_str("AQAB"))) return false;
            has_exponent = true;
        } else if (name.eq(lit_str("use"))) {
            if (!jwk_string(document, node, lit_str("sig"))) return false;
        } else if (name.eq(lit_str("key_ops"))) {
            const i64 child = document.nodes[node].child;
            if (document.nodes[node].kind != json::Kind::Array ||
                (child < 0 || child >= document.count) ||
                document.nodes[child].next != json::kNone ||
                !jwk_string(document, child, lit_str("verify")))
                return false;
        } else if (name.eq(lit_str("d")) || name.eq(lit_str("p")) || name.eq(lit_str("q")) ||
                   name.eq(lit_str("dp")) || name.eq(lit_str("dq")) || name.eq(lit_str("qi")) ||
                   name.eq(lit_str("oth")))
            return false;
    }
    if (!has_type || !has_algorithm || !has_modulus || !has_exponent) return false;
    range_int<256, sizeof(modulus) + 1> checked_modulus_length;
    if (!checked_modulus_length.try_set(modulus_length)) return false;
    key_ = rut_crypto_rsa_from_modulus_internal(modulus, checked_modulus_length.to<unsigned>());
    return key_ != nullptr;
}

bool RsaPublicKey::load_rs256_jwks(Str jwks, Str configured_kid) {
    if (key_ || !jwks.ptr || jwks.len.value() <= 0 || jwks.len.value() > kMaxDerBytes ||
        !configured_kid.ptr || configured_kid.len.value() <= 0 || configured_kid.len.value() > 128)
        return false;
    json::Document document;
    if (!document.parse(jwks) || document.nodes[0].kind != json::Kind::Object) return false;
    i64 keys = json::kNone;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[node].key, name)) return false;
        if (Str{document.scratch, name.len}.eq(lit_str("keys"))) keys = node;
    }
    if (keys == json::kNone || document.nodes[keys].kind != json::Kind::Array) return false;
    char ids[16][128];
    i64 lengths[16];
    i64 count = 0;
    i64 selected = json::kNone;
    for (i64 node = document.nodes[keys].child; node != json::kNone;
         node = document.nodes[node].next) {
        if (count == 16 || document.nodes[node].kind != json::Kind::Object) return false;
        i64 kid = json::kNone;
        for (i64 member = document.nodes[node].child; member != json::kNone;
             member = document.nodes[member].next) {
            json::Writer name{document.scratch};
            if (!document.string(document.nodes[member].key, name)) return false;
            if (Str{document.scratch, name.len}.eq(lit_str("kid"))) kid = member;
        }
        if (kid == json::kNone || document.nodes[kid].kind != json::Kind::String) return false;
        json::Writer id{ids[count], 128};
        if (!document.string(kid, id) || id.len == 0) return false;
        const Str value{ids[count], id.len};
        for (i64 i = 0; i < count; ++i) {
            if (value.eq({ids[i], lengths[i]})) return false;
        }
        lengths[count++] = id.len;
        if (value.eq(configured_kid)) selected = node;
    }
    if (selected == json::kNone) return false;
    // Serialize only after validating the whole set, so ambiguity never publishes
    // a key. The nested importer takes ownership independently of this workspace.
    json::Writer output{document.other};
    return document.write(selected, output) && load_rs256_jwk({document.other, output.len});
}

RsaSha256Verifier::~RsaSha256Verifier() {
    reset();
}

void RsaSha256Verifier::reset() {
    rut_crypto_rsa_workspace_reset_internal(
        &key_, &modulus_, &exponent_, &input_, &output_, &scratch_, &mont_, &bytes_);
}

bool RsaSha256Verifier::init(const RsaPublicKey& key) {
    if (key_ || !key.key_) return false;
    ErrorScope errors;
    return rut_crypto_rsa_workspace_init_internal(key.key_,
                                                  &key_,
                                                  &modulus_,
                                                  &exponent_,
                                                  &input_,
                                                  &output_,
                                                  &scratch_,
                                                  &mont_,
                                                  &bytes_) != 0;
}

bool RsaSha256Verifier::verify(Str message, Str signature) {
    if (!valid() || signature.ptr == nullptr || signature.len.value() != bytes_ ||
        message.len.value() > kMaxHashInputBytes || (!message.ptr && message.len.value() != 0))
        return false;
    range_int<0, __int128_t{kMaxHashInputBytes} + 1> message_size;
    if (!message_size.try_set(message.len.value())) return false;
    ErrorScope errors;
    return rut_crypto_rsa_verify_internal(modulus_,
                                          exponent_,
                                          input_,
                                          output_,
                                          scratch_,
                                          mont_,
                                          bytes_,
                                          reinterpret_cast<const u8*>(message.ptr),
                                          message_size.to<u32>(),
                                          reinterpret_cast<const u8*>(signature.ptr),
                                          bytes_) != 0;
}

bool Rs256KeySet::load(Str jwks, const Str* approved_ids, u32 count) {
    if (valid() || !approved_ids || count == 0 || count > kMaxKeys || !jwks.ptr ||
        jwks.len.value() <= 0 || jwks.len.value() > RsaPublicKey::kMaxDerBytes)
        return false;
    for (u32 i = 0; i < count; ++i) {
        if (!approved_ids[i].ptr || approved_ids[i].len.value() <= 0 ||
            approved_ids[i].len.value() > kMaxKidBytes)
            return false;
        for (u32 j = 0; j < i; ++j)
            if (approved_ids[i].eq(approved_ids[j])) return false;
    }
    for (u32 i = 0; i < count; ++i) {
        // Reuse the existing whole-set ambiguity/profile checks during bounded
        // configuration work. Nothing is visible until every selected key loads.
        if (!keys_[i].load_rs256_jwks(jwks, approved_ids[i])) {
            reset();
            return false;
        }
        range_int<1, __int128_t{kMaxKidBytes} + 1> id_size;
        if (!id_size.try_set(approved_ids[i].len.value())) {
            reset();
            return false;
        }
        lengths_[i] = id_size.value();
        for (i64 j = 0; j < lengths_[i]; ++j) ids_[i][j] = approved_ids[i].ptr[j];
    }
    count_ = count;
    return true;
}

void Rs256KeySet::reset() {
    count_ = 0;
    for (u32 i = 0; i < kMaxKeys; ++i) {
        keys_[i].reset();
        lengths_[i] = 0;
    }
}

bool Rs256VerifierSet::init(const Rs256KeySet& keys) {
    if (valid() || !keys.valid()) return false;
    for (u32 i = 0; i < keys.count_; ++i) {
        if (!verifiers_[i].init(keys.keys_[i])) {
            reset();
            return false;
        }
        lengths_[i] = keys.lengths_[i];
        for (i64 j = 0; j < lengths_[i]; ++j) ids_[i][j] = keys.ids_[i][j];
    }
    count_ = keys.count_;
    return true;
}

void Rs256VerifierSet::reset() {
    count_ = 0;
    for (u32 i = 0; i < Rs256KeySet::kMaxKeys; ++i) {
        verifiers_[i].reset();
        lengths_[i] = 0;
    }
}

Rs256VerifierSet::Selection Rs256VerifierSet::select(Str kid) {
    if (!kid.ptr || kid.len.value() <= 0 || kid.len.value() > Rs256KeySet::kMaxKidBytes) return {};
    for (u32 i = 0; i < count_; ++i) {
        const Str configured{ids_[i], lengths_[i]};
        if (kid.eq(configured)) return {&verifiers_[i], configured};
    }
    return {};
}

}  // namespace rut
