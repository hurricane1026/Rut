#include "rut/runtime/public_key.h"

#include "crypto_rsa_math_internal.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/json.h"

namespace rut {
namespace {
using KeySlots = checked_index_range<Rs256KeySet::kMaxKeys>;
using KeyIdBytes = checked_index_range<Rs256KeySet::kMaxKidBytes>;
using KeyIdLength = range_int<1, __int128_t{Rs256KeySet::kMaxKidBytes} + 1>;

constexpr auto kAllKeySlots = [] {
    KeySlots slots;
    if (!KeySlots::try_make(Rs256KeySet::kMaxKeys, &slots))
        RUT_TRAP("invalid RS256 key set capacity");
    return slots;
}();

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
    if (key_ || !der.ptr || der.len.value() <= 0 ||
        der.len.value() > range_constant<kMaxDerBytes>().value())
        return false;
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
        accumulator = ModularBits{accumulator}.shift_left<6>().bits() | value;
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
    constexpr decltype(accumulator) kUnusedBitMasks[] = {0, 1, 3, 7, 15, 31, 63, 127};
    return written >= 256 && output[0] != 0 && (accumulator & pending.at(kUnusedBitMasks)) == 0;
}
}  // namespace

bool RsaPublicKey::load_rs256_jwk(Str jwk) {
    if (key_ || !jwk.ptr || jwk.len.value() <= 0 ||
        jwk.len.value() > range_constant<kMaxDerBytes>().value())
        return false;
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
    if (key_ || !jwks.ptr || jwks.len.value() <= 0 ||
        jwks.len.value() > range_constant<kMaxDerBytes>().value() || !configured_kid.ptr ||
        configured_kid.len.value() <= 0 || configured_kid.len.value() > 128)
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
    char ids[Rs256KeySet::kMaxKeys][Rs256KeySet::kMaxKidBytes];
    KeyIdLength lengths[Rs256KeySet::kMaxKeys];
    KeySlots::count_type count;
    i64 selected = json::kNone;
    for (i64 node = document.nodes[keys].child; node != json::kNone;
         node = document.nodes[node].next) {
        KeySlots::index_type slot;
        if (!slot.try_set(count.value()) || document.nodes[node].kind != json::Kind::Object)
            return false;
        i64 kid = json::kNone;
        for (i64 member = document.nodes[node].child; member != json::kNone;
             member = document.nodes[member].next) {
            json::Writer name{document.scratch};
            if (!document.string(document.nodes[member].key, name)) return false;
            if (Str{document.scratch, name.len}.eq(lit_str("kid"))) kid = member;
        }
        if (kid == json::kNone || document.nodes[kid].kind != json::Kind::String) return false;
        auto& id_storage = slot.at(ids);
        json::Writer id{id_storage, sizeof(id_storage)};
        KeyIdLength id_length;
        if (!document.string(kid, id) || !id_length.try_set(id.len)) return false;
        const Str value{id_storage, id_length};
        KeySlots previous;
        if (!KeySlots::try_make(slot.value(), &previous)) return false;
        for (const auto i : previous)
            if (value.eq({i.at(ids), i.at(lengths)})) return false;
        slot.at(lengths) = id_length;
        count = slot + range_constant<1>();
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
    if (!valid() || signature.ptr == nullptr ||
        signature.len.value() != range_int{bytes_}.value() ||
        message.len.value() > range_constant<kMaxHashInputBytes>().value() ||
        (!message.ptr && message.len.value() != 0))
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
    KeySlots slots;
    if (valid() || !approved_ids || count == 0 || !KeySlots::try_make(count, &slots) || !jwks.ptr ||
        jwks.len.value() <= 0 ||
        jwks.len.value() > range_constant<RsaPublicKey::kMaxDerBytes>().value())
        return false;
    KeyIdBytes id_bytes[kMaxKeys];
    for (const auto i : slots) {
        const Str id = approved_ids[i.index()];
        KeyIdLength length;
        if (!id.ptr || !length.try_set(id.len.value()) ||
            !KeyIdBytes::try_make(length.value(), &i.at(id_bytes)))
            return false;
        KeySlots previous;
        if (!KeySlots::try_make(i.value(), &previous)) return false;
        for (const auto j : previous)
            if (id.eq(approved_ids[j.index()])) return false;
    }
    for (const auto i : slots) {
        const Str id = approved_ids[i.index()];
        // Reuse the existing whole-set ambiguity/profile checks during bounded
        // configuration work. Nothing is visible until every selected key loads.
        if (!i.at(keys_).load_rs256_jwks(jwks, id)) {
            reset();
            return false;
        }
        const auto& bytes = i.at(id_bytes);
        i.at(lengths_) = bytes.size().value();
        for (const auto j : bytes) j.at(i.at(ids_)) = id.ptr[j.index()];
    }
    count_ = slots.size().to<decltype(count_)>();
    return true;
}

void Rs256KeySet::reset() {
    count_ = 0;
    for (const auto i : kAllKeySlots) {
        i.at(keys_).reset();
        i.at(lengths_) = 0;
    }
}

bool Rs256VerifierSet::init(const Rs256KeySet& keys) {
    KeySlots slots;
    if (valid() || !keys.valid() || !KeySlots::try_make(keys.count_, &slots)) return false;
    for (const auto i : slots) {
        KeyIdLength length;
        if (!length.try_set(i.at(keys.lengths_)) || !i.at(verifiers_).init(i.at(keys.keys_))) {
            reset();
            return false;
        }
        i.at(lengths_) = length.value();
        __builtin_memcpy(i.at(ids_), i.at(keys.ids_), length.to_u64());
    }
    count_ = slots.size().to<decltype(count_)>();
    return true;
}

void Rs256VerifierSet::reset() {
    count_ = 0;
    for (const auto i : kAllKeySlots) {
        i.at(verifiers_).reset();
        i.at(lengths_) = 0;
    }
}

Rs256VerifierSet::Selection Rs256VerifierSet::select(Str kid) {
    KeyIdLength requested_length;
    KeySlots slots;
    if (!kid.ptr || !requested_length.try_set(kid.len.value()) ||
        !KeySlots::try_make(count_, &slots))
        return {};
    const Str requested{kid.ptr, requested_length};
    for (const auto i : slots) {
        KeyIdLength configured_length;
        if (!configured_length.try_set(i.at(lengths_))) return {};
        const Str configured{i.at(ids_), configured_length};
        if (requested.eq(configured)) return {&i.at(verifiers_), configured};
    }
    return {};
}

}  // namespace rut
