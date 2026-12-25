#include "core/placement_new.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/public_key.h"
#include "safecpp/checked_index_range.h"

namespace {
bool suitable(void* storage, uint32_t capacity, uint32_t size, uint32_t alignment) {
    rut::range_int<1, 0x100000000LL> align;
    if (!storage || !align.try_set(alignment) || capacity < size) return false;
    return rut::bounded_remainder(reinterpret_cast<uintptr_t>(storage), align) == 0;
}
}  // namespace

extern "C" rut_crypto_size_v1 rut_crypto_rsa_key_size_v1(void) {
    return sizeof(rut::RsaPublicKey);
}
extern "C" rut_crypto_size_v1 rut_crypto_rsa_key_align_v1(void) {
    return alignof(rut::RsaPublicKey);
}

extern "C" rut_crypto_rsa_key_v1* rut_crypto_rsa_key_init_v1(void* storage,
                                                             rut_crypto_size_v1 capacity) {
    if (!suitable(storage, capacity, sizeof(rut::RsaPublicKey), alignof(rut::RsaPublicKey)))
        return nullptr;
    return reinterpret_cast<rut_crypto_rsa_key_v1*>(new (storage) rut::RsaPublicKey());
}

extern "C" void rut_crypto_rsa_key_destroy_v1(rut_crypto_rsa_key_v1* key) {
    if (key) reinterpret_cast<rut::RsaPublicKey*>(key)->~RsaPublicKey();
}

extern "C" rut_crypto_flag_v1 rut_crypto_rsa_key_load_der_v1(rut_crypto_rsa_key_v1* key,
                                                             const uint8_t* der,
                                                             rut_crypto_size_v1 der_len) {
    if (!key || (!der && der_len)) return 0;
    return reinterpret_cast<rut::RsaPublicKey*>(key)->load(
               {reinterpret_cast<const char*>(der), der_len})
               ? 1u
               : 0u;
}

extern "C" rut_crypto_flag_v1 rut_crypto_rsa_key_load_jwk_v1(rut_crypto_rsa_key_v1* key,
                                                             const uint8_t* jwk,
                                                             rut_crypto_size_v1 len) {
    if (!key || (!jwk && len)) return 0;
    return reinterpret_cast<rut::RsaPublicKey*>(key)->load_rs256_jwk(
               {reinterpret_cast<const char*>(jwk), len})
               ? 1u
               : 0u;
}

extern "C" rut_crypto_flag_v1 rut_crypto_rsa_key_load_jwks_v1(rut_crypto_rsa_key_v1* key,
                                                              const uint8_t* jwks,
                                                              rut_crypto_size_v1 len,
                                                              const uint8_t* kid,
                                                              rut_crypto_size_v1 kid_len) {
    if (!key || (!jwks && len) || (!kid && kid_len)) return 0;
    return reinterpret_cast<rut::RsaPublicKey*>(key)->load_rs256_jwks(
               {reinterpret_cast<const char*>(jwks), len},
               {reinterpret_cast<const char*>(kid), kid_len})
               ? 1u
               : 0u;
}

extern "C" rut_crypto_size_v1 rut_crypto_rsa_verifier_size_v1(void) {
    return sizeof(rut::RsaSha256Verifier);
}
extern "C" rut_crypto_size_v1 rut_crypto_rsa_verifier_align_v1(void) {
    return alignof(rut::RsaSha256Verifier);
}

extern "C" rut_crypto_rsa_verifier_v1* rut_crypto_rsa_verifier_init_v1(
    void* storage, rut_crypto_size_v1 capacity, const rut_crypto_rsa_key_v1* key) {
    if (!key ||
        !suitable(
            storage, capacity, sizeof(rut::RsaSha256Verifier), alignof(rut::RsaSha256Verifier)))
        return nullptr;
    auto* verifier = new (storage) rut::RsaSha256Verifier();
    if (!verifier->init(*reinterpret_cast<const rut::RsaPublicKey*>(key))) {
        verifier->~RsaSha256Verifier();
        return nullptr;
    }
    return reinterpret_cast<rut_crypto_rsa_verifier_v1*>(verifier);
}

extern "C" void rut_crypto_rsa_verifier_destroy_v1(rut_crypto_rsa_verifier_v1* verifier) {
    if (verifier) reinterpret_cast<rut::RsaSha256Verifier*>(verifier)->~RsaSha256Verifier();
}

extern "C" rut_crypto_flag_v1 rut_crypto_rsa_verify_sha256_v1(rut_crypto_rsa_verifier_v1* verifier,
                                                              const uint8_t* message,
                                                              rut_crypto_size_v1 message_len,
                                                              const uint8_t* signature,
                                                              rut_crypto_size_v1 signature_len) {
    if (!verifier || (!message && message_len) || (!signature && signature_len)) return 0;
    return reinterpret_cast<rut::RsaSha256Verifier*>(verifier)->verify(
               {reinterpret_cast<const char*>(message), message_len},
               {reinterpret_cast<const char*>(signature), signature_len})
               ? 1u
               : 0u;
}

extern "C" rut_crypto_size_v1 rut_crypto_rsa_key_set_size_v1(void) {
    return sizeof(rut::Rs256KeySet);
}
extern "C" rut_crypto_size_v1 rut_crypto_rsa_key_set_align_v1(void) {
    return alignof(rut::Rs256KeySet);
}
extern "C" rut_crypto_rsa_key_set_v1* rut_crypto_rsa_key_set_init_v1(void* storage,
                                                                     rut_crypto_size_v1 capacity) {
    if (!suitable(storage, capacity, sizeof(rut::Rs256KeySet), alignof(rut::Rs256KeySet)))
        return nullptr;
    return reinterpret_cast<rut_crypto_rsa_key_set_v1*>(new (storage) rut::Rs256KeySet());
}
extern "C" void rut_crypto_rsa_key_set_destroy_v1(rut_crypto_rsa_key_set_v1* keys) {
    if (keys) reinterpret_cast<rut::Rs256KeySet*>(keys)->~Rs256KeySet();
}
extern "C" rut_crypto_flag_v1 rut_crypto_rsa_key_set_load_v1(rut_crypto_rsa_key_set_v1* keys,
                                                             const uint8_t* jwks,
                                                             rut_crypto_size_v1 jwks_len,
                                                             const rut_crypto_span_v1* approved_ids,
                                                             rut_crypto_size_v1 count) {
    if (!keys || (!jwks && jwks_len) || !approved_ids || count == 0 ||
        count > rut::Rs256KeySet::kMaxKeys)
        return 0;
    rut::Str ids[rut::Rs256KeySet::kMaxKeys]{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        if (!approved_ids[i.index()].data && approved_ids[i.index()].len) return 0;
        ids[i.index()] = {reinterpret_cast<const char*>(approved_ids[i.index()].data),
                          approved_ids[i.index()].len};
    }
    return reinterpret_cast<rut::Rs256KeySet*>(keys)->load(
               {reinterpret_cast<const char*>(jwks), jwks_len}, ids, count)
               ? 1u
               : 0u;
}
extern "C" rut_crypto_size_v1 rut_crypto_rsa_verifier_set_size_v1(void) {
    return sizeof(rut::Rs256VerifierSet);
}
extern "C" rut_crypto_size_v1 rut_crypto_rsa_verifier_set_align_v1(void) {
    return alignof(rut::Rs256VerifierSet);
}
extern "C" rut_crypto_rsa_verifier_set_v1* rut_crypto_rsa_verifier_set_init_v1(
    void* storage, rut_crypto_size_v1 capacity, const rut_crypto_rsa_key_set_v1* keys) {
    if (!keys ||
        !suitable(storage, capacity, sizeof(rut::Rs256VerifierSet), alignof(rut::Rs256VerifierSet)))
        return nullptr;
    auto* verifiers = new (storage) rut::Rs256VerifierSet();
    if (!verifiers->init(*reinterpret_cast<const rut::Rs256KeySet*>(keys))) {
        verifiers->~Rs256VerifierSet();
        return nullptr;
    }
    return reinterpret_cast<rut_crypto_rsa_verifier_set_v1*>(verifiers);
}
extern "C" void rut_crypto_rsa_verifier_set_destroy_v1(rut_crypto_rsa_verifier_set_v1* verifiers) {
    if (verifiers) reinterpret_cast<rut::Rs256VerifierSet*>(verifiers)->~Rs256VerifierSet();
}
extern "C" rut_crypto_rsa_verifier_v1* rut_crypto_rsa_verifier_set_select_v1(
    rut_crypto_rsa_verifier_set_v1* verifiers, const uint8_t* kid, rut_crypto_size_v1 kid_len) {
    if (!verifiers || (!kid && kid_len)) return nullptr;
    auto selected = reinterpret_cast<rut::Rs256VerifierSet*>(verifiers)->select(
        {reinterpret_cast<const char*>(kid), kid_len});
    return reinterpret_cast<rut_crypto_rsa_verifier_v1*>(selected.verifier);
}

extern "C" rut_crypto_rsa_verifier_v1* rut_crypto_rsa_verifier_set_select_id_v1(
    rut_crypto_rsa_verifier_set_v1* verifiers,
    const uint8_t* kid,
    rut_crypto_size_v1 kid_len,
    const uint8_t** canonical_id,
    rut_crypto_size_v1* canonical_id_len) {
    if (!canonical_id || !canonical_id_len) return nullptr;
    *canonical_id = nullptr;
    *canonical_id_len = 0;
    if (!verifiers || (!kid && kid_len)) return nullptr;
    auto selected = reinterpret_cast<rut::Rs256VerifierSet*>(verifiers)->select(
        {reinterpret_cast<const char*>(kid), kid_len});
    if (!selected.verifier) return nullptr;
    if (!selected.kid.len.to(canonical_id_len)) return nullptr;
    *canonical_id = reinterpret_cast<const uint8_t*>(selected.kid.ptr);
    return reinterpret_cast<rut_crypto_rsa_verifier_v1*>(selected.verifier);
}
