#pragma once

#include "rut/common/types.h"

struct evp_cipher_ctx_st;

namespace rut {
// Shard-local AES-256-GCM workspace. Activation and destruction may allocate;
// the caller must keep it on one shard and never use it concurrently. The CEK
// and EVP state are retained until reset. This primitive authenticates bytes,
// not a JWE header, JWT or identity; callers must independently enforce those.
class JweGcmDecryptor {
    evp_cipher_ctx_st* context_ = nullptr;
    unsigned char key_[32]{};

public:
    static constexpr i64 kMaxCiphertext = 24576;
    static constexpr i64 kMaxAad = 2048;
    JweGcmDecryptor() = default;
    ~JweGcmDecryptor();
    JweGcmDecryptor(const JweGcmDecryptor&) = delete;
    [[nodiscard]] JweGcmDecryptor& operator=(const JweGcmDecryptor&) = delete;
    [[nodiscard]] bool init(Str key);
    void reset();
    [[nodiscard]] bool valid() const { return context_ != nullptr; }
    // Exactly 12-byte IV and 16-byte tag. The output must not overlap inputs.
    // On failure no plaintext is published and length is set to zero. Success
    // writes authenticated bytes to the caller's buffer; caller must cleanse it.
    [[nodiscard]] bool decrypt(
        Str iv, Str aad, Str ciphertext, Str tag, char* output, i64 capacity, i64* length);
};
}  // namespace rut
