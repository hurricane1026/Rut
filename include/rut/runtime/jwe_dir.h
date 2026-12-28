#pragma once

#include "rut/common/types.h"
#include "rut/runtime/arena.h"

#include <openssl/aead.h>

namespace rut {
// One synchronous, non-reentrant owner on the thread that calls init().
class JweDirKey {
    EVP_AEAD_CTX ctx_{};
    unsigned char scratch_[4096]{};
    bool initialized_ = false;
    [[nodiscard]] bool decrypt(Str compact, i64* length);

public:
    JweDirKey() = default;
    JweDirKey(const JweDirKey&) = delete;
    [[nodiscard]] JweDirKey& operator=(const JweDirKey&) = delete;
    ~JweDirKey();
    [[nodiscard]] bool init(Str raw_key);
    void clear();
    [[nodiscard]] bool open_compact(Str compact, char* output, i64 capacity, i64* length);
    // Requires a pool; initializes the arena only for authenticated nonempty output.
    [[nodiscard]] bool open_in_arena(Str compact, SliceArena& arena, Str* result);
};
}  // namespace rut
