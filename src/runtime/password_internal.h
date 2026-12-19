#pragma once

#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/password.h"

namespace rut::detail {

// Shared production/test implementation, following generate_uuid's entropy
// callback pattern. One bounded read: error, interruption and short read fail
// closed. Callers must supply cryptographic entropy, never a fallback PRNG.
template <typename ReadEntropy>
bool password_hash_random(
    Str password, char* output, u32 capacity, u32& output_len, ReadEntropy read_entropy) {
    output_len = 0;
    if (!password.ptr || password.len.value() <= 0 ||
        password.len.value() > range_constant<kPasswordMaxBytes>().value() || !output ||
        capacity < kPasswordRecordBytes)
        return false;
    u8 salt[kPasswordSaltBytes]{};
    bool ok = false;
    if (read_entropy(salt, kPasswordSaltBytes) == range_constant<kPasswordSaltBytes>().value())
        ok = password_hash(password,
                           {reinterpret_cast<const char*>(salt), kPasswordSaltBytes},
                           output,
                           capacity,
                           output_len);
    rut_crypto_clear_v1(salt, sizeof(salt));
    return ok;
}

}  // namespace rut::detail
