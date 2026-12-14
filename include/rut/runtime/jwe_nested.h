#pragma once

#include "rut/common/types.h"

namespace rut {
class JweGcmDecryptor;
class Rs256VerifierSet;
// Strict JWE dir/A256GCM with a separately authenticated inner RS256 JWT.
// Writes only the verified subject, bounded by output capacity; failure sets
// length to zero and does not touch output. The output and inputs must not alias.
// The caller supplies activated shard-local cipher and signature workspaces and
// trusted issuer/audience. Internal plaintext and parsed claims are cleansed.
[[nodiscard]] bool jwe_nested_identity(JweGcmDecryptor& cipher,
                                       Rs256VerifierSet& keys,
                                       Str token,
                                       Str issuer,
                                       Str audience,
                                       i64 unix_seconds,
                                       char* subject,
                                       i64 capacity,
                                       i64* length);
}  // namespace rut
