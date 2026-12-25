#pragma once
#include "rut/common/types.h"

namespace rut {
constexpr i64 kTlsPrereadLimit = 16384;
enum class TlsPrereadResult : u8 { NeedMore, Reject, Found };
struct TlsPrereadState {
    i64 consumed = 0;
    i64 assembled = 0;
};
[[nodiscard]] bool tls_preread_normalize_name(Str input, char (&out)[254]);
[[nodiscard]] TlsPrereadResult tls_preread(TlsPrereadState& state,
                                           const u8* wire,
                                           i64 wire_len,
                                           u8* scratch,
                                           i64 scratch_capacity,
                                           char (&name)[254]);
}  // namespace rut
