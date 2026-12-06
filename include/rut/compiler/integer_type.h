#pragma once

#include "rut/common/checked_arithmetic.h"

#include <stdint.h>

namespace rut {

[[nodiscard]] inline bool try_narrow_integer(__int128 value, int64_t* out) {
    return !add_overflow(value, __int128{0}, out);
}

// Compiler arena records have eight-byte alignment. Keep the wide immediate
// as two words and reconstruct the native arithmetic type at use sites.
struct WideIntegerBits {
    uint64_t low;
    uint64_t high;
    void set(__int128 value) {
        const __uint128_t bits = value;
        low = bits & UINT64_MAX;
        high = bits >> 64;
    }
    [[nodiscard]] __int128 value() const {
        const __uint128_t upper = high;
        const __uint128_t bits = (upper << 64) | low;
        __int128 result{};
        __builtin_memcpy(&result, &bits, sizeof(result));
        return result;
    }
};

// HIR, MIR and RIR preserve the same integer domains. The execution width
// chosen for an ordinary Int operation may be narrower than its storage.
template <typename Kind>
[[nodiscard]] constexpr unsigned integer_bits(Kind kind) {
    switch (kind) {
        case Kind::I8:
        case Kind::U8:
            return 8;
        case Kind::I16:
        case Kind::U16:
            return 16;
        case Kind::I32:
        case Kind::U32:
            return 32;
        case Kind::I64:
        case Kind::U64:
            return 64;
        case Kind::Int:
            return 128;
        default:
            return 0;
    }
}

template <typename Kind>
[[nodiscard]] constexpr bool unsigned_integer(Kind kind) {
    return kind == Kind::U8 || kind == Kind::U16 || kind == Kind::U32 || kind == Kind::U64;
}

template <typename Dest, typename Src>
[[nodiscard]] constexpr Dest integer_kind(Src kind) {
    switch (kind) {
        case Src::I8:
            return Dest::I8;
        case Src::U8:
            return Dest::U8;
        case Src::I16:
            return Dest::I16;
        case Src::U16:
            return Dest::U16;
        case Src::I32:
            return Dest::I32;
        case Src::U32:
            return Dest::U32;
        case Src::I64:
            return Dest::I64;
        case Src::U64:
            return Dest::U64;
        default:
            return Dest::Int;
    }
}

template <typename Kind>
[[nodiscard]] constexpr bool integer_fits(Kind kind, __int128 value) {
    const unsigned bits = integer_bits(kind);
    if (!bits) return false;
    if (bits == 128) return true;
    if (unsigned_integer(kind)) return value >= 0 && value < (__int128{1} << bits);
    const auto limit = __int128{1} << (bits - 1);
    return value >= -limit && value < limit;
}

}  // namespace rut
