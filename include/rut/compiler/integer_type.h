#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/integer_types.h"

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
    constexpr void set(__int128 value) {
        const __uint128_t bits = value;
        low = bits & UINT64_MAX;
        high = bits >> 64;
    }
    [[nodiscard]] constexpr __int128 value() const {
        const __int128 kLo = low;
        constexpr uint64_t kHighSignBit = uint64_t{1} << 63;
        if (high < kHighSignBit) {
            const __int128 kHi = high;
            return (kHi << 64) + kLo;
        }
        const __int128 kHiOffset = high - kHighSignBit;
        constexpr __int128 kInt128Min = -(__int128{1} << 126) - (__int128{1} << 126);
        return (kInt128Min + (kHiOffset << 64)) + kLo;
    }
};

enum class IntStorage : u8 { I8, U8, I16, U16, I32, U32, I64, U64, Int };

struct IntRange {
    WideIntegerBits min{};
    WideIntegerBits max{};
    IntStorage storage = IntStorage::I32;
};

static_assert(alignof(IntRange) == 8);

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

[[nodiscard]] constexpr unsigned int_storage_bits(IntStorage storage) {
    return integer_bits(storage);
}

[[nodiscard]] constexpr bool int_storage_unsigned(IntStorage storage) {
    return unsigned_integer(storage);
}

[[nodiscard]] constexpr __int128 canonical_int_min(IntStorage storage) {
    switch (storage) {
        case IntStorage::I8:
            return -(__int128{1} << 7);
        case IntStorage::U8:
        case IntStorage::U16:
        case IntStorage::U32:
        case IntStorage::U64:
            return 0;
        case IntStorage::I16:
            return -(__int128{1} << 15);
        case IntStorage::I32:
            return -(__int128{1} << 31);
        case IntStorage::I64:
            return -(__int128{1} << 63);
        case IntStorage::Int:
            return -(__int128{1} << 126) - (__int128{1} << 126);
    }
    return 0;
}

[[nodiscard]] constexpr __int128 canonical_int_max(IntStorage storage) {
    switch (storage) {
        case IntStorage::I8:
            return (__int128{1} << 7) - 1;
        case IntStorage::U8:
            return (__int128{1} << 8) - 1;
        case IntStorage::I16:
            return (__int128{1} << 15) - 1;
        case IntStorage::U16:
            return (__int128{1} << 16) - 1;
        case IntStorage::I32:
            return (__int128{1} << 31) - 1;
        case IntStorage::U32:
            return (__int128{1} << 32) - 1;
        case IntStorage::I64:
            return (__int128{1} << 63) - 1;
        case IntStorage::U64:
            return (__int128{1} << 64) - 1;
        case IntStorage::Int:
            return ((__int128{1} << 126) - 1) + (__int128{1} << 126);
    }
    return 0;
}

[[nodiscard]] constexpr IntRange make_int_range(__int128 min, __int128 max, IntStorage storage) {
    IntRange range{};
    range.min.set(min);
    range.max.set(max);
    range.storage = storage;
    return range;
}

[[nodiscard]] constexpr IntRange canonical_int_range(IntStorage storage) {
    return make_int_range(canonical_int_min(storage), canonical_int_max(storage), storage);
}

[[nodiscard]] constexpr IntStorage select_int_storage(__int128 lo, __int128 hi) {
    constexpr IntStorage kPriority[] = {
        IntStorage::U8,
        IntStorage::I8,
        IntStorage::U16,
        IntStorage::I16,
        IntStorage::U32,
        IntStorage::I32,
        IntStorage::U64,
        IntStorage::I64,
    };
    for (const IntStorage kCandidate : kPriority) {
        if (canonical_int_min(kCandidate) <= lo && hi <= canonical_int_max(kCandidate))
            return kCandidate;
    }
    return IntStorage::Int;
}

template <typename Kind>
[[nodiscard]] constexpr bool is_integer_kind(Kind kind) {
    return integer_bits(kind) != 0;
}

template <typename Kind>
[[nodiscard]] constexpr Kind storage_type_kind(IntStorage storage) {
    return integer_kind<Kind>(storage);
}

template <typename Kind>
[[nodiscard]] constexpr IntStorage int_storage_from_kind(Kind kind) {
    return integer_kind<IntStorage>(kind);
}

[[nodiscard]] constexpr bool ranges_equal(const IntRange& a, const IntRange& b) {
    return a.storage == b.storage && a.min.value() == b.min.value() &&
           a.max.value() == b.max.value();
}

[[nodiscard]] constexpr bool is_canonical_power_of_two(const IntRange& r) {
    return ranges_equal(r, canonical_int_range(r.storage));
}

[[nodiscard]] constexpr bool supports_wrapping(const IntRange& r) {
    return is_canonical_power_of_two(r);
}

[[nodiscard]] constexpr bool supports_bitwise(const IntRange& r) {
    return is_canonical_power_of_two(r) && r.storage != IntStorage::Int;
}

[[nodiscard]] constexpr bool range_is_subset(const IntRange& src, const IntRange& dst) {
    return dst.min.value() <= src.min.value() && src.max.value() <= dst.max.value();
}

[[nodiscard]] constexpr bool range_is_disjoint(const IntRange& src, const IntRange& dst) {
    return src.max.value() < dst.min.value() || src.min.value() > dst.max.value();
}

[[nodiscard]] constexpr bool range_contains(const IntRange& r, __int128 v) {
    return r.min.value() <= v && v <= r.max.value();
}

}  // namespace rut
