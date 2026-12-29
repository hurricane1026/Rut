#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/integer_types.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"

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
    [[nodiscard]] static constexpr bool try_set_bits(__int128 value,
                                                     uint64_t* out_low,
                                                     uint64_t* out_high) {
        __uint128_t bits = 0;
        if (value < 0) {
            __uint128_t magnitude = 0;
            if (sub_overflow(__int128{0}, value, &magnitude)) return false;
            if (add_overflow(~magnitude, __uint128_t{1}, &bits)) return false;
        } else if (add_overflow(__int128{0}, value, &bits)) {
            return false;
        }
        if (add_overflow(bits & UINT64_MAX, __uint128_t{0}, out_low)) return false;
        return !add_overflow(shift_right_bits<64>(bits), __uint128_t{0}, out_high);
    }
    constexpr void set(__int128 value) {
        if (!try_set_bits(value, &low, &high)) {
            RUT_TRAP("wide integer bits conversion overflow");
        }
    }
    [[nodiscard]] static constexpr __int128 pow2(u64 exp) {
        switch (exp) {
            case 7u:
                return 0x80;
            case 8u:
                return 0x100;
            case 15u:
                return 0x8000;
            case 16u:
                return 0x10000;
            case 31u:
                return 0x80000000LL;
            case 32u:
                return 0x100000000LL;
            case 62u:
                return 0x4000000000000000LL;
            case 63u:
                return uint64_t{1} << 63u;
            case 64u:
                return __int128{UINT64_MAX} + 1;
            default:
                RUT_TRAP("unsupported wide integer pow2 exponent");
        }
    }
    [[nodiscard]] constexpr __int128 value() const {
        const __int128 kLo = low;
        constexpr uint64_t kHighSignBit = uint64_t{1} << 63u;
        constexpr __int128 kWordScale = pow2(64u);
        const auto magnitude = bounded_remainder<kHighSignBit>(high);
        const __int128 kHi = magnitude.value();
        __int128 upper = 0;
        if (!try_product(kHi, kWordScale, &upper)) RUT_TRAP("wide integer upper word overflow");
        constexpr __int128 kInt128Half = pow2(62u) * kWordScale;
        constexpr __int128 kInt128Min = -kInt128Half - kInt128Half;
        if (high >= kHighSignBit && !try_sum(kInt128Min, upper, &upper))
            RUT_TRAP("wide integer sign adjustment overflow");
        __int128 result = 0;
        if (!try_sum(upper, kLo, &result)) RUT_TRAP("wide integer lower word overflow");
        return result;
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

[[nodiscard]] constexpr unsigned int_storage_bits(IntStorage storage) {
    return integer_bits(storage);
}

[[nodiscard]] constexpr bool int_storage_unsigned(IntStorage storage) {
    return unsigned_integer(storage);
}

[[nodiscard]] constexpr __int128 canonical_int_min(IntStorage storage) {
    switch (storage) {
        case IntStorage::I8:
            return -WideIntegerBits::pow2(7u);
        case IntStorage::U8:
        case IntStorage::U16:
        case IntStorage::U32:
        case IntStorage::U64:
            return 0;
        case IntStorage::I16:
            return -WideIntegerBits::pow2(15u);
        case IntStorage::I32:
            return -WideIntegerBits::pow2(31u);
        case IntStorage::I64:
            return -WideIntegerBits::pow2(63u);
        case IntStorage::Int: {
            constexpr __int128 kInt128Half =
                WideIntegerBits::pow2(62u) * WideIntegerBits::pow2(64u);
            return -kInt128Half - kInt128Half;
        }
    }
    return 0;
}

[[nodiscard]] constexpr __int128 canonical_int_max(IntStorage storage) {
    switch (storage) {
        case IntStorage::I8:
            return WideIntegerBits::pow2(7u) - 1;
        case IntStorage::U8:
            return WideIntegerBits::pow2(8u) - 1;
        case IntStorage::I16:
            return WideIntegerBits::pow2(15u) - 1;
        case IntStorage::U16:
            return WideIntegerBits::pow2(16u) - 1;
        case IntStorage::I32:
            return WideIntegerBits::pow2(31u) - 1;
        case IntStorage::U32:
            return WideIntegerBits::pow2(32u) - 1;
        case IntStorage::I64:
            return WideIntegerBits::pow2(63u) - 1;
        case IntStorage::U64:
            return WideIntegerBits::pow2(64u) - 1;
        case IntStorage::Int: {
            constexpr __int128 kInt128Half =
                WideIntegerBits::pow2(62u) * WideIntegerBits::pow2(64u);
            return (kInt128Half - 1) + kInt128Half;
        }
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

template <typename Kind>
[[nodiscard]] constexpr bool integer_fits(Kind kind, __int128 value) {
    if (integer_bits(kind) == 0) return false;
    const IntStorage storage = int_storage_from_kind(kind);
    return canonical_int_min(storage) <= value && value <= canonical_int_max(storage);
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

struct IntInterval {
    __int128 lo = 0;
    __int128 hi = 0;
    bool known = false;
};

enum class IntervalArithOp : u8 { Add, Sub, Mul, Div, Mod };

struct IntervalArithResult {
    __int128 lo = 0;
    __int128 hi = 0;
    bool ok = false;
    bool may_div_zero = false;
    bool always_div_zero = false;
};

[[nodiscard]] constexpr IntInterval interval_from_range(const IntRange& r) {
    return {r.min.value(), r.max.value(), true};
}

[[nodiscard]] constexpr IntInterval interval_union(IntInterval a, IntInterval b) {
    if (!a.known || !b.known) return {};
    return {a.lo < b.lo ? a.lo : b.lo, a.hi > b.hi ? a.hi : b.hi, true};
}

[[nodiscard]] constexpr IntInterval interval_intersect(IntInterval a, IntInterval b) {
    if (!a.known) return b;
    if (!b.known) return a;
    const __int128 lo = a.lo > b.lo ? a.lo : b.lo;
    const __int128 hi = a.hi < b.hi ? a.hi : b.hi;
    if (lo > hi) return {};
    return {lo, hi, true};
}

[[nodiscard]] constexpr bool interval_fits_i64(IntInterval interval) {
    return interval.known && interval.lo >= INT64_MIN && interval.hi <= INT64_MAX;
}

// Compute the exact mathematical output interval [lo, hi] in signed 128-bit
// arithmetic across all (x, y) in a x b (excluding divisor 0 for Div/Mod).
[[nodiscard]] constexpr IntervalArithResult compute_interval_arith(IntervalArithOp op,
                                                                   IntInterval a,
                                                                   IntInterval b) {
    IntervalArithResult out{};
    if (!a.known || !b.known || a.lo > a.hi || b.lo > b.hi) return out;
    constexpr __int128 kInt128Min = canonical_int_min(IntStorage::Int);
    constexpr __int128 kInt128Max = canonical_int_max(IntStorage::Int);
    switch (op) {
        case IntervalArithOp::Add: {
            if (add_overflow(a.lo, b.lo, &out.lo) || add_overflow(a.hi, b.hi, &out.hi)) return {};
            out.ok = true;
            return out;
        }
        case IntervalArithOp::Sub: {
            if (sub_overflow(a.lo, b.hi, &out.lo) || sub_overflow(a.hi, b.lo, &out.hi)) return {};
            out.ok = true;
            return out;
        }
        case IntervalArithOp::Mul: {
            __int128 products[4]{};
            if (mul_overflow(a.lo, b.lo, &products[0]) || mul_overflow(a.lo, b.hi, &products[1]) ||
                mul_overflow(a.hi, b.lo, &products[2]) || mul_overflow(a.hi, b.hi, &products[3]))
                return {};
            out.lo = products[0];
            out.hi = products[0];
            for (const __int128 product : products) {
                if (product < out.lo) out.lo = product;
                if (product > out.hi) out.hi = product;
            }
            out.ok = true;
            return out;
        }
        case IntervalArithOp::Div: {
            if (b.lo == 0 && b.hi == 0) {
                out.may_div_zero = true;
                out.always_div_zero = true;
                return out;
            }
            out.may_div_zero = b.lo <= 0 && b.hi >= 0;
            if (a.lo == kInt128Min && b.lo <= -1 && b.hi >= -1) return out;
            const __int128 xs[2]{a.lo, a.hi};
            const __int128 ys[4]{b.lo, b.hi, -1, 1};
            bool have_quotient = false;
            for (const __int128 y : ys) {
                if (y == 0 || y < b.lo || y > b.hi) continue;
                for (const __int128 x : xs) {
                    __int128 q = 0;
                    if (!try_signed_divide(x, y, &q)) return out;
                    if (!have_quotient) {
                        out.lo = q;
                        out.hi = q;
                        have_quotient = true;
                    } else {
                        if (q < out.lo) out.lo = q;
                        if (q > out.hi) out.hi = q;
                    }
                }
            }
            out.ok = have_quotient;
            return out;
        }
        case IntervalArithOp::Mod: {
            if (b.lo == 0 && b.hi == 0) {
                out.may_div_zero = true;
                out.always_div_zero = true;
                return out;
            }
            out.may_div_zero = b.lo <= 0 && b.hi >= 0;
            if (!out.may_div_zero) {
                bool non_wrapping = false;
                if (b.hi == kInt128Min) {
                    non_wrapping = a.lo > kInt128Min;
                } else {
                    __int128 min_abs_div;
                    if (b.lo > 0)
                        min_abs_div = b.lo;
                    else if (sub_overflow(__int128{0}, b.hi, &min_abs_div))
                        return out;
                    __int128 negative_min;
                    if (sub_overflow(__int128{0}, min_abs_div, &negative_min)) return out;
                    non_wrapping = a.lo > negative_min && a.hi < min_abs_div;
                }
                if (non_wrapping) {
                    out.lo = a.lo;
                    out.hi = a.hi;
                    out.ok = true;
                    return out;
                }
            }
            __int128 max_rem = 0;
            if (b.lo == kInt128Min) {
                max_rem = kInt128Max;
            } else {
                __int128 abs_lo = b.lo, abs_hi = b.hi;
                if ((b.lo < 0 && !try_difference(__int128{0}, b.lo, &abs_lo)) ||
                    (b.hi < 0 && !try_difference(__int128{0}, b.hi, &abs_hi)) ||
                    sub_overflow(abs_lo > abs_hi ? abs_lo : abs_hi, __int128{1}, &max_rem))
                    return out;
            }
            __int128 negative_max_rem;
            if (sub_overflow(__int128{0}, max_rem, &negative_max_rem)) return out;
            out.lo = a.lo >= 0 ? __int128{0} : (a.lo > negative_max_rem ? a.lo : negative_max_rem);
            out.hi = a.hi <= 0 ? __int128{0} : (a.hi < max_rem ? a.hi : max_rem);
            out.ok = true;
            return out;
        }
    }
    return {};
}

}  // namespace rut
