#pragma once

#include "safecpp/checked_arithmetic.h"
#include "safecpp/integer_conversion_base.h"

namespace safecpp {

template <i64 Begin, __int128_t End, typename Storage>
class range_int;

// Typed modular domain for bit-mixing, hashes, PRNG state, and SWAR bit math.
// No implicit conversion to raw integers prevents accidental use as lengths,
// buffer offsets, or array indices.
template <detail::WrappingInteger T>
class ModularBits {
public:
    using value_type = T;

    constexpr ModularBits() = default;
    constexpr explicit ModularBits(T bits) : bits_(bits) {}

    [[nodiscard, gnu::always_inline]] constexpr T bits() const { return bits_; }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator+(ModularBits rhs) const {
        return ModularBits{detail::ModularAccess::add(bits_, rhs.bits_)};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator-(ModularBits rhs) const {
        return ModularBits{detail::ModularAccess::sub(bits_, rhs.bits_)};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator*(ModularBits rhs) const {
        return ModularBits{detail::ModularAccess::mul(bits_, rhs.bits_)};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator^(ModularBits rhs) const {
        T out = bits_;
        out ^= rhs.bits_;
        return ModularBits{out};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator&(ModularBits rhs) const {
        T out = bits_;
        out &= rhs.bits_;
        return ModularBits{out};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator|(ModularBits rhs) const {
        T out = bits_;
        out |= rhs.bits_;
        return ModularBits{out};
    }

    [[nodiscard, gnu::always_inline]] constexpr ModularBits operator~() const {
        T out = detail::ModularAccess::sub(T{0}, T{1});
        out ^= bits_;
        return ModularBits{out};
    }

    template <unsigned Shift>
        requires(Shift < sizeof(T) * __CHAR_BIT__)
    [[nodiscard, gnu::always_inline]] constexpr ModularBits shift_left() const {
        return ModularBits{detail::ModularAccess::template shift_left<Shift>(bits_)};
    }

    template <i64 B, __int128_t E, typename Storage>
        requires(B >= 0 && E <= __int128_t{sizeof(T)} * __CHAR_BIT__)
    [[nodiscard,
      gnu::always_inline]] constexpr ModularBits shift_left(range_int<B, E, Storage> dist) const {
        if constexpr (sizeof(T) < sizeof(int)) {
            range_int<1, u64{1} << (sizeof(T) * __CHAR_BIT__), i64> factor;
            if (!factor.try_set(u64{1} << dist.to_u64())) return ModularBits{0};
            return ModularBits{detail::ModularAccess::mul(bits_, factor.template to<T>())};
        } else {
            const T factor = T{1} << dist.to_u64();
            return ModularBits{detail::ModularAccess::mul(bits_, factor)};
        }
    }

    template <unsigned Shift>
        requires(Shift < sizeof(T) * __CHAR_BIT__)
    [[nodiscard, gnu::always_inline]] constexpr ModularBits shift_right() const {
        T out = bits_;
        out >>= Shift;
        return ModularBits{out};
    }

    template <i64 B, __int128_t E, typename Storage>
        requires(B >= 0 && E <= __int128_t{sizeof(T)} * __CHAR_BIT__)
    [[nodiscard,
      gnu::always_inline]] constexpr ModularBits shift_right(range_int<B, E, Storage> dist) const {
        T out = bits_;
        out >>= dist.to_u64();
        return ModularBits{out};
    }

    [[gnu::always_inline]] constexpr void operator+=(ModularBits rhs) {
        bits_ = detail::ModularAccess::add(bits_, rhs.bits_);
    }

    [[gnu::always_inline]] constexpr void operator-=(ModularBits rhs) {
        bits_ = detail::ModularAccess::sub(bits_, rhs.bits_);
    }

    [[gnu::always_inline]] constexpr void operator*=(ModularBits rhs) {
        bits_ = detail::ModularAccess::mul(bits_, rhs.bits_);
    }

    [[gnu::always_inline]] constexpr void operator^=(ModularBits rhs) { bits_ ^= rhs.bits_; }

    [[gnu::always_inline]] constexpr void operator&=(ModularBits rhs) { bits_ &= rhs.bits_; }

    [[gnu::always_inline]] constexpr void operator|=(ModularBits rhs) { bits_ |= rhs.bits_; }

    [[nodiscard, gnu::always_inline]] constexpr bool operator==(const ModularBits&) const = default;

private:
    T bits_{};
};

template <detail::WrappingInteger T>
ModularBits(T) -> ModularBits<T>;

template <unsigned Shift, detail::WrappingInteger T>
    requires(Shift < sizeof(T) * __CHAR_BIT__)
[[nodiscard, gnu::always_inline]] constexpr T shift_left_bits(T value) {
    return ModularBits<T>{value}.template shift_left<Shift>().bits();
}

template <unsigned Shift, detail::WrappingInteger T>
    requires(Shift < sizeof(T) * __CHAR_BIT__)
[[nodiscard, gnu::always_inline]] constexpr T shift_right_bits(T value) {
    return ModularBits<T>{value}.template shift_right<Shift>().bits();
}

// Common semantic tags for WrapSeq<Tag, T>. Callers may also define local empty
// tag structs to isolate protocol-specific sequence spaces at compile time.
struct ClockSeqTag {};
struct GenerationSeqTag {};
struct RingSeqTag {};
struct ProtocolSeqTag {};

// Typed modular sequence number (clocks, epochs, ring cursors, protocol IDs).
// Only supports advancing, retreating, and computing modular distance within
// the same Tag; multiplication, shifts, and cross-tag mixing fail to compile.
template <typename Tag, detail::WrappingInteger T>
class WrapSeq {
public:
    using tag_type = Tag;
    using value_type = T;

    constexpr WrapSeq() = default;
    constexpr explicit WrapSeq(T raw) : value_(raw) {}

    [[nodiscard, gnu::always_inline]] constexpr T raw() const { return value_; }

    [[nodiscard, gnu::always_inline]] constexpr WrapSeq next(T delta = T{1}) const {
        return WrapSeq{detail::ModularAccess::add(value_, delta)};
    }

    [[nodiscard, gnu::always_inline]] constexpr WrapSeq prev(T delta = T{1}) const {
        return WrapSeq{detail::ModularAccess::sub(value_, delta)};
    }

    [[gnu::always_inline]] constexpr void advance(T delta = T{1}) {
        value_ = detail::ModularAccess::add(value_, delta);
    }

    [[gnu::always_inline]] constexpr void retreat(T delta = T{1}) {
        value_ = detail::ModularAccess::sub(value_, delta);
    }

    [[nodiscard, gnu::always_inline]] constexpr T distance_since(WrapSeq earlier) const {
        return detail::ModularAccess::sub(value_, earlier.value_);
    }

    [[nodiscard, gnu::always_inline]] constexpr bool operator==(const WrapSeq&) const = default;

private:
    T value_{};
};

template <typename Tag, detail::WrappingInteger T>
[[nodiscard, gnu::always_inline]] constexpr WrapSeq<Tag, T> wrap_seq(T raw) {
    return WrapSeq<Tag, T>{raw};
}

// Typed modular telemetry/metrics counter. Supports monotonic accumulation and
// read-only export; subtraction, multiplication, shifts, and implicit integer
// conversion are disallowed so counters cannot leak into buffer bounds.
template <detail::WrappingInteger T>
class TelemetryCounter {
public:
    using value_type = T;

    constexpr TelemetryCounter() = default;
    constexpr explicit TelemetryCounter(T raw) : value_(raw) {}

    [[nodiscard, gnu::always_inline]] constexpr T raw() const { return value_; }

    [[gnu::always_inline]] constexpr void inc(T delta = T{1}) {
        value_ = detail::ModularAccess::add(value_, delta);
    }

    [[nodiscard, gnu::always_inline]] constexpr TelemetryCounter plus(T delta = T{1}) const {
        return TelemetryCounter{detail::ModularAccess::add(value_, delta)};
    }

    [[gnu::always_inline]] static constexpr void increment(T* target, T delta = T{1}) {
        *target = detail::ModularAccess::add(*target, delta);
    }

    [[gnu::always_inline]] static constexpr void decrement_clamped(T* target, T delta = T{1}) {
        *target = *target >= delta ? detail::ModularAccess::sub(*target, delta) : T{0};
    }

    [[nodiscard, gnu::always_inline]] constexpr bool operator==(const TelemetryCounter&) const =
        default;

private:
    T value_{};
};

template <detail::WrappingInteger T>
TelemetryCounter(T) -> TelemetryCounter<T>;

}  // namespace safecpp
