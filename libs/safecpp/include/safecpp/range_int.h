#pragma once

#include "safecpp/integer_conversion_base.h"
#include "safecpp/trap.h"

#include <limits.h>

namespace safecpp {

// One past INT64_MAX is a valid bound, even though it is not an i64 value.
inline constexpr __int128_t kI64ExclusiveEnd = __int128_t{INT64_MAX} + 1;
inline constexpr __int128_t kI32ExclusiveEnd = __int128_t{INT32_MAX} + 1;
inline constexpr __int128_t kU32ExclusiveEnd = __int128_t{UINT32_MAX} + 1;

namespace detail {

template <typename T>
concept SignedAbiInteger = (__is_same(T, signed char) || __is_same(T, short) || __is_same(T, int) ||
                            __is_same(T, long) || __is_same(T, long long)) &&
                           sizeof(T) <= sizeof(i64);

template <typename T>
concept UnsignedAbiInteger =
    (__is_same(T, unsigned char) || __is_same(T, unsigned short) || __is_same(T, unsigned int) ||
     __is_same(T, unsigned long) || __is_same(T, unsigned long long)) &&
    sizeof(T) <= sizeof(u64);

template <typename T>
concept RangeSource =
    __is_same(T, char) || SignedAbiInteger<T> || (UnsignedAbiInteger<T> && sizeof(T) < sizeof(i64));

template <RangeSource T>
inline constexpr bool kRangeSourceSigned =
    (__is_same(T, char) && CHAR_MIN < 0) || SignedAbiInteger<T>;

template <RangeSource T>
inline constexpr __int128_t kRangeSourceEnd =
    u64{1} << (sizeof(T) * __CHAR_BIT__ - kRangeSourceSigned<T>);

template <RangeSource T>
inline constexpr i64 kRangeSourceBegin = kRangeSourceSigned<T> ? -kRangeSourceEnd<T> : 0;

template <typename T>
concept RangeStorage = SignedAbiInteger<T> || (UnsignedAbiInteger<T> && sizeof(T) < sizeof(i64));

template <typename T>
concept RangeSetSource = SignedAbiInteger<T> || UnsignedAbiInteger<T>;

struct RangeProof {};
inline constexpr RangeProof kRangeProof{};

template <typename Owner>
struct RangeProofAccessor;

[[nodiscard]] constexpr __int128_t min_product(__int128_t a,
                                               __int128_t b,
                                               __int128_t c,
                                               __int128_t d) {
    const auto kFirst = a < b ? a : b;
    const auto kSecond = c < d ? c : d;
    return kFirst < kSecond ? kFirst : kSecond;
}

[[nodiscard]] constexpr __int128_t max_product(__int128_t a,
                                               __int128_t b,
                                               __int128_t c,
                                               __int128_t d) {
    const auto kFirst = a > b ? a : b;
    const auto kSecond = c > d ? c : d;
    return kFirst > kSecond ? kFirst : kSecond;
}

template <i64 A, __int128_t B, i64 C, __int128_t D>
struct ProductRange {
    static constexpr auto kMin =
        min_product(__int128_t{A} * C, A*(D - 1), (B - 1) * C, (B - 1) * (D - 1));
    static constexpr auto kMax =
        max_product(__int128_t{A} * C, A*(D - 1), (B - 1) * C, (B - 1) * (D - 1));
};

}  // namespace detail

// A bounded integer in the half-open interval [Begin, End). Defaults to i64
// storage; narrower Storage types (such as i32 or u32 for 4-byte fields) keep
// compact ABI layouts while performing arithmetic in i64 with proven bounds.
template <i64 Begin, __int128_t End = kI64ExclusiveEnd, typename Storage = i64>
class range_int {
    static_assert(Begin < End && End <= kI64ExclusiveEnd);
    static_assert(detail::RangeStorage<Storage>);
    static_assert(Begin >= detail::kRangeSourceBegin<Storage> &&
                  End <= detail::kRangeSourceEnd<Storage>);

    template <i64, __int128_t, typename>
    friend class range_int;

    template <typename>
    friend struct detail::RangeProofAccessor;

    template <u64 Divisor>
        requires(Divisor > 0 && Divisor <= (u64{1} << 63u))
    friend constexpr auto bounded_remainder(u64 value);

    template <u64 Divisor>
        requires(Divisor >= 2)
    friend constexpr auto bounded_quotient(u64 value);

    template <unsigned Shift, detail::WrappingInteger T>
        requires(sizeof(T) <= sizeof(u64) && Shift >= 1 && Shift < sizeof(T) * __CHAR_BIT__)
    friend constexpr auto shift_right_bounded(T value);

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
    Storage value_ = Begin;
    constexpr range_int(detail::RangeProof, i64 value) : value_(value) {}

public:
    using storage_type = Storage;

    constexpr range_int() = default;

    template <detail::RangeSource T>
        requires(Begin <= detail::kRangeSourceBegin<T> && detail::kRangeSourceEnd<T> <= End)
    explicit constexpr range_int(T value) : value_(value) {}

    template <i64 Value>
        requires(Begin <= Value && Value < End)
    [[nodiscard]] static consteval range_int constant() {
        return range_int(detail::kRangeProof, Value);
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
        requires(Begin <= OtherBegin && OtherEnd <= End)
    constexpr range_int(range_int<OtherBegin, OtherEnd, OtherStorage> other)
        : value_(other.value_) {}
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

    [[nodiscard]] static constexpr range_int count_leading_zeros(u64 value)
        requires(Begin <= 0 && End > 64)
    {
        return range_int(detail::kRangeProof, value == 0 ? 64 : __builtin_clzll(value));
    }

    template <typename T, size_t N>
        requires(Begin >= 0 && End <= N)
    [[nodiscard]] constexpr T& at(T (&array)[N]) const {
        return array[value_];
    }

    template <i64 Factor>
        requires(Factor >= 0 && __int128_t{Begin} * Factor >= INT64_MIN &&
                 (End - 1) * Factor <= INT64_MAX)
    [[nodiscard]] constexpr auto scaled_by() const {
        const i64 lhs = value_;
        // SAFECPP_INTEGER_RANGE: the requires clause bounds the product of both endpoints.
        const i64 kResult = lhs * Factor;
        return range_int<Begin * Factor, (End - 1) * Factor + 1>(detail::kRangeProof, kResult);
    }

    // The setters mutate this object only after the full range check succeeds.
    [[nodiscard]] constexpr bool try_set(i64 value) {
        if (value < Begin || value >= End) return false;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
        value_ = value;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        return true;
    }

    [[nodiscard]] constexpr bool try_set(u64 value) {
        if constexpr (End <= 0) {
            return false;
        } else {
            constexpr i64 kMax = End - 1;
            if constexpr (Begin > 0) {
                if (value < u64{Begin}) return false;
            }
            i64 converted = 0;
            if (!try_u64_to_i64<kMax>(value, &converted)) return false;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
            value_ = converted;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
            return true;
        }
    }

    template <detail::RangeSetSource T>
        requires(!__is_same(T, i64) && !__is_same(T, u64))
    [[nodiscard]] constexpr bool try_set(T value) {
        if constexpr (detail::SignedAbiInteger<T>) {
            const i64 widened = value;
            return try_set(widened);
        } else {
            const u64 widened = value;
            return try_set(widened);
        }
    }

    // Set a value only when it does not exceed a bounded limit.
    // The limit's upper bound proves the destination can store the value.
    template <i64 ValueBegin,
              __int128_t ValueEnd,
              typename ValueStorage,
              i64 LimitBegin,
              __int128_t LimitEnd,
              typename LimitStorage>
        requires(ValueBegin >= Begin && LimitEnd <= End)
    [[nodiscard]] constexpr bool try_set_at_most(
        range_int<ValueBegin, ValueEnd, ValueStorage> value,
        range_int<LimitBegin, LimitEnd, LimitStorage> limit) {
        if constexpr (ValueBegin >= LimitEnd) return false;
        if constexpr (ValueEnd - 1 > LimitBegin)
            if (value.value() > limit.value()) return false;
        return try_set(value.value());
    }

    [[nodiscard]] constexpr bool try_set(bool) = delete;
    [[nodiscard]] constexpr bool try_set(char) = delete;
    [[nodiscard]] constexpr bool try_set(wchar_t) = delete;
    [[nodiscard]] constexpr bool try_set(char16_t) = delete;
    [[nodiscard]] constexpr bool try_set(char32_t) = delete;

    template <typename T>
        requires(__is_enum(T))
    [[nodiscard]] constexpr bool try_set(T) = delete;

    // Set out to min(requested, value()) when positive; otherwise leave it unchanged.
    [[nodiscard]] constexpr bool try_positive_min(i64 requested, range_int* out) const
        requires(Begin == 0)
    {
        const i64 current = value();
        const i64 kMinimum = requested < current ? requested : current;
        if (kMinimum <= 0) return false;
        return out->try_set(kMinimum);
    }

    [[nodiscard]] constexpr i64 value() const { return value_; }

    template <detail::RangeSetSource T>
    [[nodiscard]] constexpr int operator<=>(T other) const {
        const __int128_t lhs = value_;
        const __int128_t rhs = other;
        return lhs < rhs ? -1 : lhs > rhs ? 1 : 0;
    }

    template <detail::RangeSetSource T>
    [[nodiscard]] constexpr bool operator==(T other) const {
        return (*this <=> other) == 0;
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
    [[nodiscard]] constexpr int operator<=>(
        range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        const i64 lhs = value_;
        const i64 rhs = other.value_;
        return lhs < rhs ? -1 : lhs > rhs ? 1 : 0;
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
    [[nodiscard]] constexpr bool operator==(
        range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        const i64 lhs = value_;
        const i64 rhs = other.value_;
        return lhs == rhs;
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
    [[nodiscard]] constexpr auto min(range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        constexpr auto kLower = Begin < OtherBegin ? Begin : OtherBegin;
        constexpr auto kUpper = End < OtherEnd ? End : OtherEnd;
        const i64 lhs = value();
        const i64 rhs = other.value();
        return range_int<kLower, kUpper>(detail::kRangeProof, lhs < rhs ? lhs : rhs);
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
    [[nodiscard]] constexpr auto max(range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        constexpr auto kLower = Begin > OtherBegin ? Begin : OtherBegin;
        constexpr auto kUpper = End > OtherEnd ? End : OtherEnd;
        const i64 lhs = value();
        const i64 rhs = other.value();
        return range_int<kLower, kUpper>(detail::kRangeProof, lhs > rhs ? lhs : rhs);
    }

    // A pointer or container index must have a nonnegative lower bound.
    [[nodiscard]] constexpr i64 index() const
        requires(Begin >= 0)
    {
        return value_;
    }

    // Only expose the conversion if the destination can represent every value.
    template <detail::RangeSource T>
        requires(Begin >= detail::kRangeSourceBegin<T> && End <= detail::kRangeSourceEnd<T>)
    [[nodiscard]] constexpr T to() const {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
        return value_;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    }

    // A narrower destination for a value whose range is known only at runtime.
    // A failed conversion leaves the caller's output unchanged.
    template <detail::RangeSource T>
    [[nodiscard]] constexpr bool to(T* out) const {
        const i64 current = value();
        if constexpr (Begin < detail::kRangeSourceBegin<T>)
            if (current < detail::kRangeSourceBegin<T>) return false;
        if constexpr (End > detail::kRangeSourceEnd<T>)
            if (current >= detail::kRangeSourceEnd<T>) return false;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
        *out = current;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        return true;
    }

    template <i64 Divisor>
        requires(Divisor > 0)
    [[nodiscard]] constexpr auto divided_by() const {
        const i64 lhs = value_;
        return range_int<Begin / Divisor, (End - 1) / Divisor + 1>(detail::kRangeProof,
                                                                   lhs / Divisor);
    }

    [[nodiscard]] constexpr u64 to_u64() const
        requires(Begin >= 0)
    {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
        return value_;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    }

    // out must point to writable storage. Write only if the ABI type can hold the value.
    template <detail::SignedAbiInteger T>
    [[nodiscard]] constexpr bool try_to_signed(T* out) const {
        const i64 current = value();
        constexpr __int128_t kLimit = u64{1} << (sizeof(T) * __CHAR_BIT__ - 1u);
        if constexpr (Begin < -kLimit || End > kLimit) {
            constexpr i64 kMin = -kLimit;
            constexpr i64 kMax = kLimit - 1;
            if (current < kMin || current > kMax) return false;
        }
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#endif
        *out = current;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        return true;
    }

    // Write only if the unsigned ABI type can represent the value.
    template <detail::UnsignedAbiInteger T>
    [[nodiscard]] constexpr bool try_to_unsigned(T* out) const {
        const i64 current = value();
        constexpr __int128_t kHalf = u64{1} << (sizeof(T) * __CHAR_BIT__ - 1u);
        constexpr __int128_t kLimit = kHalf + kHalf;
        if constexpr (Begin < 0)
            if (current < 0) return false;
        if constexpr (End > kLimit)
            if (current >= kLimit) return false;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wsign-conversion"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
        *out = current;
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        return true;
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
        requires(__int128_t{Begin} + OtherBegin >= INT64_MIN &&
                 End + OtherEnd - 1 <= kI64ExclusiveEnd)
    [[nodiscard]] constexpr auto operator+(
        range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        const i64 lhs = value_;
        const i64 rhs = other.value_;
        // SAFECPP_INTEGER_RANGE: the requires clause bounds the sum of both operand ranges.
        const i64 kResult = lhs + rhs;
        return range_int<Begin + OtherBegin, End + OtherEnd - 1>(detail::kRangeProof, kResult);
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
        requires(Begin - (OtherEnd - 1) >= INT64_MIN && End - OtherBegin <= kI64ExclusiveEnd)
    [[nodiscard]] constexpr auto operator-(
        range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        const i64 lhs = value_;
        const i64 rhs = other.value_;
        // SAFECPP_INTEGER_RANGE: the requires clause bounds the difference of both operand ranges.
        const i64 kResult = lhs - rhs;
        return range_int<Begin - (OtherEnd - 1), End - OtherBegin>(detail::kRangeProof, kResult);
    }

    // Advance only when the successor belongs to this range. Widening the
    // candidate by one is safe when the exclusive end fits in signed storage.
    [[nodiscard]] constexpr bool try_increment()
        requires(End <= INT64_MAX)
    {
        return try_set((*this + range_int<1, 2>{}).value());
    }

    // A reverse scan starts at the count. A successful step selects the
    // preceding element, and failure leaves the lower bound unchanged.
    [[nodiscard]] constexpr bool try_decrement()
        requires(Begin > INT64_MIN)
    {
        return try_set((*this - range_int<1, 2>{}).value());
    }

    template <i64 OtherBegin, __int128_t OtherEnd, typename OtherStorage>
        requires(detail::ProductRange<Begin, End, OtherBegin, OtherEnd>::kMin >= INT64_MIN &&
                 detail::ProductRange<Begin, End, OtherBegin, OtherEnd>::kMax <= INT64_MAX)
    [[nodiscard]] constexpr auto operator*(
        range_int<OtherBegin, OtherEnd, OtherStorage> other) const {
        using Product = detail::ProductRange<Begin, End, OtherBegin, OtherEnd>;
        const i64 lhs = value_;
        const i64 rhs = other.value_;
        // SAFECPP_INTEGER_RANGE: the requires clause checks all four endpoint products.
        const i64 kResult = lhs * rhs;
        return range_int<Product::kMin, Product::kMax + 1>(detail::kRangeProof, kResult);
    }
};

// Compact 4-byte storage aliases for structs and binary layouts that require
// sizeof == 4 while preserving full compile-time range proofs.
namespace detail {

using CompactI32Storage = i32;  // SAFECPP_32BIT: ABI compact 4-byte signed struct/layout storage
using CompactU32Storage = u32;  // SAFECPP_32BIT: ABI compact 4-byte unsigned struct/layout storage

}  // namespace detail

template <i64 Begin, __int128_t End = kI32ExclusiveEnd>
using range_i32 = range_int<Begin, End, detail::CompactI32Storage>;

template <i64 Begin, __int128_t End = kU32ExclusiveEnd>
using range_u32 = range_int<Begin, End, detail::CompactU32Storage>;

// Construct the exact singleton range for a compile-time i64 value.
template <i64 Value>
[[nodiscard]] consteval auto range_constant() {
    using Exact = range_int<Value, __int128_t{Value} + 1>;
    return Exact::template constant<Value>();
}

// Round a nonnegative range up to a positive alignment. The entire input range
// must admit adding Alignment - 1 without i64 overflow, even for already
// aligned values; zero rounds to zero. The result retains its proven bounds.
template <i64 Alignment, i64 Begin, __int128_t End, typename Storage>
    requires(Alignment > 0 && Begin >= 0 && End <= kI64ExclusiveEnd - (__int128_t{Alignment} - 1))
[[nodiscard]] constexpr auto align_up(range_int<Begin, End, Storage> value) {
    constexpr auto kPadding = range_constant<Alignment - 1>();
    return (value + kPadding).template divided_by<Alignment>().template scaled_by<Alignment>();
}

// Constructing from a native integer carries exactly the source type's range.
template <detail::RangeSource T>
range_int(T) -> range_int<detail::kRangeSourceBegin<T>, detail::kRangeSourceEnd<T>>;

// A nonzero divisor bounds the unsigned remainder to [0, Divisor).
template <u64 Divisor>
    requires(Divisor > 0 && Divisor <= (u64{1} << 63u))
[[nodiscard]] constexpr auto bounded_remainder(u64 value) {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-conversion"
#endif
    return range_int<0, Divisor>(detail::kRangeProof, value % Divisor);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
}

// A positive runtime divisor keeps a full-u64 remainder inside its declared
// domain, while the result itself is always representable in signed i64.
template <__int128_t End, typename Storage>
[[nodiscard]] constexpr auto bounded_remainder(u64 value, range_int<1, End, Storage> divisor) {
    range_int<0, End - 1> result;
    if (!result.try_set(value % divisor.to_u64()))
        SAFECPP_TRAP("remainder exceeds positive divisor range");
    return result;
}

// Division by two or more makes even the largest u64 quotient fit in i64.
template <u64 Divisor>
    requires(Divisor >= 2)
[[nodiscard]] constexpr auto bounded_quotient(u64 value) {
    return range_int<0, UINT64_MAX / Divisor + 1>(detail::kRangeProof, value / Divisor);
}

// Right-shifting an unsigned word by at least one bit bounds the quotient into i64.
template <unsigned Shift, detail::WrappingInteger T>
    requires(sizeof(T) <= sizeof(u64) && Shift >= 1 && Shift < sizeof(T) * __CHAR_BIT__)
[[nodiscard, gnu::always_inline]] constexpr auto shift_right_bounded(T value) {
    constexpr __uint128_t kMax = ((__uint128_t{1} << (sizeof(T) * __CHAR_BIT__ - 1)) - 1) * 2 + 1;
    constexpr __int128_t kEnd = __int128_t{kMax >> Shift} + 1;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-conversion"
#endif
    return range_int<0, kEnd>(detail::kRangeProof, u64{value} >> Shift);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
}

// Decode the low 64 bits of a deliberate wrapping operation as a signed value.
[[nodiscard]] constexpr i64 signed_wrapping_value(u64 bits) {
    constexpr u64 kSignBit = u64{1} << 63u;
    const auto low = bounded_remainder<kSignBit>(bits);
    return bits < kSignBit ? low.value() : (range_int<INT64_MIN, INT64_MIN + 1>{} + low).value();
}

// Mutating steps first exclude the endpoint that cannot be updated. Their
// arithmetic is representable even for a full signed-64-bit range, and the
// resulting range widens back into the destination without a narrowing cast.
template <i64 Begin, __int128_t End, typename Storage>
    requires(__int128_t{Begin} + 1 < End)
constexpr range_int<Begin, End, Storage>& operator++(range_int<Begin, End, Storage>& value) {
    range_int<Begin, End - 1> before;
    if (!before.try_set(value.value())) SAFECPP_TRAP("range_int increment exceeds upper bound");
    value = before + range_constant<1>();
    return value;
}

template <i64 Begin, __int128_t End, typename Storage>
    requires(__int128_t{Begin} + 1 < End)
constexpr range_int<Begin, End, Storage> operator++(range_int<Begin, End, Storage>& value, int) {
    const auto previous = value;
    ++value;
    return previous;
}

template <i64 Begin, __int128_t End, typename Storage>
    requires(__int128_t{Begin} + 1 < End)
constexpr range_int<Begin, End, Storage>& operator--(range_int<Begin, End, Storage>& value) {
    range_int<Begin + 1, End> before;
    if (!before.try_set(value.value())) SAFECPP_TRAP("range_int decrement exceeds lower bound");
    value = before - range_constant<1>();
    return value;
}

template <i64 Begin, __int128_t End, typename Storage>
    requires(__int128_t{Begin} + 1 < End)
constexpr range_int<Begin, End, Storage> operator--(range_int<Begin, End, Storage>& value, int) {
    const auto previous = value;
    --value;
    return previous;
}

}  // namespace safecpp

#include "safecpp/modular_int.h"
