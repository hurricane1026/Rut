#pragma once

namespace rut {

// Return true if the mathematical result does not fit in Result. Like the
// compiler builtins, these operations always write the result bits. Callers
// must handle overflow before using the output as an exact value.
template <typename Left, typename Right, typename Result>
[[nodiscard, gnu::always_inline]] constexpr bool add_overflow(Left left, Right right, Result* out) {
    return __builtin_add_overflow(left, right, out);
}

template <typename Left, typename Right, typename Result>
[[nodiscard, gnu::always_inline]] constexpr bool sub_overflow(Left left, Right right, Result* out) {
    return __builtin_sub_overflow(left, right, out);
}

template <typename Left, typename Right, typename Result>
[[nodiscard, gnu::always_inline]] constexpr bool mul_overflow(Left left, Right right, Result* out) {
    return __builtin_mul_overflow(left, right, out);
}

// Accumulate an exact result. A failed addition leaves the counter unchanged.
template <typename Result, typename Increment>
[[nodiscard, gnu::always_inline]] constexpr bool try_add_to(Result* total, Increment increment) {
    Result next;
    if (add_overflow(*total, increment, &next)) return false;
    *total = next;
    return true;
}

// Subtract an exact amount, preserving the original counter on rejection.
template <typename Result, typename Decrement>
[[nodiscard, gnu::always_inline]] constexpr bool try_subtract_from(Result* total,
                                                                   Decrement decrement) {
    Result next;
    if (sub_overflow(*total, decrement, &next)) return false;
    *total = next;
    return true;
}

namespace detail {
template <typename T>
concept WrappingInteger = __is_same(T, unsigned char) || __is_same(T, unsigned short) ||
                          __is_same(T, unsigned int) || __is_same(T, unsigned long) ||
                          __is_same(T, unsigned long long) || __is_same(T, unsigned __int128);
}

// Modular arithmetic for protocols and counters whose rollover is intentional.
template <detail::WrappingInteger T>
[[nodiscard, gnu::always_inline]] constexpr T wrapping_add(T left, T right) {
    T result{};
    [[maybe_unused]] const bool wrapped = __builtin_add_overflow(left, right, &result);
    return result;
}

template <detail::WrappingInteger T>
[[nodiscard, gnu::always_inline]] constexpr T wrapping_sub(T left, T right) {
    T result{};
    [[maybe_unused]] const bool wrapped = __builtin_sub_overflow(left, right, &result);
    return result;
}

template <detail::WrappingInteger T>
[[nodiscard, gnu::always_inline]] constexpr T wrapping_mul(T left, T right) {
    T result{};
    [[maybe_unused]] const bool wrapped = __builtin_mul_overflow(left, right, &result);
    return result;
}

// An unsigned bit-pattern shift intentionally discards high bits. Constrain
// its distance at compile time and use the same modulo product as wrapping_mul.
template <unsigned Shift, detail::WrappingInteger T>
    requires(Shift < sizeof(T) * __CHAR_BIT__)
[[nodiscard, gnu::always_inline]] constexpr T wrapping_shift_left(T value) {
    const T factor = T{1} << Shift;
    return wrapping_mul(value, factor);
}

}  // namespace rut
