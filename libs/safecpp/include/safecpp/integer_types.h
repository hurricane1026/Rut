#pragma once

#include <stddef.h>
#include <stdint.h>

#ifndef SAFECPP_NODISCARD
#if defined(__has_cpp_attribute) && __cplusplus >= 201703L
#if __has_cpp_attribute(nodiscard) >= 201603L
#define SAFECPP_NODISCARD [[nodiscard]]
#endif
#endif
#ifndef SAFECPP_NODISCARD
#if defined(__GNUC__) || defined(__clang__)
#define SAFECPP_NODISCARD __attribute__((warn_unused_result))
#else
#define SAFECPP_NODISCARD
#endif
#endif
#endif

#ifndef SAFECPP_CONSTEXPR_DTOR
#if __cplusplus >= 202002L
#define SAFECPP_CONSTEXPR_DTOR constexpr
#else
#define SAFECPP_CONSTEXPR_DTOR
#endif
#endif

namespace safecpp {

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;  // SAFECPP_32BIT: ABI fixed-width 32-bit unsigned integer alias
using u64 = uint64_t;
using i8 = int8_t;
using i16 = int16_t;
using i32 = int32_t;  // SAFECPP_32BIT: ABI fixed-width 32-bit signed integer alias
using i64 = int64_t;

namespace detail {

template <bool Cond, typename T = void>
struct enable_if {};

template <typename T>
struct enable_if<true, T> {
    using type = T;
};

}  // namespace detail

}  // namespace safecpp
