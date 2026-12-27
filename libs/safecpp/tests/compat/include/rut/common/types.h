#pragma once
#include "rut/common/range_int.h"

namespace rut {
constexpr u8 byte_value(char value) { return bounded_remainder<256>(value).to<u8>(); }
using StrLength = range_int<0, kI64ExclusiveEnd>;
struct Str {
    const char* ptr{};
    StrLength len{};
    constexpr Str() = default;
    constexpr Str(const char* p, StrLength n) : ptr(p), len(n) {}
    template <class T>
    constexpr Str(const char* p, T n) : ptr(p) {
        if (!len.try_set(n)) SAFECPP_TRAP("invalid length");
    }
};

template <size_t N>
constexpr Str lit_str(const char (&data)[N]) { return {data, N - 1}; }
}
