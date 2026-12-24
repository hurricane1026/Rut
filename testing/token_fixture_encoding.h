#pragma once

#include "rut/runtime/json.h"

namespace rut::test {

inline void write_fixture_base64url(json::Writer& output, Str input) {
    constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (input.len == 0) return;
    if (!input.ptr) {
        output.ok = false;
        return;
    }
    const char* const end = input.ptr + input.len.value();
    for (const char* cursor = input.ptr; output.ok && cursor != end;) {
        const u8 first = byte_value(*cursor++);
        const bool have_second = cursor != end;
        const u8 second = have_second ? byte_value(*cursor++) : u8{0};
        const bool have_third = cursor != end;
        const u8 third = have_third ? byte_value(*cursor++) : u8{0};
        const i64 word = (range_int{first}.value() << 16u) |
                         (range_int{second}.value() << 8u) | third;
        output.put(kAlphabet[(word >> 18u) & 63u]);
        output.put(kAlphabet[(word >> 12u) & 63u]);
        if (have_second) output.put(kAlphabet[(word >> 6u) & 63u]);
        if (have_third) output.put(kAlphabet[word & 63u]);
    }
}

}  // namespace rut::test
