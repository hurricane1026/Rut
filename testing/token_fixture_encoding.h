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
        const u64 word = shift_left_bits<16>(range_int{first}.to_u64()) |
                         shift_left_bits<8>(range_int{second}.to_u64()) | range_int{third}.to_u64();
        output.put(kAlphabet[shift_right_bits<18>(word) & 63u]);
        output.put(kAlphabet[shift_right_bits<12>(word) & 63u]);
        if (have_second) output.put(kAlphabet[shift_right_bits<6>(word) & 63u]);
        if (have_third) output.put(kAlphabet[word & 63u]);
    }
}

}  // namespace rut::test
