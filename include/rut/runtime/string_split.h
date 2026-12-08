#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/collected_values.h"

namespace rut {

// Byte-exact, non-overlapping delimiter splitting. Validate the entire result
// before allocating; never expose a truncated collection. Published fields own
// their bytes until the invocation arena is reset.
inline CollectedValues* split_string(SliceArena* arena, Str input, Str separator) {
    constexpr u32 kMaxInput = 8192;
    constexpr u32 kMaxSeparator = 256;
    if ((!input.ptr && input.len.value()) || input.len.value() > kMaxInput || !separator.ptr ||
        !separator.len.value() || separator.len.value() > kMaxSeparator)
        return nullptr;
    range_int<0, kMaxInput + 1> input_size;
    range_int<1, kMaxSeparator + 1> separator_size;
    if (!input_size.try_set(input.len.value()) || !separator_size.try_set(separator.len.value()))
        return nullptr;
    const i64 input_len = input_size.value();
    const i64 separator_len = separator_size.value();
    const char* data = input.ptr ? input.ptr : "";
    // KMP keeps repetitive subjects and delimiters linear in their byte lengths.
    u16 prefixes[kMaxSeparator]{};
    for (i64 i = 1, matched = 0; i < separator_len; ++i) {
        while (matched && separator.ptr[i] != separator.ptr[matched])
            matched = prefixes[matched - 1];
        if (separator.ptr[i] == separator.ptr[matched]) ++matched;
        if (!range_int{matched}.to(&prefixes[i])) return nullptr;
    }
    FixedVec<Str, CollectedValues::kMaxItems> fields;
    i64 start = 0;
    i64 matched = 0;
    for (i64 i = 0; i < input_len; ++i) {
        while (matched && data[i] != separator.ptr[matched]) matched = prefixes[matched - 1];
        if (data[i] == separator.ptr[matched]) ++matched;
        if (matched != separator_len) continue;
        const i64 kEnd = i + 1 - separator_len;
        if (!fields.push({data + start, kEnd - start})) return nullptr;
        start = i + 1;
        matched = 0;
    }
    if (!fields.push({data + start, input_len - start})) return nullptr;
    constexpr i64 kOffset = 0;
    auto* result = CollectedValues::create(arena, sizeof(Str), fields.len, &kOffset, 1);
    if (!result) return nullptr;
    for (u32 i = 0; i < fields.len; ++i)
        if (!result->append(&fields[i], sizeof(Str))) return nullptr;
    return result;
}

}  // namespace rut
