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
    const char* data = input.ptr ? input.ptr : "";
    // KMP keeps repetitive subjects and delimiters linear in their byte lengths.
    u16 prefixes[kMaxSeparator]{};
    range_int<0, kMaxSeparator + 1> matched;
    range_int<1, kMaxSeparator + 1> prefix_index;
    while (prefix_index.value() < separator_size.value()) {
        while (matched.value() != 0 &&
               separator.ptr[prefix_index.index()] != separator.ptr[matched.index()]) {
            range_int<1, kMaxSeparator + 1> positive_matched;
            if (!positive_matched.try_set(matched.value())) return nullptr;
            if (!matched.try_set(prefixes[(positive_matched - range_constant<1>()).index()]))
                return nullptr;
        }
        if (separator.ptr[prefix_index.index()] == separator.ptr[matched.index()]) {
            if (!matched.try_set((matched + range_constant<1>()).value())) return nullptr;
        }
        if (!matched.to(&prefixes[prefix_index.index()])) return nullptr;
        if (!prefix_index.try_set((prefix_index + range_constant<1>()).value())) return nullptr;
    }
    FixedVec<Str, CollectedValues::kMaxItems> fields;
    range_int<0, kMaxInput + 1> start;
    matched = range_constant<0>();
    range_int<0, kMaxInput + 1> input_index;
    while (input_index.value() < input_size.value()) {
        while (matched.value() != 0 &&
               data[input_index.index()] != separator.ptr[matched.index()]) {
            range_int<1, kMaxSeparator + 1> positive_matched;
            if (!positive_matched.try_set(matched.value())) return nullptr;
            if (!matched.try_set(prefixes[(positive_matched - range_constant<1>()).index()]))
                return nullptr;
        }
        if (data[input_index.index()] == separator.ptr[matched.index()]) {
            if (!matched.try_set((matched + range_constant<1>()).value())) return nullptr;
        }
        if (matched.value() == separator_size.value()) {
            const auto after = input_index + range_constant<1>();
            const auto end_candidate = after - separator_size;
            range_int<0, kMaxInput + 1> end;
            if (!end.try_set(end_candidate.value())) return nullptr;
            const auto field_candidate = end - start;
            range_int<0, kMaxInput + 1> field_length;
            if (!field_length.try_set(field_candidate.value()) ||
                !fields.push({data + start.index(), field_length.value()}))
                return nullptr;
            if (!start.try_set(after.value())) return nullptr;
            matched = range_constant<0>();
        }
        if (!input_index.try_set((input_index + range_constant<1>()).value())) return nullptr;
    }
    const auto final_length_candidate = input_size - start;
    range_int<0, kMaxInput + 1> final_length;
    if (!final_length.try_set(final_length_candidate.value()) ||
        !fields.push({data + start.index(), final_length.value()}))
        return nullptr;
    constexpr i64 kOffset = 0;
    auto* result = CollectedValues::create(arena, sizeof(Str), fields.len, &kOffset, 1);
    if (!result) return nullptr;
    range_int<0, CollectedValues::kMaxItems + 1> field_index;
    while (field_index.value() < fields.len) {
        if (!result->append(&fields[field_index.index()], sizeof(Str))) return nullptr;
        if (!field_index.try_set((field_index + range_constant<1>()).value())) return nullptr;
    }
    return result;
}

}  // namespace rut
