#pragma once

#include "rut/common/checked_index_range.h"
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
    if ((!input.ptr && input.len.value()) || !separator.ptr) return nullptr;
    using InputSlots = checked_index_range<kMaxInput>;
    using PrefixSlots = checked_index_range<kMaxSeparator - 1>;
    using MatchIndex = range_int<0, kMaxSeparator>;
    InputSlots input_slots;
    range_int<1, kMaxSeparator + 1> separator_size;
    PrefixSlots prefix_slots;
    if (!InputSlots::try_make(input.len.value(), &input_slots) ||
        !separator_size.try_set(separator.len.value()) ||
        !PrefixSlots::try_make((separator_size - range_constant<1>()).value(), &prefix_slots))
        return nullptr;
    const char* data = input.ptr ? input.ptr : "";
    // KMP keeps repetitive subjects and delimiters linear in their byte lengths.
    // A proper prefix at index i contains at most i bytes, so 255 is the last length.
    u8 prefixes[kMaxSeparator]{};
    MatchIndex matched;
    for (const auto previous : prefix_slots) {
        const auto prefix_index = previous + range_constant<1>();
        const char byte = separator.ptr[prefix_index.index()];
        while (matched.value() != 0 && byte != separator.ptr[matched.index()]) {
            auto fallback = matched;
            if (!fallback.try_decrement()) return nullptr;
            matched = MatchIndex{fallback.at(prefixes)};
        }
        if (byte == separator.ptr[matched.index()]) {
            if (!matched.try_set((matched + range_constant<1>()).value())) return nullptr;
        }
        prefix_index.at(prefixes) = matched.to<u8>();
    }
    FixedVec<Str, CollectedValues::kMaxItems> fields;
    range_int<0, kMaxInput + 1> start;
    matched = range_constant<0>();
    if (input_slots.size().value() != 0) {
        const char* input_end = data + input_slots.size().index();
        for (const char* cursor = data; cursor != input_end;
             cursor += range_constant<1>().index()) {
            const char byte = *cursor;
            while (matched.value() != 0 && byte != separator.ptr[matched.index()]) {
                auto fallback = matched;
                if (!fallback.try_decrement()) return nullptr;
                matched = MatchIndex{fallback.at(prefixes)};
            }
            if (byte != separator.ptr[matched.index()]) continue;
            const auto next_match = matched + range_constant<1>();
            if (next_match.value() != separator_size.value()) {
                if (!matched.try_set(next_match.value())) return nullptr;
                continue;
            }
            InputSlots::index_type input_index;
            if (!input_index.try_set(cursor - data)) return nullptr;
            const auto after = input_index + range_constant<1>();
            const auto end_candidate = after - separator_size;
            InputSlots::index_type end, field_start;
            if (!end.try_set(end_candidate.value()) || !field_start.try_set_at_most(start, end))
                return nullptr;
            const auto field_length = (end - field_start).max(range_constant<0>());
            if (!fields.push({data + field_start.index(), field_length.value()})) return nullptr;
            start = after;
            matched = range_constant<0>();
        }
    }
    const auto final_length_candidate = input_slots.size() - start;
    range_int<0, kMaxInput + 1> final_length;
    if (!final_length.try_set(final_length_candidate.value())) return nullptr;
    InputSlots::index_type final_start;
    // A full input can end with an empty field at the terminal slot.
    const char* final_field =
        final_start.try_set(start.value()) ? data + final_start.index() : data + start.index();
    if (!fields.push({final_field, final_length.value()})) return nullptr;
    constexpr i64 kOffset = 0;
    auto* result = CollectedValues::create(arena, sizeof(Str), fields.len, &kOffset, 1);
    if (!result) return nullptr;
    for (const auto& field : fields)
        if (!result->append(&field, sizeof(Str))) return nullptr;
    return result;
}

}  // namespace rut
