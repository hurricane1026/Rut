#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/arena.h"
namespace rut {
inline constexpr u32 kStringInputLimit = 8192;
inline constexpr u32 kStringOutputLimit = 16384;
inline constexpr u32 kStringNeedleLimit = 256;
inline constexpr u32 kStringArenaBudget = 262144;

// ASCII only; all other bytes, including NUL, are preserved.
inline Str trim_ascii_string(Str text) {
    if (!text.ptr) return {};
    const auto space = [](u8 c) { return c == 32 || (c >= 9 && c <= 13); };
    StrLength begin{}, end = text.len;
    while (begin < end.value()) {
        range_int<0, INT64_MAX> index;
        if (!index.try_set(begin.value())) return {};
        if (!space(byte_value(text.ptr[index.index()]))) break;
        begin = index + range_constant<1>();
    }
    while (end > begin.value()) {
        const auto last = end.max(range_constant<1>()) - range_constant<1>();
        if (!space(byte_value(text.ptr[last.index()]))) break;
        end = last;
    }
    StrLength length;
    if (!length.try_set((end - begin).value())) return {};
    range_int<0, INT64_MAX> origin;
    if (origin.try_set(begin.value())) return {text.ptr + origin.index(), length};
    return {text.ptr + begin.index(), 0};
}

// Modes 0/1: ASCII upper/lower. Mode 2: all nonoverlapping literal matches.
// Failure publishes no partial output. Empty needles are rejected.
[[nodiscard]] inline bool transform_string(
    SliceArena* arena, Str text, Str needle, Str replacement, i64 mode, Str* output) {
    *output = {};
    if (!arena || !arena->backend.pool || mode < 0 || mode > 2 ||
        text.len.value() > range_int{kStringInputLimit}.value() ||
        (text.len.value() && !text.ptr) ||
        replacement.len.value() > range_constant<kStringInputLimit>().value() ||
        (replacement.len.value() && !replacement.ptr) ||
        (mode == 2 && (!needle.ptr || !needle.len.value() ||
                       needle.len.value() > range_constant<kStringNeedleLimit>().value())))
        return false;
    range_int<0, __int128_t{kStringInputLimit} + 1> text_size;
    range_int<0, __int128_t{kStringNeedleLimit} + 1> needle_size;
    range_int<0, __int128_t{kStringInputLimit} + 1> replacement_size;
    if (!text_size.try_set(text.len.value()) || !needle_size.try_set(needle.len.value()) ||
        !replacement_size.try_set(replacement.len.value()))
        return false;
    using TextSlots = checked_index_range<kStringInputLimit>;
    using NeedleSlots = checked_index_range<kStringNeedleLimit>;
    using Matched = NeedleSlots::count_type;
    TextSlots text_slots;
    u16 prefix[kStringNeedleLimit]{};
    const auto advance_match = [&](char byte, Matched& matched) {
        NeedleSlots::index_type index;
        if (!index.try_set(matched.value()) || index >= needle_size.value()) return false;
        while (index != 0 && byte != needle.ptr[index.index()]) {
            const auto fallback_slot = index.max(range_constant<1>()) - range_constant<1>();
            if (!index.try_set_at_most(range_int{fallback_slot.at(prefix)}, fallback_slot))
                return false;
        }
        matched = index;
        if (byte == needle.ptr[index.index()]) matched = index + range_constant<1>();
        return true;
    };
    if (mode == 2) {
        NeedleSlots needle_slots;
        if (!NeedleSlots::try_make(needle_size.value(), &needle_slots) ||
            !TextSlots::try_make(text_size.value(), &text_slots))
            return false;
        Matched matched;
        for (const auto i : needle_slots) {
            if (i == 0) continue;
            if (!advance_match(needle.ptr[i.index()], matched) || matched > i.value()) return false;
            i.at(prefix) = matched.to<u16>();
        }
    }
    // Both passes use KMP: linear work even for adversarial repetitive input.
    const auto scan = [&](auto&& match) {
        Matched matched;
        for (const auto i : text_slots) {
            if (!advance_match(text.ptr[i.index()], matched)) return false;
            if (matched != needle_size.value()) continue;
            const TextSlots::count_type end = i + range_constant<1>();
            TextSlots::index_type start;
            if (!start.try_set((end - needle_size).value()) || !match(start, end)) return false;
            matched = {};
        }
        return true;
    };
    TextSlots::count_type count_size;
    if (mode == 2 && !scan([&](auto, auto) {
            return count_size.try_set_at_most(count_size + range_constant<1>(), text_size);
        }))
        return false;
    const auto removed_size = count_size * needle_size;
    const auto replacement_total = count_size * replacement_size;
    const auto size_range = text_size - removed_size + replacement_total;
    const i64 size = size_range.value();
    range_int<1, __int128_t{kStringOutputLimit} + 1> allocation_size;
    if (!allocation_size.try_set(size ? size : 1)) return false;
    const auto budget_delta =
        range_int<kStringArenaBudget,
                  __int128_t{kStringArenaBudget} + 1>::constant<kStringArenaBudget>() -
        allocation_size;
    range_int<0, __int128_t{kStringArenaBudget} + 1> budget_remaining;
    if (!budget_remaining.try_set(budget_delta.value())) return false;
    if (size > range_int{kStringOutputLimit}.template to<i64>() ||
        arena->space_used() > budget_remaining.to_u64() ||
        (!arena->current && !arena->init(arena->backend.pool)))
        return false;
    void* storage = arena->alloc(allocation_size.to<i64>());
    if (!storage) return false;
    auto* data = ::new (storage) char[allocation_size.to<u32>()];
    if (mode < 2) {
        if (text_size != 0) {
            TextSlots::body_type i;
            const auto last = text_size - range_constant<1>();
            constexpr auto kCaseOffset = range_constant<'a' - 'A'>();
            do {
                const char byte = text.ptr[i.index()];
                const auto c = byte_value(byte);
                const auto octet = range_int{c};
                data[i.index()] =
                    mode == 0 && c >= 'a' && c <= 'z'
                        ? (octet.max(range_constant<'a'>()).min(range_constant<'z'>()) -
                           kCaseOffset)
                              .to<char>()
                    : mode == 1 && c >= 'A' && c <= 'Z'
                        ? (octet.max(range_constant<'A'>()).min(range_constant<'Z'>()) +
                           kCaseOffset)
                              .to<char>()
                        : byte;
            } while (i.try_set_at_most(i + range_constant<1>(), last));
        }
    } else {
        using OutputLength = range_int<0, __int128_t{kStringOutputLimit} + 1>;
        using OutputSlot = range_int<0, kStringOutputLimit>;
        OutputLength result_size, written;
        if (!result_size.try_set(size)) return false;
        TextSlots::count_type copied;
        const auto copy_text = [&] [[nodiscard]] (TextSlots::count_type amount) {
            if (amount == 0) return true;
            OutputSlot destination;
            TextSlots::body_type source;
            if (!destination.try_set(written.value()) || !source.try_set(copied.value()))
                return false;
            __builtin_memcpy(
                data + destination.index(), text.ptr + source.index(), amount.to_u64());
            return true;
        };
        if (!scan([&](auto start, auto end) {
                TextSlots::count_type segment;
                OutputLength after_segment, after_replacement;
                if (!segment.try_set((start - copied).value()) ||
                    !after_segment.try_set_at_most(written + segment, result_size) ||
                    !after_replacement.try_set_at_most(after_segment + replacement_size,
                                                       result_size))
                    return false;
                if (!copy_text(segment)) return false;
                if (replacement_size != 0) {
                    OutputSlot destination;
                    if (!destination.try_set(after_segment.value())) return false;
                    __builtin_memcpy(
                        data + destination.index(), replacement.ptr, replacement_size.to_u64());
                }
                copied = end;
                written = after_replacement;
                return true;
            }))
            return false;
        TextSlots::count_type tail;
        OutputLength final_size;
        if (!tail.try_set((text_size - copied).value()) ||
            !final_size.try_set_at_most(written + tail, result_size) ||
            final_size != result_size.value())
            return false;
        if (!copy_text(tail)) return false;
    }
    *output = {data, size};
    return true;
}
}  // namespace rut
