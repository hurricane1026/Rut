#pragma once

#include "rut/common/range_int.h"
#include "rut/common/trap.h"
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
    i64 begin = 0;
    i64 end = range_int{text.len.value()}.template to<i64>();
    while (begin < end && space(static_cast<u8>(text.ptr[begin]))) ++begin;
    while (end > begin && space(static_cast<u8>(text.ptr[end - 1]))) --end;
    return {text.ptr + begin, end - begin};
}

// Modes 0/1: ASCII upper/lower. Mode 2: all nonoverlapping literal matches.
// Failure publishes no partial output. Empty needles are rejected.
[[nodiscard]] inline bool transform_string(
    SliceArena* arena, Str text, Str needle, Str replacement, i64 mode, Str* output) {
    *output = {};
    if (!arena || !arena->backend.pool || mode < 0 || mode > 2 ||
        text.len.value() > range_int{kStringInputLimit}.value() ||
        (text.len.value() && !text.ptr) || replacement.len.value() > kStringInputLimit ||
        (replacement.len.value() && !replacement.ptr) ||
        (mode == 2 &&
         (!needle.ptr || !needle.len.value() || needle.len.value() > kStringNeedleLimit)))
        return false;
    range_int<0, __int128_t{kStringInputLimit} + 1> text_size;
    range_int<0, __int128_t{kStringNeedleLimit} + 1> needle_size;
    range_int<0, __int128_t{kStringInputLimit} + 1> replacement_size;
    if (!text_size.try_set(text.len.value()) || !needle_size.try_set(needle.len.value()) ||
        !replacement_size.try_set(replacement.len.value()))
        return false;
    const i64 text_len = text_size.to<i64>();
    const i64 needle_len = needle_size.to<i64>();
    const i64 replacement_len = replacement_size.to<i64>();
    const auto prefix_index = [](i64 index) -> i64 {
        range_int<0, kStringNeedleLimit> checked;
        if (!checked.try_set(index)) RUT_TRAP("string prefix index out of bounds");
        return checked.index();
    };
    u16 prefix[kStringNeedleLimit]{};
    if (mode == 2) {
        for (i64 i = 1, j = 0; i < needle_len; ++i) {
            while (j && needle.ptr[i] != needle.ptr[j]) j = prefix[prefix_index(j - 1)];
            if (needle.ptr[i] == needle.ptr[j]) ++j;
            prefix[prefix_index(i)] = j;
        }
    }
    // Both passes use KMP: linear work even for adversarial repetitive input.
    const auto scan = [&](auto&& match) {
        for (i64 i = 0, j = 0; i < text_len; ++i) {
            while (j && text.ptr[i] != needle.ptr[j]) j = prefix[prefix_index(j - 1)];
            if (text.ptr[i] == needle.ptr[j]) ++j;
            if (j == needle_len) {
                match(i + 1 - needle_len);
                j = 0;
            }
        }
    };
    range_int<0, __int128_t{kStringInputLimit} + 1> count_size;
    if (mode == 2) {
        bool count_ok = true;
        scan([&](i64) {
            if (!count_size.try_set_at_most(count_size + range_constant<1>(), text_size))
                count_ok = false;
        });
        if (!count_ok) return false;
    }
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
    i64 written = 0;
    if (mode < 2) {
        for (i64 i = 0; i < text_len; ++i) {
            const u8 c = static_cast<u8>(text.ptr[i]);
            data[i] =
                char(mode == 0 && c >= 'a' && c <= 'z'   ? range_int{c}.template to<i64>() - 32
                     : mode == 1 && c >= 'A' && c <= 'Z' ? range_int{c}.template to<i64>() + 32
                                                         : c);
        }
    } else {
        i64 copied = 0;
        scan([&](i64 start) {
            const i64 length = start - copied;
            if (length) __builtin_memcpy(data + written, text.ptr + copied, length);
            written += length;
            if (replacement_len) __builtin_memcpy(data + written, replacement.ptr, replacement_len);
            written += range_int{replacement_len}.template to<i64>();
            copied = start + range_int{needle_len}.template to<i64>();
        });
        range_int<0, __int128_t{kStringInputLimit} + 1> copied_size;
        range_int<1, __int128_t{kStringInputLimit} + 1> tail_size;
        if (copied_size.try_set(copied) && tail_size.try_set((text_size - copied_size).value()))
            __builtin_memcpy(data + written, text.ptr + copied, tail_size.to_u64());
    }
    *output = {data, size};
    return true;
}
}  // namespace rut
