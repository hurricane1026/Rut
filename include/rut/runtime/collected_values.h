#pragma once

#include "core/placement_new.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/slice_pool.h"
#include "safecpp/checked_index_range.h"

namespace rut {

// An invocation-owned, write-once collection. Only the compiler's bounded
// collector may append; published language values expose checked reads only.
struct CollectedValues {
    static constexpr i64 kMaxItems = 64;
    static constexpr i64 kMaxStrings = 16;
    static constexpr i64 kMaxElementBytes = 512;
    static constexpr i64 kArenaBudget = 262144;
    SliceArena* arena = nullptr;
    range_int<0, kMaxItems + 1> count;
    range_int<1, kMaxItems + 1> capacity;
    range_int<1, kMaxElementBytes + 1> width;
    range_int<0, kMaxStrings + 1> string_count;
    range_int<0, kMaxElementBytes + 1> string_offsets[kMaxStrings]{};

    [[nodiscard]] static CollectedValues* create(
        SliceArena* arena, i64 width, i64 capacity, const i64* offsets, i64 strings) {
        range_int<1, kMaxElementBytes + 1> bounded_width;
        range_int<1, kMaxItems + 1> bounded_capacity;
        range_int<0, kMaxStrings + 1> bounded_strings;
        if (!arena || !arena->backend.pool || !bounded_width.try_set(width) ||
            !bounded_capacity.try_set(capacity) || !bounded_strings.try_set(strings) ||
            (strings && !offsets))
            return nullptr;
        range_int<0, kMaxElementBytes + 1> bounded_offsets[kMaxStrings]{};
        constexpr auto kStrSize = range_constant<sizeof(Str)>();
        constexpr auto kStrAlign = range_constant<alignof(Str)>();
        for (::safecpp::range_int<0> i; i < strings; ++i) {
            auto& offset = bounded_offsets[i.index()];
            if (!offset.try_set(offsets[i.index()]) || (offset + kStrSize).value() > width ||
                remainder_const<kStrAlign.value()>(offset.value()) != 0)
                return nullptr;
            for (::safecpp::range_int<0> j; j < i.value(); ++j)
                if (offset.value() < (bounded_offsets[j.index()] + kStrSize).value() &&
                    bounded_offsets[j.index()].value() < (offset + kStrSize).value())
                    return nullptr;
        }
        const auto kBytes =
            range_constant<sizeof(CollectedValues)>() + bounded_width * bounded_capacity;
        if (arena->space_used() > (range_constant<kArenaBudget>() - kBytes).to_u64() ||
            (!arena->current && !arena->init(arena->backend.pool)))
            return nullptr;
        auto* storage = arena->alloc(kBytes);
        if (!storage) return nullptr;
        auto* result = ::new (storage) CollectedValues{};
        result->arena = arena;
        result->width = bounded_width;
        result->capacity = bounded_capacity;
        result->string_count = bounded_strings;
        for (::safecpp::range_int<0> i; i < strings; ++i)
            result->string_offsets[i.index()] = bounded_offsets[i.index()];
        return result;
    }

    [[nodiscard]] bool append(const void* item, i64 size) {
        auto next_count = count;
        if (!item || !arena || size != width.value() ||
            !next_count.try_set_at_most(count + range_constant<1>(), capacity))
            return false;
        auto* destination = reinterpret_cast<u8*>(this + 1) + (count * width).index();
        __builtin_memcpy(destination, item, width.to_u64());
        // A returned record must not retain an input/scratch view. Copy string
        // leaves before publishing count; failure never publishes half a record.
        for (::safecpp::range_int<0> i; i < string_count.value(); ++i) {
            RawStr raw{};
            __builtin_memcpy(&raw, destination + string_offsets[i.index()].index(), sizeof(raw));
            Str text{};
            range_int<0, __int128_t{kArenaBudget} + 1> length;
            if (!Str::try_make(raw.ptr, raw.len, &text) || (!raw.ptr && raw.len != 0) ||
                !length.try_set(raw.len) ||
                arena->space_used() > (range_constant<kArenaBudget>() - length).to_u64())
                return false;
            if (text.len.value()) {
                void* storage = arena->alloc(length);
                if (!storage) return false;
                auto* owned = ::new (storage) char[length.to_u64()];
                __builtin_memcpy(owned, text.ptr, length.to_u64());
                text.ptr = owned;
            } else {
                text.ptr = "";
            }
            __builtin_memcpy(destination + string_offsets[i.index()].index(), &text, sizeof(text));
        }
        count = next_count;
        return true;
    }

    [[nodiscard]] const void* get(i64 index, i64 size) const {
        range_int<0, kMaxItems> bounded_index;
        if (!bounded_index.try_set(index) || bounded_index.value() >= count.value() ||
            size != width.value())
            return nullptr;
        return reinterpret_cast<const u8*>(this + 1) + (bounded_index * width).index();
    }
};

}  // namespace rut
