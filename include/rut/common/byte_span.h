#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"

namespace rut {

// Byte-count intervals use the nonnegative signed domain. Keeping both
// endpoints bounded makes their difference representable before comparison.
[[nodiscard]] constexpr bool nonnegative_interval_has_size(i64 begin, i64 end, i64 size) {
    range_int<0, kI64ExclusiveEnd> first, last;
    return first.try_set(begin) && last.try_set(end) && last >= first.value() &&
           (last - first).value() == size;
}

// For boundaries that must reject raw addresses whose exclusive end wraps.
// Use relative offsets when checking containment in a live buffer.
[[nodiscard]] inline bool raw_byte_span_address_end(const void* data,
                                                    size_t byte_count,
                                                    uintptr_t* end) {
    return !add_overflow(reinterpret_cast<uintptr_t>(data), byte_count, end);
}

template <typename Size>
concept ByteSpanSize = sizeof(Size) <= sizeof(u64) &&
                       (__is_same(Size, u8) || __is_same(Size, u16) || __is_same(Size, u32) ||
                        __is_same(Size, u64) || __is_same(Size, size_t));

// The caller supplies a live buffer of used bytes. A candidate span may
// come from elsewhere. The two lengths and the offset have the same width.
// The offset is written only if the candidate fits.
template <ByteSpanSize Size>
[[nodiscard]] inline bool byte_span_offset_within(
    const void* buffer, Size used, const void* data, Size len, Size* out) {
    if (buffer == nullptr || data == nullptr) return false;
    const auto begin = reinterpret_cast<uintptr_t>(buffer);
    const auto address = reinterpret_cast<uintptr_t>(data);
    Size offset;
    if (sub_overflow(address, begin, &offset)) return false;

    if constexpr (sizeof(Size) <= sizeof(u32)) {
        if ((range_int(offset) + range_int(len)).value() > range_int(used).value()) return false;
    } else {
        // Bound the last start without adding two potentially full-width values.
        Size last_start;
        if (sub_overflow(used, len, &last_start) || offset > last_start) return false;
    }
    *out = offset;
    return true;
}

// Empty spans may point to the end of the pool.
template <ByteSpanSize Size>
[[nodiscard]] inline bool byte_span_within(const char* pool,
                                           Size used,
                                           const char* data,
                                           Size len) {
    // A span of length len can start no later than used - len.
    Size last_start_offset;
    if (data == nullptr || sub_overflow(used, len, &last_start_offset)) return false;

    const auto pool_address = reinterpret_cast<uintptr_t>(pool);
    const auto data_address = reinterpret_cast<uintptr_t>(data);
    // Compare integer addresses because the candidate may belong to another object.
    uintptr_t distance;
    if (sub_overflow(data_address, pool_address, &distance)) return false;
    return distance <= last_start_offset;
}

// A signed span stays signed throughout containment checking. The output
// representation is checked separately for callers storing a physical offset.
template <typename Offset>
    requires(ByteSpanSize<Offset> || __is_same(Offset, i64))
[[nodiscard]] inline bool byte_span_offset_within(
    const void* buffer, i64 used, const void* data, i64 len, Offset* out) {
    if (!buffer || !data || !out || len < 0 || used < len) return false;
    i64 distance;
    if (sub_overflow(
            reinterpret_cast<uintptr_t>(data), reinterpret_cast<uintptr_t>(buffer), &distance) ||
        distance < 0 || distance > used - len)
        return false;
    Offset offset;
    if (add_overflow(distance, 0, &offset)) return false;
    *out = offset;
    return true;
}

[[nodiscard]] inline bool byte_span_within(const char* pool, i64 used, const char* data, i64 len) {
    i64 offset;
    return byte_span_offset_within(pool, used, data, len, &offset);
}

}  // namespace rut
