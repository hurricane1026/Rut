#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/runtime/simd/simd.h"

namespace rut::simd {

using ScanScalar = u32;  // RUT_32BIT: PROTOCOL full unsigned 32-bit HTTP scan positions.
// A predicated final window may advance past the input. Even a full-width
// positive vector stride fits the internal cursor and look-ahead marker.
using ScanCursor = range_int<0, (__int128_t{UINT32_MAX} + 1) * 2>;
using ScanMarker = range_int<0, (__int128_t{UINT32_MAX} + 1) * 4>;
using ScanStride = range_int<1, __int128_t{UINT32_MAX} + 1>;

[[nodiscard]] constexpr ScanScalar scan_bound(ScanExtent value) {
    return value.to<ScanScalar>();
}

template <i64 Step>
    requires(Step > 0 && Step <= UINT32_MAX)
constexpr void advance_scan(ScanCursor& cursor) {
    if (!cursor.try_set((cursor + range_constant<Step>()).value()))
        RUT_TRAP("HTTP scan cursor exceeds its range");
}

constexpr void advance_scan(ScanCursor& cursor, ScanStride stride) {
    if (!cursor.try_set((cursor + stride).value()))
        RUT_TRAP("HTTP scan vector cursor exceeds its range");
}

[[nodiscard]] constexpr ScanStride scan_stride(u64 value) {
    ScanStride stride;
    if (!stride.try_set(value)) RUT_TRAP("HTTP vector stride exceeds its range");
    return stride;
}

template <i64 Width, typename T>
[[nodiscard]] constexpr auto scan_lane(T value) {
    range_int<0, Width> lane;
    if (!lane.try_set(value)) RUT_TRAP("HTTP scan lane exceeds its vector width");
    return lane;
}

template <i64 Width>
    requires(Width > 0 && Width <= 64)
[[nodiscard]] constexpr auto first_scan_lane(u64 mask) {
    if (mask == 0) RUT_TRAP("HTTP scan requires a nonempty lane mask");
    return scan_lane<Width>(__builtin_ctzll(mask));
}

template <i64 Width, typename T>
    requires(Width > 0 && Width <= 64)
[[nodiscard]] constexpr auto scan_mask(T value) {
    const u64 bits = value;  // Extract the intrinsic's low bits, including a signed high lane.
    if constexpr (Width == 64)
        return bits;
    else if constexpr (Width <= 32)
        return bounded_remainder<(u64{1} << Width)>(bits).template to<ScanScalar>();
    else
        return bounded_remainder<(u64{1} << Width)>(bits).to_u64();
}

template <i64 Begin, __int128_t End>
    requires(Begin >= 0 && End <= 64)
[[nodiscard]] constexpr u64 scan_prefix_mask(range_int<Begin, End> lane) {
    return (ModularBits<u64>{1}.shift_left(lane) - ModularBits<u64>{1}).bits();
}

template <i64 Width>
[[nodiscard]] constexpr auto scan_lanes(i64 count = Width) {
    checked_index_range<Width> lanes;
    if (!decltype(lanes)::try_make(count, &lanes)) RUT_TRAP("HTTP scan window exceeds its range");
    return lanes;
}

}  // namespace rut::simd
