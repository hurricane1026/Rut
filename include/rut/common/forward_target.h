#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"

namespace rut {

namespace detail {

struct ForwardTargetHexTable {
    u8 values[256]{};

    constexpr ForwardTargetHexTable() {
        for (::safecpp::range_int<48, 59> value; value.value() <= '9'; ++value)
            values[value.index()] = 1;
        for (::safecpp::range_int<97, 104> value; value.value() <= 'f'; ++value)
            values[value.index()] = 1;
        for (::safecpp::range_int<65, 72> value; value.value() <= 'F'; ++value)
            values[value.index()] = 1;
    }

    [[nodiscard]] constexpr bool contains(u8 value) const { return values[value] != 0; }
};

inline constexpr ForwardTargetHexTable kForwardTargetHexTable{};

}  // namespace detail

inline constexpr i64 kMaxForwardTargetBytes = 8192;

// Origin-form only. This preserves URI spelling; normalization is separate.
// Validation is shared by recording and dispatch, including direct-RIR callers.
inline bool forward_target_valid(Str target) {
    if (target.ptr == nullptr || target.len.value() <= 0 ||
        target.len.value() > kMaxForwardTargetBytes || target.ptr[0] != '/')
        return false;
    range_int<1, kMaxForwardTargetBytes + 1> length;
    if (!length.try_set(target.len.value())) return false;
    using Count = range_int<0, kMaxForwardTargetBytes + 1>;
    using Index = range_int<0, kMaxForwardTargetBytes>;
    using TripletStart = range_int<0, kMaxForwardTargetBytes - 2>;
    constexpr auto kOne = range_constant<1>();
    Count cursor;
    while (cursor < length.value()) {
        Index index;
        if (!index.try_set(cursor.value())) return false;
        const u8 kValue = byte_value(target.ptr[index.index()]);
        if (kValue <= 0x20 || kValue == 0x7f || kValue == '#') return false;
        if (kValue != '%') {
            cursor = index + kOne;
            continue;
        }

        TripletStart triplet;
        if (length - index < 3 || !triplet.try_set(index.value()) ||
            !detail::kForwardTargetHexTable.contains(
                byte_value(target.ptr[(triplet + kOne).index()])) ||
            !detail::kForwardTargetHexTable.contains(
                byte_value(target.ptr[(triplet + range_constant<2>()).index()])))
            return false;
        cursor = triplet + range_constant<3>();
    }
    return true;
}
}  // namespace rut
