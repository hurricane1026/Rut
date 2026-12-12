#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

namespace detail {

struct ForwardTargetHexTable {
    u8 values[256]{};

    constexpr ForwardTargetHexTable() {
        for (i64 value = '0'; value <= '9'; value++) values[value] = 1;
        for (i64 value = 'a'; value <= 'f'; value++) values[value] = 1;
        for (i64 value = 'A'; value <= 'F'; value++) values[value] = 1;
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
    constexpr auto kOne = range_constant<1>();
    for (range_int<0, kMaxForwardTargetBytes + 1> i; i < length.value();
         i = i.min(length - kOne) + kOne) {
        const u8 kValue = byte_value(target.ptr[i.index()]);
        if (kValue <= 0x20 || kValue == 0x7f || kValue == '#') return false;
        if (kValue == '%') {
            const auto kRemaining = length - i;
            if (kRemaining < 3 ||
                !detail::kForwardTargetHexTable.contains(target.ptr[(i + kOne).index()]) ||
                !detail::kForwardTargetHexTable.contains(
                    target.ptr[(i + range_constant<2>()).index()]))
                return false;
            if (!i.try_set_at_most(i + range_constant<2>(), length - kOne)) return false;
        }
    }
    return true;
}
}  // namespace rut
