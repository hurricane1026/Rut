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
    const i64 kLength = range_int{target.len.value()}.to<i64>();
    for (i64 i = 0; i < kLength; i++) {
        const u8 kValue = static_cast<u8>(target.ptr[i]);
        if (kValue <= 0x20 || kValue == 0x7f || kValue == '#') return false;
        if (kValue == '%') {
            const i64 kRemaining = kLength - i;
            if (kRemaining < 3 || !detail::kForwardTargetHexTable.contains(target.ptr[i + 1]) ||
                !detail::kForwardTargetHexTable.contains(target.ptr[i + 2]))
                return false;
            i += 2;
        }
    }
    return true;
}
}  // namespace rut
