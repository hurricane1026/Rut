#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
// A literal raw query key must fit within one request-target component.
// Percent spelling, plus signs, non-ASCII bytes and case are not normalized.
inline bool http_query_name_valid(Str name) {
    if (!name.ptr || name.len.value() <= 0) return false;
    range_int<0, INT64_MAX> index;
    while (index < name.len.value()) {
        const auto kByte = byte_value(name.ptr[index.index()]);
        if (kByte <= 0x20 || kByte == 0x7f || kByte == '&' || kByte == '=' || kByte == '#')
            return false;
        const auto next_index = index + range_constant<1>();
        if (next_index.value() == name.len.value()) break;
        if (!index.try_set(next_index.value())) return false;
    }
    return true;
}
}  // namespace rut
