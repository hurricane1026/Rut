#pragma once
#include "rut/runtime/arena.h"
#include "rut/runtime/slice_pool.h"

namespace rut {
// Immutable owned append for bounded protocol buffers. No text conversion,
// source mutation or retained source pointer; failures publish no result.
inline const char* concat_bytes(SliceArena* arena, Str left, Str right, i32 limit) {
    range_int<1, 8193> bounded_limit;
    if (!bounded_limit.try_set(limit)) return nullptr;
    range_int<0, 8193> left_length, right_length;
    if (!left_length.try_set(left.len.value()) || !right_length.try_set(right.len.value()) ||
        left_length.value() > bounded_limit.value() ||
        right_length.value() > (bounded_limit - left_length).value() ||
        (!left.ptr && left_length.value()) || (!right.ptr && right_length.value()))
        return nullptr;
    const auto total = left_length + right_length;
    range_int<0, 8193> total_length;
    if (!total_length.try_set(total.value())) return nullptr;
    range_int<0, 8192> right_start;
    if (right_length.value() && !right_start.try_set(left_length.value())) return nullptr;
    range_int<1, 8193> allocation;
    if (total_length.value() == 0)
        allocation = range_constant<1>();
    else if (!allocation.try_set(total_length.value()))
        return nullptr;
    const auto budget = range_constant<262144>() - allocation;
    if (!arena || !arena->backend.pool || arena->space_used() > budget.to_u64() ||
        (!arena->current && !arena->init(arena->backend.pool)))
        return nullptr;
    auto* result = static_cast<char*>(arena->alloc(allocation));
    if (!result) return nullptr;
    if (left_length.value()) __builtin_memcpy(result, left.ptr, left_length.to_u64());
    if (right_length.value())
        __builtin_memcpy(result + right_start.index(), right.ptr, right_length.to_u64());
    return result;
}
}  // namespace rut
