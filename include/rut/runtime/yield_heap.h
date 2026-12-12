#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/connection_capacity.h"

namespace rut::yield_heap {

struct Entry {
    u64 deadline_ns;
    u32 handler_gen;
    u32 conn_id;
};

// Callers own a heap bounded by their validated connection capacity plus 256.
using Count = range_int<0, __int128_t{kMaxConnectionCapacity} + 257>;

[[nodiscard]] constexpr Count checked_count(i64 size) {
    Count count;
    if (!count.try_set(size)) RUT_TRAP("yield heap count exceeds capacity");
    return count;
}

[[nodiscard]] constexpr Count advance_count(Count current, Count limit) {
    Count next;
    if (!next.try_set_at_most(current + range_constant<1>(), limit))
        RUT_TRAP("yield heap count exceeds endpoint");
    return next;
}

constexpr void sift_down(Entry* entries, i64 size, i64 i) {
    const auto limit = checked_count(size);
    auto current = checked_count(i);
    while (true) {
        const auto left = current.scaled_by<2>() + range_constant<1>();
        const auto right = left + range_constant<1>();
        auto smallest = current;
        Count child;
        if (child.try_set(left.value()) && child < limit.value() &&
            entries[child.index()].deadline_ns < entries[smallest.index()].deadline_ns)
            smallest = child;
        if (child.try_set(right.value()) && child < limit.value() &&
            entries[child.index()].deadline_ns < entries[smallest.index()].deadline_ns)
            smallest = child;
        if (smallest == current.value()) break;
        const Entry saved = entries[smallest.index()];
        entries[smallest.index()] = entries[current.index()];
        entries[current.index()] = saved;
        current = smallest;
    }
}

// Remove every entry with this conn_id in O(n). Compact before rebuilding
// the heap: sifting during the scan can move another matching tail entry
// into an already-scanned prefix and leave a stale timer behind.
[[nodiscard]] constexpr i64 remove_by_conn(Entry* entries, i64* size, i64 conn_id) {
    const auto limit = checked_count(*size);
    Count kept;
    Count removed;
    for (Count i; i < limit.value(); i = advance_count(i, limit)) {
        if (range_int{entries[i.index()].conn_id} != conn_id) {
            entries[kept.index()] = entries[i.index()];
            kept = advance_count(kept, limit);
        } else {
            removed = advance_count(removed, limit);
        }
    }
    *size = kept.value();
    if (removed > 0) {
        Count remaining = kept.divided_by<2>();
        while (remaining > 0) {
            const auto index = remaining.max(range_constant<1>()) - range_constant<1>();
            sift_down(entries, kept.value(), index.value());
            remaining = index;
        }
    }
    return removed.value();
}

}  // namespace rut::yield_heap
