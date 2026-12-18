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
using Index = range_int<0, __int128_t{kMaxConnectionCapacity} + 256>;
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
    const auto start = checked_count(i);
    const auto first_leaf = limit.divided_by<2>();
    if (start >= first_leaf.value()) return;
    Index current;
    if (!current.try_set(start.value())) RUT_TRAP("yield heap start is not a readable index");
    while (current < first_leaf.value()) {
        Index child;
        if (!child.try_set((current.scaled_by<2>() + range_constant<1>()).value()))
            RUT_TRAP("yield heap child is not a readable index");
        auto smallest = current;
        if (entries[child.index()].deadline_ns < entries[current.index()].deadline_ns)
            smallest = child;
        const auto right = child + range_constant<1>();
        if (right < limit.value() && child.try_set(right.value()) &&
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
    if (limit == 0) return 0;
    const auto* end = entries + limit.index();
    // The destination advances only when the source keeps an entry, so it
    // cannot overtake the source or reach end before a write.
    auto* destination = entries;
    for (const auto* source = entries; source != end; ++source) {
        if (range_int{source->conn_id} == conn_id) continue;
        *destination = *source;
        ++destination;
    }
    const auto kept = checked_count(destination - entries);
    const auto removed = checked_count((limit - kept).value());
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
