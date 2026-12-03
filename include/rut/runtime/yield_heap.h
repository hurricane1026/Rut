#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut::yield_heap {

struct Entry {
    u64 deadline_ns;
    u32 handler_gen;
    u32 conn_id;
};

// Callers own a heap bounded by their validated connection capacity plus 256;
// every index is below that bound, so child calculations fit in i64.
constexpr void sift_down(Entry* entries, i64 size, i64 i) {
    i64 current = i;
    while (true) {
        const i64 kLeft = current * 2 + 1;
        const i64 kRight = current * 2 + 2;
        i64 smallest = current;
        if (kLeft < size && entries[kLeft].deadline_ns < entries[smallest].deadline_ns)
            smallest = kLeft;
        if (kRight < size && entries[kRight].deadline_ns < entries[smallest].deadline_ns)
            smallest = kRight;
        if (smallest == current) break;
        const Entry kSaved = entries[smallest];
        entries[smallest] = entries[current];
        entries[current] = kSaved;
        current = smallest;
    }
}

// Remove every entry with this conn_id in O(n). Compact before rebuilding
// the heap: sifting during the scan can move another matching tail entry
// into an already-scanned prefix and leave a stale timer behind.
[[nodiscard]] constexpr i64 remove_by_conn(Entry* entries,
                                           i64* size,
                                           decltype(Entry::conn_id) conn_id) {
    i64 kept = 0;
    i64 removed = 0;
    for (i64 i = 0; i < *size; ++i) {
        if (entries[i].conn_id != conn_id)
            entries[kept++] = entries[i];
        else
            ++removed;
    }
    *size = kept;
    if (removed > 0) {
        for (i64 i = kept / 2; i > 0; --i) sift_down(entries, kept, i - 1);
    }
    return removed;
}

}  // namespace rut::yield_heap
