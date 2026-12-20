#include "rut/runtime/yield_heap.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut::yield_heap {
namespace {

// Each prefix is a min-heap. Siblings are deliberately unordered and two
// deadlines tie, so checking deadlines alone cannot prove survivor identity.
consteval bool removal_preserves_timers() {
    constexpr u64 kDue[] = {1, 4, 2, 9, 4, 3, 8};
    constexpr u32 kCount = sizeof(kDue) / sizeof(kDue[0]);
    for (range_int<0, __int128_t{kCount} + 2> count; count <= kCount; ++count) {
        for (range_int<0, __int128_t{1ULL << kCount} + 1> mask; mask < (1u << count.to_u64());
             ++mask) {
            Entry entries[kCount]{};
            u32 expected_survivors = 0;
            for (range_int<0, __int128_t{kCount} + 1> i; i < count.value(); ++i) {
                range_int<0, kCount> slot;
                if (!slot.try_set(i.value())) return false;
                const bool kCancel = (mask.to_u64() & (1u << i.to_u64())) != 0;
                slot.at(entries) = {
                    slot.at(kDue),
                    i.to<decltype(Entry::handler_gen)>(),
                    kCancel ? 0u
                            : (range_constant<1>() + bounded_remainder<2>(i.to_u64())).to<u8>()};
                if (!kCancel) expected_survivors |= 1u << i.to_u64();
            }
            i64 size = count.value();
            const i64 kRemoved = remove_by_conn(entries, &size, 0);
            range_int<0, __int128_t{kCount} + 1> retained;
            if (!retained.try_set(size) || retained > count.value() ||
                kRemoved != (count - retained).value())
                return false;
            for (range_int<0, __int128_t{kCount} + 1> i; i < retained.value(); ++i) {
                range_int<0, kCount> slot;
                if (!slot.try_set(i.value())) return false;
                const auto& entry = slot.at(entries);
                range_int<0, kCount> generation;
                if (!generation.try_set(entry.handler_gen) || generation >= count.value() ||
                    !(expected_survivors & (1u << generation.to_u64())) ||
                    entry.deadline_ns != generation.at(kDue) ||
                    entry.conn_id !=
                        (range_constant<1>() + bounded_remainder<2>(generation.to_u64())).to<u8>())
                    return false;
                expected_survivors &= ~(1u << generation.to_u64());
                range_int<1, kCount> child_index;
                if (child_index.try_set(i.value()) &&
                    (child_index - range_constant<1>()).divided_by<2>().at(entries).deadline_ns >
                        entry.deadline_ns)
                    return false;
            }
            if (expected_survivors != 0) return false;
        }
    }
    return true;
}

static_assert(removal_preserves_timers(),
              "Yield cancellation must preserve surviving timers and heap order");

}  // namespace
}  // namespace rut::yield_heap
