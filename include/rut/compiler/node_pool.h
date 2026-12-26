#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/arena.h"

namespace rut {

// Compiler-owned, append-only storage. Arena chunks keep node addresses stable
// as the directory grows; no request-path allocations or C++ library containers.
// Copies own their nodes; the IR owner rebases internal pointers via index_of().
// A failed copy is explicitly invalid and must be rejected before lowering.
template <typename T, i64 ChunkSize = 16>
class NodePool {
    static_assert(ChunkSize > 0);
#if defined(__clang__)
    static_assert(__is_trivially_destructible(T));
#else
    static_assert(__has_trivial_destructor(T));
#endif
    static constexpr i64 kChunkSize = ChunkSize;
    // The logical count is independent of the power-of-two directory capacity.
    static constexpr i64 kMaxChunks = (range_constant<UINT32_MAX>().value() - 1) / kChunkSize + 1;
    MmapArena arena_{};
    T** chunks_ = nullptr;
    u32* address_order_ = nullptr;
    u32 chunk_count_ = 0;
    u32 directory_capacity_ = 0;
    bool failed_ = false;

    using Count = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using Index = range_int<0, UINT32_MAX>;
    using ChunkCount = range_int<0, kMaxChunks + 1>;
    using ChunkSlot = range_int<0, kMaxChunks>;

public:
    u32 len = 0;

    NodePool() = default;
    NodePool(const NodePool& other) { copy_from(other); }
    NodePool& operator=(const NodePool& other) {
        if (this == &other) return *this;
        arena_.destroy();
        chunks_ = nullptr;
        address_order_ = nullptr;
        chunk_count_ = 0;
        directory_capacity_ = 0;
        failed_ = false;
        len = 0;
        copy_from(other);
        return *this;
    }
    ~NodePool() { arena_.destroy(); }

    [[nodiscard]] bool ok() const { return !failed_; }
    [[nodiscard]] bool empty() const { return len == 0; }

    bool push(const T& value) {
        T* slot = append_slot();
        if (slot == nullptr) return false;
        *slot = value;
        return true;
    }

    // Return a stable, default-initialized slot without placing a large T on
    // the caller's stack. Arena::alloc_array value-initializes the chunk, so
    // resetting the slot preserves T's sentinel defaults without memset.
    [[nodiscard]] T* emplace() {
        T* slot = append_slot();
        if (slot == nullptr) return nullptr;
        ::new (slot) T{};
        return slot;
    }

    // Call only after a successful append or a nonempty check.
    [[nodiscard]] decltype(len) last_index() const {
        range_int<1, __int128_t{UINT32_MAX} + 1> count;
        if (!count.try_set(len)) RUT_TRAP("Invalid NodePool length for last element");
        return (count - range_constant<1>()).template to<decltype(len)>();
    }
    [[nodiscard]] T& back() { return (*this)[last_index()]; }
    [[nodiscard]] const T& back() const { return (*this)[last_index()]; }

    [[nodiscard]] T& operator[](i64 i) {
        return chunks_[divide_const<kChunkSize>(i)][remainder_const<kChunkSize>(i)];
    }
    [[nodiscard]] const T& operator[](i64 i) const {
        return chunks_[divide_const<kChunkSize>(i)][remainder_const<kChunkSize>(i)];
    }

    // Integer address comparisons also handle pointers belonging to another pool
    // without undefined ordering/subtraction between unrelated C++ arrays.
    [[nodiscard]] decltype(len) index_of(const T* ptr) const {
        const auto address = reinterpret_cast<uintptr_t>(ptr);
        // Allocation order is unrelated to virtual-address order. Keep a
        // separate sorted index so large IR copies rebase in logarithmic time.
        ChunkCount chunks;
        if (!chunks.try_set(chunk_count_) || chunks == 0 || chunks > directory_capacity_)
            return UINT32_MAX;
        const ChunkSlot last = chunks.max(range_constant<1>()) - range_constant<1>();
        ChunkCount low;
        auto high = chunks;
        while (low < high.value()) {
            const ChunkSlot middle =
                (low + (high - low).max(range_constant<0>()).template divided_by<2>())
                    .min(range_constant<kMaxChunks - 1>());
            ChunkSlot ordered;
            if (!ordered.try_set_at_most(range_int{address_order_[middle.index()]}, last))
                return UINT32_MAX;
            if (reinterpret_cast<uintptr_t>(chunks_[ordered.index()]) <= address) {
                low = middle + range_constant<1>();
            } else {
                high = middle;
            }
        }
        if (low == 0) return UINT32_MAX;
        const ChunkSlot previous = low.max(range_constant<1>()) - range_constant<1>();
        ChunkSlot i;
        if (!i.try_set_at_most(range_int{address_order_[previous.index()]}, last))
            return UINT32_MAX;
        const auto begin = reinterpret_cast<uintptr_t>(chunks_[i.index()]);
        decltype(len) chunk_start = 0;
        if (mul_overflow(i.value(), kChunkSize, &chunk_start) || chunk_start > len)
            return UINT32_MAX;
        uintptr_t offset;
        if (sub_overflow(address, begin, &offset)) return UINT32_MAX;
        Count entry;
        if (remainder_const<sizeof(T)>(offset) != 0 ||
            !entry.try_set(divide_const<sizeof(T)>(offset)) || entry >= kChunkSize ||
            entry >= (range_int{len} - range_int{chunk_start}).value())
            return UINT32_MAX;
        Count result;
        if (!result.try_set_at_most(range_int{chunk_start} + entry, range_int{len}))
            return UINT32_MAX;
        return result.template to<decltype(len)>();
    }

private:
    void copy_from(const NodePool& other) {
        const auto limit = range_int{other.len};
        const auto last = limit.max(range_constant<1>()) - range_constant<1>();
        for (Count i; i < limit.value();) {
            const Index index = i.min(last);
            if (!push(other[index.index()])) break;
            i = index + range_constant<1>();
        }
        failed_ |= !other.ok();
    }

    [[nodiscard]] T* append_slot() {
        if (failed_) return nullptr;
        Index position;
        if (!position.try_set(len)) {
            failed_ = true;
            return nullptr;
        }
        ChunkCount chunks;
        const ChunkSlot chunk_index = position.template divided_by<kChunkSize>();
        if (!chunks.try_set(chunk_count_) || chunk_index > chunks.value() ||
            chunks > directory_capacity_) {
            failed_ = true;
            return nullptr;
        }
        if (chunk_index == chunks.value()) {
            const ChunkSlot last = chunks.max(range_constant<1>()) - range_constant<1>();
            if (!arena_.current && !arena_.init(4096)) {
                failed_ = true;
                return nullptr;
            }
            if (chunk_count_ == directory_capacity_) {
                Count next = range_constant<8>();
                if (directory_capacity_ != 0 &&
                    !next.try_set(range_int{directory_capacity_}.template scaled_by<2>().value())) {
                    failed_ = true;
                    return nullptr;
                }
                auto** directory = arena_.template alloc_array<T*>(next);
                auto* order = arena_.template alloc_array<decltype(chunk_count_)>(next);
                if (!directory || !order) {
                    failed_ = true;
                    return nullptr;
                }
                for (ChunkCount i; i < chunks.value();) {
                    const ChunkSlot index = i.min(last);
                    directory[index.index()] = chunks_[index.index()];
                    order[index.index()] = address_order_[index.index()];
                    i = index + range_constant<1>();
                }
                chunks_ = directory;
                address_order_ = order;
                directory_capacity_ = next.template to<decltype(directory_capacity_)>();
            }
            auto* chunk = arena_.template alloc_array<T>(kChunkSize);
            if (!chunk) {
                failed_ = true;
                return nullptr;
            }
            chunks_[chunk_index.index()] = chunk;
            ChunkCount low;
            auto high = chunks;
            const auto address = reinterpret_cast<uintptr_t>(chunk);
            while (low < high.value()) {
                const ChunkSlot middle =
                    (low + (high - low).max(range_constant<0>()).template divided_by<2>())
                        .min(range_constant<kMaxChunks - 1>());
                ChunkSlot ordered;
                if (!ordered.try_set_at_most(range_int{address_order_[middle.index()]}, last)) {
                    failed_ = true;
                    return nullptr;
                }
                if (reinterpret_cast<uintptr_t>(chunks_[ordered.index()]) < address) {
                    low = middle + range_constant<1>();
                } else {
                    high = middle;
                }
            }
            ChunkSlot insertion;
            if (!insertion.try_set_at_most(low, chunk_index)) {
                failed_ = true;
                return nullptr;
            }
            const ChunkCount remaining = (chunks - insertion).max(range_constant<0>());
            if (remaining != 0) {
                ChunkSlot destination;
                if (!destination.try_set_at_most(insertion + range_constant<1>(), chunk_index)) {
                    failed_ = true;
                    return nullptr;
                }
                __builtin_memmove(address_order_ + destination.index(),
                                  address_order_ + insertion.index(),
                                  remaining.template scaled_by<sizeof(*address_order_)>().to_u64());
            }
            address_order_[insertion.index()] = chunk_index.template to<decltype(chunk_count_)>();
            chunk_count_ =
                (chunk_index + range_constant<1>()).template to<decltype(chunk_count_)>();
        }
        const auto entry = bounded_remainder<kChunkSize>(position.to_u64());
        T* slot = &chunks_[chunk_index.index()][entry.index()];
        len = (position + range_constant<1>()).template to<decltype(len)>();
        return slot;
    }
};

}  // namespace rut
