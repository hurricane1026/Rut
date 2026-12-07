#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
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
    MmapArena arena_{};
    T** chunks_ = nullptr;
    u32* address_order_ = nullptr;
    u32 chunk_count_ = 0;
    u32 directory_capacity_ = 0;
    bool failed_ = false;

    void copy_from(const NodePool& other) {
        for (u32 i = 0; i < other.len; ++i) {
            if (!push(other[i])) break;
        }
        failed_ |= !other.ok();
    }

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
        if (failed_) return false;
        if (len == 0xffffffffu) {
            failed_ = true;
            return false;
        }
        if (len / kChunkSize == chunk_count_) {
            if (!arena_.current && !arena_.init(4096)) {
                failed_ = true;
                return false;
            }
            if (chunk_count_ == directory_capacity_) {
                const u32 next = directory_capacity_ == 0 ? 8 : directory_capacity_ * 2;
                auto** directory = arena_.template alloc_array<T*>(next);
                auto* order = arena_.template alloc_array<u32>(next);
                if (!directory || !order) {
                    failed_ = true;
                    return false;
                }
                for (u32 i = 0; i < chunk_count_; ++i) {
                    directory[i] = chunks_[i];
                    order[i] = address_order_[i];
                }
                chunks_ = directory;
                address_order_ = order;
                directory_capacity_ = next;
            }
            auto* chunk = arena_.template alloc_array<T>(kChunkSize);
            if (!chunk) {
                failed_ = true;
                return false;
            }
            chunks_[chunk_count_] = chunk;
            i64 low = 0, high = chunk_count_;
            const auto address = reinterpret_cast<uintptr_t>(chunk);
            while (low < high) {
                const i64 middle = low + (high - low) / 2;
                if (reinterpret_cast<uintptr_t>(chunks_[address_order_[middle]]) < address)
                    low = middle + 1;
                else
                    high = middle;
            }
            range_int<0, __int128_t{1} << 32> remaining{};
            if (!remaining.try_set(range_int{chunk_count_}.value() - low)) {
                failed_ = true;
                return false;
            }
            __builtin_memmove(address_order_ + low + 1,
                              address_order_ + low,
                              remaining.template scaled_by<sizeof(*address_order_)>().to_u64());
            address_order_[low] = chunk_count_++;
        }
        (*this)[len++] = value;
        return true;
    }

    // Return a stable, default-initialized slot without placing a large T on
    // the caller's stack. Arena::alloc_array value-initializes the chunk, so
    // resetting the slot preserves T's sentinel defaults without memset.
    [[nodiscard]] T* emplace() {
        if (failed_) return nullptr;
        if (len == 0xffffffffu) {
            failed_ = true;
            return nullptr;
        }
        if (len / kChunkSize == chunk_count_) {
            if (!arena_.current && !arena_.init(4096)) {
                failed_ = true;
                return nullptr;
            }
            if (chunk_count_ == directory_capacity_) {
                const i64 next = directory_capacity_ == 0
                                     ? 8
                                     : range_int{directory_capacity_}.scaled_by<2>().to<i64>();
                auto** directory = arena_.template alloc_array<T*>(next);
                auto* order = arena_.template alloc_array<decltype(*address_order_ + 0)>(next);
                if (!directory || !order) {
                    failed_ = true;
                    return nullptr;
                }
                for (i64 i = 0; i < chunk_count_; ++i) {
                    directory[i] = chunks_[i];
                    order[i] = address_order_[i];
                }
                chunks_ = directory;
                address_order_ = order;
                if (!range_int{next}.to(&directory_capacity_)) {
                    failed_ = true;
                    return nullptr;
                }
            }
            auto* chunk = arena_.template alloc_array<T>(kChunkSize);
            if (!chunk) {
                failed_ = true;
                return nullptr;
            }
            chunks_[chunk_count_] = chunk;
            i64 low = 0, high = chunk_count_;
            const auto address = reinterpret_cast<uintptr_t>(chunk);
            while (low < high) {
                const i64 middle = low + (high - low) / 2;
                if (reinterpret_cast<uintptr_t>(chunks_[address_order_[middle]]) < address)
                    low = middle + 1;
                else
                    high = middle;
            }
            range_int<0, __int128_t{1} << 32> remaining{};
            if (!remaining.try_set(range_int{chunk_count_}.value() - low)) {
                failed_ = true;
                return nullptr;
            }
            __builtin_memmove(address_order_ + low + 1,
                              address_order_ + low,
                              remaining.template scaled_by<sizeof(*address_order_)>().to_u64());
            address_order_[low] = chunk_count_++;
        }
        T* slot = &(*this)[len++];
        ::new (slot) T{};
        return slot;
    }

    [[nodiscard]] T& operator[](i64 i) { return chunks_[i / kChunkSize][i % kChunkSize]; }
    [[nodiscard]] const T& operator[](i64 i) const {
        return chunks_[i / kChunkSize][i % kChunkSize];
    }

    // Integer address comparisons also handle pointers belonging to another pool
    // without undefined ordering/subtraction between unrelated C++ arrays.
    [[nodiscard]] u32 index_of(const T* ptr) const {
        const auto address = reinterpret_cast<uintptr_t>(ptr);
        // Allocation order is unrelated to virtual-address order. Keep a
        // separate sorted index so large IR copies rebase in logarithmic time.
        u32 low = 0, high = chunk_count_;
        while (low < high) {
            const u32 middle = low + (high - low) / 2;
            if (reinterpret_cast<uintptr_t>(chunks_[address_order_[middle]]) <= address)
                low = middle + 1;
            else
                high = middle;
        }
        if (low == 0) return 0xffffffffu;
        const u32 i = address_order_[low - 1];
        const auto begin = reinterpret_cast<uintptr_t>(chunks_[i]);
        decltype(len) chunk_start = 0;
        if (mul_overflow(i, kChunkSize, &chunk_start) || chunk_start > len) return 0xffffffffu;
        const auto offset = address - begin;
        range_int<0, kChunkSize> entry;
        if (offset % sizeof(T) != 0 || !entry.try_set(offset / sizeof(T)) ||
            entry.value() >= len - chunk_start)
            return 0xffffffffu;
        return chunk_start + entry.template to<decltype(chunk_start + 0)>();
    }
};

}  // namespace rut
