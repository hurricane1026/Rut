#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"

#include <sys/mman.h>

namespace rut {

// SlabPool<T, Cap> — fixed-size object pool, O(1) alloc/free.
// Double-free detected via per-slot in_use tracking.

template <typename T, u32 Cap>
struct SlabPool {
    // T must be trivially constructible (mmap zeroes) and destructible (no dtors called).
    // GCC uses __has_trivial_constructor/__has_trivial_destructor;
    // Clang uses __is_trivially_constructible/__is_trivially_destructible.
#if defined(__clang__)
    static_assert(__is_trivially_constructible(T),
                  "SlabPool<T>: T must be trivially constructible");
    static_assert(__is_trivially_destructible(T), "SlabPool<T>: T must be trivially destructible");
#elif defined(__GNUC__)
    static_assert(__has_trivial_constructor(T), "SlabPool<T>: T must be trivially constructible");
    static_assert(__has_trivial_destructor(T), "SlabPool<T>: T must be trivially destructible");
#endif

    T* objects = nullptr;
    u32* free_stack = nullptr;
    u8* in_use_map = nullptr;  // 1 byte per slot: 0=free, 1=allocated
    u32 free_top = 0;
    u64 objects_size = 0;
    u64 stack_size = 0;
    u64 map_size = 0;

    core::Expected<void, Error> init() {
        free_top = Cap;

        constexpr auto kSlots = range_int<Cap, __int128_t{Cap} + 1>{};
        static_assert(Cap == 0 || sizeof(T) <= SIZE_MAX / Cap);
        static_assert(Cap == 0 || sizeof(u32) <= SIZE_MAX / Cap);
        objects_size = kSlots.to_u64() * sizeof(T);
        void* obj_mem =
            mmap(nullptr, objects_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (obj_mem == MAP_FAILED) {
            free_top = 0;
            return core::make_unexpected(Error::from_errno(Error::Source::SlabPool));
        }
        objects = static_cast<T*>(obj_mem);

        stack_size = kSlots.to_u64() * sizeof(u32);
        void* stk_mem =
            mmap(nullptr, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stk_mem == MAP_FAILED) {
            munmap(objects, objects_size);
            objects = nullptr;
            free_top = 0;
            return core::make_unexpected(Error::from_errno(Error::Source::SlabPool));
        }
        free_stack = static_cast<u32*>(stk_mem);

        map_size = kSlots.to_u64();
        void* map_mem =
            mmap(nullptr, map_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map_mem == MAP_FAILED) {
            auto err = Error::from_errno(Error::Source::SlabPool);
            munmap(free_stack, stack_size);
            free_stack = nullptr;
            munmap(objects, objects_size);
            objects = nullptr;
            free_top = 0;
            return core::make_unexpected(err);
        }
        in_use_map = static_cast<u8*>(map_mem);  // mmap zeroes = all free

        constexpr i64 kCapacity = Cap;
        for (i64 i = 0; i < kCapacity; i++) {
            range_int<0, 0x100000000LL> slot;
            if (!slot.try_set(i)) RUT_TRAP("SlabPool index exceeds its capacity");
            free_stack[slot.index()] = slot.template to<decltype(free_top)>();
        }
        return {};
    }

    T* alloc() {
        if (free_top == 0) return nullptr;
        const auto remaining = checked_free_count().max(range_constant<1>()) - range_constant<1>();
        free_top = remaining.template to<decltype(free_top)>();
        const auto idx = range_int{free_stack[remaining.index()]};
        if (in_use_map) in_use_map[idx.index()] = 1;
        return &objects[idx.index()];
    }

    T* alloc_with_id(u32& out_idx) {
        if (free_top == 0) {
            out_idx = 0;
            return nullptr;
        }
        const auto remaining = checked_free_count().max(range_constant<1>()) - range_constant<1>();
        free_top = remaining.template to<decltype(free_top)>();
        out_idx = free_stack[remaining.index()];
        if (in_use_map) in_use_map[out_idx] = 1;
        return &objects[out_idx];
    }

    void free(u32 idx) {
        if (idx >= Cap || free_top >= Cap || !free_stack) return;
        if (in_use_map && !in_use_map[idx]) return;  // double-free
        if (in_use_map) in_use_map[idx] = 0;
        const auto position = checked_free_count();
        FreeCount next;
        if (!next.try_set((position + range_constant<1>()).value()))
            RUT_TRAP("SlabPool free count exceeds capacity");
        free_stack[position.index()] = idx;
        free_top = next.template to<decltype(free_top)>();
    }

    void free(T* obj) { free(index_of(obj)); }

    T& operator[](u32 idx) { return objects[idx]; }
    const T& operator[](u32 idx) const { return objects[idx]; }

    static constexpr u32 kInvalidIndex = UINT32_MAX;
    [[nodiscard]] u32 index_of(const T* obj) const {
        if (obj == nullptr || objects == nullptr) return kInvalidIndex;
        uintptr_t offset;
        if (sub_overflow(
                reinterpret_cast<uintptr_t>(obj), reinterpret_cast<uintptr_t>(objects), &offset) ||
            offset >= objects_size || offset % sizeof(T) != 0)
            return kInvalidIndex;
        range_int<0, __int128_t{Cap} + 1> index;
        if (!index.try_set(offset / sizeof(T))) return kInvalidIndex;
        return index.template to<u32>();
    }

    u32 capacity() const { return Cap; }
    u32 available() const { return free_top; }
    [[nodiscard]] u32 in_use() const {
        constexpr auto capacity = range_int<Cap, __int128_t{Cap} + 1>{};
        return (capacity - checked_free_count()).template to<decltype(free_top)>();
    }

    void destroy() {
        if (in_use_map) {
            munmap(in_use_map, map_size);
            in_use_map = nullptr;
        }
        if (free_stack) {
            munmap(free_stack, stack_size);
            free_stack = nullptr;
        }
        if (objects) {
            munmap(objects, objects_size);
            objects = nullptr;
        }
        free_top = 0;
    }

private:
    using FreeCount = range_int<0, __int128_t{Cap} + 1>;

    [[nodiscard]] FreeCount checked_free_count() const {
        FreeCount count;
        if (!count.try_set(free_top)) RUT_TRAP("SlabPool free count exceeds capacity");
        return count;
    }
};

}  // namespace rut
