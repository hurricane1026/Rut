#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/pool_handle.h"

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
    u8* in_use_map = nullptr;    // 1 byte per slot: 0=free, 1=allocated
    u32* generations = nullptr;  // non-wrapping per-slot generation counter
    u32 free_top = 0;
    u32 quarantined_count = 0;
    u64 objects_size = 0;
    u64 stack_size = 0;
    u64 map_size = 0;
    u64 gen_size = 0;

    core::Expected<void, Error> init() {
        free_top = Cap;
        quarantined_count = 0;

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

        gen_size = kSlots.to_u64() * sizeof(u32);
        void* gen_mem =
            mmap(nullptr, gen_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (gen_mem == MAP_FAILED) {
            auto err = Error::from_errno(Error::Source::SlabPool);
            munmap(in_use_map, map_size);
            in_use_map = nullptr;
            munmap(free_stack, stack_size);
            free_stack = nullptr;
            munmap(objects, objects_size);
            objects = nullptr;
            free_top = 0;
            return core::make_unexpected(err);
        }
        generations = static_cast<u32*>(gen_mem);  // mmap zeroes = never allocated

        for (u32 i = 0; i < Cap; i++) free_stack[i] = i;
        return {};
    }

    T* alloc() {
        u32 idx = 0;
        return alloc_with_id(idx);
    }

    T* alloc_with_id(u32& out_idx) {
        PoolHandle<T> handle = alloc_handle();
        if (!handle.valid()) {
            out_idx = 0;
            return nullptr;
        }
        out_idx = handle.index;
        return &objects[handle.index];
    }

    [[nodiscard]] PoolHandle<T> alloc_handle() {
        while (free_top != 0) {
            const u32 idx = free_stack[--free_top];
            u32 gen = 0;
            if (!generations || !advance_pool_generation(generations[idx], &gen)) {
                // Exhausted slot is permanently quarantined: never re-push.
                ++quarantined_count;
                continue;
            }
            if (in_use_map) in_use_map[idx] = 1;
            return PoolHandle<T>{idx, gen};
        }
        return PoolHandle<T>::invalid();
    }

    [[nodiscard]] SlabLease<T, SlabPool> alloc_lease() {
        const PoolHandle<T> handle = alloc_handle();
        if (!handle.valid()) return SlabLease<T, SlabPool>{PoolHandle<T>::invalid(), nullptr};
        return SlabLease<T, SlabPool>{handle, &objects[handle.index]};
    }

    [[nodiscard]] bool is_live(PoolHandle<T> handle) const {
        return handle.valid() && handle.index < Cap && objects != nullptr &&
               in_use_map != nullptr && generations != nullptr && in_use_map[handle.index] != 0 &&
               generations[handle.index] == handle.gen;
    }

    [[nodiscard]] T* resolve(PoolHandle<T> handle) {
        return is_live(handle) ? &objects[handle.index] : nullptr;
    }

    [[nodiscard]] const T* resolve(PoolHandle<T> handle) const {
        return is_live(handle) ? &objects[handle.index] : nullptr;
    }

    template <typename Fn>
    bool with(PoolHandle<T> handle, Fn&& fn) {
        T* obj = resolve(handle);
        if (obj == nullptr) return false;
        fn(*obj);
        return true;
    }

    [[nodiscard]] PoolHandle<T> handle_of(const T* obj) const {
        const u32 idx = index_of(obj);
        if (idx == kInvalidIndex || in_use_map == nullptr || generations == nullptr ||
            in_use_map[idx] == 0)
            return PoolHandle<T>::invalid();
        return PoolHandle<T>{idx, generations[idx]};
    }

    void free(PoolHandle<T> handle) {
        if (!is_live(handle)) return;
        free(handle.index);
    }

    void free(u32 idx) {
        if (idx >= Cap || free_top >= Cap || !free_stack) return;
        if (in_use_map && !in_use_map[idx]) return;  // double-free
        if (in_use_map) in_use_map[idx] = 0;
        // Quarantine slots that have issued their final representable generation
        // so no future allocation can ever reuse a previously issued handle.
        if (generations && pool_generation_exhausted(generations[idx])) {
            ++quarantined_count;
            return;
        }
        free_stack[free_top++] = idx;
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
    u32 quarantined() const { return quarantined_count; }
    [[nodiscard]] u32 in_use() const {
        constexpr auto capacity = range_int<Cap, __int128_t{Cap} + 1>{};
        u32 used;
        if (!(capacity - range_int{free_top} - range_int{quarantined_count}).to(&used))
            RUT_TRAP("SlabPool free+quarantined count exceeds capacity");
        return used;
    }

    void destroy() {
        if (generations) {
            munmap(generations, gen_size);
            generations = nullptr;
        }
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
        quarantined_count = 0;
    }
};

}  // namespace rut
