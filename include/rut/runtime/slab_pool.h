#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/mapped_array.h"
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
    u8* in_use_map = nullptr;  // 1 byte per slot: 0=free, 1=allocated
    MappedArray<i64> generations;
    u32 free_top = 0;
    i64 quarantined_count = 0;
    u64 objects_size = 0;
    u64 stack_size = 0;
    u64 map_size = 0;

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

        auto gen_rc = generations.init_lazy(Cap);
        if (!gen_rc) {
            munmap(in_use_map, map_size);
            in_use_map = nullptr;
            munmap(free_stack, stack_size);
            free_stack = nullptr;
            munmap(objects, objects_size);
            objects = nullptr;
            free_top = 0;
            return core::make_unexpected(gen_rc.error());
        }

        if constexpr (Cap > 0) {
            for (SlotIndex slot;;) {
                free_stack[slot.index()] = slot.template to<decltype(free_top)>();
                if (!slot.try_set((slot + range_constant<1>()).value())) break;
            }
        }
        return {};
    }

    T* alloc() {
        const PoolHandle<T> handle = alloc_handle();
        SlotIndex slot;
        if (!handle.valid() || !try_slot(handle.index, &slot) || objects == nullptr) return nullptr;
        return &objects[slot.index()];
    }

    T* alloc_with_id(u32& out_idx) {
        const PoolHandle<T> handle = alloc_handle();
        SlotIndex slot;
        if (!handle.valid() || !try_slot(handle.index, &slot) || objects == nullptr) {
            out_idx = 0;
            return nullptr;
        }
        out_idx = slot.template to<decltype(free_top)>();
        return &objects[slot.index()];
    }

    [[nodiscard]] PoolHandle<T> alloc_handle() {
        if constexpr (Cap == 0) return PoolHandle<T>::invalid();
        while (free_top != 0) {
            const SlotIndex remaining =
                checked_free_count().max(range_constant<1>()) - range_constant<1>();
            free_top = remaining.template to<decltype(free_top)>();
            SlotIndex slot;
            if (!try_slot(free_stack[remaining.index()], &slot) || !generations.initialized()) {
                quarantine_slot();
                continue;
            }
            i64 gen = 0;
            if (!advance_pool_generation(&generations.data()[slot.index()], &gen)) {
                // Exhausted slot is permanently quarantined: never re-push.
                quarantine_slot();
                continue;
            }
            if (in_use_map) in_use_map[slot.index()] = 1;
            return PoolHandle<T>{slot.index(), gen};
        }
        return PoolHandle<T>::invalid();
    }

    [[nodiscard]] SlabLease<T, SlabPool> alloc_lease() {
        const PoolHandle<T> handle = alloc_handle();
        SlotIndex slot;
        if (!handle.valid() || !try_slot(handle.index, &slot) || objects == nullptr)
            return SlabLease<T, SlabPool>{PoolHandle<T>::invalid(), nullptr};
        return SlabLease<T, SlabPool>{handle, &objects[slot.index()]};
    }

    [[nodiscard]] bool is_live(PoolHandle<T> handle) const {
        SlotIndex slot;
        if (!handle.valid() || !try_slot(handle.index, &slot) || objects == nullptr ||
            in_use_map == nullptr || !generations.initialized())
            return false;
        return in_use_map[slot.index()] != 0 && generations.data()[slot.index()] == handle.gen;
    }

    [[nodiscard]] T* resolve(PoolHandle<T> handle) {
        SlotIndex slot;
        if (!is_live(handle) || !try_slot(handle.index, &slot)) return nullptr;
        return &objects[slot.index()];
    }

    [[nodiscard]] const T* resolve(PoolHandle<T> handle) const {
        SlotIndex slot;
        if (!is_live(handle) || !try_slot(handle.index, &slot)) return nullptr;
        return &objects[slot.index()];
    }

    template <typename Fn>
    [[nodiscard]] bool with(PoolHandle<T> handle, Fn&& fn) {
        T* obj = resolve(handle);
        if (obj == nullptr) return false;
        fn(*obj);
        return true;
    }

    [[nodiscard]] PoolHandle<T> handle_of(const T* obj) const {
        SlotIndex slot;
        if (!try_index_of(obj, &slot) || in_use_map == nullptr || !generations.initialized() ||
            in_use_map[slot.index()] == 0)
            return PoolHandle<T>::invalid();
        const i64 gen = generations.data()[slot.index()];
        if (gen <= 0) return PoolHandle<T>::invalid();
        return PoolHandle<T>{slot.index(), gen};
    }

    void free_slot(i64 idx) {
        SlotIndex slot;
        if (!try_slot(idx, &slot) || free_top >= Cap || !free_stack) return;
        if (in_use_map && !in_use_map[slot.index()]) return;  // double-free
        if (in_use_map) in_use_map[slot.index()] = 0;
        // Quarantine slots that have issued their final representable generation
        // so no future allocation can ever reuse a previously issued handle.
        if (generations.initialized() &&
            pool_generation_exhausted(generations.data()[slot.index()])) {
            quarantine_slot();
            return;
        }
        if constexpr (Cap > 0) {
            const auto count = checked_free_count();
            range_int<1, __int128_t{Cap} + 1> next;
            if (!next.try_set((count + range_constant<1>()).value()))
                RUT_TRAP("SlabPool free count exceeds capacity");
            const SlotIndex position = next - range_constant<1>();
            free_stack[position.index()] = slot.template to<decltype(free_top)>();
            free_top = next.template to<decltype(free_top)>();
        }
    }

    void free(PoolHandle<T> handle) {
        if (!is_live(handle)) return;
        free_slot(handle.index);
    }

    void free(u32 idx) {
        // Legacy u32 entry point delegates to the range-checked i64 slot helper.
        free_slot(idx);
    }

    void free(T* obj) { free(index_of(obj)); }

    T& operator[](u32 idx) { return objects[idx]; }
    const T& operator[](u32 idx) const { return objects[idx]; }

    static constexpr u32 kInvalidIndex = UINT32_MAX;
    [[nodiscard]] u32 index_of(const T* obj) const {
        SlotIndex slot;
        if (!try_index_of(obj, &slot)) return kInvalidIndex;
        return slot.template to<decltype(free_top)>();
    }

    u32 capacity() const { return Cap; }
    u32 available() const { return free_top; }
    [[nodiscard]] i64 quarantined() const { return quarantined_count; }
    [[nodiscard]] u32 in_use() const {
        constexpr auto capacity = range_int<Cap, __int128_t{Cap} + 1>{};
        range_int<0, __int128_t{UINT32_MAX} + 1> quarantined_range;
        if (!quarantined_range.try_set(quarantined_count))
            RUT_TRAP("SlabPool quarantined count invalid");
        u32 used;
        used = 0;
        if (!(capacity - checked_free_count() - quarantined_range).to(&used))
            RUT_TRAP("SlabPool free+quarantined count exceeds capacity");
        return used;
    }

    void destroy() {
        generations.destroy();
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

private:
    // Zero capacity needs a representable type, but admits no slots.
    using SlotIndex = range_int<0, Cap == 0 ? 1 : Cap>;
    using FreeCount = range_int<0, __int128_t{Cap} + 1>;

    [[nodiscard]] bool try_slot(i64 idx, SlotIndex* out_slot) const {
        if constexpr (Cap == 0) return false;
        return out_slot != nullptr && out_slot->try_set(idx);
    }

    [[nodiscard]] bool try_index_of(const T* obj, SlotIndex* out_slot) const {
        if constexpr (Cap == 0) return false;
        if (obj == nullptr || objects == nullptr) return false;
        uintptr_t offset;
        if (sub_overflow(
                reinterpret_cast<uintptr_t>(obj), reinterpret_cast<uintptr_t>(objects), &offset) ||
            offset >= objects_size || remainder_const<sizeof(T)>(offset) != 0)
            return false;
        return out_slot->try_set(divide_const<sizeof(T)>(offset));
    }

    void quarantine_slot() {
        SlotIndex q;
        if (!try_slot(quarantined_count, &q)) RUT_TRAP("SlabPool quarantined count invalid");
        quarantined_count = (q + range_constant<1>()).value();
    }

    [[nodiscard]] FreeCount checked_free_count() const {
        FreeCount count;
        if (!count.try_set(free_top)) RUT_TRAP("SlabPool free count exceeds capacity");
        return count;
    }
};

}  // namespace rut
