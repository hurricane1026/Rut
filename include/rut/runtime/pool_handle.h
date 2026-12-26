#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/mapped_array.h"
#include "safecpp/checked_index_range.h"

namespace rut {

// Strong typed, non-wrapping generational handle for fixed-capacity pools.
//
// `gen == 0` is reserved as the null sentinel. Each slot's generation counter
// advances monotonically up to INT64_MAX (or the configured max_gen ceiling) and
// then permanently quarantines the slot rather than wrapping back to a
// previously issued generation, so a stale handle can never alias a reused slot
// (no logical UAF / ABA).
//
// Arithmetic (+, -, pointer math) is intentionally absent: handles are opaque
// identity tokens supporting only equality and validity checks.
template <typename Tag>
struct PoolHandle {
    i64 index;
    i64 gen;

    [[nodiscard]] constexpr bool valid() const { return index >= 0 && gen > 0; }
    [[nodiscard]] constexpr explicit operator bool() const { return valid(); }

    [[nodiscard]] friend constexpr bool operator==(PoolHandle a, PoolHandle b) {
        return a.index == b.index && a.gen == b.gen;
    }

    [[nodiscard]] friend constexpr bool operator!=(PoolHandle a, PoolHandle b) { return !(a == b); }

    [[nodiscard]] static constexpr PoolHandle invalid() { return PoolHandle{0, 0}; }
};

static_assert(sizeof(PoolHandle<void>) == 16);
static_assert(__is_trivially_constructible(PoolHandle<void>));
static_assert(kTriviallyDestructible<PoolHandle<void>>);

// Advance a slot's generation counter without wrapping. Returns false once the
// counter has already issued max_gen so the caller can quarantine the slot.
[[nodiscard]] constexpr bool advance_pool_generation(i64* counter,
                                                     i64* out_gen,
                                                     i64 max_gen = INT64_MAX) {
    if (counter == nullptr || out_gen == nullptr || max_gen < 1) return false;
    range_int<0, INT64_MAX> current;
    if (!current.try_set(*counter) || current.value() >= max_gen) return false;
    const i64 next = (current + range_int<1, 2>{}).value();
    *counter = next;
    *out_gen = next;
    return true;
}

[[nodiscard]] constexpr bool pool_generation_exhausted(i64 counter, i64 max_gen = INT64_MAX) {
    return max_gen < 1 || counter < 0 || counter >= max_gen;
}

namespace pool_handle_contract {

template <typename T>
constexpr bool has_handle_arithmetic = requires(T h) { h + 1; } || requires(T h) { h - 1; } ||
                                       requires(T h) { h - h; } || requires(T h) { ++h; };

static_assert(!has_handle_arithmetic<PoolHandle<void>>,
              "PoolHandle must remain an opaque token without pointer/integer arithmetic");

[[nodiscard]] consteval bool generation_contract() {
    i64 counter = 0;
    i64 issued = 0;
    if (!advance_pool_generation(&counter, &issued) || counter != 1 || issued != 1) return false;
    if (pool_generation_exhausted(counter)) return false;

    counter = (range_constant<INT64_MAX>() - range_constant<1>()).value();
    if (!advance_pool_generation(&counter, &issued) || counter != INT64_MAX || issued != INT64_MAX)
        return false;
    if (!pool_generation_exhausted(counter)) return false;

    // Must refuse advancement once exhausted and never wrap to 0 or 1.
    i64 untouched = 73;
    if (advance_pool_generation(&counter, &untouched) || counter != INT64_MAX || untouched != 73)
        return false;

    // Parameterized ceiling also stops cleanly without wrapping.
    i64 bounded = 1;
    if (!advance_pool_generation(&bounded, &issued, 2) || bounded != 2 || issued != 2) return false;
    if (!pool_generation_exhausted(bounded, 2)) return false;
    if (advance_pool_generation(&bounded, &untouched, 2) || bounded != 2 || untouched != 73)
        return false;

    // Check every bit-carry boundary across the positive 63-bit signed domain.
    constexpr i64 kOne = 1;
    constexpr i64 kTwo = 2;
    i64 power = kOne;
    for (const auto bit : ::safecpp::checked_index_range<63>::constant<63>()) {
        i64 pivot = 0;
        if (sub_overflow(power, kOne, &pivot)) return false;
        i64 c = pivot;
        i64 out = 0;
        if (!advance_pool_generation(&c, &out) || c != power || out != power) return false;
        if (bit.value() == 62) break;
        if (mul_overflow(power, kTwo, &power)) return false;
    }
    return true;
}

static_assert(generation_contract(),
              "PoolHandle generation advancement must never wrap or reuse a prior generation");

}  // namespace pool_handle_contract

// Linear stack handle owning one object allocated from a generational SlabPool.
// Enforced at compile time by Clang -Werror=consumed.
template <typename T, typename Pool>
class RUT_LEASE RUT_CONSUMABLE(unknown) SlabLease {
    struct Raw {
        PoolHandle<T> handle;
        T* ptr;
    };
    struct LiveTag {};

    PoolHandle<T> slot_handle{0, 0};
    T* obj_ptr = nullptr;

    SlabLease(PoolHandle<T> h, T* ptr) : slot_handle(h), obj_ptr(ptr) {}

    RUT_RETURN_TYPESTATE(unconsumed)
    SlabLease(LiveTag, PoolHandle<T> h, T* ptr) : slot_handle(h), obj_ptr(ptr) {}

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] Raw detach_raw() {
        const Raw raw{slot_handle, obj_ptr};
        slot_handle = PoolHandle<T>::invalid();
        obj_ptr = nullptr;
        return raw;
    }

    friend Pool;
    template <typename U>
    friend struct SlabSlot;

public:
    RUT_RETURN_TYPESTATE(consumed) SlabLease() = default;
    SlabLease(const SlabLease&) = delete;
    [[nodiscard]] SlabLease& operator=(const SlabLease&) = delete;
    SlabLease(SlabLease&&) = delete;
    [[nodiscard]] SlabLease& operator=(SlabLease&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~SlabLease() {
        if (obj_ptr != nullptr) RUT_TRAP("SlabLease destroyed while unconsumed");
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] SlabLease transfer() {
        const Raw raw = detach_raw();
        return SlabLease{LiveTag{}, raw.handle, raw.ptr};
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const {
        return obj_ptr != nullptr && slot_handle.valid();
    }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] T* get() const { return obj_ptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] T& operator*() const { return *obj_ptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] T* operator->() const { return obj_ptr; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] PoolHandle<T> handle() const { return slot_handle; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void release(Pool& pool) {
        const Raw raw = detach_raw();
        pool.free(raw.handle);
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] PoolHandle<T> release_handle() {
        const Raw raw = detach_raw();
        return raw.handle;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] T* release_ownership() {
        const Raw raw = detach_raw();
        return raw.ptr;
    }
};

// Trivially constructible/destructible generational handle slot for SlabPool /
// mmap-backed structs. Stores only an opaque PoolHandle<T> (no raw pointer).
template <typename T>
struct RUT_SLOT SlabSlot {
    PoolHandle<T> slot_handle;

    [[nodiscard]] bool empty() const { return !slot_handle.valid(); }
    [[nodiscard]] bool valid() const { return slot_handle.valid(); }
    [[nodiscard]] explicit operator bool() const { return slot_handle.valid(); }
    [[nodiscard]] PoolHandle<T> handle() const { return slot_handle; }
    void reset() { slot_handle = PoolHandle<T>::invalid(); }

    template <typename Pool>
    [[nodiscard]] T* resolve(Pool& pool) const {
        return pool.resolve(slot_handle);
    }

    template <typename Pool>
    void store(Pool& pool, RUT_CONSUME_PARAM SlabLease<T, Pool>&& lease) {
        if (slot_handle.valid()) pool.free(slot_handle);
        const auto raw = lease.detach_raw();
        slot_handle = raw.handle;
    }

    template <typename Pool>
    void release(Pool& pool) {
        if (slot_handle.valid()) {
            const PoolHandle<T> h = slot_handle;
            slot_handle = PoolHandle<T>::invalid();
            pool.free(h);
        }
    }
};

static_assert(__is_trivially_constructible(SlabSlot<void>));
static_assert(kTriviallyDestructible<SlabSlot<void>>);

struct ConnectionBase;
struct Http2Conn;
using ConnHandle = PoolHandle<ConnectionBase>;
using H2Handle = PoolHandle<Http2Conn>;

// Parallel non-wrapping generation table for shard-owned connection slot arrays.
//
// Storing generations alongside (rather than inside) ConnectionBase preserves
// ConnectionBase's cache-line layout and guarantees that ConnectionBase::reset()
// can never clear or forge a slot's generation counter.
struct ConnGenerationTable {
    using SlotIndex = range_int<0, UINT32_MAX>;

    MappedArray<i64> generations;
    MappedArray<u8> in_use;
    i64 capacity = 0;

    [[nodiscard]] core::Expected<void, Error> init(i64 cap) {
        range_int<1, __int128_t{UINT32_MAX} + 1> bounded_cap;
        if (!bounded_cap.try_set(cap))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if (capacity != 0) {
            return capacity == cap
                       ? core::Expected<void, Error>{}
                       : core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        const auto mapped_count = bounded_cap.to<decltype(generations.size())>();
        auto g = generations.init_lazy(mapped_count);
        if (!g) return core::make_unexpected(g.error());
        auto u = in_use.init_lazy(mapped_count);
        if (!u) {
            generations.destroy();
            return core::make_unexpected(u.error());
        }
        capacity = cap;
        return {};
    }

    void destroy() {
        capacity = 0;
        in_use.destroy();
        generations.destroy();
    }

    [[nodiscard]] bool acquire(i64 id, ConnHandle* out = nullptr) {
        SlotIndex slot;
        if (!try_slot(id, &slot) || !in_use.initialized()) return false;
        i64 gen = 0;
        if (!advance_pool_generation(&generations.data()[slot.index()], &gen)) return false;
        in_use.data()[slot.index()] = 1;
        if (out != nullptr) *out = ConnHandle{slot.index(), gen};
        return true;
    }

    // Marks the slot inactive immediately so stale ConnHandles stop resolving
    // even while an async backend waits for in-flight ops to drain.
    // Returns true if the slot's generation counter is exhausted and must be
    // permanently quarantined rather than pushed back onto free_stack.
    [[nodiscard]] bool release(i64 id) {
        SlotIndex slot;
        if (!try_slot(id, &slot) || !in_use.initialized()) return false;
        in_use.data()[slot.index()] = 0;
        return pool_generation_exhausted(generations.data()[slot.index()]);
    }

    [[nodiscard]] bool exhausted(i64 id) const {
        SlotIndex slot;
        if (!try_slot(id, &slot)) return false;
        return pool_generation_exhausted(generations.data()[slot.index()]);
    }

    [[nodiscard]] ConnHandle handle_of(i64 id) const {
        SlotIndex slot;
        if (!try_slot(id, &slot) || !in_use.initialized()) return ConnHandle::invalid();
        const i64 gen = generations.data()[slot.index()];
        if (in_use.data()[slot.index()] == 0 || gen <= 0) return ConnHandle::invalid();
        return ConnHandle{slot.index(), gen};
    }

    [[nodiscard]] bool is_live(ConnHandle handle) const {
        if (!handle.valid() || !in_use.initialized()) return false;
        SlotIndex slot;
        if (!try_slot(handle.index, &slot)) return false;
        return in_use.data()[slot.index()] != 0 && generations.data()[slot.index()] == handle.gen;
    }

private:
    [[nodiscard]] bool try_slot(i64 id, SlotIndex* out_slot) const {
        if (out_slot == nullptr || id < 0 || id >= capacity || !generations.initialized())
            return false;
        return out_slot->try_set(id);
    }
};

}  // namespace rut
