#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"
#include "rut/runtime/mapped_array.h"

namespace rut {

// Strong typed, non-wrapping generational handle for fixed-capacity pools.
//
// `gen == 0` is reserved as the null sentinel. Each slot's generation counter
// advances monotonically up to UINT32_MAX and then permanently quarantines the
// slot rather than wrapping back to a previously issued generation, so a stale
// handle can never alias a reused slot (no logical UAF / ABA).
//
// Arithmetic (+, -, pointer math) is intentionally absent: handles are opaque
// identity tokens supporting only equality and validity checks.
template <typename Tag>
struct PoolHandle {
    u32 index;
    u32 gen;

    [[nodiscard]] constexpr bool valid() const { return gen != 0; }
    [[nodiscard]] constexpr explicit operator bool() const { return valid(); }

    [[nodiscard]] friend constexpr bool operator==(PoolHandle a, PoolHandle b) {
        return a.index == b.index && a.gen == b.gen;
    }

    [[nodiscard]] friend constexpr bool operator!=(PoolHandle a, PoolHandle b) { return !(a == b); }

    [[nodiscard]] static constexpr PoolHandle invalid() { return PoolHandle{0, 0}; }
};

static_assert(sizeof(PoolHandle<void>) == 8);
static_assert(__is_trivially_constructible(PoolHandle<void>));
static_assert(__is_trivially_destructible(PoolHandle<void>));

// Advance a slot's generation counter without wrapping. Returns false once the
// counter has already issued UINT32_MAX so the caller can quarantine the slot.
[[nodiscard]] constexpr bool advance_pool_generation(u32& counter, u32* out_gen) {
    if (counter == UINT32_MAX || out_gen == nullptr) return false;
    const u32 next = (range_int(counter) + range_int<1, 2>{}).min(range_int(UINT32_MAX)).to<u32>();
    counter = next;
    *out_gen = next;
    return true;
}

[[nodiscard]] constexpr bool pool_generation_exhausted(u32 counter) {
    return counter == UINT32_MAX;
}

namespace pool_handle_contract {

template <typename T>
constexpr bool has_handle_arithmetic = requires(T h) { h + 1; } || requires(T h) { h - 1; } ||
                                       requires(T h) { h - h; } || requires(T h) { ++h; };

static_assert(!has_handle_arithmetic<PoolHandle<void>>,
              "PoolHandle must remain an opaque token without pointer/integer arithmetic");

[[nodiscard]] consteval bool generation_contract() {
    u32 counter = 0;
    u32 issued = 0;
    if (!advance_pool_generation(counter, &issued) || counter != 1u || issued != 1u) return false;
    if (pool_generation_exhausted(counter)) return false;

    counter = UINT32_MAX - 1u;
    if (!advance_pool_generation(counter, &issued) || counter != UINT32_MAX || issued != UINT32_MAX)
        return false;
    if (!pool_generation_exhausted(counter)) return false;

    // Must refuse advancement once exhausted and never wrap to 0 or 1.
    u32 untouched = 73u;
    if (advance_pool_generation(counter, &untouched) || counter != UINT32_MAX || untouched != 73u)
        return false;

    // Check every bit-carry boundary.
    for (u32 bit = 0; bit < 31; ++bit) {
        const u32 pivot = (u32{1} << bit) - 1u;
        u32 c = pivot;
        u32 out = 0;
        if (!advance_pool_generation(c, &out) || c != pivot + 1u || out != pivot + 1u) return false;
    }
    return true;
}

static_assert(generation_contract(),
              "PoolHandle generation advancement must never wrap or reuse a prior generation");

}  // namespace pool_handle_contract

// Linear stack handle owning one object allocated from a generational SlabPool.
// Enforced at compile time by Clang -Werror=consumed.
template <typename T, typename Pool>
class RUT_CONSUMABLE(unknown) SlabLease {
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
    Raw detach_raw() {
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
    SlabLease& operator=(const SlabLease&) = delete;
    SlabLease(SlabLease&&) = delete;
    SlabLease& operator=(SlabLease&&) = delete;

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
    explicit operator bool() const { return obj_ptr != nullptr && slot_handle.valid(); }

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
};

// Trivially constructible/destructible generational handle slot for SlabPool /
// mmap-backed structs. Stores only an opaque PoolHandle<T> (no raw pointer).
template <typename T>
struct SlabSlot {
    PoolHandle<T> slot_handle;

    [[nodiscard]] bool empty() const { return !slot_handle.valid(); }
    [[nodiscard]] PoolHandle<T> handle() const { return slot_handle; }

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
static_assert(__is_trivially_destructible(SlabSlot<void>));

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
    MappedArray<u32> generations;
    MappedArray<u8> in_use;
    u32 capacity = 0;

    [[nodiscard]] core::Expected<void, Error> init(u32 cap) {
        if (capacity != 0) {
            return capacity == cap
                       ? core::Expected<void, Error>{}
                       : core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        }
        auto g = generations.init_lazy(cap);
        if (!g) return core::make_unexpected(g.error());
        auto u = in_use.init_lazy(cap);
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

    [[nodiscard]] bool acquire(u32 id, ConnHandle* out = nullptr) {
        if (id >= capacity || !generations.initialized() || !in_use.initialized()) return false;
        u32 gen = 0;
        if (!advance_pool_generation(generations[id], &gen)) return false;
        in_use[id] = 1;
        if (out != nullptr) *out = ConnHandle{id, gen};
        return true;
    }

    // Marks the slot inactive immediately so stale ConnHandles stop resolving
    // even while an async backend waits for in-flight ops to drain.
    // Returns true if the slot's generation counter is exhausted and must be
    // permanently quarantined rather than pushed back onto free_stack.
    [[nodiscard]] bool release(u32 id) {
        if (id >= capacity || !generations.initialized() || !in_use.initialized()) return false;
        in_use[id] = 0;
        return pool_generation_exhausted(generations[id]);
    }

    [[nodiscard]] bool exhausted(u32 id) const {
        if (id >= capacity || !generations.initialized()) return false;
        return pool_generation_exhausted(generations[id]);
    }

    [[nodiscard]] ConnHandle handle_of(u32 id) const {
        if (id >= capacity || !generations.initialized() || !in_use.initialized() ||
            in_use[id] == 0 || generations[id] == 0)
            return ConnHandle::invalid();
        return ConnHandle{id, generations[id]};
    }

    [[nodiscard]] bool is_live(ConnHandle handle) const {
        return handle.valid() && handle.index < capacity && generations.initialized() &&
               in_use.initialized() && in_use[handle.index] != 0 &&
               generations[handle.index] == handle.gen;
    }
};

}  // namespace rut
