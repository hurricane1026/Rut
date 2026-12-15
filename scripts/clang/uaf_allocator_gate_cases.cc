#include "rut/common/types.h"

namespace rut {

struct SlicePool;
struct SliceSlot;

struct SliceLease {
    u8* ptr = nullptr;
    i64 cap = 0;

    void release(SlicePool& pool);
    u8* release_ownership() { return ptr; }
    template <typename T>
    T* release_ownership_as() {
        return reinterpret_cast<T*>(ptr);
    }
    static SliceLease adopt_raw(u8* p, i64 c) { return SliceLease{p, c}; }
};

struct SliceSlot {
    u8* ptr = nullptr;
    i64 cap = 0;

    static SliceSlot from_raw(u8* p, i64 c) { return SliceSlot{p, c}; }
    void store(SlicePool& pool, SliceLease&& lease);
    void release(SlicePool& pool);
};

struct SlicePool {
    SliceLease alloc_lease() { return SliceLease{alloc(), 16384}; }
    SliceLease alloc_bulk_lease() { return SliceLease{alloc_bulk(), 262144}; }
    SliceLease alloc_bulk_overwrite_lease() {
        return SliceLease{alloc_bulk_for_overwrite(), 262144};
    }

    u8* alloc() { return nullptr; }
    void free(u8*) {}
    u8* alloc_bulk() { return nullptr; }
    void free_bulk(u8*, i64) {}
    u8* alloc_bulk_for_overwrite() { return nullptr; }
    void free_bulk_after_overwrite(u8*) {}
};

inline void SliceLease::release(SlicePool& pool) {
    if (ptr) pool.free(ptr);
}

inline void SliceSlot::store(SlicePool& pool, SliceLease&& lease) {
    if (ptr) pool.free(ptr);
    ptr = lease.release_ownership();
}

inline void SliceSlot::release(SlicePool& pool) {
    if (ptr) pool.free(ptr);
}

template <typename T>
struct PoolHandle {
    u32 idx = 0;
};

template <typename T, typename Pool>
struct SlabLease {
    T* ptr = nullptr;
    void release(Pool& pool) {
        if (ptr) pool.free(ptr);
    }
    T* release_ownership() { return ptr; }
};

template <typename T>
struct SlabSlot {
    PoolHandle<T> h{};
    template <typename Pool>
    void release(Pool& pool) {
        pool.free(h);
    }
};

template <typename T, i64 Cap>
struct SlabPool {
    SlabLease<T, SlabPool> alloc_lease() { return SlabLease<T, SlabPool>{alloc()}; }
    T* alloc() { return nullptr; }
    T* alloc_with_id(u32&) { return nullptr; }
    void free(PoolHandle<T>) {}
    void free(u32) {}
    void free(T*) {}
    void free_slot(i64) {}
};

struct Foo {
    i64 x;
};

// Legal linear lease usage produces zero diagnostics.
inline void legal_usage(SlicePool& pool,
                        SlabPool<Foo, 8>& slab,
                        SliceSlot& slot,
                        SlabSlot<Foo>& slab_slot) {
    SliceLease a = pool.alloc_lease();
    a.release(pool);
    SliceLease b = pool.alloc_bulk_lease();
    slot.store(pool, static_cast<SliceLease&&>(b));
    slot.release(pool);
    SliceLease c = pool.alloc_bulk_overwrite_lease();
    c.release(pool);
    auto d = slab.alloc_lease();
    d.release(slab);
    slab_slot.release(slab);
}

// Raw SlicePool allocator/deallocator calls outside TCB are rejected.
inline void bad_slice_pool_calls(SlicePool& pool) {
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    u8* a = pool.alloc();
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    pool.free(a);
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    u8* b = pool.alloc_bulk();
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    pool.free_bulk(b, 262144);
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    u8* c = pool.alloc_bulk_for_overwrite();
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    pool.free_bulk_after_overwrite(c);
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    auto fn = &SlicePool::alloc;
    (void)fn;
}

// Raw SlabPool allocator/deallocator calls outside TCB are rejected.
inline void bad_slab_pool_calls(SlabPool<Foo, 8>& slab) {
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    Foo* a = slab.alloc();
    u32 id = 0;
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    Foo* b = slab.alloc_with_id(id);
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    slab.free(a);
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    slab.free(id);
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    slab.free(PoolHandle<Foo>{});
    // expected-warning@+1 {{runtime calls raw SlabPool allocator/deallocator}}
    slab.free_slot(0);
    (void)b;
}

// Raw linear-lease escape hatches outside TCB are flagged for allowlist enforcement.
inline void bad_escape_hatches(SlicePool& pool, SlabPool<Foo, 8>& slab) {
    SliceLease l1 = pool.alloc_lease();
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    u8* raw = l1.release_ownership();
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    SliceLease adopted = SliceLease::adopt_raw(raw, 16384);
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    Foo* typed = adopted.release_ownership_as<Foo>();
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    SliceSlot slot = SliceSlot::from_raw(raw, 16384);
    auto sl = slab.alloc_lease();
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    Foo* raw_slab = sl.release_ownership();
    // expected-warning@+1 {{runtime calls raw linear-lease escape hatch}}
    auto escape_fn = &SliceLease::adopt_raw;
    (void)typed;
    (void)slot;
    (void)raw_slab;
    (void)escape_fn;
}

template <typename Loop>
inline bool bad_template_requires(Loop* loop) {
    // expected-warning@+1 {{runtime calls raw SlicePool allocator/deallocator}}
    if constexpr (requires { loop->pool.alloc_bulk(); }) {
        return true;
    }
    return false;
}

struct MockLoop {
    SlicePool pool;
};

inline bool instantiate_template_requires(MockLoop* loop) {
    return bad_template_requires(loop);
}

}  // namespace rut
