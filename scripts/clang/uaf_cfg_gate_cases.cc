#include "rut/common/types.h"

namespace rut {

struct SlicePool {};
struct RouteConfig {
    i64 version = 0;
};

struct SliceLease {
    u8* ptr = nullptr;
    u8* data() const { return ptr; }
    template <typename T>
    T* as() const {
        return reinterpret_cast<T*>(ptr);
    }
    void release(SlicePool&) { ptr = nullptr; }
    void release_written(SlicePool&, i64) { ptr = nullptr; }
    SliceLease transfer() { return SliceLease{ptr}; }
};

struct SliceSlot {
    u8* ptr = nullptr;
    u8* data() const { return ptr; }
    void release(SlicePool&) { ptr = nullptr; }
    SliceLease take() { return SliceLease{ptr}; }
    void store(SlicePool&, SliceLease&&) {}
};

struct EpochLease {
    const RouteConfig* cfg = nullptr;
    const RouteConfig* get() const { return cfg; }
    void release() { cfg = nullptr; }
};

struct Connection {
    i64 fd = -1;
    SliceSlot recv_slice;
};

struct FakeLoop {
    SlicePool pool;
    void close_conn(Connection&) {}
    void free_conn(Connection&) {}
    Connection* resolve_conn(i64) { return nullptr; }
};

inline void consume_bytes(const u8*, i64) {}

// Legal: alias used before release, early return on release branch, and fresh alias after store.
inline void legal_patterns(FakeLoop* loop, Connection& c, bool early_exit) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    p[0] = 1;
    if (early_exit) {
        lease.release(loop->pool);
        return;
    }
    p[1] = 2;
    lease.release(loop->pool);
    // Reassigning clears dead state.
    p = nullptr;
    if (p != nullptr) consume_bytes(p, 1);

    // Slot overwrite invalidates old alias, but fresh alias taken AFTER store is valid.
    SliceLease replacement{nullptr};
    c.recv_slice.store(loop->pool, replacement.transfer());
    u8* fresh = c.recv_slice.data();
    fresh[0] = 7;

    // Loop re-initializes alias each iteration.
    for (i64 i = 0; i < 2; ++i) {
        SliceLease iter{nullptr};
        u8* buf = iter.data();
        buf[0] = 3;
        iter.release(loop->pool);
    }
}

// Bad: direct cached alias use after SliceLease::release().
inline void bad_use_after_lease_release(SlicePool& pool) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    u8* q = p + 4;
    lease.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(q, 4);
}

// Bad: conditional release followed by merge and use.
inline void bad_conditional_release(SlicePool& pool, bool drop) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    if (drop) {
        lease.release(pool);
    }
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 9;
}

// Bad: SliceSlot alias used after slot.take() or slot.store().
inline void bad_slot_alias_after_take_and_store(SlicePool& pool, Connection& c) {
    u8* p = c.recv_slice.data();
    SliceLease taken = c.recv_slice.take();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p, 8);
    taken.release(pool);

    u8* before_store = c.recv_slice.data();
    SliceLease fresh{nullptr};
    c.recv_slice.store(pool, fresh.transfer());
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    before_store[0] = 5;
}

// Bad: EpochLease RCU config pointer used after release().
inline i64 bad_epoch_use_after_release(EpochLease& lease) {
    const RouteConfig* cfg = lease.get();
    lease.release();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    return cfg->version;
}

// Bad: Connection used after free_conn / close_conn without re-resolving.
inline void bad_use_after_conn_destroy(FakeLoop* loop, Connection& c, Connection* ptr) {
    u8* slice_alias = c.recv_slice.data();
    loop->free_conn(c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    c.fd = 0;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    slice_alias[0] = 1;

    loop->close_conn(*ptr);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    ptr->fd = 0;

    // Re-resolving kills dead state cleanly.
    ptr = loop->resolve_conn(1);
    if (ptr != nullptr) ptr->fd = 2;
}

}  // namespace rut
