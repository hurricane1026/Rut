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

struct PinnedConfigSlot {
    const RouteConfig* cfg = nullptr;
    const RouteConfig* config_ptr() const { return cfg; }
    void set_borrowed(const RouteConfig* next) { cfg = next; }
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

struct FakeBoolLoop {
    bool close_conn(Connection&) { return true; }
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

// Legal: returning or branching directly on close_conn must not replay the call as a UAF.
inline void wrap_close(FakeLoop* loop, Connection& c) {
    return loop->close_conn(c);
}

inline bool wrap_if_close(FakeBoolLoop* loop, Connection& c) {
    if (loop->close_conn(c)) return true;
    return false;
}

inline bool wrap_shortcircuit_close(FakeBoolLoop* loop, Connection& c, bool ok) {
    if (ok && loop->close_conn(c)) return true;
    return false;
}

// Bad: using connection after close inside the if body or return expression.
inline bool bad_if_close_body(FakeBoolLoop* loop, Connection& c) {
    if (loop->close_conn(c)) {
        // expected-warning@+1 {{use of connection or pooled object after close/free}}
        c.fd = 1;
        return true;
    }
    return false;
}

inline i64 bad_return_after_close(FakeLoop* loop, Connection& c) {
    loop->close_conn(c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    return c.fd;
}

// Bad: CFG join preserves all possible alias owners across branches and derived chains.
inline void bad_joined_lease_aliases_first_released(SlicePool& pool, bool flag) {
    SliceLease a{nullptr};
    SliceLease b{nullptr};
    SliceLease c{nullptr};
    u8* p = nullptr;
    if (flag) {
        p = a.data();
    } else {
        p = b.data();
    }
    u8* q = p + 4;
    a.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(q, 4);

    // Rebinding after the join replaces the merged owner set cleanly.
    p = c.data();
    b.release(pool);
    p[0] = 2;
    c.release(pool);
}

inline void bad_joined_lease_aliases_second_released(SlicePool& pool, bool flag) {
    SliceLease a{nullptr};
    SliceLease b{nullptr};
    u8* p = nullptr;
    if (flag) {
        p = a.data();
    } else {
        p = b.data();
    }
    u8* q = p + 4;
    b.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(q, 4);
    a.release(pool);
}

inline void bad_ternary_joined_lease_aliases(SlicePool& pool, bool flag) {
    SliceLease a{nullptr};
    SliceLease b{nullptr};
    u8* p = flag ? a.data() : b.data();
    u8* q = p + 4;
    b.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(q, 4);
    a.release(pool);
}

inline void bad_joined_conn_aliases(
    FakeLoop* loop, Connection& c1, Connection& c2, Connection& c3, Connection& c4, bool flag) {
    Connection* ptr = nullptr;
    if (flag) {
        ptr = &c1;
    } else {
        ptr = &c2;
    }
    Connection* chained = ptr;
    loop->close_conn(c2);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    chained->fd = 0;

    ptr = flag ? &c3 : &c4;
    loop->close_conn(c3);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    ptr->fd = 1;
}

// Bad: PinnedConfigSlot::set_borrowed invalidates cached config_ptr() aliases, while fresh
// aliases acquired after set_borrowed remain valid until the slot is replaced again.
inline i64 bad_pinned_config_after_set_borrowed(PinnedConfigSlot& slot,
                                                const RouteConfig& next,
                                                const RouteConfig& third) {
    const RouteConfig* old_cfg = slot.config_ptr();
    slot.set_borrowed(&next);
    const RouteConfig* fresh_cfg = slot.config_ptr();
    const i64 fresh_version = fresh_cfg->version;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    const i64 stale_version = old_cfg->version;
    slot = PinnedConfigSlot{&third};
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    return fresh_version + stale_version + fresh_cfg->version;
}

// Bad: assigning through a C++ reference writes through the alias instead of rebinding it.
inline void bad_ref_alias_write_after_release(SlicePool& pool,
                                              FakeLoop* loop,
                                              Connection& c,
                                              const Connection& other) {
    SliceLease lease{nullptr};
    u8& byte = *lease.data();
    byte = 1;
    lease.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    byte = 2;

    Connection& ref = c;
    loop->close_conn(c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    ref = other;
}

}  // namespace rut
