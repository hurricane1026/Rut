#include "rut/common/types.h"

namespace rut {

struct ConnectionBase {
    i64 pending_ops = 0;
    void reset() { pending_ops = 0; }
};

void change_counter(i64&);
void check_flight_counter(ConnectionBase& c) {
    static_assert(requires { c.pending_ops; });
    const auto count = c.pending_ops;
    if ((c.pending_ops) != count) return;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    c.pending_ops++;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    --c.pending_ops;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    c.pending_ops = 0;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    c.pending_ops -= 2;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    change_counter(c.pending_ops);
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    [[maybe_unused]] auto& alias = c.pending_ops;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    [[maybe_unused]] auto ptr = &c.pending_ops;
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    [[maybe_unused]] auto member = &ConnectionBase::pending_ops;
}

template <typename T>
void mutate_counter(T& conn) {
    // expected-error@+1 {{connection pending_ops must be changed through FlightLedger}}
    conn.pending_ops += 1;
}
template void mutate_counter(ConnectionBase&);

struct SlicePool {};
struct RouteConfig {
    i64 version = 0;
};

struct [[clang::consumable(unknown)]] SliceLease {
    u8* ptr = nullptr;
    u8* data() const { return ptr; }
    template <typename T>
    T* as() const {
        return reinterpret_cast<T*>(ptr);
    }
    void release(SlicePool&) { ptr = nullptr; }
    void release_written(SlicePool&, i64) { ptr = nullptr; }
    SliceLease transfer() { return SliceLease{ptr}; }
    [[clang::set_typestate(consumed)]] void consume_via_attr() { ptr = nullptr; }
};

struct SliceSlot {
    template <typename T>
    struct Link {
        T* get() const;
        SliceLease take(const SlicePool&);
        Link transfer();
    };
    u8* ptr = nullptr;
    bool empty() const { return ptr == nullptr; }
    u8* data() const { return ptr; }
    void release(SlicePool&) { ptr = nullptr; }
    SliceLease take() { return SliceLease{ptr}; }
    void store(SlicePool&, SliceLease&&) {}
    void store_into_empty(SliceLease&&) {}
    void unmap() { ptr = nullptr; }
};

// Model the operations visible to a receive slice's owning loop.
struct ReceiveSlice {
    SliceSlot storage;
    u8* data() const { return storage.data(); }
    void release(SlicePool& pool) { storage.release(pool); }
    SliceLease take() { return storage.take(); }
};

inline void bad_receive_slice_reuse(ReceiveSlice& slot, SlicePool& pool) {
    u8* old = slot.data();
    slot.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    old[0] = 1;
}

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

template <typename Size>
struct BasicBuffer {
    u8* ptr = nullptr;
    const u8* data() const { return ptr; }
    u8* write_ptr() { return ptr; }
    u8* mutable_data() { return ptr; }
    void bind(u8* p, Size) { ptr = p; }
};

using SliceBuffer = BasicBuffer<i64>;

struct ResponseBodyChain {
    u8* ptr = nullptr;
    const u8* data() const { return ptr; }
};

struct Connection {
    i64 fd = -1;
    u8 inline_buf[16]{};
    i64* ext_ptr = nullptr;
    SliceSlot recv_slice;
    SliceBuffer recv_buf;
    SliceSlot send_slice;
    SliceBuffer send_buf;
    SliceSlot upstream_recv_slice;
    SliceBuffer upstream_recv_buf;
    SliceSlot response_header_slice;
    SliceBuffer response_header_buf;
    SliceSlot tls_in_slice;
    SliceBuffer tls_in_buf;
    SliceSlot tls_out_slice;
    SliceBuffer tls_out_buf;
    ResponseBodyChain response_body_tail;
    SliceBuffer* capture_buf = nullptr;
    const u8* buffered_response_data() const { return response_body_tail.data(); }
    void bind_request_receive_buffer(u8* slice, i64 capacity) { recv_buf.bind(slice, capacity); }
};

template <typename T>
struct PoolHandle {
    i64 index = 0;
    i64 gen = 0;
};

template <typename T, typename Pool>
struct SlabLease {
    PoolHandle<T> slot_handle{0, 0};
    T* obj_ptr = nullptr;
    T* get() const { return obj_ptr; }
    PoolHandle<T> release_handle() {
        const PoolHandle<T> h = slot_handle;
        obj_ptr = nullptr;
        return h;
    }
};

template <typename T>
struct SlabPool {
    SlabLease<T, SlabPool> alloc_lease() { return SlabLease<T, SlabPool>{}; }
    T* resolve(PoolHandle<T>) const { return nullptr; }
    void free(PoolHandle<T>) {}
};

template <typename T>
struct SlabSlot {
    PoolHandle<T> slot_handle{0, 0};
    bool empty() const { return slot_handle.index == 0; }
    T* resolve(SlabPool<T>& pool) const { return pool.resolve(slot_handle); }
    void store(SlabPool<T>&, SlabLease<T, SlabPool<T>>&&) {}
    void release(SlabPool<T>&) { slot_handle = PoolHandle<T>{0, 0}; }
};

struct SlabItem {
    i64 value = 0;
};

struct FakeLoop {
    SlicePool pool;
    void close_conn(Connection&) {}
    void free_conn(Connection&) {}
    Connection* resolve_conn(i64) { return nullptr; }
    // typestate-error@+1 {{parameter 'slice' not in expected state}}
    void free_ws_handshake_slice([[clang::param_typestate(unconsumed)]] [[clang::return_typestate(
        consumed)]] SliceLease&& slice) {
        slice.release(pool);
    }
};

struct FakeBoolLoop {
    bool close_conn(Connection&) { return true; }
};

inline void consume_bytes(const u8*, i64) {}
inline void consume_i64(i64) {}
inline void observe_lease(const SliceLease&) {}

inline const RouteConfig* pinned_config_ptr(const PinnedConfigSlot* slot) {
    return slot ? slot->config_ptr() : nullptr;
}

inline const RouteConfig* pinned_config_ptr(const RouteConfig* cfg) {
    return cfg;
}

template <typename Loop>
inline void close_conn_if_live(Loop* loop, Connection& conn) {
    if (conn.fd >= 0) loop->close_conn(conn);
}

template <typename Loop>
inline void close_conn_after_complete_response(Loop* loop, Connection& conn) {
    loop->close_conn(conn);
}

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

inline void bad_link_after_transfer(SlicePool& pool, SliceSlot::Link<u8>& link) {
    auto* p = link.get();
    auto moved = link.transfer();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    auto lease = moved.take(pool);
    lease.release(pool);
}

inline void bad_link_after_take(SlicePool& pool, SliceSlot::Link<u8>& link) {
    auto* p = link.get();
    auto lease = link.take(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    lease.release(pool);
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

// Bad: owner reference/pointer aliases resolve to their underlying slot and do not false-positive
// on checks like s.empty() after s.release(pool).
inline void bad_owner_ref_and_ptr_aliases(
    SlicePool& pool, Connection& c, Connection& c1, Connection& c2, bool flag) {
    auto& s = c.recv_slice;
    auto& s2 = s;
    auto* p = s2.data();
    c.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;

    // Releasing via alias invalidates aliases derived from underlying slot; s.empty() stays valid.
    auto* p2 = c.recv_slice.data();
    s.release(pool);
    if (s.empty()) {
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        p2[0] = 2;
    }

    // Joined pointer owner alias and connection-pointer member owner normalization.
    SliceSlot* sp = flag ? &c1.recv_slice : &c2.recv_slice;
    u8* p3 = sp->data();
    c1.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p3[0] = 3;

    Connection* cp = &c2;
    u8* p4 = cp->recv_slice.data();
    c2.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p4[0] = 4;
}

// Bad: passing a tracked lease directly to a consuming sink invalidates cached aliases, while
// const-ref observers do not.
inline void bad_direct_consuming_lease_store(SlicePool& pool, FakeLoop* loop, Connection& c) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    observe_lease(lease);
    p[0] = 1;
    c.recv_slice.store(pool, static_cast<SliceLease&&>(lease));
    c.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 2;

    SliceLease ws_lease{nullptr};
    u8* ws_ptr = ws_lease.data();
    // typestate-error@+1 {{argument not in expected state}}
    loop->free_ws_handshake_slice(static_cast<SliceLease&&>(ws_lease));
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    ws_ptr[0] = 3;
}

// Bad: self-referential pointer arithmetic preserves RHS provenance before clearing destination,
// and does not launder an already-dead pointer back to live.
inline void bad_self_referential_pointer_rebind(SlicePool& pool) {
    SliceLease lease{nullptr};
    auto* p = lease.data();
    p = p + 4;
    lease.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;

    SliceLease lease2{nullptr};
    SliceLease fresh{nullptr};
    u8* q = lease2.data();
    lease2.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q = q + 4;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q[0] = 2;

    // Rebinding from a live owner whose ternary condition merely tests an old dead pointer stays
    // valid.
    u8* r = (q != nullptr) ? fresh.data() : nullptr;
    if (r != nullptr) r[0] = 3;
    fresh.release(pool);
}

// Bad: non-generic and generic lambda call operators are analyzed by CFG gate.
inline void bad_lambda_call_operators(SlicePool& pool) {
    auto non_generic_bad = [&pool]() {
        SliceLease lease{nullptr};
        u8* p = lease.data();
        lease.release(pool);
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        p[0] = 1;
    };
    non_generic_bad();

    auto generic_bad = [](auto& p_pool) {
        SliceLease lease{nullptr};
        u8* p = lease.data();
        lease.release(p_pool);
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        p[0] = 2;
    };
    generic_bad(pool);

    auto safe_lambda = [&pool]() {
        SliceLease lease{nullptr};
        u8* p = lease.data();
        p[0] = 3;
        lease.release(pool);
    };
    safe_lambda();
}

// Bad: SlabLease::release_handle() and [[clang::set_typestate(consumed)]] methods invalidate
// cached aliases.
inline void bad_slab_lease_release_handle(SlabPool<SlabItem>& pool, SliceLease& custom) {
    auto lease = pool.alloc_lease();
    SlabItem* p = lease.get();
    auto h = lease.release_handle();
    pool.free(h);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p->value = 1;

    u8* cp = custom.data();
    custom.consume_via_attr();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    cp[0] = 2;
}

// Pointer-to-boolean nullness checks do not dereference, while actual dereferences and reference
// checks still diagnose.
inline void pointer_to_bool_nullness_checks(SlicePool& pool,
                                            FakeLoop* loop,
                                            Connection& c,
                                            bool ok) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    u8** pp = lease.as<u8*>();
    u8* const& p_ref = p;
    u8* const& dangling_ref = *pp;
    lease.release(pool);

    if (p) {
    }
    if (p && ok) {
    }
    if (p_ref) {
    }
    const bool b1 = p ? true : false;
    const bool b2 = bool(p);
    const bool b3 = static_cast<bool>(p);
    (void)b1;
    (void)b2;
    (void)b3;

    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    if (p && p[0]) {
    }
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    if (*pp) {
    }
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    if (dangling_ref) {
    }

    loop->close_conn(c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    if (c.ext_ptr) {
    }
}

// Bad: pointers and references to Connection subobjects dangle across close_conn, while scalar
// copies and external pointer field copies stay exempt.
inline void bad_conn_subobject_aliases(
    FakeLoop* loop, Connection& c1, Connection& c2, Connection& c3, Connection& c4) {
    auto& fd = c1.fd;
    loop->close_conn(c1);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    fd = 0;

    u8* b = c2.inline_buf;
    loop->close_conn(c2);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    b[0] = 1;

    auto* p = &c3.fd;
    auto& elem = c3.inline_buf[1];
    loop->close_conn(c3);
    if (p) {
        // expected-warning@+1 {{use of connection or pooled object after close/free}}
        *p = 2;
    }
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    elem = 3;

    i64 fd_copy = c4.fd;
    i64* ext = c4.ext_ptr;
    loop->close_conn(c4);
    consume_i64(fd_copy);
    *ext = 4;
}

// Taking the address of a pointer variable (&p) does not create a pointee alias, while taking
// the address of a reference or subscripted/dereferenced element (&r, &p[4], &(*p)) still does.
inline void pointer_var_addrof_vs_pointee_aliases(SlicePool& pool, FakeLoop* loop, Connection& c) {
    SliceLease lease{nullptr};
    u8* p = lease.data();
    u8** out = &p;
    lease.release(pool);
    *out = nullptr;

    u8* b = c.inline_buf;
    u8** bout = &b;
    loop->close_conn(c);
    *bout = nullptr;

    SliceLease lease2{nullptr};
    u8& byte = *lease2.data();
    u8* byte_ptr = &byte;
    u8* p2 = lease2.data();
    u8* elem_ptr = &p2[4];
    u8* deref_ptr = &(*p2);
    lease2.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *byte_ptr = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *elem_ptr = 2;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *deref_ptr = 3;
}

// SlabSlot<Connection>::resolve preserves connection provenance alongside slot ownership.
inline void bad_slab_slot_conn_resolve(FakeLoop* loop,
                                       SlabPool<Connection>& pool,
                                       SlabSlot<Connection>& slot1,
                                       SlabSlot<Connection>& slot2,
                                       SlabSlot<Connection>& slot3) {
    auto* p = slot1.resolve(pool);
    auto* q = p;
    loop->close_conn(*p);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    q->fd = 0;

    auto* p2 = slot2.resolve(pool);
    auto& fd2 = p2->fd;
    loop->close_conn(*p2);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    fd2 = 1;

    auto* p3 = slot3.resolve(pool);
    slot3.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    auto* q3 = p3;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q3->fd = 2;
}

// Unevaluated operands (noexcept, sizeof, requires) neither trigger invalidations nor read dead
// aliases.
inline void unevaluated_noexcept_and_requires(SlicePool& pool) {
    SliceLease lease{nullptr};
    auto* p = lease.data();
    const bool b1 = noexcept(lease.release(pool));
    const bool b2 = requires(SliceLease& l) { l.release(pool); };
    (void)b1;
    (void)b2;
    p[0] = 1;

    lease.release(pool);
    const bool b3 = noexcept(p[0]);
    const i64 sz = sizeof(p[0]);
    (void)b3;
    (void)sz;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 2;
}

// Rebinding a connection pointer after copying keeps the new target live when the old target is
// closed, while branch joins still flag paths where the old target may remain.
inline void conn_pointer_rebind_preserves_new_target(FakeLoop* loop,
                                                     Connection* current,
                                                     Connection* current2,
                                                     Connection* current3,
                                                     Connection& replacement,
                                                     bool flag) {
    Connection* old = current;
    current = &replacement;
    loop->close_conn(*old);
    current->fd = 1;

    Connection* old2 = current2;
    current2 = loop->resolve_conn(7);
    loop->close_conn(*old2);
    current2->fd = 2;
    loop->close_conn(*current2);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    current2->fd = 3;

    Connection* old3 = current3;
    if (flag) current3 = &replacement;
    loop->close_conn(*old3);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    current3->fd = 4;
}

// Nullness checks through a dangling pointer reference still read freed storage and warn, while
// direct pointer variables remain exempt.
inline void null_checks_through_pointer_reference_diagnosed(SlicePool& pool) {
    SliceLease lease{nullptr};
    u8*& ref = *lease.as<u8*>();
    lease.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    const bool a = (ref != nullptr);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    const bool b = !ref;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    const bool c = bool(ref);
    (void)a;
    (void)b;
    (void)c;

    SliceLease lease2{nullptr};
    u8* p = lease2.data();
    lease2.release(pool);
    if (p != nullptr) {
    }
    if (!p) {
    }
    if (p) {
    }
}

// Pointer pre/post increment, decrement, and compound +=/-= preserve lease/slot provenance.
inline void pointer_inc_dec_preserves_provenance(SlicePool& pool, Connection& c) {
    u8* p = c.recv_slice.data();
    u8* q = p++;
    u8* r = ++p;
    u8* s = --p;
    u8* t = (p += 4);
    c.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    r[0] = 2;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    s[0] = 3;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    t[0] = 4;
}

// Chained assignments and comma expressions preserve pointer provenance.
inline void chained_assign_and_comma_preserve_provenance(FakeLoop* loop,
                                                         Connection& c,
                                                         Connection& c2,
                                                         Connection& c3) {
    u8* p = nullptr;
    u8* q = (p = c.recv_slice.data());
    c.recv_slice.release(loop->pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q[0] = 1;

    SliceLease lease{nullptr};
    u8& byte = *lease.data();
    u8* qb = &(byte = 1);
    lease.release(loop->pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *qb = 2;

    u8* qc = (consume_i64(1), c2.recv_slice.data());
    c2.recv_slice.release(loop->pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    qc[0] = 3;

    Connection* cp1 = nullptr;
    Connection* cp2 = (cp1 = &c3);
    loop->close_conn(*cp1);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    cp2->fd = 1;
}

// Runtime close_conn_if_live and close_conn_after_complete_response wrappers invalidate aliases.
inline void close_conn_wrappers_invalidate(FakeLoop* loop, Connection& c1, Connection& c2) {
    close_conn_if_live(loop, c1);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    c1.fd = 0;

    close_conn_after_complete_response(loop, c2);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    c2.fd = 0;
}

// Forwarders preserve the argument position of the consumed resource, even
// when another parameter has the same type and the helper has a prototype.
inline void finish_one(FakeLoop*, Connection&, Connection&);
inline void bad_forwarded_close(FakeLoop* loop, Connection& keep, Connection& retired) {
    auto* alias = &retired;
    finish_one(loop, keep, retired);
    keep.fd = 1;
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    alias->fd = 2;
}

template <typename Loop>
inline void finish_target(Connection* target, Loop* loop, Connection&) {
    loop->close_conn(*target);
}

inline void finish_one(FakeLoop* loop, Connection& keep, Connection& retired) {
    return finish_target(&retired, loop, keep);
}

struct ForwardRelease {
    void operator()(SliceSlot& slot, SlicePool& pool) const { slot.release(pool); }
    void clear(SlicePool& pool, SliceSlot& slot) const { (*this)(slot, pool); }
};

inline void bad_forwarded_slot(SlicePool& pool, Connection& c) {
    ForwardRelease op;
    auto* a = c.recv_slice.data();
    auto* b = c.send_slice.data();
    op.clear(pool, c.recv_slice);
    b[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    a[0] = 2;
    op(c.send_slice, pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    b[0] = 3;
}

inline void finish_lease(SlicePool& pool, SliceLease& lease) {
    lease.release(pool);
}

inline void bad_forwarded_lease(SlicePool& pool, SliceLease& owner) {
    auto* p = owner.data();
    finish_lease(pool, owner);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p, 1);
}

inline void put_lease(SlicePool& pool, SliceSlot& dest, SliceLease& src) {
    dest.store(pool, src.transfer());
}

inline void bad_forwarded_store(SlicePool& pool, SliceSlot& dest, SliceLease& src) {
    auto* before = dest.data();
    auto* p = src.data();
    put_lease(pool, dest, src);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p, 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(before, 1);
    consume_bytes(dest.data(), 1);
}

inline void inspect_slot(SliceSlot& slot) {
    consume_bytes(slot.data(), 1);
}
inline void inspect_copy(SliceSlot slot) {
    inspect_slot(slot);
}
inline void cycle_b(SliceSlot& slot);
inline void cycle_a(SliceSlot& slot) {
    cycle_b(slot);
}
inline void cycle_b(SliceSlot& slot) {
    cycle_a(slot);
}

inline void legal_forwarded_borrows(SlicePool& pool, SliceSlot& slot, bool done) {
    auto* p = slot.data();
    inspect_slot(slot);
    inspect_copy(slot);
    if (done) {
        ForwardRelease{}(slot, pool);
        return;
    }
    consume_bytes(p, 1);
}

// The same cached summary must serve known, defaulted and unknown arguments.
inline void retire_if(FakeLoop* loop, Connection& c, bool retire = false) {
    if (retire) loop->close_conn(c);
}

inline void keep_or_retire(bool keep, Connection& c, FakeLoop* loop) {
    retire_if(loop, c, !keep);
}

inline void conditional_close(FakeLoop* loop, Connection& c, Connection& other, bool keep) {
    retire_if(loop, c);
    keep_or_retire(true, c, loop);
    c.fd = 1;
    auto* alias = &c;
    keep_or_retire(false, c, loop);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    alias->fd = 2;
    keep_or_retire(keep, other, loop);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    other.fd = 3;
}

inline void choose_slot(bool first, SlicePool& pool, SliceSlot& a, SliceSlot& b) {
    if (first) {
        a.release(pool);
    } else {
        b.release(pool);
    }
}

inline void conditional_slot_alias(SlicePool& pool, Connection& c) {
    auto* a = c.recv_slice.data();
    auto* b = c.send_slice.data();
    constexpr bool first = false;
    choose_slot(first, pool, c.recv_slice, c.send_slice);
    consume_bytes(a, 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(b, 1);
    consume_bytes(c.send_slice.data(), 1);
}

inline void ambiguous_slot_alias(SlicePool& pool, Connection& c, bool first) {
    auto* a = c.recv_slice.data();
    auto* b = c.send_slice.data();
    choose_slot(first, pool, c.recv_slice, c.send_slice);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(a, 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(b, 1);
}

inline void finish_unless_retained(SlicePool& pool, SliceLease& lease, bool retain) {
    if (retain) return;
    finish_lease(pool, lease);
}

inline void conditional_lease(SlicePool& pool, SliceLease& lease) {
    auto* p = lease.data();
    finish_unless_retained(pool, lease, true);
    consume_bytes(p, 1);
    finish_unless_retained(pool, lease, false);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p, 1);
}

inline void finish_either_way(FakeLoop* loop, Connection& c, bool close) {
    if (!close) return loop->free_conn(c);
    loop->close_conn(c);
}

inline void unconditional_retirement(FakeLoop* loop, Connection& c, bool close) {
    finish_either_way(loop, c, close);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    c.fd = 1;
}

inline void contradictory_flags(FakeLoop* loop, Connection& c, bool keep) {
    if (keep) retire_if(loop, c, !keep);
}

inline void legal_contradiction(FakeLoop* loop, Connection& c, bool keep) {
    contradictory_flags(loop, c, keep);
    c.fd = 1;
}

inline void retire_when_enabled(bool enabled, FakeLoop* loop, bool retire, Connection& c) {
    if (enabled) retire_if(loop, c, retire);
}

inline void independent_flags(FakeLoop* loop, Connection& c, bool unknown) {
    retire_when_enabled(false, loop, true, c);
    retire_when_enabled(true, loop, false, c);
    retire_when_enabled(unknown, loop, false, c);
    c.fd = 1;
    retire_when_enabled(true, loop, true, c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    c.fd = 2;
}

struct SlabHolder {
    SliceSlot slice;
};

// Releasing an enclosing slab invalidates embedded owner references and their cached aliases,
// whereas releasing only the embedded SliceSlot keeps the reference itself live.
inline void nested_owner_ref_invalidated_by_enclosing_slab(SlabPool<SlabHolder>& slab_pool,
                                                           SlicePool& slice_pool,
                                                           SlabSlot<SlabHolder>& outer1,
                                                           SlabSlot<SlabHolder>& outer2) {
    SlabHolder* holder1 = outer1.resolve(slab_pool);
    SliceSlot& slice1 = holder1->slice;
    u8* cached1 = slice1.data();
    outer1.release(slab_pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)slice1.empty();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    cached1[0] = 1;

    SlabHolder* holder2 = outer2.resolve(slab_pool);
    SliceSlot& slice2 = holder2->slice;
    u8* cached2 = slice2.data();
    slice2.release(slice_pool);
    (void)slice2.empty();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    cached2[0] = 2;
}

struct SiblingSlots {
    SliceSlot first;
    SliceSlot second;
};

inline void sibling_slot_lifetimes(SlabPool<SiblingSlots>& pool, SlicePool& slices,
                                   SlabSlot<SiblingSlots>& outer) {
    SiblingSlots* holder = outer.resolve(pool);
    SliceSlot& first = holder->first;
    u8* old = first.data();
    u8* keep = holder->second.data();
    first.release(slices);
    (void)holder->second.empty();
    keep[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    old[0] = 2;
    outer.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    keep[0] = 3;
}

// Aggregate pointer and reference aliases normalize embedded owner identity across accesses.
inline void aggregate_aliases_normalize_embedded_owners(SlabPool<SlabHolder>& slab_pool,
                                                        SlicePool& slice_pool,
                                                        SlabSlot<SlabHolder>& outer1,
                                                        SlabSlot<SlabHolder>& outer2,
                                                        SlabHolder* param_holder,
                                                        SlabHolder& other) {
    SlabHolder* a = outer1.resolve(slab_pool);
    SlabHolder* b = a;
    u8* p = a->slice.data();
    b->slice.release(slice_pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;

    SlabHolder* a2 = outer2.resolve(slab_pool);
    SlabHolder& r2 = *a2;
    u8* p2 = a2->slice.data();
    r2.slice.release(slice_pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p2[0] = 2;

    SlabHolder* old = param_holder;
    param_holder = &other;
    u8* p3 = param_holder->slice.data();
    old->slice.release(slice_pool);
    p3[0] = 3;
}

// Connection buffer-getter results track the enclosing connection and invalidate on close, while
// external buffer pointers stored in Connection fields remain exempt.
inline void connection_buffer_getters_invalidate_on_close(FakeLoop* loop,
                                                          Connection& c1,
                                                          Connection& c2,
                                                          Connection& c3,
                                                          Connection& c4,
                                                          Connection& c5,
                                                          Connection& c6) {
    const u8* p1 = c1.recv_buf.data();
    loop->close_conn(c1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p1, 1);

    SliceBuffer& rb = c2.recv_buf;
    u8* p2 = rb.write_ptr();
    loop->close_conn(c2);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p2[0] = 1;

    const u8* p3 = c3.buffered_response_data();
    loop->close_conn(c3);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    consume_bytes(p3, 1);

    const u8* p4 = c4.response_body_tail.data();
    loop->close_conn(c4);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    consume_bytes(p4, 1);

    const u8* ext = c5.capture_buf->data();
    loop->close_conn(c5);
    consume_bytes(ext, 1);

    loop->close_conn(c6);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    const u8* p6 = c6.recv_buf.data();
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    consume_bytes(p6, 1);
}

// Rebinding a pointer through a local pointer reference updates the underlying pointer's alias
// provenance and preserves writes through genuinely dangling pointer references.
inline void pointer_rebind_through_local_reference(
    SlicePool& pool, Connection& c1, Connection& c2, Connection& c3, bool flag) {
    u8* p = nullptr;
    u8*& ref = p;
    ref = c1.recv_slice.data();
    u8** out = &ref;
    c1.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    ref[0] = 2;
    *out = nullptr;

    u8* p2 = nullptr;
    u8*& ref2 = p2;
    ref2 = c2.recv_slice.data();
    ref2 = nullptr;
    c2.recv_slice.release(pool);
    *ref2 = 1;

    SliceLease lease3{nullptr};
    u8* p3 = nullptr;
    u8*& ref3 = p3;
    ref3 = lease3.data();
    u8* q3 = ref3;
    lease3.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q3[0] = 3;

    SliceLease lease_a{nullptr};
    SliceLease lease_b{nullptr};
    u8* pa = lease_a.data();
    u8* pb = nullptr;
    u8*& rmix = flag ? pa : pb;
    rmix = c3.recv_slice.data();
    c3.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    pb[0] = 4;
    lease_a.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    pa[0] = 5;

    u8* p4 = nullptr;
    u8*& ref4 = p4;
    p4 = lease_b.data();
    lease_b.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    ref4[0] = 6;

    SliceLease lease_d{nullptr};
    u8*& dangling = *lease_d.as<u8*>();
    lease_d.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    dangling = nullptr;
}

// pinned_config_ptr(&slot) propagates slot ownership while non-owner overloads stay exempt.
inline void pinned_config_ptr_tracks_slot_lifetime(PinnedConfigSlot& slot,
                                                   PinnedConfigSlot& slot2,
                                                   const RouteConfig* ext_cfg) {
    const RouteConfig* cfg = pinned_config_ptr(&slot);
    slot.release();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_i64(cfg->version);

    const RouteConfig* cfg2 = pinned_config_ptr(ext_cfg);
    slot2.release();
    consume_i64(cfg2->version);
}

// Connection buffer getters also track their backing SliceSlot so releasing/replacing the slot
// invalidates cached buffer pointers without closing the connection, while rebinding and reading a
// fresh pointer stays valid.
inline void connection_buffer_getters_track_backing_slots(SlicePool& pool,
                                                          Connection& c1,
                                                          Connection& c2,
                                                          Connection& c3,
                                                          Connection& c4,
                                                          Connection& c5,
                                                          Connection& c6,
                                                          Connection& c7,
                                                          Connection& c8,
                                                          Connection& c9,
                                                          u8* ext_storage) {
    c1.bind_request_receive_buffer(ext_storage, 64);
    u8* edit = c1.recv_buf.mutable_data();
    const u8* ciphertext = c1.tls_in_buf.data();
    c1.tls_in_slice.unmap();
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(ciphertext, 1);
    edit[0] = 0;
    const u8* p_recv = c1.recv_buf.data();
    c1.recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p_recv, 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    edit[0] = 1;

    const u8* p_send = c2.send_buf.data();
    c2.send_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p_send, 1);

    const u8* p_up = c3.upstream_recv_buf.data();
    c3.upstream_recv_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p_up, 1);

    u8* p_hdr = c4.response_header_buf.write_ptr();
    c4.response_header_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p_hdr[0] = 1;

    const u8* p_tin = c5.tls_in_buf.data();
    c5.tls_in_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p_tin, 1);

    u8* p_tout = c6.tls_out_buf.write_ptr();
    c6.tls_out_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p_tout[0] = 2;

    SliceBuffer& rb = c7.recv_buf;
    u8* p_rb = rb.write_ptr();
    c7.recv_slice.release(pool);
    rb.bind(ext_storage, 64);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p_rb[0] = 3;

    SliceBuffer* bp = &c8.send_buf;
    const u8* p_bp = bp->data();
    c8.send_slice.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(p_bp, 1);

    c9.recv_slice.release(pool);
    c9.bind_request_receive_buffer(ext_storage, 64);
    const u8* fresh = c9.recv_buf.data();
    consume_bytes(fresh, 1);
    const u8* ext = c9.capture_buf->data();
    c9.send_slice.release(pool);
    consume_bytes(ext, 1);
}

// Null checks through references to live local pointer storage are exempt (and resetting through
// them stays valid), whereas dereferencing the dangling pointer or checking a reference into a
// released allocation remains diagnosed.
inline void null_checks_through_live_vs_dangling_pointer_ref(SlicePool& pool,
                                                             Connection& c1,
                                                             Connection& c2,
                                                             Connection& c3) {
    u8* p1 = c1.recv_slice.data();
    u8*& ref1 = p1;
    c1.recv_slice.release(pool);
    if (ref1 != nullptr) ref1 = nullptr;

    u8* p2 = c2.recv_slice.data();
    u8*& ref2 = p2;
    c2.recv_slice.release(pool);
    if (ref2) {
    }
    if (!ref2) {
    }
    if (ref2 == nullptr) {
    }

    u8* p3 = c3.recv_slice.data();
    u8*& ref3 = p3;
    c3.recv_slice.release(pool);
    if (ref3 != nullptr) {
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        ref3[0] = 1;
    }

    SliceLease lease{nullptr};
    u8*& dangling = *lease.as<u8*>();
    lease.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    if (dangling != nullptr) {
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        dangling = nullptr;
    }
}

// Repeated getters on an unchanged slot/lease share connection/record identity, while slot/lease
// replacement assigns a fresh identity (conditional replacement retains the unreplaced path).
inline void repeated_owner_getters_share_identity(FakeLoop& loop,
                                                  SlabPool<Connection>& conn_pool,
                                                  SlabPool<SlabHolder>& slab_pool,
                                                  SlicePool& slice_pool,
                                                  SlabSlot<Connection>& slot1,
                                                  SlabSlot<Connection>& slot2,
                                                  SlabSlot<Connection>& slot3,
                                                  SlabSlot<Connection>& slot4,
                                                  SlabSlot<Connection>& slot5,
                                                  SlabSlot<Connection>& slot6,
                                                  SlabSlot<Connection>& slot7,
                                                  SlabSlot<SlabHolder>& outer,
                                                  bool flag) {
    Connection* p1 = slot1.resolve(conn_pool);
    Connection* q1 = slot1.resolve(conn_pool);
    loop.close_conn(*p1);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    q1->fd = 0;

    Connection* p2 = slot2.resolve(conn_pool);
    u8* s2 = slot2.resolve(conn_pool)->recv_slice.data();
    const u8* b2 = slot2.resolve(conn_pool)->recv_buf.data();
    loop.close_conn(*slot2.resolve(conn_pool));
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    p2->fd = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    s2[0] = 2;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    consume_bytes(b2, 1);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    slot2.resolve(conn_pool)->fd = 3;

    SlabLease<Connection, SlabPool<Connection>> lease = conn_pool.alloc_lease();
    Connection* lp = lease.get();
    Connection* lq = lease.get();
    loop.close_conn(*lp);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    lq->fd = 4;

    Connection* old_p = slot3.resolve(conn_pool);
    loop.close_conn(*old_p);
    slot3.release(conn_pool);
    slot3.store(conn_pool, conn_pool.alloc_lease());
    Connection* fresh_q = slot3.resolve(conn_pool);
    fresh_q->fd = 5;

    Connection* p4 = slot4.resolve(conn_pool);
    loop.close_conn(*p4);
    slot4 = slot5;
    Connection* q4 = slot4.resolve(conn_pool);
    q4->fd = 6;

    Connection* p6 = slot6.resolve(conn_pool);
    loop.close_conn(*p6);
    if (flag) {
        slot6.release(conn_pool);
        slot6.store(conn_pool, conn_pool.alloc_lease());
    }
    Connection* q6 = slot6.resolve(conn_pool);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    q6->fd = 7;

    Connection* p7 = slot7.resolve(conn_pool);
    loop.close_conn(*p7);
    if (!slot7.empty()) slot7.release(conn_pool);

    SlabHolder* h1 = outer.resolve(slab_pool);
    SlabHolder* h2 = outer.resolve(slab_pool);
    u8* sp = h1->slice.data();
    h2->slice.release(slice_pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    sp[0] = 8;
}

// Explicit `(void)` casts exempt only harmless non-volatile direct-variable discards; evaluated
// pointee/member operands remain diagnosed.
inline void explicit_void_cast_evaluates_operands(SlicePool& pool,
                                                  SlabPool<SlabItem>& item_pool,
                                                  FakeLoop& loop,
                                                  SliceSlot& s1,
                                                  SliceSlot& s2,
                                                  SlabSlot<SlabItem>& s4,
                                                  Connection& c) {
    u8* p = s1.data();
    u8*& ref = p;
    i64 local_val = 42;
    s1.release(pool);
    (void)p;
    (void)ref;
    (void)local_val;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)(p[0] + 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)*p;

    volatile u8* vp = s2.data();
    s2.release(pool);
    (void)vp;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)*vp;

    SliceLease lease3{nullptr};
    u8*& dangling = *lease3.as<u8*>();
    lease3.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)dangling;

    SlabItem* item = s4.resolve(item_pool);
    s4.release(item_pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (void)item->value;

    loop.close_conn(c);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    (void)c.fd;
}

// Local pointer-storage aliases (`auto** out = &p;`) propagate assignments and reads back to `p`
// while preserving safe reset/null-check patterns and keeping dangling `u8**` aliases diagnosed.
inline void pointer_storage_aliases_propagate_bindings(SlicePool& pool,
                                                       SlabPool<Connection>& conn_pool,
                                                       FakeLoop& loop,
                                                       SliceSlot& s1,
                                                       SliceSlot& s2,
                                                       SliceSlot& s3,
                                                       SliceSlot& s4,
                                                       SliceSlot& s5,
                                                       SliceSlot& s6,
                                                       SliceSlot& s7,
                                                       SliceSlot& s8,
                                                       SlabSlot<Connection>& cslot,
                                                       bool flag) {
    u8* p1 = nullptr;
    u8** out1 = &p1;
    *out1 = s1.data();
    s1.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p1[0] = 1;

    u8* p2 = nullptr;
    u8** out2 = &p2;
    *out2 = s2.data();
    s2.release(pool);
    (void)out2;
    if (*out2 != nullptr) {
    }
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    (*out2)[0] = 2;

    u8* p3 = nullptr;
    u8** out3 = &p3;
    u8** out3_copy = out3;
    out3_copy[0] = s3.data();
    u8* q3 = *out3;
    s3.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    q3[0] = 3;

    u8* p4 = nullptr;
    u8*& ref4 = p4;
    u8** out4 = &ref4;
    *out4 = s4.data();
    s4.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p4[0] = 4;

    u8* p5 = s5.data();
    u8** out5 = &p5;
    s5.release(pool);
    if (*out5 != nullptr) {
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        (*out5)[0] = 5;
    }
    if (*out5) {
    }
    if (!*out5) {
    }
    *out5 = nullptr;
    p5[0] = 5;

    u8* p6 = nullptr;
    u8* other6 = nullptr;
    u8** out6 = &p6;
    out6 = &other6;
    *out6 = s6.data();
    s6.release(pool);
    consume_bytes(p6, 1);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    other6[0] = 6;

    u8* p7a = nullptr;
    u8* p7b = nullptr;
    u8** out7 = flag ? &p7a : &p7b;
    *out7 = s7.data();
    s7.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p7a[0] = 7;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    p7b[0] = 8;

    u8* p8 = s8.data();
    u8** out8 = &p8;
    u8*& ref8 = *out8;
    s8.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    ref8[0] = 9;

    Connection* conn_p = nullptr;
    Connection** conn_out = &conn_p;
    *conn_out = cslot.resolve(conn_pool);
    loop.close_conn(*conn_p);
    // expected-warning@+1 {{use of connection or pooled object after close/free}}
    (*conn_out)->fd = 0;

    SliceLease lease_d{nullptr};
    u8** dangling_pp = lease_d.as<u8*>();
    lease_d.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    if (*dangling_pp != nullptr) {
        // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
        *dangling_pp = nullptr;
    }
}

struct ExternalHolder {
    u8* external = nullptr;
    u8 inline_arr[16]{};
    i64 value = 0;
    Connection* external_conn = nullptr;
    ExternalHolder* ext_holder = nullptr;
};

// Loading a pointer member (`holder->external`) does not inherit the containing slab lifetime,
// while references/addresses/decayed-arrays into `holder`'s storage remain invalidated on release.
inline void loaded_pointer_members_do_not_inherit_enclosing_slab(SlabPool<ExternalHolder>& pool,
                                                                 SlabSlot<ExternalHolder>& outer1,
                                                                 SlabSlot<ExternalHolder>& outer2,
                                                                 SlabSlot<ExternalHolder>& outer3,
                                                                 SlabSlot<ExternalHolder>& outer4,
                                                                 SlabSlot<ExternalHolder>& outer5,
                                                                 u8* local_arr) {
    ExternalHolder* h1 = outer1.resolve(pool);
    h1->external = local_arr;
    u8* p = h1->external;
    u8* p_off = h1->external + 4;
    u8* p_idx = &h1->external[0];
    u8& ext_byte = *h1->external;
    u8* chained_arr = h1->ext_holder->inline_arr;
    Connection* ext_conn = h1->external_conn;
    outer1.release(pool);
    p[0] = 1;
    p_off[0] = 2;
    p_idx[0] = 3;
    ext_byte = 4;
    chained_arr[0] = 5;
    ext_conn->fd = 0;

    ExternalHolder* h2 = outer2.resolve(pool);
    u8*& ext_ref = h2->external;
    outer2.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    ext_ref = nullptr;

    ExternalHolder* h3 = outer3.resolve(pool);
    u8** ext_pp = &h3->external;
    outer3.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *ext_pp = nullptr;

    ExternalHolder* h4 = outer4.resolve(pool);
    u8* arr_p = h4->inline_arr;
    u8& arr_el = h4->inline_arr[0];
    i64* val_p = &h4->value;
    outer4.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    arr_p[0] = 1;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    arr_el = 2;
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    *val_p = 3;

    ExternalHolder* h5 = outer5.resolve(pool);
    outer5.release(pool);
    // expected-warning@+1 {{use of pointer or reference alias after owning lease/slot}}
    u8* late_load = h5->external;
    consume_bytes(late_load, 1);
}

}  // namespace rut
