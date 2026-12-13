#include "rut/common/types.h"

namespace rut {

struct Connection {};
struct ConnectionBase {};
struct Http2Conn {};
struct H1TlsUpstream {};
struct TimerNode;
struct RouteConfig {};
struct RouteEntry {};

using RawConnPtr = Connection*;
using RawSlicePtr = u8*;
using RawOpaquePtr = void*;

struct BadPersistentState {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    Connection* owner;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    ConnectionBase* base;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    Http2Conn* h2;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    H1TlsUpstream* upstream;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    TimerNode* timer;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    RawConnPtr alias_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    Connection* peers[4];
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    Connection** indirect_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    _Atomic(Connection*) atomic_conn;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer; use PinnedConfigSlot or EpochLease}}
    const RouteConfig* cfg;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer; use PinnedConfigSlot or EpochLease}}
    const RouteEntry* route;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan}}
    u8* slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan}}
    const u8* const_slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan}}
    RawSlicePtr alias_slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan}}
    u8* slice_array[2];
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer; use typed handle or ownership slot}}
    void* cb_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer; use typed handle or ownership slot}}
    const void* const_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer; use typed handle or ownership slot}}
    RawOpaquePtr alias_ctx;
    union {
        // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
        Connection* union_conn;
        // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer; use SliceSlot, SliceLease, or BufSpan}}
        u8* union_slice;
    };
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    static Connection* global_conn;
};

template <typename T>
struct GenericHolder {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer; use ConnHandle or PoolHandle}}
    T* held;
};

struct UsesGenericHolder {
    GenericHolder<Connection> conn_holder;
};

// Allowed: function pointers, char views, handles/slots, and non-UAF scalars.
struct GoodPersistentState {
    using Callback = void (*)(void*, Connection&);
    Callback on_recv;
    void (*on_send)(void*, Connection&);
    const char* text_view;
    Str str_view;
    i64 generation;
    i64 offset;
    i64 len;
};

// Allowed: explicit TCB ownership/allocator/intrusive types (and their nested types).
struct SliceSlot {
    u8* ptr;
};

struct EpochLease {
    const RouteConfig* route_config;
};

struct TimerNode {
    TimerNode* prev;
    TimerNode* next;
    void* user_data;
};

template <typename T>
struct SlabPool {
    struct Slot {
        T* ptr;
        u8* raw;
    };
    T* items;
};

struct UsesTcb {
    SliceSlot slice;
    EpochLease lease;
    SlabPool<Connection> pool;
};

// Allowed: local structs and lambdas inside function scope.
inline void local_scope_helper(Connection* c, u8* buf, void* ctx) {
    struct LocalFrame {
        Connection* c;
        u8* buf;
        void* ctx;
    };
    LocalFrame frame{c, buf, ctx};
    auto fn = [c, buf, ctx]() { return c != nullptr && buf != nullptr && ctx != nullptr; };
    (void)frame;
    (void)fn();
}

}  // namespace rut
