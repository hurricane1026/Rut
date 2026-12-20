#include "rut/common/types.h"
#include <atomic>

namespace rut {

struct Connection {};
struct ConnectionBase {};
struct Http2Conn {};
struct H1TlsUpstream {};
struct TimerNode;
struct RouteConfig {};
struct RouteEntry {};

// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using RawConnPtr = Connection*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using RawSlicePtr = u8*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using RawOpaquePtr = void*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using InnerTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using OuterTargetPtr = InnerTarget*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define MACRO_OPAQUE_PTR void*
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define MACRO_TARGET Connection
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define MACRO_QUAL_CONN const Connection*
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define INNER_MACRO_VOID void*
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define OUTER_MACRO_VOID INNER_MACRO_VOID

struct BadPersistentState {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Connection* owner;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    ConnectionBase* base;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Http2Conn* h2;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    H1TlsUpstream* upstream;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    TimerNode* timer;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    RawConnPtr alias_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    OuterTargetPtr nested_alias_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Connection* peers[4];
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Connection** indirect_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    _Atomic(Connection*) atomic_conn;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    std::atomic<RawConnPtr> std_atomic_conn;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    const RouteConfig* cfg;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    const RouteEntry* route;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
    u8* slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
    const u8* const_slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
    RawSlicePtr alias_slice;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
    u8* slice_array[2];
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    void* cb_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    const void* const_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    RawOpaquePtr alias_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    MACRO_OPAQUE_PTR macro_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    const MACRO_OPAQUE_PTR qualified_macro_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    MACRO_OPAQUE_PTR const trailing_const_macro_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    const MACRO_TARGET* macro_target_ptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    MACRO_QUAL_CONN macro_qual_conn;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    OUTER_MACRO_VOID nested_macro_ctx;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    std::atomic<MACRO_OPAQUE_PTR> atomic_macro_ctx;
    union {
        // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
        Connection* union_conn;
        // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
        u8* union_slice;
    };
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    static Connection* global_conn;
};

template <typename T>
struct GenericHolder {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    T* held;
};

// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using HolderTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
#define MACRO_HOLDER_TARGET Connection

struct UsesGenericHolder {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    GenericHolder<Connection> conn_holder;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    GenericHolder<HolderTarget> target_holder;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    GenericHolder<MACRO_HOLDER_TARGET> macro_holder;
};

template <typename T>
struct ValueWrapper {
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    T value;
};

// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using WrapperOpaque = void*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using BaseTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using PartialTarget = void*;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using AliasTplTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using BoxTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using TraitTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using ChainedBoxTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using PtrBoxTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using TraitBoxTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using QualifiedAliasTarget = Connection;
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using PartialAliasTarget = void*;

template <typename T, bool>
struct PartialHolder;
template <typename T>
struct PartialHolder<T*, true> {
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    T value;
};

template <typename T>
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using PtrAlias = T*;

template <typename T>
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using BoxAlias = GenericHolder<T>;

template <typename T>
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using ChainedBoxAlias = BoxAlias<T>;

template <typename T>
// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using PtrBoxAlias = GenericHolder<T*>;

template <typename T>
struct Traits {
    // expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
    using Ptr = T*;
    // expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
    using Box = GenericHolder<T>;
};

// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
void* make_opaque_ctx();

// expected-warning@+1 {{type source introduces a raw UAF-prone pointer field}}
using TraitsConn = Traits<QualifiedAliasTarget>;

struct UsesAdvancedOrigins {
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    ValueWrapper<WrapperOpaque> wrapped;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    PartialHolder<PartialTarget*, true> partial;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    PartialHolder<PtrAlias<PartialAliasTarget>, true> partial_alias;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    PtrAlias<AliasTplTarget> alias_tpl;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    BoxAlias<BoxTarget> box_alias;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    BoxAlias<MACRO_HOLDER_TARGET> macro_box_alias;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    ChainedBoxAlias<ChainedBoxTarget> chained_box;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    PtrBoxAlias<PtrBoxTarget> ptr_box;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Traits<TraitTarget>::Ptr trait_ptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Traits<TraitBoxTarget>::Box trait_box;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    TraitsConn::Ptr traits_conn_ptr;
    // expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
    decltype(make_opaque_ctx()) decltype_ctx;
};

struct DerivedHolder
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    : GenericHolder<BaseTarget> {};

// Allowed: function pointers, char views, handles/slots, and non-UAF scalars.
using CallbackOnlyTarget = Connection;
using CallbackOnlyOpaque = void*;
struct GoodPersistentState {
    using Callback = void (*)(void*, Connection&);
    using AliasCallback = void (*)(CallbackOnlyOpaque, CallbackOnlyTarget*);
    Callback on_recv;
    AliasCallback on_alias_cb;
    void (*on_send)(void*, Connection&);
    const char* text_view;
    Str str_view;
    ValueWrapper<i64> safe_wrapped;
    GenericHolder<i64> safe_holder;
    std::atomic<i64> safe_atomic;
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

struct WsDeflateCodec {};
struct WsH2Session {};
struct GrpcExchange {};
struct CaptureSlice {};
struct WsTextRewrite {};
struct WsClosePolicy {};

struct ResponseBodyChain {
    struct Node {
        Node* next = nullptr;
    };
    Node* head = nullptr;
};

struct BadExpandedAndRefState {
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    Connection& conn_ref;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    const RouteConfig& cfg_ref;
    // expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
    u8& slice_ref;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    WsDeflateCodec* deflate_codec = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    WsH2Session* ws_h2 = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    GrpcExchange* grpc_exchange = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    CaptureSlice* capture = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
    ResponseBodyChain::Node* body_node = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    const WsTextRewrite* ws_rewrite = nullptr;
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    const WsClosePolicy* ws_close = nullptr;
};

// expected-warning@+1 {{persistent runtime field stores raw void* pointer}}
static void* g_raw_opaque = nullptr;
// expected-warning@+1 {{persistent runtime field stores raw pooled-object pointer}}
thread_local Http2Conn* tls_raw_h2 = nullptr;
// expected-warning@+1 {{persistent runtime field stores raw byte-slice pointer}}
static u8* g_raw_slice = nullptr;

inline void bad_function_static_pointer() {
    // expected-warning@+1 {{persistent runtime field stores raw RCU config pointer}}
    static const RouteConfig* cached_cfg = nullptr;
    (void)cached_cfg;
}

}  // namespace rut
