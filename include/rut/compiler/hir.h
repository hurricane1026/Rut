#pragma once

#include "rut/common/access_log_sink.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/listener_address.h"
#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/request_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/common/upstream_tls.h"
#include "rut/common/wait_limits.h"
#include "rut/common/ws_control_flow.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/integer_type.h"
#include "rut/compiler/node_pool.h"
#include "rut/compiler/recursion_depth.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"
#include <deque>
#include <string>

#include <sys/mman.h>

namespace rut {

struct AstExpr;

enum class HirProtocolKind : u8 {
    Custom,
    Error,
    Eq,
    Ord,
};

struct HirUpstream {
    Span span{};
    Str name{};
    u16 id = 0;
    // Address declared in the DSL via `upstream X at "..."` or
    // `upstream X { host: "...", port: N }`. `has_address == false`
    // means the runtime must bind this upstream via add_upstream();
    // analyze doesn't force an address on every upstream, to stay
    // compatible with test configs that register upstreams manually.
    // ip is in host byte order (RouteConfig::add_upstream expects
    // the same).
    bool has_address = false;
    u32 ip = 0;
    u16 port = 0;
    Str dns_host{};
    // Extra load-balancing endpoints beyond the primary (ip, port), from
    // `{ backends: [...] }`. Each forward site selects its explicit policy.
    // ips in host byte order, matching RouteConfig::add_upstream_backend.
    static constexpr auto kMaxExtraBackends =
        kMaxStaticBackends - 1;  // AstUpstreamDecl::kMaxBackends - 1
    u32 extra_count = 0;
    u32 extra_ips[kMaxExtraBackends] = {};
    u16 extra_ports[kMaxExtraBackends] = {};
    BackendMask failover_mask = BackendMask::none();
    u8 minimum_healthy_weight_percent = 0;
    u8 connect_attempts = 3;
    u8 connect_timeout_seconds = 0;  // 0 retains the global timeout.
    u8 response_header_timeout_seconds = 0;
    u8 response_body_idle_timeout_seconds = 0;
    u8 write_timeout_seconds = 0;
    u32 weight_count = 0;
    u16 backend_weights[kMaxStaticBackends]{};
    // Active health-check config copied from the DSL (data only; no probing in
    // this slice). hc_enabled gates the rest. path/interval required when set;
    // status defaults to 200. hc_path is a Str (like name) copied into a char
    // buffer at populate_route_config via set_upstream_health_check.
    UpstreamTlsSpec tls{};
    bool http2 = false;
    bool hc_enabled = false;
    Str hc_host{};
    Str hc_https_sni{};
    ActiveHealthHeaders hc_headers{};
    Str hc_path{};
    u32 hc_interval_ms = 0;
    u32 hc_unhealthy_interval_ms = 0;
    u8 hc_concurrency = 0;  // 0 retains the existing scheduling behavior
    u16 hc_expected_status = 200;
    ActiveHealthStatuses hc_healthy_statuses{};
    ActiveHealthStatuses hc_unhealthy_statuses{};
    ActiveHealthThresholds hc_thresholds{};
    PassiveHealthPolicy passive_health{};
    bool hc_require_initial_success = false;
    ActiveHealthType hc_type = ActiveHealthType::Http;
    u32 hc_timeout_ms = 0;  // 0 inherits the host loop upstream timeout
};

struct HirListener {
    Span span{};
    ListenerAddress address = ListenerAddress::IPv4Wildcard;
    u16 port = 0;
    u32 ipv4_host = 0;
};

struct HirAccessLogDecl {
    Span span{};
    Span path_field_span{};
    Span path_token_span{};
    Span path_span{};
    Str path{};
    Span format_field_span{};
    Span format_value_span{};
    AccessLogFormatProfile format = AccessLogFormatProfile::None;
    Span publication_field_span{};
    Span publication_value_span{};
    AccessLogPublicationProfile publication = AccessLogPublicationProfile::None;
};
struct HirImport {
    Span span{};
    Str path{};
    bool is_system_crypto = false;
    bool selective = false;
    bool has_namespace_alias = false;
    Str namespace_alias{};
    bool has_package_decl = false;
    bool same_package = false;
    Str package_name{};
};

struct HirAlias {
    static constexpr u32 kMaxTargetParts = 8;
    Span span{};
    Str name{};
    FixedVec<Str, kMaxTargetParts> target_parts;
};

struct HirTypeAlias {
    static constexpr u32 kMaxTypeParams = AstTypeAliasDecl::kMaxTypeParams;
    static constexpr u32 kMaxArms = AstTypeAliasDecl::kMaxArms;
    struct ArmDecl {
        bool is_wildcard = false;
        bool is_type_equality = false;
        Str type_param{};
        Str associated_name{};
        Str rhs_type_param{};
        Str rhs_associated_name{};
        Str constraint_namespace{};
        Str constraint{};
        AstTypeRef type{};
    };
    Span span{};
    Str name{};
    FixedVec<Str, kMaxTypeParams> type_params;
    bool is_match = false;
    bool has_int_range = false;
    IntRange int_range{};
    AstTypeRef target{};
    FixedVec<ArmDecl, kMaxArms> arms;
};

enum class HirExprKind : u8 {
    BoolLit,
    IntLit,
    // `64b` / `16kb` / `2mb` / `1gb` literal; int_value holds the byte count.
    ByteSizeLit,
    StrLit,
    RegexMatch,
    RegexCapture,
    StringConcat,
    StringPredicate,
    StringTrim,       // byte-exact prefix/suffix removal; borrowed result
    IpParse,          // strict IPv4 text -> optional IP
    IpInCidr,         // IP + CIDR str -> bool
    Fnv32,            // FNV-1a 32-bit hash -> i32
    Fnv64,            // FNV-1a 64-bit hash -> i64
    StringSplit,      // request-owned bounded string fields
    StringTransform,  // owned upper/lower/literal replacement, optional str
    RegexReplace,     // owned bounded RE2 replacement, optional str
    Tuple,
    // Array literal: elements stored in `args`. analyze rejects heterogeneous
    // arrays and bare empty `[]`; typed empty route locals are currently
    // accepted only when their `let xs: [T] = []` binding is used solely as a
    // static for-loop iterator.
    // Element count is a value property on `HirExpr.array_len`, not a type
    // property; the result's HirTypeShape carries only `array_elem_shape_index`.
    ArrayLit,
    TupleSlot,
    // Ordered helper guard: lhs is the condition and rhs is the successful
    // continuation; a false condition returns the attached response status.
    RespondGuardThen,
    VariantCase,
    IfElse,
    Call,
    StructInit,
    Field,
    ReqHeaderAll,
    ReqQueryAll,     // ordered, owned raw values -> Collected<str>?
    ReqHeaderCount,  // original case-insensitive field count; -1 on parse failure
    ReqHeaderAt,     // case-insensitive Nth header value (0-based) -> Optional(str)
    ReqUniqueHeader,
    ReqHeader,
    // `req.set("Name", value)` statement effect. `str_value` is the validated
    // literal header name; `lhs` is the plain string value. The expression
    // echoes the value internally so it can use the existing effect/value
    // materialization pipeline, but analyze forbids value-position use.
    ReqSetHeader,
    // `req.add("Name", "value")`: preserves existing same-named fields and
    // appends one new field line.
    ReqAddHeader,
    ReqRemoveHeader,  // Remove all case-insensitive matches before forwarding.
    // Compile-time Response builder. int_value is the validated status code;
    // field_inits stores ordered literal response headers.
    ResponseInit,
    RespHeader,
    RespSetHeader,
    RespAddHeader,
    RespRemoveHeader,
    ReqParam,
    ReqCookie,
    ReqUniqueCookie,
    ReqQueryCount,  // exact query key occurrence count; -1 on parse failure
    ReqQueryAt,     // Nth query value (0-based) -> Optional(str)
    ReqQuery,
    ReqQueryString,
    ReqTlsClientCertSha256,
    ReqRoutingString,
    ReqConnectionScalar,
    ReqPath,
    ReqPathOnly,
    ReqBody,
    ReqKeepAlive,
    ReqChunked,
    ReqHasContentLength,
    ReqHttp10,
    ReqHttp11,
    ReqHttpVersion,
    ReqContentLength,
    ReqRemoteAddr,
    // HTTP method literal — int_value holds the HttpMethod enum
    // value (0=GET, 1=POST, …, matching rut/runtime/http_parser.h).
    ConstMethod,
    // Read of the parsed request method from the current connection.
    ReqMethod,
    Nil,
    Error,
    LocalRef,
    Eq,
    Lt,
    Gt,
    // Bitwise builtins (`bitwise.and(a, b)` etc.) — binary i32 ops on
    // lhs/rhs. `bitwise.flip(a)` desugars to BitXor(a, -1) at analyze time.
    BitAnd,
    BitOr,
    BitXor,
    BitShl,
    BitShr,
    // Every arithmetic operation checks the signed or unsigned result domain.
    // Unary minus is Sub(IntLit 0, x) from the parser.
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    // Sign-extend a runtime i32 to i64 — produced only by the `i64(x)`
    // builtin (literals fold at analyze time). Operand in lhs; result I64.
    IntegerCast,
    TryIntegerCast,
    WidenI64,
    // `time.nowMicros()` — monotonic microseconds, type I64, nullary.
    TimeNowMicros,
    // `time.nowUnix()` — wall-clock Unix seconds, type Optional<I64>, nullary.
    TimeNowUnix,
    BearerMatches,
    BasicMatches,
    HmacSha256Matches,
    StandardWebhookValid,
    SignedRequestValid,
    JwtClaimsValidWithLifetime,
    HttpTokenListAllows,
    HttpOriginListAllows,
    HashDigest,
    ConstantTimeEqual,
    Uuid,
    RandomBytes,
    JweDecryptDirA256Gcm,
    JsonOp,
    JsonDecode,
    HttpCallFanout,
    HttpCallFanoutSlot,
    // `max(a, b)` / `min(a, b)` builtins — same-width {I32,I64} binary,
    // signed; single evaluation (real opcodes, not an IfElse desugar).
    MaxInt,
    MinInt,
    Or,
    NoError,
    HasValue,
    ValueOf,
    MissingOf,
    MatchPayload,
    VariantTag,
    ProtocolCall,
    WaitResult,
    WaitField,
    // Cache<K, i64> state ops (DESIGN.md §3.3.6). cache_index selects
    // the declared instance; key operand in lhs. CacheGet → I64 with
    // may_nil=true (miss covers never-seen AND evicted); CacheSet carries
    // the value in rhs and echoes it (type I64).
    CacheGet,
    CacheSet,
    // Hash<K, i64> strict non-evicting state ops (eBPF BPF_MAP_TYPE_HASH model).
    // cache_index selects the declared instance in HirModule::hashes.
    HashGet,
    HashSet,
    HashDelete,
    HashCount,
    // Gauge exact indexed in-flight concurrency counter (eBPF ARRAY model).
    GaugeGet,
    GaugeAcquire,
    GaugeCapacity,
    // Set<IP> / Set<CIDR> exact IPv4 LPM radix trie (eBPF LPM_TRIE model).
    SetContains,
    SetAdd,
    SetRemove,
    SetCount,
    TimerSchedule,
    TimerHandleCancel,
    TimerHandleReschedule,
    TimerScheduled,
    TimerScheduleError,
    TimerCancel,
    CacheNotify,
    // A projection from a callback-scoped WebSocketMessage. lhs retains the
    // typed receiver through ordinary helper inlining; str_value names the field.
    WsMessageField,
    // Built-in closed protocol enum. int_value is its language case index,
    // independent of the WebSocket wire opcode.
    ConstWsCase,
    BytesLit,
    BytesCount,
    // Lexical evaluation: lhs is evaluated once before rhs. BoundValue refers
    // to that initializer node identity, so helper inlining cannot capture a
    // different local with a coincidentally equal slot index.
    LetIn,
    BoundValue,
    CollectBytes,  // lhs input, rhs initial state, args[0] synchronous step
    CollectedCount,
    CollectedGet,
    WsForward,  // lhs payload, int_value Text/Binary wire opcode; produces an action
    WsClose,    // lhs code, rhs reason; produces an action
};

enum class HirTypeKind : u8 {
    Unknown,
    Bool,
    I32,
    // 64-bit signed integer. Produced by the `i64(x)` conversion builtin and
    // by int literals that don't fit i32; arithmetic/comparisons are
    // same-type ({I32,I64}) — no implicit mixing.
    I64,
    Str,
    Json,
    Generic,
    Associated,
    Variant,
    Tuple,
    Struct,
    Method,
    ByteSize,
    IP,
    // Homogeneous fixed-size sequence. Carrier for `for x in <arr>` iteration.
    // Type-shape info lives in HirTypeShape via `array_elem_shape_index`
    // alone; length is a *value* property on `HirExpr.array_len` so two
    // arrays with the same element type but different lengths share one
    // shape. Composite-type host structures (HirLocal, HirExpr, etc.)
    // reference the shape through their existing `shape_index` rather than
    // mirroring inline fields.
    Array,
    // A bounded response builder local. It is consumed by `return <local>` and
    // does not have a runtime MIR carrier in the initial literal-only slice.
    Response,
    // Borrowed complete Text/Binary message; only message callbacks supply values.
    // It has no HTTP/MIR storage representation and cannot outlive the callback.
    WebSocketMessage,
    WebSocketConnection,
    WebSocketMessageKind,
    WebSocketDirection,
    // Raw octets. Runtime views use the existing pointer/length carrier;
    // source typing keeps these separate from text and JSON.
    Bytes,
    WebSocketClose,
    TcpConnection,
    UdpSocket,
    Collected,  // immutable bounded result collection; element shape below
    TimerHandle,
    Int,
    I8,
    I16,
    U8,
    U16,
    U32,
    U64,
};

constexpr bool is_ws_enum_type(HirTypeKind type) {
    return type == HirTypeKind::WebSocketMessageKind || type == HirTypeKind::WebSocketDirection;
}

constexpr bool is_ws_borrowed_type(HirTypeKind type) {
    return type == HirTypeKind::WebSocketMessage || type == HirTypeKind::WebSocketConnection ||
           type == HirTypeKind::WebSocketClose;
}

inline constexpr u32 kMaxTupleSlots = 10;

struct HirTypeShape {
    HirTypeKind type = HirTypeKind::Unknown;
    bool is_concrete = false;
    bool has_int_range = false;
    IntRange int_range{};
    u32 generic_index = 0xffffffffu;
    u32 variant_index = 0xffffffffu;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    u32 tuple_elem_shape_indices[kMaxTupleSlots]{};
    // Array-typed shape: array_elem_shape_index points at another
    // HirTypeShape in HirModule::type_shapes describing the element type.
    // Length is a *value* property (lives on HirExpr.array_len, carried
    // forward to MIR for unroll) — not a type property, so two arrays of
    // the same element type with different lengths still share one shape.
    // Sentinel: type != Array → array_elem_shape_index = 0xffffffffu.
    u32 array_elem_shape_index = 0xffffffffu;
};

struct HirProtocol {
    static constexpr u32 kMaxMethods = 8;
    static constexpr u32 kMaxAssociatedTypes = 8;
    struct AssociatedTypeDecl {
        Str name{};
    };
    struct MethodDecl {
        struct ParamDecl {
            Str type_name{};
            HirTypeKind type = HirTypeKind::Unknown;
            bool has_int_range = false;
            IntRange int_range{};
            u32 generic_index = 0xffffffffu;
            Str associated_name{};
            u32 variant_index = 0xffffffffu;
            u32 struct_index = 0xffffffffu;
            u32 tuple_len = 0;
            HirTypeKind tuple_types[kMaxTupleSlots]{};
            u32 tuple_variant_indices[kMaxTupleSlots]{};
            u32 tuple_struct_indices[kMaxTupleSlots]{};
            u32 shape_index = 0xffffffffu;
        };
        Str name{};
        FixedVec<ParamDecl, 8> params;
        bool has_return_type = false;
        Str return_type_name{};
        HirTypeKind return_type = HirTypeKind::Unknown;
        bool return_has_int_range = false;
        IntRange return_int_range{};
        u32 return_generic_index = 0xffffffffu;
        Str return_associated_name{};
        u32 return_variant_index = 0xffffffffu;
        u32 return_struct_index = 0xffffffffu;
        u32 return_tuple_len = 0;
        HirTypeKind return_tuple_types[kMaxTupleSlots]{};
        u32 return_tuple_variant_indices[kMaxTupleSlots]{};
        u32 return_tuple_struct_indices[kMaxTupleSlots]{};
        u32 return_shape_index = 0xffffffffu;
        bool return_may_nil = false;
        bool return_may_error = false;
        u32 return_error_struct_index = 0xffffffffu;
        u32 return_error_variant_index = 0xffffffffu;
        u32 function_index = 0xffffffffu;
    };
    Span span{};
    Str name{};
    HirProtocolKind kind = HirProtocolKind::Custom;
    FixedVec<AssociatedTypeDecl, kMaxAssociatedTypes> associated_types;
    FixedVec<MethodDecl, kMaxMethods> methods;
};

struct HirConformance {
    Span span{};
    u32 protocol_index = 0xffffffffu;
    HirTypeKind type = HirTypeKind::Unknown;
    u32 variant_index = 0xffffffffu;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    HirTypeKind tuple_types[kMaxTupleSlots]{};
    u32 tuple_variant_indices[kMaxTupleSlots]{};
    u32 tuple_struct_indices[kMaxTupleSlots]{};
    bool is_generic_template = false;
};

struct HirVariant {
    static constexpr u32 kMaxTypeParams = 4;
    static constexpr u32 kMaxGenericProtocols = 4;
    struct TypeArgRef {
        HirTypeKind type = HirTypeKind::Unknown;
        bool has_int_range = false;
        IntRange int_range{};
        u32 generic_index = 0xffffffffu;
        u32 variant_index = 0xffffffffu;
        u32 struct_index = 0xffffffffu;
        u32 tuple_len = 0;
        HirTypeKind tuple_types[kMaxTupleSlots]{};
        u32 tuple_variant_indices[kMaxTupleSlots]{};
        u32 tuple_struct_indices[kMaxTupleSlots]{};
        u32 shape_index = 0xffffffffu;
    };
    struct CaseDecl {
        Str name{};
        HirTypeKind payload_type = HirTypeKind::Unknown;
        bool has_payload = false;
        bool payload_has_int_range = false;
        IntRange payload_int_range{};
        u32 payload_generic_index = 0xffffffffu;
        bool payload_generic_has_error_constraint = false;
        bool payload_generic_has_eq_constraint = false;
        bool payload_generic_has_ord_constraint = false;
        u32 payload_generic_protocol_index = 0xffffffffu;
        u32 payload_generic_protocol_count = 0;
        u32 payload_generic_protocol_indices[kMaxGenericProtocols]{};
        u32 payload_variant_index = 0xffffffffu;
        u32 payload_struct_index = 0xffffffffu;
        u32 payload_tuple_len = 0;
        HirTypeKind payload_tuple_types[kMaxTupleSlots]{};
        u32 payload_tuple_variant_indices[kMaxTupleSlots]{};
        u32 payload_tuple_struct_indices[kMaxTupleSlots]{};
        u32 payload_template_variant_index = 0xffffffffu;
        u32 payload_template_struct_index = 0xffffffffu;
        u32 payload_type_arg_count = 0;
        TypeArgRef payload_type_args[kMaxTypeParams]{};
        u32 payload_shape_index = 0xffffffffu;
    };

    Span span{};
    Str name{};
    FixedVec<Str, kMaxTypeParams> type_params;
    u32 template_variant_index = 0xffffffffu;
    u32 instance_type_arg_count = 0;
    HirTypeKind instance_type_args[kMaxTypeParams]{};
    u32 instance_generic_indices[kMaxTypeParams]{};
    u32 instance_variant_indices[kMaxTypeParams]{};
    u32 instance_struct_indices[kMaxTypeParams]{};
    u32 instance_tuple_lens[kMaxTypeParams]{};
    HirTypeKind instance_tuple_types[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_tuple_variant_indices[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_tuple_struct_indices[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_shape_indices[kMaxTypeParams]{};
    static constexpr u32 kMaxCases = 16;
    FixedVec<CaseDecl, kMaxCases> cases;
};

struct HirStruct {
    static constexpr u32 kMaxTypeParams = 4;
    static constexpr u32 kMaxGenericProtocols = 4;
    using TypeArgRef = HirVariant::TypeArgRef;
    struct FieldDecl {
        Str name{};
        Str type_name{};
        HirTypeKind type = HirTypeKind::Unknown;
        bool is_error_type = false;
        bool has_int_range = false;
        IntRange int_range{};
        u32 generic_index = 0xffffffffu;
        bool generic_has_error_constraint = false;
        bool generic_has_eq_constraint = false;
        bool generic_has_ord_constraint = false;
        u32 generic_protocol_index = 0xffffffffu;
        u32 generic_protocol_count = 0;
        u32 generic_protocol_indices[kMaxGenericProtocols]{};
        u32 variant_index = 0xffffffffu;
        u32 struct_index = 0xffffffffu;
        u32 tuple_len = 0;
        HirTypeKind tuple_types[kMaxTupleSlots]{};
        u32 tuple_variant_indices[kMaxTupleSlots]{};
        u32 tuple_struct_indices[kMaxTupleSlots]{};
        u32 template_variant_index = 0xffffffffu;
        u32 template_struct_index = 0xffffffffu;
        u32 type_arg_count = 0;
        TypeArgRef type_args[kMaxTypeParams]{};
        u32 shape_index = 0xffffffffu;
    };

    Span span{};
    Str name{};
    bool conforms_error = false;
    FixedVec<Str, kMaxTypeParams> type_params;
    u32 template_struct_index = 0xffffffffu;
    u32 instance_type_arg_count = 0;
    HirTypeKind instance_type_args[kMaxTypeParams]{};
    u32 instance_generic_indices[kMaxTypeParams]{};
    u32 instance_variant_indices[kMaxTypeParams]{};
    u32 instance_struct_indices[kMaxTypeParams]{};
    u32 instance_tuple_lens[kMaxTypeParams]{};
    HirTypeKind instance_tuple_types[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_tuple_variant_indices[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_tuple_struct_indices[kMaxTypeParams][kMaxTupleSlots]{};
    u32 instance_shape_indices[kMaxTypeParams]{};
    static constexpr u32 kMaxFields = 8;
    FixedVec<FieldDecl, kMaxFields> fields;
};

struct HirExpr {
    struct FieldInit {
        Str name{};
        HirExpr* value = nullptr;
    };

    HirExprKind kind = HirExprKind::BoolLit;
    HirTypeKind type = HirTypeKind::Unknown;
    Span span{};
    bool may_nil = false;
    bool may_error = false;
    // A Str produced by JSON serialization retains its media-type provenance
    // so response lowering can select application/json without guessing from
    // the carrier type alone.
    bool is_json_encoded = false;
    // A checked arithmetic carrier stores the value and its failure bit as a
    // two-slot tuple.  The value slot is only readable after the producer's
    // failure bit has been proven false (unless this is a folded constant).
    bool checked_arithmetic = false;
    bool wrapping_arithmetic = false;
    bool checked_arithmetic_safe = false;
    bool checked_arithmetic_folded = false;
    // The operation is still represented as a (value, failed) carrier, but
    // its operand ranges prove that failed is always false.  Lowering may
    // use the native arithmetic path while retaining the carrier shape.
    bool checked_arithmetic_proven_safe = false;
    bool proven_safe_arithmetic = false;
    bool skip_lower_bound_check = false;
    bool skip_upper_bound_check = false;
    bool compute_in_i64 = false;
    bool bool_value = false;
    i64 int_value = 0;
    WideIntegerBits wide_value{};
    bool bare_integer = false;
    bool has_int_range = false;
    IntRange int_range{};
    Str str_value{};
    Str msg{};
    u32 local_index = 0;
    u32 generic_index = 0xffffffffu;
    Str associated_name{};
    bool generic_has_error_constraint = false;
    bool generic_has_eq_constraint = false;
    bool generic_has_ord_constraint = false;
    static constexpr u32 kMaxGenericProtocols = 4;
    u32 generic_protocol_index = 0xffffffffu;
    u32 generic_protocol_count = 0;
    u32 generic_protocol_indices[kMaxGenericProtocols]{};
    u32 protocol_index = 0xffffffffu;
    u32 variant_index = 0;
    u32 struct_index = 0xffffffffu;
    u32 case_index = 0;
    u32 tuple_len = 0;
    HirTypeKind tuple_types[kMaxTupleSlots]{};
    u32 tuple_variant_indices[kMaxTupleSlots]{};
    u32 tuple_struct_indices[kMaxTupleSlots]{};
    u32 shape_index = 0xffffffffu;
    u32 error_struct_index = 0xffffffffu;
    u32 error_variant_index = 0xffffffffu;
    u32 error_case_index = 0xffffffffu;
    // For HirExprKind::ArrayLit: compile-time-known element count. Elements
    // themselves live in `args`. For non-Array exprs: 0.
    u32 array_len = 0;
    // CacheGet/CacheSet: index into HirModule::caches.
    u32 cache_index = 0xffffffffu;
    HirExpr* lhs = nullptr;
    HirExpr* rhs = nullptr;
    bool is_pipe_conditional = false;
    bool is_eager_fallback = false;
    i16 respond_status_code = 0;
    Str respond_response_body{};
    struct RespondHeader {
        Str key{};
        Str value{};
    };
    RespondHeader* respond_response_headers = nullptr;
    u8 respond_response_header_count = 0;
    bool is_wait_result = false;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    u32 wait_payload = 0;
    u8 wait_arm_mask = kWaitEventArmTimer;
    u32 wait_index = 0xffffffffu;
    // Struct/object construction is still capped by the AST at 8 fields, but
    // ResponseInit also uses this storage for its ordered literal header prefix.
    // Match the language's existing 16-header terminator limit so builder syntax
    // does not impose a smaller, surprising cap.
    static constexpr u32 kMaxFieldInits = 16;
    // HIR-level cap stays at 8 even though AstExpr::kMaxArgs = 32: HirRoute
    // sits at ~300 KB on stack and is copied on each recursive
    // analyze_file_internal call (via `HirRoute scratch{}`). A 32-wide cap
    // here inflates the exprs / locals / for_loops pools enough to blow the
    // 8 MB thread stack during cyclic-import tests. Phase 3a's ArrayLit
    // analyze catches > kMaxArgs element arrays cleanly; a larger HIR cap
    // can land when we introduce an out-of-line array-element pool.
    static constexpr u32 kMaxArgs = 8;
    FixedVec<FieldInit, kMaxFieldInits> field_inits;
    FixedVec<HirExpr*, kMaxArgs> args;
};

// A bounded String construction can allocate/fail; preserve its selected branch
// and call-site evaluation even when pure scalar trees can still be substituted.
[[nodiscard]] inline bool hir_requires_ordered_evaluation(const HirExpr& value, i64 depth = 0) {
    if (depth > 128) return true;
    if (value.kind == HirExprKind::Add || value.kind == HirExprKind::Sub ||
        value.kind == HirExprKind::Mul || value.kind == HirExprKind::Div ||
        value.kind == HirExprKind::Mod || value.kind == HirExprKind::IntegerCast ||
        value.kind == HirExprKind::TryIntegerCast)
        return true;
    if (value.kind == HirExprKind::StringConcat || value.kind == HirExprKind::ReqHeaderAll ||
        value.kind == HirExprKind::ReqQueryAll || value.kind == HirExprKind::StringSplit ||
        value.kind == HirExprKind::StringTransform || value.kind == HirExprKind::RegexReplace ||
        value.kind == HirExprKind::CollectBytes || value.kind == HirExprKind::CollectedCount ||
        value.kind == HirExprKind::CollectedGet)
        return true;
    if (value.kind == HirExprKind::JsonOp &&
        (value.int_value == range_int{u8(json::Op::BytesConcat)}.value() ||
         value.int_value == range_int{u8(json::Op::FormatInt)}.value()))
        return true;
    // Cache, Hash, Gauge, and Set operations observe or mutate per-shard state.
    // They must be evaluated at their source position rather than duplicated
    // when a tuple/record local is substituted after a wait, or speculatively
    // run across short-circuit/conditional branches.
    if (value.kind == HirExprKind::CacheGet || value.kind == HirExprKind::HashGet ||
        value.kind == HirExprKind::HashSet || value.kind == HirExprKind::HashDelete ||
        value.kind == HirExprKind::HashCount || value.kind == HirExprKind::GaugeGet ||
        value.kind == HirExprKind::GaugeAcquire || value.kind == HirExprKind::GaugeCapacity ||
        value.kind == HirExprKind::SetContains || value.kind == HirExprKind::SetAdd ||
        value.kind == HirExprKind::SetRemove || value.kind == HirExprKind::SetCount)
        return true;
    if (value.kind == HirExprKind::BoundValue) return false;
    if (value.lhs && hir_requires_ordered_evaluation(*value.lhs, next_recursion_depth(depth)))
        return true;
    if (value.rhs && hir_requires_ordered_evaluation(*value.rhs, next_recursion_depth(depth)))
        return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.args.len; ++i)
        if (value.args[i.index()] &&
            hir_requires_ordered_evaluation(*value.args[i.index()], next_recursion_depth(depth)))
            return true;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.field_inits.len; ++i)
        if (value.field_inits[i.index()].value &&
            hir_requires_ordered_evaluation(*value.field_inits[i.index()].value,
                                            next_recursion_depth(depth)))
            return true;
    return false;
}

[[nodiscard]] inline bool hir_contains_respond_guard_then(const HirExpr& value, i64 depth = 0) {
    if (depth > 128) return true;
    if (value.kind == HirExprKind::RespondGuardThen) return true;
    if (value.lhs && hir_contains_respond_guard_then(*value.lhs, next_recursion_depth(depth)))
        return true;
    if (value.rhs && hir_contains_respond_guard_then(*value.rhs, next_recursion_depth(depth)))
        return true;
    for (::safecpp::range_int<0> i; i < range_int{value.args.len}.value(); ++i)
        if (value.args[i.index()] &&
            hir_contains_respond_guard_then(*value.args[i.index()], next_recursion_depth(depth)))
            return true;
    for (::safecpp::range_int<0> i; i < range_int{value.field_inits.len}.value(); ++i)
        if (value.field_inits[i.index()].value &&
            hir_contains_respond_guard_then(*value.field_inits[i.index()].value,
                                            next_recursion_depth(depth)))
            return true;
    return false;
}

struct HirFunction {
    static constexpr u32 kMaxTypeParams = 4;
    struct TypeParamDecl {
        static constexpr u32 kMaxConstraints = 4;
        Str name{};
        bool has_constraint = false;
        Str constraint{};
        HirProtocolKind constraint_kind = HirProtocolKind::Custom;
        bool has_error_constraint = false;
        bool has_eq_constraint = false;
        bool has_ord_constraint = false;
        u32 custom_protocol_count = 0;
        Str constraints[kMaxConstraints]{};
        HirProtocolKind constraint_kinds[kMaxConstraints]{};
        u32 custom_protocol_indices[kMaxConstraints]{};
    };
    struct ParamDecl {
        Str name{};
        HirTypeKind type = HirTypeKind::Unknown;
        bool has_int_range = false;
        IntRange int_range{};
        u32 generic_index = 0xffffffffu;
        Str associated_name{};
        bool generic_has_error_constraint = false;
        bool generic_has_eq_constraint = false;
        bool generic_has_ord_constraint = false;
        u32 generic_protocol_index = 0xffffffffu;
        u32 generic_protocol_count = 0;
        u32 generic_protocol_indices[HirExpr::kMaxGenericProtocols]{};
        u32 template_variant_index = 0xffffffffu;
        u32 template_struct_index = 0xffffffffu;
        u32 type_arg_count = 0;
        HirVariant::TypeArgRef type_args[kMaxTypeParams]{};
        u32 variant_index = 0xffffffffu;
        u32 struct_index = 0xffffffffu;
        u32 tuple_len = 0;
        HirTypeKind tuple_types[kMaxTupleSlots]{};
        u32 tuple_variant_indices[kMaxTupleSlots]{};
        u32 tuple_struct_indices[kMaxTupleSlots]{};
        u32 shape_index = 0xffffffffu;
        bool has_underscore_label = false;
    };

    Span span{};
    Str name{};
    bool is_system_crypto = false;
    HirTypeKind return_type = HirTypeKind::Unknown;
    bool return_has_int_range = false;
    IntRange return_int_range{};
    u32 return_generic_index = 0xffffffffu;
    Str return_associated_name{};
    u32 return_template_variant_index = 0xffffffffu;
    u32 return_template_struct_index = 0xffffffffu;
    u32 return_type_arg_count = 0;
    HirVariant::TypeArgRef return_type_args[kMaxTypeParams]{};
    u32 return_variant_index = 0xffffffffu;
    u32 return_struct_index = 0xffffffffu;
    u32 return_tuple_len = 0;
    HirTypeKind return_tuple_types[kMaxTupleSlots]{};
    u32 return_tuple_variant_indices[kMaxTupleSlots]{};
    u32 return_tuple_struct_indices[kMaxTupleSlots]{};
    u32 return_shape_index = 0xffffffffu;
    static constexpr u32 kMaxParams = 8;
    FixedVec<TypeParamDecl, kMaxTypeParams> type_params;
    FixedVec<ParamDecl, kMaxParams> params;
    NodePool<HirExpr> exprs;
    // Chain-after currently replays only Response header mutations. Remember
    // whether the source helper also contained another statement effect so a
    // call site cannot silently drop it during expansion.
    bool has_non_response_statement_effect = false;
    // Phase capability retained before normalization can fold away a read.
    bool uses_http_values = false;
    struct RespondHeader {
        Str key{};
        Str value{};
    };
    struct RespondGuard {
        Span span{};
        HirExpr cond{};
        i32 status_code = 0;
        Str response_body{};
        static constexpr u32 kMaxHeaders = 16;
        FixedVec<RespondHeader, kMaxHeaders> response_headers;
    };
    static constexpr u32 kMaxRespondGuards = 4;
    FixedVec<RespondGuard, kMaxRespondGuards> respond_guards;
    HirExpr body{};
    // The same typed source normalized with reached lexical values for the
    // synchronous message phase and common String construction; owned by exprs,
    // including imported helpers.
    u32 lexical_body_index = 0xffffffffu;

    HirFunction() = default;
    HirFunction(const HirFunction& other)
        : span(other.span),
          name(other.name),
          is_system_crypto(other.is_system_crypto),
          return_type(other.return_type),
          return_has_int_range(other.return_has_int_range),
          return_int_range(other.return_int_range),
          return_generic_index(other.return_generic_index),
          return_associated_name(other.return_associated_name),
          return_template_variant_index(other.return_template_variant_index),
          return_template_struct_index(other.return_template_struct_index),
          return_type_arg_count(other.return_type_arg_count),
          return_variant_index(other.return_variant_index),
          return_struct_index(other.return_struct_index),
          return_tuple_len(other.return_tuple_len),
          return_shape_index(other.return_shape_index),
          type_params(other.type_params),
          params(other.params),
          exprs(other.exprs),
          has_non_response_statement_effect(other.has_non_response_statement_effect),
          uses_http_values(other.uses_http_values),
          respond_guards(other.respond_guards),
          body(other.body),
          lexical_body_index(other.lexical_body_index) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_tuple_len; ++i) {
            return_tuple_types[i.index()] = other.return_tuple_types[i.index()];
            return_tuple_variant_indices[i.index()] = other.return_tuple_variant_indices[i.index()];
            return_tuple_struct_indices[i.index()] = other.return_tuple_struct_indices[i.index()];
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_type_arg_count; ++i) {
            return_type_args[i.index()] = other.return_type_args[i.index()];
        }
        rebase_from(other);
    }
    HirFunction& operator=(const HirFunction& other) {
        if (this == &other) return *this;
        span = other.span;
        name = other.name;
        is_system_crypto = other.is_system_crypto;
        return_type = other.return_type;
        return_has_int_range = other.return_has_int_range;
        return_int_range = other.return_int_range;
        return_generic_index = other.return_generic_index;
        return_associated_name = other.return_associated_name;
        return_template_variant_index = other.return_template_variant_index;
        return_template_struct_index = other.return_template_struct_index;
        return_type_arg_count = other.return_type_arg_count;
        return_variant_index = other.return_variant_index;
        return_struct_index = other.return_struct_index;
        return_tuple_len = other.return_tuple_len;
        return_shape_index = other.return_shape_index;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_tuple_len; ++i) {
            return_tuple_types[i.index()] = other.return_tuple_types[i.index()];
            return_tuple_variant_indices[i.index()] = other.return_tuple_variant_indices[i.index()];
            return_tuple_struct_indices[i.index()] = other.return_tuple_struct_indices[i.index()];
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_type_arg_count; ++i) {
            return_type_args[i.index()] = other.return_type_args[i.index()];
        }
        type_params = other.type_params;
        params = other.params;
        exprs = other.exprs;
        has_non_response_statement_effect = other.has_non_response_statement_effect;
        uses_http_values = other.uses_http_values;
        respond_guards = other.respond_guards;
        body = other.body;
        lexical_body_index = other.lexical_body_index;
        rebase_from(other);
        return *this;
    }
    HirFunction(HirFunction&& other) noexcept
        : span(other.span),
          name(other.name),
          is_system_crypto(other.is_system_crypto),
          return_type(other.return_type),
          return_has_int_range(other.return_has_int_range),
          return_int_range(other.return_int_range),
          return_generic_index(other.return_generic_index),
          return_associated_name(other.return_associated_name),
          return_template_variant_index(other.return_template_variant_index),
          return_template_struct_index(other.return_template_struct_index),
          return_type_arg_count(other.return_type_arg_count),
          return_variant_index(other.return_variant_index),
          return_struct_index(other.return_struct_index),
          return_tuple_len(other.return_tuple_len),
          return_shape_index(other.return_shape_index),
          type_params(other.type_params),
          params(other.params),
          exprs(other.exprs),
          has_non_response_statement_effect(other.has_non_response_statement_effect),
          uses_http_values(other.uses_http_values),
          respond_guards(other.respond_guards),
          body(other.body),
          lexical_body_index(other.lexical_body_index) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_tuple_len; ++i) {
            return_tuple_types[i.index()] = other.return_tuple_types[i.index()];
            return_tuple_variant_indices[i.index()] = other.return_tuple_variant_indices[i.index()];
            return_tuple_struct_indices[i.index()] = other.return_tuple_struct_indices[i.index()];
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_type_arg_count; ++i) {
            return_type_args[i.index()] = other.return_type_args[i.index()];
        }
        rebase_from(other);
    }
    HirFunction& operator=(HirFunction&& other) noexcept {
        if (this == &other) return *this;
        span = other.span;
        name = other.name;
        is_system_crypto = other.is_system_crypto;
        return_type = other.return_type;
        return_has_int_range = other.return_has_int_range;
        return_int_range = other.return_int_range;
        return_generic_index = other.return_generic_index;
        return_associated_name = other.return_associated_name;
        return_template_variant_index = other.return_template_variant_index;
        return_template_struct_index = other.return_template_struct_index;
        return_type_arg_count = other.return_type_arg_count;
        return_variant_index = other.return_variant_index;
        return_struct_index = other.return_struct_index;
        return_tuple_len = other.return_tuple_len;
        return_shape_index = other.return_shape_index;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_tuple_len; ++i) {
            return_tuple_types[i.index()] = other.return_tuple_types[i.index()];
            return_tuple_variant_indices[i.index()] = other.return_tuple_variant_indices[i.index()];
            return_tuple_struct_indices[i.index()] = other.return_tuple_struct_indices[i.index()];
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < other.return_type_arg_count; ++i) {
            return_type_args[i.index()] = other.return_type_args[i.index()];
        }
        type_params = other.type_params;
        params = other.params;
        exprs = other.exprs;
        has_non_response_statement_effect = other.has_non_response_statement_effect;
        uses_http_values = other.uses_http_values;
        respond_guards = other.respond_guards;
        body = other.body;
        lexical_body_index = other.lexical_body_index;
        rebase_from(other);
        return *this;
    }

private:
    void rebase_expr_ptr(const HirFunction& other, HirExpr*& ptr) {
        if (ptr == nullptr) return;
        const u32 index = other.exprs.index_of(ptr);
        if (index == 0xffffffffu) return;
        ptr = index < exprs.len ? &exprs[index] : nullptr;
    }

    void rebase_expr(HirExpr& expr, const HirFunction& other) {
        rebase_expr_ptr(other, expr.lhs);
        rebase_expr_ptr(other, expr.rhs);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i) {
            rebase_expr_ptr(other, expr.field_inits[i.index()].value);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.args.len; ++i) {
            rebase_expr_ptr(other, expr.args[i.index()]);
        }
    }

    void rebase_respond_guard(RespondGuard& guard, const HirFunction& other) {
        rebase_expr(guard.cond, other);
    }

    void rebase_from(const HirFunction& other) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < exprs.len; ++i)
            rebase_expr(exprs[i.index()], other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < respond_guards.len; ++i)
            rebase_respond_guard(respond_guards[i.index()], other);
        rebase_expr(body, other);
    }
};

struct HirLocal {
    Span span{};
    Str name{};
    u32 ref_index = 0;
    // Compiler-only guard entry in an iteration timer body's bounded local
    // sequence. Zero means an ordinary binding; otherwise init is the boolean
    // condition and failure returns this bare HTTP status without binding it.
    i64 timer_guard_failure_status = 0;
    HirTypeKind type = HirTypeKind::Unknown;
    bool has_int_range = false;
    IntRange int_range{};
    u32 generic_index = 0xffffffffu;
    Str associated_name{};
    bool generic_has_error_constraint = false;
    bool generic_has_eq_constraint = false;
    bool generic_has_ord_constraint = false;
    u32 generic_protocol_index = 0xffffffffu;
    u32 generic_protocol_count = 0;
    u32 generic_protocol_indices[HirExpr::kMaxGenericProtocols]{};
    bool may_nil = false;
    bool may_error = false;
    u32 variant_index = 0;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    HirTypeKind tuple_types[kMaxTupleSlots]{};
    u32 tuple_variant_indices[kMaxTupleSlots]{};
    u32 tuple_struct_indices[kMaxTupleSlots]{};
    u32 shape_index = 0xffffffffu;
    u32 error_struct_index = 0xffffffffu;
    u32 error_variant_index = 0xffffffffu;
    bool is_wait_result = false;
    bool is_mutable = false;
    bool is_magic_request_proxy = false;
    bool is_runtime_synthetic = false;
    // Route-local copy retained only as scoped control-flow metadata. Its
    // lexical owner emits the initializer at the original branch position.
    bool is_control_metadata_only = false;
    // Set after a guard proves the failure bit of this local's arithmetic
    // carrier is false.  This is deliberately tied to the local producer;
    // checking another carrier must not authorize this one.
    bool checked_arithmetic_success = false;
    bool integer_range_known = false;
    __int128 integer_range_lo = 0;
    __int128 integer_range_hi = 0;
    bool run_at_route_return = false;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    u32 wait_payload = 0;
    u8 wait_arm_mask = kWaitEventArmTimer;
    u32 wait_index = 0xffffffffu;
    HirExpr init{};
};

enum class HirTerminatorKind : u8 {
    ReturnStatus,
    ForwardUpstream,
    Redirect,
};

// Where the runtime status value comes from, when kind == ReturnStatus.
// Literal: status_code is the i32 to return (compile-time constant).
// LocalRef: read the value of route.locals[local_ref_index] at runtime.
enum class HirTerminatorSourceKind : u8 {
    Literal,
    LocalRef,
};

struct HirHeaderKV {
    Str key{};
    Str value{};
};

struct HirTerminator {
    HirTerminatorKind kind = HirTerminatorKind::ReturnStatus;
    Span span{};
    HirTerminatorSourceKind source_kind = HirTerminatorSourceKind::Literal;
    i32 status_code = 0;
    // A dynamically mutated Response builder keeps its mutations pending until
    // this exact return path commits them to the outgoing response.
    bool commit_response_mutations = false;
    u32 local_ref_index = 0xffffffffu;
    u32 upstream_index = 0;
    // Optional response body literal (populated when the source was
    // `return response(N, body: "...")`). Sentinel by ptr, not len:
    //   ptr == nullptr   → no body kwarg, use default status-reason.
    //   ptr != nullptr   → explicit body (including `body: ""` which
    //                      keeps ptr non-null with len == 0).
    // analyze.cc::analyze_term only copies this when the Ast source
    // had `has_response_body == true`, so the sentinel is preserved
    // end-to-end.
    Str response_body{};
    u32 response_body_local_index = 0xffffffffu;
    // Optional response headers from `response(N, headers: {...})`.
    // Inline-stored so analyze doesn't need the AstFile handle, and
    // downstream passes don't need a module-level pool. len == 0
    // means "no kwarg" (parser rejects explicit empty dicts).
    static constexpr u32 kMaxHeaders = 16;
    FixedVec<HirHeaderKV, kMaxHeaders> response_headers;
    // Request-path rewrite for `forward(name, set_path: "...")` (literal fast path). ptr
    // != nullptr means a path override is present; lowering emits ReqSetPath
    // before the RetForward terminator.
    Str forward_set_path{};
    u32 forward_path_expr_index = 0xffffffffu;
    bool has_forward_path() const {
        return forward_set_path.ptr != nullptr || forward_path_expr_index != 0xffffffffu;
    }
    // Request-body replacement for forward(set_body:). ptr != nullptr or a
    // non-sentinel expression index means lowering emits ReqSetBody.
    Str forward_set_body{};
    u32 forward_body_expr_index = 0xffffffffu;
    bool has_forward_body() const {
        return forward_set_body.ptr != nullptr || forward_body_expr_index != 0xffffffffu;
    }
    // Request-header overrides for `forward(name, set_header: {...})`. len == 0
    // means none; lowering emits one ReqSetHeader per entry before RetForward.
    FixedVec<HirHeaderKV, kMaxHeaders> forward_set_headers;
    u16 forward_request_policy_id = 0;
    u16 forward_response_policy_id = 0;
    u16 forward_failure_policy_id = 0;
    ForwardLoadBalance forward_load_balance{};
    u32 forward_hash_expr_index = 0xffffffffu;
    Str forward_hash_seed{};
    u16 forward_timeout_failure_policy_id = 0;
    u8 forward_response_read_timeout_seconds = 0;
    ForwardResponseBufferingMode forward_response_buffering = ForwardResponseBufferingMode::None;
    u16 redirect_policy_id = 0;
    // Internal compiler-only target transform metadata. There is intentionally
    // no parser/source syntax yet; presence is explicit so a forged partial
    // descriptor is not mistaken for the no-transform case.
    bool has_forward_target_transform = false;
    ForwardTargetTransformSpec forward_target_transform{};
};

struct HirGuardBody {
    enum class BodyKind : u8 {
        Direct,
        If,
        LoopBreak,
        LoopContinue,
    };

    static constexpr u32 kMaxLocals = 4;
    BodyKind body_kind = BodyKind::Direct;
    bool lexical_timer_locals = false;
    bool lexical_checked_locals = false;
    bool iteration_timer_locals = false;
    FixedVec<HirLocal, kMaxLocals> locals;
    HirExpr cond{};
    HirTerminator then_term{};
    HirTerminator else_term{};
    HirTerminator direct_term{};
};

struct HirGuardMatchArm {
    Span span{};
    bool is_wildcard = false;
    HirExpr pattern{};
    HirTerminator direct_term{};
};

struct HirGuard {
    enum class FailKind : u8 {
        Term,
        Match,
        Body,
        // Static for-loop guards only: the failure path leaves the enclosing
        // loop (`break`) or skips to its next iteration (`continue`) instead of
        // terminating the route. mir_build resolves these to unrolled block
        // targets; they never allocate fail blocks.
        LoopBreak,
        LoopContinue,
    };

    static constexpr u32 kMaxFailMatchArms = 8;
    Span span{};
    HirExpr cond{};
    i64 success_bind_expr_index = 0xffffffff;
    i64 success_bind_ref_index = 0xffffffff;
    FailKind fail_kind = FailKind::Term;
    HirTerminator fail_term{};
    HirExpr fail_match_expr{};
    u32 fail_match_start = 0;
    u32 fail_match_count = 0;
    HirGuardBody fail_body{};
};

struct HirMatchArm {
    enum class BodyKind : u8 {
        Direct,
        If,
        Decision,
    };

    Span span{};
    struct ScopedBind {
        i64 expr_index = 0xffffffff;
        i64 ref_index = 0xffffffff;
        i64 phase = 0;
        Span span{};
    };
    static constexpr i64 kMaxScopedBinds = 16;
    FixedVec<ScopedBind, kMaxScopedBinds> scoped_binds;
    i64 race_wait_index = 0xffffffff;
    u8 race_logical_arm = 0;
    bool is_wildcard = false;
    HirExpr pattern{};
    bool bind_payload = false;
    Str bind_name{};
    HirTypeKind bind_type = HirTypeKind::Unknown;
    bool bind_has_int_range = false;
    IntRange bind_int_range{};
    u32 bind_variant_index = 0xffffffffu;
    u32 bind_struct_index = 0xffffffffu;
    u32 bind_tuple_len = 0;
    HirTypeKind bind_tuple_types[kMaxTupleSlots]{};
    u32 bind_tuple_variant_indices[kMaxTupleSlots]{};
    u32 bind_tuple_struct_indices[kMaxTupleSlots]{};
    i64 bind_expr_index = 0xffffffff;
    i64 bind_ref_index = 0xffffffff;
    bool has_arm_guard = false;
    HirExpr arm_guard{};
    BodyKind body_kind = BodyKind::Direct;
    // Source-ordered side effects that execute after this arm's prelude
    // guards and immediately before its terminal body. Entries index the
    // owning HirRoute::exprs pool. CacheSet and request-header mutations are supported.
    static constexpr u32 kMaxEffects = 2;
    FixedVec<i64, kMaxEffects> effect_expr_indices;
    static constexpr u32 kMaxPreludeGuards = 4;
    FixedVec<HirGuard, kMaxPreludeGuards> guards;
    HirExpr cond{};
    HirTerminator then_term{};
    HirTerminator else_term{};
    HirTerminator direct_term{};
    i64 decision_index = 0xffffffff;
};

// Route-owned recursive terminal decision tree. Indices are local to the
// owning HirRoute; no decision node may be shared between arms or routes.
struct HirTerminalDecision {
    enum class Kind : u8 { If, Match };
    static constexpr i64 kMaxArms = 8;
    Span span{};
    Kind kind = Kind::Match;
    bool bind_value = false;
    HirExpr subject{};
    i64 subject_expr_index = 0xffffffff;
    // Stable LocalRef carrier for payload expressions.  The raw subject is
    // evaluated once at subject_expr_index; payload reads must use this
    // pooled LocalRef so they cannot rematerialize the subject.
    i64 subject_local_expr_index = 0xffffffff;
    i64 subject_ref_index = 0xffffffff;
    FixedVec<HirMatchArm, kMaxArms> arms;
    i64 owner_wait_index = 0xffffffff;
    u8 owner_arm = 0;
    u8 depth = 0;
    u8 nested_arm_count = 0;
    bool complete = false;
};

enum class HirControlKind : u8 {
    Direct,
    If,
    Match,
};

struct HirControl {
    HirControlKind kind = HirControlKind::Direct;
    static constexpr u32 kMaxMatchArms = 8;
    HirExpr cond{};
    HirExpr match_expr{};
    FixedVec<HirMatchArm, kMaxMatchArms> match_arms;
    HirTerminator then_term{};
    HirTerminator else_term{};
    HirTerminator direct_term{};
};

struct HirAssign {
    Span span{};
    i64 local_ref_index = 0xffffffffu;
    HirExpr value{};
};

struct HirForLoopIf {
    // How a branch leaves the loop body: a route terminator, or static loop
    // control (`break` / `continue`). Every branch must be one of these, so the
    // step always ends its iteration. Compound timer branches own a block
    // sequence before their return or unrolled loop-control target; plain
    // break/continue branches jump directly to that target.
    enum class BranchKind : u8 {
        Term,
        Break,
        Continue,
        Assign,
    };

    Span span{};
    HirExpr cond{};
    BranchKind then_kind = BranchKind::Term;
    BranchKind else_kind = BranchKind::Term;
    HirTerminator then_term{};
    HirTerminator else_term{};
    i64 then_assign_index = 0xffffffffu;
    i64 else_assign_index = 0xffffffffu;
    // Compound timer branches reuse the owning loop's bounded
    // guard-body storage; these entries have no Guard step of their own.
    u32 then_body_index = 0xffffffffu;
    u32 else_body_index = 0xffffffffu;
};

struct HirForLoopMatchArm {
    enum class BodyKind : u8 {
        Direct,
        If,
        LoopBreak,
        LoopContinue,
    };

    Span span{};
    bool is_wildcard = false;
    HirExpr pattern{};
    bool bind_payload = false;
    Str bind_name{};
    HirTypeKind bind_type = HirTypeKind::Unknown;
    bool bind_has_int_range = false;
    IntRange bind_int_range{};
    u32 bind_variant_index = 0xffffffffu;
    u32 bind_struct_index = 0xffffffffu;
    u32 bind_tuple_len = 0;
    HirTypeKind bind_tuple_types[kMaxTupleSlots]{};
    u32 bind_tuple_variant_indices[kMaxTupleSlots]{};
    u32 bind_tuple_struct_indices[kMaxTupleSlots]{};
    bool has_arm_guard = false;
    HirExpr arm_guard{};
    BodyKind body_kind = BodyKind::Direct;
    static constexpr u32 kMaxLocals = 4;
    static constexpr u32 kMaxPreludeGuards = 2;
    FixedVec<HirLocal, kMaxLocals> locals;
    FixedVec<HirGuard, kMaxPreludeGuards> guards;
    HirExpr cond{};
    HirTerminator then_term{};
    HirTerminator else_term{};
    HirTerminator direct_term{};
    // The terminal timer body occupies the final guard-storage slot but is
    // entered only after the real prelude guards succeed.
    u32 timer_body_index = 0xffffffffu;
    u32 prelude_guard_count() const {
        return timer_body_index < guards.len ? timer_body_index : guards.len;
    }
};

struct HirForLoopMatch {
    Span span{};
    static constexpr u32 kMaxMatchArms = 8;
    HirExpr match_expr{};
    FixedVec<HirForLoopMatchArm, kMaxMatchArms> arms;
};

// Body of a `for ... in` loop. The current compile-time unroll path supports
// body-local lets, body guards, and an optional terminating control (return /
// forward / if with terminal branches / simple match with terminal arms).
// Nested for-loops and richer match forms are represented in the HIR body.
// The body's guards, local inits, if conds, and match exprs/patterns carry
// inline HirExpr subtrees whose lhs/rhs/args* point into the parent
// HirRoute::exprs pool; HirRoute::rebase_from must walk them. HirTerminator
// has no HirExpr pointers (only status_code / upstream_index / response
// strings), so it doesn't participate in rebase.
struct HirForLoopBody {
    struct Step {
        enum class Kind : u8 {
            Let,
            Guard,
            If,
            Match,
            For,
            Term,
            // `break` / `continue` — compile-time loop control. They occupy
            // their source position in `steps` and end the body, so at most one
            // of them can appear (see kMaxSteps).
            Break,
            Continue,
            Assign,
        };
        Kind kind = Kind::Let;
        u32 index = 0;
        Span span{};
    };
    // Body-local lets are compile-time-expanded with each iteration. Keep
    // this small: each HirLocal carries an inline HirExpr init.
    static constexpr u32 kMaxLocals = 4;
    // 2 guards cover the canonical DESIGN.md examples (1 guard short-circuits
    // the request, rarely 2 for compound checks). Each HirGuard is ~4.5 KB
    // inline. Returning timer-if branches reuse these slots without adding
    // guard steps. Raising this directly grows HirRoute on the stack — see
    // HirExpr::kMaxArgs comment for the recursive-analyze stack budget.
    static constexpr u32 kMaxGuards = 2;
    static constexpr u32 kMaxIfs = 1;
    static constexpr u32 kMaxMatches = 1;
    static constexpr i64 kMaxAssigns = 8;
    // +3 covers the nested-loop step, the route-terminator step, and one of
    // break/continue (they end the body, so at most one appears per body).
    static constexpr i64 kMaxSteps =
        kMaxLocals + kMaxGuards + kMaxIfs + kMaxMatches + kMaxAssigns + 3;
    FixedVec<Step, kMaxSteps> steps;
    FixedVec<HirLocal, kMaxLocals> locals;
    FixedVec<HirGuard, kMaxGuards> guards;
    FixedVec<HirForLoopIf, kMaxIfs> ifs;
    FixedVec<HirForLoopMatch, kMaxMatches> matches;
    FixedVec<HirAssign, kMaxAssigns> assigns;
    HirTerminator term{};
    bool has_term = false;
};

struct HirForLoop {
    Span span{};
    bool is_range = false;
    bool range_inclusive = false;
    HirExpr range_start{};
    HirExpr range_end{};
    // Iteration source. Must type-check as Array<T>; the element type T
    // binds the loop variable's HirTypeKind below. iter_expr's HirExpr*
    // subfields point into HirRoute::exprs, so they need rebase too.
    HirExpr iter_expr{};
    // Loop variable (e.g., `item` in `for item in xs`). Scope is the body
    // only. analyze pushes it into route.locals so body HirExpr LocalRefs
    // bind to a stable ref_index (required once MIR unroll substitutes per
    // iteration), then *clears the name* after body analysis — Ident
    // resolution scans locals by name so post-loop code can't reach the
    // loop variable, and next_local_ref_index still won't reuse the slot.
    Str loop_var_name{};
    HirTypeKind loop_var_type = HirTypeKind::Unknown;
    bool loop_var_has_int_range = false;
    IntRange loop_var_int_range{};
    u32 loop_var_variant_index = 0xffffffffu;
    u32 loop_var_struct_index = 0xffffffffu;
    u32 loop_var_shape_index = 0xffffffffu;
    // Value that body LocalRefs carry in `local_index` when they refer to
    // the loop variable. Set at analyze time from loop_var.ref_index; MIR
    // unroll matches against this to substitute the per-iteration element.
    u32 loop_var_ref_index = 0xffffffffu;
    HirForLoopBody body{};
};

// WebSocket terminate-mode message-handler verdict. Mirrors the runtime
// `WsFrameAction` (ws_terminate.h): the per-message disposition the JIT'd
// handler returns. Values 4–7 select branch close policies and 8–11 select
// branch text replacements; value 3 selects the runtime default replacement.
enum class WsVerdict : u8 {
    Forward,
    Drop,
    Close,
    ClosePolicy0 = 4,
    ClosePolicy1,
    ClosePolicy2,
    ClosePolicy3,
    ForwardTextPolicy0 = 8,
    ForwardTextPolicy1,
    ForwardTextPolicy2,
    ForwardTextPolicy3,
};

// Message-handler condition nodes. Leaf nodes inspect message length, opcode,
// direction or payload predicates; And/Or nodes combine earlier child nodes. Only roots
// are source conditional clauses. Unset control targets yield their else verdict
// when false and continue to the next root when true.
struct WsLenGuard {
    enum class Accessor : u8 {
        Len,
        Opcode,
        FromClient,
        TextMatch,
        And,
        Or,
        TextEqual,
        TextPrefix,
        TextSuffix,
        TextContains,
        JsonValid,
        JsonHasPath,
        JsonStringValid,
        JsonStringEqual,
        JsonStringPrefix,
        JsonStringSuffix,
        JsonStringContains,
        JsonBoolValid,
        JsonBoolEqual,
        JsonIntValid,
        JsonIntCompare,
        JsonKindEqual,
        JsonCountValid,
        JsonCountCompare,
        JsonNumberTextValid,
        JsonNumberTextEqual,
        JsonNumberTextPrefix,
        JsonNumberTextSuffix,
        JsonNumberTextContains,
        JsonStringifyValid,
        JsonStringifyEqual,
        JsonStringifyPrefix,
        JsonStringifySuffix,
        JsonStringifyContains,
        JsonStringRegex,
        Constant,
        BoolEqual,
        BoolSelect
    };
    // <=, >= and != normalize to a negated comparison. Opcode guards use Eq.
    enum class Cmp : u8 { Lt, Gt, Eq };
    Accessor accessor = Accessor::Len;
    Cmp cmp = Cmp::Lt;
    u32 bound = 0;  // Len: literal bound; Opcode: wire value; BoolSelect: selector child index.
    // TextMatch/TextEqual/TextPrefix/TextSuffix/TextContains: regex or decoded literal, valid
    // through codegen. JsonHasPath/JsonStringValid: decoded JSON Pointer.
    // JsonStringEqual/Prefix/Suffix/Contains: pattern is the pointer and value is the
    // decoded expected string (empty for isEmpty).
    // JsonStringRegex: pattern is the pointer; value is the regex pattern contents.
    // JsonBoolValid/Equal: pattern is the JSON Pointer; bound is the expected bool for Equal.
    // JsonKindEqual: pattern is the JSON Pointer; value is an expected kind name.
    // JsonCountValid/Compare: pattern is the JSON Pointer; int_bound is a signed i32 literal.
    Str pattern{};
    Str value{};
    i64 int_bound = 0;    // JsonIntCompare: i64 bound; JsonCountCompare: validated i32 bound.
    bool negate = false;  // invert this node's condition, including an entire subtree
    // Compound conditions reference earlier nodes. BoolSelect uses bound/lhs/rhs
    // for its selector/true/false operands, each owned exactly once.
    u32 lhs = 0;
    u32 rhs = 0;
    bool is_operand = false;              // only roots execute as source-level guards
    WsVerdict verdict = WsVerdict::Drop;  // yielded when the guard fails
    // Root-only forward targets; Next preserves legacy sequential guard behavior.
    u32 pass_target = kWsControlNext;
    u32 fail_target = kWsControlNext;
};

struct HirWsClosePolicy {
    u16 code = 1000;
    u32 reason_expr = 0xffffffffu;
};

enum class HirWsTextSource : u8 {
    Literal,
    MessageText,
    JsonString,
    JsonNumberText,
    JsonStringify,
    LiteralBinary,
    MessageBytes,
    Dynamic  // shared-IR callback may publish a runtime payload or close reason
};

struct HirWsTextRewrite {
    u32 prefix_expr = 0xffffffffu;
    u32 suffix_expr = 0xffffffffu;
    Str source_path{};  // JSON Pointer from a validated String alias, or empty root pointer
    HirWsTextSource source = HirWsTextSource::Literal;
};

inline bool ws_projection_receiver_valid(const HirExpr& expr, WsCallbackPhase phase) {
    const HirExpr* receiver = expr.lhs;
    if (receiver && receiver->type == HirTypeKind::WebSocketConnection &&
        receiver->kind == HirExprKind::WsMessageField) {
        if (!receiver->str_value.eq(lit_str("connection")) || receiver->may_nil ||
            receiver->may_error)
            return false;
        receiver = receiver->lhs;
    }
    const auto kRoot = phase == WsCallbackPhase::Open    ? HirTypeKind::WebSocketConnection
                       : phase == WsCallbackPhase::Close ? HirTypeKind::WebSocketClose
                                                         : HirTypeKind::WebSocketMessage;
    return receiver && receiver->kind == HirExprKind::LocalRef && receiver->local_index == 0 &&
           receiver->type == kRoot && !receiver->may_nil && !receiver->may_error;
}

struct HirWsHandler {
    // A normalized shared-IR entry lives in the owning route's expression pool.
    // The index preserves ordinary HirRoute copy/move rebasing and ownership.
    u32 general_body_expr = 0xffffffffu;
    u32 open_body_expr = 0xffffffffu;
    u32 close_body_expr = 0xffffffffu;
    Str parameter_name = lit_str("message");  // analyzer-only lexical binding
    WsVerdict default_verdict = WsVerdict::Forward;
    // Postorder condition forest with forward-only root control targets. Unset
    // targets preserve ordered guards before the default verdict.
    static constexpr u32 kMaxLenGuards = 4;
    static constexpr u32 kMaxConditionNodes = 32;
    FixedVec<WsLenGuard, kMaxConditionNodes> len_guards;
    FixedVec<HirWsClosePolicy, kMaxLenGuards> close_policies;
    FixedVec<HirWsTextRewrite, kMaxLenGuards> forward_payloads;
    // `message.forward(payload)` modify form: forward a rewritten message instead of the
    // original. Prefix/suffix literals are stored in HirRoute.exprs; a JSON source path remains
    // an immutable analysis string until the loader copies it into retained route storage.
    // The loader retains its bytes and emits a ForwardText default verdict.
    bool has_forward_payload = false;
    HirWsTextRewrite forward_payload{};
    // `message.close(code)` status code (default 1000 = normal closure). Only meaningful when
    // default_verdict == Close. Validated to RFC 6455 application close codes in analyze.
    u16 close_code = 1000;
    u32 close_reason_expr = 0xffffffffu;  // decoded literal in HirRoute.exprs, or absent
    // `maxMessageSize:` kwarg in bytes (0 = omitted → the loader uses the engine default). The
    // explicit values are validated against the bounded bulk payload capacity.
    i64 max_message_size = 0;
    Str subprotocol{};  // decoded, validated required offer; empty means no policy
    u32 upstream_index = 0;
    Span span{};
};

struct HirRoute {
    // True for the scratch route used to analyze helper bodies (magic `req`
    // functions) — capture validation and other per-route checks defer to the
    // concrete attached route. NOT the same as a concrete route whose path
    // happens to be empty (PR #164 round 7).
    bool is_helper_scratch = false;
    // Set by the route pre-scan, including waits after the current expression.
    bool has_explicit_wait = false;
    // cache_set_stmt_ok: one-shot permission set by a supported bare-statement
    // path and consumed by the cache.set receiver. A set remains illegal in
    // value position, where eager lowering could run it on non-taken paths.
    bool cache_set_stmt_ok = false;
    const AstExpr* timer_operation_expr = nullptr;
    bool timer_in_static_loop = false;
    bool timer_loop_stmt_ok = false;
    // One-shot permission for a bare `req.set(...)` statement. Like Cache.set,
    // request mutation cannot escape into an eager/lazy value expression.
    bool req_header_mutation_stmt_ok = false;
    // UUID generation is only supported in a direct route-let initializer.
    // A raw guard-let expression is currently materialized twice.
    bool uuid_init_ok = false;
    const AstExpr* jwe_init_expr = nullptr;
    bool password_init_ok = false;
    bool has_password_prefix = false;
    struct DecoratorRef {
        Span span{};
        Str name{};
        u32 function_index = 0xffffffffu;  // resolved in analyze; 0xffffffffu = unresolved
    };
    struct Wait {
        struct Arm {
            WaitArmKind kind = WaitArmKind::Timer;
            i64 payload = 0;
            i64 policy_expr_index = 0xffffffff;
            i64 request_expr_index = 0xffffffff;
            i64 timeout_expr_index = 0xffffffff;
            i64 bind_ref_index = 0xffffffff;
        };
        Span span{};
        WaitKind kind = WaitKind::Event;
        WaitEventKind event_kind = WaitEventKind::Timer;
        u32 ms = 0;  // duration in milliseconds; packed into the u32 yield
                     // payload (status_code + upstream_id) at codegen time.
                     // Parser caps at UINT32_MAX (~49 days).
        u8 arm_mask = kWaitEventArmTimer;
        u8 arm_count = 0;
        Arm arms[2]{};
    };

    Span span{};
    u8 method = 0;
    Str path{};
    Str host{};
    static constexpr u32 kMaxLocals = 16;
    static constexpr u32 kMaxGuards = 8;
    // JSON struct decoding materializes bounded pointer operations for each
    // field; keep enough room for nested shapes and the route's final guards.
    static constexpr u32 kMaxDecorators = 8;
    static constexpr u32 kMaxWaits = kMaxRouteWaits;
    // 2 for-loops per route covers realistic DSL patterns (one allowlist
    // check + one server-pool iteration) while keeping HirRoute under the
    // stack budget. Each HirForLoop is ~10 KB even at kMaxGuards=2; a
    // larger cap would push HirRoute past the recursive-analyze budget.
    static constexpr u32 kMaxForLoops = 2;
    static constexpr i64 kMaxAssigns = 16;
    NodePool<HirExpr> exprs;
    FixedVec<HirLocal, kMaxLocals> locals;
    FixedVec<HirGuard, kMaxGuards> guards;
    FixedVec<HirAssign, kMaxAssigns> assigns;
    FixedVec<DecoratorRef, kMaxDecorators> decorators;
    u32 decorator_guard_count = 0;
    struct SubmittedHttpCall {
        Span span{};
        Str name{};
        i64 policy_expr_index = 0xffffffff;
        i64 request_expr_index = 0xffffffff;
        i64 timeout_expr_index = 0xffffffff;
        bool consumed = false;
    };
    struct HttpFanoutSpec {
        static constexpr u8 kMaxArms = 4;
        u8 arm_count = 0;
        i64 policy_expr_index[kMaxArms]{};
        i64 request_expr_index[kMaxArms]{};
        i64 timeout_expr_index[kMaxArms]{};
    };
    static constexpr i64 kMaxSubmittedHttpCalls = 16;
    static constexpr i64 kMaxHttpFanouts = 8;
    FixedVec<SubmittedHttpCall, kMaxSubmittedHttpCalls> submitted_http_calls;
    FixedVec<HttpFanoutSpec, kMaxHttpFanouts> http_fanouts;
    FixedVec<Wait, kMaxWaits> waits;
    FixedVec<HirForLoop, kMaxForLoops> for_loops;
    static constexpr i64 kMaxTerminalDecisions = 8;
    NodePool<HirTerminalDecision, 1> terminal_decisions;
    // Wait and loop routes keep header expressions separate from locals.
    // Scoped bindings already own their references when chains are applied.
    FixedVec<i64, HirTerminator::kMaxHeaders> response_commit_effects;
    HirControl control{};
    bool allow_respond_effects = false;
    u32 error_variant_index = 0xffffffffu;
    // Compiler-derived response-read-deadline preflight timing. Deferred modes
    // are reserved for their exact verifier-proven selector shapes.
    ForwardPreflightMode forward_preflight_mode = ForwardPreflightMode::None;
    // @rateLimit decorators → stacked fixed-window rules (empty = no limit).
    // Flows to the RIR Function and on to RouteConfig rate-limit setup.
    RateLimitRuleSet rate_limit{};
    // @throttle decorator → client-send byte rate (bytes/sec, 0 = none).
    u32 throttle_down_bps = 0;
    u32 request_body_limit = 0;
    u8 forward_post_to_put = 0;
    u32 http_cache_ttl = 0;
    RouteCompressConfig compress{};
    // WebSocket terminate mode: `control.direct_term` is the ordinary HTTP
    // Direct ForwardUpstream to the configured WebSocket backend; `ws_handler`
    // separately carries the post-101 message verdict handler.
    bool is_ws_terminate = false;
    // Analyzer-only scratch scope for synchronous message expressions. HTTP
    // admission on a terminate route retains ordinary helper/effect semantics.
    bool is_ws_callback = false;
    WsCallbackPhase ws_callback_phase = WsCallbackPhase::Message;
    bool is_lexical_helper = false;
    // Analyzer capability summary, including reads in otherwise unused values.
    bool uses_http_values = false;
    HirWsHandler ws_handler{};
    // Timer route: the body is a `timer name, every: D {...}` background periodic
    // task, not an HTTP route. `path` holds the timer name; `timer_interval_ms`
    // the period/delay (zero for a manual callback). Registered into RouteConfig.timers[] and fired
    // by the shard event loop instead of matched against requests.
    bool is_timer = false;
    u32 timer_interval_ms = 0;
    bool timer_one_shot = false;
    // `shard: N` — fire on that shard only; -1 = every shard (default).
    i32 timer_shard = -1;

    HirRoute() = default;
    HirRoute(const HirRoute& other)
        : span(other.span),
          method(other.method),
          path(other.path),
          host(other.host),
          exprs(other.exprs),
          locals(other.locals),
          guards(other.guards),
          assigns(other.assigns),
          decorators(other.decorators),
          decorator_guard_count(other.decorator_guard_count),
          http_fanouts(other.http_fanouts),
          waits(other.waits),
          for_loops(other.for_loops),
          terminal_decisions(other.terminal_decisions),
          response_commit_effects(other.response_commit_effects),
          control(other.control),
          allow_respond_effects(other.allow_respond_effects),
          error_variant_index(other.error_variant_index),
          forward_preflight_mode(other.forward_preflight_mode),
          rate_limit(other.rate_limit),
          throttle_down_bps(other.throttle_down_bps),
          request_body_limit(other.request_body_limit),
          forward_post_to_put(other.forward_post_to_put),
          http_cache_ttl(other.http_cache_ttl),
          compress(other.compress),
          is_ws_terminate(other.is_ws_terminate),
          is_ws_callback(other.is_ws_callback),
          ws_callback_phase(other.ws_callback_phase),
          is_lexical_helper(other.is_lexical_helper),
          uses_http_values(other.uses_http_values),
          ws_handler(other.ws_handler),
          is_timer(other.is_timer),
          timer_interval_ms(other.timer_interval_ms),
          timer_one_shot(other.timer_one_shot),
          timer_shard(other.timer_shard) {
        rebase_from(other);
    }
    HirRoute& operator=(const HirRoute& other) {
        if (this == &other) return *this;
        span = other.span;
        method = other.method;
        path = other.path;
        host = other.host;
        exprs = other.exprs;
        locals = other.locals;
        guards = other.guards;
        assigns = other.assigns;
        decorators = other.decorators;
        decorator_guard_count = other.decorator_guard_count;
        http_fanouts = other.http_fanouts;
        waits = other.waits;
        for_loops = other.for_loops;
        terminal_decisions = other.terminal_decisions;
        response_commit_effects = other.response_commit_effects;
        control = other.control;
        allow_respond_effects = other.allow_respond_effects;
        error_variant_index = other.error_variant_index;
        forward_preflight_mode = other.forward_preflight_mode;
        rate_limit = other.rate_limit;
        throttle_down_bps = other.throttle_down_bps;
        request_body_limit = other.request_body_limit;
        forward_post_to_put = other.forward_post_to_put;
        http_cache_ttl = other.http_cache_ttl;
        compress = other.compress;
        is_ws_terminate = other.is_ws_terminate;
        is_ws_callback = other.is_ws_callback;
        ws_callback_phase = other.ws_callback_phase;
        is_lexical_helper = other.is_lexical_helper;
        uses_http_values = other.uses_http_values;
        ws_handler = other.ws_handler;
        is_timer = other.is_timer;
        timer_interval_ms = other.timer_interval_ms;
        timer_one_shot = other.timer_one_shot;
        timer_shard = other.timer_shard;
        rebase_from(other);
        return *this;
    }
    HirRoute(HirRoute&& other) noexcept
        : span(other.span),
          method(other.method),
          path(other.path),
          host(other.host),
          exprs(other.exprs),
          locals(other.locals),
          guards(other.guards),
          assigns(other.assigns),
          decorators(other.decorators),
          decorator_guard_count(other.decorator_guard_count),
          http_fanouts(other.http_fanouts),
          waits(other.waits),
          for_loops(other.for_loops),
          terminal_decisions(other.terminal_decisions),
          response_commit_effects(other.response_commit_effects),
          control(other.control),
          allow_respond_effects(other.allow_respond_effects),
          error_variant_index(other.error_variant_index),
          forward_preflight_mode(other.forward_preflight_mode),
          rate_limit(other.rate_limit),
          throttle_down_bps(other.throttle_down_bps),
          request_body_limit(other.request_body_limit),
          forward_post_to_put(other.forward_post_to_put),
          http_cache_ttl(other.http_cache_ttl),
          compress(other.compress),
          is_ws_terminate(other.is_ws_terminate),
          is_ws_callback(other.is_ws_callback),
          ws_callback_phase(other.ws_callback_phase),
          is_lexical_helper(other.is_lexical_helper),
          uses_http_values(other.uses_http_values),
          ws_handler(other.ws_handler),
          is_timer(other.is_timer),
          timer_interval_ms(other.timer_interval_ms),
          timer_one_shot(other.timer_one_shot),
          timer_shard(other.timer_shard) {
        rebase_from(other);
    }
    HirRoute& operator=(HirRoute&& other) noexcept {
        if (this == &other) return *this;
        span = other.span;
        method = other.method;
        path = other.path;
        host = other.host;
        exprs = other.exprs;
        locals = other.locals;
        guards = other.guards;
        assigns = other.assigns;
        decorators = other.decorators;
        decorator_guard_count = other.decorator_guard_count;
        http_fanouts = other.http_fanouts;
        waits = other.waits;
        for_loops = other.for_loops;
        terminal_decisions = other.terminal_decisions;
        response_commit_effects = other.response_commit_effects;
        control = other.control;
        allow_respond_effects = other.allow_respond_effects;
        error_variant_index = other.error_variant_index;
        forward_preflight_mode = other.forward_preflight_mode;
        rate_limit = other.rate_limit;
        throttle_down_bps = other.throttle_down_bps;
        request_body_limit = other.request_body_limit;
        forward_post_to_put = other.forward_post_to_put;
        http_cache_ttl = other.http_cache_ttl;
        compress = other.compress;
        is_ws_terminate = other.is_ws_terminate;
        is_ws_callback = other.is_ws_callback;
        ws_callback_phase = other.ws_callback_phase;
        is_lexical_helper = other.is_lexical_helper;
        uses_http_values = other.uses_http_values;
        ws_handler = other.ws_handler;
        is_timer = other.is_timer;
        timer_interval_ms = other.timer_interval_ms;
        timer_one_shot = other.timer_one_shot;
        timer_shard = other.timer_shard;
        rebase_from(other);
        return *this;
    }

private:
    void rebase_expr_ptr(const HirRoute& other, HirExpr*& ptr) {
        if (ptr == nullptr) return;
        const u32 index = other.exprs.index_of(ptr);
        if (index == 0xffffffffu) return;
        ptr = index < exprs.len ? &exprs[index] : nullptr;
    }

    void rebase_expr(HirExpr& expr, const HirRoute& other) {
        rebase_expr_ptr(other, expr.lhs);
        rebase_expr_ptr(other, expr.rhs);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i) {
            rebase_expr_ptr(other, expr.field_inits[i.index()].value);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.args.len; ++i) {
            rebase_expr_ptr(other, expr.args[i.index()]);
        }
    }

    void rebase_guard(HirGuard& guard, const HirRoute& other) {
        rebase_expr(guard.cond, other);
        rebase_expr(guard.fail_match_expr, other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> li; li < guard.fail_body.locals.len; ++li) {
            rebase_expr(guard.fail_body.locals[li.index()].init, other);
        }
        rebase_expr(guard.fail_body.cond, other);
    }

    void rebase_match_arm(HirMatchArm& arm, const HirRoute& other) {
        rebase_expr(arm.pattern, other);
        rebase_expr(arm.arm_guard, other);
        for (::safecpp::range_int<0> gi; gi < range_int{arm.guards.len}.value(); ++gi)
            rebase_guard(arm.guards[gi.index()], other);
        rebase_expr(arm.cond, other);
    }

    void rebase_from(const HirRoute& other) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < exprs.len; ++i)
            rebase_expr(exprs[i.index()], other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < locals.len; ++i)
            rebase_expr(locals[i.index()].init, other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < guards.len; ++i) {
            rebase_guard(guards[i.index()], other);
        }
        for (::safecpp::range_int<0> i; i < range_int{assigns.len}.value(); ++i) {
            rebase_expr(assigns[i.index()].value, other);
        }
        // For-loops: iter_expr and the body's guard conds all point into
        // `exprs`, so rebase them the same way as top-level guards.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < for_loops.len; ++i) {
            rebase_expr(for_loops[i.index()].range_start, other);
            rebase_expr(for_loops[i.index()].range_end, other);
            rebase_expr(for_loops[i.index()].iter_expr, other);
            for (::safecpp::range_int<0> ai;
                 ai < range_int{for_loops[i.index()].body.assigns.len}.value();
                 ++ai) {
                rebase_expr(for_loops[i.index()].body.assigns[ai.index()].value, other);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> li;
                 li < for_loops[i.index()].body.locals.len;
                 ++li) {
                rebase_expr(for_loops[i.index()].body.locals[li.index()].init, other);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                 gi < for_loops[i.index()].body.guards.len;
                 ++gi) {
                rebase_guard(for_loops[i.index()].body.guards[gi.index()], other);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii;
                 ii < for_loops[i.index()].body.ifs.len;
                 ++ii) {
                rebase_expr(for_loops[i.index()].body.ifs[ii.index()].cond, other);
            }
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> mi;
                 mi < for_loops[i.index()].body.matches.len;
                 ++mi) {
                rebase_expr(for_loops[i.index()].body.matches[mi.index()].match_expr, other);
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> ai;
                     ai < for_loops[i.index()].body.matches[mi.index()].arms.len;
                     ++ai) {
                    rebase_expr(
                        for_loops[i.index()].body.matches[mi.index()].arms[ai.index()].pattern,
                        other);
                    rebase_expr(
                        for_loops[i.index()].body.matches[mi.index()].arms[ai.index()].arm_guard,
                        other);
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> li;
                         li <
                         for_loops[i.index()].body.matches[mi.index()].arms[ai.index()].locals.len;
                         ++li) {
                        rebase_expr(for_loops[i.index()]
                                        .body.matches[mi.index()]
                                        .arms[ai.index()]
                                        .locals[li.index()]
                                        .init,
                                    other);
                    }
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> gi;
                         gi <
                         for_loops[i.index()].body.matches[mi.index()].arms[ai.index()].guards.len;
                         ++gi) {
                        rebase_guard(for_loops[i.index()]
                                         .body.matches[mi.index()]
                                         .arms[ai.index()]
                                         .guards[gi.index()],
                                     other);
                    }
                    rebase_expr(for_loops[i.index()].body.matches[mi.index()].arms[ai.index()].cond,
                                other);
                }
            }
        }
        rebase_expr(control.cond, other);
        rebase_expr(control.match_expr, other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < control.match_arms.len; ++i) {
            rebase_match_arm(control.match_arms[i.index()], other);
        }
        for (::safecpp::range_int<0> di; di < range_int{terminal_decisions.len}.value(); ++di) {
            rebase_expr(terminal_decisions[di.index()].subject, other);
            for (::safecpp::range_int<0> ai;
                 ai < range_int{terminal_decisions[di.index()].arms.len}.value();
                 ++ai)
                rebase_match_arm(terminal_decisions[di.index()].arms[ai.index()], other);
        }
    }
};

struct HirImplMethod {
    Str name{};
    u32 function_index = 0xffffffffu;
};

struct HirAssociatedTypeBinding {
    Str name{};
    HirTypeKind type = HirTypeKind::Unknown;
    bool has_int_range = false;
    IntRange int_range{};
    u32 generic_index = 0xffffffffu;
    u32 variant_index = 0xffffffffu;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    HirTypeKind tuple_types[kMaxTupleSlots]{};
    u32 tuple_variant_indices[kMaxTupleSlots]{};
    u32 tuple_struct_indices[kMaxTupleSlots]{};
    u32 shape_index = 0xffffffffu;
};

struct HirImpl {
    static constexpr u32 kMaxMethods = 8;
    static constexpr u32 kMaxAssociatedTypes = 8;
    Span span{};
    u32 protocol_index = 0xffffffffu;
    HirTypeKind type = HirTypeKind::Unknown;
    u32 struct_index = 0xffffffffu;
    bool is_generic_template = false;
    FixedVec<HirAssociatedTypeBinding, kMaxAssociatedTypes> associated_types;
    FixedVec<HirImplMethod, kMaxMethods> methods;
};

struct HirCacheDecl {
    Span span{};
    Str name{};
    u32 capacity = 0;
};

struct HirHashDecl {
    Span span{};
    Str name{};
    u8 key_kind = 0;  // 0=IP, 1=I64, 2=Str (matches rut::HashKeyKind)
    i64 capacity = 0;
    i64 max_key_bytes = 0;
};

struct HirGaugeDecl {
    Span span{};
    Str name{};
    i64 capacity = 0;
};

struct HirSetDecl {
    Span span{};
    Str name{};
    u8 kind = 0;  // 0=IP, 1=Cidr (matches rut::CidrSetKind)
    i64 capacity = 0;
};

// One analyzer-synthesized function name. HIR stores function names as
// non-owning Str views, so this node owns the bytes for the module's lifetime.
struct HirGeneratedName {
    HirGeneratedName* next = nullptr;
    char* text = nullptr;
    StrLength len{};
};

// Owns generated function names shared by an analysis tree and its HIR copies.
// One mmap-backed arena amortizes allocation and releases all name bytes/nodes
// together when the final module owner is dropped.
struct HirGeneratedNames {
    u32 workload_bytes = 0;
    u32 refs = 1;
    HirGeneratedName* head = nullptr;
    MmapArena arena{};

    HirGeneratedNames() = default;
    HirGeneratedNames(const HirGeneratedNames&) = delete;
    HirGeneratedNames& operator=(const HirGeneratedNames&) = delete;

    void retain() {
        if (refs == 0 || !(range_int{refs} + range_constant<1>()).to(&refs))
            RUT_TRAP("Invalid HIR generated-name retain count");
    }
    void release() {
        if (!(range_int{refs} - range_constant<1>()).to(&refs))
            RUT_TRAP("Invalid HIR generated-name release count");
        if (refs != 0) return;
        arena.destroy();
        this->~HirGeneratedNames();
        munmap(this, sizeof(HirGeneratedNames));
    }
};

struct HirModule {
    static constexpr u64 kMaxUpstreams = 128;
    static constexpr u32 kMaxImports = 64;
    static constexpr u32 kMaxAliases = 64;
    static constexpr u32 kMaxTypeAliases = 64;
    // Namespace imports merge each module's helper closure. Composing the
    // Redis read and expiry clients uses 287 HIR functions.
    static constexpr i64 kMaxFunctions = 320;
    static constexpr u32 kMaxStructs = 64;
    static constexpr u32 kMaxVariants = 64;
    static constexpr u32 kMaxProtocols = 32;
    static constexpr u32 kMaxConformances = 64;
    static constexpr u32 kMaxImpls = 64;
    static constexpr u64 kMaxRoutes = 1024;
    // Timers compile to routes (is_timer flag) to reuse route→MIR→codegen, but are
    // registered into RouteConfig.timers[] (a separate kMaxTimers table) at load,
    // so they must NOT consume HTTP-route capacity. The routes vector is sized to
    // hold both; analyze.cc caps HTTP routes at kMaxRoutes and timers at kMaxTimers
    // independently. kMaxTimers must match RouteConfig::kMaxTimers (static_assert in
    // compile_to_config.h).
    static constexpr u32 kMaxTimers = 16;
    static constexpr u32 kMaxGuardMatchArms = 64;
    static constexpr u32 kMaxTypeShapes = 512;
    // Must not exceed RouteConfig::kMaxCacheInstances (static_assert in
    // compile_to_config.h).
    static constexpr u32 kMaxCaches = 8;
    static constexpr i64 kMaxHashes = 8;
    static constexpr i64 kMaxGauges = 8;
    static constexpr i64 kMaxSets = 8;

    FixedVec<HirUpstream, kMaxUpstreams> upstreams;
    FixedVec<ForwardResponsePolicySpec, kMaxResponsePolicies> response_policies;
    FixedVec<ForwardFailurePolicySpec, kMaxForwardFailurePolicies> failure_policies;
    FixedVec<StrictLocalResponsePolicySpec, kMaxStrictLocalResponsePolicies>
        strict_local_response_policies;
    u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
    u16 unmatched_policy_ids[kStrictLocalResponseMethodSlots]{};
    FixedVec<ExactStrictLocalResponseBinding, kMaxExactStrictLocalResponseBindings>
        exact_strict_local_response_bindings;
    FixedVec<RedirectPolicySpec, kMaxRedirectPolicies> redirect_policies;
    bool has_listener = false;
    HirListener listener{};
    bool has_access_log = false;
    HirAccessLogDecl access_log{};
    FixedVec<HirCacheDecl, kMaxCaches> caches;
    FixedVec<HirHashDecl, kMaxHashes> hashes;
    FixedVec<HirGaugeDecl, kMaxGauges> gauges;
    FixedVec<HirSetDecl, kMaxSets> sets;
    FixedVec<HirImport, kMaxImports> imports;
    FixedVec<HirAlias, kMaxAliases> aliases;
    std::deque<AstTypeRef> type_ref_storage;
    std::deque<AstExpr> range_expr_storage;
    FixedVec<HirTypeAlias, kMaxTypeAliases> type_aliases;
    FixedVec<HirFunction, kMaxFunctions> functions;
    FixedVec<HirStruct, kMaxStructs> structs;
    FixedVec<HirVariant, kMaxVariants> variants;
    FixedVec<HirProtocol, kMaxProtocols> protocols;
    FixedVec<HirConformance, kMaxConformances> conformances;
    FixedVec<HirImpl, kMaxImpls> impls;
    FixedVec<HirGuardMatchArm, kMaxGuardMatchArms> guard_match_arms;
    // Holds HTTP routes (≤kMaxRoutes) plus synthesized timer routes (≤kMaxTimers).
    LazyMappedVec<HirRoute, kMaxRoutes + kMaxTimers> routes;
    FixedVec<HirTypeShape, kMaxTypeShapes> type_shapes;
    std::deque<std::string> owned_strings;
    HirGeneratedNames* generated_names = nullptr;
    bool has_package_decl = false;
    Span package_span{};
    Str package_name{};

    HirModule() = default;
    HirModule(const HirModule& other)
        : upstreams(other.upstreams),
          response_policies(other.response_policies),
          failure_policies(other.failure_policies),
          strict_local_response_policies(other.strict_local_response_policies),
          exact_strict_local_response_bindings(other.exact_strict_local_response_bindings),
          redirect_policies(other.redirect_policies),
          has_listener(other.has_listener),
          listener(other.listener),
          has_access_log(other.has_access_log),
          access_log(other.access_log),
          caches(other.caches),
          hashes(other.hashes),
          gauges(other.gauges),
          sets(other.sets),
          imports(other.imports),
          aliases(other.aliases),
          type_ref_storage(other.type_ref_storage),
          range_expr_storage(other.range_expr_storage),
          type_aliases(other.type_aliases),
          functions(other.functions),
          structs(other.structs),
          variants(other.variants),
          protocols(other.protocols),
          conformances(other.conformances),
          impls(other.impls),
          guard_match_arms(other.guard_match_arms),
          routes(other.routes),
          type_shapes(other.type_shapes),
          owned_strings(other.owned_strings),
          generated_names(other.generated_names),
          has_package_decl(other.has_package_decl),
          package_span(other.package_span),
          package_name(other.package_name) {
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        rebase_type_alias_storage_ptrs(other);
        if (generated_names != nullptr) generated_names->retain();
    }
    HirModule& operator=(const HirModule& other) {
        if (this == &other) return *this;
        if (generated_names != nullptr) generated_names->release();
        generated_names = nullptr;
        upstreams = other.upstreams;
        response_policies = other.response_policies;
        failure_policies = other.failure_policies;
        strict_local_response_policies = other.strict_local_response_policies;
        exact_strict_local_response_bindings = other.exact_strict_local_response_bindings;
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        redirect_policies = other.redirect_policies;
        has_listener = other.has_listener;
        listener = other.listener;
        has_access_log = other.has_access_log;
        access_log = other.access_log;
        caches = other.caches;
        hashes = other.hashes;
        gauges = other.gauges;
        sets = other.sets;
        imports = other.imports;
        aliases = other.aliases;
        type_ref_storage = other.type_ref_storage;
        range_expr_storage = other.range_expr_storage;
        type_aliases = other.type_aliases;
        functions = other.functions;
        structs = other.structs;
        variants = other.variants;
        protocols = other.protocols;
        conformances = other.conformances;
        impls = other.impls;
        guard_match_arms = other.guard_match_arms;
        routes = other.routes;
        type_shapes = other.type_shapes;
        owned_strings = other.owned_strings;
        has_package_decl = other.has_package_decl;
        package_span = other.package_span;
        package_name = other.package_name;
        rebase_type_alias_storage_ptrs(other);
        generated_names = other.generated_names;
        if (generated_names != nullptr) generated_names->retain();
        return *this;
    }
    HirModule(HirModule&& other) noexcept = delete;
    HirModule& operator=(HirModule&& other) noexcept = delete;
    ~HirModule() {
        if (generated_names != nullptr) generated_names->release();
    }

    void rebase_type_alias_storage_ptrs(const HirModule& other) {
        for (::safecpp::range_int<0> i; i < range_expr_storage.size(); ++i) {
            rebase_range_expr_mut_ptr(other, &range_expr_storage[i.to_u64()].lhs);
            rebase_range_expr_mut_ptr(other, &range_expr_storage[i.to_u64()].rhs);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < type_aliases.len; ++i) {
            rebase_type_ref_tree_ptrs(other, type_aliases[i.index()].target);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> arm_i;
                 arm_i < type_aliases[i.index()].arms.len;
                 ++arm_i)
                rebase_type_ref_tree_ptrs(other, type_aliases[i.index()].arms[arm_i.index()].type);
        }
    }

    void rebase_range_expr_storage_ptr(const HirModule& other, const AstExpr** ptr) {
        if (ptr == nullptr || *ptr == nullptr) return;
        for (::safecpp::range_int<0> i; i < other.range_expr_storage.size(); ++i) {
            if (*ptr == &other.range_expr_storage[i.to_u64()]) {
                *ptr = &range_expr_storage[i.to_u64()];
                return;
            }
        }
    }

    void rebase_range_expr_mut_ptr(const HirModule& other, AstExpr** ptr) {
        if (ptr == nullptr || *ptr == nullptr) return;
        for (::safecpp::range_int<0> i; i < other.range_expr_storage.size(); ++i) {
            if (*ptr == &other.range_expr_storage[i.to_u64()]) {
                *ptr = &range_expr_storage[i.to_u64()];
                return;
            }
        }
    }

    void rebase_type_ref_storage_ptr(const HirModule& other, AstTypeRef*& ptr) {
        if (ptr == nullptr) return;
        for (::safecpp::range_int<0> i; i < other.type_ref_storage.size(); ++i) {
            if (ptr == &other.type_ref_storage[i.to_u64()]) {
                ptr = &type_ref_storage[i.to_u64()];
                return;
            }
        }
    }

    void rebase_type_ref_tree_ptrs(const HirModule& other, AstTypeRef& ref) {
        rebase_range_expr_storage_ptr(other, &ref.range_lo);
        rebase_range_expr_storage_ptr(other, &ref.range_hi);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ref.type_args.len; ++i) {
            rebase_type_ref_storage_ptr(other, ref.type_args[i.index()]);
            if (ref.type_args[i.index()] != nullptr)
                rebase_type_ref_tree_ptrs(other, *ref.type_args[i.index()]);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ref.tuple_elem_types.len; ++i) {
            rebase_type_ref_storage_ptr(other, ref.tuple_elem_types[i.index()]);
            if (ref.tuple_elem_types[i.index()] != nullptr)
                rebase_type_ref_tree_ptrs(other, *ref.tuple_elem_types[i.index()]);
        }
    }
};

template <typename T>
[[nodiscard]] inline IntRange resolved_int_range(const T& node) {
    if (node.has_int_range) return node.int_range;
    return canonical_int_range(int_storage_from_kind(node.type));
}

[[nodiscard]] inline IntRange resolved_return_int_range(const HirFunction& fn) {
    if (fn.return_has_int_range) return fn.return_int_range;
    return canonical_int_range(int_storage_from_kind(fn.return_type));
}

[[nodiscard]] inline IntRange resolved_payload_int_range(const HirVariant::CaseDecl& case_decl) {
    if (case_decl.payload_has_int_range) return case_decl.payload_int_range;
    return canonical_int_range(int_storage_from_kind(case_decl.payload_type));
}

}  // namespace rut
