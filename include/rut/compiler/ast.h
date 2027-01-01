#pragma once

#include "rut/common/access_log_sink.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/lazy_mapped_vec.h"
#include "rut/common/listener_address.h"
#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/common/rate_limit_key_spec.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/request_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/common/upstream_tls.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/integer_type.h"
#include "rut/runtime/http_compress.h"
#include "safecpp/checked_index_range.h"

namespace rut {

enum class AstItemKind : u8 {
    Listen,
    Upstream,
    Import,
    Func,
    Struct,
    Variant,
    Protocol,
    Using,
    TypeAlias,
    Impl,
    Chain,
    Route,
    ExactStrictLocalResponse,
    Unmatched,
    Timer,
    // Top-level `let <name> = <expr>` — state declaration (currently only
    // `Cache<IP, i64>(capacity: N)` inits are accepted; analyze validates).
    State,
    PreRoute,
    AccessLog,
};

struct AstListenDecl {
    Span span{};
    ListenerAddress address = ListenerAddress::IPv4Wildcard;
    u32 port = 0;
    u32 ipv4_host = 0;
};

struct AstAccessLogDecl {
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

enum class AstStmtKind : u8 {
    Expr,
    Notify,
    Let,
    Guard,
    ReturnStatus,
    RespondStatus,
    ForwardUpstream,
    Redirect,
    // `websocket(<upstream>) { <message-handler> }` — terminate mode (vs the bare
    // `websocket(x)` passthrough, which stays ForwardUpstream). `name` = upstream
    // identifier; `then_stmt` = the parsed message-handler body block (reused like For).
    // The body's per-message verdicts (forward/drop/close) are a follow-up slice.
    WsTerminate,
    ReturnVoid,  // callback-local bare return; currently lifecycle closures only
    If,
    Match,
    Block,
    Wait,  // `wait(N)` / `wait(2s)` — suspend handler for a timer duration.
    WaitAny,
    // `for <name> in <expr> { <body> }`. Fields reused from AstStatement:
    //   - name        = loop variable identifier (e.g., "item" in `for item in xs`)
    //   - expr        = iteration source expression (must type-check as Array<T>)
    //   - then_stmt   = body block (via parse_braced_stmt_body; may be a single
    //                   stmt if the block contained exactly one stmt)
    // `else` and labels are not accepted; `break`/`continue` are parsed as
    // their own statements and analyzed as loop-body steps (see Break/Continue
    // below). Analyze (Phase 3b) enforces the iteration source is
    // array-typed and compile-time-sized and builds a HirForLoop. `inline for`
    // is not accepted as a compatibility spelling; static `for` is the single
    // canonical loop surface. MIR build unrolls supported static for-loops into
    // a source-ordered route step chain for Direct, if, and match route control
    // — see mir_build.cc.
    // Runtime iterables remain later work.
    For,
    // `break` / `continue` — Swift-identical loop control (DESIGN.md §3.3.9).
    // Both words stay usable as identifiers elsewhere (recognized contextually
    // in statement position, like `respond`). Analyze admits them only as
    // direct statements of a static for-loop body, where MIR unrolling
    // truncates the remaining iterations (`break`) or the remaining body steps
    // of the current iteration (`continue`). Neither exits the route.
    Break,
    Continue,
    Assign,
};

enum class WaitEventKind : u8 {
    Timer,
    Any,
    Recv,
    Send,
    UpstreamConnect,
    UpstreamRecv,
    UpstreamSend,
};

// Descriptor kind for a future bounded wait-race arm. This is data-model
// metadata only; Analyzer does not admit HTTP arms until lowering/codegen exist.
enum class WaitArmKind : u8 { Event, Timer, HttpCall };
enum class WaitKind : u8 { Event, HttpRace };

enum WaitEventArmMask : u8 {
    kWaitEventArmNone = 0,
    kWaitEventArmTimer = 1u << 0u,
    kWaitEventArmRecv = 1u << 1u,
    kWaitEventArmSend = 1u << 2u,
    kWaitEventArmUpstreamConnect = 1u << 3u,
    kWaitEventArmUpstreamRecv = 1u << 4u,
    kWaitEventArmUpstreamSend = 1u << 5u,
};

inline u8 wait_event_kind_default_arm_mask(WaitEventKind kind, u32 payload = 0) {
    switch (kind) {
        case WaitEventKind::Timer:
            return kWaitEventArmTimer;
        case WaitEventKind::Any:
            return payload != 0 ? range_constant<kWaitEventArmRecv | kWaitEventArmTimer>().to<u8>()
                                : range_constant<kWaitEventArmRecv>().to<u8>();
        case WaitEventKind::Recv:
            return kWaitEventArmRecv;
        case WaitEventKind::Send:
            return kWaitEventArmSend;
        case WaitEventKind::UpstreamConnect:
            return kWaitEventArmUpstreamConnect;
        case WaitEventKind::UpstreamRecv:
            return kWaitEventArmUpstreamRecv;
        case WaitEventKind::UpstreamSend:
            return kWaitEventArmUpstreamSend;
    }
    return kWaitEventArmNone;
}

// Single response header key/value pair, used by `response(N, headers: {...})`.
// Both fields are non-owning views into the lexer's source buffer.
struct AstHeaderKV {
    Str key{};
    Str value{};
};

enum class AstExprKind : u8 {
    BoolLit,
    IntLit,
    WideIntLit,
    // `64b` / `16kb` / `2mb` / `1gb` — byte-size literal. `int_value` holds the
    // decoded byte count. The unit must be adjacent to the digits; a spaced
    // unit stays an identifier (config kwargs keep their own `<IntLit><unit>`
    // spelling).
    ByteSizeLit,
    StrLit,
    RegexLit,
    Tuple,
    // Array literal `[e1, e2, ...]` — elements stored in `args`.
    // Parser accepts empty `[]`; analyze currently rejects empty array
    // literals unconditionally (Rutlang has no push/append so the element
    // type can't be inferred later). Contextual inference from a surrounding
    // type annotation is deferred; until then `let xs: [i32] = []` also
    // errors.  Surface `[T]` type syntax desugars to
    // `AstTypeRef{name="Array", type_args=[T]}` in parse_func_type_ref.
    ArrayLit,
    // Anonymous object literal `{ key: value, ... }`. The parser creates this
    // kind only through a call's argument parser; it is deliberately absent
    // from the general primary-expression grammar so a bare `{ ... }` always
    // remains a statement block. Fields are stored in `field_inits`.
    ObjectLit,
    StructInit,
    Placeholder,
    VariantCase,
    Call,
    MethodCall,
    Field,
    // `pair.0` / `t.1` — tuple slot projection. `lhs` is the tuple expression
    // and `int_value` is the 0-based slot index. Mirrors Swift tuple element
    // access; destructuring patterns (`let (a, b) = pair`) remain pending.
    TupleSlot,
    ReqHeader,
    ReqParam,
    ReqCookie,
    ReqQuery,
    ReqQueryString,
    // HTTP method literal as expression. The concrete method (GET,
    // POST, …) is encoded in int_value using the HttpMethod enum
    // values from rut/runtime/http_parser.h. Lets `POST` etc. appear
    // in contexts like `guard req.method == POST else { ... }`.
    LitMethod,
    Nil,
    Error,
    Ident,
    Eq,
    Lt,
    Gt,
    // Arithmetic operators — binary, lhs/rhs operands. Unary minus never
    // reaches the AST: the parser fuses `-<intlit>` into a negative IntLit
    // and desugars other `-x` to Sub(IntLit 0, x).
    Add,
    WrappingAdd,
    Sub,
    WrappingSub,
    Mul,
    WrappingMul,
    Div,
    Mod,
    And,
    Or,
    Pipe,
    Submit,
    Wait,
    // Exact bytes, currently accepted only by message.forward(b"...").
    // Decoded into AstFile's shared bounded byte-literal storage.
    BytesLit,
    // Read-only Bytes subscript: lhs is the receiver, rhs is the index.
    Subscript,
    // Integer range `start..<end` (bool_value == false) or `start...end` (bool_value == true).
    Range,
};

struct AstExpr;

struct AstTypeRef {
    static constexpr u32 kMaxTypeArgs = 4;
    Str namespace_name{};
    Str name{};
    bool is_tuple = false;
    bool is_range_int = false;
    bool range_half_open = false;
    const AstExpr* range_lo = nullptr;
    const AstExpr* range_hi = nullptr;
    static constexpr u32 kMaxTupleElems = 10;
    FixedVec<Str, kMaxTupleElems> tuple_elem_names;
    FixedVec<AstTypeRef*, kMaxTupleElems> tuple_elem_types;
    FixedVec<Str, kMaxTypeArgs> type_arg_names;
    FixedVec<Str, kMaxTypeArgs> type_arg_namespaces;
    FixedVec<AstTypeRef*, kMaxTypeArgs> type_args;
};

struct AstExpr {
    static constexpr u32 kMaxTypeArgs = 4;
    struct FieldInit {
        Str name{};
        AstExpr* value = nullptr;
    };

    AstExprKind kind = AstExprKind::BoolLit;
    Span span{};
    bool bool_value = false;
    // Distinguish logical negation from Optional<Bool> equality with false.
    bool is_synthesized_negation = false;
    i64 int_value = 0;
    WideIntegerBits wide_value{};
    Str str_value{};
    Str msg{};
    Str name{};
    AstExpr* lhs = nullptr;
    AstExpr* rhs = nullptr;
    static constexpr u32 kMaxFieldInits = 8;
    // Shared capacity for tuple elements, call arguments, field inits, and
    // array literals. HirExpr::kMaxArgs must stay at 8 (HirRoute stack
    // budget — see the comment there), so keeping AstExpr at 8 too means
    // ArrayLit with > 8 elements fails at parse with TooManyItems at the
    // 9th element's span, instead of parsing successfully and then failing
    // ambiguously in analyze. Once HIR gets an out-of-line element pool
    // for arrays, both caps can rise together.
    static constexpr u32 kMaxArgs = 8;
    FixedVec<FieldInit, kMaxFieldInits> field_inits;
    FixedVec<AstTypeRef, kMaxTypeArgs> type_args;
    AstTypeRef* range_call_type = nullptr;
    FixedVec<AstExpr*, kMaxArgs> args;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    u32 wait_ms = 0;
};

struct AstStatement {
    AstStmtKind kind = AstStmtKind::ReturnStatus;
    Span span{};
    Str name{};
    // `let (a, b) = pair` destructuring (route statements only for now):
    // element names bind one local each from the tuple initializer in `expr`.
    static constexpr u32 kMaxTupleLetNames = 4;
    u32 tuple_let_count = 0;
    Str tuple_let_names[kMaxTupleLetNames]{};
    bool bind_value = false;
    // WsTerminate only: the `maxMessageSize:` kwarg in bytes (`websocket(x, maxMessageSize: 8kb)`),
    // 0 when omitted (the loader then uses the engine default); explicit values fit bounded pool
    // storage. Carried to HirWsHandler.
    AstStatement* ws_open_body = nullptr;
    AstStatement* ws_close_body = nullptr;
    Str ws_open_parameter{};
    Str ws_close_parameter{};
    Str ws_parameter_name{};  // callback-scoped parameter, WsTerminate only
    i64 ws_max_message_size = 0;
    Str ws_subprotocol{};  // raw literal; null means omitted
    Span ws_subprotocol_span{};
    bool is_const = false;
    bool is_mutable = false;
    bool has_type = false;
    AstTypeRef type{};
    AstExpr expr{};
    AstExpr* notify_target = nullptr;
    // Dual use: HTTP status code for `return <N>`, or milliseconds for
    // `wait(N)`. u32 fits both the HTTP range and the full u32 yield
    // payload range (~49 days); semantic validation is in analyze.
    u32 status_code = 0;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    bool has_wait_expr = false;
    // Response body literal, populated when `return` uses the
    // `response(N, body: "...")` form. `has_response_body` distinguishes
    // an omitted kwarg from an explicit empty string — the latter must
    // still be rejected while body plumbing is not wired end-to-end.
    Str response_body{};
    bool has_response_body = false;
    Str response_body_local{};
    u32 workload_body_bytes = 0;
    // `return <ident>` / `respond <ident>` where the identifier names a local
    // created by `response(status)`. Kept distinct from the literal-status
    // form while reusing ReturnStatus as the control-flow terminator kind.
    bool returns_response_local = false;
    // Response headers from `response(N, headers: { "K": "V", ... })`.
    // Inline-stored (no external pool) so analyze/lowering don't need
    // the AstFile handle. `response_headers.len == 0` means "no kwarg";
    // the parser rejects the explicit-empty `headers: {}` form so the
    // length uniquely distinguishes "absent" from "present".
    static constexpr u32 kMaxResponseHeaders = 16;
    FixedVec<AstHeaderKV, kMaxResponseHeaders> response_headers;
    // Request-path rewrite from `forward(name, set_path: "...")`. Literal or typed runtime
    // expression; lowered to a ReqSetPath op before the forward terminator so the proxy rewrites
    // the outbound request line.
    Str forward_set_path{};
    AstExpr* forward_set_path_expr = nullptr;
    bool has_forward_set_path = false;
    bool forward_post_to_put = false;
    // Optional request-body replacement from `forward(name, set_body: expr)`.
    // Lowered to a ReqSetBody op before the forward terminator; the runtime
    // admits only a fully buffered, non-chunked Content-Length request.
    Str forward_set_body{};
    AstExpr* forward_set_body_expr = nullptr;
    bool has_forward_set_body = false;
    // Request-header overrides from `forward(name, set_header: { "K": "V", ... })`.
    // Inline-stored like response_headers; lowered to ReqSetHeader ops before the
    // forward terminator so the proxy injects/replaces the lines outbound.
    // `forward_set_headers.len == 0` means "no kwarg" (empty dict is rejected).
    static constexpr u32 kMaxForwardSetHeaders = 16;
    FixedVec<AstHeaderKV, kMaxForwardSetHeaders> forward_set_headers;
    // `forward(target_transform: { ... })`: bounded clean-prefix rewrite.
    // Literal strings use the same borrowed-source lifetime as the other AST
    // literals; analyzer/lowering validate again before RIR ownership.
    bool has_forward_target_transform = false;
    ForwardTargetTransformSpec forward_target_transform{};
    // `forward(request_policy: {...})`: non-zero immutable policy id. The
    // parser requires the complete first normalized HTTP/1 policy object.
    u16 forward_request_policy_id = 0;
    bool has_forward_request_policy = false;
    // `forward(response_policy: {...})`: non-zero immutable policy id. The
    // policy remains a foundation only; runtime rejects it before connect
    // until a response serializer is implemented.
    u16 forward_response_policy_id = 0;
    bool has_forward_response_policy = false;
    u16 forward_failure_policy_id = 0;
    bool has_forward_failure_policy = false;
    ForwardLoadBalance forward_load_balance{};
    AstExpr* forward_hash_key = nullptr;
    AstExpr* forward_hash_seed = nullptr;
    u16 forward_timeout_failure_policy_id = 0;
    bool has_forward_timeout_failure_policy = false;
    u8 forward_response_read_timeout_seconds = 0;
    bool has_forward_response_read_timeout = false;
    ForwardResponseBufferingMode forward_response_buffering = ForwardResponseBufferingMode::None;
    bool has_forward_response_buffering = false;
    // `return redirect({...})`: immutable redirect policy table id (1-based).
    u16 redirect_policy_id = 0;
    bool has_redirect_policy = false;
    AstStatement* then_stmt = nullptr;
    AstStatement* else_stmt = nullptr;
    static constexpr u32 kMaxBlockStatements = 8;
    static constexpr i64 kMaxBlockStatementsCap = 32;
    FixedVec<AstStatement*, kMaxBlockStatementsCap> block_stmts;
    static constexpr u32 kMaxMatchArms = 8;
    struct MatchArm {
        Span span{};
        bool is_wildcard = false;
        bool bind_value = false;
        Str bind_name{};
        // Pattern lives in AstFile::expr_pool (alloc_expr) — nullptr for
        // wildcard arms. Storing it inline made MatchArm ~2.4KB and
        // AstStatement ~23KB (8 arms), so every level of statement nesting
        // stacked 23KB in the recursive-descent parser.
        AstExpr* pattern = nullptr;
        bool has_guard = false;
        AstExpr* guard = nullptr;
        AstStatement* stmt = nullptr;
    };
    FixedVec<MatchArm, kMaxMatchArms> match_arms;
};

struct AstUpstreamDecl {
    Span span{};
    Str name{};
    // Optional backend address. Two syntactic forms produce the same
    // fields, distinguished only by what the parser saw after the name:
    //   A. `upstream backend at "127.0.0.1:8080"`
    //      → host_lit = "127.0.0.1:8080", port_is_set = false.
    //   B. `upstream backend { host: "127.0.0.1", port: 8080 }`
    //      → host_lit = "127.0.0.1", port_lit = 8080, port_is_set = true.
    // Analyze parses host_lit + port_lit into (ip u32, port u16) and
    // stores the result on HirUpstream. has_address == false means no
    // address was declared in the DSL (runtime must supply one via
    // add_upstream()). Both forms require an IPv4 literal today;
    // DNS/IPv6 are future work.
    bool has_address = false;
    Str host_lit{};    // raw string from `at "..."` or `host: "..."`
    Span addr_span{};  // points at the address site for diagnostics
    bool port_is_set = false;
    u32 port_lit = 0;  // u32 to fit any parsed IntLit before range check

    //   C. `upstream backend { backends: ["10.0.0.1:8080", "10.0.0.2:8080"] }`
    //      → backend_count > 0, each backend_lits[i] = "host:port".
    //      Analyze parses backend_lits[0] into the primary (ip,port) and
    //      backend_lits[1..] into the extra-backend arrays on HirUpstream,
    //      so existing single-address readers are unchanged. Mutually
    //      exclusive with host_lit/port_lit (the parser rejects mixing).
    static constexpr auto kMaxBackends = kMaxStaticBackends;
    static constexpr i64 kMaxBackendsCap = 32;
    u32 failover_count = 0;
    Str failover_lits[kMaxBackendsCap]{};
    u32 backend_count = 0;  // 0 → single-address form via host_lit/port_lit
    Str backend_lits[kMaxBackendsCap]{};
    u8 minimum_healthy_weight_percent = 0;
    u8 connect_attempts = 3;
    u8 connect_timeout_seconds = 0;  // 0 retains the global timeout.
    u8 response_header_timeout_seconds = 0;
    u8 response_body_idle_timeout_seconds = 0;
    u8 write_timeout_seconds = 0;
    u32 weight_count = 0;
    u16 backend_weights[kMaxBackendsCap]{};

    //   D. `{ ..., health_check: { path: "/healthz", interval: 5s, status: 200 } }`
    //      → hc_enabled = true. path/interval are required when the block is
    //      present; status defaults to 200. Config-only data threaded verbatim
    //      through HIR→MIR→RIR into RouteConfig::set_upstream_health_check; no
    //      runtime probing in this slice.
    UpstreamTlsSpec tls{};
    bool http2 = false;
    bool hc_enabled = false;
    Str hc_host_lit{};
    Str hc_https_sni_lit{};
    u32 hc_header_count = 0;
    Str hc_header_names[ActiveHealthHeaders::kMaxCount]{};
    Str hc_header_values[ActiveHealthHeaders::kMaxCount]{};
    Str hc_path_lit{};       // raw `path:` string literal
    u32 hc_interval_ms = 0;  // `interval:` DurLit converted to ms
    u32 hc_unhealthy_interval_ms = 0;
    u8 hc_concurrency = 0;         // 0 retains the existing scheduling behavior
    u16 hc_expected_status = 200;  // `status:` IntLit (optional, default 200)
    ActiveHealthStatuses hc_healthy_statuses{};
    ActiveHealthStatuses hc_unhealthy_statuses{};
    ActiveHealthThresholds hc_thresholds{};
    PassiveHealthPolicy passive_health{};
    bool hc_require_initial_success = false;
    ActiveHealthType hc_type = ActiveHealthType::Http;
    u32 hc_timeout_ms = 0;  // 0 inherits the host loop upstream timeout
};

struct AstFunctionDecl {
    static constexpr u32 kMaxTypeParams = 4;
    struct TypeParamDecl {
        static constexpr u32 kMaxConstraints = 4;
        Str name{};
        bool has_constraint = false;
        Str constraint_namespace{};
        Str constraint{};
        FixedVec<Str, kMaxConstraints> constraint_namespaces;
        FixedVec<Str, kMaxConstraints> constraints;
    };
    struct ParamDecl {
        Str name{};
        AstTypeRef type{};
        bool has_underscore_label = false;  // `_ name: Type` (Swift-style omitted-label)
    };

    Span span{};
    Str name{};
    bool has_return_type = false;
    AstTypeRef return_type{};
    AstStatement* body = nullptr;
    static constexpr u32 kMaxParams = 8;
    FixedVec<TypeParamDecl, kMaxTypeParams> type_params;
    FixedVec<ParamDecl, kMaxParams> params;
};

struct AstStructDecl {
    static constexpr u32 kMaxTypeParams = 4;
    struct FieldDecl {
        Str name{};
        AstTypeRef type{};
    };

    Span span{};
    Str name{};
    FixedVec<Str, kMaxTypeParams> type_params;
    static constexpr u32 kMaxFields = 8;
    static constexpr i64 kMaxFieldsCap = 32;
    FixedVec<FieldDecl, kMaxFieldsCap> fields;
};

struct AstVariantDecl {
    static constexpr u32 kMaxTypeParams = 4;
    struct CaseDecl {
        Str name{};
        bool has_payload = false;
        AstTypeRef payload_type{};
    };

    Span span{};
    Str name{};
    FixedVec<Str, kMaxTypeParams> type_params;
    static constexpr u32 kMaxCases = 16;
    FixedVec<CaseDecl, kMaxCases> cases;
};

struct AstProtocolDecl {
    static constexpr u32 kMaxMethods = 8;
    static constexpr u32 kMaxParams = 8;
    static constexpr u32 kMaxAssociatedTypes = 8;
    struct AssociatedTypeDecl {
        Str name{};
    };
    struct MethodDecl {
        struct ParamDecl {
            Str name{};
            AstTypeRef type{};
            bool has_underscore_label = false;
        };
        Str name{};
        bool has_return_type = false;
        AstTypeRef return_type{};
        AstStatement* default_body = nullptr;
        FixedVec<ParamDecl, kMaxParams> params;
    };
    Span span{};
    Str name{};
    FixedVec<AssociatedTypeDecl, kMaxAssociatedTypes> associated_types;
    FixedVec<MethodDecl, kMaxMethods> methods;
};

struct AstImportDecl {
    static constexpr u32 kMaxSelectedNames = 16;
    struct SelectedName {
        Str name{};
        bool has_alias = false;
        Str alias{};
    };
    Span span{};
    Str path{};
    bool is_system_crypto = false;
    bool selective = false;
    bool has_namespace_alias = false;
    Str namespace_alias{};
    FixedVec<SelectedName, kMaxSelectedNames> selected_names;
};

struct AstUsingDecl {
    static constexpr u32 kMaxTargetParts = 8;
    Span span{};
    Str name{};
    FixedVec<Str, kMaxTargetParts> target_parts;
};

struct AstTypeAliasDecl {
    static constexpr u32 kMaxTypeParams = 4;
    static constexpr u32 kMaxArms = 8;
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
    AstTypeRef target{};
    FixedVec<ArmDecl, kMaxArms> arms;
};

struct AstImplDecl {
    static constexpr u32 kMaxProtocols = 4;
    static constexpr u32 kMaxMethods = 8;
    static constexpr u32 kMaxAssociatedTypes = 8;
    struct AssociatedTypeBinding {
        Str name{};
        AstTypeRef type{};
    };
    Span span{};
    AstTypeRef target{};
    FixedVec<Str, kMaxProtocols> protocol_namespaces;
    FixedVec<Str, kMaxProtocols> protocols;
    FixedVec<AssociatedTypeBinding, kMaxAssociatedTypes> associated_types;
    FixedVec<AstFunctionDecl, kMaxMethods> methods;
};

struct AstDecorator {
    Str route_host{};
    Span span{};
    Str namespace_name{};  // empty unless @ns.name form
    Str name{};
    // Official built-in decorators carry typed args, interpreted by analyze per
    // name (the parser only accepts a fixed whitelist — no user decorators).
    // @rateLimit(limit: N, window: <duration>, by: <key>): requests per window.
    // The metering key (default per-client-IP) is built from `rate_limit_key`'s
    // components (IP / header / query / cookie / param).
    i64 rate_limit_max = 0;
    i64 rate_limit_window_sec = 0;
    i64 rate_limit_burst = 0;  // token-bucket capacity; 0 → defaults to limit
    RateLimitKeySpec rate_limit_key{};
    RateLimitScope rate_limit_scope = RateLimitScope::Shard;
    // @throttle(downstream: <ByteSize> per <duration>): client-send byte rate,
    // stored as bytes/second (0 = none).
    u32 throttle_down_bps = 0;
    u32 request_body_limit = 0;
    u32 http_cache_ttl = 0;
    RouteCompressConfig compress{};
};

enum class AstChainStepKind : u8 {
    Before,
    After,
};

struct AstChainDecl {
    struct Step {
        AstChainStepKind kind = AstChainStepKind::Before;
        Span span{};
        AstExpr call{};
        // `before f(req) else <status>` — required for bool predicates (the
        // status is the only rejection channel), disallowed for
        // respond-capable helpers (they carry their own status via respond).
        bool has_else = false;
        u32 else_status = 0;
    };

    Span span{};
    Str name{};
    static constexpr u32 kMaxSteps = 8;
    FixedVec<Step, kMaxSteps> steps;
};

struct AstChainUse {
    Span span{};
    Str name{};
};

struct AstRouteDecl {
    Span span{};
    Span body_span{};
    // Omitted method spelling (`route "/path" { ... }`) is the explicit
    // source representation of the runtime any-method key. Keep this
    // separate from `method` so an uninitialized/invalid token can never
    // accidentally become an any-method route during analysis.
    bool method_is_any = false;
    u8 method = 0;
    Str path{};
    // A Response builder may need one declaration, 16 header mutations, and
    // its final return. Keep a little headroom above that established header
    // limit so statement capacity does not become the accidental lower cap.
    static constexpr u32 kMaxStatements = 20;
    static constexpr i64 kMaxStatementsCap = 64;
    // Statements live in AstFile::stmt_pool (alloc_stmt) — storing them
    // inline made sizeof(AstItem) ~485KB (AstStatement is ~23KB) and the
    // recursive-descent parser's by-value AstItem frames overflowed the 8MB
    // stack under gcc 16 Debug. Same treatment the AstTimerDecl comment
    // already prescribed for large inline statement storage.
    FixedVec<AstStatement*, kMaxStatementsCap> statements;
    static constexpr u32 kMaxDecorators = 8;
    FixedVec<AstDecorator, kMaxDecorators> decorators;
    static constexpr u32 kMaxChains = 4;
    FixedVec<AstChainUse, kMaxChains> chains;
};

struct AstUnmatchedDecl {
    Span span{};
    bool method_is_any = false;
    u8 method = 0;
    u8 method_slot = 0;
    u16 policy_id = 0;
};

struct AstPreRouteDecl {
    Span span{};
    u8 method = 0;
    u8 method_slot = 0;
    u16 policy_id = 0;
};

struct AstExactStrictLocalResponseDecl {
    Span span{};
    bool method_is_any = false;
    u8 method = 0;
    ExactStrictLocalResponseBinding binding{};
};

// Background callback: `timer name[, every:/after: <duration>][, shard: N] { ... }`.
// An omitted scheduling option registers a manual callback (interval_ms == 0).
// All forms compile to no-request/no-response handlers on the owning shard.
struct AstTimerDecl {
    Span span{};
    Span body_span{};
    Str name{};
    u32 interval_ms = 0;
    bool one_shot = false;
    // Body statements live in AstFile::stmt_pool (alloc_stmt), same as
    // AstRouteDecl — storing AstStatement inline here overflowed the parser's
    // per-item stack frames on the recursive-import path (see AstRouteDecl).
    FixedVec<AstStatement*, AstRouteDecl::kMaxStatementsCap> statements;
    // `shard: N` restricts automatic dispatch and manual admission to shard N.
    // -1 permits every shard; manual callbacks still require explicit scheduling.
    i32 shard = -1;
};

struct AstStateDecl {
    Span span{};
    Str name{};
    AstExpr* init = nullptr;  // pooled via alloc_expr
};

struct AstItem {
    AstItemKind kind = AstItemKind::Upstream;
    Span span{};
    AstListenDecl listen{};
    AstAccessLogDecl access_log{};
    AstStateDecl state{};
    AstUpstreamDecl upstream{};
    AstImportDecl import_decl{};
    AstFunctionDecl func{};
    AstStructDecl struct_decl{};
    AstVariantDecl variant{};
    AstProtocolDecl protocol{};
    AstUsingDecl using_decl{};
    AstTypeAliasDecl type_alias{};
    AstImplDecl impl_decl{};
    AstChainDecl chain{};
    AstRouteDecl route{};
    AstExactStrictLocalResponseDecl exact_strict_local_response{};
    AstPreRouteDecl pre_route{};
    AstUnmatchedDecl unmatched{};
    AstTimerDecl timer{};
};

struct AstLimits {
    i64 max_items = 1280;
    i64 max_expr_pool = 4096;
    i64 max_stmt_pool = 4096;
    i64 max_type_pool = 256;
    i64 max_route_statements = 20;
    i64 max_block_statements = 8;
    i64 max_upstream_backends = kMaxStaticBackends;
    i64 max_struct_fields = 8;
};

[[nodiscard]] inline AstLimits& mutable_global_ast_limits() {
    static AstLimits limits{};
    return limits;
}

[[nodiscard]] inline AstLimits global_ast_limits() {
    return mutable_global_ast_limits();
}

inline void set_global_ast_limits(AstLimits limits) {
    if (limits.max_items == 0) limits.max_items = 1280;
    if (limits.max_expr_pool == 0) limits.max_expr_pool = 4096;
    if (limits.max_stmt_pool == 0) limits.max_stmt_pool = 4096;
    if (limits.max_type_pool == 0) limits.max_type_pool = 256;
    if (limits.max_route_statements == 0) limits.max_route_statements = 20;
    if (limits.max_block_statements == 0) limits.max_block_statements = 8;
    if (limits.max_upstream_backends == 0) limits.max_upstream_backends = kMaxStaticBackends;
    if (limits.max_struct_fields == 0) limits.max_struct_fields = 8;
    mutable_global_ast_limits() = limits;
}

struct AstFile {
    // Sized for 1024-route configs (kMaxRoutes = 1024) plus upstreams, timers,
    // and merged helper modules. AstFile is mmap-allocated (parse_file).
    static constexpr u64 kMaxItems = 1280;
    static constexpr i64 kMaxItemsCap = 1536;
    // Match-arm patterns moved into this pool alongside sub-expressions; sized
    // so pooled patterns cannot regress capacity for files that previously
    // stored them inline and so parser_reaches_eof_at_the_full_token_capacity
    // fits at LexedTokens::kMaxTokens = 16384.
    static constexpr u32 kMaxExprPool = 4096;
    static constexpr i64 kMaxExprPoolCap = 16384;
    // Route statements moved out of AstRouteDecl into this pool; sized to keep
    // the pre-pool capacity plus nested block bodies. AstFile is heap-only
    // (parse_file_heap), so the pools cost heap, not stack.
    static constexpr u32 kMaxStmtPool = 4096;
    static constexpr i64 kMaxStmtPoolCap = 8192;
    static constexpr u32 kMaxTypePool = 256;
    static constexpr i64 kMaxTypePoolCap = 512;
    AstLimits limits{};
    static constexpr u32 kFailurePolicyBodyPoolBytes =
        kMaxForwardFailurePolicies * kMaxFailurePolicyBodyLen;
    static constexpr u32 kStrictLocalResponseBodyPoolBytes = kMaxStrictLocalResponsePolicyBytes;
    // Shared decoded-byte storage for response bodies and WebSocket Binary literals.
    // Each literal has the existing 4 KiB bound; identical byte sequences share entries.
    static constexpr u64 kResponseBodyPoolBytes = 256ull * kMaxStrictLocalResponseBodyLen;
    static constexpr u32 kRedirectPolicyBodyPoolBytes = kMaxRedirectPolicies * kMaxRedirectBodyLen;
    LazyMappedVec<AstItem, kMaxItemsCap> items;
    LazyMappedVec<AstExpr, kMaxExprPoolCap> expr_pool;
    LazyMappedVec<AstStatement, kMaxStmtPoolCap> stmt_pool;
    FixedVec<AstTypeRef, kMaxTypePoolCap> type_pool;
    FixedVec<ForwardResponsePolicySpec, kMaxResponsePolicies> response_policies;
    FixedVec<ForwardFailurePolicySpec, kMaxForwardFailurePolicies> failure_policies;
    FixedVec<u8, kFailurePolicyBodyPoolBytes> failure_policy_body_pool;
    FixedVec<StrictLocalResponsePolicySpec, kMaxStrictLocalResponsePolicies>
        strict_local_response_policies;
    u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
    u16 unmatched_policy_ids[kStrictLocalResponseMethodSlots]{};
    FixedVec<ExactStrictLocalResponseBinding, kMaxExactStrictLocalResponseBindings>
        exact_strict_local_response_bindings;
    FixedVec<u8, kStrictLocalResponseBodyPoolBytes> strict_local_response_body_pool;
    FixedVec<u8, kResponseBodyPoolBytes> response_body_pool;
    struct ResponseBodyEntry {
        u32 offset = 0;
        u32 len = 0;
    };
    // Bounded index of distinct decoded response bodies so repeated identical
    // byte literals (e.g. the same body in many if/match branches) share one
    // pool entry instead of exhausting the pool.
    FixedVec<ResponseBodyEntry, kMaxStmtPoolCap> response_body_entries;
    FixedVec<RedirectPolicySpec, kMaxRedirectPolicies> redirect_policies;
    FixedVec<u8, kRedirectPolicyBodyPoolBytes> redirect_policy_body_pool;
    bool has_package_decl = false;
    Span package_span{};
    Str package_name{};

    AstFile() = default;
    AstFile(const AstFile& other)
        : limits(other.limits),
          items(other.items),
          expr_pool(other.expr_pool),
          stmt_pool(other.stmt_pool),
          type_pool(other.type_pool),
          response_policies(other.response_policies),
          failure_policies(other.failure_policies),
          failure_policy_body_pool(other.failure_policy_body_pool),
          strict_local_response_policies(other.strict_local_response_policies),
          exact_strict_local_response_bindings(other.exact_strict_local_response_bindings),
          strict_local_response_body_pool(other.strict_local_response_body_pool),
          response_body_pool(other.response_body_pool),
          response_body_entries(other.response_body_entries),
          redirect_policies(other.redirect_policies),
          redirect_policy_body_pool(other.redirect_policy_body_pool) {
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        rebase_from(other);
    }
    AstFile& operator=(const AstFile& other) {
        if (this == &other) return *this;
        limits = other.limits;
        items = other.items;
        expr_pool = other.expr_pool;
        stmt_pool = other.stmt_pool;
        type_pool = other.type_pool;
        response_policies = other.response_policies;
        failure_policies = other.failure_policies;
        failure_policy_body_pool = other.failure_policy_body_pool;
        strict_local_response_policies = other.strict_local_response_policies;
        exact_strict_local_response_bindings = other.exact_strict_local_response_bindings;
        strict_local_response_body_pool = other.strict_local_response_body_pool;
        response_body_pool = other.response_body_pool;
        response_body_entries = other.response_body_entries;
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        redirect_policies = other.redirect_policies;
        redirect_policy_body_pool = other.redirect_policy_body_pool;
        rebase_from(other);
        return *this;
    }
    AstFile(AstFile&& other) noexcept
        : items(other.items),
          expr_pool(other.expr_pool),
          stmt_pool(other.stmt_pool),
          type_pool(other.type_pool),
          response_policies(other.response_policies),
          failure_policies(other.failure_policies),
          failure_policy_body_pool(other.failure_policy_body_pool),
          strict_local_response_policies(other.strict_local_response_policies),
          exact_strict_local_response_bindings(other.exact_strict_local_response_bindings),
          strict_local_response_body_pool(other.strict_local_response_body_pool),
          response_body_pool(other.response_body_pool),
          response_body_entries(other.response_body_entries),
          redirect_policies(other.redirect_policies),
          redirect_policy_body_pool(other.redirect_policy_body_pool) {
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        rebase_from(other);
    }
    AstFile& operator=(AstFile&& other) noexcept {
        if (this == &other) return *this;
        items = other.items;
        expr_pool = other.expr_pool;
        stmt_pool = other.stmt_pool;
        type_pool = other.type_pool;
        response_policies = other.response_policies;
        failure_policies = other.failure_policies;
        failure_policy_body_pool = other.failure_policy_body_pool;
        strict_local_response_policies = other.strict_local_response_policies;
        exact_strict_local_response_bindings = other.exact_strict_local_response_bindings;
        strict_local_response_body_pool = other.strict_local_response_body_pool;
        response_body_pool = other.response_body_pool;
        response_body_entries = other.response_body_entries;
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
        redirect_policies = other.redirect_policies;
        redirect_policy_body_pool = other.redirect_policy_body_pool;
        rebase_from(other);
        return *this;
    }

    u16 add_response_policy(const ForwardResponsePolicySpec& policy) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response_policies.len; ++i) {
            range_int<0, kMaxResponsePolicies> id;
            if (response_policy_spec_equal(response_policies[i.index()], policy) &&
                id.try_set(i.to<unsigned>()))
                return (id + range_constant<1>()).to<u16>();
        }
        if (!response_policies.push(policy)) return 0;
        range_int<0, __int128_t{kMaxResponsePolicies} + 1> count;
        if (!count.try_set(response_policies.len)) return 0;
        return count.to<u16>();
    }

    u16 add_failure_policy(const ForwardFailurePolicySpec& policy) {
        if (!forward_failure_policy_table_spec_valid(policy)) return 0;
        for (::safecpp::range_int<0> i; i < range_int{failure_policies.len}.value(); ++i) {
            range_int<0, kMaxForwardFailurePolicies> id;
            if (forward_failure_policy_spec_equal(failure_policies[i.index()], policy) &&
                id.try_set(i.value()))
                return (id + range_constant<1>()).to<u16>();
        }
        if (!failure_policies.push(policy)) return 0;
        range_int<0, __int128_t{kMaxForwardFailurePolicies} + 1> count;
        if (!count.try_set(failure_policies.len)) return 0;
        return count.to<u16>();
    }

    bool add_failure_policy_body(const u8* bytes, u32 len, Str& out) {
        range_int<0, __int128_t{kFailurePolicyBodyPoolBytes} + 1> start;
        range_int<0, __int128_t{kMaxFailurePolicyBodyLen} + 1> byte_len;
        if ((bytes == nullptr && len != 0) || !byte_len.try_set(len) ||
            !start.try_set(failure_policy_body_pool.len) ||
            byte_len.value() > (range_constant<kFailurePolicyBodyPoolBytes>() - start).value())
            return false;
        for (range_int<0, __int128_t{kMaxFailurePolicyBodyLen} + 1> i; i.value() < byte_len.value();
             ++i) {
            range_int<0, kMaxFailurePolicyBodyLen> byte_slot;
            if (!byte_slot.try_set(i.value()) ||
                !failure_policy_body_pool.push(bytes[byte_slot.index()]))
                return false;
        }
        out = {reinterpret_cast<const char*>(&failure_policy_body_pool.data[start.index()]), len};
        return true;
    }

    bool add_strict_local_response_body(const u8* bytes, u32 len, Str& out) {
        range_int<0, __int128_t{kStrictLocalResponseBodyPoolBytes} + 1> start;
        range_int<0, __int128_t{kMaxStrictLocalResponseBodyLen} + 1> byte_len;
        if ((bytes == nullptr && len != 0) || !byte_len.try_set(len) ||
            !start.try_set(strict_local_response_body_pool.len) ||
            byte_len.value() >
                (range_constant<kStrictLocalResponseBodyPoolBytes>() - start).value())
            return false;
        for (range_int<0, __int128_t{kMaxStrictLocalResponseBodyLen} + 1> i;
             i.value() < byte_len.value();
             ++i) {
            range_int<0, kMaxStrictLocalResponseBodyLen> byte_slot;
            if (!byte_slot.try_set(i.value()) ||
                !strict_local_response_body_pool.push(bytes[byte_slot.index()]))
                return false;
        }
        out = {reinterpret_cast<const char*>(&strict_local_response_body_pool.data[start.index()]),
               len};
        return true;
    }

    bool add_response_body(const u8* bytes, u32 len, Str& out) {
        range_int<0, __int128_t{kMaxStrictLocalResponseBodyLen} + 1> body_len;
        if ((bytes == nullptr && len != 0) || !body_len.try_set(len)) return false;
        constexpr auto kOne = range_constant<1>();
        const auto last_body_slot = body_len - kOne;
        using BodySlot = range_int<0, kMaxStrictLocalResponseBodyLen>;
        using PoolOffset = range_int<0, kResponseBodyPoolBytes + 1>;
        PoolOffset used;
        if (!used.try_set(response_body_pool.len)) return false;
        auto body_origin = [&](PoolOffset offset) {
            range_int<0, kResponseBodyPoolBytes> slot;
            // Only an empty body can start at the pool endpoint.
            return slot.try_set(offset.value()) ? response_body_pool.data + slot.index()
                                                : response_body_pool.data + offset.index();
        };
        // Reuse an identical previously decoded body so repeated literals share
        // one pool entry.
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < response_body_entries.len; ++i) {
            const ResponseBodyEntry& entry = response_body_entries[i.index()];
            if (entry.len != len) continue;
            PoolOffset start;
            if (!start.try_set(entry.offset) || start + body_len > used.value()) return false;
            const auto* stored = body_origin(start);
            bool same = true;
            if (body_len != 0) {
                BodySlot slot;
                do {
                    if (stored[slot.index()] != bytes[slot.index()]) {
                        same = false;
                        break;
                    }
                } while (slot.try_set_at_most(slot + kOne, last_body_slot));
            }
            if (same) {
                out = {reinterpret_cast<const char*>(stored), len};
                return true;
            }
        }
        if (response_body_entries.len >= kMaxStmtPool) return false;
        const auto start = used;
        if (start + body_len > kResponseBodyPoolBytes) return false;
        if (body_len != 0) {
            BodySlot slot;
            do {
                if (!response_body_pool.push(bytes[slot.index()])) return false;
            } while (slot.try_set_at_most(slot + kOne, last_body_slot));
        }
        if (!response_body_entries.push({start.to<decltype(ResponseBodyEntry::offset)>(), len}))
            return false;
        out = {reinterpret_cast<const char*>(body_origin(start)), len};
        return true;
    }

private:
    u16 add_validated_strict_local_response_policy(const StrictLocalResponsePolicySpec& policy) {
        if (strict_local_response_policies.len >= kMaxStrictLocalResponsePolicies) return 0;
        range_int<0, __int128_t{kMaxStrictLocalResponsePolicyBytes} + 1> total;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < strict_local_response_policies.len;
             ++i) {
            const auto& p = strict_local_response_policies[i.index()];
            const Str fields[] = {p.reason, p.content_type, p.server, p.body};
            for (const Str field : fields) {
                decltype(total) length;
                if (!length.try_set(field.len.value()) || !total.try_set((total + length).value()))
                    return 0;
            }
        }
        const Str fields[] = {policy.reason, policy.content_type, policy.server, policy.body};
        for (const Str field : fields) {
            decltype(total) length;
            if (!length.try_set(field.len.value()) || !total.try_set((total + length).value()))
                return 0;
        }
        if (!strict_local_response_policies.push(policy)) return 0;
        range_int<0, __int128_t{kMaxStrictLocalResponsePolicies} + 1> count;
        if (!count.try_set(strict_local_response_policies.len)) return 0;
        return count.to<u16>();
    }

public:
    u16 add_strict_local_response_policy(const StrictLocalResponsePolicySpec& policy) {
        if (!strict_local_response_policy_spec_valid(policy)) return 0;
        return add_validated_strict_local_response_policy(policy);
    }

    u16 add_strict_local_response_policy_for_internal_propagation(
        const StrictLocalResponsePolicySpec& policy) {
        if (!strict_local_response_policy_spec_valid_for_internal_propagation(policy)) return 0;
        return add_validated_strict_local_response_policy(policy);
    }

    bool add_redirect_policy_body(const u8* bytes, u32 len, Str& out) {
        range_int<0, __int128_t{kRedirectPolicyBodyPoolBytes} + 1> start;
        range_int<0, __int128_t{kMaxRedirectBodyLen} + 1> byte_len;
        if ((bytes == nullptr && len != 0) || !byte_len.try_set(len) ||
            !start.try_set(redirect_policy_body_pool.len) ||
            byte_len.value() > (range_constant<kRedirectPolicyBodyPoolBytes>() - start).value())
            return false;
        for (range_int<0, __int128_t{kMaxRedirectBodyLen} + 1> i; i.value() < byte_len.value();
             ++i) {
            range_int<0, kMaxRedirectBodyLen> byte_slot;
            if (!byte_slot.try_set(i.value()) ||
                !redirect_policy_body_pool.push(bytes[byte_slot.index()]))
                return false;
        }
        // An empty literal still receives a non-null pointer into the owned
        // pool, preserving the explicit-body distinction across AstFile moves.
        out = {reinterpret_cast<const char*>(&redirect_policy_body_pool.data[start.index()]), len};
        return true;
    }

    u16 add_redirect_policy(const RedirectPolicySpec& policy) {
        if (!redirect_policy_spec_valid(policy)) return 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < redirect_policies.len; ++i) {
            range_int<0, kMaxRedirectPolicies> id;
            if (redirect_policy_spec_equal(redirect_policies[i.index()], policy) &&
                id.try_set(i.to<unsigned>()))
                return (id + range_constant<1>()).to<u16>();
        }
        range_int<0, __int128_t{kRedirectPolicyBytes} + 1> total;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < redirect_policies.len; ++i) {
            const auto& p = redirect_policies[i.index()];
            const Str fields[] = {
                p.reason, p.server, p.content_type, p.static_authority, p.target_path, p.body};
            for (const Str field : fields) {
                decltype(total) length;
                if (!length.try_set(field.len.value()) || !total.try_set((total + length).value()))
                    return 0;
            }
        }
        const Str fields[] = {policy.reason,
                              policy.server,
                              policy.content_type,
                              policy.static_authority,
                              policy.target_path,
                              policy.body};
        for (const Str field : fields) {
            decltype(total) length;
            if (!length.try_set(field.len.value()) || !total.try_set((total + length).value()))
                return 0;
        }
        if (!redirect_policies.push(policy)) return 0;
        range_int<0, __int128_t{kMaxRedirectPolicies} + 1> count;
        if (!count.try_set(redirect_policies.len)) return 0;
        return count.to<u16>();
    }

private:
    void rebase_type_ptr(const AstFile& other, AstTypeRef*& ptr) {
        if (ptr == nullptr) return;
        const auto begin = &other.type_pool.data[0];
        const auto end = begin + range_int{other.type_pool.len}.index();
        if (ptr < begin || ptr >= end) return;
        const i64 index = ptr - begin;
        ptr = &type_pool.data[index];
    }

    [[nodiscard]] i64 rebased_expr_index(const AstFile& other, const AstExpr* ptr) const {
        if (ptr == nullptr || other.expr_pool.len == 0 || !other.expr_pool.data) return -1;
        range_int<0, kMaxExprPoolCap + 1> count;
        if (!count.try_set(other.expr_pool.len)) return -1;
        const auto* kBegin = other.expr_pool.data;
        const auto* kEnd = kBegin + count.index();
        if (ptr < kBegin || ptr >= kEnd) return -1;
        return ptr - kBegin;
    }

    void rebase_expr_ptr(const AstFile& other, AstExpr*& ptr) {
        const i64 kIndex = rebased_expr_index(other, ptr);
        if (kIndex >= 0) ptr = &expr_pool.data[kIndex];
    }

    void rebase_const_expr_ptr(const AstFile& other, const AstExpr** ptr) {
        if (ptr == nullptr) return;
        const i64 kIndex = rebased_expr_index(other, *ptr);
        if (kIndex >= 0) *ptr = &expr_pool.data[kIndex];
    }

    void rebase_stmt_ptr(const AstFile& other, AstStatement*& ptr) {
        if (ptr == nullptr || other.stmt_pool.len == 0 || !other.stmt_pool.data) return;
        range_int<0, kMaxStmtPoolCap + 1> count;
        if (!count.try_set(other.stmt_pool.len)) return;
        const auto begin = other.stmt_pool.data;
        const auto end = begin + count.index();
        if (ptr < begin || ptr >= end) return;
        const i64 index = ptr - begin;
        ptr = &stmt_pool.data[index];
    }

    void rebase_failure_policy(const AstFile& other, ForwardFailurePolicySpec& policy) {
        if (policy.body.ptr == nullptr) return;
        const char* begin = reinterpret_cast<const char*>(&other.failure_policy_body_pool.data[0]);
        const char* end = begin + range_int{other.failure_policy_body_pool.len}.index();
        // Include the one-past-end pointer used by an owned empty literal so
        // copies never leave even a zero-length body pointing into `other`.
        if (policy.body.ptr < begin || policy.body.ptr > end) return;
        const i64 index = policy.body.ptr - begin;
        policy.body.ptr = reinterpret_cast<const char*>(&failure_policy_body_pool.data[index]);
    }

    void rebase_strict_local_response_policy(const AstFile& other,
                                             StrictLocalResponsePolicySpec& policy) {
        if (policy.body.ptr == nullptr) return;
        const char* begin =
            reinterpret_cast<const char*>(&other.strict_local_response_body_pool.data[0]);
        const char* end = begin + range_int{other.strict_local_response_body_pool.len}.index();
        if (policy.body.ptr < begin || policy.body.ptr > end) return;
        const i64 index = policy.body.ptr - begin;
        policy.body.ptr =
            reinterpret_cast<const char*>(&strict_local_response_body_pool.data[index]);
    }

    void rebase_redirect_policy(const AstFile& other, RedirectPolicySpec& policy) {
        if (policy.body.ptr == nullptr) return;
        const char* begin = reinterpret_cast<const char*>(&other.redirect_policy_body_pool.data[0]);
        const char* end = begin + range_int{other.redirect_policy_body_pool.len}.index();
        if (policy.body.ptr < begin || policy.body.ptr > end) return;
        const i64 index = policy.body.ptr - begin;
        policy.body.ptr = reinterpret_cast<const char*>(&redirect_policy_body_pool.data[index]);
    }

    void rebase_type_ref(const AstFile& other, AstTypeRef& type) {
        rebase_const_expr_ptr(other, &type.range_lo);
        rebase_const_expr_ptr(other, &type.range_hi);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < type.tuple_elem_types.len; ++i) {
            rebase_type_ptr(other, type.tuple_elem_types[i.index()]);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < type.type_args.len; ++i) {
            rebase_type_ptr(other, type.type_args[i.index()]);
        }
    }

    void rebase_expr(const AstFile& other, AstExpr& expr) {
        if (expr.kind == AstExprKind::BytesLit) rebase_response_body(other, expr.str_value);
        rebase_expr_ptr(other, expr.lhs);
        rebase_expr_ptr(other, expr.rhs);
        rebase_type_ptr(other, expr.range_call_type);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.type_args.len; ++i) {
            rebase_type_ref(other, expr.type_args[i.index()]);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.field_inits.len; ++i) {
            rebase_expr_ptr(other, expr.field_inits[i.index()].value);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr.args.len; ++i) {
            rebase_expr_ptr(other, expr.args[i.index()]);
        }
    }

    void rebase_response_body(const AstFile& other, Str& body) {
        if (body.ptr == nullptr) return;
        const char* begin = reinterpret_cast<const char*>(&other.response_body_pool.data[0]);
        const char* end = begin + range_int{other.response_body_pool.len}.index();
        if (body.ptr < begin || body.ptr > end) return;
        const i64 index = body.ptr - begin;
        body.ptr = reinterpret_cast<const char*>(&response_body_pool.data[index]);
    }

    void rebase_stmt(const AstFile& other, AstStatement& stmt) {
        if (stmt.has_type) rebase_type_ref(other, stmt.type);
        if (stmt.has_response_body) rebase_response_body(other, stmt.response_body);
        rebase_expr(other, stmt.expr);
        rebase_stmt_ptr(other, stmt.ws_open_body);
        rebase_stmt_ptr(other, stmt.ws_close_body);
        rebase_stmt_ptr(other, stmt.then_stmt);
        rebase_stmt_ptr(other, stmt.else_stmt);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < stmt.block_stmts.len; ++i) {
            rebase_stmt_ptr(other, stmt.block_stmts[i.index()]);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < stmt.match_arms.len; ++i) {
            // Patterns live in expr_pool (bulk-rebased); relocate the pointer.
            rebase_expr_ptr(other, stmt.match_arms[i.index()].pattern);
            rebase_expr_ptr(other, stmt.match_arms[i.index()].guard);
            rebase_stmt_ptr(other, stmt.match_arms[i.index()].stmt);
        }
    }

    void rebase_func(const AstFile& other, AstFunctionDecl& func) {
        if (func.has_return_type) rebase_type_ref(other, func.return_type);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < func.params.len; ++i) {
            rebase_type_ref(other, func.params[i.index()].type);
        }
        rebase_stmt_ptr(other, func.body);
    }

    void rebase_struct(const AstFile& other, AstStructDecl& decl) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.fields.len; ++i) {
            rebase_type_ref(other, decl.fields[i.index()].type);
        }
    }

    void rebase_variant(const AstFile& other, AstVariantDecl& decl) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.cases.len; ++i) {
            if (decl.cases[i.index()].has_payload)
                rebase_type_ref(other, decl.cases[i.index()].payload_type);
        }
    }

    void rebase_protocol(const AstFile& other, AstProtocolDecl& decl) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.methods.len; ++i) {
            auto& method = decl.methods[i.index()];
            if (method.has_return_type) rebase_type_ref(other, method.return_type);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> pi; pi < method.params.len; ++pi) {
                rebase_type_ref(other, method.params[pi.index()].type);
            }
            rebase_stmt_ptr(other, method.default_body);
        }
    }

    void rebase_impl(const AstFile& other, AstImplDecl& decl) {
        rebase_type_ref(other, decl.target);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.associated_types.len; ++i) {
            rebase_type_ref(other, decl.associated_types[i.index()].type);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.methods.len; ++i) {
            rebase_func(other, decl.methods[i.index()]);
        }
    }

    void rebase_type_alias(const AstFile& other, AstTypeAliasDecl& decl) {
        rebase_type_ref(other, decl.target);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.arms.len; ++i) {
            rebase_type_ref(other, decl.arms[i.index()].type);
        }
    }

    void rebase_chain(const AstFile& other, AstChainDecl& decl) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < decl.steps.len; ++i) {
            rebase_expr(other, decl.steps[i.index()].call);
        }
    }

    void rebase_from(const AstFile& other) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < failure_policies.len; ++i)
            rebase_failure_policy(other, failure_policies[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < strict_local_response_policies.len;
             ++i)
            rebase_strict_local_response_policy(other, strict_local_response_policies[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < redirect_policies.len; ++i)
            rebase_redirect_policy(other, redirect_policies[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < type_pool.len; ++i)
            rebase_type_ref(other, type_pool[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < expr_pool.len; ++i)
            rebase_expr(other, expr_pool[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < stmt_pool.len; ++i)
            rebase_stmt(other, stmt_pool[i.index()]);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < items.len; ++i) {
            switch (items[i.index()].kind) {
                case AstItemKind::Listen:
                case AstItemKind::AccessLog:
                    break;
                case AstItemKind::Func:
                    rebase_func(other, items[i.index()].func);
                    break;
                case AstItemKind::Struct:
                    rebase_struct(other, items[i.index()].struct_decl);
                    break;
                case AstItemKind::Variant:
                    rebase_variant(other, items[i.index()].variant);
                    break;
                case AstItemKind::Protocol:
                    rebase_protocol(other, items[i.index()].protocol);
                    break;
                case AstItemKind::TypeAlias:
                    rebase_type_alias(other, items[i.index()].type_alias);
                    break;
                case AstItemKind::Impl:
                    rebase_impl(other, items[i.index()].impl_decl);
                    break;
                case AstItemKind::Chain:
                    rebase_chain(other, items[i.index()].chain);
                    break;
                case AstItemKind::Route:
                    // Route statements live in stmt_pool (bulk-rebased above);
                    // only the pointers themselves need relocation here.
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
                         j < items[i.index()].route.statements.len;
                         ++j) {
                        rebase_stmt_ptr(other, items[i.index()].route.statements[j.index()]);
                    }
                    break;
                case AstItemKind::ExactStrictLocalResponse:
                case AstItemKind::PreRoute:
                case AstItemKind::Unmatched:
                    break;
                case AstItemKind::Timer:
                    // Timer body statements are pooled like route statements.
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> j;
                         j < items[i.index()].timer.statements.len;
                         ++j) {
                        rebase_stmt_ptr(other, items[i.index()].timer.statements[j.index()]);
                    }
                    break;
                case AstItemKind::State:
                    // The init expression is pooled (bulk-rebased above);
                    // only the pointer itself needs relocation.
                    rebase_expr_ptr(other, items[i.index()].state.init);
                    break;
                default:
                    break;
            }
        }
    }
};

}  // namespace rut
