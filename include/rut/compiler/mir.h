#pragma once

#include "rut/common/failure_policy.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/forward_target_transform.h"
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
#include "rut/common/wait_limits.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/diagnostic.h"
#include "rut/compiler/integer_type.h"
#include "rut/compiler/node_pool.h"
#include "safecpp/checked_index_range.h"

namespace rut {

// Four bytes preserve the complete former u32 domain, including the absent
// sentinel. All access uses bounded signed logical values.
class alignas(4) MirCompactIndex {
    u8 bytes_[4]{};

public:
    constexpr void set(range_int<0, UINT32_MAX + 1LL> index) {
        bytes_[0] = bounded_remainder<256>(index.to_u64()).to<u8>();
        bytes_[1] = bounded_remainder<256>(divide_const<256>(index.to_u64())).to<u8>();
        bytes_[2] = bounded_remainder<256>(divide_const<65536>(index.to_u64())).to<u8>();
        bytes_[3] = bounded_remainder<256>(divide_const<16777216>(index.to_u64())).to<u8>();
    }
    [[nodiscard]] constexpr range_int<0, UINT32_MAX + 1LL> range() const {
        return range_int{bytes_[0]} + range_int{bytes_[1]}.scaled_by<256>() +
               range_int{bytes_[2]}.scaled_by<65536>() + range_int{bytes_[3]}.scaled_by<16777216>();
    }
    [[nodiscard]] constexpr i64 value() const { return range().value(); }
    [[nodiscard]] constexpr bool operator==(const MirCompactIndex&) const = default;
};
static_assert(sizeof(MirCompactIndex) == 4);
static_assert([] {
    MirCompactIndex index;
    if (index.value() != 0) return false;
    index.set(range_constant<2147483647LL>());
    if (index.value() != 2147483647LL) return false;
    index.set(range_constant<INT32_MAX + 1LL>());
    if (index.value() != 2147483648LL) return false;
    index.set(range_constant<4294967294LL>());
    if (index.value() != 4294967294LL) return false;
    index.set(range_constant<4294967295LL>());
    return index.value() == 4294967295LL;
}());

inline constexpr u32 kMaxMirTupleSlots = 10;

enum class MirTerminatorKind : u8 {
    Branch,
    Jump,
    LoopHeader,
    ReturnStatus,
    ForwardUpstream,
    Redirect,
    YieldTimer,
    YieldHttpRace,
};

enum class MirValueKind : u8 {
    BoolConst,
    IntConst,
    StrConst,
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
    TupleSlot,
    RespondGuardThen,
    VariantCase,
    IfElse,
    StructInit,
    Field,
    ReqHeaderAll,
    ReqQueryAll,     // ordered, owned raw values -> Collected<str>?
    ReqHeaderCount,  // original case-insensitive field count; -1 on parse failure
    ReqHeaderAt,     // case-insensitive Nth header value (0-based) -> Optional(str)
    ReqUniqueHeader,
    ReqHeader,
    ReqSetHeader,
    ReqAddHeader,
    ReqRemoveHeader,  // Remove all case-insensitive matches before forwarding.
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
    // HTTP method literal — int_value holds the HttpMethod enum value.
    ConstMethod,
    // Read of the parsed request method from the current connection.
    ReqMethod,
    Nil,
    Error,
    LocalRef,
    Eq,
    Lt,
    Gt,
    BitAnd,
    BitOr,
    BitXor,
    BitShl,
    BitShr,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    IntegerCast,
    TryIntegerCast,
    WidenI64,
    TimeNowMicros,
    TimeNowUnix,
    BearerMatches,
    BasicMatches,
    HmacSha256Matches,
    StandardWebhookValid,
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
    MaxInt,
    MinInt,
    Or,
    NoError,
    HasValue,
    ValueOf,
    MissingOf,
    MatchPayload,
    VariantTag,
    WaitResult,
    WaitField,
    CacheGet,
    CacheSet,
    HashGet,
    HashSet,
    HashDelete,
    HashCount,
    GaugeGet,
    GaugeAcquire,
    GaugeCapacity,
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
    SignedRequestValid,
    JwtClaimsValidWithLifetime,
    BytesCount,
    WsMessageField,
    LetIn,
    BoundValue,
    CollectBytes,
    CollectedCount,
    CollectedGet,
    WsForward,  // lhs payload, int_value Text/Binary wire opcode; produces an action
    WsClose,    // lhs code, rhs reason; produces an action
};

enum class MirTypeKind : u8 {
    Unknown,
    Bool,
    I32,
    I64,
    Str,
    Variant,
    Tuple,
    Struct,
    Method,
    ByteSize,
    IP,
    Collected,
    Int,
    I8,
    I16,
    U8,
    U16,
    U32,
    U64,
};

struct MirTypeShape {
    MirTypeKind type = MirTypeKind::Unknown;
    bool is_concrete = false;
    bool carrier_ready = false;
    bool has_int_range = false;
    IntRange int_range{};
    u32 generic_index = 0xffffffffu;
    u32 variant_index = 0xffffffffu;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    u32 collected_elem_shape_index = 0xffffffffu;
    u32 tuple_elem_shape_indices[kMaxMirTupleSlots]{};
};

struct MirVariant {
    static constexpr u32 kMaxTypeParams = 4;
    struct CaseDecl {
        Str name{};
        MirTypeKind payload_type = MirTypeKind::Unknown;
        bool has_payload = false;
        u32 payload_shape_index = 0xffffffffu;
        u32 payload_variant_index = 0xffffffffu;
        u32 payload_struct_index = 0xffffffffu;
        u32 payload_tuple_len = 0;
        MirTypeKind payload_tuple_types[kMaxMirTupleSlots]{};
        MirCompactIndex payload_tuple_variant_indices[kMaxMirTupleSlots]{};
        MirCompactIndex payload_tuple_struct_indices[kMaxMirTupleSlots]{};
    };

    Span span{};
    Str name{};
    FixedVec<Str, kMaxTypeParams> type_params;
    u32 template_variant_index = 0xffffffffu;
    u32 instance_type_arg_count = 0;
    MirTypeKind instance_type_args[kMaxTypeParams]{};
    u32 instance_generic_indices[kMaxTypeParams]{};
    MirCompactIndex instance_shape_indices[kMaxTypeParams]{};
    static constexpr u32 kMaxCases = 16;
    FixedVec<CaseDecl, kMaxCases> cases;
};

struct MirStruct {
    static constexpr u32 kMaxTypeParams = 4;
    struct FieldDecl {
        Str name{};
        Str type_name{};
        MirTypeKind type = MirTypeKind::Unknown;
        u32 shape_index = 0xffffffffu;
        bool is_error_type = false;
        bool has_int_range = false;
        IntRange int_range{};
        u32 variant_index = 0xffffffffu;
        u32 struct_index = 0xffffffffu;
        u32 tuple_len = 0;
        MirTypeKind tuple_types[kMaxMirTupleSlots]{};
        MirCompactIndex tuple_variant_indices[kMaxMirTupleSlots]{};
        MirCompactIndex tuple_struct_indices[kMaxMirTupleSlots]{};
    };

    Span span{};
    Str name{};
    bool conforms_error = false;
    FixedVec<Str, kMaxTypeParams> type_params;
    u32 template_struct_index = 0xffffffffu;
    u32 instance_type_arg_count = 0;
    MirTypeKind instance_type_args[kMaxTypeParams]{};
    u32 instance_generic_indices[kMaxTypeParams]{};
    MirCompactIndex instance_shape_indices[kMaxTypeParams]{};
    static constexpr u32 kMaxFields = 8;
    FixedVec<FieldDecl, kMaxFields> fields;
};

struct MirRespondHeader {
    Str key{};
    Str value{};
};

struct MirRespondMetadata {
    i16 status_code = 0;
    Str body{};
    FixedVec<MirRespondHeader, 16> headers;
};

struct MirValue {
    struct FieldInit {
        Str name{};
        MirValue* value = nullptr;
    };

    MirValueKind kind = MirValueKind::BoolConst;
    MirTypeKind type = MirTypeKind::Unknown;
    u32 shape_index = 0xffffffffu;
    bool may_nil = false;
    bool may_error = false;
    bool checked_arithmetic = false;
    bool wrapping_arithmetic = false;
    bool checked_arithmetic_safe = false;
    bool checked_arithmetic_folded = false;
    bool checked_arithmetic_proven_safe = false;
    bool proven_safe_arithmetic = false;
    bool skip_lower_bound_check = false;
    bool skip_upper_bound_check = false;
    bool compute_in_i64 = false;
    bool bool_value = false;
    i64 int_value = 0;
    WideIntegerBits wide_value{};
    bool has_int_range = false;
    IntRange int_range{};
    Str str_value{};
    Str msg{};
    u32 local_index = 0;
    u32 variant_index = 0;
    u32 struct_index = 0xffffffffu;
    u32 case_index = 0;
    u32 tuple_len = 0;
    MirTypeKind tuple_types[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_variant_indices[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_struct_indices[kMaxMirTupleSlots]{};
    u32 error_struct_index = 0xffffffffu;
    u32 error_variant_index = 0xffffffffu;
    u32 error_case_index = 0xffffffffu;
    // CacheGet/CacheSet: index into MirModule::caches.
    u32 cache_index = 0xffffffffu;
    MirValue* lhs = nullptr;
    MirValue* rhs = nullptr;
    bool is_pipe_conditional = false;
    bool is_eager_fallback = false;
    i16 respond_status_code = 0;
    Str respond_response_body{};
    MirRespondMetadata* respond_metadata = nullptr;
    // Explicit expression branches execute only the selected value-producing
    // arm. Eager fallback operators retain their separate evaluation contract.
    bool is_branch_conditional = false;
    bool is_wait_result = false;
    bool is_mutable = false;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    u32 wait_payload = 0;
    u8 wait_arm_mask = kWaitEventArmTimer;
    u32 wait_index = 0xffffffffu;
    static constexpr u32 kMaxFieldInits = 8;
    static constexpr u32 kMaxArgs = 8;
    FixedVec<FieldInit, kMaxFieldInits> field_inits;
    FixedVec<MirValue*, kMaxArgs> args;
};

struct MirLocal {
    Span span{};
    Str name{};
    u32 ref_index = 0;
    MirTypeKind type = MirTypeKind::Bool;
    u32 shape_index = 0xffffffffu;
    bool may_nil = false;
    bool may_error = false;
    bool has_int_range = false;
    IntRange int_range{};
    u32 variant_index = 0;
    u32 struct_index = 0xffffffffu;
    u32 tuple_len = 0;
    MirTypeKind tuple_types[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_variant_indices[kMaxMirTupleSlots]{};
    MirCompactIndex tuple_struct_indices[kMaxMirTupleSlots]{};
    u32 error_struct_index = 0xffffffffu;
    u32 error_variant_index = 0xffffffffu;
    bool is_wait_result = false;
    bool is_mutable = false;
    WaitEventKind wait_event_kind = WaitEventKind::Timer;
    u32 wait_payload = 0;
    u8 wait_arm_mask = kWaitEventArmTimer;
    u32 wait_index = 0xffffffffu;
    MirValue init{};
};

enum class MirTerminatorSourceKind : u8 {
    Literal,
    LocalRef,
};

struct MirHeaderKV {
    Str key{};
    Str value{};
};

struct MirTerminator {
    MirTerminatorKind kind = MirTerminatorKind::ReturnStatus;
    Span span{};
    MirTerminatorSourceKind source_kind = MirTerminatorSourceKind::Literal;
    i32 status_code = 0;
    bool commit_response_mutations = false;
    u32 local_ref_index = 0xffffffffu;
    u32 upstream_index = 0;
    bool use_cmp = false;
    MirValue cond{};
    MirValue lhs{};
    MirValue rhs{};
    u32 then_block = 0;
    u32 else_block = 0;
    i64 latch_block = 0;
    WaitEventKind yield_event_kind = WaitEventKind::Timer;
    u32 yield_ms = 0;
    u8 yield_arm_mask = kWaitEventArmTimer;
    u16 yield_next_state = 0;
    i64 yield_wait_index = 0xffffffff;
    // Optional response body literal — carried verbatim from HIR for
    // ReturnStatus terminators. lower_rir maps identical literals to a
    // shared body_idx that codegen packs into HandlerResult.upstream_id.
    Str response_body{};
    u32 response_body_local_index = 0xffffffffu;
    // Optional response headers carried from HIR. Inline-stored.
    // len == 0 means "no kwarg". lower_rir interns these into the
    // RIR module's shared header pool.
    static constexpr u32 kMaxHeaders = 16;
    FixedVec<MirHeaderKV, kMaxHeaders> response_headers;
    // Request-path rewrite for forward(set_path:) — carried verbatim from HIR.
    // ptr != nullptr → lower_rir emits ReqSetPath before RetForward.
    Str forward_set_path{};
    MirValue* forward_path_value = nullptr;
    bool has_forward_path() const {
        return forward_set_path.ptr != nullptr || forward_path_value != nullptr;
    }
    // Request-body replacement for forward(set_body:).
    Str forward_set_body{};
    MirValue* forward_body_value = nullptr;
    bool has_forward_body() const {
        return forward_set_body.ptr != nullptr || forward_body_value != nullptr;
    }
    // Request-header overrides for forward(set_header:) — carried verbatim from
    // HIR. len > 0 → lower_rir emits one ReqSetHeader per entry before RetForward.
    FixedVec<MirHeaderKV, kMaxHeaders> forward_set_headers;
    u16 forward_request_policy_id = 0;
    u16 forward_response_policy_id = 0;
    u16 forward_failure_policy_id = 0;
    ForwardLoadBalance forward_load_balance{};
    MirValue* forward_hash_value = nullptr;
    Str forward_hash_seed{};
    u16 forward_timeout_failure_policy_id = 0;
    u8 forward_response_read_timeout_seconds = 0;
    ForwardResponseBufferingMode forward_response_buffering = ForwardResponseBufferingMode::None;
    u16 redirect_policy_id = 0;
    // Internal compiler-only target transform metadata copied losslessly from
    // HIR. Presence is explicit; lowering validates the complete descriptor.
    bool has_forward_target_transform = false;
    ForwardTargetTransformSpec forward_target_transform{};
};

struct MirBlock {
    struct Effect {
        u32 value_index = 0xffffffffu;
        Span span{};
        // Publish this evaluated initializer for BoundValue references in
        // following blocks (used by effectful static-loop bindings).
        bool binds_value = false;
    };
    struct Assign {
        i64 local_ref_index = 0xffffffffu;
        i64 value_index = 0xffffffffu;
        Span span{};
    };
    struct Action {
        enum class Kind : u8 { Bind, Assign };
        Kind kind = Kind::Bind;
        i64 local_slot = -1;
        i64 local_ref_index = -1;
        i64 value_index = -1;
        Span span{};
    };
    Str label{};
    // Side effects materialized in this block immediately before `term`.
    // Each entry indexes the owning MirFunction::values pool.
    static constexpr u32 kMaxEffects = 2;
    static constexpr i64 kMaxAssigns = 8;
    static constexpr i64 kMaxActions = 16 + kMaxAssigns;
    FixedVec<Effect, kMaxEffects> effects;
    FixedVec<Assign, kMaxAssigns> assigns;
    FixedVec<Action, kMaxActions> actions;
    MirTerminator term{};
};

struct MirFunction {
    Str host{};
    struct Wait {
        struct Arm {
            WaitArmKind kind = WaitArmKind::Timer;
            i64 payload = 0;
            i64 policy_value_index = 0xffffffff;
            i64 request_value_index = 0xffffffff;
            i64 timeout_value_index = 0xffffffff;
            i64 bind_ref_index = 0xffffffff;
        };
        Span span{};
        WaitKind kind = WaitKind::Event;
        WaitEventKind event_kind = WaitEventKind::Timer;
        u32 ms = 0;
        u8 arm_mask = kWaitEventArmTimer;
        u8 arm_count = 0;
        Arm arms[2]{};
    };

    Span span{};
    u8 method = 0;
    Str path{};
    Str name{};
    static constexpr u32 kMaxLocals = 16;
    // Eight supported route guards can consume two blocks each, before the
    // entry, callout continuation and final match arms. Leave bounded room for
    // authentication + external authorization composition accepted by HIR.
    static constexpr u32 kMaxBlocks = 32;
    // Nested JSON decoding and subsequent struct field checks need bounded
    // temporaries for each pointer operation and decoded field.
    static constexpr u32 kMaxWaits = kMaxRouteWaits;
    NodePool<MirValue> values;
    NodePool<MirRespondMetadata> respond_metadata;
    FixedVec<MirLocal, kMaxLocals> locals;
    // Shared indices in values. Emit these in order only at a marked
    // response terminator, never in a wait prelude or a resume frame.
    FixedVec<i64, MirTerminator::kMaxHeaders> response_commit_effects;
    FixedVec<MirBlock, kMaxBlocks> blocks;
    struct HttpFanoutSpec {
        static constexpr u8 kMaxArms = 4;
        u8 arm_count = 0;
        i64 policy_val[kMaxArms]{};
        i64 request_val[kMaxArms]{};
        i64 timeout_val[kMaxArms]{};
    };
    static constexpr i64 kMaxHttpFanouts = 8;
    FixedVec<HttpFanoutSpec, kMaxHttpFanouts> http_fanouts;
    FixedVec<Wait, kMaxWaits> waits;
    bool state_zero_enters_entry = false;
    u32 resume_terminal_block = 0;
    bool has_explicit_resume_blocks = false;
    u32 resume_blocks[kMaxWaits + 1]{};
    u32 error_variant_index = 0xffffffffu;
    ForwardPreflightMode forward_preflight_mode = ForwardPreflightMode::None;
    // @rateLimit per-route limit, copied from HirRoute → carried to RIR Function.
    // @rateLimit decorators -> stacked fixed-window rules (empty = no limit).
    RateLimitRuleSet rate_limit{};
    // @throttle client-send byte rate (bytes/sec, 0 = none).
    u32 throttle_down_bps = 0;
    u32 request_body_limit = 0;
    u8 forward_post_to_put = 0;
    u32 http_cache_ttl = 0;
    RouteCompressConfig compress{};
    // Timer function: a `timer name, every: D {...}` periodic task (path holds the
    // name). Carried to the RIR Function so config registers it into the timer
    // table instead of the route table.
    bool is_ws_callback = false;
    WsCallbackPhase ws_callback_phase = WsCallbackPhase::Message;
    bool is_timer = false;
    u32 timer_interval_ms = 0;
    bool timer_one_shot = false;
    i32 timer_shard = -1;

    MirFunction() = default;
    MirFunction(const MirFunction& other)
        : span(other.span),
          method(other.method),
          path(other.path),
          host(other.host),
          name(other.name),
          values(other.values),
          respond_metadata(other.respond_metadata),
          locals(other.locals),
          response_commit_effects(other.response_commit_effects),
          blocks(other.blocks),
          http_fanouts(other.http_fanouts),
          waits(other.waits),
          state_zero_enters_entry(other.state_zero_enters_entry),
          resume_terminal_block(other.resume_terminal_block),
          has_explicit_resume_blocks(other.has_explicit_resume_blocks),
          error_variant_index(other.error_variant_index),
          forward_preflight_mode(other.forward_preflight_mode),
          rate_limit(other.rate_limit),
          throttle_down_bps(other.throttle_down_bps),
          request_body_limit(other.request_body_limit),
          forward_post_to_put(other.forward_post_to_put),
          http_cache_ttl(other.http_cache_ttl),
          compress(other.compress),
          is_ws_callback(other.is_ws_callback),
          ws_callback_phase(other.ws_callback_phase),
          is_timer(other.is_timer),
          timer_interval_ms(other.timer_interval_ms),
          timer_one_shot(other.timer_one_shot),
          timer_shard(other.timer_shard) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMaxWaits + 1; ++i)
            resume_blocks[i.index()] = other.resume_blocks[i.index()];
        rebase_from(other);
    }
    MirFunction& operator=(const MirFunction& other) {
        if (this == &other) return *this;
        span = other.span;
        method = other.method;
        path = other.path;
        host = other.host;
        name = other.name;
        values = other.values;
        respond_metadata = other.respond_metadata;
        locals = other.locals;
        response_commit_effects = other.response_commit_effects;
        blocks = other.blocks;
        http_fanouts = other.http_fanouts;
        waits = other.waits;
        state_zero_enters_entry = other.state_zero_enters_entry;
        resume_terminal_block = other.resume_terminal_block;
        has_explicit_resume_blocks = other.has_explicit_resume_blocks;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMaxWaits + 1; ++i)
            resume_blocks[i.index()] = other.resume_blocks[i.index()];
        error_variant_index = other.error_variant_index;
        forward_preflight_mode = other.forward_preflight_mode;
        rate_limit = other.rate_limit;
        throttle_down_bps = other.throttle_down_bps;
        request_body_limit = other.request_body_limit;
        forward_post_to_put = other.forward_post_to_put;
        http_cache_ttl = other.http_cache_ttl;
        compress = other.compress;
        is_ws_callback = other.is_ws_callback;
        ws_callback_phase = other.ws_callback_phase;
        is_timer = other.is_timer;
        timer_interval_ms = other.timer_interval_ms;
        timer_one_shot = other.timer_one_shot;
        timer_shard = other.timer_shard;
        rebase_from(other);
        return *this;
    }
    MirFunction(MirFunction&& other) noexcept
        : span(other.span),
          method(other.method),
          path(other.path),
          host(other.host),
          name(other.name),
          values(other.values),
          respond_metadata(other.respond_metadata),
          locals(other.locals),
          response_commit_effects(other.response_commit_effects),
          blocks(other.blocks),
          http_fanouts(other.http_fanouts),
          waits(other.waits),
          state_zero_enters_entry(other.state_zero_enters_entry),
          resume_terminal_block(other.resume_terminal_block),
          has_explicit_resume_blocks(other.has_explicit_resume_blocks),
          error_variant_index(other.error_variant_index),
          forward_preflight_mode(other.forward_preflight_mode),
          rate_limit(other.rate_limit),
          throttle_down_bps(other.throttle_down_bps),
          request_body_limit(other.request_body_limit),
          forward_post_to_put(other.forward_post_to_put),
          http_cache_ttl(other.http_cache_ttl),
          compress(other.compress),
          is_ws_callback(other.is_ws_callback),
          ws_callback_phase(other.ws_callback_phase),
          is_timer(other.is_timer),
          timer_interval_ms(other.timer_interval_ms),
          timer_one_shot(other.timer_one_shot),
          timer_shard(other.timer_shard) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMaxWaits + 1; ++i)
            resume_blocks[i.index()] = other.resume_blocks[i.index()];
        rebase_from(other);
    }
    MirFunction& operator=(MirFunction&& other) noexcept {
        if (this == &other) return *this;
        span = other.span;
        method = other.method;
        path = other.path;
        host = other.host;
        name = other.name;
        values = other.values;
        respond_metadata = other.respond_metadata;
        locals = other.locals;
        response_commit_effects = other.response_commit_effects;
        blocks = other.blocks;
        http_fanouts = other.http_fanouts;
        waits = other.waits;
        state_zero_enters_entry = other.state_zero_enters_entry;
        resume_terminal_block = other.resume_terminal_block;
        has_explicit_resume_blocks = other.has_explicit_resume_blocks;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kMaxWaits + 1; ++i)
            resume_blocks[i.index()] = other.resume_blocks[i.index()];
        error_variant_index = other.error_variant_index;
        forward_preflight_mode = other.forward_preflight_mode;
        rate_limit = other.rate_limit;
        throttle_down_bps = other.throttle_down_bps;
        request_body_limit = other.request_body_limit;
        forward_post_to_put = other.forward_post_to_put;
        http_cache_ttl = other.http_cache_ttl;
        compress = other.compress;
        is_ws_callback = other.is_ws_callback;
        ws_callback_phase = other.ws_callback_phase;
        is_timer = other.is_timer;
        timer_interval_ms = other.timer_interval_ms;
        timer_one_shot = other.timer_one_shot;
        timer_shard = other.timer_shard;
        rebase_from(other);
        return *this;
    }

private:
    void rebase_value_ptr(const MirFunction& other, MirValue*& ptr) {
        if (ptr == nullptr) return;
        const u32 index = other.values.index_of(ptr);
        if (index == 0xffffffffu) return;
        ptr = index < values.len ? &values[index] : nullptr;
    }

    void rebase_value(MirValue& value, const MirFunction& other) {
        if (value.respond_metadata != nullptr) {
            const auto index = other.respond_metadata.index_of(value.respond_metadata);
            value.respond_metadata =
                index < respond_metadata.len ? &respond_metadata[index] : nullptr;
        }
        rebase_value_ptr(other, value.lhs);
        rebase_value_ptr(other, value.rhs);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.field_inits.len; ++i) {
            rebase_value_ptr(other, value.field_inits[i.index()].value);
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < value.args.len; ++i) {
            rebase_value_ptr(other, value.args[i.index()]);
        }
    }

    void rebase_from(const MirFunction& other) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < values.len; ++i)
            rebase_value(values[i.index()], other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < locals.len; ++i)
            rebase_value(locals[i.index()].init, other);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < blocks.len; ++i) {
            rebase_value_ptr(other, blocks[i.index()].term.forward_path_value);
            rebase_value_ptr(other, blocks[i.index()].term.forward_body_value);
            rebase_value_ptr(other, blocks[i.index()].term.forward_hash_value);
            rebase_value(blocks[i.index()].term.cond, other);
            rebase_value(blocks[i.index()].term.lhs, other);
            rebase_value(blocks[i.index()].term.rhs, other);
        }
    }
};

struct MirUpstream {
    Span span{};
    Str name{};
    u16 id = 0;
    // Address copied from HIR. has_address == false → the runtime
    // must bind this upstream via add_upstream(); addresses declared
    // in the DSL live here in host byte order (matching
    // RouteConfig::add_upstream's expected layout).
    bool has_address = false;
    u32 ip = 0;
    u16 port = 0;
    Str dns_host{};
    // Extra load-balancing endpoints copied from HIR (primary = ip/port).
    static constexpr auto kMaxExtraBackends = kMaxStaticBackends - 1;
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
    // Active health-check config copied from HIR (data only; no probing yet).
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

struct MirCacheInstance {
    Span span{};
    Str name{};
    u32 capacity = 0;
};

struct MirHashInstance {
    Span span{};
    Str name{};
    u8 key_kind = 0;  // 0=IP, 1=I64, 2=Str
    i64 capacity = 0;
    i64 max_key_bytes = 0;
};

struct MirGaugeInstance {
    Span span{};
    Str name{};
    i64 capacity = 0;
};

struct MirSetInstance {
    Span span{};
    Str name{};
    u8 kind = 0;  // 0=IP, 1=Cidr
    i64 capacity = 0;
};

struct MirModule {
    static constexpr u64 kMaxUpstreams = 128;
    static constexpr u32 kMaxCaches = 8;
    static constexpr u32 kMaxStructs = 64;
    static constexpr u32 kMaxVariants = 32;
    // One MirFunction per HIR route, INCLUDING synthesized timer routes, so this
    // must cover HirModule::kMaxRoutes + kMaxTimers (kept in sync by a static_assert
    // in mir_build.cc). Otherwise a config near the route cap plus timers analyzes
    // but fails MIR lowering with TooManyItems.
    static constexpr u64 kMaxFunctions = 1040;  // 1024 routes + 16 timers
    static constexpr u32 kMaxTypeShapes = 256;

    FixedVec<MirUpstream, kMaxUpstreams> upstreams;
    FixedVec<ForwardResponsePolicySpec, kMaxResponsePolicies> response_policies;
    FixedVec<ForwardFailurePolicySpec, kMaxForwardFailurePolicies> failure_policies;
    FixedVec<StrictLocalResponsePolicySpec, kMaxStrictLocalResponsePolicies>
        strict_local_response_policies;
    u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
    u16 unmatched_policy_ids[kStrictLocalResponseMethodSlots]{};
    FixedVec<ExactStrictLocalResponseBinding, kMaxExactStrictLocalResponseBindings>
        exact_strict_local_response_bindings;
    FixedVec<RedirectPolicySpec, kMaxRedirectPolicies> redirect_policies;
    FixedVec<MirCacheInstance, kMaxCaches> caches;
    static constexpr i64 kMaxHashes = 8;
    FixedVec<MirHashInstance, kMaxHashes> hashes;
    static constexpr i64 kMaxGauges = 8;
    FixedVec<MirGaugeInstance, kMaxGauges> gauges;
    static constexpr i64 kMaxSets = 8;
    FixedVec<MirSetInstance, kMaxSets> sets;
    FixedVec<MirStruct, kMaxStructs> structs;
    FixedVec<MirVariant, kMaxVariants> variants;
    LazyMappedVec<MirFunction, kMaxFunctions> functions;
    FixedVec<MirTypeShape, kMaxTypeShapes> type_shapes;

    MirModule() = default;
    MirModule(const MirModule& other)
        : upstreams(other.upstreams),
          response_policies(other.response_policies),
          failure_policies(other.failure_policies),
          strict_local_response_policies(other.strict_local_response_policies),
          exact_strict_local_response_bindings(other.exact_strict_local_response_bindings),
          redirect_policies(other.redirect_policies),
          caches(other.caches),
          hashes(other.hashes),
          gauges(other.gauges),
          sets(other.sets),
          structs(other.structs),
          variants(other.variants),
          functions(other.functions),
          type_shapes(other.type_shapes) {
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
    }
    MirModule& operator=(const MirModule& other) {
        if (this == &other) return *this;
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
        caches = other.caches;
        hashes = other.hashes;
        gauges = other.gauges;
        sets = other.sets;
        structs = other.structs;
        variants = other.variants;
        functions = other.functions;
        type_shapes = other.type_shapes;
        return *this;
    }
    MirModule(MirModule&& other) noexcept
        : upstreams(other.upstreams),
          response_policies(other.response_policies),
          failure_policies(other.failure_policies),
          strict_local_response_policies(other.strict_local_response_policies),
          exact_strict_local_response_bindings(other.exact_strict_local_response_bindings),
          redirect_policies(other.redirect_policies),
          caches(other.caches),
          hashes(other.hashes),
          gauges(other.gauges),
          sets(other.sets),
          structs(other.structs),
          variants(other.variants),
          functions(other.functions),
          type_shapes(other.type_shapes) {
        for (::safecpp::range_int<0, __int128_t{kStrictLocalResponseMethodSlots} + 1> i;
             i < kStrictLocalResponseMethodSlots;
             ++i) {
            pre_route_policy_ids[i.index()] = other.pre_route_policy_ids[i.index()];
            unmatched_policy_ids[i.index()] = other.unmatched_policy_ids[i.index()];
        }
    }
    MirModule& operator=(MirModule&& other) noexcept {
        if (this == &other) return *this;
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
        caches = other.caches;
        hashes = other.hashes;
        gauges = other.gauges;
        sets = other.sets;
        structs = other.structs;
        variants = other.variants;
        functions = other.functions;
        type_shapes = other.type_shapes;
        return *this;
    }
};

template <typename T>
[[nodiscard]] inline IntRange resolved_mir_int_range(const T& node) {
    if (node.has_int_range) return node.int_range;
    return canonical_int_range(int_storage_from_kind(node.type));
}

}  // namespace rut
