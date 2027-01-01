#pragma once
#include "core/expected.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/load_balance.h"
#include "rut/common/range_int.h"
#include "rut/common/rate_limit_key_spec.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/common/upstream_tls.h"
#include "rut/common/wait_limits.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/integer_type.h"
#include "rut/compiler/recursion_depth.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/http_compress.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace rir {

// Reserved compiler-only marker for a YieldHttpRace before runtime ABI
// lowering. It is never a valid JIT YieldKind and must not escape verification.
static constexpr u8 kUnloweredHttpRaceYieldKind = 0xff;

inline constexpr i64 kMaxVerifiedLoopBound = 1024;

// ── Builder Error ───────────────────────────────────────────────────
// Returned by builder operations that can fail.

enum class RirError : u8 {
    OutOfMemory,   // Arena allocation failed
    InvalidState,  // e.g., emit after terminator, invalid block ID
    CapacityFull,  // Module/function capacity exceeded
};

// ── Source Location ─────────────────────────────────────────────────
// Every instruction maps back to source for --emit-rir and diagnostics.

struct SourceLoc {
    u32 line;
    u32 col;
};

// ── Type System ─────────────────────────────────────────────────────
// Mirrors Rutlang language types. Domain types are first-class so that
// RIR-level optimizations can reason about them (e.g., CIDR containment
// folding, Duration comparison strength reduction).

enum class TypeKind : u8 {
    // Primitives
    Void,
    Bool,
    I32,
    I64,
    U32,
    U64,
    F64,
    Str,

    // Domain types — first-class in the IR so optimizations can exploit
    // their semantics (e.g., constant-fold Duration comparisons).
    ByteSize,
    Duration,
    Time,
    IP,
    CIDR,
    MediaType,
    StatusCode,
    Method,
    Bytes,

    Int,
    I8,
    I16,
    U8,
    U16,

    // Composite
    Optional,  // inner type follows
    Struct,    // named struct with fields
    Array,     // element type follows
};

[[nodiscard]] constexpr i64 persistent_scalar_slot_width(TypeKind kind,
                                                         bool compact_i64_slot = false) {
    return (kind == TypeKind::Int && !compact_i64_slot) ? 2 : 1;
}

[[nodiscard]] constexpr bool persistent_scalar_fits(i64 slot,
                                                    TypeKind kind,
                                                    bool compact_i64_slot = false) {
    if (compact_i64_slot && kind != TypeKind::Int) return false;
    const bool two_slots = persistent_scalar_slot_width(kind, compact_i64_slot) == 2;
    return (kind == TypeKind::Bool || integer_bits(kind)) &&
           slot >= range_constant<kPersistentLocalSlotBase>().value() &&
           slot < (two_slots ? (range_constant<kMaxJitHandlerSlots>() - range_constant<1>()).value()
                             : range_constant<kMaxJitHandlerSlots>().value());
}

// Type is arena-allocated and immutable once created.
// Composite types (Optional, Array) chain to their inner type.
// Struct types reference a StructDef for field layout.
struct Type {
    TypeKind kind;

    // For Optional/Array: the element type.
    const Type* inner;

    // For Struct: points to the struct definition.
    // Null for non-struct types.
    struct StructDef* struct_def;

    IntRange range{};
    bool has_int_range = false;
};

[[nodiscard]] inline bool valid_int_range_for_type(const Type* type) {
    if (!type || !integer_bits(type->kind) || type->inner || type->struct_def) return false;
    if (!type->has_int_range) return true;
    const auto expected_storage = int_storage_from_kind(type->kind);
    if (type->range.storage != expected_storage) return false;
    const __int128 lo = type->range.min.value();
    const __int128 hi = type->range.max.value();
    if (lo > hi) return false;
    return canonical_int_min(expected_storage) <= lo && hi <= canonical_int_max(expected_storage);
}

[[nodiscard]] inline IntRange resolved_int_range(const Type* type) {
    if (type && type->has_int_range) return type->range;
    if (type && integer_bits(type->kind)) {
        return canonical_int_range(int_storage_from_kind(type->kind));
    }
    return {};
}

// Field within a struct definition.
struct FieldDef {
    Str name;
    const Type* type;
};

// Struct definition — arena-allocated, fields stored inline after.
struct StructDef {
    Str name;
    u32 field_count;
    // FieldDef fields[] follows in arena memory (flexible array idiom).
    FieldDef* fields() { return reinterpret_cast<FieldDef*>(this + 1); }
    const FieldDef* fields() const { return reinterpret_cast<const FieldDef*>(this + 1); }
};

struct CollectedElementLayout {
    u32 width = 0;
    u32 alignment = 1;
    u32 strings = 0;
};
inline bool collected_element_layout(const Type* type, CollectedElementLayout* out, u32 depth = 0) {
    if (!type || !out || depth > 8 || type->inner) return false;
    *out = {};
    if (type->kind == TypeKind::Bool && !type->struct_def) {
        out->width = 1;
        return true;
    }
    if (type->kind == TypeKind::I32 && !type->struct_def) {
        out->width = out->alignment = 4;
        return true;
    }
    if (type->kind == TypeKind::I64 && !type->struct_def) {
        out->width = out->alignment = 8;
        return true;
    }
    if (type->kind == TypeKind::Int && !type->struct_def) {
        out->width = out->alignment = 16;
        return true;
    }
    if (type->kind == TypeKind::Str && !type->struct_def) {
        out->width = sizeof(Str);
        out->alignment = alignof(Str);
        out->strings = 1;
        return true;
    }
    if (type->kind != TypeKind::Struct || !type->struct_def || !type->struct_def->field_count ||
        type->struct_def->field_count > 8)
        return false;
    const auto aligned_width =
        [](range_int<0, 513> width, range_int<1, 17> alignment, range_int<0, 528>* result) {
            const auto mask = alignment - range_constant<1>();
            const auto padded = width + mask;
            return result->try_set(padded.to_u64() & ~mask.to_u64());
        };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < type->struct_def->field_count; ++i) {
        CollectedElementLayout field{};
        if (!collected_element_layout(
                type->struct_def->fields()[i.index()].type, &field, next_recursion_depth(depth)))
            return false;
        range_int<0, 513> width, field_width;
        range_int<0, 17> strings, field_strings;
        range_int<1, 17> alignment, field_alignment;
        if (!width.try_set(out->width) || !field_width.try_set(field.width) ||
            !strings.try_set(out->strings) || !field_strings.try_set(field.strings) ||
            !alignment.try_set(out->alignment) || !field_alignment.try_set(field.alignment))
            return false;
        alignment = alignment.max(field_alignment);
        out->alignment = alignment.to<decltype(out->alignment)>();
        range_int<0, 528> padded;
        if (!aligned_width(width, field_alignment, &padded)) return false;
        out->width = (padded + field_width).to<decltype(out->width)>();
        out->strings = (strings + field_strings).to<decltype(out->strings)>();
        if (out->width > 512 || out->strings > 16) return false;
    }
    range_int<0, 513> width;
    range_int<1, 17> alignment;
    if (!width.try_set(out->width) || !alignment.try_set(out->alignment)) return false;
    range_int<0, 528> padded;
    if (!aligned_width(width, alignment, &padded)) return false;
    out->width = padded.to<decltype(out->width)>();
    return out->width <= 512;
}
inline bool collected_element_type(const Type* type) {
    CollectedElementLayout layout{};
    return collected_element_layout(type, &layout);
}

// ── Values (SSA) ────────────────────────────────────────────────────
// Index-based SSA: %0, %1, %2... are indices into the function's value
// table. This is cache-friendly, trivially serializable, and works
// naturally with FixedVec/Arena storage.
//
// IMPORTANT: ValueId and BlockId are function-scoped. They are bare
// indices and do NOT encode which function they belong to. Callers
// must never use a ValueId/BlockId produced by one function when
// emitting into a different function — the builder validates index
// range but cannot detect cross-function misuse by design.

struct ValueId {
    u32 id;

    bool operator==(ValueId other) const { return id == other.id; }
    bool operator!=(ValueId other) const { return id != other.id; }
};

// Sentinel for "no value" (void-returning instructions).
static constexpr ValueId kNoValue = {0xFFFFFFFF};

// ── Block IDs ───────────────────────────────────────────────────────

struct BlockId {
    u32 id;

    bool operator==(BlockId other) const { return id == other.id; }
    bool operator!=(BlockId other) const { return id != other.id; }
};

// Sentinel for "no block" (invalid block ID).
static constexpr BlockId kNoBlock = {0xFFFFFFFF};

// A produced SSA value: the result of an instruction.
struct Value {
    const Type* type;
    BlockId def_block;  // block containing the defining instruction
    u32 def_inst;       // index of the defining instruction within the block
};

// ── Opcodes ─────────────────────────────────────────────────────────
// Flat enumeration of all RIR operations. Grouped by category.
// The opcode determines operand layout (see Instruction).

enum class Opcode : u8 {
    // ── Constants ──
    ConstStr,  // %r = const.str "literal"
    ConstI32,  // %r = const.i32 42
    ConstInteger,
    ConstI64,       // %r = const.i64 42
    ConstBool,      // %r = const.bool true
    ConstDuration,  // %r = const.duration <seconds>  (printed as raw i64)
    ConstByteSize,  // %r = const.bytesize <bytes>   (printed as raw i64)
    ConstMethod,    // %r = const.method <code>       (printed as raw u8)
    ConstStatus,    // %r = const.status <code>       (printed as raw i32)

    // ── Request access ──
    ReqHeaderAll,
    ReqQueryAll,     // ordered, owned raw values -> Collected<str>?
    ReqHeaderCount,  // original case-insensitive field count; -1 on parse failure
    ReqHeaderAt,     // %r = req.header_at "Name", %idx → Optional(str)
    ReqUniqueHeader,
    ReqHeader,               // %r = req.header "Name"        → Optional(str)
    ReqParam,                // %r = req.param "id"           → str
    ReqQueryCount,           // %r = req.query_count "name"   → i32
    ReqQueryAt,              // %r = req.query_at "name", %idx → Optional(str)
    ReqQuery,                // %r = req.query "name"         → Optional(str)
    ReqQueryString,          // %r = req.queryString          → Optional(str)
    ReqRoutingString,        // selector: normalizedPath/normalizedTarget/SNI -> Optional(str)
    ReqConnectionScalar,     // selector: remotePort/localPort/isTls -> i32/i32/bool
    ReqTlsClientCertSha256,  // %r = req.tlsClientCertSha256 → Optional(str)
    ReqMethod,               // %r = req.method               → Method
    ReqPath,                 // %r = req.path                 → str
    ReqPathOnly,             // %r = req.pathOnly             → str
    WsMessageField,          // typed synchronous callback input, WsMessageFieldId immediate
    ReqBody,                 // %r = req.body                 → str
    ReqKeepAlive,            // %r = req.keepAlive            → bool
    ReqChunked,              // %r = req.chunked              → bool
    ReqHasContentLength,     // %r = req.hasContentLength   → bool
    ReqHttp10,               // %r = req.http10               → bool
    ReqHttp11,               // %r = req.http11               → bool
    ReqHttpVersion,          // %r = req.httpVersion          → str
    ResumeEventKind,         // %r = ctx.resume_event_kind    → i32
    ResumeEventResult,       // %r = ctx.resume_event_result → i32
    CtxSlotCount,            // number of available persistent frame slots
    CtxLoadSlotScalar,       // bool/i32/i64 local restored from a bounded frame slot
    CtxStoreSlotScalar,      // bool/i32/i64 local saved to a bounded frame slot
    CtxLoadSlotI32,          // %r = ctx.slot[i] if i < ctx.slot_count → i32
                             // Otherwise reads current resume metadata:
                             // even index slots read resume_event_kind,
                             // odd index slots read resume_event_result.
    ReqRemoteAddr,           // %r = req.remote_addr          → IP
    ReqContentLength,        // %r = req.content_length       → ByteSize
    ReqCookie,               // %r = req.cookie "name"        → Optional(str)
    ReqUniqueCookie,         // %r = req.uniqueCookie "name"  → Optional(str)

    // ── Request mutation ──
    ReqSetHeader,           // req.set_header "Name", %val
    ReqSetOwnedHeader,      // validated request-owned copy of a runtime value
    ReqAddHeader,           // req.add_header "Name", %val
    ReqAddOwnedHeader,      // validated request-owned append of a runtime value
    ReqRemoveHeader,        // Remove all case-insensitive matches before forwarding.
    RespHeader,             // %opt = resp.header "Name", %fallback_opt
    RespSetHeader,          // resp.set_header "Name", %val
    RespAddHeader,          // resp.add_header "Name", %val
    RespRemoveHeader,       // resp.remove_header "Name"
    RespCommitHeaders,      // publish pending Response-builder mutations
    ReqSetHash,             // req.set_hash %key, %constant_seed
    ReqSetPath,             // req.set_path %path
    ReqSetBody,             // req.set_body %body
    ReqSetTargetTransform,  // req.set_target_transform <1-based transform id>
    CtxStoreSlotI32,        // if i < ctx.slot_count: ctx.slot[i] = %val
                            // Stored as a zero-extended i64 slot. If no slot
                            // is available, the write is ignored.

    // ── String operations ──
    BearerMatches,
    BasicMatches,
    HmacSha256Matches,
    StandardWebhookValid,
    HttpTokenListAllows,
    HttpOriginListAllows,
    HashDigest,
    IpParse,               // unwrapped Str -> Optional<IP>, network byte order
    StrConstantTimeEqual,  // bounded byte equality; public lengths, secret contents
    StrPredicate,          // two Str operands, predicate id 0/1/2/3: prefix/suffix/contains/isEmpty
    StrHasPrefix,          // %r = str.has_prefix %s, %pfx    → bool
    StrTrimPrefix,         // %r = str.trim_prefix %s, %pfx   → str
    StrTrimSuffix,         // %r = str.trim_suffix %s, %sfx   → str
    StrTrimAscii,          // %r = str.trim_ascii %s → borrowed str
    StrTransform,          // upper/lower/replace -> optional owned str
    StrRegexReplace,       // literal RE2 pattern + literal replacement bytes -> str?
    StrSplit,              // %r = str.split %s, %sep → Optional<Array<str>>
    StrRegexCapture,       // regexCapture(str, literal regex, literal group) -> str?
    StrRegexMatch,         // %r = str.regex_match %s, "re"   → bool
    StrInterpolate,        // %r = str.interpolate [%a, %b..]  → str (variadic)

    // ── Comparisons ──
    CmpEq,  // %r = cmp.eq %a, %b  → bool
    CmpNe,  // %r = cmp.ne %a, %b  → bool
    CmpLt,  // %r = cmp.lt %a, %b  → bool
    CmpGt,  // %r = cmp.gt %a, %b  → bool
    CmpLe,  // %r = cmp.le %a, %b  → bool
    CmpGe,  // %r = cmp.ge %a, %b  → bool

    // ── Bitwise (the `bitwise` builtin namespace; i32 or i64, same-width) ──
    BitAnd,  // %r = bit.and %a, %b  → operand width
    BitOr,   // %r = bit.or  %a, %b  → operand width
    BitXor,  // %r = bit.xor %a, %b  → operand width
    BitShl,  // %r = bit.shl %a, %n  → operand width (n outside 0..width-1 saturates to 0)
    BitShr,  // %r = bit.shr %a, %n  → operand width (arithmetic; out-of-range → sign fill)

    // Checked integer arithmetic preserves the operand domain.
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    ArithmeticOverflow,  // %r = checked arithmetic failure bit for %a
    MaxInt,              // %r = arith.max %a, %b → operand width (signed)
    MinInt,              // %r = arith.min %a, %b → operand width (signed)
    IntegerCast,
    TryIntegerCast,
    SextI64,  // %r = sext.i64 %a → i64 (sign-extend i32; the `i64(x)` builtin)

    // ── Domain operations ──
    Uuid,                  // %r = uuid -> Optional(str), request-owned CSPRNG result
    JweDecryptDirA256Gcm,  // fixed-profile synchronous authenticated decryption
    RandomBytes,           // %r = random_bytes %n -> Optional(str), request-owned CSPRNG bytes
    TimeNowMicros,         // %r = time.now_micros        → i64 (monotonic µs; fresh clock read)
    TimeNowUnix,           // %r = time.now_unix          → Optional(i64) (wall-clock Unix seconds)
    IpInCidr,              // %r = ip.in_cidr %ip, cidr   → bool
    HashHmacSha256,        // %r = hash.hmac_sha256 %k,%d → Bytes
    BytesHex,              // %r = bytes.hex %b            → str

    // ── Cache state (per-shard lossy slots; docs/language-card.md, Cache section) ──
    CacheGet,     // %r = cache.get %key, inst=N        → Optional(i64)  (imm.i32_val = instance)
    CacheSet,     // %r = cache.set %key, %val, inst=N  → i64 (echoes %val)
    CacheNotify,  // cache.set on the specified shard

    // ── Hash state (per-shard strict non-evicting table; eBPF BPF_MAP_TYPE_HASH model) ──
    HashGet,     // %r = hash.get %key, inst=N        → Optional(i64)
    HashSet,     // %r = hash.set %key, %val, inst=N  → bool
    HashDelete,  // %r = hash.delete %key, inst=N     → bool
    HashCount,   // %r = hash.count inst=N            → i64

    // ── Gauge state (per-shard exact indexed in-flight counter; eBPF ARRAY model) ──
    GaugeGet,       // %r = gauge.get %slot, inst=N             → Optional(i64)
    GaugeAcquire,   // %r = gauge.acquire %slot, %lim, inst=N   → bool
    GaugeCapacity,  // %r = gauge.capacity inst=N               → i64

    // ── Set<IP> / Set<CIDR> state (per-shard exact IPv4 LPM trie; eBPF LPM_TRIE model) ──
    SetContains,  // %r = set.contains %ip, inst=N      → bool
    SetAdd,       // %r = set.add %elem, inst=N         → bool
    SetRemove,    // %r = set.remove %elem, inst=N      → bool
    SetCount,     // %r = set.count inst=N              → i64

    // Background callback scheduling and local lifecycle controls.
    TimerSchedule,
    TimerHandleCancel,
    TimerHandleReschedule,
    TimerCancel,

    // ── Struct operations ──
    StructField,   // %r = struct.field %s, "name"  → T
    StructCreate,  // %r = struct.create Name {...}  → Struct
    BodyParse,     // %r = body.parse TypeName       → T
    ArrayLen,      // %r = array.len %arr            → i32
    ArrayGet,      // %r = array.get %arr, %idx      → Optional(T)

    // ── Optional operations ──
    OptNil,     // %r = opt.nil                    → Optional(T)
    OptWrap,    // %r = opt.wrap %v               → Optional(T)
    OptIsNil,   // %r = opt.is_nil %v              → bool
    OptUnwrap,  // %r = opt.unwrap %v              → inner type

    // ── Value selection ──
    Select,  // %r = select %cond, %then, %else  → T

    // ── Instrumentation (compiler-inserted) ──
    TraceFuncEnter,
    TraceFuncExit,
    TraceIoStart,
    TraceIoEnd,
    MetricHistRecord,
    MetricCounterIncr,
    AccessLogWrite,

    // ── Terminators ── (must be last instruction in a block)
    Br,         // br %cond, then_block, else_block
    Jmp,        // jmp target_block
    RetStatus,  // ret.status — two encodings, disambiguated by operand_count:
                //   operand_count == 0 (literal form): imm.i64_val holds
                //     a packed (status | body_idx<<16 | headers_idx<<32):
                //       bits [ 0:16): HTTP status code (0..65535)
                //       bits [16:32): 1-based response_bodies index,
                //                     0 = no custom body
                //       bits [32:48): 1-based response header_sets index,
                //                     0 = no custom headers
                //       bits [48:64): reserved (must be 0)
                //   operand_count >  0 (value form):   operands[0] is an
                //     SSA i32 status code; imm is unused and both
                //     body_idx and headers_idx are implicitly 0.
                //   Printers/decoders MUST branch on operand_count before
                //   reading imm.i64_val — doing otherwise will print
                //   garbage for the value form and miss body/header idx
                //   in the literal form.
    // ret.forward upstream [, request_policy_id [, response_policy_id]].
    // The optional policy operands are contiguous; a response policy with no
    // request policy uses an explicit zero request operand.
    RetForward,
    RetForwardBundle,
    RetRedirect,  // ret.redirect policy_id (1-based redirect policy table id)

    // ── Yield (I/O suspend → state machine boundary) ──
    YieldTimer,     // yield.timer ms, next_state
    YieldHttpGet,   // %r = yield.http_get url, headers
    YieldHttpPost,  // %r = yield.http_post url, headers, body
    YieldForward,   // %r = yield.forward upstream
    // %r = yield.http_race (policy, request, timeout) x2, or one HTTP arm
    // plus an immediate timer arm. Result is an explicit race aggregate.
    YieldHttpRace,
    // %r = http.fanout (policy, request, timeout) x N (2..4).
    // Result is a Struct with N Optional<Str> fields.
    HttpFanout,
    JsonOp,
    RespBody,
    // %r = auth.signed_request_valid(method, target, authorization, date,
    //                               digest, body, key_id, key) → bool
    SignedRequestValid,
    JwtClaimsValidWithLifetime,
    // Length of the pointer/i64-length carrier as a guarded i32 result; no payload read.
    StrLength,
    Fnv32,  // %r = fnv32 %s → i32
    Fnv64,  // %r = fnv64 %s → i64
    // Two-edge SSA merge. operands are values; block_targets are their
    // predecessor blocks. Phi instructions precede ordinary merge-block work.
    Phi,
    WsForward,  // Str carrier operand; Text/Binary opcode immediate; I32 action
    WsClose,    // I32/I64 code and Str reason operands; I32 action
    ArrayNew,   // optional collection storage, bounded capacity
    ArrayPush,  // private collector initialization; returns success
};

// ── Instruction ─────────────────────────────────────────────────────
// Tagged union with inline storage for up to 3 operands (covers ~95%
// of instructions). Variadic ops (str.interpolate, struct.create)
// use arena-allocated operand arrays.

static constexpr u32 kMaxInlineOperands = 3;

struct Instruction {
    Opcode op;
    ValueId result;  // produced value (kNoValue for void ops)
    SourceLoc loc;

    // Inline operand storage: most instructions use 1-3 operands.
    u32 operand_count;
    ValueId operands[kMaxInlineOperands];

    // Overflow for variadic instructions (arena-allocated).
    // Non-null only when operand_count > kMaxInlineOperands.
    ValueId* extra_operands;

    // Instruction-specific immediate data (tagged by opcode).
    union Immediate {
        Str str_val;                  // ConstStr, ReqHeader, ReqParam, ReqCookie, ReqQuery, etc.
        using RirImmediateI32 = i32;  // RUT_32BIT: ABI RIR immediate encoding.
        RirImmediateI32 i32_val;      // ConstI32, ConstStatus.
        WideIntegerBits wide_val;
        i64 i64_val;               // ConstI64, ConstDuration, ConstByteSize;
                                   // RetStatus literal form packs
                                   // (status | body_idx<<16 | headers_idx<<32)
                                   // — decode before display (see RetStatus
                                   // opcode comment).
        bool bool_val;             // ConstBool
        u8 method_val;             // ConstMethod (HTTP method enum)
        BlockId block_targets[2];  // Br: [then, else]; Jmp: [target, _]
        struct {
            Str name;
            const Type* type;
        } struct_ref;  // StructCreate, BodyParse, StructField
    } imm;
    // Arithmetic instructions used to construct an explicit checked carrier
    // retain their failure bit for the following ArithmeticOverflow opcode.
    bool checked_arithmetic_result = false;
    bool wrapping_arithmetic = false;
    bool proven_safe_arithmetic = false;
    bool skip_lower_bound_check = false;
    bool skip_upper_bound_check = false;
    bool compute_in_i64 = false;
    bool compact_i64_slot = false;

    // Access operand by index, handling inline vs overflow.
    ValueId operand(u32 i) const {
        if (i < kMaxInlineOperands) return operands[i];
        return extra_operands[(range_int{i}.max(range_constant<kMaxInlineOperands>()) -
                               range_constant<kMaxInlineOperands>())
                                  .index()];
    }

    // Is this a yield (I/O suspend point → state machine boundary)?
    // Yields are a subset of terminators — no instructions may follow
    // within the same block. Yield instructions produce SSA values
    // (the I/O result); the state machine construction pass (Pass 3)
    // splits the function at yield boundaries and wires the result
    // value into the continuation block's live-in set.
    // Note: DESIGN.md shows nil checks as `%v.is_nil` (sugar), but this
    // IR uses an explicit `OptIsNil` opcode for uniformity.
    bool is_yield() const {
        return op == Opcode::YieldHttpGet || op == Opcode::YieldHttpPost ||
               op == Opcode::YieldForward || op == Opcode::YieldHttpRace ||
               op == Opcode::YieldTimer;
    }

    // Is this a block-ending instruction? Uses explicit switch rather
    // than range check so opcode reordering can't silently break semantics.
    bool is_terminator() const {
        return op == Opcode::Br || op == Opcode::Jmp || op == Opcode::RetStatus ||
               op == Opcode::RetForward || op == Opcode::RetForwardBundle ||
               op == Opcode::RetRedirect || is_yield();
    }
};

// ── Block ───────────────────────────────────────────────────────────
// Basic block: a sequence of instructions ending with exactly one
// terminator. Instructions are arena-allocated as a contiguous array.

struct Block {
    BlockId id;
    Str label;  // human-readable name for --emit-rir

    // Instructions stored as arena-allocated array.
    Instruction* insts;
    u32 inst_count;
    u32 inst_cap;

    // Returns the terminator if the block is properly terminated, nullptr otherwise.
    const Instruction* terminator() const {
        range_int<1, __int128_t{UINT32_MAX} + 1> count;
        if (!count.try_set(inst_count)) return nullptr;
        const Instruction* last = &insts[(count - range_constant<1>()).index()];
        return last->is_terminator() ? last : nullptr;
    }
};

// ── Function ────────────────────────────────────────────────────────
// One function per route handler (after full inlining).
// Contains the entry block and all reachable blocks.

struct Function {
    Str name;  // e.g., "handle_get_users_id"

    // Route metadata.
    Str route_host{};
    Str route_pattern;  // e.g., "/users/:id"
    u8 http_method;     // route method key (0 = any, 1..9 = full HTTP method)
    // @rateLimit decorators → stacked fixed-window rules (empty = no limit);
    // register_jit_routes forwards each rule + its key to RouteConfig.
    RateLimitRuleSet rate_limit{};
    // @throttle client-send byte rate (bytes/sec, 0 = none).
    u32 throttle_down_bps = 0;
    u32 request_body_limit = 0;
    u8 forward_post_to_put = 0;
    u32 http_cache_ttl = 0;
    RouteCompressConfig compress{};
    // Named background callback (route_pattern holds its name), registered
    // by register_jit_timers in RouteConfig.timers[]. A zero timer_interval_ms
    // registers a manual callback without automatic dispatch.
    bool is_timer = false;
    u32 timer_interval_ms = 0;
    bool timer_one_shot = false;
    i32 timer_shard = -1;

    // Blocks: arena-allocated array. blocks[0] is always entry.
    Block* blocks;
    u32 block_count;
    u32 block_cap;

    // SSA value table: all values produced by instructions.
    Value* values;
    u32 value_count;
    u32 value_cap;

    // Yield point count (determines state machine states).
    u32 yield_count;
    bool state_zero_enters_entry;
    u32 state_zero_entry_block;
    u32 resume_terminal_block;
    bool has_explicit_resume_blocks;
    // Event results occupy slots [0, kPersistentLocalSlotBase). The next
    // slot points to the request-owned SSA frame instead of scalar locals.
    bool uses_event_frame = false;
    // Bounded collectors expand into forward-only control flow. Leave room for
    // one protocol location per block and per peer binding, plus the terminal.
    static constexpr i64 kMaxVerifiedBlocks = 30'000;
    static_assert(kMaxVerifiedBlocks * 2 + 1 <= UINT16_MAX);
    static constexpr u32 kMaxResumeBlocks = 8;
    u32 resume_blocks[kMaxResumeBlocks];

    // Per-yield ABI metadata. yield_payload[i] is the u32 payload carried
    // by state i+1, and yield_kinds[i] is the jit::YieldKind ABI byte.
    // yield_arm_masks[i] is verifier metadata for the declared wait arms.
    // All arrays are arena-allocated with length = yield_count.
    u32* yield_payload;
    u8* yield_kinds;
    u8* yield_arm_masks;

    // Compiler-verified preflight timing for the bounded response-read-timeout
    // slice. A nonzero value is the exact 1-based ForwardPolicyBundle id
    // returned by every admitted timeout-bearing RetForwardBundle.
    ForwardPreflightMode forward_preflight_mode = ForwardPreflightMode::None;
    u16 preflight_forward_policy_bundle_id = 0;

    Block* entry() { return block_count > 0 ? &blocks[0] : nullptr; }
    const Block* entry() const { return block_count > 0 ? &blocks[0] : nullptr; }
};

// ── Module ──────────────────────────────────────────────────────────
// Top-level container: all route handler functions from one .rut file.

struct Module {
    Str name;  // source file name

    // Struct type definitions (shared across functions).
    StructDef** struct_defs;
    u32 struct_count;
    u32 struct_cap;

    // Functions (one per route handler).
    Function* functions;
    u32 func_count;
    u32 func_cap;

    // Response-body literals collected from RetStatus terminators.
    // The array is 0-based, but the emit_ret_status body_idx and the
    // handler ABI use 1-based indices (0 reserved as "no custom
    // body"), so `body_idx = i + 1` maps to `response_bodies[i]`.
    // Identical literals are deduplicated during lowering so the
    // table stays small. Populated at lower_to_rir time; the table is
    // then consumed by whatever populates RouteConfig (tests / future
    // compile→config helper) — codegen itself only packs the index
    // into the handler's return value, it doesn't read the bytes.
    static constexpr u32 kMaxResponseBodies = 128;
    Str response_bodies[kMaxResponseBodies];
    u32 response_body_count = 0;

    // Response header sets collected from RetStatus terminators. Shape
    // is the flat-pool design (decision B2): all (key, value) pairs
    // across the module live in header_keys[] / header_values[]; each
    // set is a (offset, count) slice into those arrays. Entries are
    // deduplicated by full (ordered) pair-sequence equality during
    // lowering. Indexed 1-based from the handler ABI (0 = no custom
    // headers), so `headers_idx = i + 1` maps to `header_sets[i]`.
    struct HeaderSetRef {
        u16 offset;  // into header_keys / header_values
        u16 count;
    };
    static constexpr u32 kMaxHeaderSets = 128;
    static constexpr u32 kMaxHeaderPoolEntries = 512;
    Str header_keys[kMaxHeaderPoolEntries];
    Str header_values[kMaxHeaderPoolEntries];
    u32 header_pool_used = 0;
    HeaderSetRef header_sets[kMaxHeaderSets];
    u32 header_set_count = 0;

    // Validated response-policy metadata. IDs are 1-based in the RIR module
    // and are copied into RouteConfig before the compiler arena is released.
    ForwardResponsePolicySpec response_policies[kMaxResponsePolicies]{};
    u32 response_policy_count = 0;
    ForwardFailurePolicySpec failure_policies[kMaxForwardFailurePolicies]{};
    u32 failure_policy_count = 0;
    ForwardPolicyBundle policy_bundles[kMaxForwardFailurePolicies]{};
    u32 policy_bundle_count = 0;
    u32 forward_site_count = 0;

    // Program-scoped strict local responses for route misses. IDs are 1-based;
    // zero in a canonical method slot means no configured action.
    StrictLocalResponsePolicySpec strict_local_response_policies[kMaxStrictLocalResponsePolicies]{};
    u32 strict_local_response_policy_count = 0;
    u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
    u16 unmatched_policy_ids[kStrictLocalResponseMethodSlots]{};
    ExactStrictLocalResponseBinding
        exact_strict_local_response_bindings[kMaxExactStrictLocalResponseBindings]{};
    u32 exact_strict_local_response_binding_count = 0;

    // Foundation-only target transforms. Strings are borrowed by the RIR module
    // and copied into RouteConfig during activation; no runtime materializer
    // consumes them in this increment.
    ForwardTargetTransformSpec target_transforms[kMaxForwardTargetTransforms]{};
    u32 target_transform_count = 0;

    // Redirect metadata. Strings are borrowed by the RIR module and copied
    // into RouteConfig during activation; RetRedirect carries a 1-based ID.
    RedirectPolicySpec redirect_policies[kMaxRedirectPolicies]{};
    u32 redirect_policy_count = 0;

    // Upstream declarations carried verbatim from the DSL so a
    // compile→config helper can translate them into
    // RouteConfig::add_upstream calls without re-parsing addresses.
    // has_address == false means the DSL declared the name only; the
    // runtime must bind it separately. ip is host byte order.
    struct Upstream {
        Str name;
        bool has_address;
        u32 ip;
        u16 port;
        Str dns_host{};
        // Extra load-balancing endpoints (primary = ip/port). The
        // compile→config helper appends these via add_upstream_backend.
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
        // Active health-check config carried verbatim from MIR (data only; the
        // compile→config helper feeds it to set_upstream_health_check). hc_path
        // is a Str copied into UpstreamTarget::hc_path there.
        UpstreamTlsSpec tls{};
        bool http2 = false;
        bool hc_enabled = false;
        Str hc_host{};
        Str hc_https_sni{};
        ActiveHealthHeaders hc_headers{};
        Str hc_path;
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
    static constexpr i64 kMaxUpstreams = 128;
    Upstream upstreams[kMaxUpstreams];
    u32 upstream_count = 0;

    // Cache<K, i64> instance descriptors (top-level `let x = Cache<IP,
    // i64>(capacity: N)`); the compile→config helper copies these into
    // RouteConfig::cache_instances.
    static constexpr u32 kMaxCacheInstances = 8;
    struct CacheInstance {
        Str name;
        u32 capacity = 0;
    };
    CacheInstance cache_instances[kMaxCacheInstances];
    u32 cache_instance_count = 0;

    static constexpr i64 kMaxHashInstances = 8;
    struct HashInstance {
        Str name;
        u8 key_kind = 0;  // 0=IP, 1=I64, 2=Str
        i64 capacity = 0;
        i64 max_key_bytes = 0;
    };
    HashInstance hash_instances[kMaxHashInstances];
    i64 hash_instance_count = 0;

    static constexpr i64 kMaxGaugeInstances = 8;
    struct GaugeInstance {
        Str name;
        i64 capacity = 0;
    };
    GaugeInstance gauge_instances[kMaxGaugeInstances];
    i64 gauge_instance_count = 0;

    static constexpr i64 kMaxSetInstances = 8;
    struct SetInstance {
        Str name;
        u8 kind = 0;  // 0=IP, 1=Cidr
        i64 capacity = 0;
    };
    SetInstance set_instances[kMaxSetInstances];
    i64 set_instance_count = 0;

    // Arena that owns all IR memory (mmap-backed, compiler use).
    MmapArena* arena;
};

}  // namespace rir
}  // namespace rut
