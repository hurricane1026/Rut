#include "rut/jit/codegen.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/common/ws_control_flow.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/call_liveness.h"
#include "rut/compiler/http_call_profile.h"
#include "rut/compiler/password_profile.h"
#include "rut/compiler/rir.h"
#include "rut/compiler/verifier.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/cache_table.h"
#include "rut/runtime/cidr_set.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/gauge_table.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/hash_table.h"
#include "rut/runtime/json.h"
#include "rut/runtime/lru_table.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/net_client.h"
#include "rut/runtime/ws_frame.h"
#include "rut/runtime/ws_terminate.h"
#include <atomic>
#include <cstddef>
#include <utility>

#include <llvm-c/Core.h>
#include <llvm-c/Linker.h>
#include <stdio.h>
#include <string.h>

namespace rut::jit {

namespace {

[[nodiscard]] constexpr u64 unsigned_bits(i64 value) {
    if (value >= 0) return range_int{value}.max(range_constant<0>()).to_u64();
    const auto offset = range_int{value}.min(range_constant<-1>()) - range_constant<INT64_MIN>();
    return (u64{1} << 63u) | offset.to_u64();
}

[[nodiscard]] constexpr unsigned low32_bits(i64 value) {
    return bounded_remainder<(u64{1} << 32u)>(unsigned_bits(value)).to<unsigned>();
}

}  // namespace

using LlvmCount = decltype(LLVMCountParamTypes(LLVMTypeRef{}));

u32 format_handler_symbol(Str name, char* out, u32 out_size) {
    if (!out || out_size == 0) return 0;

    static constexpr char kPrefix[] = "handler_";
    const i64 kOutSize = range_int{out_size}.value();
    range_int<0, 256> pos;
    while (kPrefix[pos.index()] && (pos + range_constant<1>()).value() < kOutSize) {
        out[pos.index()] = kPrefix[pos.index()];
        pos++;
    }

    i64 max_pos = 0;
    if (kOutSize > 1) max_pos = kOutSize - 2;
    if (max_pos > 254) max_pos = 254;
    for (i64 i = 0; i < name.len.value() && pos < max_pos; i++) {
        out[(pos++).index()] = name.ptr[i];
    }
    out[pos.index()] = '\0';
    return pos.to<decltype(out_size)>();
}

// ── Codegen Context ────────────────────────────────────────────────
// Per-compilation state. Holds LLVM context, module, builder, and
// mapping tables from RIR IDs to LLVM values/blocks.

// Every non-proven arithmetic operation is lowered to this pair before its
// value is published to the RIR value map.  Keeping the failure bit beside
// the value makes the checked contract explicit at the lowering boundary:
// consumers must discharge the bit (or use a proven-safe fast path) before
// the value can affect subsequent code.
struct CheckedArithmeticResult {
    LLVMValueRef value = nullptr;
    LLVMValueRef failed = nullptr;
};

// Physical register representation for rir::TypeKind::Int SSA values.
// Semantic domain remains signed 128-bit; I64 is selected whenever static
// definition-level interval analysis proves [lo, hi] ⊆ [INT64_MIN, INT64_MAX].
enum class IntRepr : u8 { I64, I128 };

struct Ctx {
    LLVMContextRef llvm_ctx;
    LLVMModuleRef llvm_mod;
    LLVMBuilderRef builder;

    // Per-function maps (sized to function's value_cap / block_cap).
    LLVMValueRef* value_map;
    LLVMValueRef* arithmetic_error_map;
    IntInterval* int_def_intervals = nullptr;
    IntRepr* int_reprs = nullptr;
    u32 value_map_cap;
    LLVMBasicBlockRef* block_map;
    u32 block_map_cap;

    // Cached LLVM types
    LLVMTypeRef i1_ty;
    LLVMTypeRef i8_ty;
    LLVMTypeRef i16_ty;
    LLVMTypeRef i32_ty;
    LLVMTypeRef i64_ty;
    LLVMTypeRef ptr_ty;
    LLVMTypeRef void_ty;

    // Str type: {ptr, i32} — matches rut::Str layout
    LLVMTypeRef str_ty;

    // Optional(Str): {i8, ptr, i64} — has_value byte + ptr + len
    LLVMTypeRef opt_str_ty;

    // Optional(I32): {i8, i32}
    LLVMTypeRef opt_i32_ty;

    // HandlerResult: i64 (packed 8-byte struct, passed as integer)
    LLVMTypeRef result_ty;

    // Handler function type: i64 (ptr, ptr, ptr, i32, ptr)
    LLVMTypeRef handler_fn_ty;
    bool ws_body_mode = false;
    LLVMValueRef param_ws_opcode = nullptr;
    LLVMValueRef param_ws_from_client = nullptr;

    // Current RIR function (set per-function, for type lookups).
    const rir::Function* cur_fn;
    const rir::Module* source_module;

    // Function parameters (set per-function)
    LLVMValueRef param_conn;
    LLVMValueRef param_ctx;
    LLVMValueRef param_req_data;
    LLVMValueRef param_req_len;
    LLVMValueRef param_arena;

    // Lazily declared runtime helpers
    LLVMValueRef fn_req_path;
    LLVMValueRef fn_req_path_only;
    LLVMValueRef fn_req_body;
    LLVMValueRef fn_req_http_version;
    LLVMValueRef fn_req_flag;
    LLVMValueRef fn_req_method;
    LLVMValueRef fn_req_unique_header;
    LLVMValueRef fn_req_header;
    LLVMValueRef fn_req_header_count;
    LLVMValueRef fn_req_header_at;
    LLVMValueRef fn_req_cookie;
    LLVMValueRef fn_req_unique_cookie;
    LLVMValueRef fn_req_query;
    LLVMValueRef fn_req_query_count;
    LLVMValueRef fn_req_query_at;
    LLVMValueRef fn_req_query_string;
    LLVMValueRef fn_req_param;
    LLVMValueRef fn_req_remote_addr;
    LLVMValueRef fn_req_content_length;
    LLVMValueRef fn_cache_get;
    LLVMValueRef fn_cache_set;
    LLVMValueRef fn_cache_notify;
    LLVMValueRef fn_hash_get_int;
    LLVMValueRef fn_hash_set_int;
    LLVMValueRef fn_hash_del_int;
    LLVMValueRef fn_hash_get_str;
    LLVMValueRef fn_hash_set_str;
    LLVMValueRef fn_hash_del_str;
    LLVMValueRef fn_hash_count;
    LLVMValueRef fn_gauge_get;
    LLVMValueRef fn_gauge_acquire;
    LLVMValueRef fn_gauge_capacity;
    LLVMValueRef fn_set_contains_ip;
    LLVMValueRef fn_set_add_ip;
    LLVMValueRef fn_set_remove_ip;
    LLVMValueRef fn_set_add_cidr;
    LLVMValueRef fn_set_remove_cidr;
    LLVMValueRef fn_set_count;
    LLVMValueRef fn_time_now_micros;
    LLVMValueRef fn_parse_prime;
    LLVMValueRef fn_parse_unprime;
    LLVMValueRef fn_time_unlatch;

    // True while emitting a handler that reads the request (and therefore
    // primed the parse cache). Gates the parse-unprime calls at exits.
    bool cur_fn_needs_parse = false;
    LLVMValueRef fn_http_token_list_allows;
    LLVMValueRef fn_bearer_matches;
    LLVMValueRef fn_basic_matches;
    LLVMValueRef fn_hmac_sha256_matches;
    LLVMValueRef fn_standard_webhook_valid;
    LLVMValueRef fn_signed_request_valid;
    LLVMValueRef fn_jwt_claims_valid_with_lifetime;
    LLVMValueRef fn_str_constant_time_equal;
    LLVMValueRef fn_str_has_prefix;
    LLVMValueRef fn_str_eq;
    LLVMValueRef fn_str_cmp;
    LLVMValueRef fn_str_regex_match;
    LLVMValueRef fn_str_trim_prefix;

    // Scratch storage for conditional slot accesses when the handler frame
    // does not provide per-resume slots. This keeps codegen branchless
    // by redirecting disabled writes and missing-slot reads to an internal
    // i64 sink.
    LLVMValueRef ctx_store_sink = nullptr;
    // Callouts and event waits with owned results preserve live SSA
    // values and the exact continuation without replaying earlier effects.
    LLVMValueRef call_frame = nullptr;
    LLVMTypeRef call_frame_type = nullptr;
    u32* call_frame_fields = nullptr;
    LLVMValueRef* call_phi_incoming = nullptr;
    LLVMValueRef call_dispatch = nullptr;
    range_int<0, __int128_t{UINT32_MAX} + 1> call_state;
    u32 current_block = 0;

    // Cache for map_type: LLVM literal structs (Optional<composite>, Struct
    // with a StructDef) are identity-compared, so emitting a fresh
    // LLVMStructTypeInContext call per lookup produces *different* LLVM types
    // for the same RIR type — breaking PHIs, selects, and other operations
    // that require exact type equality. Key by the rir::Type pointer, which
    // is arena-allocated and stable for the module's lifetime.
    static constexpr u32 kMaxCachedTypes = 256;
    struct TypeCacheEntry {
        const rir::Type* key;
        LLVMTypeRef value;
    };
    TypeCacheEntry type_cache[kMaxCachedTypes];
    range_int<0, kMaxCachedTypes + 1> type_cache_count;
    u32 regex_module_id;
    u32 regex_count;
    struct RegexGlobalEntry {
        Str pattern;
        LLVMValueRef db_global;
        bool capture = false;
    };
    MappedArray<RegexGlobalEntry> regex_globals;
    u32 regex_global_count;
    bool failed = false;

    [[nodiscard]] bool advance_call_state() {
        if (call_state.try_set((call_state + range_constant<1>()).value())) return true;
        failed = true;
        return false;
    }

    void init_types() {
        i1_ty = LLVMInt1TypeInContext(llvm_ctx);
        i8_ty = LLVMInt8TypeInContext(llvm_ctx);
        i16_ty = LLVMInt16TypeInContext(llvm_ctx);
        i32_ty = LLVMInt32TypeInContext(llvm_ctx);
        i64_ty = LLVMInt64TypeInContext(llvm_ctx);
        ptr_ty = LLVMPointerTypeInContext(llvm_ctx, 0);
        void_ty = LLVMVoidTypeInContext(llvm_ctx);

        // Str: {ptr, i64}; keep the native layout (16 bytes) explicit.
        LLVMTypeRef str_fields[] = {ptr_ty, i64_ty};
        str_ty = LLVMStructTypeInContext(llvm_ctx, str_fields, 2, 0);

        // Optional(Str): {i8, ptr, i64}
        LLVMTypeRef opt_str_fields[] = {i8_ty, ptr_ty, i64_ty};
        opt_str_ty = LLVMStructTypeInContext(llvm_ctx, opt_str_fields, 3, 0);

        // Optional(I32): {i8, i32}
        LLVMTypeRef opt_i32_fields[] = {i8_ty, i32_ty};
        opt_i32_ty = LLVMStructTypeInContext(llvm_ctx, opt_i32_fields, 2, 0);

        // HandlerResult is returned as i64 (8-byte packed struct)
        result_ty = i64_ty;

        // Handler fn: i64 (ptr %conn, ptr %ctx, ptr %req_data, i32 %req_len, ptr %arena)
        LLVMTypeRef length_ty = ws_body_mode ? i64_ty : i32_ty;
        LLVMTypeRef param_types[] = {ptr_ty, ptr_ty, ptr_ty, length_ty, ptr_ty, i8_ty, i8_ty};
        handler_fn_ty = LLVMFunctionType(result_ty, param_types, ws_body_mode ? 7 : 5, 0);
    }

    // ── Lazy Helper Declaration ────────────────────────────────────

    // void rut_helper_parse_prime(ptr, i32)
    LLVMValueRef get_parse_prime() {
        if (!fn_parse_prime) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 2, 0);
            fn_parse_prime = LLVMAddFunction(llvm_mod, "rut_helper_parse_prime", ft);
        }
        return fn_parse_prime;
    }

    // Emit the one-time parse-prime call for this handler invocation. The
    // builder must already be positioned in the handler's first executed
    // block so the call dominates every req_* helper call.
    void emit_parse_prime() {
        LLVMValueRef args[] = {param_req_data, param_req_len};
        LLVMBuildCall2(
            builder, LLVMGlobalGetValueType(get_parse_prime()), get_parse_prime(), args, 2, "");
    }

    // void rut_helper_parse_unprime()
    LLVMValueRef get_parse_unprime() {
        if (!fn_parse_unprime) {
            LLVMTypeRef ft = LLVMFunctionType(void_ty, nullptr, 0, 0);
            fn_parse_unprime = LLVMAddFunction(llvm_mod, "rut_helper_parse_unprime", ft);
        }
        return fn_parse_unprime;
    }

    // Clear the primed parse cache at a handler exit, so the primed parse
    // never outlives this invocation. No-op for handlers that don't read
    // the request (they never primed). Builder must be positioned just
    // before the terminal return.
    void emit_parse_unprime() {
        if (!cur_fn_needs_parse) return;
        LLVMBuildCall2(builder,
                       LLVMGlobalGetValueType(get_parse_unprime()),
                       get_parse_unprime(),
                       nullptr,
                       0,
                       "");
    }

    // void rut_helper_time_unlatch()
    LLVMValueRef get_time_unlatch() {
        if (!fn_time_unlatch) {
            LLVMTypeRef ft = LLVMFunctionType(void_ty, nullptr, 0, 0);
            fn_time_unlatch = LLVMAddFunction(llvm_mod, "rut_helper_time_unlatch", ft);
        }
        return fn_time_unlatch;
    }

    // Reset the per-invocation time latch at handler entry. parse_prime
    // already does this as a side effect, so this dedicated call is only
    // emitted for handlers that use time.nowMicros() WITHOUT reading the
    // request — otherwise their thread's latch would stay valid across
    // invocations and the clock would freeze at the first sampled value.
    void emit_time_unlatch() {
        LLVMBuildCall2(builder,
                       LLVMGlobalGetValueType(get_time_unlatch()),
                       get_time_unlatch(),
                       nullptr,
                       0,
                       "");
    }

    // void rut_helper_req_path(ptr, i32, ptr, ptr)
    LLVMValueRef get_req_path() {
        if (!fn_req_path) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 4, 0);
            fn_req_path = LLVMAddFunction(llvm_mod, "rut_helper_req_path", ft);
        }
        return fn_req_path;
    }

    // void rut_helper_req_path_only(ptr, i32, ptr, ptr)
    LLVMValueRef get_req_path_only() {
        if (!fn_req_path_only) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 4, 0);
            fn_req_path_only = LLVMAddFunction(llvm_mod, "rut_helper_req_path_only", ft);
        }
        return fn_req_path_only;
    }

    // void rut_helper_req_body(ptr, i32, ptr, ptr)
    LLVMValueRef get_req_body() {
        if (!fn_req_body) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 4, 0);
            fn_req_body = LLVMAddFunction(llvm_mod, "rut_helper_req_body", ft);
        }
        return fn_req_body;
    }

    // void rut_helper_req_http_version(ptr, i32, ptr, ptr)
    LLVMValueRef get_req_http_version() {
        if (!fn_req_http_version) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 4, 0);
            fn_req_http_version = LLVMAddFunction(llvm_mod, "rut_helper_req_http_version", ft);
        }
        return fn_req_http_version;
    }

    // u8 rut_helper_req_flag(ptr, i32, i8)
    LLVMValueRef get_req_flag() {
        if (!fn_req_flag) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, i8_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_req_flag = LLVMAddFunction(llvm_mod, "rut_helper_req_flag", ft);
        }
        return fn_req_flag;
    }

    // u8 rut_helper_req_method(ptr, i32)
    LLVMValueRef get_req_method() {
        if (!fn_req_method) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 2, 0);
            fn_req_method = LLVMAddFunction(llvm_mod, "rut_helper_req_method", ft);
        }
        return fn_req_method;
    }

    // void rut_helper_req_header(ptr, i32, ptr, i32, ptr, ptr, ptr)
    LLVMValueRef get_req_header() {
        if (!fn_req_header) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 7, 0);
            fn_req_header = LLVMAddFunction(llvm_mod, "rut_helper_req_header", ft);
        }
        return fn_req_header;
    }

    LLVMValueRef get_req_header_count() {
        if (!fn_req_header_count) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(i32_ty, params, 4, 0);
            fn_req_header_count = LLVMAddFunction(llvm_mod, "rut_helper_req_header_count", ft);
        }
        return fn_req_header_count;
    }

    [[nodiscard]] LLVMValueRef get_req_header_at() {
        if (!fn_req_header_at) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, i64_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 8, 0);
            fn_req_header_at = LLVMAddFunction(llvm_mod, "rut_helper_req_header_at", ft);
        }
        return fn_req_header_at;
    }

    // void rut_helper_req_unique_header(ptr, i32, ptr, i32, ptr, ptr, ptr)
    LLVMValueRef get_req_unique_header() {
        if (!fn_req_unique_header) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 7, 0);
            fn_req_unique_header = LLVMAddFunction(llvm_mod, "rut_helper_req_unique_header", ft);
        }
        return fn_req_unique_header;
    }

    // void rut_helper_req_set_path(ptr conn, ptr path, i32 len)
    LLVMValueRef fn_req_set_path = nullptr;
    LLVMValueRef fn_req_set_owned_path = nullptr;
    LLVMValueRef get_req_set_path(bool owned = false) {
        auto& helper = owned ? fn_req_set_owned_path : fn_req_set_path;
        if (!helper) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 3, 0);
            helper = LLVMAddFunction(
                llvm_mod, owned ? "rut_helper_req_set_owned_path" : "rut_helper_req_set_path", ft);
        }
        return helper;
    }

    // void rut_helper_req_set_body(ptr conn, ptr body, i32 len)
    LLVMValueRef fn_req_set_body = nullptr;
    LLVMValueRef fn_req_set_owned_body = nullptr;
    LLVMValueRef get_req_set_body(bool owned = false) {
        auto& helper = owned ? fn_req_set_owned_body : fn_req_set_body;
        if (!helper) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 3, 0);
            helper = LLVMAddFunction(
                llvm_mod, owned ? "rut_helper_req_set_owned_body" : "rut_helper_req_set_body", ft);
        }
        return helper;
    }

    LLVMValueRef fn_req_set_hash = nullptr;
    LLVMValueRef get_req_set_hash() {
        if (!fn_req_set_hash) {
            LLVMTypeRef params[] = {
                ptr_ty, ptr_ty, i64_ty, ptr_ty, i64_ty, i32_ty, i32_ty, ptr_ty, i32_ty};
            fn_req_set_hash = LLVMAddFunction(
                llvm_mod, "rut_helper_req_set_hash", LLVMFunctionType(void_ty, params, 9, 0));
        }
        return fn_req_set_hash;
    }

    // void rut_helper_req_set_load_balance(ptr conn, i32 id)
    LLVMValueRef fn_req_set_load_balance = nullptr;
    LLVMValueRef get_req_set_load_balance() {
        if (!fn_req_set_load_balance) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(i32_ty, params, 2, 0);
            fn_req_set_load_balance =
                LLVMAddFunction(llvm_mod, "rut_helper_req_set_load_balance", ft);
        }
        return fn_req_set_load_balance;
    }
    // void rut_helper_req_set_target_transform(ptr conn, i32 id)
    LLVMValueRef fn_req_set_target_transform = nullptr;
    LLVMValueRef get_req_set_target_transform() {
        if (!fn_req_set_target_transform) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 2, 0);
            fn_req_set_target_transform =
                LLVMAddFunction(llvm_mod, "rut_helper_req_set_target_transform", ft);
        }
        return fn_req_set_target_transform;
    }

    // void rut_helper_req_set_header(ptr conn, ptr name, i32 nlen, ptr val, i32 vlen)
    LLVMValueRef fn_req_set_header = nullptr;
    LLVMValueRef get_req_set_header() {
        if (!fn_req_set_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_req_set_header = LLVMAddFunction(llvm_mod, "rut_helper_req_set_header", ft);
        }
        return fn_req_set_header;
    }

    LLVMValueRef fn_req_set_owned_header = nullptr;
    LLVMValueRef get_req_set_owned_header() {
        if (!fn_req_set_owned_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 6, 0);
            fn_req_set_owned_header =
                LLVMAddFunction(llvm_mod, "rut_helper_req_set_owned_header", ft);
        }
        return fn_req_set_owned_header;
    }

    LLVMValueRef fn_req_add_owned_header = nullptr;
    LLVMValueRef get_req_add_owned_header() {
        if (!fn_req_add_owned_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 6, 0);
            fn_req_add_owned_header =
                LLVMAddFunction(llvm_mod, "rut_helper_req_add_owned_header", ft);
        }
        return fn_req_add_owned_header;
    }

    // void rut_helper_req_add_header(ptr conn, ptr name, i32 nlen, ptr val, i32 vlen)
    LLVMValueRef fn_req_add_header = nullptr;
    LLVMValueRef get_req_add_header() {
        if (!fn_req_add_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_req_add_header = LLVMAddFunction(llvm_mod, "rut_helper_req_add_header", ft);
        }
        return fn_req_add_header;
    }

    LLVMValueRef fn_req_remove_header = nullptr;
    LLVMValueRef get_req_remove_header() {
        if (!fn_req_remove_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 3, 0);
            fn_req_remove_header = LLVMAddFunction(llvm_mod, "rut_helper_req_remove_header", ft);
        }
        return fn_req_remove_header;
    }

    LLVMValueRef fn_resp_set_header = nullptr;
    LLVMValueRef fn_resp_add_header = nullptr;
    LLVMValueRef fn_resp_remove_header = nullptr;
    LLVMValueRef fn_resp_commit_headers = nullptr;
    LLVMValueRef fn_resp_header = nullptr;
    LLVMValueRef get_resp_set_header() {
        if (!fn_resp_set_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            fn_resp_set_header = LLVMAddFunction(
                llvm_mod, "rut_helper_resp_set_header", LLVMFunctionType(void_ty, params, 5, 0));
        }
        return fn_resp_set_header;
    }
    LLVMValueRef fn_resp_set_optional_header = nullptr;
    LLVMValueRef get_resp_set_optional_header() {
        if (!fn_resp_set_optional_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty, i8_ty};
            fn_resp_set_optional_header = LLVMAddFunction(llvm_mod,
                                                          "rut_helper_resp_set_optional_header",
                                                          LLVMFunctionType(void_ty, params, 6, 0));
        }
        return fn_resp_set_optional_header;
    }
    LLVMValueRef get_resp_add_header() {
        if (!fn_resp_add_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, i64_ty};
            fn_resp_add_header = LLVMAddFunction(
                llvm_mod, "rut_helper_resp_add_header", LLVMFunctionType(void_ty, params, 5, 0));
        }
        return fn_resp_add_header;
    }
    LLVMValueRef get_resp_remove_header() {
        if (!fn_resp_remove_header) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty};
            fn_resp_remove_header = LLVMAddFunction(
                llvm_mod, "rut_helper_resp_remove_header", LLVMFunctionType(void_ty, params, 3, 0));
        }
        return fn_resp_remove_header;
    }
    LLVMValueRef get_resp_commit_headers() {
        if (!fn_resp_commit_headers) {
            LLVMTypeRef params[] = {ptr_ty};
            fn_resp_commit_headers = LLVMAddFunction(llvm_mod,
                                                     "rut_helper_resp_commit_headers",
                                                     LLVMFunctionType(void_ty, params, 1, 0));
        }
        return fn_resp_commit_headers;
    }
    LLVMValueRef get_resp_header() {
        if (!fn_resp_header) {
            LLVMTypeRef params[] = {
                ptr_ty, ptr_ty, i32_ty, i8_ty, ptr_ty, i64_ty, ptr_ty, ptr_ty, ptr_ty};
            fn_resp_header = LLVMAddFunction(
                llvm_mod, "rut_helper_resp_header", LLVMFunctionType(void_ty, params, 9, 0));
        }
        return fn_resp_header;
    }

    // void rut_helper_req_cookie(ptr, i32, ptr, i32, ptr, ptr, ptr)
    LLVMValueRef get_req_cookie() {
        if (!fn_req_cookie) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 7, 0);
            fn_req_cookie = LLVMAddFunction(llvm_mod, "rut_helper_req_cookie", ft);
        }
        return fn_req_cookie;
    }

    LLVMValueRef get_req_unique_cookie() {
        if (!fn_req_unique_cookie) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            fn_req_unique_cookie = LLVMAddFunction(
                llvm_mod, "rut_helper_req_unique_cookie", LLVMFunctionType(void_ty, params, 7, 0));
        }
        return fn_req_unique_cookie;
    }

    // void rut_helper_req_query(ptr, i32, ptr, i32, ptr, ptr, ptr)
    LLVMValueRef get_req_query() {
        if (!fn_req_query) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 7, 0);
            fn_req_query = LLVMAddFunction(llvm_mod, "rut_helper_req_query", ft);
        }
        return fn_req_query;
    }

    // i32 rut_helper_req_query_count(ptr, i32, ptr, i32)
    [[nodiscard]] LLVMValueRef get_req_query_count() {
        if (!fn_req_query_count) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(i32_ty, params, 4, 0);
            fn_req_query_count = LLVMAddFunction(llvm_mod, "rut_helper_req_query_count", ft);
        }
        return fn_req_query_count;
    }

    // void rut_helper_req_query_at(ptr, i32, ptr, i32, i64, ptr, ptr, ptr)
    [[nodiscard]] LLVMValueRef get_req_query_at() {
        if (!fn_req_query_at) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, i32_ty, i64_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 8, 0);
            fn_req_query_at = LLVMAddFunction(llvm_mod, "rut_helper_req_query_at", ft);
        }
        return fn_req_query_at;
    }

    // void rut_helper_req_query_string(ptr, i32, ptr, ptr, ptr)
    LLVMValueRef get_req_query_string() {
        if (!fn_req_query_string) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty, ptr_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_req_query_string = LLVMAddFunction(llvm_mod, "rut_helper_req_query_string", ft);
        }
        return fn_req_query_string;
    }

    // void rut_helper_req_param(ptr, ptr, i32, ptr, ptr)
    LLVMValueRef get_req_param() {
        if (!fn_req_param) {
            LLVMTypeRef params[] = {ptr_ty, ptr_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_req_param = LLVMAddFunction(llvm_mod, "rut_helper_req_param", ft);
        }
        return fn_req_param;
    }

    // u32 rut_helper_req_remote_addr(ptr)
    LLVMValueRef get_req_remote_addr() {
        if (!fn_req_remote_addr) {
            LLVMTypeRef params[] = {ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(i32_ty, params, 1, 0);
            fn_req_remote_addr = LLVMAddFunction(llvm_mod, "rut_helper_req_remote_addr", ft);
        }
        return fn_req_remote_addr;
    }

    // void rut_helper_cache_get_bound(i32, i64 identity, i32, ptr, ptr)
    LLVMValueRef get_cache_get() {
        if (!fn_cache_get) {
            LLVMTypeRef params[] = {i32_ty, i64_ty, i32_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_cache_get = LLVMAddFunction(llvm_mod, "rut_helper_cache_get_bound", ft);
        }
        return fn_cache_get;
    }

    // void rut_helper_cache_set_bound(i32, i64 identity, i32, i64)
    LLVMValueRef get_cache_set() {
        if (!fn_cache_set) {
            LLVMTypeRef params[] = {i32_ty, i64_ty, i32_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 4, 0);
            fn_cache_set = LLVMAddFunction(llvm_mod, "rut_helper_cache_set_bound", ft);
        }
        return fn_cache_set;
    }

    [[nodiscard]] LLVMValueRef get_hash_get_int() {
        if (!fn_hash_get_int) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_hash_get_int = LLVMAddFunction(llvm_mod, "rut_helper_hash_get_int_bound", ft);
        }
        return fn_hash_get_int;
    }

    [[nodiscard]] LLVMValueRef get_hash_set_int() {
        if (!fn_hash_set_int) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_hash_set_int = LLVMAddFunction(llvm_mod, "rut_helper_hash_set_int_bound", ft);
        }
        return fn_hash_set_int;
    }

    [[nodiscard]] LLVMValueRef get_hash_del_int() {
        if (!fn_hash_del_int) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_hash_del_int = LLVMAddFunction(llvm_mod, "rut_helper_hash_del_int_bound", ft);
        }
        return fn_hash_del_int;
    }

    [[nodiscard]] LLVMValueRef get_hash_get_str() {
        if (!fn_hash_get_str) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 6, 0);
            fn_hash_get_str = LLVMAddFunction(llvm_mod, "rut_helper_hash_get_str_bound", ft);
        }
        return fn_hash_get_str;
    }

    [[nodiscard]] LLVMValueRef get_hash_set_str() {
        if (!fn_hash_set_str) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, ptr_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 5, 0);
            fn_hash_set_str = LLVMAddFunction(llvm_mod, "rut_helper_hash_set_str_bound", ft);
        }
        return fn_hash_set_str;
    }

    [[nodiscard]] LLVMValueRef get_hash_del_str() {
        if (!fn_hash_del_str) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_hash_del_str = LLVMAddFunction(llvm_mod, "rut_helper_hash_del_str_bound", ft);
        }
        return fn_hash_del_str;
    }

    [[nodiscard]] LLVMValueRef get_hash_count() {
        if (!fn_hash_count) {
            LLVMTypeRef params[] = {i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i64_ty, params, 2, 0);
            fn_hash_count = LLVMAddFunction(llvm_mod, "rut_helper_hash_count_bound", ft);
        }
        return fn_hash_count;
    }

    [[nodiscard]] LLVMValueRef get_gauge_get() {
        if (!fn_gauge_get) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 5, 0);
            fn_gauge_get = LLVMAddFunction(llvm_mod, "rut_helper_gauge_get_bound", ft);
        }
        return fn_gauge_get;
    }

    [[nodiscard]] LLVMValueRef get_gauge_acquire() {
        if (!fn_gauge_acquire) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 5, 0);
            fn_gauge_acquire = LLVMAddFunction(llvm_mod, "rut_helper_gauge_acquire_bound", ft);
        }
        return fn_gauge_acquire;
    }

    [[nodiscard]] LLVMValueRef get_gauge_capacity() {
        if (!fn_gauge_capacity) {
            LLVMTypeRef params[] = {i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i64_ty, params, 2, 0);
            fn_gauge_capacity = LLVMAddFunction(llvm_mod, "rut_helper_gauge_capacity_bound", ft);
        }
        return fn_gauge_capacity;
    }

    [[nodiscard]] LLVMValueRef get_set_contains_ip() {
        if (!fn_set_contains_ip) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_set_contains_ip = LLVMAddFunction(llvm_mod, "rut_helper_set_contains_ip_bound", ft);
        }
        return fn_set_contains_ip;
    }

    [[nodiscard]] LLVMValueRef get_set_add_ip() {
        if (!fn_set_add_ip) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_set_add_ip = LLVMAddFunction(llvm_mod, "rut_helper_set_add_ip_bound", ft);
        }
        return fn_set_add_ip;
    }

    [[nodiscard]] LLVMValueRef get_set_remove_ip() {
        if (!fn_set_remove_ip) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_set_remove_ip = LLVMAddFunction(llvm_mod, "rut_helper_set_remove_ip_bound", ft);
        }
        return fn_set_remove_ip;
    }

    [[nodiscard]] LLVMValueRef get_set_add_cidr() {
        if (!fn_set_add_cidr) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_set_add_cidr = LLVMAddFunction(llvm_mod, "rut_helper_set_add_cidr_bound", ft);
        }
        return fn_set_add_cidr;
    }

    [[nodiscard]] LLVMValueRef get_set_remove_cidr() {
        if (!fn_set_remove_cidr) {
            LLVMTypeRef params[] = {i64_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_set_remove_cidr = LLVMAddFunction(llvm_mod, "rut_helper_set_remove_cidr_bound", ft);
        }
        return fn_set_remove_cidr;
    }

    [[nodiscard]] LLVMValueRef get_set_count() {
        if (!fn_set_count) {
            LLVMTypeRef params[] = {i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i64_ty, params, 2, 0);
            fn_set_count = LLVMAddFunction(llvm_mod, "rut_helper_set_count_bound", ft);
        }
        return fn_set_count;
    }

    LLVMValueRef get_cache_notify() {
        if (!fn_cache_notify) {
            LLVMTypeRef params[] = {i64_ty, i32_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_cache_notify = LLVMAddFunction(llvm_mod, "rut_helper_notify_cache_set_to_shard", ft);
        }
        return fn_cache_notify;
    }

    // i64 rut_helper_time_now_micros()
    LLVMValueRef get_time_now_micros() {
        if (!fn_time_now_micros) {
            LLVMTypeRef ft = LLVMFunctionType(i64_ty, nullptr, 0, 0);
            fn_time_now_micros = LLVMAddFunction(llvm_mod, "rut_helper_time_now_micros", ft);
        }
        return fn_time_now_micros;
    }

    // u64 rut_helper_req_content_length(ptr, i32)
    LLVMValueRef get_req_content_length() {
        if (!fn_req_content_length) {
            LLVMTypeRef params[] = {ptr_ty, i32_ty};
            LLVMTypeRef ft = LLVMFunctionType(i64_ty, params, 2, 0);
            fn_req_content_length = LLVMAddFunction(llvm_mod, "rut_helper_req_content_length", ft);
        }
        return fn_req_content_length;
    }

    // u32 rut_crypto_equal_bounded_v1(ptr, i32, ptr, i32)
    LLVMValueRef get_str_constant_time_equal() {
        if (!fn_str_constant_time_equal) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_str_constant_time_equal =
                LLVMAddFunction(llvm_mod, "rut_helper_str_constant_time_equal", ft);
        }
        return fn_str_constant_time_equal;
    }
    LLVMValueRef fn_http_origin_list_allows = nullptr;
    LLVMValueRef get_http_origin_list_allows() {
        if (!fn_http_origin_list_allows) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty, i8_ty};
            fn_http_origin_list_allows = LLVMAddFunction(llvm_mod,
                                                         "rut_helper_http_origin_list_allows",
                                                         LLVMFunctionType(i8_ty, params, 5, 0));
        }
        return fn_http_origin_list_allows;
    }
    LLVMValueRef get_http_token_list_allows() {
        if (!fn_http_token_list_allows) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty, i8_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 5, 0);
            fn_http_token_list_allows =
                LLVMAddFunction(llvm_mod, "rut_helper_http_token_list_allows", ft);
        }
        return fn_http_token_list_allows;
    }
    LLVMValueRef get_bearer_matches() {
        if (!fn_bearer_matches) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_bearer_matches = LLVMAddFunction(llvm_mod, "rut_helper_bearer_matches", ft);
        }
        return fn_bearer_matches;
    }
    LLVMValueRef get_hmac_sha256_matches() {
        if (!fn_hmac_sha256_matches) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 8, 0);
            fn_hmac_sha256_matches =
                LLVMAddFunction(llvm_mod, "rut_helper_hmac_sha256_matches", ft);
        }
        return fn_hmac_sha256_matches;
    }
    LLVMValueRef get_standard_webhook_valid() {
        if (!fn_standard_webhook_valid) {
            LLVMTypeRef params[] = {
                ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 10, 0);
            fn_standard_webhook_valid =
                LLVMAddFunction(llvm_mod, "rut_helper_standard_webhook_valid", ft);
        }
        return fn_standard_webhook_valid;
    }
    LLVMValueRef get_signed_request_valid() {
        if (!fn_signed_request_valid) {
            LLVMTypeRef params[] = {i8_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty,
                                    ptr_ty,
                                    i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 15, 0);
            fn_signed_request_valid =
                LLVMAddFunction(llvm_mod, "rut_helper_signed_request_valid", ft);
        }
        return fn_signed_request_valid;
    }
    LLVMValueRef get_jwt_claims_valid_with_lifetime() {
        if (!fn_jwt_claims_valid_with_lifetime) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, i64_ty, i64_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 8, 0);
            fn_jwt_claims_valid_with_lifetime =
                LLVMAddFunction(llvm_mod, "rut_helper_jwt_claims_valid_with_lifetime", ft);
        }
        return fn_jwt_claims_valid_with_lifetime;
    }
    LLVMValueRef get_basic_matches() {
        if (!fn_basic_matches) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_basic_matches = LLVMAddFunction(llvm_mod, "rut_helper_basic_matches", ft);
        }
        return fn_basic_matches;
    }

    // u8 rut_helper_str_has_prefix(ptr, i32, ptr, i32)
    LLVMValueRef get_str_has_prefix() {
        if (!fn_str_has_prefix) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_str_has_prefix = LLVMAddFunction(llvm_mod, "rut_helper_str_has_prefix", ft);
        }
        return fn_str_has_prefix;
    }

    // u8 rut_helper_str_eq(ptr, i32, ptr, i32)
    LLVMValueRef get_str_eq() {
        if (!fn_str_eq) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 4, 0);
            fn_str_eq = LLVMAddFunction(llvm_mod, "rut_helper_str_eq", ft);
        }
        return fn_str_eq;
    }

    // i32 rut_helper_str_cmp(ptr, i32, ptr, i32)
    LLVMValueRef get_str_cmp() {
        if (!fn_str_cmp) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(i32_ty, params, 4, 0);
            fn_str_cmp = LLVMAddFunction(llvm_mod, "rut_helper_str_cmp", ft);
        }
        return fn_str_cmp;
    }

    // u8 regex helper(ptr, i32, ptr); message mode retains scan failures.
    LLVMValueRef get_str_regex_match() {
        if (!fn_str_regex_match) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(i8_ty, params, 3, 0);
            fn_str_regex_match = LLVMAddFunction(
                llvm_mod,
                ws_body_mode ? "rut_helper_str_regex_result" : "rut_helper_str_regex_match",
                ft);
        }
        return fn_str_regex_match;
    }

    // void rut_helper_str_trim_prefix(ptr, i32, ptr, i32, ptr, ptr)
    LLVMValueRef get_str_trim_prefix() {
        if (!fn_str_trim_prefix) {
            LLVMTypeRef params[] = {ptr_ty, i64_ty, ptr_ty, i64_ty, ptr_ty, ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(void_ty, params, 6, 0);
            fn_str_trim_prefix = LLVMAddFunction(llvm_mod, "rut_helper_str_trim_prefix", ft);
        }
        return fn_str_trim_prefix;
    }

    // ── RIR Type Queries ─────────────────────────────────────────────

    // Check if an RIR value has unsigned integer semantics.
    // Used to select signed vs unsigned LLVM comparison predicates.
    bool is_unsigned_operand(rir::ValueId id) const {
        if (!cur_fn || id.id >= cur_fn->value_cap) return false;
        const rir::Type* ty = cur_fn->values[id.id].type;
        if (!ty) return false;
        switch (ty->kind) {
            case rir::TypeKind::U8:
            case rir::TypeKind::U16:
            case rir::TypeKind::U32:
            case rir::TypeKind::U64:
            case rir::TypeKind::ByteSize:
            case rir::TypeKind::Duration:
            case rir::TypeKind::Time:
            case rir::TypeKind::StatusCode:
            case rir::TypeKind::IP:
                return true;
            default:
                return false;
        }
    }

    // ── String Globals ──────────────────────────────────────────────
    // Create a global constant from a Str (which is NOT null-terminated).
    // Returns a pointer to the first character. Uses LLVMConstStringInContext
    // with explicit length instead of LLVMBuildGlobalStringPtr (which uses strlen).
    LLVMValueRef make_global_str(Str s, const char* name) {
        // Create constant with null terminator appended (for C compatibility)
        range_int<0, __int128_t{UINT32_MAX} + 1> physical_length;
        if (!physical_length.try_set(s.len.value()) || (s.len.value() != 0 && !s.ptr))
            RUT_TRAP("JIT constant string has an invalid physical span");
        LLVMValueRef str_const = LLVMConstStringInContext(
            llvm_ctx, s.ptr, physical_length.to<u32>(), /*DontNullTerminate=*/0);
        LLVMValueRef global = LLVMAddGlobal(llvm_mod, LLVMTypeOf(str_const), name);
        LLVMSetInitializer(global, str_const);
        LLVMSetGlobalConstant(global, 1);
        LLVMSetLinkage(global, LLVMPrivateLinkage);
        LLVMSetUnnamedAddress(global, LLVMGlobalUnnamedAddr);
        // GEP to get ptr to first char
        LLVMValueRef zero = LLVMConstInt(i32_ty, 0, 0);
        LLVMValueRef indices[] = {zero, zero};
        return LLVMBuildInBoundsGEP2(builder, LLVMTypeOf(str_const), global, indices, 2, name);
    }

    LLVMValueRef make_regex_db_load(Str pattern, bool capture = false) {
        range_int<0, __int128_t{UINT32_MAX} + 1> pattern_length;
        if (!pattern.ptr || !pattern_length.try_set(pattern.len.value()) ||
            (capture && (pattern_length == 0 || pattern_length > 1024))) {
            failed = true;
            return LLVMGetUndef(ptr_ty);
        }
        for (u32 i = 0; i < regex_global_count; i++) {
            const Str cached = regex_globals[i].pattern;
            if (regex_globals[i].capture == capture && cached.len.value() == pattern_length &&
                (pattern_length == 0 ||
                 memcmp(cached.ptr, pattern.ptr, pattern_length.to_u64()) == 0)) {
                return LLVMBuildLoad2(builder, ptr_ty, regex_globals[i].db_global, "regex.db");
            }
        }

        range_int<0, UINT32_MAX> symbol_slot;
        if (!symbol_slot.try_set(regex_count)) {
            failed = true;
            return LLVMGetUndef(ptr_ty);
        }
        const auto id = symbol_slot.to<decltype(regex_count)>();
        regex_count = (symbol_slot + range_constant<1>()).to<decltype(regex_count)>();
        char pattern_name[96];
        char db_name[96];
        snprintf(pattern_name,
                 sizeof(pattern_name),
                 capture ? "__rut_capture_pattern_%u_%u" : "__rut_regex_pattern_%u_%u",
                 regex_module_id,
                 id);
        snprintf(db_name,
                 sizeof(db_name),
                 capture ? "__rut_regex_db_capture_%u_%u" : "__rut_regex_db_%u_%u",
                 regex_module_id,
                 id);

        LLVMValueRef str_const = LLVMConstStringInContext(
            llvm_ctx, pattern.ptr, pattern_length.to<u32>(), /*DontNullTerminate=*/0);
        LLVMValueRef pattern_global = LLVMAddGlobal(llvm_mod, LLVMTypeOf(str_const), pattern_name);
        LLVMSetInitializer(pattern_global, str_const);
        LLVMSetGlobalConstant(pattern_global, 1);
        LLVMSetLinkage(pattern_global, LLVMPrivateLinkage);
        LLVMSetUnnamedAddress(pattern_global, LLVMGlobalUnnamedAddr);

        LLVMValueRef db_global = LLVMAddGlobal(llvm_mod, ptr_ty, db_name);
        LLVMSetLinkage(db_global, LLVMExternalLinkage);
        const auto kCapacity = range_int{regex_globals.size()};
        const i64 kNextCapacity = kCapacity.value() ? kCapacity.scaled_by<2>().value() : 32;
        // The table is a deduplication cache. An uncached global remains valid
        // when there is no space to remember it.
        if (range_int{regex_global_count}.value() < kCapacity.value() ||
            regex_globals.reserve_trivial(kNextCapacity)) {
            range_int<0, UINT32_MAX> index;
            if (index.try_set(regex_global_count)) {
                const auto next_count =
                    (index + range_constant<1>()).to<decltype(regex_global_count)>();
                regex_globals.construct_to(next_count);
                regex_globals[index.to<decltype(regex_globals.size())>()] = {
                    pattern, db_global, capture};
                regex_global_count = next_count;
            }
        }
        return LLVMBuildLoad2(builder, ptr_ty, db_global, "regex.db");
    }

    // ── Value / Block access ───────────────────────────────────────

    [[nodiscard]] IntRepr value_int_repr(rir::ValueId id) const {
        if (int_reprs && cur_fn && id.id < cur_fn->value_count && cur_fn->values[id.id].type &&
            cur_fn->values[id.id].type->kind == rir::TypeKind::Int) {
            return int_reprs[id.id];
        }
        return IntRepr::I128;
    }

    [[nodiscard]] LLVMTypeRef map_value_type(rir::ValueId id) {
        if (cur_fn && id.id < cur_fn->value_count && cur_fn->values[id.id].type) {
            if (cur_fn->values[id.id].type->kind == rir::TypeKind::Int &&
                value_int_repr(id) == IntRepr::I64) {
                return i64_ty;
            }
            return map_type(cur_fn->values[id.id].type);
        }
        return ptr_ty;
    }

    void set_value(rir::ValueId id, LLVMValueRef val) {
        if (val && cur_fn && id.id < cur_fn->value_count && cur_fn->values[id.id].type &&
            cur_fn->values[id.id].type->kind == rir::TypeKind::Int &&
            value_int_repr(id) == IntRepr::I64 &&
            LLVMGetTypeKind(LLVMTypeOf(val)) == LLVMIntegerTypeKind &&
            LLVMGetIntTypeWidth(LLVMTypeOf(val)) > 64) {
            val = LLVMBuildTrunc(builder, val, i64_ty, "int.narrow.def");
        }
        if (id.id < value_map_cap) value_map[id.id] = val;
        if (call_frame && cur_fn && id.id < cur_fn->value_count && call_frame_fields[id.id] != 0) {
            auto ptr = LLVMBuildStructGEP2(
                builder, call_frame_type, call_frame, call_frame_fields[id.id], "call.value.ptr");
            LLVMBuildStore(builder, val, ptr);
        }
    }

    [[nodiscard]] LLVMValueRef get_value_raw(rir::ValueId id) {
        if (call_frame && cur_fn && id.id < cur_fn->value_count && call_frame_fields[id.id] != 0) {
            auto ptr = LLVMBuildStructGEP2(
                builder, call_frame_type, call_frame, call_frame_fields[id.id], "call.value.ptr");
            return LLVMBuildLoad2(builder, map_value_type(id), ptr, "call.value");
        }
        if (id.id < value_map_cap) return value_map[id.id];
        return nullptr;
    }

    [[nodiscard]] LLVMValueRef get_int_value(rir::ValueId id, IntRepr target) {
        LLVMValueRef val = get_value_raw(id);
        if (!val) return nullptr;
        const IntRepr actual = value_int_repr(id);
        if (actual == target) return val;
        if (target == IntRepr::I128) {
            return LLVMBuildSExt(builder, val, LLVMInt128TypeInContext(llvm_ctx), "int.widen");
        }
        return LLVMBuildTrunc(builder, val, i64_ty, "int.narrow");
    }

    [[nodiscard]] LLVMValueRef get_value(rir::ValueId id) {
        LLVMValueRef val = get_value_raw(id);
        if (val && cur_fn && id.id < cur_fn->value_count && cur_fn->values[id.id].type &&
            cur_fn->values[id.id].type->kind == rir::TypeKind::Int &&
            value_int_repr(id) == IntRepr::I64) {
            return LLVMBuildSExt(builder, val, LLVMInt128TypeInContext(llvm_ctx), "int.widen");
        }
        return val;
    }

    void set_arithmetic_error(rir::ValueId id, LLVMValueRef error) {
        if (id.id < value_map_cap) arithmetic_error_map[id.id] = error;
    }

    [[nodiscard]] LLVMValueRef get_arithmetic_error(rir::ValueId id) {
        if (id.id < value_map_cap) return arithmetic_error_map[id.id];
        return nullptr;
    }

    LLVMBasicBlockRef get_block(rir::BlockId id) {
        if (id.id < block_map_cap) return block_map[id.id];
        return nullptr;
    }
    void call_edge_values(rir::BlockId target) {
        if (!call_frame) return;
        const auto& block = cur_fn->blocks[target.id];
        for (u32 i = 0; i < block.inst_count; ++i) {
            const auto& inst = block.insts[i];
            if (inst.op != rir::Opcode::Phi) continue;
            for (u32 incoming = 0; incoming < 2; ++incoming) {
                if (inst.imm.block_targets[incoming].id != current_block) continue;
                const bool kIsIntPhi =
                    cur_fn->values[inst.result.id].type &&
                    cur_fn->values[inst.result.id].type->kind == rir::TypeKind::Int;
                auto value =
                    kIsIntPhi ? get_int_value(inst.operands[incoming], value_int_repr(inst.result))
                              : get_value(inst.operands[incoming]);
                if (call_frame_fields[inst.result.id])
                    set_value(inst.result, value);
                else
                    call_phi_incoming
                        [(range_int{inst.result.id}.scaled_by<2>() + range_int{incoming}).index()] =
                            value;
            }
        }
    }

    // ── HandlerResult construction ─────────────────────────────────
    // Build an i64 from packed fields: {action:8, status:16, upstream:16, next_state:16,
    // yield_kind:8} Layout (little-endian byte offsets): [0]=action [1-2]=status [3-4]=upstream
    // [5-6]=next_state [7]=yield_kind

    LLVMValueRef make_result_status(u16 code) {
        // Pack: action=ReturnStatus, status_code=code, rest=0
        u64 packed = 0;
        packed |= std::to_underlying(HandlerAction::ReturnStatus);  // action
        packed |= range_int{code}.to_u64() << 8u;                   // status_code
        return LLVMConstInt(i64_ty, packed, 0);
    }

    void fail_on_arithmetic_error(LLVMValueRef error) {
        auto function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(builder));
        auto failed_block = LLVMAppendBasicBlockInContext(llvm_ctx, function, "arith.failed");
        auto success = LLVMAppendBasicBlockInContext(llvm_ctx, function, "arith.ok");
        LLVMBuildCondBr(builder, error, failed_block, success);
        LLVMPositionBuilderAtEnd(builder, failed_block);
        emit_parse_unprime();
        LLVMBuildRet(
            builder,
            make_result_status(ws_body_mode ? std::to_underlying(WsFrameAction::Close) : 500));
        LLVMPositionBuilderAtEnd(builder, success);
    }

    LLVMValueRef make_result_forward(u16 upstream) {
        u64 packed = 0;
        packed |= std::to_underlying(HandlerAction::Forward);  // action
        packed |= range_int{upstream}.to_u64() << 24u;         // upstream_id
        return LLVMConstInt(i64_ty, packed, 0);
    }

    [[nodiscard]] static u8 yield_kind_u8(YieldKind kind) {
        static_assert(sizeof(kind) == sizeof(u8));
        u8 code = 0;
        __builtin_memcpy(&code, &kind, sizeof(code));
        return code;
    }

    // Build packed HandlerResult for a Yield. Payload spans bytes 1-4
    // (status_code + upstream_id), giving 32 bits for kinds like Timer
    // where ms can exceed u16. See HandlerResult::make_yield_payload.
    LLVMValueRef make_result_yield(u16 next_state, u8 yield_kind, u32 payload) {
        u64 packed = 0;
        packed |= std::to_underlying(HandlerAction::Yield);  // action
        packed |= range_int{payload}.to_u64() << 8u;         // status + upstream slots
        packed |= range_int{next_state}.to_u64() << 40u;     // next_state
        packed |= range_int{yield_kind}.to_u64() << 56u;     // yield_kind
        return LLVMConstInt(i64_ty, packed, 0);
    }

    // ── Type mapping ───────────────────────────────────────────────

    LLVMTypeRef cache_type(const rir::Type* ty, LLVMTypeRef t) {
        if (type_cache_count < kMaxCachedTypes) {
            type_cache[(type_cache_count++).index()] = {ty, t};
        }
        return t;
    }

    LLVMTypeRef map_type(const rir::Type* ty) {
        if (!ty) return void_ty;
        for (i64 i = 0; i < type_cache_count.value(); i++) {
            if (type_cache[i].key == ty) return type_cache[i].value;
        }
        switch (ty->kind) {
            case rir::TypeKind::Void:
                return void_ty;
            case rir::TypeKind::Bool:
                return i1_ty;
            case rir::TypeKind::Int:
            case rir::TypeKind::I8:
            case rir::TypeKind::I16:
            case rir::TypeKind::U8:
            case rir::TypeKind::U16:
                return LLVMIntTypeInContext(llvm_ctx, integer_bits(ty->kind));
            case rir::TypeKind::I32:
                return i32_ty;
            case rir::TypeKind::I64:
                return i64_ty;
            case rir::TypeKind::U32:
                return i32_ty;
            case rir::TypeKind::U64:
                return i64_ty;
            case rir::TypeKind::F64:
                return LLVMDoubleTypeInContext(llvm_ctx);
            case rir::TypeKind::Str:
                return str_ty;
            case rir::TypeKind::ByteSize:
            case rir::TypeKind::Duration:
            case rir::TypeKind::Time:
                return i64_ty;
            case rir::TypeKind::IP:
            case rir::TypeKind::StatusCode:
                return i32_ty;
            case rir::TypeKind::Method:
                return i8_ty;
            case rir::TypeKind::Optional:
                if (ty->inner && ty->inner->kind == rir::TypeKind::I32) return opt_i32_ty;
                if (ty->inner && ty->inner->kind == rir::TypeKind::Str) return opt_str_ty;
                {
                    LLVMTypeRef payload = map_type(ty->inner);
                    LLVMTypeRef fields[] = {i8_ty, payload};
                    return cache_type(ty, LLVMStructTypeInContext(llvm_ctx, fields, 2, 0));
                }
            case rir::TypeKind::Struct:
                if (ty->struct_def) {
                    auto* sd = ty->struct_def;
                    // Stack buffer capped at 16 to avoid heap/arena plumbing in
                    // the type mapper. MirStruct::kMaxFields is 8 upstream, so
                    // 16 is 2x headroom; if frontend capacity ever grows, raise
                    // this in lockstep. Trap instead of silently truncating.
                    static constexpr u32 kMaxStructFields = 16;
                    if (sd->field_count > kMaxStructFields)
                        RUT_TRAP("JIT struct field count exceeds %u", kMaxStructFields);
                    LLVMTypeRef fields[kMaxStructFields]{};
                    for (u32 i = 0; i < sd->field_count; i++) {
                        fields[i] = map_type(sd->fields()[i].type);
                    }
                    return cache_type(
                        ty, LLVMStructTypeInContext(llvm_ctx, fields, sd->field_count, 0));
                }
                return ptr_ty;
            default:
                return ptr_ty;
        }
    }

    LLVMValueRef build_select_value(LLVMValueRef cond, LLVMValueRef then_v, LLVMValueRef else_v) {
        LLVMTypeRef ty = LLVMTypeOf(then_v);
        if (LLVMGetTypeKind(ty) != LLVMStructTypeKind) {
            return LLVMBuildSelect(builder, cond, then_v, else_v, "sel");
        }

        LLVMValueRef out = LLVMGetUndef(ty);
        const u32 field_count = LLVMCountStructElementTypes(ty);
        for (u32 i = 0; i < field_count; i++) {
            LLVMValueRef then_field = LLVMBuildExtractValue(builder, then_v, i, "sel.then");
            LLVMValueRef else_field = LLVMBuildExtractValue(builder, else_v, i, "sel.else");
            LLVMValueRef selected = build_select_value(cond, then_field, else_field);
            out = LLVMBuildInsertValue(builder, out, selected, i, "sel.field");
        }
        return out;
    }
};

// ── Instruction Emission ───────────────────────────────────────────

// A cast from a fixed-width value and an exact literal both carry a bound
// even at -O0. Unknown producers conservatively keep the 128-bit operation.

[[nodiscard]] static LLVMValueRef emit_wide_int_const(LLVMTypeRef ty, __int128 value) {
    WideIntegerBits bits{};
    bits.set(value);
    uint64_t words[] = {bits.low, bits.high};
    return LLVMConstIntOfArbitraryPrecision(ty, LLVMGetIntTypeWidth(ty) > 64 ? 2 : 1, words);
}

[[nodiscard]] static LLVMValueRef emit_range_oob_check(Ctx& c,
                                                       LLVMValueRef value,
                                                       const IntRange& range) {
    LLVMTypeRef ty = LLVMTypeOf(value);
    const bool uns = int_storage_unsigned(range.storage);
    const __int128 lo = range.min.value();
    const __int128 hi = range.max.value();
    const __int128 canon_lo = canonical_int_min(range.storage);
    const __int128 canon_hi = canonical_int_max(range.storage);
    LLVMValueRef oob = nullptr;
    if (lo > canon_lo) {
        LLVMValueRef min_c = emit_wide_int_const(ty, lo);
        oob = LLVMBuildICmp(c.builder, uns ? LLVMIntULT : LLVMIntSLT, value, min_c, "range.lt_min");
    }
    if (hi < canon_hi) {
        LLVMValueRef max_c = emit_wide_int_const(ty, hi);
        LLVMValueRef gt =
            LLVMBuildICmp(c.builder, uns ? LLVMIntUGT : LLVMIntSGT, value, max_c, "range.gt_max");
        oob = oob ? LLVMBuildOr(c.builder, oob, gt, "range.oob") : gt;
    }
    return oob;
}

// Width-safe custom IntRange OOB check for a value represented in signed i64.
// Endpoints outside [INT64_MIN, INT64_MAX] are never truncated: an endpoint
// past the i64 boundary makes that side trivially satisfied (omitted), and a
// range disjoint from i64 is unconditionally out of range.
[[nodiscard]] static LLVMValueRef emit_i64_range_oob_check(Ctx& c,
                                                           LLVMValueRef value_i64,
                                                           const IntRange& range) {
    const __int128 lo = range.min.value();
    const __int128 hi = range.max.value();
    if (hi < INT64_MIN || lo > INT64_MAX) {
        return LLVMConstInt(c.i1_ty, 1, 0);
    }
    LLVMValueRef oob = nullptr;
    if (lo > INT64_MIN) {
        LLVMValueRef min_c = emit_wide_int_const(c.i64_ty, lo);
        oob = LLVMBuildICmp(c.builder, LLVMIntSLT, value_i64, min_c, "range64.lt_min");
    }
    if (hi < INT64_MAX) {
        LLVMValueRef max_c = emit_wide_int_const(c.i64_ty, hi);
        LLVMValueRef gt = LLVMBuildICmp(c.builder, LLVMIntSGT, value_i64, max_c, "range64.gt_max");
        oob = oob ? LLVMBuildOr(c.builder, oob, gt, "range64.oob") : gt;
    }
    return oob;
}

[[nodiscard]] static bool interval_equal(const IntInterval& a, const IntInterval& b) {
    return a.known == b.known && (!a.known || (a.lo == b.lo && a.hi == b.hi));
}

[[nodiscard]] static IntInterval type_base_interval(const rir::Type* ty) {
    if (!ty) return {};
    if (ty->has_int_range) return interval_from_range(ty->range);
    const auto bits = integer_bits(ty->kind);
    if (bits > 0) return interval_from_range(rir::resolved_int_range(ty));
    return {};
}

using U32Index = range_int<0, __int128_t{UINT32_MAX} + 1>;

[[nodiscard]] static bool is_verified_bounded_loop_header(const rir::Function& fn,
                                                          U32Index header_bi,
                                                          i64* out_latch) {
    if (!fn.blocks || header_bi >= range_int{fn.block_count}.value()) return false;
    const auto* term = fn.blocks[header_bi.index()].terminator();
    if (!term) return false;
    i64 latch = 0;
    i64 exit = 0;
    if (!rir::is_bounded_loop_header_block(fn, header_bi.value(), *term, &latch, &exit)) {
        return false;
    }
    if (latch < 0 || latch >= range_int{fn.block_count}.value()) return false;
    *out_latch = latch;
    return true;
}

[[nodiscard]] static rir::ValueId resolve_struct_field_source(const rir::Function& fn,
                                                              const rir::Instruction& inst) {
    if (inst.op != rir::Opcode::StructField || inst.operand_count != 1 ||
        inst.operands[0].id >= fn.value_count) {
        return rir::kNoValue;
    }
    const auto& agg_val = fn.values[inst.operands[0].id];
    const auto* struct_ty = agg_val.type;
    if (!struct_ty || !struct_ty->struct_def || agg_val.def_block.id >= fn.block_count) {
        return rir::kNoValue;
    }
    const auto& agg_blk = fn.blocks[agg_val.def_block.id];
    if (agg_val.def_inst >= agg_blk.inst_count) return rir::kNoValue;
    const auto& agg_inst = agg_blk.insts[agg_val.def_inst];
    if (agg_inst.op != rir::Opcode::StructCreate) return rir::kNoValue;
    const U32Index field_count{struct_ty->struct_def->field_count};
    const U32Index op_count{agg_inst.operand_count};
    bool more_fields = true;
    for (U32Index fi; more_fields && fi < field_count.value() && fi < op_count.value();
         more_fields = fi.try_set((fi + range_constant<1>()).value())) {
        if (struct_ty->struct_def->fields()[fi.index()].name.eq(inst.imm.struct_ref.name)) {
            return agg_inst.operand(fi.to<decltype(agg_inst.operand_count)>());
        }
    }
    return rir::kNoValue;
}

// Conservative bounded backward DFS checking whether `root` may transitively
// depend on `target`. Returns true on overflow or unexpected RIR shapes so
// callers skip inductive closed-form seeding and fall back to widening.
[[nodiscard]] static bool value_may_depend_on(const rir::Function& fn,
                                              rir::ValueId root,
                                              rir::ValueId target) {
    if (root == rir::kNoValue || root.id >= fn.value_count) return true;
    if (root == target) return true;
    if (!fn.values || !fn.blocks) return true;

    static constexpr i64 kMaxVisited = 64;
    using SlotIndex = range_int<0, kMaxVisited>;
    using SlotCount = range_int<0, kMaxVisited + 1>;

    rir::ValueId stack[kMaxVisited]{};
    rir::ValueId seen[kMaxVisited]{};
    SlotCount stack_len;
    SlotCount seen_len;
    stack[0] = root;
    if (!stack_len.try_set(1)) return true;

    while (stack_len > 0) {
        SlotIndex top_idx;
        if (!top_idx.try_set((stack_len - range_constant<1>()).value())) return true;
        if (!stack_len.try_set(top_idx.value())) return true;
        const rir::ValueId cur = top_idx.at(stack);
        if (cur == target) return true;
        if (cur == rir::kNoValue || cur.id >= fn.value_count) continue;

        bool already_seen = false;
        bool more_seen = true;
        for (SlotIndex si; more_seen && si < seen_len.value();
             more_seen = si.try_set((si + range_constant<1>()).value())) {
            if (si.at(seen) == cur) {
                already_seen = true;
                break;
            }
        }
        if (already_seen) continue;

        SlotIndex seen_slot;
        if (!seen_slot.try_set(seen_len.value())) return true;
        if (!seen_len.try_set((seen_len + range_constant<1>()).value())) return true;
        seen_slot.at(seen) = cur;

        const auto& val = fn.values[cur.id];
        if (val.def_block.id >= fn.block_count) continue;
        const auto& blk = fn.blocks[val.def_block.id];
        if (!blk.insts || val.def_inst >= blk.inst_count) continue;
        const auto& inst = blk.insts[val.def_inst];
        if (inst.result != cur) return true;

        const U32Index op_count{inst.operand_count};
        bool more_ops = true;
        for (U32Index oi; more_ops && oi < op_count.value();
             more_ops = oi.try_set((oi + range_constant<1>()).value())) {
            const auto dep = inst.operand(oi.to<decltype(inst.operand_count)>());
            if (dep == target) return true;
            if (dep == rir::kNoValue || dep.id >= fn.value_count) continue;
            SlotIndex push_slot;
            if (!push_slot.try_set(stack_len.value())) return true;
            if (!stack_len.try_set((stack_len + range_constant<1>()).value())) return true;
            push_slot.at(stack) = dep;
        }
    }
    return false;
}

[[nodiscard]] static IntInterval collect_inductive_step_interval(const rir::Function& fn,
                                                                 rir::ValueId phi_id,
                                                                 rir::ValueId expr_id,
                                                                 const IntInterval* def_intervals,
                                                                 i64 depth) {
    if (depth > 4 || expr_id == rir::kNoValue || expr_id.id >= fn.value_count) return {};
    if (expr_id == phi_id) return {0, 0, true};
    const auto& val = fn.values[expr_id.id];
    if (val.def_block.id >= fn.block_count) return {};
    const auto& blk = fn.blocks[val.def_block.id];
    if (!blk.insts || val.def_inst >= blk.inst_count) return {};
    const auto& inst = blk.insts[val.def_inst];
    if (inst.result != expr_id) return {};
    if (inst.op == rir::Opcode::StructField) {
        const auto field_src = resolve_struct_field_source(fn, inst);
        if (field_src != rir::kNoValue) {
            range_int<0, 5> d;
            if (!d.try_set(depth)) return {};
            return collect_inductive_step_interval(
                fn, phi_id, field_src, def_intervals, (d + range_constant<1>()).value());
        }
        return {};
    }
    const auto* phi_ty = fn.values[phi_id.id].type;
    const bool checked_fixed =
        inst.checked_arithmetic_result && (!phi_ty || phi_ty->kind != rir::TypeKind::Int);
    if (inst.op == rir::Opcode::Add && inst.operand_count == 2 && !inst.wrapping_arithmetic &&
        !checked_fixed) {
        const auto delta = inst.operands[0] == phi_id   ? inst.operands[1]
                           : inst.operands[1] == phi_id ? inst.operands[0]
                                                        : rir::kNoValue;
        if (delta != rir::kNoValue && delta != phi_id && delta.id < fn.value_count &&
            !value_may_depend_on(fn, delta, phi_id)) {
            return def_intervals[delta.id];
        }
        return {};
    }
    if (inst.op == rir::Opcode::Sub && inst.operand_count == 2 && !inst.wrapping_arithmetic &&
        !checked_fixed) {
        if (inst.operands[0] == phi_id && inst.operands[1] != phi_id &&
            inst.operands[1].id < fn.value_count &&
            !value_may_depend_on(fn, inst.operands[1], phi_id)) {
            const auto d = def_intervals[inst.operands[1].id];
            if (!d.known) return {};
            __int128 neg_hi = 0;
            __int128 neg_lo = 0;
            if (sub_overflow(__int128{0}, d.hi, &neg_hi) ||
                sub_overflow(__int128{0}, d.lo, &neg_lo)) {
                return {};
            }
            return {neg_hi, neg_lo, true};
        }
        return {};
    }
    if (inst.op == rir::Opcode::Select && inst.operand_count == 3) {
        range_int<0, 5> d;
        if (!d.try_set(depth)) return {};
        const i64 next_d = (d + range_constant<1>()).value();
        const auto a =
            collect_inductive_step_interval(fn, phi_id, inst.operands[1], def_intervals, next_d);
        const auto b =
            collect_inductive_step_interval(fn, phi_id, inst.operands[2], def_intervals, next_d);
        if (a.known && b.known) return interval_union(a, b);
        return {};
    }
    if (inst.op == rir::Opcode::Phi && inst.operand_count == 2 &&
        val.def_block.id != fn.values[phi_id.id].def_block.id) {
        range_int<0, 5> d;
        if (!d.try_set(depth)) return {};
        const i64 next_d = (d + range_constant<1>()).value();
        const auto a =
            collect_inductive_step_interval(fn, phi_id, inst.operands[0], def_intervals, next_d);
        const auto b =
            collect_inductive_step_interval(fn, phi_id, inst.operands[1], def_intervals, next_d);
        if (a.known && b.known) return interval_union(a, b);
        return {};
    }
    return {};
}

// Compute pre-check (`raw_intervals`) and post-check (`def_intervals`) bounds
// plus physical IntRepr (I64 vs I128) for every value in `fn` using a bounded
// monotone forward fixed-point pass with re-validated closed-form inductive
// seeding for verifier-bounded loops.
[[nodiscard]] static bool compute_bounded_loop_interval(IntInterval entry,
                                                        IntInterval step,
                                                        IntInterval* out) {
    const __int128 kTripCount = rir::kMaxVerifiedLoopBound;
    const __int128 neg_step = step.lo < 0 ? step.lo : __int128{0};
    const __int128 pos_step = step.hi > 0 ? step.hi : __int128{0};
    __int128 lo_delta = 0;
    __int128 hi_delta = 0;
    __int128 lo = 0;
    __int128 hi = 0;
    if (mul_overflow(neg_step, kTripCount, &lo_delta)) return false;
    if (mul_overflow(pos_step, kTripCount, &hi_delta)) return false;
    if (add_overflow(entry.lo, lo_delta, &lo)) return false;
    if (add_overflow(entry.hi, hi_delta, &hi)) return false;
    *out = {lo, hi, true};
    return true;
}

static void compute_int_width_plan(const rir::Function& fn,
                                   IntInterval* raw_intervals,
                                   IntInterval* def_intervals,
                                   IntRepr* reprs,
                                   u8* phi_expansions,
                                   u8* pinned,
                                   u8* seeded_phi) {
    const __int128 kI128Min = canonical_int_min(IntStorage::Int);
    const __int128 kI128Max = canonical_int_max(IntStorage::Int);
    const IntInterval kFullI128{kI128Min, kI128Max, true};
    const U32Index val_count{fn.value_count};
    const U32Index blk_count{fn.block_count};

    struct IntervalPair {
        IntInterval raw{};
        IntInterval post{};
    };

    bool more_init = true;
    for (U32Index vi; more_init && vi < val_count.value();
         more_init = vi.try_set((vi + range_constant<1>()).value())) {
        raw_intervals[vi.index()] = {};
        def_intervals[vi.index()] = {};
        reprs[vi.index()] = IntRepr::I128;
        phi_expansions[vi.index()] = 0;
        pinned[vi.index()] = 0;
        seeded_phi[vi.index()] = 0;
        const auto& v = fn.values[vi.index()];
        const auto ty_iv = type_base_interval(v.type);
        bool analyzable = false;
        if (fn.blocks && v.def_block.id < fn.block_count &&
            v.def_inst < fn.blocks[v.def_block.id].inst_count) {
            const auto& inst = fn.blocks[v.def_block.id].insts[v.def_inst];
            if (range_int{inst.result.id}.value() == vi.value()) {
                switch (inst.op) {
                    case rir::Opcode::ConstInteger:
                    case rir::Opcode::ConstI32:
                    case rir::Opcode::ConstI64:
                    case rir::Opcode::IntegerCast:
                    case rir::Opcode::Add:
                    case rir::Opcode::Sub:
                    case rir::Opcode::Mul:
                    case rir::Opcode::Div:
                    case rir::Opcode::Mod:
                    case rir::Opcode::MinInt:
                    case rir::Opcode::MaxInt:
                    case rir::Opcode::Select:
                    case rir::Opcode::Phi:
                    case rir::Opcode::StructField:
                        analyzable = true;
                        break;
                    default:
                        break;
                }
            }
        }
        if (!analyzable) {
            IntInterval storage_iv =
                (v.type && integer_bits(v.type->kind) > 0)
                    ? interval_from_range(canonical_int_range(int_storage_from_kind(v.type->kind)))
                    : ty_iv;
            if (fn.blocks && v.def_block.id < fn.block_count &&
                v.def_inst < fn.blocks[v.def_block.id].inst_count) {
                const auto& inst = fn.blocks[v.def_block.id].insts[v.def_inst];
                if (range_int{inst.result.id}.value() == vi.value() &&
                    inst.op == rir::Opcode::CtxLoadSlotScalar && inst.compact_i64_slot) {
                    storage_iv = {INT64_MIN, INT64_MAX, true};
                }
            }
            raw_intervals[vi.index()] = storage_iv;
            def_intervals[vi.index()] = storage_iv;
            pinned[vi.index()] = 1;
        }
    }

    auto join_known = [](IntInterval a, IntInterval b) -> IntInterval {
        if (a.known && b.known) return interval_union(a, b);
        if (a.known) return a;
        if (b.known) return b;
        return {};
    };

    auto eval_instruction = [&](const rir::Instruction& inst, U32Index bi) -> IntervalPair {
        const auto id = inst.result.id;
        const auto ty_iv = type_base_interval(fn.values[id].type);
        IntervalPair out{};
        switch (inst.op) {
            case rir::Opcode::ConstInteger:
                out.raw = {inst.imm.wide_val.value(), inst.imm.wide_val.value(), true};
                out.post = out.raw;
                return out;
            case rir::Opcode::ConstI32:
                out.raw = {inst.imm.i32_val, inst.imm.i32_val, true};
                out.post = out.raw;
                return out;
            case rir::Opcode::ConstI64:
                out.raw = {inst.imm.i64_val, inst.imm.i64_val, true};
                out.post = out.raw;
                return out;
            case rir::Opcode::IntegerCast:
                if (inst.operand_count == 1 && inst.operands[0].id < fn.value_count) {
                    const auto src = def_intervals[inst.operands[0].id];
                    if (!src.known) return {};
                    out.raw = src;
                    out.post = out.raw;
                    const auto* from_type = fn.values[inst.operands[0].id].type;
                    const auto* to_type = fn.values[id].type;
                    if (!inst.proven_safe_arithmetic && from_type && to_type) {
                        const IntRange src_range = rir::resolved_int_range(from_type);
                        const IntRange dst_range = rir::resolved_int_range(to_type);
                        if (!range_is_subset(src_range, dst_range)) {
                            if (src_range.min.value() < dst_range.min.value() &&
                                out.post.lo < dst_range.min.value()) {
                                out.post.lo = dst_range.min.value();
                            }
                            if (src_range.max.value() > dst_range.max.value() &&
                                out.post.hi > dst_range.max.value()) {
                                out.post.hi = dst_range.max.value();
                            }
                            if (out.post.lo > out.post.hi) out.post = out.raw;
                        }
                    }
                    if (to_type && to_type->kind != rir::TypeKind::Int &&
                        integer_bits(to_type->kind) > 0) {
                        const auto dst_storage_iv = interval_from_range(
                            canonical_int_range(int_storage_from_kind(to_type->kind)));
                        if (out.post.lo < dst_storage_iv.lo || out.post.hi > dst_storage_iv.hi) {
                            out.post = dst_storage_iv;
                        }
                    }
                    return out;
                }
                return {kFullI128, kFullI128};
            case rir::Opcode::Add:
            case rir::Opcode::Sub:
            case rir::Opcode::Mul:
            case rir::Opcode::Div:
            case rir::Opcode::Mod:
                if (inst.wrapping_arithmetic) {
                    return {kFullI128, kFullI128};
                }
                if (inst.operand_count == 2 && inst.operands[0].id < fn.value_count &&
                    inst.operands[1].id < fn.value_count) {
                    const auto a = def_intervals[inst.operands[0].id];
                    const auto b = def_intervals[inst.operands[1].id];
                    if (!a.known || !b.known) return {};
                    const auto op = inst.op == rir::Opcode::Add   ? IntervalArithOp::Add
                                    : inst.op == rir::Opcode::Sub ? IntervalArithOp::Sub
                                    : inst.op == rir::Opcode::Mul ? IntervalArithOp::Mul
                                    : inst.op == rir::Opcode::Div ? IntervalArithOp::Div
                                                                  : IntervalArithOp::Mod;
                    const auto res = compute_interval_arith(op, a, b);
                    if (!res.ok || res.always_div_zero) {
                        return {kFullI128, kFullI128};
                    }
                    // Preserve pre-check mathematical bounds for IntRepr selection
                    // so custom IntRange narrowing cannot hide i64 wraparound.
                    out.raw = {res.lo, res.hi, true};
                    if (inst.checked_arithmetic_result) {
                        const auto* res_type = fn.values[id].type;
                        if (res_type && res_type->kind != rir::TypeKind::Int &&
                            integer_bits(res_type->kind) > 0) {
                            const auto storage_iv = interval_from_range(
                                canonical_int_range(int_storage_from_kind(res_type->kind)));
                            const bool can_overflow =
                                out.raw.lo < storage_iv.lo || out.raw.hi > storage_iv.hi;
                            out.post = (can_overflow || res.may_div_zero) ? storage_iv : out.raw;
                        } else if (res_type && res_type->kind == rir::TypeKind::Int) {
                            out.post = res.may_div_zero ? kFullI128 : out.raw;
                        } else {
                            out.post = kFullI128;
                        }
                    } else if (inst.proven_safe_arithmetic) {
                        out.post = out.raw;
                    } else {
                        const auto narrowed = interval_intersect(out.raw, ty_iv);
                        out.post = narrowed.known ? narrowed : out.raw;
                    }
                    return out;
                }
                return {kFullI128, kFullI128};
            case rir::Opcode::MinInt:
            case rir::Opcode::MaxInt:
                if (inst.operand_count == 2 && inst.operands[0].id < fn.value_count &&
                    inst.operands[1].id < fn.value_count) {
                    const auto a = def_intervals[inst.operands[0].id];
                    const auto b = def_intervals[inst.operands[1].id];
                    if (!a.known || !b.known) return {};
                    out.raw = inst.op == rir::Opcode::MinInt
                                  ? IntInterval{a.lo < b.lo ? a.lo : b.lo,
                                                a.hi < b.hi ? a.hi : b.hi,
                                                true}
                                  : IntInterval{
                                        a.lo > b.lo ? a.lo : b.lo, a.hi > b.hi ? a.hi : b.hi, true};
                    out.post = out.raw;
                    return out;
                }
                return {kFullI128, kFullI128};
            case rir::Opcode::StructField: {
                const auto field_src = resolve_struct_field_source(fn, inst);
                if (field_src != rir::kNoValue && field_src.id < fn.value_count) {
                    return {raw_intervals[field_src.id], def_intervals[field_src.id]};
                }
                const auto* field_ty = fn.values[id].type;
                const IntInterval storage_iv = (field_ty && integer_bits(field_ty->kind) > 0)
                                                   ? interval_from_range(canonical_int_range(
                                                         int_storage_from_kind(field_ty->kind)))
                                                   : ty_iv;
                return {storage_iv, storage_iv};
            }
            case rir::Opcode::Select:
                if (inst.operand_count == 3 && inst.operands[1].id < fn.value_count &&
                    inst.operands[2].id < fn.value_count) {
                    out.raw = join_known(raw_intervals[inst.operands[1].id],
                                         raw_intervals[inst.operands[2].id]);
                    out.post = join_known(def_intervals[inst.operands[1].id],
                                          def_intervals[inst.operands[2].id]);
                    return out;
                }
                return {kFullI128, kFullI128};
            case rir::Opcode::Phi:
                if (inst.operand_count == 2 && inst.operands[0].id < fn.value_count &&
                    inst.operands[1].id < fn.value_count) {
                    // Re-evaluate inductive closed-form seeding on every pass so
                    // expanding entry/step dependencies invalidate stale seeds.
                    i64 latch_bi = -1;
                    if (is_verified_bounded_loop_header(fn, bi, &latch_bi)) {
                        const i64 t0 = range_int{inst.imm.block_targets[0].id}.value();
                        const i64 t1 = range_int{inst.imm.block_targets[1].id}.value();
                        rir::ValueId entry_id = rir::kNoValue;
                        rir::ValueId backedge_id = rir::kNoValue;
                        if (t1 == latch_bi && t0 != latch_bi) {
                            entry_id = inst.operands[0];
                            backedge_id = inst.operands[1];
                        } else if (t0 == latch_bi && t1 != latch_bi) {
                            entry_id = inst.operands[1];
                            backedge_id = inst.operands[0];
                        }
                        if (entry_id != rir::kNoValue && entry_id.id < fn.value_count &&
                            backedge_id != rir::kNoValue && backedge_id.id < fn.value_count) {
                            const auto entry = def_intervals[entry_id.id];
                            const auto step = collect_inductive_step_interval(
                                fn, inst.result, backedge_id, def_intervals, 0);
                            if (entry.known && step.known) {
                                IntInterval seeded{};
                                if (compute_bounded_loop_interval(entry, step, &seeded)) {
                                    seeded_phi[id] = 1;
                                    return {seeded, seeded};
                                }
                                seeded_phi[id] = 0;
                                return {kFullI128, kFullI128};
                            }
                            if (seeded_phi[id]) {
                                seeded_phi[id] = 0;
                                return {kFullI128, kFullI128};
                            }
                        } else if (seeded_phi[id]) {
                            seeded_phi[id] = 0;
                            return {kFullI128, kFullI128};
                        }
                    } else if (seeded_phi[id]) {
                        seeded_phi[id] = 0;
                        return {kFullI128, kFullI128};
                    }
                    out.raw = join_known(raw_intervals[inst.operands[0].id],
                                         raw_intervals[inst.operands[1].id]);
                    out.post = join_known(def_intervals[inst.operands[0].id],
                                          def_intervals[inst.operands[1].id]);
                    return out;
                }
                return {kFullI128, kFullI128};
            default:
                return {kFullI128, kFullI128};
        }
    };

    // Bounded fixed-point iteration with per-Phi 2-expansion widening cap.
    static constexpr i64 kMaxPasses = 16;
    bool converged = false;
    bool more_passes = true;
    for (range_int<0, kMaxPasses> pass; more_passes;
         more_passes = pass.try_set((pass + range_constant<1>()).value())) {
        bool changed = false;
        bool more_blocks = true;
        for (U32Index bi; more_blocks && bi < blk_count.value();
             more_blocks = bi.try_set((bi + range_constant<1>()).value())) {
            const auto& blk = fn.blocks[bi.index()];
            const U32Index inst_count{blk.inst_count};
            bool more_insts = true;
            for (U32Index ii; more_insts && ii < inst_count.value();
                 more_insts = ii.try_set((ii + range_constant<1>()).value())) {
                const auto& inst = blk.insts[ii.index()];
                if (inst.result == rir::kNoValue || inst.result.id >= fn.value_count) continue;
                const auto id = inst.result.id;
                if (pinned[id]) continue;
                IntervalPair next = eval_instruction(inst, bi);
                const IntervalPair prev{raw_intervals[id], def_intervals[id]};
                if (!next.raw.known) {
                    if (!prev.raw.known) continue;
                    next = {kFullI128, kFullI128};
                } else if (!next.post.known) {
                    next.post = next.raw;
                }
                if (inst.op == rir::Opcode::Phi && prev.raw.known) {
                    next.raw = interval_union(prev.raw, next.raw);
                    next.post = prev.post.known ? interval_union(prev.post, next.post) : next.post;
                    const bool expanded_lo = next.raw.lo < prev.raw.lo;
                    const bool expanded_hi = next.raw.hi > prev.raw.hi;
                    if (expanded_lo || expanded_hi) {
                        if (phi_expansions[id] >= 2) {
                            if (expanded_lo) next.raw.lo = kI128Min;
                            if (expanded_hi) next.raw.hi = kI128Max;
                            next.post = next.raw;
                        } else {
                            phi_expansions[id] = phi_expansions[id] == 0 ? 1 : 2;
                        }
                    }
                }
                if (!interval_equal(prev.raw, next.raw) || !interval_equal(prev.post, next.post)) {
                    raw_intervals[id] = next.raw;
                    def_intervals[id] = next.post;
                    changed = true;
                }
            }
        }
        if (!changed) {
            converged = true;
            break;
        }
    }

    // Sound fallback: if the bounded pass did not reach a fixed point, widen
    // all non-opaque values to full i128 rather than trusting partial bounds.
    if (!converged) {
        bool more_widen = true;
        for (U32Index vi; more_widen && vi < val_count.value();
             more_widen = vi.try_set((vi + range_constant<1>()).value())) {
            if (!pinned[vi.index()]) {
                raw_intervals[vi.index()] = kFullI128;
                def_intervals[vi.index()] = kFullI128;
            }
        }
    }

    bool more_repr = true;
    for (U32Index vi; more_repr && vi < val_count.value();
         more_repr = vi.try_set((vi + range_constant<1>()).value())) {
        const auto* ty = fn.values[vi.index()].type;
        if (ty && ty->kind == rir::TypeKind::Int && raw_intervals[vi.index()].known &&
            interval_fits_i64(raw_intervals[vi.index()])) {
            reprs[vi.index()] = IntRepr::I64;
        } else {
            reprs[vi.index()] = IntRepr::I128;
        }
    }
}

[[nodiscard]] static IntInterval compute_rir_value_interval(const rir::Function& fn,
                                                            rir::ValueId id,
                                                            i64 depth = 0) {
    range_int<0, 33> checked_depth{};
    if (id == rir::kNoValue || id.id >= fn.value_count || !fn.values ||
        !checked_depth.try_set(depth) || checked_depth.value() > 32) {
        return {};
    }
    const auto& value = fn.values[id.id];
    IntInterval type_interval{};
    if (value.type && value.type->has_int_range) {
        type_interval = interval_from_range(value.type->range);
    } else if (value.type) {
        const auto bits = integer_bits(value.type->kind);
        if (bits && bits <= 64) {
            type_interval = interval_from_range(rir::resolved_int_range(value.type));
        }
    }
    if (!fn.blocks || value.def_block.id >= fn.block_count ||
        value.def_inst >= fn.blocks[value.def_block.id].inst_count) {
        return type_interval;
    }
    const auto& inst = fn.blocks[value.def_block.id].insts[value.def_inst];
    if (inst.result != id) return type_interval;
    const i64 next_depth = (checked_depth + range_constant<1>()).value();
    IntInterval inst_interval{};
    switch (inst.op) {
        case rir::Opcode::ConstInteger:
            inst_interval = {inst.imm.wide_val.value(), inst.imm.wide_val.value(), true};
            break;
        case rir::Opcode::ConstI32:
            inst_interval = {inst.imm.i32_val, inst.imm.i32_val, true};
            break;
        case rir::Opcode::ConstI64:
            inst_interval = {inst.imm.i64_val, inst.imm.i64_val, true};
            break;
        case rir::Opcode::IntegerCast:
            if (inst.operand_count == 1) {
                inst_interval = compute_rir_value_interval(fn, inst.operands[0], next_depth);
            }
            break;
        case rir::Opcode::Add:
        case rir::Opcode::Sub:
        case rir::Opcode::Mul:
        case rir::Opcode::Div:
        case rir::Opcode::Mod:
            if (inst.operand_count == 2 && inst.proven_safe_arithmetic &&
                !inst.wrapping_arithmetic) {
                const auto a = compute_rir_value_interval(fn, inst.operands[0], next_depth);
                const auto b = compute_rir_value_interval(fn, inst.operands[1], next_depth);
                const auto op = inst.op == rir::Opcode::Add   ? IntervalArithOp::Add
                                : inst.op == rir::Opcode::Sub ? IntervalArithOp::Sub
                                : inst.op == rir::Opcode::Mul ? IntervalArithOp::Mul
                                : inst.op == rir::Opcode::Div ? IntervalArithOp::Div
                                                              : IntervalArithOp::Mod;
                const auto res = compute_interval_arith(op, a, b);
                if (res.ok && !res.always_div_zero) inst_interval = {res.lo, res.hi, true};
            }
            break;
        case rir::Opcode::MinInt:
        case rir::Opcode::MaxInt:
            if (inst.operand_count == 2) {
                const auto a = compute_rir_value_interval(fn, inst.operands[0], next_depth);
                const auto b = compute_rir_value_interval(fn, inst.operands[1], next_depth);
                if (a.known && b.known) {
                    inst_interval =
                        inst.op == rir::Opcode::MinInt
                            ? IntInterval{a.lo < b.lo ? a.lo : b.lo,
                                          a.hi < b.hi ? a.hi : b.hi,
                                          true}
                            : IntInterval{
                                  a.lo > b.lo ? a.lo : b.lo, a.hi > b.hi ? a.hi : b.hi, true};
                }
            }
            break;
        case rir::Opcode::Select:
            if (inst.operand_count == 3) {
                inst_interval =
                    interval_union(compute_rir_value_interval(fn, inst.operands[1], next_depth),
                                   compute_rir_value_interval(fn, inst.operands[2], next_depth));
            }
            break;
        case rir::Opcode::Phi:
            if (inst.operand_count == 2) {
                inst_interval =
                    interval_union(compute_rir_value_interval(fn, inst.operands[0], next_depth),
                                   compute_rir_value_interval(fn, inst.operands[1], next_depth));
            }
            break;
        default:
            break;
    }
    return interval_intersect(inst_interval, type_interval);
}

[[nodiscard]] static bool can_compute_i64(const rir::Function& fn, const rir::Instruction& inst) {
    const auto* res_type = fn.values[inst.result.id].type;
    if (res_type->kind != rir::TypeKind::Int) return false;
    if (!inst.proven_safe_arithmetic &&
        !is_canonical_power_of_two(rir::resolved_int_range(res_type)))
        return false;
    const auto a = compute_rir_value_interval(fn, inst.operands[0]);
    const auto b = compute_rir_value_interval(fn, inst.operands[1]);
    if (!interval_fits_i64(a) || !interval_fits_i64(b)) return false;
    IntervalArithOp arith_op{};
    switch (inst.op) {
        case rir::Opcode::Add:
            arith_op = IntervalArithOp::Add;
            break;
        case rir::Opcode::Sub:
            arith_op = IntervalArithOp::Sub;
            break;
        case rir::Opcode::Mul:
            arith_op = IntervalArithOp::Mul;
            break;
        case rir::Opcode::Div:
            arith_op = IntervalArithOp::Div;
            break;
        case rir::Opcode::Mod:
            arith_op = IntervalArithOp::Mod;
            break;
        default:
            return false;
    }
    const auto res = compute_interval_arith(arith_op, a, b);
    if (!res.ok || res.always_div_zero) return false;
    if ((arith_op == IntervalArithOp::Div || arith_op == IntervalArithOp::Mod) &&
        (res.may_div_zero || (a.lo == INT64_MIN && b.lo <= -1 && b.hi >= -1)))
        return false;
    return interval_fits_i64({res.lo, res.hi, true});
}

static void emit_proven_i64(Ctx& c, const rir::Instruction& inst) {
    auto a = LLVMBuildTrunc(c.builder, c.get_value(inst.operands[0]), c.i64_ty, "int.lhs");
    auto b = LLVMBuildTrunc(c.builder, c.get_value(inst.operands[1]), c.i64_ty, "int.rhs");
    LLVMValueRef result;
    switch (inst.op) {
        case rir::Opcode::Add:
            result = LLVMBuildAdd(c.builder, a, b, "int.add");
            break;
        case rir::Opcode::Sub:
            result = LLVMBuildSub(c.builder, a, b, "int.sub");
            break;
        case rir::Opcode::Mul:
            result = LLVMBuildMul(c.builder, a, b, "int.mul");
            break;
        case rir::Opcode::Div:
            result = LLVMBuildSDiv(c.builder, a, b, "int.div");
            break;
        default:
            result = LLVMBuildSRem(c.builder, a, b, "int.mod");
            break;
    }
    if (c.value_int_repr(inst.result) == IntRepr::I64) {
        c.set_value(inst.result, result);
        return;
    }
    c.set_value(inst.result,
                LLVMBuildSExt(c.builder, result, LLVMInt128TypeInContext(c.llvm_ctx), "int.value"));
}

static void emit_proven_fixed(Ctx& c, const rir::Instruction& inst) {
    auto a = c.get_value(inst.operands[0]);
    auto b = c.get_value(inst.operands[1]);
    LLVMValueRef result = nullptr;
    switch (inst.op) {
        case rir::Opcode::Add:
            result = LLVMBuildAdd(c.builder, a, b, "fixed.add");
            break;
        case rir::Opcode::Sub:
            result = LLVMBuildSub(c.builder, a, b, "fixed.sub");
            break;
        case rir::Opcode::Mul:
            result = LLVMBuildMul(c.builder, a, b, "fixed.mul");
            break;
        case rir::Opcode::Div:
            result = c.is_unsigned_operand(inst.operands[0])
                         ? LLVMBuildUDiv(c.builder, a, b, "fixed.div")
                         : LLVMBuildSDiv(c.builder, a, b, "fixed.div");
            break;
        case rir::Opcode::Mod:
            result = c.is_unsigned_operand(inst.operands[0])
                         ? LLVMBuildURem(c.builder, a, b, "fixed.mod")
                         : LLVMBuildSRem(c.builder, a, b, "fixed.mod");
            break;
        default:
            break;
    }
    c.set_value(inst.result, result);
}

// Wide multiply/divide can lower to target-specific compiler runtime symbols.
// Use the shared native helper registry so ORC and precompiled handlers agree.
[[nodiscard]] static CheckedArithmeticResult emit_wide_helper(Ctx& c,
                                                              const rir::Instruction& inst) {
    LLVMTypeRef params[] = {c.i8_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
    auto type = LLVMFunctionType(c.i8_ty, params, 4, 0);
    auto fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_checked_wide");
    if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_checked_wide", type);
    auto ty = LLVMInt128TypeInContext(c.llvm_ctx);
    auto lhs = LLVMBuildAlloca(c.builder, ty, "wide.lhs");
    auto rhs = LLVMBuildAlloca(c.builder, ty, "wide.rhs");
    auto out = LLVMBuildAlloca(c.builder, ty, "wide.result");
    for (auto slot : {lhs, rhs, out}) LLVMSetAlignment(slot, 16);
    LLVMBuildStore(c.builder, c.get_value(inst.operands[0]), lhs);
    LLVMBuildStore(c.builder, c.get_value(inst.operands[1]), rhs);
    unsigned op = inst.op == rir::Opcode::Mul ? 0 : inst.op == rir::Opcode::Div ? 1 : 2;
    LLVMValueRef args[] = {LLVMConstInt(c.i8_ty, op, 0), lhs, rhs, out};
    auto valid = LLVMBuildCall2(c.builder, type, fn, args, 4, "wide.valid");
    CheckedArithmeticResult result{};
    result.failed =
        LLVMBuildICmp(c.builder, LLVMIntEQ, valid, LLVMConstNull(c.i8_ty), "wide.failed");
    result.value = LLVMBuildLoad2(c.builder, ty, out, "wide.value");
    return result;
}

static void emit_instruction(Ctx& c, const rir::Instruction& inst) {
    switch (inst.op) {
        // ── Constants ──
        case rir::Opcode::ConstI32: {
            LLVMValueRef v = LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 1);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ConstI64: {
            LLVMValueRef v = LLVMConstInt(c.i64_ty, unsigned_bits(inst.imm.i64_val), 1);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ConstInteger: {
            auto ty = c.map_value_type(inst.result);
            c.set_value(inst.result, emit_wide_int_const(ty, inst.imm.wide_val.value()));
            break;
        }
        case rir::Opcode::IntegerCast: {
            const auto* from_type = c.cur_fn->values[inst.operands[0].id].type;
            const auto* to = c.cur_fn->values[inst.result.id].type;
            const IntRange src_range = rir::resolved_int_range(from_type);
            const IntRange dst_range = rir::resolved_int_range(to);
            auto target_ty = c.map_value_type(inst.result);
            if (inst.proven_safe_arithmetic || range_is_subset(src_range, dst_range)) {
                auto input = c.get_value_raw(inst.operands[0]);
                auto result = LLVMBuildIntCast2(c.builder,
                                                input,
                                                target_ty,
                                                !int_storage_unsigned(src_range.storage),
                                                "cast.value");
                c.set_value(inst.result, result);
                break;
            }
            auto input = c.get_value(inst.operands[0]);
            auto wide_ty = LLVMInt128TypeInContext(c.llvm_ctx);
            auto wide = LLVMBuildIntCast2(
                c.builder, input, wide_ty, !int_storage_unsigned(src_range.storage), "cast.wide");
            auto result = LLVMBuildIntCast2(
                c.builder, wide, target_ty, !int_storage_unsigned(dst_range.storage), "cast.value");
            LLVMValueRef oob = nullptr;
            if (src_range.min.value() < dst_range.min.value()) {
                auto min_c = emit_wide_int_const(wide_ty, dst_range.min.value());
                oob = LLVMBuildICmp(c.builder, LLVMIntSLT, wide, min_c, "cast.lt_min");
            }
            if (src_range.max.value() > dst_range.max.value()) {
                auto max_c = emit_wide_int_const(wide_ty, dst_range.max.value());
                auto gt = LLVMBuildICmp(c.builder, LLVMIntSGT, wide, max_c, "cast.gt_max");
                oob = oob ? LLVMBuildOr(c.builder, oob, gt, "cast.out.of.range") : gt;
            }
            if (oob) c.fail_on_arithmetic_error(oob);
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::TryIntegerCast: {
            const auto* from_type = c.cur_fn->values[inst.operands[0].id].type;
            const auto* opt_type = c.cur_fn->values[inst.result.id].type;
            const auto* to_type = opt_type->inner;
            const IntRange src_range = rir::resolved_int_range(from_type);
            const IntRange dst_range = rir::resolved_int_range(to_type);
            auto input = c.get_value(inst.operands[0]);
            auto target_ty = c.map_type(to_type);
            auto wide_ty = LLVMInt128TypeInContext(c.llvm_ctx);
            auto wide = LLVMBuildIntCast2(c.builder,
                                          input,
                                          wide_ty,
                                          !int_storage_unsigned(src_range.storage),
                                          "try_cast.wide");
            auto casted = LLVMBuildIntCast2(c.builder,
                                            wide,
                                            target_ty,
                                            !int_storage_unsigned(dst_range.storage),
                                            "try_cast.value");
            LLVMValueRef in_range = nullptr;
            if (!inst.skip_lower_bound_check && src_range.min.value() < dst_range.min.value()) {
                auto min_c = emit_wide_int_const(wide_ty, dst_range.min.value());
                in_range = LLVMBuildICmp(c.builder, LLVMIntSGE, wide, min_c, "try_cast.ge_min");
            }
            if (!inst.skip_upper_bound_check && src_range.max.value() > dst_range.max.value()) {
                auto max_c = emit_wide_int_const(wide_ty, dst_range.max.value());
                auto le = LLVMBuildICmp(c.builder, LLVMIntSLE, wide, max_c, "try_cast.le_max");
                in_range =
                    in_range ? LLVMBuildAnd(c.builder, in_range, le, "try_cast.in_range") : le;
            }
            if (!in_range) in_range = LLVMConstInt(c.i1_ty, 1, 0);
            auto has_val = LLVMBuildZExt(c.builder, in_range, c.i8_ty, "try_cast.has");
            auto payload = LLVMBuildSelect(
                c.builder, in_range, casted, LLVMGetUndef(target_ty), "try_cast.payload");
            auto opt = LLVMGetUndef(c.map_type(opt_type));
            opt = LLVMBuildInsertValue(c.builder, opt, has_val, 0, "try_cast.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, payload, 1, "try_cast.opt.val");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ConstBool: {
            LLVMValueRef v = LLVMConstInt(c.i1_ty, inst.imm.bool_val ? 1 : 0, 0);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ConstStr: {
            // Create a global constant string, then build {ptr, i64} struct.
            // Uses make_global_str() with explicit length (Str is not null-terminated).
            Str s = inst.imm.str_val;
            LLVMValueRef gs = c.make_global_str(s, "str");
            LLVMValueRef len = LLVMConstInt(c.i64_ty, s.len.to_u64(), 0);
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, gs, 0, "str.ptr");
            strval = LLVMBuildInsertValue(c.builder, strval, len, 1, "str.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::ConstDuration:
        case rir::Opcode::ConstByteSize: {
            LLVMValueRef v = LLVMConstInt(c.i64_ty, unsigned_bits(inst.imm.i64_val), 1);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ConstMethod: {
            LLVMValueRef v = LLVMConstInt(c.i8_ty, inst.imm.method_val, 0);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ConstStatus: {
            LLVMValueRef v = LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 0);
            c.set_value(inst.result, v);
            break;
        }

        // ── Request access ──
        case rir::Opcode::ReqPath: {
            // Alloca for out params, call helper, load result into Str struct.
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "path.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "path.len");
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len, out_ptr, out_len};
            LLVMBuildCall2(
                c.builder, LLVMGlobalGetValueType(c.get_req_path()), c.get_req_path(), args, 4, "");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "p");
            LLVMValueRef l32 = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "l");
            LLVMValueRef l = LLVMBuildZExt(c.builder, l32, c.i64_ty, "l.wide");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "path.s.ptr");
            strval = LLVMBuildInsertValue(c.builder, strval, l, 1, "path.s.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::ReqPathOnly: {
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "path_only.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "path_only.len");
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len, out_ptr, out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_path_only()),
                           c.get_req_path_only(),
                           args,
                           4,
                           "");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "path_only.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "path_only.l");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "path_only.s.ptr");
            strval = LLVMBuildInsertValue(c.builder,
                                          strval,
                                          LLVMBuildZExt(c.builder, l, c.i64_ty, "path_only.l.wide"),
                                          1,
                                          "path_only.s.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::WsForward:
        case rir::Opcode::WsClose: {
            const bool kForward = inst.op == rir::Opcode::WsForward;
            LLVMValueRef payload = c.get_value(inst.operands[kForward ? 0 : 1]);
            LLVMValueRef ptr = LLVMBuildExtractValue(c.builder, payload, 0, "ws.output.ptr");
            LLVMValueRef len = LLVMBuildExtractValue(c.builder, payload, 1, "ws.output.len");
            LLVMTypeRef params_forward[] = {c.ptr_ty, c.ptr_ty, c.i64_ty, c.i8_ty};
            LLVMTypeRef params_close[] = {c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty};
            LLVMTypeRef ft =
                LLVMFunctionType(c.i32_ty, kForward ? params_forward : params_close, 4, 0);
            const char* name = kForward ? "rut_helper_ws_forward" : "rut_helper_ws_close";
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, name);
            if (!fn) fn = LLVMAddFunction(c.llvm_mod, name, ft);
            LLVMValueRef args_forward[] = {
                c.param_conn, ptr, len, LLVMConstInt(c.i8_ty, unsigned_bits(inst.imm.i32_val), 0)};
            LLVMValueRef close_code = kForward ? nullptr : c.get_value(inst.operands[0]);
            if (!kForward && LLVMTypeOf(close_code) == c.i32_ty)
                close_code = LLVMBuildSExt(c.builder, close_code, c.i64_ty, "ws.close.code");
            LLVMValueRef args_close[] = {c.param_conn, close_code, ptr, len};
            c.set_value(
                inst.result,
                LLVMBuildCall2(
                    c.builder, ft, fn, kForward ? args_forward : args_close, 4, "ws.output"));
            break;
        }
        case rir::Opcode::WsMessageField: {
            const auto kField = static_cast<WsMessageFieldId>(inst.imm.i32_val);
            LLVMValueRef value = nullptr;
            if (kField == WsMessageFieldId::CloseReason ||
                kField == WsMessageFieldId::CloseUpstreamReason) {
                LLVMTypeRef params[] = {c.ptr_ty, c.i32_ty, c.ptr_ty, c.ptr_ty};
                LLVMTypeRef type =
                    LLVMFunctionType(LLVMVoidTypeInContext(c.llvm_ctx), params, 4, 0);
                LLVMValueRef helper =
                    LLVMGetNamedFunction(c.llvm_mod, "rut_helper_ws_close_reason");
                if (!helper)
                    helper = LLVMAddFunction(c.llvm_mod, "rut_helper_ws_close_reason", type);
                LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "close.reason.ptr");
                LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "close.reason.len");
                LLVMValueRef args[] = {
                    c.param_conn, LLVMConstInt(c.i32_ty, std::to_underlying(kField), 0), ptr, len};
                LLVMBuildCall2(c.builder, type, helper, args, 4, "");
                value = LLVMGetUndef(c.str_ty);
                value = LLVMBuildInsertValue(
                    c.builder,
                    value,
                    LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "close.reason.data"),
                    0,
                    "close.reason");
                value = LLVMBuildInsertValue(
                    c.builder,
                    value,
                    LLVMBuildLoad2(c.builder, c.i64_ty, len, "close.reason.size"),
                    1,
                    "close.reason");
            } else if (kField == WsMessageFieldId::ConnectionSubprotocol) {
                LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty};
                LLVMTypeRef type =
                    LLVMFunctionType(LLVMVoidTypeInContext(c.llvm_ctx), params, 3, 0);
                LLVMValueRef helper =
                    LLVMGetNamedFunction(c.llvm_mod, "rut_helper_ws_connection_subprotocol");
                if (!helper)
                    helper =
                        LLVMAddFunction(c.llvm_mod, "rut_helper_ws_connection_subprotocol", type);
                LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "connection.protocol.ptr");
                LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "connection.protocol.len");
                LLVMValueRef args[] = {c.param_conn, ptr, len};
                LLVMBuildCall2(c.builder, type, helper, args, 3, "");
                value = LLVMGetUndef(c.str_ty);
                value = LLVMBuildInsertValue(
                    c.builder,
                    value,
                    LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "connection.protocol.data"),
                    0,
                    "connection.protocol");
                value = LLVMBuildInsertValue(
                    c.builder,
                    value,
                    LLVMBuildLoad2(c.builder, c.i64_ty, len, "connection.protocol.size"),
                    1,
                    "connection.protocol");
            } else if (kField == WsMessageFieldId::ConnectionRemoteAddr ||
                       kField == WsMessageFieldId::ConnectionRemotePort ||
                       kField == WsMessageFieldId::ConnectionIsTls ||
                       kField == WsMessageFieldId::CloseCode ||
                       kField == WsMessageFieldId::CloseUpstreamCode ||
                       kField == WsMessageFieldId::CloseWasClean) {
                LLVMTypeRef params[] = {c.ptr_ty, c.i32_ty};
                LLVMTypeRef type = LLVMFunctionType(c.i32_ty, params, 2, 0);
                LLVMValueRef helper =
                    LLVMGetNamedFunction(c.llvm_mod, "rut_helper_ws_connection_scalar");
                if (!helper)
                    helper = LLVMAddFunction(c.llvm_mod, "rut_helper_ws_connection_scalar", type);
                LLVMValueRef args[] = {c.param_conn,
                                       LLVMConstInt(c.i32_ty, std::to_underlying(kField), 0)};
                value = LLVMBuildCall2(c.builder, type, helper, args, 2, "connection.scalar");
                if (ws_message_field_is_bool(kField))
                    value = LLVMBuildICmp(c.builder,
                                          LLVMIntNE,
                                          value,
                                          LLVMConstInt(c.i32_ty, 0, 0),
                                          "connection.tls");
            } else if (kField == WsMessageFieldId::Payload) {
                value = LLVMGetUndef(c.str_ty);
                value = LLVMBuildInsertValue(c.builder, value, c.param_req_data, 0, "msg.ptr");
                // The callback ABI carries this in a 64-bit register already;
                // preserve its signed i64 shape so malformed negative carriers
                // are rejected by the comparison validity proof.
                value = LLVMBuildInsertValue(c.builder, value, c.param_req_len, 1, "msg.len");
            } else if (kField == WsMessageFieldId::Length) {
                value = c.param_req_len;
            } else {
                const bool kDirection =
                    kField == WsMessageFieldId::Direction || kField == WsMessageFieldId::FromClient;
                LLVMValueRef flag = LLVMBuildICmp(
                    c.builder,
                    kDirection ? LLVMIntNE : LLVMIntEQ,
                    kDirection ? c.param_ws_from_client : c.param_ws_opcode,
                    LLVMConstInt(
                        c.i8_ty, kDirection ? 0 : (kField == WsMessageFieldId::IsText ? 1 : 2), 0),
                    "msg.flag");
                if (kField == WsMessageFieldId::Kind || kField == WsMessageFieldId::Direction) {
                    value = LLVMBuildSelect(c.builder,
                                            flag,
                                            LLVMConstInt(c.i32_ty, kDirection ? 0 : 1, 0),
                                            LLVMConstInt(c.i32_ty, kDirection ? 1 : 0, 0),
                                            "msg.case");
                } else {
                    value = flag;
                }
            }
            c.set_value(inst.result, value);
            break;
        }
        case rir::Opcode::ReqBody: {
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "body.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "body.len");
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len, out_ptr, out_len};
            LLVMBuildCall2(
                c.builder, LLVMGlobalGetValueType(c.get_req_body()), c.get_req_body(), args, 4, "");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "body.p");
            LLVMValueRef l = LLVMBuildZExt(c.builder,
                                           LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "body.l"),
                                           c.i64_ty,
                                           "body.l.wide");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "body.s.ptr");
            strval = LLVMBuildInsertValue(c.builder, strval, l, 1, "body.s.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::ReqHttpVersion: {
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "http_version.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "http_version.len");
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len, out_ptr, out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_http_version()),
                           c.get_req_http_version(),
                           args,
                           4,
                           "");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "http_version.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "http_version.l");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "http_version.s.ptr");
            strval =
                LLVMBuildInsertValue(c.builder,
                                     strval,
                                     LLVMBuildZExt(c.builder, l, c.i64_ty, "http_version.l.wide"),
                                     1,
                                     "http_version.s.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::ReqKeepAlive:
        case rir::Opcode::ReqChunked:
        case rir::Opcode::ReqHasContentLength:
        case rir::Opcode::ReqHttp10:
        case rir::Opcode::ReqHttp11: {
            const u8 flag = inst.op == rir::Opcode::ReqKeepAlive          ? 0
                            : inst.op == rir::Opcode::ReqChunked          ? 1
                            : inst.op == rir::Opcode::ReqHasContentLength ? 2
                            : inst.op == rir::Opcode::ReqHttp10           ? 3
                                                                          : 4;
            LLVMValueRef args[] = {
                c.param_req_data, c.param_req_len, LLVMConstInt(c.i8_ty, flag, 0)};
            LLVMValueRef v = LLVMBuildCall2(c.builder,
                                            LLVMGlobalGetValueType(c.get_req_flag()),
                                            c.get_req_flag(),
                                            args,
                                            3,
                                            flag == 0   ? "keep_alive"
                                            : flag == 1 ? "chunked"
                                            : flag == 2 ? "has_content_length"
                                            : flag == 3 ? "http10"
                                                        : "http11");
            LLVMValueRef b =
                LLVMBuildICmp(c.builder, LLVMIntNE, v, LLVMConstInt(c.i8_ty, 0, 0), "req.flag");
            c.set_value(inst.result, b);
            break;
        }
        case rir::Opcode::ReqMethod: {
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len};
            LLVMValueRef v = LLVMBuildCall2(c.builder,
                                            LLVMGlobalGetValueType(c.get_req_method()),
                                            c.get_req_method(),
                                            args,
                                            2,
                                            "method");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ResumeEventKind: {
            LLVMValueRef off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, resume_event_kind), 0);
            LLVMValueRef ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "ev.kind.ptr");
            LLVMValueRef v = LLVMBuildLoad2(c.builder, c.i32_ty, ptr, "ev.kind");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ResumeEventResult: {
            LLVMValueRef off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, resume_event_result), 0);
            LLVMValueRef ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "ev.result.ptr");
            LLVMValueRef v = LLVMBuildLoad2(c.builder, c.i32_ty, ptr, "ev.result");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::CtxSlotCount: {
            auto off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, slot_count), 0);
            auto ptr = LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "frame.count.ptr");
            c.set_value(inst.result, LLVMBuildLoad2(c.builder, c.i32_ty, ptr, "frame.count"));
            break;
        }
        case rir::Opcode::CtxLoadSlotScalar:
        case rir::Opcode::CtxStoreSlotScalar: {
            range_int<kPersistentLocalSlotBase, kMaxJitHandlerSlots> slot;
            if (!slot.try_set(inst.imm.i32_val)) RUT_TRAP("invalid JIT persistent scalar slot");
            auto off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, slot_count), 0);
            auto count_ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "frame.count.ptr");
            auto count = LLVMBuildLoad2(c.builder, c.i32_ty, count_ptr, "frame.count");
            const bool load = inst.op == rir::Opcode::CtxLoadSlotScalar;
            auto id = load ? inst.result : inst.operands[0];
            auto type = c.cur_fn->values[id.id].type;
            const bool compact_i64 = type->kind == rir::TypeKind::Int && inst.compact_i64_slot;
            const bool two_slots =
                rir::persistent_scalar_slot_width(type->kind, inst.compact_i64_slot) == 2;
            auto ty = compact_i64 ? c.i64_ty : c.map_type(type);
            auto last = slot;
            if (two_slots && !last.try_set((slot + range_constant<1>()).value()))
                RUT_TRAP("JIT persistent scalar exceeds the handler frame");
            auto available = LLVMBuildICmp(c.builder,
                                           LLVMIntUGT,
                                           count,
                                           LLVMConstInt(c.i32_ty, last.to_u64(), 0),
                                           "frame.available");
            const auto byte_offset =
                range_constant<sizeof(HandlerCtx)>() + slot.scaled_by<sizeof(u64)>();
            off = LLVMConstInt(c.i64_ty, byte_offset.to_u64(), 0);
            auto ptr = LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "frame.slot.ptr");
            auto selected =
                LLVMBuildSelect(c.builder, available, ptr, c.ctx_store_sink, "frame.safe.ptr");
            if (load) {
                LLVMBuildStore(c.builder, LLVMConstNull(ty), c.ctx_store_sink);
                auto value = LLVMBuildLoad2(c.builder, ty, selected, "frame.scalar");
                LLVMSetAlignment(value, 8);
                if (compact_i64 && c.value_int_repr(id) == IntRepr::I128) {
                    value = LLVMBuildSExt(
                        c.builder, value, LLVMInt128TypeInContext(c.llvm_ctx), "frame.scalar.i128");
                }
                c.set_value(id, value);
            } else {
                auto value = compact_i64 ? c.get_int_value(id, IntRepr::I64) : c.get_value(id);
                if (LLVMGetIntTypeWidth(ty) < 64)
                    value = LLVMBuildIntCast2(
                        c.builder,
                        value,
                        c.i64_ty,
                        type->kind != rir::TypeKind::Bool && !unsigned_integer(type->kind),
                        "frame.scalar64");
                auto stored = LLVMBuildStore(c.builder, value, selected);
                LLVMSetAlignment(stored, 8);
            }
            break;
        }
        case rir::Opcode::CtxLoadSlotI32: {
            const auto slot_range =
                bounded_remainder<(u64{1} << 32u)>(unsigned_bits(inst.imm.i32_val));
            const auto slot = slot_range.to_u64();
            LLVMValueRef count_off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, slot_count), 0);
            LLVMValueRef count_ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &count_off, 1, "ctx.slot.count.ptr");
            LLVMValueRef count = LLVMBuildLoad2(c.builder, c.i32_ty, count_ptr, "ctx.slot.count");
            LLVMValueRef has_slot = LLVMBuildICmp(
                c.builder, LLVMIntUGT, count, LLVMConstInt(c.i32_ty, slot, 0), "ctx.has.slot");

            const auto byte_offset =
                range_constant<sizeof(HandlerCtx)>() + slot_range.scaled_by<sizeof(u64)>();
            LLVMValueRef off = LLVMConstInt(c.i64_ty, byte_offset.to_u64(), 0);
            LLVMValueRef ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "ctx.slot.ptr");
            LLVMTypeRef slot_i64_ptr_ty = LLVMPointerType(c.i64_ty, 0);
            LLVMValueRef slot_i64_ptr =
                LLVMBuildBitCast(c.builder, ptr, slot_i64_ptr_ty, "ctx.slot.ptr64");

            LLVMTypeRef fallback_ptr_ty = LLVMPointerType(c.i32_ty, 0);
            LLVMValueRef fallback_ptr = nullptr;
            if ((slot & 1u) == 0) {
                LLVMValueRef kind_off =
                    LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, resume_event_kind), 0);
                LLVMValueRef kind_ptr =
                    LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &kind_off, 1, "ev.kind.ptr");
                fallback_ptr = LLVMBuildBitCast(
                    c.builder, kind_ptr, fallback_ptr_ty, "ctx.slot.fallback.ptr32");
            } else {
                LLVMValueRef result_off =
                    LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, resume_event_result), 0);
                LLVMValueRef result_ptr =
                    LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &result_off, 1, "ev.result.ptr");
                fallback_ptr = LLVMBuildBitCast(
                    c.builder, result_ptr, fallback_ptr_ty, "ctx.slot.fallback.ptr32");
            }
            LLVMValueRef fallback_i32 =
                LLVMBuildLoad2(c.builder, c.i32_ty, fallback_ptr, "ctx.slot.fallback");
            LLVMValueRef fallback_i64 =
                LLVMBuildZExt(c.builder, fallback_i32, c.i64_ty, "ctx.slot.fallback64");
            LLVMBuildStore(c.builder, fallback_i64, c.ctx_store_sink);
            LLVMValueRef selected_ptr = LLVMBuildSelect(
                c.builder, has_slot, slot_i64_ptr, c.ctx_store_sink, "ctx.slot.ptr.sel");
            LLVMValueRef slot_i64 = LLVMBuildLoad2(c.builder, c.i64_ty, selected_ptr, "ctx.slot64");
            LLVMValueRef v = LLVMBuildTrunc(c.builder, slot_i64, c.i32_ty, "ctx.slot.value");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::StrSplit: {
            const auto kText = c.get_value(inst.operand(0));
            const auto kSeparator = c.get_value(inst.operand(1));
            LLVMTypeRef parameters[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty};
            const auto kType = LLVMFunctionType(c.ptr_ty, parameters, 6, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_str_split");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_str_split", kType);
            LLVMValueRef arguments[] = {
                c.param_conn,
                c.param_arena,
                LLVMBuildExtractValue(c.builder, kText, 0, "split.text"),
                LLVMBuildExtractValue(c.builder, kText, 1, "split.length"),
                LLVMBuildExtractValue(c.builder, kSeparator, 0, "split.separator"),
                LLVMBuildExtractValue(c.builder, kSeparator, 1, "split.separator.length")};
            const auto kPointer =
                LLVMBuildCall2(c.builder, kType, helper, arguments, 6, "split.fields");
            const auto kHas =
                LLVMBuildICmp(c.builder, LLVMIntNE, kPointer, LLVMConstNull(c.ptr_ty), "split.has");
            auto result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result = LLVMBuildInsertValue(
                c.builder, result, LLVMBuildZExt(c.builder, kHas, c.i8_ty, ""), 0, "");
            result = LLVMBuildInsertValue(c.builder, result, kPointer, 1, "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::ReqHeaderAll:
        case rir::Opcode::ReqQueryAll: {
            const char* name = inst.op == rir::Opcode::ReqQueryAll ? "rut_helper_req_query_all"
                                                                   : "rut_helper_req_header_all";
            LLVMTypeRef parameters[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty, c.i32_ty, c.ptr_ty, c.i32_ty};
            const auto type = LLVMFunctionType(c.ptr_ty, parameters, 6, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, name);
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, name, type);
            LLVMValueRef arguments[] = {c.param_conn,
                                        c.param_arena,
                                        c.param_req_data,
                                        c.param_req_len,
                                        c.make_global_str(inst.imm.str_val, "hdr.all.name"),
                                        LLVMConstInt(c.i32_ty, inst.imm.str_val.len.to_u64(), 0)};
            const auto pointer =
                LLVMBuildCall2(c.builder, type, helper, arguments, 6, "header.all");
            const auto has = LLVMBuildICmp(
                c.builder, LLVMIntNE, pointer, LLVMConstNull(c.ptr_ty), "header.all.has");
            auto result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result = LLVMBuildInsertValue(
                c.builder, result, LLVMBuildZExt(c.builder, has, c.i8_ty, ""), 0, "");
            result = LLVMBuildInsertValue(c.builder, result, pointer, 1, "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::ReqHeaderCount:
        case rir::Opcode::ReqQueryCount: {
            const bool is_query = inst.op == rir::Opcode::ReqQueryCount;
            LLVMValueRef name =
                c.make_global_str(inst.imm.str_val, is_query ? "qry.count.name" : "hdr.count.name");
            LLVMValueRef args[] = {c.param_req_data,
                                   c.param_req_len,
                                   name,
                                   LLVMConstInt(c.i32_ty, inst.imm.str_val.len.to_u64(), 0)};
            LLVMValueRef fn = is_query ? c.get_req_query_count() : c.get_req_header_count();
            c.set_value(
                inst.result,
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 4, "header.count"));
            break;
        }
        case rir::Opcode::ReqHeaderAt:
        case rir::Opcode::ReqQueryAt: {
            const bool is_query = inst.op == rir::Opcode::ReqQueryAt;
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr =
                c.make_global_str(name, is_query ? "qry.at.name" : "hdr.at.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef idx = c.get_value(inst.operands[0]);
            const auto index_kind = c.cur_fn->values[inst.operands[0].id].type->kind;
            if (index_kind == rir::TypeKind::Int) {
                auto wide_ty = LLVMInt128TypeInContext(c.llvm_ctx);
                auto max_i64 = LLVMConstInt(wide_ty, 9223372036854775807ULL, 0);
                auto wide = idx;
                auto valid = LLVMBuildICmp(c.builder, LLVMIntULE, wide, max_i64, "idx.i64");
                auto invalid = LLVMConstAllOnes(wide_ty);
                auto bounded = LLVMBuildSelect(c.builder, valid, wide, invalid, "idx.safe");
                idx = LLVMBuildIntCast2(c.builder, bounded, c.i64_ty, 1, "idx.narrow");
            } else if (index_kind == rir::TypeKind::I32)
                idx = LLVMBuildSExt(c.builder, idx, c.i64_ty, "idx.i64");
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "at.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "at.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "at.len");
            LLVMValueRef args[] = {c.param_req_data,
                                   c.param_req_len,
                                   name_ptr,
                                   name_len,
                                   idx,
                                   out_has,
                                   out_ptr,
                                   out_len};
            LLVMValueRef fn = is_query ? c.get_req_query_at() : c.get_req_header_at();
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 8, "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "p");
            LLVMValueRef l32 = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "l");
            LLVMValueRef l = LLVMBuildZExt(c.builder, l32, c.i64_ty, "l.wide");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "opt.ptr");
            opt = LLVMBuildInsertValue(c.builder, opt, l, 2, "opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqUniqueHeader:
        case rir::Opcode::ReqHeader: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "hdr.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "hdr.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "hdr.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "hdr.len");
            LLVMValueRef args[] = {
                c.param_req_data, c.param_req_len, name_ptr, name_len, out_has, out_ptr, out_len};
            LLVMValueRef fn = inst.op == rir::Opcode::ReqUniqueHeader ? c.get_req_unique_header()
                                                                      : c.get_req_header();
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 7, "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "p");
            LLVMValueRef l32 = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "l");
            LLVMValueRef l = LLVMBuildZExt(c.builder, l32, c.i64_ty, "l.wide");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "opt.ptr");
            opt = LLVMBuildInsertValue(c.builder, opt, l, 2, "opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqSetHash: {
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef seed = c.get_value(inst.operands[1]);
            const bool ip = c.cur_fn->values[inst.operands[0].id].type->kind == rir::TypeKind::IP;
            LLVMValueRef args[] = {
                c.param_conn,
                ip ? LLVMConstNull(c.ptr_ty) : LLVMBuildExtractValue(c.builder, key, 0, "hash.key"),
                ip ? LLVMConstInt(c.i64_ty, 4, 0)
                   : LLVMBuildExtractValue(c.builder, key, 1, "hash.len"),
                LLVMBuildExtractValue(c.builder, seed, 0, "hash.seed"),
                LLVMBuildExtractValue(c.builder, seed, 1, "hash.seed.len"),
                ip ? key : LLVMConstInt(c.i32_ty, 0, 0),
                LLVMConstInt(c.i32_ty, ip ? 2 : 1, 0),
                c.param_req_data,
                c.param_req_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_set_hash()),
                           c.get_req_set_hash(),
                           args,
                           9,
                           "");
            break;
        }
        case rir::Opcode::ReqSetPath: {
            // operands[0] is the new path (a Str value, e.g. a ConstStr). Record
            // it on the connection via the runtime helper; the proxy rewrites the
            // outbound request line from it before forwarding.
            LLVMValueRef path = c.get_value(inst.operands[0]);
            LLVMValueRef p = LLVMBuildExtractValue(c.builder, path, 0, "setpath.ptr");
            LLVMValueRef l = LLVMBuildExtractValue(c.builder, path, 1, "setpath.len");
            LLVMValueRef args[] = {c.param_conn, p, l};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_set_path(inst.imm.i32_val != 0)),
                           c.get_req_set_path(inst.imm.i32_val != 0),
                           args,
                           3,
                           "");
            break;
        }
        case rir::Opcode::ReqSetBody: {
            // Replace the fully buffered Content-Length request body in place.
            // The helper copies owned values and fails closed for unsupported
            // framing; forwarding checks the recorded failure.
            LLVMValueRef body = c.get_value(inst.operands[0]);
            LLVMValueRef p = LLVMBuildExtractValue(c.builder, body, 0, "setbody.ptr");
            LLVMValueRef l = LLVMBuildExtractValue(c.builder, body, 1, "setbody.len");
            LLVMValueRef args[] = {c.param_conn, p, l};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_set_body(inst.imm.i32_val != 0)),
                           c.get_req_set_body(inst.imm.i32_val != 0),
                           args,
                           3,
                           "");
            break;
        }
        case rir::Opcode::ReqSetTargetTransform: {
            // Preserve forged negative i32 immediates as unsigned bits; the
            // helper records them as a fail-closed sentinel rather than
            // collapsing them into the no-effect state.
            LLVMValueRef id =
                LLVMConstInt(c.i32_ty, low32_bits(inst.imm.i32_val), /*SignExtend=*/0);
            LLVMValueRef args[] = {c.param_conn, id};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_set_target_transform()),
                           c.get_req_set_target_transform(),
                           args,
                           2,
                           "");
            break;
        }
        case rir::Opcode::ReqSetHeader:
        case rir::Opcode::ReqSetOwnedHeader:
        case rir::Opcode::ReqAddOwnedHeader: {
            // imm.str_val is the header name (a literal); operands[0] is the value
            // (a Str register). Record both on the connection; the proxy injects or
            // replaces the line in the outbound request before forwarding.
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "setheader.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef value = c.get_value(inst.operands[0]);
            LLVMValueRef vptr = LLVMBuildExtractValue(c.builder, value, 0, "setheader.vptr");
            LLVMValueRef vlen = LLVMBuildExtractValue(c.builder, value, 1, "setheader.vlen");
            if (inst.op == rir::Opcode::ReqSetOwnedHeader ||
                inst.op == rir::Opcode::ReqAddOwnedHeader) {
                LLVMValueRef helper = inst.op == rir::Opcode::ReqAddOwnedHeader
                                          ? c.get_req_add_owned_header()
                                          : c.get_req_set_owned_header();
                LLVMValueRef args[] = {c.param_conn, c.param_arena, name_ptr, name_len, vptr, vlen};
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 6, "");
            } else {
                LLVMValueRef args[] = {c.param_conn, name_ptr, name_len, vptr, vlen};
                LLVMBuildCall2(c.builder,
                               LLVMGlobalGetValueType(c.get_req_set_header()),
                               c.get_req_set_header(),
                               args,
                               5,
                               "");
            }
            break;
        }
        case rir::Opcode::ReqAddHeader: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "addheader.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef value = c.get_value(inst.operands[0]);
            LLVMValueRef vptr = LLVMBuildExtractValue(c.builder, value, 0, "addheader.vptr");
            LLVMValueRef vlen = LLVMBuildExtractValue(c.builder, value, 1, "addheader.vlen");
            LLVMValueRef args[] = {c.param_conn, name_ptr, name_len, vptr, vlen};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_add_header()),
                           c.get_req_add_header(),
                           args,
                           5,
                           "");
            break;
        }
        case rir::Opcode::ReqRemoveHeader: {
            const Str name = inst.imm.str_val;
            LLVMValueRef args[] = {c.param_conn,
                                   c.make_global_str(name, "removeheader.name"),
                                   LLVMConstInt(c.i32_ty, name.len.to_u64(), 0)};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_remove_header()),
                           c.get_req_remove_header(),
                           args,
                           3,
                           "");
            break;
        }
        case rir::Opcode::RespSetHeader:
        case rir::Opcode::RespAddHeader: {
            const bool add = inst.op == rir::Opcode::RespAddHeader;
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, add ? "respadd.name" : "respset.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef value = c.get_value(inst.operands[0]);
            const bool optional =
                !add && c.cur_fn->values[inst.operands[0].id].type->kind == rir::TypeKind::Optional;
            if (optional) {
                LLVMValueRef args[] = {c.param_conn,
                                       name_ptr,
                                       name_len,
                                       LLVMBuildExtractValue(c.builder, value, 1, "resp.vptr"),
                                       LLVMBuildExtractValue(c.builder, value, 2, "resp.vlen"),
                                       LLVMBuildExtractValue(c.builder, value, 0, "resp.present")};
                LLVMValueRef helper = c.get_resp_set_optional_header();
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 6, "");
                break;
            }
            LLVMValueRef vptr = LLVMBuildExtractValue(c.builder, value, 0, "resp.vptr");
            LLVMValueRef vlen = LLVMBuildExtractValue(c.builder, value, 1, "resp.vlen");
            LLVMValueRef args[] = {c.param_conn, name_ptr, name_len, vptr, vlen};
            LLVMValueRef helper = add ? c.get_resp_add_header() : c.get_resp_set_header();
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 5, "");
            break;
        }
        case rir::Opcode::RespRemoveHeader: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "respremove.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef args[] = {c.param_conn, name_ptr, name_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_resp_remove_header()),
                           c.get_resp_remove_header(),
                           args,
                           3,
                           "");
            break;
        }
        case rir::Opcode::RespCommitHeaders: {
            LLVMValueRef args[] = {c.param_conn};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_resp_commit_headers()),
                           c.get_resp_commit_headers(),
                           args,
                           1,
                           "");
            break;
        }
        case rir::Opcode::RespHeader: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "respheader.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef fallback = c.get_value(inst.operands[0]);
            LLVMValueRef fallback_has =
                LLVMBuildExtractValue(c.builder, fallback, 0, "resp.fb.has");
            LLVMValueRef fallback_ptr =
                LLVMBuildExtractValue(c.builder, fallback, 1, "resp.fb.ptr");
            LLVMValueRef fallback_len =
                LLVMBuildExtractValue(c.builder, fallback, 2, "resp.fb.len");
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "resp.hdr.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "resp.hdr.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i64_ty, "resp.hdr.len");
            LLVMValueRef args[] = {c.param_conn,
                                   name_ptr,
                                   name_len,
                                   fallback_has,
                                   fallback_ptr,
                                   fallback_len,
                                   out_has,
                                   out_ptr,
                                   out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_resp_header()),
                           c.get_resp_header(),
                           args,
                           9,
                           "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "resp.h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "resp.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i64_ty, out_len, "resp.l");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "resp.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "resp.opt.ptr");
            opt = LLVMBuildInsertValue(c.builder, opt, l, 2, "resp.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqParam: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "param.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "param.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "param.len");
            LLVMValueRef args[] = {c.param_ctx, name_ptr, name_len, out_ptr, out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_param()),
                           c.get_req_param(),
                           args,
                           5,
                           "");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "p");
            LLVMValueRef l32 = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "l");
            LLVMValueRef l = LLVMBuildZExt(c.builder, l32, c.i64_ty, "l.wide");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "param.s.ptr");
            strval = LLVMBuildInsertValue(c.builder, strval, l, 1, "param.s.len");
            c.set_value(inst.result, strval);
            break;
        }
        case rir::Opcode::ReqCookie:
        case rir::Opcode::ReqUniqueCookie: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "cookie.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "cookie.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "cookie.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "cookie.len");
            LLVMValueRef args[] = {
                c.param_req_data, c.param_req_len, name_ptr, name_len, out_has, out_ptr, out_len};
            LLVMValueRef helper = inst.op == rir::Opcode::ReqUniqueCookie
                                      ? c.get_req_unique_cookie()
                                      : c.get_req_cookie();
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 7, "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "cookie.h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "cookie.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "cookie.l");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "cookie.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "cookie.opt.ptr");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildZExt(c.builder, l, c.i64_ty, "cookie.l.wide"),
                                       2,
                                       "cookie.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqQuery: {
            Str name = inst.imm.str_val;
            LLVMValueRef name_ptr = c.make_global_str(name, "query.name");
            LLVMValueRef name_len = LLVMConstInt(c.i32_ty, name.len.to_u64(), 0);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "query.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "query.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "query.len");
            LLVMValueRef args[] = {
                c.param_req_data, c.param_req_len, name_ptr, name_len, out_has, out_ptr, out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_query()),
                           c.get_req_query(),
                           args,
                           7,
                           "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "query.h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "query.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "query.l");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "query.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "query.opt.ptr");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildZExt(c.builder, l, c.i64_ty, "query.l.wide"),
                                       2,
                                       "query.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqQueryString: {
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "query_string.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "query_string.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i32_ty, "query_string.len");
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len, out_has, out_ptr, out_len};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_req_query_string()),
                           c.get_req_query_string(),
                           args,
                           5,
                           "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "query_string.h");
            LLVMValueRef p = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "query_string.p");
            LLVMValueRef l = LLVMBuildLoad2(c.builder, c.i32_ty, out_len, "query_string.l");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "query_string.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "query_string.opt.ptr");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildZExt(c.builder, l, c.i64_ty, "query_string.l.wide"),
                                       2,
                                       "query_string.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqConnectionScalar: {
            LLVMTypeRef params[] = {c.ptr_ty, c.i32_ty};
            LLVMTypeRef type = LLVMFunctionType(c.i32_ty, params, 2, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_req_connection_scalar");
            if (fn == nullptr)
                fn = LLVMAddFunction(c.llvm_mod, "rut_helper_req_connection_scalar", type);
            LLVMValueRef args[] = {c.param_conn,
                                   LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 0)};
            LLVMValueRef value = LLVMBuildCall2(c.builder, type, fn, args, 2, "connection.scalar");
            if (inst.imm.i32_val == 2)
                value = LLVMBuildICmp(
                    c.builder, LLVMIntNE, value, LLVMConstInt(c.i32_ty, 0, 0), "connection.tls");
            c.set_value(inst.result, value);
            break;
        }
        case rir::Opcode::ReqRoutingString: {
            LLVMTypeRef params[] = {
                c.ptr_ty, c.ptr_ty, c.i32_ty, c.i32_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef type = LLVMFunctionType(c.void_ty, params, 7, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_req_routing_string");
            if (fn == nullptr)
                fn = LLVMAddFunction(c.llvm_mod, "rut_helper_req_routing_string", type);
            LLVMValueRef has = LLVMBuildAlloca(c.builder, c.i8_ty, "routing.has");
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "routing.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i32_ty, "routing.len");
            LLVMValueRef args[] = {c.param_conn,
                                   c.param_req_data,
                                   c.param_req_len,
                                   LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 0),
                                   has,
                                   ptr,
                                   len};
            LLVMBuildCall2(c.builder, type, fn, args, 7, "");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.i8_ty, has, "routing.h"),
                                       0,
                                       "routing.opt.has");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "routing.p"),
                                       1,
                                       "routing.opt.ptr");
            opt = LLVMBuildInsertValue(
                c.builder,
                opt,
                LLVMBuildZExt(c.builder,
                              LLVMBuildLoad2(c.builder, c.i32_ty, len, "routing.l"),
                              c.i64_ty,
                              "routing.l.wide"),
                2,
                "routing.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqTlsClientCertSha256: {
            LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef type = LLVMFunctionType(c.void_ty, params, 4, 0);
            LLVMValueRef fn =
                LLVMGetNamedFunction(c.llvm_mod, "rut_helper_req_tls_client_cert_sha256");
            if (fn == nullptr)
                fn = LLVMAddFunction(c.llvm_mod, "rut_helper_req_tls_client_cert_sha256", type);
            LLVMValueRef has = LLVMBuildAlloca(c.builder, c.i8_ty, "tls_fingerprint.has");
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "tls_fingerprint.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i32_ty, "tls_fingerprint.len");
            LLVMValueRef args[] = {c.param_conn, has, ptr, len};
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 4, "");
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.i8_ty, has, "tls_fingerprint.h"),
                                       0,
                                       "tls_fingerprint.opt.has");
            opt =
                LLVMBuildInsertValue(c.builder,
                                     opt,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "tls_fingerprint.p"),
                                     1,
                                     "tls_fingerprint.opt.ptr");
            opt = LLVMBuildInsertValue(
                c.builder,
                opt,
                LLVMBuildZExt(c.builder,
                              LLVMBuildLoad2(c.builder, c.i32_ty, len, "tls_fingerprint.l"),
                              c.i64_ty,
                              "tls_fingerprint.l.wide"),
                2,
                "tls_fingerprint.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::ReqRemoteAddr: {
            LLVMValueRef args[] = {c.param_conn};
            LLVMValueRef v = LLVMBuildCall2(c.builder,
                                            LLVMGlobalGetValueType(c.get_req_remote_addr()),
                                            c.get_req_remote_addr(),
                                            args,
                                            1,
                                            "addr");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::ReqContentLength: {
            LLVMValueRef args[] = {c.param_req_data, c.param_req_len};
            LLVMValueRef v = LLVMBuildCall2(c.builder,
                                            LLVMGlobalGetValueType(c.get_req_content_length()),
                                            c.get_req_content_length(),
                                            args,
                                            2,
                                            "content_length");
            c.set_value(inst.result, v);
            break;
        }

        case rir::Opcode::HttpOriginListAllows:
        case rir::Opcode::HttpTokenListAllows: {
            LLVMValueRef allowed = c.get_value(inst.operand(0));
            LLVMValueRef requested = c.get_value(inst.operand(1));
            LLVMValueRef args[] = {
                LLVMBuildExtractValue(c.builder, allowed, 0, "tokens.ptr"),
                LLVMBuildExtractValue(c.builder, allowed, 1, "tokens.len"),
                LLVMBuildExtractValue(c.builder, requested, 0, "tokens.ptr"),
                LLVMBuildExtractValue(c.builder, requested, 1, "tokens.len"),
                LLVMBuildZExt(c.builder, c.get_value(inst.operand(2)), c.i8_ty, "tokens.case")};
            LLVMValueRef fn = inst.op == rir::Opcode::HttpOriginListAllows
                                  ? c.get_http_origin_list_allows()
                                  : c.get_http_token_list_allows();
            LLVMValueRef result =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 5, "tokens");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, result, LLVMConstInt(c.i8_ty, 0, 0), "tokens.bool"));
            break;
        }
        case rir::Opcode::HmacSha256Matches: {
            LLVMValueRef args[8];
            for (u32 i = 0; i < 4; ++i) {
                LLVMValueRef value = c.get_value(inst.operand(i));
                const auto kArgIndex = range_int{i}.scaled_by<2>();
                args[kArgIndex.index()] = LLVMBuildExtractValue(c.builder, value, 0, "hmac.ptr");
                args[(kArgIndex + range_constant<1>()).index()] =
                    LLVMBuildExtractValue(c.builder, value, 1, "hmac.len");
            }
            LLVMValueRef fn = c.get_hmac_sha256_matches();
            LLVMValueRef result =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 8, "hmac");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, result, LLVMConstInt(c.i8_ty, 0, 0), "hmac.bool"));
            break;
        }
        case rir::Opcode::StandardWebhookValid: {
            LLVMValueRef args[10];
            for (u32 i = 0; i < 5; ++i) {
                LLVMValueRef value = c.get_value(inst.operand(i));
                const auto kArgIndex = range_int{i}.scaled_by<2>();
                args[kArgIndex.index()] = LLVMBuildExtractValue(c.builder, value, 0, "hmac.ptr");
                args[(kArgIndex + range_constant<1>()).index()] =
                    LLVMBuildExtractValue(c.builder, value, 1, "hmac.len");
            }
            LLVMValueRef fn = c.get_standard_webhook_valid();
            LLVMValueRef result =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 10, "hmac");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, result, LLVMConstInt(c.i8_ty, 0, 0), "hmac.bool"));
            break;
        }
        case rir::Opcode::SignedRequestValid: {
            LLVMValueRef args[15];
            args[0] = c.get_value(inst.operand(0));
            for (const auto i : checked_index_range<7>::constant<7>()) {
                LLVMValueRef value =
                    c.get_value(inst.operand((i + range_constant<1>()).to<unsigned>()));
                const auto pair = i.scaled_by<2>();
                (pair + range_constant<1>()).at(args) =
                    LLVMBuildExtractValue(c.builder, value, 0, "signed_request.ptr");
                (pair + range_constant<2>()).at(args) =
                    LLVMBuildExtractValue(c.builder, value, 1, "signed_request.len");
            }
            LLVMValueRef fn = c.get_signed_request_valid();
            LLVMValueRef result = LLVMBuildCall2(
                c.builder, LLVMGlobalGetValueType(fn), fn, args, 15, "signed_request");
            c.set_value(inst.result,
                        LLVMBuildICmp(c.builder,
                                      LLVMIntNE,
                                      result,
                                      LLVMConstInt(c.i8_ty, 0, 0),
                                      "signed_request.bool"));
            break;
        }
        case rir::Opcode::JwtClaimsValidWithLifetime: {
            LLVMValueRef args[8];
            for (u32 i = 0; i < 3; ++i) {
                LLVMValueRef value = c.get_value(inst.operand(i));
                const auto kArgIndex = range_int{i}.scaled_by<2>();
                args[kArgIndex.index()] =
                    LLVMBuildExtractValue(c.builder, value, 0, "jwt.claims.ptr");
                args[(kArgIndex + range_constant<1>()).index()] =
                    LLVMBuildExtractValue(c.builder, value, 1, "jwt.claims.len");
            }
            args[6] = c.get_value(inst.operand(3));
            args[7] = c.get_value(inst.operand(4));
            LLVMValueRef fn = c.get_jwt_claims_valid_with_lifetime();
            LLVMValueRef result =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 8, "jwt.age");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, result, LLVMConstInt(c.i8_ty, 0, 0), "jwt.age.bool"));
            break;
        }
        // ── String operations ──
        case rir::Opcode::StrLength: {
            auto length = LLVMBuildExtractValue(
                c.builder, c.get_value(inst.operand(0)), 1, "bytes.count.wide");
            auto nonnegative = LLVMBuildICmp(c.builder,
                                             LLVMIntSGE,
                                             length,
                                             LLVMConstInt(c.i64_ty, 0, 0),
                                             "bytes.count.nonnegative");
            auto fits = LLVMBuildICmp(c.builder,
                                      LLVMIntSLE,
                                      length,
                                      LLVMConstInt(c.i64_ty, INT32_MAX, 0),
                                      "bytes.count.fits");
            auto valid = LLVMBuildAnd(c.builder, nonnegative, fits, "bytes.count.valid");
            auto function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto success = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "bytes.count.ok");
            auto failed =
                LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "bytes.count.invalid");
            LLVMBuildCondBr(c.builder, valid, success, failed);
            LLVMPositionBuilderAtEnd(c.builder, failed);
            auto trap_type = LLVMFunctionType(c.void_ty, nullptr, 0, 0);
            auto trap = LLVMGetNamedFunction(c.llvm_mod, "llvm.trap");
            if (!trap) trap = LLVMAddFunction(c.llvm_mod, "llvm.trap", trap_type);
            LLVMBuildCall2(c.builder, trap_type, trap, nullptr, 0, "");
            LLVMBuildUnreachable(c.builder);
            LLVMPositionBuilderAtEnd(c.builder, success);
            c.set_value(inst.result, LLVMBuildTrunc(c.builder, length, c.i32_ty, "bytes.count"));
            break;
        }
        case rir::Opcode::Fnv32:
        case rir::Opcode::Fnv64: {
            const bool is_64 = inst.op == rir::Opcode::Fnv64;
            LLVMValueRef text = c.get_value(inst.operand(0));
            LLVMValueRef args[] = {
                LLVMBuildExtractValue(c.builder, text, 0, "fnv.ptr"),
                LLVMBuildExtractValue(c.builder, text, 1, "fnv.len"),
            };
            LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(is_64 ? c.i64_ty : c.i32_ty, params, 2, 0);
            const char* name = is_64 ? "rut_helper_fnv64" : "rut_helper_fnv32";
            LLVMValueRef helper = LLVMGetNamedFunction(c.llvm_mod, name);
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, name, ft);
            c.set_value(inst.result, LLVMBuildCall2(c.builder, ft, helper, args, 2, "fnv"));
            break;
        }
        case rir::Opcode::BearerMatches:
        case rir::Opcode::BasicMatches:
        case rir::Opcode::StrConstantTimeEqual: {
            LLVMValueRef s = c.get_value(inst.operands[0]);
            LLVMValueRef rhs = c.get_value(inst.operands[1]);
            LLVMValueRef s_ptr = LLVMBuildExtractValue(c.builder, s, 0, "s.ptr");
            LLVMValueRef s_len = LLVMBuildExtractValue(c.builder, s, 1, "s.len");
            LLVMValueRef p_ptr = LLVMBuildExtractValue(c.builder, rhs, 0, "p.ptr");
            LLVMValueRef p_len = LLVMBuildExtractValue(c.builder, rhs, 1, "p.len");
            LLVMValueRef args[] = {s_ptr, s_len, p_ptr, p_len};
            LLVMValueRef fn = inst.op == rir::Opcode::BearerMatches ? c.get_bearer_matches()
                              : inst.op == rir::Opcode::BasicMatches
                                  ? c.get_basic_matches()
                                  : c.get_str_constant_time_equal();
            LLVMValueRef r =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 4, "cte");
            const auto return_type = c.i8_ty;
            LLVMValueRef b =
                LLVMBuildICmp(c.builder, LLVMIntNE, r, LLVMConstInt(return_type, 0, 0), "cte.bool");
            c.set_value(inst.result, b);
            break;
        }
        case rir::Opcode::IpParse: {
            const auto kText = c.get_value(inst.operand(0));
            LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.ptr_ty};
            const auto kType = LLVMFunctionType(c.i8_ty, params, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_ip_parse");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_ip_parse", kType);
            const auto kOutput = LLVMBuildAlloca(c.builder, c.i32_ty, "ip.output");
            LLVMValueRef args[] = {LLVMBuildExtractValue(c.builder, kText, 0, "ip.ptr"),
                                   LLVMBuildExtractValue(c.builder, kText, 1, "ip.len"),
                                   kOutput};
            const auto kHas = LLVMBuildCall2(c.builder, kType, helper, args, 3, "ip.has");
            const auto kPayload = LLVMBuildLoad2(c.builder, c.i32_ty, kOutput, "ip.value");
            auto result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result = LLVMBuildInsertValue(c.builder, result, kHas, 0, "");
            result = LLVMBuildInsertValue(c.builder, result, kPayload, 1, "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::IpInCidr: {
            const auto kIp = c.get_value(inst.operand(0));
            LLVMValueRef cidr_ptr = nullptr;
            LLVMValueRef cidr_len = nullptr;
            if (inst.operand_count >= 2) {
                const auto kCidr = c.get_value(inst.operand(1));
                cidr_ptr = LLVMBuildExtractValue(c.builder, kCidr, 0, "cidr.ptr");
                cidr_len = LLVMBuildExtractValue(c.builder, kCidr, 1, "cidr.len");
            } else {
                cidr_ptr = c.make_global_str(inst.imm.str_val, "cidr");
                cidr_len = LLVMConstInt(c.i64_ty, inst.imm.str_val.len.to_u64(), 0);
            }
            LLVMTypeRef params[] = {c.i32_ty, c.ptr_ty, c.i64_ty};
            const auto kType = LLVMFunctionType(c.i8_ty, params, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_ip_in_cidr");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_ip_in_cidr", kType);
            LLVMValueRef args[] = {kIp, cidr_ptr, cidr_len};
            const auto kMatch = LLVMBuildCall2(c.builder, kType, helper, args, 3, "cidr.match");
            const auto kBool = LLVMBuildICmp(
                c.builder, LLVMIntNE, kMatch, LLVMConstInt(c.i8_ty, 0, 0), "cidr.bool");
            c.set_value(inst.result, kBool);
            break;
        }
        case rir::Opcode::StrPredicate:
        case rir::Opcode::StrHasPrefix: {
            LLVMValueRef s = c.get_value(inst.operands[0]);
            LLVMValueRef pfx = c.get_value(inst.operands[1]);
            LLVMValueRef s_ptr = LLVMBuildExtractValue(c.builder, s, 0, "s.ptr");
            LLVMValueRef s_len = LLVMBuildExtractValue(c.builder, s, 1, "s.len");
            LLVMValueRef p_ptr = LLVMBuildExtractValue(c.builder, pfx, 0, "p.ptr");
            LLVMValueRef p_len = LLVMBuildExtractValue(c.builder, pfx, 1, "p.len");
            LLVMValueRef args[] = {s_ptr, s_len, p_ptr, p_len};
            if (inst.op == rir::Opcode::StrPredicate && inst.imm.i32_val == 3) {
                c.set_value(
                    inst.result,
                    LLVMBuildICmp(
                        c.builder, LLVMIntEQ, s_len, LLVMConstInt(c.i64_ty, 0, 0), "str.empty"));
                break;
            }
            LLVMValueRef helper = c.get_str_has_prefix();
            if (inst.op == rir::Opcode::StrPredicate && inst.imm.i32_val != 0) {
                const char* name =
                    inst.imm.i32_val == 1 ? "rut_helper_str_has_suffix" : "rut_helper_str_contains";
                helper = LLVMGetNamedFunction(c.llvm_mod, name);
                if (!helper) {
                    LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty};
                    helper =
                        LLVMAddFunction(c.llvm_mod, name, LLVMFunctionType(c.i8_ty, params, 4, 0));
                }
            }
            LLVMValueRef r =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 4, "hp");
            // Convert u8 result to i1 for branch usage
            LLVMValueRef b =
                LLVMBuildICmp(c.builder, LLVMIntNE, r, LLVMConstInt(c.i8_ty, 0, 0), "hp.bool");
            c.set_value(inst.result, b);
            break;
        }
        case rir::Opcode::StrInterpolate: {
            LLVMTypeRef array_ty = LLVMArrayType2(c.str_ty, inst.operand_count);
            LLVMValueRef parts = LLVMBuildAlloca(c.builder, array_ty, "concat.parts");
            for (u32 i = 0; i < inst.operand_count; ++i) {
                LLVMValueRef indices[] = {LLVMConstInt(c.i32_ty, 0, 0),
                                          LLVMConstInt(c.i32_ty, i, 0)};
                LLVMValueRef slot =
                    LLVMBuildGEP2(c.builder, array_ty, parts, indices, 2, "concat.part");
                LLVMBuildStore(c.builder, c.get_value(inst.operand(i)), slot);
            }
            LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef type = LLVMFunctionType(c.i8_ty, params, 6, 0);
            LLVMValueRef helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_str_concat");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_str_concat", type);
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "concat.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "concat.len");
            LLVMValueRef args[] = {c.param_conn,
                                   c.param_arena,
                                   parts,
                                   LLVMConstInt(c.i64_ty, inst.operand_count, 0),
                                   ptr,
                                   len};
            LLVMValueRef result = LLVMBuildCall2(c.builder, type, helper, args, 6, "concat.ok");
            LLVMValueRef function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto* success = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "concat.success");
            auto* failure = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "concat.failure");
            LLVMValueRef valid = LLVMBuildICmp(
                c.builder, LLVMIntNE, result, LLVMConstInt(c.i8_ty, 0, 0), "concat.valid");
            LLVMBuildCondBr(c.builder, valid, success, failure);
            LLVMPositionBuilderAtEnd(c.builder, failure);
            c.emit_parse_unprime();
            const u64 kStatusSlot =
                c.ws_body_mode
                    ? (range_int{std::to_underlying(WsFrameAction::Close)}.to_u64() << 8u)
                    : (500ULL << 8u);
            const u64 kFailed = std::to_underlying(HandlerAction::ReturnStatus) | kStatusSlot;
            LLVMBuildRet(c.builder, LLVMConstInt(c.i64_ty, kFailed, 0));
            LLVMPositionBuilderAtEnd(c.builder, success);
            LLVMValueRef text = LLVMGetUndef(c.str_ty);
            text = LLVMBuildInsertValue(c.builder,
                                        text,
                                        LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "concat.data"),
                                        0,
                                        "concat.text.ptr");
            text = LLVMBuildInsertValue(c.builder,
                                        text,
                                        LLVMBuildLoad2(c.builder, c.i64_ty, len, "concat.size"),
                                        1,
                                        "concat.text.len");
            c.set_value(inst.result, text);
            break;
        }
        case rir::Opcode::StrTransform:
        case rir::Opcode::StrRegexReplace: {
            const bool regex = inst.op == rir::Opcode::StrRegexReplace;
            const auto text = c.get_value(inst.operands[0]);
            const auto replacement = c.get_value(inst.operands[regex ? 1 : 2]);
            const auto ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "string.output.ptr");
            const auto len = LLVMBuildAlloca(c.builder, c.i64_ty, "string.output.len");
            LLVMValueRef args[11]{};
            LLVMTypeRef types[11]{};
            range_int<0, 12> count;
            const auto add = [&](LLVMValueRef value, LLVMTypeRef type) {
                range_int<1, 12> next;
                if (!next.try_set((count + range_constant<1>()).value()))
                    RUT_TRAP("string helper argument count exceeds ABI capacity");
                const auto index = next - range_constant<1>();
                index.at(args) = value;
                index.at(types) = type;
                count = next;
            };
            const auto add_text = [&](LLVMValueRef value) {
                add(LLVMBuildExtractValue(c.builder, value, 0, "string.ptr"), c.ptr_ty);
                add(LLVMBuildExtractValue(c.builder, value, 1, "string.len"), c.i64_ty);
            };
            add(c.param_conn, c.ptr_ty);
            add(c.param_arena, c.ptr_ty);
            if (!regex) add(LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 0), c.i32_ty);
            add_text(text);
            if (regex)
                add(c.make_regex_db_load(inst.imm.str_val, true), c.ptr_ty);
            else
                add_text(c.get_value(inst.operands[1]));
            add_text(replacement);
            add(ptr, c.ptr_ty);
            add(len, c.ptr_ty);
            const char* name = regex ? "rut_helper_regex_replace" : "rut_helper_str_transform";
            const auto type = LLVMFunctionType(c.i8_ty, types, count.to<LlvmCount>(), 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, name);
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, name, type);
            const auto state =
                LLVMBuildCall2(c.builder, type, helper, args, count.to<LlvmCount>(), "string.has");
            auto opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, state, 0, "string.optional.has");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "string.data"),
                                       1,
                                       "string.optional.ptr");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.i64_ty, len, "string.size"),
                                       2,
                                       "string.optional.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::StrRegexCapture: {
            LLVMValueRef text = c.get_value(inst.operands[0]);
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "capture.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "capture.len");
            LLVMTypeRef params[] = {
                c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i32_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef type = LLVMFunctionType(c.i8_ty, params, 7, 0);
            LLVMValueRef helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_regex_capture");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_regex_capture", type);
            LLVMValueRef args[] = {c.param_conn,
                                   LLVMBuildExtractValue(c.builder, text, 0, "capture.text.ptr"),
                                   LLVMBuildExtractValue(c.builder, text, 1, "capture.text.len"),
                                   c.make_regex_db_load(inst.imm.str_val, true),
                                   c.get_value(inst.operands[1]),
                                   ptr,
                                   len};
            LLVMValueRef state = LLVMBuildCall2(c.builder, type, helper, args, 7, "capture.state");
            LLVMValueRef function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto* ok = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "capture.ok");
            auto* failed = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "capture.failed");
            LLVMValueRef valid = LLVMBuildICmp(
                c.builder, LLVMIntULE, state, LLVMConstInt(c.i8_ty, 1, 0), "capture.valid");
            LLVMBuildCondBr(c.builder, valid, ok, failed);
            LLVMPositionBuilderAtEnd(c.builder, failed);
            c.emit_parse_unprime();
            LLVMBuildRet(
                c.builder,
                LLVMConstInt(c.i64_ty,
                             std::to_underlying(HandlerAction::ReturnStatus) | (u64{500} << 8u),
                             0));
            LLVMPositionBuilderAtEnd(c.builder, ok);
            LLVMValueRef opt = LLVMGetUndef(c.opt_str_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, state, 0, "capture.has");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "capture.p"),
                                       1,
                                       "capture.opt.ptr");
            opt = LLVMBuildInsertValue(c.builder,
                                       opt,
                                       LLVMBuildLoad2(c.builder, c.i64_ty, len, "capture.l"),
                                       2,
                                       "capture.opt.len");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::StrRegexMatch: {
            LLVMValueRef s = c.get_value(inst.operands[0]);
            LLVMValueRef s_ptr = LLVMBuildExtractValue(c.builder, s, 0, "s.ptr");
            LLVMValueRef s_len = LLVMBuildExtractValue(c.builder, s, 1, "s.len");
            LLVMValueRef db = c.make_regex_db_load(inst.imm.str_val);
            LLVMValueRef args[] = {s_ptr, s_len, db};
            LLVMValueRef fn = c.get_str_regex_match();
            LLVMValueRef r =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 3, "rx");
            if (c.ws_body_mode) {
                LLVMValueRef function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
                auto* scanned = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "rx.ok");
                auto* failed = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "rx.error");
                LLVMValueRef valid = LLVMBuildICmp(
                    c.builder, LLVMIntULE, r, LLVMConstInt(c.i8_ty, 1, 0), "rx.valid");
                LLVMBuildCondBr(c.builder, valid, scanned, failed);
                LLVMPositionBuilderAtEnd(c.builder, failed);
                // The private message body uses the ordinary packed return ABI.
                // Close before a negation or continuation can consume the result.
                const u64 kClosed =
                    std::to_underlying(HandlerAction::ReturnStatus) |
                    (range_int{std::to_underlying(WsFrameAction::Close)}.to_u64() << 8u);
                LLVMBuildRet(c.builder, LLVMConstInt(c.i64_ty, kClosed, 0));
                LLVMPositionBuilderAtEnd(c.builder, scanned);
            }
            LLVMValueRef b =
                LLVMBuildICmp(c.builder, LLVMIntEQ, r, LLVMConstInt(c.i8_ty, 1, 0), "rx.bool");
            c.set_value(inst.result, b);
            break;
        }
        case rir::Opcode::StrTrimAscii: {
            const auto text = c.get_value(inst.operands[0]);
            const auto ptr = LLVMBuildExtractValue(c.builder, text, 0, "trim.ptr");
            const auto len = LLVMBuildExtractValue(c.builder, text, 1, "trim.len");
            const auto output_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "trim.output.ptr");
            const auto output_len = LLVMBuildAlloca(c.builder, c.i64_ty, "trim.output.len");
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_str_trim_ascii");
            if (!helper) {
                LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.ptr_ty, c.ptr_ty};
                helper = LLVMAddFunction(c.llvm_mod,
                                         "rut_helper_str_trim_ascii",
                                         LLVMFunctionType(c.void_ty, params, 4, 0));
            }
            LLVMValueRef args[] = {ptr, len, output_ptr, output_len};
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 4, "");
            auto result = LLVMGetUndef(c.str_ty);
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, output_ptr, "trim.data"),
                                     0,
                                     "trim.result.ptr");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i64_ty, output_len, "trim.size"),
                                     1,
                                     "trim.result.len");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::StrTrimPrefix:
        case rir::Opcode::StrTrimSuffix: {
            LLVMValueRef s = c.get_value(inst.operands[0]);
            LLVMValueRef pfx = c.get_value(inst.operands[1]);
            LLVMValueRef s_ptr = LLVMBuildExtractValue(c.builder, s, 0, "s.ptr");
            LLVMValueRef s_len = LLVMBuildExtractValue(c.builder, s, 1, "s.len");
            LLVMValueRef p_ptr = LLVMBuildExtractValue(c.builder, pfx, 0, "p.ptr");
            LLVMValueRef p_len = LLVMBuildExtractValue(c.builder, pfx, 1, "p.len");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "tp.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i64_ty, "tp.len");
            LLVMValueRef args[] = {s_ptr, s_len, p_ptr, p_len, out_ptr, out_len};
            LLVMValueRef helper = c.get_str_trim_prefix();
            if (inst.op == rir::Opcode::StrTrimSuffix) {
                helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_str_trim_suffix");
                if (!helper) {
                    LLVMTypeRef params[] = {
                        c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.ptr_ty};
                    helper = LLVMAddFunction(c.llvm_mod,
                                             "rut_helper_str_trim_suffix",
                                             LLVMFunctionType(c.void_ty, params, 6, 0));
                }
            }
            LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(helper), helper, args, 6, "");
            LLVMValueRef rp = LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "tp.rp");
            LLVMValueRef rl = LLVMBuildLoad2(c.builder, c.i64_ty, out_len, "tp.rl");
            LLVMValueRef strval = LLVMGetUndef(c.str_ty);
            strval = LLVMBuildInsertValue(c.builder, strval, rp, 0, "tp.s.ptr");
            strval = LLVMBuildInsertValue(c.builder, strval, rl, 1, "tp.s.len");
            c.set_value(inst.result, strval);
            break;
        }

        // ── Bitwise ──
        case rir::Opcode::BitAnd:
        case rir::Opcode::BitOr:
        case rir::Opcode::BitXor: {
            LLVMValueRef a = c.get_value(inst.operands[0]);
            LLVMValueRef b = c.get_value(inst.operands[1]);
            LLVMValueRef r =
                inst.op == rir::Opcode::BitAnd
                    ? LLVMBuildAnd(c.builder, a, b, "bit.and")
                    : (inst.op == rir::Opcode::BitOr ? LLVMBuildOr(c.builder, a, b, "bit.or")
                                                     : LLVMBuildXor(c.builder, a, b, "bit.xor"));
            c.set_value(inst.result, r);
            break;
        }
        case rir::Opcode::BitShl:
        case rir::Opcode::BitShr: {
            // Shift amounts outside 0..width-1 saturate (0 for shl, sign
            // fill for arithmetic shr) instead of leaving LLVM poison /
            // hardware masking semantics. Width follows the operand type
            // (i32 or i64).
            LLVMValueRef a = c.get_value(inst.operands[0]);
            LLVMValueRef n = c.get_value(inst.operands[1]);
            LLVMTypeRef w = LLVMTypeOf(a);
            range_int<1, 129> width;
            if (!width.try_set(LLVMGetIntTypeWidth(w))) {
                c.failed = true;
                break;
            }
            const auto last_bit = width - range_constant<1>();
            LLVMValueRef in_range = LLVMBuildICmp(
                c.builder, LLVMIntULT, n, LLVMConstInt(w, width.to_u64(), 0), "bit.shift.inrange");
            LLVMValueRef safe_n = LLVMBuildSelect(
                c.builder, in_range, n, LLVMConstInt(w, last_bit.to_u64(), 0), "bit.shift.n");
            if (inst.op == rir::Opcode::BitShl) {
                LLVMValueRef shifted = LLVMBuildShl(c.builder, a, safe_n, "bit.shl.raw");
                LLVMValueRef r =
                    LLVMBuildSelect(c.builder, in_range, shifted, LLVMConstInt(w, 0, 0), "bit.shl");
                c.set_value(inst.result, r);
            } else {
                if (c.is_unsigned_operand(inst.operands[0])) {
                    auto shifted = LLVMBuildLShr(c.builder, a, safe_n, "bit.shr.raw");
                    c.set_value(
                        inst.result,
                        LLVMBuildSelect(c.builder, in_range, shifted, LLVMConstNull(w), "bit.shr"));
                    break;
                }
                LLVMValueRef shifted = LLVMBuildAShr(c.builder, a, safe_n, "bit.shr.raw");
                LLVMValueRef sign_fill = LLVMBuildAShr(
                    c.builder, a, LLVMConstInt(w, last_bit.to_u64(), 0), "bit.shr.sign");
                LLVMValueRef r =
                    LLVMBuildSelect(c.builder, in_range, shifted, sign_fill, "bit.shr");
                c.set_value(inst.result, r);
            }
            break;
        }

        // ── Arithmetic ──
        case rir::Opcode::Add:
        case rir::Opcode::Sub:
        case rir::Opcode::Mul: {
            if (inst.wrapping_arithmetic) {
                LLVMValueRef a = c.get_value(inst.operands[0]);
                LLVMValueRef b = c.get_value(inst.operands[1]);
                LLVMValueRef result =
                    inst.op == rir::Opcode::Add   ? LLVMBuildAdd(c.builder, a, b, "arith.wrap.add")
                    : inst.op == rir::Opcode::Sub ? LLVMBuildSub(c.builder, a, b, "arith.wrap.sub")
                                                  : LLVMBuildMul(c.builder, a, b, "arith.wrap.mul");
                c.set_value(inst.result, result);
                break;
            }
            const auto* res_type = c.cur_fn->values[inst.result.id].type;
            const IntRange range = rir::resolved_int_range(res_type);
            const bool check_range =
                !inst.proven_safe_arithmetic && !is_canonical_power_of_two(range);
            if (res_type->kind == rir::TypeKind::Int) {
                const IntRepr res_repr = c.value_int_repr(inst.result);
                const IntRepr lhs_repr = c.value_int_repr(inst.operands[0]);
                const IntRepr rhs_repr = c.value_int_repr(inst.operands[1]);
                if (res_repr == IntRepr::I64 && lhs_repr == IntRepr::I64 &&
                    rhs_repr == IntRepr::I64) {
                    // Case A: operands and mathematical result fit signed i64.
                    LLVMValueRef a = c.get_value_raw(inst.operands[0]);
                    LLVMValueRef b = c.get_value_raw(inst.operands[1]);
                    LLVMValueRef val =
                        inst.op == rir::Opcode::Add   ? LLVMBuildAdd(c.builder, a, b, "int64.add")
                        : inst.op == rir::Opcode::Sub ? LLVMBuildSub(c.builder, a, b, "int64.sub")
                                                      : LLVMBuildMul(c.builder, a, b, "int64.mul");
                    LLVMValueRef oob =
                        check_range ? emit_i64_range_oob_check(c, val, range) : nullptr;
                    if (inst.checked_arithmetic_result)
                        c.set_arithmetic_error(inst.result,
                                               oob ? oob : LLVMConstInt(c.i1_ty, 0, 0));
                    else if (oob)
                        c.fail_on_arithmetic_error(oob);
                    c.set_value(inst.result, val);
                    break;
                }
                if (res_repr == IntRepr::I128 && lhs_repr == IntRepr::I64 &&
                    rhs_repr == IntRepr::I64) {
                    // Case B: two signed i64 operands can never overflow i128 on +, -, or *.
                    LLVMValueRef a = c.get_int_value(inst.operands[0], IntRepr::I128);
                    LLVMValueRef b = c.get_int_value(inst.operands[1], IntRepr::I128);
                    LLVMValueRef val =
                        inst.op == rir::Opcode::Add   ? LLVMBuildAdd(c.builder, a, b, "int128.add")
                        : inst.op == rir::Opcode::Sub ? LLVMBuildSub(c.builder, a, b, "int128.sub")
                                                      : LLVMBuildMul(c.builder, a, b, "int128.mul");
                    LLVMValueRef oob = check_range ? emit_range_oob_check(c, val, range) : nullptr;
                    if (inst.checked_arithmetic_result)
                        c.set_arithmetic_error(inst.result,
                                               oob ? oob : LLVMConstInt(c.i1_ty, 0, 0));
                    else if (oob)
                        c.fail_on_arithmetic_error(oob);
                    c.set_value(inst.result, val);
                    break;
                }
            }
            if (!inst.checked_arithmetic_result &&
                (inst.compute_in_i64 || can_compute_i64(*c.cur_fn, inst))) {
                emit_proven_i64(c, inst);
                break;
            }
            if (inst.proven_safe_arithmetic && !inst.checked_arithmetic_result) {
                emit_proven_fixed(c, inst);
                break;
            }
            if (res_type->kind == rir::TypeKind::Int && inst.op == rir::Opcode::Mul) {
                auto checked = emit_wide_helper(c, inst);
                if (check_range) {
                    if (LLVMValueRef oob = emit_range_oob_check(c, checked.value, range))
                        checked.failed =
                            LLVMBuildOr(c.builder, checked.failed, oob, "arith.range.failed");
                }
                if (inst.checked_arithmetic_result)
                    c.set_arithmetic_error(inst.result, checked.failed);
                else
                    c.fail_on_arithmetic_error(checked.failed);
                c.set_value(inst.result, checked.value);
                break;
            }
            LLVMValueRef args[] = {c.get_value(inst.operands[0]), c.get_value(inst.operands[1])};
            auto ty = LLVMTypeOf(args[0]);
            const char* name = inst.op == rir::Opcode::Add   ? "llvm.sadd.with.overflow"
                               : inst.op == rir::Opcode::Sub ? "llvm.ssub.with.overflow"
                                                             : "llvm.smul.with.overflow";
            if (c.is_unsigned_operand(inst.operands[0]))
                name = inst.op == rir::Opcode::Add   ? "llvm.uadd.with.overflow"
                       : inst.op == rir::Opcode::Sub ? "llvm.usub.with.overflow"
                                                     : "llvm.umul.with.overflow";
            auto id = LLVMLookupIntrinsicID(name, strlen(name));
            auto fn = LLVMGetIntrinsicDeclaration(c.llvm_mod, id, &ty, 1);
            auto checked =
                LLVMBuildCall2(c.builder, LLVMGlobalGetValueType(fn), fn, args, 2, "arith.checked");
            CheckedArithmeticResult result{
                LLVMBuildExtractValue(c.builder, checked, 0, "arith.value"),
                LLVMBuildExtractValue(c.builder, checked, 1, "arith.overflow")};
            if (check_range) {
                if (LLVMValueRef oob = emit_range_oob_check(c, result.value, range))
                    result.failed =
                        LLVMBuildOr(c.builder, result.failed, oob, "arith.range.failed");
            }
            if (inst.checked_arithmetic_result)
                c.set_arithmetic_error(inst.result, result.failed);
            else
                c.fail_on_arithmetic_error(result.failed);
            c.set_value(inst.result, result.value);
            break;
        }
        case rir::Opcode::Div:
        case rir::Opcode::Mod: {
            const auto* res_type = c.cur_fn->values[inst.result.id].type;
            const IntRange range = rir::resolved_int_range(res_type);
            const bool check_range =
                !inst.proven_safe_arithmetic && !is_canonical_power_of_two(range);
            if (res_type->kind == rir::TypeKind::Int && c.int_def_intervals &&
                c.value_int_repr(inst.result) == IntRepr::I64 &&
                c.value_int_repr(inst.operands[0]) == IntRepr::I64 &&
                c.value_int_repr(inst.operands[1]) == IntRepr::I64) {
                const auto a_iv = c.int_def_intervals[inst.operands[0].id];
                const auto b_iv = c.int_def_intervals[inst.operands[1].id];
                const bool kNoSignedMinDivNegOne =
                    a_iv.known && b_iv.known &&
                    (a_iv.lo > INT64_MIN || b_iv.hi < -1 || b_iv.lo > -1);
                if (kNoSignedMinDivNegOne) {
                    LLVMValueRef a = c.get_value_raw(inst.operands[0]);
                    LLVMValueRef b = c.get_value_raw(inst.operands[1]);
                    const bool kNonZeroDivisor = b_iv.lo > 0 || b_iv.hi < 0;
                    LLVMValueRef failed = LLVMConstInt(c.i1_ty, 0, 0);
                    LLVMValueRef safe_b = b;
                    if (!kNonZeroDivisor) {
                        LLVMValueRef is_zero = LLVMBuildICmp(
                            c.builder, LLVMIntEQ, b, LLVMConstInt(c.i64_ty, 0, 0), "int64.zero");
                        safe_b = LLVMBuildSelect(
                            c.builder, is_zero, LLVMConstInt(c.i64_ty, 1, 0), b, "int64.divisor");
                        failed = is_zero;
                    }
                    LLVMValueRef val = inst.op == rir::Opcode::Div
                                           ? LLVMBuildSDiv(c.builder, a, safe_b, "int64.div")
                                           : LLVMBuildSRem(c.builder, a, safe_b, "int64.mod");
                    if (check_range) {
                        if (LLVMValueRef oob = emit_i64_range_oob_check(c, val, range))
                            failed = LLVMBuildOr(c.builder, failed, oob, "int64.range.failed");
                    }
                    if (inst.checked_arithmetic_result)
                        c.set_arithmetic_error(inst.result, failed);
                    else if (!kNonZeroDivisor || check_range)
                        c.fail_on_arithmetic_error(failed);
                    c.set_value(inst.result, val);
                    break;
                }
            }
            if (!inst.checked_arithmetic_result &&
                (inst.compute_in_i64 || can_compute_i64(*c.cur_fn, inst))) {
                emit_proven_i64(c, inst);
                break;
            }
            // Full-width Int division/remainder must use the registered helper even
            // when interval analysis proves the operation safe; otherwise LLVM may
            // emit an unresolved __divti3/__modti3 in the C-linked native artifact.
            if (res_type->kind == rir::TypeKind::Int) {
                auto checked = emit_wide_helper(c, inst);
                if (check_range) {
                    if (LLVMValueRef oob = emit_range_oob_check(c, checked.value, range))
                        checked.failed =
                            LLVMBuildOr(c.builder, checked.failed, oob, "arith.range.failed");
                }
                if (inst.checked_arithmetic_result)
                    c.set_arithmetic_error(inst.result, checked.failed);
                else
                    c.fail_on_arithmetic_error(checked.failed);
                c.set_value(inst.result, checked.value);
                break;
            }
            if (inst.proven_safe_arithmetic && !inst.checked_arithmetic_result) {
                emit_proven_fixed(c, inst);
                break;
            }
            auto a = c.get_value(inst.operands[0]);
            auto b = c.get_value(inst.operands[1]);
            auto ty = LLVMTypeOf(a);
            auto zero = LLVMConstNull(ty);
            auto one = LLVMConstInt(ty, 1, 0);
            range_int<1, 129> width;
            if (!width.try_set(LLVMGetIntTypeWidth(ty))) {
                c.failed = true;
                break;
            }
            const auto sign_bit = width - range_constant<1>();
            auto min = LLVMBuildShl(
                c.builder, one, LLVMConstInt(ty, sign_bit.to_u64(), 0), "arith.minimum");
            auto is_zero = LLVMBuildICmp(c.builder, LLVMIntEQ, b, zero, "arith.zero");
            if (c.is_unsigned_operand(inst.operands[0])) {
                auto safe_b = LLVMBuildSelect(c.builder, is_zero, one, b, "arith.safe.divisor");
                CheckedArithmeticResult result{
                    inst.op == rir::Opcode::Div ? LLVMBuildUDiv(c.builder, a, safe_b, "arith.div")
                                                : LLVMBuildURem(c.builder, a, safe_b, "arith.mod"),
                    is_zero};
                if (check_range) {
                    if (LLVMValueRef oob = emit_range_oob_check(c, result.value, range))
                        result.failed =
                            LLVMBuildOr(c.builder, result.failed, oob, "arith.range.failed");
                }
                if (inst.checked_arithmetic_result)
                    c.set_arithmetic_error(inst.result, result.failed);
                else
                    c.fail_on_arithmetic_error(result.failed);
                c.set_value(inst.result, result.value);
                break;
            }
            auto is_min = LLVMBuildICmp(c.builder, LLVMIntEQ, a, min, "arith.min");
            auto is_neg_one =
                LLVMBuildICmp(c.builder, LLVMIntEQ, b, LLVMConstAllOnes(ty), "arith.neg.one");
            auto overflow = LLVMBuildAnd(c.builder, is_min, is_neg_one, "arith.overflow");
            auto invalid = LLVMBuildOr(c.builder, is_zero, overflow, "arith.invalid");
            auto divisor = LLVMBuildSelect(c.builder, invalid, one, b, "arith.divisor");
            auto failed = inst.op == rir::Opcode::Div ? invalid : is_zero;
            CheckedArithmeticResult result{inst.op == rir::Opcode::Div
                                               ? LLVMBuildSDiv(c.builder, a, divisor, "arith.div")
                                               : LLVMBuildSRem(c.builder, a, divisor, "arith.mod"),
                                           failed};
            if (check_range) {
                if (LLVMValueRef oob = emit_range_oob_check(c, result.value, range))
                    result.failed =
                        LLVMBuildOr(c.builder, result.failed, oob, "arith.range.failed");
            }
            if (inst.checked_arithmetic_result)
                c.set_arithmetic_error(inst.result, result.failed);
            else
                c.fail_on_arithmetic_error(result.failed);
            c.set_value(inst.result, result.value);
            break;
        }

        case rir::Opcode::ArithmeticOverflow: {
            auto error = c.get_arithmetic_error(inst.operands[0]);
            if (!error) error = LLVMConstInt(c.i1_ty, 1, 0);
            c.set_value(inst.result, error);
            break;
        }

        case rir::Opcode::RespBody: {
            LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty};
            LLVMTypeRef ft = LLVMFunctionType(c.void_ty, params, 5, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_resp_body");
            if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_resp_body", ft);
            const auto value = c.get_value(inst.operands[0]);
            LLVMValueRef args[] = {
                c.param_conn,
                LLVMBuildExtractValue(c.builder, value, 0, "body.ptr"),
                LLVMBuildExtractValue(c.builder, value, 1, "body.len"),
                c.param_req_data,
                LLVMBuildZExt(c.builder, c.param_req_len, c.i64_ty, "body.req.len")};
            LLVMBuildCall2(c.builder, ft, fn, args, 5, "");
            break;
        }
        case rir::Opcode::ArrayNew: {
            const auto* element = c.cur_fn->values[inst.result.id].type->inner->inner;
            const auto element_type = c.map_type(element);
            LLVMValueRef offsets[16]{};
            LLVMValueRef path[10]{};
            path[0] = LLVMConstInt(c.i32_ty, 0, 0);
            range_int<0, 17> strings;
            const auto describe = [&](auto&& self, const rir::Type* type, u32 depth) -> bool {
                if (depth >= 10) return false;
                if (type->kind == rir::TypeKind::Str) {
                    range_int<1, 17> next;
                    if (!next.try_set((strings + range_constant<1>()).value())) return false;
                    const auto address =
                        LLVMConstGEP2(element_type, LLVMConstNull(c.ptr_ty), path, depth);
                    (next - range_constant<1>()).at(offsets) = LLVMConstPtrToInt(address, c.i32_ty);
                    strings = next;
                } else if (type->kind == rir::TypeKind::Struct) {
                    for (u32 i = 0; i < type->struct_def->field_count; ++i) {
                        path[depth] = LLVMConstInt(c.i32_ty, i, 0);
                        if (!self(self, type->struct_def->fields()[i].type, depth + 1))
                            return false;
                    }
                }
                return true;
            };
            LLVMValueRef offset_pointer = LLVMConstNull(c.ptr_ty);
            // Shapes with excessive text leaves fail allocation without
            // constructing a malformed descriptor or partially visible array.
            const bool described = describe(describe, element, 1);
            if (described && strings != 0) {
                const auto type = LLVMArrayType(c.i32_ty, strings.to<LlvmCount>());
                offset_pointer = LLVMAddGlobal(c.llvm_mod, type, "collect.string.offsets");
                LLVMSetInitializer(offset_pointer,
                                   LLVMConstArray(c.i32_ty, offsets, strings.to<LlvmCount>()));
                LLVMSetGlobalConstant(offset_pointer, 1);
                LLVMSetLinkage(offset_pointer, LLVMPrivateLinkage);
            }
            LLVMTypeRef parameters[] = {c.ptr_ty, c.ptr_ty, c.i32_ty, c.i32_ty, c.ptr_ty, c.i32_ty};
            const auto type = LLVMFunctionType(c.ptr_ty, parameters, 6, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_collect_new");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_collect_new", type);
            LLVMValueRef arguments[] = {
                c.param_conn,
                c.param_arena,
                LLVMBuildIntCast2(c.builder, LLVMSizeOf(element_type), c.i32_ty, 0, ""),
                LLVMConstInt(c.i32_ty, unsigned_bits(inst.imm.i32_val), 0),
                offset_pointer,
                LLVMConstInt(c.i32_ty, described ? strings.to_u64() : 17, 0)};
            const auto pointer =
                LLVMBuildCall2(c.builder, type, helper, arguments, 6, "collect.new");
            const auto has = LLVMBuildICmp(
                c.builder, LLVMIntNE, pointer, LLVMConstNull(c.ptr_ty), "collect.allocated");
            auto result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result = LLVMBuildInsertValue(
                c.builder, result, LLVMBuildZExt(c.builder, has, c.i8_ty, ""), 0, "");
            result = LLVMBuildInsertValue(c.builder, result, pointer, 1, "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::ArrayPush: {
            const auto* element = c.cur_fn->values[inst.operands[0].id].type->inner;
            const auto element_type = c.map_type(element);
            const auto temporary = LLVMBuildAlloca(c.builder, element_type, "collect.item");
            LLVMBuildStore(c.builder, c.get_value(inst.operands[1]), temporary);
            LLVMTypeRef parameters[] = {c.ptr_ty, c.ptr_ty, c.i32_ty};
            const auto type = LLVMFunctionType(c.i8_ty, parameters, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_collect_push");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_collect_push", type);
            LLVMValueRef arguments[] = {
                c.get_value(inst.operands[0]),
                temporary,
                LLVMBuildIntCast2(c.builder, LLVMSizeOf(element_type), c.i32_ty, 0, "")};
            const auto committed =
                LLVMBuildCall2(c.builder, type, helper, arguments, 3, "collect.push");
            c.set_value(inst.result,
                        LLVMBuildICmp(c.builder,
                                      LLVMIntNE,
                                      committed,
                                      LLVMConstInt(c.i8_ty, 0, 0),
                                      "collect.committed"));
            break;
        }
        case rir::Opcode::ArrayLen: {
            LLVMTypeRef parameters[] = {c.ptr_ty};
            const auto type = LLVMFunctionType(c.i32_ty, parameters, 1, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_collect_count");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_collect_count", type);
            LLVMValueRef arguments[] = {c.get_value(inst.operands[0])};
            c.set_value(inst.result,
                        LLVMBuildCall2(c.builder, type, helper, arguments, 1, "collect.count"));
            break;
        }
        case rir::Opcode::ArrayGet: {
            const auto* result_type = c.cur_fn->values[inst.result.id].type;
            const auto element_type = c.map_type(result_type->inner);
            LLVMTypeRef parameters[] = {c.ptr_ty, c.i32_ty, c.i32_ty};
            const auto type = LLVMFunctionType(c.ptr_ty, parameters, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_collect_get");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_collect_get", type);
            LLVMValueRef arguments[] = {
                c.get_value(inst.operands[0]),
                c.get_value(inst.operands[1]),
                LLVMBuildIntCast2(c.builder, LLVMSizeOf(element_type), c.i32_ty, 0, "")};
            const auto pointer =
                LLVMBuildCall2(c.builder, type, helper, arguments, 3, "collect.get");
            const auto has = LLVMBuildICmp(
                c.builder, LLVMIntNE, pointer, LLVMConstNull(c.ptr_ty), "collect.present");
            const auto origin = LLVMGetInsertBlock(c.builder);
            const auto function = LLVMGetBasicBlockParent(origin);
            const auto load = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "collect.load");
            const auto merge =
                LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "collect.get.merge");
            LLVMBuildCondBr(c.builder, has, load, merge);
            LLVMPositionBuilderAtEnd(c.builder, load);
            const auto loaded = LLVMBuildLoad2(c.builder, element_type, pointer, "collect.value");
            // CollectedValues stores records in the arena's byte-aligned
            // payload.  In particular, the arena guarantees only 8-byte
            // bump alignment while an inferred Int maps to LLVM i128, whose
            // natural alignment is 16.  Keep the load conservative rather
            // than letting LLVM assume an alignment the runtime does not
            // provide.
            LLVMSetAlignment(loaded, 1);
            LLVMBuildBr(c.builder, merge);
            LLVMPositionBuilderAtEnd(c.builder, merge);
            const auto payload = LLVMBuildPhi(c.builder, element_type, "collect.result");
            LLVMValueRef values[] = {LLVMConstNull(element_type), loaded};
            LLVMBasicBlockRef blocks[] = {origin, load};
            LLVMAddIncoming(payload, values, blocks, 2);
            auto result = LLVMGetUndef(c.map_type(result_type));
            result = LLVMBuildInsertValue(
                c.builder, result, LLVMBuildZExt(c.builder, has, c.i8_ty, ""), 0, "");
            if (result_type->inner->kind == rir::TypeKind::Str) {
                result = LLVMBuildInsertValue(
                    c.builder, result, LLVMBuildExtractValue(c.builder, payload, 0, ""), 1, "");
                result = LLVMBuildInsertValue(
                    c.builder, result, LLVMBuildExtractValue(c.builder, payload, 1, ""), 2, "");
            } else {
                result = LLVMBuildInsertValue(c.builder, result, payload, 1, "");
            }
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::JsonOp: {
            const auto kJsonOp = static_cast<json::Op>(inst.imm.i32_val);
            if (kJsonOp == json::Op::BytesFromString) {
                c.set_value(inst.result, c.get_value(inst.operands[0]));
                break;
            }
            if (inst.operand_count == 1) {
                auto value = c.get_value(inst.operands[0]);
                const auto input_kind = c.cur_fn->values[inst.operands[0].id].type->kind;
                if (kJsonOp == json::Op::FormatInt ||
                    (kJsonOp == json::Op::Integer && input_kind == rir::TypeKind::Int)) {
                    if (input_kind == rir::TypeKind::Int) {
                        LLVMTypeRef params[] = {c.ptr_ty,
                                                c.ptr_ty,
                                                LLVMInt128TypeInContext(c.llvm_ctx),
                                                c.ptr_ty,
                                                c.ptr_ty};
                        const auto kType = LLVMFunctionType(c.i8_ty, params, 5, 0);
                        auto helper =
                            LLVMGetNamedFunction(c.llvm_mod, "rut_helper_format_wide_int");
                        if (!helper)
                            helper =
                                LLVMAddFunction(c.llvm_mod, "rut_helper_format_wide_int", kType);
                        const auto ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "format.ptr");
                        const auto len = LLVMBuildAlloca(c.builder, c.i64_ty, "format.len");
                        LLVMValueRef args[] = {c.param_conn, c.param_arena, value, ptr, len};
                        const auto has =
                            LLVMBuildCall2(c.builder, kType, helper, args, 5, "format.has");
                        const auto* result_type = c.cur_fn->values[inst.result.id].type;
                        auto result = LLVMGetUndef(c.str_ty);
                        result = LLVMBuildInsertValue(
                            c.builder,
                            result,
                            LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "format.data"),
                            0,
                            "");
                        result = LLVMBuildInsertValue(
                            c.builder,
                            result,
                            LLVMBuildLoad2(c.builder, c.i64_ty, len, "format.size"),
                            1,
                            "");
                        if (kJsonOp == json::Op::FormatInt) {
                            auto optional = LLVMGetUndef(c.map_type(result_type));
                            optional = LLVMBuildInsertValue(c.builder, optional, has, 0, "");
                            optional = LLVMBuildInsertValue(
                                c.builder,
                                optional,
                                LLVMBuildExtractValue(c.builder, result, 0, "format.data"),
                                1,
                                "");
                            optional = LLVMBuildInsertValue(
                                c.builder,
                                optional,
                                LLVMBuildExtractValue(c.builder, result, 1, "format.size"),
                                2,
                                "");
                            result = optional;
                        }
                        c.set_value(inst.result, result);
                        break;
                    }
                    if (input_kind == rir::TypeKind::I32)
                        value = LLVMBuildSExt(c.builder, value, c.i64_ty, "format.i64");
                    LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.ptr_ty};
                    const auto kType = LLVMFunctionType(c.i8_ty, params, 5, 0);
                    auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_format_int");
                    if (!helper)
                        helper = LLVMAddFunction(c.llvm_mod, "rut_helper_format_int", kType);
                    const auto kPointer = LLVMBuildAlloca(c.builder, c.ptr_ty, "format.ptr");
                    const auto kLength = LLVMBuildAlloca(c.builder, c.i64_ty, "format.len");
                    LLVMValueRef args[] = {c.param_conn, c.param_arena, value, kPointer, kLength};
                    const auto kHas =
                        LLVMBuildCall2(c.builder, kType, helper, args, 5, "format.has");
                    const auto* result_type = c.cur_fn->values[inst.result.id].type;
                    auto result = LLVMGetUndef(c.map_type(result_type));
                    result = LLVMBuildInsertValue(c.builder, result, kHas, 0, "");
                    result = LLVMBuildInsertValue(
                        c.builder,
                        result,
                        LLVMBuildLoad2(c.builder, c.ptr_ty, kPointer, "format.data"),
                        1,
                        "");
                    result = LLVMBuildInsertValue(
                        c.builder,
                        result,
                        LLVMBuildLoad2(c.builder, c.i64_ty, kLength, "format.size"),
                        2,
                        "");
                    c.set_value(inst.result, result);
                    break;
                }
            }
            if (kJsonOp == json::Op::BytesConcat) {
                const auto left = c.get_value(inst.operands[0]);
                const auto right = c.get_value(inst.operands[1]);
                const auto left_len = LLVMBuildExtractValue(c.builder, left, 1, "concat.left.len");
                const auto right_len =
                    LLVMBuildExtractValue(c.builder, right, 1, "concat.right.len");
                LLVMTypeRef parameters[] = {
                    c.ptr_ty, c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty, c.i32_ty};
                const auto type = LLVMFunctionType(c.ptr_ty, parameters, 7, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_bytes_concat");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_bytes_concat", type);
                LLVMValueRef arguments[] = {c.param_conn,
                                            c.param_arena,
                                            LLVMBuildExtractValue(c.builder, left, 0, ""),
                                            left_len,
                                            LLVMBuildExtractValue(c.builder, right, 0, ""),
                                            right_len,
                                            c.get_value(inst.operands[2])};
                const auto pointer =
                    LLVMBuildCall2(c.builder, type, helper, arguments, 7, "concat.bytes");
                const auto has = LLVMBuildICmp(
                    c.builder, LLVMIntNE, pointer, LLVMConstNull(c.ptr_ty), "concat.has");
                auto result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
                result = LLVMBuildInsertValue(
                    c.builder, result, LLVMBuildZExt(c.builder, has, c.i8_ty, ""), 0, "");
                result = LLVMBuildInsertValue(c.builder, result, pointer, 1, "");
                const auto length =
                    LLVMBuildSelect(c.builder,
                                    has,
                                    LLVMBuildAdd(c.builder, left_len, right_len, ""),
                                    LLVMConstInt(c.i64_ty, 0, 0),
                                    "concat.length");
                result = LLVMBuildInsertValue(c.builder, result, length, 2, "");
                c.set_value(inst.result, result);
                break;
            }
            if (kJsonOp == json::Op::BytesSlice) {
                const auto kBytes = c.get_value(inst.operands[0]);
                auto kStart = c.get_value(inst.operands[1]);
                auto kEnd = c.get_value(inst.operands[2]);
                if (LLVMTypeOf(kStart) == c.i32_ty)
                    kStart = LLVMBuildSExt(c.builder, kStart, c.i64_ty, "slice.start.wide");
                if (LLVMTypeOf(kEnd) == c.i32_ty)
                    kEnd = LLVMBuildSExt(c.builder, kEnd, c.i64_ty, "slice.end.wide");
                const auto kPointer = LLVMBuildExtractValue(c.builder, kBytes, 0, "slice.ptr");
                const auto kLength = LLVMBuildExtractValue(c.builder, kBytes, 1, "slice.len");
                const auto kZero = LLVMConstInt(c.i64_ty, 0, 0);
                auto valid =
                    LLVMBuildICmp(c.builder, LLVMIntSGE, kStart, kZero, "slice.start.valid");
                valid = LLVMBuildAnd(
                    c.builder,
                    valid,
                    LLVMBuildICmp(c.builder, LLVMIntSGE, kEnd, kStart, "slice.ordered"),
                    "slice.range.valid");
                valid = LLVMBuildAnd(
                    c.builder,
                    valid,
                    LLVMBuildICmp(c.builder, LLVMIntULE, kEnd, kLength, "slice.end.valid"),
                    "slice.bounds");
                const auto kEmpty =
                    LLVMBuildICmp(c.builder, LLVMIntEQ, kLength, kZero, "slice.empty");
                const auto kNonnull = LLVMBuildICmp(
                    c.builder, LLVMIntNE, kPointer, LLVMConstNull(c.ptr_ty), "slice.nonnull");
                valid = LLVMBuildAnd(c.builder,
                                     valid,
                                     LLVMBuildOr(c.builder, kEmpty, kNonnull, "slice.storage"),
                                     "slice.valid");
                // Only form an offset address after checking the complete range.
                const auto kOrigin = LLVMGetInsertBlock(c.builder);
                const auto kFunction = LLVMGetBasicBlockParent(kOrigin);
                const auto kView =
                    LLVMAppendBasicBlockInContext(c.llvm_ctx, kFunction, "slice.view");
                const auto kMerge =
                    LLVMAppendBasicBlockInContext(c.llvm_ctx, kFunction, "slice.merge");
                LLVMBuildCondBr(c.builder, valid, kView, kMerge);
                LLVMPositionBuilderAtEnd(c.builder, kView);
                const auto kBase =
                    LLVMBuildSelect(c.builder,
                                    kNonnull,
                                    kPointer,
                                    c.make_global_str(lit_str(""), "slice.empty.data"),
                                    "slice.base");
                auto offset = kStart;
                const auto kAddress =
                    LLVMBuildGEP2(c.builder, c.i8_ty, kBase, &offset, 1, "slice.address");
                const auto kCount = LLVMBuildSub(c.builder, kEnd, kStart, "slice.count");
                LLVMBuildBr(c.builder, kMerge);
                LLVMPositionBuilderAtEnd(c.builder, kMerge);
                const auto kOutPtr = LLVMBuildPhi(c.builder, c.ptr_ty, "slice.result.ptr");
                const auto kOutLen = LLVMBuildPhi(c.builder, c.i64_ty, "slice.result.len");
                LLVMValueRef pointers[] = {LLVMConstNull(c.ptr_ty), kAddress};
                LLVMValueRef lengths[] = {kZero, kCount};
                LLVMBasicBlockRef blocks[] = {kOrigin, kView};
                LLVMAddIncoming(kOutPtr, pointers, blocks, 2);
                LLVMAddIncoming(kOutLen, lengths, blocks, 2);
                const auto* result_type = c.cur_fn->values[inst.result.id].type;
                auto result = LLVMGetUndef(c.map_type(result_type));
                result = LLVMBuildInsertValue(c.builder,
                                              result,
                                              LLVMBuildZExt(c.builder, valid, c.i8_ty, "slice.has"),
                                              0,
                                              "");
                result = LLVMBuildInsertValue(c.builder, result, kOutPtr, 1, "");
                result = LLVMBuildInsertValue(c.builder, result, kOutLen, 2, "");
                c.set_value(inst.result, result);
                break;
            }
            if (kJsonOp == json::Op::BytesFind) {
                const auto kBytes = c.get_value(inst.operands[0]);
                const auto kDelimiter = c.get_value(inst.operands[1]);
                LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty, c.i32_ty};
                const auto kType = LLVMFunctionType(c.i32_ty, params, 5, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_bytes_find");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_bytes_find", kType);
                LLVMValueRef args[] = {
                    LLVMBuildExtractValue(c.builder, kBytes, 0, "find.ptr"),
                    LLVMBuildExtractValue(c.builder, kBytes, 1, "find.len"),
                    LLVMBuildExtractValue(c.builder, kDelimiter, 0, "find.delimiter"),
                    LLVMBuildExtractValue(c.builder, kDelimiter, 1, "find.width"),
                    c.get_value(inst.operands[2])};
                const auto kOffset =
                    LLVMBuildCall2(c.builder, kType, helper, args, 5, "find.offset");
                const auto kHas = LLVMBuildICmp(
                    c.builder, LLVMIntSGE, kOffset, LLVMConstInt(c.i32_ty, 0, 0), "find.present");
                const auto* result_type = c.cur_fn->values[inst.result.id].type;
                auto result = LLVMGetUndef(c.map_type(result_type));
                result = LLVMBuildInsertValue(
                    c.builder, result, LLVMBuildZExt(c.builder, kHas, c.i8_ty, "find.has"), 0, "");
                result = LLVMBuildInsertValue(c.builder, result, kOffset, 1, "");
                c.set_value(inst.result, result);
                break;
            }
            if (kJsonOp == json::Op::ParseInt || kJsonOp == json::Op::ParseInt64) {
                const bool wide = kJsonOp == json::Op::ParseInt64;
                const auto text = c.get_value(inst.operands[0]);
                LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.i32_ty, c.ptr_ty};
                const auto type = LLVMFunctionType(c.i8_ty, params, 4, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_parse_int");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_parse_int", type);
                const auto output = LLVMBuildAlloca(c.builder, c.i64_ty, "integer.output");
                LLVMValueRef args[] = {LLVMBuildExtractValue(c.builder, text, 0, "integer.ptr"),
                                       LLVMBuildExtractValue(c.builder, text, 1, "integer.len"),
                                       LLVMConstInt(c.i32_ty, wide ? 64 : 32, 0),
                                       output};
                const auto has = LLVMBuildCall2(c.builder, type, helper, args, 4, "integer.has");
                auto payload = LLVMBuildLoad2(c.builder, c.i64_ty, output, "integer.value");
                if (!wide) payload = LLVMBuildTrunc(c.builder, payload, c.i32_ty, "integer.i32");
                const auto* result_type = c.cur_fn->values[inst.result.id].type;
                auto result = LLVMGetUndef(c.map_type(result_type));
                result = LLVMBuildInsertValue(c.builder, result, has, 0, "");
                result = LLVMBuildInsertValue(c.builder, result, payload, 1, "");
                c.set_value(inst.result, result);
                break;
            }
            const auto bytes_read = json::bytes_read_spec(kJsonOp);
            if (bytes_read.width) {
                checked_index_range<8> positions;
                if (!decltype(positions)::try_make(bytes_read.width, &positions) ||
                    positions.size() == 0)
                    RUT_TRAP("invalid JIT bytes read width");
                const auto last_position = positions.size() - range_constant<1>();
                auto bytes = c.get_value(inst.operands[0]);
                auto index = c.get_value(inst.operands[1]);
                if (LLVMTypeOf(index) == c.i32_ty)
                    index = LLVMBuildSExt(c.builder, index, c.i64_ty, "bytes.index.wide");
                auto pointer = LLVMBuildExtractValue(c.builder, bytes, 0, "bytes.ptr");
                auto length = LLVMBuildExtractValue(c.builder, bytes, 1, "bytes.len");
                auto width = LLVMConstInt(c.i64_ty, positions.size().to_u64(), 0);
                auto enough = LLVMBuildICmp(c.builder, LLVMIntUGE, length, width, "bytes.enough");
                auto last = LLVMBuildSub(c.builder, length, width, "bytes.last");
                auto in_bounds = LLVMBuildICmp(c.builder, LLVMIntULE, index, last, "bytes.bounds");
                auto nonnegative = LLVMBuildICmp(c.builder,
                                                 LLVMIntSGE,
                                                 index,
                                                 LLVMConstInt(c.i64_ty, 0, 0),
                                                 "bytes.nonnegative");
                auto length_nonnegative = LLVMBuildICmp(c.builder,
                                                        LLVMIntSGE,
                                                        length,
                                                        LLVMConstInt(c.i64_ty, 0, 0),
                                                        "bytes.length.nonnegative");
                in_bounds =
                    LLVMBuildAnd(c.builder, in_bounds, length_nonnegative, "bytes.length.valid");
                in_bounds = LLVMBuildAnd(c.builder, in_bounds, enough, "bytes.complete");
                in_bounds = LLVMBuildAnd(c.builder, in_bounds, nonnegative, "bytes.offset.valid");
                auto nonnull = LLVMBuildICmp(
                    c.builder, LLVMIntNE, pointer, LLVMConstNull(c.ptr_ty), "bytes.nonnull");
                auto valid = LLVMBuildAnd(c.builder, in_bounds, nonnull, "bytes.valid");
                auto origin = LLVMGetInsertBlock(c.builder);
                auto function = LLVMGetBasicBlockParent(origin);
                auto load = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "bytes.load");
                auto merge = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "bytes.merge");
                LLVMBuildCondBr(c.builder, valid, load, merge);
                LLVMPositionBuilderAtEnd(c.builder, load);
                auto address =
                    LLVMBuildGEP2(c.builder, c.i8_ty, pointer, &index, 1, "bytes.address");
                auto integer_type = bytes_read.wide ? c.i64_ty : c.i32_ty;
                auto number = LLVMConstInt(integer_type, 0, 0);
                for (auto position : positions) {
                    auto byte_offset = LLVMConstInt(c.i32_ty, position.to_u64(), 0);
                    auto byte_address = LLVMBuildGEP2(
                        c.builder, c.i8_ty, address, &byte_offset, 1, "bytes.byte.address");
                    auto byte = LLVMBuildLoad2(c.builder, c.i8_ty, byte_address, "bytes.byte");
                    auto octet = LLVMBuildZExt(c.builder, byte, integer_type, "bytes.octet");
                    auto shift_position = position;
                    if (!bytes_read.little_endian &&
                        !shift_position.try_set((last_position - position).value()))
                        RUT_TRAP("invalid JIT bytes read shift position");
                    const auto shift = shift_position.scaled_by<8>();
                    if (shift != 0)
                        octet = LLVMBuildShl(c.builder,
                                             octet,
                                             LLVMConstInt(integer_type, shift.to_u64(), 0),
                                             "bytes.shifted");
                    number = LLVMBuildOr(c.builder, number, octet, "bytes.number");
                }
                if (bytes_read.is_signed && bytes_read.width == 2) {
                    auto narrow = LLVMIntTypeInContext(c.llvm_ctx, 16);
                    number =
                        LLVMBuildSExt(c.builder,
                                      LLVMBuildTrunc(c.builder, number, narrow, "bytes.signed16"),
                                      integer_type,
                                      "bytes.signed");
                }
                LLVMBuildBr(c.builder, merge);
                LLVMPositionBuilderAtEnd(c.builder, merge);
                auto payload = LLVMBuildPhi(c.builder, integer_type, "bytes.result");
                LLVMValueRef values[] = {LLVMConstInt(integer_type, 0, 0), number};
                LLVMBasicBlockRef blocks[] = {origin, load};
                LLVMAddIncoming(payload, values, blocks, 2);
                const auto* result_type = c.cur_fn->values[inst.result.id].type;
                auto result = LLVMGetUndef(c.map_type(result_type));
                result = LLVMBuildInsertValue(c.builder,
                                              result,
                                              LLVMBuildZExt(c.builder, valid, c.i8_ty, "bytes.has"),
                                              0,
                                              "");
                result = LLVMBuildInsertValue(c.builder, result, payload, 1, "");
                c.set_value(inst.result, result);
                break;
            }
            if (kJsonOp == json::Op::NetError) {
                LLVMTypeRef params[] = {c.ptr_ty};
                auto type = LLVMFunctionType(c.i32_ty, params, 1, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_net_error");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_net_error", type);
                LLVMValueRef args[] = {c.param_conn};
                c.set_value(inst.result,
                            LLVMBuildCall2(c.builder, type, helper, args, 1, "net.error"));
                break;
            }
            if (rir::is_net_call(inst)) {
                const bool opening = kJsonOp == json::Op::NetTcp || kJsonOp == json::Op::NetUdp;
                const bool releasing = kJsonOp == json::Op::NetRelease;
                const bool closing = kJsonOp == json::Op::NetClose || releasing;
                const bool sending = kJsonOp == json::Op::NetSend;
                const bool scalar_result = opening || sending;
                constexpr auto first_net_op = range_constant<u8(json::Op::NetTcp)>();
                range_int<first_net_op.value(), u8(json::Op::NetClose) + 1> net_op;
                if (!releasing && !net_op.try_set(u8(kJsonOp))) {
                    c.failed = true;
                    break;
                }
                if (!c.advance_call_state()) break;
                auto parent = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
                auto poll = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "net.poll");
                auto pending = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "net.pending");
                auto ready = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "net.ready");
                const auto state = c.call_state.to_u64();
                LLVMAddCase(c.call_dispatch, LLVMConstInt(c.i32_ty, state, 0), poll);
                LLVMBuildBr(c.builder, poll);
                LLVMPositionBuilderAtEnd(c.builder, poll);
                auto has = LLVMBuildAlloca(c.builder, c.i8_ty, "net.has");
                auto scalar = LLVMBuildAlloca(c.builder, c.i32_ty, "net.scalar");
                auto out = LLVMBuildAlloca(c.builder, c.ptr_ty, "net.bytes");
                auto length = LLVMBuildAlloca(c.builder, c.i64_ty, "net.length");
                auto data = opening   ? c.get_value(inst.operand(0))
                            : sending ? c.get_value(inst.operand(1))
                                      : LLVMGetUndef(c.str_ty);
                auto handle = opening ? LLVMConstInt(c.i32_ty, 0, 0) : c.get_value(inst.operand(0));
                auto timeout = closing ? LLVMConstInt(c.i32_ty, releasing ? 1000 : 1, 0)
                                       : c.get_value(inst.operand(opening ? 1 : 2));
                auto amount = opening || closing || sending ? LLVMConstInt(c.i32_ty, 0, 0)
                                                            : c.get_value(inst.operand(1));
                LLVMTypeRef params[] = {c.ptr_ty,
                                        c.i32_ty,
                                        c.i32_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.i32_ty,
                                        c.i32_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty};
                auto type = LLVMFunctionType(c.i64_ty, params, 11, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_net_call");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_net_call", type);
                LLVMValueRef args[] = {
                    c.param_conn,
                    LLVMConstInt(
                        c.i32_ty,
                        releasing ? u8(rut::NetOp::Release) : (net_op - first_net_op).to_u64(),
                        0),
                    handle,
                    opening || sending ? LLVMBuildExtractValue(c.builder, data, 0, "net.data")
                                       : LLVMConstNull(c.ptr_ty),
                    opening || sending ? LLVMBuildExtractValue(c.builder, data, 1, "net.size")
                                       : LLVMConstInt(c.i64_ty, 0, 0),
                    amount,
                    timeout,
                    has,
                    scalar,
                    out,
                    length};
                auto reply = LLVMBuildCall2(c.builder, type, helper, args, 11, "net.reply");
                auto waiting =
                    LLVMBuildICmp(c.builder,
                                  LLVMIntEQ,
                                  LLVMBuildTrunc(c.builder, reply, c.i32_ty, "net.status"),
                                  LLVMConstInt(c.i32_ty, 0x80000000u, 0),
                                  "net.waiting");
                LLVMBuildCondBr(c.builder, waiting, pending, ready);
                LLVMPositionBuilderAtEnd(c.builder, pending);
                auto pc =
                    LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "net.pc");
                const u64 state_u64 = state;
                LLVMBuildStore(c.builder, LLVMConstInt(c.i32_ty, state_u64, 0), pc);
                auto ms =
                    LLVMBuildLShr(c.builder, reply, LLVMConstInt(c.i64_ty, 32, 0), "net.retry");
                auto packed =
                    LLVMBuildOr(c.builder,
                                LLVMBuildShl(c.builder, ms, LLVMConstInt(c.i64_ty, 8, 0), "net.ms"),
                                c.make_result_yield(0, std::to_underlying(YieldKind::Timer), 0),
                                "net.yield");
                c.emit_parse_unprime();
                c.emit_time_unlatch();
                LLVMBuildRet(c.builder, packed);
                LLVMPositionBuilderAtEnd(c.builder, ready);
                auto scalar_value = LLVMBuildLoad2(c.builder, c.i32_ty, scalar, "net.value");
                if (closing) {
                    c.set_value(inst.result,
                                LLVMBuildICmp(c.builder,
                                              LLVMIntNE,
                                              scalar_value,
                                              LLVMConstInt(c.i32_ty, 0, 0),
                                              "net.closed"));
                } else {
                    auto result = LLVMGetUndef(scalar_result ? c.opt_i32_ty : c.opt_str_ty);
                    result =
                        LLVMBuildInsertValue(c.builder,
                                             result,
                                             LLVMBuildLoad2(c.builder, c.i8_ty, has, "net.present"),
                                             0,
                                             "net.result");
                    result = LLVMBuildInsertValue(
                        c.builder,
                        result,
                        scalar_result ? scalar_value
                                      : LLVMBuildLoad2(c.builder, c.ptr_ty, out, "net.out"),
                        1,
                        "net.result");
                    if (!scalar_result)
                        result = LLVMBuildInsertValue(
                            c.builder,
                            result,
                            LLVMBuildLoad2(c.builder, c.i64_ty, length, "net.len"),
                            2,
                            "net.result");
                    c.set_value(inst.result, result);
                }
                break;
            }
            if (kJsonOp == json::Op::HttpCall || kJsonOp == json::Op::JwtIssueRs256Async ||
                kJsonOp == json::Op::JwtReissueRs256Async) {
                if (!c.advance_call_state()) break;
                auto parent = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
                auto poll = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.call.poll");
                auto pending =
                    LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.call.pending");
                auto ready = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.call.ready");
                const auto state = c.call_state.to_u64();
                LLVMAddCase(c.call_dispatch, LLVMConstInt(c.i32_ty, state, 0), poll);
                LLVMBuildBr(c.builder, poll);
                LLVMPositionBuilderAtEnd(c.builder, poll);
                auto policy = c.get_value(inst.operand(0));
                auto request = c.get_value(inst.operand(1));
                auto timeout = c.get_value(inst.operand(2));
                auto has = LLVMBuildAlloca(c.builder, c.i8_ty, "call.has");
                auto out = LLVMBuildAlloca(c.builder, c.ptr_ty, "call.out");
                auto length = LLVMBuildAlloca(c.builder, c.i64_ty, "call.length");
                LLVMTypeRef params[] = {c.ptr_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.i32_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty};
                auto type = LLVMFunctionType(c.i64_ty, params, 10, 0);
                const char* helper_name = kJsonOp == json::Op::JwtIssueRs256Async
                                              ? "rut_helper_jwt_issue_rs256_async"
                                              : (kJsonOp == json::Op::JwtReissueRs256Async
                                                     ? "rut_helper_jwt_reissue_rs256_async"
                                                     : "rut_helper_http_call");
                auto helper = LLVMGetNamedFunction(c.llvm_mod, helper_name);
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, helper_name, type);
                LLVMValueRef args[] = {
                    c.param_conn,
                    LLVMBuildExtractValue(c.builder, policy, 0, "call.policy.ptr"),
                    LLVMBuildExtractValue(c.builder, policy, 1, "call.policy.len"),
                    LLVMBuildExtractValue(c.builder, request, 0, "call.request.ptr"),
                    LLVMBuildExtractValue(c.builder, request, 1, "call.request.len"),
                    timeout,
                    c.call_frame,
                    has,
                    out,
                    length};
                auto reply = LLVMBuildCall2(c.builder, type, helper, args, 10, "call.reply");
                auto status = LLVMBuildTrunc(c.builder, reply, c.i32_ty, "call.status");
                auto waiting = LLVMBuildICmp(c.builder,
                                             LLVMIntEQ,
                                             status,
                                             LLVMConstInt(c.i32_ty, 0x80000000u, 0),
                                             "call.waiting");
                LLVMBuildCondBr(c.builder, waiting, pending, ready);
                LLVMPositionBuilderAtEnd(c.builder, pending);
                auto pc =
                    LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "call.pc");
                const u64 state_u64 = state;
                LLVMBuildStore(c.builder, LLVMConstInt(c.i32_ty, state_u64, 0), pc);
                auto ms =
                    LLVMBuildLShr(c.builder, reply, LLVMConstInt(c.i64_ty, 32, 0), "call.retry");
                auto packed = LLVMBuildOr(
                    c.builder,
                    LLVMBuildShl(c.builder, ms, LLVMConstInt(c.i64_ty, 8, 0), "call.ms"),
                    c.make_result_yield(0, std::to_underlying(YieldKind::Timer), 0),
                    "call.yield");
                c.emit_parse_unprime();
                c.emit_time_unlatch();
                LLVMBuildRet(c.builder, packed);
                LLVMPositionBuilderAtEnd(c.builder, ready);
                auto result = LLVMGetUndef(c.opt_str_ty);
                result =
                    LLVMBuildInsertValue(c.builder,
                                         result,
                                         LLVMBuildLoad2(c.builder, c.i8_ty, has, "call.has.value"),
                                         0,
                                         "call.result");
                result =
                    LLVMBuildInsertValue(c.builder,
                                         result,
                                         LLVMBuildLoad2(c.builder, c.ptr_ty, out, "call.out.value"),
                                         1,
                                         "call.result");
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.i64_ty, length, "call.length.value"),
                    2,
                    "call.result");
                c.set_value(inst.result, result);
                break;
            }
            if (kJsonOp == json::Op::PasswordVerifyHeader ||
                kJsonOp == json::Op::ForwardAuthHeader) {
                const char* helper_name = kJsonOp == json::Op::ForwardAuthHeader
                                              ? "rut_helper_forward_auth_header"
                                              : "rut_helper_password_verify_header";
                LLVMTypeRef params[] = {
                    c.ptr_ty, c.ptr_ty, c.i32_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty, c.i32_ty};
                LLVMTypeRef ft = LLVMFunctionType(c.i64_ty, params, 8, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, helper_name);
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, helper_name, ft);
                const auto header = c.get_value(inst.operand(0));
                const auto record = c.get_value(inst.operand(1));
                LLVMValueRef args[] = {
                    c.param_conn,
                    c.param_req_data,
                    c.param_req_len,
                    LLVMBuildExtractValue(c.builder, header, 0, "password.header.ptr"),
                    LLVMBuildExtractValue(c.builder, header, 1, "password.header.len"),
                    LLVMBuildExtractValue(c.builder, record, 0, "password.record.ptr"),
                    LLVMBuildExtractValue(c.builder, record, 1, "password.record.len"),
                    c.get_value(inst.operand(2))};
                auto reply = LLVMBuildCall2(c.builder, ft, helper, args, 8, "password.reply");
                auto status = LLVMBuildTrunc(c.builder, reply, c.i32_ty, "password.status");
                auto pending = LLVMBuildICmp(c.builder,
                                             LLVMIntEQ,
                                             status,
                                             LLVMConstInt(c.i32_ty, 0x80000000u, 0),
                                             "password.pending");
                auto parent = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
                auto suspend =
                    LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "password.suspend");
                auto ready = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "password.ready");
                LLVMBuildCondBr(c.builder, pending, suspend, ready);
                LLVMPositionBuilderAtEnd(c.builder, suspend);
                auto ms = LLVMBuildLShr(
                    c.builder, reply, LLVMConstInt(c.i64_ty, 32, 0), "password.retry");
                auto packed = LLVMBuildOr(
                    c.builder,
                    LLVMBuildShl(c.builder, ms, LLVMConstInt(c.i64_ty, 8, 0), "password.ms"),
                    c.make_result_yield(0, std::to_underlying(YieldKind::Timer), 0),
                    "password.yield");
                c.emit_parse_unprime();
                c.emit_time_unlatch();
                LLVMBuildRet(c.builder, packed);
                LLVMPositionBuilderAtEnd(c.builder, ready);
                c.set_value(inst.result, status);
                break;
            }
            if (kJsonOp == json::Op::JwtIssueHs256 || kJsonOp == json::Op::JwtIssueHs256WithId ||
                kJsonOp == json::Op::JwtIssueHs256WithIdAndScope) {
                const bool kWithId = kJsonOp != json::Op::JwtIssueHs256;
                const bool kWithScope = kJsonOp == json::Op::JwtIssueHs256WithIdAndScope;
                range_int<4, 7> string_count;
                if (kWithScope)
                    string_count = range_constant<6>();
                else if (kWithId)
                    string_count = range_constant<5>();
                const auto ttl = range_constant<2>() + string_count.scaled_by<2>();
                const auto has = ttl + range_constant<1>();
                const auto ptr = ttl + range_constant<2>();
                const auto len = ttl + range_constant<3>();
                const auto param_count = (ttl + range_constant<4>()).to<unsigned>();
                checked_index_range<6> strings;
                if (!decltype(strings)::try_make(string_count.value(), &strings)) {
                    c.failed = true;
                    break;
                }
                LLVMValueRef output_has = LLVMBuildAlloca(c.builder, c.i8_ty, "jwt.issue.has");
                LLVMValueRef output_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "jwt.issue.ptr");
                LLVMValueRef output_len = LLVMBuildAlloca(c.builder, c.i64_ty, "jwt.issue.len");
                LLVMTypeRef params[18]{};
                params[0] = c.ptr_ty;
                params[1] = c.ptr_ty;
                for (const auto i : strings) {
                    const auto pair = i.scaled_by<2>();
                    (pair + range_constant<2>()).at(params) = c.ptr_ty;
                    (pair + range_constant<3>()).at(params) = c.i64_ty;
                }
                ttl.at(params) = c.i32_ty;
                has.at(params) = c.ptr_ty;
                ptr.at(params) = c.ptr_ty;
                len.at(params) = c.ptr_ty;
                LLVMTypeRef type = LLVMFunctionType(c.void_ty, params, param_count, 0);
                const char* helper_name = kWithScope
                                              ? "rut_helper_jwt_issue_hs256_with_id_and_scope"
                                              : (kWithId ? "rut_helper_jwt_issue_hs256_with_id"
                                                         : "rut_helper_jwt_issue_hs256");
                LLVMValueRef helper = LLVMGetNamedFunction(c.llvm_mod, helper_name);
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, helper_name, type);
                LLVMValueRef args[18] = {c.param_conn, c.param_arena};
                for (const auto i : strings) {
                    const auto pair = i.scaled_by<2>();
                    LLVMValueRef value = c.get_value(inst.operand(i.to<unsigned>()));
                    (pair + range_constant<2>()).at(args) =
                        LLVMBuildExtractValue(c.builder, value, 0, "jwt.arg.ptr");
                    (pair + range_constant<3>()).at(args) =
                        LLVMBuildExtractValue(c.builder, value, 1, "jwt.arg.len");
                }
                ttl.at(args) = c.get_value(inst.operand(string_count.to<unsigned>()));
                has.at(args) = output_has;
                ptr.at(args) = output_ptr;
                len.at(args) = output_len;
                LLVMBuildCall2(c.builder, type, helper, args, param_count, "");
                LLVMValueRef result =
                    LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
                result =
                    LLVMBuildInsertValue(c.builder,
                                         result,
                                         LLVMBuildLoad2(c.builder, c.i8_ty, output_has, "jwt.has"),
                                         0,
                                         "");
                result =
                    LLVMBuildInsertValue(c.builder,
                                         result,
                                         LLVMBuildLoad2(c.builder, c.ptr_ty, output_ptr, "jwt.ptr"),
                                         1,
                                         "");
                result =
                    LLVMBuildInsertValue(c.builder,
                                         result,
                                         LLVMBuildLoad2(c.builder, c.i64_ty, output_len, "jwt.len"),
                                         2,
                                         "");
                c.set_value(inst.result, result);
                break;
            }
            checked_index_range<3> arguments;
            if (!decltype(arguments)::try_make(inst.operand_count, &arguments)) {
                c.failed = true;
                break;
            }
            LLVMTypeRef params[] = {c.ptr_ty,
                                    c.ptr_ty,
                                    c.i32_ty,
                                    c.ptr_ty,
                                    c.i64_ty,
                                    c.ptr_ty,
                                    c.i64_ty,
                                    c.ptr_ty,
                                    c.i64_ty,
                                    c.i64_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(c.void_ty, params, 14, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_json");
            if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_json", ft);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "json.has");
            LLVMValueRef out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "json.ptr");
            LLVMValueRef out_len = LLVMBuildAlloca(c.builder, c.i64_ty, "json.len");
            LLVMValueRef out_num = LLVMBuildAlloca(c.builder, c.i64_ty, "json.num");
            LLVMValueRef args[] = {c.param_conn,
                                   c.param_arena,
                                   LLVMConstInt(c.i32_ty, low32_bits(inst.imm.i32_val), 0),
                                   LLVMConstNull(c.ptr_ty),
                                   LLVMConstInt(c.i64_ty, 0, 0),
                                   LLVMConstNull(c.ptr_ty),
                                   LLVMConstInt(c.i64_ty, 0, 0),
                                   LLVMConstNull(c.ptr_ty),
                                   LLVMConstInt(c.i64_ty, 0, 0),
                                   LLVMConstInt(c.i64_ty, 0, 0),
                                   out_has,
                                   out_ptr,
                                   out_len,
                                   out_num};
            for (const auto slot : arguments) {
                const auto operand = slot.at(inst.operands);
                auto val = c.get_value(operand);
                const auto* ty = c.cur_fn->values[operand.id].type;
                if (ty->kind == rir::TypeKind::Str) {
                    const auto pair_offset = slot.scaled_by<2>();
                    (range_constant<3>() + pair_offset).at(args) =
                        LLVMBuildExtractValue(c.builder, val, 0, "json.arg.ptr");
                    (range_constant<4>() + pair_offset).at(args) =
                        LLVMBuildExtractValue(c.builder, val, 1, "json.arg.len");
                } else if (ty->kind == rir::TypeKind::I64)
                    args[9] = val;
                else if (ty->kind == rir::TypeKind::I32)
                    args[9] = LLVMBuildSExt(c.builder, val, c.i64_ty, "json.int");
                else
                    args[9] = LLVMBuildZExt(c.builder, val, c.i64_ty, "json.bool");
            }
            LLVMBuildCall2(c.builder, ft, fn, args, 14, "");
            const auto* result_type = c.cur_fn->values[inst.result.id].type;
            const bool optional = result_type->kind == rir::TypeKind::Optional;
            const auto* inner = optional ? result_type->inner : result_type;
            LLVMValueRef result;
            if (inner->kind == rir::TypeKind::Str) {
                result = LLVMGetUndef(c.str_ty);
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "json.result.ptr"),
                    0,
                    "");
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.i64_ty, out_len, "json.result.len"),
                    1,
                    "");
            } else {
                result = LLVMBuildLoad2(c.builder, c.i64_ty, out_num, "json.result.number");
                if (inner->kind == rir::TypeKind::I32)
                    result = LLVMBuildTrunc(c.builder, result, c.i32_ty, "json.count");
                if (inner->kind == rir::TypeKind::Bool)
                    result = LLVMBuildTrunc(c.builder, result, c.i1_ty, "json.boolean");
            }
            if (optional) {
                LLVMValueRef opt = LLVMGetUndef(c.map_type(result_type));
                opt = LLVMBuildInsertValue(
                    c.builder,
                    opt,
                    LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "json.result.has"),
                    0,
                    "");
                if (inner->kind == rir::TypeKind::Str) {
                    opt = LLVMBuildInsertValue(
                        c.builder, opt, LLVMBuildExtractValue(c.builder, result, 0, ""), 1, "");
                    opt = LLVMBuildInsertValue(
                        c.builder, opt, LLVMBuildExtractValue(c.builder, result, 1, ""), 2, "");
                } else
                    opt = LLVMBuildInsertValue(c.builder, opt, result, 1, "");
                result = opt;
            }
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::HashDigest: {
            checked_index_range<2> arguments;
            if (!decltype(arguments)::try_make(inst.operand_count, &arguments)) {
                c.failed = true;
                break;
            }
            LLVMValueRef has = LLVMBuildAlloca(c.builder, c.i8_ty, "hash.has");
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "hash.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "hash.len");
            LLVMBuildStore(c.builder, LLVMConstInt(c.i8_ty, 0, 0), has);
            LLVMBuildStore(c.builder, LLVMConstNull(c.ptr_ty), ptr);
            LLVMBuildStore(c.builder, LLVMConstInt(c.i64_ty, 0, 0), len);
            LLVMValueRef input[4] = {LLVMConstNull(c.ptr_ty),
                                     LLVMConstInt(c.i64_ty, 0, 0),
                                     LLVMConstNull(c.ptr_ty),
                                     LLVMConstInt(c.i64_ty, 0, 0)};
            for (const auto slot : arguments) {
                LLVMValueRef value = c.get_value(slot.at(inst.operands));
                const auto offset = slot.scaled_by<2>();
                offset.at(input) = LLVMBuildExtractValue(c.builder, value, 0, "hash.input.ptr");
                (offset + range_constant<1>()).at(input) =
                    LLVMBuildExtractValue(c.builder, value, 1, "hash.input.len");
            }
            LLVMTypeRef available_params[] = {c.ptr_ty, c.ptr_ty};
            LLVMTypeRef available_type = LLVMFunctionType(c.i8_ty, available_params, 2, 0);
            LLVMValueRef available_fn =
                LLVMGetNamedFunction(c.llvm_mod, "rut_helper_hash_available");
            if (!available_fn)
                available_fn =
                    LLVMAddFunction(c.llvm_mod, "rut_helper_hash_available", available_type);
            LLVMValueRef available_args[] = {c.param_conn, c.param_arena};
            LLVMValueRef available = LLVMBuildCall2(
                c.builder, available_type, available_fn, available_args, 2, "hash.available");
            LLVMValueRef llvm_fn = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            LLVMBasicBlockRef compute =
                LLVMAppendBasicBlockInContext(c.llvm_ctx, llvm_fn, "hash.compute");
            LLVMBasicBlockRef done =
                LLVMAppendBasicBlockInContext(c.llvm_ctx, llvm_fn, "hash.done");
            LLVMBuildCondBr(
                c.builder,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, available, LLVMConstInt(c.i8_ty, 0, 0), "hash.ready"),
                compute,
                done);
            // Place scratch in the entry block so a bounded loop cannot accumulate stack
            // allocations.
            LLVMBuilderRef entry_builder = LLVMCreateBuilderInContext(c.llvm_ctx);
            LLVMBasicBlockRef entry = LLVMGetEntryBasicBlock(llvm_fn);
            LLVMValueRef first = LLVMGetFirstInstruction(entry);
            if (first)
                LLVMPositionBuilderBefore(entry_builder, first);
            else
                LLVMPositionBuilderAtEnd(entry_builder, entry);
            LLVMValueRef scratch = LLVMBuildAlloca(
                entry_builder, LLVMArrayType(c.i8_ty, kMaxHashHexBytes), "hash.scratch");
            LLVMValueRef digest_len = LLVMBuildAlloca(entry_builder, c.i64_ty, "hash.digest.len");
            LLVMDisposeBuilder(entry_builder);
            LLVMPositionBuilderAtEnd(c.builder, compute);
            const auto kOperation = low32_bits(inst.imm.i32_val);
            const bool kKeyed = (kOperation & kHashHmacFlag) != 0;
            LLVMTypeRef digest_params[] = {c.i32_ty,
                                           c.ptr_ty,
                                           c.i64_ty,
                                           c.ptr_ty,
                                           c.i64_ty,
                                           c.i32_ty,
                                           c.ptr_ty,
                                           c.i64_ty,
                                           c.ptr_ty};
            LLVMTypeRef digest_type = LLVMFunctionType(c.i32_ty, digest_params, 9, 0);
            LLVMValueRef digest_fn =
                LLVMGetNamedFunction(c.llvm_mod, "rut_helper_crypto_digest_hex_i64");
            if (!digest_fn)
                digest_fn =
                    LLVMAddFunction(c.llvm_mod, "rut_helper_crypto_digest_hex_i64", digest_type);
            LLVMValueRef digest_args[] = {LLVMConstInt(c.i32_ty, kOperation & ~kHashHmacFlag, 0),
                                          kKeyed ? input[2] : input[0],
                                          kKeyed ? input[3] : input[1],
                                          kKeyed ? input[0] : LLVMConstNull(c.ptr_ty),
                                          kKeyed ? input[1] : LLVMConstInt(c.i64_ty, 0, 0),
                                          LLVMConstInt(c.i32_ty, kKeyed ? 1 : 0, 0),
                                          scratch,
                                          LLVMConstInt(c.i64_ty, kMaxHashHexBytes, 0),
                                          digest_len};
            LLVMValueRef computed =
                LLVMBuildCall2(c.builder, digest_type, digest_fn, digest_args, 9, "hash.computed");
            LLVMTypeRef publish_params[] = {
                c.ptr_ty, c.ptr_ty, c.ptr_ty, c.i64_ty, c.i64_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef publish_type = LLVMFunctionType(c.void_ty, publish_params, 8, 0);
            LLVMValueRef publish_fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_hash_publish");
            if (!publish_fn)
                publish_fn = LLVMAddFunction(c.llvm_mod, "rut_helper_hash_publish", publish_type);
            LLVMValueRef publish_args[] = {
                c.param_conn,
                c.param_arena,
                scratch,
                LLVMBuildLoad2(c.builder, c.i64_ty, digest_len, "hash.digest.length"),
                LLVMBuildZExt(c.builder, computed, c.i64_ty, "hash.computed.wide"),
                has,
                ptr,
                len};
            LLVMBuildCall2(c.builder, publish_type, publish_fn, publish_args, 8, "");
            LLVMTypeRef clear_params[] = {c.ptr_ty, c.i32_ty};
            LLVMTypeRef clear_type = LLVMFunctionType(c.void_ty, clear_params, 2, 0);
            LLVMValueRef clear_fn = LLVMGetNamedFunction(c.llvm_mod, "rut_crypto_clear_v1");
            if (!clear_fn)
                clear_fn = LLVMAddFunction(c.llvm_mod, "rut_crypto_clear_v1", clear_type);
            LLVMValueRef clear_args[] = {scratch, LLVMConstInt(c.i32_ty, kMaxHashHexBytes, 0)};
            LLVMBuildCall2(c.builder, clear_type, clear_fn, clear_args, 2, "");
            LLVMBuildBr(c.builder, done);
            LLVMPositionBuilderAtEnd(c.builder, done);
            LLVMValueRef result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i8_ty, has, "hash.result.has"),
                                     0,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "hash.result.ptr"),
                                     1,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i64_ty, len, "hash.result.len"),
                                     2,
                                     "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::Uuid: {
            LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(c.void_ty, params, 5, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_uuid");
            if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_uuid", ft);
            LLVMValueRef has = LLVMBuildAlloca(c.builder, c.i8_ty, "uuid.has");
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "uuid.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "uuid.len");
            LLVMValueRef args[] = {c.param_conn, c.param_arena, has, ptr, len};
            LLVMBuildCall2(c.builder, ft, fn, args, 5, "");
            LLVMValueRef result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i8_ty, has, "uuid.result.has"),
                                     0,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "uuid.result.ptr"),
                                     1,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i64_ty, len, "uuid.result.len"),
                                     2,
                                     "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::TimerSchedule: {
            LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty, c.i64_ty};
            auto type = LLVMFunctionType(c.i64_ty, params, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_timer_schedule");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_timer_schedule", type);
            LLVMValueRef args[] = {c.make_global_str(inst.imm.str_val, "timer.name"),
                                   LLVMConstInt(c.i64_ty, inst.imm.str_val.len.to_u64(), 0),
                                   c.get_value(inst.operands[0])};
            c.set_value(inst.result,
                        LLVMBuildCall2(c.builder, type, helper, args, 3, "timer.handle"));
            break;
        }
        case rir::Opcode::TimerHandleCancel:
        case rir::Opcode::TimerHandleReschedule: {
            LLVMTypeRef params[] = {c.i64_ty, c.i64_ty, c.i32_ty};
            auto type = LLVMFunctionType(c.i64_ty, params, 3, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_timer_change");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_timer_change", type);
            LLVMValueRef args[] = {
                c.get_value(inst.operands[0]),
                inst.op == rir::Opcode::TimerHandleCancel ? LLVMConstInt(c.i64_ty, 0, 0)
                                                          : c.get_value(inst.operands[1]),
                LLVMConstInt(c.i32_ty, inst.op == rir::Opcode::TimerHandleCancel, 0)};
            const auto result = LLVMBuildCall2(c.builder, type, helper, args, 3, "timer.changed");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, result, LLVMConstInt(c.i64_ty, 0, 0), "timer.ok"));
            break;
        }
        case rir::Opcode::TimerCancel: {
            LLVMTypeRef params[] = {c.ptr_ty, c.i64_ty};
            LLVMTypeRef type = LLVMFunctionType(c.i64_ty, params, 2, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_timer_cancel");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_timer_cancel", type);
            auto name = c.make_global_str(inst.imm.str_val, "timer.name");
            LLVMValueRef args[] = {name, LLVMConstInt(c.i64_ty, inst.imm.str_val.len.to_u64(), 0)};
            c.set_value(inst.result,
                        LLVMBuildCall2(c.builder, type, helper, args, 2, "timer.cancel"));
            break;
        }
        case rir::Opcode::RandomBytes: {
            LLVMValueRef count =
                LLVMBuildSExt(c.builder, c.get_value(inst.operand(0)), c.i64_ty, "rand.count");
            LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.ptr_ty, c.ptr_ty};
            LLVMTypeRef ft = LLVMFunctionType(c.void_ty, params, 6, 0);
            LLVMValueRef fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_random_bytes");
            if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_random_bytes", ft);
            LLVMValueRef has = LLVMBuildAlloca(c.builder, c.i8_ty, "rand.has");
            LLVMValueRef ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "rand.ptr");
            LLVMValueRef len = LLVMBuildAlloca(c.builder, c.i64_ty, "rand.len");
            LLVMValueRef args[] = {c.param_conn, c.param_arena, count, has, ptr, len};
            LLVMBuildCall2(c.builder, ft, fn, args, 6, "");
            LLVMValueRef result = LLVMGetUndef(c.map_type(c.cur_fn->values[inst.result.id].type));
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i8_ty, has, "rand.result.has"),
                                     0,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, ptr, "rand.result.ptr"),
                                     1,
                                     "");
            result =
                LLVMBuildInsertValue(c.builder,
                                     result,
                                     LLVMBuildLoad2(c.builder, c.i64_ty, len, "rand.result.len"),
                                     2,
                                     "");
            c.set_value(inst.result, result);
            break;
        }
        case rir::Opcode::TimeNowMicros: {
            LLVMValueRef v = LLVMBuildCall2(c.builder,
                                            LLVMGlobalGetValueType(c.get_time_now_micros()),
                                            c.get_time_now_micros(),
                                            nullptr,
                                            0,
                                            "time.now_micros");
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::TimeNowUnix: {
            LLVMTypeRef params[] = {c.ptr_ty};
            const auto kType = LLVMFunctionType(c.i8_ty, params, 1, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_time_now_unix");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_time_now_unix", kType);
            LLVMValueRef out_sec = LLVMBuildAlloca(c.builder, c.i64_ty, "time.unix.out");
            LLVMValueRef args[] = {out_sec};
            LLVMValueRef has = LLVMBuildCall2(c.builder, kType, helper, args, 1, "time.unix.has");
            LLVMValueRef sec = LLVMBuildLoad2(c.builder, c.i64_ty, out_sec, "time.unix.val");
            LLVMTypeRef opt_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(opt_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, has, 0, "time.unix.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, sec, 1, "time.unix.opt.val");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::MaxInt:
        case rir::Opcode::MinInt: {
            // Signed select at the operand width — single evaluation of both
            // operands (max/min are NOT an IfElse desugar: that would clone
            // the operand trees and re-execute any effectful expression).
            const auto* res_ty = c.cur_fn->values[inst.result.id].type;
            const bool kInt64 = res_ty && res_ty->kind == rir::TypeKind::Int &&
                                c.value_int_repr(inst.result) == IntRepr::I64 &&
                                c.value_int_repr(inst.operands[0]) == IntRepr::I64 &&
                                c.value_int_repr(inst.operands[1]) == IntRepr::I64;
            LLVMValueRef a =
                kInt64 ? c.get_value_raw(inst.operands[0]) : c.get_value(inst.operands[0]);
            LLVMValueRef b =
                kInt64 ? c.get_value_raw(inst.operands[1]) : c.get_value(inst.operands[1]);
            LLVMValueRef cond = LLVMBuildICmp(
                c.builder,
                inst.op == rir::Opcode::MaxInt
                    ? (c.is_unsigned_operand(inst.operands[0]) ? LLVMIntUGT : LLVMIntSGT)
                    : (c.is_unsigned_operand(inst.operands[0]) ? LLVMIntULT : LLVMIntSLT),
                a,
                b,
                "minmax.cmp");
            LLVMValueRef r = LLVMBuildSelect(c.builder, cond, a, b, "minmax");
            c.set_value(inst.result, r);
            break;
        }
        case rir::Opcode::SextI64: {
            LLVMValueRef v =
                LLVMBuildSExt(c.builder, c.get_value(inst.operands[0]), c.i64_ty, "sext.i64");
            c.set_value(inst.result, v);
            break;
        }

        // ── Cache state ──
        case rir::Opcode::CacheGet: {
            range_int<0, rir::Module::kMaxCacheInstances> cache_index;
            if (!cache_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid cache instance");
            LLVMValueRef instance = LLVMConstInt(c.i32_ty, cache_index.to_u64(), 0);
            const Str kName = c.source_module->cache_instances[cache_index.index()].name;
            LLVMValueRef identity =
                LLVMConstInt(c.i64_ty, cache_instance_identity(kName.ptr, kName.len.value()), 0);
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "cache.has");
            LLVMValueRef out_val = LLVMBuildAlloca(c.builder, c.i64_ty, "cache.val");
            LLVMValueRef args[] = {instance, identity, key, out_has, out_val};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_cache_get()),
                           c.get_cache_get(),
                           args,
                           5,
                           "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "cache.h");
            LLVMValueRef v = LLVMBuildLoad2(c.builder, c.i64_ty, out_val, "cache.v");
            // Optional(i64) uses map_type's generic {i8, payload} layout.
            LLVMTypeRef opt_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(opt_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "cache.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, v, 1, "cache.opt.val");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::CacheSet: {
            range_int<0, rir::Module::kMaxCacheInstances> cache_index;
            if (!cache_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid cache instance");
            LLVMValueRef instance = LLVMConstInt(c.i32_ty, cache_index.to_u64(), 0);
            const Str kName = c.source_module->cache_instances[cache_index.index()].name;
            LLVMValueRef identity =
                LLVMConstInt(c.i64_ty, cache_instance_identity(kName.ptr, kName.len.value()), 0);
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef val = c.get_value(inst.operands[1]);
            LLVMValueRef args[] = {instance, identity, key, val};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_cache_set()),
                           c.get_cache_set(),
                           args,
                           4,
                           "");
            // The instruction's value echoes the stored i64.
            c.set_value(inst.result, val);
            break;
        }

        case rir::Opcode::LruGet:
        case rir::Opcode::LruSet:
        case rir::Opcode::LruRemove: {
            range_int<0, rir::Module::kMaxLruInstances> slot;
            if (!slot.try_set(inst.imm.i32_val)) RUT_TRAP("invalid LRU instance");
            const auto& spec = slot.at(c.source_module->lru_instances);
            auto key = c.get_value(inst.operands[0]);
            auto key_ptr = LLVMBuildExtractValue(c.builder, key, 0, "lru.key");
            auto key_len = LLVMBuildExtractValue(c.builder, key, 1, "lru.key_len");
            auto name = c.make_global_str(spec.name, "lru.name");
            auto index = LLVMConstInt(c.i64_ty, slot.to_u64(), 0);
            auto name_len = LLVMConstInt(c.i64_ty, spec.name.len.to_u64(), 0);
            auto capacity = LLVMConstInt(
                c.i64_ty, range_int{spec.capacity}.max(range_constant<0>()).to_u64(), 0);
            auto ttl =
                LLVMConstInt(c.i64_ty, range_int{spec.ttl_us}.max(range_constant<0>()).to_u64(), 0);
            auto max_key = LLVMConstInt(
                c.i64_ty, range_int{spec.max_key_bytes}.max(range_constant<0>()).to_u64(), 0);
            auto max_value = LLVMConstInt(
                c.i64_ty, range_int{spec.max_value_bytes}.max(range_constant<0>()).to_u64(), 0);
            if (inst.op == rir::Opcode::LruGet) {
                LLVMTypeRef types[] = {c.ptr_ty,
                                       c.ptr_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.ptr_ty,
                                       c.ptr_ty};
                auto ft = LLVMFunctionType(c.void_ty, types, 14, 0);
                auto fn = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_lru_get");
                if (!fn) fn = LLVMAddFunction(c.llvm_mod, "rut_helper_lru_get", ft);
                auto has_out = LLVMBuildAlloca(c.builder, c.i8_ty, "lru.has");
                auto ptr_out = LLVMBuildAlloca(c.builder, c.ptr_ty, "lru.ptr");
                auto len_out = LLVMBuildAlloca(c.builder, c.i64_ty, "lru.len");
                LLVMValueRef args[] = {c.param_conn,
                                       c.param_arena,
                                       index,
                                       name,
                                       name_len,
                                       capacity,
                                       ttl,
                                       max_key,
                                       max_value,
                                       key_ptr,
                                       key_len,
                                       has_out,
                                       ptr_out,
                                       len_out};
                LLVMBuildCall2(c.builder, ft, fn, args, 14, "");
                auto result = LLVMGetUndef(c.opt_str_ty);
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.i8_ty, has_out, "lru.has.value"),
                    0,
                    "");
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.ptr_ty, ptr_out, "lru.ptr.value"),
                    1,
                    "");
                result = LLVMBuildInsertValue(
                    c.builder,
                    result,
                    LLVMBuildLoad2(c.builder, c.i64_ty, len_out, "lru.len.value"),
                    2,
                    "");
                c.set_value(inst.result, result);
            } else {
                const bool set = inst.op == rir::Opcode::LruSet;
                LLVMTypeRef types[] = {c.ptr_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.i64_ty,
                                       c.ptr_ty,
                                       c.i64_ty};
                const auto count = set ? 12u : 10u;
                auto ft = LLVMFunctionType(c.i8_ty, types, count, 0);
                const char* helper_name = set ? "rut_helper_lru_set" : "rut_helper_lru_remove";
                auto fn = LLVMGetNamedFunction(c.llvm_mod, helper_name);
                if (!fn) fn = LLVMAddFunction(c.llvm_mod, helper_name, ft);
                LLVMValueRef args[] = {c.param_conn,
                                       index,
                                       name,
                                       name_len,
                                       capacity,
                                       ttl,
                                       max_key,
                                       max_value,
                                       key_ptr,
                                       key_len,
                                       nullptr,
                                       nullptr};
                if (set) {
                    auto value = c.get_value(inst.operands[1]);
                    args[10] = LLVMBuildExtractValue(c.builder, value, 0, "lru.value");
                    args[11] = LLVMBuildExtractValue(c.builder, value, 1, "lru.value_len");
                }
                auto ok = LLVMBuildCall2(c.builder, ft, fn, args, count, "lru.ok");
                c.set_value(inst.result,
                            LLVMBuildICmp(
                                c.builder, LLVMIntNE, ok, LLVMConstInt(c.i8_ty, 0, 0), "lru.bool"));
            }
            break;
        }

        // ── Hash state (strict non-evicting fixed-capacity table) ──
        case rir::Opcode::HashGet: {
            range_int<0, rir::Module::kMaxHashInstances> hash_index;
            if (!hash_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid hash instance");
            const auto& hi = c.source_module->hash_instances[hash_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, hash_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty,
                hash_instance_identity(
                    hi.name.ptr, hi.name.len.value(), hash_key_kind_from_u8(hi.key_kind)),
                0);
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "hash.has");
            LLVMValueRef out_val = LLVMBuildAlloca(c.builder, c.i64_ty, "hash.val");
            if (hi.key_kind == hash_key_kind_to_u8(HashKeyKind::Str)) {
                LLVMValueRef key_ptr = LLVMBuildExtractValue(c.builder, key, 0, "hash.kptr");
                LLVMValueRef key_len = LLVMBuildExtractValue(c.builder, key, 1, "hash.klen");
                LLVMValueRef args[] = {instance, identity, key_ptr, key_len, out_has, out_val};
                LLVMBuildCall2(c.builder,
                               LLVMGlobalGetValueType(c.get_hash_get_str()),
                               c.get_hash_get_str(),
                               args,
                               6,
                               "");
            } else {
                LLVMValueRef wide_key = hi.key_kind == hash_key_kind_to_u8(HashKeyKind::IP)
                                            ? LLVMBuildZExt(c.builder, key, c.i64_ty, "hash.kip")
                                            : key;
                LLVMValueRef args[] = {instance, identity, wide_key, out_has, out_val};
                LLVMBuildCall2(c.builder,
                               LLVMGlobalGetValueType(c.get_hash_get_int()),
                               c.get_hash_get_int(),
                               args,
                               5,
                               "");
            }
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "hash.h");
            LLVMValueRef v = LLVMBuildLoad2(c.builder, c.i64_ty, out_val, "hash.v");
            LLVMTypeRef opt_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(opt_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "hash.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, v, 1, "hash.opt.val");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::HashSet: {
            range_int<0, rir::Module::kMaxHashInstances> hash_index;
            if (!hash_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid hash instance");
            const auto& hi = c.source_module->hash_instances[hash_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, hash_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty,
                hash_instance_identity(
                    hi.name.ptr, hi.name.len.value(), hash_key_kind_from_u8(hi.key_kind)),
                0);
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef val = c.get_value(inst.operands[1]);
            LLVMValueRef ok_u8 = nullptr;
            if (hi.key_kind == hash_key_kind_to_u8(HashKeyKind::Str)) {
                LLVMValueRef key_ptr = LLVMBuildExtractValue(c.builder, key, 0, "hash.kptr");
                LLVMValueRef key_len = LLVMBuildExtractValue(c.builder, key, 1, "hash.klen");
                LLVMValueRef args[] = {instance, identity, key_ptr, key_len, val};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_hash_set_str()),
                                       c.get_hash_set_str(),
                                       args,
                                       5,
                                       "hash.set.ok");
            } else {
                LLVMValueRef wide_key = hi.key_kind == hash_key_kind_to_u8(HashKeyKind::IP)
                                            ? LLVMBuildZExt(c.builder, key, c.i64_ty, "hash.kip")
                                            : key;
                LLVMValueRef args[] = {instance, identity, wide_key, val};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_hash_set_int()),
                                       c.get_hash_set_int(),
                                       args,
                                       4,
                                       "hash.set.ok");
            }
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "hash.set.b"));
            break;
        }
        case rir::Opcode::HashDelete: {
            range_int<0, rir::Module::kMaxHashInstances> hash_index;
            if (!hash_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid hash instance");
            const auto& hi = c.source_module->hash_instances[hash_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, hash_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty,
                hash_instance_identity(
                    hi.name.ptr, hi.name.len.value(), hash_key_kind_from_u8(hi.key_kind)),
                0);
            LLVMValueRef key = c.get_value(inst.operands[0]);
            LLVMValueRef ok_u8 = nullptr;
            if (hi.key_kind == hash_key_kind_to_u8(HashKeyKind::Str)) {
                LLVMValueRef key_ptr = LLVMBuildExtractValue(c.builder, key, 0, "hash.kptr");
                LLVMValueRef key_len = LLVMBuildExtractValue(c.builder, key, 1, "hash.klen");
                LLVMValueRef args[] = {instance, identity, key_ptr, key_len};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_hash_del_str()),
                                       c.get_hash_del_str(),
                                       args,
                                       4,
                                       "hash.del.ok");
            } else {
                LLVMValueRef wide_key = hi.key_kind == hash_key_kind_to_u8(HashKeyKind::IP)
                                            ? LLVMBuildZExt(c.builder, key, c.i64_ty, "hash.kip")
                                            : key;
                LLVMValueRef args[] = {instance, identity, wide_key};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_hash_del_int()),
                                       c.get_hash_del_int(),
                                       args,
                                       3,
                                       "hash.del.ok");
            }
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "hash.del.b"));
            break;
        }
        case rir::Opcode::HashCount: {
            range_int<0, rir::Module::kMaxHashInstances> hash_index;
            if (!hash_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid hash instance");
            const auto& hi = c.source_module->hash_instances[hash_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, hash_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty,
                hash_instance_identity(
                    hi.name.ptr, hi.name.len.value(), hash_key_kind_from_u8(hi.key_kind)),
                0);
            LLVMValueRef args[] = {instance, identity};
            LLVMValueRef count = LLVMBuildCall2(c.builder,
                                                LLVMGlobalGetValueType(c.get_hash_count()),
                                                c.get_hash_count(),
                                                args,
                                                2,
                                                "hash.count");
            c.set_value(inst.result, count);
            break;
        }

        // ── Gauge state (exact indexed in-flight concurrency counter) ──
        case rir::Opcode::GaugeGet: {
            range_int<0, rir::Module::kMaxGaugeInstances> gauge_index;
            if (!gauge_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid gauge instance");
            const auto& gi = c.source_module->gauge_instances[gauge_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, gauge_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, gauge_instance_identity(gi.name.ptr, gi.name.len.value()), 0);
            LLVMValueRef slot = c.get_value(inst.operands[0]);
            LLVMValueRef out_has = LLVMBuildAlloca(c.builder, c.i8_ty, "gauge.has");
            LLVMValueRef out_val = LLVMBuildAlloca(c.builder, c.i64_ty, "gauge.val");
            LLVMValueRef args[] = {instance, identity, slot, out_has, out_val};
            LLVMBuildCall2(c.builder,
                           LLVMGlobalGetValueType(c.get_gauge_get()),
                           c.get_gauge_get(),
                           args,
                           5,
                           "");
            LLVMValueRef h = LLVMBuildLoad2(c.builder, c.i8_ty, out_has, "gauge.h");
            LLVMValueRef v = LLVMBuildLoad2(c.builder, c.i64_ty, out_val, "gauge.v");
            LLVMTypeRef opt_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(opt_ty);
            opt = LLVMBuildInsertValue(c.builder, opt, h, 0, "gauge.opt.has");
            opt = LLVMBuildInsertValue(c.builder, opt, v, 1, "gauge.opt.val");
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::GaugeAcquire: {
            range_int<0, rir::Module::kMaxGaugeInstances> gauge_index;
            if (!gauge_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid gauge instance");
            const auto& gi = c.source_module->gauge_instances[gauge_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, gauge_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, gauge_instance_identity(gi.name.ptr, gi.name.len.value()), 0);
            LLVMValueRef slot = c.get_value(inst.operands[0]);
            LLVMValueRef limit = c.get_value(inst.operands[1]);
            LLVMValueRef args[] = {c.param_conn, instance, identity, slot, limit};
            LLVMValueRef ok_u8 = LLVMBuildCall2(c.builder,
                                                LLVMGlobalGetValueType(c.get_gauge_acquire()),
                                                c.get_gauge_acquire(),
                                                args,
                                                5,
                                                "gauge.acq.ok");
            c.set_value(
                inst.result,
                LLVMBuildICmp(
                    c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "gauge.acq.b"));
            break;
        }
        case rir::Opcode::GaugeCapacity: {
            range_int<0, rir::Module::kMaxGaugeInstances> gauge_index;
            if (!gauge_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid gauge instance");
            const auto& gi = c.source_module->gauge_instances[gauge_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, gauge_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, gauge_instance_identity(gi.name.ptr, gi.name.len.value()), 0);
            LLVMValueRef args[] = {instance, identity};
            LLVMValueRef cap = LLVMBuildCall2(c.builder,
                                              LLVMGlobalGetValueType(c.get_gauge_capacity()),
                                              c.get_gauge_capacity(),
                                              args,
                                              2,
                                              "gauge.cap");
            c.set_value(inst.result, cap);
            break;
        }

        // ── Set<IP> / Set<CIDR> state (exact IPv4 LPM radix trie) ──
        case rir::Opcode::SetContains: {
            range_int<0, rir::Module::kMaxSetInstances> set_index;
            if (!set_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid set instance");
            const auto& si = c.source_module->set_instances[set_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, set_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, cidr_set_instance_identity(si.name.ptr, si.name.len.value()), 0);
            LLVMValueRef ip64 =
                LLVMBuildZExt(c.builder, c.get_value(inst.operands[0]), c.i64_ty, "set.ip");
            LLVMValueRef args[] = {instance, identity, ip64};
            LLVMValueRef ok_u8 = LLVMBuildCall2(c.builder,
                                                LLVMGlobalGetValueType(c.get_set_contains_ip()),
                                                c.get_set_contains_ip(),
                                                args,
                                                3,
                                                "set.has.ok");
            c.set_value(inst.result,
                        LLVMBuildICmp(
                            c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "set.has.b"));
            break;
        }
        case rir::Opcode::SetAdd: {
            range_int<0, rir::Module::kMaxSetInstances> set_index;
            if (!set_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid set instance");
            const auto& si = c.source_module->set_instances[set_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, set_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, cidr_set_instance_identity(si.name.ptr, si.name.len.value()), 0);
            LLVMValueRef elem = c.get_value(inst.operands[0]);
            LLVMValueRef ok_u8 = nullptr;
            if (si.kind == cidr_set_kind_to_u8(CidrSetKind::Cidr)) {
                LLVMValueRef ptr = LLVMBuildExtractValue(c.builder, elem, 0, "set.cptr");
                LLVMValueRef len = LLVMBuildExtractValue(c.builder, elem, 1, "set.clen");
                LLVMValueRef args[] = {instance, identity, ptr, len};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_set_add_cidr()),
                                       c.get_set_add_cidr(),
                                       args,
                                       4,
                                       "set.add.ok");
            } else {
                LLVMValueRef ip64 = LLVMBuildZExt(c.builder, elem, c.i64_ty, "set.ip");
                LLVMValueRef args[] = {instance, identity, ip64};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_set_add_ip()),
                                       c.get_set_add_ip(),
                                       args,
                                       3,
                                       "set.add.ok");
            }
            c.set_value(inst.result,
                        LLVMBuildICmp(
                            c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "set.add.b"));
            break;
        }
        case rir::Opcode::SetRemove: {
            range_int<0, rir::Module::kMaxSetInstances> set_index;
            if (!set_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid set instance");
            const auto& si = c.source_module->set_instances[set_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, set_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, cidr_set_instance_identity(si.name.ptr, si.name.len.value()), 0);
            LLVMValueRef elem = c.get_value(inst.operands[0]);
            LLVMValueRef ok_u8 = nullptr;
            if (si.kind == cidr_set_kind_to_u8(CidrSetKind::Cidr)) {
                LLVMValueRef ptr = LLVMBuildExtractValue(c.builder, elem, 0, "set.cptr");
                LLVMValueRef len = LLVMBuildExtractValue(c.builder, elem, 1, "set.clen");
                LLVMValueRef args[] = {instance, identity, ptr, len};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_set_remove_cidr()),
                                       c.get_set_remove_cidr(),
                                       args,
                                       4,
                                       "set.rem.ok");
            } else {
                LLVMValueRef ip64 = LLVMBuildZExt(c.builder, elem, c.i64_ty, "set.ip");
                LLVMValueRef args[] = {instance, identity, ip64};
                ok_u8 = LLVMBuildCall2(c.builder,
                                       LLVMGlobalGetValueType(c.get_set_remove_ip()),
                                       c.get_set_remove_ip(),
                                       args,
                                       3,
                                       "set.rem.ok");
            }
            c.set_value(inst.result,
                        LLVMBuildICmp(
                            c.builder, LLVMIntNE, ok_u8, LLVMConstInt(c.i8_ty, 0, 0), "set.rem.b"));
            break;
        }
        case rir::Opcode::SetCount: {
            range_int<0, rir::Module::kMaxSetInstances> set_index;
            if (!set_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid set instance");
            const auto& si = c.source_module->set_instances[set_index.index()];
            LLVMValueRef instance = LLVMConstInt(c.i64_ty, set_index.to_u64(), 0);
            LLVMValueRef identity = LLVMConstInt(
                c.i64_ty, cidr_set_instance_identity(si.name.ptr, si.name.len.value()), 0);
            LLVMValueRef args[] = {instance, identity};
            LLVMValueRef cnt = LLVMBuildCall2(c.builder,
                                              LLVMGlobalGetValueType(c.get_set_count()),
                                              c.get_set_count(),
                                              args,
                                              2,
                                              "set.count");
            c.set_value(inst.result, cnt);
            break;
        }

        case rir::Opcode::CacheNotify: {
            range_int<0, rir::Module::kMaxCacheInstances> cache_index;
            if (!cache_index.try_set(inst.imm.i32_val)) RUT_TRAP("invalid cache instance");
            const Str name = c.source_module->cache_instances[cache_index.index()].name;
            LLVMValueRef value = c.get_value(inst.operands[1]);
            LLVMValueRef args[] = {
                LLVMConstInt(c.i64_ty, cache_instance_identity(name.ptr, name.len.value()), 0),
                c.get_value(inst.operands[0]),
                value,
                c.get_value(inst.operands[2]),
            };
            LLVMValueRef helper = c.get_cache_notify();
            LLVMValueRef admitted = LLVMBuildCall2(
                c.builder, LLVMGlobalGetValueType(helper), helper, args, 4, "notify.admitted");
            LLVMValueRef function = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto* ok = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "notify.ok");
            auto* failed = LLVMAppendBasicBlockInContext(c.llvm_ctx, function, "notify.failed");
            auto* success = LLVMBuildICmp(
                c.builder, LLVMIntNE, admitted, LLVMConstInt(c.i8_ty, 0, 0), "notify.success");
            LLVMBuildCondBr(c.builder, success, ok, failed);
            LLVMPositionBuilderAtEnd(c.builder, failed);
            c.emit_parse_unprime();
            const u64 result = std::to_underlying(HandlerAction::ReturnStatus) | (u64{503} << 8u);
            LLVMBuildRet(c.builder, LLVMConstInt(c.i64_ty, result, 0));
            LLVMPositionBuilderAtEnd(c.builder, ok);
            c.set_value(inst.result, value);
            break;
        }

        // ── Comparisons ──
        case rir::Opcode::CmpEq:
        case rir::Opcode::CmpNe:
        case rir::Opcode::CmpLt:
        case rir::Opcode::CmpGt:
        case rir::Opcode::CmpLe:
        case rir::Opcode::CmpGe: {
            const rir::Type* lhs_ty = c.cur_fn && inst.operands[0].id < c.cur_fn->value_cap
                                          ? c.cur_fn->values[inst.operands[0].id].type
                                          : nullptr;
            const bool kInt64Cmp = lhs_ty && lhs_ty->kind == rir::TypeKind::Int &&
                                   c.value_int_repr(inst.operands[0]) == IntRepr::I64 &&
                                   c.value_int_repr(inst.operands[1]) == IntRepr::I64;
            LLVMValueRef a =
                kInt64Cmp ? c.get_value_raw(inst.operands[0]) : c.get_value(inst.operands[0]);
            LLVMValueRef b =
                kInt64Cmp ? c.get_value_raw(inst.operands[1]) : c.get_value(inst.operands[1]);
            if (lhs_ty && lhs_ty->kind == rir::TypeKind::Str) {
                LLVMValueRef a_ptr = LLVMBuildExtractValue(c.builder, a, 0, "cmp.s.a.ptr");
                LLVMValueRef a_len = LLVMBuildExtractValue(c.builder, a, 1, "cmp.s.a.len");
                LLVMValueRef b_ptr = LLVMBuildExtractValue(c.builder, b, 0, "cmp.s.b.ptr");
                LLVMValueRef b_len = LLVMBuildExtractValue(c.builder, b, 1, "cmp.s.b.len");
                LLVMValueRef args[] = {a_ptr, a_len, b_ptr, b_len};
                const auto valid_span = [&](LLVMValueRef ptr, LLVMValueRef len) {
                    LLVMValueRef nonnegative = LLVMBuildICmp(
                        c.builder, LLVMIntSGE, len, LLVMConstInt(c.i64_ty, 0, 0), "cmp.len.valid");
                    LLVMValueRef empty = LLVMBuildICmp(
                        c.builder, LLVMIntEQ, len, LLVMConstInt(c.i64_ty, 0, 0), "cmp.len.empty");
                    LLVMValueRef present = LLVMBuildICmp(
                        c.builder, LLVMIntNE, ptr, LLVMConstNull(c.ptr_ty), "cmp.ptr.present");
                    return LLVMBuildAnd(c.builder,
                                        nonnegative,
                                        LLVMBuildOr(c.builder, empty, present, "cmp.ptr.valid"),
                                        "cmp.span.valid");
                };
                LLVMValueRef valid = LLVMBuildAnd(c.builder,
                                                  valid_span(a_ptr, a_len),
                                                  valid_span(b_ptr, b_len),
                                                  "cmp.spans.valid");
                if (inst.op == rir::Opcode::CmpEq || inst.op == rir::Opcode::CmpNe) {
                    LLVMValueRef eq = LLVMBuildCall2(c.builder,
                                                     LLVMGlobalGetValueType(c.get_str_eq()),
                                                     c.get_str_eq(),
                                                     args,
                                                     4,
                                                     "str.eq");
                    LLVMValueRef as_bool = LLVMBuildICmp(
                        c.builder, LLVMIntNE, eq, LLVMConstInt(c.i8_ty, 0, 0), "str.eq.bool");
                    if (inst.op == rir::Opcode::CmpNe) {
                        as_bool = LLVMBuildNot(c.builder, as_bool, "str.ne.bool");
                    }
                    as_bool = LLVMBuildAnd(c.builder, valid, as_bool, "str.compare.valid");
                    c.set_value(inst.result, as_bool);
                    break;
                }
                LLVMValueRef cmp = LLVMBuildCall2(c.builder,
                                                  LLVMGlobalGetValueType(c.get_str_cmp()),
                                                  c.get_str_cmp(),
                                                  args,
                                                  4,
                                                  "str.cmp");
                cmp = LLVMBuildSelect(
                    c.builder, valid, cmp, LLVMConstInt(c.i32_ty, 0, 0), "str.cmp.valid");
                LLVMIntPredicate pred;
                switch (inst.op) {
                    case rir::Opcode::CmpLt:
                        pred = LLVMIntSLT;
                        break;
                    case rir::Opcode::CmpGt:
                        pred = LLVMIntSGT;
                        break;
                    case rir::Opcode::CmpLe:
                        pred = LLVMIntSLE;
                        break;
                    case rir::Opcode::CmpGe:
                        pred = LLVMIntSGE;
                        break;
                    default:
                        pred = LLVMIntEQ;
                        break;
                }
                LLVMValueRef as_bool = LLVMBuildICmp(
                    c.builder, pred, cmp, LLVMConstInt(c.i32_ty, 0, 0), "str.ord.bool");
                as_bool = LLVMBuildAnd(c.builder, valid, as_bool, "str.ord.valid");
                c.set_value(inst.result, as_bool);
                break;
            }
            // Eq/Ne are sign-agnostic. For ordered comparisons, pick
            // signed vs unsigned predicates based on the RIR operand type.
            if (LLVMTypeOf(a) != LLVMTypeOf(b)) {
                if (LLVMTypeOf(a) == c.i64_ty && LLVMTypeOf(b) == c.i32_ty)
                    b = LLVMBuildSExt(c.builder, b, c.i64_ty, "cmp.rhs.wide");
                else if (LLVMTypeOf(a) == c.i32_ty && LLVMTypeOf(b) == c.i64_ty)
                    a = LLVMBuildSExt(c.builder, a, c.i64_ty, "cmp.lhs.wide");
            }
            bool uns = c.is_unsigned_operand(inst.operands[0]);
            LLVMIntPredicate pred;
            switch (inst.op) {
                case rir::Opcode::CmpEq:
                    pred = LLVMIntEQ;
                    break;
                case rir::Opcode::CmpNe:
                    pred = LLVMIntNE;
                    break;
                case rir::Opcode::CmpLt:
                    pred = uns ? LLVMIntULT : LLVMIntSLT;
                    break;
                case rir::Opcode::CmpGt:
                    pred = uns ? LLVMIntUGT : LLVMIntSGT;
                    break;
                case rir::Opcode::CmpLe:
                    pred = uns ? LLVMIntULE : LLVMIntSLE;
                    break;
                case rir::Opcode::CmpGe:
                    pred = uns ? LLVMIntUGE : LLVMIntSGE;
                    break;
                default:
                    pred = LLVMIntEQ;
                    break;
            }
            LLVMValueRef v = LLVMBuildICmp(c.builder, pred, a, b, "cmp");
            c.set_value(inst.result, v);
            break;
        }

        // ── Optional operations ──
        case rir::Opcode::OptNil: {
            LLVMTypeRef out_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(out_ty);
            opt =
                LLVMBuildInsertValue(c.builder, opt, LLVMConstInt(c.i8_ty, 0, 0), 0, "opt.nil.has");
            if (out_ty == c.opt_i32_ty) {
                opt = LLVMBuildInsertValue(
                    c.builder, opt, LLVMConstInt(c.i32_ty, 0, 0), 1, "opt.nil.i32");
            } else if (out_ty == c.opt_str_ty) {
                opt =
                    LLVMBuildInsertValue(c.builder, opt, LLVMConstNull(c.ptr_ty), 1, "opt.nil.ptr");
                opt = LLVMBuildInsertValue(
                    c.builder, opt, LLVMConstInt(c.i64_ty, 0, 0), 2, "opt.nil.len");
            } else {
                LLVMTypeRef payload_ty = LLVMStructGetTypeAtIndex(out_ty, 1);
                opt = LLVMBuildInsertValue(
                    c.builder, opt, LLVMConstNull(payload_ty), 1, "opt.nil.payload");
            }
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::OptWrap: {
            LLVMValueRef val = c.get_value(inst.operands[0]);
            LLVMTypeRef out_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef opt = LLVMGetUndef(out_ty);
            opt = LLVMBuildInsertValue(
                c.builder, opt, LLVMConstInt(c.i8_ty, 1, 0), 0, "opt.wrap.has");
            if (out_ty == c.opt_i32_ty) {
                opt = LLVMBuildInsertValue(c.builder, opt, val, 1, "opt.wrap.i32");
            } else if (out_ty == c.opt_str_ty) {
                LLVMValueRef p = LLVMBuildExtractValue(c.builder, val, 0, "opt.wrap.ptr");
                LLVMValueRef l = LLVMBuildExtractValue(c.builder, val, 1, "opt.wrap.len");
                opt = LLVMBuildInsertValue(c.builder, opt, p, 1, "opt.wrap.ptr.set");
                opt = LLVMBuildInsertValue(c.builder, opt, l, 2, "opt.wrap.len.set");
            } else {
                opt = LLVMBuildInsertValue(c.builder, opt, val, 1, "opt.wrap.payload");
            }
            c.set_value(inst.result, opt);
            break;
        }
        case rir::Opcode::OptIsNil: {
            LLVMValueRef opt = c.get_value(inst.operands[0]);
            LLVMValueRef has = LLVMBuildExtractValue(c.builder, opt, 0, "opt.has");
            LLVMValueRef is_nil =
                LLVMBuildICmp(c.builder, LLVMIntEQ, has, LLVMConstInt(c.i8_ty, 0, 0), "is_nil");
            c.set_value(inst.result, is_nil);
            break;
        }
        case rir::Opcode::OptUnwrap: {
            LLVMValueRef opt = c.get_value(inst.operands[0]);
            LLVMTypeRef out_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            if (out_ty == c.i32_ty) {
                LLVMValueRef v = LLVMBuildExtractValue(c.builder, opt, 1, "uw.i32");
                c.set_value(inst.result, v);
            } else if (out_ty == c.str_ty) {
                LLVMValueRef p = LLVMBuildExtractValue(c.builder, opt, 1, "uw.ptr");
                LLVMValueRef l = LLVMBuildExtractValue(c.builder, opt, 2, "uw.len");
                LLVMValueRef strval = LLVMGetUndef(c.str_ty);
                strval = LLVMBuildInsertValue(c.builder, strval, p, 0, "uw.s.ptr");
                strval = LLVMBuildInsertValue(c.builder, strval, l, 1, "uw.s.len");
                c.set_value(inst.result, strval);
            } else {
                LLVMValueRef v = LLVMBuildExtractValue(c.builder, opt, 1, "uw.payload");
                c.set_value(inst.result, v);
            }
            break;
        }
        case rir::Opcode::Phi: {
            if (c.call_frame && c.call_frame_fields[inst.result.id]) break;
            LLVMValueRef value =
                LLVMBuildPhi(c.builder, c.map_value_type(inst.result), "merge.value");
            c.set_value(inst.result, value);
            break;
        }
        case rir::Opcode::Select: {
            LLVMValueRef cond = c.get_value(inst.operands[0]);
            const auto* res_ty = c.cur_fn->values[inst.result.id].type;
            const bool kIsInt = res_ty && res_ty->kind == rir::TypeKind::Int;
            LLVMValueRef then_v =
                kIsInt ? c.get_int_value(inst.operands[1], c.value_int_repr(inst.result))
                       : c.get_value(inst.operands[1]);
            LLVMValueRef else_v =
                kIsInt ? c.get_int_value(inst.operands[2], c.value_int_repr(inst.result))
                       : c.get_value(inst.operands[2]);
            LLVMValueRef v = c.build_select_value(cond, then_v, else_v);
            c.set_value(inst.result, v);
            break;
        }
        case rir::Opcode::CtxStoreSlotI32: {
            const auto slot_range =
                bounded_remainder<(u64{1} << 32u)>(unsigned_bits(inst.imm.i32_val));
            const auto slot = slot_range.to_u64();
            LLVMValueRef count_off = LLVMConstInt(c.i32_ty, offsetof(HandlerCtx, slot_count), 0);
            LLVMValueRef count_ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &count_off, 1, "ctx.slot.count.ptr");
            LLVMValueRef count = LLVMBuildLoad2(c.builder, c.i32_ty, count_ptr, "ctx.slot.count");
            LLVMValueRef has_slot = LLVMBuildICmp(
                c.builder, LLVMIntUGT, count, LLVMConstInt(c.i32_ty, slot, 0), "ctx.has.slot");
            const auto byte_offset =
                range_constant<sizeof(HandlerCtx)>() + slot_range.scaled_by<sizeof(u64)>();
            LLVMValueRef off = LLVMConstInt(c.i64_ty, byte_offset.to_u64(), 0);
            LLVMValueRef ptr =
                LLVMBuildGEP2(c.builder, c.i8_ty, c.param_ctx, &off, 1, "ctx.slot.ptr");
            LLVMTypeRef slot_ptr_ty = LLVMPointerType(c.i64_ty, 0);
            LLVMValueRef slot_ptr = LLVMBuildBitCast(c.builder, ptr, slot_ptr_ty, "ctx.slot.ptr64");

            LLVMValueRef slot_store_ptr = LLVMBuildSelect(
                c.builder, has_slot, slot_ptr, c.ctx_store_sink, "ctx.slot.store.ptr");
            LLVMValueRef value64 =
                LLVMBuildZExt(c.builder, c.get_value(inst.operands[0]), c.i64_ty, "ctx.slot.value");
            LLVMBuildStore(c.builder, value64, slot_store_ptr);
            break;
        }
        case rir::Opcode::StructCreate: {
            LLVMTypeRef out_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            LLVMValueRef s = LLVMGetUndef(out_ty);
            for (u32 i = 0; i < inst.operand_count; i++) {
                s = LLVMBuildInsertValue(c.builder, s, c.get_value(inst.operand(i)), i, "st.ins");
            }
            c.set_value(inst.result, s);
            break;
        }
        case rir::Opcode::StructField: {
            LLVMValueRef s = c.get_value(inst.operands[0]);
            auto* struct_ty = c.cur_fn->values[inst.operands[0].id].type;
            u32 field_index =
                struct_ty && struct_ty->struct_def ? struct_ty->struct_def->field_count : 0;
            if (struct_ty && struct_ty->struct_def) {
                for (u32 i = 0; i < struct_ty->struct_def->field_count; i++) {
                    if (struct_ty->struct_def->fields()[i].name.eq(inst.imm.struct_ref.name)) {
                        field_index = i;
                        break;
                    }
                }
            }
            LLVMValueRef v = LLVMBuildExtractValue(c.builder, s, field_index, "st.field");
            c.set_value(inst.result, v);
            break;
        }

        // ── Terminators ──
        case rir::Opcode::Br: {
            LLVMValueRef cond = c.get_value(inst.operands[0]);
            LLVMBasicBlockRef then_bb = c.get_block(inst.imm.block_targets[0]);
            LLVMBasicBlockRef else_bb = c.get_block(inst.imm.block_targets[1]);
            c.call_edge_values(inst.imm.block_targets[0]);
            c.call_edge_values(inst.imm.block_targets[1]);
            LLVMBuildCondBr(c.builder, cond, then_bb, else_bb);
            break;
        }
        case rir::Opcode::Jmp: {
            LLVMBasicBlockRef target = c.get_block(inst.imm.block_targets[0]);
            c.call_edge_values(inst.imm.block_targets[0]);
            LLVMBuildBr(c.builder, target);
            break;
        }
        case rir::Opcode::RetStatus: {
            // Pack HandlerResult as i64: action=ReturnStatus,
            // status_code in bytes 1-2 (low 16 of status slot),
            // body_idx in bytes 3-4 (the "upstream_id" slot repurposed
            // per handler ABI — 1-based index into RouteConfig's
            // response_bodies; 0 = default status-reason body),
            // headers_idx in bytes 5-6 (the "next_state" slot repurposed
            // for ReturnStatus — 1-based index into RouteConfig's
            // response_header_sets; 0 = no custom headers).
            //
            // For the operand form (runtime-value status), both idx
            // fields are always 0 because that source path doesn't
            // support custom bodies/headers today. For the literal
            // form, RIR packs all three into imm.i64_val:
            //   bits [ 0:16): status
            //   bits [16:32): body_idx
            //   bits [32:48): headers_idx — decode all three here.
            LLVMValueRef status;
            u16 body_idx_imm = 0;
            u16 headers_idx_imm = 0;
            if (inst.operand_count > 0) {
                status = c.get_value(inst.operands[0]);
                if (LLVMTypeOf(status) != c.i32_ty) {
                    status = LLVMBuildZExt(c.builder, status, c.i32_ty, "code.ext");
                }
                // Mask to 16 bits so a runtime-produced status value
                // above 0xffff can't spill into the upstream_id slot
                // (which carries the body_idx for ReturnStatus). The
                // operand form doesn't carry idx fields today.
                status = LLVMBuildAnd(
                    c.builder, status, LLVMConstInt(c.i32_ty, 0xffffu, 0), "code.mask");
            } else {
                const i64 packed = inst.imm.i64_val;
                const auto status_u = bounded_remainder<0x10000u>(unsigned_bits(packed)).to_u64();
                body_idx_imm = bounded_remainder<65536>(unsigned_bits(packed) >> 16u).to<u16>();
                headers_idx_imm = bounded_remainder<65536>(unsigned_bits(packed) >> 32u).to<u16>();
                status = LLVMConstInt(c.i32_ty, status_u, 0);
            }
            LLVMValueRef action =
                LLVMConstInt(c.i64_ty, std::to_underlying(HandlerAction::ReturnStatus), 0);
            LLVMValueRef status_ext = LLVMBuildZExt(c.builder, status, c.i64_ty, "st.ext");
            LLVMValueRef status_shifted =
                LLVMBuildShl(c.builder, status_ext, LLVMConstInt(c.i64_ty, 8, 0), "st.shl");
            LLVMValueRef result = LLVMBuildOr(c.builder, action, status_shifted, "result.st");
            if (body_idx_imm != 0) {
                LLVMValueRef body_slot =
                    LLVMConstInt(c.i64_ty, range_int{body_idx_imm}.to_u64() << 24u, 0);
                result = LLVMBuildOr(c.builder, result, body_slot, "result.body");
            }
            if (headers_idx_imm != 0) {
                LLVMValueRef headers_slot =
                    LLVMConstInt(c.i64_ty, range_int{headers_idx_imm}.to_u64() << 40u, 0);
                result = LLVMBuildOr(c.builder, result, headers_slot, "result.headers");
            }
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, result);
            break;
        }
        case rir::Opcode::RetRedirect: {
            // The verifier rejects malformed redirect immediates. Keep the
            // codegen boundary fail-closed too: an unverified zero/negative/
            // wide value produces a Redirect with id 0, which dispatch rejects.
            const i64 raw_id = inst.imm.i32_val;
            range_int<0, 65536> policy;
            if (!policy.try_set(raw_id)) policy = range_constant<0>();
            const auto policy_id = policy.to_u64();
            const u64 packed = std::to_underlying(HandlerAction::Redirect) | (policy_id << 24u);
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, LLVMConstInt(c.i64_ty, packed, 0));
            break;
        }
        case rir::Opcode::RetForward:
        case rir::Opcode::RetForwardBundle: {
            // Backend selection is terminal metadata; recording it here preserves
            // the existing request/response policy ABI and preflight proof shape.
            LLVMValueRef lb_args[] = {c.param_conn,
                                      LLVMConstInt(c.i32_ty, low32_bits(inst.imm.i32_val), 0)};
            LLVMValueRef hash_status =
                LLVMBuildCall2(c.builder,
                               LLVMGlobalGetValueType(c.get_req_set_load_balance()),
                               c.get_req_set_load_balance(),
                               lb_args,
                               2,
                               "hash.status");
            const auto hash_ok = LLVMAppendBasicBlockInContext(
                c.llvm_ctx, LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder)), "hash.ok");
            const auto hash_error = LLVMAppendBasicBlockInContext(
                c.llvm_ctx, LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder)), "hash.error");
            LLVMBuildCondBr(
                c.builder,
                LLVMBuildICmp(
                    c.builder, LLVMIntEQ, hash_status, LLVMConstInt(c.i32_ty, 0, 0), "hash.valid"),
                hash_ok,
                hash_error);
            LLVMPositionBuilderAtEnd(c.builder, hash_error);
            LLVMValueRef error_result =
                LLVMBuildShl(c.builder,
                             LLVMBuildZExt(c.builder, hash_status, c.i64_ty, "hash.error.ext"),
                             LLVMConstInt(c.i64_ty, 8, 0),
                             "hash.error.result");
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, error_result);
            LLVMPositionBuilderAtEnd(c.builder, hash_ok);
            // Pack: action=Forward, upstream_id from operand. For the explicit
            // request-policy slice, operand 1 carries the compact policy id in
            // the otherwise-unused status slot.
            LLVMValueRef upstream;
            if (inst.operand_count > 0) {
                upstream = c.get_value(inst.operands[0]);
                if (LLVMTypeOf(upstream) != c.i32_ty) {
                    upstream = LLVMBuildZExt(c.builder, upstream, c.i32_ty, "up.ext");
                }
            } else {
                upstream = LLVMConstInt(c.i32_ty, 0, 0);
            }
            const bool is_bundle = inst.op == rir::Opcode::RetForwardBundle;
            LLVMValueRef action =
                LLVMConstInt(c.i64_ty,
                             std::to_underlying(is_bundle ? HandlerAction::ForwardBundle
                                                          : HandlerAction::Forward),
                             0);
            LLVMValueRef up_ext = LLVMBuildZExt(c.builder, upstream, c.i64_ty, "up.e");
            LLVMValueRef shifted =
                LLVMBuildShl(c.builder, up_ext, LLVMConstInt(c.i64_ty, 24, 0), "up.shl");
            LLVMValueRef result = LLVMBuildOr(c.builder, action, shifted, "result");
            if (inst.operand_count > 1) {
                // The policy occupies the full 16-bit status slot. Direct RIR
                // callers may provide signed or wider integer values, so do
                // not truncate before validating the range: 256 must remain
                // 256 (unsupported), and negative/wider values become the
                // invalid sentinel rather than transparent policy 0.
                LLVMValueRef policy_raw = c.get_value(inst.operands[1]);
                LLVMValueRef policy_ext = nullptr;
                const rir::Type* policy_ty =
                    c.cur_fn ? c.cur_fn->values[inst.operands[1].id].type : nullptr;
                if (policy_ty) {
                    switch (policy_ty->kind) {
                        case rir::TypeKind::I32:
                            policy_ext =
                                LLVMBuildSExt(c.builder, policy_raw, c.i64_ty, "policy.sext");
                            break;
                        case rir::TypeKind::U32:
                            policy_ext =
                                LLVMBuildZExt(c.builder, policy_raw, c.i64_ty, "policy.zext");
                            break;
                        case rir::TypeKind::I64:
                        case rir::TypeKind::U64:
                            policy_ext = policy_raw;
                            break;
                        default:
                            break;
                    }
                }
                if (!policy_ext) {
                    policy_ext = LLVMConstInt(c.i64_ty, 0xffffu, 0);
                }
                LLVMValueRef at_least_zero = LLVMBuildICmp(
                    c.builder, LLVMIntSGE, policy_ext, LLVMConstInt(c.i64_ty, 0, 0), "policy.ge0");
                LLVMValueRef at_most_u16 = LLVMBuildICmp(c.builder,
                                                         LLVMIntSLE,
                                                         policy_ext,
                                                         LLVMConstInt(c.i64_ty, 0xffffu, 0),
                                                         "policy.le16");
                LLVMValueRef in_range =
                    LLVMBuildAnd(c.builder, at_least_zero, at_most_u16, "policy.range");
                LLVMValueRef safe_policy = LLVMBuildSelect(c.builder,
                                                           in_range,
                                                           policy_ext,
                                                           LLVMConstInt(c.i64_ty, 0xffffu, 0),
                                                           "policy.clamped");
                // Keep the policy confined to the 16-bit status slot before
                // shifting it.  The range select above makes this redundant
                // for well-typed values, but the explicit mask is an ABI
                // boundary: no direct-RIR policy bits may reach upstream_id.
                safe_policy = LLVMBuildAnd(
                    c.builder, safe_policy, LLVMConstInt(c.i64_ty, 0xffffu, 0), "policy.mask");
                LLVMValueRef policy_shifted = LLVMBuildShl(
                    c.builder, safe_policy, LLVMConstInt(c.i64_ty, 8, 0), "policy.shl");
                result = LLVMBuildOr(c.builder, result, policy_shifted, "result.policy");
            }
            if (inst.operand_count > 2) {
                // Forward response policy occupies the ABI next_state slot.
                // Direct RIR callers may provide signed or wider integers; an
                // out-of-range value becomes the unsupported sentinel rather
                // than truncating to transparent policy 0 or spilling into a
                // different ABI field.
                LLVMValueRef response_raw = c.get_value(inst.operands[2]);
                LLVMValueRef response_ext = nullptr;
                const rir::Type* response_ty =
                    c.cur_fn ? c.cur_fn->values[inst.operands[2].id].type : nullptr;
                if (response_ty) {
                    switch (response_ty->kind) {
                        case rir::TypeKind::I32:
                            response_ext = LLVMBuildSExt(
                                c.builder, response_raw, c.i64_ty, "response_policy.sext");
                            break;
                        case rir::TypeKind::U32:
                            response_ext = LLVMBuildZExt(
                                c.builder, response_raw, c.i64_ty, "response_policy.zext");
                            break;
                        case rir::TypeKind::I64:
                        case rir::TypeKind::U64:
                            response_ext = response_raw;
                            break;
                        default:
                            break;
                    }
                }
                if (!response_ext) response_ext = LLVMConstInt(c.i64_ty, 0xffffu, 0);
                LLVMValueRef response_ge_zero = LLVMBuildICmp(c.builder,
                                                              LLVMIntSGE,
                                                              response_ext,
                                                              LLVMConstInt(c.i64_ty, 0, 0),
                                                              "response_policy.ge0");
                LLVMValueRef response_le_u16 = LLVMBuildICmp(c.builder,
                                                             LLVMIntSLE,
                                                             response_ext,
                                                             LLVMConstInt(c.i64_ty, 0xffffu, 0),
                                                             "response_policy.le16");
                LLVMValueRef response_in_range = LLVMBuildAnd(
                    c.builder, response_ge_zero, response_le_u16, "response_policy.range");
                LLVMValueRef safe_response = LLVMBuildSelect(c.builder,
                                                             response_in_range,
                                                             response_ext,
                                                             LLVMConstInt(c.i64_ty, 0xffffu, 0),
                                                             "response_policy.clamped");
                safe_response = LLVMBuildAnd(c.builder,
                                             safe_response,
                                             LLVMConstInt(c.i64_ty, 0xffffu, 0),
                                             "response_policy.mask");
                LLVMValueRef response_shifted = LLVMBuildShl(
                    c.builder, safe_response, LLVMConstInt(c.i64_ty, 40, 0), "response_policy.shl");
                result = LLVMBuildOr(c.builder, result, response_shifted, "result.response_policy");
            }
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, result);
            break;
        }
        case rir::Opcode::YieldTimer: {
            const u64 packed = unsigned_bits(inst.imm.i64_val);
            const auto payload = bounded_remainder<(u64{1} << 32u)>(packed).to<unsigned>();
            const auto next_state = bounded_remainder<0x10000u>(packed >> 32u).to<u16>();
            u8 yield_kind = bounded_remainder<0x100u>(packed >> 48u).to<u8>();
            if (yield_kind == 0) yield_kind = std::to_underlying(YieldKind::Timer);
            if (c.cur_fn->uses_event_frame) {
                auto pc =
                    LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "event.pc");
                LLVMBuildStore(c.builder, LLVMConstInt(c.i32_ty, next_state, 0), pc);
            }
            // Clear the prime before suspending; the resume re-primes at entry.
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, c.make_result_yield(next_state, yield_kind, payload));
            break;
        }
        case rir::Opcode::YieldHttpRace: {
            range_int<0, kI64ExclusiveEnd> checked_packed;
            if (!checked_packed.try_set(inst.imm.i64_val)) {
                c.failed = true;
                break;
            }
            const u64 packed = checked_packed.to_u64();
            const u64 timer_ms = packed & 0xffffffu;
            const u64 timer_arm = (packed >> 24u) & 0xffu;
            const u16 next_state = bounded_remainder<0x10000u>(packed >> 32u).to<u16>();
            if (!c.call_frame || !c.call_dispatch || !c.cur_fn->has_explicit_resume_blocks ||
                next_state == 0 || next_state > c.cur_fn->yield_count ||
                next_state >= rir::Function::kMaxResumeBlocks ||
                (inst.operand_count != 6 && inst.operand_count != 3)) {
                c.failed = true;
                break;
            }
            if (!c.advance_call_state()) break;
            auto parent = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto poll = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.race.poll");
            auto pending = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.race.pending");
            auto ready = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.race.ready");
            const u64 state_u64 = c.call_state.to_u64();
            LLVMAddCase(c.call_dispatch, LLVMConstInt(c.i32_ty, state_u64, 0), poll);
            LLVMBuildBr(c.builder, poll);
            LLVMPositionBuilderAtEnd(c.builder, poll);
            auto outcome_ptr = LLVMBuildAlloca(c.builder, c.i32_ty, "race.outcome.ptr");
            auto winner_ptr = LLVMBuildAlloca(c.builder, c.i32_ty, "race.winner.ptr");
            auto has_ptr = LLVMBuildAlloca(c.builder, c.i8_ty, "race.has.ptr");
            auto out_ptr = LLVMBuildAlloca(c.builder, c.ptr_ty, "race.out.ptr");
            auto len_ptr = LLVMBuildAlloca(c.builder, c.i64_ty, "race.len.ptr");
            LLVMValueRef reply = nullptr;
            if (inst.operand_count == 6) {
                auto p0 = c.get_value(inst.operand(0));
                auto r0 = c.get_value(inst.operand(1));
                auto t0 = c.get_value(inst.operand(2));
                auto p1 = c.get_value(inst.operand(3));
                auto r1 = c.get_value(inst.operand(4));
                auto t1 = c.get_value(inst.operand(5));
                LLVMTypeRef params[] = {c.ptr_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.i32_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.i32_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty};
                auto type = LLVMFunctionType(c.i64_ty, params, 17, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_http_race_two");
                if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_http_race_two", type);
                LLVMValueRef args[] = {c.param_conn,
                                       LLVMBuildExtractValue(c.builder, p0, 0, "race.p0.ptr"),
                                       LLVMBuildExtractValue(c.builder, p0, 1, "race.p0.len"),
                                       LLVMBuildExtractValue(c.builder, r0, 0, "race.r0.ptr"),
                                       LLVMBuildExtractValue(c.builder, r0, 1, "race.r0.len"),
                                       t0,
                                       LLVMBuildExtractValue(c.builder, p1, 0, "race.p1.ptr"),
                                       LLVMBuildExtractValue(c.builder, p1, 1, "race.p1.len"),
                                       LLVMBuildExtractValue(c.builder, r1, 0, "race.r1.ptr"),
                                       LLVMBuildExtractValue(c.builder, r1, 1, "race.r1.len"),
                                       t1,
                                       c.call_frame,
                                       outcome_ptr,
                                       winner_ptr,
                                       has_ptr,
                                       out_ptr,
                                       len_ptr};
                reply = LLVMBuildCall2(c.builder, type, helper, args, 17, "race.reply");
            } else {
                auto p0 = c.get_value(inst.operand(0));
                auto r0 = c.get_value(inst.operand(1));
                auto t0 = c.get_value(inst.operand(2));
                LLVMTypeRef params[] = {c.ptr_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.ptr_ty,
                                        c.i64_ty,
                                        c.i32_ty,
                                        c.i64_ty,
                                        c.i64_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty,
                                        c.ptr_ty};
                auto type = LLVMFunctionType(c.i64_ty, params, 14, 0);
                auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_http_race_timer");
                if (!helper)
                    helper = LLVMAddFunction(c.llvm_mod, "rut_helper_http_race_timer", type);
                LLVMValueRef args[] = {c.param_conn,
                                       LLVMBuildExtractValue(c.builder, p0, 0, "race.p0.ptr"),
                                       LLVMBuildExtractValue(c.builder, p0, 1, "race.p0.len"),
                                       LLVMBuildExtractValue(c.builder, r0, 0, "race.r0.ptr"),
                                       LLVMBuildExtractValue(c.builder, r0, 1, "race.r0.len"),
                                       t0,
                                       LLVMConstInt(c.i64_ty, timer_arm, 0),
                                       LLVMConstInt(c.i64_ty, timer_ms, 0),
                                       c.call_frame,
                                       outcome_ptr,
                                       winner_ptr,
                                       has_ptr,
                                       out_ptr,
                                       len_ptr};
                reply = LLVMBuildCall2(c.builder, type, helper, args, 14, "race.reply");
            }
            auto status = LLVMBuildTrunc(c.builder, reply, c.i32_ty, "race.status");
            auto waiting = LLVMBuildICmp(c.builder,
                                         LLVMIntEQ,
                                         status,
                                         LLVMConstInt(c.i32_ty, 0x80000000u, 0),
                                         "race.waiting");
            LLVMBuildCondBr(c.builder, waiting, pending, ready);
            LLVMPositionBuilderAtEnd(c.builder, pending);
            auto pc = LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "race.pc");
            LLVMBuildStore(c.builder, LLVMConstInt(c.i32_ty, state_u64, 0), pc);
            auto ms = LLVMBuildLShr(c.builder, reply, LLVMConstInt(c.i64_ty, 32, 0), "race.retry");
            auto yield_packed =
                LLVMBuildOr(c.builder,
                            LLVMBuildShl(c.builder, ms, LLVMConstInt(c.i64_ty, 8, 0), "race.ms"),
                            c.make_result_yield(0, c.yield_kind_u8(YieldKind::Timer), 0),
                            "race.yield");
            c.emit_parse_unprime();
            c.emit_time_unlatch();
            LLVMBuildRet(c.builder, yield_packed);
            LLVMPositionBuilderAtEnd(c.builder, ready);
            auto opt_reply = LLVMGetUndef(c.opt_str_ty);
            opt_reply =
                LLVMBuildInsertValue(c.builder,
                                     opt_reply,
                                     LLVMBuildLoad2(c.builder, c.i8_ty, has_ptr, "race.has.val"),
                                     0,
                                     "race.opt");
            opt_reply =
                LLVMBuildInsertValue(c.builder,
                                     opt_reply,
                                     LLVMBuildLoad2(c.builder, c.ptr_ty, out_ptr, "race.out.val"),
                                     1,
                                     "race.opt");
            opt_reply =
                LLVMBuildInsertValue(c.builder,
                                     opt_reply,
                                     LLVMBuildLoad2(c.builder, c.i64_ty, len_ptr, "race.len.val"),
                                     2,
                                     "race.opt");
            LLVMTypeRef agg_ty = c.map_type(c.cur_fn->values[inst.result.id].type);
            auto agg = LLVMGetUndef(agg_ty);
            agg = LLVMBuildInsertValue(
                c.builder,
                agg,
                LLVMBuildLoad2(c.builder, c.i32_ty, outcome_ptr, "race.outcome.val"),
                0,
                "race.agg");
            agg = LLVMBuildInsertValue(
                c.builder,
                agg,
                LLVMBuildLoad2(c.builder, c.i32_ty, winner_ptr, "race.winner.val"),
                1,
                "race.agg");
            agg = LLVMBuildInsertValue(c.builder, agg, opt_reply, 2, "race.agg");
            c.set_value(inst.result, agg);
            const rir::BlockId resume_target{c.cur_fn->resume_blocks[next_state]};
            c.call_edge_values(resume_target);
            LLVMBuildBr(c.builder, c.get_block(resume_target));
            break;
        }
        case rir::Opcode::HttpFanout: {
            range_int<2, HttpCallWorker::kMaxBatchArms + 1> arms;
            if (!c.call_frame || !c.call_dispatch || !arms.try_set(inst.imm.i32_val) ||
                range_int{inst.operand_count}.value() != arms.scaled_by<3>().value()) {
                c.failed = true;
                break;
            }
            if (!c.advance_call_state()) break;
            auto parent = LLVMGetBasicBlockParent(LLVMGetInsertBlock(c.builder));
            auto poll = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.fanout.poll");
            auto pending = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.fanout.pending");
            auto ready = LLVMAppendBasicBlockInContext(c.llvm_ctx, parent, "http.fanout.ready");
            const auto state = c.call_state.to_u64();
            LLVMAddCase(c.call_dispatch, LLVMConstInt(c.i32_ty, state, 0), poll);
            LLVMBuildBr(c.builder, poll);
            LLVMPositionBuilderAtEnd(c.builder, poll);

            const unsigned kN = arms.to<unsigned>();
            LLVMTypeRef ptr_arr_ty = LLVMArrayType(c.ptr_ty, kN);
            LLVMTypeRef i64_arr_ty = LLVMArrayType(c.i64_ty, kN);
            LLVMTypeRef i32_arr_ty = LLVMArrayType(c.i32_ty, kN);
            LLVMTypeRef i8_arr_ty = LLVMArrayType(c.i8_ty, kN);
            auto policies_arr = LLVMBuildAlloca(c.builder, ptr_arr_ty, "fanout.policies");
            auto policy_lens_arr = LLVMBuildAlloca(c.builder, i64_arr_ty, "fanout.policy.lens");
            auto reqs_arr = LLVMBuildAlloca(c.builder, ptr_arr_ty, "fanout.reqs");
            auto req_lens_arr = LLVMBuildAlloca(c.builder, i64_arr_ty, "fanout.req.lens");
            auto timeouts_arr = LLVMBuildAlloca(c.builder, i32_arr_ty, "fanout.timeouts");
            auto out_has_arr = LLVMBuildAlloca(c.builder, i8_arr_ty, "fanout.out.has");
            auto out_ptrs_arr = LLVMBuildAlloca(c.builder, ptr_arr_ty, "fanout.out.ptrs");
            auto out_lens_arr = LLVMBuildAlloca(c.builder, i64_arr_ty, "fanout.out.lens");

            LLVMValueRef zero_idx = LLVMConstInt(c.i32_ty, 0, 0);
            for (unsigned k = 0; k < kN; ++k) {
                range_int<0, HttpCallWorker::kMaxBatchArms> arm_idx;
                if (!arm_idx.try_set(k)) {
                    c.failed = true;
                    break;
                }
                const auto base_op = arm_idx.scaled_by<3>();
                LLVMValueRef idx = LLVMConstInt(c.i32_ty, k, 0);
                LLVMValueRef gep_idx[] = {zero_idx, idx};
                auto p_val = c.get_value(inst.operand(base_op.to<decltype(inst.operand_count)>()));
                auto r_val = c.get_value(inst.operand(
                    (base_op + range_constant<1>()).to<decltype(inst.operand_count)>()));
                auto t_val = c.get_value(inst.operand(
                    (base_op + range_constant<2>()).to<decltype(inst.operand_count)>()));
                LLVMBuildStore(
                    c.builder,
                    LLVMBuildExtractValue(c.builder, p_val, 0, "fanout.p.ptr"),
                    LLVMBuildGEP2(c.builder, ptr_arr_ty, policies_arr, gep_idx, 2, "fanout.p.gep"));
                LLVMBuildStore(
                    c.builder,
                    LLVMBuildExtractValue(c.builder, p_val, 1, "fanout.p.len"),
                    LLVMBuildGEP2(
                        c.builder, i64_arr_ty, policy_lens_arr, gep_idx, 2, "fanout.pl.gep"));
                LLVMBuildStore(
                    c.builder,
                    LLVMBuildExtractValue(c.builder, r_val, 0, "fanout.r.ptr"),
                    LLVMBuildGEP2(c.builder, ptr_arr_ty, reqs_arr, gep_idx, 2, "fanout.r.gep"));
                LLVMBuildStore(
                    c.builder,
                    LLVMBuildExtractValue(c.builder, r_val, 1, "fanout.r.len"),
                    LLVMBuildGEP2(
                        c.builder, i64_arr_ty, req_lens_arr, gep_idx, 2, "fanout.rl.gep"));
                LLVMBuildStore(
                    c.builder,
                    t_val,
                    LLVMBuildGEP2(c.builder, i32_arr_ty, timeouts_arr, gep_idx, 2, "fanout.t.gep"));
            }

            LLVMTypeRef params[] = {c.ptr_ty,
                                    c.i64_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty,
                                    c.ptr_ty};
            auto helper_ty = LLVMFunctionType(c.i64_ty, params, 11, 0);
            auto helper = LLVMGetNamedFunction(c.llvm_mod, "rut_helper_http_fanout");
            if (!helper) helper = LLVMAddFunction(c.llvm_mod, "rut_helper_http_fanout", helper_ty);
            LLVMValueRef args[] = {c.param_conn,
                                   LLVMConstInt(c.i64_ty, kN, 0),
                                   policies_arr,
                                   policy_lens_arr,
                                   reqs_arr,
                                   req_lens_arr,
                                   timeouts_arr,
                                   c.call_frame,
                                   out_has_arr,
                                   out_ptrs_arr,
                                   out_lens_arr};
            auto reply = LLVMBuildCall2(c.builder, helper_ty, helper, args, 11, "fanout.reply");
            auto status = LLVMBuildTrunc(c.builder, reply, c.i32_ty, "fanout.status");
            auto waiting = LLVMBuildICmp(c.builder,
                                         LLVMIntEQ,
                                         status,
                                         LLVMConstInt(c.i32_ty, 0x80000000u, 0),
                                         "fanout.waiting");
            LLVMBuildCondBr(c.builder, waiting, pending, ready);

            LLVMPositionBuilderAtEnd(c.builder, pending);
            auto pc =
                LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "fanout.pc");
            LLVMBuildStore(c.builder, LLVMConstInt(c.i32_ty, state, 0), pc);
            auto ms =
                LLVMBuildLShr(c.builder, reply, LLVMConstInt(c.i64_ty, 32, 0), "fanout.retry");
            auto packed =
                LLVMBuildOr(c.builder,
                            LLVMBuildShl(c.builder, ms, LLVMConstInt(c.i64_ty, 8, 0), "fanout.ms"),
                            c.make_result_yield(0, std::to_underlying(YieldKind::Timer), 0),
                            "fanout.yield");
            c.emit_parse_unprime();
            c.emit_time_unlatch();
            LLVMBuildRet(c.builder, packed);

            LLVMPositionBuilderAtEnd(c.builder, ready);
            LLVMTypeRef result_struct_ty = c.map_value_type(inst.result);
            auto agg = LLVMGetUndef(result_struct_ty);
            for (unsigned k = 0; k < kN; ++k) {
                LLVMValueRef idx = LLVMConstInt(c.i32_ty, k, 0);
                LLVMValueRef gep_idx[] = {zero_idx, idx};
                auto elem = LLVMGetUndef(c.opt_str_ty);
                elem = LLVMBuildInsertValue(
                    c.builder,
                    elem,
                    LLVMBuildLoad2(
                        c.builder,
                        c.i8_ty,
                        LLVMBuildGEP2(
                            c.builder, i8_arr_ty, out_has_arr, gep_idx, 2, "fanout.has.gep"),
                        "fanout.has.val"),
                    0,
                    "fanout.elem");
                elem = LLVMBuildInsertValue(
                    c.builder,
                    elem,
                    LLVMBuildLoad2(
                        c.builder,
                        c.ptr_ty,
                        LLVMBuildGEP2(
                            c.builder, ptr_arr_ty, out_ptrs_arr, gep_idx, 2, "fanout.ptr.gep"),
                        "fanout.ptr.val"),
                    1,
                    "fanout.elem");
                elem = LLVMBuildInsertValue(
                    c.builder,
                    elem,
                    LLVMBuildLoad2(
                        c.builder,
                        c.i64_ty,
                        LLVMBuildGEP2(
                            c.builder, i64_arr_ty, out_lens_arr, gep_idx, 2, "fanout.len.gep"),
                        "fanout.len.val"),
                    2,
                    "fanout.elem");
                agg = LLVMBuildInsertValue(c.builder, agg, elem, k, "fanout.agg");
            }
            c.set_value(inst.result, agg);
            break;
        }

        default:
            // Unhandled opcode in Phase 1 — emit unreachable as a placeholder.
            // The test should not exercise these paths.
            if (inst.is_terminator()) {
                LLVMBuildUnreachable(c.builder);
            }
            break;
    }
}

// ── Function Codegen ───────────────────────────────────────────────

// True when the function contains a request-access opcode that reads from
// the parse cache. Status-only / forward-only handlers (and ones that only
// touch route params or the peer address) don't, so they skip the
// parse-prime call entirely and pay no parse at entry.
static bool rir_function_uses_parse(const rir::Function& fn) {
    if (!fn.blocks) return false;
    for (u32 bi = 0; bi < fn.block_count; bi++) {
        const auto& blk = fn.blocks[bi];
        if (!blk.insts) continue;
        for (u32 ii = 0; ii < blk.inst_count; ii++) {
            if (rir::is_password_prefix(blk.insts[ii])) return true;
            switch (blk.insts[ii].op) {
                case rir::Opcode::ReqHeaderAll:
                case rir::Opcode::ReqQueryAll:
                case rir::Opcode::ReqHeaderCount:
                case rir::Opcode::ReqHeaderAt:
                case rir::Opcode::ReqUniqueHeader:
                case rir::Opcode::ReqHeader:
                case rir::Opcode::ReqQueryCount:
                case rir::Opcode::ReqQueryAt:
                case rir::Opcode::ReqQuery:
                case rir::Opcode::ReqQueryString:
                case rir::Opcode::ReqMethod:
                case rir::Opcode::ReqPath:
                case rir::Opcode::ReqPathOnly:
                case rir::Opcode::ReqBody:
                case rir::Opcode::ReqKeepAlive:
                case rir::Opcode::ReqChunked:
                case rir::Opcode::ReqHasContentLength:
                case rir::Opcode::ReqHttp10:
                case rir::Opcode::ReqHttp11:
                case rir::Opcode::ReqHttpVersion:
                case rir::Opcode::ReqContentLength:
                case rir::Opcode::ReqCookie:
                case rir::Opcode::ReqUniqueCookie:
                    return true;
                default:
                    break;
            }
        }
    }
    return false;
}

// Whether the handler samples the monotonic clock. Time-using handlers that
// never read the request get no parse_prime (which is what normally resets
// the per-invocation time latch), so they need a dedicated latch reset in
// the prologue — otherwise the thread's first sampled timestamp is returned
// forever (frozen clock, silently wrong for GCRA-style elapsed-time logic).
static bool rir_function_uses_time(const rir::Function& fn) {
    if (!fn.blocks) return false;
    for (u32 bi = 0; bi < fn.block_count; bi++) {
        const auto& blk = fn.blocks[bi];
        if (!blk.insts) continue;
        for (u32 ii = 0; ii < blk.inst_count; ii++) {
            if (blk.insts[ii].op == rir::Opcode::TimeNowMicros) return true;
        }
    }
    return false;
}

static bool emit_function(Ctx& c, const rir::Function& fn) {
    c.cur_fn = &fn;
    c.ctx_store_sink = nullptr;

    // Build function name: "handler_<name>"
    char fname[256];
    format_handler_symbol(fn.name, fname, sizeof(fname));

    LLVMValueRef func = LLVMAddFunction(c.llvm_mod, fname, c.handler_fn_ty);

    // Name parameters for readability
    c.param_conn = LLVMGetParam(func, 0);
    c.param_ctx = LLVMGetParam(func, 1);
    c.param_req_data = LLVMGetParam(func, 2);
    c.param_req_len = LLVMGetParam(func, 3);
    c.param_arena = LLVMGetParam(func, 4);
    LLVMSetValueName2(c.param_conn, "conn", 4);
    LLVMSetValueName2(c.param_ctx, "ctx", 3);
    LLVMSetValueName2(c.param_req_data, "req_data", 8);
    LLVMSetValueName2(c.param_req_len, "req_len", 7);
    LLVMSetValueName2(c.param_arena, "arena", 5);
    if (c.ws_body_mode) {
        c.param_ws_opcode = LLVMGetParam(func, 5);
        c.param_ws_from_client = LLVMGetParam(func, 6);
        LLVMSetValueName2(c.param_ws_opcode, "message_kind", 12);
        LLVMSetValueName2(c.param_ws_from_client, "from_client", 11);
    }

    // Reset per-function maps
    c.value_map_cap = fn.value_cap;
    c.block_map_cap = fn.block_cap;

    // Small functions use stack scratch space; larger RIR functions allocate
    // maps from the existing compiler arena instead of hitting a Phase 1 cap.
    LLVMValueRef small_values[512]{};
    LLVMValueRef small_arithmetic_errors[512]{};
    IntInterval small_int_raw_intervals[512]{};
    IntInterval small_int_intervals[512]{};
    IntRepr small_int_reprs[512]{};
    u8 small_phi_expansions[512]{};
    u8 small_pinned[512]{};
    u8 small_seeded_phi[512]{};
    LLVMBasicBlockRef small_blocks[64]{};
    // LLVM's opaque mutable block handles are required by LLVMAddIncoming.
    LLVMBasicBlockRef small_exits[64]{};  // NOLINT(misc-const-correctness)
    u8 small_emitted[64]{};
    struct MapStorage {
        MmapArena arena;
        ~MapStorage() { arena.destroy(); }
    } maps;
    const bool kHasCalls = rir::function_uses_http_call(fn) || rir::function_uses_http_race(fn);
    if (kHasCalls && fn.uses_event_frame) return false;
    const bool kNeedsFrame = kHasCalls || fn.uses_event_frame;
    if ((fn.value_cap > 512 || fn.block_cap > 64 || kNeedsFrame) && !maps.arena.init(4096))
        return false;
    c.value_map =
        fn.value_cap <= 512 ? small_values : maps.arena.alloc_array<LLVMValueRef>(fn.value_cap);
    c.arithmetic_error_map = fn.value_cap <= 512
                                 ? small_arithmetic_errors
                                 : maps.arena.alloc_array<LLVMValueRef>(fn.value_cap);
    IntInterval* int_raw_intervals = fn.value_cap <= 512
                                         ? small_int_raw_intervals
                                         : maps.arena.alloc_array<IntInterval>(fn.value_cap);
    IntInterval* int_post_intervals = fn.value_cap <= 512
                                          ? small_int_intervals
                                          : maps.arena.alloc_array<IntInterval>(fn.value_cap);
    c.int_def_intervals = int_post_intervals;
    c.int_reprs =
        fn.value_cap <= 512 ? small_int_reprs : maps.arena.alloc_array<IntRepr>(fn.value_cap);
    u8* phi_expansions =
        fn.value_cap <= 512 ? small_phi_expansions : maps.arena.alloc_array<u8>(fn.value_cap);
    u8* pinned = fn.value_cap <= 512 ? small_pinned : maps.arena.alloc_array<u8>(fn.value_cap);
    u8* seeded_phi =
        fn.value_cap <= 512 ? small_seeded_phi : maps.arena.alloc_array<u8>(fn.value_cap);
    c.block_map =
        fn.block_cap <= 64 ? small_blocks : maps.arena.alloc_array<LLVMBasicBlockRef>(fn.block_cap);
    LLVMBasicBlockRef* exits =
        fn.block_cap <= 64 ? small_exits : maps.arena.alloc_array<LLVMBasicBlockRef>(fn.block_cap);
    if (!c.value_map || !c.arithmetic_error_map || !int_raw_intervals || !int_post_intervals ||
        !c.int_reprs || !phi_expansions || !pinned || !seeded_phi || !c.block_map || !exits)
        return false;
    const U32Index value_cap{fn.value_cap};
    bool more_error_slots = true;
    for (U32Index index; more_error_slots && index < value_cap.value();
         more_error_slots = index.try_set((index + range_constant<1>()).value())) {
        c.arithmetic_error_map[index.index()] = nullptr;
    }
    compute_int_width_plan(
        fn, int_raw_intervals, int_post_intervals, c.int_reprs, phi_expansions, pinned, seeded_phi);

    // Create all basic blocks upfront (forward references from Br/Jmp).
    for (u32 i = 0; i < fn.block_count; i++) {
        auto& blk = fn.blocks[i];
        const char* label = blk.label.ptr ? blk.label.ptr : "bb";
        c.block_map[blk.id.id] = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, label);
    }

    // Whether this handler reads the request at all — gates the one-time
    // parse-prime call emitted in the prologue below and the parse-unprime
    // calls at the handler's returns.
    const bool kNeedsParse = rir_function_uses_parse(fn);
    c.cur_fn_needs_parse = kNeedsParse;
    // Time-only handlers still need their per-invocation latch reset; when
    // kNeedsParse is true, parse_prime already resets it (skip the extra call).
    const bool kNeedsTimeUnlatch = !kNeedsParse && rir_function_uses_time(fn);

    // State-machine prologue. When the RIR function has yield points, the
    // handler is called multiple times (once per state) and the first
    // LLVM basic block dispatches on HandlerCtx::state. The default mapping
    // uses state 0..N-1 for prologue yield blocks and any later state for
    // terminal execution:
    //
    //   dispatch:
    //     switch state {
    //       0 -> yield_0   // emit Yield(next=1, payload=payload[0])
    //       1 -> yield_1   // ... up to yield_{N-1}
    //       default -> <original entry block>   // terminal state
    //     }
    //
    // Each yield_k block returns a packed Yield HandlerResult without
    // running any of the original code; the terminal state runs the
    // original RIR blocks unchanged. Single-function model — no frame
    // needed for this slice (nothing lives across the yield).
    //
    // Decorated wait routes can set state_zero_enters_entry. In that mode,
    // state 0 enters the original entry block so decorator guards run before
    // the first timer yield, yield_0 is omitted from the prologue, and
    // resumed states dispatch to the recorded terminal block by default.
    c.call_frame = nullptr;
    c.call_frame_type = nullptr;
    c.call_dispatch = nullptr;
    c.call_state = {};
    LLVMBasicBlockRef frame_failure = nullptr;
    if (kNeedsFrame) {
        range_int<0, rir::kCallLivenessMaxValueCount + 1> call_values;
        if (!call_values.try_set(fn.value_count)) return false;
        using CallFrameField = core::RemoveRef_t<decltype(c.call_frame_fields[0])>;
        c.call_frame_fields = maps.arena.alloc_array<CallFrameField>(call_values);
        c.call_phi_incoming = maps.arena.alloc_array<LLVMValueRef>(call_values.scaled_by<2>());
        if (!c.call_frame_fields || !c.call_phi_incoming ||
            !rir::call_live_values(fn, maps.arena, c.call_frame_fields))
            return false;
        auto* fields = maps.arena.alloc_array<LLVMTypeRef>(1030);
        if (!fields) return false;
        fields[0] = c.i32_ty;
        fields[1] = c.ptr_ty;
        fields[2] = c.i32_ty;
        fields[3] = c.i64_ty;
        fields[4] = c.i64_ty;
        fields[5] = c.i64_ty;
        fields[6] = c.i64_ty;
        fields[7] = c.i64_ty;
        range_int<8, 1031> field_count;
        for (u32 vi = 0; vi < fn.value_count; ++vi) {
            if (c.call_frame_fields[vi] == 0) continue;
            if (field_count == 1030) return false;
            c.call_frame_fields[vi] = field_count.to<LlvmCount>();
            fields[(field_count++).index()] = c.map_value_type(rir::ValueId{vi});
        }
        c.call_frame_type =
            LLVMStructTypeInContext(c.llvm_ctx, fields, field_count.to<LlvmCount>(), 0);
        auto entry = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, "call.entry");
        LLVMMoveBasicBlockBefore(entry, c.block_map[fn.blocks[0].id.id]);
        auto dispatch = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, "call.dispatch");
        frame_failure = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, "call.frame.failed");
        LLVMPositionBuilderAtEnd(c.builder, entry);
        LLVMTypeRef params[] = {c.ptr_ty, c.ptr_ty, c.i64_ty, c.ptr_ty, c.i64_ty};
        auto type = LLVMFunctionType(c.ptr_ty, params, 5, 0);
        const char* helper_name =
            fn.uses_event_frame ? "rut_helper_event_wait_frame" : "rut_helper_http_call_frame";
        auto helper = LLVMGetNamedFunction(c.llvm_mod, helper_name);
        if (!helper) helper = LLVMAddFunction(c.llvm_mod, helper_name, type);
        LLVMValueRef args[] = {
            c.param_conn,
            c.param_ctx,
            LLVMSizeOf(c.call_frame_type),
            c.param_req_data,
            LLVMBuildZExt(c.builder, c.param_req_len, c.i64_ty, "call.request.len")};
        c.call_frame = LLVMBuildCall2(c.builder, type, helper, args, 5, "call.frame");
        auto valid = LLVMBuildICmp(
            c.builder, LLVMIntNE, c.call_frame, LLVMConstNull(c.ptr_ty), "call.frame.valid");
        LLVMBuildCondBr(c.builder, valid, dispatch, frame_failure);
        LLVMPositionBuilderAtEnd(c.builder, frame_failure);
        LLVMBuildRet(c.builder, c.make_result_status(503));
        LLVMPositionBuilderAtEnd(c.builder, dispatch);
        auto request =
            LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 1, "call.snapshot.ptr");
        auto length =
            LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 2, "call.snapshot.len");
        c.param_req_data = LLVMBuildLoad2(c.builder, c.ptr_ty, request, "call.snapshot");
        c.param_req_len = LLVMBuildLoad2(c.builder, c.i32_ty, length, "call.snapshot.size");
    } else if (fn.yield_count > 0) {
        auto dispatch = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, "dispatch");
        LLVMMoveBasicBlockBefore(dispatch, c.block_map[fn.blocks[0].id.id]);
        LLVMPositionBuilderAtEnd(c.builder, dispatch);
    } else {
        LLVMPositionBuilderAtEnd(c.builder, c.block_map[fn.blocks[0].id.id]);
    }
    c.ctx_store_sink =
        LLVMBuildAlloca(c.builder, LLVMInt128TypeInContext(c.llvm_ctx), "ctx.slot.store.sink");
    if (kNeedsParse) c.emit_parse_prime();
    if (kNeedsTimeUnlatch) c.emit_time_unlatch();

    if (kHasCalls) {
        auto pc = LLVMBuildStructGEP2(c.builder, c.call_frame_type, c.call_frame, 0, "call.pc");
        auto state = LLVMBuildLoad2(c.builder, c.i32_ty, pc, "call.state");
        c.call_dispatch = LLVMBuildSwitch(c.builder, state, frame_failure, 17);
        LLVMAddCase(c.call_dispatch, LLVMConstInt(c.i32_ty, 0, 0), c.block_map[fn.blocks[0].id.id]);
    } else if (fn.yield_count > 0) {
        // HandlerCtx layout: state (u16) @ offset 0.
        LLVMValueRef state = LLVMBuildLoad2(c.builder, c.i16_ty, c.param_ctx, "state");

        const u32 terminal_block_id =
            fn.has_explicit_resume_blocks
                ? fn.resume_blocks[0]
                : (fn.state_zero_enters_entry ? fn.resume_terminal_block : fn.blocks[0].id.id);
        LLVMBasicBlockRef terminal_bb = c.block_map[terminal_block_id];
        range_int<0, rir::Function::kMaxResumeBlocks> planned_yields;
        if (!planned_yields.try_set(fn.yield_count)) return false;
        const auto switch_cases = fn.state_zero_enters_entry || fn.has_explicit_resume_blocks
                                      ? (planned_yields + range_constant<1>()).to<unsigned>()
                                      : planned_yields.to<unsigned>();
        LLVMValueRef sw = LLVMBuildSwitch(c.builder, state, terminal_bb, switch_cases);
        if (fn.has_explicit_resume_blocks) {
            for (u32 si = 0; si <= fn.yield_count && si < rir::Function::kMaxResumeBlocks; si++) {
                LLVMAddCase(sw, LLVMConstInt(c.i16_ty, si, 0), c.block_map[fn.resume_blocks[si]]);
            }
        } else if (fn.state_zero_enters_entry) {
            LLVMAddCase(sw, LLVMConstInt(c.i16_ty, 0, 0), c.block_map[fn.state_zero_entry_block]);
        }

        const i64 first_prologue_yield = fn.state_zero_enters_entry ? 1 : 0;
        const i64 yield_count = range_int{fn.yield_count}.value();
        for (i64 si = fn.has_explicit_resume_blocks ? yield_count : first_prologue_yield;
             si < yield_count;
             si++) {
            char ylabel[24];
            static constexpr char kPrefix[] = "yield_";
            constexpr auto kPrefixLength = sizeof(kPrefix) - 1;
            static_assert(kPrefixLength + 2 <= sizeof(ylabel));
            __builtin_memcpy(ylabel, kPrefix, kPrefixLength);
            range_int<0, 10> digit;
            if (digit.try_set(si)) {
                ylabel[kPrefixLength] = (range_constant<'0'>() + digit).to<char>();
            } else {
                ylabel[kPrefixLength] = '?';
            }
            ylabel[kPrefixLength + 1] = 0;
            LLVMBasicBlockRef yield_bb = LLVMAppendBasicBlockInContext(c.llvm_ctx, func, ylabel);
            LLVMMoveBasicBlockBefore(yield_bb, terminal_bb);
            const u32 payload = fn.yield_payload ? fn.yield_payload[si] : 0;
            u8 yield_kind =
                fn.yield_kinds ? fn.yield_kinds[si] : std::to_underlying(YieldKind::Timer);
            if (yield_kind == 0) yield_kind = std::to_underlying(YieldKind::Timer);
            LLVMPositionBuilderAtEnd(c.builder, yield_bb);
            range_int<0, 65535> current_state;
            if (!current_state.try_set(si)) return false;
            const auto next_state = current_state + range_constant<1>();
            LLVMValueRef result = c.make_result_yield(next_state.to<u16>(), yield_kind, payload);
            // Clear the prime before suspending; the resume re-primes at entry.
            c.emit_parse_unprime();
            LLVMBuildRet(c.builder, result);
            LLVMAddCase(sw, LLVMConstInt(c.i16_ty, current_state.to_u64(), 0), yield_bb);
        }
    }

    // Block IDs are allocation order, not SSA definition order: inlined
    // optional helpers may append a producer after their outer consumer.
    // Emit blocks only when non-spilled cross-block inputs exist. Phi incoming
    // edges are resolved separately, breaking loop-carried dependencies.
    auto* emitted = fn.block_cap <= 64 ? small_emitted : maps.arena.alloc_array<u8>(fn.block_count);
    if (!emitted) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> emitted_count;
    const i64 block_count = range_int{fn.block_count}.value();
    while (emitted_count < fn.block_count) {
        bool progress = false;
        for (i64 i = 0; i < block_count; ++i) {
            if (emitted[i]) continue;
            const auto& blk = fn.blocks[i];
            bool ready = true;
            {
                for (u32 ii = 0; ii < blk.inst_count && ready; ++ii) {
                    const auto& inst = blk.insts[ii];
                    if (inst.op == rir::Opcode::Phi) continue;
                    for (u32 oi = 0; oi < inst.operand_count; ++oi) {
                        const auto kId = inst.operand(oi);
                        if (kId == rir::kNoValue || kId.id >= fn.value_count) return false;
                        if (fn.values[kId.id].def_block.id != blk.id.id && !c.value_map[kId.id] &&
                            !(c.call_frame && c.call_frame_fields[kId.id])) {
                            ready = false;
                            break;
                        }
                    }
                }
            }
            if (c.call_frame && ready) {
                const auto* term = blk.terminator();
                const u32 edges = term && term->op == rir::Opcode::Br    ? 2u
                                  : term && term->op == rir::Opcode::Jmp ? 1u
                                                                         : 0u;
                for (u32 edge = 0; edge < edges && ready; ++edge) {
                    const auto& next = fn.blocks[term->imm.block_targets[edge].id];
                    for (u32 ii = 0; ii < next.inst_count && ready; ++ii) {
                        const auto& phi = next.insts[ii];
                        if (phi.op != rir::Opcode::Phi) continue;
                        for (u32 incoming = 0; incoming < 2; ++incoming) {
                            if (phi.imm.block_targets[incoming].id != blk.id.id) continue;
                            const auto id = phi.operands[incoming];
                            if (fn.values[id.id].def_block.id != blk.id.id && !c.value_map[id.id] &&
                                !c.call_frame_fields[id.id])
                                ready = false;
                        }
                    }
                }
            }
            if (!ready) continue;
            c.current_block = blk.id.id;
            LLVMPositionBuilderAtEnd(c.builder, c.block_map[blk.id.id]);
            for (u32 j = 0; j < blk.inst_count; ++j) {
                const auto& inst = blk.insts[j];
                if (inst.op != rir::Opcode::Phi) {
                    for (u32 oi = 0; oi < inst.operand_count; ++oi) {
                        const auto kId = inst.operand(oi);
                        if (kId == rir::kNoValue || kId.id >= fn.value_count ||
                            (!c.value_map[kId.id] &&
                             !(c.call_frame && c.call_frame_fields[kId.id])))
                            return false;
                    }
                }
                emit_instruction(c, inst);
                if (c.failed) return false;
            }
            if (!blk.terminator()) LLVMBuildUnreachable(c.builder);
            exits[blk.id.id] = LLVMGetInsertBlock(c.builder);
            emitted[i] = 1;
            ++emitted_count;
            progress = true;
        }
        if (!progress) return false;
    }
    // Resolve incoming edges after every producer and helper continuation is
    // available; RIR block IDs need not be in dependency order.
    for (u32 bi = 0; bi < fn.block_count; ++bi) {
        const auto& block = fn.blocks[bi];
        for (u32 ii = 0; ii < block.inst_count; ++ii) {
            const auto& inst = block.insts[ii];
            if (inst.op != rir::Opcode::Phi ||
                (c.call_frame && c.call_frame_fields[inst.result.id]))
                continue;
            const auto kPhiSlot = range_int{inst.result.id}.scaled_by<2>();
            LLVMBasicBlockRef incoming[] = {exits[inst.imm.block_targets[0].id],
                                            exits[inst.imm.block_targets[1].id]};
            if (!incoming[0] || !incoming[1]) return false;
            const bool kIsIntPhi = fn.values[inst.result.id].type &&
                                   fn.values[inst.result.id].type->kind == rir::TypeKind::Int;
            const IntRepr kPhiRepr = c.value_int_repr(inst.result);
            auto resolve_phi_incoming = [&](range_int<0, 2> edge_idx) -> LLVMValueRef {
                if (c.call_frame) {
                    return c.call_phi_incoming[(kPhiSlot + edge_idx).index()];
                }
                const auto op_id = inst.operands[edge_idx.index()];
                if (!kIsIntPhi) return c.get_value(op_id);
                const IntRepr in_repr = c.value_int_repr(op_id);
                LLVMValueRef raw = c.get_value_raw(op_id);
                if (!raw || in_repr == kPhiRepr) return raw;
                LLVMValueRef term = LLVMGetBasicBlockTerminator(incoming[edge_idx.index()]);
                if (term)
                    LLVMPositionBuilderBefore(c.builder, term);
                else
                    LLVMPositionBuilderAtEnd(c.builder, incoming[edge_idx.index()]);
                if (kPhiRepr == IntRepr::I128) {
                    return LLVMBuildSExt(
                        c.builder, raw, LLVMInt128TypeInContext(c.llvm_ctx), "phi.widen");
                }
                return LLVMBuildTrunc(c.builder, raw, c.i64_ty, "phi.narrow");
            };
            LLVMValueRef values[] = {resolve_phi_incoming(range_constant<0>()),
                                     resolve_phi_incoming(range_constant<1>())};
            if (!values[0] || !values[1]) return false;
            LLVMAddIncoming(c.get_value_raw(inst.result), values, incoming, 2);
        }
    }

    return true;
}

// ── Module Codegen ─────────────────────────────────────────────────

static CodegenResult codegen_impl(const rir::Module& rir_mod,
                                  LLVMContextRef shared_context,
                                  bool ws_body_mode,
                                  rir::VerifyResult* verification = nullptr,
                                  const rir::VerifyOptions* options = nullptr) {
    if (verification) *verification = {};
    if (options && options->environment &&
        options->environment->function_index >= rir_mod.func_count) {
        if (verification)
            *verification = rir::verify_fail({},
                                             rir::VerifyIssueCode::ConcurrentProtocolFailure,
                                             options->environment->function_index);
        return {nullptr, nullptr, false};
    }
    if (ws_body_mode && (rir_mod.func_count != 1 || !rir::verify_module(rir_mod).ok))
        return {nullptr, nullptr, false};
    // This variadic RIR operation is emitted by the trusted builder, but keep
    // direct/malformed module callers from indexing beyond its operand list.
    if (rir_mod.func_count > 0 && rir_mod.functions == nullptr) return {nullptr, nullptr, false};
    for (u32 fi = 0; fi < rir_mod.func_count; ++fi) {
        const rir::Function& fn = rir_mod.functions[fi];
        if (ws_body_mode && (fn.yield_count != 0 || fn.is_timer || rir_function_uses_parse(fn) ||
                             rir::function_uses_http_call(fn) || rir::function_uses_http_race(fn)))
            return {nullptr, nullptr, false};
        if (fn.block_count > 0 && fn.blocks == nullptr) return {nullptr, nullptr, false};
        for (u32 bi = 0; bi < fn.block_count; ++bi) {
            const rir::Block& block = fn.blocks[bi];
            if (block.inst_count > 0 && block.insts == nullptr) return {nullptr, nullptr, false};
            for (u32 ii = 0; ii < block.inst_count; ++ii) {
                const rir::Instruction& inst = block.insts[ii];
                if (!rir::valid_persistent_scalar(fn, inst) ||
                    !rir::valid_dynamic_timer(fn, inst) ||
                    (ws_body_mode && (inst.op == rir::Opcode::TimerSchedule ||
                                      inst.op == rir::Opcode::TimerHandleCancel ||
                                      inst.op == rir::Opcode::TimerHandleReschedule)) ||
                    !rir::valid_lru_instruction(fn, inst) ||
                    !rir::valid_string_instruction(fn, inst) || !rir::valid_bytes_read(fn, inst) ||
                    !rir::valid_integer_operation(fn, inst) ||
                    !rir::valid_integer_parse(fn, inst) || !rir::valid_bytes_field(fn, inst) ||
                    !rir::valid_collected_instruction(fn, inst) ||
                    !rir::valid_bytes_construction(fn, inst))
                    return {nullptr, nullptr, false};
                if (inst.op == rir::Opcode::TimerCancel) {
                    if (ws_body_mode || fn.yield_count != 0 || inst.operand_count != 0 ||
                        !inst.imm.str_val.ptr || inst.imm.str_val.len == 0 ||
                        inst.imm.str_val.len > 31 || !fn.values ||
                        inst.result.id >= fn.value_count || !fn.values[inst.result.id].type ||
                        fn.values[inst.result.id].type->kind != rir::TypeKind::I64)
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::CacheGet || inst.op == rir::Opcode::CacheSet ||
                    inst.op == rir::Opcode::CacheNotify) {
                    range_int<0, rir::Module::kMaxCacheInstances> cache_index;
                    if (!cache_index.try_set(inst.imm.i32_val) ||
                        cache_index >= rir_mod.cache_instance_count)
                        return {nullptr, nullptr, false};
                    const Str kName = rir_mod.cache_instances[cache_index.index()].name;
                    if (!kName.ptr || kName.len.value() == 0 || kName.len.value() > 31)
                        return {nullptr, nullptr, false};
                    if (inst.op == rir::Opcode::CacheNotify &&
                        (ws_body_mode || !rir::valid_cache_notification(fn, inst)))
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::LruGet || inst.op == rir::Opcode::LruSet ||
                    inst.op == rir::Opcode::LruRemove) {
                    range_int<0, rir::Module::kMaxLruInstances> slot;
                    if (ws_body_mode || !slot.try_set(inst.imm.i32_val) ||
                        slot.value() >= rir_mod.lru_instance_count)
                        return {nullptr, nullptr, false};
                    const auto& spec = slot.at(rir_mod.lru_instances);
                    if (!spec.name.ptr || spec.name.len.value() == 0 ||
                        spec.name.len.value() > 31 ||
                        !LruTable::validate_spec(
                            {spec.capacity, spec.ttl_us, spec.max_key_bytes, spec.max_value_bytes}))
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::HashGet || inst.op == rir::Opcode::HashSet ||
                    inst.op == rir::Opcode::HashDelete || inst.op == rir::Opcode::HashCount) {
                    range_int<0, rir::Module::kMaxHashInstances> hash_index;
                    if (!hash_index.try_set(inst.imm.i32_val) ||
                        hash_index >= rir_mod.hash_instance_count)
                        return {nullptr, nullptr, false};
                    const auto& hi = rir_mod.hash_instances[hash_index.index()];
                    if (!hi.name.ptr || hi.name.len.value() == 0 || hi.name.len.value() > 31 ||
                        hi.key_kind > 2u)
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::GaugeGet || inst.op == rir::Opcode::GaugeAcquire ||
                    inst.op == rir::Opcode::GaugeCapacity) {
                    range_int<0, rir::Module::kMaxGaugeInstances> gauge_index;
                    if (!gauge_index.try_set(inst.imm.i32_val) ||
                        gauge_index >= rir_mod.gauge_instance_count)
                        return {nullptr, nullptr, false};
                    const auto& gi = rir_mod.gauge_instances[gauge_index.index()];
                    if (!gi.name.ptr || gi.name.len.value() == 0 || gi.name.len.value() > 31)
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::SetContains || inst.op == rir::Opcode::SetAdd ||
                    inst.op == rir::Opcode::SetRemove || inst.op == rir::Opcode::SetCount) {
                    range_int<0, rir::Module::kMaxSetInstances> set_index;
                    if (!set_index.try_set(inst.imm.i32_val) ||
                        set_index >= rir_mod.set_instance_count)
                        return {nullptr, nullptr, false};
                    const auto& si = rir_mod.set_instances[set_index.index()];
                    if (!si.name.ptr || si.name.len.value() == 0 || si.name.len.value() > 31 ||
                        si.kind > 1u)
                        return {nullptr, nullptr, false};
                }
                // Neither HTTP inputs nor HTTP mutation/response effects belong
                // to an application-message invocation, including hidden helper
                // accesses. Context slots are compiler storage, not HTTP values.
                if (ws_body_mode && inst.op >= rir::Opcode::ReqHeaderAll &&
                    inst.op <= rir::Opcode::ReqSetTargetTransform &&
                    inst.op != rir::Opcode::WsMessageField &&
                    inst.op != rir::Opcode::CtxLoadSlotI32)
                    return {nullptr, nullptr, false};
                if (ws_body_mode &&
                    (inst.op == rir::Opcode::RetForward ||
                     inst.op == rir::Opcode::RetForwardBundle ||
                     inst.op == rir::Opcode::RetRedirect || inst.op == rir::Opcode::RespBody))
                    return {nullptr, nullptr, false};
                if (inst.op == rir::Opcode::WsForward || inst.op == rir::Opcode::WsClose) {
                    const bool kForward = inst.op == rir::Opcode::WsForward;
                    const auto kExactType = [&](rir::ValueId id, rir::TypeKind kind) {
                        if (id == rir::kNoValue || id.id >= fn.value_count || !fn.values)
                            return false;
                        const auto* type = fn.values[id.id].type;
                        return type && type->kind == kind && !type->inner && !type->struct_def;
                    };
                    const bool kCodeType =
                        kForward ? kExactType(inst.operands[0], rir::TypeKind::Str)
                                 : (kExactType(inst.operands[0], rir::TypeKind::I32) ||
                                    kExactType(inst.operands[0], rir::TypeKind::I64));
                    if (!ws_body_mode || inst.operand_count != (kForward ? 1u : 2u) ||
                        inst.extra_operands || !kExactType(inst.result, rir::TypeKind::I32) ||
                        !kCodeType ||
                        (kForward ? inst.imm.i32_val != 1 && inst.imm.i32_val != 2
                                  : !kExactType(inst.operands[1], rir::TypeKind::Str)))
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::WsMessageField) {
                    if (!ws_body_mode || inst.operand_count != 0 ||
                        !ws_message_field_valid(low32_bits(inst.imm.i32_val)))
                        return {nullptr, nullptr, false};
                }
                if (ws_body_mode &&
                    (inst.op == rir::Opcode::StrRegexCapture ||
                     inst.op == rir::Opcode::StrRegexReplace ||
                     inst.op == rir::Opcode::StrTransform || inst.op == rir::Opcode::StrSplit))
                    return {nullptr, nullptr, false};
                if (inst.op == rir::Opcode::ReqRoutingString ||
                    inst.op == rir::Opcode::ReqConnectionScalar) {
                    if (inst.operand_count != 0 || inst.extra_operands || inst.imm.i32_val < 0 ||
                        inst.imm.i32_val > 2 || inst.result == rir::kNoValue ||
                        inst.result.id >= fn.value_count || fn.values == nullptr)
                        return {nullptr, nullptr, false};
                    if (inst.op == rir::Opcode::ReqConnectionScalar) {
                        const auto* type = fn.values[inst.result.id].type;
                        if (type == nullptr ||
                            type->kind != (inst.imm.i32_val == 2 ? rir::TypeKind::Bool
                                                                 : rir::TypeKind::I32) ||
                            type->inner || type->struct_def)
                            return {nullptr, nullptr, false};
                    }
                }
                if (inst.op == rir::Opcode::ReqTlsClientCertSha256 ||
                    inst.op == rir::Opcode::ReqRoutingString) {
                    if (inst.operand_count != 0 || inst.result == rir::kNoValue ||
                        inst.result.id >= fn.value_count || fn.values == nullptr)
                        return {nullptr, nullptr, false};
                    const rir::Type* result_type = fn.values[inst.result.id].type;
                    if (result_type == nullptr || result_type->kind != rir::TypeKind::Optional ||
                        result_type->inner == nullptr ||
                        result_type->inner->kind != rir::TypeKind::Str ||
                        result_type->inner->inner != nullptr ||
                        result_type->struct_def != nullptr ||
                        result_type->inner->struct_def != nullptr)
                        return {nullptr, nullptr, false};
                }
                if (inst.op == rir::Opcode::JsonOp) {
                    const auto kJsonOp = static_cast<json::Op>(inst.imm.i32_val);
                    const bool kOauthUnary = kJsonOp == json::Op::OauthPkceS256 ||
                                             kJsonOp == json::Op::OauthFormComponent;
                    const bool kConsumer = kJsonOp == json::Op::ConsumerAuthenticate ||
                                           kJsonOp == json::Op::ConsumerAuthenticateQuery ||
                                           kJsonOp == json::Op::ConsumerAuthenticateForm ||
                                           kJsonOp == json::Op::ConsumerAuthenticateMtls;
                    if (kJsonOp == json::Op::OauthIntrospectionRequest ||
                        kJsonOp == json::Op::OauthIntrospectionValid ||
                        kJsonOp == json::Op::OauthClientCredentialsRequest || kOauthUnary ||
                        kJsonOp == json::Op::OauthClientBasicAuthorization ||
                        kJsonOp == json::Op::OauthClientCredentialsResourceRequest ||
                        kJsonOp == json::Op::OauthTokenExchangeRequest || kConsumer) {
                        const u32 kCount =
                            (kJsonOp == json::Op::ConsumerAuthenticateMtls || kOauthUnary) ? 1u
                            : (kJsonOp == json::Op::OauthClientCredentialsResourceRequest ||
                               kJsonOp == json::Op::OauthTokenExchangeRequest || kConsumer)
                                ? 3u
                                : 2u;
                        if (inst.operand_count != kCount || inst.extra_operands ||
                            inst.result == rir::kNoValue || inst.result.id >= fn.value_count ||
                            !fn.values || !fn.values[inst.result.id].type)
                            return {nullptr, nullptr, false};
                        for (u32 oi = 0; oi < kCount; ++oi) {
                            const auto kId = inst.operand(oi);
                            if (kId == rir::kNoValue || kId.id >= fn.value_count ||
                                !fn.values[kId.id].type ||
                                fn.values[kId.id].type->kind != rir::TypeKind::Str ||
                                fn.values[kId.id].type->inner || fn.values[kId.id].type->struct_def)
                                return {nullptr, nullptr, false};
                        }
                        const auto* result = fn.values[inst.result.id].type;
                        if (kJsonOp == json::Op::OauthIntrospectionRequest ||
                            kJsonOp == json::Op::OauthClientCredentialsRequest || kOauthUnary ||
                            kJsonOp == json::Op::OauthClientBasicAuthorization ||
                            kJsonOp == json::Op::OauthClientCredentialsResourceRequest ||
                            kJsonOp == json::Op::OauthTokenExchangeRequest || kConsumer) {
                            if (result->kind != rir::TypeKind::Optional || !result->inner ||
                                result->struct_def || result->inner->kind != rir::TypeKind::Str ||
                                result->inner->inner || result->inner->struct_def)
                                return {nullptr, nullptr, false};
                        } else if (result->kind != rir::TypeKind::Bool || result->inner ||
                                   result->struct_def) {
                            return {nullptr, nullptr, false};
                        }
                    }
                    if (kJsonOp == json::Op::Sha256HexValid) {
                        if (inst.operand_count != 1 || inst.extra_operands != nullptr ||
                            inst.result == rir::kNoValue || inst.result.id >= fn.value_count ||
                            fn.values == nullptr || fn.values[inst.result.id].type == nullptr ||
                            fn.values[inst.result.id].type->kind != rir::TypeKind::Bool ||
                            fn.values[inst.result.id].type->inner != nullptr ||
                            fn.values[inst.result.id].type->struct_def != nullptr)
                            return {nullptr, nullptr, false};
                        const rir::ValueId kId = inst.operand(0);
                        if (kId == rir::kNoValue || kId.id >= fn.value_count ||
                            fn.values[kId.id].type == nullptr ||
                            fn.values[kId.id].type->kind != rir::TypeKind::Str ||
                            fn.values[kId.id].type->inner != nullptr ||
                            fn.values[kId.id].type->struct_def != nullptr)
                            return {nullptr, nullptr, false};
                    }
                    const bool kJwtIssue = kJsonOp == json::Op::JwtIssueHs256;
                    const bool kJwtIssueWithId = kJsonOp == json::Op::JwtIssueHs256WithId;
                    const bool kJwtIssueWithIdAndScope =
                        kJsonOp == json::Op::JwtIssueHs256WithIdAndScope;
                    if (kJwtIssue || kJwtIssueWithId || kJwtIssueWithIdAndScope) {
                        const u32 kExpectedCount =
                            kJwtIssueWithIdAndScope ? 7u : (kJwtIssueWithId ? 6u : 5u);
                        const u32 kStringCount =
                            kJwtIssueWithIdAndScope ? 6u : (kJwtIssueWithId ? 5u : 4u);
                        if (inst.operand_count != kExpectedCount ||
                            inst.extra_operands == nullptr || inst.result == rir::kNoValue ||
                            inst.result.id >= fn.value_count || fn.values == nullptr)
                            return {nullptr, nullptr, false};
                        const rir::Type* result = fn.values[inst.result.id].type;
                        if (result == nullptr || result->kind != rir::TypeKind::Optional ||
                            result->inner == nullptr || result->inner->kind != rir::TypeKind::Str ||
                            result->inner->inner != nullptr || result->struct_def != nullptr ||
                            result->inner->struct_def != nullptr)
                            return {nullptr, nullptr, false};
                        for (u32 oi = 0; oi < kExpectedCount; ++oi) {
                            const rir::ValueId kId = inst.operand(oi);
                            if (kId == rir::kNoValue || kId.id >= fn.value_count)
                                return {nullptr, nullptr, false};
                            const rir::Type* type = fn.values[kId.id].type;
                            const auto expected =
                                oi == kStringCount ? rir::TypeKind::I32 : rir::TypeKind::Str;
                            if (type == nullptr || type->kind != expected ||
                                type->inner != nullptr || type->struct_def != nullptr)
                                return {nullptr, nullptr, false};
                        }
                    }
                }
                if (inst.op != rir::Opcode::JwtClaimsValidWithLifetime) continue;
                if (inst.operand_count != 5 || inst.extra_operands == nullptr ||
                    inst.result == rir::kNoValue || inst.result.id >= fn.value_count ||
                    fn.values == nullptr || fn.values[inst.result.id].type == nullptr ||
                    fn.values[inst.result.id].type->kind != rir::TypeKind::Bool)
                    return {nullptr, nullptr, false};
                constexpr rir::TypeKind kOperandTypes[] = {rir::TypeKind::Str,
                                                           rir::TypeKind::Str,
                                                           rir::TypeKind::Str,
                                                           rir::TypeKind::I64,
                                                           rir::TypeKind::I64};
                for (u32 oi = 0; oi < 5; ++oi) {
                    const rir::ValueId kId = inst.operand(oi);
                    if (kId == rir::kNoValue || kId.id >= fn.value_count ||
                        fn.values[kId.id].type == nullptr ||
                        fn.values[kId.id].type->kind != kOperandTypes[oi])
                        return {nullptr, nullptr, false};
                }
            }
        }
        if (!rir::valid_persistent_scalar_slots(fn)) return {nullptr, nullptr, false};
        // Every handler must pass the state-machine verifier before LLVM can
        // emit executable code. Checking only Phi/HTTP-call functions lets a
        // plain control cycle or an unresumable wait bypass the compiler gate.
        const auto checked =
            rir::verify_function(&fn, fi, options ? *options : rir::VerifyOptions{});
        if (!checked.ok) {
            if (verification) *verification = checked;
            return {nullptr, nullptr, false};
        }
    }
    for (u32 i = 0; i < rir_mod.func_count; ++i)
        if (!rir::password_prefix_valid(rir_mod.functions[i]) ||
            !rir::http_call_profile_valid(rir_mod.functions[i]))
            return {nullptr, nullptr, false};
    static std::atomic<i64> next_regex_module_id{1};
    auto observed_module_id = next_regex_module_id.load();
    range_int<1, UINT32_MAX + 1LL> module_id;
    do {
        if (!module_id.try_set(observed_module_id)) return {nullptr, nullptr, false};
    } while (!next_regex_module_id.compare_exchange_weak(
        observed_module_id, (module_id + range_constant<1>()).value()));
    Ctx c{};
    c.ws_body_mode = ws_body_mode;
    c.source_module = &rir_mod;
    c.llvm_ctx = shared_context != nullptr ? shared_context : LLVMContextCreate();
    c.llvm_mod = LLVMModuleCreateWithNameInContext(
        rir_mod.name.ptr ? rir_mod.name.ptr : "rue_module", c.llvm_ctx);
    c.builder = LLVMCreateBuilderInContext(c.llvm_ctx);

    // Zero out lazy helper pointers
    c.fn_req_path = nullptr;
    c.fn_req_path_only = nullptr;
    c.fn_req_body = nullptr;
    c.fn_req_http_version = nullptr;
    c.fn_req_flag = nullptr;
    c.fn_req_method = nullptr;
    c.fn_req_unique_header = nullptr;
    c.fn_req_header = nullptr;
    c.fn_req_header_count = nullptr;
    c.fn_req_header_at = nullptr;
    c.fn_req_cookie = nullptr;
    c.fn_req_unique_cookie = nullptr;
    c.fn_req_query = nullptr;
    c.fn_req_query_count = nullptr;
    c.fn_req_query_at = nullptr;
    c.fn_req_query_string = nullptr;
    c.fn_req_param = nullptr;
    c.fn_req_remote_addr = nullptr;
    c.fn_req_content_length = nullptr;
    c.fn_cache_get = nullptr;
    c.fn_cache_set = nullptr;
    c.fn_cache_notify = nullptr;
    c.fn_hash_get_int = nullptr;
    c.fn_hash_set_int = nullptr;
    c.fn_hash_del_int = nullptr;
    c.fn_hash_get_str = nullptr;
    c.fn_hash_set_str = nullptr;
    c.fn_hash_del_str = nullptr;
    c.fn_hash_count = nullptr;
    c.fn_gauge_get = nullptr;
    c.fn_gauge_acquire = nullptr;
    c.fn_gauge_capacity = nullptr;
    c.fn_set_contains_ip = nullptr;
    c.fn_set_add_ip = nullptr;
    c.fn_set_remove_ip = nullptr;
    c.fn_set_add_cidr = nullptr;
    c.fn_set_remove_cidr = nullptr;
    c.fn_set_count = nullptr;
    c.fn_time_now_micros = nullptr;
    c.fn_parse_prime = nullptr;
    c.fn_parse_unprime = nullptr;
    c.fn_http_token_list_allows = nullptr;
    c.fn_bearer_matches = nullptr;
    c.fn_basic_matches = nullptr;
    c.fn_hmac_sha256_matches = nullptr;
    c.fn_standard_webhook_valid = nullptr;
    c.fn_signed_request_valid = nullptr;
    c.fn_jwt_claims_valid_with_lifetime = nullptr;
    c.fn_str_constant_time_equal = nullptr;
    c.fn_str_has_prefix = nullptr;
    c.fn_str_eq = nullptr;
    c.fn_str_cmp = nullptr;
    c.fn_str_regex_match = nullptr;
    c.fn_str_trim_prefix = nullptr;
    c.cur_fn = nullptr;
    c.type_cache_count = {};
    c.regex_module_id = module_id.to<decltype(c.regex_module_id)>();
    c.regex_count = 0;
    c.regex_global_count = 0;

    c.init_types();

    // Set target triple + data layout from host
    // (LLJIT will override, but setting these helps verification)

    bool ok = true;
    for (u32 i = 0; i < rir_mod.func_count && ok; i++) {
        ok = emit_function(c, rir_mod.functions[i]);
    }

    LLVMDisposeBuilder(c.builder);

    if (!ok) {
        LLVMDisposeModule(c.llvm_mod);
        if (shared_context == nullptr) LLVMContextDispose(c.llvm_ctx);
        return {nullptr, nullptr, false};
    }

    return {c.llvm_mod, c.llvm_ctx, true};
}

CodegenResult codegen(const rir::Module& rir_mod,
                      rir::VerifyResult* verification,
                      const rir::VerifyOptions* options) {
    return codegen_impl(rir_mod, nullptr, false, verification, options);
}

CodegenResult codegen_ws_body(const rir::Module& rir_mod, LLVMContextRef shared_context) {
    return codegen_impl(rir_mod, shared_context, true);
}

u32 format_ws_handler_symbol(u32 id, char* out, u32 out_size) {
    if (!out || out_size == 0) return 0;
    static constexpr char kPrefix[] = "ws_handler_";
    range_int<1, UINT32_MAX + 1LL> size;
    if (!size.try_set(out_size)) return 0;
    const auto limit = size - range_constant<1>();
    char digits[kFormatIntegerBufferSize];
    const Str decimal = format_unsigned_integer(id, digits);
    range_int<0, 22> pos;
    range_int<0, 12> prefix_index;
    constexpr auto kLastPrefix = range_constant<sizeof(kPrefix) - 2>();
    while (prefix_index <= kLastPrefix.value() && pos.value() < limit.value()) {
        const auto index = prefix_index.min(kLastPrefix);
        out[pos.index()] = index.at(kPrefix);
        const auto next_prefix = prefix_index + range_constant<1>();
        const auto next_pos = pos + range_constant<1>();
        if (!prefix_index.try_set(next_prefix.value()) || !pos.try_set(next_pos.value())) return 0;
    }
    range_int<1, 11> digit_length;
    if (!digit_length.try_set(decimal.len.value())) return 0;
    const auto last_digit = digit_length - range_constant<1>();
    range_int<0, 11> digit_index;
    while (digit_index <= last_digit.value() && pos.value() < limit.value()) {
        const auto index = digit_index.min(last_digit);
        out[pos.index()] = decimal.ptr[index.index()];
        const auto next_digit = digit_index + range_constant<1>();
        const auto next_pos = pos + range_constant<1>();
        if (!digit_index.try_set(next_digit.value()) || !pos.try_set(next_pos.value())) return 0;
    }
    out[pos.index()] = '\0';
    return pos.to<decltype(out_size)>();
}

u32 format_ws_callback_symbol(u32 id, WsCallbackPhase phase, char* out, u32 out_size) {
    char message[64];
    const auto kLength = range_int{format_ws_handler_symbol(id, message, sizeof(message))};
    const Str suffix = phase == WsCallbackPhase::Open    ? lit_str("_open")
                       : phase == WsCallbackPhase::Close ? lit_str("_close")
                                                         : lit_str("");
    range_int<0, 8> extra_len;
    if (!extra_len.try_set(suffix.len.value())) return 0;
    const auto kTotal = kLength + extra_len;
    if (!out || range_int{out_size}.value() <= kTotal.value()) return 0;
    __builtin_memcpy(out, message, kLength.to_u64());
    __builtin_memcpy(out + kLength.index(), suffix.ptr, (extra_len + range_constant<1>()).to_u64());
    decltype(out_size) written = 0;
    if (!kTotal.to(&written)) return 0;
    return written;
}

bool emit_ws_body(LLVMModuleRef module,
                  LLVMContextRef context,
                  const rir::Module& body,
                  u32 handler_id,
                  WsCallbackPhase phase) {
    if (module == nullptr || context == nullptr || LLVMGetModuleContext(module) != context ||
        body.func_count != 1 || body.functions == nullptr)
        return false;
    char wrapper_name[64];
    const auto kNameLen =
        range_int{format_ws_callback_symbol(handler_id, phase, wrapper_name, sizeof(wrapper_name))};
    if (kNameLen.value() == 0 || LLVMGetNamedFunction(module, wrapper_name) != nullptr)
        return false;
    char body_name[80];
    __builtin_memcpy(body_name, wrapper_name, kNameLen.to_u64());
    static constexpr char kSuffix[] = "_body";
    __builtin_memcpy(body_name + kNameLen.index(), kSuffix, sizeof(kSuffix));
    const Str kBodyName{body_name, (kNameLen + range_constant<sizeof(kSuffix) - 1>()).value()};
    char body_symbol[256];
    if (format_handler_symbol(kBodyName, body_symbol, sizeof(body_symbol)) == 0 ||
        LLVMGetNamedFunction(module, body_symbol) != nullptr)
        return false;
    rir::Function function = body.functions[0];
    function.name = kBodyName;
    rir::Module isolated = body;
    isolated.functions = &function;
    auto generated = codegen_ws_body(isolated, context);
    if (!generated.ok) return false;
    // Patterns are startup metadata consumed by JitEngine, rather than IR
    // operands. The linker drops otherwise-unused private globals, so retain
    // their unique names across this link and restore private linkage afterward.
    static constexpr char kRegexPatternPrefix[] = "__rut_regex_pattern_";
    const auto kIsRegexPattern = [](LLVMValueRef global) {
        size_t size = 0;
        const char* name = LLVMGetValueName2(global, &size);
        return size >= sizeof(kRegexPatternPrefix) - 1 &&
               __builtin_memcmp(name, kRegexPatternPrefix, sizeof(kRegexPatternPrefix) - 1) == 0;
    };
    for (LLVMValueRef global = LLVMGetFirstGlobal(generated.mod); global;
         global = LLVMGetNextGlobal(global))
        if (kIsRegexPattern(global)) LLVMSetLinkage(global, LLVMExternalLinkage);
    // Linking consumes the source module on both success and failure. Its
    // context is borrowed from the destination throughout.
    if (LLVMLinkModules2(module, generated.mod) != 0) return false;
    for (LLVMValueRef global = LLVMGetFirstGlobal(module); global;
         global = LLVMGetNextGlobal(global))
        if (kIsRegexPattern(global)) LLVMSetLinkage(global, LLVMPrivateLinkage);
    LLVMValueRef callee = LLVMGetNamedFunction(module, body_symbol);
    if (callee == nullptr) return false;

    LLVMTypeRef ptr_ty = LLVMPointerTypeInContext(context, 0);
    LLVMTypeRef i8_ty = LLVMInt8TypeInContext(context);
    LLVMTypeRef i64_ty = LLVMInt64TypeInContext(context);
    LLVMTypeRef wrapper_params[] = {ptr_ty, i8_ty, ptr_ty, i64_ty, i8_ty};
    LLVMTypeRef wrapper_type = LLVMFunctionType(i8_ty, wrapper_params, 5, 0);
    LLVMValueRef wrapper = LLVMAddFunction(module, wrapper_name, wrapper_type);
    LLVMBuilderRef builder = LLVMCreateBuilderInContext(context);
    if (builder == nullptr) return false;
    LLVMBasicBlockRef entry = LLVMAppendBasicBlockInContext(context, wrapper, "entry");
    LLVMBasicBlockRef evaluate = LLVMAppendBasicBlockInContext(context, wrapper, "evaluate");
    LLVMBasicBlockRef invalid = LLVMAppendBasicBlockInContext(context, wrapper, "invalid");
    LLVMPositionBuilderAtEnd(builder, entry);
    LLVMValueRef conn = LLVMGetParam(wrapper, 0);
    LLVMValueRef opcode = LLVMGetParam(wrapper, 1);
    LLVMValueRef payload = LLVMGetParam(wrapper, 2);
    LLVMValueRef length = LLVMGetParam(wrapper, 3);
    LLVMValueRef from_client = LLVMGetParam(wrapper, 4);
    LLVMValueRef is_text = LLVMBuildICmp(builder,
                                         LLVMIntEQ,
                                         opcode,
                                         LLVMConstInt(i8_ty, std::to_underlying(WsOpcode::Text), 0),
                                         "text");
    LLVMValueRef is_binary =
        LLVMBuildICmp(builder,
                      LLVMIntEQ,
                      opcode,
                      LLVMConstInt(i8_ty, std::to_underlying(WsOpcode::Binary), 0),
                      "binary");
    LLVMValueRef kind_ok = LLVMBuildOr(builder, is_text, is_binary, "kind.ok");
    LLVMValueRef length_ok = LLVMBuildICmp(
        builder, LLVMIntULE, length, LLVMConstInt(i64_ty, 0x7fffffffu, 0), "length.ok");
    LLVMValueRef empty =
        LLVMBuildICmp(builder, LLVMIntEQ, length, LLVMConstInt(i64_ty, 0, 0), "empty");
    LLVMValueRef nonnull =
        LLVMBuildICmp(builder, LLVMIntNE, payload, LLVMConstNull(ptr_ty), "nonnull");
    LLVMValueRef data_ok = LLVMBuildOr(builder, empty, nonnull, "data.ok");
    LLVMValueRef valid = LLVMBuildAnd(
        builder, kind_ok, LLVMBuildAnd(builder, length_ok, data_ok, "size.ok"), "input.ok");
    LLVMBuildCondBr(builder, valid, evaluate, invalid);
    LLVMPositionBuilderAtEnd(builder, invalid);
    LLVMBuildRet(builder, LLVMConstInt(i8_ty, std::to_underlying(WsFrameAction::Close), 0));
    LLVMPositionBuilderAtEnd(builder, evaluate);
    LLVMValueRef zero_byte = LLVMGetNamedGlobal(module, "__rut_ws_empty");
    if (zero_byte == nullptr) {
        zero_byte = LLVMAddGlobal(module, i8_ty, "__rut_ws_empty");
        LLVMSetInitializer(zero_byte, LLVMConstInt(i8_ty, 0, 0));
        LLVMSetGlobalConstant(zero_byte, 1);
        LLVMSetLinkage(zero_byte, LLVMPrivateLinkage);
    }
    LLVMValueRef safe_payload = LLVMBuildSelect(builder, nonnull, payload, zero_byte, "payload");
    LLVMTypeRef frame_type = LLVMArrayType(i8_ty, sizeof(HandlerCtx));
    LLVMValueRef frame = LLVMBuildAlloca(builder, frame_type, "message.ctx");
    LLVMSetAlignment(frame, alignof(HandlerCtx));
    LLVMBuildMemSet(builder,
                    frame,
                    LLVMConstInt(i8_ty, 0, 0),
                    LLVMConstInt(i64_ty, sizeof(HandlerCtx), 0),
                    alignof(HandlerCtx));
    LLVMTypeRef begin_params[] = {ptr_ty};
    LLVMTypeRef begin_type = LLVMFunctionType(LLVMVoidTypeInContext(context), begin_params, 1, 0);
    LLVMValueRef begin = LLVMGetNamedFunction(module, "rut_helper_ws_begin_message");
    if (begin == nullptr)
        begin = LLVMAddFunction(module, "rut_helper_ws_begin_message", begin_type);
    LLVMValueRef begin_args[] = {conn};
    LLVMBuildCall2(builder, begin_type, begin, begin_args, 1, "");
    LLVMValueRef args[] = {
        conn, frame, safe_payload, length, LLVMConstNull(ptr_ty), opcode, from_client};
    LLVMValueRef result =
        LLVMBuildCall2(builder, LLVMGlobalGetValueType(callee), callee, args, 7, "decision");
    LLVMValueRef action = LLVMBuildAnd(builder, result, LLVMConstInt(i64_ty, 0xffu, 0), "action");
    LLVMValueRef action_ok =
        LLVMBuildICmp(builder,
                      LLVMIntEQ,
                      action,
                      LLVMConstInt(i64_ty, std::to_underlying(HandlerAction::ReturnStatus), 0),
                      "action.ok");
    LLVMValueRef extra =
        LLVMBuildAnd(builder, result, LLVMConstInt(i64_ty, ~u64{0xffffffu}, 0), "extra");
    LLVMValueRef extra_ok =
        LLVMBuildICmp(builder, LLVMIntEQ, extra, LLVMConstInt(i64_ty, 0, 0), "extra.ok");
    LLVMValueRef verdict =
        LLVMBuildAnd(builder,
                     LLVMBuildLShr(builder, result, LLVMConstInt(i64_ty, 8, 0), "status"),
                     LLVMConstInt(i64_ty, 0xffffu, 0),
                     "verdict");
    LLVMValueRef verdict_ok =
        LLVMBuildICmp(builder,
                      LLVMIntULE,
                      verdict,
                      LLVMConstInt(i64_ty, std::to_underlying(WsFrameAction::CloseDynamic), 0),
                      "verdict.ok");
    LLVMValueRef output_ok = LLVMBuildAnd(
        builder, action_ok, LLVMBuildAnd(builder, extra_ok, verdict_ok, "value.ok"), "output.ok");
    LLVMValueRef selected =
        LLVMBuildSelect(builder,
                        output_ok,
                        LLVMBuildTrunc(builder, verdict, i8_ty, "verdict.byte"),
                        LLVMConstInt(i8_ty, std::to_underlying(WsFrameAction::Close), 0),
                        "output");
    LLVMBuildRet(builder, selected);
    LLVMDisposeBuilder(builder);
    return true;
}

bool emit_ws_handler(LLVMModuleRef mod,
                     LLVMContextRef ctx,
                     u8 default_verdict,
                     const WsLenGuardSpec* guards,
                     u32 guard_count,
                     u32 id) {
    checked_index_range<WsLenGuardSpec::kMaxConditions> conditions;
    if (!mod || !ctx || default_verdict > 11 ||
        !decltype(conditions)::try_make(guard_count, &conditions) || (guard_count != 0 && !guards))
        return false;
    // A bounded forest, in postorder: every operand has exactly one parent. Validate
    // before recursive emission so malformed specs cannot create cycles or code expansion.
    u8 parents[WsLenGuardSpec::kMaxConditions]{};
    range_int<0, WsLenGuardSpec::kMaxGuards + 2> sequential_roots;
    for (u32 i = 0; i < guard_count; i++) {
        if (guards[i].accessor > 37 || guards[i].cmp > 2 || guards[i].verdict == 3 ||
            guards[i].verdict > 11)
            return false;
        if ((guards[i].accessor == 11 || (guards[i].accessor >= 12 && guards[i].accessor <= 34) ||
             guards[i].accessor == 3 || (guards[i].accessor >= 6 && guards[i].accessor <= 9)) &&
            guards[i].pattern_len != 0 && !guards[i].pattern)
            return false;
        if (((guards[i].accessor >= 13 && guards[i].accessor <= 16) || guards[i].accessor == 21 ||
             (guards[i].accessor >= 25 && guards[i].accessor <= 28) ||
             (guards[i].accessor >= 30 && guards[i].accessor <= 33)) &&
            guards[i].value_len != 0 && !guards[i].value)
            return false;
        if (guards[i].accessor == 34 && (!guards[i].value || guards[i].value_len == 0))
            return false;
        if ((guards[i].accessor == 24 || guards[i].accessor == 29) && guards[i].value_len != 0)
            return false;
        if (guards[i].accessor == 18 && guards[i].bound > 1) return false;
        if (guards[i].accessor == 35 && guards[i].bound > 1) return false;
        if (guards[i].accessor == 23 &&
            (guards[i].int_bound < -2147483648LL || guards[i].int_bound > 2147483647LL))
            return false;
        if (guards[i].accessor == 4 || guards[i].accessor == 5 || guards[i].accessor == 36 ||
            guards[i].accessor == 37) {
            const u32 kChildren[3] = {guards[i].lhs, guards[i].rhs, guards[i].bound};
            const u32 kCount = guards[i].accessor == 37 ? 3u : 2u;
            for (u32 j = 0; j < kCount; ++j) {
                const u32 kChild = kChildren[j];
                if (kChild >= i || !guards[kChild].is_operand || parents[kChild] != 0) return false;
                parents[kChild] = 1;
            }
        }
        // Source clauses remain bounded by the frontend. Explicit forward roots
        // also represent specialized value alternatives within those clauses.
        if (!guards[i].is_operand && guards[i].pass_target == kWsControlNext &&
            guards[i].fail_target == kWsControlNext &&
            (++sequential_roots) > WsLenGuardSpec::kMaxGuards)
            return false;
    }
    const i64 total_guards = range_int{guard_count}.value();
    for (i64 i = 0; i < total_guards; i++) {
        if (guards[i].is_operand && parents[i] != 1) return false;
        const u32 kTargets[2] = {guards[i].pass_target, guards[i].fail_target};
        for (const u32 kTargetValue : kTargets) {
            if (kTargetValue == kWsControlNext) continue;
            if (guards[i].is_operand) return false;
            if (kTargetValue == kWsControlDefault) continue;
            if (ws_control_is_return(kTargetValue)) {
                const u32 kAction = ws_control_value(kTargetValue);
                if (kAction == 3 || kAction > 11) return false;
            } else if (ws_control_is_after(kTargetValue)) {
                const u32 kBoundary = ws_control_value(kTargetValue);
                if (range_int{kBoundary}.value() <= i || kBoundary > guard_count) return false;
            } else if (range_int{kTargetValue}.value() <= i || kTargetValue >= guard_count ||
                       guards[kTargetValue].is_operand) {
                return false;
            }
        }
    }
    LLVMTypeRef i8_ty = LLVMInt8TypeInContext(ctx);
    LLVMTypeRef i64_ty = LLVMInt64TypeInContext(ctx);
    LLVMTypeRef ptr_ty = LLVMPointerTypeInContext(ctx, 0);
    // (ctx, opcode, payload, len, from_client) -> verdict, matching WsMessageHandlerFn's C ABI.
    LLVMTypeRef params[5] = {ptr_ty, i8_ty, ptr_ty, i64_ty, i8_ty};
    LLVMTypeRef fn_ty = LLVMFunctionType(i8_ty, params, 5, 0);

    char sym[64];
    format_ws_handler_symbol(id, sym, sizeof(sym));
    LLVMValueRef fn = LLVMAddFunction(mod, sym, fn_ty);
    if (!fn) return false;
    LLVMTypeRef i32_ty = LLVMInt32TypeInContext(ctx);
    LLVMValueRef len = LLVMGetParam(fn, 3);          // i64 message length == message.len
    LLVMValueRef opcode = LLVMGetParam(fn, 1);       // i8 internal WsOpcode for the message type
    LLVMValueRef payload = LLVMGetParam(fn, 2);      // i8* reassembled message bytes
    LLVMValueRef from_client = LLVMGetParam(fn, 4);  // i8 bool: 1 on the client→upstream leg

    LLVMBasicBlockRef entry = LLVMAppendBasicBlockInContext(ctx, fn, "entry");
    LLVMBuilderRef builder = LLVMCreateBuilderInContext(ctx);
    if (!builder) return false;
    LLVMPositionBuilderAtEnd(builder, entry);

    // u8 tri-state regex helper(ptr payload, i64 len, ptr db);
    // get-or-declare so we don't duplicate a decl the HTTP codegen already put in this module.
    LLVMTypeRef rx_params[3] = {ptr_ty, i64_ty, ptr_ty};
    LLVMTypeRef rx_fn_ty = LLVMFunctionType(i8_ty, rx_params, 3, 0);
    range_int<0, WsLenGuardSpec::kMaxConditions + 1> regex_seq;

    // Emit branches rather than eager boolean operations: RHS regex scans must not run
    // when the left operand already determines the result.
    auto emit_condition =
        [&](auto&& self, u32 i, LLVMBasicBlockRef yes, LLVMBasicBlockRef no) -> void {
        if (guards[i].negate) {
            LLVMBasicBlockRef tmp = yes;
            yes = no;
            no = tmp;
        }
        if (guards[i].accessor == 37) {
            LLVMBasicBlockRef then_block = LLVMAppendBasicBlockInContext(ctx, fn, "select.then");
            LLVMBasicBlockRef else_block = LLVMAppendBasicBlockInContext(ctx, fn, "select.else");
            self(self, guards[i].bound, then_block, else_block);
            LLVMPositionBuilderAtEnd(builder, then_block);
            self(self, guards[i].lhs, yes, no);
            LLVMPositionBuilderAtEnd(builder, else_block);
            self(self, guards[i].rhs, yes, no);
            return;
        }
        if (guards[i].accessor == 36) {
            // Equality evaluates both operands once. Keep the LHS value in SSA
            // while emitting the RHS, including its own short-circuit branches.
            LLVMBasicBlockRef left_yes = LLVMAppendBasicBlockInContext(ctx, fn, "eq.left.yes");
            LLVMBasicBlockRef left_no = LLVMAppendBasicBlockInContext(ctx, fn, "eq.left.no");
            LLVMBasicBlockRef left_done = LLVMAppendBasicBlockInContext(ctx, fn, "eq.left.done");
            self(self, guards[i].lhs, left_yes, left_no);
            LLVMPositionBuilderAtEnd(builder, left_yes);
            LLVMBuildBr(builder, left_done);
            LLVMPositionBuilderAtEnd(builder, left_no);
            LLVMBuildBr(builder, left_done);
            LLVMPositionBuilderAtEnd(builder, left_done);
            LLVMTypeRef bool_ty = LLVMInt1TypeInContext(ctx);
            LLVMValueRef left = LLVMBuildPhi(builder, bool_ty, "eq.left");
            LLVMValueRef values[2] = {LLVMConstInt(bool_ty, 1, 0), LLVMConstInt(bool_ty, 0, 0)};
            LLVMBasicBlockRef blocks[2] = {left_yes, left_no};
            LLVMAddIncoming(left, values, blocks, 2);
            LLVMBasicBlockRef right_yes = LLVMAppendBasicBlockInContext(ctx, fn, "eq.right.yes");
            LLVMBasicBlockRef right_no = LLVMAppendBasicBlockInContext(ctx, fn, "eq.right.no");
            self(self, guards[i].rhs, right_yes, right_no);
            LLVMPositionBuilderAtEnd(builder, right_yes);
            LLVMBuildCondBr(builder, left, yes, no);
            LLVMPositionBuilderAtEnd(builder, right_no);
            LLVMBuildCondBr(builder, left, no, yes);
            return;
        }
        if (guards[i].accessor == 4 || guards[i].accessor == 5) {
            LLVMBasicBlockRef rhs = LLVMAppendBasicBlockInContext(ctx, fn, "guard.rhs");
            if (guards[i].accessor == 4)
                self(self, guards[i].lhs, rhs, no);
            else
                self(self, guards[i].lhs, yes, rhs);
            LLVMPositionBuilderAtEnd(builder, rhs);
            self(self, guards[i].rhs, yes, no);
            return;
        }
        LLVMValueRef cond;
        if (guards[i].accessor == 35) {
            cond = LLVMConstInt(LLVMInt1TypeInContext(ctx), guards[i].bound, 0);
        } else if (guards[i].accessor == 11) {  // JsonHasPath: presence includes a JSON null node.
            LLVMTypeRef json_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef json_ty = LLVMFunctionType(i8_ty, json_params, 4, 0);
            LLVMValueRef json_fn = LLVMGetNamedFunction(mod, "rut_helper_ws_json_has_path");
            if (!json_fn) json_fn = LLVMAddFunction(mod, "rut_helper_ws_json_has_path", json_ty);
            LLVMValueRef path = LLVMBuildGlobalStringPtr(builder, "", "json.root");
            if (guards[i].pattern_len) {
                LLVMValueRef bytes =
                    LLVMConstStringInContext(ctx, guards[i].pattern, guards[i].pattern_len, 1);
                path = LLVMAddGlobal(mod, LLVMTypeOf(bytes), "json.path");
                LLVMSetInitializer(path, bytes);
                LLVMSetGlobalConstant(path, 1);
                LLVMSetLinkage(path, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(path, LLVMGlobalUnnamedAddr);
            }
            LLVMValueRef args[4] = {
                payload, len, path, LLVMConstInt(i32_ty, guards[i].pattern_len, 0)};
            LLVMValueRef present =
                LLVMBuildCall2(builder, json_ty, json_fn, args, 4, "json.present");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, present, LLVMConstInt(i8_ty, 0, 0), "json.has.path");
        } else if (guards[i].accessor == 10) {  // JsonValid: bounded syntax validation only.
            LLVMTypeRef json_params[2] = {ptr_ty, i64_ty};
            LLVMTypeRef json_ty = LLVMFunctionType(i8_ty, json_params, 2, 0);
            LLVMValueRef json_fn = LLVMGetNamedFunction(mod, "rut_helper_ws_json_valid");
            if (!json_fn) json_fn = LLVMAddFunction(mod, "rut_helper_ws_json_valid", json_ty);
            LLVMValueRef args[2] = {payload, len};
            LLVMValueRef valid = LLVMBuildCall2(builder, json_ty, json_fn, args, 2, "json.valid");
            cond = LLVMBuildICmp(builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.ok");
        } else if (guards[i].accessor >= 12 && guards[i].accessor <= 16) {
            const bool valid_only = guards[i].accessor == 12;
            const bool equals = guards[i].accessor == 13;
            const bool match = guards[i].accessor >= 14;
            LLVMTypeRef json_params[6] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty, i32_ty};
            LLVMTypeRef match_params[7] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty, i32_ty, i8_ty};
            LLVMTypeRef json_ty = LLVMFunctionType(
                i8_ty, match ? match_params : json_params, match ? 7 : (equals ? 6 : 4), 0);
            const char* helper = valid_only ? "rut_helper_ws_json_string_at_path"
                                 : equals   ? "rut_helper_ws_json_string_equals_at_path"
                                            : "rut_helper_ws_json_string_matches_at_path";
            LLVMValueRef json_fn = LLVMGetNamedFunction(mod, helper);
            if (!json_fn) json_fn = LLVMAddFunction(mod, helper, json_ty);
            auto bytes_global = [&](const char* value, u32 size, const char* name) {
                LLVMValueRef initializer =
                    LLVMConstStringInContext(ctx, value ? value : "", size, 1);
                LLVMValueRef global = LLVMAddGlobal(mod, LLVMTypeOf(initializer), name);
                LLVMSetInitializer(global, initializer);
                LLVMSetGlobalConstant(global, 1);
                LLVMSetLinkage(global, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(global, LLVMGlobalUnnamedAddr);
                return global;
            };
            LLVMValueRef path =
                bytes_global(guards[i].pattern,
                             guards[i].pattern_len,
                             equals ? "json.string.equal.path" : "json.string.valid.path");
            LLVMValueRef args[7] = {payload,
                                    len,
                                    path,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    nullptr,
                                    nullptr,
                                    nullptr};
            if (!valid_only) {
                args[4] =
                    bytes_global(guards[i].value, guards[i].value_len, "json.string.expected");
                args[5] = LLVMConstInt(i32_ty, guards[i].value_len, 0);
            }
            if (match) {
                range_int<14, 17> accessor;
                if (!accessor.try_set(guards[i].accessor)) RUT_TRAP("invalid json guard accessor");
                args[6] = LLVMConstInt(i8_ty, (accessor - range_constant<13>()).to_u64(), 0);
            }
            LLVMValueRef valid = LLVMBuildCall2(
                builder, json_ty, json_fn, args, match ? 7 : (equals ? 6 : 4), "json.string");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.string.matches");
        } else if (guards[i].accessor == 17 || guards[i].accessor == 18) {
            const bool equals = guards[i].accessor == 18;
            LLVMTypeRef bool_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef equals_params[5] = {ptr_ty, i64_ty, ptr_ty, i32_ty, i8_ty};
            LLVMTypeRef bool_ty =
                LLVMFunctionType(i8_ty, equals ? equals_params : bool_params, equals ? 5 : 4, 0);
            const char* helper = equals ? "rut_helper_ws_json_bool_equals_at_path"
                                        : "rut_helper_ws_json_bool_at_path";
            LLVMValueRef bool_fn = LLVMGetNamedFunction(mod, helper);
            if (!bool_fn) bool_fn = LLVMAddFunction(mod, helper, bool_ty);
            LLVMValueRef path = LLVMConstStringInContext(
                ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
            LLVMValueRef path_global = LLVMAddGlobal(mod, LLVMTypeOf(path), "json.bool.path");
            LLVMSetInitializer(path_global, path);
            LLVMSetGlobalConstant(path_global, 1);
            LLVMSetLinkage(path_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(path_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef args[5] = {payload,
                                    len,
                                    path_global,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    LLVMConstInt(i8_ty, guards[i].bound, 0)};
            LLVMValueRef valid =
                LLVMBuildCall2(builder, bool_ty, bool_fn, args, equals ? 5 : 4, "json.bool");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.bool.matches");
        } else if (guards[i].accessor == 19 || guards[i].accessor == 20) {
            const bool compare = guards[i].accessor == 20;
            LLVMTypeRef int_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef compare_params[6] = {ptr_ty, i64_ty, ptr_ty, i32_ty, i64_ty, i8_ty};
            LLVMTypeRef int_ty =
                LLVMFunctionType(i8_ty, compare ? compare_params : int_params, compare ? 6 : 4, 0);
            const char* helper = compare ? "rut_helper_ws_json_int_compare_at_path"
                                         : "rut_helper_ws_json_int_at_path";
            LLVMValueRef int_fn = LLVMGetNamedFunction(mod, helper);
            if (!int_fn) int_fn = LLVMAddFunction(mod, helper, int_ty);
            LLVMValueRef path = LLVMConstStringInContext(
                ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
            LLVMValueRef path_global = LLVMAddGlobal(mod, LLVMTypeOf(path), "json.int.path");
            LLVMSetInitializer(path_global, path);
            LLVMSetGlobalConstant(path_global, 1);
            LLVMSetLinkage(path_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(path_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef args[6] = {payload,
                                    len,
                                    path_global,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    LLVMConstInt(i64_ty, unsigned_bits(guards[i].int_bound), 0),
                                    LLVMConstInt(i8_ty, guards[i].cmp, 0)};
            LLVMValueRef valid =
                LLVMBuildCall2(builder, int_ty, int_fn, args, compare ? 6 : 4, "json.int");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.int.matches");
        } else if (guards[i].accessor == 21) {
            LLVMTypeRef kind_params[6] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty, i32_ty};
            LLVMTypeRef kind_ty = LLVMFunctionType(i8_ty, kind_params, 6, 0);
            LLVMValueRef kind_fn =
                LLVMGetNamedFunction(mod, "rut_helper_ws_json_kind_equals_at_path");
            if (!kind_fn)
                kind_fn = LLVMAddFunction(mod, "rut_helper_ws_json_kind_equals_at_path", kind_ty);
            auto bytes_global = [&](const char* bytes, u32 size, const char* name) {
                LLVMValueRef initializer =
                    LLVMConstStringInContext(ctx, bytes ? bytes : "", size, 1);
                LLVMValueRef global = LLVMAddGlobal(mod, LLVMTypeOf(initializer), name);
                LLVMSetInitializer(global, initializer);
                LLVMSetGlobalConstant(global, 1);
                LLVMSetLinkage(global, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(global, LLVMGlobalUnnamedAddr);
                return global;
            };
            LLVMValueRef path =
                bytes_global(guards[i].pattern, guards[i].pattern_len, "json.kind.path");
            LLVMValueRef expected = bytes_global(guards[i].value, guards[i].value_len, "json.kind");
            LLVMValueRef args[6] = {payload,
                                    len,
                                    path,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    expected,
                                    LLVMConstInt(i32_ty, guards[i].value_len, 0)};
            LLVMValueRef valid = LLVMBuildCall2(builder, kind_ty, kind_fn, args, 6, "json.kind");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.kind.matches");
        } else if (guards[i].accessor == 22 || guards[i].accessor == 23) {
            const bool compare = guards[i].accessor == 23;
            LLVMTypeRef count_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef compare_params[6] = {ptr_ty, i64_ty, ptr_ty, i32_ty, i32_ty, i8_ty};
            LLVMTypeRef count_ty = LLVMFunctionType(
                i8_ty, compare ? compare_params : count_params, compare ? 6 : 4, 0);
            const char* helper = compare ? "rut_helper_ws_json_count_compare_at_path"
                                         : "rut_helper_ws_json_count_at_path";
            LLVMValueRef count_fn = LLVMGetNamedFunction(mod, helper);
            if (!count_fn) count_fn = LLVMAddFunction(mod, helper, count_ty);
            LLVMValueRef path = LLVMConstStringInContext(
                ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
            LLVMValueRef path_global = LLVMAddGlobal(mod, LLVMTypeOf(path), "json.count.path");
            LLVMSetInitializer(path_global, path);
            LLVMSetGlobalConstant(path_global, 1);
            LLVMSetLinkage(path_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(path_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef args[6] = {payload,
                                    len,
                                    path_global,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    LLVMConstInt(i32_ty, low32_bits(guards[i].int_bound), 0),
                                    LLVMConstInt(i8_ty, guards[i].cmp, 0)};
            LLVMValueRef valid =
                LLVMBuildCall2(builder, count_ty, count_fn, args, compare ? 6 : 4, "json.count");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, valid, LLVMConstInt(i8_ty, 0, 0), "json.count.matches");
        } else if (guards[i].accessor >= 24 && guards[i].accessor <= 28) {
            const bool kValidOnly = guards[i].accessor == 24;
            LLVMTypeRef params[7] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty, i32_ty, i8_ty};
            LLVMTypeRef valid_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef ty =
                LLVMFunctionType(i8_ty, kValidOnly ? valid_params : params, kValidOnly ? 4 : 7, 0);
            const char* helper = kValidOnly ? "rut_helper_ws_json_number_text_at_path"
                                            : "rut_helper_ws_json_number_text_matches_at_path";
            LLVMValueRef fn = LLVMGetNamedFunction(mod, helper);
            if (!fn) fn = LLVMAddFunction(mod, helper, ty);
            LLVMValueRef path = LLVMConstStringInContext(
                ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
            LLVMValueRef path_global =
                LLVMAddGlobal(mod, LLVMTypeOf(path), "json.number_text.path");
            LLVMSetInitializer(path_global, path);
            LLVMSetGlobalConstant(path_global, 1);
            LLVMSetLinkage(path_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(path_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef args[7] = {payload,
                                    len,
                                    path_global,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    nullptr,
                                    nullptr,
                                    nullptr};
            if (!kValidOnly) {
                LLVMValueRef expected = LLVMConstStringInContext(
                    ctx, guards[i].value ? guards[i].value : "", guards[i].value_len, 1);
                LLVMValueRef expected_global =
                    LLVMAddGlobal(mod, LLVMTypeOf(expected), "json.number_text.expected");
                LLVMSetInitializer(expected_global, expected);
                LLVMSetGlobalConstant(expected_global, 1);
                LLVMSetLinkage(expected_global, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(expected_global, LLVMGlobalUnnamedAddr);
                args[4] = expected_global;
                args[5] = LLVMConstInt(i32_ty, guards[i].value_len, 0);
                range_int<25, 29> accessor;
                if (!accessor.try_set(guards[i].accessor)) RUT_TRAP("invalid json guard accessor");
                args[6] = LLVMConstInt(i8_ty, (accessor - range_constant<25>()).to_u64(), 0);
            }
            LLVMValueRef result =
                LLVMBuildCall2(builder, ty, fn, args, kValidOnly ? 4 : 7, "json.number_text");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, result, LLVMConstInt(i8_ty, 0, 0), "json.number_text.matches");
        } else if (guards[i].accessor >= 29 && guards[i].accessor <= 33) {
            const bool kValidOnly = guards[i].accessor == 29;
            LLVMTypeRef params[7] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty, i32_ty, i8_ty};
            LLVMTypeRef valid_params[4] = {ptr_ty, i64_ty, ptr_ty, i32_ty};
            LLVMTypeRef ty =
                LLVMFunctionType(i8_ty, kValidOnly ? valid_params : params, kValidOnly ? 4 : 7, 0);
            const char* helper = kValidOnly ? "rut_helper_ws_json_stringify_at_path"
                                            : "rut_helper_ws_json_stringify_matches_at_path";
            LLVMValueRef fn = LLVMGetNamedFunction(mod, helper);
            if (!fn) fn = LLVMAddFunction(mod, helper, ty);
            LLVMValueRef path = LLVMConstStringInContext(
                ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
            LLVMValueRef path_global = LLVMAddGlobal(mod, LLVMTypeOf(path), "json.stringify.path");
            LLVMSetInitializer(path_global, path);
            LLVMSetGlobalConstant(path_global, 1);
            LLVMSetLinkage(path_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(path_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef args[7] = {payload,
                                    len,
                                    path_global,
                                    LLVMConstInt(i32_ty, guards[i].pattern_len, 0),
                                    nullptr,
                                    nullptr,
                                    nullptr};
            if (!kValidOnly) {
                LLVMValueRef expected = LLVMConstStringInContext(
                    ctx, guards[i].value ? guards[i].value : "", guards[i].value_len, 1);
                LLVMValueRef expected_global =
                    LLVMAddGlobal(mod, LLVMTypeOf(expected), "json.stringify.expected");
                LLVMSetInitializer(expected_global, expected);
                LLVMSetGlobalConstant(expected_global, 1);
                LLVMSetLinkage(expected_global, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(expected_global, LLVMGlobalUnnamedAddr);
                args[4] = expected_global;
                args[5] = LLVMConstInt(i32_ty, guards[i].value_len, 0);
                range_int<30, 34> accessor;
                if (!accessor.try_set(guards[i].accessor)) RUT_TRAP("invalid json guard accessor");
                args[6] = LLVMConstInt(i8_ty, (accessor - range_constant<30>()).to_u64(), 0);
            }
            LLVMValueRef result =
                LLVMBuildCall2(builder, ty, fn, args, kValidOnly ? 4 : 7, "json.stringify");
            cond = LLVMBuildICmp(
                builder, LLVMIntNE, result, LLVMConstInt(i8_ty, 0, 0), "json.stringify.matches");
        } else if (guards[i].accessor == 3 || guards[i].accessor == 34) {
            const bool kJsonString = guards[i].accessor == 34;
            const char* pattern = kJsonString ? guards[i].value : guards[i].pattern;
            const u32 kPatternLen = kJsonString ? guards[i].value_len : guards[i].pattern_len;
            // Emit the pattern + db globals JIT finalization compiles & back-patches. The `ws<id>`
            // suffix keeps these distinct from the HTTP regex globals already in this module.
            char pat_name[96];
            char db_name[96];
            snprintf(pat_name,
                     sizeof(pat_name),
                     "__rut_regex_pattern_ws%u_%u",
                     id,
                     regex_seq.to<decltype(id)>());
            snprintf(db_name,
                     sizeof(db_name),
                     "__rut_regex_db_ws%u_%u",
                     id,
                     regex_seq.to<decltype(id)>());
            regex_seq++;
            LLVMValueRef str_const =
                LLVMConstStringInContext(ctx, pattern, kPatternLen, /*DontNullTerminate=*/0);
            LLVMValueRef pat_global = LLVMAddGlobal(mod, LLVMTypeOf(str_const), pat_name);
            LLVMSetInitializer(pat_global, str_const);
            LLVMSetGlobalConstant(pat_global, 1);
            LLVMSetLinkage(pat_global, LLVMPrivateLinkage);
            LLVMSetUnnamedAddress(pat_global, LLVMGlobalUnnamedAddr);
            LLVMValueRef db_global = LLVMAddGlobal(mod, ptr_ty, db_name);
            LLVMSetLinkage(db_global, LLVMExternalLinkage);

            LLVMValueRef db = LLVMBuildLoad2(builder, ptr_ty, db_global, "regex.db");
            if (kJsonString) {
                LLVMTypeRef json_params[5] = {ptr_ty, i64_ty, ptr_ty, i32_ty, ptr_ty};
                LLVMTypeRef json_ty = LLVMFunctionType(i8_ty, json_params, 5, 0);
                LLVMValueRef scan_fn =
                    LLVMGetNamedFunction(mod, "rut_helper_ws_json_string_regex_at_path");
                if (!scan_fn)
                    scan_fn =
                        LLVMAddFunction(mod, "rut_helper_ws_json_string_regex_at_path", json_ty);
                LLVMValueRef path_bytes = LLVMConstStringInContext(
                    ctx, guards[i].pattern ? guards[i].pattern : "", guards[i].pattern_len, 1);
                LLVMValueRef path = LLVMAddGlobal(mod, LLVMTypeOf(path_bytes), "json.regex.path");
                LLVMSetInitializer(path, path_bytes);
                LLVMSetGlobalConstant(path, 1);
                LLVMSetLinkage(path, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(path, LLVMGlobalUnnamedAddr);
                LLVMValueRef args[5] = {
                    payload, len, path, LLVMConstInt(i32_ty, guards[i].pattern_len, 0), db};
                LLVMValueRef result =
                    LLVMBuildCall2(builder, json_ty, scan_fn, args, 5, "json.regex");
                LLVMBasicBlockRef scanned = LLVMAppendBasicBlockInContext(ctx, fn, "json.regex.ok");
                LLVMBasicBlockRef error =
                    LLVMAppendBasicBlockInContext(ctx, fn, "json.regex.error");
                LLVMValueRef valid = LLVMBuildICmp(
                    builder, LLVMIntULE, result, LLVMConstInt(i8_ty, 1, 0), "json.regex.valid");
                LLVMBuildCondBr(builder, valid, scanned, error);
                LLVMPositionBuilderAtEnd(builder, error);
                // Decode and regex resource errors close before applying logical negation.
                LLVMBuildRet(builder, LLVMConstInt(i8_ty, 2, 0));  // WsFrameAction::Close
                LLVMPositionBuilderAtEnd(builder, scanned);
                cond = LLVMBuildICmp(
                    builder, LLVMIntEQ, result, LLVMConstInt(i8_ty, 1, 0), "json.regex.matches");
            } else {
                LLVMValueRef rx_fn = LLVMGetNamedFunction(mod, "rut_helper_str_regex_result");
                if (!rx_fn) rx_fn = LLVMAddFunction(mod, "rut_helper_str_regex_result", rx_fn_ty);
                LLVMValueRef rx_args[3] = {payload, len, db};
                LLVMValueRef result = LLVMBuildCall2(builder, rx_fn_ty, rx_fn, rx_args, 3, "rx");
                auto* scanned = LLVMAppendBasicBlockInContext(ctx, fn, "rx.ok");
                auto* failed = LLVMAppendBasicBlockInContext(ctx, fn, "rx.error");
                LLVMValueRef valid = LLVMBuildICmp(
                    builder, LLVMIntULE, result, LLVMConstInt(i8_ty, 1, 0), "rx.valid");
                LLVMBuildCondBr(builder, valid, scanned, failed);
                LLVMPositionBuilderAtEnd(builder, failed);
                LLVMBuildRet(builder,
                             LLVMConstInt(i8_ty, std::to_underlying(WsFrameAction::Close), 0));
                LLVMPositionBuilderAtEnd(builder, scanned);
                cond = LLVMBuildICmp(builder, LLVMIntEQ, result, LLVMConstInt(i8_ty, 1, 0), "rx.m");
            }
        } else if (guards[i].accessor >= 6) {  // TextEqual / TextPrefix / TextSuffix / TextContains
            // Check the full 64-bit length before reading a literal-sized view.
            // Prefix/suffix comparisons never read beyond a short message.
            LLVMBasicBlockRef compare = LLVMAppendBasicBlockInContext(ctx, fn, "text.equal");
            LLVMValueRef length_matches =
                LLVMBuildICmp(builder,
                              guards[i].accessor == 6 ? LLVMIntEQ : LLVMIntUGE,
                              len,
                              LLVMConstInt(i64_ty, guards[i].pattern_len, 0),
                              "text.len");
            LLVMBuildCondBr(builder, length_matches, compare, no);
            LLVMPositionBuilderAtEnd(builder, compare);
            // A short literal mismatch above needs no payload access. Once a
            // view is needed, reject a non-empty null span before forming a
            // suffix pointer or applying logical negation to a helper result.
            const auto empty_payload = LLVMBuildICmp(
                builder, LLVMIntEQ, len, LLVMConstInt(i64_ty, 0, 0), "text.input.empty");
            const auto nonnull_payload = LLVMBuildICmp(
                builder, LLVMIntNE, payload, LLVMConstNull(ptr_ty), "text.input.nonnull");
            const auto valid_payload =
                LLVMBuildOr(builder, empty_payload, nonnull_payload, "text.input.valid");
            auto* valid_text = LLVMAppendBasicBlockInContext(ctx, fn, "text.input.ok");
            auto* invalid_text = LLVMAppendBasicBlockInContext(ctx, fn, "text.input.invalid");
            LLVMBuildCondBr(builder, valid_payload, valid_text, invalid_text);
            LLVMPositionBuilderAtEnd(builder, invalid_text);
            LLVMBuildRet(builder, LLVMConstInt(i8_ty, std::to_underlying(WsFrameAction::Close), 0));
            LLVMPositionBuilderAtEnd(builder, valid_text);
            LLVMValueRef literal = LLVMBuildGlobalStringPtr(builder, "", "text.empty");
            if (guards[i].pattern_len != 0) {
                LLVMValueRef bytes =
                    LLVMConstStringInContext(ctx, guards[i].pattern, guards[i].pattern_len, 1);
                literal = LLVMAddGlobal(mod, LLVMTypeOf(bytes), "text.literal");
                LLVMSetInitializer(literal, bytes);
                LLVMSetGlobalConstant(literal, 1);
                LLVMSetLinkage(literal, LLVMPrivateLinkage);
                LLVMSetUnnamedAddress(literal, LLVMGlobalUnnamedAddr);
            }
            LLVMTypeRef eq_params[4] = {ptr_ty, i64_ty, ptr_ty, i64_ty};
            LLVMTypeRef eq_ty = LLVMFunctionType(i8_ty, eq_params, 4, 0);
            const char* helper =
                guards[i].accessor == 9 ? "rut_helper_str_contains" : "rut_helper_str_eq";
            LLVMValueRef eq_fn = LLVMGetNamedFunction(mod, helper);
            if (!eq_fn) eq_fn = LLVMAddFunction(mod, helper, eq_ty);
            LLVMValueRef size = LLVMConstInt(i64_ty, guards[i].pattern_len, 0);
            LLVMValueRef compared_payload = payload;
            if (guards[i].pattern_len != 0 && guards[i].accessor == 8) {
                // Only form the suffix view after the full-width length check.
                LLVMValueRef offset = LLVMBuildSub(
                    builder, len, LLVMConstInt(i64_ty, guards[i].pattern_len, 0), "suffix.offset");
                compared_payload = LLVMBuildGEP2(builder, i8_ty, payload, &offset, 1, "suffix");
            }
            LLVMValueRef text_size = guards[i].accessor == 9 ? len : size;
            LLVMValueRef args[4] = {compared_payload, text_size, literal, size};
            LLVMValueRef equal = LLVMBuildCall2(builder, eq_ty, eq_fn, args, 4, "text.eq");
            cond =
                LLVMBuildICmp(builder, LLVMIntNE, equal, LLVMConstInt(i8_ty, 0, 0), "text.match");
        } else {
            LLVMIntPredicate pred = LLVMIntEQ;
            switch (guards[i].cmp) {  // WsLenGuard::Cmp ordinals: 0=Lt, 1=Gt, 2=Eq
                case 0:
                    pred = LLVMIntULT;
                    break;
                case 1:
                    pred = LLVMIntUGT;
                    break;
                case 2:
                    pred = LLVMIntEQ;
                    break;
                default:
                    break;
            }
            // Operand + width by accessor: 1=Opcode reads the i8 opcode param,
            // 2=FromClient reads the i8 from_client param, else (0=Len) the i64 len.
            const bool is_i8 = guards[i].accessor == 1 || guards[i].accessor == 2;
            LLVMValueRef operand = guards[i].accessor == 2   ? from_client
                                   : guards[i].accessor == 1 ? opcode
                                                             : len;
            LLVMTypeRef bound_ty = is_i8 ? i8_ty : i64_ty;
            cond = LLVMBuildICmp(
                builder, pred, operand, LLVMConstInt(bound_ty, guards[i].bound, 0), "g");
        }
        LLVMBuildCondBr(builder, cond, yes, no);
    };
    // Conditions retain their postorder operand trees. Root control edges are
    // strictly forward, so nested arms never re-evaluate a parent or form loops.
    LLVMBasicBlockRef blocks[WsLenGuardSpec::kMaxConditions]{};
    LLVMBasicBlockRef default_block = LLVMAppendBasicBlockInContext(ctx, fn, "default");
    for (u32 i = 0; i < guard_count; ++i)
        if (!guards[i].is_operand) blocks[i] = LLVMAppendBasicBlockInContext(ctx, fn, "condition");
    const auto kNext = [&](u32 start) {
        for (u32 i = start; i < guard_count; ++i)
            if (blocks[i]) return blocks[i];
        return default_block;
    };
    const auto kTarget =
        [&](auto target, range_int<0, WsLenGuardSpec::kMaxConditions> source, bool pass) {
            if (target == kWsControlNext && pass)
                return kNext((source + range_constant<1>()).to<unsigned>());
            if (target == kWsControlDefault) return default_block;
            if (ws_control_is_after(target)) return kNext(ws_control_value(target));
            if (target == kWsControlNext || ws_control_is_return(target)) {
                LLVMBasicBlockRef done = LLVMAppendBasicBlockInContext(ctx, fn, "verdict");
                LLVMPositionBuilderAtEnd(builder, done);
                const u64 kAction = target == kWsControlNext ? guards[source.index()].verdict
                                                             : ws_control_value(target);
                LLVMBuildRet(builder, LLVMConstInt(i8_ty, kAction, 0));
                return done;
            }
            return blocks[target];
        };
    LLVMBuildBr(builder, kNext(0));
    for (const auto i : conditions) {
        if (!i.at(blocks)) continue;
        const auto& guard = guards[i.index()];
        const auto yes = kTarget(guard.pass_target, i, true);
        const auto no = kTarget(guard.fail_target, i, false);
        LLVMPositionBuilderAtEnd(builder, i.at(blocks));
        emit_condition(emit_condition, i.to<unsigned>(), yes, no);
    }
    LLVMPositionBuilderAtEnd(builder, default_block);
    LLVMBuildRet(builder, LLVMConstInt(i8_ty, default_verdict, 0));
    LLVMDisposeBuilder(builder);
    return true;
}

CodegenResult codegen_ws_handler(u8 default_verdict,
                                 const WsLenGuardSpec* guards,
                                 u32 guard_count,
                                 u32 id) {
    LLVMContextRef ctx = LLVMContextCreate();
    LLVMModuleRef mod = LLVMModuleCreateWithNameInContext("rut_ws_handler", ctx);
    if (!emit_ws_handler(mod, ctx, default_verdict, guards, guard_count, id)) {
        LLVMDisposeModule(mod);
        LLVMContextDispose(ctx);
        return {nullptr, nullptr, false};
    }
    return {mod, ctx, true};
}

}  // namespace rut::jit
