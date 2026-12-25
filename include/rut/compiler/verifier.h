#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/http_query.h"
#include "rut/common/range_int.h"
#include "rut/common/request_policy.h"
#include "rut/common/wait_limits.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/concurrency_verifier.h"
#include "rut/compiler/http_call_profile.h"
#include "rut/compiler/password_profile.h"
#include "rut/compiler/rir.h"
#include "rut/compiler/rir_printer.h"
#include "rut/jit/handler_abi.h"
#include "rut/jit/yield_contract.h"
#include "rut/runtime/consistent_hash.h"
#include "rut/runtime/route_method.h"
#include <utility>

namespace rut {
namespace rir {

enum class VerifyIssueCode : u8 {
    None,
    MissingFunction,
    MissingBlocks,
    MissingEntry,
    BlockIdMismatch,
    MissingInstructions,
    MissingTerminator,
    TerminatorBeforeEnd,
    InvalidBranchTarget,
    InvalidJumpTarget,
    InvalidRedirectPolicyId,
    InvalidUnmatchedPolicyId,
    InvalidExactStrictLocalResponseBinding,
    InvalidStateZeroEntry,
    InvalidResumeBlock,
    MissingYieldResumeMapping,
    MissingYieldMetadata,
    UnsupportedYieldTerminator,
    InvalidYieldKind,
    InvalidYieldNextState,
    DuplicateYieldNextState,
    MissingYieldNextState,
    YieldMetadataMismatch,
    InvalidYieldRuntimeProtocol,
    InvalidHandlerAutomaton,
    InvalidRuntimeStateModel,
    NonYieldingControlCycle,
    HandlerLivelock,
    HandlerDeadlock,
    ConcurrentProtocolFailure,
    ConcurrentVerificationLimit,
    YieldCountMismatch,
    TooManyYieldStates,
    TooManyBlocks,
    UnreachableBlock,
    InvalidForwardPreflight,
    InvalidHttpCachePolicy,
    InvalidPreRoutePolicyId,
    InvalidJwtClaimsLifetime,
    InvalidPasswordPrefix,
    InvalidHttpCallProfile,
    InvalidStrLength,
    InvalidStringOperation,
    InvalidWsMessageField,
    InvalidWsOutput,
    InvalidPhi,
    InvalidBytesSubscript,
    InvalidIntegerParse,
    InvalidIntegerOperation,
    InvalidCacheNotification,
    InvalidLruOperation,
};

struct VerifyIssue {
    VerifyIssueCode code = VerifyIssueCode::None;
    u32 function_index = 0;
    u32 block_index = 0;
    u32 inst_index = 0;
    u32 target_index = 0;
    u32 detail_index = 0;
    static constexpr u32 kMaxTrace = 32;
    u32 trace[kMaxTrace]{};
    u8 trace_actors[kMaxTrace]{};
    u8 trace_count = 0;
    u8 cycle_start = 255;
    bool trace_truncated = false;
    bool trace_is_protocol = false;
    bool trace_has_actors = false;
};

struct VerifySummary {
    u32 function_count = 0;
    u32 block_count = 0;
    u32 reachable_block_count = 0;
    u32 terminal_block_count = 0;
    u32 yield_count = 0;
    u32 branch_edge_count = 0;
};

// Shared boundary validation for Bytes lookup and bounded String operations. Codegen also
// checks direct RIR clients before indexing operands or allocating LLVM arrays.
inline bool valid_bytes_read(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::JsonOp) return true;
    const auto spec = json::bytes_read_spec(static_cast<json::Op>(inst.imm.i32_val));
    if (!spec.width) return true;
    const auto kType = [&](ValueId id) -> const Type* {
        return id != kNoValue && id.id < fn.value_count && fn.values ? fn.values[id.id].type
                                                                     : nullptr;
    };
    const auto kExact = [&](ValueId id, TypeKind kind) {
        const Type* type = kType(id);
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    const Type* result = kType(inst.result);
    return inst.operand_count == 2 && !inst.extra_operands &&
           kExact(inst.operands[0], TypeKind::Str) && kExact(inst.operands[1], TypeKind::I32) &&
           result && result->kind == TypeKind::Optional && !result->struct_def && result->inner &&
           result->inner->kind == (spec.wide ? TypeKind::I64 : TypeKind::I32) &&
           !result->inner->inner && !result->inner->struct_def;
}

inline bool valid_bytes_field(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::JsonOp) return true;
    const auto kOp = static_cast<json::Op>(inst.imm.i32_val);
    if (kOp != json::Op::BytesSlice && kOp != json::Op::BytesFind && kOp != json::Op::BytesConcat)
        return true;
    if (inst.operand_count != 3 || inst.extra_operands) return false;
    const auto kExact = [&](ValueId id, TypeKind kind) {
        if (id == kNoValue || id.id >= fn.value_count || !fn.values) return false;
        const Type* type = fn.values[id.id].type;
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    if (!kExact(inst.operands[0], TypeKind::Str) ||
        !kExact(inst.operands[1], kOp == json::Op::BytesSlice ? TypeKind::I32 : TypeKind::Str) ||
        !kExact(inst.operands[2], TypeKind::I32) || inst.result == kNoValue ||
        inst.result.id >= fn.value_count || !fn.values)
        return false;
    const Type* result = fn.values[inst.result.id].type;
    return result && result->kind == TypeKind::Optional && !result->struct_def && result->inner &&
           result->inner->kind == (kOp == json::Op::BytesFind ? TypeKind::I32 : TypeKind::Str) &&
           !result->inner->inner && !result->inner->struct_def;
}

inline bool valid_bytes_construction(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::JsonOp) return true;
    const auto kOp = static_cast<json::Op>(inst.imm.i32_val);
    if (kOp != json::Op::FormatInt && kOp != json::Op::BytesFromString) return true;
    if (inst.operand_count != 1 || inst.extra_operands || !fn.values ||
        inst.operands[0] == kNoValue || inst.operands[0].id >= fn.value_count ||
        inst.result == kNoValue || inst.result.id >= fn.value_count)
        return false;
    const Type* input = fn.values[inst.operands[0].id].type;
    const Type* result = fn.values[inst.result.id].type;
    if (!input || input->inner || input->struct_def || !result || result->struct_def) return false;
    if (kOp == json::Op::BytesFromString)
        return input->kind == TypeKind::Str && result->kind == TypeKind::Str && !result->inner;
    return (input->kind == TypeKind::I32 || input->kind == TypeKind::I64 ||
            input->kind == TypeKind::Int) &&
           result->kind == TypeKind::Optional && result->inner &&
           result->inner->kind == TypeKind::Str && !result->inner->inner &&
           !result->inner->struct_def;
}

[[nodiscard]] inline bool valid_type_shape(const Type* type, i64 depth = 0) {
    range_int<0, 65> checked_depth{};
    if (!type || !checked_depth.try_set(depth) || checked_depth.value() > 64 ||
        type->kind > TypeKind::Array)
        return false;
    const i64 next_depth = (checked_depth + range_constant<1>()).value();
    if (type->kind == TypeKind::Optional || type->kind == TypeKind::Array) {
        if (type->has_int_range || type->struct_def != nullptr) return false;
        return valid_type_shape(type->inner, next_depth);
    }
    if (type->kind == TypeKind::Struct) {
        if (type->has_int_range || type->inner != nullptr || !type->struct_def) return false;
        const i64 field_count = range_int{type->struct_def->field_count}.value();
        for (i64 i = 0; i < field_count; ++i) {
            if (!valid_type_shape(type->struct_def->fields()[i].type, next_depth)) return false;
        }
        return true;
    }
    if (integer_bits(type->kind)) {
        return type->inner == nullptr && type->struct_def == nullptr &&
               valid_int_range_for_type(type);
    }
    return !type->has_int_range;
}

[[nodiscard]] inline bool valid_integer_operation(const Function& fn, const Instruction& inst) {
    if (inst.op == Opcode::ArithmeticOverflow) {
        if (inst.extra_operands || inst.operand_count != 1 || inst.result == kNoValue ||
            inst.result.id >= fn.value_count || !fn.values || inst.checked_arithmetic_result ||
            inst.wrapping_arithmetic || inst.proven_safe_arithmetic ||
            inst.skip_lower_bound_check || inst.skip_upper_bound_check || inst.compute_in_i64)
            return false;
        const auto* result = fn.values[inst.result.id].type;
        const auto operand = inst.operands[0];
        if (operand == kNoValue || operand.id >= fn.value_count) return false;
        const auto* input = fn.values[operand.id].type;
        return result && result->kind == TypeKind::Bool && !result->inner && !result->struct_def &&
               !result->has_int_range && valid_int_range_for_type(input);
    }
    const bool arithmetic = inst.op >= Opcode::Add && inst.op <= Opcode::MinInt;
    const bool bitwise = inst.op >= Opcode::BitAnd && inst.op <= Opcode::BitShr;
    const bool constant = inst.op == Opcode::ConstInteger;
    const bool cast = inst.op == Opcode::IntegerCast;
    const bool try_cast = inst.op == Opcode::TryIntegerCast;
    if ((inst.checked_arithmetic_result || inst.wrapping_arithmetic || inst.compute_in_i64) &&
        !arithmetic)
        return false;
    if (inst.proven_safe_arithmetic && !arithmetic && !cast) return false;
    if ((inst.skip_lower_bound_check || inst.skip_upper_bound_check) && !try_cast) return false;
    if (inst.wrapping_arithmetic &&
        (inst.checked_arithmetic_result || inst.proven_safe_arithmetic || inst.compute_in_i64 ||
         (inst.op != Opcode::Add && inst.op != Opcode::Sub && inst.op != Opcode::Mul)))
        return false;
    if ((inst.checked_arithmetic_result || (inst.proven_safe_arithmetic && arithmetic) ||
         inst.compute_in_i64) &&
        inst.op != Opcode::Add && inst.op != Opcode::Sub && inst.op != Opcode::Mul &&
        inst.op != Opcode::Div && inst.op != Opcode::Mod)
        return false;
    if (inst.compute_in_i64 && (inst.checked_arithmetic_result || !inst.proven_safe_arithmetic))
        return false;
    if (!constant && !cast && !try_cast && !arithmetic && !bitwise) return true;
    if (inst.extra_operands || inst.operand_count != (constant ? 0u : (cast || try_cast) ? 1u : 2u))
        return false;
    if (inst.result == kNoValue || inst.result.id >= fn.value_count || !fn.values) return false;
    const Type* result_type = fn.values[inst.result.id].type;
    if (try_cast) {
        if (inst.operands[0] == kNoValue || inst.operands[0].id >= fn.value_count) return false;
        const Type* src_type = fn.values[inst.operands[0].id].type;
        if (!result_type || result_type->kind != TypeKind::Optional || result_type->has_int_range ||
            result_type->struct_def != nullptr)
            return false;
        return valid_int_range_for_type(result_type->inner) && valid_int_range_for_type(src_type);
    }
    if (!valid_int_range_for_type(result_type)) return false;
    if (inst.compute_in_i64 && result_type->kind != TypeKind::Int) return false;
    if (constant) return range_contains(resolved_int_range(result_type), inst.imm.wide_val.value());
    if (inst.operands[0] == kNoValue || inst.operands[0].id >= fn.value_count) return false;
    const Type* op0_type = fn.values[inst.operands[0].id].type;
    if (!valid_int_range_for_type(op0_type)) return false;
    if (cast) return true;
    if (inst.operands[1] == kNoValue || inst.operands[1].id >= fn.value_count) return false;
    const Type* op1_type = fn.values[inst.operands[1].id].type;
    if (!valid_int_range_for_type(op1_type)) return false;
    const IntRange target_range = resolved_int_range(result_type);
    if (!ranges_equal(resolved_int_range(op0_type), target_range) ||
        !ranges_equal(resolved_int_range(op1_type), target_range))
        return false;
    if (inst.wrapping_arithmetic && !supports_wrapping(target_range)) return false;
    if (bitwise && !supports_bitwise(target_range)) return false;
    return true;
}

inline bool valid_integer_parse(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::JsonOp) return true;
    const auto op = static_cast<json::Op>(inst.imm.i32_val);
    if (op != json::Op::ParseInt && op != json::Op::ParseInt64) return true;
    if (inst.operand_count != 1 || inst.extra_operands) return false;
    const auto type_of = [&](ValueId id) -> const Type* {
        return id != kNoValue && id.id < fn.value_count && fn.values ? fn.values[id.id].type
                                                                     : nullptr;
    };
    const Type* input = type_of(inst.operands[0]);
    const Type* result = type_of(inst.result);
    return input && input->kind == TypeKind::Str && !input->inner && !input->struct_def && result &&
           result->kind == TypeKind::Optional && !result->struct_def && result->inner &&
           result->inner->kind == (op == json::Op::ParseInt64 ? TypeKind::I64 : TypeKind::I32) &&
           !result->inner->inner && !result->inner->struct_def;
}

[[nodiscard]] inline bool valid_lru_instruction(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::LruGet && inst.op != Opcode::LruSet && inst.op != Opcode::LruRemove)
        return true;
    const auto exact = [&](ValueId id, TypeKind kind) {
        if (id == kNoValue || id.id >= fn.value_count || !fn.values) return false;
        const Type* type = fn.values[id.id].type;
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    const bool get = inst.op == Opcode::LruGet;
    const bool set = inst.op == Opcode::LruSet;
    const Type* result = inst.result != kNoValue && inst.result.id < fn.value_count && fn.values
                             ? fn.values[inst.result.id].type
                             : nullptr;
    const bool valid_result = get ? result && result->kind == TypeKind::Optional && result->inner &&
                                        result->inner->kind == TypeKind::Str &&
                                        !result->inner->inner && !result->inner->struct_def &&
                                        !result->struct_def
                                  : exact(inst.result, TypeKind::Bool);
    return !fn.is_timer && fn.yield_count == 0 && !inst.extra_operands &&
           inst.operand_count == (set ? 2u : 1u) && valid_result &&
           exact(inst.operands[0], TypeKind::Str) &&
           (!set || exact(inst.operands[1], TypeKind::Str)) && inst.imm.i32_val >= 0;
}

inline bool valid_string_instruction(const Function& fn, const Instruction& inst) {
    if (inst.op == Opcode::StrTransform || inst.op == Opcode::StrRegexReplace) {
        const bool regex = inst.op == Opcode::StrRegexReplace;
        if (inst.operand_count != (regex ? 2u : 3u) || inst.extra_operands || !fn.values ||
            inst.result == kNoValue || inst.result.id >= fn.value_count)
            return false;
        for (u32 i = 0; i < inst.operand_count; ++i) {
            const auto id = inst.operands[i];
            if (id == kNoValue || id.id >= fn.value_count) return false;
            const Type* t = fn.values[id.id].type;
            if (!t || t->kind != TypeKind::Str || t->inner || t->struct_def) return false;
        }
        const Type* t = fn.values[inst.result.id].type;
        return t && t->kind == TypeKind::Optional && !t->struct_def && t->inner &&
               t->inner->kind == TypeKind::Str && !t->inner->inner && !t->inner->struct_def &&
               (regex ? inst.imm.str_val.ptr && inst.imm.str_val.len.value() > 0 &&
                            inst.imm.str_val.len.value() <= 1024
                      : inst.imm.i32_val >= 0 && inst.imm.i32_val <= 2);
    }
    if (inst.op == Opcode::StrRegexCapture) {
        if (inst.operand_count != 2 || inst.extra_operands || !fn.values || !fn.blocks ||
            !inst.imm.str_val.ptr || inst.imm.str_val.len.value() == 0 ||
            inst.imm.str_val.len.value() > 1024 || inst.result == kNoValue ||
            inst.result.id >= fn.value_count)
            return false;
        const auto exact = [&](ValueId id, TypeKind kind) {
            if (id == kNoValue || id.id >= fn.value_count) return false;
            const Type* type = fn.values[id.id].type;
            return type && type->kind == kind && !type->inner && !type->struct_def;
        };
        const Type* result = fn.values[inst.result.id].type;
        if (!exact(inst.operands[0], TypeKind::Str) || !exact(inst.operands[1], TypeKind::I32) ||
            !result || result->kind != TypeKind::Optional || result->struct_def || !result->inner ||
            result->inner->kind != TypeKind::Str || result->inner->inner ||
            result->inner->struct_def)
            return false;
        const Value& value = fn.values[inst.operands[1].id];
        if (value.def_block.id >= fn.block_count) return false;
        const Block& block = fn.blocks[value.def_block.id];
        if (!block.insts || value.def_inst >= block.inst_count) return false;
        const Instruction& group = block.insts[value.def_inst];
        return group.op == Opcode::ConstI32 && group.result == inst.operands[1] &&
               group.imm.i32_val >= 0 && group.imm.i32_val <= 8;
    }
    if (inst.op == Opcode::ReqRoutingString || inst.op == Opcode::ReqConnectionScalar) {
        if (inst.operand_count != 0 || inst.extra_operands || inst.imm.i32_val < 0 ||
            inst.imm.i32_val > 2 || inst.result == kNoValue || !fn.values ||
            inst.result.id >= fn.value_count)
            return false;
        const Type* type = fn.values[inst.result.id].type;
        if (!type || type->struct_def) return false;
        if (inst.op == Opcode::ReqConnectionScalar)
            return !type->inner &&
                   type->kind == (inst.imm.i32_val == 2 ? TypeKind::Bool : TypeKind::I32);
        return type->kind == TypeKind::Optional && type->inner &&
               type->inner->kind == TypeKind::Str && !type->inner->inner &&
               !type->inner->struct_def;
    }
    if (inst.op != Opcode::IpParse && inst.op != Opcode::IpInCidr &&
        inst.op != Opcode::RandomBytes && inst.op != Opcode::TimeNowUnix &&
        inst.op != Opcode::StrPredicate && inst.op != Opcode::StrInterpolate &&
        inst.op != Opcode::StrTrimPrefix && inst.op != Opcode::StrTrimSuffix &&
        inst.op != Opcode::StrTrimAscii && inst.op != Opcode::ReqSetPath &&
        inst.op != Opcode::ReqSetBody && inst.op != Opcode::ReqSetHash)
        return true;
    if (inst.operand_count <= kMaxInlineOperands && inst.extra_operands) return false;
    const auto kExact = [&](ValueId id, TypeKind kind) {
        if (id == kNoValue || id.id >= fn.value_count || !fn.values) return false;
        const Type* type = fn.values[id.id].type;
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    if (inst.op == Opcode::IpParse) {
        if (inst.operand_count != 1 || !kExact(inst.operand(0), TypeKind::Str) ||
            inst.result == kNoValue || inst.result.id >= fn.value_count || !fn.values)
            return false;
        const Type* result = fn.values[inst.result.id].type;
        return result && result->kind == TypeKind::Optional && !result->struct_def &&
               result->inner && result->inner->kind == TypeKind::IP && !result->inner->inner &&
               !result->inner->struct_def;
    }
    if (inst.op == Opcode::TimeNowUnix) {
        if (inst.operand_count != 0 || inst.result == kNoValue ||
            inst.result.id >= fn.value_count || !fn.values)
            return false;
        const Type* result = fn.values[inst.result.id].type;
        return result && result->kind == TypeKind::Optional && !result->struct_def &&
               result->inner && result->inner->kind == TypeKind::I64 && !result->inner->inner &&
               !result->inner->struct_def;
    }
    if (inst.op == Opcode::IpInCidr) {
        if (!kExact(inst.result, TypeKind::Bool)) return false;
        if (inst.operand_count == 2)
            return kExact(inst.operand(0), TypeKind::IP) && kExact(inst.operand(1), TypeKind::Str);
        return inst.operand_count == 1 && kExact(inst.operand(0), TypeKind::IP) &&
               inst.imm.str_val.ptr != nullptr;
    }
    if (inst.op == Opcode::RandomBytes) {
        if (inst.operand_count != 1 || !kExact(inst.operand(0), TypeKind::I32) ||
            inst.result == kNoValue || inst.result.id >= fn.value_count || !fn.values)
            return false;
        const Type* result = fn.values[inst.result.id].type;
        return result && result->kind == TypeKind::Optional && !result->struct_def &&
               result->inner && result->inner->kind == TypeKind::Str && !result->inner->inner &&
               !result->inner->struct_def;
    }
    if (inst.op == Opcode::ReqSetHash) {
        if (inst.result != kNoValue || inst.operand_count != 2 ||
            (!kExact(inst.operand(0), TypeKind::Str) && !kExact(inst.operand(0), TypeKind::IP)) ||
            !kExact(inst.operand(1), TypeKind::Str))
            return false;
        const auto& v = fn.values[inst.operand(1).id];
        if (v.def_block.id >= fn.block_count || !fn.blocks) return false;
        const auto& block = fn.blocks[v.def_block.id];
        if (!block.insts || v.def_inst >= block.inst_count) return false;
        const auto& seed = block.insts[v.def_inst];
        u8 decoded[16];
        return seed.op == Opcode::ConstStr && seed.result == inst.operand(1) &&
               consistent_hash_seed(seed.imm.str_val, decoded);
    }
    if (inst.op == Opcode::ReqSetPath || inst.op == Opcode::ReqSetBody) {
        if (inst.result != kNoValue || inst.operand_count != 1 ||
            !kExact(inst.operand(0), TypeKind::Str) ||
            (inst.imm.i32_val != 0 && inst.imm.i32_val != 1))
            return false;
        if (inst.imm.i32_val == 1) return true;
        const auto& value = fn.values[inst.operand(0).id];
        if (value.def_block.id >= fn.block_count || !fn.blocks) return false;
        const auto& block = fn.blocks[value.def_block.id];
        return block.insts && value.def_inst < block.inst_count &&
               block.insts[value.def_inst].op == Opcode::ConstStr &&
               block.insts[value.def_inst].result == inst.operand(0);
    }
    if (inst.op == Opcode::StrTrimAscii) {
        return inst.operand_count == 1 && kExact(inst.result, TypeKind::Str) &&
               kExact(inst.operand(0), TypeKind::Str);
    }
    if (inst.op == Opcode::StrTrimPrefix || inst.op == Opcode::StrTrimSuffix) {
        return inst.operand_count == 2 && kExact(inst.result, TypeKind::Str) &&
               kExact(inst.operand(0), TypeKind::Str) && kExact(inst.operand(1), TypeKind::Str);
    }
    if (inst.op == Opcode::StrPredicate) {
        return inst.operand_count == 2 && inst.imm.i32_val >= 0 && inst.imm.i32_val <= 3 &&
               kExact(inst.result, TypeKind::Bool) && kExact(inst.operand(0), TypeKind::Str) &&
               kExact(inst.operand(1), TypeKind::Str);
    }
    if (inst.operand_count == 0 || inst.operand_count > 64 ||
        (inst.operand_count > kMaxInlineOperands && !inst.extra_operands) ||
        !kExact(inst.result, TypeKind::Str))
        return false;
    for (u32 i = 0; i < inst.operand_count; ++i)
        if (!kExact(inst.operand(i), TypeKind::Str)) return false;
    return true;
}

// An optional finite contract for known peers. Bindings refer to this
// function's actual RIR yield blocks; handlers are generated, not hand-copied
// into the peer model. Unknown network peers have no inferred behavior.
struct VerifyPeerArm {
    // Exactly one bit from the actual yield's wait_arm_mask.
    u8 arm_mask = 0;
    u64 completion_set = 0;
    u64 completion_clear = 0;
};

struct VerifyPeerBinding {
    u32 block_index = 0;
    u64 submit_set = 0;
    u64 completion_set = 0;
    u64 completion_clear = 0;
    // Explicit alternatives for an OR wait. Legacy fields above describe a
    // single arm only; explicit arms must cover the exact encoded mask.
    u8 arm_count = 0;
    VerifyPeerArm arms[2]{};
    // Assertions expose invalid ownership/acknowledgement dependencies as
    // safety errors rather than hiding them behind a disabled submission.
    u64 submit_require_set = 0;
    u64 submit_require_clear = 0;
};

struct VerifyPeerEnvironment {
    u32 function_index = 0;
    const verify::Model* model = nullptr;
    const VerifyPeerBinding* bindings = nullptr;
    u32 binding_count = 0;
    // A supplied contract is complete by default. Partial contracts must opt
    // into external-completion assumptions explicitly.
    bool require_all_yields_bound = true;
};

struct VerifyOptions {
    // Rut route automata should not carry dead blocks: dead IR makes later
    // verifier traces ambiguous and can hide stale lowering paths.
    bool require_all_blocks_reachable = true;
    verify::Limits concurrency_limits{};
    const VerifyPeerEnvironment* environment = nullptr;
    // Internal RIR tests may inspect the not-yet-lowered HTTP race sentinel.
    // Production compiler/JIT verification remains fail-closed by default.
    bool allow_unlowered_http_race = true;
};

struct VerifyResult {
    bool ok = true;
    VerifyIssue issue{};
    VerifySummary summary{};
};

inline VerifyResult verify_fail(VerifySummary summary,
                                VerifyIssueCode code,
                                u32 function_index,
                                u32 block_index = 0,
                                u32 inst_index = 0,
                                u32 target_index = 0,
                                u32 detail_index = 0) {
    VerifyResult result{};
    result.ok = false;
    result.summary = summary;
    result.issue.code = code;
    result.issue.function_index = function_index;
    result.issue.block_index = block_index;
    result.issue.inst_index = inst_index;
    result.issue.target_index = target_index;
    result.issue.detail_index = detail_index;
    return result;
}

inline bool verify_valid_yield_kind(u8 kind) {
    return jit::yield_contract(static_cast<jit::YieldKind>(kind), 0).primary != jit::YieldArm::None;
}

enum class VerifyYieldRuntimeClass : u8 {
    Timer,
    Event,
    Unsupported,
};

using VerifyRuntimePendingOp = jit::YieldArm;

enum class VerifyRuntimeCallbackSlot : u8 {
    None,
    HandlerTimer,
    DownstreamRecv,
    DownstreamSend,
    UpstreamRecv,
    UpstreamSend,
};

enum class VerifyRuntimeProtocolReason : u8 {
    Ok,
    UnsupportedEventYield,
    MissingUpstreamTarget,
};

enum class VerifyRuntimeTransitionKind : u8 {
    Submit,
    Complete,
    FailClosed,
};

struct VerifyRuntimeProtocolCheck {
    bool ok = false;
    VerifyRuntimeProtocolReason reason = VerifyRuntimeProtocolReason::Ok;
    VerifyRuntimePendingOp pending_op = VerifyRuntimePendingOp::None;
    VerifyRuntimeCallbackSlot callback_slot = VerifyRuntimeCallbackSlot::None;
    VerifyRuntimePendingOp secondary_pending_op = VerifyRuntimePendingOp::None;
    VerifyRuntimeCallbackSlot secondary_callback_slot = VerifyRuntimeCallbackSlot::None;
    bool submit_transition = false;
    bool completion_transition = false;
    bool fail_closed_transition = false;
    u8 submit_transition_count = 0;
    u8 completion_transition_count = 0;
    u8 fail_closed_transition_count = 0;
};

#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
constexpr VerifyRuntimeCallbackSlot verify_callback_for_arm(jit::YieldArm op) {
    using enum VerifyRuntimeCallbackSlot;
    switch (op) {
        case jit::YieldArm::None:
            return None;
        case jit::YieldArm::Timer:
            return HandlerTimer;
        case jit::YieldArm::DownstreamRecv:
            return DownstreamRecv;
        case jit::YieldArm::DownstreamSend:
            return DownstreamSend;
        case jit::YieldArm::UpstreamRecv:
            return UpstreamRecv;
        case jit::YieldArm::UpstreamConnect:
        case jit::YieldArm::UpstreamSend:
            return UpstreamSend;
    }
    return None;
}
#pragma GCC diagnostic pop

struct VerifyRuntimeProtocolModel {
    static constexpr VerifyRuntimeProtocolCheck check_yield(u8 kind, u32 payload) {
        VerifyRuntimeProtocolCheck check{};
        const auto contract = jit::yield_contract(static_cast<jit::YieldKind>(kind), payload);
        check.pending_op = contract.primary;
        check.callback_slot = verify_callback_for_arm(contract.primary);
        if (contract.primary == jit::YieldArm::None) {
            check.reason = VerifyRuntimeProtocolReason::UnsupportedEventYield;
            return check;
        }
        if (contract.requires_target() && payload == 0) {
            check.reason = VerifyRuntimeProtocolReason::MissingUpstreamTarget;
            return check;
        }
        check.ok = true;
        check.secondary_pending_op = contract.secondary;
        check.secondary_callback_slot = verify_callback_for_arm(contract.secondary);
        check.submit_transition = check.completion_transition = check.fail_closed_transition = true;
        const u8 arms = contract.secondary == jit::YieldArm::None ? 1 : 2;
        check.submit_transition_count = check.completion_transition_count =
            check.fail_closed_transition_count = arms;
        return check;
    }
};

constexpr u8 verify_yield_default_arm_mask(u8 kind, u32 payload) {
    switch (static_cast<jit::YieldKind>(kind)) {
        case jit::YieldKind::Timer:
            return 1u << 0u;
        case jit::YieldKind::Any:
            return payload != 0 ? range_constant<(1u << 1u) | (1u << 0u)>().to<u8>()
                                : range_constant<1u << 1u>().to<u8>();
        case jit::YieldKind::Recv:
            return 1u << 1u;
        case jit::YieldKind::Send:
            return 1u << 2u;
        case jit::YieldKind::UpstreamConnect:
            return 1u << 3u;
        case jit::YieldKind::UpstreamRecv:
            return 1u << 4u;
        case jit::YieldKind::UpstreamSend:
            return 1u << 5u;
        case jit::YieldKind::HttpGet:
        case jit::YieldKind::HttpPost:
        case jit::YieldKind::Forward:
            return 0;
    }
    return 0;
}

constexpr u8 verify_runtime_pending_op_arm_mask(VerifyRuntimePendingOp op) {
    switch (op) {
        case VerifyRuntimePendingOp::None:
            return 0;
        case VerifyRuntimePendingOp::Timer:
            return 1u << 0u;
        case VerifyRuntimePendingOp::DownstreamRecv:
            return 1u << 1u;
        case VerifyRuntimePendingOp::DownstreamSend:
            return 1u << 2u;
        case VerifyRuntimePendingOp::UpstreamConnect:
            return 1u << 3u;
        case VerifyRuntimePendingOp::UpstreamRecv:
            return 1u << 4u;
        case VerifyRuntimePendingOp::UpstreamSend:
            return 1u << 5u;
    }
    return 0;
}

inline u8 verify_runtime_callback_slot_mask(VerifyRuntimeCallbackSlot slot) {
    switch (slot) {
        case VerifyRuntimeCallbackSlot::None:
            return 0;
        case VerifyRuntimeCallbackSlot::HandlerTimer:
            return 1u << 0u;
        case VerifyRuntimeCallbackSlot::DownstreamRecv:
            return 1u << 1u;
        case VerifyRuntimeCallbackSlot::DownstreamSend:
            return 1u << 2u;
        case VerifyRuntimeCallbackSlot::UpstreamRecv:
            return 1u << 3u;
        case VerifyRuntimeCallbackSlot::UpstreamSend:
            return 1u << 4u;
    }
    return 0;
}

enum class VerifyHandlerNodeKind : u8 {
    Terminal,
    Branch,
    Jump,
    Yield,
};

struct VerifyHandlerAutomatonNode {
    VerifyHandlerNodeKind kind = VerifyHandlerNodeKind::Terminal;
    u32 block_index = 0;
    u32 inst_index = 0;
    u32 target_count = 0;
    u32 targets[2]{};
    u8 yield_kind = 0;
    u32 yield_payload = 0;
    u8 wait_arm_mask = 0;
    u16 next_state = 0;
    bool is_bounded_loop_header = false;
    i64 bounded_loop_latch = 0xffffffffu;
    i64 bounded_loop_exit = 0xffffffffu;
    VerifyRuntimeProtocolCheck runtime{};
};

struct VerifyHandlerAutomaton {
    static constexpr i64 kMaxNodes = Function::kMaxVerifiedBlocks;
    VerifyHandlerAutomatonNode nodes[kMaxNodes]{};
    u32 node_count = 0;
    u32 edge_count = 0;
    u32 terminal_count = 0;
    u32 yield_count = 0;
    u32 runtime_submit_count = 0;
    u32 runtime_completion_count = 0;
    u32 runtime_fail_closed_count = 0;
};

// Owns generated handler/peer actions. Peer invariants remain borrowed and
// must outlive this composition, just as the input peer contract must.
struct VerifyHandlerProtocolModel {
    MmapArena arena{};
    verify::Model model{};
    VerifyHandlerProtocolModel() = default;
    ~VerifyHandlerProtocolModel() { arena.destroy(); }
    VerifyHandlerProtocolModel(const VerifyHandlerProtocolModel&) = delete;
    VerifyHandlerProtocolModel& operator=(const VerifyHandlerProtocolModel&) = delete;
};

// The compiler and offline model exporters use the same composition builder.
// Building is not verification: callers must check the result, then check(model).
VerifyResult build_handler_protocol_model(const VerifyHandlerAutomaton& automaton,
                                          u32 root,
                                          const VerifyPeerEnvironment* environment,
                                          VerifyHandlerProtocolModel& out,
                                          u32 function_index = 0,
                                          VerifySummary summary = {});

VerifyResult verify_handler_concurrency(const VerifyHandlerAutomaton& automaton,
                                        u32 root,
                                        u32 function_index,
                                        VerifySummary summary,
                                        verify::Limits limits,
                                        const VerifyPeerEnvironment* environment);

enum class VerifyHandlerCheckIssueCode : u8 {
    None,
    MissingAutomaton,
    InvalidTarget,
    DeadEnd,
    NonYieldingCycle,
    MissingRuntimeTransition,
    CallbackSlotMismatch,
    WaitArmMaskMismatch,
};

struct VerifyHandlerCheckIssue {
    VerifyHandlerCheckIssueCode code = VerifyHandlerCheckIssueCode::None;
    u32 node_index = 0;
    u32 target_index = 0;
};

struct VerifyHandlerCheckResult {
    bool ok = true;
    VerifyHandlerCheckIssue issue{};
    u32 runtime_state_count = 0;
    u32 runtime_transition_count = 0;
};

inline VerifyYieldRuntimeClass verify_yield_runtime_class(u8 kind) {
    const auto arm = jit::yield_contract(static_cast<jit::YieldKind>(kind), 0).primary;
    if (arm == jit::YieldArm::None) return VerifyYieldRuntimeClass::Unsupported;
    return arm == jit::YieldArm::Timer ? VerifyYieldRuntimeClass::Timer
                                       : VerifyYieldRuntimeClass::Event;
}

inline bool verify_valid_yield_runtime_protocol(u8 kind, u32 payload) {
    return VerifyRuntimeProtocolModel::check_yield(kind, payload).ok;
}

inline const char* verify_yield_kind_name(u8 kind) {
    switch (static_cast<jit::YieldKind>(kind)) {
        case jit::YieldKind::HttpGet:
            return "HttpGet";
        case jit::YieldKind::HttpPost:
            return "HttpPost";
        case jit::YieldKind::Forward:
            return "Forward";
        case jit::YieldKind::Timer:
            return "Timer";
        case jit::YieldKind::Any:
            return "Any";
        case jit::YieldKind::Recv:
            return "Recv";
        case jit::YieldKind::Send:
            return "Send";
        case jit::YieldKind::UpstreamConnect:
            return "UpstreamConnect";
        case jit::YieldKind::UpstreamRecv:
            return "UpstreamRecv";
        case jit::YieldKind::UpstreamSend:
            return "UpstreamSend";
    }
    return "Unknown";
}

inline const char* verify_runtime_pending_op_name(VerifyRuntimePendingOp op) {
    switch (op) {
        case VerifyRuntimePendingOp::None:
            return "None";
        case VerifyRuntimePendingOp::Timer:
            return "Timer";
        case VerifyRuntimePendingOp::DownstreamRecv:
            return "DownstreamRecv";
        case VerifyRuntimePendingOp::DownstreamSend:
            return "DownstreamSend";
        case VerifyRuntimePendingOp::UpstreamConnect:
            return "UpstreamConnect";
        case VerifyRuntimePendingOp::UpstreamRecv:
            return "UpstreamRecv";
        case VerifyRuntimePendingOp::UpstreamSend:
            return "UpstreamSend";
    }
    return "Unknown";
}

inline const char* verify_runtime_callback_slot_name(VerifyRuntimeCallbackSlot slot) {
    switch (slot) {
        case VerifyRuntimeCallbackSlot::None:
            return "None";
        case VerifyRuntimeCallbackSlot::HandlerTimer:
            return "HandlerTimer";
        case VerifyRuntimeCallbackSlot::DownstreamRecv:
            return "DownstreamRecv";
        case VerifyRuntimeCallbackSlot::DownstreamSend:
            return "DownstreamSend";
        case VerifyRuntimeCallbackSlot::UpstreamRecv:
            return "UpstreamRecv";
        case VerifyRuntimeCallbackSlot::UpstreamSend:
            return "UpstreamSend";
    }
    return "Unknown";
}

inline const char* verify_runtime_protocol_reason_name(VerifyRuntimeProtocolReason reason) {
    switch (reason) {
        case VerifyRuntimeProtocolReason::Ok:
            return "Ok";
        case VerifyRuntimeProtocolReason::UnsupportedEventYield:
            return "UnsupportedEventYield";
        case VerifyRuntimeProtocolReason::MissingUpstreamTarget:
            return "MissingUpstreamTarget";
    }
    return "Unknown";
}

inline bool verify_valid_block_target(const Function& fn, BlockId target) {
    return target != kNoBlock && target.id < fn.block_count;
}

[[nodiscard]] constexpr u64 verify_unsigned_bits(i64 value) {
    if (value >= 0) return range_int{value}.max(range_constant<0>()).to_u64();
    const auto offset = range_int{value}.min(range_constant<-1>()) - range_constant<INT64_MIN>();
    return (u64{1} << 63u) | offset.to_u64();
}

inline u8 verify_yield_timer_kind(const Instruction& inst) {
    const u64 packed = verify_unsigned_bits(inst.imm.i64_val);
    range_int<0, 256> kind_byte;
    if (!kind_byte.try_set((packed >> 48u) & 0xffu)) return 0;
    u8 kind = kind_byte.to<u8>();
    if (kind == 0) kind = std::to_underlying(jit::YieldKind::Timer);
    return kind;
}

inline u16 verify_yield_timer_next_state(const Instruction& inst) {
    const u64 packed = verify_unsigned_bits(inst.imm.i64_val);
    range_int<0, 65536> state;
    if (!state.try_set((packed >> 32u) & 0xffffu)) return 0;
    return state.to<u16>();
}

namespace verifier_detail {

inline constexpr i64 kMaxNodes = VerifyHandlerAutomaton::kMaxNodes;
// Public metadata permits full byte counts; do not assume the factory's 1/2.
inline constexpr i64 kMaxRuntimeTransitions = kMaxNodes * (1 + 2 * UINT8_MAX);
using NodeIndex = range_int<0, kMaxNodes>;
using NodeStack = FixedVec<BlockId, VerifyHandlerAutomaton::kMaxNodes>;

[[nodiscard]] inline bool stack_top(const NodeStack& stack, NodeIndex* slot) {
    range_int<1, kMaxNodes + 1> nonempty;
    if (!nonempty.try_set(stack.len)) return false;
    *slot = nonempty - range_constant<1>();
    return true;
}

template <i64 Maximum, typename Native, i64 Begin, __int128_t End>
[[nodiscard]] inline bool add_count(Native* output, range_int<Begin, End> amount) {
    range_int<0, __int128_t{Maximum} + 1> count;
    range_int<0, __int128_t{Maximum} + 1> next;
    if (!count.try_set(*output) || !next.try_set((count + amount).value())) return false;
    *output = next.template to<Native>();
    return true;
}

}  // namespace verifier_detail

[[nodiscard]] inline bool is_bounded_loop_header_block(const Function& fn,
                                                       i64 header_block,
                                                       const Instruction& br_term,
                                                       i64* out_latch,
                                                       i64* out_exit) {
    range_int<1, verifier_detail::kMaxNodes + 1> blocks;
    verifier_detail::NodeIndex header;
    if (fn.yield_count != 0 || !fn.values || !fn.blocks || !blocks.try_set(fn.block_count) ||
        !header.try_set(header_block) || header >= blocks.value() ||
        fn.blocks[header.index()].insts == nullptr || br_term.op != Opcode::Br ||
        br_term.operand_count != 1)
        return false;
    const ValueId cond_id = br_term.operands[0];
    if (cond_id == kNoValue || cond_id.id >= fn.value_count) return false;
    const Value& cond_val = fn.values[cond_id.id];
    if (range_int{cond_val.def_block.id}.value() != header_block ||
        cond_val.def_inst >= fn.blocks[header_block].inst_count)
        return false;
    const Instruction& cmp = fn.blocks[header_block].insts[cond_val.def_inst];
    if (cmp.op != Opcode::CmpLt || cmp.operand_count != 2) return false;
    const ValueId iter_id = cmp.operands[0];
    const ValueId bound_id = cmp.operands[1];
    if (iter_id == kNoValue || iter_id.id >= fn.value_count || bound_id == kNoValue ||
        bound_id.id >= fn.value_count)
        return false;
    const Value& bound_val = fn.values[bound_id.id];
    if (bound_val.def_block.id >= fn.block_count ||
        fn.blocks[bound_val.def_block.id].insts == nullptr ||
        bound_val.def_inst >= fn.blocks[bound_val.def_block.id].inst_count)
        return false;
    const Instruction& bound_inst = fn.blocks[bound_val.def_block.id].insts[bound_val.def_inst];
    i64 bound_num = 0;
    if (bound_inst.op == Opcode::ConstI32) {
        bound_num = bound_inst.imm.i32_val;
    } else if (bound_inst.op == Opcode::ConstI64) {
        bound_num = bound_inst.imm.i64_val;
    } else if (bound_inst.op == Opcode::ConstInteger) {
        const __int128 wide = bound_inst.imm.wide_val.value();
        if (!try_narrow_integer(wide, &bound_num)) return false;
    } else {
        return false;
    }
    if (bound_num <= 0 || bound_num > kMaxVerifiedLoopBound) return false;

    const Value& iter_val = fn.values[iter_id.id];
    if (range_int{iter_val.def_block.id}.value() != header_block ||
        iter_val.def_inst >= fn.blocks[header_block].inst_count)
        return false;
    const Instruction& phi = fn.blocks[header_block].insts[iter_val.def_inst];
    if (phi.op != Opcode::Phi || phi.operand_count != 2) return false;

    auto is_zero_const = [&](ValueId vid) -> bool {
        if (vid == kNoValue || vid.id >= fn.value_count) return false;
        const Value& v = fn.values[vid.id];
        if (v.def_block.id >= fn.block_count || fn.blocks[v.def_block.id].insts == nullptr ||
            v.def_inst >= fn.blocks[v.def_block.id].inst_count)
            return false;
        const Instruction& inst = fn.blocks[v.def_block.id].insts[v.def_inst];
        return (inst.op == Opcode::ConstI32 && inst.imm.i32_val == 0) ||
               (inst.op == Opcode::ConstI64 && inst.imm.i64_val == 0) ||
               (inst.op == Opcode::ConstInteger && inst.imm.wide_val.value() == 0);
    };
    auto is_unit_const = [&](ValueId vid) -> bool {
        if (vid == kNoValue || vid.id >= fn.value_count) return false;
        const Value& v = fn.values[vid.id];
        if (v.def_block.id >= fn.block_count || fn.blocks[v.def_block.id].insts == nullptr ||
            v.def_inst >= fn.blocks[v.def_block.id].inst_count)
            return false;
        const Instruction& inst = fn.blocks[v.def_block.id].insts[v.def_inst];
        return (inst.op == Opcode::ConstI32 && inst.imm.i32_val == 1) ||
               (inst.op == Opcode::ConstI64 && inst.imm.i64_val == 1) ||
               (inst.op == Opcode::ConstInteger && inst.imm.wide_val.value() == 1);
    };
    auto is_step_add = [&](ValueId vid, i64* add_block) -> bool {
        if (vid == kNoValue || vid.id >= fn.value_count) return false;
        const Value& v = fn.values[vid.id];
        if (v.def_block.id >= fn.block_count || fn.blocks[v.def_block.id].insts == nullptr ||
            v.def_inst >= fn.blocks[v.def_block.id].inst_count)
            return false;
        const Instruction& inst = fn.blocks[v.def_block.id].insts[v.def_inst];
        if (inst.op != Opcode::Add || inst.operand_count != 2) return false;
        if (inst.operands[0] != iter_id || !is_unit_const(inst.operands[1])) return false;
        *add_block = v.def_block.id;
        return range_int{v.def_block.id}.value() != header_block;
    };

    i64 latch = 0xffffffffu;
    i64 preheader = 0xffffffffu;
    i64 add_block = 0xffffffffu;
    if (is_zero_const(phi.operands[0]) && is_step_add(phi.operands[1], &add_block)) {
        preheader = phi.imm.block_targets[0].id;
        latch = phi.imm.block_targets[1].id;
    } else if (is_zero_const(phi.operands[1]) && is_step_add(phi.operands[0], &add_block)) {
        preheader = phi.imm.block_targets[1].id;
        latch = phi.imm.block_targets[0].id;
    } else {
        return false;
    }
    if (preheader >= blocks.value() || latch >= blocks.value() || add_block != latch ||
        header_block < 0 || header_block >= blocks.value())
        return false;
    const Block& preheader_block = fn.blocks[preheader];
    const Block& latch_block = fn.blocks[latch];
    if (preheader_block.inst_count == 0 || preheader_block.insts == nullptr ||
        latch_block.inst_count == 0 || latch_block.insts == nullptr)
        return false;
    range_int<1, __int128_t{UINT32_MAX} + 1> preheader_insts;
    range_int<1, __int128_t{UINT32_MAX} + 1> latch_insts;
    if (!preheader_insts.try_set(preheader_block.inst_count) ||
        !latch_insts.try_set(latch_block.inst_count))
        return false;
    const auto preheader_last = preheader_insts - range_constant<1>();
    const auto latch_last = latch_insts - range_constant<1>();
    const Instruction& preheader_term = preheader_block.insts[preheader_last.index()];
    const Instruction& latch_term = latch_block.insts[latch_last.index()];
    if (preheader_term.op != Opcode::Jmp ||
        range_int{preheader_term.imm.block_targets[0].id}.value() != header_block ||
        latch_term.op != Opcode::Jmp ||
        range_int{latch_term.imm.block_targets[0].id}.value() != header_block)
        return false;

    // The false edge must leave this loop. Check the full reachable CFG from
    // that edge so a path through another block cannot reach the latch or
    // header and repeat without taking the proven increment edge.
    bool seen[VerifyHandlerAutomaton::kMaxNodes]{};
    verifier_detail::NodeStack pending;
    verifier_detail::NodeIndex exit;
    if (!exit.try_set(br_term.imm.block_targets[1].id) || exit >= blocks.value() ||
        exit == header_block || exit == latch)
        return false;
    if (!pending.push({exit.to<decltype(BlockId::id)>()})) return false;
    exit.at(seen) = true;
    while (!pending.empty()) {
        verifier_detail::NodeIndex slot;
        verifier_detail::NodeIndex bi;
        if (!verifier_detail::stack_top(pending, &slot) || !bi.try_set(slot.at(pending.data).id))
            return false;
        pending.len = slot.to<decltype(pending.len)>();
        // Reaching the dedicated reset block is safe: its only edge enters
        // the header with the zero incoming value already proven above.
        if (bi == preheader) continue;
        const Block& block = fn.blocks[bi.index()];
        range_int<1, __int128_t{UINT32_MAX} + 1> insts;
        if (!insts.try_set(block.inst_count) || block.insts == nullptr) return false;
        const auto last = insts - range_constant<1>();
        const Instruction& term = block.insts[last.index()];
        const auto edge_count = term.op == Opcode::Br ? 2 : term.op == Opcode::Jmp ? 1 : 0;
        bool more_edges = true;
        for (range_int<0, 2> edge; more_edges && edge < edge_count;
             more_edges = edge.try_set((edge + range_constant<1>()).value())) {
            verifier_detail::NodeIndex target;
            if (!target.try_set(edge.at(term.imm.block_targets).id) || target >= blocks.value() ||
                target == header_block || target == latch)
                return false;
            if (!target.at(seen)) {
                target.at(seen) = true;
                if (!pending.push({target.to<decltype(BlockId::id)>()})) return false;
            }
        }
    }
    *out_latch = latch;
    *out_exit = exit.value();
    return true;
}

inline bool build_verify_handler_automaton(const Function* fn, VerifyHandlerAutomaton& out) {
    out = VerifyHandlerAutomaton{};

    range_int<1, verifier_detail::kMaxNodes + 1> blocks;
    if (fn == nullptr || fn->blocks == nullptr || !blocks.try_set(fn->block_count)) {
        return false;
    }

    bool more_blocks = true;
    for (verifier_detail::NodeIndex bi; more_blocks && bi < blocks.value();
         more_blocks = bi.try_set((bi + range_constant<1>()).value())) {
        const Block& block = fn->blocks[bi.index()];
        range_int<1, __int128_t{UINT32_MAX} + 1> insts;
        if (block.insts == nullptr || !insts.try_set(block.inst_count)) return false;
        const auto inst_index = insts - range_constant<1>();
        const Instruction& term = block.insts[inst_index.index()];
        verifier_detail::NodeIndex slot;
        if (!slot.try_set(out.node_count)) return false;
        VerifyHandlerAutomatonNode& node = slot.at(out.nodes);
        out.node_count = (slot + range_constant<1>()).to<decltype(out.node_count)>();
        node.block_index = bi.to<decltype(node.block_index)>();
        node.inst_index = inst_index.to<decltype(node.inst_index)>();

        if (term.op == Opcode::Br) {
            node.kind = VerifyHandlerNodeKind::Branch;
            node.target_count = 2;
            node.targets[0] = term.imm.block_targets[0].id;
            node.targets[1] = term.imm.block_targets[1].id;
            i64 latch = 0xffffffffu;
            i64 exit_blk = 0xffffffffu;
            if (is_bounded_loop_header_block(*fn, bi.value(), term, &latch, &exit_blk)) {
                node.is_bounded_loop_header = true;
                node.bounded_loop_latch = latch;
                node.bounded_loop_exit = exit_blk;
            }
            if (!verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(&out.edge_count,
                                                                            range_constant<2>()))
                return false;
        } else if (term.op == Opcode::Jmp) {
            node.kind = VerifyHandlerNodeKind::Jump;
            node.target_count = 1;
            node.targets[0] = term.imm.block_targets[0].id;
            if (!verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(&out.edge_count,
                                                                            range_constant<1>()))
                return false;
        } else if (term.is_yield()) {
            if (term.op != Opcode::YieldTimer) {
                return false;
            }
            node.kind = VerifyHandlerNodeKind::Yield;
            node.yield_kind = verify_yield_timer_kind(term);
            range_int<0, __int128_t{UINT32_MAX} + 1> payload;
            if (!payload.try_set(verify_unsigned_bits(term.imm.i64_val) & 0xffffffffull))
                return false;
            node.yield_payload = payload.to<decltype(node.yield_payload)>();
            node.next_state = verify_yield_timer_next_state(term);
            if (node.next_state != 0 && node.next_state <= fn->yield_count &&
                fn->yield_arm_masks != nullptr) {
                range_int<1, __int128_t{UINT16_MAX} + 1> state;
                if (!state.try_set(node.next_state)) return false;
                const auto previous = state - range_constant<1>();
                node.wait_arm_mask = fn->yield_arm_masks[previous.index()];
            } else {
                node.wait_arm_mask =
                    verify_yield_default_arm_mask(node.yield_kind, node.yield_payload);
            }
            node.runtime =
                VerifyRuntimeProtocolModel::check_yield(node.yield_kind, node.yield_payload);
            if (fn->has_explicit_resume_blocks && node.next_state <= fn->yield_count) {
                node.target_count = 1;
                range_int<0, Function::kMaxResumeBlocks> state;
                if (!state.try_set(node.next_state)) return false;
                node.targets[0] = state.at(fn->resume_blocks);
            } else if (fn->state_zero_enters_entry && fn->resume_terminal_block < fn->block_count) {
                node.target_count = 1;
                node.targets[0] = fn->resume_terminal_block;
            }
            if (!verifier_detail::add_count<verifier_detail::kMaxNodes>(&out.yield_count,
                                                                        range_constant<1>()))
                return false;
            if (!verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(&out.edge_count,
                                                                            range_constant<1>()))
                return false;
            range_int<0, 3> submit;
            range_int<0, 3> completion;
            range_int<0, 3> failed;
            if (!submit.try_set(node.runtime.submit_transition_count) ||
                !completion.try_set(node.runtime.completion_transition_count) ||
                !failed.try_set(node.runtime.fail_closed_transition_count) ||
                !verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(
                    &out.runtime_submit_count, submit) ||
                !verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(
                    &out.runtime_completion_count, completion) ||
                !verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(
                    &out.runtime_fail_closed_count, failed))
                return false;
        } else {
            node.kind = VerifyHandlerNodeKind::Terminal;
            if (!verifier_detail::add_count<verifier_detail::kMaxNodes>(&out.terminal_count,
                                                                        range_constant<1>()))
                return false;
        }
    }

    return true;
}

inline VerifyHandlerCheckResult verify_handler_automaton(const VerifyHandlerAutomaton& automaton) {
    VerifyHandlerCheckResult result{};
    range_int<1, verifier_detail::kMaxNodes + 1> count;
    if (!count.try_set(automaton.node_count)) {
        result.ok = false;
        result.issue.code = automaton.node_count == 0
                                ? VerifyHandlerCheckIssueCode::MissingAutomaton
                                : VerifyHandlerCheckIssueCode::InvalidTarget;
        result.issue.target_index = automaton.node_count;
        return result;
    }
    bool validate_nodes = true;
    for (verifier_detail::NodeIndex ni; validate_nodes && ni < count.value();
         validate_nodes = ni.try_set((ni + range_constant<1>()).value())) {
        const auto& node = ni.at(automaton.nodes);
        if ((node.kind == VerifyHandlerNodeKind::Branch ||
             node.kind == VerifyHandlerNodeKind::Jump ||
             node.kind == VerifyHandlerNodeKind::Yield) &&
            node.target_count == 0) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::DeadEnd;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            return result;
        }
        if (node.target_count > 2) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            result.issue.target_index = node.target_count;
            return result;
        }
        bool validate_targets = true;
        for (range_int<0, 2> ti; validate_targets && ti < node.target_count;
             validate_targets = ti.try_set((ti + range_constant<1>()).value())) {
            if (count <= ti.at(node.targets)) {
                result.ok = false;
                result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
                result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
                result.issue.target_index = ti.at(node.targets);
                return result;
            }
        }
    }
    u8 color[VerifyHandlerAutomaton::kMaxNodes]{};
    decltype(VerifyHandlerAutomatonNode::target_count)
        next_target[VerifyHandlerAutomaton::kMaxNodes]{};
    verifier_detail::NodeStack stack;
    bool more_starts = true;
    for (verifier_detail::NodeIndex start; more_starts && start < count.value();
         more_starts = start.try_set((start + range_constant<1>()).value())) {
        if (start.at(color) != 0) continue;
        const auto& initial = start.at(automaton.nodes);
        if (initial.kind != VerifyHandlerNodeKind::Branch &&
            initial.kind != VerifyHandlerNodeKind::Jump) {
            start.at(color) = 2;
            continue;
        }
        if (!stack.push({start.to<decltype(BlockId::id)>()})) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
            result.issue.node_index = start.to<decltype(result.issue.node_index)>();
            return result;
        }
        start.at(color) = 1;
        while (!stack.empty()) {
            verifier_detail::NodeIndex top;
            verifier_detail::NodeIndex ni;
            if (!verifier_detail::stack_top(stack, &top) || !ni.try_set(top.at(stack.data).id)) {
                result.ok = false;
                result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
                return result;
            }
            const auto& node = ni.at(automaton.nodes);
            range_int<0, 3> next;
            if (!next.try_set(ni.at(next_target))) {
                result.ok = false;
                result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
                result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
                return result;
            }
            if (next >= node.target_count) {
                ni.at(color) = 2;
                stack.len = top.to<decltype(stack.len)>();
                continue;
            }
            range_int<0, 2> edge;
            verifier_detail::NodeIndex target;
            if (!edge.try_set(next.value()) || !target.try_set(edge.at(node.targets))) {
                result.ok = false;
                result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
                result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
                return result;
            }
            ni.at(next_target) = (edge + range_constant<1>())
                                     .to<decltype(VerifyHandlerAutomatonNode::target_count)>();
            const auto& target_node = target.at(automaton.nodes);
            if (target_node.kind != VerifyHandlerNodeKind::Branch &&
                target_node.kind != VerifyHandlerNodeKind::Jump)
                continue;
            if (target.at(color) == 1) {
                verifier_detail::NodeIndex exit;
                if (target_node.is_bounded_loop_header && ni == target_node.bounded_loop_latch &&
                    exit.try_set(target_node.bounded_loop_exit) && exit < count.value() &&
                    exit.at(color) != 1)
                    continue;
                result.ok = false;
                result.issue.code = VerifyHandlerCheckIssueCode::NonYieldingCycle;
                result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
                result.issue.target_index = target.to<decltype(result.issue.target_index)>();
                return result;
            }
            if (target.at(color) == 0) {
                target.at(color) = 1;
                if (!stack.push({target.to<decltype(BlockId::id)>()})) {
                    result.ok = false;
                    result.issue.code = VerifyHandlerCheckIssueCode::InvalidTarget;
                    result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
                    return result;
                }
            }
        }
    }
    return result;
}

inline VerifyHandlerCheckResult verify_handler_runtime_states(
    const VerifyHandlerAutomaton& automaton) {
    VerifyHandlerCheckResult result{};

    range_int<1, verifier_detail::kMaxNodes + 1> count;
    if (!count.try_set(automaton.node_count)) {
        result.ok = false;
        result.issue.code = automaton.node_count == 0
                                ? VerifyHandlerCheckIssueCode::MissingAutomaton
                                : VerifyHandlerCheckIssueCode::InvalidTarget;
        result.issue.target_index = automaton.node_count;
        return result;
    }
    bool more_nodes = true;
    for (verifier_detail::NodeIndex ni; more_nodes && ni < count.value();
         more_nodes = ni.try_set((ni + range_constant<1>()).value())) {
        const auto& node = ni.at(automaton.nodes);
        if (node.kind != VerifyHandlerNodeKind::Yield) continue;

        if (!verifier_detail::add_count<verifier_detail::kMaxNodes * 2>(&result.runtime_state_count,
                                                                        range_constant<2>()) ||
            !verifier_detail::add_count<verifier_detail::kMaxRuntimeTransitions>(
                &result.runtime_transition_count, range_constant<1>())) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::MissingRuntimeTransition;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            return result;
        }

        if (!node.runtime.ok || !node.runtime.submit_transition ||
            !node.runtime.completion_transition || !node.runtime.fail_closed_transition ||
            node.runtime.submit_transition_count == 0 ||
            node.runtime.completion_transition_count != node.runtime.submit_transition_count ||
            node.runtime.fail_closed_transition_count != node.runtime.submit_transition_count) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::MissingRuntimeTransition;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            return result;
        }

        const u64 kPrimaryCallbackMask =
            verify_runtime_callback_slot_mask(node.runtime.callback_slot);
        const u64 kSecondaryCallbackMask =
            verify_runtime_callback_slot_mask(node.runtime.secondary_callback_slot);
        const u8 callback_mask =
            bounded_remainder<256>(kPrimaryCallbackMask | kSecondaryCallbackMask).to<u8>();
        const u64 kPrimaryArmMask = verify_runtime_pending_op_arm_mask(node.runtime.pending_op);
        const u64 kSecondaryArmMask =
            verify_runtime_pending_op_arm_mask(node.runtime.secondary_pending_op);
        const u8 pending_arm_mask =
            bounded_remainder<256>(kPrimaryArmMask | kSecondaryArmMask).to<u8>();
        if (callback_mask == 0 || pending_arm_mask == 0 ||
            node.runtime.callback_slot != verify_callback_for_arm(node.runtime.pending_op) ||
            node.runtime.secondary_callback_slot !=
                verify_callback_for_arm(node.runtime.secondary_pending_op)) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::CallbackSlotMismatch;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            return result;
        }

        if (node.wait_arm_mask != pending_arm_mask) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::WaitArmMaskMismatch;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            result.issue.target_index = node.wait_arm_mask;
            return result;
        }

        if (!verifier_detail::add_count<verifier_detail::kMaxRuntimeTransitions>(
                &result.runtime_transition_count,
                range_int{node.runtime.completion_transition_count}) ||
            !verifier_detail::add_count<verifier_detail::kMaxRuntimeTransitions>(
                &result.runtime_transition_count,
                range_int{node.runtime.fail_closed_transition_count})) {
            result.ok = false;
            result.issue.code = VerifyHandlerCheckIssueCode::MissingRuntimeTransition;
            result.issue.node_index = ni.to<decltype(result.issue.node_index)>();
            return result;
        }
    }

    return result;
}

// Phi inputs must be available on their incoming edge. Reject a path from
// entry to that edge which bypasses the defining block. This bounded walk
// avoids trusting numeric block ordering (nested expression merges are not
// necessarily appended in dependency order).
inline bool verify_phi_dominates(const Function& fn, BlockId definition, BlockId edge) {
    if (definition.id >= fn.block_count || edge.id >= fn.block_count) return false;
    if (definition == edge || definition.id == 0) return true;
    range_int<1, verifier_detail::kMaxNodes + 1> blocks;
    if (!blocks.try_set(fn.block_count) || fn.blocks == nullptr) return false;
    bool visited[VerifyHandlerAutomaton::kMaxNodes]{};
    verifier_detail::NodeStack pending;
    if (!pending.push({0})) return false;
    visited[0] = true;
    while (!pending.empty()) {
        verifier_detail::NodeIndex top;
        verifier_detail::NodeIndex id;
        if (!verifier_detail::stack_top(pending, &top) || !id.try_set(top.at(pending.data).id))
            return false;
        pending.len = top.to<decltype(pending.len)>();
        if (id == edge.id) return false;
        const Block& block = fn.blocks[id.index()];
        if (block.insts == nullptr || block.inst_count == 0) return false;
        const Instruction* term = block.terminator();
        if (term == nullptr) return false;
        const auto successors = term->op == Opcode::Br ? 2 : term->op == Opcode::Jmp ? 1 : 0;
        bool more_edges = true;
        for (range_int<0, 2> i; more_edges && i < successors;
             more_edges = i.try_set((i + range_constant<1>()).value())) {
            verifier_detail::NodeIndex next;
            if (!next.try_set(i.at(term->imm.block_targets).id) || next >= blocks.value())
                return false;
            if (next == definition.id || next.at(visited)) continue;
            next.at(visited) = true;
            if (!pending.push({next.to<decltype(BlockId::id)>()})) return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool verify_phi_types_equal(const Type* first,
                                                 const Type* second,
                                                 i64 depth = 0) {
    range_int<INT64_MIN, 65> checked_depth;
    if (first == nullptr || second == nullptr || !checked_depth.try_set(depth) ||
        first->kind != second->kind || first->kind == TypeKind::Void ||
        first->kind > TypeKind::Array)
        return false;
    if (first->kind == TypeKind::Optional || first->kind == TypeKind::Array) {
        if (first->has_int_range || second->has_int_range || first->struct_def != nullptr ||
            second->struct_def != nullptr)
            return false;
        return verify_phi_types_equal(
            first->inner, second->inner, (checked_depth + range_constant<1>()).value());
    }
    if (first->kind == TypeKind::Struct)
        return !first->has_int_range && !second->has_int_range && first->inner == nullptr &&
               second->inner == nullptr && first->struct_def != nullptr &&
               first->struct_def == second->struct_def;
    if (first->inner != nullptr || second->inner != nullptr || first->struct_def != nullptr ||
        second->struct_def != nullptr)
        return false;
    if (integer_bits(first->kind)) {
        return valid_int_range_for_type(first) && valid_int_range_for_type(second) &&
               ranges_equal(resolved_int_range(first), resolved_int_range(second));
    }
    return !first->has_int_range && !second->has_int_range;
}

[[nodiscard]] inline bool valid_persistent_scalar(const Function& fn, const Instruction& inst) {
    const bool count = inst.op == Opcode::CtxSlotCount;
    const bool load = inst.op == Opcode::CtxLoadSlotScalar;
    const bool store = inst.op == Opcode::CtxStoreSlotScalar;
    if (!count && !load && !store) return !inst.compact_i64_slot;
    if (!fn.values || (store && inst.result != kNoValue) || inst.extra_operands ||
        inst.operand_count != (store ? 1u : 0u))
        return false;
    const ValueId value = store ? inst.operands[0] : inst.result;
    if (value == kNoValue || value.id >= fn.value_count) return false;
    const auto* type = fn.values[value.id].type;
    if (!type || type->inner || type->struct_def) return false;
    if (count) return type->kind == TypeKind::I32 && !inst.compact_i64_slot;
    return persistent_scalar_fits(inst.imm.i32_val, type->kind, inst.compact_i64_slot);
}

[[nodiscard]] inline bool valid_persistent_scalar_slots(const Function& fn) {
    if (fn.block_count > 0 && fn.blocks == nullptr) return false;
    if (fn.uses_event_frame && (!fn.has_explicit_resume_blocks || fn.yield_count == 0 ||
                                fn.yield_count > kMaxRouteWaits || fn.is_timer))
        return false;
    // 0 = unused, 1 = 1-slot non-Int, 2 = 1-slot compact Int,
    // 3 = 2-slot Int head, 4 = 2-slot Int tail.
    u8 slot_state[kMaxJitHandlerSlots]{};
    using U32Index = range_int<0, __int128_t{UINT32_MAX} + 1>;
    for (U32Index bi; bi < fn.block_count;) {
        const Block& blk = fn.blocks[bi.index()];
        if (blk.inst_count > 0 && blk.insts == nullptr) return false;
        for (U32Index ii; ii < blk.inst_count;) {
            const Instruction& inst = blk.insts[ii.index()];
            const bool load = inst.op == Opcode::CtxLoadSlotScalar;
            const bool store = inst.op == Opcode::CtxStoreSlotScalar;
            if (fn.uses_event_frame) {
                // No RIR instruction may alias the private frame pointer.
                if (load || store || inst.op == Opcode::YieldHttpRace) return false;
                if ((inst.op == Opcode::CtxLoadSlotI32 || inst.op == Opcode::CtxStoreSlotI32) &&
                    (inst.imm.i32_val < 0 ||
                     inst.imm.i32_val >= range_constant<kPersistentLocalSlotBase>().value()))
                    return false;
            }
            if (load || store) {
                if (!valid_persistent_scalar(fn, inst)) return false;
                const ValueId value = store ? inst.operands[0] : inst.result;
                const auto* type = fn.values[value.id].type;
                range_int<kPersistentLocalSlotBase, kMaxJitHandlerSlots> slot;
                if (!slot.try_set(inst.imm.i32_val)) return false;
                if (persistent_scalar_slot_width(type->kind, inst.compact_i64_slot) == 2) {
                    range_int<kPersistentLocalSlotBase, kMaxJitHandlerSlots> tail;
                    if (!tail.try_set((slot + range_constant<1>()).value())) return false;
                    const u8 head_state = slot.at(slot_state);
                    const u8 tail_state = tail.at(slot_state);
                    if ((head_state != 0 && head_state != 3) ||
                        (tail_state != 0 && tail_state != 4))
                        return false;
                    slot.at(slot_state) = 3;
                    tail.at(slot_state) = 4;
                } else {
                    const u8 expected = type->kind == TypeKind::Int ? 2u : 1u;
                    const u8 cur_state = slot.at(slot_state);
                    if (cur_state != 0 && cur_state != expected) return false;
                    slot.at(slot_state) = expected;
                }
            }
            if (!ii.try_set((ii + range_constant<1>()).value())) break;
        }
        if (!bi.try_set((bi + range_constant<1>()).value())) break;
    }
    return true;
}

inline bool valid_dynamic_timer(const Function& fn, const Instruction& inst) {
    const bool schedule = inst.op == Opcode::TimerSchedule;
    const bool cancel = inst.op == Opcode::TimerHandleCancel;
    if (!schedule && !cancel && inst.op != Opcode::TimerHandleReschedule) return true;
    if (!fn.values || inst.extra_operands || inst.operand_count != (schedule || cancel ? 1u : 2u))
        return false;
    const auto has_type = [&](ValueId id, TypeKind kind) {
        if (id.id >= fn.value_count) return false;
        const auto* type = fn.values[id.id].type;
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    if (!has_type(inst.result, schedule ? TypeKind::I64 : TypeKind::Bool)) return false;
    for (u32 i = 0; i < inst.operand_count; ++i)
        if (!has_type(inst.operands[i], TypeKind::I64)) return false;
    return !schedule || (inst.imm.str_val.ptr && inst.imm.str_val.len.value() > 0 &&
                         inst.imm.str_val.len.value() <= 31);
}

inline bool valid_cache_notification(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::CacheNotify) return true;
    if (!fn.values || fn.yield_count != 0 || inst.extra_operands || inst.operand_count != 3)
        return false;
    const auto has_type = [&](ValueId id, TypeKind kind) {
        if (id.id >= fn.value_count) return false;
        const Type* type = fn.values[id.id].type;
        return type && type->kind == kind && !type->inner && !type->struct_def;
    };
    return has_type(inst.result, TypeKind::I64) && has_type(inst.operands[0], TypeKind::IP) &&
           has_type(inst.operands[1], TypeKind::I64) && has_type(inst.operands[2], TypeKind::I64);
}

inline bool valid_collected_instruction(const Function& fn, const Instruction& inst) {
    const bool header_all = inst.op == Opcode::ReqHeaderAll;
    const bool kQueryAll = inst.op == Opcode::ReqQueryAll;
    const bool kSplit = inst.op == Opcode::StrSplit;
    const bool kAllocation = inst.op == Opcode::ArrayNew || header_all || kQueryAll || kSplit;
    const bool push = inst.op == Opcode::ArrayPush;
    const bool count = inst.op == Opcode::ArrayLen;
    const bool get = inst.op == Opcode::ArrayGet;
    if (!kAllocation && !push && !count && !get) return true;
    if (!fn.values || inst.result == kNoValue || inst.result.id >= fn.value_count ||
        inst.extra_operands ||
        inst.operand_count != (kSplit        ? 2u
                               : kAllocation ? 0u
                               : count       ? 1u
                                             : 2u))
        return false;
    for (u32 i = 0; i < inst.operand_count; ++i)
        if (inst.operands[i] == kNoValue || inst.operands[i].id >= fn.value_count) return false;
    const Type* result = fn.values[inst.result.id].type;
    if (!result || result->struct_def) return false;
    const Type* array = kAllocation ? result->inner : fn.values[inst.operands[0].id].type;
    if (!array || array->kind != TypeKind::Array || array->struct_def ||
        !collected_element_type(array->inner))
        return false;
    if (kSplit) {
        if (result->kind != TypeKind::Optional || array->inner->kind != TypeKind::Str) return false;
        for (u32 i = 0; i < 2; ++i) {
            const Type* type = fn.values[inst.operands[i].id].type;
            if (!type || type->kind != TypeKind::Str || type->inner || type->struct_def)
                return false;
        }
        return true;
    }
    if (header_all || kQueryAll) {
        if (result->kind != TypeKind::Optional || array->inner->kind != TypeKind::Str ||
            !inst.imm.str_val.ptr || !inst.imm.str_val.len.value())
            return false;
        if (kQueryAll) return http_query_name_valid(inst.imm.str_val);
        for (i64 i = 0; i < inst.imm.str_val.len.value(); ++i)
            if (!is_http_tchar(byte_value(inst.imm.str_val.ptr[i]))) return false;
        return true;
    }
    if (kAllocation)
        return result->kind == TypeKind::Optional && inst.imm.i32_val >= 1 &&
               inst.imm.i32_val <= 64;
    if (count) return result->kind == TypeKind::I32 && !result->inner;
    const Type* second = fn.values[inst.operands[1].id].type;
    if (push)
        return result->kind == TypeKind::Bool && !result->inner &&
               verify_phi_types_equal(array->inner, second);
    return second && second->kind == TypeKind::I32 && !second->inner && !second->struct_def &&
           result->kind == TypeKind::Optional &&
           verify_phi_types_equal(result->inner, array->inner);
}

namespace verifier_detail {
struct PhiPredecessors {
    BlockId first = kNoBlock;
    BlockId second = kNoBlock;
    bool excess = false;
};
}  // namespace verifier_detail

[[nodiscard]] inline bool verify_phi(const Function& fn,
                                     decltype(BlockId::id) block_index,
                                     decltype(Value::def_inst) inst_index,
                                     const verifier_detail::PhiPredecessors& predecessors) {
    const Block& block = fn.blocks[block_index];
    const Instruction& inst = block.insts[inst_index];
    // Resume entries have additional runtime predecessors. They require a
    // separate persisted-value analysis before using ordinary synchronous SSA.
    if (fn.yield_count != 0 || inst.operand_count != 2 || fn.values == nullptr ||
        inst.result == kNoValue || inst.result.id >= fn.value_count)
        return false;
    for (u32 i = 0; i < inst_index; ++i)
        if (block.insts[i].op != Opcode::Phi) return false;
    const Value& result = fn.values[inst.result.id];
    if (result.def_block.id != block_index || result.def_inst != inst_index) return false;
    const BlockId kFirst = inst.imm.block_targets[0];
    const BlockId kSecond = inst.imm.block_targets[1];
    if (kFirst == kSecond || kFirst.id >= fn.block_count || kSecond.id >= fn.block_count ||
        kFirst.id == block_index || kSecond.id == block_index)
        return false;
    if (predecessors.excess || !((predecessors.first == kFirst && predecessors.second == kSecond) ||
                                 (predecessors.first == kSecond && predecessors.second == kFirst)))
        return false;
    for (u32 i = 0; i < 2; ++i) {
        const ValueId kId = inst.operands[i];
        if (kId == kNoValue || kId == inst.result || kId.id >= fn.value_count) return false;
        const Value& value = fn.values[kId.id];
        if (value.def_block.id >= fn.block_count ||
            !verify_phi_types_equal(result.type, value.type))
            return false;
        const Block& definition = fn.blocks[value.def_block.id];
        if (definition.insts == nullptr || value.def_inst >= definition.inst_count ||
            definition.insts[value.def_inst].result != kId ||
            !verify_phi_dominates(fn, value.def_block, inst.imm.block_targets[i]))
            return false;
    }
    return true;
}

VerifyResult verify_function(const Function* fn,
                             u32 function_index = 0,
                             VerifyOptions options = {});

VerifyResult verify_module(const Module& mod, VerifyOptions options = {});
VerifyResult verify_module_for_internal_propagation(const Module& mod, VerifyOptions options = {});

inline const char* verify_issue_code_name(VerifyIssueCode code) {
    switch (code) {
        case VerifyIssueCode::None:
            return "None";
        case VerifyIssueCode::MissingFunction:
            return "MissingFunction";
        case VerifyIssueCode::MissingBlocks:
            return "MissingBlocks";
        case VerifyIssueCode::MissingEntry:
            return "MissingEntry";
        case VerifyIssueCode::BlockIdMismatch:
            return "BlockIdMismatch";
        case VerifyIssueCode::MissingInstructions:
            return "MissingInstructions";
        case VerifyIssueCode::MissingTerminator:
            return "MissingTerminator";
        case VerifyIssueCode::TerminatorBeforeEnd:
            return "TerminatorBeforeEnd";
        case VerifyIssueCode::InvalidBranchTarget:
            return "InvalidBranchTarget";
        case VerifyIssueCode::InvalidJumpTarget:
            return "InvalidJumpTarget";
        case VerifyIssueCode::InvalidRedirectPolicyId:
            return "InvalidRedirectPolicyId";
        case VerifyIssueCode::InvalidHttpCachePolicy:
            return "InvalidHttpCachePolicy";
        case VerifyIssueCode::InvalidPreRoutePolicyId:
            return "InvalidPreRoutePolicyId";
        case VerifyIssueCode::InvalidUnmatchedPolicyId:
            return "InvalidUnmatchedPolicyId";
        case VerifyIssueCode::InvalidExactStrictLocalResponseBinding:
            return "InvalidExactStrictLocalResponseBinding";
        case VerifyIssueCode::InvalidStateZeroEntry:
            return "InvalidStateZeroEntry";
        case VerifyIssueCode::InvalidResumeBlock:
            return "InvalidResumeBlock";
        case VerifyIssueCode::MissingYieldResumeMapping:
            return "MissingYieldResumeMapping";
        case VerifyIssueCode::MissingYieldMetadata:
            return "MissingYieldMetadata";
        case VerifyIssueCode::UnsupportedYieldTerminator:
            return "UnsupportedYieldTerminator";
        case VerifyIssueCode::InvalidYieldKind:
            return "InvalidYieldKind";
        case VerifyIssueCode::InvalidYieldNextState:
            return "InvalidYieldNextState";
        case VerifyIssueCode::DuplicateYieldNextState:
            return "DuplicateYieldNextState";
        case VerifyIssueCode::MissingYieldNextState:
            return "MissingYieldNextState";
        case VerifyIssueCode::YieldMetadataMismatch:
            return "YieldMetadataMismatch";
        case VerifyIssueCode::InvalidYieldRuntimeProtocol:
            return "InvalidYieldRuntimeProtocol";
        case VerifyIssueCode::InvalidHandlerAutomaton:
            return "InvalidHandlerAutomaton";
        case VerifyIssueCode::InvalidRuntimeStateModel:
            return "InvalidRuntimeStateModel";
        case VerifyIssueCode::NonYieldingControlCycle:
            return "NonYieldingControlCycle";
        case VerifyIssueCode::HandlerLivelock:
            return "HandlerLivelock";
        case VerifyIssueCode::HandlerDeadlock:
            return "HandlerDeadlock";
        case VerifyIssueCode::ConcurrentProtocolFailure:
            return "ConcurrentProtocolFailure";
        case VerifyIssueCode::ConcurrentVerificationLimit:
            return "ConcurrentVerificationLimit";
        case VerifyIssueCode::YieldCountMismatch:
            return "YieldCountMismatch";
        case VerifyIssueCode::TooManyYieldStates:
            return "TooManyYieldStates";
        case VerifyIssueCode::TooManyBlocks:
            return "TooManyBlocks";
        case VerifyIssueCode::UnreachableBlock:
            return "UnreachableBlock";
        case VerifyIssueCode::InvalidForwardPreflight:
            return "InvalidForwardPreflight";
        case VerifyIssueCode::InvalidPasswordPrefix:
            return "InvalidPasswordPrefix";
        case VerifyIssueCode::InvalidHttpCallProfile:
            return "InvalidHttpCallProfile";
        case VerifyIssueCode::InvalidJwtClaimsLifetime:
            return "InvalidJwtClaimsLifetime";
        case VerifyIssueCode::InvalidCacheNotification:
            return "InvalidCacheNotification";
        case VerifyIssueCode::InvalidLruOperation:
            return "InvalidLruOperation";
        case VerifyIssueCode::InvalidPhi:
            return "InvalidPhi";
        case VerifyIssueCode::InvalidWsOutput:
            return "InvalidWsOutput";
        case VerifyIssueCode::InvalidWsMessageField:
            return "InvalidWsMessageField";
        case VerifyIssueCode::InvalidStringOperation:
            return "InvalidStringOperation";
        case VerifyIssueCode::InvalidStrLength:
            return "InvalidStrLength";
        case VerifyIssueCode::InvalidBytesSubscript:
            return "InvalidBytesSubscript";
        case VerifyIssueCode::InvalidIntegerParse:
            return "InvalidIntegerParse";
        case VerifyIssueCode::InvalidIntegerOperation:
            return "InvalidIntegerOperation";
    }
    return "Unknown";
}

inline void format_verify_result(PrintBuf& buf, const VerifyResult& result) {
    buf.put_cstr("rir verifier: ");
    if (result.ok) {
        buf.put_cstr("ok");
        return;
    }

    buf.put_cstr(verify_issue_code_name(result.issue.code));
    buf.put_cstr(" function=");
    buf.put_u32(result.issue.function_index);
    buf.put_cstr(" block=");
    buf.put_u32(result.issue.block_index);
    buf.put_cstr(" inst=");
    buf.put_u32(result.issue.inst_index);

    if (result.issue.code == VerifyIssueCode::UnsupportedYieldTerminator) {
        buf.put_cstr(" opcode=");
        print_opcode(buf, static_cast<Opcode>(result.issue.target_index));
    } else {
        buf.put_cstr(" target=");
        buf.put_u32(result.issue.target_index);
    }

    if (result.issue.code == VerifyIssueCode::InvalidYieldRuntimeProtocol) {
        const u8 kind = bounded_remainder<256>(result.issue.target_index).to<u8>();
        const u32 payload = result.issue.detail_index;
        const VerifyRuntimeProtocolCheck runtime_check =
            VerifyRuntimeProtocolModel::check_yield(kind, payload);
        buf.put_cstr(" trace=yield kind=");
        buf.put_cstr(verify_yield_kind_name(kind));
        buf.put_cstr(" payload=");
        buf.put_u32(payload);
        buf.put_cstr(" pending_op=");
        buf.put_cstr(verify_runtime_pending_op_name(runtime_check.pending_op));
        buf.put_cstr(" callback_slot=");
        buf.put_cstr(verify_runtime_callback_slot_name(runtime_check.callback_slot));
        buf.put_cstr(" reason=");
        buf.put_cstr(verify_runtime_protocol_reason_name(runtime_check.reason));
    }
    if ((result.issue.code == VerifyIssueCode::ConcurrentProtocolFailure ||
         result.issue.code == VerifyIssueCode::ConcurrentVerificationLimit) &&
        result.issue.detail_index) {
        buf.put_cstr(" concurrent=");
        buf.put_cstr(verify::issue_name(static_cast<verify::Issue>(result.issue.detail_index)));
    }
    if (result.issue.trace_count) {
        buf.put_cstr(result.issue.trace_is_protocol ? " protocol-path=" : " path=");
        const i64 trace_count = range_int{result.issue.trace_count}.value();
        const i64 cycle_start = range_int{result.issue.cycle_start}.value();
        for (i64 i = 0; i < trace_count; ++i) {
            if (i) buf.put_cstr("->");
            if (i == cycle_start) buf.put_cstr("cycle:");
            if (result.issue.trace_has_actors) {
                buf.put('a');
                buf.put_u32(result.issue.trace_actors[i]);
                buf.put(':');
            }
            buf.put_u32(result.issue.trace[i]);
        }
        if (result.issue.trace_truncated) buf.put_cstr("->...");
    }
}

}  // namespace rir
}  // namespace rut
