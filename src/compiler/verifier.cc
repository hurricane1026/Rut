#include "rut/compiler/verifier.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_policy_head_mode.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/load_balance.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/range_int.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/request_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/http_call_profile.h"
#include "rut/compiler/jwe_profile.h"
#include "rut/compiler/password_profile.h"
#include "rut/compiler/rir.h"
#include "rut/runtime/route_method.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut::rir {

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

[[nodiscard]] static bool valid_http_race_result(const Function& fn, const Instruction& inst) {
    if (inst.result == kNoValue || inst.result.id >= fn.value_count || !fn.values) return false;
    const Type* type = fn.values[inst.result.id].type;
    if (!type || type->kind != TypeKind::Struct || !type->struct_def ||
        type->struct_def->field_count != 3)
        return false;
    const auto* fields = type->struct_def->fields();
    const auto exact = [](const Type* field, TypeKind kind) {
        return field && field->kind == kind && field->inner == nullptr &&
               field->struct_def == nullptr;
    };
    const auto valid_reply = [](const Type* field) {
        return field && field->kind == TypeKind::Optional && field->inner &&
               field->struct_def == nullptr && field->inner->kind == TypeKind::Str &&
               field->inner->inner == nullptr && field->inner->struct_def == nullptr;
    };
    if (!fields[0].name.eq(lit_str("outcome")) || !exact(fields[0].type, TypeKind::I32) ||
        !fields[1].name.eq(lit_str("winner")) || !exact(fields[1].type, TypeKind::I32) ||
        !fields[2].name.eq(lit_str("reply")) || !valid_reply(fields[2].type))
        return false;
    return true;
}

[[nodiscard]] static bool valid_http_race_instruction(const Function& fn, const Instruction& inst) {
    if (inst.op != Opcode::YieldHttpRace || !valid_http_race_result(fn, inst) ||
        (inst.operand_count != 3 && inst.operand_count != 6) ||
        (inst.operand_count > kMaxInlineOperands && !inst.extra_operands))
        return false;
    const auto exact = [&](ValueId id, TypeKind kind) {
        if (id == kNoValue || id.id >= fn.value_count || !fn.values) return false;
        const Type* type = fn.values[id.id].type;
        return type && type->kind == kind && type->inner == nullptr && type->struct_def == nullptr;
    };
    bool more_operands = true;
    for (range_int<0, 6> i; more_operands && i < inst.operand_count;
         more_operands = i.try_set((i + range_constant<1>()).value())) {
        decltype(inst.operand_count) op_index = 0;
        if (!i.to(&op_index) ||
            !exact(inst.operand(op_index),
                   bounded_remainder<3>(i.to_u64()) == 2 ? TypeKind::I32 : TypeKind::Str))
            return false;
    }
    bool more_arms = true;
    for (range_int<0, 2> arm; more_arms && arm < divide_const<3>(inst.operand_count);
         more_arms = arm.try_set((arm + range_constant<1>()).value())) {
        decltype(inst.operand_count) policy_op = 0;
        decltype(inst.operand_count) timeout_op = 0;
        const auto policy_index = arm.scaled_by<3>();
        const auto timeout_index = policy_index + range_constant<2>();
        if (!policy_index.to(&policy_op) || !timeout_index.to(&timeout_op)) return false;
        const ValueId policy_id = inst.operand(policy_op);
        const ValueId timeout_id = inst.operand(timeout_op);
        const Value& policy_value = fn.values[policy_id.id];
        const Value& timeout_value = fn.values[timeout_id.id];
        if (policy_value.def_block.id >= fn.block_count ||
            timeout_value.def_block.id >= fn.block_count)
            return false;
        const Block& policy_block = fn.blocks[policy_value.def_block.id];
        const Block& timeout_block = fn.blocks[timeout_value.def_block.id];
        if (!policy_block.insts || !timeout_block.insts ||
            policy_value.def_inst >= policy_block.inst_count ||
            timeout_value.def_inst >= timeout_block.inst_count)
            return false;
        const Instruction& policy = policy_block.insts[policy_value.def_inst];
        const Instruction& timeout = timeout_block.insts[timeout_value.def_inst];
        HttpsEndpoint endpoint;
        if (policy.op != Opcode::ConstStr || policy.result != policy_id ||
            !http_call_policy(policy.imm.str_val, endpoint) || timeout.op != Opcode::ConstI32 ||
            timeout.result != timeout_id || timeout.imm.i32_val < 1 || timeout.imm.i32_val > 60000)
            return false;
    }
    range_int<0, kI64ExclusiveEnd> checked_bits;
    if (!checked_bits.try_set(inst.imm.i64_val)) return false;
    if (checked_bits.divided_by<0x1000000000000LL>().value() != 0) return false;
    const u64 bits = checked_bits.to_u64();
    const i64 timer_ms = bounded_remainder<0x1000000u>(bits).value();
    const i64 timer_arm =
        bounded_remainder<0x100u>(checked_bits.divided_by<0x1000000LL>().to_u64()).value();
    if (inst.operand_count == 6) return timer_ms == 0 && timer_arm == 0xff;
    return timer_ms >= 1 && timer_ms <= 60000 && timer_arm <= 1;
}

[[nodiscard]] static bool valid_http_race_resume(const Function& fn,
                                                 const Instruction& race,
                                                 u16 next_state) {
    if (!fn.has_explicit_resume_blocks || next_state == 0 || next_state > fn.yield_count ||
        next_state >= Function::kMaxResumeBlocks || !fn.blocks)
        return false;
    range_int<0, UINT32_MAX> resume_id;
    if (!resume_id.try_set(fn.resume_blocks[next_state]) || resume_id >= fn.block_count)
        return false;
    const Block& resume = fn.blocks[resume_id.index()];
    range_int<4, __int128_t{UINT32_MAX} + 1> instructions;
    if (!resume.insts || !instructions.try_set(resume.inst_count)) return false;
    const Type* aggregate = fn.values[race.result.id].type;
    if (!aggregate || !aggregate->struct_def) return false;
    for (range_int<0, 3> i;;) {
        const Instruction& field = resume.insts[i.index()];
        if (field.op != Opcode::StructField || field.operand_count != 1 ||
            field.operand(0) != race.result || field.result == kNoValue ||
            field.result.id >= fn.value_count || !fn.values || !field.imm.struct_ref.type)
            return false;
        const Value& projected = fn.values[field.result.id];
        if (resume_id != projected.def_block.id || i != projected.def_inst ||
            projected.def_inst >= resume.inst_count ||
            resume.insts[projected.def_inst].result != field.result)
            return false;
        const Type* result = fn.values[field.result.id].type;
        const FieldDef* selected = nullptr;
        bool more_fields = true;
        for (range_int<0, UINT32_MAX> j; more_fields && j < aggregate->struct_def->field_count;
             more_fields = j.try_set((j + range_constant<1>()).value())) {
            const FieldDef& candidate = aggregate->struct_def->fields()[j.index()];
            if (candidate.name.eq(field.imm.struct_ref.name)) {
                selected = &candidate;
                break;
            }
        }
        if (!selected || selected->type != result || selected->type != field.imm.struct_ref.type)
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    const auto last = instructions - range_constant<1>();
    const Instruction& terminal = resume.insts[last.index()];
    return terminal.is_terminator() && !terminal.is_yield();
}

[[nodiscard]] static bool valid_http_race_ssa(
    const Function& fn, const Instruction& race, i64 race_block, i64 race_inst, u16 next_state) {
    if (race.result == kNoValue || race.result.id >= fn.value_count || !fn.values ||
        race_block < 0 || range_int{race_block} >= fn.block_count || !fn.blocks ||
        range_int{fn.block_count}.value() > VerifyHandlerAutomaton::kMaxNodes ||
        fn.yield_count >= Function::kMaxResumeBlocks)
        return false;
    const Value& produced = fn.values[race.result.id];
    if (range_int{produced.def_block.id}.value() != race_block ||
        range_int{produced.def_inst}.value() != race_inst ||
        produced.def_inst >= fn.blocks[race_block].inst_count ||
        fn.blocks[race_block].insts[produced.def_inst].result != race.result)
        return false;
    auto reaches_without_def = [&](i64 start, i64 forbidden, i64 target) {
        static constexpr i64 kMaxBlocks = verifier_detail::kMaxNodes;
        bool seen[kMaxBlocks]{};
        verifier_detail::NodeStack pending;
        verifier_detail::NodeIndex first;
        if (start < 0 || start >= range_int{fn.block_count}.value() || start == forbidden)
            return false;
        if (!first.try_set(start) || !pending.push({first.to<decltype(BlockId::id)>()}))
            return true;
        first.at(seen) = true;
        while (!pending.empty()) {
            verifier_detail::NodeIndex top;
            verifier_detail::NodeIndex block_id;
            if (!verifier_detail::stack_top(pending, &top) ||
                !block_id.try_set(top.at(pending.data).id))
                return true;
            pending.len = top.to<decltype(pending.len)>();
            if (block_id == target) return true;
            const Block& block = fn.blocks[block_id.index()];
            const Instruction* term = block.terminator();
            if (!term) continue;
            FixedVec<BlockId, 2> successors;
            if (term->op == Opcode::Br) {
                if (!successors.push(term->imm.block_targets[0])) return true;
                if (!successors.push(term->imm.block_targets[1])) return true;
            } else if (term->op == Opcode::Jmp) {
                if (!successors.push(term->imm.block_targets[0])) return true;
            } else if (term->op == Opcode::YieldHttpRace) {
                if (!fn.has_explicit_resume_blocks || !fn.resume_blocks || fn.yield_count == 0)
                    return true;
                range_int<0, kI64ExclusiveEnd> checked_imm;
                if (!checked_imm.try_set(term->imm.i64_val)) return true;
                const auto decoded_state =
                    bounded_remainder<0x10000u>(checked_imm.divided_by<0x100000000LL>().to_u64());
                range_int<1, Function::kMaxResumeBlocks> state;
                if (!state.try_set(decoded_state.value()) || state > fn.yield_count) return true;
                if (!successors.push({state.at(fn.resume_blocks)})) return true;
            } else if (term->op == Opcode::YieldTimer) {
                if (!fn.has_explicit_resume_blocks || !fn.resume_blocks || fn.yield_count == 0)
                    return true;
                range_int<1, Function::kMaxResumeBlocks> state;
                if (!state.try_set(verify_yield_timer_next_state(*term)) || state > fn.yield_count)
                    return true;
                if (!successors.push({fn.resume_blocks[state.index()]})) return true;
            }
            bool more_successors = true;
            for (range_int<0, 2> si; more_successors && si < successors.len;
                 more_successors = si.try_set((si + range_constant<1>()).value())) {
                verifier_detail::NodeIndex next;
                if (!next.try_set(si.at(successors.data).id) || next >= fn.block_count ||
                    next == forbidden)
                    continue;
                if (!next.at(seen)) {
                    next.at(seen) = true;
                    if (!pending.push({next.to<decltype(BlockId::id)>()})) return true;
                }
            }
        }
        return false;
    };
    bool more_operands = true;
    for (range_int<0, UINT32_MAX> i; more_operands && i < race.operand_count;
         more_operands = i.try_set((i + range_constant<1>()).value())) {
        const ValueId id = race.operand(i.to<decltype(Instruction::operand_count)>());
        if (id == kNoValue || id.id >= fn.value_count) return false;
        const Value& value = fn.values[id.id];
        if (value.def_block.id >= fn.block_count || !fn.blocks[value.def_block.id].insts ||
            value.def_inst >= fn.blocks[value.def_block.id].inst_count ||
            fn.blocks[value.def_block.id].insts[value.def_inst].result != id)
            return false;
        if (range_int{value.def_block.id}.value() == race_block) {
            if (range_int{value.def_inst}.value() >= race_inst) return false;
        } else {
            bool bypass = false;
            range_int<0, Function::kMaxResumeBlocks> yield_count;
            if (!yield_count.try_set(fn.yield_count)) return false;
            const auto roots =
                fn.has_explicit_resume_blocks
                    ? yield_count + range_constant<1>()
                    : range_int<1, Function::kMaxResumeBlocks + 1>{range_constant<1>()};
            bool more_roots = true;
            for (range_int<0, Function::kMaxResumeBlocks> root;
                 more_roots && root < roots.value() && !bypass;
                 more_roots = root.try_set((root + range_constant<1>()).value())) {
                const i64 start = fn.has_explicit_resume_blocks ? root.at(fn.resume_blocks) : 0;
                bypass = reaches_without_def(start, value.def_block.id, race_block);
            }
            if (bypass) return false;
        }
    }
    if (!fn.has_explicit_resume_blocks || next_state >= Function::kMaxResumeBlocks) return false;
    const i64 resume_id = fn.resume_blocks[next_state];
    if (resume_id >= range_int{fn.block_count}.value() || !fn.blocks[resume_id].insts) return false;
    u64 seen_fields = 0;
    bool more_blocks = true;
    for (verifier_detail::NodeIndex bi; more_blocks && bi < fn.block_count;
         more_blocks = bi.try_set((bi + range_constant<1>()).value())) {
        const Block& block = fn.blocks[bi.index()];
        if (!block.insts) continue;
        bool more_instructions = true;
        for (range_int<0, UINT32_MAX> ii; more_instructions && ii < block.inst_count;
             more_instructions = ii.try_set((ii + range_constant<1>()).value())) {
            const Instruction& inst = block.insts[ii.index()];
            if (inst.result == race.result && !(bi == race_block && ii == race_inst)) return false;
            bool more_uses = true;
            for (range_int<0, UINT32_MAX> oi; more_uses && oi < inst.operand_count;
                 more_uses = oi.try_set((oi + range_constant<1>()).value())) {
                if (inst.operand(oi.to<decltype(Instruction::operand_count)>()) != race.result)
                    continue;
                if (bi != resume_id || ii >= 3 || inst.op != Opcode::StructField || oi != 0)
                    return false;
                u64 bit = 0;
                if (inst.imm.struct_ref.name.eq(lit_str("outcome")))
                    bit = 1u;
                else if (inst.imm.struct_ref.name.eq(lit_str("winner")))
                    bit = 2u;
                else if (inst.imm.struct_ref.name.eq(lit_str("reply")))
                    bit = 4u;
                else
                    return false;
                if (seen_fields & bit) return false;
                seen_fields |= bit;
            }
        }
    }
    // The current internal aggregate contract requires all three projections.
    return seen_fields == 7;
}

[[nodiscard]] static bool internal_http_race_cfg_acyclic(const Function& fn) {
    range_int<1, verifier_detail::kMaxNodes + 1> blocks;
    if (!fn.blocks || !blocks.try_set(fn.block_count)) return false;
    u8 color[VerifyHandlerAutomaton::kMaxNodes]{};
    u8 next_edge[VerifyHandlerAutomaton::kMaxNodes]{};
    verifier_detail::NodeStack stack;
    bool more_roots = true;
    for (verifier_detail::NodeIndex root; more_roots && root < blocks.value();
         more_roots = root.try_set((root + range_constant<1>()).value())) {
        if (root.at(color)) continue;
        if (!stack.push({root.to<decltype(BlockId::id)>()})) return false;
        root.at(color) = 1;
        while (!stack.empty()) {
            verifier_detail::NodeIndex top;
            verifier_detail::NodeIndex bi;
            if (!verifier_detail::stack_top(stack, &top) || !bi.try_set(top.at(stack.data).id))
                return false;
            const Block& block = fn.blocks[bi.index()];
            range_int<1, __int128_t{UINT32_MAX} + 1> instructions;
            if (!block.insts || !instructions.try_set(block.inst_count)) return false;
            const auto last = instructions - range_constant<1>();
            const Instruction& term = block.insts[last.index()];
            const auto count =
                term.op == Opcode::Br
                    ? 2
                    : (term.op == Opcode::Jmp || term.op == Opcode::YieldHttpRace ? 1 : 0);
            if (term.is_yield() && term.op != Opcode::YieldHttpRace) return false;
            range_int<0, 3> cursor;
            if (!cursor.try_set(bi.at(next_edge))) return false;
            if (cursor == count) {
                bi.at(color) = 2;
                stack.len = top.to<decltype(stack.len)>();
                continue;
            }
            range_int<0, 2> edge;
            if (!edge.try_set(cursor.value())) return false;
            bi.at(next_edge) = (edge + range_constant<1>()).to<u8>();
            decltype(BlockId::id) raw_target = 0;
            if (term.op == Opcode::Br)
                raw_target = edge.at(term.imm.block_targets).id;
            else if (term.op == Opcode::Jmp)
                raw_target = term.imm.block_targets[0].id;
            else {
                range_int<0, kI64ExclusiveEnd> checked_imm;
                if (!checked_imm.try_set(term.imm.i64_val)) return false;
                const auto decoded_state =
                    bounded_remainder<0x10000u>(checked_imm.divided_by<0x100000000LL>().to_u64());
                range_int<1, Function::kMaxResumeBlocks> state;
                if (!state.try_set(decoded_state.value()) || state > fn.yield_count) return false;
                raw_target = state.at(fn.resume_blocks);
            }
            verifier_detail::NodeIndex target;
            if (!target.try_set(raw_target) || target >= blocks.value() || target.at(color) == 1)
                return false;
            if (!target.at(color)) {
                target.at(color) = 1;
                if (!stack.push({target.to<decltype(BlockId::id)>()})) return false;
            }
        }
    }
    return true;
}

[[nodiscard]] static bool collect_phi_predecessors(const Function& fn,
                                                   verifier_detail::PhiPredecessors* predecessors) {
    checked_index_range<verifier_detail::kMaxNodes> source_range;
    if (!checked_index_range<verifier_detail::kMaxNodes>::try_make(fn.block_count, &source_range))
        return false;
    for (const auto source_index : source_range) {
        const Block& source = fn.blocks[source_index.index()];
        if (!source.insts) return false;
        const Instruction* term = source.terminator();
        if (!term) return false;
        const i64 edges = term->op == Opcode::Br ? 2 : term->op == Opcode::Jmp ? 1 : 0;
        const BlockId id{source_index.to<decltype(BlockId::id)>()};
        checked_index_range<2> edge_range;
        if (!checked_index_range<2>::try_make(edges, &edge_range)) return false;
        for (const auto edge : edge_range) {
            const auto raw_target = term->imm.block_targets[edge.index()].id;
            verifier_detail::NodeIndex target;
            if (!target.try_set(raw_target) || target >= fn.block_count) return false;
            auto& incoming = predecessors[target.index()];
            if (incoming.first == id || incoming.second == id) continue;
            if (incoming.first == kNoBlock)
                incoming.first = id;
            else if (incoming.second == kNoBlock)
                incoming.second = id;
            else
                incoming.excess = true;
        }
    }
    return true;
}

VerifyResult verify_function(const Function* fn, u32 function_index, VerifyOptions options) {
    VerifySummary summary{};
    summary.function_count = 1;

    if (fn == nullptr) {
        return verify_fail(summary, VerifyIssueCode::MissingFunction, function_index);
    }
    if (fn->block_count == 0) {
        return verify_fail(summary, VerifyIssueCode::MissingEntry, function_index);
    }
    if (fn->blocks == nullptr) {
        return verify_fail(summary, VerifyIssueCode::MissingBlocks, function_index);
    }

    static constexpr i64 kMaxVerifierBlocks = verifier_detail::kMaxNodes;
    range_int<1, kMaxVerifierBlocks + 1> blocks;
    if (!blocks.try_set(fn->block_count)) {
        return verify_fail(summary, VerifyIssueCode::TooManyBlocks, function_index);
    }
    range_int<0, Function::kMaxResumeBlocks> yields;
    if (!yields.try_set(fn->yield_count)) {
        return verify_fail(
            summary, VerifyIssueCode::TooManyYieldStates, function_index, 0, 0, fn->yield_count);
    }

    if (!jwe_profile_valid(*fn))
        return verify_fail(summary, VerifyIssueCode::InvalidJweProfile, function_index);
    if (!password_prefix_valid(*fn))
        return verify_fail(summary, VerifyIssueCode::InvalidPasswordPrefix, function_index);
    if (!http_call_profile_valid(*fn))
        return verify_fail(summary, VerifyIssueCode::InvalidHttpCallProfile, function_index);

    summary.block_count = fn->block_count;

    struct PhiScratch {
        MmapArena arena{};
        verifier_detail::PhiPredecessors* predecessors = nullptr;
        ~PhiScratch() { arena.destroy(); }
    } phi;
    bool reachable[kMaxVerifierBlocks]{};
    verifier_detail::NodeStack worklist;
    range_int<0, kMaxVerifierBlocks + 1> work_start;
    const auto enqueue = [&](BlockId target) {
        verifier_detail::NodeIndex index;
        if (!index.try_set(target.id) || index >= blocks.value()) return false;
        if (index.at(reachable)) return true;
        index.at(reachable) = true;
        return worklist.push(target);
    };

    range_int<0, kMaxVerifierBlocks + 1> seen_yield_terminators;
    bool seen_yield_next_state[Function::kMaxResumeBlocks]{};
    bool seen_unlowered_http_race_state[Function::kMaxResumeBlocks]{};
    bool has_unlowered_http_race = false;
    range_int<0, 3> unlowered_http_race_count;

    if (fn->yield_count > 0 && (fn->yield_payload == nullptr || fn->yield_kinds == nullptr ||
                                fn->yield_arm_masks == nullptr)) {
        return verify_fail(summary, VerifyIssueCode::MissingYieldMetadata, function_index);
    }

    bool more_blocks = true;
    for (verifier_detail::NodeIndex block_index; more_blocks && block_index < blocks.value();
         more_blocks = block_index.try_set((block_index + range_constant<1>()).value())) {
        const auto bi = block_index.to<decltype(BlockId::id)>();
        const Block& block = fn->blocks[block_index.index()];
        if (block.id.id != bi) {
            return verify_fail(summary, VerifyIssueCode::BlockIdMismatch, function_index, bi);
        }
        if (block.inst_count > 0 && block.insts == nullptr) {
            return verify_fail(summary, VerifyIssueCode::MissingInstructions, function_index, bi);
        }
        if (block.inst_count == 0 || block.terminator() == nullptr) {
            return verify_fail(summary, VerifyIssueCode::MissingTerminator, function_index, bi);
        }
        range_int<1, __int128_t{UINT32_MAX} + 1> instructions;
        if (!instructions.try_set(block.inst_count))
            return verify_fail(summary, VerifyIssueCode::MissingTerminator, function_index, bi);
        const auto last = instructions - range_constant<1>();
        const auto last_index = last.to<decltype(Value::def_inst)>();
        bool more_instructions = true;
        for (range_int<0, UINT32_MAX> instruction; more_instructions && instruction < last.value();
             more_instructions = instruction.try_set((instruction + range_constant<1>()).value())) {
            const auto ii = instruction.to<decltype(Value::def_inst)>();
            if (block.insts[instruction.index()].is_terminator()) {
                return verify_fail(
                    summary, VerifyIssueCode::TerminatorBeforeEnd, function_index, bi, ii);
            }
        }
        more_instructions = true;
        for (range_int<0, UINT32_MAX> instruction;
             more_instructions && instruction < instructions.value();
             more_instructions = instruction.try_set((instruction + range_constant<1>()).value())) {
            const auto ii = instruction.to<decltype(Value::def_inst)>();
            const Instruction& inst = block.insts[instruction.index()];
            if (inst.op == Opcode::YieldHttpRace &&
                (!options.allow_unlowered_http_race || !valid_http_race_instruction(*fn, inst)))
                return verify_fail(
                    summary, VerifyIssueCode::UnsupportedYieldTerminator, function_index, bi, ii);
            if (inst.op == Opcode::Phi) {
                if (!phi.predecessors) {
                    if (phi.arena.init(4096))
                        phi.predecessors =
                            phi.arena.alloc_array<verifier_detail::PhiPredecessors>(blocks);
                    if (!phi.predecessors)
                        return verify_fail(
                            summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
                    if (!collect_phi_predecessors(*fn, phi.predecessors))
                        return verify_fail(
                            summary, VerifyIssueCode::InvalidPhi, function_index, bi, ii);
                }
                if (!verify_phi(*fn, bi, ii, phi.predecessors[bi]))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidPhi, function_index, bi, ii);
            }
            if (inst.op == Opcode::Select) {
                if (inst.extra_operands || inst.operand_count != 3 || inst.result == kNoValue ||
                    inst.result.id >= fn->value_count || !fn->values ||
                    inst.operands[0] == kNoValue || inst.operands[0].id >= fn->value_count ||
                    inst.operands[1] == kNoValue || inst.operands[1].id >= fn->value_count ||
                    inst.operands[2] == kNoValue || inst.operands[2].id >= fn->value_count)
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidPhi, function_index, bi, ii);
                const Type* cond_type = fn->values[inst.operands[0].id].type;
                const Type* then_type = fn->values[inst.operands[1].id].type;
                const Type* else_type = fn->values[inst.operands[2].id].type;
                const Type* res_type = fn->values[inst.result.id].type;
                if (!cond_type || cond_type->kind != TypeKind::Bool || cond_type->inner ||
                    cond_type->struct_def || cond_type->has_int_range ||
                    !verify_phi_types_equal(res_type, then_type) ||
                    !verify_phi_types_equal(res_type, else_type))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidPhi, function_index, bi, ii);
            }
            if (inst.op == Opcode::WsForward || inst.op == Opcode::WsClose) {
                const auto kExactType = [&](ValueId id, TypeKind kind) {
                    if (id == kNoValue || id.id >= fn->value_count || !fn->values) return false;
                    const Type* type = fn->values[id.id].type;
                    return type && type->kind == kind && !type->inner && !type->struct_def;
                };
                const bool kForward = inst.op == Opcode::WsForward;
                if (inst.operand_count != (kForward ? 1u : 2u) || inst.extra_operands ||
                    !kExactType(inst.result, TypeKind::I32) ||
                    (kForward ? !kExactType(inst.operands[0], TypeKind::Str)
                              : (!kExactType(inst.operands[0], TypeKind::I32) &&
                                 !kExactType(inst.operands[0], TypeKind::I64))) ||
                    (kForward ? inst.imm.i32_val != 1 && inst.imm.i32_val != 2
                              : !kExactType(inst.operands[1], TypeKind::Str)))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidWsOutput, function_index, bi, ii);
            }
            if (inst.op == Opcode::WsMessageField) {
                const auto kField = low32_bits(inst.imm.i32_val);
                const auto kFieldId = static_cast<WsMessageFieldId>(kField);
                const bool kBool = ws_message_field_is_bool(kFieldId);
                const TypeKind kExpected = ws_message_field_is_string(kFieldId) ? TypeKind::Str
                                           : kFieldId == WsMessageFieldId::ConnectionRemoteAddr
                                               ? TypeKind::IP
                                           : kBool                                ? TypeKind::Bool
                                           : kFieldId == WsMessageFieldId::Length ? TypeKind::I64
                                                                                  : TypeKind::I32;
                const Type* type = inst.result != kNoValue && inst.result.id < fn->value_count &&
                                           fn->values != nullptr
                                       ? fn->values[inst.result.id].type
                                       : nullptr;
                if (!ws_message_field_valid(kField) || inst.operand_count != 0 || type == nullptr ||
                    type->kind != kExpected || type->inner != nullptr ||
                    type->struct_def != nullptr)
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidWsMessageField, function_index, bi, ii);
            }
            if (!valid_string_instruction(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidStringOperation, function_index, bi, ii);
            if (inst.op == Opcode::StrLength || inst.op == Opcode::Fnv32 ||
                inst.op == Opcode::Fnv64) {
                const auto kExactType = [&](ValueId id, TypeKind kind) {
                    if (id == kNoValue || id.id >= fn->value_count || fn->values == nullptr)
                        return false;
                    const Type* type = fn->values[id.id].type;
                    return type != nullptr && type->kind == kind && type->inner == nullptr &&
                           type->struct_def == nullptr;
                };
                const TypeKind expected_res =
                    inst.op == Opcode::Fnv64 ? TypeKind::I64 : TypeKind::I32;
                if (inst.operand_count != 1 || !kExactType(inst.result, expected_res) ||
                    !kExactType(inst.operand(0), TypeKind::Str))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidStrLength, function_index, bi, ii);
            }
            if (!valid_persistent_scalar(*fn, inst) || !valid_dynamic_timer(*fn, inst) ||
                !valid_cache_notification(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidCacheNotification, function_index, bi, ii);
            if (!valid_collected_instruction(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidStringOperation, function_index, bi, ii);
            if (!valid_bytes_construction(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidStringOperation, function_index, bi, ii);
            if (!valid_integer_operation(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidIntegerOperation, function_index, bi, ii);
            if (inst.result != kNoValue && inst.result.id < fn->value_count && fn->values &&
                !valid_type_shape(fn->values[inst.result.id].type))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidIntegerOperation, function_index, bi, ii);
            if (!valid_integer_parse(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidIntegerParse, function_index, bi, ii);
            if (!valid_bytes_read(*fn, inst) || !valid_bytes_field(*fn, inst))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidBytesSubscript, function_index, bi, ii);
            if (inst.op != Opcode::JwtClaimsValidWithLifetime) continue;
            auto exact_type = [&](ValueId id, TypeKind kind) {
                if (id == kNoValue || id.id >= fn->value_count || fn->values == nullptr)
                    return false;
                const Type* type = fn->values[id.id].type;
                return type != nullptr && type->kind == kind && type->inner == nullptr &&
                       type->struct_def == nullptr;
            };
            bool valid = inst.operand_count == 5 && inst.extra_operands != nullptr &&
                         inst.result != kNoValue && inst.result.id < fn->value_count &&
                         exact_type(inst.result, TypeKind::Bool);
            constexpr TypeKind kOperandTypes[] = {
                TypeKind::Str, TypeKind::Str, TypeKind::Str, TypeKind::I64, TypeKind::I64};
            if (valid) {
                for (const auto oi : ::safecpp::checked_index_range<5>::constant<5>()) {
                    if (!exact_type(inst.operand(oi.to<unsigned>()), kOperandTypes[oi.index()])) {
                        valid = false;
                        break;
                    }
                }
            }
            if (!valid)
                return verify_fail(
                    summary, VerifyIssueCode::InvalidJwtClaimsLifetime, function_index, bi, ii);
        }

        const Instruction& term = block.insts[last.index()];
        if (term.op == Opcode::Br) {
            if (!verify_valid_block_target(*fn, term.imm.block_targets[0])) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidBranchTarget,
                                   function_index,
                                   bi,
                                   last_index,
                                   term.imm.block_targets[0].id);
            }
            if (!verify_valid_block_target(*fn, term.imm.block_targets[1])) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidBranchTarget,
                                   function_index,
                                   bi,
                                   last_index,
                                   term.imm.block_targets[1].id);
            }
        } else if (term.op == Opcode::Jmp) {
            if (!verify_valid_block_target(*fn, term.imm.block_targets[0])) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidJumpTarget,
                                   function_index,
                                   bi,
                                   last_index,
                                   term.imm.block_targets[0].id);
            }
        } else if (term.op == Opcode::RetRedirect) {
            const i64 policy_id = term.imm.i32_val;
            if (term.operand_count != 0 || policy_id <= 0 || policy_id > 0xffff) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidRedirectPolicyId,
                                   function_index,
                                   bi,
                                   last_index,
                                   low32_bits(policy_id));
            }
        } else if (term.is_yield()) {
            if (term.op != Opcode::YieldTimer && term.op != Opcode::YieldHttpRace) {
                return verify_fail(summary,
                                   VerifyIssueCode::UnsupportedYieldTerminator,
                                   function_index,
                                   bi,
                                   last_index,
                                   std::to_underlying(term.op));
            }
            if (term.op == Opcode::YieldHttpRace) {
                if (!options.allow_unlowered_http_race || !valid_http_race_instruction(*fn, term))
                    return verify_fail(summary,
                                       VerifyIssueCode::UnsupportedYieldTerminator,
                                       function_index,
                                       bi,
                                       last_index);
                range_int<0, kI64ExclusiveEnd> checked_imm;
                if (!checked_imm.try_set(term.imm.i64_val))
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       0);
                const u16 next_state =
                    bounded_remainder<0x10000u>(checked_imm.divided_by<0x100000000LL>().to_u64())
                        .to<u16>();
                if (next_state == 0 || next_state > fn->yield_count ||
                    seen_yield_next_state[next_state])
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                range_int<1, Function::kMaxResumeBlocks> state_range;
                if (!state_range.try_set(next_state))
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                const auto yi = state_range - range_constant<1>();
                if (!fn->yield_kinds || !fn->yield_payload || !fn->yield_arm_masks ||
                    fn->yield_kinds[yi.index()] != kUnloweredHttpRaceYieldKind ||
                    fn->yield_payload[yi.index()] != 0 || fn->yield_arm_masks[yi.index()] != 0 ||
                    !valid_http_race_ssa(*fn, term, bi, last_index, next_state) ||
                    !valid_http_race_resume(*fn, term, next_state))
                    return verify_fail(summary,
                                       VerifyIssueCode::YieldMetadataMismatch,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                has_unlowered_http_race = true;
                if (!unlowered_http_race_count.try_set(
                        (unlowered_http_race_count + range_constant<1>()).value()) ||
                    unlowered_http_race_count != 1)
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidHttpCallProfile, function_index);
                seen_unlowered_http_race_state[yi.index()] = true;
                seen_yield_next_state[next_state] = true;
            } else if (term.op == Opcode::YieldTimer) {
                const u8 kind = verify_yield_timer_kind(term);
                if (!verify_valid_yield_kind(kind)) {
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldKind,
                                       function_index,
                                       bi,
                                       last_index,
                                       kind);
                }

                const u16 next_state = verify_yield_timer_next_state(term);
                if (next_state == 0 || next_state > fn->yield_count) {
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                }
                if (seen_yield_next_state[next_state]) {
                    return verify_fail(summary,
                                       VerifyIssueCode::DuplicateYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                }
                range_int<1, Function::kMaxResumeBlocks> state_range;
                if (!state_range.try_set(next_state)) {
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldNextState,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                }
                const auto yi = state_range - range_constant<1>();
                const auto payload = low32_bits(term.imm.i64_val);
                const VerifyRuntimeProtocolCheck runtime_check =
                    VerifyRuntimeProtocolModel::check_yield(kind, payload);
                if (!runtime_check.ok) {
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidYieldRuntimeProtocol,
                                       function_index,
                                       bi,
                                       last_index,
                                       kind,
                                       payload);
                }
                if (fn->yield_kinds[yi.index()] != kind ||
                    fn->yield_payload[yi.index()] != payload) {
                    return verify_fail(summary,
                                       VerifyIssueCode::YieldMetadataMismatch,
                                       function_index,
                                       bi,
                                       last_index,
                                       next_state);
                }
                seen_yield_next_state[next_state] = true;
            }
            if (!seen_yield_terminators.try_set(
                    (seen_yield_terminators + range_constant<1>()).value()))
                return verify_fail(summary, VerifyIssueCode::TooManyYieldStates, function_index);
        } else {
            if (!verifier_detail::add_count<kMaxVerifierBlocks>(&summary.terminal_block_count,
                                                                range_constant<1>()))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
        }
    }

    if (seen_yield_terminators != fn->yield_count) {
        return verify_fail(summary,
                           VerifyIssueCode::YieldCountMismatch,
                           function_index,
                           0,
                           seen_yield_terminators.to<decltype(VerifyIssue::inst_index)>(),
                           fn->yield_count);
    }
    bool more_states = true;
    for (range_int<1, Function::kMaxResumeBlocks> state; more_states && state <= yields.value();
         more_states = state.try_set((state + range_constant<1>()).value())) {
        const auto yi = state.to<decltype(VerifyIssue::inst_index)>();
        if (!state.at(seen_yield_next_state)) {
            return verify_fail(
                summary, VerifyIssueCode::MissingYieldNextState, function_index, 0, yi, yi);
        }
    }
    more_states = true;
    for (range_int<0, Function::kMaxResumeBlocks> state; more_states && state < yields.value();
         more_states = state.try_set((state + range_constant<1>()).value())) {
        const auto yi = state.index();
        if (!verify_valid_yield_kind(fn->yield_kinds[yi])) {
            if (options.allow_unlowered_http_race && seen_unlowered_http_race_state[yi] &&
                fn->yield_kinds[yi] == kUnloweredHttpRaceYieldKind)
                continue;
            decltype(fn->yield_count) yield_index = 0;
            if (!state.to(&yield_index))
                return verify_fail(summary, VerifyIssueCode::TooManyYieldStates, function_index);
            return verify_fail(summary,
                               VerifyIssueCode::InvalidYieldKind,
                               function_index,
                               0,
                               yield_index,
                               fn->yield_kinds[yi]);
        }
    }
    summary.yield_count = fn->yield_count;

    if (!valid_persistent_scalar_slots(*fn)) {
        return verify_fail(summary, VerifyIssueCode::InvalidCacheNotification, function_index);
    }

    if (fn->yield_count > 0 && !fn->has_explicit_resume_blocks && !fn->state_zero_enters_entry) {
        return verify_fail(summary, VerifyIssueCode::MissingYieldResumeMapping, function_index);
    }
    if (fn->state_zero_enters_entry) {
        if (fn->state_zero_entry_block >= fn->block_count ||
            fn->resume_terminal_block >= fn->block_count) {
            return verify_fail(summary, VerifyIssueCode::InvalidStateZeroEntry, function_index);
        }
    }
    if (fn->has_explicit_resume_blocks) {
        if (fn->yield_count >= Function::kMaxResumeBlocks) {
            return verify_fail(summary, VerifyIssueCode::InvalidResumeBlock, function_index);
        }
        more_states = true;
        for (range_int<0, Function::kMaxResumeBlocks> state; more_states && state <= yields.value();
             more_states = state.try_set((state + range_constant<1>()).value())) {
            const auto i = state.to<decltype(VerifyIssue::inst_index)>();
            if (state.at(fn->resume_blocks) >= fn->block_count) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidResumeBlock,
                                   function_index,
                                   0,
                                   i,
                                   fn->resume_blocks[i]);
            }
        }
    }

    u32 reachable_root = fn->blocks[0].id.id;
    if (fn->has_explicit_resume_blocks) {
        reachable_root = fn->resume_blocks[0];
    } else if (fn->state_zero_enters_entry) {
        reachable_root = fn->state_zero_entry_block;
    }
    if (!enqueue({reachable_root}))
        return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);

    while (work_start < worklist.len) {
        verifier_detail::NodeIndex slot;
        verifier_detail::NodeIndex block_index;
        if (!slot.try_set(work_start.value()) || !block_index.try_set(slot.at(worklist.data).id) ||
            !work_start.try_set((work_start + range_constant<1>()).value()) ||
            !verifier_detail::add_count<kMaxVerifierBlocks>(&summary.reachable_block_count,
                                                            range_constant<1>()))
            return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
        const auto bi = block_index.to<decltype(BlockId::id)>();
        const Block& block = fn->blocks[block_index.index()];
        range_int<1, __int128_t{UINT32_MAX} + 1> instructions;
        if (!instructions.try_set(block.inst_count))
            return verify_fail(summary, VerifyIssueCode::MissingTerminator, function_index, bi);
        const auto last = instructions - range_constant<1>();
        const auto last_index = last.to<decltype(Value::def_inst)>();
        const Instruction& term = block.insts[last.index()];
        const auto visit = [&](BlockId target) {
            return verifier_detail::add_count<kMaxVerifierBlocks * 2>(&summary.branch_edge_count,
                                                                      range_constant<1>()) &&
                   enqueue(target);
        };
        if (term.op == Opcode::Br) {
            for (range_int<0, 2> edge;;) {
                if (!visit(edge.at(term.imm.block_targets)))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
                if (!edge.try_set((edge + range_constant<1>()).value())) break;
            }
        } else if (term.op == Opcode::Jmp) {
            if (!visit(term.imm.block_targets[0]))
                return verify_fail(
                    summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
        } else if (term.op == Opcode::YieldTimer || term.op == Opcode::YieldHttpRace) {
            const u16 next_state = verify_yield_timer_next_state(term);
            range_int<1, Function::kMaxResumeBlocks> state;
            if (!state.try_set(next_state) || state > yields.value()) {
                return verify_fail(summary,
                                   VerifyIssueCode::InvalidYieldNextState,
                                   function_index,
                                   bi,
                                   last_index,
                                   next_state);
            }
            if (fn->has_explicit_resume_blocks) {
                if (!visit({state.at(fn->resume_blocks)}))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
            } else if (fn->state_zero_enters_entry) {
                if (!visit({fn->resume_terminal_block}))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
            }
        }
    }

    if (options.require_all_blocks_reachable) {
        more_blocks = true;
        for (verifier_detail::NodeIndex block_index; more_blocks && block_index < blocks.value();
             more_blocks = block_index.try_set((block_index + range_constant<1>()).value())) {
            const auto bi = block_index.to<decltype(BlockId::id)>();
            if (!block_index.at(reachable)) {
                return verify_fail(summary, VerifyIssueCode::UnreachableBlock, function_index, bi);
            }
        }
    }

    // The internal race shape is intentionally verified only through the
    // structural checks above until a runtime YieldHttpRace ABI exists.
    // Do not feed its non-ABI sentinel into the ordinary handler automaton.
    if (has_unlowered_http_race) {
        if (!options.require_all_blocks_reachable)
            return verify_fail(summary, VerifyIssueCode::UnreachableBlock, function_index);
        if (seen_yield_terminators != 1)
            return verify_fail(summary, VerifyIssueCode::InvalidHttpCallProfile, function_index);
        if (!internal_http_race_cfg_acyclic(*fn))
            return verify_fail(summary, VerifyIssueCode::NonYieldingControlCycle, function_index);
        VerifyResult result{};
        result.ok = true;
        result.summary = summary;
        return result;
    }

    auto automaton_storage = make_mapped<VerifyHandlerAutomaton>();
    if (!automaton_storage)
        return verify_fail(summary, VerifyIssueCode::ConcurrentVerificationLimit, function_index);
    auto& automaton = *automaton_storage;
    if (!build_verify_handler_automaton(fn, automaton)) {
        return verify_fail(summary, VerifyIssueCode::InvalidHandlerAutomaton, function_index);
    }
    const VerifyHandlerCheckResult automaton_check = verify_handler_automaton(automaton);
    if (!automaton_check.ok) {
        const VerifyIssueCode code =
            automaton_check.issue.code == VerifyHandlerCheckIssueCode::NonYieldingCycle
                ? VerifyIssueCode::NonYieldingControlCycle
                : VerifyIssueCode::InvalidHandlerAutomaton;
        return verify_fail(summary,
                           code,
                           function_index,
                           automaton_check.issue.node_index,
                           0,
                           automaton_check.issue.target_index);
    }
    const VerifyHandlerCheckResult runtime_state_check = verify_handler_runtime_states(automaton);
    if (!runtime_state_check.ok) {
        return verify_fail(summary,
                           VerifyIssueCode::InvalidRuntimeStateModel,
                           function_index,
                           runtime_state_check.issue.node_index,
                           0,
                           runtime_state_check.issue.target_index);
    }

    const auto* environment =
        options.environment && options.environment->function_index == function_index
            ? options.environment
            : nullptr;
    if (fn->yield_count || environment) {
        const auto concurrent = verify_handler_concurrency(automaton,
                                                           reachable_root,
                                                           function_index,
                                                           summary,
                                                           options.concurrency_limits,
                                                           environment);
        if (!concurrent.ok) return concurrent;
    }

    VerifyResult result{};
    result.ok = true;
    result.summary = summary;
    return result;
}

namespace {

[[nodiscard]] bool add_function_summary(VerifySummary& total, const VerifySummary& function) {
    VerifySummary next = total;
    if (!verifier_detail::add_count<UINT32_MAX>(&next.block_count,
                                                range_int{function.block_count}) ||
        !verifier_detail::add_count<UINT32_MAX>(&next.reachable_block_count,
                                                range_int{function.reachable_block_count}) ||
        !verifier_detail::add_count<UINT32_MAX>(&next.terminal_block_count,
                                                range_int{function.terminal_block_count}) ||
        !verifier_detail::add_count<UINT32_MAX>(&next.yield_count,
                                                range_int{function.yield_count}) ||
        !verifier_detail::add_count<UINT32_MAX>(&next.branch_edge_count,
                                                range_int{function.branch_edge_count}))
        return false;
    total = next;
    return true;
}

VerifyResult verify_module_impl(const Module& mod,
                                VerifyOptions options,
                                bool internal_strict_local_response_propagation) {
    VerifySummary summary{};
    summary.function_count = mod.func_count;
    if (options.environment && options.environment->function_index >= mod.func_count)
        return verify_fail(summary,
                           VerifyIssueCode::ConcurrentProtocolFailure,
                           options.environment->function_index);

    static_assert(kRouteMethodSlots == kStrictLocalResponseMethodSlots);
    const bool has_exact_strict_local_response_inventory =
        exact_strict_local_response_inventory_present(
            mod.exact_strict_local_response_bindings,
            mod.exact_strict_local_response_binding_count);
    bool has_pre_route_metadata = false;
    bool pre_route_referenced[kMaxStrictLocalResponsePolicies]{};
    if (mod.pre_route_policy_ids[kRouteMethodAny] != 0)
        return verify_fail(summary, VerifyIssueCode::InvalidPreRoutePolicyId, 0);
    for (::safecpp::range_int<1, __int128_t{kStrictLocalResponseMethodSlots} + 1> slot;
         slot < kStrictLocalResponseMethodSlots;
         ++slot) {
        const u16 id = mod.pre_route_policy_ids[slot.index()];
        if (id == 0) continue;
        has_pre_route_metadata = true;
        range_int<1, kMaxStrictLocalResponsePolicies + 1> policy_id;
        if (mod.strict_local_response_policy_count > kMaxStrictLocalResponsePolicies ||
            !policy_id.try_set(id) || policy_id > mod.strict_local_response_policy_count)
            return verify_fail(summary, VerifyIssueCode::InvalidPreRoutePolicyId, 0);
        const auto index = policy_id - range_constant<1>();
        if (index.at(pre_route_referenced) ||
            (slot == kRouteMethodHead && index.at(mod.strict_local_response_policies).head_mode !=
                                             StrictLocalResponseHeadMode::SuppressBody))
            return verify_fail(summary, VerifyIssueCode::InvalidPreRoutePolicyId, 0);
        index.at(pre_route_referenced) = true;
    }
    const bool unmatched_table_valid =
        internal_strict_local_response_propagation
            ? strict_local_response_policy_table_valid_for_internal_propagation(
                  mod.strict_local_response_policies,
                  mod.strict_local_response_policy_count,
                  mod.unmatched_policy_ids)
            : strict_local_response_policy_table_valid(mod.strict_local_response_policies,
                                                       mod.strict_local_response_policy_count,
                                                       mod.unmatched_policy_ids);
    const auto unmatched_suppresses_body = [&](u16 id) {
        if (id == 0) return true;
        range_int<1, kMaxStrictLocalResponsePolicies + 1> policy_id;
        return policy_id.try_set(id) && policy_id <= mod.strict_local_response_policy_count &&
               (policy_id - range_constant<1>()).at(mod.strict_local_response_policies).head_mode ==
                   StrictLocalResponseHeadMode::SuppressBody;
    };
    if (!has_pre_route_metadata && !has_exact_strict_local_response_inventory &&
        (!unmatched_table_valid ||
         !unmatched_suppresses_body(mod.unmatched_policy_ids[kRouteMethodAny]) ||
         !unmatched_suppresses_body(mod.unmatched_policy_ids[kRouteMethodHead])))
        return verify_fail(summary, VerifyIssueCode::InvalidUnmatchedPolicyId, 0);
    const bool source_table_valid =
        internal_strict_local_response_propagation
            ? strict_local_response_source_table_valid_for_internal_propagation(
                  mod.strict_local_response_policies,
                  mod.strict_local_response_policy_count,
                  mod.pre_route_policy_ids,
                  mod.unmatched_policy_ids,
                  mod.exact_strict_local_response_bindings,
                  mod.exact_strict_local_response_binding_count,
                  kMaxExactStrictLocalResponseBindings)
            : strict_local_response_source_table_valid(
                  mod.strict_local_response_policies,
                  mod.strict_local_response_policy_count,
                  mod.pre_route_policy_ids,
                  mod.unmatched_policy_ids,
                  mod.exact_strict_local_response_bindings,
                  mod.exact_strict_local_response_binding_count,
                  kMaxExactStrictLocalResponseBindings);
    if (!source_table_valid)
        return verify_fail(summary, VerifyIssueCode::InvalidExactStrictLocalResponseBinding, 0);

    if (!redirect_policy_table_valid(mod.redirect_policies, mod.redirect_policy_count))
        return verify_fail(summary, VerifyIssueCode::InvalidRedirectPolicyId, 0);

    if (mod.response_policy_count > kMaxResponsePolicies ||
        mod.failure_policy_count > kMaxForwardFailurePolicies ||
        mod.policy_bundle_count > kMaxForwardFailurePolicies)
        return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
    bool module_has_response_read_timeout = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < mod.policy_bundle_count; ++i) {
        const auto& bundle = mod.policy_bundles[i.index()];
        const u8 seconds = bundle.response_read_timeout_seconds;
        if ((bundle.response_policy_id != 0 &&
             (bundle.response_policy_id > mod.response_policy_count ||
              !response_policy_spec_valid(
                  mod.response_policies[one_based_index(bundle.response_policy_id)]))) ||
            (bundle.failure_policy_id != 0 &&
             (bundle.failure_policy_id > mod.failure_policy_count ||
              !forward_failure_policy_spec_valid(
                  mod.failure_policies[one_based_index(bundle.failure_policy_id)]))) ||
            (seconds != 0 && !response_read_timeout_seconds_valid(seconds)) ||
            !forward_response_buffering_mode_valid(bundle.response_buffering) ||
            (seconds == 0 && bundle.failure_policy_id == 0) ||
            // `header_order: .upstream` is ordinary-forward-only (see
            // analyze.cc, compile_to_config.h, and route_table.h): it never
            // carries response read timing, response buffering, or a timeout
            // failure policy. Repeat that invariant here so a hand-built
            // module that skipped analyze cannot verify successfully with a
            // bundle the deadline/buffering helpers assume never exists.
            (bundle.response_policy_id != 0 &&
             bundle.response_policy_id <= mod.response_policy_count &&
             mod.response_policies[one_based_index(bundle.response_policy_id)].header_order ==
                 ResponsePolicyHeaderOrder::Upstream &&
             (seconds != 0 || bundle.response_buffering != ForwardResponseBufferingMode::None ||
              bundle.timeout_failure_policy_id != 0)) ||
            // Envoy H1 status 503 / header_order: .lengthTypeDateServer is
            // ordinary connect-failure-only (see analyze.cc,
            // compile_to_config.h, and route_table.h): the runtime's
            // response-read-deadline preflight hard-requires the default
            // failure policy's status to be 502 and closes the downstream
            // connection on mismatch, so a bundle pairing this layout with a
            // response read timeout would drop every matching request. This
            // is the fourth trust boundary (verify_module), so reject the
            // same combination a hand-built module could otherwise slip past
            // verification only to be refused later by
            // populate_verified_route_config.
            (bundle.failure_policy_id != 0 &&
             bundle.failure_policy_id <= mod.failure_policy_count &&
             mod.failure_policies[one_based_index(bundle.failure_policy_id)].header_order ==
                 FailurePolicyHeaderOrder::LengthTypeDateServer &&
             seconds != 0))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
        if (bundle.response_buffering != ForwardResponseBufferingMode::None &&
            (!forward_response_buffering_uses_content_length_machinery(bundle.response_buffering) ||
             !response_read_timeout_seconds_valid(seconds) || bundle.response_policy_id == 0 ||
             bundle.failure_policy_id == 0 || bundle.timeout_failure_policy_id == 0 ||
             bundle.timeout_failure_policy_id > mod.failure_policy_count ||
             !complete_content_length_buffering_policies_valid(
                 mod.response_policies[one_based_index(bundle.response_policy_id)],
                 mod.failure_policies[one_based_index(bundle.failure_policy_id)],
                 mod.failure_policies[one_based_index(bundle.timeout_failure_policy_id)])))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
        if (bundle.timeout_failure_policy_id != 0) {
            if (bundle.response_policy_id == 0 || bundle.failure_policy_id == 0 ||
                bundle.timeout_failure_policy_id > mod.failure_policy_count ||
                !forward_timeout_failure_policy_spec_valid(
                    mod.failure_policies[one_based_index(bundle.timeout_failure_policy_id)]))
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
            const bool response_suppress =
                mod.response_policies[one_based_index(bundle.response_policy_id)].head_mode ==
                ResponsePolicyHeadMode::SuppressBody;
            const bool failure_suppress =
                mod.failure_policies[one_based_index(bundle.failure_policy_id)].head_mode ==
                FailurePolicyHeadMode::SuppressBody;
            const bool timeout_suppress =
                mod.failure_policies[one_based_index(bundle.timeout_failure_policy_id)].head_mode ==
                FailurePolicyHeadMode::SuppressBody;
            if (response_suppress != failure_suppress || failure_suppress != timeout_suppress)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
        }
        if (seconds != 0) module_has_response_read_timeout = true;
    }

    if (mod.upstream_count > Module::kMaxUpstreams)
        return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
    for (range_int<0, Module::kMaxUpstreams + 1> i; i < mod.upstream_count;) {
        const auto& up = mod.upstreams[i.index()];
        BackendSlot extra;
        if (!extra.try_set(up.extra_count) || range_int{up.weight_count} > kMaxStaticBackends ||
            (!up.has_address && (up.extra_count || up.weight_count || up.failover_mask)) ||
            (up.weight_count &&
             range_int{up.weight_count} != (extra + range_constant<1>()).value()))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
        BackendCount count;
        if (!count.try_set(up.has_address ? (extra + range_constant<1>()).value() : 0) ||
            range_int{up.failover_mask & backend_low_mask(count)}.value() !=
                range_int{up.failover_mask}.value())
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
        if (!i.try_set((i + range_constant<1>()).value()))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, 0);
    }

    if (mod.func_count > 0 && mod.functions == nullptr) {
        return verify_fail(summary, VerifyIssueCode::MissingFunction, 0);
    }

    bool more_functions = true;
    for (range_int<0, UINT32_MAX> function_index; more_functions && function_index < mod.func_count;
         more_functions = function_index.try_set((function_index + range_constant<1>()).value())) {
        const auto fi = function_index.to<decltype(VerifyIssue::function_index)>();
        const Function& fn = mod.functions[function_index.index()];
        if (fn.forward_post_to_put > 1 ||
            (fn.forward_post_to_put &&
             (fn.http_method != kRouteMethodPost || fn.is_timer || fn.yield_count ||
              fn.rate_limit.count || fn.throttle_down_bps || fn.request_body_limit ||
              fn.http_cache_ttl || fn.forward_preflight_mode != ForwardPreflightMode::None ||
              fn.preflight_forward_policy_bundle_id)))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        if (fn.http_cache_ttl > 86400 || (fn.http_cache_ttl && (fn.http_method != kRouteMethodGet ||
                                                                fn.is_timer || fn.yield_count)))
            return verify_fail(summary, VerifyIssueCode::InvalidHttpCachePolicy, fi);
        if (!fn.compress.valid())
            return verify_fail(summary, VerifyIssueCode::InvalidHttpCachePolicy, fi);
        const ForwardPreflightMode preflight_mode = fn.forward_preflight_mode;
        const u16 preflight_id = fn.preflight_forward_policy_bundle_id;
        if (!forward_preflight_mode_valid(preflight_mode) ||
            !forward_preflight_metadata_is_verified_runtime_safe(preflight_mode, preflight_id))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        const bool eager_preflight = preflight_mode == ForwardPreflightMode::EagerDirect;
        const bool deferred_preflight =
            preflight_mode == ForwardPreflightMode::AfterCanonicalSelection;
        const bool framing_preflight =
            preflight_mode == ForwardPreflightMode::AfterRequestFramingSelection;
        const bool has_preflight = eager_preflight || deferred_preflight || framing_preflight;
        range_int<1, kMaxForwardFailurePolicies + 1> preflight;
        if (has_preflight &&
            (!preflight.try_set(preflight_id) || preflight > mod.policy_bundle_count ||
             !response_read_timeout_seconds_valid(
                 mod.policy_bundles[(preflight - range_constant<1>()).index()]
                     .response_read_timeout_seconds)))
            return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);

        const Instruction* sole_timeout_ret = nullptr;
        u32 sole_timeout_block = 0;
        // Only 0, 1, 2 and more-than-two are observed by the shape checks.
        range_int<0, 4> timeout_ret_count;
        auto const_i32 = [&](ValueId id, i32* out) {
            if (out == nullptr || id == kNoValue || id.id >= fn.value_count || fn.values == nullptr)
                return false;
            const Value& value = fn.values[id.id];
            if (value.def_block.id >= fn.block_count || fn.blocks == nullptr) return false;
            const Block& block = fn.blocks[value.def_block.id];
            if (block.insts == nullptr || value.def_inst >= block.inst_count) return false;
            const Instruction& def = block.insts[value.def_inst];
            if (def.op != Opcode::ConstI32 || def.result != id || def.operand_count != 0)
                return false;
            *out = def.imm.i32_val;
            return true;
        };
        bool more_blocks = true;
        for (range_int<0, UINT32_MAX> block_index; more_blocks && block_index < fn.block_count;
             more_blocks = block_index.try_set((block_index + range_constant<1>()).value())) {
            const auto bi = block_index.to<decltype(BlockId::id)>();
            const Block& block = fn.blocks[block_index.index()];
            if (block.insts == nullptr) continue;
            bool more_instructions = true;
            for (range_int<0, UINT32_MAX> instruction;
                 more_instructions && instruction < block.inst_count;
                 more_instructions =
                     instruction.try_set((instruction + range_constant<1>()).value())) {
                const auto ii = instruction.to<decltype(Value::def_inst)>();
                const Instruction& inst = block.insts[instruction.index()];
                range_int<0, Module::kMaxCacheInstances> cache_id;
                if (inst.op == Opcode::CacheNotify &&
                    (!cache_id.try_set(inst.imm.i32_val) || cache_id >= mod.cache_instance_count))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidCacheNotification, fi, bi, ii);
                if (inst.op == Opcode::RetForward || inst.op == Opcode::RetForwardBundle) {
                    range_int<0, (__int128_t{kMaxForwardSites} + 1) * 256> encoded_range;
                    if (!encoded_range.try_set(inst.imm.i32_val))
                        return verify_fail(
                            summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                    const auto encoded = encoded_range.to_u64();
                    const ForwardLoadBalance lb{
                        encoded_range.divided_by<256>().to<u16>(),
                        LoadBalancePolicy{bounded_remainder<256>(encoded).to<u8>()}};
                    if (!forward_load_balance_valid(lb))
                        return verify_fail(
                            summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                    if (lb.policy == LoadBalancePolicy::ConsistentHash) {
                        i32 ch_upstream = -1;
                        range_int<0, __int128_t{UINT32_MAX} + 1> hashes;
                        bool more_before = true;
                        for (range_int<0, UINT32_MAX> before;
                             more_before && before < instruction.value();
                             more_before = before.try_set((before + range_constant<1>()).value())) {
                            if (block.insts[before.index()].op == Opcode::ReqSetHash &&
                                !hashes.try_set((hashes + range_constant<1>()).value()))
                                return verify_fail(
                                    summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                        }
                        if (hashes != 1 || inst.operand_count == 0 ||
                            !const_i32(inst.operand(0), &ch_upstream) || ch_upstream < 0 ||
                            range_int{ch_upstream}.max(range_constant<0>()).to_u64() >=
                                mod.upstream_count)
                            return verify_fail(
                                summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                        const auto& up = mod.upstreams[ch_upstream];
                        if (!up.has_address || !up.port ||
                            range_int{up.extra_count} > rir::Module::Upstream::kMaxExtraBackends)
                            return verify_fail(
                                summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < up.extra_count; ++i) {
                            if (!up.extra_ports[i.index()] ||
                                (up.extra_ips[i.index()] == up.ip &&
                                 up.extra_ports[i.index()] == up.port))
                                return verify_fail(
                                    summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < i.to<unsigned>();
                                 ++j)
                                if (up.extra_ips[i.index()] == up.extra_ips[j.index()] &&
                                    up.extra_ports[i.index()] == up.extra_ports[j.index()])
                                    return verify_fail(summary,
                                                       VerifyIssueCode::InvalidForwardPreflight,
                                                       fi,
                                                       bi,
                                                       ii);
                        }
                    }
                }
                if (inst.op != Opcode::RetForwardBundle) continue;
                if (inst.operand_count != 3)
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                i32 upstream = -1;
                i32 request_policy = -1;
                i32 bundle_id = -1;
                const bool static_operands =
                    const_i32(inst.operand(0), &upstream) &&
                    const_i32(inst.operand(1), &request_policy) &&
                    const_i32(inst.operand(2), &bundle_id) && upstream >= 0 &&
                    range_int{upstream}.max(range_constant<0>()).to_u64() < mod.upstream_count &&
                    request_policy >= 0 && request_policy <= 0xffff &&
                    (request_policy == 0 ||
                     request_policy_is_supported(
                         bounded_remainder<0x10000u>(
                             range_int{request_policy}.max(range_constant<0>()).to_u64())
                             .to<u16>())) &&
                    bundle_id > 0 &&
                    range_int{bundle_id}.max(range_constant<0>()).to_u64() <=
                        mod.policy_bundle_count;
                if (!static_operands) {
                    if (has_preflight || module_has_response_read_timeout)
                        return verify_fail(
                            summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                    continue;
                }
                range_int<1, kMaxForwardFailurePolicies + 1> bundle;
                if (!bundle.try_set(bundle_id))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                const auto bundle_slot = bundle - range_constant<1>();
                const bool duration = response_read_timeout_seconds_valid(
                    mod.policy_bundles[bundle_slot.index()].response_read_timeout_seconds);
                if (!duration) continue;
                const auto& policy_bundle = mod.policy_bundles[bundle_slot.index()];
                const auto request_policy_id =
                    bounded_remainder<0x10000u>(
                        range_int{request_policy}.max(range_constant<0>()).to_u64())
                        .to<u16>();
                const bool fixed_upload_head_policy =
                    policy_bundle.response_buffering == ForwardResponseBufferingMode::None &&
                    fixed_upload_head_route_method_is_admitted(fn.http_method) &&
                    fixed_upload_head_request_policy_is_admitted(request_policy_id) &&
                    policy_bundle.response_policy_id != 0 &&
                    policy_bundle.response_policy_id <= mod.response_policy_count &&
                    policy_bundle.failure_policy_id != 0 &&
                    policy_bundle.failure_policy_id <= mod.failure_policy_count &&
                    policy_bundle.timeout_failure_policy_id != 0 &&
                    policy_bundle.timeout_failure_policy_id <= mod.failure_policy_count &&
                    fixed_upload_head_timeout_policies_valid(
                        mod.response_policies[one_based_index(policy_bundle.response_policy_id)],
                        mod.failure_policies[one_based_index(policy_bundle.failure_policy_id)],
                        mod.failure_policies[one_based_index(
                            policy_bundle.timeout_failure_policy_id)]);
                if (!response_read_deadline_request_policy_is_admitted(request_policy_id) &&
                    !fixed_upload_head_policy &&
                    !(forward_response_buffering_uses_content_length_machinery(
                          policy_bundle.response_buffering) &&
                      fn.http_method == kRouteMethodGet &&
                      request_policy_id ==
                          std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab)))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                const auto buffering = policy_bundle.response_buffering;
                const bool complete_policy =
                    complete_content_length_request_policy_is_admitted(request_policy_id) ||
                    (fn.http_method == kRouteMethodGet &&
                     request_policy_id ==
                         std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab));
                if (buffering != ForwardResponseBufferingMode::None &&
                    (!forward_response_buffering_uses_content_length_machinery(buffering) ||
                     !complete_content_length_route_method_is_admitted(fn.http_method) ||
                     request_policy < 0 || request_policy > 0xffff || !complete_policy))
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidForwardPreflight, fi, bi, ii);
                if (!has_preflight || bundle_id != range_int{preflight_id}.value() ||
                    (sole_timeout_ret != nullptr && !framing_preflight))
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidForwardPreflight,
                                       fi,
                                       bi,
                                       ii,
                                       bundle.to<unsigned>());
                sole_timeout_ret = &inst;
                sole_timeout_block = bi;
                timeout_ret_count =
                    (timeout_ret_count + range_constant<1>()).min(range_constant<3>());
            }
        }
        if (eager_preflight) {
            if (sole_timeout_ret == nullptr || timeout_ret_count != 1 || fn.is_timer ||
                fn.block_count != 1 || sole_timeout_block != 0 || fn.blocks == nullptr ||
                fn.blocks[0].inst_count < 4 || fn.yield_count != 0 || fn.state_zero_enters_entry ||
                fn.has_explicit_resume_blocks || fn.rate_limit.count != 0 ||
                fn.throttle_down_bps != 0 || fn.request_body_limit != 0 || fn.http_cache_ttl != 0)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const Block& block = fn.blocks[0];
            range_int<4, __int128_t{UINT32_MAX} + 1> instructions;
            if (!instructions.try_set(block.inst_count))
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const auto last = instructions - range_constant<1>();
            bool more_instructions = true;
            for (range_int<0, UINT32_MAX> instruction;
                 more_instructions && instruction < last.value();
                 more_instructions =
                     instruction.try_set((instruction + range_constant<1>()).value())) {
                const auto ii = instruction.to<decltype(Value::def_inst)>();
                if (block.insts[instruction.index()].op != Opcode::ConstI32)
                    return verify_fail(
                        summary, VerifyIssueCode::InvalidForwardPreflight, fi, 0, ii);
            }
            if (&block.insts[last.index()] != sole_timeout_ret)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        }
        if (framing_preflight) {
            const bool head_framing = fn.http_method == kRouteMethodHead;
            const bool get_framing = fn.http_method == kRouteMethodGet;
            if (timeout_ret_count != 2 || fn.is_timer || (!head_framing && !get_framing) ||
                fn.block_count != 3 || fn.blocks == nullptr || fn.values == nullptr ||
                fn.block_cap < fn.block_count || fn.value_count != 7 ||
                fn.value_cap < fn.value_count || fn.yield_count != 0 ||
                fn.state_zero_enters_entry || fn.has_explicit_resume_blocks ||
                fn.rate_limit.count != 0 || fn.throttle_down_bps != 0 ||
                fn.request_body_limit != 0 || fn.http_cache_ttl != 0)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const Block& entry = fn.blocks[0];
            const Block& then_block = fn.blocks[1];
            const Block& else_block = fn.blocks[2];
            if (entry.id.id != 0 || then_block.id.id != 1 || else_block.id.id != 2 ||
                entry.insts == nullptr || then_block.insts == nullptr ||
                else_block.insts == nullptr || entry.inst_count != 2 ||
                then_block.inst_count != 4 || else_block.inst_count != 4)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            auto exact_result = [&](const Instruction& inst, u32 block_id, u32 inst_id) {
                return inst.result != kNoValue && inst.result.id < fn.value_count &&
                       fn.values[inst.result.id].def_block.id == block_id &&
                       fn.values[inst.result.id].def_inst == inst_id;
            };
            auto exact_primitive_result =
                [&](const Instruction& inst, u32 block_id, u32 inst_id, TypeKind kind) {
                    if (!exact_result(inst, block_id, inst_id)) return false;
                    const Type* type = fn.values[inst.result.id].type;
                    return type != nullptr && type->kind == kind && type->inner == nullptr &&
                           type->struct_def == nullptr;
                };
            const Instruction& has_content_length = entry.insts[0];
            const Instruction& branch = entry.insts[1];
            const bool entry_shape =
                has_content_length.op == Opcode::ReqHasContentLength &&
                has_content_length.operand_count == 0 && exact_result(has_content_length, 0, 0) &&
                branch.op == Opcode::Br && branch.result == kNoValue && branch.operand_count == 1 &&
                branch.operand(0).id == has_content_length.result.id &&
                branch.imm.block_targets[0].id == 1 && branch.imm.block_targets[1].id == 2 &&
                exact_primitive_result(has_content_length, 0, 0, TypeKind::Bool);
            const auto& preflight_bundle = (preflight - range_constant<1>()).at(mod.policy_bundles);
            auto exact_forward = [&](const Block& block,
                                     RequestPolicyId expected_policy,
                                     ForwardResponseBufferingMode expected_buffering) {
                const Instruction& upstream = block.insts[0];
                const Instruction& request_policy = block.insts[1];
                const Instruction& bundle = block.insts[2];
                const Instruction& forward = block.insts[3];
                return upstream.op == Opcode::ConstI32 && upstream.operand_count == 0 &&
                       exact_primitive_result(upstream, block.id.id, 0, TypeKind::I32) &&
                       upstream.imm.i32_val >= 0 &&
                       range_int{upstream.imm.i32_val}.max(range_constant<0>()).to_u64() <
                           mod.upstream_count &&
                       request_policy.op == Opcode::ConstI32 && request_policy.operand_count == 0 &&
                       exact_primitive_result(request_policy, block.id.id, 1, TypeKind::I32) &&
                       request_policy.imm.i32_val ==
                           range_int{std::to_underlying(expected_policy)}.value() &&
                       bundle.op == Opcode::ConstI32 && bundle.operand_count == 0 &&
                       exact_primitive_result(bundle, block.id.id, 2, TypeKind::I32) &&
                       bundle.imm.i32_val == range_int{preflight_id}.value() &&
                       forward.op == Opcode::RetForwardBundle && forward.result == kNoValue &&
                       forward.operand_count == 3 && forward.operand(0).id == upstream.result.id &&
                       forward.operand(1).id == request_policy.result.id &&
                       forward.operand(2).id == bundle.result.id &&
                       (expected_buffering == ForwardResponseBufferingMode::None
                            ? preflight_bundle.response_buffering ==
                                  ForwardResponseBufferingMode::None
                            : forward_response_buffering_uses_content_length_machinery(
                                  preflight_bundle.response_buffering)) &&
                       (expected_buffering == ForwardResponseBufferingMode::None ||
                        (get_framing && preflight_bundle.response_policy_id != 0 &&
                         preflight_bundle.failure_policy_id != 0 &&
                         preflight_bundle.timeout_failure_policy_id != 0 &&
                         complete_content_length_buffering_policies_valid(
                             mod.response_policies[one_based_index(
                                 preflight_bundle.response_policy_id)],
                             mod.failure_policies[one_based_index(
                                 preflight_bundle.failure_policy_id)],
                             mod.failure_policies[one_based_index(
                                 preflight_bundle.timeout_failure_policy_id)])));
            };
            const bool exact_head =
                head_framing &&
                exact_forward(then_block,
                              RequestPolicyId::Http11FixedStripContentLengthAfterHost,
                              ForwardResponseBufferingMode::None) &&
                exact_forward(else_block,
                              RequestPolicyId::Http11FixedStrip,
                              ForwardResponseBufferingMode::None);
            const bool exact_get =
                get_framing &&
                exact_forward(then_block,
                              RequestPolicyId::Http11FixedStrip,
                              ForwardResponseBufferingMode::CompleteContentLength) &&
                exact_forward(else_block,
                              RequestPolicyId::Http11FixedTrimSpPreserveHtab,
                              ForwardResponseBufferingMode::CompleteContentLength);
            if (!entry_shape || (!exact_head && !exact_get) ||
                then_block.insts[0].imm.i32_val != else_block.insts[0].imm.i32_val ||
                (get_framing && !forward_response_buffering_uses_content_length_machinery(
                                    preflight_bundle.response_buffering)) ||
                (head_framing &&
                 preflight_bundle.response_buffering != ForwardResponseBufferingMode::None))
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        }
        if (deferred_preflight) {
            if (sole_timeout_ret == nullptr || timeout_ret_count != 1 || fn.is_timer ||
                fn.http_method == kRouteMethodAny ||
                !complete_content_length_route_method_is_admitted(fn.http_method) ||
                fn.block_count != 3 || fn.blocks == nullptr || fn.values == nullptr ||
                fn.block_cap < fn.block_count || fn.value_count != 6 ||
                fn.value_cap < fn.value_count || fn.yield_count != 0 ||
                fn.state_zero_enters_entry || fn.has_explicit_resume_blocks ||
                fn.rate_limit.count != 0 || fn.throttle_down_bps != 0 ||
                fn.request_body_limit != 0 || fn.http_cache_ttl != 0)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const Block& entry = fn.blocks[0];
            const Block& then_block = fn.blocks[1];
            const Block& else_block = fn.blocks[2];
            if (entry.id.id != 0 || then_block.id.id != 1 || else_block.id.id != 2 ||
                entry.insts == nullptr || then_block.insts == nullptr ||
                else_block.insts == nullptr || entry.inst_count != 4 ||
                then_block.inst_count != 1 || else_block.inst_count != 4)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const Instruction& path = entry.insts[0];
            const Instruction& literal = entry.insts[1];
            const Instruction& eq = entry.insts[2];
            const Instruction& branch = entry.insts[3];
            const Instruction& redirect = then_block.insts[0];
            const Instruction& upstream = else_block.insts[0];
            const Instruction& request_policy = else_block.insts[1];
            const Instruction& bundle = else_block.insts[2];
            const Instruction& forward = else_block.insts[3];
            auto exact_result = [&](const Instruction& inst, u32 block_id, u32 inst_id) {
                return inst.result != kNoValue && inst.result.id < fn.value_count &&
                       fn.values[inst.result.id].def_block.id == block_id &&
                       fn.values[inst.result.id].def_inst == inst_id;
            };
            auto exact_primitive_result =
                [&](const Instruction& inst, u32 block_id, u32 inst_id, TypeKind kind) {
                    if (!exact_result(inst, block_id, inst_id)) return false;
                    const Type* type = fn.values[inst.result.id].type;
                    return type != nullptr && type->kind == kind && type->inner == nullptr &&
                           type->struct_def == nullptr;
                };
            const bool entry_shape =
                path.op == Opcode::ReqPathOnly && path.operand_count == 0 &&
                exact_result(path, 0, 0) && literal.op == Opcode::ConstStr &&
                literal.operand_count == 0 && exact_result(literal, 0, 1) &&
                (literal.imm.str_val.len.value() == 0 || literal.imm.str_val.ptr != nullptr) &&
                eq.op == Opcode::CmpEq && eq.operand_count == 2 && exact_result(eq, 0, 2) &&
                eq.operand(0).id == path.result.id && eq.operand(1).id == literal.result.id &&
                branch.op == Opcode::Br && branch.result == kNoValue && branch.operand_count == 1 &&
                branch.operand(0).id == eq.result.id && branch.imm.block_targets[0].id == 1 &&
                branch.imm.block_targets[1].id == 2;
            const bool result_types = exact_primitive_result(path, 0, 0, TypeKind::Str) &&
                                      exact_primitive_result(literal, 0, 1, TypeKind::Str) &&
                                      exact_primitive_result(eq, 0, 2, TypeKind::Bool) &&
                                      exact_primitive_result(upstream, 2, 0, TypeKind::I32) &&
                                      exact_primitive_result(request_policy, 2, 1, TypeKind::I32) &&
                                      exact_primitive_result(bundle, 2, 2, TypeKind::I32);
            range_int<1, kMaxRedirectPolicies + 1> redirect_id;
            const bool redirect_shape =
                redirect.op == Opcode::RetRedirect && redirect.result == kNoValue &&
                redirect.operand_count == 0 && redirect_id.try_set(redirect.imm.i32_val) &&
                redirect_id <= mod.redirect_policy_count &&
                redirect_policy_spec_valid(
                    (redirect_id - range_constant<1>()).at(mod.redirect_policies));
            const bool forward_shape =
                upstream.op == Opcode::ConstI32 && upstream.operand_count == 0 &&
                exact_result(upstream, 2, 0) && upstream.imm.i32_val >= 0 &&
                range_int{upstream.imm.i32_val}.max(range_constant<0>()).to_u64() <
                    mod.upstream_count &&
                request_policy.op == Opcode::ConstI32 && request_policy.operand_count == 0 &&
                exact_result(request_policy, 2, 1) && request_policy.imm.i32_val >= 0 &&
                request_policy.imm.i32_val <= 0xffff &&
                (complete_content_length_request_policy_is_admitted(
                     bounded_remainder<0x10000u>(
                         range_int{request_policy.imm.i32_val}.max(range_constant<0>()).to_u64())
                         .to<u16>()) ||
                 (fn.http_method == kRouteMethodGet &&
                  bounded_remainder<0x10000u>(
                      range_int{request_policy.imm.i32_val}.max(range_constant<0>()).to_u64())
                          .to<u16>() ==
                      std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab))) &&
                bundle.op == Opcode::ConstI32 && bundle.operand_count == 0 &&
                exact_result(bundle, 2, 2) &&
                bundle.imm.i32_val == range_int{preflight_id}.value() &&
                forward.op == Opcode::RetForwardBundle && forward.result == kNoValue &&
                forward.operand_count == 3 && forward.operand(0).id == upstream.result.id &&
                forward.operand(1).id == request_policy.result.id &&
                forward.operand(2).id == bundle.result.id && &forward == sole_timeout_ret &&
                forward_response_buffering_uses_content_length_machinery(
                    mod.policy_bundles[(preflight - range_constant<1>()).index()]
                        .response_buffering);
            if (!entry_shape || !result_types || !redirect_shape || !forward_shape)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        }
        more_blocks = true;
        for (range_int<0, UINT32_MAX> block_index; more_blocks && block_index < fn.block_count;
             more_blocks = block_index.try_set((block_index + range_constant<1>()).value())) {
            const auto bi = block_index.to<decltype(BlockId::id)>();
            const auto& block = fn.blocks[block_index.index()];
            if (block.inst_count == 0 || block.insts == nullptr) continue;
            range_int<1, __int128_t{UINT32_MAX} + 1> instructions;
            if (!instructions.try_set(block.inst_count))
                return verify_fail(summary, VerifyIssueCode::MissingTerminator, fi, bi);
            const auto last = instructions - range_constant<1>();
            const auto& term = block.insts[last.index()];
            if (term.op == Opcode::RetRedirect) {
                const i64 id = term.imm.i32_val;
                range_int<1, __int128_t{kMaxRedirectPolicies} + 1> policy;
                if (!policy.try_set(id) || policy > mod.redirect_policy_count ||
                    !redirect_policy_spec_valid(
                        (policy - range_constant<1>()).at(mod.redirect_policies)))
                    return verify_fail(summary,
                                       VerifyIssueCode::InvalidRedirectPolicyId,
                                       fi,
                                       bi,
                                       last.to<decltype(VerifyIssue::inst_index)>(),
                                       low32_bits(id));
            }
        }
        VerifyResult result = verify_function(&mod.functions[fi], fi, options);
        if (!result.ok) return result;
        if (fn.forward_post_to_put) {
            if (fn.block_count != 1 || fn.blocks[0].inst_count != 2 || !fn.blocks[0].insts)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const Instruction& first = fn.blocks[0].insts[0];
            const Instruction& last = fn.blocks[0].insts[1];
            range_int<0, (__int128_t{kMaxForwardSites} + 1) * 256> encoded;
            if (first.op != Opcode::ConstI32 || first.imm.i32_val < 0 ||
                last.op != Opcode::RetForward || last.operand_count != 1 ||
                last.operands[0] != first.result || !encoded.try_set(last.imm.i32_val) ||
                bounded_remainder<256>(encoded.to_u64()).to<u8>() !=
                    std::to_underlying(LoadBalancePolicy::RoundRobin))
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            range_int<0, Module::kMaxUpstreams> upstream_index;
            if (!upstream_index.try_set(first.imm.i32_val) || upstream_index >= mod.upstream_count)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
            const auto& upstream = mod.upstreams[upstream_index.index()];
            if (!upstream.has_address || upstream.dns_host.len.value() != 0 ||
                upstream.extra_count || upstream.failover_mask || upstream.tls.enabled ||
                upstream.http2)
                return verify_fail(summary, VerifyIssueCode::InvalidForwardPreflight, fi);
        }
        if (!add_function_summary(summary, result.summary))
            return verify_fail(summary, VerifyIssueCode::TooManyBlocks, fi);
    }

    VerifyResult result{};
    result.ok = true;
    result.summary = summary;
    return result;
}

}  // namespace

VerifyResult verify_module(const Module& mod, VerifyOptions options) {
    return verify_module_impl(mod, options, false);
}

VerifyResult verify_module_for_internal_propagation(const Module& mod, VerifyOptions options) {
    return verify_module_impl(mod, options, true);
}

}  // namespace rut::rir
