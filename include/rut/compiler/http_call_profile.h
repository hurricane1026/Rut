#pragma once
#include "rut/common/range_int.h"
#include "rut/compiler/password_profile.h"
#include "rut/runtime/http_call.h"
#include "rut/runtime/jwt_sign_config.h"
#include "rut/runtime/net_client.h"
#include <utility>

namespace rut::rir {
inline bool is_net_call(const Instruction& inst) {
    return inst.op == Opcode::JsonOp &&
           ((inst.imm.i32_val >= range_int{std::to_underlying(json::Op::NetTcp)}.value() &&
             inst.imm.i32_val <= range_int{std::to_underlying(json::Op::NetClose)}.value()) ||
            inst.imm.i32_val == range_int{std::to_underlying(json::Op::NetRelease)}.value());
}
[[nodiscard]] inline bool is_http_fanout(const Instruction& inst) {
    return inst.op == Opcode::HttpFanout;
}
[[nodiscard]] inline bool is_rsa_crypto_op(const Instruction& inst) {
    return inst.op == Opcode::JsonOp &&
           (inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::RsaOaepEncrypt) ||
            inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::RsaOaepDecrypt) ||
            inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::JweEncrypt) ||
            inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::JweDecrypt));
}
inline bool is_http_call(const Instruction& inst) {
    return is_http_fanout(inst) || is_rsa_crypto_op(inst) ||
           (inst.op == Opcode::JsonOp &&
            (inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::HttpCall) ||
             inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::ForwardBuffered) ||
             inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::JwtIssueRs256Async) ||
             inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::JwtReissueRs256Async) ||
             is_net_call(inst)));
}
[[nodiscard]] inline bool is_http_fire(const Instruction& inst) {
    return inst.op == Opcode::JsonOp &&
           inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::HttpFire);
}
[[nodiscard]] inline bool function_uses_http_fire(const Function& fn) {
    if (!fn.blocks) return false;
    using Count = range_int<0, __int128_t{UINT32_MAX} + 2>;
    using Index = range_int<0, __int128_t{UINT32_MAX} + 1>;
    const auto block_count = range_int{fn.block_count};
    for (Count b; b < block_count.value();) {
        Index block_idx;
        if (!block_idx.try_set(b.value())) break;
        const auto& block = fn.blocks[block_idx.index()];
        if (block.insts) {
            const auto inst_count = range_int{block.inst_count};
            for (Count i; i < inst_count.value();) {
                Index inst_idx;
                if (!inst_idx.try_set(i.value())) break;
                if (is_http_fire(block.insts[inst_idx.index()])) return true;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
        }
        if (!b.try_set((b + range_constant<1>()).value())) break;
    }
    return false;
}
[[nodiscard]] inline bool is_http_race(const Instruction& inst) {
    return inst.op == Opcode::YieldHttpRace;
}
[[nodiscard]] inline bool function_uses_http_race(const Function& fn) {
    if (!fn.blocks) return false;
    for (i64 b = 0; b < range_int{fn.block_count}.value(); ++b) {
        if (!fn.blocks[b].insts) continue;
        for (i64 i = 0; i < range_int{fn.blocks[b].inst_count}.value(); ++i)
            if (is_http_race(fn.blocks[b].insts[i])) return true;
    }
    return false;
}
inline bool net_call_profile_valid(const Function& fn, const Instruction& inst) {
    const auto op = static_cast<json::Op>(inst.imm.i32_val);
    const bool open = op == json::Op::NetTcp || op == json::Op::NetUdp;
    const bool close = op == json::Op::NetClose || op == json::Op::NetRelease;
    const bool scalar = open || op == json::Op::NetSend;
    if (inst.operand_count != (close  ? 1u
                               : open ? 2u
                                      : 3u) ||
        inst.extra_operands || inst.result == kNoValue || inst.result.id >= fn.value_count)
        return false;
    range_int<1, 4> operand_count;
    if (!operand_count.try_set(inst.operand_count)) return false;
    const auto* type = fn.values[inst.result.id].type;
    if (!type || type->struct_def) return false;
    if (close) {
        if (type->kind != TypeKind::Bool || type->inner) return false;
    } else if (type->kind != TypeKind::Optional || !type->inner ||
               type->inner->kind != (scalar ? TypeKind::I32 : TypeKind::Str) ||
               type->inner->inner || type->inner->struct_def)
        return false;
    const Instruction* definitions[3]{};
    for (u32 i = 0; i < inst.operand_count; ++i) {
        const auto id = inst.operand(i);
        if (id == kNoValue || id.id >= fn.value_count) return false;
        const auto& value = fn.values[id.id];
        const auto wanted =
            (open && i == 0) || (op == json::Op::NetSend && i == 1) ? TypeKind::Str : TypeKind::I32;
        if (!value.type || value.type->kind != wanted || value.type->inner ||
            value.type->struct_def || value.def_block.id >= fn.block_count ||
            !fn.blocks[value.def_block.id].insts ||
            value.def_inst >= fn.blocks[value.def_block.id].inst_count)
            return false;
        definitions[i] = &fn.blocks[value.def_block.id].insts[value.def_inst];
        if (definitions[i]->result != id) return false;
    }
    if (open && definitions[0]->op == Opcode::ConstStr) {
        NetEndpoint endpoint;
        if (!net_endpoint(definitions[0]->imm.str_val, op == json::Op::NetUdp, endpoint))
            return false;
    }
    if (!close) {
        const auto* timeout = definitions[(operand_count - range_constant<1>()).index()];
        if (timeout->op != Opcode::ConstI32 || timeout->imm.i32_val < 1 ||
            timeout->imm.i32_val > 60000)
            return false;
    }
    return true;
}
inline bool function_uses_http_call(const Function& fn) {
    if (!fn.blocks) return false;
    for (u32 b = 0; b < fn.block_count; ++b) {
        if (!fn.blocks[b].insts) continue;
        for (u32 i = 0; i < fn.blocks[b].inst_count; ++i)
            if (is_http_call(fn.blocks[b].insts[i])) return true;
    }
    return false;
}
inline bool http_call_profile_valid(const Function& fn) {
    if (!function_uses_http_call(fn)) return true;
    const bool has_password = function_uses_password(fn);
    if (fn.is_timer || fn.yield_count || fn.route_pattern.len.value() == 0 || !fn.values ||
        fn.value_count > 1048576)
        return false;
    range_int<0, 18> calls;
    for (u32 b = 0; b < fn.block_count; ++b) {
        const auto& block = fn.blocks[b];
        if (!block.insts && block.inst_count) return false;
        for (u32 i = 0; i < block.inst_count; ++i) {
            const auto& inst = block.insts[i];
            // Slot zero belongs exclusively to the callout continuation frame.
            // Forged RIR must not combine it with the explicit-wait ABI.
            if (inst.is_yield() || inst.op == Opcode::CtxStoreSlotI32 ||
                inst.op == Opcode::CtxLoadSlotI32 || inst.op == Opcode::ResumeEventKind ||
                inst.op == Opcode::ResumeEventResult || inst.op == Opcode::WsMessageField)
                return false;
            if (!is_http_call(inst)) continue;
            if (has_password &&
                !(is_rsa_crypto_op(inst) ||
                  (inst.op == Opcode::JsonOp &&
                   inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::ForwardBuffered))))
                return false;
            if (is_rsa_crypto_op(inst)) {
                if ((++calls).value() > 16 || inst.operand_count != 2 || inst.extra_operands ||
                    inst.result == kNoValue || inst.result.id >= fn.value_count)
                    return false;
                const auto* result = fn.values[inst.result.id].type;
                if (!result || result->kind != TypeKind::Optional || !result->inner ||
                    result->struct_def || result->inner->kind != TypeKind::Str ||
                    result->inner->inner || result->inner->struct_def)
                    return false;
                range_int<0, 2> oi;
                for (;;) {
                    const auto id = inst.operand(oi.to<decltype(inst.operand_count)>());
                    if (id == kNoValue || id.id >= fn.value_count) return false;
                    const auto& value = fn.values[id.id];
                    if (!value.type || value.type->kind != TypeKind::Str || value.type->inner ||
                        value.type->struct_def)
                        return false;
                    if (!oi.try_set((oi + range_constant<1>()).value())) break;
                }
                continue;
            }
            if (is_net_call(inst)) {
                if ((++calls).value() > 16 || !net_call_profile_valid(fn, inst)) return false;
                continue;
            }
            if (is_http_fanout(inst)) {
                range_int<2, HttpCallWorker::kMaxBatchArms + 1> arms;
                if (!arms.try_set(inst.imm.i32_val)) return false;
                const auto next_calls = calls.value() + arms.value();
                if (next_calls > 16 || !calls.try_set(next_calls)) return false;
                if (range_int{inst.operand_count}.value() != arms.scaled_by<3>().value() ||
                    inst.result == kNoValue || inst.result.id >= fn.value_count)
                    return false;
                const auto* result = fn.values[inst.result.id].type;
                if (!result || result->kind != TypeKind::Struct || !result->struct_def ||
                    range_int{result->struct_def->field_count}.value() != arms.value())
                    return false;
                for (i64 k = 0; k < arms.value(); ++k) {
                    const auto* fty = result->struct_def->fields()[k].type;
                    if (!fty || fty->kind != TypeKind::Optional || !fty->inner || fty->struct_def ||
                        fty->inner->kind != TypeKind::Str || fty->inner->inner ||
                        fty->inner->struct_def)
                        return false;
                    const Instruction* arm_args[3]{};
                    for (i64 a = 0; a < 3; ++a) {
                        range_int<0, HttpCallWorker::kMaxBatchArms> arm_idx;
                        range_int<0, 3> arg_idx;
                        if (!arm_idx.try_set(k) || !arg_idx.try_set(a)) return false;
                        const auto operand_index = arm_idx.scaled_by<3>() + arg_idx;
                        const auto id =
                            inst.operand(operand_index.to<decltype(inst.operand_count)>());
                        if (id == kNoValue || id.id >= fn.value_count) return false;
                        const auto& value = fn.values[id.id];
                        if (!value.type ||
                            value.type->kind != (a == 2 ? TypeKind::I32 : TypeKind::Str) ||
                            value.type->inner || value.type->struct_def)
                            return false;
                        if (value.def_block.id >= fn.block_count ||
                            !fn.blocks[value.def_block.id].insts ||
                            value.def_inst >= fn.blocks[value.def_block.id].inst_count)
                            return false;
                        arm_args[a] = &fn.blocks[value.def_block.id].insts[value.def_inst];
                        if (arm_args[a]->result != id) return false;
                    }
                    if (arm_args[0]->op != Opcode::ConstStr ||
                        arm_args[2]->op != Opcode::ConstI32 || arm_args[2]->imm.i32_val < 1 ||
                        arm_args[2]->imm.i32_val > 60000)
                        return false;
                    HttpsEndpoint endpoint;
                    if (!http_call_policy(arm_args[0]->imm.str_val, endpoint)) return false;
                }
                continue;
            }
            if ((++calls).value() > 16 || inst.operand_count != 3 || inst.extra_operands ||
                inst.result == kNoValue || inst.result.id >= fn.value_count)
                return false;
            const auto* result = fn.values[inst.result.id].type;
            if (!result || result->kind != TypeKind::Optional || !result->inner ||
                result->struct_def || result->inner->kind != TypeKind::Str ||
                result->inner->inner || result->inner->struct_def)
                return false;
            const Instruction* args[3]{};
            for (u32 a = 0; a < 3; ++a) {
                const auto id = inst.operand(a);
                if (id == kNoValue || id.id >= fn.value_count) return false;
                const auto& value = fn.values[id.id];
                if (!value.type || value.type->kind != (a == 2 ? TypeKind::I32 : TypeKind::Str) ||
                    value.type->inner || value.type->struct_def)
                    return false;
                if (value.def_block.id >= fn.block_count || !fn.blocks[value.def_block.id].insts ||
                    value.def_inst >= fn.blocks[value.def_block.id].inst_count)
                    return false;
                args[a] = &fn.blocks[value.def_block.id].insts[value.def_inst];
                if (args[a]->result != id) return false;
            }
            if (args[0]->op != Opcode::ConstStr || args[2]->op != Opcode::ConstI32 ||
                args[2]->imm.i32_val < 1 || args[2]->imm.i32_val > 60000)
                return false;
            if (inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::HttpCall) ||
                inst.imm.i32_val == decltype(inst.imm.i32_val)(json::Op::ForwardBuffered)) {
                HttpsEndpoint endpoint;
                if (!http_call_policy(args[0]->imm.str_val, endpoint)) return false;
            } else {
                JwtSignConfig config;
                if (!config.parse(args[0]->imm.str_val,
                                  inst.imm.i32_val ==
                                      decltype(inst.imm.i32_val)(json::Op::JwtReissueRs256Async),
                                  true))
                    return false;
            }
        }
    }
    return true;
}
}  // namespace rut::rir
