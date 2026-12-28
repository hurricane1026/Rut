#pragma once

#include "rut/compiler/http_call_profile.h"
#include "rut/compiler/password_profile.h"

namespace rut::rir {
[[nodiscard]] inline bool function_uses_jwe(const Function& fn) {
    if (!fn.blocks) return false;
    range_int<0, Function::kMaxVerifiedBlocks + 1> count;
    if (!count.try_set(fn.block_count)) return true;
    for (range_int<0, Function::kMaxVerifiedBlocks + 1> b; b.value() < count.value();) {
        const auto& block = fn.blocks[b.index()];
        if (!block.insts && block.inst_count) return true;
        range_int<0, __int128_t{UINT32_MAX} + 1> n;
        if (!n.try_set(block.inst_count)) return true;
        for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i.value() < n.value();) {
            if (block.insts[i.index()].op == Opcode::JweDecryptDirA256Gcm) return true;
            if (!i.try_set((i + range_constant<1>()).value())) return true;
        }
        if (!b.try_set((b + range_constant<1>()).value())) return true;
    }
    return false;
}

[[nodiscard]] inline bool jwe_profile_valid(const Function& fn) {
    if (!function_uses_jwe(fn)) return true;
    if (!fn.blocks || fn.is_timer || !fn.route_pattern.len.value() || fn.yield_count ||
        function_uses_password(fn) || function_uses_http_call(fn) || function_uses_http_race(fn))
        return false;
    range_int<1, Function::kMaxVerifiedBlocks + 1> count;
    if (!count.try_set(fn.block_count)) return false;
    for (range_int<0, Function::kMaxVerifiedBlocks + 1> b; b.value() < count.value();) {
        const auto& block = fn.blocks[b.index()];
        if (!block.insts && block.inst_count) return false;
        range_int<0, __int128_t{UINT32_MAX} + 1> n;
        if (!n.try_set(block.inst_count)) return false;
        for (range_int<0, __int128_t{UINT32_MAX} + 1> i; i.value() < n.value();) {
            const auto& inst = block.insts[i.index()];
            if (inst.is_yield() || inst.op == Opcode::WsMessageField ||
                inst.op == Opcode::WsForward || inst.op == Opcode::WsClose)
                return false;
            if (!i.try_set((i + range_constant<1>()).value())) return false;
        }
        if (!b.try_set((b + range_constant<1>()).value())) return false;
    }
    // This synchronous profile admits only acyclic control flow. A bounded
    // topological worklist accepts arbitrary forward branches and joins.
    using Index = range_int<0, Function::kMaxVerifiedBlocks>;
    using Counter = range_int<0, 2 * Function::kMaxVerifiedBlocks + 1>;
    Counter indegree[Function::kMaxVerifiedBlocks]{};
    Index queue[Function::kMaxVerifiedBlocks]{};
    for (range_int<0, Function::kMaxVerifiedBlocks + 1> b; b.value() < count.value();) {
        const auto* term = fn.blocks[b.index()].terminator();
        if (!term) return false;
        const auto kEdges = term->op == Opcode::Br ? 2 : term->op == Opcode::Jmp ? 1 : 0;
        for (range_int<0, 3> e; e.value() < kEdges;) {
            Index target;
            if (!target.try_set(term->imm.block_targets[e.index()].id) ||
                target.value() >= count.value())
                return false;
            if (!indegree[target.index()].try_set(
                    (indegree[target.index()] + range_constant<1>()).value()))
                return false;
            if (!e.try_set((e + range_constant<1>()).value())) return false;
        }
        if (!b.try_set((b + range_constant<1>()).value())) return false;
    }
    range_int<0, Function::kMaxVerifiedBlocks + 1> head, tail;
    for (range_int<0, Function::kMaxVerifiedBlocks + 1> b; b.value() < count.value();) {
        if (indegree[b.index()].value() == 0) {
            Index index, slot;
            if (!index.try_set(b.value()) || !slot.try_set(tail.value())) return false;
            queue[slot.index()] = index;
            if (!tail.try_set((tail + range_constant<1>()).value())) return false;
        }
        if (!b.try_set((b + range_constant<1>()).value())) return false;
    }
    while (head.value() < tail.value()) {
        Index slot;
        if (!slot.try_set(head.value())) return false;
        const auto* term = fn.blocks[queue[slot.index()].index()].terminator();
        if (!term) return false;
        const auto kEdges = term->op == Opcode::Br ? 2 : term->op == Opcode::Jmp ? 1 : 0;
        for (range_int<0, 3> e; e.value() < kEdges;) {
            Index target;
            if (!target.try_set(term->imm.block_targets[e.index()].id) ||
                target.value() >= count.value() || indegree[target.index()].value() == 0)
                return false;
            if (!indegree[target.index()].try_set(
                    (indegree[target.index()] - range_constant<1>()).value()))
                return false;
            if (indegree[target.index()].value() == 0) {
                Index next;
                if (!next.try_set(tail.value())) return false;
                queue[next.index()] = target;
                if (!tail.try_set((tail + range_constant<1>()).value())) return false;
            }
            if (!e.try_set((e + range_constant<1>()).value())) return false;
        }
        if (!head.try_set((head + range_constant<1>()).value())) return false;
    }
    return tail.value() == count.value();
}
}  // namespace rut::rir
