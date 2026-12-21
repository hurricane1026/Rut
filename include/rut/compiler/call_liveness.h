#pragma once
#include "rut/common/range_int.h"
#include "rut/compiler/http_call_profile.h"
#include "rut/runtime/arena.h"

namespace rut::rir {
// Bound compiler scratch: four u64 bitset tables use at most 256 MiB.
static constexpr i64 kCallLivenessMaxValueCount = 1'048'576;
static constexpr i64 kCallLivenessMaxBlockCount = 4'096;
static constexpr i64 kCallLivenessMaxCells = 8'388'608;
static constexpr i64 kCallLivenessWordBits = 64;
static constexpr i64 kCallLivenessWordRounding = kCallLivenessWordBits - 1;

// Mark only values used after a suspension. Phi inputs belong to predecessor
// edges, not to the block containing the phi. Compiler scratch is arena-owned;
// this does not enlarge the runtime's bounded continuation frame.
inline bool call_live_values(const Function& fn, MmapArena& arena, u32* saved) {
    range_int<0, kCallLivenessMaxValueCount + 1> value_count;
    if (!saved || !fn.values || !fn.blocks || !value_count.try_set(fn.value_count) ||
        range_int{fn.block_count}.value() > kCallLivenessMaxBlockCount)
        return false;
    // Only cross-block values and values in call-containing blocks can cross
    // a suspension. Compact them before building the liveness bitsets; large
    // pure parsers otherwise multiply compiler scratch by all local temporaries.
    auto* indices = arena.alloc_array<u32>(fn.value_count);
    auto* candidates = arena.alloc_array<u32>(fn.value_count);
    if (!indices || !candidates) return false;
    range_int<0, kCallLivenessMaxValueCount + 1> candidate_count;
    const auto admit = [&](ValueId id) {
        if (id == kNoValue || id.id >= fn.value_count) return false;
        if (!indices[id.id]) {
            range_int<1, kCallLivenessMaxValueCount + 1> next;
            if (!next.try_set_at_most(candidate_count + range_constant<1>(), value_count))
                return false;
            candidates[(next - range_constant<1>()).index()] = id.id;
            indices[id.id] = next.to<decltype(fn.value_count)>();
            candidate_count = next;
        }
        return true;
    };
    for (u32 b = 0; b < fn.block_count; ++b) {
        const auto& block = fn.blocks[b];
        bool call = false;
        for (i64 i = 0; i < range_int{block.inst_count}.value(); ++i)
            call |= is_http_call(block.insts[i]) || is_http_race(block.insts[i]);
        for (u32 i = 0; i < block.inst_count; ++i) {
            const auto& inst = block.insts[i];
            for (u32 o = 0; o < inst.operand_count; ++o) {
                const auto id = inst.operand(o);
                if (id == kNoValue || id.id >= fn.value_count) return false;
                if ((call || inst.op == Opcode::Phi || fn.values[id.id].def_block.id != b) &&
                    !admit(id))
                    return false;
            }
            if (call && inst.result != kNoValue && !admit(inst.result)) return false;
        }
    }
    const auto kWordCount =
        (candidate_count + range_int<kCallLivenessWordRounding, kCallLivenessWordBits>{})
            .divided_by<kCallLivenessWordBits>();
    if (kWordCount == 0) return true;
    range_int<0, kCallLivenessMaxBlockCount + 1> block_count;
    if (!block_count.try_set(fn.block_count)) return false;
    const u32 kWords = kWordCount.to<u32>();
    const auto kCells = kWordCount * block_count;
    u32 cells = 0;
    if (!kCells.to(&cells)) return false;
    if (range_int{cells}.value() > kCallLivenessMaxCells)
        return false;  // bounded compiler scratch, at most 256 MiB
    auto* uses = arena.alloc_array<u64>(cells);
    auto* defs = arena.alloc_array<u64>(cells);
    auto* inputs = arena.alloc_array<u64>(cells);
    auto* outputs = arena.alloc_array<u64>(cells);
    auto* live = arena.alloc_array<u64>(kWords);
    if (!uses || !defs || !inputs || !outputs || !live) return false;
    const auto set = [&](u64* bits, u32 value) {
        if (!indices[value]) return;
        range_int<1, kCallLivenessMaxValueCount + 1> compact;
        if (!compact.try_set(indices[value])) return;
        const auto kOffset = compact - range_int<1, 2>{};
        const auto kWord = kOffset.divided_by<64>();
        bits[kWord.index()] |= u64{1} << bounded_remainder<64>(kOffset.to_u64()).to_u64();
    };
    for (u32 b = 0; b < fn.block_count; ++b) {
        const auto kBlockOffset = range_int{b} * kWordCount;
        auto* used = uses + kBlockOffset.index();
        auto* defined = defs + kBlockOffset.index();
        const auto& block = fn.blocks[b];
        for (u32 i = 0; i < block.inst_count; ++i) {
            const auto& inst = block.insts[i];
            if (inst.op != Opcode::Phi) {
                for (u32 o = 0; o < inst.operand_count; ++o) {
                    const auto id = inst.operand(o);
                    if (id == kNoValue || id.id >= fn.value_count) return false;
                    if (indices[id.id]) {
                        range_int<1, kCallLivenessMaxValueCount + 1> compact;
                        if (!compact.try_set(indices[id.id])) return false;
                        const auto kOffset = compact - range_int<1, 2>{};
                        const auto kWord = kOffset.divided_by<64>();
                        if (!(defined[kWord.index()] &
                              (u64{1} << bounded_remainder<64>(kOffset.to_u64()).to_u64())))
                            set(used, id.id);
                    }
                }
            }
            if (inst.result != kNoValue) {
                if (inst.result.id >= fn.value_count) return false;
                set(defined, inst.result.id);
            }
        }
    }
    bool changed = true;
    while (changed) {
        changed = false;
        if (block_count == 0) break;
        auto block_slot = block_count.max(range_constant<1>()) - range_constant<1>();
        do {
            for (u32 w = 0; w < kWords; ++w) live[w] = 0;
            const auto* term = fn.blocks[block_slot.index()].terminator();
            if (!term) return false;
            i64 targets[2]{};
            i64 successors = 0;
            if (term->op == Opcode::Br) {
                targets[0] = term->imm.block_targets[0].id;
                targets[1] = term->imm.block_targets[1].id;
                successors = 2;
            } else if (term->op == Opcode::Jmp) {
                targets[0] = term->imm.block_targets[0].id;
                successors = 1;
            } else if (term->op == Opcode::YieldHttpRace ||
                       (fn.uses_event_frame && term->op == Opcode::YieldTimer)) {
                if (!fn.has_explicit_resume_blocks) return false;
                range_int<0, kI64ExclusiveEnd> checked_imm;
                if (!checked_imm.try_set(term->imm.i64_val)) return false;
                const auto decoded_state =
                    bounded_remainder<0x10000u>(checked_imm.divided_by<0x1'0000'0000LL>().to_u64());
                range_int<1, Function::kMaxResumeBlocks> next_state;
                if (!next_state.try_set(decoded_state.value()) || next_state > fn.yield_count)
                    return false;
                targets[0] = next_state.at(fn.resume_blocks);
                successors = 1;
            }
            for (i64 edge = 0; edge < successors; ++edge) {
                const i64 target = targets[edge];
                range_int<0, kCallLivenessMaxBlockCount + 1> target_idx;
                if (target < 0 || target >= range_int{fn.block_count}.value() ||
                    !target_idx.try_set(target))
                    return false;
                const auto kTargetOffset = target_idx * kWordCount;
                for (u32 w = 0; w < kWords; ++w) {
                    const auto kOffset = kTargetOffset + range_int{w};
                    live[w] |= inputs[kOffset.index()];
                }
                const auto& next = fn.blocks[target];
                for (u32 i = 0; i < next.inst_count; ++i) {
                    const auto& phi = next.insts[i];
                    if (phi.op != Opcode::Phi) continue;
                    for (u32 incoming = 0; incoming < 2; ++incoming)
                        if (block_slot == phi.imm.block_targets[incoming].id) {
                            const auto id = phi.operands[incoming];
                            if (id == kNoValue || id.id >= fn.value_count) return false;
                            set(live, id.id);
                        }
                }
            }
            for (u32 w = 0; w < kWords; ++w) {
                const auto kBlockOffset = block_slot * kWordCount;
                const auto kOffset = kBlockOffset + range_int{w};
                outputs[kOffset.index()] = live[w];
                const u64 kValue = uses[kOffset.index()] | (live[w] & ~defs[kOffset.index()]);
                if (inputs[kOffset.index()] != kValue) {
                    inputs[kOffset.index()] = kValue;
                    changed = true;
                }
            }
        } while (block_slot.try_decrement());
    }
    for (u32 b = 0; b < fn.block_count; ++b) {
        const auto kBlockOffset = range_int{b} * kWordCount;
        for (u32 w = 0; w < kWords; ++w) {
            const auto kOffset = kBlockOffset + range_int{w};
            live[w] = outputs[kOffset.index()];
        }
        const auto& block = fn.blocks[b];
        const auto inst_count = range_int{block.inst_count};
        if (inst_count == 0) continue;
        auto inst_slot = inst_count.max(range_constant<1>()) - range_constant<1>();
        do {
            const auto& inst = block.insts[inst_slot.index()];
            if (inst.result != kNoValue && indices[inst.result.id]) {
                range_int<1, kCallLivenessMaxValueCount + 1> compact;
                if (!compact.try_set(indices[inst.result.id])) return false;
                const auto kOffset = compact - range_int<1, 2>{};
                const auto kWord = kOffset.divided_by<64>();
                live[kWord.index()] &=
                    ~(u64{1} << bounded_remainder<64>(kOffset.to_u64()).to_u64());
            }
            if (inst.op != Opcode::Phi)
                for (u32 o = 0; o < inst.operand_count; ++o) set(live, inst.operand(o).id);
            // Poll/resume reuses the call arguments too, even when no later
            // source instruction refers to them.
            if (is_http_call(inst) || is_http_race(inst) ||
                (fn.uses_event_frame && inst.op == Opcode::YieldTimer)) {
                for (range_int<0, kCallLivenessMaxValueCount + 1> value;
                     value < candidate_count.value();) {
                    const auto slot = value.min(range_constant<kCallLivenessMaxValueCount - 1>());
                    const auto kWord = slot.divided_by<kCallLivenessWordBits>();
                    if (live[kWord.index()] &
                        (u64{1}
                         << bounded_remainder<kCallLivenessWordBits>(slot.to_u64()).to_u64()))
                        saved[candidates[slot.index()]] = 1;
                    value = slot + range_constant<1>();
                }
            }
        } while (inst_slot.try_decrement());
    }
    return true;
}
}  // namespace rut::rir
