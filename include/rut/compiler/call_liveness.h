#pragma once
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/compiler/http_call_profile.h"
#include "rut/runtime/arena.h"

namespace rut::rir {
// Limit the liveness table to 256 MiB. Block transfers reuse a single scratch row.
static constexpr i64 kCallLivenessMaxValueCount = 1'048'576;
static constexpr i64 kCallLivenessMaxBlockCount = Function::kMaxVerifiedBlocks;
static constexpr i64 kCallLivenessMaxCells =
    256LL * 1024 * 1024 / range_constant<sizeof(u64)>().value();
static constexpr i64 kCallLivenessWordBits = 64;
static constexpr i64 kCallLivenessWordRounding = kCallLivenessWordBits - 1;

namespace call_liveness_detail {
struct Region {
    struct Edge {
        Region* source = nullptr;
        Edge* next = nullptr;
    };
    Region* successors[2]{};
    Edge outgoing[2]{};
    Edge* predecessors = nullptr;
    i64 index = 0;
    bool suspends = false;
    bool before_wait = false;
    bool after_wait = false;
    bool queued = false;
};

[[nodiscard]] inline bool build_regions(const Function& fn, Region* regions, Region** work) {
    checked_index_range<kCallLivenessMaxBlockCount> block_range;
    if (!checked_index_range<kCallLivenessMaxBlockCount>::try_make(fn.block_count, &block_range))
        return false;
    for (const auto b : block_range) {
        auto& region = regions[b.index()];
        region.index = b.value();
        const auto& block = fn.blocks[b.index()];
        if (!block.insts) return false;
        const auto* term = block.terminator();
        if (!term) return false;
        checked_index_range<UINT32_MAX> instruction_range;
        if (!checked_index_range<UINT32_MAX>::try_make(block.inst_count, &instruction_range))
            return false;
        for (const auto i : instruction_range)
            region.suspends |=
                is_http_call(block.insts[i.index()]) || is_http_race(block.insts[i.index()]);
        region.suspends |= fn.uses_event_frame && term->op == Opcode::YieldTimer;
        i64 targets[2]{};
        i64 count = 0;
        if (term->op == Opcode::Br || term->op == Opcode::Jmp) {
            count = term->op == Opcode::Br ? 2 : 1;
            checked_index_range<2> target_range;
            if (!checked_index_range<2>::try_make(count, &target_range)) return false;
            for (const auto i : target_range)
                targets[i.index()] = term->imm.block_targets[i.index()].id;
        } else if (term->op == Opcode::YieldHttpRace ||
                   (fn.uses_event_frame && term->op == Opcode::YieldTimer)) {
            range_int<0, kI64ExclusiveEnd> immediate;
            range_int<1, Function::kMaxResumeBlocks> state;
            if (!fn.has_explicit_resume_blocks || !immediate.try_set(term->imm.i64_val) ||
                !state.try_set(
                    bounded_remainder<0x10000u>(immediate.divided_by<0x1'0000'0000LL>().to_u64())
                        .value()) ||
                state > fn.yield_count)
                return false;
            targets[0] = state.at(fn.resume_blocks);
            count = 1;
        }
        checked_index_range<2> target_range;
        if (!checked_index_range<2>::try_make(count, &target_range)) return false;
        for (const auto i : target_range) {
            range_int<0, kCallLivenessMaxBlockCount> target_index;
            if (!target_index.try_set(targets[i.index()]) || target_index >= fn.block_count)
                return false;
            auto& target = regions[target_index.index()];
            region.successors[i.index()] = &target;
            region.outgoing[i.index()] = {&region, target.predecessors};
            target.predecessors = &region.outgoing[i.index()];
        }
    }

    // A value can cross a wait only if its definition can reach a wait and a
    // use can be reached from one. Compute an overapproximation independent
    // of block allocation order. The bitsets still perform exact liveness.
    const auto walk = [&](bool forward) {
        range_int<0, kCallLivenessMaxBlockCount + 1> pending;
        const auto mark = [&](Region& region) {
            auto& visited = forward ? region.after_wait : region.before_wait;
            if (visited) return;
            visited = true;
            work[(pending++).index()] = &region;
        };
        for (const auto b : block_range)
            if (regions[b.index()].suspends) mark(regions[b.index()]);
        while (pending != 0) {
            --pending;
            const auto& region = *work[pending.index()];
            if (forward) {
                for (auto* successor : region.successors)
                    if (successor) mark(*successor);
            } else {
                for (const auto* edge = region.predecessors; edge; edge = edge->next)
                    mark(*edge->source);
            }
        }
    };
    walk(false);
    walk(true);
    return true;
}
}  // namespace call_liveness_detail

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
    using Region = call_liveness_detail::Region;
    auto* regions = arena.alloc_array<Region>(fn.block_count);
    auto* region_work = arena.alloc_array<Region*>(fn.block_count);
    auto* indices = arena.alloc_array<decltype(fn.value_count)>(fn.value_count);
    auto* candidates = arena.alloc_array<decltype(ValueId::id)>(fn.value_count);
    if (!regions || !region_work || !indices || !candidates ||
        !call_liveness_detail::build_regions(fn, regions, region_work))
        return false;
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
    checked_index_range<kCallLivenessMaxBlockCount> block_range;
    if (!checked_index_range<kCallLivenessMaxBlockCount>::try_make(fn.block_count, &block_range))
        return false;
    for (const auto b : block_range) {
        const auto& block = fn.blocks[b.index()];
        const auto& region = regions[b.index()];
        checked_index_range<UINT32_MAX> instruction_range;
        if (!checked_index_range<UINT32_MAX>::try_make(block.inst_count, &instruction_range))
            return false;
        for (const auto i : instruction_range) {
            const auto& inst = block.insts[i.index()];
            checked_index_range<UINT32_MAX> operand_range;
            if (!checked_index_range<UINT32_MAX>::try_make(inst.operand_count, &operand_range))
                return false;
            for (const auto o : operand_range) {
                const auto id = inst.operand(o.to<decltype(inst.operand_count)>());
                if (id == kNoValue || id.id >= fn.value_count) return false;
                const auto definition = fn.values[id.id].def_block.id;
                if (definition >= fn.block_count) return false;
                if ((region.suspends ||
                     (regions[definition].before_wait && region.after_wait &&
                      (inst.op == Opcode::Phi || range_int{definition}.value() != b))) &&
                    !admit(id))
                    return false;
            }
            if (region.suspends && inst.result != kNoValue && !admit(inst.result)) return false;
        }
    }
    const auto kWordCount =
        (candidate_count + range_int<kCallLivenessWordRounding, kCallLivenessWordBits>{})
            .divided_by<kCallLivenessWordBits>();
    if (kWordCount == 0) return true;
    range_int<0, kCallLivenessMaxBlockCount + 1> block_count;
    if (!block_count.try_set(fn.block_count)) return false;
    const i64 kWords = kWordCount.value();
    checked_index_range<kCallLivenessMaxValueCount> word_range;
    if (!checked_index_range<kCallLivenessMaxValueCount>::try_make(kWords, &word_range))
        return false;
    const auto kCells = kWordCount * block_count;
    range_int<0, kCallLivenessMaxCells + 1> cells;
    if (!cells.try_set(kCells.value())) return false;
    auto* inputs = arena.alloc_array<u64>(cells);
    auto* live = arena.alloc_array<u64>(kWords);
    if (!inputs || !live) return false;
    const auto set = [&](u64* bits, u32 value) {
        if (!indices[value]) return;
        range_int<1, kCallLivenessMaxValueCount + 1> compact;
        if (!compact.try_set(indices[value])) return;
        const auto kOffset = compact - range_int<1, 2>{};
        const auto kWord = kOffset.divided_by<64>();
        bits[kWord.index()] |= u64{1} << bounded_remainder<64>(kOffset.to_u64()).to_u64();
    };
    const auto transfer = [&](const Instruction& inst) {
        if (inst.result != kNoValue) {
            if (inst.result.id >= fn.value_count) return false;
            if (indices[inst.result.id]) {
                range_int<1, kCallLivenessMaxValueCount + 1> compact;
                if (!compact.try_set(indices[inst.result.id])) return false;
                const auto kOffset = compact - range_constant<1>();
                live[kOffset.divided_by<kCallLivenessWordBits>().index()] &= ~(
                    u64{1} << bounded_remainder<kCallLivenessWordBits>(kOffset.to_u64()).to_u64());
            }
        }
        if (inst.op != Opcode::Phi) {
            checked_index_range<UINT32_MAX> operand_range;
            if (!checked_index_range<UINT32_MAX>::try_make(inst.operand_count, &operand_range))
                return false;
            for (const auto o : operand_range)
                set(live, inst.operand(o.to<decltype(inst.operand_count)>()).id);
        }
        return true;
    };
    const auto load_live_out = [&](range_int<0, kCallLivenessMaxBlockCount> source) {
        for (const auto w : word_range) live[w.index()] = 0;
        for (const auto* successor : regions[source.index()].successors) {
            if (!successor) continue;
            range_int<0, kCallLivenessMaxBlockCount> target;
            if (!target.try_set(successor->index)) return false;
            const auto* incoming = inputs + (target * kWordCount).index();
            for (const auto w : word_range) live[w.index()] |= incoming[w.index()];
            const auto& next = fn.blocks[target.index()];
            checked_index_range<UINT32_MAX> instruction_range;
            if (!checked_index_range<UINT32_MAX>::try_make(next.inst_count, &instruction_range))
                return false;
            for (const auto i : instruction_range) {
                const auto& phi = next.insts[i.index()];
                if (phi.op != Opcode::Phi) continue;
                for (const auto edge : checked_index_range<2>::constant<2>()) {
                    if (range_int{phi.imm.block_targets[edge.index()].id}.value() ==
                        source.value()) {
                        const auto id = phi.operands[edge.index()];
                        if (id == kNoValue || id.id >= fn.value_count) return false;
                        set(live, id.id);
                    }
                }
            }
        }
        return true;
    };
    // Iterate backward until the live-in rows stop growing. A changed row
    // can affect only its predecessors; keep at most one queue entry per block.
    auto pending = block_count;
    for (const auto b : block_range) {
        regions[b.index()].queued = true;
        region_work[b.index()] = &regions[b.index()];
    }
    while (pending != 0) {
        --pending;
        auto& region = *region_work[pending.index()];
        region.queued = false;
        range_int<0, kCallLivenessMaxBlockCount> region_index;
        if (!region_index.try_set(region.index) || !load_live_out(region_index)) return false;
        const auto& block = fn.blocks[region_index.index()];
        const auto inst_count = range_int{block.inst_count};
        auto inst_slot = inst_count.max(range_constant<1>()) - range_constant<1>();
        do {
            if (!transfer(block.insts[inst_slot.index()])) return false;
        } while (inst_slot.try_decrement());
        auto* incoming = inputs + (region_index * kWordCount).index();
        bool changed = false;
        for (const auto w : word_range) {
            if (incoming[w.index()] != live[w.index()]) {
                incoming[w.index()] = live[w.index()];
                changed = true;
            }
        }
        if (!changed) continue;
        for (const auto* edge = region.predecessors; edge; edge = edge->next) {
            auto& predecessor = *edge->source;
            if (predecessor.queued) continue;
            predecessor.queued = true;
            region_work[(pending++).index()] = &predecessor;
        }
    }
    for (const auto b : block_range) {
        if (!load_live_out(b)) return false;
        const auto& block = fn.blocks[b.index()];
        const auto inst_count = range_int{block.inst_count};
        if (inst_count == 0) continue;
        auto inst_slot = inst_count.max(range_constant<1>()) - range_constant<1>();
        do {
            const auto& inst = block.insts[inst_slot.index()];
            if (!transfer(inst)) return false;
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
