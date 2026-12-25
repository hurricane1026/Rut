#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/http_query.h"
#include "rut/common/range_int.h"
#include "rut/common/wait_limits.h"
#include "rut/common/ws_message.h"
#include "rut/compiler/rir.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/hash.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {
namespace rir {

inline u8 default_yield_arm_mask(u8 kind, u32 payload) {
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

// ── RIR Builder ─────────────────────────────────────────────────────
// Stateful builder for constructing RIR functions. All memory is
// allocated from the module's arena — no malloc, no stdlib.
//
// All fallible operations return Expected<T, RirError>. Use the TRY()
// macro for ergonomic error propagation:
//
//   Str name = {.ptr = "handler", .len = 7};
//   auto* fn = TRY(b.create_function(name, route, method));
//   auto entry = TRY(b.create_block(fn, label));
//   b.set_insert_point(fn, entry);
//   auto v0 = TRY(b.emit_const_str(prefix));

// Convenience aliases.
template <typename T>
using Result = core::Expected<T, RirError>;
using VoidResult = core::Expected<void, RirError>;

inline auto err(RirError e) {
    return core::make_unexpected(e);
}

struct Builder {
    static constexpr u8 kDefaultYieldKind = std::to_underlying(jit::YieldKind::Timer);

    // Native RIR counts keep their compact layout; indices exclude the ID sentinel.
    using Count = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using Index = range_int<0, UINT32_MAX>;

    Module* mod;

    // Frontend lexical values are keyed by their owning initializer identity.
    // A scoped stack entry lives only during synchronous IR materialization.
    struct ValueBinding {
        const void* key = nullptr;
        ValueId value = kNoValue;
        const ValueBinding* parent = nullptr;
    };
    const ValueBinding* value_bindings = nullptr;

    // Current insert point — stored as index to survive grow_blocks().
    Function* cur_func;
    BlockId cur_block_id;
    Block* cur_block;

    // Interned primitive types — allocated once, reused across all emissions.
    static constexpr i64 kTypeKindCount =
        (range_int{std::to_underlying(TypeKind::Array)} + range_constant<1>()).value();
    const Type* type_cache[kTypeKindCount];
    static constexpr i64 kMaxRangeTypeCache = 256;
    const Type* range_type_cache[kMaxRangeTypeCache];
    i64 range_type_cache_count = 0;

    void init(Module* m) {
        mod = m;
        value_bindings = nullptr;
        cur_func = nullptr;
        cur_block_id = kNoBlock;
        cur_block = nullptr;
        opt_i64_cache = nullptr;
        for (::safecpp::range_int<0, __int128_t{kTypeKindCount} + 1> i; i < kTypeKindCount; ++i)
            type_cache[i.index()] = nullptr;
        range_type_cache_count = 0;
        for (::safecpp::range_int<0, __int128_t{kMaxRangeTypeCache} + 1> i; i < kMaxRangeTypeCache;
             ++i)
            range_type_cache[i.index()] = nullptr;
    }

    // ── Module-level ────────────────────────────────────────────────

    Result<StructDef*> create_struct(Str name, const FieldDef* fields, u32 count) {
        // Check capacity before allocating to avoid wasting arena space.
        Index slot;
        if (!mod->struct_defs || !slot.try_set(mod->struct_count) || slot >= mod->struct_cap) {
            return err(RirError::CapacityFull);
        }
        auto* arena = mod->arena;
        const auto field_count = range_int{count};
        const auto size =
            range_constant<sizeof(StructDef)>() + field_count.scaled_by<sizeof(FieldDef)>();
        auto* sd = static_cast<StructDef*>(arena->alloc(size));
        if (!sd) return err(RirError::OutOfMemory);
        sd->name = name;
        sd->field_count = count;
        constexpr auto kLastSlot = range_constant<UINT32_MAX - 1>();
        for (Count cursor; cursor < field_count.value();) {
            const auto i = cursor.min(kLastSlot);
            sd->fields()[i.index()] = fields[i.index()];
            cursor = i + range_constant<1>();
        }
        mod->struct_defs[slot.index()] = sd;
        mod->struct_count = (slot + range_constant<1>()).to<decltype(mod->struct_count)>();
        return sd;
    }

    Result<const Type*> make_type(TypeKind kind,
                                  const Type* inner = nullptr,
                                  StructDef* sd = nullptr) {
        // Validate composite type metadata.
        if ((kind == TypeKind::Optional || kind == TypeKind::Array) && !inner) {
            return err(RirError::InvalidState);
        }
        if (kind == TypeKind::Struct && !sd) return err(RirError::InvalidState);
        // Return cached primitive type if available (no inner/struct_def).
        const auto idx = range_int{std::to_underlying(kind)}.value();
        if (!inner && !sd && idx < kTypeKindCount && type_cache[idx]) {
            return type_cache[idx];
        }
        auto* t = mod->arena->alloc_t<Type>();
        if (!t) return err(RirError::OutOfMemory);
        t->kind = kind;
        t->inner = inner;
        t->struct_def = sd;
        t->range = {};
        t->has_int_range = false;
        // Cache primitive types for reuse.
        if (!inner && !sd && idx < kTypeKindCount) {
            type_cache[idx] = t;
        }
        return static_cast<const Type*>(t);
    }

    [[nodiscard]] Result<const Type*> make_range_type(const IntRange& range) {
        const __int128 lo = range.min.value();
        const __int128 hi = range.max.value();
        if (lo > hi || lo < canonical_int_min(range.storage) ||
            hi > canonical_int_max(range.storage)) {
            return err(RirError::InvalidState);
        }
        const TypeKind kind = storage_type_kind<TypeKind>(range.storage);
        if (!integer_bits(kind)) return err(RirError::InvalidState);
        if (is_canonical_power_of_two(range)) {
            return make_type(kind);
        }
        for (::safecpp::range_int<0> i; i < range_type_cache_count; ++i) {
            const Type* cached = range_type_cache[i.index()];
            if (cached && cached->has_int_range && ranges_equal(cached->range, range)) {
                return cached;
            }
        }
        auto* t = mod->arena->alloc_t<Type>();
        if (!t) return err(RirError::OutOfMemory);
        t->kind = kind;
        t->inner = nullptr;
        t->struct_def = nullptr;
        t->range = range;
        t->has_int_range = true;
        range_int<0, kMaxRangeTypeCache> checked_count{};
        if (checked_count.try_set(range_type_cache_count)) {
            range_type_cache[checked_count.index()] = t;
            if (!(checked_count + range_constant<1>()).to(&range_type_cache_count)) {
                return err(RirError::InvalidState);
            }
        }
        const Type* result = t;
        return result;
    }

    // ── Function / Block ────────────────────────────────────────────

    Result<Function*> create_function(Str name, Str route_pattern, u8 http_method) {
        auto* arena = mod->arena;
        Index slot;
        if (!slot.try_set(mod->func_count) || slot >= mod->func_cap)
            return err(RirError::CapacityFull);

        static constexpr u32 kInitBlocks = 32;
        static constexpr u32 kInitValues = 256;
        auto* blocks = arena->alloc_array<Block>(kInitBlocks);
        auto* values = arena->alloc_array<Value>(kInitValues);
        if (!blocks || !values) return err(RirError::OutOfMemory);

        auto* fn = &mod->functions[slot.index()];
        mod->func_count = (slot + range_constant<1>()).to<decltype(mod->func_count)>();
        fn->name = name;
        fn->route_pattern = route_pattern;
        fn->http_method = http_method;
        fn->forward_preflight_mode = ForwardPreflightMode::None;
        fn->preflight_forward_policy_bundle_id = 0;
        fn->yield_count = 0;
        fn->state_zero_enters_entry = false;
        fn->state_zero_entry_block = 0;
        fn->resume_terminal_block = 0;
        fn->has_explicit_resume_blocks = false;
        fn->uses_event_frame = false;
        for (::safecpp::range_int<0, __int128_t{Function::kMaxResumeBlocks} + 1> i;
             i < Function::kMaxResumeBlocks;
             ++i)
            fn->resume_blocks[i.index()] = 0;
        fn->yield_payload = nullptr;
        fn->yield_kinds = nullptr;
        fn->yield_arm_masks = nullptr;
        fn->blocks = blocks;
        fn->block_count = 0;
        fn->block_cap = kInitBlocks;
        fn->values = values;
        fn->value_count = 0;
        fn->value_cap = kInitValues;

        return fn;
    }

    // Record the wait list for a function. After this call, fn->yield_count
    // reflects the number of state-machine yield points, and codegen can
    // consume fn->yield_payload[i] and fn->yield_kinds[i]. Explicit
    // YieldTimer terminators reuse this bookkeeping; emit_yield_timer
    // validates that the metadata table already covers its next state.
    VoidResult set_yield_payload(Function* fn,
                                 const u32* ms_list,
                                 u32 count,
                                 const u8* kind_list = nullptr,
                                 const u8* arm_mask_list = nullptr) {
        if (count == 0) {
            fn->yield_count = 0;
            fn->yield_payload = nullptr;
            fn->yield_kinds = nullptr;
            fn->yield_arm_masks = nullptr;
            return {};
        }
        auto* buf = mod->arena->alloc_array<u32>(count);
        auto* kinds = mod->arena->alloc_array<u8>(count);
        auto* arm_masks = mod->arena->alloc_array<u8>(count);
        if (!buf || !kinds || !arm_masks) return err(RirError::OutOfMemory);
        const i64 yield_count = range_int{count}.value();
        for (::safecpp::range_int<0> i; i < yield_count; ++i) {
            buf[i.index()] = ms_list[i.index()];
            kinds[i.index()] = kind_list ? kind_list[i.index()] : kDefaultYieldKind;
            arm_masks[i.index()] = arm_mask_list
                                       ? arm_mask_list[i.index()]
                                       : default_yield_arm_mask(kinds[i.index()], buf[i.index()]);
        }
        fn->yield_payload = buf;
        fn->yield_kinds = kinds;
        fn->yield_arm_masks = arm_masks;
        fn->yield_count = count;
        return {};
    }

    VoidResult set_state_zero_entry_resume(Function* fn,
                                           BlockId terminal_block,
                                           BlockId entry_block) {
        if (!fn || terminal_block.id >= fn->block_count || entry_block.id >= fn->block_count)
            return err(RirError::InvalidState);
        fn->state_zero_enters_entry = true;
        fn->state_zero_entry_block = entry_block.id;
        fn->resume_terminal_block = terminal_block.id;
        return {};
    }

    VoidResult set_explicit_resume_blocks(Function* fn, const BlockId* blocks, u32 count) {
        using ResumeCount = range_int<0, Function::kMaxResumeBlocks + 1>;
        ResumeCount block_count;
        if (!fn || !block_count.try_set(count)) return err(RirError::InvalidState);
        constexpr auto kLastSlot = range_constant<Function::kMaxResumeBlocks - 1>();
        for (ResumeCount cursor; cursor < block_count.value();) {
            const auto i = cursor.min(kLastSlot);
            if (blocks[i.index()].id >= fn->block_count) return err(RirError::InvalidState);
            fn->resume_blocks[i.index()] = blocks[i.index()].id;
            cursor = i + range_constant<1>();
        }
        for (auto cursor = block_count; cursor < Function::kMaxResumeBlocks;) {
            const auto i = cursor.min(kLastSlot);
            fn->resume_blocks[i.index()] = 0;
            cursor = i + range_constant<1>();
        }
        const auto last_slot = block_count.max(range_constant<1>()) - range_constant<1>();
        fn->has_explicit_resume_blocks = true;
        fn->state_zero_enters_entry = true;
        fn->state_zero_entry_block = count != 0 ? blocks[0].id : 0;
        fn->resume_terminal_block = count != 0 ? blocks[last_slot.index()].id : 0;
        return {};
    }

    Result<BlockId> create_block(Function* fn, Str label) {
        if (fn->block_count >= fn->block_cap) {
            TRY_VOID(grow_blocks(fn));
        }

        Index slot;
        if (!slot.try_set(fn->block_count) || slot >= fn->block_cap)
            return err(RirError::CapacityFull);
        auto* arena = mod->arena;
        static constexpr u32 kInitInsts = 32;
        auto* insts = arena->alloc_array<Instruction>(kInitInsts);
        if (!insts) return err(RirError::OutOfMemory);

        BlockId bid = {slot.to<decltype(BlockId::id)>()};
        auto* blk = &fn->blocks[slot.index()];
        fn->block_count = (slot + range_constant<1>()).to<decltype(fn->block_count)>();
        blk->id = bid;
        blk->label = label;
        blk->insts = insts;
        blk->inst_count = 0;
        blk->inst_cap = kInitInsts;

        return bid;
    }

    void set_insert_point(Function* fn, BlockId block) {
        if (!fn || block.id >= fn->block_count) {
            cur_func = nullptr;
            cur_block_id = kNoBlock;
            cur_block = nullptr;
            return;
        }
        cur_func = fn;
        cur_block_id = block;
        cur_block = &fn->blocks[block.id];
    }

    // ── Capacity growth ───────────────────────────────────────────

    // Upper bound for doubling: cap * 2 stays within u32, with extra headroom.
    static constexpr u32 kMaxCap = 0x3FFFFFFFu;

    VoidResult grow_values(Function* fn) {
        range_int<1, kMaxCap + 1> capacity;
        range_int<0, kMaxCap + 1> count;
        if (!capacity.try_set(fn->value_cap) ||
            !count.try_set_at_most(range_int{fn->value_count}, capacity))
            return err(RirError::CapacityFull);
        const auto new_cap = capacity.scaled_by<2>();
        auto* new_vals = mod->arena->alloc_array<Value>(new_cap);
        if (!new_vals) return err(RirError::OutOfMemory);
        constexpr auto kLastSlot = range_constant<kMaxCap - 1>();
        for (range_int<0, kMaxCap + 1> cursor; cursor < count.value();) {
            const auto i = cursor.min(kLastSlot);
            new_vals[i.index()] = fn->values[i.index()];
            cursor = i + range_constant<1>();
        }
        fn->values = new_vals;
        fn->value_cap = new_cap.to<decltype(fn->value_cap)>();
        return {};
    }

    VoidResult grow_insts(Block* blk) {
        range_int<1, kMaxCap + 1> capacity;
        range_int<0, kMaxCap + 1> count;
        if (!capacity.try_set(blk->inst_cap) ||
            !count.try_set_at_most(range_int{blk->inst_count}, capacity))
            return err(RirError::CapacityFull);
        const auto new_cap = capacity.scaled_by<2>();
        auto* new_insts = mod->arena->alloc_array<Instruction>(new_cap);
        if (!new_insts) return err(RirError::OutOfMemory);
        constexpr auto kLastSlot = range_constant<kMaxCap - 1>();
        for (range_int<0, kMaxCap + 1> cursor; cursor < count.value();) {
            const auto i = cursor.min(kLastSlot);
            new_insts[i.index()] = blk->insts[i.index()];
            cursor = i + range_constant<1>();
        }
        blk->insts = new_insts;
        blk->inst_cap = new_cap.to<decltype(blk->inst_cap)>();
        return {};
    }

    VoidResult grow_blocks(Function* fn) {
        range_int<1, kMaxCap + 1> capacity;
        range_int<0, kMaxCap + 1> count;
        if (!capacity.try_set(fn->block_cap) ||
            !count.try_set_at_most(range_int{fn->block_count}, capacity))
            return err(RirError::CapacityFull);
        const auto new_cap = capacity.scaled_by<2>();
        auto* new_blocks = mod->arena->alloc_array<Block>(new_cap);
        if (!new_blocks) return err(RirError::OutOfMemory);
        constexpr auto kLastSlot = range_constant<kMaxCap - 1>();
        for (range_int<0, kMaxCap + 1> cursor; cursor < count.value();) {
            const auto i = cursor.min(kLastSlot);
            new_blocks[i.index()] = fn->blocks[i.index()];
            cursor = i + range_constant<1>();
        }
        fn->blocks = new_blocks;
        fn->block_cap = new_cap.to<decltype(fn->block_cap)>();
        if (cur_func == fn && cur_block_id.id < fn->block_count) {
            cur_block = &fn->blocks[cur_block_id.id];
        }
        return {};
    }

    // Check that a ValueId is a valid SSA reference in the current function.
    // Note: cannot detect cross-function misuse (ValueId is a bare index by
    // design — see rir.h comment). Callers must not mix IDs across functions.
    bool valid_val(ValueId v) const {
        return v != kNoValue && cur_func && v.id < cur_func->value_count;
    }

    // Structural type equality — handles composites (Optional, Array, Struct)
    // that may have distinct Type* pointers but identical semantics.
    [[nodiscard]] static bool types_equal(const Type* a, const Type* b) {
        if (a == b) return true;
        if (!a || !b || a->kind != b->kind) return false;
        if (a->kind == TypeKind::Optional || a->kind == TypeKind::Array)
            return types_equal(a->inner, b->inner);
        if (a->kind == TypeKind::Struct) return a->struct_def == b->struct_def;
        if (integer_bits(a->kind)) {
            return valid_int_range_for_type(a) && valid_int_range_for_type(b) &&
                   ranges_equal(resolved_int_range(a), resolved_int_range(b));
        }
        return !a->has_int_range && !b->has_int_range;
    }

    // Check that a value has a specific type kind (for operand type enforcement).
    bool val_has_type(ValueId v, TypeKind kind) const {
        if (!valid_val(v)) return false;
        auto* ty = cur_func->values[v.id].type;
        return ty && ty->kind == kind;
    }

    // ── Instruction emission ────────────────────────────────────────

    struct EmitResult {
        Instruction* inst;
        ValueId vid;
    };

    Result<EmitResult> emit(Opcode op, const Type* result_type, SourceLoc loc) {
        if (!cur_block || !cur_func) return err(RirError::InvalidState);

        if (cur_block->inst_count > cur_block->inst_cap) return err(RirError::InvalidState);
        // Refuse to emit into a block that already has a terminator.
        range_int<1, __int128_t{UINT32_MAX} + 1> nonempty;
        if (nonempty.try_set(cur_block->inst_count)) {
            const auto last_index = nonempty - range_constant<1>();
            auto& last = cur_block->insts[last_index.index()];
            if (last.is_terminator()) return err(RirError::InvalidState);
        }

        if (cur_block->inst_count >= cur_block->inst_cap) {
            TRY_VOID(grow_insts(cur_block));
        }

        Index inst_slot;
        if (!inst_slot.try_set(cur_block->inst_count) || inst_slot >= cur_block->inst_cap)
            return err(RirError::CapacityFull);
        ValueId vid = kNoValue;
        if (result_type) {
            if (cur_func->value_count >= cur_func->value_cap) {
                TRY_VOID(grow_values(cur_func));
            }
            Index value_slot;
            if (!value_slot.try_set(cur_func->value_count) || value_slot >= cur_func->value_cap)
                return err(RirError::CapacityFull);
            vid = {value_slot.to<decltype(ValueId::id)>()};
            auto* v = &cur_func->values[value_slot.index()];
            cur_func->value_count =
                (value_slot + range_constant<1>()).to<decltype(cur_func->value_count)>();
            v->type = result_type;
            v->def_block = cur_block_id;
            v->def_inst = cur_block->inst_count;
        }

        auto* inst = &cur_block->insts[inst_slot.index()];
        cur_block->inst_count =
            (inst_slot + range_constant<1>()).to<decltype(cur_block->inst_count)>();
        inst->op = op;
        inst->result = vid;
        inst->loc = loc;
        inst->operand_count = 0;
        inst->extra_operands = nullptr;
        constexpr i64 kImmBytes = sizeof(inst->imm);
        for (::safecpp::range_int<0, __int128_t{kImmBytes} + 1> i; i < kImmBytes; ++i) {
            reinterpret_cast<u8*>(&inst->imm)[i.index()] = 0;
        }
        return EmitResult{inst, vid};
    }

    // Roll back a previously committed emit() — used when a post-emit
    // step (e.g., set_operands) fails, to keep the IR consistent.
    void rollback_emit(const EmitResult& r) {
        range_int<1, __int128_t{UINT32_MAX} + 1> count;
        if (cur_block && count.try_set(cur_block->inst_count))
            cur_block->inst_count =
                (count - range_constant<1>()).to<decltype(cur_block->inst_count)>();
        if (r.vid != kNoValue && cur_func && count.try_set(cur_func->value_count))
            cur_func->value_count =
                (count - range_constant<1>()).to<decltype(cur_func->value_count)>();
    }

    // ── Helpers for variadic operand storage ────────────────────────

    VoidResult set_operands(Instruction* inst, const ValueId* ops, u32 count) {
        if (count > 0 && !ops) return err(RirError::InvalidState);
        const i64 operand_count = range_int{count}.value();
        for (::safecpp::range_int<0> i; i < operand_count; ++i) {
            if (!valid_val(ops[i.index()])) return err(RirError::InvalidState);
        }
        if (count <= kMaxInlineOperands) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
                inst->operands[i.index()] = ops[i.index()];
            inst->operand_count = count;
            return {};
        }
        range_int<kMaxInlineOperands + 1, __int128_t{UINT32_MAX} + 1> out_of_line;
        if (!out_of_line.try_set(count)) return err(RirError::InvalidState);
        const auto extra = out_of_line - range_constant<kMaxInlineOperands>();
        auto* extra_ops = mod->arena->alloc_array<ValueId>(extra);
        if (!extra_ops) return err(RirError::OutOfMemory);
        for (::safecpp::range_int<0, __int128_t{kMaxInlineOperands} + 1> i; i < kMaxInlineOperands;
             ++i) {
            inst->operands[i.index()] = ops[i.index()];
        }
        for (Index i; i < extra.value();) {
            Index source;
            if (!source.try_set((range_constant<kMaxInlineOperands>() + i).value()))
                return err(RirError::InvalidState);
            extra_ops[i.index()] = ops[source.index()];
            if (!i.try_set((i + range_constant<1>()).value())) return err(RirError::InvalidState);
        }
        inst->extra_operands = extra_ops;
        inst->operand_count = count;
        return {};
    }

    // ── Constants ───────────────────────────────────────────────────

    Result<ValueId> emit_const_str(Str val, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::ConstStr, ty, loc));
        inst->imm.str_val = val;
        return vid;
    }

    Result<ValueId> emit_const_i32(i32 val, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::ConstI32, ty, loc));
        inst->imm.i32_val = val;
        return vid;
    }

    Result<ValueId> emit_const_i64(i64 val, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::ConstI64, ty, loc));
        inst->imm.i64_val = val;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_integer(TypeKind kind, __int128 val, SourceLoc loc) {
        if (!integer_fits(kind, val)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(kind));
        auto [inst, vid] = TRY(emit(Opcode::ConstInteger, ty, loc));
        inst->imm.wide_val.set(val);
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_integer(const IntRange& range, __int128 val, SourceLoc loc) {
        auto* ty = TRY(make_range_type(range));
        if (!range_contains(resolved_int_range(ty), val)) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::ConstInteger, ty, loc));
        inst->imm.wide_val.set(val);
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_integer_cast(TypeKind kind,
                                                    ValueId input,
                                                    SourceLoc loc,
                                                    bool proven_safe = false) {
        if (!valid_val(input) || !integer_bits(kind) ||
            !integer_bits(cur_func->values[input.id].type->kind))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(kind));
        auto [inst, vid] = TRY(emit(Opcode::IntegerCast, ty, loc));
        inst->operands[0] = input;
        inst->operand_count = 1;
        inst->proven_safe_arithmetic = proven_safe;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_integer_cast(const IntRange& target_range,
                                                    ValueId input,
                                                    SourceLoc loc,
                                                    bool proven_safe = false) {
        if (!valid_val(input) || !cur_func->values[input.id].type ||
            !integer_bits(cur_func->values[input.id].type->kind))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_range_type(target_range));
        auto [inst, vid] = TRY(emit(Opcode::IntegerCast, ty, loc));
        inst->operands[0] = input;
        inst->operand_count = 1;
        inst->proven_safe_arithmetic = proven_safe;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_try_integer_cast(const Type* target_type,
                                                        ValueId input,
                                                        SourceLoc loc = {},
                                                        bool skip_lower = false,
                                                        bool skip_upper = false) {
        if (!valid_val(input) || !cur_func->values[input.id].type ||
            !integer_bits(cur_func->values[input.id].type->kind) ||
            !valid_int_range_for_type(target_type))
            return err(RirError::InvalidState);
        const Type* canonical_target = target_type->has_int_range
                                           ? TRY(make_range_type(target_type->range))
                                           : TRY(make_type(target_type->kind));
        auto* opt_ty = TRY(make_type(TypeKind::Optional, canonical_target));
        auto [inst, vid] = TRY(emit(Opcode::TryIntegerCast, opt_ty, loc));
        inst->operands[0] = input;
        inst->operand_count = 1;
        inst->skip_lower_bound_check = skip_lower;
        inst->skip_upper_bound_check = skip_upper;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_try_integer_cast(const IntRange& target_range,
                                                        ValueId input,
                                                        SourceLoc loc = {},
                                                        bool skip_lower = false,
                                                        bool skip_upper = false) {
        auto* target_type = TRY(make_range_type(target_range));
        return emit_try_integer_cast(target_type, input, loc, skip_lower, skip_upper);
    }

    Result<ValueId> emit_const_bool(bool val, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::ConstBool, ty, loc));
        inst->imm.bool_val = val;
        return vid;
    }

    Result<ValueId> emit_const_duration(i64 seconds, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Duration));
        auto [inst, vid] = TRY(emit(Opcode::ConstDuration, ty, loc));
        inst->imm.i64_val = seconds;
        return vid;
    }

    Result<ValueId> emit_const_bytesize(i64 bytes, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::ByteSize));
        auto [inst, vid] = TRY(emit(Opcode::ConstByteSize, ty, loc));
        inst->imm.i64_val = bytes;
        return vid;
    }

    Result<ValueId> emit_const_method(u8 method, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Method));
        auto [inst, vid] = TRY(emit(Opcode::ConstMethod, ty, loc));
        inst->imm.method_val = method;
        return vid;
    }

    Result<ValueId> emit_const_status(i32 code, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::StatusCode));
        auto [inst, vid] = TRY(emit(Opcode::ConstStatus, ty, loc));
        inst->imm.i32_val = code;
        return vid;
    }

    // ── Request access ──────────────────────────────────────────────

    Result<ValueId> emit_req_header(Str name, SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::ReqHeader, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_header_all(Str name, SourceLoc loc = {}) {
        if (!name.ptr || name.len.value() == 0) return err(RirError::InvalidState);
        for (::safecpp::range_int<0> i; i < name.len.value(); ++i)
            if (!is_http_tchar(byte_value(name.ptr[i.index()]))) return err(RirError::InvalidState);
        auto* element = TRY(make_type(TypeKind::Str));
        auto* array = TRY(make_type(TypeKind::Array, element));
        auto* ty = TRY(make_type(TypeKind::Optional, array));
        auto [inst, vid] = TRY(emit(Opcode::ReqHeaderAll, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_str_split(ValueId text, ValueId separator, SourceLoc loc = {}) {
        if (!val_has_type(text, TypeKind::Str) || !val_has_type(separator, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* element = TRY(make_type(TypeKind::Str));
        auto* array = TRY(make_type(TypeKind::Array, element));
        auto* type = TRY(make_type(TypeKind::Optional, array));
        auto [inst, value] = TRY(emit(Opcode::StrSplit, type, loc));
        inst->operand_count = 2;
        inst->operands[0] = text;
        inst->operands[1] = separator;
        return value;
    }

    Result<ValueId> emit_req_query_all(Str name, SourceLoc loc = {}) {
        if (!http_query_name_valid(name)) return err(RirError::InvalidState);
        auto* element = TRY(make_type(TypeKind::Str));
        auto* array = TRY(make_type(TypeKind::Array, element));
        auto* ty = TRY(make_type(TypeKind::Optional, array));
        auto [inst, vid] = TRY(emit(Opcode::ReqQueryAll, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_header_count(Str name, SourceLoc loc = {}) {
        if (!name.ptr || name.len.value() == 0) return err(RirError::InvalidState);
        for (::safecpp::range_int<0> i; i < name.len.value(); ++i)
            if (!is_http_tchar(byte_value(name.ptr[i.index()]))) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::ReqHeaderCount, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_req_header_at(Str name, ValueId index, SourceLoc loc = {}) {
        if (!name.ptr || name.len == 0) return err(RirError::InvalidState);
        for (::safecpp::range_int<0> i; i < name.len.value(); ++i)
            if (!is_http_tchar(byte_value(name.ptr[i.index()]))) return err(RirError::InvalidState);
        if (!val_has_type(index, TypeKind::I32) && !val_has_type(index, TypeKind::I64) &&
            !val_has_type(index, TypeKind::Int))
            return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::ReqHeaderAt, ty, loc));
        inst->operands[0] = index;
        inst->operand_count = 1;
        inst->imm.str_val = name;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_req_query_count(Str name, SourceLoc loc = {}) {
        if (!http_query_name_valid(name)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::ReqQueryCount, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_req_query_at(Str name, ValueId index, SourceLoc loc = {}) {
        if (!http_query_name_valid(name)) return err(RirError::InvalidState);
        if (!val_has_type(index, TypeKind::I32) && !val_has_type(index, TypeKind::I64) &&
            !val_has_type(index, TypeKind::Int))
            return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::ReqQueryAt, ty, loc));
        inst->operands[0] = index;
        inst->operand_count = 1;
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_unique_header(Str name, SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::ReqUniqueHeader, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_param(Str name, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::ReqParam, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_method(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Method));
        return TRY(emit(Opcode::ReqMethod, ty, loc)).vid;
    }

    Result<ValueId> emit_req_path(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        return TRY(emit(Opcode::ReqPath, ty, loc)).vid;
    }

    Result<ValueId> emit_req_path_only(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        return TRY(emit(Opcode::ReqPathOnly, ty, loc)).vid;
    }

    Result<ValueId> emit_ws_message_field(WsMessageFieldId field, SourceLoc loc = {}) {
        if (!ws_message_field_valid(std::to_underlying(field)))
            return core::make_unexpected(RirError::InvalidState);
        const bool kBool = ws_message_field_is_bool(field);
        const TypeKind kKind = ws_message_field_is_string(field)                 ? TypeKind::Str
                               : field == WsMessageFieldId::ConnectionRemoteAddr ? TypeKind::IP
                               : kBool                                           ? TypeKind::Bool
                               : field == WsMessageFieldId::Length               ? TypeKind::I64
                                                                                 : TypeKind::I32;
        auto* ty = TRY(make_type(kKind));
        auto result = TRY(emit(Opcode::WsMessageField, ty, loc));
        result.inst->imm.i32_val = std::to_underlying(field);
        return result.vid;
    }

    Result<ValueId> emit_ws_forward(ValueId payload, u8 opcode, SourceLoc loc = {}) {
        if (!val_has_type(payload, TypeKind::Str) || (opcode != 1 && opcode != 2))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::WsForward, ty, loc));
        inst->operands[0] = payload;
        inst->operand_count = 1;
        inst->imm.i32_val = opcode;
        return vid;
    }

    Result<ValueId> emit_ws_close(ValueId code, ValueId reason, SourceLoc loc = {}) {
        if ((!val_has_type(code, TypeKind::I32) && !val_has_type(code, TypeKind::I64)) ||
            !val_has_type(reason, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::WsClose, ty, loc));
        inst->operands[0] = code;
        inst->operands[1] = reason;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_req_body(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        return TRY(emit(Opcode::ReqBody, ty, loc)).vid;
    }

    Result<ValueId> emit_req_keep_alive(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        return TRY(emit(Opcode::ReqKeepAlive, ty, loc)).vid;
    }

    Result<ValueId> emit_req_chunked(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        return TRY(emit(Opcode::ReqChunked, ty, loc)).vid;
    }

    Result<ValueId> emit_req_has_content_length(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        return TRY(emit(Opcode::ReqHasContentLength, ty, loc)).vid;
    }

    Result<ValueId> emit_req_http10(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        return TRY(emit(Opcode::ReqHttp10, ty, loc)).vid;
    }

    Result<ValueId> emit_req_http11(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Bool));
        return TRY(emit(Opcode::ReqHttp11, ty, loc)).vid;
    }

    Result<ValueId> emit_req_http_version(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::Str));
        return TRY(emit(Opcode::ReqHttpVersion, ty, loc)).vid;
    }

    Result<ValueId> emit_resume_event_kind(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I32));
        return TRY(emit(Opcode::ResumeEventKind, ty, loc)).vid;
    }

    Result<ValueId> emit_resume_event_result(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I32));
        return TRY(emit(Opcode::ResumeEventResult, ty, loc)).vid;
    }

    Result<ValueId> emit_ctx_slot_count(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I32));
        return TRY(emit(Opcode::CtxSlotCount, ty, loc)).vid;
    }

    [[nodiscard]] Result<ValueId> emit_ctx_load_scalar(i64 slot,
                                                       TypeKind kind,
                                                       SourceLoc loc = {},
                                                       bool compact_i64_slot = false) {
        if (!persistent_scalar_fits(slot, kind, compact_i64_slot))
            return err(RirError::InvalidState);
        range_int<0, kMaxJitHandlerSlots> checked_slot;
        if (!checked_slot.try_set(slot)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(kind));
        auto [inst, value] = TRY(emit(Opcode::CtxLoadSlotScalar, ty, loc));
        inst->imm.i32_val = checked_slot.to<Instruction::Immediate::RirImmediateI32>();
        inst->compact_i64_slot = compact_i64_slot;
        return value;
    }

    [[nodiscard]] Result<ValueId> emit_ctx_load_scalar(i64 slot,
                                                       const Type* ty,
                                                       SourceLoc loc = {},
                                                       bool compact_i64_slot = false) {
        if (!ty) return err(RirError::InvalidState);
        if (ty->kind == TypeKind::Bool) {
            if (ty->has_int_range || ty->inner || ty->struct_def)
                return err(RirError::InvalidState);
        } else if (!valid_int_range_for_type(ty)) {
            return err(RirError::InvalidState);
        }
        if (!persistent_scalar_fits(slot, ty->kind, compact_i64_slot))
            return err(RirError::InvalidState);
        range_int<0, kMaxJitHandlerSlots> checked_slot;
        if (!checked_slot.try_set(slot)) return err(RirError::InvalidState);
        const Type* canonical =
            ty->has_int_range ? TRY(make_range_type(ty->range)) : TRY(make_type(ty->kind));
        auto [inst, value] = TRY(emit(Opcode::CtxLoadSlotScalar, canonical, loc));
        inst->imm.i32_val = checked_slot.to<Instruction::Immediate::RirImmediateI32>();
        inst->compact_i64_slot = compact_i64_slot;
        return value;
    }

    [[nodiscard]] VoidResult emit_ctx_store_scalar(i64 slot,
                                                   ValueId value,
                                                   SourceLoc loc = {},
                                                   bool compact_i64_slot = false) {
        if (!valid_val(value) || !cur_func->values[value.id].type ||
            !persistent_scalar_fits(slot, cur_func->values[value.id].type->kind, compact_i64_slot))
            return err(RirError::InvalidState);
        range_int<0, kMaxJitHandlerSlots> checked_slot;
        if (!checked_slot.try_set(slot)) return err(RirError::InvalidState);
        auto result = TRY(emit(Opcode::CtxStoreSlotScalar, nullptr, loc));
        result.inst->imm.i32_val = checked_slot.to<Instruction::Immediate::RirImmediateI32>();
        result.inst->compact_i64_slot = compact_i64_slot;
        result.inst->operand_count = 1;
        result.inst->operands[0] = value;
        return {};
    }

    Result<ValueId> emit_ctx_load_slot_i32(u32 slot, SourceLoc loc = {}) {
        range_int<0, __int128_t{INT32_MAX} + 1> checked_slot;
        if (!checked_slot.try_set(slot)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::CtxLoadSlotI32, ty, loc));
        inst->imm.i32_val = checked_slot.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_req_remote_addr(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::IP));
        return TRY(emit(Opcode::ReqRemoteAddr, ty, loc)).vid;
    }

    Result<ValueId> emit_req_content_length(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::ByteSize));
        return TRY(emit(Opcode::ReqContentLength, ty, loc)).vid;
    }

    Result<ValueId> emit_req_cookie(Str name, SourceLoc loc = {}, bool unique = false) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(unique ? Opcode::ReqUniqueCookie : Opcode::ReqCookie, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_query(Str name, SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::ReqQuery, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_req_query_string(SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        return TRY(emit(Opcode::ReqQueryString, ty, loc)).vid;
    }

    Result<ValueId> emit_req_routing_property(bool string, i32 selector, SourceLoc loc = {}) {
        if (selector < 0 || selector > 2) return err(RirError::InvalidState);
        const Type* ty;
        if (string) {
            auto* inner = TRY(make_type(TypeKind::Str));
            ty = TRY(make_type(TypeKind::Optional, inner));
        } else {
            ty = TRY(make_type(selector == 2 ? TypeKind::Bool : TypeKind::I32));
        }
        auto result =
            TRY(emit(string ? Opcode::ReqRoutingString : Opcode::ReqConnectionScalar, ty, loc));
        result.inst->imm.i32_val = selector;
        return result.vid;
    }

    Result<ValueId> emit_req_tls_client_cert_sha256(SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        return TRY(emit(Opcode::ReqTlsClientCertSha256, ty, loc)).vid;
    }

    // ── Request mutation ────────────────────────────────────────────

    VoidResult emit_req_set_header(Str name, ValueId val, SourceLoc loc = {}) {
        if (!val_has_type(val, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_set_owned_header(Str name, ValueId val, SourceLoc loc = {}) {
        if (!val_has_type(val, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetOwnedHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_add_header(Str name, ValueId val, SourceLoc loc = {}) {
        if (!val_has_type(val, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqAddHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_add_owned_header(Str name, ValueId val, SourceLoc loc = {}) {
        if (!val_has_type(val, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqAddOwnedHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_remove_header(Str name, SourceLoc loc = {}) {
        auto r = TRY(emit(Opcode::ReqRemoveHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        return {};
    }

    Result<ValueId> emit_resp_header(Str name, ValueId fallback, SourceLoc loc = {}) {
        if (!val_has_type(fallback, TypeKind::Optional) ||
            cur_func->values[fallback.id].type->inner == nullptr ||
            cur_func->values[fallback.id].type->inner->kind != TypeKind::Str)
            return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto r = TRY(emit(Opcode::RespHeader, ty, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = fallback;
        r.inst->operand_count = 1;
        return r.vid;
    }

    VoidResult emit_resp_set_header(Str name, ValueId val, SourceLoc loc = {}) {
        const bool kOptionalStr = val_has_type(val, TypeKind::Optional) &&
                                  cur_func->values[val.id].type->inner != nullptr &&
                                  cur_func->values[val.id].type->inner->kind == TypeKind::Str;
        if (!val_has_type(val, TypeKind::Str) && !kOptionalStr) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RespSetHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_resp_add_header(Str name, ValueId val, SourceLoc loc = {}) {
        if (!val_has_type(val, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RespAddHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        r.inst->operands[0] = val;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_resp_remove_header(Str name, SourceLoc loc = {}) {
        auto r = TRY(emit(Opcode::RespRemoveHeader, nullptr, loc));
        r.inst->imm.str_val = name;
        return {};
    }

    VoidResult emit_resp_commit_headers(SourceLoc loc = {}) {
        TRY_VOID(emit(Opcode::RespCommitHeaders, nullptr, loc));
        return {};
    }

    VoidResult emit_req_set_hash(ValueId key, ValueId seed, SourceLoc loc = {}) {
        if ((!val_has_type(key, TypeKind::Str) && !val_has_type(key, TypeKind::IP)) ||
            !val_has_type(seed, TypeKind::Str))
            return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetHash, nullptr, loc));
        r.inst->operands[0] = key;
        r.inst->operands[1] = seed;
        r.inst->operand_count = 2;
        return {};
    }

    VoidResult emit_req_set_path(ValueId path, SourceLoc loc = {}, bool owned = false) {
        if (!val_has_type(path, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetPath, nullptr, loc));
        r.inst->imm.i32_val = owned ? 1 : 0;
        r.inst->operands[0] = path;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_set_body(ValueId body, SourceLoc loc = {}, bool owned = false) {
        if (!val_has_type(body, TypeKind::Str)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetBody, nullptr, loc));
        r.inst->imm.i32_val = owned ? 1 : 0;
        r.inst->operands[0] = body;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_req_set_target_transform(u32 transform_id, SourceLoc loc = {}) {
        range_int<1, __int128_t{kMaxForwardTargetTransforms} + 1> checked_transform;
        if (!checked_transform.try_set(transform_id)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::ReqSetTargetTransform, nullptr, loc));
        r.inst->imm.i32_val = checked_transform.to<Instruction::Immediate::RirImmediateI32>();
        return {};
    }

    VoidResult emit_ctx_store_slot_i32(u32 slot, ValueId value, SourceLoc loc = {}) {
        if (!val_has_type(value, TypeKind::I32)) return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_slot;
        if (!checked_slot.try_set(slot)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::CtxStoreSlotI32, nullptr, loc));
        r.inst->imm.i32_val = checked_slot.to<Instruction::Immediate::RirImmediateI32>();
        r.inst->operands[0] = value;
        r.inst->operand_count = 1;
        return {};
    }

    // ── String operations ───────────────────────────────────────────

    Result<ValueId> emit_str_constant_time_equal(ValueId str, ValueId rhs, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(rhs, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::StrConstantTimeEqual, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_bearer_matches(ValueId str, ValueId rhs, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(rhs, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::BearerMatches, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_basic_matches(ValueId str, ValueId rhs, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(rhs, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::BasicMatches, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_http_list_allows(
        Opcode op, ValueId allowed, ValueId requested, ValueId flag, SourceLoc loc) {
        if ((op != Opcode::HttpTokenListAllows && op != Opcode::HttpOriginListAllows) ||
            !val_has_type(allowed, TypeKind::Str) || !val_has_type(requested, TypeKind::Str) ||
            !val_has_type(flag, TypeKind::Bool))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(op, ty, loc));
        const ValueId kOperands[] = {allowed, requested, flag};
        auto stored = set_operands(inst, kOperands, 3);
        if (!stored) return err(stored.error());
        return vid;
    }

    Result<ValueId> emit_http_token_list_allows(ValueId allowed,
                                                ValueId requested,
                                                ValueId sensitive,
                                                SourceLoc loc = {}) {
        return emit_http_list_allows(
            Opcode::HttpTokenListAllows, allowed, requested, sensitive, loc);
    }

    Result<ValueId> emit_http_origin_list_allows(ValueId allowed,
                                                 ValueId origin,
                                                 ValueId credentials,
                                                 SourceLoc loc = {}) {
        return emit_http_list_allows(
            Opcode::HttpOriginListAllows, allowed, origin, credentials, loc);
    }

    Result<ValueId> emit_hmac_sha256_matches(
        ValueId message, ValueId key, ValueId signature, ValueId prefix, SourceLoc loc = {}) {
        if (!val_has_type(message, TypeKind::Str) || !val_has_type(key, TypeKind::Str) ||
            !val_has_type(signature, TypeKind::Str) || !val_has_type(prefix, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::HmacSha256Matches, ty, loc));
        const ValueId kOperands[] = {message, key, signature, prefix};
        auto stored = set_operands(inst, kOperands, 4);
        if (!stored) return err(stored.error());
        return vid;
    }

    Result<ValueId> emit_standard_webhook_valid(ValueId id,
                                                ValueId timestamp,
                                                ValueId signature,
                                                ValueId body,
                                                ValueId raw_key,
                                                SourceLoc loc = {}) {
        if (!val_has_type(id, TypeKind::Str) || !val_has_type(timestamp, TypeKind::Str) ||
            !val_has_type(signature, TypeKind::Str) || !val_has_type(body, TypeKind::Str) ||
            !val_has_type(raw_key, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::StandardWebhookValid, ty, loc));
        const ValueId kOperands[] = {id, timestamp, signature, body, raw_key};
        auto stored = set_operands(inst, kOperands, 5);
        if (!stored) return err(stored.error());
        return vid;
    }

    Result<ValueId> emit_signed_request_valid(ValueId method,
                                              ValueId target,
                                              ValueId authorization,
                                              ValueId date,
                                              ValueId digest,
                                              ValueId body,
                                              ValueId key_id,
                                              ValueId key,
                                              SourceLoc loc = {}) {
        if (!val_has_type(method, TypeKind::Method) || !val_has_type(target, TypeKind::Str) ||
            !val_has_type(authorization, TypeKind::Str) || !val_has_type(date, TypeKind::Str) ||
            !val_has_type(digest, TypeKind::Str) || !val_has_type(body, TypeKind::Str) ||
            !val_has_type(key_id, TypeKind::Str) || !val_has_type(key, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::SignedRequestValid, ty, loc));
        const ValueId kOperands[] = {
            method, target, authorization, date, digest, body, key_id, key};
        auto stored = set_operands(inst, kOperands, 8);
        if (!stored) return err(stored.error());
        return vid;
    }

    Result<ValueId> emit_jwt_claims_valid_with_lifetime(ValueId claims,
                                                        ValueId issuer,
                                                        ValueId audience,
                                                        ValueId max_age,
                                                        ValueId max_lifetime,
                                                        SourceLoc loc = {}) {
        if (!val_has_type(claims, TypeKind::Str) || !val_has_type(issuer, TypeKind::Str) ||
            !val_has_type(audience, TypeKind::Str) || !val_has_type(max_age, TypeKind::I64) ||
            !val_has_type(max_lifetime, TypeKind::I64))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::JwtClaimsValidWithLifetime, ty, loc));
        const ValueId kOperands[] = {claims, issuer, audience, max_age, max_lifetime};
        auto stored = set_operands(inst, kOperands, 5);
        if (!stored) {
            rollback_emit({inst, vid});
            return err(stored.error());
        }
        return vid;
    }

    Result<ValueId> emit_str_length(ValueId str, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I32));
        auto [inst, vid] = TRY(emit(Opcode::StrLength, ty, loc));
        inst->operands[0] = str;
        inst->operand_count = 1;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_fnv(Opcode op, ValueId str, SourceLoc loc = {}) {
        if (op != Opcode::Fnv32 && op != Opcode::Fnv64) return err(RirError::InvalidState);
        if (!val_has_type(str, TypeKind::Str)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(op == Opcode::Fnv64 ? TypeKind::I64 : TypeKind::I32));
        auto [inst, vid] = TRY(emit(op, ty, loc));
        inst->operands[0] = str;
        inst->operand_count = 1;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_fnv32(ValueId str, SourceLoc loc = {}) {
        return emit_fnv(Opcode::Fnv32, str, loc);
    }

    [[nodiscard]] Result<ValueId> emit_fnv64(ValueId str, SourceLoc loc = {}) {
        return emit_fnv(Opcode::Fnv64, str, loc);
    }

    Result<ValueId> emit_str_has_prefix(ValueId str, ValueId prefix, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(prefix, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::StrHasPrefix, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = prefix;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_str_predicate(ValueId text,
                                       ValueId needle,
                                       u32 predicate,
                                       SourceLoc loc = {}) {
        range_int<0, 4> checked_predicate;
        if (!checked_predicate.try_set(predicate) || !val_has_type(text, TypeKind::Str) ||
            !val_has_type(needle, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::StrPredicate, ty, loc));
        inst->operands[0] = text;
        inst->operands[1] = needle;
        inst->operand_count = 2;
        inst->imm.i32_val = checked_predicate.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_str_transform(
        ValueId text, ValueId needle, ValueId replacement, u32 mode, SourceLoc loc = {}) {
        range_int<0, 3> checked_mode;
        if (!checked_mode.try_set(mode) || !val_has_type(text, TypeKind::Str) ||
            !val_has_type(needle, TypeKind::Str) || !val_has_type(replacement, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::StrTransform, ty, loc));
        inst->operands[0] = text;
        inst->operands[1] = needle;
        inst->operands[2] = replacement;
        inst->operand_count = 3;
        inst->imm.i32_val = checked_mode.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_str_regex_replace(ValueId text,
                                           ValueId replacement,
                                           Str pattern,
                                           SourceLoc loc = {}) {
        if (!val_has_type(text, TypeKind::Str) || !val_has_type(replacement, TypeKind::Str) ||
            !pattern.ptr || pattern.len.value() == 0 || pattern.len.value() > 1024)
            return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::StrRegexReplace, ty, loc));
        inst->operands[0] = text;
        inst->operands[1] = replacement;
        inst->operand_count = 2;
        inst->imm.str_val = pattern;
        return vid;
    }

    Result<ValueId> emit_str_trim_ascii(ValueId str, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::StrTrimAscii, ty, loc));
        inst->operands[0] = str;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_str_trim_prefix(ValueId str, ValueId prefix, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(prefix, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::StrTrimPrefix, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = prefix;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_str_trim_suffix(ValueId str, ValueId suffix, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str) || !val_has_type(suffix, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::StrTrimSuffix, ty, loc));
        inst->operands[0] = str;
        inst->operands[1] = suffix;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_str_regex_capture(ValueId str,
                                           Str pattern,
                                           u32 group,
                                           SourceLoc loc = {}) {
        range_int<0, 9> checked_group;
        if (!val_has_type(str, TypeKind::Str) || !checked_group.try_set(group) || !pattern.ptr ||
            pattern.len.value() == 0 || pattern.len.value() > 1024)
            return err(RirError::InvalidState);
        auto index =
            TRY(emit_const_i32(checked_group.to<Instruction::Immediate::RirImmediateI32>(), loc));
        auto* inner = TRY(make_type(TypeKind::Str));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto result = TRY(emit(Opcode::StrRegexCapture, ty, loc));
        result.inst->operands[0] = str;
        result.inst->operands[1] = index;
        result.inst->operand_count = 2;
        result.inst->imm.str_val = pattern;
        return result.vid;
    }

    Result<ValueId> emit_str_regex_match(ValueId str, Str pattern, SourceLoc loc = {}) {
        if (!val_has_type(str, TypeKind::Str)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::StrRegexMatch, ty, loc));
        inst->operands[0] = str;
        inst->operand_count = 1;
        inst->imm.str_val = pattern;
        return vid;
    }

    Result<ValueId> emit_str_interpolate(const ValueId* parts, u32 count, SourceLoc loc = {}) {
        if (!parts || count == 0 || count > 64) return err(RirError::InvalidState);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
            if (!val_has_type(parts[i.index()], TypeKind::Str)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Str));
        auto r = TRY(emit(Opcode::StrInterpolate, ty, loc));
        auto ops = set_operands(r.inst, parts, count);
        if (!ops) {
            rollback_emit(r);
            return err(ops.error());
        }
        return r.vid;
    }

    // ── Comparisons ─────────────────────────────────────────────────

    static bool is_cmp_opcode(Opcode op) {
        switch (op) {
            case Opcode::CmpEq:
            case Opcode::CmpNe:
            case Opcode::CmpLt:
            case Opcode::CmpGt:
            case Opcode::CmpLe:
            case Opcode::CmpGe:
                return true;
            default:
                return false;
        }
    }

    Result<ValueId> emit_cmp(Opcode cmp_op, ValueId lhs, ValueId rhs, SourceLoc loc = {}) {
        if (!is_cmp_opcode(cmp_op) || !valid_val(lhs) || !valid_val(rhs))
            return err(RirError::InvalidState);
        // Operands must have matching types (structural comparison).
        auto* lhs_ty = cur_func->values[lhs.id].type;
        if (!types_equal(lhs_ty, cur_func->values[rhs.id].type)) return err(RirError::InvalidState);
        // Ordered comparisons (lt/gt/le/ge) only valid on orderable types.
        if (cmp_op != Opcode::CmpEq && cmp_op != Opcode::CmpNe) {
            if (!lhs_ty) return err(RirError::InvalidState);
            auto k = lhs_ty->kind;
            bool orderable = integer_bits(k) || k == TypeKind::F64 || k == TypeKind::ByteSize ||
                             k == TypeKind::Duration || k == TypeKind::Time ||
                             k == TypeKind::StatusCode || k == TypeKind::Str;
            if (!orderable) return err(RirError::InvalidState);
        }
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(cmp_op, ty, loc));
        inst->operands[0] = lhs;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        return vid;
    }

    // ── Bitwise ─────────────────────────────────────────────────────

    static bool is_bit_opcode(Opcode op) {
        switch (op) {
            case Opcode::BitAnd:
            case Opcode::BitOr:
            case Opcode::BitXor:
            case Opcode::BitShl:
            case Opcode::BitShr:
                return true;
            default:
                return false;
        }
    }

    Result<ValueId> emit_bit(Opcode bit_op, ValueId lhs, ValueId rhs, SourceLoc loc = {}) {
        if (!is_bit_opcode(bit_op) || !valid_val(lhs) || !valid_val(rhs))
            return err(RirError::InvalidState);
        auto* ty = cur_func->values[lhs.id].type;
        if (!ty || !integer_bits(ty->kind) || !types_equal(ty, cur_func->values[rhs.id].type) ||
            !supports_bitwise(resolved_int_range(ty)))
            return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(bit_op, ty, loc));
        inst->operands[0] = lhs;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        return vid;
    }

    // ── Arithmetic ──────────────────────────────────────────────────

    static bool is_arith_opcode(Opcode op) {
        switch (op) {
            case Opcode::Add:
            case Opcode::Sub:
            case Opcode::Mul:
            case Opcode::Div:
            case Opcode::Mod:
            case Opcode::MaxInt:
            case Opcode::MinInt:
                return true;
            default:
                return false;
        }
    }

    [[nodiscard]] Result<ValueId> emit_arith(Opcode arith_op,
                                             ValueId lhs,
                                             ValueId rhs,
                                             SourceLoc loc = {},
                                             bool checked_result = false,
                                             bool proven_safe = false,
                                             bool wrapping = false,
                                             bool compute_in_i64 = false) {
        if (!is_arith_opcode(arith_op) || !valid_val(lhs) || !valid_val(rhs))
            return err(RirError::InvalidState);
        if (wrapping &&
            (checked_result || proven_safe || compute_in_i64 ||
             (arith_op != Opcode::Add && arith_op != Opcode::Sub && arith_op != Opcode::Mul)))
            return err(RirError::InvalidState);
        if (compute_in_i64 &&
            (!proven_safe || checked_result ||
             (arith_op != Opcode::Add && arith_op != Opcode::Sub && arith_op != Opcode::Mul &&
              arith_op != Opcode::Div && arith_op != Opcode::Mod)))
            return err(RirError::InvalidState);
        auto* ty = cur_func->values[lhs.id].type;
        if (!ty || !integer_bits(ty->kind) || !types_equal(ty, cur_func->values[rhs.id].type))
            return err(RirError::InvalidState);
        if (compute_in_i64 && ty->kind != TypeKind::Int) return err(RirError::InvalidState);
        if (wrapping && !supports_wrapping(resolved_int_range(ty)))
            return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(arith_op, ty, loc));
        inst->operands[0] = lhs;
        inst->operands[1] = rhs;
        inst->operand_count = 2;
        inst->checked_arithmetic_result = checked_result;
        inst->proven_safe_arithmetic = proven_safe;
        inst->wrapping_arithmetic = wrapping;
        inst->compute_in_i64 = compute_in_i64;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_arithmetic_overflow(ValueId arithmetic, SourceLoc loc = {}) {
        if (!valid_val(arithmetic)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::ArithmeticOverflow, ty, loc));
        inst->operands[0] = arithmetic;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_sext_i64(ValueId v, SourceLoc loc = {}) {
        if (!valid_val(v) || !val_has_type(v, TypeKind::I32)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::SextI64, ty, loc));
        inst->operands[0] = v;
        inst->operand_count = 1;
        return vid;
    }

    // ── Domain operations ───────────────────────────────────────────

    Result<ValueId> emit_resp_body(ValueId value, SourceLoc loc = {}) {
        if (!val_has_type(value, TypeKind::Str)) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::RespBody, nullptr, loc));
        inst->operands[0] = value;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_json(u32 op,
                              TypeKind result,
                              bool optional,
                              const ValueId* args,
                              u32 count,
                              SourceLoc loc = {}) {
        const auto bytes_read = json::bytes_read_spec(static_cast<json::Op>(op));
        if (bytes_read.width &&
            (count != 2 || !args || !val_has_type(args[0], TypeKind::Str) ||
             !val_has_type(args[1], TypeKind::I32) ||
             result != (bytes_read.wide ? TypeKind::I64 : TypeKind::I32) || !optional))
            return err(RirError::InvalidState);
        const bool kFormat = op == std::to_underlying(json::Op::FormatInt);
        const bool kBytes = op == std::to_underlying(json::Op::BytesFromString);
        if ((kFormat || kBytes) &&
            (count != 1 || !args || result != TypeKind::Str || optional != kFormat ||
             (kBytes ? !val_has_type(args[0], TypeKind::Str)
                     : !val_has_type(args[0], TypeKind::I32) &&
                           !val_has_type(args[0], TypeKind::I64) &&
                           !val_has_type(args[0], TypeKind::Int))))
            return err(RirError::InvalidState);
        const bool bytes_slice = op == std::to_underlying(json::Op::BytesSlice);
        const bool bytes_find = op == std::to_underlying(json::Op::BytesFind);
        const bool bytes_concat = op == std::to_underlying(json::Op::BytesConcat);
        if ((bytes_slice || bytes_find || bytes_concat) &&
            (count != 3 || !args || !val_has_type(args[0], TypeKind::Str) ||
             !val_has_type(args[1], bytes_slice ? TypeKind::I32 : TypeKind::Str) ||
             !val_has_type(args[2], TypeKind::I32) || !optional ||
             result != (bytes_find ? TypeKind::I32 : TypeKind::Str)))
            return err(RirError::InvalidState);
        const bool parse_int = op == std::to_underlying(json::Op::ParseInt);
        const bool parse_int64 = op == std::to_underlying(json::Op::ParseInt64);
        if ((parse_int || parse_int64) &&
            (count != 1 || !args || !val_has_type(args[0], TypeKind::Str) || !optional ||
             result != (parse_int64 ? TypeKind::I64 : TypeKind::I32)))
            return err(RirError::InvalidState);
        if ((op == u8(json::Op::OauthPkceS256) || op == u8(json::Op::OauthFormComponent)) &&
            (count != 1 || !args || !val_has_type(args[0], TypeKind::Str) || !optional ||
             result != TypeKind::Str))
            return err(RirError::InvalidState);
        const bool kResource =
            op == std::to_underlying(json::Op::OauthClientCredentialsResourceRequest) ||
            op == std::to_underlying(json::Op::OauthTokenExchangeRequest);
        const bool kIntrospectionRequest =
            op == std::to_underlying(json::Op::OauthIntrospectionRequest) ||
            op == std::to_underlying(json::Op::OauthClientCredentialsRequest) ||
            op == std::to_underlying(json::Op::OauthClientBasicAuthorization) || kResource;
        const bool kIntrospectionValid =
            op == std::to_underlying(json::Op::OauthIntrospectionValid);
        if (kIntrospectionRequest || kIntrospectionValid) {
            if (count != (kResource ? 3u : 2u) || !args || !val_has_type(args[0], TypeKind::Str) ||
                !val_has_type(args[1], TypeKind::Str) ||
                (kResource && !val_has_type(args[2], TypeKind::Str)) ||
                result != (kIntrospectionRequest ? TypeKind::Str : TypeKind::Bool) ||
                optional != kIntrospectionRequest)
                return err(RirError::InvalidState);
        }
        const bool kJwtIssue = op == std::to_underlying(json::Op::JwtIssueHs256);
        const bool kJwtIssueWithId = op == std::to_underlying(json::Op::JwtIssueHs256WithId);
        const bool kJwtIssueWithIdAndScope =
            op == std::to_underlying(json::Op::JwtIssueHs256WithIdAndScope);
        if ((kJwtIssue && count != 5) || (kJwtIssueWithId && count != 6) ||
            (kJwtIssueWithIdAndScope && count != 7) ||
            (!kJwtIssue && !kJwtIssueWithId && !kJwtIssueWithIdAndScope && count > 3) ||
            (count != 0 && args == nullptr))
            return err(RirError::InvalidState);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
            if (!valid_val(args[i.index()])) return err(RirError::InvalidState);
        if (kJwtIssue || kJwtIssueWithId || kJwtIssueWithIdAndScope) {
            const u32 kStringCount = kJwtIssueWithIdAndScope ? 6u : (kJwtIssueWithId ? 5u : 4u);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kStringCount; ++i)
                if (!val_has_type(args[i.index()], TypeKind::Str))
                    return err(RirError::InvalidState);
            if (!val_has_type(args[kStringCount], TypeKind::I32) || result != TypeKind::Str ||
                !optional)
                return err(RirError::InvalidState);
        }
        range_int<0, __int128_t{INT32_MAX} + 1> checked_op;
        if (!checked_op.try_set(op)) return err(RirError::InvalidState);
        const Type* ty = TRY(make_type(result));
        if (optional) ty = TRY(make_type(TypeKind::Optional, ty));
        auto [inst, vid] = TRY(emit(Opcode::JsonOp, ty, loc));
        inst->imm.i32_val = checked_op.to<Instruction::Immediate::RirImmediateI32>();
        auto stored = set_operands(inst, args, count);
        if (!stored) {
            rollback_emit({inst, vid});
            return err(stored.error());
        }
        return vid;
    }

    Result<ValueId> emit_hash_digest(u32 operation,
                                     const ValueId* args,
                                     u32 count,
                                     SourceLoc loc = {}) {
        const bool kKeyed = (operation & kHashHmacFlag) != 0;
        range_int<0, __int128_t{kHashHmacFlag} + std::to_underlying(HashAlgorithm::Sha512) + 1>
            checked_operation;
        if ((operation & ~kHashHmacFlag) > std::to_underlying(HashAlgorithm::Sha512) ||
            !checked_operation.try_set(operation) || count != (kKeyed ? 2u : 1u) || args == nullptr)
            return err(RirError::InvalidState);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
            if (!val_has_type(args[i.index()], TypeKind::Str)) return err(RirError::InvalidState);
        auto* str = TRY(make_type(TypeKind::Str));
        auto* optional = TRY(make_type(TypeKind::Optional, str));
        auto [inst, vid] = TRY(emit(Opcode::HashDigest, optional, loc));
        inst->imm.i32_val = checked_operation.to<Instruction::Immediate::RirImmediateI32>();
        auto stored = set_operands(inst, args, count);
        if (!stored) return err(stored.error());
        return vid;
    }

    Result<ValueId> emit_uuid(SourceLoc loc = {}) {
        auto* str = TRY(make_type(TypeKind::Str));
        auto* optional = TRY(make_type(TypeKind::Optional, str));
        return TRY(emit(Opcode::Uuid, optional, loc)).vid;
    }

    [[nodiscard]] Result<ValueId> emit_random_bytes(ValueId count, SourceLoc loc = {}) {
        if (!val_has_type(count, TypeKind::I32)) return err(RirError::InvalidState);
        auto* str = TRY(make_type(TypeKind::Str));
        auto* optional = TRY(make_type(TypeKind::Optional, str));
        auto [inst, vid] = TRY(emit(Opcode::RandomBytes, optional, loc));
        inst->operands[0] = count;
        inst->operand_count = 1;
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_jwe_decrypt_dir_a256gcm(ValueId input, SourceLoc loc = {}) {
        if (!val_has_type(input, TypeKind::Str)) return err(RirError::InvalidState);
        auto* str = TRY(make_type(TypeKind::Str));
        auto* optional = TRY(make_type(TypeKind::Optional, str));
        auto [inst, vid] = TRY(emit(Opcode::JweDecryptDirA256Gcm, optional, loc));
        inst->operands[0] = input;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_time_now_micros(SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I64));
        return TRY(emit(Opcode::TimeNowMicros, ty, loc)).vid;
    }

    [[nodiscard]] Result<ValueId> emit_time_now_unix(SourceLoc loc = {}) {
        auto* inner = TRY(make_type(TypeKind::I64));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        return TRY(emit(Opcode::TimeNowUnix, ty, loc)).vid;
    }

    Result<ValueId> emit_ip_parse(ValueId text, SourceLoc loc = {}) {
        if (!val_has_type(text, TypeKind::Str)) return err(RirError::InvalidState);
        auto* inner = TRY(make_type(TypeKind::IP));
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::IpParse, ty, loc));
        inst->operands[0] = text;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_ip_in_cidr(ValueId ip, Str cidr_lit, SourceLoc loc = {}) {
        if (!val_has_type(ip, TypeKind::IP)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::IpInCidr, ty, loc));
        inst->operands[0] = ip;
        inst->operand_count = 1;
        inst->imm.str_val = cidr_lit;
        return vid;
    }

    Result<ValueId> emit_ip_in_cidr(ValueId ip, ValueId cidr, SourceLoc loc = {}) {
        if (!val_has_type(ip, TypeKind::IP) || !val_has_type(cidr, TypeKind::Str))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::IpInCidr, ty, loc));
        inst->operands[0] = ip;
        inst->operands[1] = cidr;
        inst->operand_count = 2;
        return vid;
    }

    // ── Optional operations ─────────────────────────────────────────

    Result<ValueId> emit_opt_nil(const Type* inner_type, SourceLoc loc = {}) {
        if (!inner_type) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Optional, inner_type));
        return TRY(emit(Opcode::OptNil, ty, loc)).vid;
    }

    Result<ValueId> emit_opt_wrap(ValueId val, SourceLoc loc = {}) {
        if (!valid_val(val)) return err(RirError::InvalidState);
        auto* inner = cur_func->values[val.id].type;
        if (!inner) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Optional, inner));
        auto [inst, vid] = TRY(emit(Opcode::OptWrap, ty, loc));
        inst->operands[0] = val;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_opt_is_nil(ValueId opt, SourceLoc loc = {}) {
        if (!val_has_type(opt, TypeKind::Optional)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::OptIsNil, ty, loc));
        inst->operands[0] = opt;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_select(ValueId cond,
                                ValueId then_val,
                                ValueId else_val,
                                SourceLoc loc = {}) {
        if (!val_has_type(cond, TypeKind::Bool)) return err(RirError::InvalidState);
        if (!valid_val(then_val) || !valid_val(else_val)) return err(RirError::InvalidState);
        auto* then_ty = cur_func->values[then_val.id].type;
        auto* else_ty = cur_func->values[else_val.id].type;
        if (!types_equal(then_ty, else_ty)) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::Select, then_ty, loc));
        inst->operands[0] = cond;
        inst->operands[1] = then_val;
        inst->operands[2] = else_val;
        inst->operand_count = 3;
        return vid;
    }

    Result<ValueId> emit_array_new(const Type* element, u32 capacity, SourceLoc loc = {}) {
        range_int<1, 65> checked_capacity;
        if (!collected_element_type(element) || !checked_capacity.try_set(capacity))
            return err(RirError::InvalidState);
        const auto* array = TRY(make_type(TypeKind::Array, element));
        const auto* optional = TRY(make_type(TypeKind::Optional, array));
        auto [inst, vid] = TRY(emit(Opcode::ArrayNew, optional, loc));
        inst->imm.i32_val = checked_capacity.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_array_push(ValueId array, ValueId item, SourceLoc loc = {}) {
        if (!val_has_type(array, TypeKind::Array) || !valid_val(item) ||
            !types_equal(cur_func->values[array.id].type->inner, cur_func->values[item.id].type))
            return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::ArrayPush, TRY(make_type(TypeKind::Bool)), loc));
        inst->operands[0] = array;
        inst->operands[1] = item;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_array_len(ValueId array, SourceLoc loc = {}) {
        if (!val_has_type(array, TypeKind::Array)) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::ArrayLen, TRY(make_type(TypeKind::I32)), loc));
        inst->operands[0] = array;
        inst->operand_count = 1;
        return vid;
    }

    Result<ValueId> emit_array_get(ValueId array, ValueId index, SourceLoc loc = {}) {
        if (!val_has_type(array, TypeKind::Array) || !val_has_type(index, TypeKind::I32))
            return err(RirError::InvalidState);
        const auto* optional =
            TRY(make_type(TypeKind::Optional, cur_func->values[array.id].type->inner));
        auto [inst, vid] = TRY(emit(Opcode::ArrayGet, optional, loc));
        inst->operands[0] = array;
        inst->operands[1] = index;
        inst->operand_count = 2;
        return vid;
    }

    Result<ValueId> emit_phi(ValueId first,
                             BlockId first_block,
                             ValueId second,
                             BlockId second_block,
                             SourceLoc loc = {}) {
        if (!valid_val(first) || !valid_val(second) || !cur_block ||
            first_block.id >= cur_func->block_count || second_block.id >= cur_func->block_count ||
            first_block == second_block || first_block == cur_block_id ||
            second_block == cur_block_id)
            return err(RirError::InvalidState);
        const Type* type = cur_func->values[first.id].type;
        if (!type || !types_equal(type, cur_func->values[second.id].type))
            return err(RirError::InvalidState);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < cur_block->inst_count; ++i)
            if (cur_block->insts[i.index()].op != Opcode::Phi) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::Phi, type, loc));
        inst->operands[0] = first;
        inst->operands[1] = second;
        inst->operand_count = 2;
        inst->imm.block_targets[0] = first_block;
        inst->imm.block_targets[1] = second_block;
        return vid;
    }

    Result<ValueId> emit_opt_unwrap(ValueId opt, const Type* inner_type, SourceLoc loc = {}) {
        if (!valid_val(opt) || !inner_type) return err(RirError::InvalidState);
        // Verify operand is Optional and inner_type matches the payload.
        auto* opt_ty = cur_func->values[opt.id].type;
        if (!opt_ty || opt_ty->kind != TypeKind::Optional ||
            !types_equal(opt_ty->inner, inner_type))
            return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::OptUnwrap, inner_type, loc));
        inst->operands[0] = opt;
        inst->operand_count = 1;
        return vid;
    }

    // ── Struct operations ───────────────────────────────────────────

    Result<ValueId> emit_struct_field(ValueId s,
                                      Str field_name,
                                      const Type* field_type,
                                      SourceLoc loc = {}) {
        if (!val_has_type(s, TypeKind::Struct) || !field_type) return err(RirError::InvalidState);
        // Validate field exists in the struct definition with matching type.
        auto* s_ty = cur_func->values[s.id].type;
        if (s_ty->struct_def) {
            auto* sd = s_ty->struct_def;
            bool found = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < sd->field_count; ++i) {
                if (sd->fields()[i.index()].name.eq(field_name)) {
                    if (!types_equal(sd->fields()[i.index()].type, field_type))
                        return err(RirError::InvalidState);
                    found = true;
                    break;
                }
            }
            if (!found) return err(RirError::InvalidState);
        }
        auto [inst, vid] = TRY(emit(Opcode::StructField, field_type, loc));
        inst->operands[0] = s;
        inst->operand_count = 1;
        inst->imm.struct_ref.name = field_name;
        inst->imm.struct_ref.type = field_type;
        return vid;
    }

    Result<ValueId> emit_struct_create(StructDef* sd,
                                       const ValueId* values,
                                       u32 count,
                                       SourceLoc loc = {}) {
        if (!sd || (!values && count != 0)) return err(RirError::InvalidState);
        if (count != sd->field_count) return err(RirError::InvalidState);
        const i64 arg_count = range_int{count}.value();
        for (::safecpp::range_int<0> i; i < arg_count; ++i) {
            if (!valid_val(values[i.index()])) return err(RirError::InvalidState);
            auto* got = cur_func->values[values[i.index()].id].type;
            if (!types_equal(got, sd->fields()[i.index()].type)) return err(RirError::InvalidState);
        }
        auto* ty = TRY(make_type(TypeKind::Struct, nullptr, sd));
        auto [inst, vid] = TRY(emit(Opcode::StructCreate, ty, loc));
        // Retain the historical committed emit/count on allocation failure.
        inst->operand_count = count;
        TRY_VOID(set_operands(inst, values, count));
        inst->imm.struct_ref.name = sd->name;
        inst->imm.struct_ref.type = ty;
        return vid;
    }

    Result<ValueId> emit_body_parse(const Type* target_type, SourceLoc loc = {}) {
        if (!target_type) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::BodyParse, target_type, loc));
        inst->imm.struct_ref.type = target_type;
        return vid;
    }

    // ── Cache state ─────────────────────────────────────────────────

    // One canonical Optional<I64> for every cache.get result: LLVM literal
    // structs are structurally uniqued so fresh types WOULD map to one LLVM
    // type, but a single rir::Type* keeps identity-based comparisons (and
    // the codegen type cache) trivially correct as well.
    const Type* opt_i64_cache = nullptr;

    Result<ValueId> emit_cache_get(u32 instance, ValueId key, SourceLoc loc = {}) {
        if (!valid_val(key) || !val_has_type(key, TypeKind::IP)) return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        if (opt_i64_cache == nullptr) {
            auto* inner = TRY(make_type(TypeKind::I64));
            opt_i64_cache = TRY(make_type(TypeKind::Optional, inner));
        }
        auto* ty = opt_i64_cache;
        auto [inst, vid] = TRY(emit(Opcode::CacheGet, ty, loc));
        inst->operands[0] = key;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_cache_set(u32 instance, ValueId key, ValueId value, SourceLoc loc = {}) {
        if (!valid_val(key) || !val_has_type(key, TypeKind::IP) || !valid_val(value) ||
            !val_has_type(value, TypeKind::I64))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::CacheSet, ty, loc));
        inst->operands[0] = key;
        inst->operands[1] = value;
        inst->operand_count = 2;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_hash_get(i64 instance, ValueId key, SourceLoc loc = {}) {
        if (!valid_val(key) ||
            (!val_has_type(key, TypeKind::IP) && !val_has_type(key, TypeKind::I64) &&
             !val_has_type(key, TypeKind::Str)))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        if (opt_i64_cache == nullptr) {
            auto* inner = TRY(make_type(TypeKind::I64));
            opt_i64_cache = TRY(make_type(TypeKind::Optional, inner));
        }
        auto* ty = opt_i64_cache;
        auto [inst, vid] = TRY(emit(Opcode::HashGet, ty, loc));
        inst->operands[0] = key;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_hash_set(i64 instance,
                                                ValueId key,
                                                ValueId value,
                                                SourceLoc loc = {}) {
        if (!valid_val(key) ||
            (!val_has_type(key, TypeKind::IP) && !val_has_type(key, TypeKind::I64) &&
             !val_has_type(key, TypeKind::Str)) ||
            !valid_val(value) || !val_has_type(value, TypeKind::I64))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::HashSet, ty, loc));
        inst->operands[0] = key;
        inst->operands[1] = value;
        inst->operand_count = 2;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_hash_delete(i64 instance, ValueId key, SourceLoc loc = {}) {
        if (!valid_val(key) ||
            (!val_has_type(key, TypeKind::IP) && !val_has_type(key, TypeKind::I64) &&
             !val_has_type(key, TypeKind::Str)))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::HashDelete, ty, loc));
        inst->operands[0] = key;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_hash_count(i64 instance, SourceLoc loc = {}) {
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::HashCount, ty, loc));
        inst->operand_count = 0;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_gauge_get(i64 instance, ValueId slot, SourceLoc loc = {}) {
        if (!valid_val(slot) || !val_has_type(slot, TypeKind::I64))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        if (opt_i64_cache == nullptr) {
            auto* inner = TRY(make_type(TypeKind::I64));
            opt_i64_cache = TRY(make_type(TypeKind::Optional, inner));
        }
        auto* ty = opt_i64_cache;
        auto [inst, vid] = TRY(emit(Opcode::GaugeGet, ty, loc));
        inst->operands[0] = slot;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_gauge_acquire(i64 instance,
                                                     ValueId slot,
                                                     ValueId limit,
                                                     SourceLoc loc = {}) {
        if (!valid_val(slot) || !val_has_type(slot, TypeKind::I64) || !valid_val(limit) ||
            !val_has_type(limit, TypeKind::I64))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::GaugeAcquire, ty, loc));
        inst->operands[0] = slot;
        inst->operands[1] = limit;
        inst->operand_count = 2;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_gauge_capacity(i64 instance, SourceLoc loc = {}) {
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::GaugeCapacity, ty, loc));
        inst->operand_count = 0;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_set_contains(i64 instance, ValueId ip, SourceLoc loc = {}) {
        if (!valid_val(ip) || !val_has_type(ip, TypeKind::IP)) return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::SetContains, ty, loc));
        inst->operands[0] = ip;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_set_add(i64 instance, ValueId elem, SourceLoc loc = {}) {
        if (!valid_val(elem) ||
            (!val_has_type(elem, TypeKind::IP) && !val_has_type(elem, TypeKind::Str)))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::SetAdd, ty, loc));
        inst->operands[0] = elem;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_set_remove(i64 instance, ValueId elem, SourceLoc loc = {}) {
        if (!valid_val(elem) ||
            (!val_has_type(elem, TypeKind::IP) && !val_has_type(elem, TypeKind::Str)))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::Bool));
        auto [inst, vid] = TRY(emit(Opcode::SetRemove, ty, loc));
        inst->operands[0] = elem;
        inst->operand_count = 1;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_set_count(i64 instance, SourceLoc loc = {}) {
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::SetCount, ty, loc));
        inst->operand_count = 0;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    Result<ValueId> emit_dynamic_timer(
        Opcode op, Str name, ValueId handle, ValueId delay, SourceLoc loc = {}) {
        const bool schedule = op == Opcode::TimerSchedule;
        const bool cancel = op == Opcode::TimerHandleCancel;
        if ((!schedule && !cancel && op != Opcode::TimerHandleReschedule) ||
            (schedule &&
             (!name.ptr || name.len.value() == 0 || name.len.value() > 31 || handle != kNoValue)) ||
            (!schedule && (!valid_val(handle) || !val_has_type(handle, TypeKind::I64))) ||
            (cancel ? delay != kNoValue
                    : (!valid_val(delay) || !val_has_type(delay, TypeKind::I64))))
            return err(RirError::InvalidState);
        auto* ty = TRY(make_type(op == Opcode::TimerSchedule ? TypeKind::I64 : TypeKind::Bool));
        auto [inst, value] = TRY(emit(op, ty, loc));
        inst->imm.str_val = name;
        range_int<0, 2> next;
        if (handle != kNoValue) {
            inst->operands[0] = handle;
            next = range_constant<1>();
        }
        range_int<0, 3> count = next;
        if (delay != kNoValue) {
            next.at(inst->operands) = delay;
            count = next + range_constant<1>();
        }
        inst->operand_count = count.to<decltype(inst->operand_count)>();
        return value;
    }

    Result<ValueId> emit_timer_cancel(Str name, SourceLoc loc = {}) {
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::TimerCancel, ty, loc));
        inst->imm.str_val = name;
        return vid;
    }

    Result<ValueId> emit_cache_notify(
        u32 instance, ValueId key, ValueId value, ValueId target_shard, SourceLoc loc = {}) {
        if (!valid_val(key) || !val_has_type(key, TypeKind::IP) || !valid_val(value) ||
            !val_has_type(value, TypeKind::I64) || !valid_val(target_shard) ||
            !val_has_type(target_shard, TypeKind::I64))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_instance;
        if (!checked_instance.try_set(instance)) return err(RirError::InvalidState);
        auto* ty = TRY(make_type(TypeKind::I64));
        auto [inst, vid] = TRY(emit(Opcode::CacheNotify, ty, loc));
        inst->operands[0] = key;
        inst->operands[1] = value;
        inst->operands[2] = target_shard;
        inst->operand_count = 3;
        inst->imm.i32_val = checked_instance.to<Instruction::Immediate::RirImmediateI32>();
        return vid;
    }

    // ── Terminators ─────────────────────────────────────────────────

    VoidResult emit_br(ValueId cond, BlockId then_blk, BlockId else_blk, SourceLoc loc = {}) {
        if (!cur_func || !val_has_type(cond, TypeKind::Bool)) return err(RirError::InvalidState);
        if (then_blk.id >= cur_func->block_count || else_blk.id >= cur_func->block_count) {
            return err(RirError::InvalidState);
        }
        auto r = TRY(emit(Opcode::Br, nullptr, loc));
        r.inst->operands[0] = cond;
        r.inst->operand_count = 1;
        r.inst->imm.block_targets[0] = then_blk;
        r.inst->imm.block_targets[1] = else_blk;
        return {};
    }

    VoidResult emit_jmp(BlockId target, SourceLoc loc = {}) {
        if (!cur_func) return err(RirError::InvalidState);
        if (target.id >= cur_func->block_count) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::Jmp, nullptr, loc));
        r.inst->imm.block_targets[0] = target;
        return {};
    }

    // Literal status form. body_idx / headers_idx are 1-based indices
    // into the module's response_bodies / header_sets tables (0 = no
    // custom body / no custom headers). Status fits in 16 bits
    // (100..999), each idx fits in 16 bits. All three pack into the
    // immediate i64 slot:
    //   bits [ 0:16): status
    //   bits [16:32): body_idx
    //   bits [32:48): headers_idx
    //   bits [48:64): reserved (0)
    VoidResult emit_ret_status(i32 code,
                               SourceLoc loc = {},
                               u16 body_idx = 0,
                               u16 headers_idx = 0) {
        auto r = TRY(emit(Opcode::RetStatus, nullptr, loc));
        using StatusImmediate = range_int<0, u64{1} << 48u>;
        constexpr i64 kBodyIndexScale = 0x1'0000LL;
        constexpr i64 kHeaderIndexScale = 0x1'0000'0000LL;
        const auto status = bounded_remainder<u64{1} << 16u>(
            (range_int{code} + range_constant<0x1'0000'0000LL>()).to_u64());
        const auto body = range_int(body_idx).scaled_by<kBodyIndexScale>();
        const auto headers = range_int(headers_idx).scaled_by<kHeaderIndexScale>();
        const StatusImmediate packed = status + body + headers;
        r.inst->imm.i64_val = packed.value();
        return {};
    }

    // Intern a response body literal into the module's table. Returns
    // a 1-based index suitable for emit_ret_status. Deduplicates
    // byte-identical literals. Returns 0 ONLY on failure (table full
    // or arena OOM) — callers should surface this as a hard error;
    // 0 does NOT mean "no custom body" (that's the absence of a
    // terminator's response_body in the first place).
    //
    // Body bytes are copied into the module's arena so entries survive
    // after the caller's source buffer (e.g. transient file-read
    // storage) goes away. Downstream consumers (RouteConfig::
    // add_response_body) still make their own copy into config-owned
    // storage, but the module is self-contained between lowering and
    // config population.
    u16 intern_response_body(Str body) {
        if (!mod || !mod->arena) return 0;
        range_int<0, Module::kMaxResponseBodies + 1> count;
        if (!count.try_set(mod->response_body_count)) return 0;
        for (range_int<0, Module::kMaxResponseBodies> i; i < count.value();) {
            if (i.at(mod->response_bodies).eq(body)) return (i + range_constant<1>()).to<u16>();
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        range_int<0, Module::kMaxResponseBodies> slot;
        if (!slot.try_set(count.value())) return 0;
        char* buf = nullptr;
        if (body.len.value() > 0) {
            Count size;
            if (!size.try_set(body.len.value())) return 0;
            buf = mod->arena->alloc_array<char>(size);
            if (!buf) return 0;
            for (Count i; i < size.value();) {
                Index index;
                if (!index.try_set(i.value())) return 0;
                buf[index.index()] = body.ptr[index.index()];
                i = index + range_constant<1>();
            }
        }
        mod->response_body_count =
            (slot + range_constant<1>()).to<decltype(mod->response_body_count)>();
        slot.at(mod->response_bodies) = {buf, body.len};
        return (slot + range_constant<1>()).to<u16>();
    }

    // Intern a response header set (array of {key, value} pairs) into
    // the module's flat pool. Returns a 1-based index suitable for
    // emit_ret_status; 0 means failure (sets table full, pool full,
    // or arena OOM). Dedup is by full ordered sequence — two sets
    // with the same pairs in a different order are NOT dedup'd.
    //
    // Key and value bytes are copied into the module's arena so
    // entries outlive the caller's source buffer.
    template <typename Pair>
    u16 intern_response_headers(const Pair* pairs, u32 count) {
        if (!mod || !mod->arena) return 0;
        if (count == 0) return 0;
        using PoolCount = range_int<0, Module::kMaxHeaderPoolEntries + 1>;
        using PoolIndex = range_int<0, Module::kMaxHeaderPoolEntries>;
        range_int<0, Module::kMaxHeaderSets + 1> set_count;
        PoolCount used;
        if (!set_count.try_set(mod->header_set_count) || !used.try_set(mod->header_pool_used))
            return 0;
        // Dedup: scan existing sets for an exact-sequence match, even when full.
        for (range_int<0, Module::kMaxHeaderSets> i; i < set_count.value();) {
            const auto& ref = i.at(mod->header_sets);
            if (ref.count == count) {
                PoolCount endpoint;
                const auto offset = range_int{ref.offset};
                if (!endpoint.try_set_at_most(offset + range_int{ref.count}, used)) return 0;
                bool match = true;
                for (PoolIndex j; j < count;) {
                    PoolIndex source;
                    if (!source.try_set((offset + j).value())) return 0;
                    if (!source.at(mod->header_keys).eq(pairs[j.index()].key) ||
                        !source.at(mod->header_values).eq(pairs[j.index()].value)) {
                        match = false;
                        break;
                    }
                    if (!j.try_set((j + range_constant<1>()).value())) break;
                }
                if (match) return (i + range_constant<1>()).to<u16>();
            }
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        range_int<0, Module::kMaxHeaderSets> slot;
        PoolCount requested;
        PoolCount endpoint;
        if (!slot.try_set(set_count.value()) || !requested.try_set(count) ||
            !endpoint.try_set((used + requested).value()))
            return 0;
        const auto offset = used.to<decltype(Module::HeaderSetRef::offset)>();
        for (PoolIndex j; j < requested.value();) {
            auto copy_into_arena = [&](Str s, Str* out) -> bool {
                if (s.len.value() == 0) {
                    *out = {nullptr, 0};
                    return true;
                }
                Count size;
                if (!size.try_set(s.len.value())) return false;
                char* buf = mod->arena->template alloc_array<char>(size);
                if (!buf) return false;
                for (Count k; k < size.value();) {
                    Index index;
                    if (!index.try_set(k.value())) return false;
                    buf[index.index()] = s.ptr[index.index()];
                    k = index + range_constant<1>();
                }
                *out = {buf, s.len};
                return true;
            };
            Str k{};
            Str v{};
            if (!copy_into_arena(pairs[j.index()].key, &k) ||
                !copy_into_arena(pairs[j.index()].value, &v))
                return 0;
            PoolIndex destination;
            if (!destination.try_set((used + j).value())) return 0;
            destination.at(mod->header_keys) = k;
            destination.at(mod->header_values) = v;
            if (!j.try_set((j + range_constant<1>()).value())) break;
        }
        mod->header_pool_used = endpoint.to<decltype(mod->header_pool_used)>();
        mod->header_set_count = (slot + range_constant<1>()).to<decltype(mod->header_set_count)>();
        slot.at(mod->header_sets) = {offset, requested.to<decltype(Module::HeaderSetRef::count)>()};
        return (slot + range_constant<1>()).to<u16>();
    }

    // Runtime-value form: status code is read from a SSA value (e.g. result
    // of a decorator call) instead of a compile-time literal. Codegen reads
    // the value via inst.operands[0] (see codegen.cc RetStatus handling).
    VoidResult emit_ret_status(ValueId code, SourceLoc loc = {}) {
        if (!valid_val(code)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RetStatus, nullptr, loc));
        r.inst->operands[0] = code;
        r.inst->operand_count = 1;
        return {};
    }

    VoidResult emit_ret_forward(ValueId upstream,
                                ValueId request_policy = kNoValue,
                                ValueId response_policy = kNoValue,
                                SourceLoc loc = {},
                                u32 load_balance = 0) {
        // A response operand is slot 2 in RIR and the ABI next_state field;
        // callers must pass request_policy explicitly (zero is the transparent
        // request-policy value) when carrying response_policy. Reject the
        // non-contiguous form instead of leaving operand slot 1 implicit.
        if (!valid_val(upstream)) return err(RirError::InvalidState);
        // Upstream operand must be an integer type (upstream id).
        if (!val_has_type(upstream, TypeKind::I32) && !val_has_type(upstream, TypeKind::U32))
            return err(RirError::InvalidState);
        if (request_policy != kNoValue &&
            (!valid_val(request_policy) || (!val_has_type(request_policy, TypeKind::I32) &&
                                            !val_has_type(request_policy, TypeKind::U32) &&
                                            !val_has_type(request_policy, TypeKind::I64) &&
                                            !val_has_type(request_policy, TypeKind::U64))))
            return err(RirError::InvalidState);
        if (response_policy != kNoValue && request_policy == kNoValue)
            return err(RirError::InvalidState);
        if (response_policy != kNoValue &&
            (!valid_val(response_policy) || (!val_has_type(response_policy, TypeKind::I32) &&
                                             !val_has_type(response_policy, TypeKind::U32) &&
                                             !val_has_type(response_policy, TypeKind::I64) &&
                                             !val_has_type(response_policy, TypeKind::U64))))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_lb;
        if (!checked_lb.try_set(load_balance)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RetForward, nullptr, loc));
        r.inst->imm.i32_val = checked_lb.to<Instruction::Immediate::RirImmediateI32>();
        r.inst->operands[0] = upstream;
        r.inst->operand_count = 1;
        if (request_policy != kNoValue) {
            r.inst->operands[1] = request_policy;
            r.inst->operand_count = 2;
        }
        if (response_policy != kNoValue) {
            r.inst->operands[2] = response_policy;
            r.inst->operand_count = 3;
        }
        return {};
    }

    VoidResult emit_ret_forward_bundle(ValueId upstream,
                                       ValueId request_policy,
                                       ValueId bundle,
                                       SourceLoc loc = {},
                                       u32 load_balance = 0) {
        if (!valid_val(upstream) || !valid_val(request_policy) || !valid_val(bundle))
            return err(RirError::InvalidState);
        if ((!val_has_type(upstream, TypeKind::I32) && !val_has_type(upstream, TypeKind::U32)) ||
            (!val_has_type(request_policy, TypeKind::I32) &&
             !val_has_type(request_policy, TypeKind::U32) &&
             !val_has_type(request_policy, TypeKind::I64) &&
             !val_has_type(request_policy, TypeKind::U64)) ||
            (!val_has_type(bundle, TypeKind::I32) && !val_has_type(bundle, TypeKind::U32) &&
             !val_has_type(bundle, TypeKind::I64) && !val_has_type(bundle, TypeKind::U64)))
            return err(RirError::InvalidState);
        range_int<0, __int128_t{INT32_MAX} + 1> checked_lb;
        if (!checked_lb.try_set(load_balance)) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RetForwardBundle, nullptr, loc));
        r.inst->imm.i32_val = checked_lb.to<Instruction::Immediate::RirImmediateI32>();
        r.inst->operands[0] = upstream;
        r.inst->operands[1] = request_policy;
        r.inst->operands[2] = bundle;
        r.inst->operand_count = 3;
        return {};
    }

    // Emit a redirect terminator. The policy id is a validated 1-based
    // redirect-policy id; runtime admission validates the active config.
    VoidResult emit_ret_redirect(u16 policy_id, SourceLoc loc = {}) {
        if (policy_id == 0) return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::RetRedirect, nullptr, loc));
        r.inst->operand_count = 0;
        r.inst->imm.i32_val = range_int{policy_id}.to<decltype(r.inst->imm.i32_val)>();
        return {};
    }

    // ── Yields (I/O suspend points) ────────────────────────────────

    Result<ValueId> emit_yield_http_get(Str url, ValueId headers, SourceLoc loc = {}) {
        // Validate headers before emit() to avoid phantom instructions.
        if (headers != kNoValue && !valid_val(headers)) return err(RirError::InvalidState);
        if (!cur_func) return err(RirError::InvalidState);
        Index yield_slot;
        if (!yield_slot.try_set(cur_func->yield_count)) return err(RirError::CapacityFull);
        auto* ty = TRY(make_type(TypeKind::Str));
        auto [inst, vid] = TRY(emit(Opcode::YieldHttpGet, ty, loc));
        inst->imm.str_val = url;
        if (headers != kNoValue) {
            inst->operands[0] = headers;
            inst->operand_count = 1;
        }
        cur_func->yield_count =
            (yield_slot + range_constant<1>()).to<decltype(cur_func->yield_count)>();
        return vid;
    }

    // Emit the independent two-arm HTTP race operation. The caller supplies
    // an aggregate result type and already-materialized SSA operands; no
    // hidden frame or function-level side table is involved.
    [[nodiscard]] Result<ValueId> emit_yield_http_race(const Type* result_type,
                                                       const ValueId* operands,
                                                       i64 operand_count,
                                                       u8 timer_arm,
                                                       i64 timer_ms,
                                                       u16 next_state,
                                                       SourceLoc loc = {}) {
        range_int<0, 60001> duration;
        if (!duration.try_set(timer_ms)) return err(RirError::InvalidState);
        if (!cur_func || !result_type || !operands || (operand_count != 6 && operand_count != 3) ||
            (operand_count == 3 && timer_arm > 1) || next_state == 0 ||
            next_state > cur_func->yield_count ||
            (operand_count == 6 ? (timer_arm != 0xff || timer_ms != 0)
                                : (timer_arm > 1 || timer_ms == 0 || timer_ms > 60000)))
            return err(RirError::InvalidState);
        for (::safecpp::range_int<0> i; i < operand_count; ++i)
            if (!valid_val(operands[i.index()])) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::YieldHttpRace, result_type, loc));
        auto set = set_operands(inst, operands, operand_count == 6 ? 6u : 3u);
        if (!set) {
            rollback_emit({inst, vid});
            return core::make_unexpected(set.error());
        }
        const auto state_bits = range_int{next_state}.scaled_by<0x1'0000'0000LL>();
        const auto arm_bits = range_int{timer_arm}.scaled_by<0x100'0000LL>();
        inst->imm.i64_val = (state_bits + arm_bits + duration).to<i64>();
        return vid;
    }

    [[nodiscard]] Result<ValueId> emit_http_fanout(const Type* result_type,
                                                   const ValueId* operands,
                                                   i64 arm_count,
                                                   SourceLoc loc = {}) {
        range_int<2, 5> arms;
        if (!cur_func || !result_type || !operands || !arms.try_set(arm_count))
            return err(RirError::InvalidState);
        const auto operand_count = arms.scaled_by<3>();
        for (::safecpp::range_int<0> i; i < operand_count.value(); ++i)
            if (!valid_val(operands[i.index()])) return err(RirError::InvalidState);
        auto [inst, vid] = TRY(emit(Opcode::HttpFanout, result_type, loc));
        auto set = set_operands(inst, operands, operand_count.to<decltype(inst->operand_count)>());
        if (!set) {
            rollback_emit({inst, vid});
            return core::make_unexpected(set.error());
        }
        inst->imm.i32_val = arms.to<decltype(inst->imm.i32_val)>();
        return vid;
    }

    VoidResult emit_yield_timer(u32 ms, u16 next_state, SourceLoc loc = {}) {
        return emit_yield_event(kDefaultYieldKind, ms, next_state, loc);
    }

    VoidResult emit_yield_event(u8 kind, u32 payload, u16 next_state, SourceLoc loc = {}) {
        if (!cur_func) return err(RirError::InvalidState);
        if (cur_func->yield_count == 0 || next_state == 0 || next_state > cur_func->yield_count)
            return err(RirError::InvalidState);
        auto r = TRY(emit(Opcode::YieldTimer, nullptr, loc));
        const auto kKind = range_int{kind}.scaled_by<0x1'0000'0000'0000LL>();
        const auto kState = range_int{next_state}.scaled_by<0x1'0000'0000LL>();
        // The disjoint fields occupy at most 56 bits; their sum is the packed value.
        r.inst->imm.i64_val = (kKind + kState + range_int{payload}).to<i64>();
        return {};
    }
};

}  // namespace rir
}  // namespace rut
