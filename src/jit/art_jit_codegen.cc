// ART JIT specialization codegen.
//
// Walks the populated ArtTrie depth-first and emits an LLVM IR
// function that decides match() entirely via constant-folded
// per-node blocks. No runtime type switch, no children-array load:
// every node's type/edge bytes/terminals are baked in as IR
// constants. The compiled function is structurally equivalent to a
// hand-written monomorphic state machine for THIS specific trie
// shape — with the additional advantage that edge bytes are
// immediate operands rather than memory loads.
//
// Function signature:
//   u16 match(const char* canon_ptr, u32 canon_len, u8 method)
//
// Input contract: arguments are already canonical (no leading '/',
// no trailing '/', no '?'/'#'). Canon was lifted out of the IR and
// into the HTTP parser's URI SIMD scan — see route_canon.h. The JIT
// body is therefore pure trie descent with no canon stage.
//
// Generated stages:
//   1. Route-method key → slot-index translation (matches method_slot()
//      from route_trie.h). Unknown methods short-circuit to
//      kInvalidRoute.
//   2. Recursive descent emitter — depth-first walk over ArtTrie
//      nodes, each emits its own basic block(s) with constants
//      baked from the C++ trie state.

#include "rut/jit/art_jit_codegen.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/types.h"
#include "rut/jit/jit_engine.h"
#include "rut/platform/write.h"
#include "rut/runtime/route_art.h"
#include "safecpp/checked_index_range.h"

#include <llvm-c/Core.h>

namespace rut::jit {

namespace {

void log_err(const char* msg) {
    platform::write_diagnostic(msg);
    platform::write_diagnostic("\n");
}

// Per-emission state. The builder is positioned-and-repositioned
// across blocks as we walk the trie.
struct EmitCtx {
    LLVMContextRef ctx;
    LLVMModuleRef mod;
    LLVMBuilderRef builder;
    LLVMValueRef fn;

    // Function args. The JIT'd function expects CANONICAL input —
    // canonicalization is lifted out to RouteConfig::match (PR #50
    // round 6). eff_ptr / eff_len just alias the function args; the
    // names are kept for code-clarity of the descent logic.
    LLVMValueRef eff_ptr;
    LLVMValueRef eff_len;

    // Per-call method slot: result of mapping method key → 0..9.
    // Unknown methods produce kMethodSlotInvalid — we short-circuit
    // to return_invalid_bb in that case so the descent never runs.
    LLVMValueRef method_slot;

    // Allocas
    LLVMValueRef best_alloca;  // i16

    // Block emit-end-points
    LLVMBasicBlockRef return_best_bb;     // descent miss/break — return load(best)
    LLVMBasicBlockRef return_invalid_bb;  // pre-descent miss — return kInvalidRoute

    // Cached types
    LLVMTypeRef i1_ty;
    LLVMTypeRef i8_ty;
    LLVMTypeRef i16_ty;
    LLVMTypeRef i32_ty;
    LLVMTypeRef ptr_ty;

    const ArtTrie* trie;
    bool failed = false;
};

// Load a single byte from `eff_ptr[offset]`. `offset` is an i32 IR
// value; result is i8. Caller is responsible for the bound check.
LLVMValueRef emit_load_byte(EmitCtx& c, LLVMValueRef offset) {
    LLVMValueRef gep = LLVMBuildGEP2(c.builder, c.i8_ty, c.eff_ptr, &offset, 1, "byte_gep");
    return LLVMBuildLoad2(c.builder, c.i8_ty, gep, "byte");
}

// Branch to return_best_bb if `cond` (i1) is false; else fall through
// into a fresh block. Returns the new "on-pass" block (already
// positioned for further emission).
LLVMBasicBlockRef emit_check_or_break(EmitCtx& c, LLVMValueRef cond, const char* on_pass_name) {
    LLVMBasicBlockRef pass_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, on_pass_name);
    LLVMBuildCondBr(c.builder, cond, pass_bb, c.return_best_bb);
    LLVMPositionBuilderAtEnd(c.builder, pass_bb);
    return pass_bb;
}

// Header accessor — pulls the right pool entry for a child ref.
const ArtNodeHeader& header_of(const ArtTrie& trie, ArtChildRef ref) {
    const u16 i = art_idx(ref);
    switch (art_type(ref)) {
        case kArtN4:
            return trie.n4_pool_[i].hdr;
        case kArtN16:
            return trie.n16_pool_[i].hdr;
        case kArtN48:
            return trie.n48_pool_[i].hdr;
        case kArtN256:
            return trie.n256_pool_[i].hdr;
    }
    __builtin_unreachable();
}

// Generate the per-method-slot terminal pickup for a node. Mirrors
// the logic of ArtTrie::pick_terminal:
//
//   if (slot != 0 && terminals[slot] != kInvalid) best = terminals[slot]
//   else if (terminals[0] != kInvalid)            best = terminals[0]
//
// Cleverness: at codegen time we know which slots are valid for
// THIS node. Most nodes only have terminals[0] — those emit just one
// unconditional store. Nodes with method-specific terminals emit a
// switch on method_slot picking the right constant.
void emit_terminal_pickup(EmitCtx& c, const ArtNodeHeader& hdr) {
    const u16* t = hdr.route_idx_by_method;
    // Quick scan: which slots are valid?
    bool valid_any = false;
    bool any_specific_valid = false;
    for (::safecpp::range_int<1, __int128_t{kMethodSlots} + 1> s; s < kMethodSlots; ++s) {
        if (t[s.index()] != TrieNode::kInvalidRoute) {
            any_specific_valid = true;
            break;
        }
    }
    if (t[0] != TrieNode::kInvalidRoute) valid_any = true;

    if (!valid_any && !any_specific_valid) return;  // node not a terminal at all

    if (!any_specific_valid) {
        // Common case: only slot 0 (any) terminal. Unconditional update.
        LLVMBuildStore(c.builder, LLVMConstInt(c.i16_ty, t[0], 0), c.best_alloca);
        return;
    }

    // Mixed: emit switch on method_slot. Cases for valid specific
    // slots, default = slot 0 path.
    LLVMBasicBlockRef cont_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "term_done");
    LLVMBasicBlockRef any_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "term_any");

    // Count specific cases
    range_int<0, __int128_t{kMethodSlots} + 1> ncases;
    for (::safecpp::range_int<1, __int128_t{kMethodSlots} + 1> s; s < kMethodSlots; ++s) {
        if (t[s.index()] != TrieNode::kInvalidRoute) ncases++;
    }

    LLVMValueRef sw = LLVMBuildSwitch(c.builder, c.method_slot, any_bb, ncases.to<unsigned>());
    for (::safecpp::range_int<1, __int128_t{kMethodSlots} + 1> s; s < kMethodSlots; ++s) {
        if (t[s.index()] == TrieNode::kInvalidRoute) continue;
        LLVMBasicBlockRef case_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "term_specific");
        LLVMAddCase(sw, LLVMConstInt(c.i32_ty, s.to<unsigned>(), 0), case_bb);
        LLVMPositionBuilderAtEnd(c.builder, case_bb);
        LLVMBuildStore(c.builder, LLVMConstInt(c.i16_ty, t[s.index()], 0), c.best_alloca);
        LLVMBuildBr(c.builder, cont_bb);
    }

    // Default / fallback to slot 0 path. This is also taken when the
    // requested method's specific slot is invalid (we land here from
    // the "any" arm of the switch when method_slot is not in the
    // valid-specific set). We unconditionally use slot[0] when
    // available.
    LLVMPositionBuilderAtEnd(c.builder, any_bb);
    if (valid_any) {
        LLVMBuildStore(c.builder, LLVMConstInt(c.i16_ty, t[0], 0), c.best_alloca);
    }
    LLVMBuildBr(c.builder, cont_bb);

    // Continue at cont_bb.
    LLVMPositionBuilderAtEnd(c.builder, cont_bb);
}

// Forward declaration for recursion.
void emit_node_dispatch(EmitCtx& c, ArtChildRef node_ref, u32 depth);

// Emit the per-child block: edge match → terminal pickup → recurse.
void emit_child_descent(EmitCtx& c, ArtChildRef child_ref, u32 depth) {
    const ArtNodeHeader& hdr = header_of(*c.trie, child_ref);
    const Str edge = hdr.edge;

    // The JIT ABI carries physical path offsets as u32. Refuse specialization
    // when an edge endpoint cannot be represented; native ART remains usable.
    range_int<0, __int128_t{UINT32_MAX} + 1> edge_size;
    u32 physical_end;
    physical_end = 0;
    if (!edge_size.try_set(edge.len.value()) || !(range_int{depth} + edge_size).to(&physical_end)) {
        c.failed = true;
        LLVMBuildBr(c.builder, c.return_best_bb);
        return;
    }
    // Edge bound check: depth + edge.len <= eff_len.
    LLVMValueRef end = LLVMConstInt(c.i32_ty, physical_end, 0);
    LLVMValueRef fits = LLVMBuildICmp(c.builder, LLVMIntULE, end, c.eff_len, "edge_fits");
    emit_check_or_break(c, fits, "edge_fits_ok");

    // Compare bounded native-width chunks. The full edge length was checked
    // above, so unaligned loads never read beyond the request (including at
    // a guard page). Long compressed edges no longer branch on every byte.
    for (range_int<0, __int128_t{UINT32_MAX} + 1> k; k < edge_size.value();) {
        const auto remaining = edge_size - k;
        range_int<1, 9> width;
        if (remaining.value() >= 8)
            width = range_constant<8>();
        else if (remaining.value() >= 4)
            width = range_constant<4>();
        else if (remaining.value() >= 2)
            width = range_constant<2>();
        checked_index_range<8> bytes;
        if (!decltype(bytes)::try_make(width.value(), &bytes)) {
            c.failed = true;
            LLVMBuildBr(c.builder, c.return_best_bb);
            return;
        }
        u64 expected = 0;
        for (const auto j : bytes) {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
            range_int<0, 57> shift;
            if (!shift.try_set((width - range_constant<1>() - j).scaled_by<8>().value())) {
                c.failed = true;
                LLVMBuildBr(c.builder, c.return_best_bb);
                return;
            }
#else
            const auto shift = j.scaled_by<8>();
#endif
            range_int<0, UINT32_MAX> edge_byte;
            if (!edge_byte.try_set_at_most(k + j, edge_size - range_constant<1>())) {
                c.failed = true;
                LLVMBuildBr(c.builder, c.return_best_bb);
                return;
            }
            const auto byte = range_int{byte_value(edge.ptr[edge_byte.index()])};
            expected |= ModularBits<u64>{byte.to_u64()}.shift_left(shift).bits();
        }
        LLVMTypeRef ty = LLVMIntTypeInContext(c.ctx, width.scaled_by<8>().to<unsigned>());
        u32 physical_offset;
        physical_offset = 0;
        if (!(range_int{depth} + k).to(&physical_offset)) {
            c.failed = true;
            LLVMBuildBr(c.builder, c.return_best_bb);
            return;
        }
        LLVMValueRef off = LLVMConstInt(c.i32_ty, physical_offset, 0);
        LLVMValueRef ptr = LLVMBuildGEP2(c.builder, c.i8_ty, c.eff_ptr, &off, 1, "edge_ptr");
        LLVMValueRef actual = LLVMBuildLoad2(c.builder, ty, ptr, "edge_chunk");
        LLVMSetAlignment(actual, 1);
        LLVMValueRef eq =
            LLVMBuildICmp(c.builder, LLVMIntEQ, actual, LLVMConstInt(ty, expected, 0), "edge_eq");
        emit_check_or_break(c, eq, "edge_chunk_ok");
        if (!k.try_set((k + width).value())) {
            c.failed = true;
            LLVMBuildBr(c.builder, c.return_best_bb);
            return;
        }
    }

    // A terminal inside a request segment is not a route match. Keep descending:
    // /api can be skipped here while a longer /apix terminal still matches.
    bool has_terminal = false;
    for (::safecpp::range_int<0, __int128_t{kMethodSlots} + 1> slot; slot < kMethodSlots; ++slot)
        has_terminal |= hdr.route_idx_by_method[slot.index()] != TrieNode::kInvalidRoute;
    if (c.trie->match_mode() == ArtMatchMode::SegmentPrefix && has_terminal) {
        auto pickup = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "segment_terminal");
        auto next_byte = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "segment_next_byte");
        auto descend = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "segment_descend");
        auto at_end = LLVMBuildICmp(c.builder, LLVMIntEQ, end, c.eff_len, "segment_at_end");
        LLVMBuildCondBr(c.builder, at_end, pickup, next_byte);
        LLVMPositionBuilderAtEnd(c.builder, next_byte);
        // edge_fits above and !at_end prove end < eff_len before this load.
        auto slash = LLVMBuildICmp(c.builder,
                                   LLVMIntEQ,
                                   emit_load_byte(c, end),
                                   LLVMConstInt(c.i8_ty, '/', 0),
                                   "segment_slash");
        LLVMBuildCondBr(c.builder, slash, pickup, descend);
        LLVMPositionBuilderAtEnd(c.builder, pickup);
        emit_terminal_pickup(c, hdr);
        LLVMBuildBr(c.builder, descend);
        LLVMPositionBuilderAtEnd(c.builder, descend);
    } else {
        emit_terminal_pickup(c, hdr);
    }

    // Recurse: emit dispatch for child's own children.
    emit_node_dispatch(c, child_ref, physical_end);
}

// Emit dispatch for `node_ref` at `depth`: read the next byte,
// switch on it to one of the child blocks, default to break.
// If the node has no children, fall through to break.
void emit_node_dispatch(EmitCtx& c, ArtChildRef node_ref, u32 depth) {
    static constexpr i64 kMaxKeys = 256;
    u8 keys[kMaxKeys];
    ArtChildRef refs[kMaxKeys];
    range_int<0, kMaxKeys + 1> nkeys;
    const auto append_key = [&](range_int<0, kMaxKeys> key_byte, ArtChildRef child) {
        range_int<0, kMaxKeys> slot;
        if (!slot.try_set(nkeys.value())) return false;
        slot.at(keys) = key_byte.to<u8>();
        slot.at(refs) = child;
        nkeys = slot + range_constant<1>();
        return true;
    };
    const u16 idx = art_idx(node_ref);
    switch (art_type(node_ref)) {
        case kArtN4: {
            const auto& n = c.trie->n4_pool_[idx];
            nkeys = range_int{n.child_count};
            for (::safecpp::range_int<0> i; i < nkeys.value(); ++i) {
                keys[i.index()] = n.keys[i.index()];
                refs[i.index()] = n.children[i.index()];
            }
            break;
        }
        case kArtN16: {
            const auto& n = c.trie->n16_pool_[idx];
            nkeys = range_int{n.child_count};
            for (::safecpp::range_int<0> i; i < nkeys.value(); ++i) {
                keys[i.index()] = n.keys[i.index()];
                refs[i.index()] = n.children[i.index()];
            }
            break;
        }
        case kArtN48: {
            const auto& n = c.trie->n48_pool_[idx];
            for (const auto b : ::safecpp::checked_index_range<256>::constant<256>()) {
                const u8 slot1 = n.child_index[b.index()];
                if (slot1 == 0) continue;
                range_int<0, kMaxKeys> key_byte;
                if (!key_byte.try_set(b.value())) continue;
                if (!append_key(key_byte, n.children[::rut::one_based_index(slot1)])) {
                    c.failed = true;
                    LLVMBuildBr(c.builder, c.return_best_bb);
                    return;
                }
            }
            break;
        }
        case kArtN256: {
            const auto& n = c.trie->n256_pool_[idx];
            for (const auto b : ::safecpp::checked_index_range<256>::constant<256>()) {
                if (n.children[b.index()] == kArtInvalidChildRef) continue;
                range_int<0, kMaxKeys> key_byte;
                if (!key_byte.try_set(b.value())) continue;
                if (!append_key(key_byte, n.children[b.index()])) {
                    c.failed = true;
                    LLVMBuildBr(c.builder, c.return_best_bb);
                    return;
                }
            }
            break;
        }
    }

    if (nkeys == 0) {
        // Leaf — no children to dispatch. Caller's terminal pickup
        // already updated best.
        LLVMBuildBr(c.builder, c.return_best_bb);
        return;
    }

    // Bound check before reading next byte.
    LLVMValueRef cur_off = LLVMConstInt(c.i32_ty, depth, 0);
    LLVMValueRef has_more = LLVMBuildICmp(c.builder, LLVMIntULT, cur_off, c.eff_len, "has_more");
    emit_check_or_break(c, has_more, "has_more_ok");

    LLVMValueRef next_byte = emit_load_byte(c, cur_off);
    range_int<0, kMaxKeys + 1> switch_cases;
    if (!switch_cases.try_set(nkeys.value())) {
        LLVMBuildBr(c.builder, c.return_best_bb);
        return;
    }
    LLVMValueRef sw =
        LLVMBuildSwitch(c.builder, next_byte, c.return_best_bb, switch_cases.to<unsigned>());

    LLVMBasicBlockRef child_blocks[kMaxKeys];
    for (::safecpp::range_int<0> i; i < nkeys.value(); ++i) {
        child_blocks[i.index()] = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "child");
        LLVMAddCase(sw, LLVMConstInt(c.i8_ty, keys[i.index()], 0), child_blocks[i.index()]);
    }

    for (::safecpp::range_int<0> i; i < nkeys.value(); ++i) {
        LLVMPositionBuilderAtEnd(c.builder, child_blocks[i.index()]);
        emit_child_descent(c, refs[i.index()], depth);
    }
}

// Map canonical route method key (0..9) to slot 0..9. Unknown methods
// short-circuit to kInvalidRoute. Mirrors method_key_slot() in
// route_trie.h.
//
// The IR is a big switch with the method key as the discriminator;
// LLVM's optimizer turns this into a jump table or compact branch
// tree depending on target.
LLVMValueRef emit_method_to_slot(EmitCtx& c, LLVMValueRef method_key) {
    LLVMBasicBlockRef invalid_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "method_invalid");
    LLVMBasicBlockRef cont_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "method_done");

    static const struct {
        u8 byte;
        u32 slot;
    } kCases[] = {{kRouteMethodAny, kRouteMethodAny},
                  {kRouteMethodGet, kRouteMethodGet},
                  {kRouteMethodPost, kRouteMethodPost},
                  {kRouteMethodPut, kRouteMethodPut},
                  {kRouteMethodDelete, kRouteMethodDelete},
                  {kRouteMethodPatch, kRouteMethodPatch},
                  {kRouteMethodHead, kRouteMethodHead},
                  {kRouteMethodOptions, kRouteMethodOptions},
                  {kRouteMethodConnect, kRouteMethodConnect},
                  {kRouteMethodTrace, kRouteMethodTrace}};
    constexpr u32 ncases = sizeof(kCases) / sizeof(kCases[0]);

    LLVMValueRef sw = LLVMBuildSwitch(c.builder, method_key, invalid_bb, ncases);

    LLVMBasicBlockRef case_bbs[ncases];
    LLVMValueRef case_slot_vals[ncases];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < ncases; ++i) {
        case_bbs[i.index()] = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "method_case");
        LLVMAddCase(sw, LLVMConstInt(c.i8_ty, kCases[i.index()].byte, 0), case_bbs[i.index()]);
        LLVMPositionBuilderAtEnd(c.builder, case_bbs[i.index()]);
        case_slot_vals[i.index()] = LLVMConstInt(c.i32_ty, kCases[i.index()].slot, 0);
        LLVMBuildBr(c.builder, cont_bb);
    }

    // Invalid method: short-circuit the whole match() to return
    // kInvalidRoute. The route_trie.h contract is that an unknown
    // method key means "no route can match" — we honor that here by
    // branching directly to return_invalid_bb.
    LLVMPositionBuilderAtEnd(c.builder, invalid_bb);
    LLVMBuildBr(c.builder, c.return_invalid_bb);

    // Continue with a phi merging the slot value across the valid
    // cases.
    LLVMPositionBuilderAtEnd(c.builder, cont_bb);
    LLVMValueRef phi = LLVMBuildPhi(c.builder, c.i32_ty, "method_slot");
    LLVMAddIncoming(phi, case_slot_vals, case_bbs, ncases);
    return phi;
}

}  // namespace

ArtJitMatchFn art_jit_specialize(JitEngine& engine, const ArtTrie& trie, const char* unique_name) {
    EmitCtx c{};
    c.trie = &trie;

    c.ctx = LLVMContextCreate();
    c.mod = LLVMModuleCreateWithNameInContext("art_jit", c.ctx);
    c.builder = LLVMCreateBuilderInContext(c.ctx);

    c.i1_ty = LLVMInt1TypeInContext(c.ctx);
    c.i8_ty = LLVMInt8TypeInContext(c.ctx);
    c.i16_ty = LLVMInt16TypeInContext(c.ctx);
    c.i32_ty = LLVMInt32TypeInContext(c.ctx);
    c.ptr_ty = LLVMPointerTypeInContext(c.ctx, 0);

    // Function signature: i16 (ptr, i32, i8)
    LLVMTypeRef param_tys[3] = {c.ptr_ty, c.i32_ty, c.i8_ty};
    LLVMTypeRef fn_ty = LLVMFunctionType(c.i16_ty, param_tys, 3, 0);
    c.fn = LLVMAddFunction(c.mod, unique_name, fn_ty);

    // The function args ARE the canonical path — caller (RouteConfig::
    // match) canonicalized once at dispatch entry. The eff_ptr / eff_len
    // names are kept inside descent code for clarity.
    c.eff_ptr = LLVMGetParam(c.fn, 0);
    c.eff_len = LLVMGetParam(c.fn, 1);
    LLVMValueRef method_key = LLVMGetParam(c.fn, 2);

    LLVMBasicBlockRef entry_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "entry");
    c.return_best_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "return_best");
    c.return_invalid_bb = LLVMAppendBasicBlockInContext(c.ctx, c.fn, "return_invalid");

    LLVMPositionBuilderAtEnd(c.builder, entry_bb);

    // Allocate `best`, init with kInvalidRoute (root terminal pickup
    // happens after we've translated method to slot, since terminal
    // selection depends on slot).
    c.best_alloca = LLVMBuildAlloca(c.builder, c.i16_ty, "best");
    LLVMBuildStore(c.builder, LLVMConstInt(c.i16_ty, TrieNode::kInvalidRoute, 0), c.best_alloca);

    // Method key → slot index. Unknown methods short-circuit to
    // return_invalid_bb.
    c.method_slot = emit_method_to_slot(c, method_key);

    // Root terminal pickup (root is always at art_pack(kArtN4, 0) /
    // initially, but root_ref_ may have been upgraded — read it).
    const ArtChildRef root = trie.root_ref_;
    emit_terminal_pickup(c, header_of(trie, root));

    // Walk into root's children dispatch.
    emit_node_dispatch(c, root, 0);

    // return_best: load best and return.
    LLVMPositionBuilderAtEnd(c.builder, c.return_best_bb);
    LLVMValueRef best_val = LLVMBuildLoad2(c.builder, c.i16_ty, c.best_alloca, "best_v");
    LLVMBuildRet(c.builder, best_val);

    // return_invalid: hard-coded kInvalidRoute (no descent ran).
    LLVMPositionBuilderAtEnd(c.builder, c.return_invalid_bb);
    LLVMBuildRet(c.builder, LLVMConstInt(c.i16_ty, TrieNode::kInvalidRoute, 0));

    LLVMDisposeBuilder(c.builder);
    if (c.failed) {
        LLVMDisposeModule(c.mod);
        LLVMContextDispose(c.ctx);
        return nullptr;
    }

    if (!engine.compile(c.mod, c.ctx)) {
        log_err("art_jit_specialize: compile failed");
        return nullptr;
    }

    void* sym = engine.lookup(unique_name);
    if (!sym) {
        log_err("art_jit_specialize: symbol lookup failed");
        return nullptr;
    }
    return reinterpret_cast<ArtJitMatchFn>(sym);
}

}  // namespace rut::jit
