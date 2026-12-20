# On-Demand Integer Width Selection (`i64`-First Widening for `int`)

> **Status: Phase 1 (`src/jit/codegen.cc`) & Phase 2 (`src/compiler/lower_rir.cc`, `include/rut/compiler/verifier.h`, `src/jit/codegen.cc`) implemented; Phase 3 planned.**
> Related specifications: [docs/range-integers.md](range-integers.md),
> [docs/language-card.md](language-card.md#source-integer-literals), and
> [DESIGN.md](../DESIGN.md).

## 1. Motivation

In Rutlang, an unannotated integer binding (`let x = 0`, `var total = 0`,
`for i in 0..<n`, or `int(a) + int(b)`) has semantic type `int` with signed
128-bit domain `[−2¹²⁷, 2¹²⁷ − 1]`. This eliminates most accidental 64-bit
overflows in gateway policy code without forcing users to annotate widths
everywhere.

However, the current RIR-to-LLVM lowering maps every `rir::TypeKind::Int` value
unconditionally to LLVM `i128` ([src/jit/codegen.cc](../src/jit/codegen.cc)):

- **Register pressure (2× GPRs)**: every `int` SSA value that crosses a `phi`
  (loop induction variable, mutable `var`, `if`/`match` merge) or helper call
  occupies two 64-bit general-purpose registers on x86-64 and AArch64.
- **Persistent `wait`-frame bloat (2× slots)**: `lower_rir.cc` reserves 2×8-byte
  slots in `HandlerCtx` for every `MirTypeKind::Int` local live across `wait`
  (`CtxLoadSlotScalar` / `CtxStoreSlotScalar`), even when its static range fits
  in `i64`.
- **Redundant `trunc`/`sext` pairs**: `emit_proven_i64` truncates `i128 -> i64`,
  executes a 64-bit op, and sign-extends `i64 -> i128` on every arithmetic step;
  when values escape into `phi`s or frame slots, LLVM cannot eliminate the
  extensions.
- **Expensive wide runtime calls**: unproven `i128` `Mul`/`Div`/`Mod` invoke
  `emit_wide_helper`, which clobbers caller-saved registers and forces spills.

This document specifies **on-demand width selection**: decoupling `int`'s
128-bit **semantic domain** from its **physical register/frame representation**
so the compiler defaults to `i64` (1 register, 1 frame slot) whenever static
interval analysis proves a value stays within `[INT64_MIN, INT64_MAX]`, and
widens to `i128` **only on demand** where an operation or merge can exceed
64-bit signed range.

## 2. Goals and Non-Goals

### Goals
1. **Zero observable semantic change**: every valid Rutlang program produces
   bit-for-bit identical results, identical `.overflow` / `.value` behavior, and
   identical fail-closed error handling as full `i128` execution.
2. **Zero syntax or keyword changes**: no new keywords, annotations, or
   user-visible types.
3. **`i64` by default in SSA, loops, and `wait` frames**: bounded `int`
   literals, loop counters (`for i in 0..<n`, `n <= 1024`), narrowed `guard`
   locals, and `i64`-bounded expressions lower directly to LLVM `i64` (1 GPR)
   and 1 persistent frame slot.
4. **Seamless on-demand widening and re-narrowing**: intermediate operations
   such as `i64 + i64` or `i64 * i64` widen to `i128` only where needed, and
   drop back to `i64` after a dominating `guard`, `min`/`max`, or checked
   narrowing brings the interval back inside `[INT64_MIN, INT64_MAX]`.
5. **Freestanding, Arena-backed compiler implementation**: zero C++ stdlib,
   zero `new`/`malloc`, compliant with all `safecpp` AST/UAF gates.

### Non-Goals
- **No implicit layout changes for ABI/storage types**: `struct` fields,
  `Cache<K, V>` values, `variant` payloads, and non-inlined ABI boundaries keep
  their deterministic layouts per [docs/range-integers.md §7.1](range-integers.md#71-minimal-native-storage-width-selection).
  Unannotated `int` in a `struct` field remains 16-byte `i128` (callers wanting
  compact struct storage use `i64`, `Int<Lo...Hi>`, or `Base<Lo...Hi>`).
- **No arbitrary-precision / heap BigInt**: `i128` remains the hard ceiling.
  Operations that may overflow `i128` continue to use checked arithmetic.
- **No sub-64-bit register narrowing for unannotated `int`**: `i64` is already
  one native GPR on both x86-64 and AArch64; narrowing unannotated `int` to
  `i8`/`i16`/`i32` in registers adds sign/zero-extension overhead without saving
  registers. Explicit `Int<Lo...Hi>` and `Base<Lo...Hi>` retain their minimal
  memory layout rules from `docs/range-integers.md`.

## 3. Architecture Overview

The optimization is structured in three incremental phases so each step can be
tested and verified independently:

| Phase | Layer | Scope | Benefit |
| --- | --- | --- | --- |
| **Phase 1** | JIT (`src/jit/codegen.cc`) | Per-function SSA & `phi` representation pass (`IntRepr::I64` vs `IntRepr::I128`) | Eliminates `i128` registers, `phi`s, and `trunc`/`sext` chains inside handlers & loops; zero RIR/ABI format changes |
| **Phase 2** | MIR/RIR + Verifier + JIT | Persistent `wait`-frame slot width compaction (`1` slot for `i64`-proven `int` locals vs `2` slots for `i128`) | Halves `HandlerCtx` frame footprint for `int` locals live across `wait` |
| **Phase 3** | JIT + LLVM IR | `!range` metadata on narrowed loads/returns and `i64` fast-path integration with `Int<Lo...Hi>` | Enables LLVM CVP/InstCombine to eliminate redundant downstream checks |

## 4. Phase 1: JIT SSA & `Phi` Representation Selection

### 4.1 Representation Lattice

For every `rir::ValueId` whose `rir::Type` has `kind == rir::TypeKind::Int`,
the pass computes a static closed interval `[lo, hi] ⊆ [INT128_MIN, INT128_MAX]`
and derives its physical LLVM representation:

```cpp
enum class IntRepr : u8 { I64, I128 };

[[nodiscard]] constexpr IntRepr select_int_repr(const IntInterval& iv) {
    return interval_fits_i64(iv) ? IntRepr::I64 : IntRepr::I128;
}
```

All non-`TypeKind::Int` values (`i8..i64`, `u8..u64`, `Int<Lo...Hi>` with
non-`Int` storage, etc.) keep their existing `map_type` LLVM types unchanged.

### 4.2 Forward Dataflow Fixed-Point Analysis

Before emitting LLVM IR for a `rir::Function`, `codegen.cc` runs a bounded
worklist / RPO fixed-point pass over `fn.blocks` using an `Arena`-allocated
definition-level interval table (`IntInterval* def_intervals` sized to
`fn.value_count`):

1. **Initialization**:
   - Every `TypeKind::Int` value starts at `Bottom` (unvisited), except
     function parameters and external/opaque inputs (e.g., `CtxLoadSlotScalar`
     in Phase 1, non-inlined call results, struct field loads of `int`), which
     start at `Top = [INT128_MIN, INT128_MAX]` (or their declared `IntRange` if
     narrower than `int`).
2. **Transfer functions**:
   - `ConstInt`: singleton `[imm, imm]`.
   - `IntCast` from fixed-width/ranged integer `src`: exact source interval
     `resolved_int_range(src_type)` (so `i8..i64` and `u8..u32` produce `I64`;
     unrefined `u64` `[0, 2⁶⁴ − 1]` produces `I128`).
   - `Add` / `Sub` / `Mul` / `Div` / `Mod` / `Neg`: exact `i128` interval
     arithmetic on operand intervals (reusing the interval math already in
     `src/jit/codegen.cc`). If an intermediate bound overflows `i128` (or
     divisor contains `0`), the transfer function yields `Top` (`I128`) unless
     the instruction's `res_type` carries a narrower proven `IntRange` that is
     enforced at runtime.
   - `Phi` / `Select`: join (`[min(lo_i), max(hi_i)]`) over all reachable
     incoming operands.
   - **Definition-level vs. block/edge-local refinement**: `def_intervals[id]`
     stores only **globally valid** bounds at the value's definition and is the
     sole input to `select_int_repr(def_intervals[id])`. A branch-edge `ICmp`
     guard (e.g., `guard x >= INT64_MIN && x <= 1000`) MUST NOT mutate
     `def_intervals[id]` — otherwise an `I128` value used both inside and
     outside the guarded branch would be unsoundly truncated at its definition
     or on the sibling branch. Instead, branch-edge guards refine either a
     distinct refined SSA value or a **block-local** interval map
     `local_interval(block, id)`; when `interval_fits_i64(local_interval(block, id))`
     holds inside the dominated region, codegen may materialize a local
     `trunc i128 -> i64` cached for that dominated region while keeping the
     original `ValueId` as `I128` elsewhere.
3. **Loop Termination & Soundness (Inductive Closed-Form Seeding + Widening)**:
   - Do **not** exempt loop `Phi`s from widening by iterating step-by-step
     (`[0,0] -> [0,1] -> ... -> [0,1024]`).
   - Instead, recognize **verifier-bounded loop headers** (those with a
     verifier-proven maximum trip count `N <= 1024`, i.e., at most `N`
     backedge executions) and prove closed-form bounds inductively over all
     iteration prefixes `0 <= k <= N`:
     - **Induction variable (`for i in lo..<hi` / `lo...hi`)**: pin the header
       `Phi` directly to `[min(lo), max(hi)]` (covering all `k ∈ [0, N]`) when
       verified against the loop exit condition and constant unit step.
     - **Additive/subtractive accumulator (`phi_next = phi + delta`,
       `phi - delta`, or pass-through `phi` on branches)** where `delta` is
       independent of `phi` with interval `[delta_lo, delta_hi]` over
       `0 <= k <= N` iterations:
       - Define each backedge path's **signed update interval**: `[0, 0]` for
         pass-through `phi`, `[delta_lo, delta_hi]` for `phi + delta`, and
         `[-delta_hi, -delta_lo]` (with `i128`-checked bound negation; falling
         back to `Top` if negation overflows `i128`) for `phi - delta`. Join
         all backedge paths to obtain `[step_lo, step_hi]`.
       - Header `Phi` (after `k ∈ [0, N]` updates) is inductively bounded by:
         `[entry_lo + min(0, step_lo) * N, entry_hi + max(0, step_hi) * N]`
         (using `i128` overflow-checked math; falling back to `Top` if the
         closed-form bound overflows `i128`).
       - The body update `phi + delta` executes at most on iterations
         `k ∈ [0, N - 1]`, so its result lies within the same `[0, N]` prefix
         interval.
       - Because soundness is established inductively from the verified trip
         count `N` and the structural recurrence form, the pinned closed-form
         interval is **not** re-joined with the non-relational backedge
         expression `header_interval + [step_lo, step_hi]` (which would
         otherwise overshoot by one step and spuriously trigger widening).
   - For every other `Phi` (not matching a verified bounded-trip-count
     inductive form), run the standard forward join with a hard per-`Phi`
     budget of **at most 2 expansions**; if a backedge still expands the
     interval past the budget, immediately widen the expanding side(s):
     - expanding lower bound -> `INT128_MIN`
     - expanding upper bound -> `INT128_MAX`
   - This guarantees at most 2 updates per non-inductive `Phi` and 1 closed-form
     evaluation per inductive `Phi` (strictly linear `O(V)` convergence) with
     zero step-by-step iteration and sound fallback to `I128`.

### 4.3 Coercion Rules at `I64` / `I128` Boundaries

Emit helper `get_int_value(Ctx& c, ValueId id, IntRepr target)`:

- `I64 -> I64` or `I128 -> I128`: zero instructions (pass through).
- `I64 -> I128`: `LLVMBuildSExt(builder, val, i128_ty, ...)`.
- `I128 -> I64`: **only legal when the value is statically proven to lie in
  `[INT64_MIN, INT64_MAX]` at that use site** — either globally via
  `select_int_repr(def_intervals[id]) == I64`, or locally inside a dominated
  region via `interval_fits_i64(local_interval(block, id))` (emitting a
  region-local `trunc i128 -> i64` without changing the definition's `I128`
  representation). Never emitted without a static proof of both lower and upper
  `i64` bounds.

### 4.4 Codegen Rules per Instruction Kind

1. **`Add` / `Sub` / `Mul`**:
   - **Case A (`result_repr == I64`, `lhs_repr == I64`, `rhs_repr == I64`)**:
     The mathematical result is statically proven to fit `[INT64_MIN, INT64_MAX]`
     (so it cannot overflow `i64` or `i128`). Emit a single `LLVMBuildAdd` /
     `Sub` / `Mul` on `i64` with `nsw` (no `trunc`, no `sext`, no `i64`/`i128`
     overflow check). If `res_type` carries a narrower custom `IntRange`
     `[R_min, R_max]` (e.g., `int<10...20>` or `int<0...2^100>`) and the
     mathematical result interval is not proven to lie within `[R_min, R_max]`
     (and `!inst.proven_safe_arithmetic`), emit a width-safe `i64` range OOB
     check (`emit_i64_range_oob_check`, NOT raw truncation of `R_min`/`R_max`
     to `i64`):
     - If `R_max < INT64_MIN || R_min > INT64_MAX`: unconditionally out of range (`true`).
     - Emit `v < i64(R_min)` **only if `R_min > INT64_MIN`** (otherwise `v >= R_min` is trivially satisfied for all `i64`).
     - Emit `v > i64(R_max)` **only if `R_max < INT64_MAX`** (otherwise `v <= R_max` is trivially satisfied for all `i64`).
     Propagate the result to `.overflow` / `fail_on_arithmetic_error`; when no
     custom range check is needed, `.overflow` folds to constant `false`.
   - **Case B (`lhs_repr == I64`, `rhs_repr == I64`, `result_repr == I128`)**:
     For `Add`, `Sub`, and `Mul`, any two signed 64-bit values satisfy:
     - `a + b ∈ [−2⁶⁴, 2⁶⁴ − 2] ⊂ i128`
     - `a - b ∈ [−2⁶⁴ + 1, 2⁶⁴ − 1] ⊂ i128`
     - `a * b ∈ [−2¹²⁶ + 2⁶³, 2¹²⁶] ⊂ i128`
     None of these can ever overflow `i128`! Widen operands via
     `sext i64 -> i128` and emit plain `i128` `add`/`sub`/`mul` (using native
     x86-64 `imul` / AArch64 `mul + smulh` without `emit_wide_helper` and
     without `llvm.smul.with.overflow.i128`!).
     *(Note: if `res_type` has a narrower custom `IntRange`, still emit
     `emit_range_oob_check` against that range.)*
   - **Case C (either operand is `I128`)**:
     Preserve existing `i128` checked arithmetic (`llvm.sadd/ssub.with.overflow.i128`
     or `emit_wide_helper` for `Mul`).
2. **Unary `Neg` (`-x`) — Critical `INT64_MIN` Edge Case**:
   - In 128-bit `int`, `-INT64_MIN == +9223372036854775808` (valid in `i128`,
     overflows `i64`).
   - Therefore `Neg` may stay `I64` **only if `lo(x) > INT64_MIN`**. When
     `lo(x) == INT64_MIN`, `result_repr` is `I128` (`sext x -> i128`, then
     `sub i128 0, x`, which cannot overflow `i128`). In both cases, preserve
     custom `IntRange` OOB checking (`emit_i64_range_oob_check` in `I64`,
     `emit_range_oob_check` in `I128`) whenever `res_type` carries a narrower
     custom `IntRange` not statically proven by the negated interval.
3. **`Div` / `Mod` — Critical `INT64_MIN / -1` Edge Case**:
   - In 128-bit `int`, `INT64_MIN / -1 == +2⁶³` and `INT64_MIN % -1 == 0` (both
     valid in `i128`, whereas 64-bit `sdiv`/`srem` traps with `SIGFPE` on
     x86-64!).
   - Therefore `Div` / `Mod` may execute in `I64` **only when BOTH**:
     1. `lhs_repr == I64 && rhs_repr == I64`, AND
     2. `(lo(lhs) > INT64_MIN) || (hi(rhs) < -1) || (lo(rhs) > -1)` (i.e.,
        `(lhs == INT64_MIN && rhs == -1)` is statically impossible).
   - If `0 ∉ rhs` is also proven, emit direct `LLVMBuildSDiv`/`SRem` on `i64`
     with zero div-by-zero check; if `0 ∈ rhs` is possible, emit only the
     `rhs == 0` guard in `i64`. As in Case A, preserve custom `IntRange` OOB
     checking (`emit_i64_range_oob_check` in `I64`, `emit_range_oob_check` in
     `I128`) whenever `res_type` carries a narrower custom `IntRange` not
     statically proven by the result interval.
   - If `(INT64_MIN, -1)` cannot be excluded statically, widen both operands to
     `I128` and use the existing `i128` division helper (`emit_wide_helper`).
4. **Comparisons (`ICmp`)**:
   - If both operands are `I64`, emit a single `i64` `icmp` directly (1
     instruction instead of 128-bit multi-word compare).
   - If one operand is `I64` and the other is `I128`, widen the `I64` operand via
     `sext i64 -> i128` and emit `i128` `icmp`.
5. **Wrapping Arithmetic (`&+`, `&-`, `&*`) on `int`**:
   - Wrapping on `int` is defined modulo `2¹²⁸`, so it MUST always execute in
     `I128` (widening `I64` operands first) to preserve exact `2¹²⁸` wrap
     semantics.
6. **`Phi` Nodes & `Select`**:
   - Emit `LLVMBuildPhi` with `i64_ty` when `phi_repr == I64`, or `i128_ty`
     when `phi_repr == I128` (inserting `sext i64 -> i128` in predecessor blocks
     for any `I64` incoming edge).
7. **External Calls, Runtime Helpers, Structs, and Fallible Error Carriers**:
   - Any boundary expecting `i128` (e.g., `int` struct field store, fallible
     `int` error carrier return, `int`-to-string formatting helper, or
     uncompacted `CtxStoreSlotScalar` in Phase 1) calls
     `get_int_value(c, id, IntRepr::I128)`.

## 5. Phase 2: Persistent `wait`-Frame Slot Compaction

Currently, `src/compiler/lower_rir.cc` allocates 2×8-byte slots (`ScalarWidth::constant<2>()`)
for every `MirTypeKind::Int` local persisted across `wait`, and
`src/jit/codegen.cc` (`CtxLoadSlotScalar` / `CtxStoreSlotScalar`) always loads
and stores 16 bytes for `TypeKind::Int`.

In Phase 2:
1. During MIR → RIR lowering, if all definitions/stores reaching a persistent
   `MirTypeKind::Int` local are proven to lie in `[INT64_MIN, INT64_MAX]` (e.g.,
   bounded loop counter, refined `guard` local, `i64`-sourced value), lower its
   persistent slot metadata as 1×8-byte (`IntRepr::I64`) instead of 2×8-byte.
2. Add an explicit verifier check in [include/rut/compiler/verifier.h](../include/rut/compiler/verifier.h)
   ensuring every `CtxLoadSlotScalar` and `CtxStoreSlotScalar` targeting the
   same slot index agrees on width (`1` slot vs `2` slots) and that no 2-slot
   slot overlaps an adjacent 1-slot local.
3. Update `CtxLoadSlotScalar` / `CtxStoreSlotScalar` in `src/jit/codegen.cc` to
   load/store `i64` (1 slot) or `i128` (2 slots) based on the verified slot
   width.

## 6. Soundness Invariants & Risk Analysis

| Potential Pitfall | Mitigation |
| --- | --- |
| `INT64_MIN / -1` or `INT64_MIN % -1` traps in 64-bit `sdiv`/`srem` | Explicitly excluded from `I64` division unless `lhs > INT64_MIN` or `-1 ∉ rhs` is proven (§4.4.3) |
| `-INT64_MIN` overflows `i64` but is valid `+2⁶³` in `i128` | `Neg` stays `I64` only when `lo(x) > INT64_MIN` (§4.4.2) |
| Wrapping `&+`/`&-`/`&*` on `int` wraps at `2⁶⁴` instead of `2¹²⁸` | Wrapping ops on `TypeKind::Int` always execute in `I128` (§4.4.5) |
| Loop `Phi` interval oscillation or non-termination | Monotone widening after 1 backedge expansion guarantees `O(V)` convergence (§4.2.3) |
| `I128 -> I64` truncation loses upper bits | Forbidden unless static interval proof confirms `[lo, hi] ⊆ [INT64_MIN, INT64_MAX]` (§4.3) |
| `CtxLoadSlotScalar` / `CtxStoreSlotScalar` width mismatch across `wait` | Checked in `verifier.h` before JIT codegen (§5.2) |
| Heap allocation or stdlib use in JIT pass | Interval and repr tables allocated from `Arena` using `safecpp::range_int` / `checked_index_range` |

## 7. Verification & Benchmarking Plan

1. **Semantic Equivalence & Edge-Case Tests (`tests/test_jit.cc`)**:
   - `INT64_MIN / -1` -> `+9223372036854775808` (no trap, exact `i128` result).
   - `INT64_MIN % -1` -> `0`.
   - `-INT64_MIN` -> `+9223372036854775808`.
   - `INT64_MAX + 1` and `INT64_MAX * INT64_MAX` -> auto-widen to `i128` with
     exact results and `.overflow == false`.
   - `INT128_MAX + 1` -> `.overflow == true` (or 500 when unguarded).
   - `i64 + i64` narrowed back via `guard sum >= INT64_MIN && sum <= 1000` (and
     separately for nonnegative `a >= 0 && b >= 0` with `guard sum <= 1000`) ->
     re-narrows to `I64` inside the guarded region while keeping `sum` as
     `I128` on the unguarded/sibling branch (plus a negative test verifying
     `INT64_MIN + INT64_MIN` with only `guard sum <= 1000` remains `I128`).
   - Wrapping `int` `&+` / `&-` / `&*` -> preserves exact `2¹²⁸` wrap semantics.
   - Bounded `for i in 0..<n` with `int` counter & accumulator -> identical
     runtime results.
2. **LLVM IR / Register-Pressure Regression Tests (`tests/test_jit.cc`)**:
   - Inspect emitted LLVM IR (via `LLVMPrintModuleToString` in test harness) to
     assert:
     - Bounded `for i in 0..<n` with `int` locals emits `phi i64` and **zero
       `i128` instructions** and **zero `emit_wide_helper` calls**.
     - `i64 + i64` followed by `guard sum >= INT64_MIN && sum <= 1000` (or
       nonnegative operands with `guard sum <= 1000`) emits `i128` only for the
       intermediate `add` + compare, and `i64` for downstream uses inside the
       guarded region.
     - (Phase 2) Persistent `int` local proven in `i64` across `wait` reserves
       1 frame slot instead of 2.
3. **Full Gate & CI Suite**:
   - `test_rir`, `test_jit`, `test_frontend`, `test_runtime_no_cxx_dependencies`,
     `check_32bit_types.py`, `check_u64_to_i64.py`, `clang-format`, `clang-tidy`.
