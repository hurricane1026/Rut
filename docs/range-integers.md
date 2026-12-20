# Range-Bounded Integers (`Int<Lo...Hi>`)

> **Status: Phase 1 & Phase 2 Implemented (`docs/range-integers.md` tracks implemented Phase 1/2 behavior and planned Phase 3 items).**
> This document specifies Rutlang's unified range-bounded integer model. Existing
> general integer semantics remain documented in
> [docs/language-card.md](language-card.md#source-integer-literals) and
> [DESIGN.md](../DESIGN.md). On-demand `i64`-first register and frame width
> selection for unannotated `int` is specified in
> [docs/int-width-selection.md](int-width-selection.md).

## 1. Motivation and Security Goals

Network gateways and L7 protocol implementations manipulate integers whose
valid domains are defined by **protocol specifications**, not by hardware
register widths:

| Protocol / Gateway Domain | Valid Range | Nearest Hardware Type | Unchecked Gap |
| --- | --- | --- | --- |
| HTTP/2 connection window & `SETTINGS_INITIAL_WINDOW_SIZE` (RFC 9113 §6.9.1 / §6.5.2) | `0...2147483647` | `i32` / `u32` | Negative values or `> 2³¹ − 1` violate protocol invariants |
| HTTP/2 active stream window (RFC 9113 §6.9.2) | `-2147483648...2147483647` | `i32` | `SETTINGS_INITIAL_WINDOW_SIZE` reduction may make window negative; `> 2³¹ − 1` is `FLOW_CONTROL_ERROR` |
| HTTP/2 `WINDOW_UPDATE` increment | `1...2147483647` | `u32` | `0` is a protocol error (`PROTOCOL_ERROR`) |
| HTTP/2 Stream ID | `1...2147483647` | `u32` | `0` is reserved for connection control; `> 2³¹ − 1` exhausts stream space |
| HTTP status code | `100...599` | `u16` | `0..99` and `600..65535` are invalid |
| TCP / UDP non-zero port | `1...65535` | `u16` | `0` is invalid for an explicit upstream target |
| Per-request retry budget | `0...10` | `u8` | `11..255` silently exceeds policy |
| Bounded body remaining bytes | `0...10485760` | `u32` / `i64` | Underflow below `0` or overflow above `10 MiB` |

Today, Rutlang provides nine discrete built-in integer kinds (`i8`, `i16`,
`i32`, `i64`, `u8`, `u16`, `u32`, `u64`, and 128-bit `int`) with checked
arithmetic (`.overflow` / `.value`) and explicit wrapping (`&+`, `&-`, `&*`).
While this prevents silent hardware overflow, it cannot express or enforce
**protocol-defined upper and lower bounds** in the type system:

- Checking `u32` overflow does not catch an HTTP/2 window (or
  `SETTINGS_INITIAL_WINDOW_SIZE`) exceeding `2_147_483_647` (`2³¹ − 1`).
- Checking `i32` overflow does not catch a **connection** flow-control window
  decrement (or `SETTINGS_INITIAL_WINDOW_SIZE`) underflowing below `0` — whereas
  an active stream window (`i32`) genuinely permits negative balances when
  `SETTINGS_INITIAL_WINDOW_SIZE` decreases, making the distinction between
  `Int<0...2147483647>` and `Int<-2147483648...2147483647>` explicit in the type
  system.
- Repeating ad-hoc `guard` checks across helpers duplicates policy logic and
  leaves gaps when values cross function or struct boundaries.

Meanwhile, the C++ runtime already uses `rut::range_int<Begin, End>`
([include/rut/common/range_int.h](../include/rut/common/range_int.h)) to prove
bounds statically and emit byte-identical machine code to bare integers
([docs/benchmarks/range-int-clang-loop.md](benchmarks/range-int-clang-loop.md)).

This specification unifies Rutlang's integer model around a single
range-bounded integer family, `Int<Lo...Hi>` — including half-open
`Int<Lo..<Hi>`, comma shorthand `Int<Lo, Hi>`, and explicit-storage fixed-width
forms `Base<Lo, Hi>` / `Base<Lo...Hi>` / `Base<Lo..<Hi>` such as `u8<1, 10>` or
`u32<0, 2147483647>` — so that:

1. **Fixed-width integers are special cases**: `i8..i64`, `u8..u64`, and `int`
   are canonical type aliases of `Int<Min...Max>`, and `Base<...>` constrains a
   range within `Base` while pinning its physical storage layout.
2. **Protocol ranges get first-class overflow and underflow checking**:
   custom ranges reuse the exact same checked arithmetic (`.overflow` /
   `.value`) and checked narrowing (`Target(expr) -> Target?`) rules as `u8`
   and `i32`.
3. **Zero runtime overhead**: `Int<...>` selects the narrowest native integer
   width (while `Base<...>` preserves explicit wire/ABI width), static interval
   proofs fold `.overflow` to `false` and remove runtime checks, and LLVM
   receives `!range` metadata.

## 2. Design Principles

- **Zero new keywords and zero new lexer tokens**: reuses existing `type`,
  `...` (`DotDotDot`), `..<` (`DotDotLt`), `,` (`Comma`), fixed-width type names
  (`i8..i64`, `u8..u64`, `int`), `guard`, `if`, and `let`.
- **Swift-exact or absent**: range syntax (`...` closed, `..<` half-open),
  optional binding (`guard let` / `if let`), and wrapping operators (`&+`,
  `&-`, `&*`) follow Swift conventions already established in Rutlang.
- **Backward compatibility**: every valid program using `i8..i64`, `u8..u64`,
  `int`, `.overflow`/`.value`, and `&+`/`&-`/`&*` retains its exact meaning
  and memory layout.
- **No heap allocation, no exceptions, no Turing-complete templates**: range
  parameters are compile-time integer constants only, checked directly by the
  type checker without macro expansion or C++-style template instantiation.

## 3. Surface Syntax and Grammar

### 3.1 Range-Bounded Integer Type Spelling

A range-bounded integer type is written with a compile-time integer range inside
angle brackets, using either auto-minimal storage (`Int<...>`) or an explicit
fixed-width storage prefix (`Base<...>`):

```ebnf
RangeIntType := RangeBase "<" ConstIntExpr ( "..." | "..<" | "," ) ConstIntExpr ">"
RangeBase    := "Int" | "i8" | "u8" | "i16" | "u16" | "i32" | "u32" | "i64" | "u64" | "int"
```

- **Closed form `Base<Lo...Hi>` and comma shorthand `Base<Lo, Hi>`**: represent
  all integers `x` with `Lo <= x <= Hi` (`[Lo, Hi]`). For example, `u8<1, 10>`
  is identical to `u8<1...10>`, and `Int<1, 10>` is identical to `Int<1...10>`.
- **Half-open form `Base<Lo..<Hi>`**: represents all integers `x` with
  `Lo <= x < Hi`, which normalizes immediately to the closed interval
  `[Lo, Hi - 1]`.
- **Auto-minimal vs. explicit storage**:
  - `Int<...>` selects the **narrowest** native storage type containing
    `[min, max]` per [§7.1](#71-minimal-native-storage-width-selection).
  - `Base<...>` (`i8..i64`, `u8..u64`, `int`) requires `[min, max]` to fit
    inside `Base`'s domain and **pins** physical storage width, alignment, and
    signedness to `Base` (useful for wire or ABI struct layouts).

Examples:

```swift
Int<0...255>              // closed: [0, 255], auto storage u8
Int<0..<256>              // half-open: [0, 255] (identical type to Int<0...255>)
Int<1, 10>                // comma shorthand: [1, 10], auto storage u8
u8<1, 10>                 // closed: [1, 10], pinned 1-byte u8 storage (same type as Int<1...10>)
u8<1...10>                // identical to u8<1, 10>
u8<0..<10>                // half-open: [0, 9], pinned 1-byte u8 storage
u32<1, 10>                // closed: [1, 10], pinned 4-byte u32 wire/ABI storage
i32<-100, 100>            // closed: [-100, 100], pinned 4-byte i32 storage
Int<0...2147483647>       // HTTP/2 connection flow-control window (auto storage u32)
Int<1...65535>            // non-zero port number (auto storage u16)
Int<0...0>                // singleton range containing only 0 (auto storage u8)
```

### 3.2 Canonical Normalization and Compile-Time Validity

Every `RangeIntType` is normalized during type resolution to a canonical closed
interval `[min, max]` (where `min` and `max` are signed 128-bit integers in
`−2¹²⁷ ... 2¹²⁷ − 1`, the same literal domain as `int`) paired with its resolved
physical storage width:

1. `Lo` and `Hi` must be compile-time integer constant expressions (integer
   literals, unary `+`/`-`, and constant `+`, `-`, `*` expressions whose
   intermediate and final results fit in signed 128-bit `int`).
2. For `..<` (`Base<Lo..<Hi>`), `Hi - 1` must not underflow `−2¹²⁷`; the
   normalized upper bound is `max = Hi - 1`. For `...` and `,`, `max = Hi`.
3. The normalized interval must be non-empty: `min <= max`. Empty ranges such
   as `Int<10...5>`, `u8<10, 5>`, or `Int<0..<0>` are compile-time errors.
4. Bounds outside `[−2¹²⁷, 2¹²⁷ − 1]` are compile-time errors.
5. **Base-domain containment (`Base<...>`)**: when an explicit fixed-width prefix
   `Base ∈ {i8, u8, i16, u16, i32, u32, i64, u64, int}` is specified, the
   normalized interval must lie within `Base`'s domain
   (`Base.min <= min && max <= Base.max`). Out-of-domain bounds such as
   `u8<0, 300>`, `u8<-1, 10>`, or `i8<0, 200>` are **compile-time errors**.

### 3.3 Fixed-Width Integers as Canonical Aliases

All existing integer types become standard predeclared aliases of `Int<...>`:

| Alias | Canonical Closed Range | Half-Open Equivalent | Physical Storage |
| --- | --- | --- | --- |
| `i8` | `Int<-128...127>` | `Int<-128..<128>` | 1 byte (signed) |
| `u8` | `Int<0...255>` | `Int<0..<256>` | 1 byte (unsigned) |
| `i16` | `Int<-32768...32767>` | `Int<-32768..<32768>` | 2 bytes (signed) |
| `u16` | `Int<0...65535>` | `Int<0..<65536>` | 2 bytes (unsigned) |
| `i32` | `Int<-2147483648...2147483647>` | `Int<-2147483648..<2147483648>` | 4 bytes (signed) |
| `u32` | `Int<0...4294967295>` | `Int<0..<4294967296>` | 4 bytes (unsigned) |
| `i64` | `Int<-9223372036854775808...9223372036854775807>` | `Int<-9223372036854775808..<9223372036854775808>` | 8 bytes (signed) |
| `u64` | `Int<0...18446744073709551615>` | `Int<0..<18446744073709551616>` | 8 bytes (unsigned) |
| `int` | `Int<-170141183460469231731687303715884105728...170141183460469231731687303715884105727>` | — | 16 bytes (signed) |

Note: both `i64`'s exclusive bound (`2⁶³`) and `u64`'s exclusive bound (`2⁶⁴`)
fit comfortably inside signed 128-bit `int` (`2¹²⁷ − 1`), so neither requires a
special-case bound representation.

### 3.4 Protocol Type Aliases

User code names protocol domains with the existing `type` keyword (no new
`typealias` keyword is introduced):

```swift
type H2ConnWindow        = Int<0...2147483647>
type H2InitialWindowSize = Int<0...2147483647>
type H2StreamWindow      = Int<-2147483648...2147483647>  // i32; RFC 9113 §6.9.2 allows negative balance
type H2WindowDelta       = Int<1...2147483647>
type H2StreamId          = Int<1...2147483647>
type HttpStatus          = Int<100...599>
type TcpPort             = Int<1...65535>
type RetryBudget         = u8<0, 10>                      // 1-byte u8 storage, [0, 10] domain
type BodyRemaining       = Int<0...10485760>
type WireRetrySlot       = u32<1, 10>                     // pinned 4-byte u32 wire layout, [1, 10] domain
```

Type aliases are transparent: `type Byte = Int<0...255>`, `u8<0, 255>`, and `u8`
denote the exact same canonical type. Existing first-class gateway domain types
(`Port`, `StatusCode`, `Duration`, `ByteSize`, etc.) remain distinct nominal
domain types and are not shadowed or replaced by this feature.

### 3.5 Parser Disambiguation

- `>` closes the `Int<...>` / `Base<...>` type argument list, using the same
  right-angle handling and expression-position lookahead (`Base<...>(...)` vs.
  relational `<`) already used for generic types (`Wrap<T>`).
- Negative bounds such as `Int<-128...127>` and `i32<-100, 100>` parse `-` as a
  unary prefix inside `ConstIntExpr`.
- `...`, `..<`, and `,` are already distinct lexer tokens (`DotDotDot`,
  `DotDotLt`, `Comma`) in `include/rut/compiler/lexer.h`, so no lexical changes
  are required.

## 4. Type Equivalence, Conversions, and Refinement

### 4.1 Structural Type Equivalence

Two range-bounded integer types are **identical** if and only if both their
normalized closed intervals `[min, max]` **and** their canonical physical
storage types ([§7.1](#71-minimal-native-storage-width-selection)) are equal:

- `u8`, `u8<0, 255>`, `Int<0...255>`, and `Int<0..<256>` are the same type.
- `u8<1, 10>`, `u8<1...10>`, `u8<1..<11>`, `Int<1, 10>`, and `Int<1...10>` are
  all the **same canonical type**, because `Int<1...10>` auto-selects `u8` as
  its minimal storage width.
- `H2ConnWindow` (`Int<0...2147483647>`), `H2InitialWindowSize`,
  `u32<0, 2147483647>`, and `Int<0..<2147483648>` are the same type (auto
  storage `u32`).
- `H2StreamWindow` (`Int<-2147483648...2147483647>`) and `i32` are the **same**
  type (auto storage `i32`), whereas `H2ConnWindow` (`Int<0...2147483647>`) and
  `i32` are **distinct** types.
- `u32<1, 10>` and `Int<1...10>` (i.e., `u8<1, 10>`) share the exact same value
  interval `[1, 10]` but are **distinct types** with different physical storage
  layouts (4-byte `u32` vs. 1-byte `u8`, e.g., for wire/ABI struct fields).
  Similarly, `i32<0, 2147483647>` (signed 4-byte `i32` storage) is distinct in
  layout from `Int<0...2147483647>` (unsigned `u32` storage). Converting between
  equal-interval types of different storage widths is **statically infallible in
  both directions**
  ([§4.3](#43-explicit-conversions-infallible-widening-vs-checked-narrowing)).

### 4.2 Integer Literal Contextual Typing

An untyped integer literal `k` in a position expecting a range-bounded integer
type `T` with normalized interval `[Lo, Hi]` (either `Int<...>` or `Base<...>`,
in a variable annotation, struct field initializer, function argument, return
value, or binary operand paired with `T`):

- Adopts type `T` if `Lo <= k <= Hi`.
- Produces a **compile-time error** if `k < Lo` or `k > Hi`.

An unannotated integer binding without a target range continues to have type
`int` (`Int<-2¹²⁷...2¹²⁷ - 1>`).

### 4.3 Explicit Conversions: Infallible Widening vs. Checked Narrowing

Implicit narrowing is **always forbidden**. Cross-range conversion uses
uniform constructor syntax `Target(expr)` where `Target` is a range-bounded
integer type (`Int<...>` or `Base<...>`) with normalized interval `[C, D]` and
`expr` has static interval `[A, B]`:

| Relationship between `[A, B]` and `[C, D]` | Result Type of `Target(expr)` | Behavior |
| --- | --- | --- |
| **Subset** (`C <= A && B <= D`) | `Target` (non-optional) | **Infallible conversion** — zero runtime check; register sign/zero-extension or truncation only if physical storage width differs |
| **Disjoint** (`B < C \|\| A > D`) | Compile-time error | Conversion can never succeed; rejected statically |
| **Partial overlap** (otherwise) | `Target?` (optional) | **Checked narrowing** — emits at most one lower-bound check (`expr >= C`, omitted if `A >= C`) and one upper-bound check (`expr <= D`, omitted if `B <= D`); returns `nil` on out-of-range |

Examples:

```swift
let w: H2ConnWindow = 65535
let wide: int = int(w)                        // infallible: [0, 2^31-1] ⊆ int
let raw: i32 = i32(w)                         // infallible: [0, 2^31-1] ⊆ [-2^31, 2^31-1]

let small: u8<1, 10> = 3
let wire: u32<1, 10> = u32<1, 10>(small)      // infallible: [1, 10] ⊆ [1, 10] (zero-extends u8 -> u32)
let back: Int<1, 10> = Int<1, 10>(wire)       // infallible: [1, 10] ⊆ [1, 10] (truncates u32 -> u8)

guard let status = HttpStatus(rawCode) else { // checked: returns HttpStatus?
    return 502
}

// Compile error: [100, 599] and [0, 10] are disjoint
let bad = RetryBudget(status)
```

Note on existing narrowing casts: for backward compatibility with existing
fixed-width code, standalone casts (`u8(x)`, `i32(x)`, etc.) retain their
existing trapping conversion contract (omitting runtime bounds checks when
static range analysis proves the value fits), matching
[DESIGN.md](../DESIGN.md) and [docs/language-card.md](language-card.md).

### 4.4 Control-Flow Interval Refinement

The compiler tracks a **flow-sensitive static interval** `[A, B]` for each
immutable `let` binding (and unmutated local) along dominated control-flow
paths after comparisons in `guard` and `if`:

```swift
func parseConnWindow(_ raw: i32) -> H2ConnWindow? {
    guard raw >= 0 else { return nil }
    // Here, raw has static interval [0, 2147483647] ⊆ H2ConnWindow
    return H2ConnWindow(raw)   // statically infallible — no duplicate check emitted
}
```

Supported refinement predicates:

- `x >= K`, `x > K`, `x <= K`, `x < K`, `x == K` (for any constant `K`)
- `x != K` (when `K` equals an endpoint of `x`'s current interval, shrinking
  `[A, B]` to `[A + 1, B]` or `[A, B - 1]`)
- Conjunctions `&&` on the true branch; disjunctions `||` on the false/`else`
  branch
- Constant-bounded `match` arms (e.g., `100...599 => ...`)

Refinement is purely local and intra-procedural (with inlining applied as
usual in Rutlang's non-recursive function model).

## 5. Arithmetic, Overflow, and Underflow Semantics

Rutlang unifies **canonical fixed-width checked arithmetic** and **exact monotonic
interval type inference** across `+`, `-`, `*`, `/`, `%`, and unary `-`:

### 5.1 Canonical Fixed-Width Checked Arithmetic (`i8..i64`, `u8..u64`, `int`)

When neither operand has a custom range-bounded type (both have canonical
power-of-two types `i8..i64`, `u8..u64`, or `int`, or one is a valid integer
literal adopted into that type), ordinary operators `+`, `-`, `*`, `/`, `%`
evaluate mathematically in the operand's domain `[Lo, Hi]`:

- **Result in `[Lo, Hi]`** (and divisor `!= 0` for `/` and `%`):
  `.overflow == false`, `.value` has the operand's fixed-width type.
- **Result `> Hi` (overflow)**, **result `< Lo` (underflow)**, or **divisor
  `== 0`**:
  `.overflow == true`.

Mixing two distinct canonical fixed-width types (such as `u8 + u16` or
`i32 + u32`) remains a compile-time error.

Division rounds toward zero, matching existing Rutlang semantics. If `Lo / -1 > Hi`
(e.g., `i32` minimum `-2147483648 / -1`), the result lies outside `[Lo, Hi]` and
sets `.overflow = true` cleanly; remainder `a % -1` is `0` (checked against
`0 ∈ [Lo, Hi]` and guarded against `INT_MIN % -1` undefined behavior).

### 5.2 Exact Interval Type Inference & Static Proof Elimination

When at least one operand of `+`, `-`, `*`, `/`, `%`, or unary `-` (desugared
to `0 - x`) has a custom range-bounded integer type (`Int<...>` or `Base<...>`),
the compiler performs **monotonic exact `i128` interval inference** rather than
trapping in a narrow operand domain:

- **Type-inference operand intervals**: bare integer literals contribute singleton
  `[K, K]`; typed operands contribute their declared closed domain `[T.min, T.max]`
  (never depending on branch-local refinement, so expression types stay identical
  across branches).
- **Exact mathematical interval `[R_lo, R_hi]`**:

| Operation | Exact Output Interval `[R_lo, R_hi]` |
| --- | --- |
| `x + y` | `[A + C, B + D]` |
| `x - y` | `[A - D, B - C]` |
| `-x` | `[-B, -A]` |
| `x * y` | `[min(AC, AD, BC, BD), max(AC, AD, BC, BD)]` |
| `x / y` (`[C, D] != [0, 0]`) | Over `{A, B} × ({C, D, -1, 1} ∩ ([C, D] \ {0}))` (truncating toward zero) |
| `x % y` (`[C, D] != [0, 0]`) | Preserves `[A, B]` when `0 ∉ [C, D]` and `A > -min(\|C\|, \|D\|)` & `B < min(\|C\|, \|D\|)`; otherwise bounded by `max(\|C\|, \|D\|) - 1`, preserving dividend sign (`>= 0` if `A >= 0`, `<= 0` if `B <= 0`) |

- **Result type & storage**:
  - When `[R_lo, R_hi]` fits in signed `i128` (and `[C, D] != [0, 0]`), the
    result has inferred type `Int<R_lo...R_hi>` with minimal native storage
    `select_int_storage(R_lo, R_hi)` (normalized to canonical `i8..i64`/`u8..u64`/`int`
    if `[R_lo, R_hi]` matches a full canonical power-of-two domain). For example,
    `Int<N, M> * 4` infers `Int<4N...4M>`, `-Int<10, 20>` infers
    `Int<-20...-10>`, and `Int<1000, 1010> - Int<1000, 1010>` computes safely
    in `i16` and narrows infallibly to `Int<-10...10>` (`i8`).
  - If intermediate interval bounds overflow `i128` (or `[C, D] == [0, 0]`), the
    result falls back to checked `int` (`Int<-2¹²⁷...2¹²⁷ - 1>`).
- **Checked vs. directly usable proven-safe results**:
  - When flow-sensitive static intervals prove `0 ∉ [C, D]` (always true for `+`,
    `-`, `*` within `i128`), `.overflow` is statically proven `false`
    (`checked_arithmetic_proven_safe = true`), `.overflow` folds to `false`, and
    the expression is directly usable as `Int<R_lo...R_hi>` (or via `.value`).
  - When `0 ∈ [C, D]` for `/` or `%` (or when falling back to checked `int` on
    `i128` overflow), the result produces a `(Int<R_lo...R_hi>, bool)` checked
    carrier enforcing runtime divisor-not-zero / overflow checking via
    `.overflow` / `.value`.

Static proof consequences across all arithmetic and conversions:

1. **Zero-cost `.overflow` folding**: whenever `[R_lo, R_hi] ⊆ [Lo, Hi]` (and
   `0 ∉ [C, D]` for `/` and `%`), `.overflow` is statically proven `false`.
   No runtime overflow check is emitted.
2. **Division-by-zero elimination**: if `0 ∉ [C, D]` (for example, dividing by
   `H2WindowDelta` or `Int<1...1000>`), the runtime zero-divisor guard is
   omitted (including for `128-bit int`).
3. **Minimal execution width**: intermediate `int` operations whose operand and
   result intervals fit in `i64` (excluding `INT64_MIN / -1` and `INT64_MIN % -1`)
   execute using 64-bit instructions instead of 128-bit instructions.
4. **Single-bound `Target(expr)` checks**: checked narrowing `Target(expr)`
   omits `expr >= C` when `A >= C`, omits `expr <= D` when `B <= D`, and becomes
   infallible `Target` (zero runtime check) when `C <= A && B <= D`.

### 5.3 Cross-Range Expressions and Protocol Boundaries

- **Range-bounded arithmetic (`Int<A, B> + Int<C, D>`, `Int<N, M> * 4`, `Base<...>`)**:
  combines operand domains via exact interval inference (§5.2) to produce
  `Int<R_lo...R_hi>`, which can then be checked at a protocol boundary via
  `Target(expr)`:

```swift
// win: H2ConnWindow [0, 2^31-1], delta: H2WindowDelta [1, 2^31-1]
// win + delta infers Int<1...4294967294> (u32), proven overflow-free!
// H2ConnWindow(win + delta) proves >= 0 statically and emits ONLY <= 2_147_483_647:
guard let next = H2ConnWindow(win + delta) else {
    return 400   // exceeded 2_147_483_647
}
```

- **Explicit widening to canonical domain + `.overflow`**: callers that want
  same-domain `.overflow` semantics convert operands to a common canonical
  type first (`u8`, `i32`, `int`, etc.):

```swift
let next = i32(win) + i32(delta)   // canonical i32 checked arithmetic
if next.overflow {
    return 400
}
guard let updated = H2ConnWindow(next.value) else { return 400 }
```

- **Canonical fixed-width mixing**: mixing two distinct non-range fixed-width
  types directly (such as `u8 + u16` or `u8 + i32`) remains a compile-time error.

### 5.4 Wrapping Operators (`&+`, `&-`, `&*`)

Swift-exact wrapping operators `&+`, `&-`, `&*` represent **two's-complement
hardware modular arithmetic** (`mod 2^N`, for `N ∈ {8, 16, 32, 64, 128}`). They
are valid **only** on all nine canonical unconstrained power-of-two fixed-width
integer aliases (`u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`, and
signed 128-bit `int`), matching Rutlang's existing compiler behavior.

Applying `&+`, `&-`, or `&*` to any non-power-of-two range or narrowed
`Base<Lo, Hi>` whose logical range is a strict subset of `Base` (such as
`Int<100...599>`, `Int<0...2147483647>`, `u8<1, 10> &+ 1`, or `u32<1, 10>`) is
a **compile-time error** — even when `Base` has power-of-two physical storage
like `u8`, because `mod 2^N` wraparound can escape `[Lo, Hi]`.

### 5.5 Bitwise Operations (`bitwise.*`)

`bitwise.and`, `bitwise.or`, `bitwise.xor`, `bitwise.flip`,
`bitwise.shiftLeft`, and `bitwise.shiftRight` operate on bit-pattern widths and
remain restricted to the canonical unconstrained fixed-width aliases up to 64
bits (`u8..u64` and `i8..i64`, excluding 128-bit `int`). Applying `bitwise.*`
to `int`, to any non-power-of-two `Int<...>` range (such as `Int<100...599>` or
`Int<0...2147483647>`), or to a narrowed `Base<Lo, Hi>` whose logical range is
a strict subset of `Base` (such as `u8<1, 10>`) is a **compile-time error**
even when its physical storage is `u8..u64`/`i8..i64`. Callers that extract bit
fields from a wire word convert the masked result into a protocol range type via
`Target(expr)` (infallible when bitmasking proves the range, checked otherwise).

## 6. Protocol Case Studies

### 6.1 HTTP/2 Flow-Control Windows (RFC 9113 §6.9.1 / §6.9.2 / §6.5.2)

```swift
type H2ConnWindow        = Int<0...2147483647>
type H2InitialWindowSize = Int<0...2147483647>
type H2StreamWindow      = Int<-2147483648...2147483647>  // i32
type H2WindowDelta       = Int<1...2147483647>

// Connection WINDOW_UPDATE (§6.9.1): catches increment == 0 AND overflow > 2^31 - 1
func applyConnWindowUpdate(_ current: H2ConnWindow, rawIncrement: u32) -> H2ConnWindow? {
    guard let delta = H2WindowDelta(rawIncrement) else { return nil }
    // current + delta infers Int<1...4294967294>; H2ConnWindow(...) statically proves >= 0
    // and checks only <= 2^31 - 1
    return H2ConnWindow(current + delta)
}

// Consuming connection window on DATA send (§6.9.1): catches underflow below 0
func consumeConnWindow(_ current: H2ConnWindow, frameLen: H2ConnWindow) -> H2ConnWindow? {
    // current - frameLen infers Int<-2147483647...2147483647>; checks only >= 0
    return H2ConnWindow(current - frameLen)
}

// Active stream WINDOW_UPDATE (§6.9.2): preserves legal negative balances
// (e.g. -1000 + 500 = -500) while still rejecting overflow > 2^31 - 1
func applyStreamWindowUpdate(_ current: H2StreamWindow, rawIncrement: u32) -> H2StreamWindow? {
    guard let delta = H2WindowDelta(rawIncrement) else { return nil }
    // int(current) + int(delta) has interval [-2^31 + 1, 2^32 - 2] ⊆ i64:
    // H2StreamWindow(...) proves >= -2^31 statically and emits only <= 2^31 - 1
    return H2StreamWindow(int(current) + int(delta))
}

// SETTINGS_INITIAL_WINDOW_SIZE adjustment (§6.9.2): shrinking the initial window
// may legally drive an active stream window negative, while exceeding 2^31 - 1
// (or dropping below -2^31) returns nil -> FLOW_CONTROL_ERROR
func adjustStreamWindow(
    _ current: H2StreamWindow,
    oldInitial: H2InitialWindowSize,
    newInitial: H2InitialWindowSize
) -> H2StreamWindow? {
    // delta ∈ [-2147483647, 2147483647]; sum ∈ [-4294967295, 4294967294] ⊆ i64
    let delta = int(newInitial) - int(oldInitial)
    return H2StreamWindow(int(current) + delta)
}
```

### 6.2 HTTP/2 Stream ID Exhaustion

```swift
type H2StreamId = Int<1...2147483647>

func nextClientStreamId(_ last: H2StreamId) -> H2StreamId? {
    // last + 2 infers Int<3...2147483649>; H2StreamId checks only <= 2_147_483_647
    return H2StreamId(last + 2)
}
```

### 6.3 Bounded Request Body Accounting & Zero-Check Division

```swift
type BodyRemaining = Int<0...10485760>
type ChunkSize     = Int<1...65536>

func fullChunks(_ remaining: BodyRemaining, chunk: ChunkSize) -> BodyRemaining {
    // chunk has interval [1, 65536]: 0 ∉ [1, 65536] -> division-by-zero check eliminated.
    // §5.2 non-relational division [0, 10485760] / [1, 65536] yields [0, 10485760],
    // so BodyRemaining(...) is statically infallible.
    return BodyRemaining(int(remaining) / int(chunk))
}

func chunksNeeded(_ remaining: BodyRemaining, chunk: ChunkSize) -> BodyRemaining {
    guard remaining > 0 else { return 0 }
    // §4.4 refines remaining to [1, 10485760], so int(remaining) - 1 ∈ [0, 10485759].
    // Using chunk once: [0, 10485759] / [1, 65536] has interval [0, 10485759],
    // and adding 1 yields [1, 10485760] ⊆ BodyRemaining (infallible, zero division check).
    return BodyRemaining(1 + (int(remaining) - 1) / int(chunk))
}
```

Note on non-relational interval propagation: writing ceiling division with two
occurrences of `chunk` — `(int(remaining) + int(chunk) - 1) / int(chunk)` —
yields numerator interval `[0, 10551295]` and conservative quotient interval
`[0, 10551295]` under
[§5.2](#52-exact-interval-type-inference--static-proof-elimination), because
non-relational interval analysis does not correlate repeated uses of `chunk`.
That formulation either returns `Int<0...10551295>` infallibly or uses checked
narrowing `BodyRemaining(...)` (which emits only `<= 10485760`, since `>= 0`
is already proven); the `guard remaining > 0` formulation above avoids repeating
`chunk` so the exact `[1, 10485760]` bound is proven statically.

## 7. Physical Storage, Layout, ABI, and Codegen

### 7.1 Minimal Native Storage Width Selection

For `Int<min...max>`, every canonical range maps deterministically to the
smallest native integer storage type that contains `[min, max]`:

| Condition on `[min, max]` | Storage Type | Size (bytes) | Alignment (bytes) | Signedness |
| --- | --- | ---: | ---: | --- |
| `0 <= min && max <= 255` | `u8` | 1 | 1 | unsigned |
| `-128 <= min && max <= 127` | `i8` | 1 | 1 | signed |
| `0 <= min && max <= 65535` | `u16` | 2 | 2 | unsigned |
| `-32768 <= min && max <= 32767` | `i16` | 2 | 2 | signed |
| `0 <= min && max <= 4294967295` | `u32` | 4 | 4 | unsigned |
| `-2147483648 <= min && max <= 2147483647` | `i32` | 4 | 4 | signed |
| `0 <= min && max <= 18446744073709551615` | `u64` | 8 | 8 | unsigned |
| `-9223372036854775808 <= min && max <= 9223372036854775807` | `i64` | 8 | 8 | signed |
| otherwise (within `−2¹²⁷ ... 2¹²⁷ − 1`) | `i128` | 16 | 16 | signed |

Rules are evaluated **top to bottom** (unsigned checked before signed at each
width so non-negative ranges like `Int<0...200>` store in 1 byte `u8` instead
of 2 bytes `i16`).

For explicit-storage forms `Base<Lo...Hi>`, `Base<Lo..<Hi>`, and
`Base<Lo, Hi>`, physical storage size, alignment, and signedness are **pinned
directly to `Base`** (after [§3.2](#32-canonical-normalization-and-compile-time-validity)
verifies `[min, max] ⊆ [Base.min, Base.max]`).

Consequences:

- `i8..i64`, `u8..u64`, and `int` map to their exact existing storage widths
  and alignments (100% ABI-compatible).
- `HttpStatus` (`Int<100...599>`) stores in 2 bytes (`u16`).
- `H2ConnWindow` (`Int<0...2147483647>`) stores in 4 bytes (`u32`).
- `H2StreamWindow` (`Int<-2147483648...2147483647>`) stores in 4 bytes (`i32`).
- `RetryBudget` (`u8<0, 10>`) stores in 1 byte (`u8`), identical to `Int<0...10>`.
- `WireRetrySlot` (`u32<1, 10>`) keeps 4-byte (`u32`) wire/ABI layout while
  enforcing `[1, 10]` bounds in arithmetic and conversions.
- No wrapper struct, tag byte, or runtime descriptor is added.

### 7.2 LLVM IR Generation and `!range` Metadata

When lowering loads, function parameters, and checked narrowing results of a
range-bounded integer type (`Int<min...max>` or `Base<min...max>`) to LLVM IR:

- Values are lowered to the selected LLVM integer type (`i8`, `i16`, `i32`,
  `i64`, or `i128`).
- Loads and call returns may attach LLVM `!range` metadata `[min, max + 1)`
  (when `[min, max]` is a strict subset of the storage type's domain), enabling
  LLVM's `LazyValueInfo`, `CorrelatedValuePropagation`, and `InstCombine`
  passes to eliminate redundant branch checks and vectorize loops.
- Checked narrowing emits at most two integer comparisons (`icmp sge/uge` and
  `icmp sle/ule`), or a single unsigned range check `(x - eff_min) <=
  (eff_max - eff_min)` only when both bounds lie inside `x`'s domain (or after
  intersecting `[min, max]` with `x`'s static interval `[A, B]` as
  `[eff_min, eff_max] = [max(A, min), min(B, max)]`) so that `eff_min` and
  `eff_max` are representable in the comparison width without wraparound and
  `eff_max - eff_min` fits in that width's unsigned integer.

### 7.3 Runtime and Boundary Validation

Range invariants are enforced at **every untrusted boundary**:

- Text parsing (`parseInt`, `parseInt64`) and binary decoding
  (`Bytes.readU16BE`, etc.) return fixed-width optional results; converting
  them to a custom protocol range requires `Target(expr)` (checked narrowing)
  or a dominating `guard` proof.
- JSON decoding into a `struct` with `Int<Lo...Hi>` or `Base<Lo...Hi>` fields
  validates that the decoded integer lies in `[Lo, Hi]` before constructing the
  struct; out-of-range values fail decoding cleanly (returning `nil`).
- No external C/C++ FFI signature can silently bypass range validation: runtime
  helpers crossing into Rutlang either return a fixed-width integer that must
  be checked, or use C++ `rut::range_int<Begin, End>` with matching bounds.

## 8. Interaction with Existing Language Features

- **Structs & Tuples**: `Int<Lo...Hi>` and `Base<Lo...Hi>` are normal value
  types usable in struct fields, tuple elements, and function parameters/returns.
  Struct field construction validates any literal or expression against the
  field's exact `[Lo, Hi]` bounds, with `Base<...>` preserving pinned ABI
  layout.
- **Generics (`Eq`, `Ord`)**: every `Int<Lo...Hi>` and `Base<Lo...Hi>`
  implements `Eq` and `Ord`, enabling `min<T: Ord>`, `max<T: Ord>`, and
  `clamp<T: Ord>` to work over custom protocol ranges without losing range
  precision.
- **Variants**: once integer variant payloads generalize beyond `i32`,
  `Int<Lo...Hi>` and `Base<Lo...Hi>` payloads use their resolved physical
  storage width.
- **`match` Exhaustiveness**: matching on a bounded integer (e.g.
  `Int<0...3>`) can use `[min, max]` to verify exhaustive arm coverage without
  requiring a wildcard `_` when all values in `[min, max]` are covered.
- **Bounds-Check Elimination**: indexing a fixed-length array `[T; N]` with an
  index of static interval `[A, B] ⊆ [0, N - 1]` (such as `Int<0..<N>`)
  requires no runtime bounds check; similarly for `Bytes` subscripts when
  refined against `.count`.
- **Future Value Generics (Swift SE-0452)**: `Int<Lo...Hi>` requires only
  compile-time constant bounds and does not depend on value generics, yet it
  aligns naturally with a future `<let N: i64>` feature (e.g., `Int<0..<N>` in
  generic helpers).

## 9. Compiler Architecture and Phased Rollout Plan

### Unified Internal Representation

Replace the discrete nine-variant integer kind enum in
[include/rut/compiler/integer_type.h](../include/rut/compiler/integer_type.h)
(and its mirrors in AST, HIR, MIR, and RIR) with a single canonical value
representation:

```cpp
enum class IntStorage : u8 { I8, U8, I16, U16, I32, U32, I64, U64, I128 };

struct IntRange {
    WideIntegerBits min;
    WideIntegerBits max;
    IntStorage storage;  // auto-selected per §7.1 for Int<...>, or pinned Base for Base<...>

    // Derived properties:
    // - storage_bits() -> 8 | 16 | 32 | 64 | 128
    // - is_unsigned_storage() -> bool
    // - is_canonical_power_of_two() -> bool (true iff [min, max] matches storage's full domain
    //     across all 9 aliases i8..i64, u8..u64, int; used for &+, &-, &*)
    // - supports_bitwise() -> bool (true iff is_canonical_power_of_two() && storage_bits() <= 64,
    //     i.e., i8..i64 and u8..u64, excluding int and narrowed Base<Lo, Hi>)
    // - contains(const IntRange& other) -> bool
    // - overlaps(const IntRange& other) -> bool
};
```

Predefined constants (`kI8`, `kU8`, `kI16`, `kU16`, `kI32`, `kU32`, `kI64`,
`kU64`, `kInt`) become `constexpr IntRange` values rather than separate type
branches throughout type checking and lowering.

### Phased Delivery

1. **Phase 1 — Unified Type Representation, Aliases, and Checked Narrowing (Implemented)**
   - Introduce `IntRange` across AST/HIR/MIR/RIR while preserving 100% of
     existing `i8..i64`, `u8..u64`, and `int` behavior.
   - Parse `Int<Lo...Hi>` / `Int<Lo..<Hi>` / `Int<Lo, Hi>`, explicit-storage
     `Base<Lo...Hi>` / `Base<Lo..<Hi>` / `Base<Lo, Hi>` (`Base ∈ {i8..i64,
     u8..u64, int}`), and top-level `type Name = ...` aliases with compile-time
     constant bound evaluation, non-empty checks, and `Base` containment checks.
   - Generalize same-domain checked arithmetic (`.overflow` / `.value`) to
     check `[Lo, Hi]` for any `IntRange`, restrict `&+`/`&-`/`&*` to all nine
     canonical unconstrained fixed-width aliases (`i8..i64`, `u8..u64`, `int`),
     and restrict `bitwise.*` to canonical unconstrained fixed widths `<= 64`
     bits (`i8..i64`, `u8..u64`, excluding narrowed `Base<Lo, Hi>`).
   - Support `Target(expr)` infallible conversion (`[A, B] ⊆ [C, D]`),
     disjoint compile error, and checked narrowing (`Target?`).
   - Support `Int<Lo...Hi>` and `Base<Lo...Hi>` fields in `struct` and JSON
     decoding validation.
   - Full frontend, RIR verifier, JIT, and native codegen tests on both `epoll`
     and `io_uring`.

2. **Phase 2 — Exact Interval Type Inference, Propagation, and Flow-Sensitive Refinement (Implemented)**
   - Exact `i128` interval type inference for range-bounded arithmetic
     (`Int<N, M> * 4 -> Int<4N...4M>`, `Int<A, B> +/-/*/%/÷ Int<C, D>`,
     `-Int<A, B> -> Int<-B...-A>`) with minimal `comp_storage` arithmetic and
     canonical fixed-width backward compatibility (`i8..i64`, `u8..u64`, `int`).
   - Exact `i128` interval propagation across `+`, `-`, `*`, `/`, `%`, `min`,
     `max`, `IfElse` unions, `IntegerCast`, `WidenI64`, `LocalRef`, and `ValueOf`
     on `TryIntegerCast`.
   - Intra-procedural flow-sensitive refinement for `guard`, `if`, and `match`
     arms (`Lo...Hi`, `Lo..<Hi`, `K`, and `!=` endpoints, `&&`, `||`) across
     both routes and helper functions.
   - Fold `.overflow` to `false` when proven safe, eliminate division-by-zero
     checks when `0 ∉ [C, D]` (including 128-bit `int`), eliminate redundant
     lower/upper bound checks in `Target(expr)`, and select 64-bit execution
     width (`compute_in_i64`) for proven-safe intermediate `int` operations
     fitting in `i64`.

3. **Phase 3 — Codegen Optimizations and Ecosystem Integration (Planned)**
   - Emit LLVM `!range` metadata for narrow `Int<Lo...Hi>` and `Base<Lo...Hi>`
     loads and returns.
   - Eliminate array/`Bytes` bounds checks when index intervals prove in-bounds
     access.
   - Add `match` exhaustiveness checking for bounded ranges.
   - Add assembly/codegen regression tests verifying zero overhead against bare
     integers (mirroring `scripts/check_range_int_codegen.py`).

## 10. Non-Goals and Invariants

- **Not C++ templates**: `Int<Lo...Hi>` is a built-in parameterized integer
  family, not a general-purpose compile-time metaprogramming or template
  specialization engine.
- **Not dependent types**: bounds must be compile-time constants; runtime
  variable bounds (e.g., `Int<0...len>`) are out of scope.
- **No silent truncation or wraparound**: narrowing always requires either a
  static proof or explicit handling of `nil`/`.overflow`.
- **No new keywords or runtime heap allocations**: hot-path code remains
  allocation-free and non-throwing.
- **No breaking changes to existing integer code**: `i8..i64`, `u8..u64`, and
  `int` retain identical syntax, storage layout, and checked/wrapping operator
  semantics.
