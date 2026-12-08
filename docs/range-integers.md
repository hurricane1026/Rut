# Range-Bounded Integers (`Int<Lo...Hi>`)

> **Status: Design Specification (Planned — not yet implemented).**
> This document specifies the target design for unified range-bounded integer
> types in Rutlang. Existing implemented integer semantics remain documented in
> [docs/language-card.md](language-card.md#source-integer-literals) and
> [DESIGN.md](../DESIGN.md).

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
   literals, unary `-`, `const` integer bindings, and constant `+`, `-`, `*`
   expressions whose intermediate and final results fit in signed 128-bit
   `int`).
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
fixed-width code, standalone legacy casts (`u8(x)`, `i32(x)`, etc.) retain
their documented contract until explicitly migrated or unified under the
checked constructor rules in Phase 1 (see [§9 Phased Rollout Plan](#9-compiler-architecture-and-phased-rollout-plan)).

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

Rutlang's existing checked arithmetic model (`.overflow` / `.value`) generalizes
directly from fixed hardware widths to **arbitrary protocol ranges**.

### 5.1 Same-Domain Checked Arithmetic (Protocol Overflow & Underflow)

When both operands have the same range type `T` with normalized interval
`[Lo, Hi]` (or one is `T` and the other is a valid literal in `T`), ordinary
operators `+`, `-`, `*`, `/`, `%` evaluate mathematically in exact signed
128-bit integer semantics and check the result against `T`'s bounds `[Lo, Hi]`:

- **Result in `[Lo, Hi]`** (and divisor `!= 0` for `/` and `%`):
  `.overflow == false`, `.value` has type `T`.
- **Result `> Hi` (overflow)**, **result `< Lo` (underflow)**, or **divisor
  `== 0`**:
  `.overflow == true`.

This unifies hardware overflow and protocol range violations under one rule:

- For `retries: u8` (`Int<0...255>`): `retries + 1` at `255` sets `.overflow =
  true`; `retries - 1` at `0` sets `.overflow = true` (identical to current
  Rutlang behavior).
- For `win: H2ConnWindow` (`Int<0...2147483647>`):
  - `win + delta` exceeding `2_147_483_647` sets `.overflow = true` (RFC 9113
    `FLOW_CONTROL_ERROR`).
  - `win - sent` dropping below `0` sets `.overflow = true` (underflow).
- For `streamWin: H2StreamWindow` (`Int<-2147483648...2147483647>`, i.e., `i32`):
  - Negative stream balances caused by reducing `SETTINGS_INITIAL_WINDOW_SIZE`
    remain valid, while `WINDOW_UPDATE` exceeding `2_147_483_647` (or a
    `SETTINGS` delta dropping below `-2_147_483_648`) sets `.overflow = true`.
- Division rounds toward zero, matching existing Rutlang semantics. For any
  `T` with normalized interval `[Lo, Hi]`, if `Lo / -1 > Hi` (e.g., `i32` minimum
  `-2147483648 / -1`),
  the result lies outside `[Lo, Hi]` and sets `.overflow = true` automatically
  without a separate special case; remainder `a % -1` is `0` (which itself is
  checked against `0 ∈ [Lo, Hi]`).

### 5.2 Exact Interval Propagation & Static Proof Elimination

For every expression `e` with static input intervals `x ∈ [A, B]` and
`y ∈ [C, D]`, the compiler computes the conservative mathematical output
interval `[R_lo, R_hi]` in exact `i128` (saturating to "unbounded / may
overflow `int`" if intermediate bounds exceed `int`):

| Operation | Exact Output Interval `[R_lo, R_hi]` |
| --- | --- |
| `x + y` | `[A + C, B + D]` |
| `x - y` | `[A - D, B - C]` |
| `-x` | `[-B, -A]` |
| `x * y` | `[min(AC, AD, BC, BD), max(AC, AD, BC, BD)]` |
| `x / y` (`0 ∉ [C, D]`) | `[min(A/C, A/D, B/C, B/D), max(A/C, A/D, B/C, B/D)]` (truncating toward zero) |
| `x % y` (`0 ∉ [C, D]`) | Bounded by `max(\|C\|, \|D\|) - 1`, preserving dividend sign (non-negative if `A >= 0`, non-positive if `B <= 0`) |

Static proof consequences:

1. **Zero-cost `.overflow` folding**: if `[R_lo, R_hi] ⊆ [Lo, Hi]` (and
   `0 ∉ [C, D]` for `/` and `%`), `.overflow` is statically proven `false`.
   No runtime overflow check is emitted, and `.value` is directly available.
2. **Division-by-zero elimination**: if `0 ∉ [C, D]` (for example, dividing by
   `H2WindowDelta` or `Int<1...1000>`), the runtime zero-divisor guard is
   omitted.
3. **Minimal execution width**: intermediate `int` operations whose operand and
   result intervals fit in `i64` execute using 64-bit instructions instead of
   128-bit instructions (preserving and extending existing `int` optimization).

### 5.3 Cross-Range Expressions: Explicit Widening + Checked Narrowing

Mixing two distinct range types directly in `+`, `-`, `*`, `/`, `%` (for
example, `H2ConnWindow + H2WindowDelta`, `u8 + u16`, or `u32<1, 10> + u8<1, 10>`)
is a compile-time error, consistent with Rutlang's existing no-implicit-mixed-width
rule.

Callers have two explicit, unambiguous patterns:

1. **Widen to a common domain, then check at the boundary**:

```swift
// Compute in exact wide `int` (or a super-range), then narrow once to the protocol type
guard let next = H2ConnWindow(int(win) + int(delta)) else {
    return 400   // exceeded 2_147_483_647
}
```

Here `int(win) + int(delta)` has static interval `[1, 4_294_967_294] ⊆ i64`:
the addition executes as a single unchecked 64-bit `add` (proven not to
overflow `int`), and `H2ConnWindow(...)` emits **only a single upper-bound
comparison** (`<= 2_147_483_647`) because the lower bound `1 >= 0` is already
proven statically!

2. **Widen the smaller operand to the target domain and check `.overflow`**:

```swift
let next = win + H2ConnWindow(delta)   // H2ConnWindow(delta) is infallible ([1, 2^31-1] ⊆ [0, 2^31-1])
if next.overflow {
    return 400
}
let updated: H2ConnWindow = next.value
```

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
    // H2ConnWindow(delta) is statically infallible; addition checks <= 2^31 - 1
    let sum = current + H2ConnWindow(delta)
    if sum.overflow { return nil }
    return sum.value
}

// Consuming connection window on DATA send (§6.9.1): catches underflow below 0
func consumeConnWindow(_ current: H2ConnWindow, frameLen: H2ConnWindow) -> H2ConnWindow? {
    let rem = current - frameLen
    if rem.overflow { return nil }
    return rem.value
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
    let next = last + 2   // literal 2 adopts H2StreamId; checks <= 2_147_483_647
    if next.overflow { return nil }
    return next.value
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
[§5.2](#52-exact-interval-propagation--static-proof-elimination), because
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

1. **Phase 1 — Unified Type Representation, Aliases, and Checked Narrowing**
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

2. **Phase 2 — Interval Propagation and Flow-Sensitive Refinement**
   - Implement exact `i128` interval arithmetic across `+`, `-`, `*`, `/`, `%`,
     and unary `-`.
   - Implement intra-procedural flow-sensitive refinement for `guard`, `if`,
     and `match` range arms.
   - Fold `.overflow` to constant `false` and eliminate redundant bound checks
     in `Target(expr)` whenever static intervals prove safety.
   - Select 64-bit execution width for intermediate `int` operations proven to
     fit in `i64`.

3. **Phase 3 — Codegen Optimizations and Ecosystem Integration**
   - Emit LLVM `!range` metadata for narrow `Int<Lo...Hi>` and `Base<Lo...Hi>`
     loads and returns.
   - Eliminate division-by-zero guards when `0 ∉ [C, D]` and array/`Bytes`
     bounds checks when index intervals prove in-bounds access.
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
