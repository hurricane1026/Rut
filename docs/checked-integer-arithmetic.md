# Checked integer arithmetic in Rut

**Design proposal.** Today Rut evaluates same-width `i32` and `i64` arithmetic with wrapping overflow. A dynamic zero divisor yields zero. This proposal changes both behaviors. The [language card](language-card.md) describes the shipping language.

## Choosing an integer type

Use `int` for an ordinary quantity. Its default execution width is signed 64 bits and its value range is signed 128 bits, from −2¹²⁷ through 2¹²⁷ − 1. The compiler chooses the execution width for each operation at compile time. Every successful operation yields the exact integer result within that range. Integer division truncates toward zero.

Use a fixed-width type when the width belongs to the data model. The proposed field types are `i8`, `i16`, `i32`, `i64` and their unsigned counterparts. Each arithmetic step must fit the declared type. For example, consider this proposed declaration:

```swift
struct RetryBudget {
    retries: u8
    deadline: int
}
```

With `retries` equal to 255, `budget.retries + 1` fails at the addition. With `int(budget.retries) + 1`, the result is 256. Storing that value into a `u8` field would fail at the conversion. The destination type cannot widen an earlier operation, so extracting the addition into a local gives the same outcome.

An unconstrained integer literal has type `int`. A bare literal paired with a fixed-width operand takes that operand's type if representable, otherwise it produces a diagnostic. Construction and typed argument positions likewise check literal bounds. Arithmetic on two typed operands of different integer types requires an explicit conversion. Converting any proposed fixed width to `int` is lossless, including the full `u64` range. Narrowing must validate both bounds before storing or passing the value. The same rules apply at field, parameter and return boundaries.

## Choosing the execution width

1. For an `int` operation, use signed 64-bit arithmetic when range facts prove that the operands and result fit and that the operation is defined. Literal values, declared field ranges and dominating comparisons can supply those facts. At a control-flow join the proof must cover every incoming path.
2. Otherwise lower the operation to signed 128-bit arithmetic, extending each operand according to its signedness when needed. Check for overflow and underflow at this width too. Elide an individual check only with a proof of its safety. Width selection requires no runtime retry or heap allocation.
3. For a fixed-width operation, apply the bounds of its type at every step. A proof may eliminate the runtime check. An instruction using a wider register must still enforce the source type's bounds before its result can be consumed.

For example, adding two `u32` values explicitly converted to `int` fits in 64 bits. Adding one to an `int` known only to fit in `i64` requires a wider result, but the result provably fits in 128 bits. Multiplying two unrestricted `int` inputs requires checked 128-bit multiplication. Loss of range information can increase execution cost. It must preserve values, failure points and observable effects.

## Failure semantics

Addition, subtraction, multiplication and unary negation check the result against the operation's semantic range. Division and remainder check for a zero divisor before evaluation. For signed minimum divided by −1, check the quotient against that range. The corresponding remainder is exactly zero and must be produced without executing a trapping machine division. This applies at both fixed widths and the `int` limit.

Diagnose invalid constant arithmetic at its operator. On an evaluated dynamic failure, exit the current handler or callback through its failure path before any dependent effect. For example, a failed value expression for `Cache.set` prevents that write. Earlier completed writes stand. The runtime must keep the shard serving other invocations. Each callback kind needs a defined failure disposition before it can enable these operations.

Check intermediate results in source evaluation order. At the maximum `int` value, `(x + 1) - 1` fails at the addition even though algebraic cancellation would yield a representable value. Constant folding and optimized JIT code must agree on this rule. The bit-pattern operations in `bitwise.*` have their own width and shift rules.

## Storage, rollout and verification

Proposed layout for review: give a stored `int` a 16-byte payload so that every successful `int` expression can cross a same-type field or call boundary. Give fixed-width fields their declared byte width. Alignment and aggregate padding belong to the layout specification and must stay independent of range inference. Preserve the existing 8-byte value contract of `Cache<K, i64>`. Writing a wider value requires checked conversion.

Implementation should carry the semantic type through analysis and lowering, share checked operation rules with constant folding, and lower failure edges before emitting any potentially trapping instruction. Validate wide arithmetic support and helper linkage on each supported execution target. Keep LLVM integration in the JIT. Before rollout, audit policies relying on wrapping, dynamic zero divisors and the current default literal type. Update the language card when behavior ships.

| Acceptance case | Required outcome |
| --- | --- |
| `int` crosses either signed 64-bit bound by one | Exact 128-bit result |
| `int` crosses either signed 128-bit bound by one, or negates its minimum | Constant diagnostic or dynamic failure at that step |
| `u8` computes 255 + 1 or 0 − 1, or `i8` computes −128 / −1 | Failure in the fixed-width operation |
| `int` computes −2¹²⁷ % −1 | Zero |
| Either integer family divides or takes a remainder by dynamic zero | Invocation fails before division |
| A full-range `u64` is converted to `int` | Exact positive value for the upper half |
| An out-of-range value is used to initialize a field or update a cache slot | Failure before publication |
| A wide `int` crosses a field or function boundary | Full value survives with identical behavior across optimization levels |
