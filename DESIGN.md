# Rutlang: Design Document

> A strongly-typed DSL and high-performance L7 ingress runtime. API gateway, WAF, reverse proxy, mesh sidecar, CDN edge — one language, multiple compilation targets.

## Status and Scope

This document currently serves three roles at once:

- **Normative language/runtime spec** — the intended Rutlang contract
- **Implementation design** — how the compiler, JIT, runtime, and reload path should work
- **Roadmap** — features that are planned but not fully implemented yet

That mix is useful for design exploration, but it is easy to misread aspirational
features as already-shipping behavior. Unless a section explicitly says otherwise,
read the language and runtime chapters below as the **target contract**, not a
statement that the current repository already implements every feature.

### Reading Guide

- **Normative / contract-heavy sections**: language syntax, type system, route semantics, state semantics, compile-time checks
- **Implementation design sections**: runtime architecture, memory layout, I/O backend design, hot reload internals
- **Roadmap-heavy sections**: advanced TLS phases, sidecar integration, some cross-node/distributed features, observability expansion

When the implementation and the design diverge, the repository source of truth is:

1. tests covering current behavior
2. runtime / compiler code paths that are actually reachable
3. this document's intended target behavior

### Implementation Status Matrix

This is intentionally coarse-grained. It exists to separate "designed" from
"implemented enough to rely on today".

| Area | Status | Notes |
|------|--------|-------|
| Runtime event loop, sharding, socket handling | **Implemented** | Core epoll/io_uring runtime exists in-tree |
| HTTP parsing and proxying runtime | **Implemented** | Production-oriented runtime paths and tests exist |
| RIR data model + builder + printer | **Implemented** | RIR is real and exercised by tests |
| LLVM ORC JIT integration | **Implemented** | Userspace handler JIT engine and codegen paths exist |
| `firewall {}` → eBPF / XDP compilation target | **Designed** | Packet-level kernel path is a first-class compilation target in this design |
| RIR → eBPF body-transfer plans / bytecode export | **Experimental, implemented** | Opt-in `RUT_ENABLE_EBPF`; diagnostic/export only, no live socket offload; see [docs/ebpf.md](docs/ebpf.md) |
| Offline manifest → RIR → JIT simulate flow | **Implemented** | Current compile-like path is intentionally narrow |
| Full Rutlang lexer / parser / type checker | **Partial / in progress** | Token surface is declared, but the front-end is not yet complete |
| Route conflict analysis and full diagnostics | **Designed** | Mentioned throughout this doc, not fully enforced end-to-end today |
| Full surface language in examples below | **Designed** | Many examples are target syntax, not necessarily accepted by current code |
| Cross-shard language primitives | **Partial** | `notify` supports Cache writes. `consistent: true` is designed. |
| External state backends (`backend: .redis`) | **Designed** | Not a current repository guarantee |
| Zero-downtime hot reload of full `.rut` programs | **Partially designed / partial runtime pieces** | Runtime has design direction; full language-level flow is not complete yet |

### Document Restructure Plan

Longer term, this document should be split into:

- `LANG_SPEC.md` — grammar, typing, routing, state semantics, diagnostics
- `RUNTIME.md` — shard model, I/O backends, memory, reload, networking internals
- `ROADMAP.md` — future phases, optional features, deployment/sidecar expansion

This file currently remains the umbrella design doc until that split happens.

## 1. Project Overview

### 1.1 Goals

- Replace nginx configuration files and OpenResty Lua with a single strongly-typed language
- Catch most errors at compile time (type errors, route conflicts, invalid values)
- Keep the language low-ambiguity: the same gateway problem should usually have
  one obvious solution, and at most one or two accepted idioms
- Make programs mechanically inspectable: control flow, IO waits, routing, and
  failure behavior should be reducible to a small state machine
- Make correctness testable by replay and simulation: captured traffic should
  exercise the same route semantics as production execution
- Be safe for LLM-assisted generation: prefer constrained constructs,
  deterministic diagnostics, and verifier-friendly semantics over expressive
  freedom that creates plausible but wrong code
- High performance: C100K+ capable, minimal latency overhead
- Hot reload without downtime
- Minimal dependencies, maximal control

### 1.2 Non-Goals

- General-purpose programming language
- General L4 load balancing (the fixed-endpoint TCP and UDP proxies below are limited exceptions)
- DPDK / kernel bypass networking (not worth the trade-off in cloud environments)
- Compatibility with nginx configuration format
- Multiple equivalent language surfaces for the same operation
- Accepting ambiguous code and relying on style guides, runtime behavior, or LLM
  prompts to resolve intent
- Requiring external general-purpose formal tools to validate normal user code

---

## 2. Architecture Overview

```
                          ┌─────────────────────────────┐
    .rut source ───▶   │  Compiler (embedded in proc) │
                          │  parse → type check → IR     │
                          └───────┬───────────┬─────────┘
                                  │           │
                                  │           └──────────────▶ eBPF bytecode
                                  │                            (`firewall {}` → XDP / kernel hook)
                                  ▼
                         ┌──────────────────────┐
                         │  JIT (LLVM ORC JIT)   │
                         └──────────┬───────────┘
                                    │ native function pointers
                                    ▼
  ┌────────────────────────────────────────────────────────┐
  │                    Rutlang Runtime                    │
  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐  │
  │  │  Shard 0  │ │  Shard 1  │ │  Shard 2  │ │  Shard N  │  │
  │  │ io_uring  │ │ io_uring  │ │ io_uring  │ │ io_uring  │  │
  │  │ Router    │ │ Router    │ │ Router    │ │ Router    │  │
  │  │ Handlers  │ │ Handlers  │ │ Handlers  │ │ Handlers  │  │
  │  │ ConnPool  │ │ ConnPool  │ │ ConnPool  │ │ ConnPool  │  │
  │  │ Memory    │ │ Memory    │ │ Memory    │ │ Memory    │  │
  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘  │
  │              share-nothing, per-core                    │
  └────────────────────────────────────────────────────────┘
```

### 2.1 Key Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Runtime | Custom C++ (not Seastar) | Seastar too complex for this use case; only ~30% of Seastar code is relevant; custom runtime is ~5000 lines fully controlled |
| Networking | io_uring (preferred) + epoll (fallback) | io_uring is optimal for Linux 6.0+; epoll fallback for older kernels (3.9+); both use kernel TCP stack |
| Thread model | per-core shard, share-nothing | Proven by Seastar/Envoy/nginx; eliminates locks and race conditions |
| Userspace codegen | LLVM ORC JIT | Same C++ toolchain, zero FFI overhead, lazy compilation support for L7 handlers |
| Packet-path codegen | eBPF / XDP | Compile `firewall {}` blocks to kernel-level packet filters for earliest-drop semantics |
| HTTP parser | Custom (~500 lines) | llhttp is callback-based (bad fit), picohttpparser lacks strict mode; custom parser integrates directly with our Slice buffer + Arena, supports SIMD, full control over strictness (anti-smuggling) |
| C++ stdlib | First-party code and the pinned capture backend use `-nostdlib++` / C-driver linking | Explicit backend boundary |
| Compiler flags | `-fno-exceptions -fno-rtti` | No overhead from unused C++ features |

---

## 3. The Rutlang Language

This chapter defines the **intended Rutlang surface language and semantics**.
Some subsections describe features that are only partially implemented or not yet
wired through the current front-end. When in doubt, treat examples here as the
target language contract and verify current support against the implementation
status matrix above.

### 3.1 Design Principles

- **Low ambiguity first**: every feature should have a narrow role, predictable
  grammar, and a small number of accepted idioms. If two constructs solve the
  same common problem equally well, one should usually be removed or made
  clearly secondary.
- **LLM-safe by construction**: Rut should reduce the blast radius of generated
  code by constraining the language, making invalid intent easy to diagnose, and
  avoiding clever surface forms that look plausible but mean different things.
- **Swift-inspired syntax where it reduces ambiguity**: guard statements, named
  parameters, and string interpolation are useful when their semantics remain
  mechanically simple. Symbol-heavy convenience forms stay non-core until they
  prove clearer than named forms.
- **HTTP concepts are native objects**: methods, status codes, headers, URLs, CIDR, media types are first-class language constructs, not strings
- **All functions inline at compile time**: no runtime function calls, each route compiles to a single flat state machine
- **Async suspension is explicit**: no async/await/future/promise, but every
  operation that can suspend a handler must be visible as `wait`, `forward`, or
  another explicit async boundary. The compiler lowers these points into state
  machines; ordinary helper functions should not hide new yield points.
- **Strong typing with domain types**: Duration, ByteSize, StatusCode, IP, CIDR, MediaType with compile-time validation
- **Middleware = ordinary functions**: `respond <status>` short-circuits the request; falling through (or plain `return`) passes through. `return` keeps a single meaning everywhere — produce the function's value
- **Bounded execution**: no `while`, no recursion, `for` only iterates finite collections — every handler has a compile-time execution bound, cannot stall a shard
- **Replay and simulation are first-class**: route semantics should be
  deterministic enough that captured traffic can be replayed through the same
  decision logic used in production, with differences treated as bugs or
  explicitly modeled environment effects.
- **Verifier-friendly semantics**: user code should lower to a compact control
  graph with explicit terminal responses, waits, forwards, and failure paths.
  Features that cannot be represented in that graph should be rejected, bounded,
  or isolated behind explicit escape hatches.
- **Three-layer model**: `listen` (downstream/client) → .rut file (gateway logic) → `upstream` (backend). No `gateway` or `downstream` keyword — the .rut file IS the gateway, `listen` IS the downstream config
- **Minimal keyword set**: `func`, `let`, `var`, `const`, `guard`, `struct`, `variant`, `protocol`, `impl`, `type`, `route`, `match`, `if`, `else`, `for`, `in`, `break`, `continue`, `return`, `respond`, `defer`, `upstream`, `listen`, `tls`, `defaults`, `forward`, `websocket`, `fire`, `submit`, `wait`, `timer`, `init`, `shutdown`, `firewall`, `throttle`, `per`, `notify`, `import`, `using`, `as`, `package`, `nil`, `true`, `false`
- **Swift-exact or absent**: Swift-derived features follow Swift's semantics.
  Rut's ordinary integer operators are a deliberate exception. They produce a
  result with an explicit overflow status that the caller can handle.

### 3.2 File Extension

`.rut`

### 3.2.1 Lexical Conventions

```swift
// Comments — line comments only, no block comments
// This is a comment

// Strings — double-quoted, with escape sequences
"hello world"
"line one\nline two"           // \n \t \r \\ \" supported
"\(req.path)/\(req.method)"    // string interpolation with \()

// Regex literals — re prefix
re"^/api/v\d+/"

// Anonymous object literal — ONLY as a call argument (typically json()).
// Never a statement, never a response/header map, never a bare expression.
json({ users: [], total: 0 })

// Number literals
42                              // i32
3.14                            // ⏳ floating-point literals
0b101010  0o52  0x2A            // binary / octal / hexadecimal integers
1_000_000  0xFF_FF              // integer digit separators

// Duration / ByteSize literals (domain types)
500ms    1s    5m    1h    1d   // Duration
64b    1kb    16kb    1mb    1gb // ByteSize

// Statements separated by newlines — no semicolons
let x = 42
let y = "hello"

// Long expressions: wrap in parentheses for continuation
let result = (
    someVeryLongFunction(req, arg1: value1, arg2: value2)
)

// Boolean
true   false   nil

// Operators
&&   ||   !                     // boolean (identical to Swift)
|                               // pipeline (shell intuition) — RHS must be a
                                // call with a _ placeholder
+   -   *   /   %              // arithmetic
==  !=  <  >  <=  >=           // comparison
=                               // assignment
@                               // decorator prefix
=>                              // single-expression body / branch result
->                              // function return type

// Bitwise — the built-in `bitwise` namespace, not symbols (same style as
// log.info / trace.span). Bit twiddling is rare in gateway code; naming it
// frees | to mean pipeline only and removes an entire class of operator
// ambiguity.
bitwise.and(a, b)    bitwise.or(a, b)    bitwise.xor(a, b)    bitwise.flip(a)
bitwise.shiftLeft(a, n)    bitwise.shiftRight(a, n)
```

Source integers follow Swift's radix-prefix and digit-separator lexical grammar:
`0b`, `0o`, `0x` require a first radix digit; subsequent digits may include
repeated or trailing underscores. The one exception is the bare `0b` spelling:
when no binary digit and no identifier continuation follows it, `0b` is the
zero-byte ByteSize literal (`0b` == zero bytes), while a binary integer literal
still needs its first digit (`0b1`). ByteSize literals spell a decimal amount
immediately followed by `b`/`kb`/`mb`/`gb`; radix amounts are not ByteSize
literals, and configuration fields keep their whitespace-separated
`<radix integer> <unit>` spelling. Hex digits accept either case; prefixes are
lowercase. Decimal leading zeros remain decimal. All spellings use Rut's
signed 128-bit literal range, including its fused negative minimum; overflow is rejected before accumulation can wrap. Positive hex
values do not reinterpret unsigned bit patterns. Integer configuration fields
share this decoder with their existing bounds; numeric listener endpoints stay
strictly decimal. Duration literals still require plain decimal digits plus
`ms/s/m/h`; radix ByteSize amounts require whitespace before their unit.
Runtime decimal text parsing is unchanged. See
[source integer literals](docs/language-card.md#source-integer-literals).

An ordinary `int` has the signed 128-bit value range. The compiler evaluates
an operation at 64 bits when it can prove its operands and result fit. For
example, adding two `i32` fields explicitly converted to `int` needs only a
64-bit addition. Other operations use checked signed 128-bit arithmetic.
Stored `int` fields carry the full 16 bytes regardless of execution width.

Explicit `i8/i16/i32/i64` and `u8/u16/u32/u64` fields store one, two, four or
eight bytes. Every arithmetic step checks the operand type's bounds. A bare
literal can adopt its typed operand's width. Other mixed-type arithmetic needs
an explicit conversion. With `retries: u8` equal to 255, `retries + 1` fails
at the addition and `int(retries) + 1` gives 256. Field construction checks the
completed value against its destination before publication.

Ordinary integer addition, subtraction, multiplication, division and remainder
produce a result with `.overflow` and `.value`. The same flag covers overflow,
underflow and a zero divisor. Rut exposes `.value` on a successful branch of the
same result or when static range analysis proves the flag is always false.
The compiler emits no runtime overflow check for an operation it proves safe.
Checked chains evaluate each operand once and propagate earlier failure.
The caller chooses how to handle a set flag. Division rounds toward zero. At each signed
type's minimum, division by −1 fails and remainder by −1 yields zero. The same
rules apply at both ends of the signed 128-bit range. Expressions such as
`(x + 1) - 1` check the inner addition even when the final value would fit.

Standalone narrowing casts (`u8(x)`, `i32(x)`, etc.) retain their existing
trapping conversion contract (omitting runtime bounds checks when static range
analysis proves the value fits); they do not implicitly become arithmetic
operators or provide an overflow proof for a later operator. A checked carrier
may be projected into an ordinary tuple only after the successful result has
been proven, and branch merges do not erase carrier provenance.

When modular rollover is intentional, Swift-exact `&+`, `&-` and `&*` return
the operand width's wrapped scalar value and do not produce an overflow status.
Wrapping operators apply only to canonical unconstrained power-of-two types
(`i8..i64`, `u8..u64`, `int`), and `bitwise.*` remains restricted to
unconstrained fixed widths up to 64 bits (`i8..i64`, `u8..u64`).

Unified range-bounded integer types (`Int<Lo...Hi>`, `Int<Lo..<Hi>`,
`Int<Lo, Hi>`, explicit-storage `Base<Lo...Hi>`/`Base<Lo..<Hi>`/`Base<Lo, Hi>`
for `Base ∈ {i8..i64, u8..u64, int}`, and transparent `type` aliases) are
implemented across Phases 1 and 2, with `i8..i64`, `u8..u64`, and `int` serving
as canonical aliases of `Int<Min...Max>`:

- **Explicit cross-range conversion `Target(expr)`**: subset conversions
  (`[A, B] ⊆ [C, D]`) are infallible `Target` values with zero runtime checks;
  disjoint source/target intervals are compile errors; partial overlaps produce
  `Target?` (checked narrowing, omitting lower/upper comparisons already proven
  by static intervals).
- **Exact interval inference and checked-arithmetic unwrapping**: when at least
  one operand of `+`, `-`, `*`, `/`, `%`, or unary `-` has a custom range-bounded
  type, the compiler infers exact signed `i128` output bounds `Int<R_lo...R_hi>`
  (falling back to checked `int` if intermediate bounds exceed `i128` or divisor
  is always zero). When flow-sensitive analysis proves no overflow and
  `0 ∉ divisor`, `.overflow` folds to `false`, the result unwraps directly as
  `Int<R_lo...R_hi>` (or via `.value`), runtime overflow/div-zero checks are
  elided, and safe `int` subexpressions fitting in `i64` execute in 64 bits.
- **Control-flow interval refinement**: `guard`, `if`, and constant-bounded
  `match` range arms (`Lo...Hi`, `Lo..<Hi`, `K`, endpoint `!=`, `&&`, `||`)
  narrow immutable local intervals intra-procedurally across routes and helper
  functions. `struct` field construction and JSON decoding validate range-bounded
  fields against `[Lo, Hi]`.
- **Phase 3 (⏳ planned)**: LLVM `!range` metadata on narrow loads/returns,
  array/`Bytes` bounds-check elimination, and wildcard-free `match` exhaustiveness
  for bounded integer ranges.

See [docs/range-integers.md](docs/range-integers.md) for the full specification.

The C++ implementation's arithmetic gate separately proves unary negation
and native binary addition/subtraction in their actual promoted computation
types. It propagates dominating branch and
return guards through immutable local integers and read-only integer fields
of local by-value aggregates with constant field initializers, including
ordered bounds and exclusion of signed MIN. It unions all visible assignment
values for eligible mutable locals; only immutable values receive contextual
narrowing. Constant-return function bodies can supply finite bounds; virtual dispatch and unknown returns cannot.
Each intermediate native operation must fit its type before its interval is
used. Escapes, reference bindings, captures, field mutation, volatile storage,
unsafe jumps, assembly, and exhausted analysis budgets keep diagnostics.
This is a conservative source proof, with no function-name exemptions.
Const native local values retain their nondependent initializer interval only
when it fits the declared storage and computation types. Parameter default
arguments, references, volatile storage and mutable snapshots supply no such
proof. Native left-shift summaries require nonnegative operands, an in-width
count and a result representable in the actual computation type before reuse.
Division/remainder can use dominating zero guards and a separate exclusion of
the exact signed MIN/-1 pair. Both scalar operands must remain unmodified and
unescaped; direct continue guards apply only to subsequent statements in their
loop body. A guard in a completed nested loop supplies no outer proof.
WideIntegerBits reconstructs every 128-bit pattern with a typed 63-bit high
magnitude, an unsigned low word widened to i128 and an optional MIN128 offset.
integer_fits admits non-128 widths in [1,65) before shifting; 128-bit input
retains its full domain. Interval division also excludes MIN128/-1 adjacent
to each native division, independently of its interval-level early guard.
AST failure/strict-local/redirect body pools admit their native counts and
body lengths before typed remaining-capacity subtraction and indexed copying.
Retain the non-null owned empty-body view and unchanged partial writes on failure.
RIR password/profile counters include the rejecting second/seventeenth event;
network operand counts retain [1,4) through timeout predecessor lookup.
Verified configuration copies retain typed table indices and one-based IDs,
positive transform IDs and bounded pre-bound backend indices. Existing module
preflight limits, destination layouts and publication/error ordering remain.
Runtime local cardinalities retain range_int witnesses without changing public
records: HTTP duplicate-header checks include the rejecting second event,
webhook signatures include the seventeenth, custom headers stop at sixteen,
and HTTP batch reservations publish each admitted arm into the existing two-slot
record in the original order. JWT scope cursors include the terminal delimiter
and post-delimiter position within their validated byte budgets; positive i64
issued/expiry/current times retain typed differences without narrowing dates.
SPSC cursors admit [0,Capacity+1) before typed successor/wrap; draining holds at
most Capacity messages while retaining negative/zero limit behavior and cursor
publication ordering. Host/unique-header counts retain the full u32 domain;
TLS issuer matches retain [0,INT_MAX] from the OpenSSL object-count bound.
Password active counts and eBPF candidates use their existing physical limits.
JIT-only type-cache counts retain their 256-entry bound, call-frame field
indices include the 1030-field terminal state after the eight reserved fields,
and emitted-block counts retain the full u32 domain. Scalar conversion occurs
at the existing LLVM/native frame-field ABI. Symbol-format cursors retain the
existing 254-byte clamp; constant yield labels and callback suffix lengths use
compile-time literal sizes. WebSocket forest validation records parent presence
rather than incrementing a discarded rejection count; validated disjoint trees
bound generated regex sequence IDs by kMaxConditions. Sequential root ranges
include the existing rejecting event. Generated field order, symbol bytes,
frame layouts and malformed-forest rejection remain unchanged.
Parser literal radices carry [2,17), byte-unit multipliers retain their finite
[0,2^30] domain across the helper boundary, and each division admits a positive
multiplier. ByteSize/throttle intermediates retain the product of the full u32
amount and 1 GiB: totals can exceed 4 GiB before window division. Decimal tuple
slots, status bitmap indices/bits, four-octet IPv4 assembly and duration suffix
cursors carry bounded intermediate values through publication. Full 128-bit
negative-literal encoding and language wrapping folds deliberately use modulo
2^128; extend the existing unsigned-only wrapping builtins to unsigned i128,
without changing exact/checked arithmetic or permitting signed wrapping inputs.
The modulo helpers compile to the same native add/sub/mul bodies; bounded
counters continue to use range_int rather than modulo arithmetic.
MappedArray construction/destruction snapshots keep their full u32 count domain
through typed forward/reverse cursors, preserving contiguous initialized-prefix
and reverse-destruction order. Trie child admission retains packed u8/u16 metadata
and publishes the next count before its scalar child store. SlicePool study
maintenance includes the eighth terminal step; local rate-limit result counts
use the existing four-rule capacity without changing native result arrays.
Password CLI signal rollback carries its four-install bound through partial
failure and reverse restoration. The mandatory timer-list proof keeps all 120
original transitions and checks that exact total. Native helper lookup generates
length bytes from the same symbol macro list, retaining the exported table ABI;
129 marks names too long for the existing 128-byte query cap, so no new identifier
limit or runtime string-count loop is needed.
Analyzer constant-folding bit widths and shift distances retain bounded ranges
through normalization. Dynamic unsigned wrapping shifts require the entire
count interval inside the operand width at compile time; full i128 bit patterns
remain modulo 2^128, while ordinary signed arithmetic keeps checked semantics.
Canonical narrow types admit widths [1,65), and full-width branches retain 128.
Division/remainder guards can independently exclude either member of the signed
MIN/-1 exceptional pair, in addition to excluding zero. Facts require stable
operands and dominating structured control flow: braced switch arms preserve
local guards; a later case label must not inherit guards it can bypass.
HTTP-cache control/token cursors retain the full nonnegative i64 string domain,
including terminal positions. Host counts use the parser's physical header
limit; buffered response lengths admit both operands before typed addition and
final total admission. EC JWKS scanning uses a sixteen-entry count and a separate
[0,16) array slot for compile-time .at() checks. Its base64 accumulator and cache
hash mixing retain explicit unsigned modulo semantics. Cache registry seqlock
publication keeps its native u32 wrap, memory orders and odd-before-descriptor /
even-after-descriptor ordering, including rollover through zero; narrowing or
saturating generations would change the existing protocol.
RIR lowering keeps native table counts at storage boundaries while carrying
transform/policy slots, six call-operand counts and full-u32 function/block/local
cursors in bounded values. PHI patch tables reuse the instruction index already
published by emit_phi in Value::def_inst, rather than reconstructing it from a
mutable count. Header-pool failure classification widens before subtraction so
an over-capacity internal count cannot wrap into apparent headroom. eBPF route
and candidate counts include the 128-entry terminal state; its instruction look-
ahead remains typed before adding one. JIT regex rollback admits a positive full-
u32 count before deriving its last slot; LLVM context publication uses the
existing 64-slot array bound. ART edge chunk widths stay [1,9), byte iterators
[0,8), packing shifts [0,57), and path intermediates retain full-u32 domains until
LLVM ABI conversion. Native records, cleanup and publication order stay intact.
Fixed iteration budgets can use checked_index_range::constant<Count>(), whose
constraints reject negative and over-capacity counts at compile time. Mandatory
I/O wire/generation proofs retain exact body-bit ranges without runtime loops.
Timer staging admits every native signed sequence except INT64_MAX before typed
successor calculation; preserve coalescing/full/exhaustion order and native fields.
JWKS retry doubling carries an admitted u32-half range through multiplication.
Wide formatting exposes its negative-value guard directly to range inference.
The gate may prove a positive, adjacent native-member decrement only when guard
and update name the same stable object and field, with no intervening operation.
Preserve implicit base-cast paths, reject volatile/call bases and comparison casts
that lose signed negatives. Enum-to-integer summaries retain the complete
underlying storage range only through representable conversions.
LLVM regex extraction requires ConstantDataSequential string data before calling
LLVMGetAsString: an i8 array can instead be ConstantAggregateZero. Reject invalid
representations and roll back earlier prepared regex slots. A bounded trim count
includes UINT32_MAX+1 before optional trailing-NUL removal; oversized inputs are
rejected without losing any native-u32-representable result.
A loop-scoped step proof may accept direct outgoing cleanup gotos while still
rejecting every label inside the loop, indirect/asm jumps and counter aliases or
other writes. No direct jump can then enter its body/progress without the guard;
function/branch-scoped proofs retain the stricter control-flow rule. C relational
and logical expressions carry their semantic [0,1] range despite int storage.
Unsigned remainder by a fixed nonzero constant carries [0,divisor); nonnegative
OR summaries cover every available bit, rather than assuming max(a)|max(b)
bounds all results. Inner arithmetic keeps its own proof obligation.
Owned EC glue normalizes BN_is_bit_set's truth values before combining the two
selection bits; fixed 32-byte coordinate copies use a counter type whose full
range keeps offset arithmetic representable. Native crypto signatures, public
key byte layout and big-integer algorithms remain unchanged.
Binary subtraction also preserves direct operand ordering, so an immutable
unsigned `a >= b` can prove `a - b` does not underflow. Constant headroom
checks such as `a <= MAX - b` bound `a + b`; the guard's own arithmetic must
first be representable at the comparison. A comparison of an already
wrapped sum does not provide this proof. Each nested operation is still
checked independently, and destination narrowing retains its separate gate.
Function/control-flow and variable-use facts are cached. Binary inference
has an additional traversal budget of 8,192 AST statement/expression nodes
per function; exceeding it retains diagnostics rather than accepting an
unproved expression.
Integer loop variables carry their body bounds in `range_int`, and offsets
remain interval arithmetic until indexing or a boundary conversion. For a
fixed nonempty loop over `[0,N)`, the next value is computed as
`i + range_constant<1>()` in `[1,N+1)`; `try_set` admits it back into the body
range or rejects the upper-bound value and ends the loop without changing the
counter. This allows `.at()` to verify the complete array index statically,
including constant offsets, without teaching the gate a loop invariant.
Empty/dynamic loops need an appropriate entry check; loops that publish a
terminal counter state must include that state and narrow before indexing.
Intermediate implementation values keep their `range_int` bounds through
arithmetic; scalar extraction is reserved for checked APIs and final boundary
values. For example, bounded response release adds typed remainders, takes a
typed bounded remainder again, then subtracts and clamps while retaining the
interval. Accumulated counts use a proven iteration/capacity bound and checked
admission before advancing. Path normalization validates the input before its
bounded counting pass, so count overflow fails before output writes; the write
count is admitted against the computed physical length before each byte store.
A body index and its endpoint can have distinct intervals to represent the
last valid index and the one-past endpoint without native integer overflow.
Resource pools retain their compact native count fields at storage boundaries.
Carry the free-stack position and next count in `range_int` while borrowing or
returning a slot: decrement only a positive count, and admit an increment
against the actual capacity before writing the stack. Slice cache counts and
bulk loan counts obey the same rule; ordinary growth admits each published
free count against the newly committed extent. Cached-prefix boundaries stay
typed until indexing. Preserve LIFO/cache ordering, duplicate-return checks,
zeroing and lazy mapping behavior. An invalid internal count traps rather than
wrapping; ordinary exhaustion and rejected returns keep their existing result.
Fixed ART node pools and child tables keep packed native lengths for the
runtime/JIT layout contract. Admit the current count to `[0,capacity)` before
indexing, derive the next endpoint with typed `+1`, and convert only when
publishing the length or packed reference. Epoll admits a positive harvested
batch against its 16 physical entries; body indices exclude the endpoint while
its published cursor may reach it. Yield-heap helpers admit counts against the
validated connection-capacity ceiling plus 256, retain compaction counters and
parent/child arithmetic as ranges, and check dynamic mapped capacity at the
owner boundary. Shared native size-pointer APIs convert at entry/exit; preserve
heap order and removal of every matching owner without widening stored fields.
Connection free and deferred-slot stacks share bounded count admission against
the initialized connection capacity. Their push/pop helpers keep positions,
predecessors and next endpoints in `range_int`, validate each slot against that
same capacity, and convert only at compact storage boundaries. Deferred scans
retain typed original endpoints and kept counts; tail-swap removal pops through
the same checked boundary. Only the existing lifetime predicates authorize a
return: outstanding kernel/timer/relay owners and quarantined slots retain their
prior treatment. Numerical bounds do not replace single-return ownership.
Active-count differences use admitted capacity/free witnesses rather than
modular subtraction. Backends keep their existing stored field/array layouts.
FixedVec and NodePool callers use `back()` or `last_index()` after a
successful append or an explicit nonempty check. Both admit a positive count
before subtracting one. An empty tail access is an internal invariant violation.
Reverse scans start with the element count and use `try_decrement()` to select
the preceding index. A failed step leaves the lower bound unchanged.
Forward counts use `try_increment()` when the exclusive upper bound fits in
signed storage. A failed step preserves the last admitted value. The analyzer
checks the successor before publishing a compact count and rejects capacity
errors. For timeout classification, three or more terms share one rejection
case. Source budgets retain the full unsigned 64-bit domain and check addition
before committing the total. Constant folding retains 128-bit operands and
validates the integer width before calculating a sign bit.
io_uring response accounting validates nonnegative intervals before computing
distances. Terminal-custody beginnings use checked full-i64 addition and publish
only representable results; combined-send staging lengths are admitted before
timer, send or origin ownership changes. Deferred-receive scans retain a positive
word divisor and bounded budget; body-pump word/lane indices prove connection IDs
and use an equivalent bit-mask expression without a shift by 64. Idle-trim owner,
range and chunk cursors retain their physical table limits, and examined/queued
budgets are checked before compact publication. Existing scheduling, fallback,
retirement and quarantine rules remain unchanged.
ResponseBodyChain retains its logical size in `[0,kMaxBody]` throughout append,
commit, consume and release. The range storage keeps the previous i64 size and
alignment, with compile-time checks. Typed front and combined-length accessors
carry physical u32 node extents and the retained-body bound into connection
arithmetic, while scalar accessors remain at existing ABI boundaries. Host
header counts, episode advancement and saturated downstream completion updates
likewise retain their bounds through arithmetic. Nonnegative interval validation
is shared by response accounting and positive copy witnesses. Full-width metrics
use checked subtraction; intentional unsigned PRNG shifts use a modulo operation
whose distance is constrained at compile time. No field is narrowed to discard
valid full-width state.
io_uring exact-header and date scans carry the parser's 64-header bound through
iteration and match counts. Batch pin/owner counts, deferred accepts and relay
queue positions retain their fixed storage capacities; relay call budgets keep
the 16-call turn ceiling. Deferred receive counts use the connection-capacity
range. Their compact fields are published from statically representable typed
results after admission. Exact positive response-copy predicates share the
bounded I/O copy-span validator. Health bitmap word division uses compile-time
range propagation without a second runtime admission.
Connection completion accounting uses one `record_completed_op` operation in
both generic asynchronous dispatch and io_uring-specific ownership paths. It
admits a positive pending count, subtracts within range_int and publishes the
statically representable compact result. Existing stale/duplicate-event guards,
quarantine, fatal-error and close-ledger ordering remain in place; a violated
internal positive-count precondition traps before changing the count, matching
submitted-operation overflow handling.
Health-status bitmaps admit HTTP 200–599 before computing their zero-based
word and bit positions, retaining range_int through the subtraction and index.
Borrowed buffer re-anchoring admits nonnegative destination sizes and offsets
before computing remaining capacity. Positive I/O copy witnesses likewise keep
both endpoints in the nonnegative i64 range through their distance calculation.
These checks preserve the existing rejection and view-clearing behavior.
The simulation engine carries manifest-file positions and output cursors in
the full unsigned 32-bit range, with terminal positions included. Fixed route
patterns, segment depths and parameter counts retain their array bounds through
matching, including predecessor access and static-precedence mask construction.
Manifest token and record counts are admitted before compact publication, and
fixed strings use bounded scans. Formatting reserves its terminator and admits
newline successors before advancing. Capture summaries retain the full unsigned
64-bit domain using the existing checked arithmetic helpers; impossible count
rollover traps, and missing-entry reconciliation publishes its failed/total
update together. It follows the replay reader's existing failure convention.
The nginx lexer retains source positions in `[0,UINT32_MAX)`; public parse
entry points reject source lengths at or above UINT32_MAX, so the range also
contains the final cursor. Each byte advance checks its successor. Canonical
IPv4 parsing carries the 16-byte address-and-colon prefix limit through cursor
and digit-distance arithmetic, admits each base-256 address accumulation into
the unsigned 32-bit domain, and preserves canonical octet rejection. Location
counts retain the existing two-location ceiling. Quoted token interiors and
redirect subspans convert range arithmetic only at the compact Span boundary;
HTTP envelope offsets use the same checked publication rule.
The nginx parser carries bounded proxy, exact-response and access-log path
indices through `checked_index_range`. Segment starts and lengths retain
`range_int` bounds through dot-segment checks and successor indexing. Access-log
scanning includes the endpoint in a wider iterator range; the endpoint is never
read. Quoted local-return body scans admit the existing 1–4093 byte limit and
retain the enclosing quote length through terminal-space checks.
The nginx converter checks keyword-end and delimiter positions in the full
unsigned 32-bit source-offset range before borrowing bytes. It forms a widened
candidate, rejects an invalid predecessor or successor through the existing
syntax-error path, and publishes only admitted compact offsets. Whole machine
addresses retain their separate provenance and overflow checks. Source-base
subtraction and address addition use checked arithmetic in the full uintptr_t
domain. Coherence predicates and frontend validators return failure before
using an overflow result. The trusted read helper checks its admitted source
offset and address addition as internal invariants before forming a pointer.
JIT query helpers share a request-target scanner whose positions admit the
full unsigned 32-bit request-length domain. The scanner returns borrowed
slices and preserves empty values, fragments, raw key spelling and ordering.
Counts are admitted before their signed ABI return, and an unrepresentable
count returns the existing failure value. Collection overflow rejects the
whole result. Header occurrence counters retain the parser's header bound.
Cookie scans and path fallback extraction carry positions in the same request
range. General string trims preserve the full nonnegative i64 length domain
and form checked slices. HTTP frame counters admit their existing signed
call-count ceilings before advancement. Hash and JWT budget comparisons keep
output-length bounds until comparison with unsigned arena usage.

NodePool shares one append-preparation path for push and emplace. Native
compact lengths remain storage boundaries; typed positions, directory-growth
requests, search endpoints and memmove extents carry their ranges until access
or publication. Admit doubled directory capacity before allocation and preserve
sticky failure, stable chunks, truncation and in-place default initialization.
Address lookup keeps its binary-search indices typed and uses checked native
address differences/products at pointer boundaries. Regex scratch-cache index
capacities carry their 64–2^31 bound; bucket positions carry [0,2^31), and probe
counters include the 2^31 terminal state. Capacity subtraction and
probe/successor addition retain these ranges before the existing bit-mask
reduction, including deletion-chain repair and reserve-time rehash.
Regex scratch-cache counts retain their 2^30 slot ceiling: compute/admit the
next count before reserve, carry typed growth through allocation sizing, and
publish the compact count
only after successful slot/index installation. Failed scratch/cache allocations
retain their existing cleanup path. Hash mixing retains explicit modulo
multiplication; index arithmetic uses the separate bounds above.
JSON byte cursors distinguish `[0,INT64_MAX)` readable indices from the
nonnegative endpoint domain that includes `INT64_MAX`. Document positions and
UTF-8/UTF-16 helpers retain `range_int`; native `i64*` decoder interfaces validate
on entry and publish partial advancement on both success and failure. Preserve
Unicode rejection, forward input/output overlap, partial output on codec failure
and Writer's whole-text capacity preflight. Writer storage keeps its existing
signed fields and aggregate ABI so negative state still fails normally. Custom
external workspaces may exceed default JSON limits; range admission does not
impose a new 8 KiB ceiling. Admit node/depth increments before publication or
recursion, keep pointer/query progression typed, and bound size traversal by
node count so corrupt cyclic child lists return zero rather than overflow.
Backend health counters retain their compact native fields. Snapshot count and
threshold as ranges, advance only below the threshold, and admit the typed `+1`
back into the stored domain before writing. A count already above a newly
lowered threshold stays unchanged. Apply the same boundary to selected passive
and active classification counters without moving disabled-threshold returns,
reset/latch decisions or cooldown updates. Numerical saturation does not alter
health-policy generation, probe ownership or success/failure state transitions.
Rate-limit key/rule lists keep their compact native counts. Admit append slots
against the fixed array capacity, retain typed slot-plus-one through count
publication, and leave the list unchanged on validation/capacity failure.
Request-buffer requirement scans carry checked list lengths and terminal loop
positions; malformed lengths conservatively require the request buffer before
any out-of-bounds access. GCRA wide precomputation is a separate numerical
contract from these bounded list operations.
Timer, cache, authentication-configuration and upstream endpoint appends admit
native counts as fixed-capacity range_int slots, use typed array access and
publish the typed next count. Keep descriptor fields and byte pools unchanged.
Carry duplicate/name-copy loop bounds as ranges; a full authentication table
still accepts a duplicate before refusing a new entry. Preserve timer generation
allocation, validation order and failure ownership at the original boundaries.
Response-body and target-transform tables retain typed append slots through
one-based ID/count publication. Owned byte copies keep range_int source indices
and destination offsets, including terminal pool positions and empty inputs.
Preflight both transform-string endpoints before writing either string; keep
forward-copy ordering and borrowed response-body pointer/lifetime semantics.
Full transform tables still deduplicate before refusing a new slot. Byte-pool
and compact descriptor layouts stay unchanged.
Strict-local, forward-failure and redirect policy registration share a bounded
byte plan: admit the existing count/usage, retain typed duplicate-scan indices,
and preflight each field length and cumulative endpoint before any copy. Keep
field offsets and lengths typed through copying and one-based ID publication.
Preserve strict-local memcpy preconditions, forward-copy ordering for the other
two families, ownership checks, validation order and full-table deduplication.
All native policy layouts and pool capacities remain unchanged.
Dynamic response-policy hide-header lists use the same typed byte plan, with
zero-length inactive planning slots and copies restricted to active fields.
Preserve unused destination slots and server/count/header copy order. Admit the
native policy count before scanning; keep valid duplicate lookup ahead of pool
admission. Policy bundles retain all role/timeout/buffering checks and carry
bounded duplicate/append indices through one-based count/ID publication.
Complete redirect-table installation preflights one typed byte plan per entry
before copying any policy, retaining cumulative endpoints and terminal scan
positions. Preserve whole-table validation, uniqueness and forward-copy order.
Exact strict-response bindings admit the append count before access, retain typed
duplicate indices and copy the full fixed path array with a bounded counter.
Keep duplicate-key refusal, policy ownership/remapping and HEAD rules unchanged.
Proxy, static and verified-JIT route appends admit native route_count as a
fixed-capacity slot, share bounded forward path copying and publish typed next
counts only after dispatch insertion succeeds. Preserve prior metadata writes
and dispatch failure ownership. Path-shape/parameter scans use the physical
128-byte route-path bound; retain segment-start behavior and admit each next
parameter count against the 16-parameter limit before storing it.
Route-table residual counters keep typed witnesses at each mutation: recompute
atomic generation bounds on every relaxed CAS retry, bound duplicate-rule ranks
by the preceding-rule count, and admit host-scope search/append indices before
array access. Preserve scope publication before its route insert, including
failed inserts. Cache TTL changes preflight the route index and next active
count within route_count, then publish both fields; reject inconsistent zero,
underflow/overflow and malformed capacity states without partial mutation.
FixedVec push admits the native count as a physical append slot before writing.
After nontrivial element assignment, re-admit the observed count before typed +1
publication: it may mutate the public count through an alias. Trivial assignment
only touches the admitted array element, so its original witness remains valid.
Preserve
in-range assignment observations, refuse an invalid post-assignment count before
incrementing, and keep zero-capacity refusal plus native data/count layouts.
This does not make arbitrary external count mutations or unchecked reads safe.
RIR builder counters retain their native layout and reserve the all-ones ID
sentinel. Admit append slots before allocation/publication, carry positive
rollback counts through typed subtraction, and retain typed operand spill sizes
and offsets through arena allocation/copying. Capacity doubling admits a nonzero
capacity within kMaxCap and a count no larger than that capacity before copying;
block relocation still refreshes the insertion pointer. Invalid growth states
fail before allocation. Keep the historical committed struct emit/count when a
later operand allocation fails, and retain partial arena/pool writes without
publishing header counts on copy failure. Response interning validates physical
counts/endpoints, deduplicates before full-table refusal, and publishes typed
one-based IDs and flat-pool endpoints. HTTP yield counts refuse exhaustion before
emitting; race immediates retain bounded state/arm/duration components until the
final scalar store. Negative race timers are invalid, matching verifier semantics.
These checks assume that backing pointers really cover their declared capacities.
The finite concurrency explorer carries range_int witnesses for admitted actor,
state, edge, action and invariant limits, table growth, flattened locations,
state interning and SCC/trace stacks. Preserve compact graph/result records,
ordered successors, hash collision resolution and one-based table IDs. Stack
pushes admit the next slot against the actual state capacity; positive pops
retain typed predecessors, and loop ranges include their terminal state. Loop
progression checks its range and treats an impossible internal step as a trap.
Trace truncation and construction failures never turn a failed check into proof.
The work counter is bounded by 2^20 states times (2^20 actions + 1024 invariants):
each state visits each invariant and at most each action once. Carry that bound
through the next count, retain the failed-check increment, and keep the full u64
budget domain without narrowing it. Hash multiplication intentionally wraps in
u64; bounded counters and table-index advancement do not use that wrap semantics.
The arithmetic gate retains the specialization's interval through range_int's
zero-argument value/index/to/to_u64 getters when it fits both the getter result
and computation type. Use that interval for native shifts, products and division
or remainder checks; still reject negative/out-of-width shifts, overflowing
products, zero divisors and signed MIN / -1. Similar names on other types do not
supply a range proof.
Remove the former HPACK/HTTP-token/WebSocket shift annotation markers once
these getter bounds prove their shifts automatically; retain their explanatory
comments. No new annotation or baseline exemption is introduced.
Protocol model builders carry range_int counts through action/invariant append
slots, actor rebasing, handler/wait locations and flag offsets. The wait model
keeps its 64-action/eight-invariant records; two generations with one or two
arms generate at most 45 actions and five invariants. Fixed typed mask tables
retain operation/arm bounds through bit packing. Handler action capacity stays
2*nodes + 2*bindings + peer_actions (up to 2^20 + 4*4096), with lookup/copy order,
borrowed peer invariants and model publication unchanged. Building remains
separate from checking; do not cap generated actions at the explorer's input
limit. Body-range counters use checked for advancement so continue cannot skip
a step. Failure traces keep bounded copy/count/cycle positions and clamp to the
32-entry issue trace without widening records. Preserve reset-before-validation
and existing arena ownership on early versus later failure.
Automaton verification carries bounded node/edge counts, positive stack lengths
and typed predecessors through DFS and phi-dominance walks. Scratch stacks use
existing BlockId records and checked FixedVec pushes; public records retain their
width. Admit node counts and successor degrees before array access, including
explicit resume slots and bounded-loop exit annotations. The builder generates
at most two runtime transitions of each kind per node; externally supplied
runtime metadata retains its full byte count, so runtime checking allows up to
4096*(1+2*255) transitions. Preserve partial failure counters and the negative
depth domain of the recursive phi type helper while proving its next depth.
Function verification carries the same node bounds through HTTP-race SSA and
cycle walks, resume-root ranges and the reachability queue. Mark nodes when
enqueuing, so at most 4096 entries and 8192 visited edges are published. Keep
instruction/operand/field counters valid over their full declared u32 domains;
positive instruction witnesses provide the last index without native subtraction.
The timeout-return shape counter distinguishes zero, one, two and more than two,
so saturate it at three. Module summary addition checks the full u32 destination
range in a temporary record and publishes all fields together; an unrepresentable
total returns TooManyBlocks with the preceding aggregate, never a wrapped proof.
Deterministic schedules retain full u32 cursor/count domains and full u64 clocks.
Timer deltas carry their u32-millisecond bounds through range_int scaling;
checked u64 addition admits the result against the deadline before publishing.
Reject an already-exceeded deadline and an over-budget synthetic timer without
changing the clock, cursor or output. Scripted completion/fault/data counts are
range_int members bounded by their physical 256/32/65536 capacities. Completion
orders keep all u32 values plus an explicit one-past exhausted state; refuse the
next append instead of wrapping. Retain partial unused-byte copies on failed
recv publication and allow a zero-length one-past data view. Retry-After rounding
uses bounded quotient/remainder witnesses across the full u64 duration domain.
The pure environment implementations live in rut_harness_core so capacity,
clock and fault tests run with JIT disabled and do not require LLVM linkage.
Harness adapters share an array-bound diagnostic copier and a checked compact
counter publisher. Preserve sequence-before-increment observations, rejected
observer counts, and input-byte publication before the backend-completion limit.
The handler input witness admits UINT32_MAX initial request bytes plus at most
UINT32_MAX resumes, each carrying a nonnegative i32 byte result. Its maximum is
UINT32_MAX*(INT32_MAX+1), below INT64_MAX; adding one more recv length still fits
the intermediate i64 computation before admission. Reject nonzero recv lengths
that do not fit their signed result ABI, and compare the typed sum with the full
u64 input budget rather than subtracting an unstable budget from prior usage.
Timer advancement uses bounded payload scaling and checked deadline publication.
SourceTarget generation is an equality token with intentional u64 rollover:
use named wrapping arithmetic and skip zero. It is distinct from bounded counts.
Guard-prefix rollback is a shortening operation: use the smaller of the
current checked count and the saved count, then convert to the existing
container-length field. Keep guard snapshots and operand-guard endpoints in
`range_int<0,kMaxGuards+1>`; reverse guard lifting derives `remaining-1` only
under a positive remaining count and accesses the fixed array with `.at()`.
No guard element is destroyed by reducing the logical prefix. Exact speculative
restores remain distinct from shortening. Optional cross-call sentinel values
remain scalar until their presence check selects an active count for admission.
The parser keeps its position, token-count witness and backtracking snapshots
as bounded integers. Validate the nonempty token count and final EOF before
reading token storage. Derive current/lookahead indices with `.at()` against
the fixed token array and the actual endpoint; lookahead beyond that endpoint
selects EOF, while advancing admits at most the terminal token-count state.
A checked rewind refuses position zero. Keep previous-token subtraction and
two-token skips in interval arithmetic instead of reconstructing proof after
ordinary integer updates. These internal representation changes add no DSL
syntax or language capability.
Internal member state can carry `range_int` directly when its lifetime bound
is established by the owning object. A fixed-capacity heap includes the full
count in its size range and derives admitted push/pop indices before array
access; ordering state also includes its terminal refusal value. Dynamic text
cursors carry the validated `Str` endpoint through each guarded step, so their
full nonnegative i64 domain does not require computing an overflowing MAX+1.
Logical output lengths use the public result domain and fail before exceeding
it, even after output truncation. Check object size/alignment and relevant
field offsets when migrating storage; preserve protocol/ABI and compact record
widths using checked conversions at the boundary.
Lambda captures retain the same interval obligations across all calls.
Copies of a by-reference closure share its counter; value-captured copies
own separate counts and cannot independently account for a shared resource
budget. Keep
bounded shared counters as `range_int` in the owning scope, admit a candidate
before committing a count or writing its indexed element, and return failure
through the existing caller contract. Distinct candidate/reference counts are
bounded by the validated source cardinality, not by a single invocation.
Recursive visitation counters use their existing global visit budget as the
range and reject further admission; on failure retain the count and propagate
the existing conservative result. A callback with no return channel records
admission failure for its enclosing operation before output publication.
A `for` induction variable can carry both the body range and its terminal
state. For a checked positive endpoint `n`, `i < n` permits progression as
`i.min(n - range_constant<1>()) + range_constant<1>()`; `i <= n` permits
`i.min(n) + range_constant<1>()`. The min preserves the value under the
loop condition while carrying its upper bound into the progression type.
Comparisons use `n.value()`; arithmetic retains the typed endpoint.
The counter must admit `n` or `n+1`, respectively. Body updates must preserve
the progression's bound; percent-escape skipping admits its next position
against `n-1` before the regular step. `continue` still runs the for step.
Formatting scratch uses the array capacity as the counter bound: admit the
next count in `[1,N+1)` before storing at `next-1` in `[0,N)`. On a reverse
traversal guarded by `count > 0`, `count.max(range_constant<1>())` carries the
positive lower bound into the type; subtracting one yields an index suitable
for `.at()` and the next count. The max operation preserves the actual value
under that guard. Full-width values being formatted retain their native
numeric type; only their bounded counts, digits and indices use these ranges.
The compiler interval-arithmetic entry point rejects inverted known bounds
(`lo > hi`) before computing results, preserving the ordering needed by its
remainder bounds and signed-MIN checks.

Harness capability and connection-invariant bit construction admits the enum's
underlying byte into `range_int<0,64>` before shifting a u64 bit. Positions 0–63
retain their mask even when unnamed; spec validation still rejects unknown
capabilities. Positions 64–255 produce an all-ones invalid marker without a
shift. Capability queries return false for these out-of-width values, and the
capability enum reserves at least one unknown bit so the marker cannot pass
spec validation. An invalid connection invariant likewise produces a nonzero
violation mask rather than appearing clean. No record layout changes.

Synthetic traffic replay carries header-read offsets and fragments in the
capture-header range, and admits request header lengths against the physical
8192-byte capture array before accepting a connection. Each backend drain is
bounded by its eight-event array; the two drains and two direct completions
carry a maximum count of 18 through `range_int` until native publication.
Connection lookup retains the loop's full u32 capacity domain. Send completion
lengths must fit their nonnegative signed I/O result before injection; refusal
reclaims the connection through the existing cleanup path.

File replay summaries use the capture header's full u64 count domain (the
internal summary grows from 24 to 48 bytes; capture/connection/harness records
retain their layouts). Classification publication is checked and atomic.
Sequential replay releases each connection before advancing its synthetic
descriptor in `[10000,INT32_MAX]`; exhausting this namespace reuses 10000
instead of overflowing or limiting the number of file entries.
The harness admits at most UINT32_MAX semantic events plus one final attempted
entry, so input accumulation carries the bound
`(UINT32_MAX+1)*UINT16_MAX` in `range_int`. It compares the prospective total
with the current full-u64 budget, including after observer callbacks. Output
and backend totals likewise use checked addition and compare the current
budgets without unsigned subtraction. Representable over-budget partial totals
remain charged, with output failure taking precedence; if a native counter
cannot represent the result, it retains its preceding value and reports the
corresponding limit. No wrapped counter can turn a failed replay into success.

Access-log formatting accumulates in an array-bound `range_int` length. A
checked append admits the whole span before copying; failure remains recorded
until final publication, leaving caller storage untouched. Decimal scratch
holds the full twenty-digit u64 domain, timestamps use their fixed 24 positions,
and IPv4/host hex indices carry their physical array bounds. Target-state,
padding and output-size validation retain the existing byte-level schema.
Entry, ring and flusher layouts remain unchanged.

The access-log batch length carries the 64 KiB buffer bound through prospective
addition and copies. Ring registration and traversal admit native counts against
the physical 64 slots. Producers may replenish rings during a flush, so total
drained entries are not bounded by ring capacity: `flush_once()` instead
preserves streaming consumption through UINT32_MAX entries, its native result
limit, flushes the pending batch and lets the next call resume. It never pops
another entry after exhausting that result domain. Syslog failure counts
saturate at INT64_MAX using an admitted predecessor; poll-stall counts compute
their next value before comparing the caller's full signed limit. Decimal
syslog port accumulation carries `[0,65536)` and rejects the next value before
publication, including arbitrarily long nonzero numbers. Leading zeros retain
their existing semantics.

Rate-limit key extraction carries the admitted full-u32 request/path extent in
`range_int`, including its terminal position. Header-line continuation uses a
wider position that also admits the two-byte state past that extent; malformed
or truncated CRLF handling is preserved. Byte advancement checks its typed
next position under the existing `position < end` guard. Spans carry typed
ordered endpoints through trimming and length derivation, and source indices
use `.index()`. Equality and FNV byte traversal retain their separate full
nonnegative i64 length domain; their body positions exclude the final i64
endpoint so computing the terminal step remains representable. FNV-1a uses
explicit `wrapping_mul` for its intentional modulo-2^64 hash, without reducing
the hash or extracted value domain. First-value selection, unique Authorization,
trusted-path fallback, empty-view pointer identity and borrowed lifetimes remain.

Rate-limit configuration keeps positive counts/capacities in `range_int` until
native wide arithmetic. The microsecond ceiling expression promotes its unit
constant to signed i128 before multiplication and retains the range getters in
the expression, since its full result can exceed i64. Tolerance derives the
nonnegative capacity predecessor in `range_int`, checks the signed-i128 product,
then admits the final full-u64 result. This replaces duplicate
`intervals <= UINT64_MAX / emit` checks with the equivalent product boundary;
it preserves disabled rules, full signed configuration inputs, full unsigned
emit/tolerance values and atomic refusal before rule publication.

URI normalization admits its existing 8192-byte input bound into local range
types. Plain path runs are located with bounded `memchr` and copied with
`memmove`; percent decoding carries two hexadecimal nibbles through typed base-16
arithmetic. Decoded output is admitted against the consumed input endpoint
before writing, so exact in-place decoding cannot overwrite unread bytes.
Segment compaction likewise admits separators before the source segment and
the copied endpoint against the consumed decoded prefix. Parent traversal uses
guarded typed predecessors, preserving the root. The final trailing slash and
opaque query suffix are admitted against the decoded/input extents before
publication. Admitted counts and the final output length stay within the caller's
input span. Full nonnegative i64 capacity arguments remain valid; input and
capacity rejection still happen before output writes. Exact input/output alias
remains supported, and other overlapping views remain outside the contract.

Response-header classification carries the parser's 64-slot physical array
bound into local `range_int` counts and indices. Reject an impossible stored
header count before indexing. Content-Range, Server, Date, Content-Type and
Connection occurrence counts cannot wrap. The compact Content-Type view keeps
its native count layout and preserves failure outputs: a rejected duplicate
publishes count two while retaining the first accepted value. Canonical raw
value checking uses a typed length difference instead of adding one to a full
signed extent. Content-Range digit and separator cursors carry the full
nonnegative signed length domain; only an in-span cursor below INT64_MAX may
advance. Parsing keeps full-u64 numbers and leaves both scalar outputs unchanged
on failure. Header-only timeout validation retains its exact field requirements.

Response-read frame checks retain typed buffer-capacity differences for successor
stash admission. Combined sends admit positive body and original-header lengths
into the existing full-u32 buffer domain, compute both complete spans in a wider
range, and admit each total against its actual buffer capacity before comparing
body bytes. Staged body storage may extend beyond the header buffer's logical
length but must remain within capacity; the original body must match exactly.
Owner and post-commit accounting carry submitted/completed values in full
nonnegative-i64 ranges. Their differences, sent-minus-header framing and
selected/declared remaining bytes stay typed through the final comparisons.
This adds no limit to streamed cumulative counts and changes no compact state
layout, callback, generation or ownership contract.

DNS name decoding retains the full unsigned 32-bit wire cursor, a bounded
254-byte destination cursor and a compression-jump counter through each
advance. The existing backward-pointer rule and sixteen-jump limit remain.
Hostname normalization includes the terminator in a wider iterator domain;
it keeps the original order of lowercasing and label rejection. Configured
server insertion admits an actual array slot. CNAME follow-up admits counters
zero through eight before incrementing and publishing the ninth, rejected
attempt; an already invalid narrow counter is rejected without wrapping or
retaining its socket. Query and cache layouts are unchanged.

OAuth resource validation admits the existing 9–1024-byte input domain once
and retains it in authority, host, port and percent-escape calculations.
IPv6 text uses its actual array range, and hostname labels admit the rejected
64th character before returning failure. Basic authorization admits written
and capacity as nonnegative signed-64-bit ranges before subtracting them.
URI policy, input/output limits and failure-before-write behavior are unchanged.

gRPC header filtering retains a count in [0, kMaxHeadersPerReq]. Appending
admits an actual array slot and transfers the typed successor back to the
count. Response mutation accepts fixed arrays, validates the requested
capacity against their extent, and keeps removal cursors and positive counts
through compaction. Scalar callers use an adapter that publishes the bounded
count on success or failure, preserving partial mutation behavior. Connection
snapshots retain the stream-slot bound across deduplication and later callback
re-entry checks. Open-stream counts and access-log look-ahead use the same
finite-domain approach; no connection/exchange layout or callback ordering
changes.

FlightLedger state encodings carry their finite 0–999 domain, with -1 reserved
for invalid lane combinations. Two-lane compression retains its 0–199 range.
The exhaustive traversal uses bounded state indices, queue counts and typed
queue elements; each enqueue/dequeue transfers a proven successor. The
mandatory compile-time safety/conservation/liveness assertion is compiled once
in `src/runtime/flight_ledger.cc`, an unconditional `rut_runtime` source,
instead of re-evaluating the same proof in every including translation unit.
The callable model verifier and the full three-lane test remain available.

Main-program shard lifecycle loops reuse the single startup-admitted shard
range for statistics, consumer publication/adoption, spawning, failure
observation, draining and shutdown. A failed spawn constructs the already
spawned prefix and stops every member before joining any member, preserving
the original cleanup order. Physical CPU and diagnostic shard IDs convert
from typed slots only at their existing ABI boundaries.

Parser delimiter depth retains its token-budget range, and each nested
scope restores the captured prior value on all exits. Byte-literal decoding
uses checked indices across the full nonnegative i64 source-length domain.
Normal stepping, backslash stepping and hexadecimal skipping retain their
bounds; the second hexadecimal byte must lie inside the source before the
iterator advances. Route-group emitted counts retain the AST item-pool bound.
The decoded-byte capacities, EOF/error precedence and owned body storage are
unchanged; no grammar, source limit or artifact version changes.

`range_int` prefix/postfix increment and decrement first admit the operand
into a subrange excluding the endpoint that cannot be updated. The arithmetic
therefore fits i64 even for a full signed-i64 destination, and its result
widens back into the original range. Invalid runtime steps trap before
arithmetic; invalid constant-evaluated steps fail compilation. Singleton
ranges expose no mutating steps. Prefix returns the updated operand reference;
postfix returns its previous value. Conventional mutable-lvalue counter
operators returning that same type may discard their result. Status/result
returns, const/by-value operations and explicit nodiscard contracts remain
checked by the gate.

Epoll pending-stack and burst-quota arithmetic retains their actual bounds
without changing packed backend fields. The output count uses a nonnegative
i64 range, matching the wait API, and the one-record readiness snapshot is
iterated directly. State capacity retains the 24-bit connection bound when
doubled for the FD table. Event flags preserve all 32 bits through a bounded
bias/subtract conversion to the existing signed result; timer ticks preserve
their existing INT32_MAX saturation. Queue publication, stale-event filtering
and completion ordering are unchanged.

Shared event-loop arithmetic retains bounded intermediate values through idle-timeout
unit conversion, detached JIT batches, timer dispatch masks and health-probe sweeps.
Dynamic remainder requires a positive typed divisor, accepts the full unsigned
64-bit dividend domain and returns a range bounded by the divisor type. Zero
never reaches division, and signed minimum/-1 division is absent. Probe budgets,
rotating indices and in-flight counts retain their capacity bounds; the latter
reserves both the initial snapshot and every possible admission in a sweep.
ABI counters, timer IDs and durations convert only at publication boundaries.
These changes preserve callback order, budget exhaustion, saturation and the
existing timeout rounding policy.

Route-trie traversal keeps source positions in the full nonnegative i64 domain,
registration/visited paths within the 64-segment budget, and parameter movement
within child capacity. Backtracking admits a nonempty bounded stack count before
pop/index subtraction; child continuation retains the one-past-last sentinel.
Capture counts remain bounded even when output is truncated. Specificity-mask
shifts admit depths 1–63 and preserve the depth-64 zero-bit convention. Insertion
rollback, literal/parameter ordering and deepest winning captures are unchanged.

ART insertion carries separate typed source/edge cursors, avoiding a potentially
unbounded i+k intermediate. Matching admits an edge end once, then compares the
borrowed edge span through Str::eq. Each nonnegative i64 operand widens to u64
before addition: the compile-time sum bound is UINT64_MAX-1. Admission back to
StrLength and the input-length check precede span construction. This retains the
full source domain and removes per-byte checked advancement from the hot path.
Both uniform Node4 and heterogeneous-node traversal preserve prefix boundaries.

Request metadata carries its physical receive-buffer count into bounded CONNECT
and fallback target indices. Percent escapes and port digits retain bounded
intermediates; connection-field counting retains its existing 255 saturation.
Response reason tables keep independent status admission domains and return a
literal-derived bounded length. Every literal length is checked at compile time;
writers preserve the existing public pointer API without rescanning constants.
JWT policy key/selection/revocation slots and activation cleanup retain their
array capacities. Publication counts still include every constructed policy
before a failing load is cleaned up. The buffered-byte static proof keeps an
independent widened-i128 arithmetic oracle, including i64 endpoint samples.

Typed Arena allocation honors alignof(T) for both objects and arrays. The ordinary
eight-byte path is unchanged. Over-aligned requests reserve at most alignof(T)-1
extra bytes inside the existing per-block allocation budget, then derive bounded
padding from the full pointer address before placement construction. Invalid or
oversized padded requests fail before allocation/accounting changes. This covers
64-byte NativeProgram alignment as well as custom backend payload addresses;
block growth, reset, SlicePool ownership and destructor responsibility are
unchanged. Over-aligned allocations may reserve additional padding; no new heap
allocator or block ownership path is introduced.

ES256/RS256 token decoding retains the encoded-token byte budget in delimiter
positions and decoded output counts. Signature/payload extraction uses admitted
slices. Base64url sextets carry 0–63, pending bits carry 0–7, and accumulation
widens before scaling by 64. An explicit modulo 2^32 preserves the existing
rolling accumulator semantics without an overflowing intermediate. Modulo eight
retains the next pending-bit range; emitted bytes are stored through unsigned
byte aliases, preserving all octets on either plain-char ABI. Canonical tail
checks, partial failure writes, signature verification and publication order are
unchanged; no cryptographic algorithm or token-size limit changes.

Native loading preserves the one-GiB artifact limit and transfers it in bounded
64-KiB chunks. Reads/writes admit positive results within the requested room;
partial-transfer positions and remaining counts retain their ranges. Compiler
path capacity must be positive before reserving its terminator. Process-group
cancellation admits a positive PID before computing its negative group ID.
The fixed configuration prefix has a compile-time budget derived from the header,
route capacity, full uint32 record counts and record sizes. Only that finite
cursor narrows; blob sizes and regex offsets retain their full uint64 domain.
Regex span checks use stable local values so the preceding guard proves unsigned
subtraction. Regex handle ownership and rebuilt route/cache counts publish in
the same order as before, preserving cleanup of partially loaded programs.

Consumer administration uses nonnegative typed document counters without
narrowing the document domain. Policy bitmap slots are admitted inside the actual
rule array, with a compile-time bound of 32 rules. HIR loader WebSocket/HTTP
ordinals retain the complete route-vector capacity, including timer entries,
and convert only at existing JIT/runtime ID boundaries. The eBPF output writer
admits byte counts before I/O and positive writes within remaining room before
pointer advancement. Short writes, EINTR and terminal failure preserve prior
output and publication behavior.

Loader test fixtures explicitly own LoadedProgram resources independently of
C++ object storage. Scoped cleanup releases JIT modules, contexts and regex
handles for both stack objects and unique_ptr-held programs, including assertion
exits. Six WebSocket cases previously left 13 program instances alive; their
regression run and the complete loader suite retain leak detection. Loader suites
run serially because some existing fixtures use fixed /tmp paths.

Collected-element layout uses bounded local widths, alignments and string counts
while preserving the physical layout record. Successful children contribute at
most 512 bytes, alignment 16 and 16 strings. Padding and the next field addition
retain their wider intermediate ranges before the existing 512-byte/16-string
rejection. Partial failure outputs and depth admission are unchanged. Block
terminator indexing admits a positive full-u32 instruction count before taking
its predecessor. The yield-heap mandatory exhaustive cancellation proof retains
its existing state set and identity/order assertions, with typed mask, index and
survivor domains; no production heap algorithm or assertion is removed.

HPACK integers use a one-to-eight-bit prefix and at most five continuation
bytes. Each contribution must fit the 32-bit wire value before publication.
Huffman encoding retains at most seven pending bits between symbols. The code
table is checked at compile time and the bit budget reserves seven bits for
padding. An indexed name is copied before a dynamic-table insertion can evict
its storage.

HTTP/2 response writers validate the cursor against capacity before writing
and commit only a byte count within the remaining space. The gRPC and DATA
pumps share the send slice with control frames. Each pump uses the smaller
of remaining staging space and remaining wire space, accounting for all
preceding writes. Deferred header mutations retain the same array limit
during capture and replay.

HTTP/1 requests and responses share a single-pass header scanner. Offsets
stay in the SIMD scanner's unsigned 32-bit range. Each line admits its CRLF
before publishing the next cursor. Raw field values retain whitespace after
the colon, while semantic values trim only spaces and tabs. An ambiguous
partial line uses the existing end-of-headers scan to distinguish incomplete
input from malformed input.

All six HTTP SIMD implementations retain typed ranges for vector cursors,
look-ahead offsets, candidate lanes and canonical URI markers. A final SVE
predicated window can advance past the input: its internal cursor therefore
covers twice the unsigned 32-bit position domain, while markers cover four
times that domain. The vector stride is admitted as a positive unsigned
32-bit value. Position-plus-stride and position-plus-look-ahead fit signed
64-bit arithmetic at compile time; external positions keep their existing
unsigned 32-bit contract. Intrinsic masks preserve their physical lane width,
including the signed high bit of an AVX2 movemask. A nonempty mask yields a
bounded first lane; low-prefix masks shift only by lanes in [0, 64), and their
subtraction uses explicit unsigned modular arithmetic. NEON nibble positions
use bounded division by four. Scalar output conversion happens only at the
scanner boundary. Invalid URI input still leaves canonical output untouched.

Requests reject header storage overflow. Responses record truncation and
continue processing semantic headers. Only a complete, case-insensitive
Content-Length name and a valid unsigned decimal value contribute to the
response count, which saturates at 255. Conflicting duplicates still fail
after saturation. Both directions reject signs before calling the shared
integer parser. Strict request transfer-coding classification remains
separate from the legacy chunked token flag.

HTTP/1 path replacement, header overrides and WebSocket extension removal
share one bounded edit of a half-open byte span. When a parsed header end
is available, it bounds the edit. Each edit checks the resulting receive
length, destination, header end and initial send length before moving the
tail. The tail includes buffered body bytes, pipelined requests and opaque
upgrade frames. Replacement bytes must remain valid across the move and
cannot alias the receive slice. Each override commits separately. A later
failure stops forwarding and does not roll back prior overrides.

During an in-flight upload, the overflow handler inspects only the suffix
beyond the pending send. It probes chunk completion on a parser copy so
the send completion callback retains ownership of live parser progress.

HTTP/1 response rewriting scans the complete upstream header span, including
fields beyond the parser's retained array. The final blank line must end at
the supplied boundary. The first pass validates line boundaries and retains
the first Connection value. When more Connection fields occur, nomination
checks also scan the suffix starting at the second one. A 101 response skips
upstream nomination suppression to preserve the upgrade handshake.

Connection options are comma-separated with outer spaces and tabs trimmed.
For a draining HTTP/1 proxy without other header rewrites, the first
Connection field is located with the same bounded wire cursor. When the
value has at least five bytes after leading spaces, the proxy writes
`close` in place and pads the rest with spaces up to the CRLF. Otherwise
it inserts a close field before the final blank line if the complete send
fits in scratch. With insufficient space it retains the direct send path.
Both paths use the same initial body extent, excluding bytes beyond the
declared Content-Length or the parsed chunk terminator. A bodyless
response contributes zero body bytes.

Unchanged lines retain their original bytes. A rewritten list omits stale
nominations, and a nomination of a framing field preserves the field and
forces downstream close. Local header replacement compacts matching entries
in source order and publishes a count only after all mutations fit.

HTTP/1 upload accounting separates physical buffer extents from cumulative
request sizes. A fixed upload must fit both the 32-bit extent and the actual
receive slice, including its headers. Buffered JIT and request-policy reads
validate the new request boundary and both signed 64-bit counters before
publishing them together. Fixed uploads use the cumulative receive delta so
multiple completions for the same bytes cannot increment the counters twice.

Chunked uploads and local response reuse share a cursor over raw framing and
data. Streaming can forward a partial chunk. Reuse requires the terminal
chunk to end exactly at the claimed boundary. Ordinary and suspended JIT
sends both check the next cursor against the submitted length before advancing.
A zero-byte completion is accepted only at the end of the span.

HTTP/2 connection processing keeps the 24-bit frame payload separate from
the nine-byte frame header. The input cursor advances only after a complete
frame has been handled. Control writers reserve from the unused output
suffix, so backpressure can leave a frame unconsumed even with an i64-sized
input. Stream and request header counts admit a new slot before indexing
the corresponding fixed array. Stream flow-control windows remain signed.

A 32-bit HPACK string length takes one to six octets. The field bound includes
the literal marker, both length prefixes and both strings before encoding.
The response writer reserves a full 19-digit Content-Length in its 8192-byte
block when required. Encoded counts must be nonnegative and fit the block
or frame. The shared integer parser accepts leading zeros for Content-Length
after the HTTP layer rules out signs. The decimal formatter returns a view
into caller-owned storage that remains live through the encoder call.

WebSocket termination keeps per-call input and output cursors in the
nonnegative i64 domain. A window validates the used prefix against capacity,
subtracts a transfer from the available suffix, then derives the next cursor
from the unused suffix. The header and payload counts stay bounded separately
so even a maximum-sized payload plus framing fits the intermediate sum.

Inspection and closing reads share the partial data-frame calculation.
Only a new frame consumes header bytes. Subtract the previous payload count
from the declared length and take at most the available input after the header.
Compute the next cursor before copying and publish it only after successful
processing of that chunk. Control frames require the complete payload and
cannot inherit a partial data count. Backpressure leaves the next frame
unconsumed.

WebSocket extension rewrites accept the full nonnegative i64 capacity range.
The line cursor reserves one byte for LF. The first pass subtracts removed
lines from the original header length. Before any mutation, reserve the
opaque frame tail and subtract retained bytes, field framing and replacement
bytes from the remaining capacity. This avoids forming an overflowing sum
even at INT64_MAX. During compaction the write cursor trails the read cursor
by the length of the removed lines. The agreed deflate value has a separate
compile-time length bound derived from the longest supported field value.

WebSocket handshakes share a comma-list cursor that retains empty items,
including the item after a trailing comma. Offsets cover nonnegative i64
lengths. Only an index strictly below the end may advance. A single presence
flag per mandatory singleton field rejects duplicates. The HTTP/2 request
and HTTP/1 translation paths check the physical header count before scanning.

The HTTP/2 WebSocket bridge uses the same list cursor for case-sensitive
subprotocols and case-insensitive Connection field names. Translation reserves
five pseudo-header slots and checks each additional slot and name against
the physical arrays. Response serialization debits the remaining capacity
before copying. Output views and consumption share the offset and remaining
length validated against the session's ordinary or bulk slice.

WebSocket extended lengths require the complete eight-byte network word.
Copying to a local u64 allows unaligned input. After byte-order conversion,
the nonnegative i64 range rejects the reserved high bit and the minimum
length check rejects noncanonical encodings.

Subprotocol restriction keeps read and write positions within one 16 KiB
slice. The CR search leaves room for LF. A lone CR advances the search by
one byte. Before copying, each output line must fit the consumed input prefix.
This permits in-place compaction while preserving unread lines. The opaque
frame suffix moves only after its destination fits the original total length.
The returned length covers the rewritten header alone.

HTTP token/origin list parsing carries its existing 4096-byte input limit and
64-token capacity through local range types, including checked progress against
the admitted input extent. Token views publish only after an in-capacity slot
is admitted. Both lists are fully validated before membership testing, so a
successful token comparison can stop the inner search without admitting an
invalid suffix. Serialized Origin cursors retain the existing 2048-byte limit,
IPv6 scratch bounds and checked 16-bit port accumulation. Origin lists admit
at most 32 entries, locate commas with bounded `memchr`, and derive nonnegative
predecessors while trimming trailing SP/HTAB. Every Origin entry remains
validated even after a match, preserving wildcard, credential and exact-byte
matching rules. No caller storage is retained or modified.

`time.nowMicros()` returns monotonic microseconds as i64, latched per
handler invocation (all uses within one request observe the same value —
required for correctness of rate-limit algorithms, and a consequence of
the compiler re-materializing local initializers at use sites).
`time.nowUnix()` returns an optional wall-clock Unix timestamp in whole seconds.
It is deliberately unlatched: each evaluation samples the current clock and may
observe a different value after a second boundary or clock adjustment.
`clock_gettime` failure, a nonpositive seconds value, or an invalid nanoseconds
value returns nil.
Routes containing `wait` reject the builtin because resumption would not
preserve a single sample. It is also
excluded from repeatable static-loop initializers, whose locals may be
re-materialized at each use; bind it outside such loops when one sample is
required.
`max(a, b)` / `min(a, b)` are same-width integer builtins with single
evaluation. Duration/ByteSize arithmetic (§3.3) is a separate, later
surface.

The shipped `lib/math.rut` source library groups generic `min<T: Ord>`,
`max<T: Ord>` and `clamp<T: Ord>` helpers under the ordinary file namespace.
For example, `examples/math.rut` imports it with
`import * as math from "../lib/math.rut"` and calls `math.clamp(value, 2, 6)`.
Ordinary or selective imports named `min`/`max` shadow the unqualified global
integer builtins, so use a namespace alias when both APIs are needed. These are
normal inlined functions using existing
comparisons, not runtime C ABI calls. Generic arguments have the same type.
Current generic type binding rejects i64, so i64 callers continue to use the
global integer `min/max` builtins (and compose them for clamping). Existing
global integer builtins retain their literal-width adoption and
single-evaluation semantics; source helpers retain ordinary
inlining/evaluation semantics.

`clamp(value, lower, upper)` is defined as `max(lower, min(value, upper))`:
it uses a closed interval and returns `lower` for equal or reversed bounds.
Callers validate bound ordering separately if reversed bounds must be rejected.
The library introduces no keyword, external dependency, floating-point
support, or `abs`/`sqrt`/`pow` API.

Rut Core intentionally avoids symbolic optional chaining, null-coalescing, and
force-unwrap. Use named fallback and explicit binding instead:

- `value.or(default)` for "usable value or fallback"
- `if let x = expr { ... }` to branch on and bind a usable value
- `guard let x = expr else { ... }` when absence/failure must stop the route
- `x == nil` / `x != nil` for a bare presence test
- `match` when the reason for absence/failure matters

The symbolic forms `?.`, `??`, and postfix `!` remain reserved — rejected with a
fix-it pointing at the named forms above. There is deliberately no other postfix
`?` operator: a construct that looks like Swift must either behave exactly like
Swift or not exist.

### 3.2.2 Core Control-Flow Surface

Rut keeps a small set of branching constructs with clear roles:

- `if` — the lightweight boolean branch
- `if let` — branch on "a usable value exists", binding it (Swift-identical)
- `guard` / `guard let` — fail-fast branch: the condition must be a bool, or
  `guard let` binds a usable value; `else` must terminate (Swift-identical)
- `match` — the general multi-branch construct
- `for` — bounded iteration over finite collections; `break` / `continue` are
  allowed (Swift-identical — they only shorten iteration, so the compile-time
  execution bound is preserved)

`switch` is not a language keyword. Where a traditional switch would normally be
used, Rut uses `match`.

`=>` has one uniform meaning across the language: it introduces a single-expression
body or branch result. It is not function-specific syntax.

Examples:

- `func id(x: i32) -> i32 => x`
- `get /health => 200`
- `.ok(v) => v` (match arm — Rut has no `case` keyword)

Where a construct uses `=>`, the right-hand side is interpreted as a single
expression body with implicit result/return semantics appropriate to that
construct.

`match` is the general form:

- `if` is the boolean special case users will usually prefer for simple two-way conditions
- `match` handles general value dispatch, structured variants, and richer multi-way branching
- `match const` is the compile-time form for branching on compile-time-known values

Likewise, `if const` is the lightweight compile-time boolean branch.

The current implementation covers the route-local static array subset and lowers
supported shapes by compile-time unrolling. `break`/`continue` are accepted as
direct loop-body statements, as a `guard ... else` failure path, and as
single-statement `if` branches (each branch must end the iteration with a route
terminator, `break`, or `continue`); loop-body `match` arms, `if let`, and bodies
that mix loop control with an unconditional route terminator remain absent. For
that implemented subset, see [docs/for-loops.md](docs/for-loops.md).

### 3.3 Type System

#### 3.3.1 Built-in Domain Types

HTTP concepts are native types with member functions. All implemented as runtime
C++ builtin structs — compile-time validated literals, zero-overhead access.

**IP** — IPv4/IPv6 address

```swift
let ip = req.remoteAddr              // IP
ip.isV4                              // bool — is IPv4
ip.isV6                              // bool — is IPv6
ip.isPrivate                         // bool — RFC1918 (10.x, 172.16.x, 192.168.x)
ip.isLoopback                        // bool — 127.0.0.0/8 or ::1
ip.in(10.0.0.0/8)                    // bool — CIDR containment
ip.octets                            // [u8] — 4 or 16 bytes
ip as string                         // "10.0.0.1"
IP.parse("10.0.0.1")                // IP? — implemented strict IPv4 dotted decimal
```

**Implemented IPv4 text conversion:** `IP.parse(str) -> IP?` consumes exactly
four decimal octets in 0–255, rejects leading-zero octets except `0`, and returns
nil for all other spelling, including whitespace, ports, CIDR suffixes,
shorthand/hex/octal/integer addresses and IPv6. Zero and broadcast addresses are
ordinary present values. The scalar result uses the current 32-bit,
network-order IP carrier shared with `req.remoteAddr`. The kernel reads at most
15 bytes, allocates nothing and retains no input. HIR/MIR preserve its optional
IP type through helpers, narrowing and typed `.or` fallback; RIR checks the
unwrapped string operand and `Optional<IP>` result. JIT/native compilation share
that kernel. IPv6 parsing and the remaining IP properties in the target surface
above are not supplied by this slice.

The GeoIP library in `lib/geoip.rut` uses the generic request-scoped UDP API.
Its optional build target `rut-geoip` reads the operator's MaxMind database and
listens on IPv4 loopback. A datagram contains one IPv4 address in dotted decimal.
The response contains two uppercase ASCII country-code bytes or an empty
datagram for an invalid address or missing record. The tool shares the existing
IPv4 parser and uses the pinned static libmaxminddb C library for MMDB decoding.
Only the tool links this dependency. The database mapping lives for the lifetime
of the tool process, and request handlers suspend while awaiting the reply.

**CIDR** — network range (planned typed `CIDR` / `.in(CIDR)` surface)

```swift
let cidr = 10.0.0.0/8               // CIDR literal
cidr.network                         // IP — network address
cidr.prefix                          // i32 — prefix length (8)
cidr.contains(req.remoteAddr)        // bool
cidr as string                       // "10.0.0.0/8"
```

**Implemented IPv4 CIDR matching:** `ipInCidr(ip, cidr) -> bool` is the
currently implemented builtin alternative to the planned typed `CIDR` /
`ip.in(CIDR)` / `cidr.contains(ip)` API above. It takes an unwrapped `IP` and
an unwrapped `str` (both non-optional; user bindings named `ipInCidr` shadow
the builtin). The `cidr` string must be a strict dotted-decimal IPv4 address
(`0–255` octets, no leading zeros except `0`) followed by `/` and a decimal
prefix length `0–32` (no leading zero on two-digit prefixes, no whitespace);
malformed CIDR strings return `false`. Typed `CIDR` values, literals,
`ip.in(CIDR)`, `cidr.contains(...)`, and `CIDR.parse(...)` remain unimplemented.

**Duration** — time interval

```swift
let d = 30s                          // Duration literal (also: ms, m, h, d)
d.ms                                 // i64 — 30000
d.seconds                           // i64 — 30
d.minutes                            // f64 — 0.5
// Arithmetic: d + 1s, d - 500ms, d * 2, d > 1m, d == 30s
```

**ByteSize** — data size

```swift
let b = 16kb                         // ByteSize literal (also: b, mb, gb)
b.bytes                              // i64 — 16384
b.kb                                 // f64 — 16.0
b.mb                                 // f64 — 0.015625
// Arithmetic: b + 1kb, b > 1mb, b == 16kb
```

**StatusCode** — HTTP status

```swift
let s = resp.status                  // StatusCode
s.code                               // i32 — 200
s.isSuccess                          // bool — 2xx
s.isRedirect                         // bool — 3xx
s.isClientError                      // bool — 4xx
s.isServerError                      // bool — 5xx
```

**Method** — HTTP method

```swift
req.method                           // Method
req.method == .GET                   // bool
req.method as string                 // "GET"
```

**MediaType** — content type

```swift
let mt = req.contentType             // MediaType
mt.type                              // string — "application"
mt.subtype                           // string — "json"
mt as string                         // "application/json"
```

**Time** — timestamp

```swift
let t = now()                        // Time
t.unix                               // i64 — epoch seconds
t.unixMs                             // i64 — epoch milliseconds
t as string                          // ISO 8601
now() - t                            // Duration — time difference
t + 1h                               // Time — add duration
```

**Regex** — compiled pattern

```swift
let r = re"^/api/v\d+"              // Regex literal, compile-time validated
```

**Port** — 1..65535

```swift
let p = :8080                        // Port literal
p.number                             // i32 — 8080
```

#### 3.3.2 User-Defined Types

```swift
struct User {
    id: string
    role: string
    name: string
}

struct Order {
    items: [OrderItem]
    total: f64
}

struct OrderItem {
    sku: string
    qty: i32
    price: f64
}
```

**variant** — closed sum type; `match` dispatches on cases and must be
exhaustive (all cases or a `_ =>` fallback):

```swift
variant NetError {
    timeout
    refused
    dns(string)          // case with payload
}

let e = NetError.dns("no such host")
match e {
    .timeout   => log.warn("timeout")
    .dns(host) => log.warn("dns failure", host: host)
    _          => log.warn("net error")
}
```

Case references are `.case` (short form) or `Type.case` (qualified); bare case
names are not accepted. Payload binding is single-layer.

**protocol / impl** — explicit interface conformance:

```swift
protocol Hashable {
    func hash() -> i64
}

impl User: Hashable {
    func hash() -> i64 => fnv64(self.id)
}
```

The pure `fnv32(str)` and `fnv64(str)` built-ins compute FNV-1a over the
input bytes without allocation. They return the fixed-width `i32`/`i64`
bit pattern of the hash, including values whose high bit is set; callers must
not treat the signed return as a range-checked numeric conversion.

Conformance is always explicit via `impl Type: Protocol` — never structural or
inferred. Duplicate `impl` for the same Type + Protocol pair is a compile
error. Generics, associated types, and the type-level `match` alias facility
are specified compiler-side in §11.1.4–§11.1.9; this section is only the
surface summary.

#### 3.3.3 Tuple

Ordered, fixed-size, heterogeneous collection. Compile-time known layout.

```swift
let pair = (200, "ok")                       // (i32, string)
let triple = (user, orders, stock)           // (User, [Order], Stock)

// Destructuring
let (status, msg) = pair

// Index access
let first = pair.0                           // i32
let second = pair.1                          // string
```

Used as return type for `wait()` with multiple handles. Arena-allocated,
zero heap overhead.

Runtime `forward(..., set_path: expression)` accepts an unwrapped string in
request expression scopes. Dynamic values are copied into request-owned Arena
storage before upstream connection; RIR distinguishes owned targets from the
literal fast path and rejects borrowed nonconstant operands. The runtime admits
only bounded (8192-byte) valid origin-form targets, preserves percent spelling
and explicit query bytes, and fails closed on invalid input or ownership failure.
This does not implicitly normalize routing paths or change route selection.

**Fixed POST to PUT forwarding.** An explicitly configured direct POST route may forward as PUT to a fixed
plaintext IPv4 HTTP/1 upstream. This delegates the changed upstream operation to
the gateway. The original method remains the routing and logging identity.
Only plaintext HTTP/1.1 requests with exactly one Content-Length are supported.
The body streams, and an interrupted transfer may already have delivered a
prefix to the upstream. No transaction or automatic retry is promised.

The native artifact format is version 49. Older native artifacts must be
recompiled for this layout.

Runtime `forward(..., set_body: expression)` accepts the same unwrapped-string
surface and replaces one fully buffered HTTP/1 Content-Length body before
upstream connection. The bounded helper rewrites the single Content-Length field
and body bytes in place, copies dynamic values into the request Arena, and
rejects chunked/partial/ambiguous framing or more than 65536 replacement bytes.
HTTP/2 routes apply the replacement while synthesizing the H1 upstream request
and fail closed before upstream effects; the original request and access-log
snapshot remain intact. It does not add general body streaming or form parsing
semantics.

Explicit `target_transform.mode` selects `.rawPrefix` byte replacement or
`.normalizedPrefix` URI-normalized replacement; the default `.cleanPrefix`
keeps its frozen admission contract. General modes compose with request body
forwarding, downstream TLS and response-header effects. HTTP/1 keeps streaming;
HTTP/2 general/owned-target routes buffer within the existing 16 KiB synth
budget and validate length before upstream effects, retaining buffered ownership
across timer waits and releasing it on reset. Normalization does not implicitly
change the ordinary route matcher. Old raw request snapshots are not replayable
after a general transform.

#### 3.3.4 Request Object

Request is a built-in type. Standard HTTP headers are native properties with correct types:

```swift
// Standard headers — accessed as properties, typed correctly
req.method              // Method
req.path                // string
req.remoteAddr          // IP
req.contentLength       // ByteSize (not string)
req.contentType         // MediaType (not string)
req.authorization       // string? (optional — header may not exist)
req.host                // string
req.userAgent           // string
req.origin              // string?
req.ifModifiedSince     // Time?
req.accept              // MediaType?

// Custom headers — explicit function access. (A hyphen inside a property
// name would parse as subtraction in a Swift-shaped grammar, so raw header
// names never appear as identifiers.)
req.header("X-Request-ID")   // string?
req.header("X-User-ID")      // string?
req.header("X-Timestamp")    // string?

// Setting headers
req.set("X-User-ID", "123")
req.remove("Authorization")  // remove all matching fields before upstream forwarding
// req.set and req.add accept non-optional runtime strings.

// Route parameters — path captures live in the req.params namespace,
// so a capture can never shadow a built-in property (req.path, req.host, ...)
// Route: get /users/:id/posts/:postId
req.params.id           // string (from :id)
req.params.postId       // string (from :postId)

// Query string
req.queryString         // string? — raw query string: "page=1&limit=20"
req.query("page")       // string? — first value of the parameter
req.queryAll("tags")    // Collected<str>? — ordered raw values (?tags=a&tags=b)

// queryAll requires a nonempty literal raw key: no ASCII whitespace/control bytes,
// '&', '=' or '#'. Matching is case-sensitive; percent spelling and '+' are
// not decoded. '&' separates pairs and the first '=' separates key/value;
// a bare key or empty value contributes an empty string, and '#' ends the query.
// At most 64 matching values are copied into request-owned Collected<str> storage;
// absence is a present empty collection. Malformed requests, capacity or shared
// 256 KiB arena/SlicePool exhaustion produce nil without publishing a prefix.
// Bind the read/helper result to let before guard-let/if-let narrowing: direct
// fresh reads there are rejected to avoid rematerializing an allocation.
// Read .count/.get(index) after unwrap; explicit wait routes and non-request
// callbacks reject this allocation, including helper-hidden reads. HTTP/2 uses
// its synthesized request-target view, and values survive until request reset.

// Body
req.body(User)          // parse body as User struct, error-capable
req.bodyRaw             // raw body as string, error-capable
req.bodyRaw = newBody   // replace body before forward (recomputes Content-Length)

// Cookies
req.cookie("session_id")       // string? — first matching pair
req.uniqueCookie("session_id") // string? — exactly one matching pair

// uniqueCookie requires a nonempty literal HTTP token name. It scans the original
// parsed Cookie fields using cookie() pair rules, matches names case-sensitively,
// and returns nil for zero or multiple matches; one empty value is present.
// HTTP/2 uses the same synthesized view, where Cookie fields are joined.

// Multi-value headers: getAll requires a nonempty literal HTTP token name.
// It matches case-insensitively, does not split commas, and returns an empty
// collection for absence or nil on invalid input / parsing / arena budget failure.
// Values are invocation-owned; queued header mutations do not alter this view.
// HTTP/2 uses the synthesized request view: :authority becomes Host, Cookie
// fields are joined, and the body bridge may synthesize Content-Length. Other
// repeated fields retain their order.
// Routes containing explicit wait do not support getAll yet: collection
// bindings cannot currently be safely resumed.
req.getAll("Accept")    // Collected<str>? — original field values in wire order
req.add("X-Tag", "a")   // append (doesn't replace existing)

// Request-level context — typed struct, shared across middleware and handler
req.ctx.userId          // fields from user-declared Ctx struct
req.ctx.startTime       // set by decorators, read by handler
```

The request context `req.ctx` requires a user-declared `Ctx` struct:

```swift
struct Ctx {
    userId: string
    userRole: string
    startTime: Time
}
```

The compiler verifies that fields read in a handler were set by a decorator in
the chain. Accessing an unset field is a compile error.

**Credential header reads:** `req.uniqueHeader("Name") -> str?` requires a literal,
nonempty HTTP token name. It returns a value only for exactly one occurrence,
using case-insensitive field-name matching. Duplicate identical values yield nil.
Authorization is a singleton for ordinary header reads and its property alias too;
other ordinary header reads keep first-occurrence semantics. Reads observe the
original parsed request, independently of forwarding header mutations.

#### 3.3.5 Response Object

```swift
// Simple responses
return 200                           // empty body
return 401, "custom message"         // with body string
return 200, json(data)               // with JSON body

// With headers — build response object, no { } ambiguity
let resp = response(429)
resp.set("Retry-After", "60")
return resp

let resp = response(200)
resp.set("Content-Type", "application/json")
resp.body = json(stats())
return resp

// Redirect
let resp = response(301)
resp.set("Location", "https://example.com\(req.path)")
return resp

// Multi-value headers on response
resp.add("Set-Cookie", "a=1; Path=/")
resp.add("Set-Cookie", "b=2; Path=/")

// Delete header
resp.remove("Server")
```

`response(status)` is a built-in function that creates a Response object.
A `{ }` after a status is never a header map — braces in statement position are
always code blocks. Anonymous object literals `{ key: value }` exist only as
call arguments (see §3.2.1), not as response construction.

For a configured local/static response, `response(status, body: "...")` is the
shipped literal-body form. The body is limited to 1 MiB and is published as a
non-owning view into the loaded program's RIR response-body storage; the
`LoadedProgram` keeps that RIR/module storage pinned through request dispatch,
teardown, and reload retirement. A runtime `str` body such as `req.body` is
limited to one 16 KiB `SlicePool` slice. HTTP/1 headers share the bounded output
buffer, so its effective body limit can be lower. HTTP/2 copies dynamic bodies
into stream-owned storage so they survive flow-control stalls. JSON construction
keeps its separate 8 KiB limit; dynamic `resp.body` mutation remains a separate,
resumable runtime feature.
Automatic `application/json` response headers follow typed `Json` bodies and
immutable encoded-string aliases. Mutable `str` locals do not carry that
provenance through assignment; set `Content-Type` explicitly when a mutable
string contains JSON.

Statuses that cannot carry a representation body — `1xx`, `204`, `205`, and
`304` — always serialize with no representation body on both the HTTP/1 and
HTTP/2 ordinary response paths. HTTP/1 emits `Content-Length: 0`; HTTP/2 emits
an END_STREAM HEADERS frame with no DATA and omits `content-length` for the zero
length. A configured body for one of those statuses is dropped on the wire
rather than committed; it is not a commit failure.

Ordinary HTTP/1 local publishers honor a parsed `HEAD` request by retaining the
selected response status and representation headers, including the
representation `Content-Length`, while emitting no body bytes. This applies to
JIT status/body responses, static and default responses, and ordinary local
firewall, rate-limit, request-body rejection, and JIT-failure responses. Large
configured bodies do not acquire a memory, sendfile, or TLS continuation owner
for HEAD; completion and access-log response size count the actual header bytes
sent. Route matching remains unchanged. The explicit strict-local and proxy
policies retain their own method behavior. Metrics endpoint matching and
redirect admission remain GET-only.

HTTP/2 HEAD handling is bounded to ordinary local JIT `ReturnStatus` outcomes
with a configured representation body. Immediate dispatch, deferred
request-body dispatch, and timer-resumed dispatch preserve that body's
`Content-Length` and terminate with HEADERS without DATA. The existing route
matcher still decides whether a HEAD request reaches the route. Static/default/
unmatched responses and firewall, validation, and other status-only outcomes
remain status-only. Redirect remains rejected, and proxy and strict-local
response policy are unchanged. This does not claim that all HTTP/2 response
publishers have GET-equivalent HEAD metadata.

The `body: b"..."` byte-string form is the exact-byte alternative: it decodes
`\n`, `\r`, `\t`, `\\`, `\"`, and `\xNN` to exact bytes and is limited to 4096
decoded bytes (the same bound as the failure/strict exact-byte bodies), while
`body: "..."` keeps the raw source spelling of backslash sequences. Invalid or
truncated escapes reject at parse time. The guard-failure terminator accepts the
same byte body after its status, e.g.
`guard ok else { respond 401, b"a\x00b" }`.

#### 3.3.5.1 Local Response and Forward Failure Policies (Envoy H1)

`local_response({...})` is a compiler-validated builtin for a strict, fully
specified local response — every header and the body are literal, closed
vocabulary; there is no fallback shape and no implicit header. It shares one
block grammar across three route forms:

```swift
unmatched { return local_response({
    version: .http11, status: 404, reason: "Not Found",
    content_type: "text/plain", server: "rut", date: .current,
    connection: .request, head_mode: .suppressBody, body: b"Not Found"
}) }

unmatched get { return local_response({ ... }) }        // per-method no-route
pre_route options { return local_response({ ... }) }    // pre-routing strict reply
route exact GET "/healthz" { return local_response({ ... }) }  // exact-path bypass
```

`version` (`"HTTP/1.1"` only), `status`, `reason`, `server`, `date`
(`"current"` only), `connection` (`"request"` only), `head_mode` (`"reject"`
or `"suppress_body"` — HEAD and ANY-method `unmatched`/`pre_route` policies
must suppress the body), `content_type`, and `body` (a `b"..."` byte-string
literal, ≤ 4 KiB) are each required exactly once — except `content_type`,
which the `"date_server_length"` layout below requires to be *absent*
instead (`src/compiler/parser.cc:5117-5135` drops it from the required-field
mask precisely for that layout) — subject to the per-status
closed vocabulary in `docs/language-card.md` (e.g. `status: 204` forces an
empty `content_type`/`body`).

`header_names`, `connection_header`, and `header_order` are an optional
**closed trio** added for Envoy H1 compatibility: any one present requires all
three. `header_names` accepts only `"lowercase"`; `connection_header` only
`"close_only"` (append `connection: close` immediately after `server`, and
only when the downstream connection is actually closing — unlike the default
fixed-order layout, which always sends one Connection header or the other).
Where `connection: close` falls in the overall wire order is layout-specific:
last for `"length_type_date_server"`, but followed by a trailing
`content-length: 0` for `"date_server_length"` (see the two bullets below).
`header_order` selects the wire layout:

- *(trio omitted)* — `Synthesized`, today's fixed nginx-compatible order; the
  only layout `status: 200`/`status: 204` admit.
- `"date_server_length"` — Envoy's empty-body no-route shape
  (`date, server, [connection: close,] content-length: 0`): 4xx/5xx status
  only, requires `body: b""` and `content_type` absent.
- `"length_type_date_server"` — Envoy's bodied shape
  (`content-length, content-type, date, server, [connection: close]`): 4xx/5xx
  status only, with the same `content_type`/`body` rules as the default
  layout.

`forward(..., failure_policy: {...})` and `forward(..., timeout_failure_policy:
{...})` reuse this grammar for the 502/503 response synthesized when a proxied
request never gets an upstream reply. `failure_policy` additionally admits the
same trio, but only `header_order: .lengthTypeDateServer`, and only paired
with `status: 503` and a non-empty `body` — Envoy's upstream connect-failure
representation (`docs/envoy-converter.md`). `status: 502` stays closed to the
trio-omitted `Synthesized` shape, so the pre-existing nginx-compatible 502
contract is unchanged. `timeout_failure_policy` stays `Synthesized`-only
across the full 400..599 range: no timeout shape has a recorded Envoy oracle
yet.

See `docs/language-card.md` for the exhaustive per-field/per-status grammar
and `docs/envoy-converter.md` for the byte-level Envoy oracle these layouts
reproduce.

For a policy-free HTTP/1.1 upstream timeout with no response bytes, the legacy
504 may fold committed chain-after response-header mutations using the bounded
HTTP response serializer. Invalid or overflowing mutations fail closed with
500. Policy-free HTTP/2 ordinary upstream timeouts also commit these headers
before any response bytes arrive. Explicit timeout policies, cache-only 504s,
and partial upstream responses retain their existing behavior.

When a request has been sent on an idle pooled upstream connection and that
connection returns EOF or RST before any response byte, Rut does not replay a
non-idempotent request. After the terminal receive owner has been settled, the
request instead receives its selected `failure_policy`, or the legacy closing
502 response when no policy was selected. This response is published only
before downstream response bytes or a response send owner exist; a partial or
already-started upstream response remains fail-closed.

#### 3.3.6 State Types

> **Revised 2026-07 (decisions in docs/state-types.md):** the taxonomy is
> restructured around "algorithms in Rut, primitives in the runtime".
> `Counter<K>` is deleted — token bucket / fixed window are `.rut`
> library code over `Cache` (see `examples/ratelimit.rut`). `Gauge` provides
> an exact Array-style per-shard table for in-flight counting rather than lossy
> slots.

All persistent state is declared as top-level typed containers with compile-time
capacity bounds. Inspired by eBPF maps: typed, bounded, per-shard by default.

**Cache\<K, i64>** — lossy per-key state slots (implemented; the substrate for
rate-limit algorithms written in Rut, see `examples/ratelimit.rut`).

```swift
let buckets = Cache<IP, i64>(capacity: 100000)

buckets.get(key)      // i64? — nil means "never seen OR evicted"; the two
                      // are indistinguishable by design — always handle it
                      // (blessed idiom: .or(0))
buckets.set(key, v)   // leading write before guards, waits and loops
                      // a colliding set may evict a neighbor
```

A route with explicit waits may read the cache before and after suspension.
A saved optional result retains its value or miss. Each fresh lookup resolves
the cache by declaration identity against the current shard registry. Leading
writes run once before the first yield and remain visible on cancellation.
Reject writes in resumed branches so a stale read cannot overwrite an
intervening update. See [wait-cache.rut](examples/wait-cache.rut).

Under fixed capacity there is no third option: when capacity or a collision
budget is exceeded, either the write fails visibly or old data dies (eBPF's
`HASH` vs `LRU_HASH` split). `Cache` evicts — so **never store anything in
a `Cache` whose absence yields a wrong answer** (sessions, in-flight
counts). Multi-field algorithm state can pack into the single i64 using
`bitwise.*`. Expiry is lazy (window index in the value), there is no `ttl:`.
**Hash\<IP | i64 | str, i64>** — strict non-evicting per-shard hash table
(implemented; eBPF `BPF_MAP_TYPE_HASH` model).

```swift
let counts = Hash<str, i64>(capacity: 4096)                  // default maxKeyBytes: 256
let shortK = Hash<str, i64>(capacity: 4096, maxKeyBytes: 64) // maxKeyBytes in 1..4096
let byIp   = Hash<IP, i64>(capacity: 4096)
let byId   = Hash<i64, i64>(capacity: 4096)

let v    = counts.get(key)        // i64? — nil iff absent (never evicted)
let ok   = counts.set(key, 1)     // bool — false when full or key.len > maxKeyBytes
let gone = counts.remove(key)     // bool — true if key existed and was removed
let live = counts.count           // i64  — current live entry count
```

Compile-time bounds cap `capacity` at 2,097,152 entries (≤ 256 MiB per
instance/shard), and `maxKeyBytes` is accepted only on `Hash<str, i64>` in
`1..4096` (default `256`). Storage is open-addressed with ≤ 50% load factor and
backward-shift deletion (zero tombstones). Keys are stored verbatim in
fixed-stride slots and compared byte-for-byte after a keyed hash match (zero
collision aliasing). Unlike `Cache`, `Hash` never evicts live entries:
inserting a new key into a full table or passing an oversized `str` key
(`> maxKeyBytes`) fails visibly by returning `false` while updating an existing
key at full capacity still succeeds. Reload identity includes both declaration
name and key kind (`HashKeyKind`), so changing a table's key type across a
reload binds to a distinct identity rather than reusing an incompatible table.
(The former `Hash<string, Session>` example remains retired: per-shard KV gives
wrong answers for cross-connection sessions; that use case needs
`consistent:`/`backend:` machinery.)

**Gauge** — exact indexed per-shard in-flight concurrency counter (implemented;
eBPF `BPF_MAP_TYPE_ARRAY` model, zero hashing, zero eviction).

```swift
let inflight = Gauge(capacity: 64)       // fixed capacity: 1..65536 slots

inflight.acquire(slot, limit)  // bool — increments slot iff 0 <= slot < capacity
                               //        and slots[slot] < limit; binds a lease
                               //        to the owning request/connection/stream
inflight.get(slot)             // i64? — current in-flight count (nil if out of range)
inflight.capacity              // i64  — declared slot count
```

Each successful `acquire(slot, limit)` binds a value-only lease token (up to
8 concurrent leases per connection) to the owning request/connection (HTTP/1)
or stream (HTTP/2). Completion, early return, timeout, HTTP/2 stream
completion/reset, or client disconnect releases the lease exactly once without
`defer`. Out-of-range slots, non-positive limits, or reaching the per-connection
lease cap fail visibly by returning `false`.

**LRU<K, V>** — key-value with LRU eviction when full.

```swift
let responseCache = LRU<string, CachedResponse>(capacity: 10000, ttl: 5m)

responseCache.set(key, resp)
let cached = responseCache.get(key)   // V? — hit refreshes access time
```

Optional `coalesce: true` — request coalescing (singleflight). Prevents thundering
herd on cache miss: only one request fetches from upstream, others wait for the result.
Same pattern as nginx `proxy_cache_lock`.

```swift
let cache = LRU<string, string>(capacity: 10000, ttl: 5m, coalesce: true)

get /users/:id {
    let key = "/users/\(req.params.id)"
    // miss + in-flight → auto wait for first request
    if let cached = cache.get(key) { return 200, cached }
    let resp = forward(userService, load_balance: .roundRobin, buffered: true)
    cache.set(key, resp.body)        // stores result + wakes all waiting connections
    return resp
}
```

Implementation: per-shard, single-threaded. On `cache.get()` miss with pending
in-flight request for same key, the runtime suspends the connection (adds to
intrusive linked list). On `cache.set()`, resumes all waiters with the value.
No mutex needed — single thread per shard.

**Set\<IP> / Set\<CIDR>** — exact per-shard IPv4 membership sets (implemented; `Set<string>` remains pending).

```swift
let blacklist   = Set<IP>(capacity: 100000)      // exact IPv4 host set
let trustedNets = Set<CIDR>(capacity: 1000)      // IPv4 CIDR LPM prefix set

let added   = trustedNets.add("10.0.0.0/8")      // bool (Set<IP>.add takes IP)
let matched = trustedNets.contains(req.remoteAddr)  // bool — true if any covering prefix matches
let removed = trustedNets.remove("10.0.0.0/8")   // bool — prunes and reclaims trie nodes
let total   = trustedNets.count                  // i64  — live prefix count
```

Both `Set<IP>` and `Set<CIDR>` use a preallocated exact IPv4 LPM radix trie
(eBPF `BPF_MAP_TYPE_LPM_TRIE` model) with a `2 * capacity + 4` node pool and
intrusive freelist (`Set<IP>` stores `/32` entries; `Set<CIDR>` matches any
covering prefix). There is no eviction: full capacity or malformed CIDR fails
closed returning `false`. `Set<string>` / `Set<str>` is not implemented yet.

**Rate limiting** is not a state type: GCRA token buckets and packed
fixed windows are ordinary `.rut` code over `Cache<K, i64>`. Working
examples and their real-socket parity test live in `examples/ratelimit.rut`;
`@rateLimit` remains the concise built-in form.

**Bloom\<T>** — probabilistic set, memory-efficient for large cardinalities.
No false negatives; possible false positives.

```swift
let seenRequests = Bloom<string>(capacity: 1000000, errorRate: 0.01)

seenRequests.add(key)
seenRequests.mayContain(key)           // bool — "not in" is certain, "in" may be false positive
```

Use cases: request deduplication, cache penetration defense, large-scale blacklists.

**Bitmap** — fixed-size bit array.

```swift
let features = Bitmap(size: 256)

features.set(12)                       // set bit
features.clear(12)                     // clear bit
features.test(12)                      // bool
features.count()                       // popcount — number of set bits
```

Use cases: feature flags, upstream health status, compact boolean arrays.

**Common parameters:**

| Parameter | Applies to | Description |
|-----------|-----------|-------------|
| `capacity:` | all (required) | Max entries, compile-time bound |
| `ttl:` | LRU | Entry expiry time (Cache has no ttl — expiry is lazy, packed into the value) |
| `errorRate:` | Bloom (required) | False positive rate, determines memory usage |
| `size:` | Bitmap (required) | Number of bits |
| `persist: true` | all | Preserve data across hot reload; compile error if struct layout changed |
| `consistent: true` | Cache, Set | Single-owner routing by key hash (removes shard divergence; lossy containers stay approximate); SPSC round-trip cost; compiler warning, suppress with `// rut:allow(consistent)` |
| `coalesce: true` | LRU | Request coalescing — on cache miss with in-flight request for same key, suspend and wait instead of sending duplicate upstream request |
| `backend: .redis(addr)` | — (reserved) | ⏳ Future cross-node storage; no Cache form is specified until reads have an explicit freshness/refresh contract |

**All state is per-shard by default.** Each shard owns an independent copy, single-threaded access,
zero locking. Per-shard counters are approximate (effective limit ≈ `limit × shard_count`).

**Cross-shard communication: `notify`**

`notify(shard)` targets an explicit zero-based shard index for a
`Cache<IP, i64>.set` operation.

```swift
let hints = Cache<IP, i64>(capacity: 100000)

route POST "/admin/hint" {
    guard let shard = parseInt(req.query("shard").or("")) else { return 400 }
    guard let ip = IP.parse(req.body) else { return 400 }
    notify(shard) hints.set(ip, 1)
    return 204
}
```

- The caller computes the destination as a plain `i32` or `i64` expression.
  The runtime checks that the index names a configured shard before converting
  it to the internal shard ID. A local target applies the update immediately.
- Place consecutive notifications after all guards, immediately before a
  direct return. Timer bodies also support this placement.
- Each directed pair uses a bounded SPSC ring. The sender copies the cache
  identity, declaration incarnation, IP and i64 into the ring. Each
  destination applies admitted updates in per-sender FIFO order in its own
  event loop. An invalid shard index or failed admission produces HTTP 503
  in a request handler.

**Single-owner state: `consistent: true`**

To remove per-shard divergence (all shards see one copy of the state),
declare with `consistent: true`. Operations route to the owner shard
(determined by key hash), processed sequentially — no locks, just SPSC
message round-trip. On a `Cache` this is single-owner but still
approximate (see below); exact global limiting is future work.

```swift
// rut:allow(consistent)
let ownerBuckets = Cache<IP, i64>(capacity: 100000, consistent: true)

get /api/*path {
    // Compiler generates: hash(remoteAddr) → owner shard → SPSC send → yield → receive
    let tat = ownerBuckets.get(req.remoteAddr).or(0)
    // ... GCRA over tat (see examples/ratelimit.rut)
    return forward(userService, load_balance: .roundRobin)
}
```

`consistent: true` on a `Cache` removes per-shard divergence (one owner
shard holds the state) — it does NOT make the state exact: the slot table
stays lossy (a colliding `set` can still evict a bucket, and `.or(0)`
restarts it), and a read-modify-write built from separate `get`/`set`
round-trips can interleave between shards, losing updates. Exact global
limiting needs a strict (visible-failure) table plus an owner-shard atomic
update primitive — both future work; until then `consistent:` Cache is
"single-owner, still lossy".

Cost: 1 SPSC round-trip when current shard != owner shard (local ops are free).
Compiler emits a warning — user must acknowledge with `// rut:allow(consistent)`.

**Three-tier cost model:**

| Mode | Declaration | Cost | Consistency |
|------|-------------|------|-------------|
| per-shard | default | zero | approximate |
| explicit notification | `notify(shard) expr` | 1 SPSC write for a remote target | eventual, targeted |
| consistent | `consistent: true` | 1 SPSC round-trip | single-owner (lossy containers stay approximate) |

Remote operations use SPSC message passing with relaxed stores and
release/acquire publication on the queue tail pointer.

**Cross-node state: `backend:` parameter (⏳ future)**

Per-shard and cross-shard state only works within a single Rut process.
`backend:` is reserved for a future external-storage design; it is not a
blessed Cache declaration today. In particular, a local-first Redis cache
without a TTL, invalidation, or refresh bound could serve stale limiter state
indefinitely. The syntax and cost model stay unspecified until that freshness
contract and the required atomic read-modify-write behavior are defined.

##### 3.3.6.1 State Failure and Ordering Semantics

The state APIs above need explicit failure behavior. Without this, the syntax is
clear but the contract is underspecified.

**Ordering**

- Operations issued by one shard to one destination shard are processed in send order
- Callers that require per-key ordering send that key's operations from the
  same source to the same destination

**Queue pressure**

- A full or closed cross-shard queue fails the operation for that request path

**`consistent: true`**

- A consistent operation either completes on the owner shard and returns its result, or fails the request-visible operation
- Timeouts on cross-shard round trips must surface as runtime failures, not stale success
- Reads and writes routed through the owner shard observe owner-shard program order

**External backends**

- `backend:` changes the consistency model from purely in-process semantics to backend-mediated semantics
- Any future `backend: .redis(...)` contract must surface write-through failure to the request unless it explicitly documents degraded-local mode
- Reads may be satisfied from local cache only while an explicit TTL, invalidation, or refresh rule proves the entry fresh; because Cache has no such rule today, no backend Cache form is currently valid

**Reload / shutdown**

- Hot reload must not silently discard acknowledged consistent operations
- In-flight `notify` operations may be dropped during shutdown.
- A queued Cache update is valid across compatible reloads. If the declaration
  is removed or its capacity changes, the destination discards updates for the
  old incarnation.
- Persistent state schema incompatibility remains a compile-time reload rejection, not a best-effort migration

These rules are deliberately conservative. They keep the language contract tighter
than the current implementation so runtime shortcuts do not accidentally become
part of the public semantics.

#### 3.3.7 Error Handling: values, nil, error, and guard

No exceptions. No try/catch. Rut is primarily a value-flow language: most ergonomic
syntax works in terms of values and `nil`, not explicit `Result<T, E>` plumbing in
ordinary user code.

The language still has a standard built-in `Error` type. A function that can produce
an `error(...)` value is error-capable, and the compiler may normalize such code in
HIR to `Result<V, Error>` internally. That normalized form is mainly for compiler
semantics, analysis, and lowering, not the default surface syntax that ordinary
users are expected to write every day.

**Nil vs Error**

- `nil` means "there is no usable value here"
- `error(...)` carries failure information

In surface value-flow syntax, errors are treated as producing no usable value. The
short forms therefore work on the value channel and naturally see failure as `nil`.
Users who care about the precise error reason enter an explicit error-handling path
with `guard` (and later possibly `match`).

**Value-flow surface**

| Syntax | Meaning |
|--------|---------|
| `x.or(default)` | provide a fallback when no usable value exists |
| `if let x = expr { ... }` | branch on and bind a usable value |
| `guard let x = expr else { ... }` | bind usable value or terminate |
| `x == nil` / `x != nil` | bare presence test |
| `a \| f(_, ...)` | pipeline over the usable value channel |

These operators intentionally optimize for the common case: keep the normal logic
flowing without forcing local `if/else`, `match`, or `guard` at every step.

That means a pipeline or optional-style expression may ignore detailed error causes
and simply continue in terms of "value present" vs "value absent":

```swift
let name = req.query("name").or("anonymous")
let parts = req.path | trimPrefix("/api", _) | split(_, "/")
let user = findUser(id).or(GuestUser)
let userName = user.profileName.or("guest")
```

Pipeline and UFCS have distinct blessed roles — they are not two spellings of
the same thing:

- **UFCS chaining** (`a.f().g()`) when the value flows into the **first**
  parameter of each step
- **`|` pipeline** when the value lands in a **non-first** position (explicit
  `_` placeholder makes the position visible) or when value-channel
  short-circuiting across stages matters

`|` follows the shell-pipe intuition, and in expression position it means
**pipeline only** — bitwise operations live in the built-in `bitwise` namespace
(`bitwise.or(a, b)` etc., §3.2.1), so there is no second reading to confuse it
with. (`get|post` in route
position is a method union — a different syntactic context that never overlaps
with expressions.) The right-hand side must be a call containing a `_` / `_N`
placeholder; anything else is a compile error with a fix-it. The mandatory
placeholder means a pipeline stage always shows where the value lands.

When a caller needs to care about the failure reason rather than just the absence
of a usable value, they should switch to explicit handling:

```swift
guard let user = req.body(User) else {
    log.warn("bad body")
    return 400              // in a handler; inside middleware: respond 400
}
```

`guard let` is therefore the main bridge from the ergonomic value-flow world into
the explicit failure-handling world.

Tuple values remain ordinary values. Numbered placeholders such as `_1` and `_2`
only project tuple slots; they do not introduce a separate error model.

**`if let` / `guard let` — the only binding forms (Swift-identical)**

Rut keeps the binding surface exactly as Swift users expect:

- `guard <expr> else { ... }` requires a **bool** condition. A non-bool
  expression in guard position is a compile error — there is no implicit
  truthiness and no implicit narrowing of a bare value.
- `guard let x = expr else { ... }` binds the usable value of `expr` (whether
  `expr` is optional or error-capable) or runs `else`, which must terminate
  control flow (`return`, `respond`, `continue`, or `break`).
- `guard let x else { ... }` is the Swift 5.7 shorthand for
  `guard let x = x else { ... }` — rebinding an already-bound optional name.
- `if let x = expr { ... }` (and the `if let x { ... }` shorthand) is the
  branching form of the same rule.
- Neither form implicitly unwraps optional payloads *inside* the bound value.

Both forms treat "failed with `error(...)`" and "`nil`" uniformly as "no usable
value" — one binding idiom covers both channels. When a caller needs to
distinguish *which* error occurred, they should use `match` rather than trying
to overload `guard` with pattern semantics.

**`or(...)`**

`or(...)` is the standard value fallback operation:

- if a usable value exists, return it
- if the expression yields `nil`, return the fallback
- if the expression fails with `error(...)`, also return the fallback

Examples:

```swift
let page = req.query("page").or("1")
let n = parseInt(raw).or(0)
let user = findUser(id).or(GuestUser)
let name = user.profileName.or("guest")
```

`or(...)` is deliberately value-oriented. It does not expose or classify the error.

**Runtime bugs**

Out-of-bounds access and similar programming bugs are not modeled as ordinary
`error(...)` values. They remain runtime faults. Integer division by zero is the
exception: it has a defined result (`0`, see §3.2.1) because a hardware fault
would kill the whole shard process.

#### 3.3.8 Compile-Time Constants

`const` declares a value that **must** be computed at compile time. The result is
embedded directly in the binary. No runtime cost.

```swift
const secretHash = sha256(env("STATIC_SECRET"))  // ⏳ hash const-evaluation
const jwtPublicKey = env("JWT_PUBLIC_KEY")
const maxItems = 100
const apiPrefix = "/api/v1"
```

`const` expressions can only contain: literals, `env()`, pure functions (sha256,
base64, string operations), and other `const` values. I/O is a compile error:

```swift
const x = sha256(env("KEY"))              // ⏳ pure, but hash const-evaluation is not implemented
const y = get http://config/value         // ❌ compile error: I/O in const
```

`let` without `const` is also evaluated at compile time when possible — the
compiler optimizes pure expressions automatically. `const` is an explicit
assertion: "this must be compile-time; error if it can't be."

#### 3.3.9 Control Flow Constraints

Rutlang guarantees bounded execution — every handler has a finite execution bound
at compile time. This prevents a buggy handler from stalling a shard.

- **`let`** — immutable binding (default).
- **`var`** — mutable binding, **handler-local only**. Not allowed at top level.
  Protects share-nothing: no global mutable state, no cross-shard mutation.
- Named route tuple bindings cannot capture mutable locals; copy a scalar into an
  immutable `let` first, then use that snapshot in the tuple.
- Runtime range handlers evaluate local declarations, assignments, and loop steps
  in source order; a binding after an assignment or bounded loop observes that
  predecessor state. Guard-success bindings are available only on the success edge.
  Recover fallible local initializers explicitly in runtime-ordered handlers.
- **`for ... in` only** — iterates finite collections (arrays, struct fields). No `while`, no `loop`.
- **`break` / `continue` allowed** — Swift-identical loop control. They only
  shorten iteration, so the compile-time execution bound is unaffected.
- Static-array loop bodies currently reject assignments to outer `var` bindings.
  Runtime range bodies must retain a reachable loop backedge; bodies whose paths
  all return or break, range-loop `match`, and compound timer-if branches are
  rejected until those control-flow paths are lowered explicitly.
- **No recursion** — all functions inline at compile time. A function calling itself is a compile error.
- **No closures** — no first-class functions, no callbacks. Keyword-specific trailing blocks (e.g., `websocket { message in }`) borrow Swift's trailing-closure surface but are compile-time constructs, not runtime closures.

```swift
// var — handler-local mutable variable
get /api/data {
    var score = 0                          // ✅ local, supported scalar/value types
    var msg = "violations:"
    if input.matches(re"(?i)UNION\s+SELECT") {
        score += 5
        msg = "\(msg) sql_injection"
    }
    guard score <= 10 else { return 403, msg }
    return forward(userService, load_balance: .roundRobin)
}

// ❌ top-level var — compile error
var globalCounter = 0                      // ERROR: var not allowed at top level

// OK — bounded iteration over array
for item in order.items {
    guard item.qty > 0 else { return 400 }
}

// Compile error — while not supported
while queue.hasNext() { ... }

// Compile error — recursion not supported
func foo(_ req: Request) {
    foo(req)    // ERROR: recursive call detected
}
```

**`defer` — cleanup on any exit path:**

`defer` registers a statement to execute when the handler exits, regardless of
which `return` is taken. Multiple `defer` statements execute in reverse order (LIFO).
Inspired by Go/Swift/Zig.

```swift
get /api/data {
    activeConns.incr(req.remoteAddr)
    defer activeConns.decr(req.remoteAddr)     // runs on ANY exit

    let start = now()
    defer log.info("done", duration: now() - start)  // runs after decr (LIFO)

    guard req.authorization != nil else { return 401 }   // defer still runs
    guard req.contentLength <= 1mb else { return 413 } // defer still runs
    return forward(userService, load_balance: .roundRobin)                        // defer still runs
}
```

Compiler inlines `defer` statements at every `return` site. No runtime stack,
no allocation — pure compile-time code duplication.

### 3.4 Syntax

#### 3.4.1 Listening, TLS, and Upstream

**Listening**

The current compiler accepts one top-level `listen :<port>` declaration for a
cleartext IPv4 wildcard listener; `<port>` is `0..65535` (`0` requests an
ephemeral port). Listener metadata is fixed at process startup and is not part
of hot-reloadable route state. Multiple listeners, concrete addresses, IPv6,
TLS, and listener options remain future work.

```swift
// Simple
listen :80

// With connection-level security (anti-DDoS / slowloris)
listen :443 {
    maxConns: 100000             // global max connections
    maxConnsPerIP: 256           // per-IP connection limit
    headerTimeout: 10s           // header must arrive within this
    bodyTimeout: 30s             // body must arrive within this
    idleTimeout: 60s             // keep-alive idle timeout
    maxHeaderSize: 8kb           // max total header size
    maxHeaderCount: 100          // max number of headers
    maxUrlLength: 4kb            // max URL length
    minRecvRate: 1kb/s           // close connections slower than this
    strictParsing: true          // reject ambiguous HTTP (anti-smuggling)
}

// Internal port for metrics/admin
listen :9090

// PROXY Protocol — parse HAProxy PROXY v1/v2 to get real client IP behind L4 LBs
// After parsing, req.remoteAddr reflects the original client IP, not the LB's IP
listen :443, proxyProtocol: true
```

**TLS Certificates (SNI)**

TLS certificate declarations are top-level, separate from routing. The compiler generates
an SNI callback table from these declarations. Priority: exact domain > wildcard > default.

```swift
// Per-domain certificates — compiler builds SNI lookup table
tls "api.example.com",   cert: env("API_CERT"),      key: env("API_KEY")
tls "admin.example.com", cert: env("ADMIN_CERT"),     key: env("ADMIN_KEY")

// Wildcard — matches *.example.com not matched by an exact entry
tls "*.example.com",     cert: env("WILDCARD_CERT"),  key: env("WILDCARD_KEY")

// Default — used when SNI doesn't match any domain, or client sends no SNI
tls default,             cert: env("DEFAULT_CERT"),   key: env("DEFAULT_KEY")

// Single-domain shorthand (when only one cert is needed)
tls cert: env("CERT"), key: env("KEY")

// OCSP stapling — runtime periodically fetches OCSP response from CA,
// staples it in TLS handshake for client certificate revocation checking
tls "api.example.com", cert: env("CERT"), key: env("KEY"), ocsp: true
```

**Global Defaults**

Shared configuration inherited by all routes. Per-upstream or per-proxy values override.

```swift
defaults {
    forwardBufferSize: 16kb      // per-connection forward buffer size
    clientMaxBodySize: 10mb      // default max body size
    compress: .auto(             // response compression
        types: [text/html, text/css, application/json, application/javascript]
        minSize: 256b
        level: 4
    )
    errorPages: "/var/www/errors/"   // custom error pages: {dir}/{status}.html
    tracing: .otlp(endpoint: "http://collector:4318")  // or .zipkin(...) or .off
    cache: .auto(capacity: 10000, maxSize: 10mb)       // RFC 7234 auto caching
}
```

**Error pages:** when a handler returns status >= 400, runtime looks up
`{errorPages}/{status}.html`. If found, serves its content as response body.
If not found, sends default plain text. One line config, zero Rutlang code.

**Request priority:** under high load, the runtime can shed low-priority requests
first. Configured via `@priority` decorator on routes or groups:

```swift
route {
    @priority(.high)
    api.example.com/payments { ... }

    @priority(.normal)                    // default
    api.example.com/users { ... }

    @priority(.low)
    api.example.com/analytics { ... }
}
```

When the accept queue or per-shard connection count exceeds a threshold, the runtime
rejects new `.low` priority connections with 503, then `.normal` if load continues.
`.high` priority routes are shed last.

Compression is applied automatically based on `Accept-Encoding` header and
the `types` list. To opt-out for a specific route (e.g., already-compressed
images or streaming responses), use `compress: .off` in the response:

```swift
get /files/:id {
    forward(storageService, load_balance: .roundRobin, compress: .off)          // skip compression for this proxy
}

get /images/*path {
    read(root: "/var/www/images", compress: .off)  // images are already compressed
}
```

**Upstream**

```swift
let users = upstream {
    "10.0.0.1:8080", weight: 3
    "10.0.0.2:8080"
    health: .active(get: "/ping", every: 5s)              // active — timer probes
    health: .passive(failures: 5, recover: 30s)            // passive — mark unhealthy after consecutive errors
    breaker: .consecutive(failures: 5, recover: 30s)
    retry: .on([502, 503, 504], count: 2, backoff: 100ms)
    connectTimeout: 3s           // override default
    readTimeout: 30s             // per-upstream read timeout
    sendTimeout: 10s             // per-upstream send timeout
    keepalive: 64                // max idle connections per shard
}

// Upstream with mTLS — present client cert when connecting
let internalService = upstream {
    "10.0.0.5:8443"
    tls: .mtls(cert: env("CLIENT_CERT"), key: env("CLIENT_KEY"), ca: env("CA_CERT"))
}

let orders = upstream { "10.0.1.1:8080" }
```

**Implemented HTTP/1.1 HTTPS upstreams:** an upstream's existing `tls` block
also applies with omitted `protocol` or `.http11`. It requires explicit `ca`
and `server_name`; optional `cert`/`key` must be provided together for mTLS.
No insecure verification, system-CA fallback or protocol downgrade is provided.
HTTP/1 and HTTP/2 clients may forward ordinary requests to this origin.

A shard-local SlicePool sidecar links the logical request to a dedicated
Connection slot. The transport owns its socket, TLS context/SSL and all I/O
buffers; the existing backend close ledger retains kernel-visible storage until
cancellation completions drain. Outbound plaintext is copied into the transport's
send slice before submission so request/config retirement cannot invalidate an
in-flight TLS write. Handshake completion is published only after chain,
hostname/IP and H1 ALPN verification, before forwarding any request bytes.
Epoll uses the existing socket BIO; io_uring uses TlsEngine with bounded
single-shot ciphertext receives and its existing ciphertext-send ownership.
Raw splice/relay paths and plaintext idle-socket reuse exclude this transport.
TLS contexts live through SSL destruction; all state remains shard-owned.

This first HTTPS transport closes its origin session at request retirement;
idle TLS pooling is a separate follow-up. Existing HTTP framing, streaming,
request-buffer limits and ordinary upstream timeout behavior remain in effect.
Explicit `response_read_timeout` profiles require parent-owned kernel receive
identity and therefore fail closed before origin contact on this transport.
H1-to-H1 WebSocket TLS is not enabled by this ordinary-forwarding path.

**Implemented native gRPC gateway path:** the current frontend accepts
`upstream greeter { host: "127.0.0.1", port: 50051, protocol: .http2 }` and
`route POST "/package.Service/Method" { return forward(greeter, load_balance: .roundRobin) }`.
`protocol` is an upstream configuration field, not a new keyword. Its closed
selectors are `.http11` (default) and `.http2`. HTTP/2 uses prior-knowledge
h2c by default; the implemented `tls: { ca: "...", server_name: "..." }`
configuration enables verified TLS with h2 ALPN. Adding paired `cert` and `key`
paths enables mTLS. This does not implement the target `.mtls(...)` syntax above.

The host application may pre-bind the endpoint and declare only
`upstream greeter { protocol: .http2 }`. At publication, the declaration must
match a pre-bound upstream slot in declaration order; protocol and health
metadata are applied to that slot while its existing address remains intact.
An addressless declaration without a matching pre-bound slot is rejected.

The `.http2` forwarding path accepts native gRPC over downstream h2c or TLS/h2.
Upstream TLS always verifies the certificate against the explicitly configured
CA file and the DNS name or IPv4 address in `server_name`. DNS names also set
SNI; h2 ALPN is mandatory, with no plaintext or HTTP/1 fallback. Client identity
requires both a certificate chain and a matching private key. CA and identity
files are loaded on the cold path when a new upstream session is established;
the resulting OpenSSL context belongs to that session. Pooled sessions retain
their context and pinned configuration epoch until teardown. Certificate/file/
handshake/ALPN failures map to UNAVAILABLE without replay. io_uring uses the
existing owned ciphertext buffers and client-state TlsEngine; readiness backends
use the existing socket BIO with `SSL_do_handshake`. An epoll re-arm drains any
plaintext retained inside OpenSSL after an SSL_write-driven client handshake,
so buffered SETTINGS do not wait for a nonexistent socket readiness event.
SSL is freed before its session-owned BIO methods; kernel send buffers retain
the existing cancellation/retirement lifetime.
It streams all four RPC shapes without decoding protobuf, preserving metadata,
compressed payloads and trailers. A shard pools upstream HTTP/2 sessions by
pinned configuration, upstream and backend. Each RPC selects a backend and gets
an independent upstream stream ID; multiple downstream connections may share a
session. A connection that receives GOAWAY stops accepting new RPCs while
accepted RPCs drain. Calls rejected or interrupted by an upstream are not
silently replayed.

HTTP/2 parsing reserves room for the next complete receive after compacting
incomplete input. If the remaining tail space is below 16 KiB, the connection
promotes its receive buffer to one 256 KiB bulk slice. A legal 16 KiB DATA frame
can otherwise leave nonzero but insufficient space for the next io_uring
provided-buffer completion. Complete small requests keep their ordinary receive
slice. Input buffered while a downstream send is pending uses the same headroom
guard without parsing or altering that send. Allocation failure closes the
connection while its original compacted slice remains owned.

Per-RPC queues use the existing bulk SlicePool. Each queue is bounded by the
65,535-byte stream receive window; window credit returns when bytes move into
owned send buffers. Kernel sends never borrow an RPC queue, so reset/deadline/
close can reclaim RPC storage without an outstanding send referencing it.
Sessions support up to 64 active streams and 16 KiB header blocks; streamed
message length is independent of queue capacity. Cancellation maps to the
upstream stream, and `grpc-timeout` uses the existing precise timers with
millisecond resolution. Upstream connection failures map to UNAVAILABLE;
expired deadlines to DEADLINE_EXCEEDED. Configuration epochs remain pinned by
active/pooled sessions until teardown.

Native gRPC telemetry is per RPC, independent of the connection-level HTTP
request counters. `rut_grpc_started_total` counts admitted exchanges,
`rut_grpc_active` tracks exchanges until retirement, and
`rut_grpc_completed_total{grpc_status="0"..."16"}` counts final statuses.
`rut_grpc_duration_seconds` measures admission-to-retirement lifetime, including
backpressure, with 64-bit microsecond samples for long-lived streams. Invalid,
duplicate or missing backend status metadata is observed as UNKNOWN; metadata
is still forwarded unchanged. Locally generated errors override backend status.
Client resets and disconnects before completion are observed as CANCELLED.
Completion here means final trailers have entered downstream-owned output,
not that the remote client has acknowledged delivery.

Each exchange owns its access-log path/upstream snapshot so HPACK reuse and
multiplexing cannot overwrite another RPC's metadata. The existing access-log
ring records HTTP status 200 plus a separate `grpc_status` text field, RPC
lifetime (the separate upstream-latency field remains zero), received request
DATA bytes and response DATA bytes staged downstream
(including gRPC framing, excluding HTTP/2 frames). Paths over 128 bytes use the
existing explicit over-limit marker. Logs share the existing overflow policy;
RPC completion accounting does not depend on successful log publication.
Metrics use bounded status labels, with service/method paths available in logs
rather than unbounded client-controlled Prometheus labels. Pre-admission
rejections retain the existing HTTP error path and are not counted as admitted
RPCs. The source live-log writer retains its configured bytes-only output.

Header-only route handlers can forward gRPC. Body-dependent handlers,
HTTP/1-specific forwarding policies, gRPC-Web, JSON transcoding and gRPC
health checks remain outside this path. The frontend rejects
`.http2` combined with the HTTP/1 health-check configuration. See
[examples/grpc.rut](examples/grpc.rut) and the language card.

**Forward-site load balancing**

Backend membership and connection configuration belong to `upstream`. Backend
selection belongs to each `forward` call. A shared backend set can therefore
serve routes with different selection policies:

```swift
upstream api {
    backends: ["127.0.0.1:9001", "127.0.0.1:9002"]
}

route GET "/catalog" {
    return forward(api, load_balance: .roundRobin)
}

route POST "/jobs" {
    return forward(api, load_balance: .leastRequests)
}
```

HTTP/1 forwarding and HTTP/2 streams forwarding to HTTP/1 origins share a
connect-establishment failover budget of at most three distinct endpoints.
HTTP/2 retains the stream-owned policy, hash digest, synthesized request,
configuration epoch and upstream admission slot while replacing the failed
endpoint/socket. Failover stops before request transmission and does not replay
HTTP status errors, response resets or timeouts. See
[upstream connect failover](docs/upstream-connect-failover.md) for ownership,
selection and verification boundaries.

`load_balance` is an ordinary named argument, not a new keyword. Its value has
a closed policy type; its vocabulary is `.roundRobin`, `.leastRequests` and
`.consistentHash`. The compiler requires this argument at every `forward` call; legacy
`forward(api)` is rejected, including for single-backend upstreams.

`upstream api { backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1] }`
binds each endpoint key to its relative weight (literal 0–65535) using Swift
dictionary literal syntax. Existing string arrays assign weight 1 to every backend.
Dictionary entries preserve declaration order; duplicate keys, mixed array/dictionary
entries, empty collections and invalid weights reject. There is no separate `weights`
field. Zero disables a target during selection, health fail-open, and retry.
Forwarding to an all-zero pool returns HTTP 503. In HTTP/1 handlers,
`wait(upstream(api).connect())` uses ordinary round-robin with health fail-open
among enabled targets and ends the request with HTTP 503 before opening a
socket if none is enabled. Smooth weighted round-robin uses fixed
shard/site-local credits; least-requests compares exact active/weight ratios
and applies weighted tie-breaking. Credits reset whenever the eligible set
changes. The static pool supports at most 16 IPv4 backends. The per-configuration scheduling
table is mapped on the cold path, with 64 independent shard rows; the 16-slot layout
uses 4,587,520 bytes (4,480 KiB) when upstreams exist and adds 3,232 KiB versus eight slots.
No request-path allocation or cross-shard mutation is introduced. New RCU configurations begin at zero. Native artifact version
19 records the new layout and rejects earlier artifacts for recompilation.


Backend rotation normalizes a saved cursor against the current nonempty
pool once per selection. Each full pass visits every slot exactly once.
The sixteen possible slots map to individual mask bits. The maximum configured
or healthy weight is 16 × 65,535, and the capacity threshold compares exact
integer products. Strict selection requires a healthy candidate. Fail-open
selection can reuse ready, enabled candidates when none are healthy.

HTTP health probes measure the formatted IPv4 address and port or the
configured Host value before writing. The request builder checks the path,
header count and field lengths against their storage and checks the complete
wire length against the remaining slice. A short slice receives no partial
request.

Consistent hashing uses weighted rendezvous hashing with deterministic integer
Q32.32 exponential-race costs, HMAC-SHA256 key digests and SHA256 endpoint scores.
It reuses the existing eligibility mask, excluding zero-weight, unavailable,
saturated and already attempted targets. Endpoint identity consists only of the
network-order IPv4 address and port. A request-owned digest is copied with H2
pending/async forwarding state; retries retain the digest and the pinned RCU
configuration. No new per-shard cursor, ring, allocation or external library is
required. `hash_key` and `hash_seed` are required named arguments only for this
policy. Seeds are immutable compiled constants; native ABI 23 carries the new
operation and forwarding metadata. See
[the complete design](docs/consistent-hash-design.md) and
[language contract](docs/language-card.md) for key validation and protocol limits.

Active HTTP probes use the existing upstream `health_check` object on both Linux
backends. io_uring uses one-shot receives into probe-owned slices, immutable
address bytes in the otherwise-unused send slice, and the existing exact-episode
retirement ledger for close/cancel retry. The per-target in-flight guard is
released with slot reclamation, after every target/cancel completion. Probe
callbacks do not refresh the absolute upstream deadline or change client metrics.
Each sweep is bounded to 32 issues and reserves 64 client slots plus backend
submission headroom (16 SQ entries on io_uring). Drain suppresses new probes.
Pointer plus configuration identity rejects old verdicts after reload/address
reuse. Each shard tracks consecutive probe outcomes per target. The optional
`failure_threshold` and `success_threshold` fields range from 1 to 255 and
default independently to 1. Each completed probe resets the opposite streak.
Alternatively, active checks may use independent `tcp_failures`, `timeouts`,
and `http_failures` thresholds (0–255); zero and omitted classes are neutral,
and at least one must be nonzero. This mode excludes `failure_threshold` and
never increments the legacy shared failure counter; a healthy verdict still clears
the existing passive cooldown. TCP probes reject nonzero HTTP thresholds, and
classified HTTP probes require final healthy statuses. Transport and protocol errors,
actual deadlines/socket timeouts, and unexpected complete final HTTP statuses
advance their respective class; a healthy probe clears all class counters.
Unexpected final statuses outside a configured `unhealthy_statuses` list remain
neutral. Native artifact version 41
carries the threshold layout.
An active verdict changes when its threshold is reached. Business connections
do not progress these streaks, and config replacement clears them. All-ejected
fail-open remains the default selection contract. HTTP/2 and gRPC health
protocols remain absent. See [scope and tests](docs/kong-active-health.md).

An upstream may set `connect_timeout` to 1–63 whole seconds for fresh
ordinary HTTP/1 forwarding TCP connects to plaintext or verified HTTPS origins on
Linux epoll and io_uring.
Expiry records a passive timeout. A fully buffered request can retry a distinct
eligible backend within its connect attempt budget after the timed-out connect
is retired. An incomplete request, a disconnected client, exhausted budget,
failed retirement, or unavailable backend closes without a response. For HTTPS the
deadline ends at TCP completion before TLS handshake. Completed
connect failures retain their normal attempt budget. Other protocols and
explicit connect waits retain existing timing. Native artifact version 29
records the setting.

For an HTTP/1 TLS active probe, `https_sni` selects a bounded DNS name for
both SNI and certificate verification. The probe copies the upstream TLS spec
before overriding its name, retaining the same trust and client credentials;
ordinary traffic, the dial address and HTTP Host retain their own settings.
Plaintext, TCP and HTTP/2 probes reject this field.

An active `health_check` may set `require_initial_success: true` (default
false). Each shard starts every backend pending in a new configuration generation.
Only a consecutive active probe success streak reaching `success_threshold` latches
readiness; business connects never do. Pending backends are excluded from selection,
retries, explicit connects and fail-open fallback. Their configured weight remains
in the capacity denominator but is excluded from its healthy numerator. After
readiness, normal ejection and fallback semantics apply; reload resets the latch.
This applies to the supported TCP, HTTP and verified HTTPS probe modes. Native
artifact version 33 provisionally records the configuration field.

Static backup targets are opt-in: `failover: ["127.0.0.1:9002"]` names a
nonempty subset of explicit `backends` by normalized IPv4 address and port.
All configured endpoints must have distinct normalized addresses; duplicate or
unknown entries are rejected, and each tier must contain at least one
nonzero-weight target. The healthy-weight floor is evaluated over all enabled
targets first. Selection uses healthy regular targets while any exist, even if
already tried; only when none are healthy may healthy backup targets be
selected. Ejected and zero-weight targets are never used by this policy.
The existing connection attempt limit applies. Recovery immediately restores
regular preference. `roundRobin` and `leastRequests` are supported;
`consistentHash` cannot be combined with failover. The native payload version
changes with this feature; existing native artifacts must be recompiled.

An upstream can set `minimum_healthy_weight_percent` from 0 to 100. A positive
threshold requires the sum of healthy enabled weights, multiplied by 100, to
meet or exceed the total enabled weight multiplied by the percentage. Active
and passive ejections both count. Retry exclusions affect target selection
while leaving the capacity calculation unchanged. New forwarding and direct
connects return 503 when capacity is insufficient. A retry that cannot select
another target follows the previous failure path. Retired configurations can
drain established requests. A current target with an enabled threshold ignores
late connect results from a retired configuration. The default of 0 preserves
fail-open selection and the existing handling of passive results.
Native artifact version 22 records the minimum healthy weight percentage.
An optional health-check `host` specifies a validated HTTP authority of at most
260 bytes, preserved on the wire; syntactic port 0 is accepted. Omission uses the selected numeric backend
address and port. It is rejected for TCP probes and does not affect TLS SNI or
certificate verification. Native artifact version 31 owns and records this authority.

An upstream may set `connect_attempts: N` to allow 1 through 8 fresh TCP
connection attempts for HTTP/1 upstream forwarding, including the first attempt.
This applies to both HTTP/1 and HTTP/2 downstream clients.
The default is 3; attempts are also limited by available distinct backends.
Only failed connects before sending a request are retried. Backend eligibility,
health capacity, and existing policy exclusions still apply. This does not alter
HTTP/2 or gRPC upstream forwarding or explicit `connect()`. Pooled-connection
replay retains its existing rules; if its fresh reconnect fails, subsequent
backend selection uses this budget.
Native artifact version 26 records the upstream connect-attempt budget.

A route may declare `@requestBodyLimit(max: 4kb)` to enforce a positive
ByteSize limit before executing its handler or contacting an upstream. A validated
Content-Length above the limit receives 413. HTTP/1 Transfer-Encoding receives
411 and rejected HTTP/1 connections close. HTTP/2 requests with an open stream and
no Content-Length receive 411; an END_STREAM request without a length is empty.
HTTP/2 rejection is stream-local. Omission leaves the route unlimited. Values
must fit 1 through 4294967295 bytes. Native artifact version 28 records the
combined connect-attempt and route metadata layout; older artifacts (including
version 27) must be rebuilt.

An active `health_check` may set `concurrency` to 1–8 to bound in-flight
probes per upstream per shard, including cancellation drain and guards retained
across reload. Omission retains the existing schedule. Each target keeps its
own cadence and deferred targets rotate fairly under the cap. Global sweep and
resource limits still apply. Native artifact version 36 requires rebuilding
older artifacts.

Active HTTP/HTTPS `health_check` supports optional static `headers: { "X-Probe": "ready" }`.
It accepts at most eight distinct case-insensitive names, each an HTTP token of at most
63 bytes, and one value per name of at most 255 bytes (empty is allowed). Thus the
aggregate name and value bytes are at most 2544. Values reject control bytes except
horizontal tab; values use normal string literal escapes. Host, User-Agent, Content-Length, Transfer-Encoding, Connection,
Keep-Alive, Proxy-Connection, TE, Trailer and Upgrade are reserved. TCP checks reject
this field. These headers are sent only on probes; the existing `host` option still
controls the probe Host authority.

An active `health_check` may also set `unhealthy_interval: 2s` using the same
positive duration bounds as `interval`. For a positive `interval`, the first check uses `interval`.
After each issued probe, the next due time uses `unhealthy_interval` while
that backend has a latched active or passive unhealthy verdict, and `interval`
otherwise. The legacy timed connect cooldown alone does not select the unhealthy
interval. Zero-weight, in-flight, and locally deferred probes do not advance the
per-backend schedule. Probe issuance remains subject to the per-sweep budget and
one-second sweep resolution. Omission preserves the existing upstream-wide
schedule. Reload resets schedules and verdicts. Native artifact version 34
requires rebuilding older artifacts.

With an enabled compatible `passive_health` policy, `interval: 0s` and a positive
`unhealthy_interval` enable recovery-only probes. Healthy backends receive no
synthetic probes. A latched unhealthy backend is probed on the next sweep and
then at the unhealthy cadence until the active success threshold restores it.
`require_initial_success: true` is invalid in this mode. Existing probe limits,
in-flight guards, one-second sweep resolution, and reload resets still apply.

An upstream may set `response_body_idle_timeout: 2s` (1–63 whole seconds).
For a cleartext HTTP/1 client forwarding a bodyless, ordinary HTTP/1 request to a
plaintext HTTP/1 origin without cache, throttling, upgrade, or response/failure
policies, the deadline applies while an incomplete Content-Length or chunked
response is waiting for an origin body read. Any received bytes, including chunk
framing and SSE heartbeats, count as progress. Buffered bytes are forwarded first;
the deadline is suspended while a downstream send owns the pump and starts again
only on the next origin read. A timeout after headers truncates the response and
closes both connections without synthesizing a final chunk or retrying. This is an
idle deadline, not a total stream duration. It applies to every eligible chunked
response from that upstream, not just SSE; use a separate upstream or omit the
option for streams that may remain silent longer. Close-delimited bodies and other
transport or policy profiles keep their existing behavior. Omission leaves the
existing timeout behavior intact. Native artifact version 37 requires rebuilding
older artifacts.
An upstream may set `write_timeout: 2s` (1–63 whole seconds) to bound stalled
plaintext HTTP/1 request-body writes. Partial writes refresh the idle deadline;
waiting for client data does not. A timeout returns 504 and retires the request.
Native artifact version 38 requires rebuilding older artifacts.

A native CLI gateway may declare one DNS upstream with
`upstream api { host: "api.example", port: 8080 }`. Before creating listeners
or shards, the gateway resolves a bounded IPv4 A/CNAME snapshot and assigns equal
weight to up to eight distinct addresses. The compiler never queries DNS. The
snapshot remains fixed after TTL expiry by default; AAAA/SRV and DNS names in
backend lists are absent. Consistent hashing uses the resolved
IPv4 address and port as endpoint identity; answer order and duplicate A records
do not change the mapping for the same snapshot. The
name selects dial addresses only: HTTP Host, health-check authority, TLS SNI,
and certificate identity retain their explicit existing configuration. Failure,
no answer, timeout, or more than eight addresses prevents startup. The default
resolver reads IPv4 nameservers from `/etc/resolv.conf`; an administrator can
instead specify `--upstream-dns-resolver 127.0.0.1:1053` as an IPv4:port.
DNS queries share one three-second startup deadline. Native artifact version 39
requires rebuilding older artifacts.

The gateway option `--upstream-dns-stale-ttl SECONDS` (0–3600) enables live
refresh for DNS upstreams. Startup must return one to eight distinct nonzero IPv4 addresses, and
upstream TLS, HTTP/2, failover and active or passive health checks are rejected.
Only ordinary cleartext HTTP/1 `forward` requests are admitted; upgrades,
explicit waits and request/response policy profiles return 503. HTTP cache and
upstream connection reuse are disabled for these targets. A refresh starts after
the DNS TTL; a failed, empty, zero-address, or over-eight-address response never
extends the last good set's expiry plus stale TTL. After that absolute deadline
requests return 503 until a valid answer arrives. Multi-address sets support
round-robin and consistent hashing; least-requests returns 503 until the set
contains one address. Addresses are sorted before selection, and round-robin
continues its per-site cursor modulo the current set size across refreshes.
Each request makes at most one connection attempt. TTL zero with stale TTL
zero is immediately expired. With no stale grace, a healthy answer can also
briefly return 503 after its TTL expires while its refresh is pending. Existing in-flight requests keep their original
connection. The resolver runs on the control thread with one outstanding query,
a three-second query deadline, and a one-second retry delay.

Native artifact version 30 records the upstream response-header timeout. An
upstream may set `response_header_timeout: 2s` (1–63 whole seconds). For ordinary
HTTP/1 requests with a fully buffered upload, no buffered pipelined successor at
send completion, no WebSocket upgrade and no explicit response/failure policy,
the wheel starts when the upstream request send completes; later successors do
not cancel it. It covers plaintext and verified HTTPS origins; incomplete header
fragments and interim 1xx responses do not extend the deadline. After final
headers the ordinary upstream idle timer resumes. Timeout returns the existing
504 and closes the upstream. Other profiles and the default retain existing
timing; the wheel has one-second resolution.

The compiler contract is:

- Every `forward` call must supply exactly one `load_balance` argument, even
  when its upstream has one backend or is supplied by the host application.
- There is no inherited or default selection policy. `defaults`, `upstream`,
  route annotations, and an enclosing handler cannot fill an omitted argument.
- Only the canonical enum selectors are accepted. Strings, numeric IDs,
  aliases, duplicate arguments, and unimplemented selectors are compile errors.
- Selection must be preserved through AST/HIR/MIR/RIR, static route lowering,
  JIT yields/resumption, native-program serialization/loading, and HTTP/1 and
  native gRPC forwarding. An optimization must not silently erase the policy
  or revert to the old implicit selector.
- Existing upstream declaration forms, including `upstream api at "ip:port"`,
  remain independent of selection. Migration changes the `forward` call;
  moving the policy to `upstream` is not a supported migration.
- Existing hand-written programs, generated programs, fixtures, and examples
  must supply the mandatory argument explicitly.
  Importers must translate the source configuration's selection semantics into
  an explicit argument, or reject an unsupported mapping.

Selection state follows the same ownership boundary:

- A round-robin cursor belongs to one compiled forward site on one shard.
  Different routes, branches, and expanded helper calls cannot advance each
  other's cursor merely because they share the same upstream.
- Least-request accounting is shared by all routes using the same upstream
  backend set within a shard. It measures in-flight requests/RPCs rather than
  TCP connections; a streaming gRPC RPC counts once over its active lifetime.
- Backend accounting must be released exactly once on completion, failure,
  cancellation, reset, and close. Pooling and HTTP/2 multiplexing must not
  distort the count. Retry accounting and selection must preserve the logical
  forward site's policy rather than introduce an implicit fallback algorithm.
- Configuration hot reload must not bind an old request's selection state to
  a different forward site or backend solely because a numeric ID was reused.
  State remains shard-owned and configuration lifetimes follow existing RCU.

Both algorithms skip actively or passively ejected endpoints when at least one
healthy endpoint exists. With the default capacity threshold, they consider all
enabled endpoints when none are healthy. Empty backend sets
are rejected by configuration admission. Least-request ties rotate using that
forward site's cursor. One attempt is counted from upstream dispatch through
completion or failure, including connect time; a failed attempt releases its
count before retry selection. A completed RPC releases its count even if the
downstream is still draining a response. No `max_inflight` setting is needed
for counting. Additional algorithms have no accepted selector spelling yet.

Selection is terminal metadata in RIR, independent of request/response policy
bundles. JIT/native code records it on the connection before returning the
existing forward ABI. Config-owned sidecars contain disjoint rows for each
shard; RCU pins keep old gauges alive through request teardown. Native artifacts
serialize configuration and generated code, never live counters or cursors.

**⏳ Custom load balancing (design only):**

Users can implement custom algorithms in Rutlang. Instead of `forward(upstream, load_balance: .roundRobin)`,
select a target manually using `upstream.servers` and `forward` to a specific address:

```swift
// Custom: route to the target whose name matches a header
func selectByHeader(_ req: Request, up: Upstream) -> Server {
    for server in up.servers {
        if server.addr == req.header("X-Target-Server") {
            return server
        }
    }
    return up.servers[0]    // fallback to first
}

get /custom {
    let target = selectByHeader(req, up: users)
    return forward(target, load_balance: .roundRobin)
}
```

`upstream.servers` exposes the target list as `[Server]`. `Server` has fields:
`addr` (string), `weight` (i32), `healthy` (bool), `activeConns` (i32),
`latencyEwma` (Duration). The user can read these to implement any selection logic.

`upstream.mark(server, healthy: bool)` manually overrides a target's health —
used by custom health checks running in `timer` blocks.

**Health check modes:**

- `.active(get: path, every: Duration)` — timer-driven HTTP probe to each target
- `.passive(failures: N, recover: Duration)` — runtime tracks forward() errors per
  target; after N consecutive failures, marks unhealthy; recovers after Duration

**Slow start:**

```swift
let backend = upstream {
    "10.0.0.1:8080"
    slowStart: 30s    // newly healthy target ramps weight from 0 to configured over 30s
}
```

When a target recovers from unhealthy, its effective weight increases linearly
from 0 to its configured `weight:` over the `slowStart:` duration. Prevents
overwhelming a freshly started server with full traffic.

**Outlier detection:**

More sophisticated than passive health checks — tracks per-target success rate
over time, ejects targets that perform worse than average.

```swift
let backend = upstream {
    "10.0.0.1:8080"
    "10.0.0.2:8080"
    outlier: .successRate(
        threshold: 0.9,         // eject if success rate < 90%
        interval: 30s,          // evaluation window
        minRequests: 100        // minimum samples before evaluating
    )
}
```

**Retry budget:**

Prevents retry storms — limits total retries as a percentage of normal traffic.

```swift
let backend = upstream {
    retry: .on([502, 503], count: 2, backoff: 100ms)
    retryBudget: .percent(20)   // retries cannot exceed 20% of total requests
}
```

**Locality-aware routing:**

Prefer upstreams in the same zone/region. Reduces cross-zone latency and egress costs.

```swift
let backend = upstream {
    "10.0.0.1:8080", zone: "us-east-1a"
    "10.0.0.2:8080", zone: "us-east-1b"
    "10.0.0.3:8080", zone: "us-west-2a"
    locality: .preferLocal      // prefer targets in same zone as this shard
}
```

**Happy Eyeballs (RFC 8305):**

Dual-stack connect racing — try IPv4 and IPv6 simultaneously, use first to connect.

```swift
let backend = upstream {
    "api.example.com:8080"      // DNS returns A + AAAA records
    happyEyeballs: true         // race IPv4/IPv6 connect, use winner
}
```

**Cluster warming:**

New target waits for first health check to pass before receiving any traffic.

```swift
let backend = upstream {
    health: .active(get: "/ping", every: 5s)
    warming: true               // don't route until health check passes
}
```

**Full upstream example:**

```swift
let userService = upstream {
    "10.0.0.1:8080", weight: 3, zone: "us-east-1a"
    "10.0.0.2:8080", weight: 1, zone: "us-east-1b"
    health: .active(get: "/ping", every: 5s)
    health: .passive(failures: 5, recover: 30s)
    outlier: .successRate(threshold: 0.9, interval: 30s, minRequests: 100)
    breaker: .consecutive(failures: 5, recover: 30s)
    retry: .on([502, 503], count: 2, backoff: 100ms)
    retryBudget: .percent(20)
    connectTimeout: 3s
    readTimeout: 30s
    keepalive: 64
    slowStart: 30s
    warming: true
    locality: .preferLocal
    happyEyeballs: true
    tls: .mtls(cert: env("CLIENT_CERT"), key: env("CLIENT_KEY"), ca: env("CA_CERT"))
}
```

#### 3.4.2 Functions (Middleware and Helpers)

All functions are inlined at compile time. No runtime function call overhead.

**`respond` — the only way to short-circuit.** Inside a function, `respond`
terminates the whole request immediately with a response:

- `respond 401` / `respond 401, "expired"` — status (+ optional body)
- `respond resp` — a built `Response` object (e.g. a CORS preflight `204`)

`return` keeps its single ordinary meaning: produce the function's value (or
nothing) and continue normal flow. A function's declared return type describes
only its normal value — `respond` is a separate exit channel and never
participates in the return type. Inside a route handler, the handler's value
*is* the response, so handlers use `return`; `respond` in a handler is a
compile error with a fix-it (and vice versa for status-`return` in middleware).

Two types of middleware, distinguished by whether the signature contains `Response`:
- **Request middleware**: signature has no `Response` parameter — runs before handler. `respond <status>` to short-circuit, fall through to pass. E.g., `func auth(_ req: Request, role: string)`.
- **Response middleware**: signature contains a `Response` parameter — runs after handler, before sending to client. Can modify response headers, body, status. Valid signatures: `func f(_ resp: Response)` or `func f(_ req: Request, _ resp: Response)`.

`guard ... else { respond ... }` is the idiomatic way to express "check or reject".

```swift
struct Claims { sub: string, role: string }

func auth(_ req: Request, role: string) -> User {
    let token = req.header("X-JWT").or("")
    guard let document = jwtDecode(token, env("JWT_SECRET")) else {
        respond 401
    }
    guard let claims = json.decode(Claims, document) else { respond 401 }
    guard claims.role == role else { respond 403 }

    req.set("X-User-ID", claims.sub)
    req.set("X-User-Role", claims.role)
    return User(id: claims.sub, role: claims.role)
}

// Rate limiting: use the official @rateLimit decorator today. GCRA in Rut
// over Cache<IP, i64> lands with the pending state/library stack; Counter is
// deleted (§3.3.6).

// Target sketch: generating a UUID inside a helper remains pending.
func requestId(_ req: Request) {
    if req.header("X-Request-ID") == nil {
        let pending = uuid()
        guard let id = pending else { respond 503 }
        req.set("X-Request-ID", id)
    }
}

func cors(_ req: Request, origins: [string]) {
    guard let origin = req.origin else { return }
    guard origins.contains(origin) else {
        if req.method == .OPTIONS { respond 403 }
        return
    }

    if req.method == .OPTIONS {
        let resp = response(204)
        resp.set("Access-Control-Allow-Origin", origin)
        resp.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
        resp.set("Access-Control-Allow-Headers", "Content-Type, Authorization")
        resp.set("Access-Control-Max-Age", "86400")
        respond resp                       // short-circuit with a full response
    }

    req.set("Access-Control-Allow-Origin", origin)
    req.set("Vary", "Origin")
}

func verifySig(_ req: Request, secret: string) {
    guard let ts = req.header("X-Timestamp") else { respond 401 }
    guard now() - time(ts) <= 5m else { respond 401, "expired" }

    let payload = "\(req.method)\n\(req.path)\n\(ts)"
    guard let expected = hmacSha256(secret, payload) else { respond 503 }
    guard constantTimeEqual(expected, req.uniqueHeader("X-Signature").or("")) else {
        respond 401, "bad signature"
    }
}

func ipAllow(_ req: Request, cidrs: [CIDR]) {
    guard cidrs.contains(req.remoteAddr) else {
        respond 403
    }
}

func maxBody(_ req: Request, limit: ByteSize) {
    guard req.contentLength <= limit else { respond 413 }
}

// In-flight concurrency limiting needs the exact gauge table (§3.3.6 /
// docs/state-types.md D3) — NOT Cache (an evicted incr leaks the count).
// Upstream max-inflight → 503 exists today as a proxy feature.

// --- Response middleware (takes both Request and Response) ---

func securityHeaders(_ req: Request, _ resp: Response) {
    resp.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    resp.set("X-Content-Type-Options", "nosniff")
    resp.set("X-Frame-Options", "DENY")
    resp.set("X-XSS-Protection", "1; mode=block")
    resp.set("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.remove("Server")      // strip server info
}

// --- Security middleware examples ---

// Flood control is the same GCRA pattern as rate limiting, keyed per-IP.
// Exact global request-rate limiting needs a strict table plus an atomic
// owner-shard GCRA update (§3.3.6). A gauge measures in-flight concurrency,
// not request rate, and cannot replace a window/refill algorithm.

func waf(_ req: Request) {
    let path = req.path
    guard !path.contains("/../") else { respond 403, "path traversal" }
    guard !urlDecode(path).contains("/../") else { respond 403, "encoded traversal" }

    let input = "\(path) \(req.queryString.or(""))"
    guard !input.matches(re"(?i)UNION\s+SELECT|DROP\s+TABLE|<script|javascript:") else {
        log.warn("waf blocked", addr: req.remoteAddr)
        respond 403
    }
}

func blockBots(_ req: Request) {
    let pending = req.userAgent.lower()
    guard let ua = pending else { respond 503 }
    guard !ua.isEmpty else { respond 403 }
    let blocked = ["bot", "spider", "crawler", "scraper"]
    for word in blocked {
        guard !ua.contains(word) else { respond 403 }
    }
}
```

#### 3.4.3 UFCS (Uniform Function Call Syntax)

Any function whose first parameter is type `T` can be called as `t.func(remaining args)`.
The compiler rewrites `t.func(args)` to `func(t, args)`. Pure syntax sugar, zero overhead.

```swift
// These are equivalent:
auth(req, role: "user")
req.auth(role: "user")

// Chaining reads naturally:
req.requestId()
req.auth(role: "user")
req.maxBody(limit: 10mb)

// Works for any type, not just Request:
let clean = req.path.replace(re"/+", "/")    // replace(req.path, re"/+", "/")
```

UFCS does not add methods to types — it's a calling convention. The function must
exist and its first parameter type must match.

#### 3.4.4 Route Definition

`route` is pattern matching on requests. The block has two sections:

1. **Middleware bindings** (top) — `@decorator pattern` declarations
2. **Route entries** (below) — `method path { handler }` or `method path => expr`

No commas between items (Swift style).

**Middleware bindings:**

At the top of a `route` block (before any route entry), `@decorator pattern`
binds a middleware function to all routes matching the pattern. `*` matches all.

```swift
route {
    // Middleware bindings — top of block
    @requestId *                           // all routes
    @waf *                                 // all routes
    @apiGuard api.example.com              // scoped to host
    @adminGuard admin.example.com          // scoped to host
    @maxBody(limit: 1mb) api.example.com/orders  // scoped to host + path

    // Route entries below...
}
```

`@decorator` can also be placed directly on a route entry or group for one-off cases:

```swift
route {
    @requestId *

    @maxBody(limit: 100mb)                  // only this route
    post /files/upload => forward(storageService, load_balance: .roundRobin, streaming: true)

    get /users/:id => forward(userService, load_balance: .roundRobin)  // gets @requestId from binding
}
```

**Pre vs post middleware — inferred from function signature:**

One rule: **if the signature contains a `Response` parameter (any position),
it is post-middleware. Otherwise, it is pre-middleware.**

```swift
// Pre — no Response in signature
func requestId(_ req: Request) { ... }

// Post — signature contains Response
func addSecurityHeaders(_ resp: Response) {
    resp.remove("Server")
    resp.set("X-Content-Type-Options", "nosniff")
}

// Post — also contains Response (req available too)
func logResponse(_ req: Request, _ resp: Response) {
    log.info("responded", status: resp.status, path: req.path)
}

// Same @ syntax for both — compiler infers from signature
route {
    @requestId *                // Request → pre
    @addSecurityHeaders *       // Response → post

    get /users/:id => forward(userService, load_balance: .roundRobin)
}

// Expands to:
//   requestId(req)              ← pre
//   handler                     ← forward
//   addSecurityHeaders(resp)    ← post
```

**Post-middleware forces buffered mode.** When a post-middleware is bound to a
route that uses zero-copy `forward`, the compiler automatically switches to
buffered mode and emits a warning:

```
⚠ warning: post-middleware @addSecurityHeaders forces buffered mode for
            'get /users/:id => forward(userService, load_balance: .roundRobin)'. Zero-copy disabled.
            To silence: use forward(userService, load_balance: .roundRobin, buffered: true) explicitly.
```

**Conditional decorators: `@if`**

`@if(expr)` conditionally applies the decorator below it. The expression is
evaluated at compile time (`env()` values resolved when .rut is compiled).
If false, the decorator binding is eliminated — zero runtime cost.

```swift
route {
    @requestId *

    @if(env("ENABLE_WAF") == "true")
    @waf *

    @if(env("ENV") == "production")
    @addSecurityHeaders *

    api.example.com {
        get /users/:id => forward(userService, load_balance: .roundRobin)
    }
}
```

**Route parameters** support optional type constraints:

```swift
//   :name          — captures any segment as string
//   :name(i32)     — captures only if segment is a valid i32
//   :name(i64)     — captures only if segment is a valid i64
//   :name(uuid)    — captures only if segment is a valid UUID
//   *rest          — captures remaining path segments as string (must be last)

get /users/:id(i64) {         // req.params.id is i64, returns 404 if not numeric
    return forward(userService, load_balance: .roundRobin)
}

get /files/*rest {            // req.params.rest captures "docs/2024/readme.md"
    return read(root: "/var/www")  // req.path is still the full "/files/docs/…"
}
```

**Pattern prefix grouping:**

A host name or path prefix followed by `{ }` groups routes sharing that prefix.
Groups can nest.

```swift
route {
    api.example.com {
        /v1 {
            get /users/:id => forward(usersV1, load_balance: .roundRobin)
        }
        /v2 {
            get /users/:id => forward(usersV2, load_balance: .roundRobin)
        }
    }

    *.example.com {
        get|post /** {
            let resp = response(301)
            resp.set("Location", "https://www.example.com\(req.path)")
            return resp
        }
    }

    _ => 444
}
```

Parser rule: inside `route { }`:
- `@decorator pattern` (no `{` or `=>` after pattern) → middleware binding
- `@decorator` + route entry or group `{` → direct decorator
- `identifier.identifier... {` → host group
- `/path {` without method keyword → path group
- method keyword (`get`, `post`, `get|post`, ...) → route entry
- `_` → catch-all

**Full route example:**

```swift
route {
    // Middleware bindings
    @requestId *
    @apiGuard api.example.com
    @adminGuard admin.example.com

    // Routes
    get /health => 200

    api.example.com {
        get /users/:id(i64) => forward(userService, load_balance: .roundRobin)

        post /orders {
            guard let order = req.body(Order) else { return 400 }
            for item in order.items {
                guard item.qty > 0 else { return 400, "invalid quantity" }
            }
            return forward(orderService, load_balance: .roundRobin)
        }
    }

    /admin {
        get /stats => 200, json(stats())
        post /reload {
            reload()
            return 200
        }
    }

    _ => 404
}
```

##### 3.4.4.1 Route Dispatch Semantics

The examples above describe syntax. The dispatch contract also needs explicit
precedence rules so the compiler, simulator, and runtime agree on which route wins.

**Method matching**

- The **language contract** is exact HTTP method matching
- `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS` are supported keywords
- Multiple methods via `|`: `get|post /path { ... }`
- `_` is the catch-all (matches any method and path)
- No `ANY` keyword — omitting the method in a path group matches all methods for that group

**Path matching**

- Shipped literal routes match a complete segment prefix: `/api` matches `/api`
  and `/api/x`, but not `/apifoo`; `/` supplies the fallback. Production ART
  checks terminal boundaries in both scalar and specialized JIT dispatch.
  Literal byte-prefix collisions therefore retain ART dispatch; only parameter
  segments require SegmentTrie. JIT compressed edges use bounded unaligned
  8/4/2/1-byte comparisons after a full-length check. SegmentTrie keeps a
  depth-bounded DFS path only when nodes offer competing parameter alternatives.
  Mutually exclusive literal siblings and sole parameter children use a direct
  walk that reads segments on demand and stops at a leaf or mismatch. Captures
  are emitted during that walk, with the count restricted to the winning prefix.
  Parameter children are partitioned at build time, so lookup
  does not scan literal siblings to discover parameter alternatives. A complete
  all-literal match can terminate search immediately. Captures are materialized
  only for the winning path in DFS when requested; these choices preserve route
  precedence and method matching. Per-subtree method bitmaps skip parameter alternatives
  that cannot accept the request method (including ANY fallback). Child count,
  parameter count, and method bitmap share the original four-byte length
  footprint; these indexes add no per-node memory. At startup shards share
  the immutable RouteConfig rather than copying its trie per shard.
- A literal segment outranks a parameter segment
- A parameter segment outranks a catch-all segment
- `*rest` matches the remainder of the path and must be the final segment
- Query strings are not part of route matching unless a construct explicitly says otherwise

**Precedence**

For routes in the same host scope and method scope, the compiler must select the
most specific match using this precedence order:

1. More static path segments
2. Fewer parameter segments
3. No catch-all over catch-all
4. Earlier declaration order only as the final tiebreaker when two patterns are otherwise equivalent

Two routes that are semantically indistinguishable after applying these rules are
a compile-time error, not "first match wins".

**Examples**

```swift
get /users/me           // outranks:
get /users/:id

get /files/:id          // outranks:
get /files/*rest

get /users/:id
get /users/:name        // compile error: conflicting route patterns
```

**Host precedence**

- Exact host beats wildcard host
- Wildcard host beats `_` catch-all
- Missing TLS material for a host reachable on a TLS listener is a compile-time error

**Current implementation note**

Runtime route dispatch uses canonical method keys, not method-name first bytes:
`0` is the any-method slot and `1..9` map to the supported HTTP methods. Each
terminal stores `route_idx_by_method[method_key]`, so `POST`, `PUT`, and `PATCH`
are distinct even though they share the same first character. Lookup prefers the
method-specific slot and falls back to the any-method slot.

Method masks are reserved for policy-style checks such as `limit_except`,
`allowed_methods`, or future `GET|HEAD` grouping. They are not the primary route
dispatch representation because Rut routes may attach different actions to the
same path for different methods.

#### 3.4.5 Response Modification

`forward` has two modes:

- **Zero-copy** — `return forward(upstream, load_balance: .roundRobin)`. Data spliced directly between sockets,
  never enters userspace. No response modification possible.
- **Buffered** — `forward(upstream, load_balance: .roundRobin, buffered: true)`. Response read into memory,
  returned as `Response` object. Full modification, then explicit `return`.

```swift
// Zero-copy — no modification, maximum performance
get /users/:id => forward(userService, load_balance: .roundRobin)

// Buffered — modify headers
get /users/:id {
    let resp = forward(userService, load_balance: .roundRobin, buffered: true)
    resp.remove("Server")
    resp.set("X-Request-ID", req.header("X-Request-ID").or(""))
    return resp
}

// Buffered — modify body, log errors
get /users/:id {
    let resp = forward(userService, load_balance: .roundRobin, buffered: true)
    if resp.status >= 500 {
        log.error("upstream error", status: resp.status, path: req.path)
    }
    if resp.status == 404 {
        resp.status = 200
        resp.body = json({ users: [], total: 0 })
    }
    return resp
}
```

The compiler detects which mode to use:
- `return forward(x, load_balance: .roundRobin)` or `=> forward(x, load_balance: .roundRobin)` → zero-copy
- `let resp = forward(x, load_balance: .roundRobin, buffered: true)` → buffered, `resp` is a regular variable

**Bandwidth limiting** — see §3.4.10 Throttle.

**Response object members (buffered mode):**

```swift
let resp = forward(userService, load_balance: .roundRobin, buffered: true)
resp.status                   // StatusCode — read/write
resp.body                     // string — read/write
resp.header("Server")         // string? — header read
resp.set("Server", val)       // header write (replace)
resp.remove("Server")         // header delete
resp.add("Set-Cookie", val)   // append multi-value header
resp.getAll("Set-Cookie")     // [string] — all values
resp.cookie("session")        // string? — read a Set-Cookie value by name
resp.upstream                 // string — which target served this ("10.0.0.1:8080")
```

`resp.cookie()` and `resp.upstream` provide the observations needed for a
future sticky-session "learn" mode. Rut cannot express that mode today:
`Hash` is reserved for the future strict table (§3.3.6), and lossy `Cache`
must not hold sessions. No copyable declaration is specified until the strict
table and its cross-connection consistency contract exist.

**Request rewrite policy (`request_policy`)**

All closed HTTP policy selectors use contextual enum members, written
`.case` with lowerCamelCase names. This applies to request/response policies,
failure and timeout policies, strict local responses, redirects, and response
buffering. For example, the protocol is `.http11`, response framing is
`.contentLength`, and HEAD handling is `.suppressBody`. The compiler checks
each member against the enclosing field's finite set before materializing
the existing typed policy metadata; members from another field, unknown
members, bare names, and string spellings are compile errors. Diagnostics
include the field's allowed members. No string-selector compatibility aliases
are retained. The complete implemented member list is in
`docs/language-card.md`, under I/O.

The fixed request `strip_headers` set also uses enum members such as
`.connection` and `.keepAlive`; it remains a closed serialization contract.
Open header APIs and response `hide_headers` accept custom header names.
Their names and values, media types, reason phrases, paths, addresses, and
bodies remain data literals. HTTP status codes retain checked integers.
Changing selector syntax does not widen policy combinations or runtime
protocol support, and generated nginx/Envoy RUT uses exactly the same syntax
as hand-written RUT.

`forward(upstream, load_balance: .roundRobin, request_policy: { ... })` requests a fixed, closed
byte-for-byte serialization of the upstream request instead of the
transparent zero-copy default; every field is a literal, validated at parse
time, and unsupported combinations are a compile error rather than a runtime
fallback. The compiler selects one of four closed source profiles
(`RequestPolicyId` in `include/rut/common/request_policy.h`) from the
`request_policy` object's fields:

```swift
// ID1 (Http11FixedStrip) -- the base upstream-authority profile: rewrites
// Host to the upstream endpoint and strips the fixed five-name hop-by-hop
// set unconditionally (no Connection-token nomination, no TE exception).
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .upstream, connection: .omit,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade]
})

// ID2 (Http11FixedStripContentLengthAfterHost) -- ID1 plus
// `content_length_position: .afterHost`: emits Content-Length
// immediately after the rewritten Host line instead of in the client's
// original header order. Mutually exclusive with `retained_header_value`.
// A request with no framing header at all (no Content-Length) is admitted
// unchanged -- there is nothing to reposition, so it forwards like ID1. Only
// an explicit `Content-Length: 0` is rejected.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .upstream, connection: .omit,
    content_length_position: .afterHost,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade]
})

// ID3 (Http11FixedTrimSpPreserveHtab) -- ID1 plus
// `retained_header_value: .trimSpPreserveHtab`: retained (non-stripped)
// header values are trimmed of leading/trailing space but keep any
// leading/trailing horizontal tab, matching a byte-exact oracle shape.
// Mutually exclusive with `content_length_position`. Bounded to the single
// bodyless-GET profile: any Content-Length (including zero), chunked
// framing, or a non-GET method is rejected.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .upstream, connection: .omit,
    retained_header_value: .trimSpPreserveHtab,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade]
})

// ID4 (Http11PreserveHostLowercase) -- the Envoy-compatible H1 profile
// (`host: .preserve`): keeps the client's Host header verbatim instead of
// rewriting it (fails closed unless exactly one non-empty, syntactically
// valid-authority Host header is present), lowercases every forwarded
// header name, and requires forwarded_proto and the six-name strip list
// (including Proxy-Connection) together. Mutually exclusive with
// `content_length_position` and `retained_header_value`.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .preserve, connection: .omit,
    header_names: .lowercase, forwarded_proto: .http,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade, .proxyConnection]
})
```

All four profiles require `version: .http11` and `connection: .omit`
literally, and reject a request whose framing is ambiguous for this closed
serializer: a body paired with a client `Expect` header whose trimmed value
is non-empty, `Transfer-Encoding`, or (ID1/ID2/ID3 only) any semantically-
present `Upgrade` header fails closed rather than proxying with ambiguous
semantics. An empty or OWS-only `Expect` field carries no expectation at all
(RFC 9110 defines only the "100-continue" expect-value) and is admitted like
a request with no `Expect` header: the serializer strips every `Expect`
field via `drop_fixed` regardless of value, so this shape (most commonly
paired with `Content-Length: 0`) has nothing left to negotiate (Codex
round-9 review, PR #696). (ID4 instead admits a bare `Upgrade` header --
one not paired with a `Connection` value that nominates the `upgrade`
token together with a semantically-present (non-empty/OWS) `Upgrade`
value; that genuine-upgrade combination still fails closed for ID4 too,
the same as every other policy -- see below. Every admitted `Upgrade`
field, nominated or not, is always stripped from the forwarded request:
Envoy itself forwards a bare `Upgrade` header unchanged on the wire, but
Rut's request_policy path has no upgrade-tunnel capability at all, so
"admitted" here means only that the request is not rejected for it, not
that the header reaches the wire -- it never does, unmodified or
otherwise). `host: .upstream` (ID1/ID2/ID3) additionally
rejects `header_names`, `forwarded_proto`, and a `Proxy-Connection` strip
entry, and
requires exactly the original five strip names; `host: .preserve` (ID4)
rejects `content_length_position`/`retained_header_value` and requires
`header_names`/`forwarded_proto` plus all six strip names.

`host: .upstream` (ID1/ID2/ID3) serializes the request from the parser's
ordered field views. ID1 and ID2 use the OWS-trimmed values. ID3 checks
each raw name, colon, value and CRLF against the parsed header boundary
and trims only spaces, preserving tabs. ID3 runs the same serializer in
measurement mode before writing scratch. Both passes use the smaller of
the receive and scratch capacities. The serializer formats IPv4 octets
in network order, omits port 80 and uses the shared integer formatter
for octets, ports and Content-Length. The initial send covers the new
header and declared body. Buffered successor bytes stay beyond that
boundary and count toward the total capacity check.

`host: .preserve` (ID4) additionally: drops every header nominated by the
client's `Connection` header value (RFC 7230-style hop-by-hop stripping, not
just the fixed `strip_headers` list) except `te` and the protected names
`content-length`, `host`, `x-forwarded-for`, `x-forwarded-host`, and
`x-forwarded-proto`. A `te` nomination never forces a drop by itself: the
request-wide `trailers` check below alone decides whether one canonical
`te: trailers` line is forwarded, matching Envoy's own nomination special
case (so `Connection: TE` with `TE: trailers` forwards `te: trailers`).
Nominating any of the protected names fails the whole request closed instead
(dropping the framing or
provenance header while still forwarding the request is unsafe -- see
`docs/envoy-compatibility.md`), as does nominating a pseudo-header-shaped
token (one whose first byte is `:`, e.g. the aliased `:authority`), matching
Envoy's own `sanitizeConnectionHeader` rejection of the same shape; keeps
`te` when any physical `TE` field's comma-separated tokens contain
`trailers` -- this is a request-wide decision, not a per-field one: whether
any field anywhere on the request carries that token is determined first,
and if so exactly one canonical `te: trailers` line (rewritten to that
exact lowercase token regardless of the client's casing or any other token
in the value) is emitted at the position of the *first* physical `TE`
field, with every other physical `TE` field suppressed entirely. So
`TE: gzip`, then an unrelated header, then `TE: trailers` forwards
`te: trailers` at the first field's position, before that unrelated header
-- it is not the case that the `gzip` field is independently dropped in
place while the `trailers` field is independently kept in its own place;
and two or more physical fields that each carry a `trailers` token still
collapse to exactly one canonical line, not one per field; rejects a
request whose `Connection` value nominates the `upgrade`
token together with an `Upgrade` header whose trimmed raw value is
non-empty, even when the `Connection` value also contains `close` (presence
is based on the field's trimmed raw value directly, not the parser's own
token-skipping `req.has_upgrade_header` flag, which treats a
comma/OWS-only value such as `,` or `, ,` as absent even though it is not
blank -- Codex sweep-8 review, PR #696 -- so a comma-only `Upgrade` value
paired with a nominating `Connection` value fails closed too; only a
genuinely empty or OWS-only `Upgrade` value is admitted instead, with
`Connection: close, upgrade` paired with such a value stripping both
fields -- one as a nominated header, the other as the fixed-list `Upgrade`
strip entry); rejects more than one physical `X-Forwarded-Proto` field
unconditionally, with no `Connection`-nomination exception (nominating
`x-forwarded-proto` itself is separately protected -- see the provenance
bullet below -- so this name can never be dropped away as an escape hatch;
Envoy coalesces duplicates into one inline header, this profile does not,
so it fails closed instead); separately rejects a duplicated physical
occurrence of any *other* header name Envoy stores as a single inline slot
(every name in `kInlineRequestHeaders`,
`include/rut/runtime/callbacks_impl.h` -- e.g. `Content-Type`,
`User-Agent`, `Authorization`, `Referer`, and every remaining
`X-Forwarded-*`/`X-Envoy-*` name not already unconditionally stripped or
covered by the `X-Forwarded-Proto` rule just above) *unless* the client's
`Connection` value also nominates that name, in which case every physical
occurrence is dropped instead and no duplicate ever reaches the wire (Envoy
coalesces duplicates of these into one inline header too; this profile does
not replicate that coalescing, so a non-nominated duplicate fails closed
instead); rejects a request target carrying a URI fragment;
drops every client-supplied header that Envoy's own
`ConnectionManagerUtility::mutateRequestHeaders` sanitizes for a non-internal,
non-edge external request on a cleartext listener -- the fixed shape this
profile targets, since the milestone bootstrap never sets
`use_remote_address: true` (so a request can never become internal) nor
`forward_client_cert_details` (default `SANITIZE`): `x-envoy-internal`, the
fourteen `x-envoy-*` names `cleanInternalHeaders` removes unconditionally,
`x-forwarded-client-cert`, and (Rut-side hardening, not an Envoy-parity
claim) `x-envoy-external-address` -- seventeen in total (see
`docs/envoy-compatibility.md` for the exact list; the handful of
edge-request-only removals are unreachable under that fixed shape and pass
through unchanged); a `Connection` nomination of `te` is exempt from the
generic nomination drop -- the `te`/`trailers` handling above decides its
fate instead, matching Envoy's own `sanitizeConnectionHeader` special case;
and ensures a single `x-forwarded-proto` field is always present: a valid
client-supplied value (trimmed, case-insensitively exactly `http` or
`https`, matching Envoy's own `Utility::schemeIsValid`) is kept unchanged,
in its original position, without case normalization; an empty, OWS-only,
or otherwise invalid client-supplied field, such as `http,https`, is
overwritten in place, at that same original position, with
`x-forwarded-proto: http` rather than dropped and forwarded as a blank or
malformed scheme; and `x-forwarded-proto: http` is appended as the last
header only when the client sent no `x-forwarded-proto` field at all. This
`http` fallback is connection-derived, not client-derived, so `host:
.preserve` targets Envoy's cleartext (non-TLS) listener profile only: it is
rejected outright -- fail closed, no upstream contact, the same status
every other unsupported combination in this profile uses -- on a connection
this runtime itself terminated with TLS (`conn.tls_active`), rather than
ever synthesizing `https` (Codex sweep-8 review, PR #696); the `.rut`
language has no TLS-listener declaration to check this statically today
(`listen` carries only an address and port), so this restriction is
enforced at request admission time, covering a hand-written route or
direct-RIR caller that selects this policy on a TLS connection just as it
covers every other admission path. It is
closed to ordinary
zero-copy-shaped forwards: a request with a body paired with a client
`Expect` header whose trimmed value is non-empty, or with
`Transfer-Encoding`, fails closed rather than proxying with ambiguous
framing (no `100 Continue` interim-response support exists yet); an empty
or OWS-only `Expect` field is admitted like a request with no `Expect`
header at all, matching the same nonempty-trimmed-value condition described
above. `host: .preserve` (ID4) is additionally ordinary-forward-only: a
route pairing it with a response read timeout, response buffering, or a
`target_transform` (`forward(upstream, load_balance: .roundRobin, set_path: "...")`) request-target
rewrite fails at compile time with a dedicated diagnostic (`analyze_term`,
`src/compiler/analyze.cc`) rather than the generic response-read-timeout/
buffering diagnostics, since none of the three has a proven interaction with
this profile; a direct-RIR/JIT-constructed outcome that bypasses the
analyzer is independently rejected by the same runtime preflight that
enforces every other ID4 admission rule. See `docs/language-card.md` for the
exact field grammar and
`docs/envoy-converter.md` for the byte-level Envoy oracle this profile is
verified against.

**Response rewrite policy (`response_policy`)**

`forward(upstream, load_balance: .roundRobin, response_policy: { ... })` is `request_policy`'s
response-side counterpart: a fixed, closed byte-for-byte serialization of the
upstream response instead of the transparent zero-copy default. On the request
side, admission is bounded to a cleartext HTTP/1.1, origin-form, bodyless
non-HEAD request, with two explicit, narrowly bounded exceptions:
a HEAD request is admitted only when both `response_policy` and any paired
`failure_policy` select `head_mode: .suppressBody` (headers only, upstream's
declared `Content-Length` kept but no body emitted; see
`response_policy_suppress_head_admitted` in `callbacks_impl.h`); and a
fixed-`Content-Length` body-bearing request is admitted alongside a
`response_policy` when paired with `host: .preserve` (ID4) or the plain
`host: .upstream` strip (ID1) on `request_policy` -- fully buffered,
unchunked, with no pipelined successor bytes, and never served from a reused
idle upstream socket (see `request_policy_body_response_admitted` in
`callbacks_impl.h`). On the response side, the fixed-order default
(`header_order: .synthesized`) remains restricted to one final upstream
HTTP/1.1 response framed by exactly one `Content-Length` (chunking, trailers,
close-delimited framing, and 1xx/204/205/304 responses fail closed, apart from
the bounded `head_mode: .suppressBody` and `304` metadata exceptions), whereas
the Envoy-compatible `header_order: .upstream` profile lifts those P1 framing
restrictions as detailed below. Two closed profiles exist:

```swift
// Fixed-order profile (nginx-compatible default): synthesizes the response
// in a fixed field order, replacing Server/Date and applying hide_headers.
return forward(users, load_balance: .roundRobin, response_policy: {
    version: .http11, framing: .contentLength, connection: .request,
    server: "nginx/1.29.7", date: .current, hide_headers: ["Date", "Server", "X-Pad"]
})

// Envoy-compatible H1 profile (`header_order: .upstream`): preserves the
// upstream's header order instead of the fixed layout above.
return forward(users, load_balance: .roundRobin, response_policy: {
    version: .http11, framing: .contentLength, connection: .request,
    header_order: .upstream, header_names: .lowercase,
    connection_header: .closeOnly, status_reason: .canonical,
    server: "envoy", date: .preserveOrCurrent, hide_headers: []
})
```

`header_order: .upstream` lowercases every forwarded header name, preserves
upstream header order, keeps an upstream `date` in place or appends one when
absent (`date: .preserveOrCurrent`), replaces the first `server` value in
place (or appends when absent), appends `connection: close` last only when
the downstream connection is closing, and always substitutes the canonical
reason phrase for the status code -- including when the upstream sent an
empty reason phrase, since it is never forwarded. `hide_headers` cannot
suppress `Content-Length` (mirroring how the fixed-order profile never routes
`Content-Length` through its own hide check either). Unlike the unchanged
`header_order: .synthesized` profile, `header_order: .upstream` admits the full
Envoy HTTP/1.1 response framing set:

- **Fixed `Content-Length`** responses (exactly one `Content-Length`, no
  `Transfer-Encoding`).
- **Bodyless `204` / `205` / `304`** responses: `204` strips `content-length: 0`
  (RFC 9110 §15.3.5); unlengthened `205` synthesizes `content-length: 0` so
  keep-alive clients do not treat it as close-delimited (RFC 9112 §6.3 /
  RFC 9110 §15.3.6); `304` preserves an optional metadata `content-length`.
  Non-zero `Content-Length` on `204`/`205`, `Transfer-Encoding` on
  `204`/`205`/`304`, and trailing wire bytes after bodyless headers fail closed.
- **Chunked streaming & response trailers**: an exact single
  `Transfer-Encoding: chunked` header (with no `Content-Length`) is admitted,
  coalesced chunk framing is validated before committing headers downstream,
  `transfer-encoding: chunked` is emitted, and chunks plus optional response
  trailers stream zero-copy. Ambiguous `Content-Length` + `Transfer-Encoding`,
  duplicate `Transfer-Encoding`, and any non-chunked or compound coding (e.g.
  `gzip`, `chunked, gzip`, `gzip, chunked`) fail closed
  (`ConnectionImpl::onHeadersCompleteImpl`, `source/common/http/http1/codec_impl.cc`).
- **Bounded `1xx` informational responses**: non-`101` `1xx` responses
  (`100 Continue`, `102 Processing`, `103 Early Hints`) are consumed via the
  bounded interim loop before forwarding the final response; `101 Switching
  Protocols` remains rejected.
- **Close-delimited responses**: a response carrying neither `Content-Length`
  nor `Transfer-Encoding` forces `connection: close` downstream and streams
  until upstream EOF.

`header_order: .upstream`'s five governing fields (`header_order`,
`header_names`, `connection_header`, `status_reason`, `date`) are required
together at these exact values; the fixed-order profile (all five at their
default) rejects any of them being set to anything else. Like
`request_policy`'s `host: .preserve`, this is an ordinary-forward-only
combination: `response_read_timeout`, `response_buffering`, and
`timeout_failure_policy` are rejected alongside it, enforced at analyze
(`src/compiler/analyze.cc`), `compile_to_config.h`, and the `route_table.h`
bundle-admission trust boundary. See `docs/language-card.md` for the exact
field grammar and `docs/envoy-converter.md` for the byte-level Envoy oracle
this profile is verified against.

**Response read timeout and response buffering.** A `forward(...)` carrying a
`response_policy` may add `response_read_timeout: <1..63s>`. The deadline
first bounds the wait for the complete response header. Incomplete header
fragments do not refresh it, so a header that trickles in slower than the
timeout expires on the initial deadline (the pinned exact-profile rows in
`docs/nginx-compatibility.md`). Once the header has been received, the
deadline is an inactivity deadline for the body: every positive body read
refreshes it, so an origin that keeps sending the body never expires,
however long the whole body takes. The forward may also add
`response_buffering:`, which applies only to a single final HTTP/1.1
response framed by exactly one `Content-Length`:

- `"complete_content_length"`: the whole response (header and body) is
  buffered before any downstream byte is sent.
- `"bounded"`: nginx's `proxy_buffering on` (nginx's default) release rule.
  With raw upstream header length `H` and `n` received body bytes, an
  incomplete response releases
  `max(0, floor((H + n) / 4096) * 4096 - H)` body bytes; completion releases
  the declared body length, including its final partial unit. The rewritten
  response header is sent once, with the first positive release. Before that
  point the downstream remains quiet.
  This is a publication boundary, not a 4 KiB memory cap. The existing
  response-size admission limit still applies; a slow downstream may retain
  the admitted response in the slice chain. Incremental bounded body reads
  target the chain tail directly after the provided-ring prefix. The tail
  remains allocated while its receive target is pending, even when downstream
  sends have consumed its committed bytes; receive settlement releases an
  empty retained node. Complete buffering keeps its direct-tail receive path.
  The io_uring depth-0 bodyless plaintext GET profile can borrow a settled
  idle origin socket. After receiving the complete declared body, it parks
  a persistent origin only if no receive/cancel owner remains, the current
  config still matches, the shard is not draining, and a nonblocking peek
  finds neither surplus bytes nor EOF. The exact response episode retires
  before the fd enters the pool; downstream send and timer retirement keep
  their existing generation barriers. Client connection closure does not
  require closing this independent origin connection. Other profiles and
  unsettled/failed origins retain the close path; strict borrowed requests
  are not replayed after an ambiguous send/receive failure.

Terminal dispositions. For either mode, if the read timeout expires before any
body release, the client gets the rewritten header only and the connection
closes. If no upstream header had arrived, the `timeout_failure_policy`
response (e.g. 504) is sent instead. Complete Content Length flushes every
received byte on a clean premature EOF, then closes. Bounded mode drains only
the already admitted whole-unit release target after a premature EOF or a
timeout following release; bytes in the incomplete raw unit are dropped and
the connection closes. A complete declared body flushes its final partial
unit and may reuse the downstream connection only after normal owner retirement.

#### 3.4.6 Response Caching

Standard HTTP response caching (RFC 7234) is handled automatically by the runtime,
configured in `defaults`:

```swift
defaults {
    cache: .auto(capacity: 10000, maxSize: 10mb)  // runtime respects Cache-Control headers
}
```

For custom caching logic, use `LRU` state type + `forward(buffered: true)`:

```swift
let responseCache = LRU<string, string>(capacity: 10000, ttl: 5m)

get /users/:id {
    let key = "/users/\(req.params.id)"
    if let cached = responseCache.get(key) {
        return 200, cached
    }
    let resp = forward(userService, load_balance: .roundRobin, buffered: true)
    responseCache.set(key, resp.body)
    return resp
}
```

#### 3.4.7 Traffic Mirroring

`fire` sends a request without waiting for the response (fire-and-forget). Useful for traffic shadowing, async logging, webhooks.

```swift
func mirror(_ req: Request, to: string) {
    fire post http://\(to)\(req.path) {
        Headers: req.headers
        Body: req.bodyRaw
        Timeout: 5s           // timeout for the fire, won't block caller
    }
}

// Usage: mirror production traffic to staging
post /api/orders {
    auth(req, role: "user")
    mirror(req, to: "staging-gateway:8080")   // fire-and-forget
    forward(orderService, load_balance: .roundRobin)               // actual request
}
```

#### 3.4.8 WebSocket Proxying

HTTP/2 WebSocket forwarding uses RFC 8441 Extended CONNECT on an existing
methodless `route "/ws"` with `websocket(upstream)`, including the ordinary
message/lifecycle callback forms. Serving sessions advertise
SETTINGS_ENABLE_CONNECT_PROTOCOL only in WebSocket-enabled builds. HTTP/2
upstreams use the existing pooled exchange transport and wait for peer opt-in
before CONNECT. HTTP/1.1 upstreams use one dedicated TCP/TLS connection per stream:
the gateway sends a fresh GET Upgrade, validates its Key/Accept and selected
subprotocol, and maps 101 to downstream status 200. Connection-specific headers
are removed; rejection bodies retain their bounded HTTP framing. TLS verifies the
configured identity, requires h2 for H2, and accepts http/1.1 or absent ALPN for H1.
Ordinary HTTP forwarding also supports H1 TLS upstreams through a dedicated
transport Connection (see §3.4.1); the H2-downstream WebSocket adapter retains its
separate stream-owned transport. H1 WebSocket clients may use H2 upstreams with
verified TLS as well.

Accepted HEADERS keep the stream open for duplex DATA, bounded queues and
independent flow control. Opaque forwarding preserves frame bytes. Inspection
allocates a stream-owned callback context and four existing message/output slices,
plus independently negotiated per-leg compression storage, before accepting.
The context implements the existing Connection helper ABI without owning sockets;
HTTP request views are never captured. Message, dynamic output, connection and
close semantics reuse the existing handlers/codecs. Input credit returns once the
assembler/output owns the bytes, allowing messages larger than an H2 window.
`onOpen` follows acceptance send completion; Close acknowledgements follow the
corresponding send completions. Closing has a fixed five-second deadline and
`onClose` runs once on retirement. Cancellation and failures release only that
stream's state and credit; post-acceptance failure uses CANCEL. Ordinary HTTP and
other tunnels may share the downstream connection. The existing exchange machinery
adds no gRPC metadata or metrics for WebSocket. Ordinary request-body consumers
still return 503. H1 GET Upgrade can also use an H2 upstream: validate the client
handshake before upstream work, omit connection-specific and Key/Accept fields
from Extended CONNECT, and generate H1 101/Accept only after validated H2 acceptance.
Each H1 client maps to one independently cancelled H2 stream; pooled H2 sessions
can be shared by H1 and H2 clients. After stream creation succeeds, the H1 request
epoch transfers to the tunnel while its opening request completes, preserving
callback/configuration ownership. Failed creation uses ordinary HTTP completion
and releases the original request epoch once.
See [the transport guide](docs/websocket-terminate.md#http2-transport).

Terminate routes support a required subprotocol using
`return websocket(chat, subprotocol: "graphql-transport-ws") { message in message.forward() }`.
The string literal must decode to one nonempty, case-sensitive ASCII HTTP token.
This argument and `maxMessageSize` may appear in either order, once each. HTTP
admission guards run first; a missing client offer gets 400 before upstream connect.
The upstream request is restricted to the one required offer, preserving coalesced
message bytes. A backend 101 must select that exact token before any response bytes
are sent. Without the option, the backend may select a validated offer or omit
selection. Bare passthrough does not accept the option. The policy is route-owned
and pinned across I/O, including after native relocation; compiler and serving
binaries must agree on native format 16. See [terminate mode](docs/websocket-terminate.md).

The `message.close(code, "reason")` verdict, final or in a guard else-branch, sends a fixed reason to both
peers during the handler-initiated close handshake. The code follows the existing
RFC 6455 validation; the reason must be a string literal containing valid UTF-8,
at most 123 decoded bytes. Empty reasons and embedded NUL are allowed. Reasons
are immutable route-owned views retained by the loaded program and relocated in
native artifacts. Each argument-bearing guard close selects
its own immutable policy, up to the existing four-guard limit. `close(code)` has
an empty reason, even when a default close has a reason. Bare `close()` preserves
its existing use of the route's default code/reason. Guard policies are indexed
by the existing byte-sized verdict ABI and remain pinned with the route config;
there is no message-time allocation. A peer Close retains its original payload on the forward leg and
receives the existing normal-closure echo without the configured reason.
The echo uses its direction's idle output slice, retained until send completion;
no extra slices or enlarged inline close-frame buffers are needed.

General JSON message expressions use the ordinary optional API and shared
MIR/RIR path: dynamic RFC 6901 pointers, independent Json values, scalar/collection
queries, member/set/remove/append edits, JSON construction, stringify and concrete
struct decoding. `json(value)`/`json.encode(value)` yield optional text;
`json.value(value)` yields optional Json. Json remains nominally distinct from
text, and optional arguments require explicit unwrapping. Parse/edit/decoding
failure and arena exhaustion retain ordinary nil handling. Decoded/edited values
use the connection's existing message arena and are retired only after output
has been copied. Scalar queries and validated raw views keep their existing
allocation behavior. Parser limits (8192 bytes, 2048 nodes, depth64), message
bounds and the 256KiB intermediate-arena budget remain in force.

The four-clause/32-node JSON predicate forest and fixed policy tables describe
the specialized recipe lowering below. Their source shapes remain fast paths;
callbacks outside those shapes use shared IR with ordinary parser/local bounds.
General error-capable lets and helper-internal evaluation still require
integration. A synthesized logical
negation is distinguished from optional equality in the common analyzer:
`!optionalBool` rejects until unwrapped; `optionalBool == false` remains a plain
Boolean equality result. HTTP capability evidence is recorded at recursive
expression analysis before folding and propagated through helper metadata and
HIR copies, so an unused argument or folded helper read cannot bypass the
message phase boundary.

General regex expressions lower through the existing `StrRegexMatch` operation
with the ordinary literal-pattern and unwrapped-String checks. Message codegen
uses the shared Vectorscan scanner's tri-state helper (match/no-match/failure),
branches on failure and returns Close before Boolean negation or a continuation
can consume it. The raw-text specialized recipe uses the same failure contract;
ordinary HTTP retains its existing Boolean helper. Selected branches and logical
short circuits skip unreached scans. A reached unused regex let still scans, and
therefore still closes on failure. Normal JSON decoding may supply independent
String, numberText, stringify or kind values. Regex globals already have unique
module identities, so linking multiple callbacks and HTTP entries retains each
owned database and native artifact metadata. No new regex library or syntax is
introduced.

General synchronous callbacks also accept `message.forward(value)` with an
unwrapped `str` or `Bytes` expression, including conditional pure-helper results,
callback-local values and a guard-unwrapped `uuid()`. `str` selects Text and
validates UTF-8 even for Binary input; Bytes selects Binary. Bare forward keeps
the incoming kind. The specialized `message.text` affix recipe applies the same
UTF-8 rule to valid Binary payloads. No implicit conversion or interpolation is
introduced. Values borrowed from HTTP admission remain prohibited.

Message callback `guard let` and `if let` initializers with runtime presence
use the same lexical `LetIn`/`BoundValue` representation as callback locals.
The producer is evaluated once before its presence check; success-path reads
reuse that value. Known nil/error branches retain their existing static typing
and pruning. A surrounding untaken branch performs no initialization.
The existing digest and HMAC builtins are available on plain message strings,
including raw Binary `message.text` bytes; optional hex results use the message
arena and its existing crypto budget. Pool failure remains nil and follows the
source's declared guard/else branch. No new crypto dependency or conversion is
introduced. General error integration and helper-internal lexical
semantics remain separate completion work.

`message.close(code, reason)` also accepts runtime plain `i32` and `str` values.
Known invalid codes and reasons remain compile errors. Runtime invalid codes
are checked before narrowing; an invalid code/reason or invalid dynamic Text
produces a 1011 close, and over-limit dynamic output produces 1009. Reasons
retain their 123-byte UTF-8 bound, independently of the data-message limit.
Argumentless closes and fixed route-owned policies retain the behavior above.

Shared HIR/MIR output nodes become verified RIR `ws.forward` / `ws.close`
operations and use explicit native-allowlisted publication helpers. Only the
selected branch publishes. A synchronous callback borrows its result until
inspection copies it into the existing owned output slice; later message-arena
retirement cannot invalidate an asynchronous send. A closing inspector copies
its echo reason separately before the other direction can reuse callback
scratch. Before consuming a subsequent final data frame, a dynamic-output route
reserves its configured maximum message size and the maximum close payload;
insufficient space flushes prior output before the next callback. Expanding
routes retain the existing io_uring receive-pause strategy. There is no extra
per-message allocation or runtime LLVM dependency. Message/output storage follows the configured bounded capacity described below.
Open/close lifecycle contexts are supported; RFC 7692 compression remains pending.

Current terminate handlers support `guard` conditions over `message.fromClient`,
`message.isText`, `message.isBinary`, `message.len` comparisons, and
`message.text.matches(re"…")`, `message.text == "literal"` (or `!=`, with the
literal on either side), `message.text.isEmpty`, `message.text.hasPrefix("literal")`,
`message.text.hasSuffix("literal")`, and `message.text.contains("literal")`.
Literal predicates compare exact payload bytes and use the ordinary string-literal escape decoder; empty literals
and embedded NUL bytes are supported. Like `text.matches`, these predicates do
not implicitly filter the opcode: combine them with `message.isText` when needed.
`isEmpty` tests the reassembled byte length without reading the payload.
Prefix/suffix predicates accept one string literal, compare only the selected byte
range, and match empty literals on every message. Short messages fail before any
payload access. `contains` searches for a contiguous byte substring, including
embedded NUL; an empty substring matches every message. It does not interpret
regex metacharacters or normalize Unicode. Dynamic arguments and interpolation
remain unsupported.
The HTTP route prelude before a terminating `websocket(...) { message in ... }`
runs as the ordinary request JIT handler before its final direct forward to the
same WebSocket upstream. It uses ordinary request expressions, locals, helpers,
JSON/regex, guards, effects, waits and route decorators with their
existing ordering and limits. `chain before` steps participate in that admission
path. A rejection returns locally without opening the WebSocket upstream.
The callback declaration must be the route's final top-level statement; nested
callback declarations remain unsupported.
HTTP values cannot be captured by the separate message callback; compile-time
constants alone may cross the upgrade boundary. Message helper purity is checked
only in the callback's analyzer scope, not in the enclosing HTTP route. The four
message conditional clauses remain independent of HTTP guard capacity. Origin is
enforced only when the route adds a request guard; terminate mode does not add
implicit Origin validation. Strict opening-handshake validation still runs before
the resulting WebSocket forward, including when admission mutates request headers.
The DSL exposes complete Text/Binary messages. Wire opcodes, FIN, masking,
continuation frames and Ping/Pong/Close frames are runtime-internal details.
The legacy `frame` binding and `.opcode` access are rejected; message type
selection uses `message.isText` / `message.isBinary`.

Response-header `chain after` steps share the ordinary HTTP effect/commit path,
including local admission rejection and the accepted upstream 101. The runtime
stabilizes request-derived values across rewrites. Existing HTTP wait/for
restrictions still apply. Mutations cannot rewrite protected 101 Connection,
Upgrade or Sec-WebSocket handshake fields after negotiation; they fail before
publishing the handshake. HTTP response effects never become message captures.
Chain-after helper analysis currently rejects lexical local initializers containing
checked arithmetic (`+`, `-`, `*`, `/`, `%`) or integer casts. This is an explicit
unsupported case rather than a permission to reorder or discard those effects;
ordinary response-header expressions remain available while ordered lexical
materialization is developed.

```swift
upstream chat at "127.0.0.1:9000"
route GET "/chat" {
    return websocket(chat) { message in
        guard !message.fromClient || !message.isText || !message.text.matches(re".*spam.*") else {
            message.drop()
        }
        message.forward()
    }
}
```

This drops matching client text messages and forwards upstream/binary messages
without scanning their payloads. Regex `matches` tests the whole message, so the
explicit `.*` enables substring filtering here. Control frames are relayed without
invoking the handler.

Fixed text replacement is implemented as `message.forward("replacement")` in the
handler's final verdict or a guard else-branch. It replaces the selected Text or
Binary message with a Text message, including an empty string. Each of the up to
four guards may select an independent literal; the first failing guard wins. Bare
`message.forward()` retains the original message even when the final verdict has a
replacement. Close policies and text replacements use independent route tables.
Control frames retain their existing relay behavior.
Fixed Binary replacement is implemented as `message.forward(b"\x00\xff")`,
in the final verdict or a guard else-branch. It reuses the existing exact-byte
literal decoder and its 4096-byte decoded limit; it must also fit `maxMessageSize`.
The adjacent `b"..."` form accepts raw bytes and the escapes `\n`, `\r`,
`\t`, `\\`, `\"`, and `\xHH`; NUL is `\x00`. Empty and non-UTF-8 payloads are valid.
Immutable Bytes aliases and pure helpers normalized to these literals are also
accepted. Concatenation, Unicode escapes and interpolation are rejected. Complete
borrowed message payloads also support Binary output as described below.
Text or Binary input becomes Binary output; ordinary string replacements still
produce Text. Bare `forward()` keeps the original message, and control frames
bypass the handler. Malformed Text input remains a protocol error before dispatch.
The existing immutable rewrite recipe carries an additive Binary-literal source
tag; its fields, action ABI, native layout, connection size and SlicePool budget
are unchanged. Older native readers reject the unknown tag during validation.
The loader copies decoded bytes into retained route storage; output framing copies
those bytes into the owned send slice before asynchronous I/O.

A terminate route defaults to a 16370-byte `maxMessageSize`: one 16 KiB slice minus
the maximum 14-byte WebSocket header. Explicit limits may range from 1 through 262130
bytes (256 KiB minus the same header allowance), including `16kb` and `64kb`.
Limits above the default acquire four bulk slices atomically from the existing
shard-local SlicePool: one complete-message and one owned output buffer per
direction. Failure returns all acquired slices and closes without silently
lowering the limit. Ordinary I/O slices stream into message storage; outbound
frames retain owned storage through send and cancellation retirement. A fixed replacement uses ordinary string escape decoding and must fit both
`maxMessageSize` and the bounded terminate storage cap. Bounded text concatenation is
also supported: `message.forward("prefix" + message.text + "suffix")`, including either
affix alone or an identity `message.text`. Route-local `let` strings whose values
are known at compile time, including aliases of such strings, may supply fixed
replacements or affix leaves. Their decoded bytes are copied into the same
route-owned recipe as literals; request-derived, optional, and non-string values
are rejected. Calls do not participate in this specialized `+` grammar. Constant strings obey the same UTF-8,
combined fixed-byte limit, and expression-node limits as literal leaves. The
expression contains at most 32 nodes (literals or constant references, `+`, and
at most one dynamic source): either `message.text` or one previously guard-unwrapped
`json.string` alias. Parentheses preserve concatenation order. The JSON alias may
come from the root document or guard-unwrapped `json.get` selections; document, selected-value,
kind-name, bool, integer, and count aliases are not output strings. A binding is
visible only after its guard succeeds, including in later guard else branches;
the binding being declared is unavailable in its own else branch. Constant
fragments are folded into immutable prefix/suffix views. Other fields, functions,
two aliases, combining an alias with `message.text`, interpolation, and injection
remain unsupported by the affix grammar. A `message.text` recipe validates UTF-8
for either input kind; a JSON string
recipe can select a valid JSON string from Text or Binary input and emits Text.
Empty values, embedded NUL, and Unicode are preserved without normalization.
The final payload, including both affixes, must fit both bounds; overflow fails
before a rewritten frame is emitted.

`json.get` in a message guard accepts either a validated document or an earlier
unwrapped selected Json value. A literal RFC 6901 pointer is relative to that
source, including the empty pointer selecting the source itself. Binding and
presence-check forms share this behavior. Chained selections are folded at compile
time into retained root-relative pointer bytes, preserving escaped tokens, NUL,
array index rules and invalid-pointer failures. The combined pointer is capped at
8192 bytes, and each binding still counts against the existing four-guard limit.
Each reached check reparses the bounded full message; no node or borrowed view is
retained across callbacks. Typed scalar aliases are not Json containers, and the
new binding remains unavailable in its own failure branch. Native layout and the
handler ABI are unchanged. See the nested example in
[terminate mode](docs/websocket-terminate.md).

A guard-unwrapped `json.string` alias additionally supports `.matches(re"pattern")`
with the ordinary regex literal validation and full-value semantics. The subject
is decoded UTF-8, including NUL, and follows the same no-normalization rule as
literal predicates. Logical negation and short-circuit conjunction/disjunction
use the existing bounded condition forest. The compiled guard retains its JSON
Pointer and regex pattern separately; the existing JIT/native regex finalization
owns each database. A synchronous scanner borrows only the current thread's JSON
decoding workspace, and no view crosses asynchronous I/O. Decode and regex scan
errors are distinct from a non-match and close before negation. Optional calls,
Json/numberText/stringify and other scalar aliases remain unsupported as regex
receivers. This extends guard accessors and the native helper symbol table without
changing the message handler ABI or native artifact layout.

Direct optional extraction comparisons are also supported in message guards:
`json.string(value) == "subscribe"`, `json.bool(value) == false`, and
`json.int(value) == 42`, with `!=`, either operand order, nil comparisons, and
logical condition composition. Sources are existing validated document or selected
Json aliases. These leaves reuse the corresponding typed guard accessors and
retained paths; they consume no separate typed-binding guard. A failed extraction
is nil, so equality with false requires an actual Boolean false, while inequality
with false includes nil. Exact signed i64 integer rules, string decoding, parser
bounds, and earlier parse/presence guard failures are unchanged. The AST records
parser-generated negation separately from explicit equality with false, preserving
Optional Bool semantics and rejecting bare optional Bool negation. Direct integer
ordering, mismatched literal types, call-to-call comparisons and optional method
calls remain unsupported. Existing alias bindings are still needed for scalar
ordering, string predicates and rewrites. Native format and helper ABI are unchanged.

`json.numberText(documentOrField)` is a separate typed alias for one JSON Number.
It exposes the original decimal lexeme as text, preserving negative zero, decimal
trailing zeros, exponent spelling and arbitrary-size integer digits without a
floating-point or integer conversion. It supports literal string comparisons and
the existing string predicates, but no numeric comparisons, arithmetic or
alias-to-alias comparisons. As a rewrite source it follows the same prior-guard
scope and fixed-affix limits as `json.string`; its source tag stays distinct. The
selected raw token is copied synchronously into the existing owned output slice;
JSON numbers from Text or Binary messages become Text output. Parser and output
bounds remain fail-closed.

`json.stringify(documentOrField)` binds the ordinary compact serialization of any
previously unwrapped JSON value. It follows `Document::write`: strings and object
keys are escaped, member order and number lexemes are preserved, and the existing
writer capacity bounds output. The alias supports literal string comparisons and `isEmpty`/`hasPrefix`/
`hasSuffix`/`contains`, and can be the sole rewrite source
with fixed affixes. It has its own typed guard/source tag. The selected value is
serialized and copied synchronously into the owned output slice; workspace views
do not cross the callback.

The runtime reassembles and validates the original message before invoking the
handler, writes replacement frames to the existing separate output slice, and
pauses input while output drains. For a selected JSON string recipe, the inspector
re-parses the complete message in its bounded thread-local JSON document, decodes
the selected string into that document's scratch writer, and copies it with the
fixed affixes directly into the output slice in the same synchronous call. For a
JSON stringify recipe, it writes the selected value into the document's `other`
workspace and copies those bytes with the affixes in that same call. Parse,
selection, decode, UTF-8, or output-bound failure fails the tunnel closed. Neither
the document source nor its scratch view is stored in a connection or sent
asynchronously. Both directions apply their normal WebSocket masking roles.
Default and branch nonempty prefixes/suffixes use the existing bounded one-shot
upstream receive on io_uring, so multiple CQEs cannot overflow receive storage
before the inspection callback drains it. Literal bytes and JSON Pointer paths are
copied into the loaded program's retained arena; native artifacts relocate both
views, so neither mode retains temporary HIR views. The native artifact format
version is 18, including the JSON recipes, authentication metadata and WebSocket
lifecycle entries. Encoding copies
the prefix, dynamic source, and suffix directly into the existing output slice,
then masks that frame; no concatenation buffer or message-time allocation is
introduced.

The examples in this section include planned syntax and actions. The current
terminate implementation supports bounded reassembled text/binary messages,
forward/drop/close verdicts, fixed literal text replacement, and relays control frames; dynamic modification, injection,
extension negotiation, and the options shown below are not all implemented.

Transparent WebSocket proxy with optional per-message inspection and modification.
Ping/pong handled automatically by runtime (RFC 6455).

**Basic — transparent proxy:**

```swift
get /ws/chat {
    auth(req, role: "user")
    guard req.upgrade == .websocket else { return 400 }
    return websocket(chatService)
}
```

**With options:**

```swift
get /ws/graphql {
    guard req.upgrade == .websocket else { return 400 }
    return websocket(graphqlService,
        subprotocol: "graphql-ws",     // Sec-WebSocket-Protocol negotiation
        maxMessageSize: 1mb             // reject complete messages larger than this
    )
}
```

**Message inspection and modification:**

The trailing block uses `{ message in ... }` and runs once for each complete
reassembled Text/Binary message. Its length is the complete payload byte count,
and `fromClient` identifies the sender. Fragmentation and control frames are
handled by the runtime; application policies do not observe wire frame boundaries.

The callback parameter has the built-in borrowed type `WebSocketMessage`.
Its `fromClient`, `isText` and `isBinary` fields have type `bool`, `len` has
type `i64`, and `text` has type `str`. The last remains a raw-byte view of
either message kind; it does not assert UTF-8 for Binary messages. Ordinary
pure helpers can accept this type or its scalar projections, using the same
type checker and function inliner as HTTP expressions. The WS predicate
lowerer consumes the resulting HIR and emits the existing bounded condition
forest, with no message object allocation or retained payload pointers.
Supported helper predicates comprise Boolean literals/equality/composition,
length comparisons against literals, text equality against literals, and
whole-value regex matching. Both operand orders work for scalar equality.
Non-Boolean conditions and mismatched operands are compile errors.
HTTP reads, request/header mutations and HTTP response effects cannot execute
in the message phase; helpers with discarded statement effects are rejected
as well. Message verdicts remain callback statements. This introduces neither
an HTTP storage representation for messages nor permission to retain a message
past its synchronous callback. A shared compiler entry now lowers pure scalar
callback expressions through MIR/RIR and a private synchronous message ABI in
the same LLVM module as HTTP handlers. It supports integer arithmetic/bitwise
operations, String comparisons, local aliases, guards and full if/else values,
without consuming HTTP route/timer slots. Conditional message values use explicit
RIR branches and verified Phi nodes; nullable/error carrier adaptation happens
on the selected incoming edge. LLVM merges use each predecessor's final helper
continuation, including helpers that split a block internally. The existing specialized JSON/rewrite
path remains available. Internal LetIn/BoundValue nodes retain callback local
initialization order and single evaluation. Initializer-node identities are
rebound into each owning expression pool during normalization/inlining and into
scoped SSA values during RIR materialization, preventing numeric local-slot
capture. Message aliases keep their zero-carrier representation. Nullable UUID
locals use the ordinary runtime allocator/failure contract; ordinary helper
body lets, general error work and close-event context still require
integration. Dynamic output, digest/HMAC and general JSON use shared IR.

`message.connection` projects a borrowed `WebSocketConnection` with downstream
client `remoteAddr: IP`, `remotePort: i32`, `isTls: bool` and selected
`subprotocol: str` (empty when absent). These identify the same downstream
connection in both directions. The compiler uses ordinary helper signatures
and lexical aliases; the connection view has no stored MIR carrier and cannot
outlive the synchronous callback. Scalar projections use typed message inputs
and runtime helpers reading the live connection, rather than HTTP request
parsing or expired request views. Subprotocol storage remains pinned by the
active route configuration and output publication copies it before async sends.
The IP type is available to ordinary HTTP/helper signatures as well. Open/close
event contexts and session state remain separate work.

Synchronous message callbacks share `Cache<IP, i64>` reads and reached bare
writes with the ordinary type checker and shared MIR/RIR. The connection IP
keeps its IP domain through RIR, rather than degrading to a source integer.
Read predicates accept `IP` keys and cache counters have type `i64`. `.get` remains optional and `.set`
remains a statement. Lexical sequencing keeps writes behind successful guards
and inside selected branches. Compiled HTTP and message accesses carry the
cache declaration name identity as well as its original index. The runtime
resolves identity within the same seqlock snapshot used for table selection,
so a retained old handler cannot address a different cache after slot reuse.
Missing declarations degrade to the ordinary miss/no-op API; moved/resized
slots may lose state, consistent with the lossy cache contract. This provides
no strict session or cross-shard state. Shared codegen resets the monotonic
clock latch for each callback that reads time; repeated reads within that
invocation remain stable.

The message also projects two nominal, closed domains: `kind` is
`WebSocketMessageKind` (`text`, `binary`), and `direction` is `WebSocketDirection`
(`clientToUpstream`, `upstreamToClient`). Fully qualified case references,
`==`/`!=`, and generic `Eq` use the common analyzer. Their identity is preserved
across imports, helper parameters/returns and ordinary HTTP locals. The types
are distinct from each other and from Bool/integer/string values, and do not
conform to `Ord`. Scalar storage after type checking uses the existing i32 MIR
carrier; source-level integer operations or wire opcodes are not exposed.
Message-phase lowering compares each domain's first-case predicate using the
existing single-evaluation Boolean equality node. Complete messages have only
Text/Binary kinds; Ping/Pong/Close/Continuation remain runtime protocol events.
The old Boolean properties remain supported. Ordinary `match` accepts both
fully qualified cases and contextual `.case` patterns for these closed domains,
in helpers, HTTP routes and message callbacks. An unguarded complete pair or
wildcard is required where ordinary match requires exhaustiveness. Duplicate
cases, cross-domain cases, payload patterns and integer/Boolean substitutions
are rejected. The matched value retains nominal typing; a reached resource
producer in a lexical helper/callback selector runs once.

General message callbacks retain lexical bindings through ordinary pure helper
inlining. Reached helper local/guard producers and actual arguments run once,
including unused resource-producing arguments; argument order is preserved and
only the selected branch executes. Pure immutable message/scalar projections
may be substituted. Fallible helper values and aliases retain the ordinary
error carrier through lexical local storage, `guard let`, `if let` and
`.or(default)` recovery. Successful false/zero/empty values stay present; nil
and errors stay distinct. A stored error does not implicitly throw. Named
error domains survive successful helper branches; incompatible domains are
rejected. `guard match` uses the same final-wildcard requirement as HTTP.
The inferred `Int` carrier is also valid across these fallible boundaries and
preserves its full 128-bit payload; fixed-width fallible `i64` remains rejected
until explicitly recovered.
Response/effect/yield helper integration remains pending, and unsupported
bodies are diagnosed instead of silently dropping work.

Unwrapped String concatenation and the byte-exact `hasPrefix`, `hasSuffix`,
`contains` and `isEmpty` operations share the HTTP compiler path. Concatenation
owns bytes in the existing bounded arena and stops on allocation failure. Text
publication still checks UTF-8 and message/frame limits; known invalid literal
components and a proven minimum output exceeding a limit are compile errors.
General source interpolation and Bytes `+` concatenation remain unsupported.

`message.payload` projects an immutable `Bytes` view of the complete payload,
regardless of message kind. It borrows the runtime message buffer for the
synchronous callback; helpers cannot retain it past that callback. The public
type is distinct from `str`, supports byte-exact `Eq`, `.count: i32` and
`.isEmpty: bool`, and uses the existing `b"..."` literals (4096 decoded bytes
per literal). Text message views contain encoded UTF-8 bytes; Binary message
views have no text-validity requirement. The existing `message.text` API is
unchanged. Arbitrary-byte equality has no implicit text conversion or regex
decoding, and count measures octets, including NUL and multi-byte encodings.

The same Bytes type is usable in ordinary helper signatures, returns, imports
and HTTP locals. `req.bodyBytes` is the typed byte projection of the existing
request body read; it emits the same ReqBody operation, so complete-body
buffering, rejection of unsupported body framing, size limits and request
lifetimes remain those of `req.body`. HIR retains decoded literal bytes in
module-owned storage, independent of the AST's response-body pool. After source type checking, MIR
reuses the pointer/length string carrier and byte equality. RIR `str.length`
extracts the i32 length without reading payload memory; its builder and verifier
require a plain string carrier and i32 result. This is separate from the RIR
`Bytes` kind used internally for fixed-size cryptographic outputs. No new
runtime helper or allocation is needed. Message predicates lower payload count,
emptiness and literal byte equality to existing length/raw-comparison nodes.
Dynamic scalar payload replacement is supported as described below; byte indexing/concatenation remains unsupported.

The callback parameter uses an ordinary source identifier, recorded on the AST
and analyzer-only handler metadata. Its spelling is not part of the runtime or
native ABI. Callback-local `let` bindings share ordinary expression analysis,
declared-type checking and function-expression normalization. A separate scratch
route and function own their temporary HIR. The sole message parameter is local
0; normalized immutable aliases refer to it or to infallible scalar computations.
Supported initializers are scalar literals, message aliases/projections, byte
counts, supported comparisons and Boolean composition, including helpers whose
normalized bodies use these forms. Optional values, regex/JSON operations and
HTTP reads/effects are rejected even when unused. Restricting substitution to
infallible reads preserves eager-let semantics without introducing deferred
fallible work or runtime storage. Predicates consume normalized HIR in the
existing bounded lowerer; aliases never enter the HTTP route's local storage.
Message aliases can receive verdicts, and text aliases can feed the existing
text recipe and JSON parse guards. Fixed Binary output accepts Bytes aliases and
pure helper results that normalize to exact-byte literals, as well as the complete
borrowed message payload. Close reasons
keep their literal-only contract; close codes accept constant integer aliases.

Boolean helper results support ordinary `if`/`else` expressions with two
nonconstant predicate arms, including nesting and generic/helper composition.
Both branches use the existing message predicate subset. The selector evaluates
once, followed by exactly one arm; outer negation inverts the chosen result,
without converting a reached decode/scan error into a Boolean value. Helpers with
infallible immutable selectors and arms may also initialize callback lets or feed
nullable-helper conditions. Callback regex/JSON locals use lexical shared IR
rather than recipe substitution, including reached unused work; guarded predicate
calls retain their reached evaluation and error behavior.

Lowering reuses normalized HIR IfElse and appends one BoolSelect node with three
owned postorder operands: bound is the selector index, lhs/rhs are true/false
indices. The JIT validates all three backward references and single ownership,
then emits branch control flow rather than an eager LLVM select. It does not
expand the selector into two Boolean clauses. All children and the selection node
share the existing 32-node forest budget, with no extra source clause, runtime
state, helper symbol, handler ABI field or native-layout change. The existing
constant-arm And/Or lowering remains compact.

Reached JSON scalar aliases also feed ordinary typed predicate helpers. A
compiler-only scope temporarily reconstructs their nonoptional parse/get/scalar
expressions, normalizes the helper with the shared type checker, then restores
locals before returning. The same scope builder handles optional initializers;
no proof local escapes an arm or enters the HTTP route's runtime local storage.

Typed predicate lowering accepts only the reconstructed nonoptional message-root
parse, optionally one get carrying the complete validated path, and a supported
scalar projection. User parse/get/scalar calls remain optional; helper wrapping
cannot create a proof. Bool helpers use existing BoolEqual/BoolSelect composition.
String equality preserves string/numberText/stringify/kind sources, and regex
helpers over decoded JSON String use the existing JsonStringRegex operation.
I32 count helpers use ordinary Eq/Ord constraints and existing count comparisons.
Numeric bounds may normalize to compile-time integers, including inferred I64
helper results, without truncation or new I64 annotations/generic support.

These predicate calls retain the existing literal/constant comparison limits:
no String ordering, general scalar-to-scalar comparison (except Bool), rendered
number/stringify regex, dynamic pointers, arithmetic on JSON values or ordinary
JSON-let substitution is added. Earlier presence and kind guards still dominate
all uses, including wrong-kind, nil, false, zero and empty values. Existing source
clauses, condition nodes, handler ABI and native layout are unchanged.

The lexical scope includes compile-time admission constants and is discarded at
the callback boundary. Locals require fresh names across lets, captures and JSON
proof aliases; the `json` namespace cannot be a local let. The parameter may
shadow an outer name or namespace. Reads of a previous fixed spelling such as
`message` after parameter renaming are ordinary name lookups. The shared AST
block limit remains eight statements. The 16-local HTTP admission budget stays
independent of the message parameter and callback lets. Lets do not count toward the four source
guards, whose combined condition forest remains bounded to 32 nodes. JSON proof
aliases retain their separate bounded representation. General nested blocks,
arbitrary computation, loops, and lifecycle entry points remain subsequent work.

Ordinary `if` / `else if` / `else` syntax now selects message verdicts. A
nonterminal `if` must omit else and end its taken arm with a verdict; false falls
through to the next statement. A terminal if-chain requires a final else and
ends the callback on every path. Arms currently contain immutable infallible
lets, guards and early if statements followed by a verdict or a complete nested
conditional tree. Every callback path must terminate. JSON optional bindings are
supported in if-let conditions through the same resolver as guard-let. Branch locals use the same analyzer and helper
normalization as callback locals, with lexical scope restored after each arm.
Sibling arms may reuse names, and branch names never resolve a condition or
leak into later statements. The full HTTP admission-local capacity is preserved
independently of locals in the callback and its current branch. All arms are
checked even when a constant condition makes one unreachable.

Each if/else-if condition lowers to one existing condition root with inverted
polarity: its true source condition takes the root's false verdict. This makes
ordered guard roots implement the branch chain without repeated condition
execution, while preserving short-circuit predicates and scan-error exits.
Each guard, if or else-if shares the four-clause budget, and all roots share the
32-node forest. The shared eight-statement AST block limit applies per arm;
the parser also bounds recursive if syntax before analysis. A complete if/else
chain must end its callback or branch block. Branch verdicts reuse existing close/forward
policy slots; a no-argument if-branch close receives its own 1000/empty policy
so a final else's close policy cannot change it. Bare closes in existing guard
else-statements retain their route-default contract. The default final else uses
the existing default-verdict path, so neither native format nor runtime/JIT ABI
changes. Close-event values and general control flow remain subsequent work.

Nested if trees preserve each ancestor's single evaluation using forward control
edges on condition roots. `WsLenGuard` and the compiler/JIT `WsLenGuardSpec` append
pass/fail targets. Unset targets retain the previous sequential guard contract.
Explicit targets select a later root, a known terminal verdict, or the configured
default. An early nested if uses a forward boundary on its false edge to skip its
entire taken subtree before resuming later source statements. Branch compilation
restores lexical locals before analyzing siblings; nested locals and sixteen
admission constants have independent capacity bounded by the existing clause and
block limits. Both arms are checked and count toward the four-condition and
32-node budgets. A complete nested tree never duplicates parent predicates.

The JIT validates forward-only root targets and continuation boundaries before
emitting one block per root. It rejects operand entry, self/backward control edges,
out-of-range indices, unknown verdicts/tags, and targets on operand nodes. The
postorder predicate forest still requires each operand to have exactly one parent.
Root edges do not change predicate short-circuit behavior or reached decode/scan
error exits. Encoded targets are compiler/JIT data and never become runtime
verdicts. Source and native loading share this emission path; the serialized
native format, message handler function ABI and retained recipe tables are
unchanged. No runtime allocation or LLVM dependency is added to rut_runtime.

Branch guard and if-let analysis share the existing bounded JSON proof resolver.
An optional condition appends its presence test and exposes its alias only while
analyzing the true arm, restoring the proof scope before the failure arm. Guard
aliases are added after analyzing their failure verdict, so failure cannot read
its not-yet-bound value. A branch saves/restores both ordinary and JSON binding
scopes. This supports the existing parse/get/string/numberText/bool/int/stringify/
kind/count subset, including false/zero/empty successful values and JSON null
presence where the operation defines it. Optional initializers also accept pure
helpers that normalize to the same parse/get/scalar projection. The analyzer
materializes earlier proof aliases as nonoptional typed expressions in temporary
scratch locals, runs ordinary type checking and helper normalization, then
restores the local scope. Only projections rooted in this callback's borrowed
message and compile-time pointer strings lower to the existing presence tests.
Generic forwarding of unwrapped inputs and imported helper namespaces use their
ordinary language semantics. No proof value escapes into HTTP/MIR storage.
One-sided conditional helper returns are lowered as lazy conjunctions of the
selector and the remaining optional expression. Exactly one arm continues toward
a JSON projection; the other is nil. A nil then-arm negates the selector, including
its whole compound predicate. Nested selectors and Boolean helper guards retain
source order and evaluate each reached selector once. Selector nodes and AND
nodes are operands; only the final presence root is a source clause. All nodes
share the existing 32-node budget, with one of four clauses per binding call.
The alias is published only after the complete optional expression is lowered.

JSON guard-let and if-let inside helpers use the ordinary normalized HasValue /
ValueOf expressions. Lowering a reached HasValue appends its bounded optional
predicate and records its source expression with the resulting projection only
for the success continuation. ValueOf must structurally match a live proof;
helper inlining copies expression trees, so pointer identity is insufficient.
Matching is restricted to the concrete projection/selector expression forms and
bounded nesting. It compares operation, type, missing channels, literal/field
values, receiver and operands, distinguishing otherwise-similar JSON paths.

A proven Json ValueOf supplies that root-relative path to later get/scalar
operations. Returning a proven binding emits a constant-present operand instead
of repeating its extraction. Proof scopes are restored before leaving the
continuation, including failed lowering. Proofs stay in bounded compiler scratch;
no value storage, runtime operation or serialization field is introduced. A
caller binding publishes only a successful projection.

Helpers may select different immutable JSON projections or return a fallback
projection from an optional-binding failure arm. Such values lower to a forward
control graph: each selector runs once and each successful leaf specializes the
callback continuation with its own alias kind/path and proof scope. An absent
selected value enters the caller's failure continuation, rather than trying a
sibling alternative; explicit helper fallbacks are taken only on their own
HasValue absence edge. No choice slot or dynamic path is stored at runtime.

Specialized callback copies count original source clauses once, using the maximum
continuation count before analyzing a shared failure arm. All generated predicate
operands, control roots and early-if absence joins share the 32-node limit. The
four source clauses and existing close/forward policy-table limits remain. The
first guard continuation retains the lexical default recipe; later specializations
use branch policies, preserving both their own path and existing bare guard-close
behavior. An early optional if returns a distinct absence-join handle so later
statements cannot overwrite the selector edge that chooses another value.

JIT validation retains four legacy sequential roots and permits explicit forward
control roots within the same 32-node forest. Existing operand ownership, target,
cycle and action checks remain. Compiler source clauses stay bounded separately.
These recipe tables do not represent JSON edits, runtime paths or general
optional computations; those use shared IR. Initializer-less callback shorthand
bindings remain unsupported. The recipe path adds no runtime storage, native
format, accessor tag or handler ABI.

Ordinary optional helper results now use the same bounded continuation lowering.
Successful leaves may be the existing infallible immutable subset: scalar/Bytes
literals, borrowed message/field aliases, byte counts, supported comparisons and
Boolean composition. A leaf stores a private descriptor pointing into the callback
normalization pool; publishing it adds only a compiler-local immutable binding.
Scoped ValueOf proofs can supply later selectors, message text parsing and literal
JSON pointers. Each selected alternative retains its own normalized value; false,
zero and empty text/Bytes remain present. Callback arm exit restores both value
and JSON alias scopes. No borrowed view escapes the synchronous message callback.

Inside nullable helpers, ordinary eager `.or(fallback)` / `any(value, fallback)`
may lower to presence alternatives only when the fallback normalizes to that
infallible immutable subset. Omitting its evaluation on a present path cannot
change effects or errors. Regex scans, HTTP/state effects and other fallible
fallback work are rejected, preserving ordinary evaluation/error semantics.
The general callback path separately supports ordinary nullable scalar locals
and computations with explicit unwrapping. Compile-time Bytes aliases
and helper results also feed the existing LiteralBinary recipe.

`message.forward(message.payload)` accepts the complete borrowed Bytes value,
including immutable aliases, inlined pure helper returns and reached optional
bindings. It always emits Binary, even for Text input; bare `forward()` preserves
the original kind. Normalization must resolve to the current callback message's
payload field in this specialized recipe. General scalar output may select
another Bytes expression; request bodies, slices and byte concatenation remain
unsupported. Empty Bytes emits an empty Binary frame; invalid UTF-8 in a Binary
input remains byte-exact, while malformed Text is rejected before the handler.

An appended MessageBytes rewrite-source tag reuses the existing recipe fields,
ForwardText action and native layout. It carries no source pointer or affixes;
metadata validation rejects nonempty prefix/suffix and JSON paths. Older readers
reject the unknown tag; native artifacts retain the same-build identity contract.
Output sizing includes the full reassembled payload in both bounds checks and
pre-dispatch drain estimates. The inspector copies into the separate owned output
slice before asynchronous I/O; no input pointer, per-message allocation or new
connection state is added. Fragmentation, partial reads, control relay and both
I/O backends retain their existing ownership and cancellation paths.

A branch sequence tracks its entry and pending continuation edge. A guard's
success edge or an early if's false edge is patched to the next source condition,
or directly to the terminal verdict/default if no further condition follows.
This prevents a successful final guard or absent early binding from entering a
sibling arm. Nested failure verdicts terminate normally; reached extraction tests
are evaluated once, with existing short-circuit and decode/scan error behavior.
Each guard/if-let still consumes one of the four clauses and shares the 32-node
budget. The parser reuses If's existing binding metadata and Swift if-let surface;
no keyword, runtime allocation, JIT control tag, handler ABI or native format is added.

```swift
return websocket(eventService, maxMessageSize: 4kb) { message in
    guard message.len <= 2048 else { message.close(1009, "message too large") }
    guard !message.fromClient || !message.isText || message.text != "blocked" else {
        message.drop()
    }
    message.forward()
}
```

`forward()` forwards a complete message, `forward(text)` replaces it using a
bounded text recipe, and `drop()` discards the complete message. `close()` is a
connection policy action: the runtime performs the Close handshake with both
peers. No action exposes raw control-frame construction. Text rewrite recipes
and text predicates follow the constraints described above.

**Message JSON validation.** A handler condition may compare
`json.parse(message.text)` with `nil`, in either operand order, using `==` or `!=`.
This reuses the ordinary optional-JSON syntax; JSON null remains a successful
parse. The condition composes with message type/direction guards and the existing
short-circuit condition forest. Calls shadowing the `json` namespace are rejected.

A handler may also unwrap the document with
`guard let document = json.parse(message.text) else { message.close(1007) }`.
Subsequent guards may compare `json.get(document, "/name")` with `nil` in either
operand order, using `==`, `!=`, `!`, `&&` and `||`. The path must be a string
literal and follows the ordinary RFC 6901 JSON Pointer semantics: empty selects
the root, `/` separates tokens, `~0` and `~1` decode tilde and slash, and arrays
use zero-based indices. A present JSON null node counts as present; missing or
invalid paths return nil. Literal escapes, including embedded NUL, are decoded.
Bindings require fresh names (including no collision with route locals, `json`
or `message`), become available only after their guard and stay inside this
handler. A validated document alias supports `json.get` presence checks, while
typed string, boolean, and integer bindings and literal comparisons are limited to the
operations below.
General document operations, arbitrary value extraction and rewriting remain
unsupported. Each binding guard counts toward the four-source-clause limit.

JSON aliases may be unwrapped one step further for string routing policies:
`guard let field = json.get(document, "/type") ...` binds a selected Json value,
and `guard let kind = json.string(field) ...` binds it only when that value is a
JSON string. `json.string(document)` also checks a root JSON string. Missing
fields, null, numbers, booleans, arrays and objects fail the string binding.
The resulting alias can be compared with a string literal using `==` or `!=`
in either operand order, or checked with `.isEmpty`, `.hasPrefix("literal")`,
`.hasSuffix("literal")`, and `.contains("literal")`. Predicates compare decoded
JSON string bytes exactly, with no Unicode normalization. Empty prefix, suffix,
and contains literals match any valid string; parsing, field presence, and string
type checks still happen first. These path aliases are compile-time metadata:
every reached check reparses the full bounded message and retains no document
node or borrowed string. Nested `get` accepts an earlier guard-unwrapped Json
selection. Direct optional `json.get` values, strings used as Json, documents
used as strings without `json.string` remain type errors. Dynamic paths and
ordinary extraction use shared IR. The specialized predicates retain their
four-clause and 32-condition-node tables.

JSON booleans can be unwrapped with `json.bool(documentOrField)` after JSON
parsing and, for a selected field, a `json.get` presence guard. Both JSON `true`
and `false` are successful bindings; JSON null, missing fields, and every other
JSON kind fail. Bool aliases support bare truth checks, `!`, short-circuit
`&&`/`||`, and `==`/`!=` with a Bool literal on either side. Comparison leaves
are limited to the bare alias and one Bool literal. They use the same bounded
path metadata and per-thread reparsing workspace as string bindings.

JSON integer fields can be unwrapped with `json.int(documentOrField)` after the
same parse and optional presence guards. This accepts only exact signed 64-bit
integer tokens: fractional/exponent forms, overflow, strings, booleans, null,
and missing fields fail the binding. Integer aliases compare with an integer
literal using `==`, `!=`, `<`, `<=`, `>`, or `>=` in either operand order, and
those comparisons can be composed with `!`, `&&`, and `||`. Comparison leaves
are limited to a bare alias and one literal; arithmetic and alias-to-alias
comparisons are unsupported. The JSON integer threshold uses its own signed
64-bit field, independent of the existing message-length bound.

JSON structure aliases use `json.kind(documentOrField)` or
`json.count(documentOrField)` after the same parse and optional presence guards.
`kind` binds the exact lowercase label `null`, `boolean`, `number`, `string`,
`array`, or `object`; JSON null is a successful `null` binding. It supports only
`==`/`!=` against a string literal in either operand order, plus `!`, `&&`, and
`||`. Equality with any other literal label is false. `count` succeeds only for
arrays and objects and returns their direct element/member count, including zero for empty
containers; it does not count descendants. Count aliases compare with signed
32-bit integer literals using the six integer comparisons, and out-of-range
literals are rejected. Arithmetic and alias-to-alias comparisons are unsupported.
These checks use the same bounded JSON workspace and per-check reparse behavior.
Within the specialized recipe, the four source-guard limit allows a
parse/get/kind/comparison chain or a parse/get/count/comparison chain, but cannot
combine both complete selected-field chains. A root document can bind both kind
and count and combine their predicates within four guards because it needs no
`get` presence guard. Richer source uses shared IR; JSON parser limits still
apply to every path.

The native/JIT helper validates the complete unmasked, reassembled payload with
the existing JSON parser and a bounded workspace per worker thread. It accepts
at most 8192 bytes, 2048 nodes and depth 64, rejects duplicate decoded object
keys, and clears its borrowed payload view before returning. Over-limit input
is a parse failure; `maxMessageSize` does not raise the JSON parser limits. Raw
binary payloads follow the same byte-oriented text-access semantics; policies
that validate only Text messages should explicitly check `message.isText`.
The full 64-bit message length is checked before narrowing. No message-time heap
allocation, new dependency, runtime layout, or native artifact version change
is needed; native artifacts reference the exported JSON helpers. Each reached
presence check reparses the immutable payload in the same bounded workspace.
No document or payload-address cache survives a handler invocation, so reuse of
message buffers cannot retain fields from an earlier message.

**Runtime semantics (passthrough tunnel).**

The runtime implements transparent **passthrough** and a bounded terminate mode
with message inspection. In passthrough, after a proxied upstream
answers `101 Switching Protocols`, the connection becomes a full-duplex byte
tunnel: two independent ping-pong loops (read one side → send to the other →
re-read), each with its own buffer for natural backpressure.

- **Upgrade gating.** A `101` is only honored as a tunnel when the *client*
  actually requested the upgrade (`Connection: upgrade`). A `101` to a plain
  keep-alive request is treated as a protocol violation and the connection is
  closed — a misbehaving or hostile backend cannot hijack the connection and
  have pipelined bytes forwarded raw.

- **Terminate-mode opening handshake.** After application HTTP guards pass and
  before connecting upstream, the runtime requires GET over HTTP/1.1, one
  nonempty Host field, exact comma-list Connection tokens and an Upgrade offer
  containing a bare `websocket` token (other valid protocol/version offers may
  coexist), one canonical Base64 key encoding 16 bytes, and one WebSocket Version.
  One `Content-Length: 0` is
  allowed; positive/duplicate Content-Length, Transfer-Encoding, `TE`, and
  Expect fail with 400. A decimal Version from 0 through 255 without leading
  zeroes but other than 13 gets 426 with `Upgrade: websocket`, a Connection
  `Upgrade` option, and `Sec-WebSocket-Version: 13` plus close semantics. Other
  malformed versions get 400. Repeated/comma-separated protocol offers are
  combined after validation as unique case-sensitive ASCII tokens. Before
  sending backend 101, the runtime checks one matching Accept and, if selected,
  one protocol token from the offers, alongside the existing complete-header,
  exact Upgrade/Connection, and independent RFC 7692 extension checks. Invalid requests close with
  400/426 before upstream connect; an invalid backend 101 closes before any 101
  bytes are sent. Non-101 responses use ordinary HTTP forwarding. Origin stays
  explicit application policy. Bare passthrough routes keep generic Upgrade
  behavior. This supported subset is not full RFC 6455 conformance.

- **Terminate compression.** `permessage-deflate` is negotiated independently on
  each leg, with windows 8 through 15 and actual-response context semantics.
  The gateway replaces extension fields rather than relaying the other leg's
  agreement. Before publishing 101, each enabled leg atomically acquires one
  existing 256 KiB bulk slice for a private pinned static C zlib codec with a
  bounded custom allocator. Message inspection sees decoded bytes; its existing
  maximum bounds both decoded input and final output. Compressed input also has
  a per-message wire-work budget of `max + max / 8 + 1024`. Received history is
  retained across dropped messages unless no-context was agreed. Encoding resets
  per message and falls back to the original uncompressed output when compression
  is not beneficial or does not fit. RSV1 is legal only on negotiated initial
  data frames. Controls and ordinary closing ownership are unchanged. The owned
  rewritten 101 retains selected subprotocol metadata through session teardown;
  input header consumption preserves any coalesced first frame. Bounded io_uring
  reads cover the initial 101 and the active compressed/bulk session, including
  terminal CQEs whose data another callback already consumed.

- **Backpressure.** Each direction pauses its read while its paired send drains,
  so a slow peer applies TCP flow control to the fast one. Buffered bytes are
  never split or dropped: a send completion consumes only the submitted prefix
  and re-sends any bytes that raced in. On io_uring (provided-buffer recv), a
  buffer-full `-ENOBUFS` means the overflow was already consumed and discarded,
  so the tunnel fails closed there rather than forwarding a corrupted stream.

- **Terminate-mode Close metadata.** A valid peer Close retains its exact status
  and UTF-8 reason on both the forwarded frame and the reply to its sender.
  An absent status is represented internally by 1005 and emitted as an empty
  body, never as status bytes. The connection owns reply reason storage across
  inspector reset and deferred sends. Each leg tracks Close send completion
  separately from the first valid peer Close; both are required for a clean
  handshake. Once closing starts, application data is discarded, Ping receives
  a same-peer Pong and Close acknowledgements retain framing/status validation.
  A downstream handshake sends TCP FIN independently of a blocked upstream send
  or acknowledgement. Receive prefixes already copied into owned output can be
  retired without reusing that output, so neither leg can strand the other.
  EOF without Close is abnormal. The original shutdown deadline also bounds
  acknowledgement waiting; traffic cannot refresh it. All fd/slot/buffer release
  still uses normal async retirement. TLS emits local close_notify and drains
  its owned ciphertext before FIN; epoll retries SSL_shutdown on its required
  readiness, while io_uring retains the ordinary authenticated raw send owner.
  Pending WebSocket output and the shutdown operation remain distinct. Peer
  close_notify and EOF delivered to the WebSocket callback affect only the
  downstream leg; fatal TLS errors still terminate the connection. A validated
  WebSocket Close is application EOF and the TCP connection is terminal, so
  local TLS shutdown does not wait for a second TLS alert. The same shutdown
  deadline bounds blocked alert output. Received Close metadata is retained
  independently for each leg, separately from the initiating local policy.
  Each reports its first received status/reason, 1005 for an empty Close and
  1006 when no valid Close was received; clean closure requires both handshakes.
  These connection-owned views remain valid during pre-teardown cleanup, even
  after an inspector reset. Optional `onOpen: { connection in ... }` and
  `onClose: { closed in ... }` are synchronous compiled lifecycle entries using
  Swift multiple trailing closures. Open runs after the accepted 101/resources
  and before buffered messages; close runs once before config/TLS/slot teardown,
  including failure/timeout, only for an opened session. The borrowed
  `WebSocketClose` exposes downstream `code`/`reason`, explicit `upstreamCode` /
  `upstreamReason`, `wasClean`, and `connection`. Normal helper/optional/guard,
  Cache and time semantics apply. Bare return ends a hook; implicit fallthrough
  is void. Shared lexical IR evaluates each branch once before continuation,
  without duplicating the rest of the body into every branch. Open may call
  `connection.close(...)` to enter normal bounded closing before messages;
  close callbacks cannot reopen closing or yield. Native metadata version 18
  relocates both hook symbols and retains their regex/config ownership.

- **Connection teardown — drain-then-close (nginx model).** WebSocket shutdown
  is an *application-level* event (the RFC 6455 Close-frame handshake), not a TCP
  half-close. So when either peer closes the underlying TCP connection (FIN), the
  tunnel **stops reading new data but flushes all in-flight and buffered bytes in
  both directions, then tears down both sides.** It does *not* keep relaying new
  data after a FIN (true TCP half-close relay), and it never truncates buffered
  data. This matches nginx's upgraded-connection handling; Envoy and AWS ALB
  likewise treat WebSocket as TCP passthrough that relies on Close frames for
  orderly shutdown (Envoy offers optional half-close *relay* for generic
  `tcp_proxy`, but it is not required for WebSocket). On the level-triggered
  epoll backend the closing fd's read interest is dropped (so the FIN cannot spin
  the loop) while any pending send keeps its `EPOLLOUT` so it can finish draining.
  Once a Close handshake or clean-EOF drain begins, a one-shot five-second
  shutdown deadline bounds the drain (with the timer wheel's one-second
  resolution). Socket progress and repeated EOF events do not extend it. A
  healthy, quiet WebSocket has no idle timeout. If the shutdown deadline expires,
  the runtime closes through the normal connection retirement path; buffered
  bytes that did not drain by then may be discarded, while asynchronous I/O
  buffers remain owned until their operations and cancellation completions retire.

#### 3.4.9 Streaming Proxy

For large bodies (file uploads, downloads), stream without buffering:

```swift
post /upload {
    auth(req, role: "user")
    guard req.contentLength <= 100mb else { return 413 }
    forward(storageService, load_balance: .roundRobin, streaming: true)    // body streams through, not buffered
}

get /download/:fileId {
    forward(storageService, load_balance: .roundRobin, streaming: true)    // response streams to client
}
```

#### 3.4.10 Throttle (Bandwidth Limiting)

`throttle` sets per-connection transfer rate. Applies to all subsequent I/O
in the handler. Two directions: `downstream` (gateway → client) and
`upstream` (gateway → backend).

**Syntax:**

```swift
throttle(downstream: ByteSize per Duration)
throttle(upstream: ByteSize per Duration)
throttle(downstream: ByteSize per Duration, upstream: ByteSize per Duration)
```

`per` is a keyword that connects ByteSize and Duration into a Rate,
evaluated at compile time.

**Scenarios:**

```swift
// File download — limit per-user download speed
get /files/:id {
    throttle(downstream: 100kb per 1s)
    return forward(storageService, load_balance: .roundRobin)
}

// Video streaming — pace to match playback rate
get /video/:id {
    throttle(downstream: 5mb per 1s)
    return forward(cdnService, load_balance: .roundRobin, streaming: true)
}

// Upload protection — don't overwhelm slow upstream
post /upload {
    throttle(upstream: 500kb per 1s)
    return forward(legacyService, load_balance: .roundRobin, streaming: true)
}

// Anti-scraping — slow down data extraction
@auth(role: "user")
get /api/products/:id {
    throttle(downstream: 50kb per 1s)
    return forward(productService, load_balance: .roundRobin, buffered: true)
}

// Tiered service — different speeds per plan
get /data/*path {
    match req.ctx.userPlan {
        "enterprise" => throttle(downstream: 10mb per 1s)
        "pro" => throttle(downstream: 1mb per 1s)
        _ => throttle(downstream: 100kb per 1s)
    }
    return forward(storageService, load_balance: .roundRobin)
}

// Both directions
post /sync {
    throttle(downstream: 1mb per 1s, upstream: 500kb per 1s)
    return forward(syncService, load_balance: .roundRobin, streaming: true)
}
```

**Optional burst:**

```swift
throttle(downstream: 100kb per 1s, burst: 256kb)
// Burst allows initial fast transfer, then settles to rate
// Default burst = 2x rate (e.g., 200kb for 100kb/s)
```

**Implementation — two tiers, runtime auto-selects:**

| Tier | Mechanism | When used | Overhead |
|------|-----------|-----------|----------|
| 1. Kernel | `SO_MAX_PACING_RATE` socket option | Linux with FQ qdisc enabled | zero userspace |
| 2. Userspace | Token bucket in shard's timer wheel | always available (fallback) | timer tick per 10ms |

eBPF (XDP/TC) cannot do per-route throttling — it operates at L3/L4 and
doesn't know which HTTP route a connection belongs to. Throttle decisions
come from L7 handlers, so execution is kernel socket option or userspace
token bucket.

**Token bucket** is the primary implementation (same approach as Envoy's
`bandwidth_limit` filter):
- Per-connection bucket: capacity = burst, refill rate = throttle rate
- Timer wheel tick every 10ms refills tokens
- send(): consume tokens for bytes sent; no tokens → yield, wait for refill
- Still zero-copy with sendfile/splice — just paced into chunks
- Always available, no kernel requirements, no special capabilities

**SO_MAX_PACING_RATE** is an optimization when available:
- Requires FQ qdisc on network interface (`tc qdisc show dev eth0 | grep fq`)
- Zero userspace overhead — kernel paces packets using departure timestamps
- Runtime detects FQ at startup (no root needed to check)
- Enabling FQ requires CAP_NET_ADMIN (Node Agent can do this)

**Deployment scenarios:**

| Environment | FQ available? | Throttle implementation |
|-------------|--------------|------------------------|
| Edge gateway (bare metal, root) | Yes — Node Agent enables FQ | SO_MAX_PACING_RATE |
| Edge gateway (cloud VM, root) | Likely — GCP enables BBR+FQ by default | SO_MAX_PACING_RATE |
| K8s sidecar (unprivileged pod) | Depends on node OS | Token bucket (same as Envoy) |
| K8s with Rut Node Agent | Yes — Agent enables FQ on node | SO_MAX_PACING_RATE |
| Serverless (Fargate, Cloud Run) | No — can't modify qdisc | Token bucket |

Token bucket is the core — works everywhere. SO_MAX_PACING_RATE is a
zero-cost upgrade when the infrastructure supports it.

**Compile-time checks:**

| Check | Example | Error |
|-------|---------|-------|
| throttle outside handler | top-level `throttle(...)` | "throttle only valid inside handler" |
| missing per | `throttle(downstream: 100kb)` | "expected 'per Duration'" |
| burst < rate | `throttle(downstream: 100kb per 1s, burst: 50kb)` | warning: "burst smaller than rate" |

#### 3.4.11 File and Pipe I/O

`read` is a unified built-in function for files, pipes, and devices. Two modes
determined by usage, same as `forward`:

- `return read(...)` or `=> read(...)` → **zero-copy** (sendfile/splice)
- `let content = read(...)` → **buffered**, error-capable value

```swift
// Zero-copy — static file serving, data goes directly to client socket
get /static/*path => read(root: "/var/www")
get /favicon.ico => read(path: "/var/www/favicon.ico")

// SPA fallback
get /*path => read(root: "/var/www/dist", fallback: "index.html")

// Cache control via route pattern matching
/static {
    get re".*\.(css|js|woff2)$" => read(root: "/var/www", maxAge: 30d)
    get re".*\.html$"           => read(root: "/var/www", maxAge: 0s)
    get /*path                   => read(root: "/var/www", maxAge: 1d)
}

// Pipe — same interface
get /stream => read(path: "/tmp/data_pipe")

// Buffered — read into memory for modification
get /index.html {
    guard let content = read(path: "/var/www/index.html") else { return 404 }
    let pending = content.replace("{{VERSION}}", env("APP_VERSION"))
    guard let html = pending else { return 503 }
    let resp = response(200)
    resp.set("Content-Type", "text/html")
    resp.body = html
    return resp
}
```

Parameters:
- `read(root:)` — directory mode: joins `root` + the route's `*` catch-all capture (whatever its name)
- `read(path:)` — specific file/pipe/device
- `fallback:` — file served when target not found (SPA)
- `index:` — default `"index.html"` for directory requests
- `maxAge:` — sets `Cache-Control: max-age=N`
- `maxSize:` — buffered mode only, defaults to 10mb, exceeding returns error

Behavior:
- Auto-sets `Content-Type` by file extension
- Auto-sets `Last-Modified` and `ETag` (regular files only)
- Rejects path traversal (`/../`) → 403
- Does not follow symlinks outside root
- Compiler chooses I/O backend: sendfile (regular file), splice (pipe), io_uring read (buffered)

#### 3.4.12 TCP/UDP I/O

The current bounded source client profile is documented in
[net-clients.md](docs/net-clients.md). It implements fixed-endpoint TCP/TLS and
connected UDP with request-scoped handles. The broader syntax below remains a
target sketch; arbitrary runtime addresses, defer and submit/wait sockets are
not current guarantees.

Raw TCP and UDP access for protocols beyond HTTP (Redis, StatsD, syslog, etc.).
Same async safety model — compiler generates yield points, io_uring/epoll backend.

**TCP — connection-oriented, stream:**

```swift
// error-capable TcpConn, compiler yields
guard let conn = tcp("redis:6379") else { return 502 }
defer conn.close()

conn.send("PING\r\n")                  // send data
// error-capable string, compiler yields
guard let data = conn.recv(maxSize: 4kb) else { return 502 }

// With timeout
let h = submit conn.recv(maxSize: 4kb)
guard let data = any(wait(h, 1s)) else { return 504 }
```

`TcpConn` members:
- `.send(data)` — send data, error-capable bytes-sent result
- `.recv(maxSize:)` — receive data, error-capable string result
- `.close()` — close connection
- `.remoteAddr` — `IP`
- `.localAddr` — `IP`

**UDP — connectionless, datagrams:**

```swift
guard let sock = udp() else { return 500 }
defer sock.close()

// Send (fire-and-forget, typical for metrics/logging)
sock.sendTo("10.0.0.1:8125", "myapp.requests:1|c")

// Receive — error-capable `(string, IP)`
guard let data = sock.recvFrom(maxSize: 4kb) else { return 502 }
let (payload, sender) = data
```

**Safety:** same as HTTP calls — no blocking (io_uring async), timeout via
`any(wait(h, Duration))`, memory bounded by `maxSize:`, connection cleanup
via `defer`. No `while` loops prevent unbounded read loops.

**Typical use — Redis client in stdlib:**

```swift
// stdlib/redis.rut
func redisGet(_ req: Request, addr: string, key: string) -> string? {
    guard let conn = tcp(addr) else { return nil }
    defer conn.close()
    conn.send("GET \(key)\r\n")
    guard let resp = conn.recv(maxSize: 16kb) else { return nil }
    return parseRedisReply(resp)
}
```

#### 3.4.13 Terminal Statements

These statements end the handler — code after them is unreachable. The compiler
reports an error if it finds code after a terminal statement.

| Statement | Effect |
|-----------|--------|
| `return N` | (handler) Send HTTP response with status code N |
| `return forward(upstream, load_balance: .roundRobin)` | (handler) Forward request to upstream (zero-copy) |
| `return read(root:)` | (handler) Serve static file/pipe (zero-copy) |
| `return websocket(upstream)` | (handler) Upgrade to WebSocket and proxy |
| `respond N` / `respond N, body` / `respond resp` | (middleware) Short-circuit the request with a response |

In handlers all terminal statements use `return` — the handler's value is its
response. In middleware, `respond` is the terminal statement. `forward`, `read`,
`websocket` without `return` (assigned to `let`) are non-terminal buffered
operations.

```swift
get /users/:id {
    return forward(userService, load_balance: .roundRobin)
    log.info("done")   // compile error: unreachable code after return
}
```

`fire` is NOT terminal — it's non-blocking and execution continues after it.

#### 3.4.14 Conditional Routing

Route to different upstreams based on request attributes:

```swift
let usersV1 = upstream { "10.0.0.1:8080" }
let usersV2 = upstream { "10.0.0.2:8080" }
let canary  = upstream { "10.0.0.3:8080" }
let stable  = upstream { "10.0.0.4:8080" }

// By header
get /api/users/:id {
    let target = match req.header("X-API-Version") {
        "v2" => usersV2
        _    => usersV1
    }
    return forward(target, load_balance: .roundRobin)
}

// Canary release: percentage-based — a two-way bool branch uses if, not match
get /api/** {
    // Clear the signed result's high bit before modulo bucketing.
    if bitwise.and(fnv32(req.header("X-Canary-Key").or("anon")), 2147483647) % 100 < 10 {
        return forward(canary, load_balance: .roundRobin)
    }
    return forward(stable, load_balance: .roundRobin)
}

// Blue-green via environment variable
get /api/** {
    let target = match env("DEPLOY_GROUP") {
        "blue" => blueUpstream
        _      => greenUpstream
    }
    return forward(target, load_balance: .roundRobin)
}
```

#### 3.4.15 HTTP Calls (Native Syntax)

HTTP requests use native method + URL syntax. The compiler automatically handles async — no await needed. User writes sequential code.

```swift
// GET request
let res = get http://auth/verify {
    Authorization: token
}

// POST with body
let res = post http://order-service/create {
    Content-Type: application/json
    Body: order
    Timeout: 10s
}

// Using the response — the call itself is error-capable, unwrap first
guard let res else { return 502 }
guard res.status == 200 else { return 502 }
guard let user = res.body(User) else { return 502 }

// Fire-and-forget (non-blocking, don't wait for response)
// On failure (connect refused, DNS error, timeout): auto log.warn, never affects caller.
fire post http://audit-service/log {
    Body: json({ action: "login", userId: user.id, time: now() })
}
```

#### 3.4.16 Regex

Native regex support with `re"pattern"` literals. Backed by Vectorscan (Hyperscan fork
with ARM support). Patterns are compiled at .rut compile time — invalid regex is a compile
error. The compiler auto-merges multiple patterns in the same scope into a single Vectorscan
database for one-pass scanning.

```swift
// Matching
guard req.path.matches(re"^/api/v\d+/") else { return 404 }

// Capture groups — current borrowed byte captures (Swift Regex.Match remains absent)
guard let version = regexCapture(req.path, re"^/api/v(\d+)/(.*)", 1) else { return 404 }
guard let rest = regexCapture(req.path, re"^/api/v(\d+)/(.*)", 2) else { return 404 }

// Replace
let pending = req.path.replace(re"/+", "/")
guard let clean = pending else { return 503 }

// In match expressions
match req.userAgent {
    re"(?i)mobile|android|iphone" { forward(mobileBackend, load_balance: .roundRobin) }
    re"(?i)bot|spider"            { return 403 }
    _                              { forward(desktopBackend, load_balance: .roundRobin) }
}
```

**Multi-pattern optimization:** when the compiler sees multiple regex checks in the
same function, it merges them into a single Vectorscan pattern database. One scan
matches all patterns simultaneously.

```swift
// User writes N separate checks:
func waf(_ req: Request) {
    let input = "\(req.path) \(req.queryString.or(""))"
    guard !input.matches(re"(?i)UNION\s+SELECT") else { respond 403 }
    guard !input.matches(re"(?i)DROP\s+TABLE") else { respond 403 }
    guard !input.matches(re"<script") else { respond 403 }
    guard !input.matches(re"javascript:") else { respond 403 }
}

// Compiler merges into one Vectorscan database, one scan → O(input_length),
// regardless of how many patterns.
```

#### 3.4.17 Module System

All top-level `func` and `struct` in a file can be imported by other files.
File name automatically becomes the namespace.

```swift
// Import — file name becomes namespace; .rut is preferred for extensionless paths
import "middleware/auth"                // prefers middleware/auth.rut; falls back to middleware/auth
import "middleware/auth.rut"            // auth.jwtAuth, auth.basicAuth
import "middleware/security.rut"        // security.cors, security.waf

// Selective import — symbols brought into current scope, no prefix
import { cors, securityHeaders } from "stdlib/security.rut"
import { jwtAuth as authV1 } from "middleware/auth.rut"
import { Hashable as Digestible, Box as AuthBox } from "proto.rut"

// using — create alias for namespaced symbol
import "middleware/v1.rut"
import "middleware/v2.rut"
using authV1 = v1.jwtAuth              // short alias
using authV2 = v2.jwtAuth
```

Rules:
- File name is the namespace: `"path/foo.rut"` → `foo.symbol`
- Selective import (`import { x } from`) puts only the selected top-level symbols in current scope without prefix
- Selective import supports aliasing via `import { x as y } from "file"`; imported functions and top-level type declarations (`struct` / `variant` / `protocol`) can be renamed, and the original imported name is not brought into scope
- Referencing a non-selected name is a compile error
- Selecting a symbol that the imported file does not export is a compile error
- Repeated selective imports of the same file merge selected-name sets; any plain `import "file"` upgrades visibility to the full file
- `using name = module.symbol` creates an alias
- `using` is only for alias/import syntax; it must not be reused for protocol conformance
- Circular imports are a compile error
- Import nesting is limited to 2 levels below the main file; a deeper `import` is a compile error at that `import` statement. Analyzer frames fit the default 8 MiB thread stack after scratch storage was moved out, but each active level retains a fixed-capacity `HirModule` (about 126 MiB in the current 64-bit layout). The main file plus two imported modules retain about 377 MiB of HIR alone; nine modules at depth 8 would retain about 1.1 GiB before AST, source, and other temporary storage. Keep the conservative bound until route storage is made lazy.
- Importing a symbol that doesn't exist is a compile error
- Duplicate imports of the same file are silently deduplicated
- Relative `import` is resolved from the importing file path
- The current first-stage multi-file implementation merges imported top-level functions and makes imported `struct` / `variant` / `protocol` declarations visible during analysis
- Imported explicit `impl` blocks participate in the same visible conformance set as local `impl` blocks
- Any visible overlap in explicit `impl` for the same `Type + Protocol` pair is a compile error, regardless of whether the overlap is local vs imported, imported vs imported, concrete vs generic, or import order
- `namespace` is the language-level naming model; imports, qualified names, and aliases resolve through namespaces, not through package-specific lookup rules

#### 3.4.18 Package Metadata

Rut may eventually expose a lightweight `package` concept, but only as a
distribution boundary, not as a second namespace system and not as a full
dependency solver.

Intended boundary:

- `namespace` remains the language-level name-resolution concept
- `package` is only a unit of publication / reuse
- imports still resolve to namespaces and module paths
- package metadata must stay lightweight enough for a DSL workflow

The intended first-stage package model is:

- by default, one file is one implicit package unit
- a file may declare `package foo` at the top to join a named package
- multiple files that declare the same `package foo` belong to the same package
- package grouping is explicit in source, not inferred from a directory-only rule
- `package foo` is a file-header declaration and must appear before other top-level declarations
- a package declaration groups files for distribution/reuse, but each file still keeps its own file/module namespace
- no registry protocol
- no semantic-version solving
- no lockfile-driven dependency graph resolution
- no separate package-level namespace rules beyond normal module/namespace lookup

If Rut later adds package-manager metadata for dependencies, the design must
distinguish between:

- a dependency requirement recorded in manifest metadata
- a resolved dependency version recorded by package-management tooling
- downloaded artifact integrity recorded for verification

So a manifest version string by itself is not enough to verify dependency
correctness. Correctness eventually depends on resolver output, lock data, and
integrity checks.

The current design direction is:

- every declared dependency must carry an explicit version requirement
- version requirements may later be exact versions or constrained ranges, but
  manifest requirements are not themselves the final verified install result
- missing dependency versions are invalid
- a future lock step is responsible for recording resolved exact versions
- a future integrity step is responsible for recording source/checksum data

What package metadata is allowed to affect:

- how a file or file-group is identified for publication / reuse
- whether multiple files are grouped into one named package
- future packaging / release tooling
- package-level validation that a set of files intentionally belong together

What package metadata must not affect in the first stage:

- local lexical scope rules
- namespace formation rules
- qualified-name syntax
- import semantics inside a package once the target file/module is resolved
- heavy dependency resolution or transitive version selection

First-stage package validity rules:

- `package foo` must be the first non-comment, non-whitespace declaration in a file
- a file has at most one package declaration
- files that omit `package` remain standalone implicit package units
- files that declare the same package still do not merge into one flat namespace; top-level lookup continues to go through file/module namespaces
- if two files in the same package expose colliding top-level names through the same namespace path, that is still a normal namespace/import conflict, not a special package rule

Current implementation status:

- file-header `package foo` is parsed and recorded in `AstFile` and `HirModule`
- imported files also carry package metadata into `HirImport`
- `HirImport.same_package` is available as a compiler-internal signal when the
  importing file and imported file both declare the same package name
- this `same_package` signal is recorded consistently for plain import,
  selective import, and namespace-alias import
- this signal is currently observational only; it does not yet change import
  resolution, namespace formation, or visibility
- package-aware import resolution, package namespaces, and package-manager
  behavior are intentionally still out of scope

Example:

```swift
// implicit file package unit
func jwtAuth() -> i32 => 200
```

```swift
package auth

func jwtAuth() -> i32 => 200
```

```swift
package auth

func basicAuth() -> i32 => 200
```

In the example above, the first file stands alone as its own package unit. The
last two files belong to the same explicit package `auth`, while still being
separate file/module namespaces.

Possible future package-manager metadata shape:

```swift
package auth

manifest {
    version: "1.2.3"
    root: "src"
    deps: [
        dep("security", "0.4.1"),
        dep("jwt", "1.2.0"),
    ]
}
```

The intent is that package metadata remains self-described in Rut rather than
switching to TOML or YAML. At the same time, this manifest form should stay a
restricted declaration surface, not an arbitrary executable Rut program.

This example only illustrates manifest-level dependency requirements. A future
package manager would still need resolver output and lock/integrity data before
dependency versions are actually reproducible and verifiable.

Package grouping does not replace file/module namespaces. Once a module is
loaded, the compiler still reasons in terms of file/module namespaces such as
`auth.jwtAuth` or `proto.Box`.

So the design target is:

- keep namespace semantics in the compiler
- optionally add package metadata for distribution and reuse
- do not turn Rut into a general-purpose package-managed ecosystem

#### 3.4.19 Current Scope And Name Resolution

Current implementation behavior should be read as:

- a file provides a **top-level declaration namespace**, not a general-purpose local variable scope
- top-level names include declarations such as `func`, `struct`, `variant`, `protocol`, `impl`, `import`, and `using` alias declarations
- imported top-level declarations participate in the same visible lookup set as local top-level declarations, subject to the import rules above

Local variable scope is block-oriented:

- route-body `let` bindings are visible to later statements in the same route body
- function parameters are visible throughout the function body
- function-body `let` bindings are visible to later statements in the same block
- bindings introduced inside `if` / `match` / branch blocks stay inside that branch block
- `match` payload bindings are visible only inside their corresponding arm

Current `guard` scoping rules:

- `guard let x = expr else { ... }` extends `x` into the success path after the guard
- `guard match ... else { ... }` is a control-flow check; it does not itself introduce a new post-guard binding name

Name-resolution consequences:

- a plain file import such as `import "auth.rut"` makes the file stem available as a namespace for value/type references such as `auth.jwtAuth()` and `auth.Box`
- `import * as auth from "auth.rut"` creates an explicit namespace alias
- selective import brings only the selected symbols into the current top-level namespace and does not create a namespace object
- `using` only creates aliases for already-visible names; it is not a second conformance system and is not a local-value binding construct
- package metadata does not replace namespace lookup; imported names still resolve through file/module namespaces and explicit aliases

This is the current implementation contract. A future language-level scope chapter may formalize this more completely, but current tests and compiler behavior already rely on these rules.

#### 3.4.20 Type Conversion

**Implemented text integer parsing:** `parseInt(str|Bytes) -> i32?` and
`parseInt64(str|Bytes) -> i64?` are pure builtins. They consume the full span,
accept ASCII `[+-]?[0-9]+` including leading/signed zeros, and return `nil`
on malformed input or signed overflow. They neither trim nor parse prefixes;
NUL and CRLF are ordinary invalid bytes. No allocation, I/O, connection state,
JSON scratch or input padding is needed. Results work in HTTP routes, inlined
helpers and WebSocket callbacks, with shared JIT/native semantics. User bindings
shadow the builtin names. Integer parsing does not introduce an `i64` annotation
or an unsigned type. The kernel specializes by result width and digit count,
using scalar arithmetic for short inputs and bounded eight/four-digit SWAR for
longer inputs by default. `RUT_INTEGER_ARCH` also selects SSE2, AVX2, AVX-512F+BW
or AArch64 NEON candidates at compile time; their ISA flags are isolated in the
parser library. Vector candidates reduce eight/sixteen digit blocks while
sharing the same validation contract, with native per-architecture CI tests and
benchmarks. See [contract, research and benchmarks](docs/parse-integers.md).

The remaining conversion/domain APIs below are design targets unless marked
implemented in the language card (`parseFloat`, `as`, `as?`, IPv6 and
CIDR/Duration parsing remain pending; strict IPv4 `IP.parse` is implemented).

`as` is for value-to-value conversion, not text parsing.

- infallible conversions stay as `as`
- checked conversions use `as?`
- string/domain decoding belongs to parse APIs such as `parseInt(...)`, `IP.parse(...)`, and `Duration.parse(...)`

```swift
// Checked numeric conversion
guard let page = parseInt("42") else { return 400 }

guard let weight = parseFloat("3.14") else { return 400 }

// With value fallback
let limit = parseInt(req.query("limit").or("20")).or(20)

// Number → string (infallible)
let s = 200 as string                         // "200"
let s = 3.14 as string                        // "3.14"

// Domain type parsing
let ip = IP.parse("10.0.0.1")
let cidr = CIDR.parse("10.0.0.0/8")
let dur = Duration.parse("30s")
```

**Standard library:**

Rutlang ships with a standard library of common middleware and utility functions.
All are regular `.rut` files — users can read, modify, or replace them. No magic.

```
stdlib/
├── auth.rut           // basicAuth, jwtAuth, apiKeyAuth
├── security.rut       // cors, securityHeaders, ipAllow, waf
├── request.rut        // requestId, maxBody
└── fault.rut          // faultInject (delay + error injection for chaos testing)
```

```swift
// PR #184 adds standalone rate-limit examples, not an importable tokenBucket helper.
import { cors, securityHeaders } from "stdlib/security.rut"
```

#### 3.4.21 No FFI

Rutlang has no general `extern func` or user-defined FFI mechanism. External
services can be accessed through bounded HTTP calls or the generic request-owned
TCP/TLS and UDP client primitives. Application protocols such as Redis belong in
ordinary Rut libraries; the runtime supplies network I/O and resource ownership,
without a dedicated native builtin per protocol or business operation.

The bounded `import Crypto` system module is provided by the compiler and binds
to the statically linked C crypto ABI. Its Rut functions retain the same bounds,
failure behavior and request-owned result lifetimes as the existing crypto
operations. It cannot load arbitrary symbols or libraries, and imports no file
at runtime. Existing global operations remain available for compatibility.

Rationale: FFI breaks all compile-time guarantees — bounded execution, memory
safety, share-nothing isolation. A single C++ function call could block, malloc,
segfault, or access shared memory.

#### 3.4.22 Concurrent I/O

The io_uring upstream retirement ledger has separate bounded TLC coverage in
`spec/upstream_retirement.tla`: target/cancel finals, SQ-full retry, `MORE`,
duplicate/foreign records, downstream close and two-episode slot reuse. Exact
pending-operation accounting and final reclamation are checked with required
safety/liveness counterexamples. Concrete C++ permutation and protection-removal
tests connect these scenarios to dispatch; this is not a refinement proof.
The model scope and commands are documented in
[formal verification](docs/user-code-formal-verification.md#io_uring-upstream-retirement).

Timer verification has separate bounded models in `spec/timer_wheel.tla`
and `spec/yield_timer.tla`: tick-index deadlines, refresh/remove, wraparound,
I/O/timer winners, stale completion isolation, close and slot reuse, with
explicit clock/completion fairness. Deterministic C++ deadline oracles and
implementation mutations check the production wheel, heap, epoll disarm and
uring stale-completion flags. Heap removal compacts entries before rebuilding
in O(n), so sifting cannot move another matching entry behind the scan.
This is bounded evidence rather than kernel or wall-clock verification; see
`docs/user-code-formal-verification.md` for assumptions and excluded policies.

Compiler verification and offline TLC exports share
`build_handler_protocol_model`, so source/peer reference cases no longer need
a separately hand-copied handler. The exporter follows actual RIR control and
wait metadata and is checked against independent TLC transition semantics and
fixed expected verdicts. Export/search/tool failure is never proof. These
finite, explicitly contracted compositions do not prove concrete backend
refinement or arbitrary external service progress.

Implementation boundary: the handle-based `submit`, `wait`/`all`/`any` forms
below remain target design syntax. Shipped waits support timers/events and the
bounded two-arm `wait any` statement (`downstream.recv()`/`timer(ms)`,
two `httpCall(...)` arms, or one `httpCall(...)` arm with a non-zero
`timer(ms)` arm). `notify` and `consistent: true` owner routing are also
pending, not implementation claims.

`spec/synchronization.tla` checks bounded submit/collect and owner apply/ack
contracts, with required negative examples for self-wait, wait-before-submit,
early resume and early acknowledgement. Native protocol models and TLC agree
on the exported reference cases. The compiler checks actual RIR handlers before
LLVM emission: explicit peer contracts now support exact per-arm OR completion
conditions and submission ownership assertions, and require all yields in the
selected function to be bound unless partial assumptions are explicitly chosen.
Wait lifecycle exploration separately owns cancel acknowledgements and target
completions and rejects reclaim before both retire. These bounded contracts do
not prove concrete backend code or unknown service behavior. See
[formal verification](docs/user-code-formal-verification.md) for scope and commands.

`submit` starts an async I/O operation without waiting. `wait` collects results.
Maps directly to io_uring batched submission.

```swift
// Submit — non-blocking, returns handle
let h1 = submit get http://user-service/users/1
let h2 = submit get http://order-service/orders?user=1

// Wait all — single yield point, one io_uring_enter syscall
let (r1, r2) = wait(h1, h2)           // pair of error-capable responses
guard let r1 else { return 502 }
guard let r2 else { return 502 }
return 200, json({ user: r1.body, orders: r2.body })

// Wait any — first response wins, cancel rest
let first = any(wait(h1, h2))         // first-completing error-capable response

// All — wait all, fail-fast on first error (cancel rest)
let (r1, r2) = all(h1, h2)            // both succeed or first error
guard let r1 else { return 502 }
guard let r2 else { return 502 }
```

`wait` also accepts a Duration — compiler generates `IORING_OP_TIMEOUT`:

```swift
// Sleep — pause handler for a duration
wait(2s)

// Timeout — race I/O against deadline, cancel loser
let h = submit get http://slow-service/data
// first to complete wins
guard let result = any(wait(h, 5s)) else { return 504, "timeout" }

// Custom timeout on any I/O (alternative to per-call timeout: parameter)
let h1 = submit forward(userService, load_balance: .roundRobin, buffered: true)
guard let resp = any(wait(h1, 30s)) else { return 504 }
return resp
```

Compiler optimizations:
- Multiple `submit` → batched into single `io_uring_enter` syscall
- `wait(h1,h2,h3)` → single yield point, not three
- `wait(Duration)` → `IORING_OP_TIMEOUT`, single timerfd
- `any(...)` → cancel pending SQEs/timers on first CQE
- `all(...)` → cancel remaining on first failure

Implemented event waits are continuation boundaries: publish the next handler
state, register the event, then return to the shard loop. Positive-duration
waits use backend timers; IO waits resume from matching completions. An empty
downstream send has no kernel operation, so its completion is published to a
shard-local intrusive ready queue rather than recursively invoking the handler.
Each turn drains at most 64 previously published continuations, then services
kernel events. Newly published continuations wait for the next turn; pending
ready work prevents a blocking backend wait. Close/free unlinks queued work,
and drained batches validate the connection generation and continuation state.
This scheduling contract applies to epoll, io_uring and kqueue and requires no
coroutines, threads per wait, or hot-path heap allocation.
The bounded scheduler TLA+ model checks FIFO turns, generation-qualified
completion/cancellation and progress under explicit scheduler/IO fairness.
Concrete boundary and C++ mutation tests bridge the contract to the runtime;
see [scheduler verification](docs/user-code-formal-verification.md#runtime-continuation-scheduling)
for bounds and the remaining implementation-refinement gap.

For event waits with UUID, digest, HMAC or Cache operations, lowering binds
locals in source order. Liveness follows each yield to its explicit resume
block. Generated code saves only values needed after suspension and retains
an immutable request snapshot so views survive receive-buffer reuse. The
frame and snapshot each have an 8192-byte limit within the shared 256 KiB
request arena. The first eight handler slots still hold four event results.
Slot 8 holds the frame pointer. Verification excludes scalar spills and
event-result access to the private slot in this profile. The event loop
continues to dispatch via `HandlerCtx::state`. Each yield records the next
state in the frame, and a matching resume consumes it. Missing storage or a
mismatched continuation returns 503. Plain waits and dynamic timer handles
retain their existing storage model.

For dynamic-length fan-out, use `for` + `submit`:
```swift
for host in healthCheckHosts {
    submit get http://\(host)/health
}
```

#### 3.4.23 Timers

Background periodic tasks. Top-level declaration alongside `listen`, `upstream`, `route`.

```swift
// Health check — runs on shard 0 only, broadcasts results
timer checkHealth, every: 5s, shard: 0 {
    for server in userService.servers {
        let res = get http://\(server)/health
        guard let res else {
            userService.mark(server, healthy: false)
            continue
        }
        if res.status != 200 {
            userService.mark(server, healthy: false)
        }
    }
}

// Per-shard cleanup — runs on every shard independently
timer cleanExpired, every: 1m {
    sessions.evictExpired()
}

// Metrics push
timer pushMetrics, every: 60s, shard: 0 {
    fire post http://metrics-collector/push {
        Body: json(metrics())
    }
}
```

Parameters:
- `every:` — periodic interval as Duration
- `after:` — one-shot delay as Duration, used in place of `every:`
- Omit both scheduling options for a manual callback: `timer refresh { return 204 }`.
- `shard: N` (optional) — run on a specific shard only; automatic timers default to
  every shard, and manual callbacks permit admission on any calling shard.

A manual callback occupies the same bounded timer table as automatic callbacks
but has no startup or reload deadline. Internally its interval is zero and its
one-shot flag is false. Explicit zero durations remain invalid. The coordinator
skips manual entries and clears any prior automatic deadline at that table slot
on reload. Dynamic admission, cancellation and generation invalidation use the
same paths for all callback kinds. A callback may schedule itself after a
positive delay; other callbacks must be declared before use. Timer names must
be unique and contain 1...31 bytes, preventing truncated callback identities.
Native artifact version 46 admits manual callback metadata.

Intervals use positive duration literals with millisecond resolution. Shard 0
owns the deadlines and bounds its event wait by the earliest one. On each firing
it publishes to every selected shard, which executes the callback on its own
event loop. A bounded mailbox coalesces repeat triggers for the same timer while
the target is busy. Target wakeups are independent of the connection timeout wheel.

Shard 0 arms deadlines when it activates a configuration. Messages carry the
timer table's generation. A target discards a message whose generation differs
from its active configuration, including during staggered reload adoption.
A trigger expires one interval after its scheduled firing time. A shard skips
an expired trigger before invoking its callback. When shard 0 sees a due timer,
it schedules the next firing one interval from the current time without
replaying missed periods.

One-shot timers use `timer name, after: 250ms { return 204 }`. Shard 0
disarms each one-shot deadline after its first dispatch attempt. Reload starts
a new delay. The start window equals the delay. Admission failures and expired
triggers follow periodic timer discard rules.

Named timers expose `name.cancel()` on their local shard. Cancellation
suppresses future and already queued callbacks until configuration reload.
The statement immediately precedes a direct return. Timer callbacks can
cancel themselves. The scheduler may continue publishing to other shards.

The runtime also owns a bounded table of 64 dynamic one-shot timer instances
per shard. Each instance selects a callback from the active configuration's
timer table. Handles contain the shard, slot, and monotonically increasing
allocation sequence. Cancellation, firing and configuration reload invalidate
the instance. Rescheduling retains its handle. Slot reuse cannot revive a
previous handle. Earliest-deadline order uses allocation order to break ties.
Event waits include the nearest dynamic deadline on every backend, and each
turn dispatches at most eight dynamic callbacks.

Rutlang exposes these instances through a previously declared timer's (or the current callback's)
`let h = name.schedule(after: delay)`, `h.cancel()` and
`h.reschedule(after: delay)`. The handle is opaque in source and encoded as a
bounded allocation sequence plus owning shard at the helper ABI. Scheduling
returns an invalid handle on admission failure. `handle.scheduled` and
`handle.error` retain the admission outcome without thread-local last-error
state; success has an empty error string. Distinct failures cover delay bounds,
capacity, sequence exhaustion, named cancellation, shard mismatch, shutdown and
missing configuration/callback. These fields retain the initial admission
result after firing or cancellation. Cancel and reschedule return Bool, with
false for invalid handles or delays. Delays are integer milliseconds or duration
literals, bounded to positive u32 milliseconds. A zero or negative reschedule
never cancels the instance.

Timer operations reuse the callout compiler's lexical local placement: each
binding executes at the next source control boundary rather than being hoisted
to route entry. This supports guards and selected if/match branches, preserving
once-only effects and their source order. Branch statement effects use the
existing bounded arm-effect list after that arm's bindings and guards.

Explicit wait routes with dynamic timer operations preserve nonoptional scalar
locals in 16 additional eight-byte HandlerCtx slots, after the eight reserved
wait-result slots. Connection-owned inline frame storage grows by 128 bytes;
this adds no allocation to suspension or timer operations. Each local initializes
once at its lexical boundary and stores its value; each resumed block loads its
inputs from the frame. No timer operation is re-materialized by resume. Frame
capacity is checked at every dispatch entry, returning 503 before any side effect
when storage is missing or short. Bool/i32/i64 values and timer handles are
supported; optional, borrowed and composite locals are rejected. Timer-instance
lifetime remains shard-owned and independent of a request ending. Native
artifact version 45 marks the expanded frame contract. WebSocket callbacks and
implicit error propagation remain outside this profile.

Static for loops support direct dynamic timer operations without suspension.
Each unrolled timer initializer becomes its own source-ordered MIR effect step.
The step publishes its evaluated result under the initializer's identity;
subsequent BoundValue uses, including handle aliases, reuse that result rather
than re-running the operation. The compiler keeps these bindings only while
lowering that function, and runtime state remains the ordinary opaque handle.
Effects participate in the existing iteration and loop-exit target remapping,
so skipped iterations and break/continue paths do not replay or hoist effects.
Pure loop bindings retain their existing substitution model. Existing body and
MIR block capacities still apply. Guard failure bodies in static loops emit
fresh initializer identities and ordered binding blocks per unrolled iteration.
The fail edge enters those blocks; the success edge skips them. A scoped loop
context resolves both iteration variables and preceding failure-body bindings,
so aliases, admission fields and the final return/if reuse each evaluated
result. This profile accepts nonoptional Bool/i32/i64/Str and timer-handle
locals, rejecting nullable, fallible and composite bindings. Failure bodies
keep their existing four-local capacity, and their
binding blocks count toward the checked MIR block budget. Nested static loops
use the same path. Returning loop-if branches reuse those guarded-body slots
and the same ordered initializer lowering. Branch indices refer to the owning
loop's two-slot guard storage; no synthetic Guard step is added. Plain return
branches retain one block. Compound branches reserve their full initializer
and return-block count before control targets are assigned, including when the
opposite branch is a direct break/continue. Only the selected branch runs its
timer operations. Guards and compound timer-if branches share the two existing
body slots, preserving the compiler's inline memory bound. Compound timer-if
branches may instead end with direct break/continue. Analysis enables these
endings for loop-if bodies and the normalized scalar match profile below.
Guard failure bodies keep their returning contract. Their initializer blocks execute
before a jump to the existing innermost-loop exit/next-iteration target. These
branches own their reserved block sequence even though their exit kind is
loop control; bare break/continue still jump directly. Continue paths retain
later iterations during unrolling, and break skips the remaining inner
iterations. Loop/wait combinations remain rejected.
A loop match containing loop control is normalized to the same iteration-ending
if representation when it has one Bool/i32/Str pattern and a wildcard. At least
one arm contains timer operations. Guards, payloads, prefix locals/body guards
and additional arms are rejected in this profile. The selector compares the
existing repeatable subject with the stored scalar pattern. Arm bodies move to
the loop's existing guard-body slots; break/continue kinds retain their original
meaning. The ordinary if unroller then supplies per-iteration identities,
source-ordered effects, checked block reservations and innermost-loop targets.
Returning matches keep their existing richer path.

Loop-match arms store their terminal timer sequence in the final existing
arm guard slot. The prelude guard count excludes this storage-only entry;
pattern/arm guards and real prelude guards run before the sequence. The case
entry reserves the complete sequence's initializer and return blocks and uses
the same scoped binding lowering, including prefix locals and payload bindings.
Unselected arms and failed prelude guards do not enter it. Prefix and timer
locals share the arm's four-local cap, and one prelude guard plus one terminal
timer body fits its two existing guard slots. Boolean guards after timer
effects are represented as status-check entries in the existing bounded local
sequence. Each contains a boolean initializer
and a validated bare failure status, without a local reference binding.
Lowering emits a conditional branch, a status-return block, then the next
sequence entry. Initializer identities remain unchanged, so a check cannot
replay earlier timer calls and a failing edge cannot run later operations.
Bindings, method statements and checks share the existing four-entry capacity;
checks add two blocks each to the reserved unroll budget. This applies to loop
failure bodies and returning if/match timer bodies. Guard-let/match conditions,
effectful conditions, richer failure bodies and nested matches in that sequence
remain rejected. Instances remain local to the calling shard and reuse
its configured callback without capturing request data. A timer's automatic
declaration schedule is independent of dynamically created instances.

Current callbacks run synchronously on their owning shard with scratch storage.
Request access, forwarding, and suspending I/O remain unavailable in background
timer callbacks. See [runtime message dispatch](#87-runtime-message-dispatch)
for deadline and priority ordering.

#### 3.4.24 Lifecycle Hooks

`init` runs once per shard at startup, **before** accepting connections.
`shutdown` runs once per shard on graceful shutdown, **after** all connections drain.
Both can use I/O.

```swift
init {
    let resp = get http://config-service/warmup
    guard let resp else {
        log.error("warmup failed")
        return
    }
    userCache.set("config", resp.body)
    log.info("shard ready")
}

shutdown {
    fire post http://metrics-collector/flush {
        Body: json(metrics())
    }
    log.info("shard stopped")
}
```

Execution order:
```
process start
  → shard threads created
  → each shard: init block runs (blocking, sequential)
  → each shard: start accepting connections
  → ... serve requests ...
  → SIGTERM received
  → each shard: stop accepting new connections
  → each shard: drain in-flight requests
  → each shard: shutdown block runs
  → process exit
```

#### 3.4.25 Distributed Tracing

Automatic runtime behavior — the compiler instruments every `forward`, `submit`,
`get http://` call. Users write zero tracing code.

**How it works:**

1. Request arrives → runtime parses `traceparent` / `tracestate` headers (W3C).
   If absent, generates new trace ID.
2. Creates a span for the handler (records start time, route pattern, method).
3. On `forward` / `submit` / `get http://` → injects `traceparent` into upstream
   request headers, creates child span.
4. On response → records status code, duration, closes span.
5. Span exported asynchronously (fire-and-forget) to collector. Per-shard ring
   buffer batches spans before export. Zero hot-path impact.

**Configuration (in defaults):**

```swift
defaults {
    tracing: .otlp(endpoint: "http://collector:4318")
    // or .zipkin(endpoint: "http://zipkin:9411")
    // or .off (default)
}
```

**Concurrent I/O — automatic child spans:**

```swift
let h1 = submit get http://user-service/users/1      // child span: "GET user-service"
let h2 = submit get http://order-service/orders       // child span: "GET order-service"
let (r1, r2) = wait(h1, h2)
// both child spans auto-closed with independent durations
```

**Optional: custom span attributes**

Most handlers need nothing. If custom attributes are needed:

```swift
get /users/:id {
    auth(req, role: "user")
    req.span.set("userId", req.ctx.userId)    // add attribute to current span
    return forward(userService, load_balance: .roundRobin)
}
```

`req.span` is the current request's span, with a single method: `.set(key, value)`.

### 3.5 Built-in Capabilities

Everything a gateway needs, with zero external dependencies:

**Implemented String byte search:** `text.find(delimiter[, start]) -> i32?`
uses the existing allocation-free Bytes search intrinsic with unwrapped `str`
operands and an unwrapped `i32` start (default zero). It returns the first exact
match's absolute byte offset at or after start. Missing matches and starts
outside `0...text.len` produce nil; an empty delimiter matches at start, even
at end-of-input. Matching is case-sensitive and byte-exact, including NUL and
non-UTF-8 bytes, without decoding or normalization. Search and slice compose in
helpers, HTTP/WebSocket handlers, native programs and consistent-hash keys.
This is a custom Rut method, not Swift String's character/index API; no new
keyword, dependency, runtime helper or implicit Bytes conversion is added.
`text.len -> i32` reads an unwrapped string's stored byte length through the
existing length instruction; it counts NUL and multibyte octets without decoding
or allocation. Search rejects spans whose lengths cannot be represented by i32.

**Implemented String affix views:** `text.trimPrefix(prefix)` and
`text.trimSuffix(suffix)` accept two unwrapped `str` values and return a `str`
view into the input. They remove one exact byte match only; empty, nonmatching,
or longer affixes leave the view unchanged, and a full match yields an empty
view. Matching is case-sensitive and handles embedded NULs, without Unicode
normalization or whitespace processing. No allocation or ownership transfer
occurs; the view has the source's lifetime. HIR/MIR preserve both operands and
lower them to typed RIR operations shared by JIT and native compilation. These
pure operations also compose in consistent-hash keys. Callers extracting
credentials must validate the scheme and nonempty token separately.

```swift
// --- I/O ---
get/post/put/delete url { }   // HTTP calls to external services
fire post url { }             // fire-and-forget HTTP (traffic mirroring, async logging)
forward(upstream, load_balance: .roundRobin)                // forward to upstream (zero-copy when returned)
forward(upstream, load_balance: .roundRobin, streaming:)   // streaming proxy (large body, no buffering)
websocket(upstream)           // WebSocket transparent proxy
read(root:, fallback:)        // file/pipe I/O: zero-copy (return) or buffered (let)
tcp(addr) -> TcpConn          // TCP connection (Redis, custom protocols)
udp() -> UdpSock              // UDP socket (StatsD, syslog, DNS)

// --- State (per-shard by default, all bounded) ---
Cache<K, i64>(capacity:)      // lossy per-key state slots (§3.3.6)
Hash<IP | i64 | str, i64>(capacity:, maxKeyBytes:) // strict non-evicting table (§3.3.6)
LRU<K,V>(capacity:, ttl:)     // key-value with LRU eviction
Set<IP>(capacity:) / Set<CIDR>(capacity:) // implemented exact IPv4 LPM radix trie (§3.3.6); Set<string> pending
// Counter<K> is deleted — rate limiting is Rut code over Cache (§3.3.6)
Bloom<T>(capacity:, errorRate:) // probabilistic set, memory-efficient
Bitmap(size:)                  // fixed-size bit array

// --- Traffic Control ---
// Response caching: runtime auto (RFC 7234) + LRU state type for custom logic
upstream { breaker: ... }     // circuit breaker (consecutive failures → open → half-open → closed)
upstream { retry: ... }       // retry policy (on specific status codes, with backoff)

// --- Request ---
req.query("key")              // string? — first value of a query parameter
req.queryAll("key")           // Collected<str>? — ordered raw values
req.queryString               // raw query string
req.cookie("name")            // cookie access

// --- String (runtime C++ built-in functions, not keywords) ---
s.len                             // i32
s.isEmpty                        // bool
s.hasPrefix(prefix)               // bool
s.hasSuffix(suffix)               // bool
s.contains(sub)                   // bool
s.find(delimiter[, start])         // i32? — absolute byte offset, default start 0
s.upper()                         // str? — owned ASCII uppercase
s.lower()                         // str? — owned ASCII lowercase
s.trim()                          // str — borrowed ASCII whitespace trim
s.trimPrefix(prefix)              // string
s.trimSuffix(suffix)              // string
s.replace(old, new)               // str? — bounded owned literal replacement
s.split(sep)                      // Collected<str>? (bounded byte splitting)
s.slice(start, end)               // str? — checked, borrowed half-open byte range
s.matches(re"pattern")            // bool (Vectorscan)
s.match(re"pattern")              // ⏳ absent; use regexCapture(s, re"...", group)

// str.slice uses the same checked intrinsic as Bytes.slice, retaining str type.
// Unwrapped i32 bounds must satisfy 0 <= start <= end <= s.len; invalid ranges
// produce nil. Equal bounds yield present empty text, including at end-of-input.
// The immutable view borrows its input without allocation/copy/decoding and keeps
// that input's lifetime. Indices count bytes, including NUL/non-UTF-8 octets;
// Unicode character boundaries are not adjusted. No Swift range syntax is added.

// split(text, sep) and text | split(_, sep) are equivalent builtin spellings.
// split matches the complete separator left to right, without overlap, preserving
// empty fields (including one field for empty input) and all input bytes.
// Input <= 8192 bytes, separator 1..256 bytes, result <= 64 fields; invalid bounds
// or request arena/pool exhaustion produce nil, never a truncated collection.
// Bind to let before guard let/if let; after unwrap use count/get(index).
// Fields own their bytes through request reset/retirement. HTTP routes/helpers
// only for now: explicit wait, timers and WebSocket callbacks are unsupported.
// --- Type Conversion / Parse ---
42 as string                      // string (infallible conversion)
IP.parse("10.0.0.1")              // typed parse
parseInt("42")                    // typed parse

// --- JSON ---
req.body(Type)                    // typed body parse, error-capable
json(value)                       // serialize to JSON string
resp.body                         // response body string
// JSON serialization is limited to 8 KiB (with bounded request-local node storage).
// Struct decoding supports str, bool, i32, nested structs, and Json fields;
// i64 fields remain a documented follow-up until the language's i64 surface is complete.

// --- Regex (Vectorscan) ---
re"pattern"                       // compile-time validated regex literal
s.matches(re"pat")                // bool
s.match(re"(group)")              // ⏳ absent; regexCapture exposes borrowed str? groups
s.replace(re"pat", replacement)   // str? — bounded RE2, literal replacement bytes

// --- Hash ---
md5(data)                     // str? (lowercase hex)
sha1(data)                    // str? (lowercase hex)
sha224(data)                  // str? (lowercase hex)
sha256(data)                  // str? (lowercase hex)
sha384(data)                  // str? (lowercase hex)
sha512(data)                  // str? (lowercase hex)
fnv32(data)                   // i32 bit pattern (non-crypto, for load balancing)
fnv64(data)                   // i64 bit pattern (non-crypto, for hashing/sharding)

// --- Constant-time equality (implemented) ---
constantTimeEqual(a, b)       // (str, str) -> bool; direct call or explicit-placeholder pipe
// Requires unwrapped strings. Uses static OpenSSL CRYPTO_memcmp for equal lengths
// up to 16 KiB; no content-dependent early exit. Lengths are public: different
// lengths or either length above 16 KiB return false without reading contents.
// Two empty strings compare equal. Embedded NULs are compared as bytes.
// This is byte equality, not Unicode normalization. It allocates no request
// storage, has no shard/global state, and retains no input view after the call.
// No constant folding to ordinary Eq; user functions/bindings can shadow the builtin.
// Authentication policies must separately reject absent/empty credentials.

// --- HMAC ---
hmacMd5(key, data)            // str? (lowercase hex)
hmacSha1(key, data)           // str? (lowercase hex)
hmacSha224(key, data)         // str? (lowercase hex)
hmacSha256(key, data)         // str? (lowercase hex)
hmacSha384(key, data)         // str? (lowercase hex)
hmacSha512(key, data)         // str? (lowercase hex)

// --- JWT (HMAC, configured RS256 and ES256 verification implemented) ---
jwtDecode(token, secret)                    // Json? — verified HS256/384/512 claims
jwtVerifyRs256(token, policy)               // Json? — approved RS256 key + issuer/audience/time
jwtVerifyEs256(token, policy)               // Json? — approved P-256 key + issuer/audience/time
// ⏳ other RSA/EC algorithms and arbitrary PEM overloads
// ⏳ jwtEncode(claims, secret: key, alg: .HS256)
// ⏳ jwtEncode(claims, privateKey: pem, alg: .RS256)

// --- Encryption ---
aesGcmEncrypt(key, plaintext, nonce)        // [u8] — AES-256-GCM authenticated encryption
aesGcmDecrypt(key, ciphertext)              // error-capable decrypt + verify tag

// --- Random ---
randomBytes(n)                // str? — 1..4096 CSPRNG bytes, request-owned
// Requires one unwrapped i32 length and a direct top-level route-let initializer.
// The optional is nil on invalid bounds, missing usable arena, exhausted
// shared request budget, pool allocation failure, or entropy failure. Linux uses
// one nonblocking getrandom call; macOS uses bounded getentropy chunks. There is
// no time/PID/counter fallback, and failed attempts publish no partial value.
// Wait routes, timer bodies, and response-time chain-after effects reject the call
// because resumed evaluation could re-materialize a fresh value. The returned
// view is request-owned and remains valid until request retirement/reset.
uuid()                        // implemented: str? — RFC 9562 UUID v4
// Explicit guard-let / fallback required: entropy/context/capacity failure is nil.
// Linux uses one nonblocking getrandom(16) call; macOS uses getentropy(16).
// A failure or short read publishes no result; no time/PID/counter fallback.
// Results are 36 lowercase ASCII bytes with 122 random bits, stored in the
// existing request SliceArena. UUID and JSON share a 256 KiB used-byte budget;
// UUID charges 40 bytes including 8-byte alignment. A copied JSON result can
// use a bulk pool block up to 262,112 bytes (256 KiB minus the 32-byte arena
// header); configured JSON input/parser limits remain independent of this bound.
// Views survive until request retirement/reset; no thread-local output buffer.
// Each direct route-let call is fresh; references retain that local's value.
// No constant folding. User bindings/functions named uuid shadow the builtin.
// The builtin must directly initialize a top-level route let. Bind that optional
// local with guard let/if let before use; generation inside a guard-let/if-let
// expression or helper is rejected to avoid re-materializing fresh values.
// A top-level let before the first wait retains the ID through ordinary
// event waits or either arm of a two-arm HTTP race. Timer callbacks and
// chain-after random effects remain unsupported. A direct route can send the ID
// to an upstream request header.

// --- Encoding / Decoding ---
base64(data)                  // string
base64url(data)               // string
hex(data)                     // string
urlEncode(data)               // string
urlDecode(data)               // error-capable decode
htmlDecode(data)              // string — &#x3C; → <, &amp; → &, etc.
unicodeNormalize(data)        // string — \u003C → <, NFC normalization

// --- Request Body ---
req.body(Type)                // typed parse, error-capable
req.bodyRaw                   // raw body, error-capable (auto-decompresses)
req.bodyJson()                // dynamic JSON, error-capable
req.multipart()               // multipart/form-data, error-capable

// Json — dynamic JSON access (no struct required)
guard let j = req.bodyJson() else { return 400 }
j.field("name")              // Json? — nested access
j.string()                   // error-capable extract as string
j.int()                      // error-capable extract as number
j.array()                    // error-capable extract as array
j.allValues()                // [string] — all leaf values (for WAF scanning)
j.allKeys()                  // [string] — all keys

// Part — multipart form part
// part.name                  // string — field name
// part.filename              // string? — uploaded file name
// part.contentType            // MediaType? — part content type
// part.body                   // string — part body

// --- Time ---
now()                         // current Time
time(string)                  // parse time string
Duration arithmetic           // now() - req.ifModifiedSince > 1h

// --- Utility ---
env(key)                      // environment variable (compile-time resolved;
                              // literal name, missing variable is a compile error)
log.info(msg, key: val)       // structured logging (named parameters)
log.warn(msg, key: val)
log.error(msg, key: val)
json(value)                   // serialize to JSON string

// --- Admin Introspection (runtime built-in functions) ---
upstream_status()             // string (JSON) — all upstreams: targets, health, connections
config_dump()                 // string (JSON) — current compiled config: routes, middleware, TLS
shard_stats()                 // string (JSON) — per-shard: requests, connections, memory, latency
stats()                       // Stats — request/connection counters, json()-serializable
metrics()                     // Metrics — metrics snapshot for push/export, json()-serializable
reload()                      // trigger config hot reload (same as SIGHUP / admin endpoint)

// --- Numeric ---
i8, i16, i32, i64             // signed integers, checked arithmetic
u8, u16, u32, u64             // unsigned integers, checked arithmetic
f32, f64                      // floating point
// Bit operations — built-in `bitwise` namespace (symbols reserved; | is the pipeline):
bitwise.and(a, b)             // a & b
bitwise.or(a, b)              // a | b
bitwise.xor(a, b)             // a ^ b
bitwise.flip(a)               // ~a
bitwise.shiftLeft(a, n)       // a << n
bitwise.shiftRight(a, n)      // a >> n
```

### 3.6 Compile-Time Checks

| Check | Example | Error |
|-------|---------|-------|
| Route conflict | `get /users/:id` + `get /users/:name` | "conflicting route patterns" |
| Route param | `get /users/:id { ... req.params.name ... }` | "route has no param :name (declared: :id)" |
| Flat capture access | `req.id` for route param `:id` | "route captures live in req.params; use req.params.id" |
| Param type | `get /users/:id(i64)` with non-numeric path | returns 404 at runtime; type-checked at use site |
| Type error | `User(id: 123)` | "id expects string, got i32" |
| Domain value | `listen :70000` | "port range 0-65535" |
| Duration unit | `timeout: 30x` | "unknown Duration unit" |
| StatusCode range | `return 999` | "invalid status code" |
| Unreachable route | `_ { 404 }` then `get /after` | "unreachable route after catch-all" |
| Header type | `req.contentLength = "abc"` | "contentLength is ByteSize, not string" |
| MediaType | `req.contentType == text/lol` | "unknown media type" |
| CIDR format | `req.remoteAddr.in(999.0.0.0/8)` | "invalid IP in CIDR" |
| Header spell | `req.athorization` | "warning: did you mean authorization?" |
| Indirect call | `let f = auth; f(req)` | "functions cannot be assigned to variables" |
| guard exhaustive | `guard expr else { ... }` with non-terminating or missing `else` | "guard must have else clause" |
| Optional access | `req.authorization.hasPrefix("B")` | "value may be nil, use if let, guard let, or .or(default)" |
| Optional chaining | `req.accept?.subtype` | "?. is not supported; use if let / guard let" |
| Null coalescing | `a ?? b` | "?? is not supported; use a.or(b)" |
| Force unwrap | `x!` | "postfix ! is not supported; use if let / guard let" |
| Bitwise symbol | `a & b`, `a ^ b`, `~a`, `a << 2` | "bitwise operators are functions in the bitwise namespace; use bitwise.and(a, b) / bitwise.xor(a, b) / bitwise.flip(a) / bitwise.shiftLeft(a, 2)" |
| Pipeline without placeholder | `x \| f(y)` | "right side of \| must be a call with a _ placeholder; write f(y, _) — or f(_, y) — to show where the value lands" |
| Truthiness guard | `guard claims else { ... }` | "guard condition must be bool; to bind a value use `guard let claims = ... else`" |
| Status return in middleware | `return 401` inside a middleware func | "middleware short-circuits with `respond 401`; `return` is only for the function's value" |
| respond in handler | `respond 200` inside a route handler | "a handler's return value is its response; use `return 200`" |
| Response middleware | `func f(_ resp: Response)` applied where only pre-middleware expected | "signature contains Response — this is a post-middleware, will run after handler" (info) |
| TLS without host | `tls "x.com"` but no `x.com { }` in route | warning: "TLS cert declared but no routes for x.com" |
| Host without TLS | `x.com { }` in route but no `tls "x.com"` and listen uses TLS | "no TLS certificate for host x.com" |
| Duplicate TLS | two `tls "x.com"` declarations | "duplicate TLS declaration for x.com" |
| Host pattern | `x.y.z { }` in route with invalid domain chars | "invalid host pattern" |
| Error-capable value ignored | `let x = req.body(User)` and later code assumes a usable value without fallback/guard | "expression may fail; use guard let, if let, match, or a value fallback such as .or(default)" |
| Regex syntax | `re"[unclosed"` | "invalid regex: unclosed bracket" |
| Regex capture | `m[3]` but pattern has 2 groups | "regex has 2 capture groups, index 3 out of range" |
| Recursion | `func foo() { foo() }` | "recursive call detected: foo → foo" |
| While loop | `while cond { }` | "while loops not supported, use for...in" |
| Consistent cost | `Cache<IP, i64>(..., consistent: true)` | warning: "cross-shard round-trip on every op, suppress with // rut:allow(consistent)" |
| Consistent read-only | `Set<IP>(..., consistent: true)` with only `.contains()` | warning: "reads are local and consistent only affects writes" |
| Post-middleware + zero-copy | `@addSecurityHeaders *` bound to `=> forward(x, load_balance: .roundRobin)` | warning: "post-middleware forces buffered mode, zero-copy disabled" |
| State key type | `Cache<Order, i64>` | "Cache key must be scalar type" |
| State no capacity | `Cache<IP, i64>()` | "capacity is required" |
| Persist layout change | hot reload + struct field changed | "persistent state 'sessions': layout changed" |

### 3.7 Async Transparency

The language has no `async`, `await`, `future`, or `promise` keywords. User writes sequential code. The compiler identifies I/O operations (HTTP calls, forward) and automatically generates state machines.

```swift
// User writes:
func auth(_ req: Request, role: string) -> User {
    let token = req.authorization.or("")
    guard !token.isEmpty else { respond 401 }
    let res = get http://auth/verify {     // compiler knows: I/O point
        Authorization: token
    }
    guard let res else { respond 502 }     // error-capable response
    guard res.status == 200 else { respond 401 }
    guard let user = res.body(User) else { respond 401 }   // error-capable body parse
    guard user.role == role else { respond 403 }
    req.set("X-User-ID", user.id)
    return user
}

// Compiler generates (after inlining into route handler):
//
//   void handle_get_users(Connection* c) {
//       switch (c->state) {
//       case 0:
//           if (!get_header(c, "Authorization")) { send(c, 401); return; }
//           prep_http_get(c, "http://auth/verify", ...);
//           c->state = 1;
//           return;  // back to event loop, zero stack usage
//       case 1:
//           if (c->upstream_resp.status != 200) { send(c, 401); return; }
//           // ... inline the rest ...
//       }
//   }
```

### 3.8 Swift Syntax Features Used

The constructs below use Swift syntax. Ordinary integer operators have Rut's
checked-result semantics, described in the integer arithmetic section.

| Feature | Example | Why |
|---------|---------|-----|
| `guard let ... else` | `guard let claims = jwtDecode(token, key) else { respond 401 }` | Middleware "reject or continue"; Swift-identical, incl. the `guard let x else` shorthand |
| `if let` | `if let cached = cache.get(key) { return 200, cached }` | Swift-identical optional binding |
| Boolean operators | `a && b`, `a \|\| b`, `!a` | Identical to Swift — no `and`/`or`/`not` near-miss |
| `break` / `continue` | loop control inside `for ... in` | Swift-identical; only shortens iteration, bound preserved |
| Named parameters | `auth(req, role: "user")` | Self-documenting calls, LLMs generate correct argument order |
| `_` unlabeled param | `func auth(_ req: Request, role: string)` | First param (always req) doesn't need label |
| Named fallback | `req.authorization.or("")` | Core optional fallback surface; `??` / `?.` / postfix `!` remain reserved (rejected with fix-its) |
| `let` / `var` | `let x = ...` (immutable), `var x = ...` (mutable) | `var` only inside func/handler, not at top level |
| String interpolation | `"\(req.method)\n\(req.path)"` | Cleaner than concatenation |
| `.enumCase` | `forward(api, load_balance: .leastRequests)` | Concise enum values |
| Trailing block | `websocket(x) { message in ... }` | Swift trailing-closure surface; compiled to a state machine, not a closure |
| No commas in blocks | Multi-line blocks don't need commas | Cleaner, less noise |

### 3.9 Complete Example

```swift
// production.rut

import { cors, securityHeaders, ipAllow, waf } from "stdlib/security.rut"
import { requestId } from "stdlib/request.rut"

// ---------- Infrastructure ----------

listen :443
listen :80
listen :9090

tls "api.example.com",   cert: env("API_CERT"),   key: env("API_KEY")
tls "admin.example.com", cert: env("ADMIN_CERT"),  key: env("ADMIN_KEY")
tls default,             cert: env("DEFAULT_CERT"), key: env("DEFAULT_KEY"), ocsp: true

defaults {
    clientMaxBodySize: 10mb
    compress: .auto(types: [text/html, application/json], minSize: 256b)
    errorPages: "/var/www/errors/"
    tracing: .otlp(endpoint: "http://collector:4318")
    cache: .auto(capacity: 10000, maxSize: 10mb)
}

// ---------- Upstreams ----------

let userService = upstream {
    "10.0.0.1:8080", weight: 3
    "10.0.0.2:8080"
    health: .active(get: "/ping", every: 5s)
    health: .passive(failures: 5, recover: 30s)
    breaker: .consecutive(failures: 5, recover: 30s)
    retry: .on([502, 503], count: 2, backoff: 100ms)
    slowStart: 30s
}

let orderService = upstream { "10.0.1.1:8080" }
let storageService = upstream { "10.0.2.1:9000" }
let chatService = upstream { "10.0.3.1:8080" }

// ---------- Types ----------

struct Ctx {
    userId: string
    userRole: string
}

struct User {
    id: string
    role: string
}

struct Claims {
    sub: string
    role: string
}

struct Order {
    items: [OrderItem]
}

struct OrderItem {
    sku: string
    qty: i32
    price: f64
}

// ---------- State ----------

let blacklist = Set<IP>(capacity: 100000)
let userCache = LRU<string, string>(capacity: 10000, ttl: 5m, coalesce: true)

// ---------- Middleware ----------

func auth(_ req: Request, role: string) {
    let token = req.header("X-JWT").or("")
    guard !token.isEmpty else { respond 401 }

    guard let document = jwtDecode(token, env("JWT_SECRET")) else {
        respond 401
    }
    guard let claims = json.decode(Claims, document) else { respond 401 }
    guard claims.role == role else { respond 403 }

    req.ctx.userId = claims.sub
    req.ctx.userRole = claims.role
}

func addSecHeaders(_ resp: Response) {
    resp.set("Strict-Transport-Security", "max-age=31536000")
    resp.set("X-Content-Type-Options", "nosniff")
    resp.remove("Server")
}

// ---------- Timers ----------

timer checkHealth, every: 10s, shard: 0 {
    for server in userService.servers {
        let res = get http://\(server.addr)/ping
        guard let res else {
            userService.mark(server, healthy: false)
            continue
        }
        if res.status != 200 {
            userService.mark(server, healthy: false)
        }
    }
}

// ---------- Routes ----------

// Shipped official-decorator form: directly before one top-level route.
@rateLimit(limit: 1000, window: 1m)
route GET "/limited" { return 200 }

// ⏳ Proposed route-block middleware binding syntax. The shipped parser accepts
// official decorators such as @rateLimit only directly before one route.
route {
    // Middleware bindings
    @requestId *
    @waf *
    @addSecHeaders *

    @if(env("ENABLE_CORS") == "true")
    @cors *

    @auth(role: "user") api.example.com
    @ipAllow(cidrs: [10.0.0.0/8, 172.16.0.0/12]) admin.example.com
    @auth(role: "admin") admin.example.com

    // --- Health ---
    get /health => 200

    // --- API domain ---
    @priority(.high)
    api.example.com {
        get /users/:id(i64) {
            guard !blacklist.contains(req.remoteAddr) else { return 403 }

            if let cached = userCache.get("/users/\(req.params.id)") {
                return 200, cached
            }

            let resp = forward(userService, load_balance: .roundRobin, buffered: true)
            resp.set("X-Request-ID", req.header("X-Request-ID").or(""))
            resp.remove("X-Powered-By")
            userCache.set("/users/\(req.params.id)", resp.body)
            return resp
        }

        post /orders {
            guard let order = req.body(Order) else { return 400 }
            for item in order.items {
                guard item.qty > 0 else { return 400, "invalid quantity" }
            }
            return forward(orderService, load_balance: .roundRobin)
        }

        post /files/upload {
            guard req.contentLength <= 100mb else { return 413 }
            return forward(storageService, load_balance: .roundRobin, streaming: true)
        }

        get /files/:fileId => forward(storageService, load_balance: .roundRobin, streaming: true)

        get /ws/chat {
            guard req.upgrade == .websocket else { return 400 }
            return websocket(chatService)
        }
    }

    // --- Admin domain ---
    admin.example.com {
        get /stats => 200, json(stats())
        post /reload {
            reload()
            return 200
        }
        post /ban {
            guard let ip = req.body(IP) else { return 400 }
            blacklist.add(ip)
            return 200
        }
    }

    // --- Static files ---
    /static {
        get /*path => read(root: "/var/www/static", maxAge: 30d)
    }

    // --- Catch-all ---
    _ => 444
}
```

---

### 3.10 OpenResty/Kong/APISIX Feature Coverage

Evaluation of how our DSL covers features from the OpenResty ecosystem (Kong, APISIX, and common Lua patterns).
For the audited 140-item mapping against actual compiler/codegen/runtime evidence and the converged implementation roadmap, see [docs/kong-mapping.md](docs/kong-mapping.md) and [docs/kong-plan.md](docs/kong-plan.md).

#### Covered Today (verified in compiler, JIT, and runtime)

| Feature Category | Current Implemented Capability |
|---|---|
| HTTP/1.1 & HTTP/2 ingress | Downstream HTTP/1.1 & HTTP/2; fixed-endpoint H1 HTTPS forwarding (`forward(up, load_balance: .roundRobin, .leastRequests, or .consistentHash)`); static backend weights; upstream connection pool |
| Native gRPC proxy | Implemented over h2c or TLS/mTLS upstream (`protocol: .http2`), trailers, `grpc-timeout`, metrics & access logs |
| WebSocket proxy | Passthrough `websocket(up)`, bounded fragmented frame inspection, and message-level `message.forward(text)` / `message.forward(bytes)` payload replacement |
| Host routing & bounded callout profiles | `@host("...") route` scopes, fixed-endpoint sequential `httpCall` (S2.1a, `#1395`), bounded two-arm HTTP callout races in `wait any` (S2.1b, `#1396`), bounded 1–4 handle parallel `submit httpCall(...)` + `wait(h1, ...)` fanout (S2.1), and HTTP-callout `wait` composition with `Cache`/`uuid()`/`hash`/`chain after`, plus bounded Redis/OAuth/JWT-session/durable-replay `.rut` profiles |
| Request & header mutation | `req.set` / `req.add` / `req.remove` (including request-owned dynamic header values), `ReqSetPath`, `ReqSetBody`, `ReqSetHash`, `ReqHeaderAll` / `ReqQueryAll` / `ReqUniqueCookie`, `uuid() -> str?` |
| Auth, session & crypto profiles | `auth` helpers (API Key, Basic, rotating key, multi-auth pair, anonymous fallback, static Consumer groups), `constantTimeEqual`, MD5/SHA/HMAC, GitHub & Standard Webhooks, `SignedRequestValid`, HS256/384/512, RS256 & ES256 JWKS (`jwtHasGroup`), bounded RS256 JWT issuance/reissue (`#1427`), browser password login/session renewal/logout & replicated JWT revocation with writable-Redis fencing (`#1404`/`#1408`/`#1419`/`#1421`), OIDC browser login/Consumer reload/signing key rollover (`#1411`), bounded fixed-directory LDAPS simple Bind (`#1416`), Casbin/Wolf adapters (`#1417`), pinned-mTLS CAS ticket validation (`#1420`), `ReqTlsClientCertSha256`, `req.remove` credential stripping |
| Rate limiting & state | Built-in `@rateLimit` (shard/global GCRA, up to 4 stacked rules, `Retry-After`), Rut GCRA over lossy `Cache<IP, i64>` (`examples/ratelimit.rut`) with `CacheNotify`, and strict non-evicting per-shard `Hash<IP | i64 | str, i64>` (bounded `capacity` ≤ 2M entries / ≤ 256 MiB per shard, optional `maxKeyBytes` 1..4096 defaulting to 256 for `str`, `.get(...) -> i64?`, `.set(...) -> bool`, `.remove(...) -> bool`, `.count -> i64`) |
| Public HTTP response cache & compression | `@cache(ttl:)` for anonymous public GETs (64 entries/shard, ≤16KB wire size); streaming HTTP response compression (`gzip`, `deflate`, `br`, `zstd`) with `@compress` encoding dot-enums (`#1467`/`#1468`) |
| CORS & local responses | Unified `middleware/cors.rut` policy (`chain before/after`, failure/timeout/cache-hit decoration), `chain after` response-header mutations, `response(status, body:)`, and H1 cleartext `redirect({...})` serialization with `authority: .requestHost`, `port: .actualListener`, and `query: .preserveRaw` |
| Strings, JSON, integers & loops | `StrSplit`, `StrTransform`, `StrTrim*`, `StrRegexMatch`/`Replace`/`Capture`, `IpParse`/`IpInCidr`, bounded RFC 8259 JSON ops with configurable limits, checked & range-bounded integers (`Int<Lo...Hi>`, on-demand `i64->i128` width selection & `wait`-frame compaction `#1394`/`#1401`/`#1466`), handler-local `var`, verified bounded range loops, compile-time static loops, and bounded `Array` |
| Time, randomness & indexed reads | `time.nowUnix()`, `randomBytes(n)`, indexed header/query reads, timer-body guards/loop control, and pure `fnv32`/`fnv64` builtins |
| Upstream HA & DNS | Active HTTP/HTTPS health probes (`epoll`/`io_uring`/`kqueue`), passive failure thresholds, startup DNS snapshots and opted-in runtime single-address DNS refresh, fixed-endpoint TCP/TLS/UDP clients ([docs/net-clients.md](docs/net-clients.md)) |
| Observability & hot reload | Built-in `/metrics` (Prometheus), `accessLog`, RCU `CompiledConfig` swap |

#### Partial Coverage / Pending Primitives (see [docs/kong-plan.md](docs/kong-plan.md))

| Feature | Current Boundary / Remaining Gap |
|---|---|
| Buffered response / body rewrite | Existing `httpCall` binds status/headers/body and streaming response compression is implemented (`#1467`); generalized stream-owned response handles, `forward(..., buffered: true)`, `resp.body` / status mutation, and request/response decompression remain pending (`S2.3`) |
| Async outbound HTTP / `fire` / dynamic `tcp` | Sequential `httpCall` (`#1395`) and bounded two-arm `wait any` races (`#1396`) exist in codegen/runtime; general multi-handle `submit`/fanout, non-blocking `fire`, and arbitrary runtime-address `tcp`/`udp` remain pending (`S2.1`–`S2.2`) |
| Remaining scalar / crypto primitives | Generic `aesGcm` and RSA-OAEP remain pending (`S2.4`). Fixed direct-key JWE decryption is available in synchronous HTTP routes. See [JWE decryption](docs/jwe-dir.md). `IpInCidr`, handler-local `var`, bounded loops, `time.nowUnix()`, `randomBytes(n)`, RS256 issuance, and configurable JSON/AST limits are merged |
| Redirect boundary | H1 cleartext redirects can derive `authority: .requestHost`, `port: .actualListener` and preserve `query: .preserveRaw`; arbitrary expression targets, HTTPS upgrade policy and H2 redirect coverage remain pending (`S2.3`) |
| Exact state & distributed limits | Lossy `Cache<IP, i64>`, strict non-evicting per-shard `Hash<IP | i64 | str, i64>`, exact per-shard `Gauge(capacity:)` with auto-released leases, exact per-shard `Set<CIDR>` / `Set<IP>` IPv4 LPM radix trie tables, and fixed `@rateLimit` are implemented; bounded Redis client/session/replay profiles exist, while `LRU`, `Set<string>`, and gateway-cache integration remain pending (`S3.1`) |
| Upstream H1 TLS & full mTLS/SNI | Basic HTTP/1 upstream TLS and Host scopes are implemented; SNI multi-cert, SAN/Issuer mapping, connection-reuse gaps, and programmable `forward(backend: idx)` remain pending (`S3.2`) |
| Enterprise auth & protocols | Bounded Forward Auth/OPA/OAuth/OIDC/LDAPS/Casbin/Wolf/CAS/JWT-session/replay profiles exist; dynamic OIDC discovery, LDAP search/directory profiles, SAML, generic JWE profiles, Protobuf/GraphQL, AI/MCP, general L4 TCP/UDP routing, and Admin/Control Plane remain pending (`S2.4`–`S4.2`) |

#### Out of Scope (permanently replaced by Rut modules)

| Feature | Reason |
|---|---|
| Multi-language plugin SDKs / Lua / Wasm binary compatibility | Rut compiles all gateway logic from `.rut` modules through a single toolchain; no external-language plugin runner or Wasm runtime will be added |

---

## 4. Runtime Architecture

### 4.1 Shard Model (Share-Nothing)

Each shard is a single OS thread pinned to a single CPU core. Shards do not share mutable state. There are no locks, mutexes, or condition variables anywhere in the hot path.

```
Shard (1 per core):
  ├── 1 OS thread, pinned via sched_setaffinity / pthread_setaffinity_np
  ├── 1 I/O backend (io_uring or epoll, selected at startup)
  ├── 1 listen socket (via SO_REUSEPORT, kernel distributes connections)
  ├── 1 set of connection slots
  ├── 1 upstream connection pool (per upstream target)
  ├── 1 route table pointer (atomically swappable)
  ├── 1 timer wheel
  └── 1 memory region (Arena + Slab + Slice pool)
```

Resource estimation (8 cores, C100K):

| Resource | Per Shard | Total (8 shards) |
|----------|-----------|-------------------|
| Connection metadata | 12,500 x 48B = 600 KB | 4.8 MB |
| SQ ring (16,384 entries) | 1 MB | 8 MB |
| CQ ring (32,768 entries) | 2 MB | 16 MB |
| Provided buffer ring (2,048 x 4KB) | 8 MB | 64 MB |
| Slice pool (1,024 x 16KB) | 16 MB | 128 MB |
| Scratch arena | 64 KB | 512 KB |
| **Total** | **~28 MB** | **~224 MB** |

### 4.2 Accept Distribution

Single-shard servers bind without `SO_REUSEPORT`, so a competing listener
fails with `EADDRINUSE` rather than sharing traffic. With multiple shards on
Linux, each shard binds and listens on the same port using `SO_REUSEPORT`. The kernel distributes incoming connections across shards. Combined with `IORING_ACCEPT_MULTISHOT`, one SQE continuously accepts new connections.

```
┌──────┐  ┌──────┐  ┌──────┐  ┌──────┐
│shard0│  │shard1│  │shard2│  │shard3│
│listen│  │listen│  │listen│  │listen│
│:443  │  │:443  │  │:443  │  │:443  │
└──────┘  └──────┘  └──────┘  └──────┘
      ▲       ▲       ▲       ▲
      └───────┴───────┴───────┘
            kernel distributes
            (SO_REUSEPORT)
```

No cross-shard connection migration. A connection accepted on shard N stays on shard N for its entire lifetime.

### 4.3 Handler Crash Isolation

Handler code is JIT-compiled from user-written .rut — it is untrusted code running
inside the shard's event loop. A handler crash (division by zero, array out of bounds,
null dereference) **must never take down the shard**.

**Compile-time prevention:**

The compiler eliminates most crash sources:
- Division by zero → compiler inserts check before every `/`, returns 500 if divisor is 0
- Array out of bounds → compiler inserts bounds check on every `[]` access
- Null/nil access → use `?`, `.or(default)`, `guard let`, or `match`
- Infinite loops → no `while`, no recursion, `for` only on finite collections
- Stack overflow → all functions inline, no call stack depth

**Runtime safety net:**

For any crash the compiler cannot prevent (bug in codegen, hardware fault):
- JIT handler runs inside a signal handler boundary (`SIGSEGV`, `SIGFPE`)
- On signal: runtime catches it, returns 500 to client, logs the crash
- Per-request Arena is reset — no memory leak
- Connection is closed and removed from timer wheel
- Shard event loop continues processing other connections
- No shard restart, no process restart

**State mutation on crash:**

State operations (Cache.set, Set.add) executed before the crash are
**not rolled back**. This is by design:
- A packed GCRA successor already written to Cache may throttle conservatively
  until wall time catches up; it does not rely on a deleted Counter or Cache TTL
- Any other Cache value remains until overwritten or evicted, which is why Cache
  is restricted to algorithms where a miss/eviction is a safe reset
- An idempotent Set.add (for example, an administrator-requested blacklist fact)
  remains applied; callers must not use it as an intermediate transaction step
- Session-like state is never valid in lossy Cache and awaits the future strict
  table, so the runtime promises no rollback semantics for that unsupported form

Transactional rollback would require write-ahead logging on every state operation —
unacceptable overhead on the hot path. State operations are best-effort, idempotent
by convention.

### 4.4 Client Disconnect Cancellation

When the runtime detects the client has disconnected (socket closed, reset, timeout):

1. Cancel all pending I/O for that connection (`IORING_OP_ASYNC_CANCEL` / `epoll_ctl DEL`)
2. Cancel pending upstream requests (close upstream connection or return to pool)
3. Execute `defer` statements (cleanup counters, logging)
4. Reset per-request Arena
5. Remove connection from timer wheel

The handler does not run to completion — all in-flight I/O is cancelled immediately.
This prevents wasting upstream resources on responses nobody will read.

The compiler generates cancellation points at every `yield` (forward, submit, wait).
When the runtime detects disconnect, it resumes the handler's state machine with a
cancellation error, triggering the `defer` chain and cleanup.

### 4.5 Runtime Event Primitives

Two Linux fd-based event mechanisms are used internally by the runtime. Both
available since Linux 2.6.22 — well below Rutlang's minimum kernel requirement
(epoll: 3.9+, io_uring: 6.0+). Not exposed to Rutlang user code.

**signalfd — OS signal handling**

Converts Unix signals into readable fd events. The runtime creates one signalfd
per process, monitored by shard 0's event loop.

```
SIGTERM → signalfd readable → shard 0 initiates graceful shutdown
          → notify all shards to drain connections
          → wait for in-flight requests to complete
          → exit

SIGHUP  → signalfd readable → shard 0 triggers hot reload
          → recompile .rut (or load new .so in sidecar mode)
          → RCU swap compiled config on all shards
```

No signal handler functions (`sigaction`), no async-signal-safety concerns —
signals are processed synchronously in the event loop like any other I/O event.

**eventfd — cross-shard wakeup**

Each shard pair has a SPSC ring buffer for `notify` messages. The eventfd wakes
the receiving shard's event loop when a message is enqueued.

```
Shard 0                              Shard 1
  │                                    │
  ├─ enqueue msg to SPSC[0→1]         │
  ├─ write(eventfd_01, 1)             │  ← eventfd wakes shard 1
  │                                    ├─ io_uring/epoll sees eventfd readable
  │                                    ├─ drain SPSC[0→1]
  │                                    ├─ execute: blacklist.add(ip)
  │                                    ├─ read(eventfd_01) to reset
```

Without eventfd, the receiving shard would only see the message on its next
event loop tick (up to ~1ms latency). With eventfd, wakeup is immediate
(~1μs — kernel schedules the target thread).

One eventfd per shard pair: N shards = N×(N-1) eventfds. For 8 shards = 56 fds.
Negligible resource cost.

### 4.6 I/O Backend Abstraction

The runtime supports two I/O backends behind a compile-time interface (no virtual dispatch):

```cpp
// Compile-time backend selection via template or build flag
// No virtual functions, no runtime overhead

struct IoEvent {
    u32 conn_id;
    u8  type;     // ACCEPT, RECV, SEND, UPSTREAM_CONNECT, UPSTREAM_RECV, TIMEOUT
    i32 result;   // nonnegative operation result, or negative errno on failure
    u16 buf_id;   // provided buffer id (io_uring only, 0 for epoll)
};

// Backend interface (satisfied by both IoUringBackend and EpollBackend):
//   core::Expected<void, Error> init(u32 shard_id, i32 listen_fd, u32 capacity);
//   void add_accept(int listen_fd);
//   void add_recv(int fd, u32 conn_id, void* buf, u32 len);
//   void add_send(int fd, u32 conn_id, const void* buf, u32 len);
//   void add_connect(int fd, u32 conn_id, sockaddr* addr);
//   void cancel(int fd, u32 conn_id);
//   u32  wait(IoEvent* events, u32 max_events);  // returns event count
```

#### Error representation and completion results

Ordinary runtime `Error` objects carry a positive error code and a `Source`
identifying where the failure occurred. Internal initialization and syscall
wrappers use the existing `core::Expected<T, Error>` to separate a successful
value from an error. A successful value may be zero; success must not be
inferred from the numeric value of `T`. A zero error code is not a valid failure.
Libc syscall failures return `-1` with a positive `errno`; wrappers capture that
`errno` immediately into `Error` instead of encoding it as a negative integer
and later decoding it again.

Completed I/O uses a different, shared result convention:

- `IoEvent.result >= 0` is an operation-specific successful result, such as a
  byte count or an accepted file descriptor. Zero means EOF only for receive-like
  operations; it can mean ordinary success for other operations.
- `IoEvent.result < 0` is negative errno. This follows the native io_uring CQE
  convention and permits one result field to carry either a successful value or
  an error. Epoll and kqueue adapters produce the same completion semantics, so
  callbacks do not depend on the selected backend.

The negative-result convention is a completion boundary contract, not the
storage convention for `Error`. Preserve it when forwarding kernel completions;
compare negative results directly with constants such as `-EAGAIN`. Do not
negate an arbitrary dynamic result just to inspect its error.

The named errno constants used by the runtime are checked with `static_assert`
in `error.h`: each must be positive, fit the error-code storage type, and have
an exact negative result after integer promotion. Constant comparisons such as
`result == -EAGAIN` therefore need no runtime validation. This compile-time
proof does not establish the range of a dynamic `errno` or CQE result; those
values still follow the checked boundary conversion below.

When a boundary requires conversion, use `Error::negative_result()` for a
positive error code and `Error::from_negative_result()` for an error-only
negative result. These methods use checked `range_int` subtraction. Zero,
wrong-sign inputs, and magnitudes whose positive code cannot fit in the signed
code type produce `EPROTO` (or `-EPROTO` in a negative-result destination).
In particular, `INT32_MIN` must never be negated as an `i32`.

Legacy synchronous epoll registration/TLS adapters retain their compatible
zero-or-negative result convention and use the same checked boundary methods.
New internal wrappers should use `Expected<T, Error>` instead of adding further
mixed value/error integer interfaces. Logs, initialization diagnostics and
sticky backend failure codes retain positive error codes. This design does not
introduce mixed-sign `Error` storage or a new custom error-code domain.

The language-facing wait result exposes the raw completion result and defines
`ok` as `result >= 0`; see [Wait](docs/wait.md). Changing completion signs would
therefore change observable language behavior, not just backend implementation.

#### io_uring Backend (Linux 6.0+, preferred)

```
Characteristics:
  - Completion-based: "I/O is already done when you get the event"
  - One syscall (io_uring_enter) for submit + wait
  - multishot accept: one SQE continuously accepts
  - multishot recv + provided buffer ring: an idle plaintext HTTP/1.1 connection holds no ring buffer (when the idle-trim capability probe succeeds, its bound recv/send slices keep dirty pages only until the trim returns them, ~5 s; TLS, HTTP/2, WebSocket, and unsupported hosts retain their pages)
  - send_zc: zero-copy send
  - Kernel-side SQ polling (SQPOLL): can reduce to zero syscalls
```

#### epoll Backend (Linux 3.9+, fallback)

```
Characteristics:
  - Readiness-based: "fd is ready, now you do the I/O"
  - Two syscalls per I/O: epoll_wait + recv/send
  - No multishot: must re-arm after each event (EPOLLONESHOT)
    or use level-triggered (default)
  - No provided buffer ring: must pre-assign buffer per connection
    or allocate on readiness notification
  - SO_REUSEPORT still works for accept distribution
```

#### Differences That Affect Upper Layers

```
                        io_uring              epoll
────────────────────────────────────────────────────────────
Event semantics         completion            readiness
Syscalls per I/O        1 (batched)           2 (epoll_wait + read/write)
Idle conn buffer        0 (provided buf ring) must allocate on EPOLLIN
Accept                  multishot (1 SQE)     epoll_wait + accept() loop
recv                    multishot + buf select epoll_wait + recv()
send                    submit + completion   write() + handle EAGAIN
Backpressure            cancel recv SQE       EPOLL_CTL_DEL / stop arming

Upper layers see IoEvent in both cases — the difference is hidden.
```

### 4.4 Event Loop

```cpp
// Generic event loop — works with both backends
// BACKEND is IoUringBackend or EpollBackend (compile-time)

template<typename BACKEND>
void shard_main(int shard_id) {
    BACKEND backend;
    backend.init(shard_id);
    backend.add_accept(listen_fd);

    IoEvent events[256];

    for (;;) {
        u32 n = backend.wait(events, 256);

        for (u32 i = 0; i < n; i++) {
            switch (events[i].type) {
            case ACCEPT:
                handle_new_connection(events[i].result);
                break;
            case RECV:
                handle_recv(events[i].conn_id, events[i]);
                break;
            case SEND:
                handle_send_complete(events[i].conn_id, events[i]);
                break;
            case UPSTREAM_CONNECT:
                handle_upstream_connected(events[i].conn_id, events[i]);
                break;
            case UPSTREAM_RECV:
                handle_upstream_data(events[i].conn_id, events[i]);
                break;
            case TIMEOUT:
                timer_wheel.tick();
                break;
            }
        }
    }
}
```

The event loop code is identical for both backends. All differences are encapsulated inside `BACKEND::wait()` and the `add_*` methods.

### 4.4 Connection Lifecycle

```
State Machine:

  Accept
    │
    ▼
  Idle ◄──────────────────────────────┐  (keep-alive)
    │  multishot recv, no buffer held  │
    │                                  │
    ▼                                  │
  ReadingHeader                        │
    │  provided buffer ring            │
    │  llhttp parse                    │
    ▼                                  │
  ExecHandler                          │
    │  JIT function call               │
    │  scratch arena for temp allocs   │
    ├──► direct response ──► Sending ──┘
    │
    ▼
  Proxying
    │  upstream connect / reuse pool
    │  bidirectional data relay
    │  watermark backpressure
    ▼
  Sending ─────────────────────────────┘
    │  drain send buffer
    │  reset scratch arena
    │  return slices to pool
    ▼
  Idle (or Close)
```

```cpp
struct Connection {
    int      fd;
    u8       state;           // Idle | ReadingHeader | ReadingBody | ExecHandler | Proxying | Sending
    u8       shard_id;
    u16      flags;           // keep_alive, tls, http2, ...
    u32      timer_slot;
    ListNode timer_node;      // intrusive list node for timer wheel
    ListNode idle_node;       // intrusive list node for idle list

    // Only non-null when active
    Slice*   read_slice;
    Slice*   write_slice;

    // Upstream (only when proxying)
    int      upstream_fd;
    u16      upstream_idx;    // index into upstream pool

    // JIT handler state (for async state machine)
    u16      handler_state;
    void*    handler_ctx;     // points into scratch arena
};
// sizeof: 48-64 bytes
```

### 4.6 Idle Connections: C100K Strategy

Most of 100K connections are idle (keep-alive waiting for next request). Idle connections must not hold buffers.

#### io_uring Backend

```
multishot recv + provided buffer ring:

  1. Submit one IORING_OP_RECV with IORING_RECV_MULTISHOT for each connection
  2. Set IOSQE_BUFFER_SELECT flag → kernel picks buffer from provided ring only when data arrives
  3. Idle connections: 1 SQE in kernel, 0 bytes of buffer
  4. Data arrives: kernel grabs a buffer from the ring, fills it, returns CQE
  5. After processing: return buffer to the ring

  Per-shard provided buffer ring:
  // Pre-allocate and register buffer pool
  struct io_uring_buf_ring* buf_ring;
  void* buffers = mmap(NULL, 2048 * 4096, ...);   // 2048 x 4KB = 8MB
  io_uring_register_buf_ring(ring, buf_ring, 2048, BUF_GROUP_ID);

  // Each buffer is 4KB — enough for most HTTP headers
  // If request needs more, allocate from slice pool

  Cost per idle connection: ~0 bytes userspace (1 SQE in kernel)
```

#### epoll Backend

```
epoll does not have provided buffer rings or multishot recv.
Two strategies for idle connections:

Strategy A: allocate on readiness (recommended)
  1. All idle connections registered in epoll (EPOLLIN, level-triggered)
  2. epoll_wait returns ready fds
  3. Only then: grab buffer from slice pool → recv() → parse
  4. After request: return buffer to pool

  Cost per idle connection: 0 bytes buffer (just an epoll entry ~64 bytes in kernel)
  Downside: extra recv() syscall after epoll_wait (vs io_uring where data is already in buffer)

Strategy B: small pre-allocated header buffer
  1. Each connection has a tiny inline buffer (128 bytes) for the first recv
  2. If request header > 128 bytes, spill to slice pool
  3. Covers ~80% of simple GETs without extra allocation

  Cost per idle connection: 128 bytes
  100K × 128 bytes = 12.8 MB — acceptable

  struct Connection {
      // ... other fields ...
      u8 inline_buf[128];    // small inline recv buffer
      Slice* overflow_slice; // nullptr unless header > 128 bytes
  };
```

#### Resource Comparison (8 cores, C100K)

```
                         io_uring          epoll (strategy A)
──────────────────────────────────────────────────────────────
Conn metadata            4.8 MB            4.8 MB
SQ/CQ rings              24 MB             0
epoll fd kernel memory   0                 ~6.4 MB
Provided buffer ring     64 MB             0
Slice pool               128 MB            128 MB
Scratch arena            512 KB            512 KB
──────────────────────────────────────────────────────────────
Total                    ~222 MB           ~140 MB
Syscalls per recv        1 (batched)       2 (epoll_wait + recv)
Zero-copy recv           yes               no
```

---

## 5. Memory Architecture

### 5.1 Design Principles

- No C++ standard library containers (`-nostdlib++`)
- No `malloc`/`free` on the hot path
- All memory pre-allocated at startup via `mmap`
- Per-shard memory isolation (share-nothing)
- Three allocator types for three lifetimes

### 5.2 Compiler and Linker Configuration

```
CXX      = clang++
CXXFLAGS = -std=c++20
           -nostdlib++
           -fno-exceptions
           -fno-rtti
           -fno-unwind-tables
           -fno-asynchronous-unwind-tables
           -ffunction-sections
           -fdata-sections
           -flto

LDFLAGS  = -nostdlib++
           -Wl,--gc-sections
           -static             # static link musl
           -lc                 # libc only (for LLVM)

LLVM_LIBS = -lLLVMOrcJIT -lLLVMX86CodeGen -lLLVMX86AsmParser
            -lLLVMCore -lLLVMSupport
```

Expected binary size: < 500KB without LLVM, ~15-20MB with LLVM statically linked.

### 5.3 Per-Shard Memory Layout

```
┌──────────────────────────────────────────┐
│             Per-Shard Arena              │
│       (single mmap at startup)           │
├──────────┬──────────┬────────────────────┤
│ Provided │ Slab     │ Scratch            │
│ Buffer   │ Pools    │ (per-request)      │
│ Ring     │          │                    │
│ + Slice  │          │                    │
│ Pool     │          │                    │
└──────────┴──────────┴────────────────────┘
```

```cpp
struct PerShardMemory {
    void*  base;
    size_t total_size;

    // 1. io_uring provided buffer ring — for idle connection recv
    //    Kernel auto-selects buffer when data arrives. Zero-copy.
    //    2048 x 4KB = 8MB
    ProvidedBufferRing io_buffers;

    // 2. Slice pool — for active connection read/write buffers
    //    1024 x 16KB = 16MB, free-list recycled
    SlicePool slices;

    // 3. Slab allocators — fixed-size objects
    SlabPool<Connection, 16384>  connections;   // 48-64 bytes each
    SlabPool<UpstreamConn, 4096> upstream_conns;

    // 4. Scratch arena — per-request temporary memory
    //    Reset to zero after each request (one pointer reset)
    Arena scratch;  // 64KB
};
```

### 5.4 Arena Allocator (Per-Request Temporaries)

```cpp
struct Arena {
    u8* base;
    u8* ptr;
    u8* end;

    void* alloc(u32 size) {
        size = (size + 7) & ~7;  // 8-byte align
        void* p = ptr;
        ptr += size;
        return p;
    }

    void reset() { ptr = base; }  // one instruction, "frees" everything
};
```

Used for: parsed request headers, route match params, JIT handler temporary variables. Entire request's temp memory freed with a single pointer reset.

### 5.5 Slice Buffer (Network Data Streams)

```
Each Slice:
┌─────────────────────────────────────┐
│  drained  │   data    │  reservable │
└─────────────────────────────────────┘
            ↑           ↑
           start       end

- Fixed 16KB per slice
- Drain: advance start pointer, O(1)
- Append: advance end pointer, O(1)
- When fully drained: return to free list (O(1))
```

```cpp
struct Slice {
    u8  buf[16384];
    u32 start;
    u32 end;

    u32 len()      { return end - start; }
    u8* data()     { return buf + start; }
    u32 writable() { return sizeof(buf) - end; }

    u32 append(const u8* src, u32 n) {
        u32 to_copy = min(n, writable());
        __builtin_memcpy(buf + end, src, to_copy);
        end += to_copy;
        return to_copy;
    }

    void drain(u32 n) { start += n; }
};

struct SliceBuffer {
    Slice* slices[64];     // max 64 slices = 1MB logical buffer
    u32    head, tail;     // ring buffer indices
    Slice* free_list;      // recycling pool

    void append(const u8* src, u32 n);  // write to tail slice(s)
    void drain(u32 n);                  // consume from head slice(s), recycle empty
};
```

Used for: network recv/send data, proxy body relay. Can be registered with io_uring for zero-copy I/O.

### 5.6 Slab Allocator (Fixed-Size Objects)

```cpp
template<typename T, u32 Capacity>
struct SlabPool {
    T      storage[Capacity];
    u32    free_stack[Capacity];
    u32    free_top;

    T* alloc() {
        u32 idx = free_stack[--free_top];
        return &storage[idx];
    }

    void free(T* obj) {
        u32 idx = obj - storage;
        free_stack[free_top++] = idx;
    }
};
```

Used for: Connection objects, upstream connection objects. Constant-time alloc/free, no fragmentation.

### 5.7 Stdlib Replacement Types

```cpp
// Fixed-capacity vector, no heap allocation
template<typename T, u32 Cap>
struct FixedVec {
    T   data[Cap];
    u32 len = 0;

    void push(T val) { data[len++] = val; }
    T&   operator[](u32 i) { return data[i]; }
    T*   begin() { return data; }
    T*   end()   { return data + len; }
};

// Non-owning string view
struct Str {
    const char* ptr;
    u32 len;

    bool eq(Str other) const {
        return len == other.len &&
               __builtin_memcmp(ptr, other.ptr, len) == 0;
    }
};

// Open-addressing flat hash map, inline storage
template<typename K, typename V, u32 Cap>
struct FlatMap {
    struct Slot { K key; V val; u8 state; };  // 0=empty 1=used 2=deleted
    Slot slots[Cap];
};

// Intrusive linked list (for connection lists, timer wheel, LRU)
struct ListNode {
    ListNode* prev;
    ListNode* next;
};
```

### 5.8 Request Lifecycle Memory Flow

```
  I/O backend recv:
    io_uring: multishot recv → provided buffer (4KB, zero-copy from kernel)
    epoll:    EPOLLIN → alloc slice from pool → recv() into slice
       │
       ▼
  llhttp parse headers → Str slices pointing into buffer (zero-copy)
       │
       ▼
  Arena alloc Request struct + header kv array + route params
       │
       ▼
  JIT handler executes (temp allocs from arena)
       │
       ├── Direct response → write to slice buffer → backend send
       │
       └── Proxy → slice buffer relay between downstream/upstream
       │
       ▼
  Request complete:
       arena.reset()                    ← one instruction
       return buffer to pool/ring       ← one pointer write
       return slices to free list       ← linked list ops

  Hot path: zero malloc, zero free
  io_uring: zero extra syscalls (batched in io_uring_enter)
  epoll:    +1 syscall per recv, +1 per send
```

---

## 6. I/O Backend Implementations

### 6.1 Backend Selection

```
Startup detection:

  1. Try io_uring_setup() syscall
     - Success + kernel >= 6.0 → use io_uring backend
     - Fail (ENOSYS) or old kernel → fall back to epoll

  2. Can be overridden via command line:
     --backend io_uring       # force io_uring (fail if unavailable)
     --backend epoll          # force epoll

  3. Selected once at startup, all shards use the same backend
     (binary contains both implementations, compiled via templates)
```

### 6.2 io_uring Backend (Linux 6.0+)

No liburing dependency. Direct syscall wrapper for full control (~300 lines):

```cpp
struct IoUringBackend {
    int            ring_fd;
    io_uring_sqe*  sq_entries;
    io_uring_cqe*  cq_entries;
    u32*           sq_tail;
    u32*           cq_head;
    u32            sq_mask;
    u32            cq_mask;

    void init(u32 shard_id) {
        io_uring_params params = {};
        params.flags = IORING_SETUP_SQPOLL
                     | IORING_SETUP_SINGLE_ISSUER
                     | IORING_SETUP_COOP_TASKRUN;
        ring_fd = syscall(__NR_io_uring_setup, 16384, &params);
        // mmap sq/cq rings...
        // setup provided buffer ring...
    }

    io_uring_sqe* get_sqe() {
        u32 tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
        io_uring_sqe* sqe = &sq_entries[tail & sq_mask];
        __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);
        return sqe;
    }

    u32 wait(IoEvent* events, u32 max_events) {
        syscall(__NR_io_uring_enter, ring_fd,
                pending_count, 1,
                IORING_ENTER_GETEVENTS, nullptr, 0);
        // harvest CQEs → convert to IoEvent array
    }

    void add_accept(int fd) {
        // IORING_ACCEPT_MULTISHOT — one SQE, continuous accept
    }

    void add_recv(int fd, u32 conn_id, void*, u32) {
        // IORING_RECV_MULTISHOT + IOSQE_BUFFER_SELECT
        // buffer arg ignored, kernel picks from provided ring
    }

    void add_send(int fd, u32 conn_id, const void* buf, u32 len) {
        // IORING_OP_SEND or IORING_OP_SEND_ZC
    }
};
```

io_uring features used:

| Feature | Purpose | Kernel Version |
|---------|---------|----------------|
| `IORING_ACCEPT_MULTISHOT` | One SQE continuously accepts connections | 5.19 |
| `IORING_RECV_MULTISHOT` | One SQE continuously receives data per connection | 6.0 |
| `IOSQE_BUFFER_SELECT` + provided buffer ring | Kernel auto-selects buffer on recv; eligible plaintext HTTP/1.1 idle connections have bound recv/send slices trimmed after ~5 s when the `process_madvise` capability probe succeeds (TLS, H2, WebSocket, and unsupported hosts retain pages) | 5.19 / 6.0 |
| `IORING_SETUP_SQPOLL` | Kernel-side SQ polling, reduces syscalls | 5.11 |
| `IORING_SETUP_SINGLE_ISSUER` | Single-thread optimization (evaluated, not adopted; see note below) | 6.0 |
| `IORING_OP_SEND_ZC` | Zero-copy send | 6.0 |
| `IORING_OP_LINK` | Chain multiple ops, single submission | 5.3 |
| `IORING_SETUP_COOP_TASKRUN` | Cooperative task running, fewer interrupts | 6.0 |
| Fixed file registration | Pre-register fds, skip kernel fd lookup | 5.1 |
| Fixed buffer registration | Pre-register buffers, skip DMA mapping | 5.1 |

**Ring setup flags in the implementation.** The `init()` sketch and the feature
table above describe the design target, not the shipped setup (SQPOLL, SEND_ZC,
OP_LINK and fixed file/buffer registration are not enabled). The shipped ring
uses `IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG` only; `wait()`
relies on `IORING_SQ_TASKRUN` to avoid skipping an enter while task work is
pending.

**Evaluated and not adopted: `SINGLE_ISSUER` / `DEFER_TASKRUN`.** Measured on
Linux 7.2.7, x86-64, in this project only:

- The ring is created before the shard thread exists, so with plain
  `SINGLE_ISSUER` the owning task would be fixed before that thread exists. Using
  it requires creating the ring with `IORING_SETUP_R_DISABLED` and calling
  `IORING_REGISTER_ENABLE_RINGS` from the shard thread, with the init-time NOP probe
  and the initial timerfd read submission moved after the enable. Prototyped and
  working (registering the provided-buffer rings while disabled is accepted), and
  it needs a fallback mode for kernels that reject the flags.
- `DEFER_TASKRUN` (requires `SINGLE_ISSUER`, Linux 6.1+): about 5% slower on an
  accept-heavy short-connection workload (`Connection: close`, 1 shard, 128 client
  connections, static response; ~105k vs ~110k requests/s, lower in every one of 10
  alternating rounds). Neutral within noise on static keep-alive (~433k rps) and
  proxy keep-alive (~215k rps). A four-way comparison isolated the cost to
  `DEFER_TASKRUN`; the cause was not profiled.
- `SINGLE_ISSUER` alone (with `COOP_TASKRUN`): no measurable change (+0.75% on the
  short-connection workload over 10 rounds, inside noise).
- Without `DEFER_TASKRUN`, observed behaviour: from a thread other than the owner,
  submissions (`io_uring_enter` with `to_submit > 0`), registrations and
  `ENABLE_RINGS` fail with `-EEXIST`; a GETEVENTS-only enter and reads of the
  mmap'd rings are still allowed. The binding persists after the owner thread
  exits. It enforces a single submitter, not exclusive access.
- Cost: a loop can no longer be driven from a second thread. Test helpers that
  settle a stopped shard by calling `wait()`/`dispatch()` from the test thread
  (`settle_stopped_iouring_shard` in `tests/test_integration.cc`, ~23 call sites)
  fail with a sticky `-EEXIST` whenever the shard left a staged SQE (16 of 20
  loaded runs failed vs 0 of 20 without the flag).

Conclusion: not adopted. Revisit only with a workload where `DEFER_TASKRUN` is
measured to win, and re-measure before enabling. The single-submitter property
(one shard = one ring = one submitting thread) already holds by construction:
the control thread's `stop()` only stores an atomic and `drain()` only stores
atomics and re-arms the timerfd; neither touches the ring.

### 6.3 epoll Backend (Linux 3.9+)

Fallback for older kernels. ~250 lines:

```cpp
struct EpollBackend {
    int epoll_fd;
    int timer_fd;

    void init(u32 shard_id) {
        epoll_fd = epoll_create1(EPOLL_CLOEXEC);
        timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        // arm timerfd for 1s ticks
    }

    u32 wait(IoEvent* events, u32 max_events) {
        epoll_event ep_events[256];
        int n = epoll_wait(epoll_fd, ep_events, 256, -1);

        u32 out = 0;
        for (int i = 0; i < n; i++) {
            auto [conn_id, type] = decode(ep_events[i].data.u64);

            if (type == LISTEN && (ep_events[i].events & EPOLLIN)) {
                // accept loop (no multishot, must loop)
                for (;;) {
                    int fd = accept4(listen_fd, nullptr, nullptr,
                                     SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (fd < 0) break;
                    events[out++] = { .conn_id = 0, .type = ACCEPT, .result = fd };
                }
            }
            else if (ep_events[i].events & EPOLLIN) {
                // readiness notification — do the actual recv here
                Connection* c = &conns[conn_id];
                Slice* s = alloc_slice();       // allocate buffer NOW
                int nr = recv(c->fd, s->data(), s->writable(), 0);
                if (nr <= 0) {
                    free_slice(s);
                    events[out++] = { .conn_id = conn_id, .type = RECV, .result = nr };
                } else {
                    s->end = nr;
                    c->read_slice = s;
                    events[out++] = { .conn_id = conn_id, .type = RECV, .result = nr };
                }
            }
            else if (ep_events[i].events & EPOLLOUT) {
                // writable — do the send here
                Connection* c = &conns[conn_id];
                int nw = send(c->fd, c->write_slice->data(), c->write_slice->len(), MSG_NOSIGNAL);
                events[out++] = { .conn_id = conn_id, .type = SEND, .result = nw };
            }
        }
        return out;
    }

    void add_recv(int fd, u32 conn_id, void*, u32) {
        epoll_event ev = { .events = EPOLLIN, .data.u64 = encode(conn_id, CONN) };
        epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
        // actual recv happens inside wait() when EPOLLIN fires
    }

    void add_send(int fd, u32 conn_id, const void* buf, u32 len) {
        // try immediate send first (common case: socket buffer not full)
        int nw = ::send(fd, buf, len, MSG_NOSIGNAL);
        if (nw == (int)len) {
            // sent everything, queue synthetic completion event
            pending_completions.push({ .conn_id = conn_id, .type = SEND, .result = nw });
            return;
        }
        // partial send or EAGAIN: register for EPOLLOUT
        epoll_event ev = { .events = EPOLLOUT, .data.u64 = encode(conn_id, CONN) };
        epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev);
    }
};
```

### 6.4 Backend Comparison

```
                         io_uring              epoll
──────────────────────────────────────────────────────────────
Model                    completion            readiness
Syscalls per I/O         1 (batched)           2 (epoll_wait + recv/send)
Accept                   multishot (1 SQE)     accept4() loop
Idle conn buffer         0 ring buffer (+trim) 0 (alloc on readiness)
Zero-copy recv           yes                   no
Zero-copy send           yes (SEND_ZC)         no (must copy to kernel)
Kernel version           6.0+                  3.9+ (SO_REUSEPORT)
Code size                ~300 lines            ~250 lines
Latency (per I/O)        lower                 higher (~1 extra syscall)
Throughput               higher                ~80-90% of io_uring
──────────────────────────────────────────────────────────────
Both produce the same IoEvent stream to the event loop.
Upper layers are completely unaware of which backend is active.
```

### 6.5 Reactor vs Proactor Model

The two backends represent two I/O models:

```
Reactor (epoll):
  "fd is ready, you do the I/O"

  epoll_wait() → "fd 5 is readable"
               → you call recv(fd5, buf, ...)     ← you do the I/O
               → "fd 8 is writable"
               → you call send(fd8, buf, ...)     ← you do the I/O

Proactor (io_uring):
  "I/O is already done, here's the result"

  you submit: "read from fd5 into buf"
  io_uring_enter() → "fd5 data is in buf, 1024 bytes read"
                   → "fd8 data sent, 512 bytes written"
```

#### Why Not Choose One?

```
Reactor advantages (pure networking):
  ├── Simpler — you fully control when recv/send happens
  ├── Speculative reads — recv in loop until EAGAIN after readiness
  ├── No SQE/CQ ring memory overhead
  └── Low kernel version requirement (3.9+)

Proactor advantages:
  ├── Fewer syscalls — submit + wait = 1 syscall (vs 2 for reactor)
  ├── Batch submission — 100 sends in one io_uring_enter
  ├── Provided buffer ring — idle connections hold no ring buffer
  ├── Multishot — accept/recv without re-submitting
  └── SQPOLL — zero syscalls in extreme case
```

#### Our Design: Unified Completion Interface

```
We don't choose — we use both, behind a unified completion (proactor) API.

  - io_uring backend: native proactor, optimal performance
  - epoll backend: reactor internally, but wait() does the recv/send
    and emits IoEvent completions — "reactor disguised as proactor"

  Upper layers always see completion events (IoEvent).
  Upper layer code is written once.

  ┌──────────────────────────────┐
  │      Event Loop (generic)     │
  │      handles IoEvent[]        │
  └──────────┬───────────────────┘
             │
  ┌──────────┴───────────────────┐
  │    IoEvent abstraction        │
  ├──────────────┬────────────────┤
  │ IoUringBackend│  EpollBackend  │
  │ (proactor)    │  (reactor →    │
  │               │   proactor     │
  │               │   adapter)     │
  └──────────────┴────────────────┘
```

This approach:
- `io_uring` available → best performance, fewer syscalls, zero-copy
- `io_uring` unavailable → epoll fallback, ~80-90% throughput, still correct
- Application code unchanged between backends

---

## 7. Networking

### 7.1 HTTP Parsing

Custom HTTP/1.1 request parser (~500-800 lines C++). No external dependency.

```
Why not llhttp or picohttpparser:
  llhttp:          callback-based API (bad fit), no SIMD, 3000 lines, generated code
  picohttpparser:  better but no strict mode, can't integrate with Slice buffer

Custom parser advantages:
  - Direct integration with Slice buffer (can parse across slice boundaries)
  - Zero-copy: emits Str slices pointing into recv buffer
  - SIMD-accelerated header scanning (SSE4.2/AVX2: find \r\n and ': ' in 16/32 bytes)
  - Strict mode for anti-smuggling (reject ambiguous requests)
  - Only parses requests (not responses — we don't need response parsing on the proxy path)
  - Arena-allocated output (ParsedRequest struct + header array)
```

```cpp
struct ParsedRequest {
    Str method;
    Str path;
    Str query;
    u8  version;         // 0 = HTTP/1.0, 1 = HTTP/1.1
    struct { Str key; Str val; } headers[64];
    u16 header_count;
    u32 content_length;
    bool chunked;
    bool keep_alive;
    u32  header_end;     // offset where body starts
};

// Returns: >0 = complete (header length), 0 = need more data, <0 = error
int parse_request(const u8* buf, u32 len, ParsedRequest* out);
```

For HTTP/1 requests, dispatch retains the ordered `Transfer-Encoding`
classification produced by the parser. After existing strict inventory and
pre-route fail-closed fences, it rejects unsupported or ambiguous transfer-
coding lists, and every request combining `Content-Length` with
`Transfer-Encoding`, with `400` and connection close after the complete header
arrives and before route handlers or upstream effects. HTTP/1.0 requests with
any `Transfer-Encoding` are rejected. For HTTP/1.1, a final `chunked` coding
remains supported, including `gzip, chunked`. The transparent proxy path
preserves the original header and chunk bytes, and uses the chunk parser to keep
the request boundary separate from any pipelined successor. Incomplete headers
remain pending until their end is received. On the parse-error fallback path,
a complete header whose prefix, after optional OWS, begins with a line break is
rejected because the request-line boundary is not trustworthy. A non-empty
malformed first line without a raw `Transfer-Encoding` field continues to use
the legacy fallback behavior.

For ordinary local HTTP/1 publishers (static/default responses, JIT `return`,
metrics, and their ordinary local error responses), the response status-line
version mirrors the version captured from a complete strict request: HTTP/1.0
requests receive `HTTP/1.0`, HTTP/1.1 requests receive `HTTP/1.1`, and errors
without a captured valid version retain the HTTP/1.1 fallback. This selection
is independent of request persistence and response body framing. Configured
strict-local, redirect, and proxy/failure policy responses remain HTTP/1.1;
generic proxy/upstream error publishers also keep their existing HTTP/1.1
default. Ordinary JIT-local error publishers, including EventYield invalid-target
errors, use the captured request version. HTTP/2 serialization is separate.
Dynamic JSON-body `ReturnStatus` failures follow the same ordinary local error
contract: invalid body storage, header collection failure, or formatting overflow
returns a closing 500 using the captured HTTP/1 version and suppresses its
reason-phrase body for HEAD while retaining the representation Content-Length.

### 7.2 Routing

Compile-time built **radix trie**. The JIT compiler can compile the trie traversal into a series of switch/jump instructions.

A compiled program admits at most 128 HTTP routes in total across global and
Host-scoped routes, plus up to 16 independent timers. For example, 16 API
versions with eight resource routes each fill the HTTP route table. Token,
response-body, policy, upstream, Host-scope and other limits remain independent
and can be reached first. Routes are configured statically. Dynamic version
management and unbounded route counts remain unsupported.

Compiler storage has fixed capacity. The additional route and MIR slots increase
memory use even for small programs. On Linux x86_64 Release `rut-compile` at O2,
peak RSS for one HTTP route and one timer measured 362,360 KiB before and
407,576 KiB after this change. The `examples/browser-session-exchange.rut` workload
measured 2,976,048 KiB before and 3,176,372 KiB after. Results vary with workload
and platform. Imports also allocate compiler modules. Runtime configuration and
native artifact layout are unchanged.

```
/api/v1/users       → handler_1
/api/v1/users/:id   → handler_2  (captures req.params.id)
/api/v2/users       → handler_3
/health             → handler_4

Compiled to radix trie:
  /
  ├── api/v
  │   ├── 1/users
  │   │   ├── (end) → handler_1
  │   │   └── / :id → handler_2
  │   └── 2/users → handler_3
  └── health → handler_4
```

Compile-time checks:
- Route conflicts (two patterns matching same path)
- Unreachable routes (shadowed by earlier catch-all)
- Parameter name consistency

### 7.3 Upstream Connection Pool

Per-shard, per-upstream-target. No cross-shard sharing.

Connection states (borrowed from Envoy):

```
Connecting → Ready → Busy → Draining → Closed

- Ready: available for new requests
- Busy: currently serving a request
- Draining: no new requests, waiting for in-flight to complete
```

### 7.4 Backpressure (Watermark)

Borrowed from Envoy's watermark buffer design:

```
downstream recv → buffer grows
                     │
          exceeds high watermark (e.g., 64KB)
                     │
          pause downstream recv (cancel io_uring recv SQE)
                     │
          upstream consumes buffer → buffer shrinks
                     │
          drops below low watermark (e.g., 32KB)
                     │
          resume downstream recv (re-submit io_uring recv)
```

This provides end-to-end flow control without explicit coordination.

### 7.5 TLS

Two directions: **inbound** (client → gateway) and **outbound** (gateway → upstream/external service).

#### 7.5.1 Inbound TLS (TLS Termination)

```
Connection flow:

  accept()
    │
    ▼
  TLS handshake (io_uring recv/send + OpenSSL state machine)
    │  ClientHello → ServerHello → Certificate → KeyExchange → Finished
    │  2-4 RTT for full handshake, 1 RTT for session resumption
    ▼
  Handshake complete → plaintext read/write channel
    │
    ▼
  Normal HTTP parsing (identical to plaintext path)
```

Implementation strategy (phased):

```
Phase 2: User-space OpenSSL + BIO_s_mem

  ┌────────────────────────────────────────────────────┐
  │                   Connection                        │
  │                                                     │
  │  io_uring recv → [ciphertext Slice] → BIO_write()  │
  │                                        │            │
  │                        SSL_read() ◄────┘            │
  │                           │                         │
  │                           ▼                         │
  │              [plaintext Slice] → HTTP parser        │
  │                                                     │
  │  HTTP response → SSL_write() → BIO_read()          │
  │                                   │                 │
  │                                   ▼                 │
  │                      [ciphertext Slice]             │
  │                           │                         │
  │                    io_uring send                     │
  └────────────────────────────────────────────────────┘

  OpenSSL integration:
    BIO* rbio = BIO_new(BIO_s_mem());   // read BIO: write ciphertext in
    BIO* wbio = BIO_new(BIO_s_mem());   // write BIO: read ciphertext out
    SSL_set_bio(ssl, rbio, wbio);

    // On recv (ciphertext arrives):
    BIO_write(rbio, ciphertext, len);
    int n = SSL_read(ssl, plaintext, sizeof(plaintext));
    // plaintext now contains decrypted HTTP data

    // On send (plaintext to encrypt):
    SSL_write(ssl, plaintext, len);
    int n = BIO_read(wbio, ciphertext, sizeof(ciphertext));
    // submit io_uring send with ciphertext

Phase 3 optimization: kTLS (kernel TLS)

  After handshake in user-space, switch data path to kernel:
    setsockopt(fd, SOL_TLS, TLS_TX, &crypto_info, sizeof(crypto_info));
    setsockopt(fd, SOL_TLS, TLS_RX, &crypto_info, sizeof(crypto_info));

  io_uring recv/send now operate on plaintext directly
  → zero-copy, kernel handles encrypt/decrypt
  → requires Linux 4.13+ (kTLS), 5.x+ (mature), specific cipher suites
  → fallback to user-space OpenSSL if kTLS unavailable
```

SNI (Server Name Indication) — multiple certificates per port:

```swift
// Single certificate (simple)
listen :443, tls(cert: env("CERT"), key: env("KEY"))

// Multiple domains with different certificates
listen :443 {
    tls "api.example.com", cert: "/certs/api.pem", key: "/certs/api.key"
    tls "admin.example.com", cert: "/certs/admin.pem", key: "/certs/admin.key"
    tls default, cert: "/certs/default.pem", key: "/certs/default.key"
}
```

```
SNI implementation:
  - OpenSSL SNI callback (SSL_CTX_set_tlsext_servername_callback)
  - Lookup hostname from ClientHello → select SSL_CTX with matching certificate
  - Per-shard certificate cache (share-nothing)
  - Certificate reload on hot reload (new .rut → new cert paths → reload certs)
```

TLS Session Resumption — avoid full handshake on reconnect:

```
Two mechanisms (both enabled by default):

  Session ID cache:
    - Per-shard in-memory cache
    - Key: session ID (32 bytes) → Value: SSL session state
    - LRU eviction, configurable max size
    - Saves 1 RTT on reconnect

  Session Tickets:
    - Server encrypts session state, sends to client as ticket
    - Client presents ticket on reconnect → server decrypts → resume
    - No server-side storage needed
    - Ticket encryption key rotated periodically (configurable)
    - Key shared across shards (one of the few cross-shard shared items)
```

TLS configuration in language:

```swift
listen :443 {
    tls "api.example.com", cert: "/certs/api.pem", key: "/certs/api.key"

    // TLS security settings
    tlsMinVersion: .tls12           // minimum TLS 1.2 (reject TLS 1.0/1.1)
    tlsCiphers: [
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
    ]
    tlsSessionTimeout: 4h          // session cache TTL
    tlsTicketRotation: 12h         // rotate ticket keys
}
```

#### 7.5.2 Outbound TLS (Gateway → External Services)

```
Already designed in Section 13.4. Summary:

  http://  → plaintext connection
  https:// → automatic TLS handshake + server cert verification

  Implementation: same OpenSSL + BIO_s_mem mechanism
  Session caching: per-shard, per-host:port → reuse TLS sessions on reconnect
  mTLS (client cert): optional, via ClientCert parameter in HTTP call syntax

  let res = get https://api.stripe.com/charges {
      Authorization: "Bearer \(env("STRIPE_KEY"))"
  }
  // TLS handled transparently, session cached for future calls to same host
```

#### 7.5.3 Dependency

```
OpenSSL 3.x (dynamic link, ~3MB .so)
  - Most mature TLS library
  - System usually has it installed
  - Security updates via system package manager
  - Alternative: BoringSSL (lighter, Google maintains for Chrome)
    but no stable API guarantee

Not considered:
  - Custom TLS: too complex, security-critical code
  - LibreSSL: less widely deployed
  - mbedTLS: missing some features (kTLS integration)
  - rustls: Rust, would need FFI bridge
```

#### 7.5.4 Memory Impact

```
Per TLS connection (additional to plaintext connection):
  SSL object:          ~2-4 KB (OpenSSL internal state)
  BIO buffers:         2 x 16 KB (read + write)
  Session cache entry: ~200 bytes

C100K with TLS:
  100K × 4KB SSL state  = 400 MB    ← significant
  100K × 32KB BIO       = 3.2 GB   ← too much

Optimization: lazy BIO allocation (same as idle connection strategy)
  Idle TLS connections: SSL object only (~4KB), no BIO buffers
  Active TLS connections: SSL + BIO buffers allocated on demand

  Typical: 100K connections, 5K active
  5K × 36KB + 95K × 4KB = 180MB + 380MB = 560MB
  Acceptable for a TLS-terminating gateway
```

#### 7.5.5 Implementation Phases

```
Phase 1: No TLS
  - Use upstream LB / HAProxy for TLS termination
  - Gateway listens on plaintext only

Phase 2: Inbound TLS + Outbound TLS
  - OpenSSL + BIO_s_mem + io_uring
  - SNI for multi-domain
  - Session ID cache + Session Tickets
  - TLS config in .rut files
  - Outbound HTTPS for HTTP calls

Phase 3: Optimization + Advanced
  - kTLS for data path (zero-copy after handshake)
  - mTLS (client certificate validation)
  - OCSP stapling
  - Certificate hot-reload without connection drop
  - Dynamic certificates (e.g., Let's Encrypt via extern)
```

---

## 8. Cross-Shard Communication

### 8.1 Principle

Keep mutable application state on its owning shard. Specialized mechanisms
publish configuration, aggregate metrics, or share a bounded counter.
Cross-shard work dispatch has a separate bounded message path (§8.7).

### 8.2 Global Rate Limiting

**Default: per-shard partitioning (no communication)**

```
// Global limit: 1000 req/s, 8 shards
// Each shard: 125 req/s
// Accuracy: ±8 req/s — acceptable for rate limiting

local limit: u32 = global_limit / shard_count
```

**Optional: precise global counting (atomic)**

```cpp
alignas(64) std::atomic<u32> global_counter;  // own cache line, no false sharing

// Per shard:
u32 count = global_counter.fetch_add(1, std::memory_order_relaxed);
if (count > limit) reject();
```

### 8.3 Global Statistics

Per-shard local counters, aggregated on read:

```cpp
struct ShardStats {
    alignas(64) u64 requests;     // own cache line
    alignas(64) u64 errors;
    alignas(64) u64 bytes_in;
    alignas(64) u64 bytes_out;
};

ShardStats per_shard_stats[MAX_SHARDS];

// Write (hot path): each shard writes only its own, zero contention
per_shard_stats[my_shard].requests++;

// Read (metrics endpoint, low frequency):
u64 total = 0;
for (int i = 0; i < num_shards; i++)
    total += per_shard_stats[i].requests;
```

### 8.4 Configuration Hot Reload

RCU (Read-Copy-Update) pattern:

```cpp
struct Config {
    RouteTable* routes;
    HandlerFn*  handlers;
    u64         version;
};

std::atomic<Config*> current_config;

// Reload (infrequent):
void reload(Config* new_config) {
    Config* old = current_config.exchange(new_config, std::memory_order_release);
    wait_for_all_shards_epoch_advance();  // wait for in-flight requests
    free_jit_code(old);
}

// Per-shard request handling (hot path):
void handle(Connection* c) {
    Config* cfg = current_config.load(std::memory_order_acquire);  // ~1ns
    epoch_enter();
    // ... process request ...
    epoch_leave();
}
```

### 8.5 Health Check Results

**Option A: each shard runs independent health checks (simplest, fully share-nothing)**

8 shards x 1 check/5s = upstream receives 8 health checks per interval. Negligible overhead.

**Option B: single shard checks, notify all via atomic bitmap**

```cpp
alignas(64) std::atomic<u64> healthy_mask;  // up to 64 upstreams

// Shard 0 writes:
healthy_mask.store(new_mask, std::memory_order_release);

// Other shards read:
u64 mask = healthy_mask.load(std::memory_order_acquire);
if (!(mask & (1 << upstream_id))) skip_upstream();
```

### 8.6 Language-Level Exposure

All state types (Cache, LRU, Set, Bloom, Bitmap) are per-shard. The following
The compiler generates a local write for a bare Cache `set`. A `notify`
statement evaluates the arguments on the sender and uses the bounded transport
in §8.7 to apply the operation on the destination.

### 8.7 Runtime Message Dispatch

The sender publishes an operation and the destination shard executes it against
its own state. Shard 0 coordinates background timers. Other runtime producers
can send directly to the shard that owns their operation. The transport does
not require a central broker. Background timers and Cache notifications use
separate typed rings and share the wake channel for each destination. The
general operation registry and reply protocols are extensions to these paths.

#### Transport and ownership

- Preallocate a bounded SPSC ring for each enabled directed pair. Timer links
  originate on shard 0. Cache notification links connect all serving shards.
  The producer owns the tail and the
  consumer owns the head. Place those cursors on separate cache lines and
  cache the peer cursor locally. Refresh it with an acquire load when the
  cached cursor gives insufficient space or work for the next batch.
- Write a batch of slots and publish its tail with one release store. The
  consumer copies a bounded batch into local storage, then advances its head
  with one release store. Flush partial batches before the producer yields or
  blocks, so a single timer message never waits for a batch to fill. Admission
  uses the producer's available ring capacity, including slots reserved by
  the current batch. A shard targeting itself admits work into its local
  ready queue under the same execution rules.
- Ring traffic uses no mutex, spinlock, shared multi-producer cursor, or atomic
  read-modify-write (RMW) per slot. Deadline comparison and priority selection
  use only destination-local data. Seastar's SMP path also batches publication
  and copies incoming items into local storage before processing. Rut keeps its
  bounded inline payload and return-on-full API.
  [Seastar SMP queue declarations](https://github.com/scylladb/seastar/blob/master/include/seastar/core/smp.hh#L189-L221)
  [Seastar batch processing](https://github.com/scylladb/seastar/blob/master/src/core/reactor.cc#L3486-L3584)
- Admission returns `accepted`, `full`, or `closed` per destination. An
  accepted message owns a ring slot or local ready slot. A full ring remains
  intact. A full destination ready queue leaves ingress entries in their rings
  to propagate backpressure. Rings and wake handles remain alive until all
  producers have stopped and joined.
- The first version copies bounded inline payloads. The message contains a
  registered operation ID and value data. Dispatch resolves the implementation
  and any state handles on the destination. Borrowed pointers, connection
  objects, and JIT function addresses never cross the ring.

#### Wakeup synchronization budget

Use one sleep flag on a separate cache line and one wake channel per
destination. When the destination is busy, a producer batch performs no shared
RMW or wake syscall. Publish the batch before performing a sequentially
consistent fence and reading the sleep flag. A producer that sees the flag
armed tries one strong compare-and-exchange from armed to active. Only the
winner signals eventfd on Linux or EVFILT_USER on kqueue. Other producers
continue without spinning.

The destination arms the flag only when its ready queue and ingress appear
empty and it is about to block. It then performs a sequentially consistent
fence and rechecks the ingress rings with fresh acquire loads, bypassing cached
tails. If work appears, it clears the flag and continues. Otherwise it keeps
the flag armed across the blocking wait and clears it on return. The paired
store-before-load fences prevent the producer from missing the arm while the
destination misses the published tail. Wake notifications stay readable until
the backend consumes them, so a wake posted just before the wait also works.
Adopt pending config before admitting or executing messages on each turn.

This portable handshake spends one fence per nonempty published batch and
one per idle sleep attempt. Seastar uses a system-wide barrier on the
interrupt-mode side to reduce publication cost further. Evaluate that approach
only if profiling shows the batch fence is material and the platform can
support the same wakeup proof.
[Seastar interrupt-mode handshake](https://github.com/scylladb/seastar/blob/master/src/core/reactor.cc#L2842-L2864)
[Seastar wakeup ordering](https://github.com/scylladb/seastar/blob/master/src/core/reactor.cc#L3553-L3564)

#### Envelope and execution

| Field | Semantics |
| --- | --- |
| Source and destination | Shard IDs. A directed ring identifies both endpoints. |
| Operation and payload | Registered handler ID and bounded inline arguments. |
| Deadline | Optional absolute `CLOCK_MONOTONIC` deadline in nanoseconds, measured in the same process on every shard. |
| Priority | `high`, `normal`, or `low`. Each operation defines which values its producer can set. |
| Work key | Optional operation-specific identity, such as timer slot and config generation. |

The destination drains Cache notifications in bounded round-robin batches
and applies them in per-sender FIFO order. The timer path orders work admitted
into its fixed-capacity ready heap. Compare the earliest
deadline first, with no deadline sorting after any finite deadline. Break ties
by higher priority, then admission order. A message still in an ingress ring
enters the ordering once admitted. Operations that need strict execution order
must enforce it in their own protocol because ready work can be reordered
even within a source/destination pair.

Execute callbacks on the destination's event loop with a bounded number per
turn so socket I/O and control-plane work can progress between batches.
Callbacks are cooperative. Priority affects selection among queued messages,
and cannot interrupt a running callback. A handler's registered deadline policy
determines what happens if the message is already late when selected. A soft
deadline still permits execution. An operation with a hard deadline expires
before invoking the handler when the destination clock is at or past it. A
hard deadline governs starting work. Completion deadlines need an explicit
handler protocol. This is best-effort scheduling, with no latency or starvation
guarantee under sustained overload.

`accepted` reports admission only. An operation that needs a result sends a
reply keyed by a request ID through the same transport. It must define reply
capacity and timeout behavior. The timer path needs no reply. Shutdown closes
admission and discards queued timer triggers. Running callbacks leave the
event loop through its normal shutdown sequence.

#### Background timers as the first consumer

Use `normal` priority for existing DSL timers. Shard 0 publishes when the
scheduled firing time arrives. The message carries that time and a hard start
deadline one interval later. The target orders admitted work by that deadline
and skips a trigger if its deadline has arrived before the callback starts.
Priority breaks deadline ties and execution remains cooperative. An omitted
`shard:` targets each shard, including shard 0 through its own ready queue.
`shard: N` targets only N. The receiving shard resolves the timer slot against
its active config before invoking the callback. If multiple timers have the same
deadline and priority, shard 0 publishes them in declaration order.

Keep one pending trigger for each timer slot and destination. Shard 0 records
the last admitted trigger sequence locally. The destination acknowledges that
sequence with a release store when it starts or discards the trigger. Shard 0
checks the acknowledgement with an acquire load before admitting another
occurrence. Only the destination writes the acknowledgement, so coalescing needs
no shared RMW. Sequences are never reset on config reload. A rejected enqueue
leaves the sent sequence unchanged. Later
ticks coalesce while the first trigger is pending, and a running callback can
have one subsequent trigger queued. The queued message
retains its original deadline and the generation of the configuration that
scheduled it. On reload, shard 0 rearms the intervals. A destination discards a
trigger for a generation it has not adopted or has already replaced. If a
target ring is full, skip that occurrence for that target and try again next
period. The runtime records callback starts, coalesced firings, queue
admission failures, stale generations, expired triggers, and late starts
in shard-owned state. The built-in `/metrics` endpoint aggregates them
process-wide. Outcomes are counted per target shard. Late starts are a
subset of callback starts.

Timer links carry a typed inline payload containing the config generation,
timer slot, and trigger sequence. The receiving shard orders the messages in
its local heap. The existing `timer` syntax needs no change.

Verify wake/arm races, ring wraparound and full rings, ordering
across producers, priority and deadline ties, hard expiry versus soft late
execution, stale config generations, and shutdown with queued work. Exercise
idle destination wakeups on epoll, io_uring, and kqueue. Measure publication
and drain batch sizes, wake CAS attempts and syscalls, and send-to-start
latency for both busy and idle destinations. Verify the active-destination
path has zero wake RMWs and syscalls and that partial batches flush without
waiting for more traffic.

---

## 9. Timer Wheel

For managing 100K connection timeouts (keep-alive, request timeout, health check intervals).

```
Timer Wheel:
  Resolution: 1 second
  Slots: 60 (covers 60s keep-alive timeout)
  Each slot: intrusive linked list of connections
  Driven by: single timerfd per shard

  ┌───┬───┬───┬───┬───┬─── ... ───┬───┐
  │ 0 │ 1 │ 2 │ 3 │ 4 │           │59 │
  └───┴───┴───┴───┴───┴─── ... ───┴───┘
    ↑ cursor (advances each second)
```

```cpp
struct TimerWheel {
    ListNode slots[60];
    u32 cursor;

    // Add timeout: O(1)
    void add(Connection* c, u32 seconds) {
        u32 slot = (cursor + seconds) % 60;
        list_append(&slots[slot], &c->timer_node);
    }

    // Refresh on activity: O(1)
    void refresh(Connection* c, u32 seconds) {
        list_remove(&c->timer_node);
        add(c, seconds);
    }

    // Tick (called every second): close all timed-out connections
    void tick() {
        ListNode* node = slots[cursor].head;
        while (node) {
            Connection* c = container_of(node, Connection, timer_node);
            close_connection(c);
            node = node->next;
        }
        cursor = (cursor + 1) % 60;
    }
};
```

All operations O(1). One timerfd drives the entire wheel per shard.

---

## 10. Hot Reload

### 10.1 Overview

No process restart. No fork. No fd passing. No upstream reconnection. Just atomic pointer swap.

Comparison with nginx:

```
                     nginx reload              Our hot reload
─────────────────────────────────────────────────────────────────
Trigger              SIGHUP → master fork      file change → compiler thread
Compilation          master parses new conf     compiler thread: parse → typecheck → JIT
New code activation  fork new worker processes  atomic swap function pointers
Old code retirement  old worker process exits   ref_count → 0, release JIT memory
Connection migration none (old worker drains)   none needed (same shard, new handler)
Upstream connections rebuilt (new worker, new pool) preserved (pool untouched, only handler changes)
Memory during swap   2x (two sets of workers)   + ~100-200KB (one extra JIT code copy)
Activation latency   seconds (fork + init)      milliseconds (atomic swap)
Failure handling     parse fails → no fork      compile fails → no swap
```

### 10.2 Compilation Thread

Compilation runs on a dedicated background thread (not on any shard), so request processing is never blocked.

```cpp
struct CompilerThread {
    std::thread thread;
    int         notify_fd;       // eventfd, triggered by inotify or API call
    Duration    debounce = 500ms; // wait before compiling (coalesce rapid changes)

    void run() {
        for (;;) {
            eventfd_read(notify_fd, ...);

            // Debounce: wait 500ms, restart if file changes again
            while (wait_for_more_changes(debounce)) {}

            auto source = read_file(config_path);
            auto result = compiler.compile(source);

            if (result.has_error) {
                log_error("compile failed", { errors: result.errors });
                // Don't swap — old config keeps running
                // Error visible at /internal/health
                continue;
            }

            initiate_swap(result.config);
        }
    }
};
```

### 10.3 LLVM ORC JIT Compilation

```
Each compilation produces an isolated JITDylib (LLVM dynamic library):

  1. Parse → Typed AST → Inline expand → RIR → Optimize
  2. Generate LLVM IR from RIR
  3. Create new JITDylib: jit->createJITDylib("config_v3")
  4. Add IR module → ORC JIT compiles to native machine code
  5. Resolve function pointers: jit->lookup(dylib, "handle_get_users_id")
  6. Build route table (radix trie) pointing to new function pointers

  Result: CompiledConfig with version, route table, handler pointers, and JITDylib reference
```

```cpp
struct CompiledConfig {
    u64                     version;
    RouteTable*             routes;          // radix trie
    HandlerFn*              handlers;        // function pointer array
    u32                     handler_count;
    llvm::orc::JITDylib*    dylib;           // holds JIT memory
};
```

### 10.4 Atomic Swap

```cpp
// Global atomic pointer — the only cross-shard shared mutable state
alignas(64) std::atomic<CompiledConfig*> g_current_config;

// Swap (on compiler thread):
void initiate_swap(CompiledConfig* new_config) {
    CompiledConfig* old = g_current_config.exchange(
        new_config, std::memory_order_release
    );
    // old goes into pending release queue
    pending_release.push(old);
    log_info("config swapped", { from: old->version, to: new_config->version });
}
```

```
Timeline:

  Shard 0           Shard 1           Compiler Thread
  ─────────         ─────────         ───────────────
  req A (v1)        req C (v1)        compile v2...
  req B (v1)        req D (v1)        done!
                                      swap: g_current_config = v2
  req E (v2) ←── new requests use v2 ──→ req F (v2)
  req A (v1) ←── in-flight stays on v1
  req A done ──→ epoch advance
  req B done ──→ epoch advance
                  req C done ──→ epoch advance
                  req D done ──→ epoch advance
                                      check: all epochs advanced → release v1
```

### 10.5 In-Flight Request Handling

When config swaps mid-request (e.g., async handler yielded, waiting for upstream), the request continues using the config it started with.

```cpp
struct Connection {
    // ... other fields ...
    CompiledConfig* active_config;    // config bound at request start
    HandlerFn       active_handler;   // handler bound at request start
};

void on_request_start(Connection* c, int shard_id) {
    // Bind config for this request's entire lifetime
    shard_epochs[shard_id].epoch++;   // odd = processing (enter)
    c->active_config = g_current_config.load(std::memory_order_acquire);

    // Route match + bind handler
    auto idx = c->active_config->routes->match(c->parsed->method, c->parsed->path);
    c->active_handler = c->active_config->handlers[idx];
    c->handler_state = 0;
    c->active_handler(c);
}

void on_io_complete(Connection* c) {
    // I/O completed (upstream responded), continue same handler (same version)
    c->active_handler(c);
}

void on_request_complete(Connection* c, int shard_id) {
    c->active_config = nullptr;
    c->active_handler = nullptr;
    shard_epochs[shard_id].epoch++;   // even = idle (leave)
}
```

### 10.6 Old JIT Code Release (Epoch-Based Reclamation)

```cpp
// Per-shard epoch counter — each shard only writes its own (no contention)
struct alignas(64) ShardEpoch {
    u64 epoch;          // odd = processing request, even = idle
    u64 padding[7];     // pad to 64 bytes (own cache line, no false sharing)
};
ShardEpoch shard_epochs[MAX_SHARDS];

// Compiler thread records epoch snapshot at swap time
struct PendingRelease {
    CompiledConfig* config;
    u64 swap_epochs[MAX_SHARDS];   // epoch values at swap time
    Timestamp swap_time;
};

// Compiler thread periodically checks if old configs can be released
void try_release_old_configs() {
    for (auto& pr : pending_releases) {
        bool safe = true;
        for (int i = 0; i < num_shards; i++) {
            u64 e = shard_epochs[i].epoch;
            // Shard has advanced past the swap point?
            if (e <= pr.swap_epochs[i] && (e & 1)) {
                safe = false;  // still processing a pre-swap request
                break;
            }
        }
        if (safe) {
            release_jit_code(pr.config);
            pending_releases.remove(pr);
        }
    }
}

void release_jit_code(CompiledConfig* config) {
    // 1. Remove LLVM JITDylib → munmap executable pages → memory returned to OS
    jit->removeJITDylib(*config->dylib);

    // 2. Free route table
    delete config->routes;

    // 3. Free config struct
    delete config;

    log_info("released JIT code", { version: config->version });
}
```

```
Hot path overhead per request:
  atomic load g_current_config:    ~1ns
  local epoch write (enter):       ~1ns
  local epoch write (leave):       ~1ns
  ─────────────────────────────
  Total:                           ~3ns per request
```

### 10.7 Edge Cases

```
1. Compile failure
   → Don't swap, old config keeps running
   → Error reported at /internal/health and in logs

2. Rapid successive changes (5 changes in 10 seconds)
   → Debounce: 500ms wait after last change before compiling
   → At most ~2 compilations per second
   → Multiple old versions can coexist (each ~100-200KB JIT code, trivial)

3. Slow request holds old config (e.g., 60s upstream timeout)
   → Request timeout guarantees eventual completion
   → Old JIT code released within max(request_timeout) after swap
   → Normal case: old code freed in 1-5 seconds

4. Safety net for stuck requests
   → If pending release > 5 minutes: log.warn (but don't force release)
   → Force release = crash (handler code pulled from under running request)
   → Should never happen if timeouts are configured correctly

5. LLVM JITDylib memory actually freed?
   → Yes. removeJITDylib() calls munmap on executable memory pages
   → Symbol tables and metadata freed
   → Verifiable via /internal/shards (shows JIT memory usage)
```

### 10.8 Trigger Methods

```swift
// 1. File watch (automatic)
//    Runtime uses inotify to watch .rut files
//    Change detected → debounce → compile → swap

// 2. API endpoint (manual)
//    POST /internal/reload → immediate compile + swap

// 3. Signal (ops-friendly)
//    kill -HUP <pid> → same as API reload

// Status visible at:
//    GET /internal/health
//    {
//      "config_version": 3,
//      "compile_time_ms": 45,
//      "last_reload": "2026-03-21T10:30:00Z",
//      "pending_release": 0,
//      "pending_error": null
//    }
```

### 10.9 Connection Draining (Graceful Shutdown)

Separate from hot reload — this is for process shutdown/restart.

Borrowed from Envoy: probabilistic drain.

```
During shutdown:
  - New connections: accepted but responded with Connection: close header
  - Existing connections: drain probability increases over time
  - After drain period (configurable, e.g., 30s): force close remaining
  - Once all connections closed: process exits cleanly
```

---

## 11. Compiler Architecture

### 11.1 Pipeline

```
.rut source
    │
    ▼
  Lexer / Parser (hand-written recursive descent)
    │
    ▼
  AST
    │
    ▼
  HIR (resolved + typed language semantics)
    │  - name resolution
    │  - type inference / checking
    │  - route conflict detection
    │  - domain value range checks
    │  - header spell check
    │  - optional access safety
    ▼
  MIR (normalized execution model / CFG)
    │
    │  - explicit control flow
    │  - evaluation order
    │  - early return / guard lowering
    │  - yield boundary placement
    │  - unreachable code detection
    ▼
  Inline Expansion + Lowering
    │
    ▼
  RIR (backend-facing typed IR)
    │
    ▼
    ├── Optimization passes (on RIR)
    │   - dead code elimination
    │   - constant folding / propagation
    │   - state machine construction (I/O points → states)
    │   - instrumentation insertion (metrics, debug, access log)
    │
    ├── --dry-run: dump RIR and stop
    ├── --emit-rir: output RIR for inspection
    │
    ▼
  Mandatory per-function RIR verification
    │  - reject non-yielding control cycles
    │  - check yield/resume mappings and modeled wait protocols
    │  - reject potentially infinite yielding control cycles
    │  - explore bounded completion/cancel/close/next-wait interleavings
    │  - compose supplied finite peer contracts to check mutual waits
    │  - reject the module before emitting executable code on failure
    ▼
  LLVM IR Generation (from RIR)
    │
    ▼
  LLVM ORC JIT
    │  - lazy compilation (only compile hit routes)
    │  - LLVM optimization passes
    ▼
  Native Function Pointers
    │
    ▼
  CompiledConfig { version, routes, handlers }
```

#### 11.1.1 Layer Responsibilities

The compiler is intentionally split into four semantic layers:

- **AST** — source-structure model. Preserves the user's surface syntax and source spans.
- **HIR** — language-semantics model. Names are resolved, types are known, and Rut-specific objects such as `route`, `upstream`, and `forward` are explicit.
- **MIR** — execution-semantics model. Control flow, evaluation order, short-circuiting, early returns, and yield boundaries become explicit.
- **RIR** — backend contract. A compact, typed, SSA-friendly IR consumed by optimization passes and code generation.

The intended boundary between these layers is:

- **AST answers:** "What did the user write?"
- **HIR answers:** "What does that code mean in Rut?"
- **MIR answers:** "How does that meaning execute?"
- **RIR answers:** "What primitive operations must the backend emit?"

Concrete ownership rules:

- **AST** carries source structure and `span` information, but not resolved symbols, inferred types, or backend opcodes.
- **HIR** carries resolved references, type information, and normalized language semantics, but not SSA numbering or backend instruction selection.
- **MIR** carries blocks, branches, terminators, evaluation order, and temporary values, but not target-specific code generation details.
- **RIR** carries explicit backend-facing operations and source locations, but does not try to model high-level parser recovery state or unresolved language constructs.

`HIR -> MIR` is the key semantic boundary in the compiler:

- `HIR` is where the compiler understands the language.
- `MIR` is where the compiler understands execution.

That split exists so Rut-specific language features can evolve without forcing the backend IR to absorb high-level control-flow lowering, optional semantics, or route-level sugar directly.

#### 11.1.2 Optimization Ownership by Layer

Optimization responsibility is intentionally layered as well:

- **HIR** may perform language-semantic simplifications that depend on type knowledge or constant domain values, but it is not responsible for storage reuse or backend-style value scheduling.
- **MIR** is the first good place for temporary-value cleanup, such as trivial copy propagation, dead temporary elimination, expression flattening, and simplifications that depend on explicit control flow or evaluation order.
- **RIR** is the main optimization IR for backend-independent passes such as dead code elimination, constant folding, guard coalescing, and state-machine construction.
- **Backend / LLVM** owns physical storage reuse: register allocation, stack-slot reuse, frame layout, and related lifetime-based memory optimizations.

In practice this means:

- "Can this temporary value be optimized away?" is usually a **MIR or RIR** question.
- "Can two dead/non-overlapping variables reuse the same storage?" is a **backend allocation** question, typically handled after RIR lowering by LLVM or an equivalent code generator.

#### 11.1.3 Type System Boundaries

Rut's type system is intentionally designed to avoid runtime type uncertainty.

The target model is:

- No inheritance
- No subtype polymorphism
- No runtime RTTI-style type discovery
- No trait objects / erased interface dispatch
- No implicit fallback to dynamic `Any`

This means every expression must have a single, fully known static type by the end of HIR construction.

Failure may still occur in the language, but not because the runtime is discovering the type of a value. The remaining failure categories are:

- value-range checks (for example, narrowing numeric conversions)
- optional absence / `nil`
- parsing failures
- explicitly modeled sum/variant matching, if such types are introduced later

As a result:

- `is` is not a runtime type-test operator in Rut's design
- `as` is not a dynamic cast
- MIR and RIR are not expected to carry runtime type tests as ordinary program operations

Instead, Rut should treat these features as follows:

- **`is`** — a compile-time type/shape predicate only. It answers questions about statically known type relationships and should fold during semantic analysis whenever possible.
- **`as`** — an explicit conversion that is guaranteed to succeed if accepted by the type checker.
- **`as?`** — an explicit checked conversion for cases where the conversion is semantically valid but may fail.
- **`parse`** — text-to-value interpretation. String-to-domain conversions belong here rather than in `as` / `as?`.

That distinction is important:

- `i32 as i64` is a conversion
- `i64 as? i32` is a checked conversion
- `string -> IP` is parsing, not casting

The language should avoid treating text as a universal source type. In particular, most `string -> T` operations for domain types (`IP`, `CIDR`, `Duration`, `StatusCode`, etc.) should be modeled as parse operations rather than casts.

Optionality must also remain explicit in the semantic layers, even if the surface
language sometimes hides it ergonomically. In particular, the compiler must
distinguish:

- `T`
- `T?`
- `Result<T, Error>`
- `Result<T?, Error>`

These are not interchangeable. They imply different control-flow shapes, different
dataflow facts, and different optimization opportunities.

Semantically, the two key questions are independent:

- **optionality** — can this expression yield no usable value (`nil`)?
- **error capability** — can this expression carry failure information?

That means the compiler should treat "may be nil" and "may have error" as separate
dimensions of the internal model rather than collapsing them into one flag.

The same rule applies to function return-type inference.

At the surface level, users may omit the return type or spell it explicitly. But by
the end of HIR construction, the compiler must normalize each function's return
shape using two independent dimensions:

- `may_nil`
- `may_error`

That yields exactly four normalized semantic forms:

- `T` — not optional, not error-capable
- `T?` — optional, not error-capable
- `Result<T, Error>` — error-capable, success value required
- `Result<T?, Error>` — error-capable, success value may still be absent

This means surface syntax may look lightweight, but the normalized semantic return
shape must remain precise for control-flow lowering, diagnostics, and optimization.

However, the *representation* of `T?` is a backend choice, not a language promise.
When the compiler can prove it is safe, it may represent optional values using:

- spare / niche bit patterns
- out-of-range sentinel values
- tagged pointers or equivalent compact layouts

For example, a reference-like type may use `null` as `nil`, while certain bounded
domain values may be able to reserve an impossible value as the `nil` sentinel.

This is purely an implementation optimization. It must not change source-level
semantics. If the compiler cannot prove a niche/sentinel encoding is safe, it must
fall back to an explicit tag or equivalent representation.

#### 11.1.4 Generics and Constraints

Rut still needs abstraction power, even though it avoids runtime type uncertainty.

The intended answer is **compile-time generics with monomorphization**, not subtype polymorphism:

- Generic functions are instantiated at compile time
- Generic structs / enums / sum types are instantiated at compile time
- Generated MIR/RIR always see concrete types after instantiation
- No runtime generic erasure is required

This is important for ergonomics. Without generics, routine language building blocks such as `Option<T>`, `Result<T, E>`, typed collections, and reusable helper functions would force large amounts of duplicated code.

Traits / constraints are still needed, but mainly for people defining abstractions rather than ordinary users writing application logic.

The intended usage split is:

- **Ordinary users** mostly consume generic APIs and usually do not write explicit constraints
- **Library authors / framework authors / large-system authors** define generic abstractions and therefore write constraints

For that reason, constraints should optimize for semantic clarity, extensibility, and diagnostics more than for being the shortest syntax in everyday code.

Rut should therefore distinguish clearly between three different surface concerns:

- `protocol` declares a behavioral contract
- `impl` declares that a type conforms to one or more protocols and optionally provides method bodies
- `using` is reserved for import / alias syntax only; it must not be used to declare protocol conformance

Conformance should therefore use `impl`, not `using`.
If a type only wants to adopt protocol default implementations, it should do so with an empty `impl` block:

```rut
Box impl Hashable {}
```

Rut should therefore use a single semantic core for constraints:

- predicate-based constraint solving inside the compiler
- trait-like surface syntax only as sugar, if desired

In other words, the compiler should not maintain two separate type-system mechanisms for "traits" and "constraints". There should be one internal constraint model, with optional lighter surface syntax layered on top.

Examples of the intended layering:

- User-facing sugar: `func contains<T: Eq>(xs: [T], needle: T) -> bool`
- Canonical semantic form: `func contains<T>(xs: [T], needle: T) -> bool where Eq(T)`

The second form is the semantic core. The first is optional sugar. The current
front-end accepts both spellings for direct type-parameter predicates and
normalizes them into the same HIR constraint metadata.

First-stage `where` predicates are intentionally narrow:

- `where Eq(T)`, `where Ord(T)`, `where Error(T)`
- `where CustomProtocol(T)`
- namespace-qualified protocol names, such as `where auth.Hashable(T)`
- comma-separated predicates, such as `where Eq(T), Hashable(T)`

They do not introduce arbitrary value expressions, overload selection rules, or
C++-style substitution failure. A failed predicate is a normal type error.

**Protocol Conformance and Default Implementations**

Rut should support explicit protocol conformance blocks in type-first form:

```rut
Box impl Hashable {
    func hash(self: Box) -> i32 => self.value
}
```

A single block may list multiple protocols:

```rut
Box impl Hashable, Adder {
    func hash(self: Box) -> i32 => self.value
    func add(self: Box, x: i32) -> i32 => x
}
```

First-stage conformance rules:

- `impl` itself declares conformance; no separate conformance declaration syntax is needed
- an empty `impl` block is valid when all required protocol methods have default implementations
- if a required protocol method has no default implementation, the `impl` block must provide it
- one type may conform to multiple protocols, but if two protocols in the same `impl` block define the same method name, the block must be rejected as ambiguous
- `using Type as Protocol` is not protocol syntax and must remain invalid for conformance

Dispatch rules for the first stage:

- dispatch is static
- concrete receiver calls may resolve to either an explicit `impl` method or a protocol default method
- explicit `impl` methods take precedence over protocol default methods
- generic receiver calls may dispatch through protocol constraints when the generic type is known to conform
- imported explicit `impl` blocks are visible to the importing file for both concrete receiver dispatch and generic constraint satisfaction
- empty imported `impl` blocks may adopt protocol default methods just like local empty `impl` blocks
- explicit `impl` uniqueness is global within the current visible import graph: if two visible explicit `impl` blocks overlap on the same `Type + Protocol`, the program must be rejected rather than selecting one by priority
- dynamic dispatch, witness tables, and trait objects are out of scope for the first stage

#### 11.1.5 Type-Level Computation for Constraints

If Rut supports generic constraints seriously, the compiler needs internal type predicates and type computation utilities.

At minimum, the type checker needs internal operations such as:

- type equality
- "is this type comparable / hashable / optional / numeric?"
- "what is the inner type of `Optional<T>`?"
- "can `T` be compared to `U`?"
- "is this cast total, checked, or forbidden?"

These capabilities are primarily compiler infrastructure. They do not imply that the language must immediately expose a full user-programmable type-level function language.

The intended order of exposure is:

- internal type predicates and type computations first
- user-visible generic constraints second
- only later, if truly needed, richer user-facing type-level expressions

This keeps the implementation coherent while avoiding premature complexity in the surface language.

#### 11.1.5A Associated Types and Type-Level Conditionals

Rut should support the common library-design cases that C++ traits solve, but it
should not inherit C++ template matching, partial specialization, SFINAE, or
overload-ranking as the way to express type logic.

The preferred model is explicit and predicate-based:

```rut
protocol Iterable {
    type Elem
    func first(self) -> Elem
}

Array<T> impl Iterable {
    type Elem = T
    func first(self: Array<T>) -> T { ... }
}

func head<C>(c: C) -> C.Elem where Iterable(C) {
    c.first()
}
```

Current implementation status: the front-end records protocol associated type
requirements and validates matching `impl` bindings. Generic impl bindings may
refer to the impl target's type parameters, such as `type Elem = T` in
`Box<T> impl Iterable`. Protocol method requirements may use their own
associated types directly, such as `func first() -> Elem` or
`func push(x: Elem) -> i32`, and impl method signatures are checked against the
impl's associated type bindings. Function return types and parameter types may
project associated types with `C.Elem` when `C` has a matching protocol
constraint; at call sites, concrete impl bindings and direct generic impl
bindings such as `type Elem = T` are resolved through the receiver's instantiated
type arguments.
Bindings that wrap the target parameter in a generic struct or variant, such as
`type Elem = Wrap<T>` or `type Elem = Result<T>`, are also concretized through
the same receiver argument mapping.

For conditional type-level decisions, Rut should expose explicit static
branching rather than making failure-to-match part of overload resolution:

```rut
type Storage<T> match {
    T: Copy => Inline<T>
    T: MoveOnly => Box<T>
    _ => Ref<T>
}

func clone_or_move<T>(x: T) -> T {
    if const T: Clone {
        x.clone()
    } else {
        x
    }
}
```

Type-level `match` arms use the same `pattern => ...` spelling as value-level
`match` — there is no `case` keyword at either level.

Rules for this family of features:

- conditions are type predicates, such as `T: P`, `T == U`, or `T.Elem == U`
- selected branches are fully type checked after generic binding
- unselected branches may be syntax checked and deferred semantically
- ambiguous matches are compile errors unless a construct explicitly defines order
- these features must not participate in C++-style overload viability or ranking
- implementation remains monomorphized; no trait objects or erased dispatch are implied

Current implementation status: the front-end supports top-level generic type
aliases and ordered type-level `match` aliases, using the same caseless
`pattern => ...` arm spelling as value-level `match` (a legacy `case` prefix
is rejected with the no-`case` fix-it):

```rut
type Storage<T> match {
    T: Eq => Inline<T>
    _ => Ref<T>
}

type Choice<T, U> match {
    T == U => Same<T>
    _ => Diff<T, U>
}

type Selected<C, U> match {
    C.Elem == U => Hit<U>
    _ => Miss<C, U>
}
```

The implemented matcher currently supports generic type parameters,
protocol-predicate arms (`T: Eq => ...`, `T: Error => ...`, and
custom protocol predicates when conformance metadata is available), type
equality arms (`T == U => ...`), associated-type equality arms
(`C.Elem == U => ...`) once impl associated type bindings are available,
and a wildcard fallback. Alias expansion works in ordinary type positions such
as `let` annotations, function parameters, function return types, protocol method
requirements, impl associated type bindings, struct fields, and variant payloads.
Match selection works for concrete alias arguments and for
generic arguments using the constraints available on those generics;
unconstrained generics fall through to later arms such as `_`. Type equality and
associated-type equality arms also work when the compared values contain generic
parameters, including generic impl bindings such as
`Box<T> impl Iterable { type Elem = T }`. Expansion preserves generic type
parameters inside generic struct or variant targets. The front-end now
pre-registers local impl conformance and associated-type binding metadata before
function signature analysis, so associated-type equality arms are usable in
function signatures as well as later expression-local type positions. Type match
aliases are also
imported through the ordinary relative/selective import path for library-defined
traits-style helpers. Imported alias targets and custom protocol predicate arms
are remapped through namespace aliases and selected-name renames. This remains a
type-alias facility, not overload selection.

#### 11.1.6 Pipeline Placeholder Rules

Rut supports the shell-style pipeline operator `|` for staged dataflow. The placeholder rules are explicit and compile-time checked.

The intended placeholder model is:

- `_` is syntax sugar for `_1`
- `_N` refers to pipeline input slot `N`
- placeholders are positional, not named

The key rule is:

- a pipeline stage may only reference input slots that are statically provided by the value on the left-hand side

For the first-stage design this means:

- a non-tuple value provides only slot `_1`
- a tuple value with arity `K` provides slots `_1 ... _K`
- the maximum placeholder index referenced by the right-hand stage must be `<=` the left-hand input arity

Examples:

- `x | f(_)` is valid because `_` means `_1`
- `x | f(_1)` is valid
- `x | f(_2)` is invalid because a single value only provides one slot
- `(a, b) | f(_1, _2)` is valid
- `(a, b) | f(_3)` is invalid

The compiler should reject placeholder misuse during semantic analysis, before MIR/RIR lowering.

This placeholder system is intentionally future-friendly:

- single-input pipelines stay simple
- multi-input pipelines can later reuse the same numbered-slot model
- the syntax does not need to be redesigned when tuple-fed stages are introduced

In expression position `|` means pipeline only — bitwise operations are named
functions (§3.2.1), so no contextual disambiguation is needed. The right-hand
side of `|` must be a call expression containing at least one placeholder;
anything else is a compile error with a fix-it suggesting a placeholder stage
(`f(_, ...)`). This is a validation rule, not a disambiguation rule, and it
keeps a clear path for stream-style lowering and fusion optimizations.

#### 11.1.6A Recursive Tuple Type Shapes

Rut's current tuple handling may begin with a flat internal representation such as:

- `tuple_len`
- `tuple_types[]`
- `tuple_variant_indices[]`
- `tuple_struct_indices[]`

That flat form is acceptable as an implementation starting point, but it is not
the right long-term semantic model.

The target model is a recursive type-shape graph:

- `Bool`
- `I32`
- `Str`
- `Generic`
- `Variant`
- `Struct`
- `Tuple([TypeShape, ...])`

In particular, tuple element shapes must be allowed to contain:

- nested tuples
- concrete generic instances
- qualified imported types
- structs and variants with their own concrete payload/field shapes

Examples that should be representable directly in the type model:

- `(i32, i32)`
- `(Box, i32)`
- `((Box, i32), i32)`
- `Result<Box<i32>>`
- `Result<(Box<i32>, i32)>`

This matters because a flat tuple metadata scheme creates avoidable special cases:

- nested tuple elements become artificially forbidden or awkward
- tuple equality / ordering lowering needs ad hoc parallel arrays
- imported qualified generic type arguments become harder to preserve
- tuple fields, tuple payloads, tuple params, and tuple returns drift apart semantically

So the intended invariant is:

- **HIR semantic type identity must be expressible using recursive type shapes**
- backend-facing flattened tuple metadata may still exist temporarily as lowering cache or compatibility data
- but flattened metadata must not be treated as the semantic source of truth forever

The recommended migration order is:

1. Introduce a recursive `TypeShape` pool in HIR.
2. Record function parameter and return shapes there first.
3. Extend the same shape model to struct fields, variant payloads, locals, and expressions.
4. Keep flat tuple arrays only as compatibility fields until MIR/RIR lowering fully consumes recursive shapes.
5. Remove duplicated flat semantic metadata once lowering no longer depends on it.

During the migration period, both representations may coexist, but the rule should be:

- new type-system features must attach to the recursive shape model first
- flat tuple arrays exist only to preserve existing lowering paths until they are retired

Current implementation status for this migration is intentionally split into two
separate signals:

- `is_concrete`
  - means the recursive shape is fully concrete as a type
  - examples: `i32`, `Box<i32>`, `Result<Box<i32>>`
  - this does **not** imply lowering can already materialize every required runtime carrier

- `carrier_ready`
  - means lowering may safely consume that shape without violating the current
    build order for struct/variant runtime carriers
  - this is stricter than `is_concrete`
  - it is currently computed in MIR, not inferred ad hoc in lowering

That distinction exists because a shape may be fully concrete while still depending
on a struct definition or variant carrier that has not yet been materialized in the
current lowering pass.

The current intended lowering rule is:

- prefer recursive shape metadata when `carrier_ready` is true
- otherwise fall back to the legacy flat metadata / existing build-order checks

At the moment, that `carrier_ready` gate is already used in conservative lowering
entry points such as:

- shape-sensitive comparison / field-access helpers
- struct field type selection during user-struct build
- variant payload carrier selection for tuple / struct / variant payload paths

More concretely, the current `lower_rir` implementation already prefers
shape-derived views at these call sites:

- top-level binary `Eq` / `Lt` / `Gt` dispatch after MIR values are materialized
- tuple-valued `materialize_value(...)` paths before tuple lowering lookup
- struct field `Eq` / `Ord` recursion
- variant payload `Eq` / `Ord` recursion
- struct-build field type selection
- variant payload carrier selection

And it still intentionally keeps legacy flat tuple metadata as the primary source
in a few narrower places:

- tuple comparison / ordering recursion at individual tuple-slot level
- tuple lowering cache keys and tuple-shape equality checks
- variant pre-scan logic that merges multiple tuple payload cases into one
  lowering record

Those remaining flat-metadata paths are not accidental. They still operate on
slot-level tuple metadata without an existing standalone `FlatMirShape` value, so
they have been left in place until that representation is promoted cleanly rather
than patched ad hoc.

Current analyzer-side shape refresh rules are also important here:

- generic struct instantiation and generic struct refresh recompute `field.shape_index`
  from the instantiated field type, rather than inheriting a template-era shape index
- generic variant instantiation and generic variant refresh recompute
  `payload_shape_index` from the instantiated payload type for the same reason
- generic function instantiation recomputes expression `shape_index` after named
  struct/variant instances are concretized, so inlined generic call results do not
  retain template-era shape indices
- concrete generic struct / variant instances now also record per-type-argument
  `instance_shape_indices[]`, instead of only base kind + flat tuple metadata
- helper paths that reconstruct generic bindings from existing concrete instances
  are expected to preserve those `instance_shape_indices[]`, not silently drop
  back to shape-less bindings
- declaration-side `TypeArgRef.shape_index` is no longer just transitional storage:
  deferred named-type instantiation and generic-binding reconstruction helpers are
  expected to reuse an existing `shape_index` first, and only recompute shape when
  a legacy path still leaves it absent
- analyzer-side generic binding reconstruction is now partially centralized through
  `fill_bound_binding_from_type_metadata(...)`; current high-traffic users include:
  explicit generic `StructInit`, explicit generic `VariantCase`, function
  parameter/return named-generic paths, and declaration-side struct-field / variant
  payload named-generic paths
- that helper coverage now also extends into lower-frequency reconstruction paths:
  explicit call-site `generic_bindings`, imported target instance bindings,
  concrete instance refresh, concrete generic type-ref instantiation,
  impl generic binding reconstruction, named-instance concretization, and the
  `Self` fallback binding used during method-body instantiation
- transitional tuple metadata remains semantically relevant during this migration:
  `tuple_types[]`, `tuple_variant_indices[]`, and `tuple_struct_indices[]` must
  stay in sync across generic binding, named type concretization, and instance reuse

This matters because `carrier_ready` is only meaningful if the shape attached to
an instantiated field / payload / expression is itself the instantiated shape.
If template-era shape indices leak through, MIR may stay artificially conservative
even when the concrete type graph is already safe to consume.

The same is true for the flat tuple compatibility layer:

- tuple elements with `Variant` kind must use `tuple_variant_indices[i]`
- tuple elements with `Struct` kind must use `tuple_struct_indices[i]`
- generic struct / variant instance equality and reuse must compare both arrays,
  not only the variant-side indices

Until recursive `TypeShape` fully replaces the old tuple metadata, these flat
arrays remain part of the implementation contract and cannot be treated as
optional compatibility trivia.

The current observed consequence is:

- simple concrete type-decl paths such as `(Box, i32)` can now become `carrier_ready`
- imported nested generic payload paths such as `Result<Box<Result<i32>>>` can also
  become `carrier_ready` once their instantiated payload shapes are recomputed
- the generic-instance readiness path now has an explicit shape-based chain:
  HIR `instance_shape_indices[]` -> MIR `instance_shape_indices[]` ->
  MIR fixed-point `carrier_ready` -> lowering-side generic-instance gates
- analyzer helper code is in a mixed state:
  high-frequency generic-binding paths now prefer existing `shape_index` values,
  and several formerly low-frequency paths now share the same reconstruction helper;
  remaining outliers are expected to be genuinely specialized sites rather than the
  old repeated "copy flat metadata then recompute shape" pattern
- readiness is still allowed to remain conservative where the recursive shape is not
  yet fully propagated or where lowering still depends on legacy compatibility data

But the migration is not complete yet:

- recursive shape metadata is the semantic source of truth
- legacy flat tuple metadata still remains a compatibility layer for older lowering paths
- lowering must continue to prefer explicit safety gates over guessing readiness from
  `Unknown`, missing indices, or similar indirect signals

#### 11.1.7 Error Model and Pipeline Short-Circuiting

Rut's surface language should not force ordinary users to spell `Result<T, E>`
everywhere, but the compiler still needs one clear semantic failure model.

The intended split is:

- **Surface language** may use ordinary values, `nil`, and explicit `error(...)`
- **HIR** may normalize error-capable expressions and functions to `Result<V, Error>`

This means `Result<V, Error>` remains the compiler's internal semantic model even
when the user-facing syntax is lighter and more DSL-like.

The built-in `Error` type is standard language infrastructure:

- it is not the same as `nil`
- it may carry structured information
- it is the common failure payload used by the compiler's normalized `Result<V, Error>` form

The semantic distinction still matters:

- `nil` is the absence of a usable value on the value channel
- `error(...)` is structured failure information
- HIR is allowed to preserve and analyze that failure information explicitly

But the ergonomic value-flow surface intentionally works in terms of the value
channel:

- `|` and `.or(default)` are value-oriented syntax
- they optimize for "keep going if a usable value exists"
- in these forms, failure behaves like "no usable value", so the expression flows as `nil`

This is a deliberate usability tradeoff for gateway-style code, where many failures
are tolerated locally and only need logging, counting, or fallback behavior.

Explicit failure handling remains available:

- `guard let` is the primary entry into explicit error handling
- future `match` may expose error details more directly where needed

So Rut keeps one semantic failure model for the compiler, while allowing the common
surface syntax to treat failure as absence when that is the more ergonomic thing to do.

#### 11.1.8 Standard Error Model

Ordinary users should not need to define a custom error type just to return a
failure. Rut therefore needs a standard concrete `Error` struct in the language.

The standard `Error` should contain at least:

- `code`
- `msg`
- `file`
- `func`
- `line`

`code` and `msg` are the semantic identity of the error. `file`, `func`, and
`line` are source-origin diagnostics and should normally be injected automatically
by the compiler at the error-construction site.

The preferred ordinary-user construction path is a lightweight built-in
constructor:

- `error(.badRegex)`
- `error(.badRegex, "invalid regex")`

That constructor builds the standard `Error` value and fills source-location fields
automatically.

Rut should also have an `Error` protocol so advanced users can define custom error
types. Those custom types are not the default path; they are for library authors
and specialized modules that need more payload or domain-specific structure.

The standard `Error` struct should satisfy the `Error` protocol, and custom error
types may satisfy it as well, typically by composition rather than inheritance.

Finally, error-side type aggregation is allowed:

- if a function may produce multiple distinct error kinds, the compiler may
  aggregate the error side into a generated variant
- this auto-aggregation applies to **errors**, not to ordinary success return values
- ordinary success return values still require an explicit `variant` declaration if
  multiple normal shapes are intended

This gives Rut a simple default error path for most users while still allowing
precise typed error handling where it is actually useful.

#### 11.1.9 Variants and Match

Rut needs a first-class way to represent "one of several named cases", but it does
not need the full complexity of a Rust-sized enum system on day one.

The language should therefore have a `variant` keyword as part of the core syntax.

The intended use is:

- model mutually exclusive named cases
- optionally attach payload values to each case
- use `match` as the general branching construct over those cases

Important constraints:

- ordinary success return values do **not** automatically become a variant
- if a function needs multiple normal return shapes, the user must declare an explicit `variant`
- error returns may still be aggregated by the compiler as part of the error model

`match` is not variant-only magic. It is the language's general multi-way branching
construct:

- `if` is the lightweight boolean special case
- value dispatch that might look like a traditional `switch` is handled by `match`
- variant dispatch is also handled by `match`

So Rut does not need a separate `switch` keyword.

The first-stage `variant` / `match` surface should stay deliberately small.

**Variant case spelling**

- short form: `.timeout`
- fully qualified form: `NetError.timeout`
- bare names like `timeout` are not accepted as variant cases

This keeps variant-case references explicit without forcing full qualification in
every local context.

**First-stage `match` forms**

Rut should support (there is no `case` keyword — arms use the uniform
`pattern => ...` form from §3.2.2):

- `match expr { ... }`
- `<literal> => ...`
- `.variant => ...`
- `.variant(x) => ...`
- `Type.variant => ...`
- `_ => ...` as fallback

Payload binding is intentionally shallow in the first stage:

- single-layer payload binding is supported
- deep nested destructuring is not
- OR-patterns, range patterns, and pattern guards (`pattern if cond =>`) are not part of the first stage

`match` is initially a statement form. It does not need to be an expression in the
first implementation.

**Exhaustiveness**

For `variant`-based matches, the compiler should require either:

- all cases are covered, or
- a `_ =>` fallback is present

That exhaustiveness check is one of the main reasons to have `match` at all, and it
should be part of the first-stage design.

#### 11.1.10 Compile-Time Branching

Rut should support compile-time branching in a small, explicit form.

The preferred surface direction is:

- `if const` for compile-time boolean branching
- `match const` for compile-time multi-way branching

In both forms, the condition / matched value must be known at compile time. If it
is not, compilation fails.

These are true compile-time branches, not ordinary runtime branches that are merely
optimized later.

That means:

- they are valid for type-based specialization
- they are valid for compile-time configuration values
- they are valid for results produced by compile-time-evaluable pure functions
- they are not valid for request data or other runtime-only values

To preserve their usefulness for specialization, only the selected branch is
required to pass full semantic and type checking for the current instantiation. An
unselected branch does not need to type-check under that same compile-time choice.

This provides enough power for specialization and compile-time configuration
without turning the language into a large meta-programming system.

#### 11.1.11 Response Shorthand

HTTP responses are common enough in Rut that they should have a high-level surface
form instead of always being assembled from raw status/header/body pieces.

Rut should support response shorthand such as:

- `return .ok`
- `return .unauthorized`
- `return .notFound`
- `return .ok(json: user)`
- `return .tooManyRequests(retryAfter: 1m)`

These forms are not just printer sugar. The compiler should preserve them as
high-level response intent in HIR, then lower them later to concrete status codes,
headers, and body construction.

That keeps routine gateway code compact while still giving the compiler explicit
HTTP semantics instead of losing intent too early.

### 11.2 Rutlang IR (RIR)

A lightweight, flat, typed IR between MIR and LLVM IR. Each route handler compiles to one RIR function — a linear sequence of blocks with explicit control flow.

#### 11.2.1 Why RIR

```
1. Optimization target
   AST is tree-shaped, hard to optimize
   LLVM IR is too low-level for domain-specific optimizations
   RIR is flat + typed — easy to analyze and transform

2. Backend independence
   RIR → LLVM IR  (current)
   RIR → Cranelift (future option)
   RIR → custom bytecode VM (future option)
   Switch backend without touching parser/type checker/optimizer

3. Debuggability
   --dry-run / --emit-rir dumps human-readable IR
   Users and developers can see exactly what the compiler produced
   Each instruction maps back to source location

4. Instrumentation insertion point
   Compiler inserts metrics/tracing/debug code at RIR level
   Optimization passes can then simplify (e.g., remove debug code in release mode)
```

#### 11.2.2 RIR Design

```
RIR concepts:
  Function   — one per route handler (after full inlining)
  Block      — a basic block: sequence of instructions, ends with a terminator
  Instruction — typed operation
  Terminator — branch, return, yield (I/O suspend point)
```

```
RIR types (mirrors language types):
  str, i32, i64, u32, u64, f64, bool
  ByteSize, Duration, Time, IP, CIDR, MediaType, StatusCode, Method
  Struct(name, fields)
  Optional(inner)
  Bytes
```

```
RIR instruction set (schematic):

  // --- Values ---
  %0 = const.str "Bearer "
  %1 = const.i32 401
  %2 = const.duration 5m
  %3 = const.bytesize 1mb

  // --- Request access ---
  %4 = req.header "Authorization"         // → Optional(str)
  %5 = req.param "id"                     // → str
  %6 = req.method                         // → Method
  %7 = req.path                           // → str
  %8 = req.remote_addr                    // → IP
  %9 = req.content_length                 // → ByteSize
  %10 = req.cookie "session_id"           // → Optional(str)

  // --- Request mutation ---
  req.set_header "X-User-ID", %val
  req.set_path %new_path

  // --- Operations ---
  %11 = str.has_prefix %4, %0             // → bool
  %12 = str.trim_prefix %4, %0            // → str
  %13 = str.interpolate [%6, "\n", %7]    // → str  (string interpolation)
  %14 = cmp.eq %6, Method.GET             // → bool
  %15 = cmp.gt %9, %3                     // → bool (ByteSize > ByteSize)
  %16 = time.now                          // → Time
  %17 = time.diff %16, %ts               // → Duration
  %18 = cmp.gt %17, %2                    // → bool (Duration > Duration)
  %19 = ip.in_cidr %8, 10.0.0.0/8        // → bool
  %20 = hash.hmac_sha256 %secret, %13    // → Bytes
  %21 = bytes.hex %20                     // → str
  %22 = json.op <JwtDecode>, %12, %secret  // Optional(str) carrying JSON
  // --- Struct operations ---
  %23 = struct.field %user, "role"         // → str
  %24 = struct.create User { id: %s1, role: %s2 }  // → User
  %25 = body.parse Order                  // → Order (parse request body)
  %26 = array.len %items                  // → i32
  %27 = array.get %items, %idx            // → OrderItem

  // --- Control flow (terminators) ---
  br %cond, block_then, block_else         // conditional branch
  jmp block_next                           // unconditional jump
  ret.status 401                           // return HTTP status
  ret.status 429, { Retry-After: %w }      // return with headers
  ret.forward %upstream, { timeout: 10s }    // proxy to upstream

  // --- I/O (suspend points → state machine boundaries) ---
  %28 = yield.http_get "http://auth/verify", { Authorization: %token }
  %29 = yield.http_post "http://svc/create", { Body: %data }
  %30 = yield.forward %upstream

  // --- Debug/instrumentation (inserted by compiler) ---
  trace.func_enter "auth"
  trace.func_exit "auth", %result
  trace.io_start "http://auth/verify"
  trace.io_end "http://auth/verify", %status, %duration
  metric.histogram_record %route_hist, %duration
  metric.counter_incr %route_counter
  accesslog.write %entry
```

#### 11.2.3 Example: auth function after inlining into a route

Each route supports at most four stacked `@rateLimit` rules. Exceeding this
capacity is a compile-time error at the first excess decorator; the compiler
must not discard a configured rule. Other routes have independent capacity.

An active `scope: global` rate-limit rule requires the process-shared limiter.
Missing shared state is a fail-closed configuration failure: HTTP/1 and HTTP/2
return 429 without spending other rules' budget. It must not weaken enforcement
by falling back to shard scope; disabled rules need no shared instance.

Names in rate-limit `by: header/query/cookie/param("name")` components are
limited to 32 bytes. A longer name is a compile-time error at the name literal,
not a truncated lookup. The native key-spec builder also rejects it without
appending a component.

Invalid `by:` source kinds, a fifth key component, invalid `scope` values, and
unknown named arguments are compile-time errors at the offending token. Their
diagnostics list the accepted source forms, the four-component limit, the two
scope values, or the accepted named arguments respectively.

Key extraction follows the corresponding request accessors: header names are
case-insensitive and optional whitespace around values is ignored; query,
cookie, and route-parameter names are exact byte matches. Query and cookie
lookups use the first matching field in request order (including all Cookie
fields), and cookie parsing uses the same optional-whitespace handling as
`req.cookie`.
Missing and explicitly empty values intentionally share the documented
unattributed bucket.
Query extraction uses the validated raw request target when available; a
separately supplied path is used only when its producer explicitly marks it
trusted (for example, a validated HTTP/2 `:path`). Recovered paths from
malformed HTTP/1 metadata and synthetic harness routing fields are not trusted
fallbacks.

The built-in shard limiter has 8192 direct-mapped slots. A colliding new key
is rejected until the previous bucket fully recovers (`tat <= now`); it cannot
reset active state to obtain fresh burst credit. This is conservative capacity
failure, not an exact per-key table. The global limiter shares atomic slots
within one process; colliding keys share budget and may throttle one another.
Neither mechanism supplies cross-node or strict lossless state. Rut `Cache`
examples remain a separate, deliberately lossy state mechanism.
Rate-limit emission intervals use the exact ceiling of `window / limit` in
microseconds, so a non-divisible window is never shortened. Configuration is
rejected when `(burst - 1) * emit_interval` cannot fit in the runtime's u64
GCRA state; oversized rate-limit duration literals are rejected rather than
saturated to a shorter window. Sub-second rate-limit durations retain the
existing round-up-to-one-second behavior. Runtime conformance and state advancement are
overflow-safe near the maximum monotonic timestamp and fail closed if the next
timestamp cannot be represented.
The shard limiter table belongs to its event-loop instance: HTTP/1 and HTTP/2
dispatch on that loop share the table, while separate loop instances remain
isolated even when they run on the same thread.

Limiter buckets use an immutable semantic namespace rather than a route-array
index. It serializes the route method and stored path, the complete rule policy
and scope, ordered key components, and the rank among equivalent duplicate
rules. Reloads therefore preserve history for unchanged routes/rules across
route or stacked-rule reordering, while changed or new policy gets a distinct
namespace. The bounded shard/global tables may still collide or reject under
capacity pressure, so this does not promise a fresh physical slot. Removing
and re-adding the same semantic rule may retain its history while the old slot
remains live. Native hand-built configs must finalize IDs before publication;
missing IDs fail closed before spending budget. Shared global limiter state is
retained during shard config adoption and is not reset per shard.

Stacked built-in rules meter each request attempt independently. Enforcement
checks every active rule even if an earlier rule rejects: each conforming rule
consumes one token, with no rollback when the final response is 429. A rule
already over limit does not advance its own GCRA timestamp or accumulate debt.
The request passes only when every rule passes. Disabled rules consume nothing;
a missing required global limiter fails preflight without spending any budget.
This does not change the policy chosen by Rut code over Cache.

Known rate-limit waits are surfaced as an integer-second `Retry-After` advisory
on both HTTP/1 and HTTP/2 429 responses (RFC 9110; RFC 6585 §4), rounded up from
the maximum post-charge GCRA wait across all active stacked rules, including
accepted rules that consumed a token. Unknown waits (missing IDs/global state or
timestamp overflow) omit the field. The value is an advisory snapshot under
concurrent traffic. The existing shard metrics aggregation and Prometheus
export include bounded rate-limit attempts, rejections, and fixed reason labels;
they never expose route or key cardinality. Rule-level exports additionally
count active rules evaluated and rejected by fixed `scope` and reason labels;
the rule-level reason set is `budget`, `shard_collision`, and `state_overflow`;
preflight failures contribute no rule-level counts.

Source (`@rateLimit` is top-level route metadata, not a user helper):
```swift
@rateLimit(limit: 100, window: 1m)
route GET "/users/:id" {
    let user = auth(req, role: "user")
    req.set("X-User-ID", req.params.id)
    return forward(userService, load_balance: .roundRobin)
}
```

Illustrative RIR after inlining and state machine construction.
The [RIR printer](src/compiler/rir_printer.cc) prints a numeric operation ID
for `json.op`. Here `<JwtDecode>` names the [operation](include/rut/runtime/json.h)
and the example abbreviates JSON field extraction.

```
func handle_get_users_id(req: Request)
  rate_limit = { limit: 100, window: 1m, by: ip, scope: shard }
{
  entry:
    // -- inlined: auth --
    %token = req.header "Authorization"
    br %token.is_nil, block_reject_401, block_check_prefix

  block_check_prefix:
    %has_pfx = str.has_prefix %token, "Bearer "
    br %has_pfx, block_decode_jwt, block_reject_401

  block_decode_jwt:
    %raw = str.trim_prefix %token, "Bearer "
    %secret = const.str env("JWT_SECRET")
    %claims = json.op <JwtDecode>, %raw, %secret
    br %claims.is_nil, block_reject_401, block_check_exp

  block_check_exp:
    %now = time.now
    %expired = cmp.lt %claims.exp, %now
    br %expired, block_reject_401_expired, block_check_role

  block_check_role:
    %role = struct.field %claims, "role"
    %role_ok = cmp.eq %role, "user"
    br %role_ok, block_auth_ok, block_reject_403

  block_auth_ok:
    req.set_header "X-User-ID", %claims.sub
    req.set_header "X-User-Role", %claims.role

    // -- remaining handler --
    %id = req.param "id"
    req.set_header "X-User-ID", %id
    ret.forward upstream("users"), { timeout: 10s }

  block_reject_401:
    ret.status 401

  block_reject_401_expired:
    ret.status 401, "token expired"

  block_reject_403:
    ret.status 403

}
```

```
State machine (derived from yield points):

  This example has no yield (jwtDecode is synchronous; rate limiting is
  enforced from Function metadata before handler dispatch).
  If auth called an external HTTP service instead:

    %res = yield.http_get "http://auth/verify", { Authorization: %token }

  Then the function splits into two states:
    state 0: everything before yield → submit HTTP request → suspend
    state 1: everything after yield → process response → continue or proxy

  The yield instruction is where the RIR optimizer inserts the state boundary.
```

#### 11.2.4 RIR Optimization Passes

```
Pass 1: Dead Code Elimination
  Remove blocks that are never reached
  Remove unused variable assignments

Pass 2: Constant Folding
  env("KEY") → resolved at compile time if env is known
  const comparisons: cmp.eq "admin", "user" → false → simplify branch

Pass 3: State Machine Construction
  Find all yield instructions
  Split function into states at yield boundaries
  Generate state enum and dispatch switch

Pass 4: Instrumentation Insertion
  Insert trace.* instructions at func/IO boundaries
  Insert metric.* instructions at entry/exit
  Insert accesslog.write at function exit
  (All guarded by debug_flags check — branch predicted not-taken)

Pass 5: Guard Coalescing
  Multiple sequential guards on the same rejection code:
    br %a, reject_401, next1
    br %b, reject_401, next2
  → merge into single block with combined condition
```

#### 11.2.5 RIR Dump (--emit-rir)

```
$ rut --emit-rir gateway.rut

=== handle_get_users_id ===
  params: [:id]
  io_points: 0 (all sync)
  states: 1
  blocks: 7
  instructions: 18

  entry:
    %0 = req.header "Authorization"             // line 42
    br %0.is_nil, block_reject_401, block_1     // line 42 (guard)
  block_1:
    %1 = str.has_prefix %0, "Bearer "           // line 43
    br %1, block_2, block_reject_401            // line 43 (guard)
  ...

=== handle_post_orders ===
  params: []
  io_points: 0
  states: 1
  blocks: 10
  instructions: 26
  ...
```

### 11.2 LLVM Dependency Management

LLVM is the heaviest dependency. The implemented production startup path
separates compilation from serving: `rut` executes its sibling `rut-compile`,
which uses the existing frontend/RIR verification and LLVM backend to emit a
PIC native image containing handlers, configuration bytes, symbolic pointer
relocations and serialized Vectorscan databases. It sends the image through a
pipe with a protocol version and source/build fingerprint. The LLVM-free server
rejects mismatched compiler builds, receives the image into a sealed anonymous
memfd on Linux and loads it through `/proc/self/fd`. No shared object is retained
or deployed as a versioned artifact. The compiler removes its private linker
files and exits before shards start. The server resolves runtime helpers,
restores owned byte views, rebuilds route indices and recreates large-body
memfds. Its program owner retains code/configuration until all shards join;
Cache publication remains a separate activation step.

This is a private same-build, host-CPU artifact ABI. Startup currently requires
the configured C compiler driver/linker on the compiler host. Offline simulation
and the deterministic harness retain the in-process ORC loader. Mesh artifact
distribution and live reload remain design work.

LLVM linking strategies below apply to the compiler process:

| Strategy | Binary Size | Notes |
|----------|-------------|-------|
| Dynamic link `libLLVM.so` | Runtime < 1MB | System install required |
| Static link (X86 target + ORC only) | ~15MB | Custom LLVM build |
| Replace with Cranelift (via C API) | ~3MB | Lighter, faster compile, Rust FFI |
| Custom bytecode VM | 0 external deps | Lower performance ceiling |

The compiler currently uses LLVM ORC JIT for verified handler registration and
LLVM native object emission for the serving artifact. The server does not link
`libLLVM`; changing compiler backends is a separate future option.

### 11.3 C++ Integration API

```cpp
class RutEngine {
public:
    // Compile .rut source, returns compile result (errors or config)
    CompileResult compile(std::string_view source);

    // Atomically load new config to all shards (RCU swap)
    void reload(CompiledConfig* config);

    // Current config version
    uint64_t current_version() const;
};

// No register_native / FFI — Rutlang communicates with external systems
// via HTTP (get/post), TCP (tcp()), or UDP (udp()). See §3.4.21 No FFI.
```

### 11.4 LSP Server

A Language Server Protocol implementation for editor support and LLM integration:

- Autocompletion (directives, header names, upstream references)
- Diagnostics (type errors, route conflicts)
- Hover (type information)
- Go-to-definition (upstream, middleware references)

---

## 12. Dependencies

### 12.1 Full Dependency List

| Dependency | Type | Size | Purpose |
|------------|------|------|---------|
| Linux kernel syscalls | OS | 0 | io_uring (6.0+) or epoll (3.9+), mmap, clone3, timerfd, signalfd, inotify |
| musl libc | Static link | ~600KB | C standard library (needed by LLVM) |
| Custom HTTP parser | Built-in | ~500-800 lines C++ | HTTP/1.1 request parsing (SIMD-accelerated, zero-copy, strict mode) |
| LLVM ORC JIT | Dynamic link | ~50MB .so | JIT compilation |
| Vectorscan | Static link | ~2MB | Regex engine (multi-pattern, SIMD-accelerated, O(n) guaranteed) |
| libdeflate | Static link | ~100KB | gzip response compression (3-5x faster than zlib) |
| google/brotli | Static link | ~300KB | Brotli response compression |
| zstd | Static link | already in tree | zstd response compression + access log compression |
| Custom DNS client | Built-in | ~200 lines C++ | Async DNS resolution (UDP over io_uring, A/AAAA queries) |
| OpenSSL | Static, pinned build | build-dependent | TLS for inbound + outbound |

Total external dependencies: **7-9**

### 12.2 What We Don't Depend On

```
❌ C++ standard library (std::)
❌ libevent / libev / libuv
❌ liburing (own wrapper)
❌ protobuf / grpc
❌ OpenSSL (Phase 1)
❌ tcmalloc / jemalloc (own allocators)
❌ heavy package manager / dependency solver
```

---

## 13. External Service Integration

### 13.1 Overview

The DSL's HTTP calls and proxy operations depend on a set of runtime capabilities to work reliably in production. These are transparent to the user — the language syntax stays simple while the runtime handles complexity.

```swift
// User writes:
let res = get http://auth-service/verify {
    Authorization: token
    Timeout: 3s
}

// Runtime handles:
//  1. DNS: resolve "auth-service" → IP(s)
//  2. Connection pool: reuse existing connection or create new one
//  3. TLS: if https://, perform TLS handshake (or reuse session)
//  4. Timeout: enforce connect + read + total timeouts
//  5. Retry/breaker: if using a service declaration
```

### 13.2 DNS Resolution

Async DNS resolution, never blocking the event loop.

```swift
// Optional global DNS configuration
dns {
    servers: ["8.8.8.8", "8.8.4.4"]    // default: system resolv.conf
    cache: 30s                          // minimum cache TTL
    timeout: 2s                         // DNS query timeout
}
```

```
Implementation:
  - Custom async DNS client (~200 lines C++, UDP over io_uring)
  - Per-shard DNS cache (share-nothing)
  - Cache key: hostname → [IP], expires at max(DNS TTL, configured minimum)
  - On cache miss: async resolve, queue pending requests for same hostname
  - On failure: use last known good result (with warning log)
  - Supports /etc/hosts and /etc/resolv.conf
  - Phase 1: A/AAAA records (sufficient for Kubernetes)
  - Phase 2: SRV records (for service discovery)
```

### 13.3 Connection Pooling

Per-shard, per-host:port connection pools for both proxy and HTTP calls.

```swift
// Global connection pool configuration (optional, sensible defaults)
connections {
    maxIdlePerHost: 16       // keep-alive idle connections per host
    maxConnsPerHost: 128     // max total connections per host (active + idle)
    idleTimeout: 90s         // close idle connections after this
}

// Upstream-specific override
let users = upstream {
    "10.0.0.1:8080"
    maxConns: 256
    idleTimeout: 60s
}
```

```
Implementation:
  struct ConnPool {                         // per-shard
      host_port → {
          idle: ListNode[Connection]        // intrusive list of idle conns
          active_count: u32
          max_idle: u16
          max_total: u16
      }
  }

  HTTP call / proxy flow:
    1. Lookup pool[host:port]
    2. Idle connection available → reuse (remove from idle list)
    3. No idle + under max → create new connection
    4. At max → queue request, wait for a connection to become available
    5. Response complete + keep-alive → return to idle list
    6. Response complete + close → destroy connection
    7. Timer wheel checks idle connections → close if expired
```

If a request sent on a reused upstream socket receives EOF or a reset before
any response byte, the runtime never replays a non-idempotent request because
the origin may already have acted on it. The configured failure status and body
remain available, but the downstream response closes the client connection.
This prevents pipelined successor bytes from being treated as a safe next
request after an ambiguous POST or other non-idempotent outcome.

### 13.4 TLS for Outbound Connections

```swift
// Automatic: http:// = plaintext, https:// = TLS
let res = get https://api.stripe.com/charges {
    Authorization: "Bearer \(env("STRIPE_KEY"))"
}
// TLS handshake automatic, server cert verified against system CA store

// mTLS (client certificate):
let res = get https://internal-service/data {
    ClientCert: tls(cert: env("CLIENT_CERT"), key: env("CLIENT_KEY"))
}

// Skip verification (dev only — compiler emits warning):
let res = get https://dev-service/test {
    TLSVerify: false     // ⚠️ warning: insecure TLS
}
```

```
Implementation:
  - OpenSSL via BIO_s_mem (non-blocking, io_uring compatible)
  - Per-shard TLS session cache (per host:port)
    → Reuse TLS session on reconnect: saves ~5ms per connection
  - Connection pool preserves TLS state
    → Idle keep-alive connections retain TLS session
  - Phase 1: No TLS outbound (use http:// to internal services)
  - Phase 2: TLS outbound with session caching
  - Phase 3: mTLS outbound
```

### 13.5 Timeout Control

```swift
// Simple: one timeout covers everything
let res = get http://auth-service/verify {
    Timeout: 3s
}

// Fine-grained:
let res = get http://slow-service/compute {
    ConnectTimeout: 1s       // TCP handshake
    ReadTimeout: 30s         // waiting for response data
    Timeout: 60s             // total wall-clock limit
}

// Upstream-level defaults:
let users = upstream {
    "10.0.0.1:8080"
    connectTimeout: 1s
    readTimeout: 10s
    sendTimeout: 5s
}

// Request-level timeout via any(wait()):
let h = submit forward(userService, load_balance: .roundRobin, buffered: true)
// 5s deadline, cancel if exceeded
guard let resp = any(wait(h, 5s)) else { return 504 }
```

```
Implementation:
  - Total timeout: single timer wheel entry per request
  - Connect timeout: timer set when io_uring connect SQE submitted
  - Read timeout: timer reset on each data chunk received
  - Send timeout: timer reset on each data chunk sent
  - All timers go through the per-shard timer wheel (O(1) operations)
  - Timeout hit → cancel io_uring SQE → return 504 (proxy) or error (HTTP call)
```

### 13.6 Service Declarations

For external services called frequently, `service` provides retry, circuit breaker, and connection pool configuration in one place — more than a raw HTTP call, less than an `upstream`.

```swift
// Declare a service with resilience policies
let authService = service("http://auth-service") {
    timeout: 3s
    retry: .on([502, 503], count: 2, backoff: 100ms)
    breaker: .consecutive(failures: 5, recover: 30s)
    maxConns: 64
}

// Use like a typed HTTP client — same syntax, but with retry + breaker:
func auth(_ req: Request, role: string) -> User {
    let token = req.authorization.or("")
    guard !token.isEmpty else { respond 401 }

    let res = authService.get("/verify") {
        Authorization: token
    }
    // If auth-service returns 502 → auto-retry up to 2 times
    // If 5 consecutive failures → circuit opens → instant 503 for 30s

    guard let res else { respond 503 }
    guard res.status == 200 else { respond 401 }
    return res.body(User)
}

// Raw HTTP calls (no retry, no breaker) still work:
let res = get http://one-off-service/check { }
```

```
Comparison:

  Raw HTTP call         service declaration       upstream
  ──────────────        ────────────────────      ────────
  No retry              Retry ✅                  Retry ✅
  No breaker            Breaker ✅                Breaker ✅
  No health check       No health check           Health check ✅
  Single target         Single base URL           Multiple targets
  For: one-off calls    For: frequently called    For: proxy destinations
                        external services
```

### 13.7 Service Discovery

```swift
// Phase 1: Static addresses + DNS A records (Kubernetes-ready)
let users = upstream { "user-service.default.svc:8080" }
// DNS resolves to Pod IPs, refreshed per DNS TTL

// Phase 2: DNS SRV records
let users = upstream {
    discover: .dnsSrv("_http._tcp.user-service")
}
// SRV records provide port + weight + priority

// Phase 3: External discovery via HTTP call to Consul/etcd API
// Periodic refresh using timer:
timer refreshUsers, every: 10s, shard: 0 {
    let res = get http://consul:8500/v1/health/service/user-service
    guard let res else { return }
    // update upstream targets from Consul response
}
```

### 13.8 Implementation Phases

```
                        Phase 1         Phase 2         Phase 3
────────────────────────────────────────────────────────────────
DNS resolution          ✅ A/AAAA       SRV records     -
DNS caching             ✅ per-shard    -               -
Connection pooling      ✅ per-shard    -               -
Connection pool config  ✅ defaults     user-tunable    -
Timeout (total)         ✅              -               -
Timeout (fine-grained)  -              ✅               -
HTTP outbound           ✅ http://      -               -
HTTPS outbound          -              ✅ OpenSSL       mTLS
TLS session caching     -              ✅               -
Retry (upstream)        ✅              -               -
Retry (service)         -              ✅               -
Breaker (upstream)      ✅              -               -
Breaker (service)       -              ✅               -
Service discovery       DNS A           DNS SRV         extern (Consul, etc.)
fire (async calls)      ✅              -               -
```

---

## 14. Observability and Debugging

### 13.1 Design Principles

- Zero external dependencies (no OpenTelemetry SDK, no Prometheus client library)
- Zero overhead on normal requests (~10ns: one branch + histogram update)
- Debug mode is per-request, triggered by header, no global perf impact
- All metrics per-shard, lock-free, aggregated on read
- Compiler auto-instruments I/O points — user doesn't write tracing code

### 13.2 Language-Level Logging

```swift
// Structured logging — built into the language
func auth(_ req: Request, role: string) -> User {
    let token = req.authorization.or("")
    guard !token.isEmpty else {
        log.warn("missing auth token", path: req.path, addr: req.remoteAddr)
        respond 401
    }

    let res = get http://auth/verify {
        Authorization: token
    }
    guard let res else { respond 502 }

    guard res.status == 200 else {
        log.error("auth service rejected",
            status: res.status, path: req.path, upstream: "auth-service")
        respond 401
    }

    guard let user = res.body(User) else { respond 502 }
    log.debug("auth ok", userId: user.id, role: user.role)
    return user
}

// Log levels: debug, info, warn, error
// Level switchable at runtime without reload
// debug level can be filtered by path pattern
```

### 13.3 Request-Level Tracing

```swift
// Automatic: compiler inserts trace points at every func call and I/O point
// No user code needed for basic tracing

// Manual spans for fine-grained tracing:
func processOrder(_ req: Request) {
    trace.span("validate_order") {
        guard let order = req.body(Order) else { respond 400 }
        guard !order.items.isEmpty else { respond 400 }
    }

    trace.span("check_inventory") {
        let res = post http://inventory/check {
            Body: order.items
        }
        guard let res else { respond 503 }
        guard res.status == 200 else { respond 503 }
    }

    forward(orders, load_balance: .roundRobin)
}
```

### 13.4 Per-Request Debug Mode

```
Triggered by X-Debug header — only affects that single request:

  X-Debug: true     → verbose log output for this request
  X-Debug: trace    → full trace with timing in response header
  X-Debug: timing   → per-step timing breakdown

Curl example:
  curl -H "X-Debug: trace" http://gateway/users/123

Response includes X-Debug-Trace header:
  X-Debug-Trace: [
    {"fn": "requestId",  "duration_us": 2,    "result": "pass"},
    {"fn": "cors",       "duration_us": 1,    "result": "pass"},
    {"fn": "auth",       "duration_us": 1234, "result": "pass",
     "io": [{"url": "http://auth/verify", "status": 200, "duration_us": 1200}]},
    {"fn": "rateLimit",  "duration_us": 1,    "result": "pass", "count": 42},
    {"fn": "proxy",      "duration_us": 5678, "upstream": "users",
     "target": "10.0.0.1:8080", "status": 200}
  ]

Implementation:
  Compiler inserts at every func/I/O point:
    if (c->debug_flags) emit_trace_event(c, ...);
  Normal requests: one branch, predicted not-taken, ~0 cost
  Debug requests: ~1-5μs overhead to record full trace
```

### 13.5 Runtime Metrics

Per-shard, lock-free counters and histograms. Aggregated when read.

```
Request metrics:
  requests_total                 // by method + path pattern + status code
  requests_active                // currently processing
  request_duration_us            // latency histogram (log-scale buckets)

Connection metrics:
  connections_total              // total accepted
  connections_active             // currently active
  connections_idle               // keep-alive waiting

Upstream metrics:
  upstream_requests_total        // by upstream name + target + status
  upstream_duration_us           // upstream response latency histogram
  upstream_connections_active    // active connections to upstream
  upstream_health                // per-target health status

Memory metrics:
  memory_arena_used              // scratch arena current usage
  memory_slices_used             // slice pool usage
  memory_slices_free             // slice pool available
  memory_connections_used        // connection slab usage

I/O backend metrics (io_uring):
  iouring_sq_pending             // SQ entries pending submission
  iouring_cq_pending             // CQ entries pending consumption
  iouring_buf_available          // provided buffer ring available count
```

Latency histogram uses log-scale buckets:
```
  [<100μs, <500μs, <1ms, <5ms, <10ms, <50ms, <100ms,
   <500ms, <1s, <5s, ≥5s]

  Per-shard array, each bucket is a u64 counter
  Recording: one subtract + clz to find bucket, one atomic increment
  ~3ns per request
```

### 13.6 Access Log

Access logging is a process-start sink, separate from application logging.
A main-source `accessLog` declaration selects the reliable per-record SourceLive
publisher:

```rut
accessLog { path: "/var/log/rut/host.log", format: downstreamHost, publication: live }
```

The existing `downstreamRequestBytes` profile retains its exact decimal line
and bytes. The bounded `downstreamHost` profile emits one versioned ASCII line
per completed strict HTTP/1 request:

```text
host1 request_bytes=<u32> status=<u16> host_state=<state> host_length=<u32> host_hex=<lowercase-hex-or-dash> upstream_history=unavailable\n
```

Host is an owned observation of the downstream request's semantic value after
optional whitespace trimming. The explicit states are `unavailable`,
`complete`, `empty`, `absent`, `duplicate`, `over_limit`, and `invalid`; only a
complete value carries bytes. Hex encoding keeps arbitrary bytes on one line.
This profile does not validate authority, alter routing, or claim upstream
attempt history. H2 stream publication and upstream endpoint/status history
remain outside this bounded capability. Source declarations are accepted only
in the main file and use `publication: live`.

The reliable SourceLive path uses one SPSC ring per shard and a process-owned
writer thread. Publication remains bounded and allocates no memory on request
completion. The legacy CLI flusher and its existing text format remain a
separate compatibility mode.

With legacy `--access-log PATH`, `--access-log-path-only` opts into recording the
encoded path through the first literal `?`, excluding the delimiter and query.
The producer validates the original target and its provenance before deriving
that path. It copies only the path into the owned strict H1 or admitted H2 gRPC
snapshot. The existing 128-byte complete-target bound and over-limit marker
apply to the resulting path. Default and SourceLive profiles retain their
existing behavior. Ordinary H2 target availability also stays unchanged.
Neither forwarding nor request authentication uses this log snapshot.

### 13.7 Internal Endpoints

Built-in HTTP endpoints for runtime inspection. Can be on a separate port or protected by middleware.

```swift
// Option A: separate internal port (recommended)
listen :9090

// Option B: on main port with access control
route {
    /internal {
        ipAllow(req, cidrs: [10.0.0.0/8])

        get /metrics  { metrics() }     // Prometheus format
        get /health   { health() }      // JSON health status
        get /shards   { shards() }      // per-shard state
        get /upstreams { upstreams() }   // upstream status
        get /routes   { routes() }      // route table + hit counts
        post /log-level {               // dynamic log level
            setLogLevel(req.body(LogLevelConfig))
            return 200
        }
    }
}
```

Endpoint details:

```
GET /internal/metrics — Prometheus exposition format
  # TYPE requests_total counter
  requests_total{method="GET",path="/users/:id",status="200"} 12345
  # TYPE request_duration_us histogram
  request_duration_us_bucket{le="100"} 1000
  request_duration_us_bucket{le="500"} 4500

GET /internal/health — JSON
  {
    "status": "healthy",
    "uptime": "3d 4h 22m",
    "version": 3,                    // config version (reload count)
    "shards": 8,
    "connections": { "active": 1234, "idle": 98000 },
    "upstreams": {
      "users": { "healthy": 2, "unhealthy": 0 },
      "orders": { "healthy": 1, "unhealthy": 0 }
    }
  }

GET /internal/shards — per-shard breakdown
  {
    "shards": [
      {
        "id": 0, "core": 0,
        "connections": { "active": 150, "idle": 12300 },
        "memory": {
          "arena": "12KB / 64KB",
          "slices": "45 / 1024",
          "connections": "12450 / 16384",
          "provided_buffers": "1980 / 2048"
        },
        "requests": { "total": 1234567, "active": 150 },
        "iouring": { "sq_pending": 3, "cq_pending": 0 }
      }
    ]
  }

GET /internal/upstreams — upstream target status
  {
    "users": {
      "targets": [
        {"addr": "10.0.0.1:8080", "healthy": true, "active_conns": 12,
         "weight": 3, "requests": 500000, "avg_latency_us": 1200},
        {"addr": "10.0.0.2:8080", "healthy": true, "active_conns": 4,
         "weight": 1, "requests": 170000, "avg_latency_us": 1350}
      ]
    }
  }

GET /internal/routes — route table with stats
  {
    "routes": [
      {"method": "GET", "pattern": "/health", "hits": 50000, "avg_us": 5},
      {"method": "GET", "pattern": "/users/:id", "hits": 800000, "avg_us": 1500},
      {"method": "POST", "pattern": "/orders", "hits": 200000, "avg_us": 3200}
    ],
    "config_version": 3
  }

POST /internal/log-level — dynamic log level change
  { "level": "debug" }                              // global
  { "level": "debug", "path": "/orders/*" }          // per-path filter
  No reload needed. Takes effect immediately on all shards.
```

### 13.8 Dry-Run Mode

Compile-time validation without starting the server:

```
$ rut --dry-run gateway.rut

✓ Parsed 3 files
✓ Type check passed
✓ Routes:
    GET  /health        → inline (no I/O)
    GET  /users/:id     → 2 I/O points (auth verify, proxy)
    POST /users         → 2 I/O points (auth verify, proxy)
    POST /orders        → 2 I/O points (auth verify, proxy)
✓ State machines:
    handle_get_users_id:  3 states
    handle_post_users:    3 states
    handle_post_orders:   3 states
✓ No route conflicts
✓ All upstreams referenced
✓ Estimated memory per shard: ~28MB
```

### 13.9 Compiler Auto-Instrumentation

The compiler automatically inserts instrumentation at key points. Users don't write tracing code for standard metrics.

```
What the compiler inserts for every route handler:

  Entry:
    record start timestamp
    increment requests_active
    check debug_flags (one branch, predicted not-taken)

  Each inlined func call (debug mode only):
    record func entry/exit timestamp
    record result (pass/reject)

  Each I/O point (always):
    record upstream URL, start/end timestamp, response status

  Exit:
    compute duration
    update latency histogram (one array increment, ~3ns)
    decrement requests_active
    increment requests_total[method][path][status]
    write access log entry to ring buffer

Overhead on normal (non-debug) requests:
    ~10ns total (timestamp + histogram + counter increments)
```

---

## 15. Implementation Phases

### Phase 1: Minimal Runtime (target: working proxy)

```
├── I/O backend: io_uring (~300 lines) + epoll (~250 lines) + abstraction (~100 lines)
├── Per-core shard threads (~200 lines)
├── Memory allocators: Arena + SlabPool + SlicePool (~500 lines)
├── Custom HTTP parser with SIMD (~500-800 lines)
├── Connection management + state machine (~1000 lines)
├── Static route table (hardcoded, no JIT yet) (~500 lines)
├── Proxy to upstream (~1000 lines)
├── Basic config loading (~500 lines)
└── Total: ~5050 lines C++

Deliverable: can accept HTTP requests, proxy to upstream, return responses.
```

### Phase 2: Language + JIT

```
├── Lexer + Parser for .rut (~2000 lines)
├── Type checker (~1500 lines)
├── LLVM IR codegen (~2000 lines)
├── JIT loading + hot reload (~1000 lines)
├── State machine transform (async → states) (~1000 lines)
├── Radix trie route compiler (~500 lines)
└── Total: ~8000 lines

Deliverable: .rut files compiled and loaded, hot reload works.
```

### Phase 3: Production Hardening

```
├── TLS termination (OpenSSL integration)
├── HTTP/2 support
├── Graceful shutdown + connection draining
├── Backpressure (watermark buffers)
├── Observability: access log (ring buffer + background flush)
├── Observability: per-shard metrics + Prometheus endpoint
├── Observability: per-request debug tracing (X-Debug header)
├── Observability: /internal/* inspection endpoints
├── Observability: compiler auto-instrumentation
├── Observability: dynamic log level control
├── TLS termination (OpenSSL integration)
├── HTTP/2 support
├── Graceful shutdown + connection draining
├── Backpressure (watermark buffers)
├── Resource limits (max connections, max request size)
├── NUMA awareness
└── LSP server for editor integration
```

---

## 16. Service Mesh Deployment (Sidecar Mode)

Rut can operate as a lightweight mesh sidecar, replacing Envoy in Istio-style
service meshes. The key insight: .rut source is compiled centrally, pre-compiled
native code is distributed to sidecars. Sidecars contain no compiler.

### 16.1 Architecture

```
┌──────────────────────────────────────────────────┐
│                 Rut Control Plane                 │
│                                                    │
│  Watch K8s resources → Generate .rut → Compile    │
│  LLVM JIT only here → Produce .so binaries        │
│  Watch Endpoints → Push target lists              │
│  Manage certs → Push cert updates                 │
└────────┬──────────────┬───────────────┬───────────┘
         │ push .so     │ push endpoints│ push certs
   ┌─────▼─────┐  ┌─────▼─────┐  ┌─────▼─────┐
   │Rut Sidecar│  │Rut Sidecar│  │Rut Sidecar│
   │ no compiler│  │ no compiler│  │ no compiler│
   │ pure runtime│ │ pure runtime│ │ pure runtime│
   │ dlopen .so │  │ dlopen .so │  │ dlopen .so │
   │ atomic swap│  │ atomic swap│  │ atomic swap│
   └───────────┘  └───────────┘  └───────────┘
```

### 16.2 Sidecar Binary Composition

| Component | Control Plane | Sidecar |
|-----------|:---:|:---:|
| Lexer / Parser | ✅ | ❌ |
| Type Checker | ✅ | ❌ |
| RIR | ✅ | ❌ |
| LLVM JIT | ✅ | ❌ |
| io_uring / epoll runtime | ✅ | ✅ |
| HTTP Parser (SIMD) | ✅ | ✅ |
| Memory allocators (Arena/Slab/Slice) | ✅ | ✅ |
| State types (Cache/LRU/Set...) | ✅ | ✅ |
| TLS (OpenSSL) | ✅ | ✅ |
| Compression (zstd/brotli/libdeflate) | ✅ | ✅ |
| Vectorscan (regex) | ✅ | ✅ |

Estimated sidecar binary: **~5MB** (vs Envoy ~50MB).

### 16.3 Dynamic Update Protocol

Three update channels, all HTTP (Rut only speaks HTTP). Sidecar listens on
an internal port (e.g., :15000) for control plane messages.

```
1. Code push — route/middleware/policy changes (infrequent)
   POST /rut-sidecar/code
   Body: compiled .so binary
   Sidecar: dlopen → extract handler function pointers → RCU swap

2. Endpoint push — pod IP changes (frequent, seconds)
   POST /rut-sidecar/endpoints
   Body: { upstream: "userService", targets: ["10.0.0.1:8080", ...] }
   Sidecar: atomic update upstream target array, zero compilation

3. Certificate push — cert rotation (periodic, hours)
   POST /rut-sidecar/certs
   Body: { domain: "api.example.com", cert: "...", key: "..." }
   Sidecar: TLS context hot swap
```

### 16.4 Performance Comparison with Envoy

**Per-request processing:**

```
Envoy:  route table lookup → traverse filter chain → dynamic dispatch per filter
        → virtual function calls → runtime config interpretation
        ↑ every request pays interpretation cost

Rut:    compiled handler function pointer → direct jump → all middleware inlined
        → zero dynamic dispatch → zero config interpretation
        ↑ every request runs pre-compiled native code
```

**System call efficiency:**

```
Envoy:  libevent (epoll), 2 syscalls per I/O operation
Rut:    io_uring, batched submission, 1 syscall for N operations
```

**Memory model:**

```
Envoy:  malloc/free per request (headers, buffers, filter state)
Rut:    Arena bump-allocate, one pointer reset per request, zero free
```

**Estimated single-core performance:**

| Metric | Envoy | Rut (estimated) | Source of difference |
|--------|-------|-----------------|---------------------|
| Small request QPS | ~50K/core | ~150-200K/core | Inlined handlers + zero malloc + io_uring batch |
| P99 latency | ~200μs | ~50μs | No filter chain traversal, no allocation jitter |
| Throughput (streaming) | ~5Gbps/core | ~10-15Gbps/core | kTLS + splice zero-copy |
| Idle connection memory | ~50KB/conn | ~0B/conn | io_uring provided buffer ring |

**Cluster-wide sidecar overhead (1000 pods):**

| Resource | Envoy sidecars | Rut sidecars |
|----------|---------------|-------------|
| Total binary storage | 50GB | 5GB |
| Total idle memory | 50-150GB | 5-10GB |
| Startup time per sidecar | seconds (xDS sync) | milliseconds (dlopen) |
| Config error detection | runtime (may crash) | compile-time (pre-deployment) |

**10× lighter, 3-5× faster** — the architectural advantage of compiled DSL
over runtime config interpretation.

### 16.5 Kernel-Level Packet Filter (`firewall` block)

Rutlang provides a `firewall` block for network-level packet filtering. The
compiler generates eBPF bytecode from this block, loaded into the kernel's
XDP (eXpress Data Path) hook — the earliest packet processing point, before
TCP stack. Users don't need to know eBPF exists.

```swift
// firewall — network-level rules, compiled to eBPF, runs in kernel
firewall {
    // IP blacklist — line-rate filtering
    guard !blacklist.contains(src.ip) else { drop }

    // CIDR filtering
    guard !badNetworks.contains(src.ip) else { drop }

    // Port whitelist — only allow declared listen ports
    guard dst.port == 443 || dst.port == 80 else { drop }

    // SYN flood protection needs an XDP-compatible GCRA primitive. The
    // removed Counter.incr form is not replaced with Cache here: Cache has
    // only get/set, and no supported atomic firewall rate-update surface yet.

    // TLS fingerprinting — block known malware/scanner clients
    if src.isTLS {
        guard allowedDomains.contains(src.tls.sni) else { drop }
        guard !badFingerprints.contains(src.tls.ja3) else { drop }
    }

    // TCP fingerprint — drop non-standard OS signatures (scanners)
    guard src.ttl > 0 else { drop }

    pass
}
```

**`src` / `dst` members (packet-level, not HTTP-level):**

| Field | Type | Description |
|-------|------|-------------|
| `src.ip` | IP | Source IP address |
| `src.port` | Port | Source port |
| `dst.ip` | IP | Destination IP address |
| `dst.port` | Port | Destination port |
| `src.isSYN` | bool | TCP SYN flag |
| `src.isTLS` | bool | Is TLS ClientHello |
| `src.tls.sni` | string? | TLS SNI domain name |
| `src.tls.ja3` | string? | JA3 TLS client fingerprint |
| `src.ttl` | i32 | IP TTL value |
| `src.tcpWindow` | i32 | TCP window size |
| `packet.len` | i32 | Total packet length |

**Compiler constraints — `firewall` block can only:**
- Access `src` / `dst` / `packet` fields
- Use `Set<IP>`, `Set<CIDR>`, `Set<string>` state types
- `guard ... else { drop }` or `pass`
- No HTTP operations (`req`, `forward`, `auth`, regex)
- Violation → compile error: "packet block cannot access HTTP-level data"

**Actions:** `drop` (silently discard packet) or `pass` (continue to TCP stack).

**Two compilation targets from one .rut file:**

```
.rut source → compiler
    ├→ firewall { } block   → eBPF bytecode (.bpf) → kernel XDP hook
    └→ route { } block   → native code (.so)     → userspace L7 handler
```

**Impact — blocked traffic never reaches userspace:**

```
With firewall:    NIC → XDP eBPF → DROP (kernel, zero TCP, zero buffer)
                                → PASS → TCP stack → Rut L7 handler
                ↑ line-rate filtering: 10M+ packets/sec

Without:        NIC → TCP → accept → HTTP parse → guard → 403
                ↑ each blocked request consumes connection + CPU
```

**eBPF WAF capabilities:**

| Technique | How | Blocks |
|-----------|-----|--------|
| IP blacklist | `Set<IP>` → hash map | Known bad actors |
| CIDR filtering | `Set<CIDR>` → LPM trie | Network ranges, GeoIP |
| SYN flood | ⏳ Future strict atomic GCRA update in the XDP target | Connection exhaustion |
| Port filtering | `dst.port` check | Port scanning |
| SNI filtering | Parse ClientHello, check domain | Unknown domains (saves TLS CPU) |
| JA3 fingerprint | Hash ClientHello fields | Malware, scanners, bots |
| TCP fingerprint | TTL + window + options | OS-level scanner detection |
| Protocol filter | No UDP listener → drop all UDP | Amplification attacks |

**Fallback:** if kernel lacks XDP support or process lacks `CAP_BPF`, the
`firewall` block is silently skipped — all filtering happens in L7 handler
(same guards, just at HTTP level instead of packet level). The `.rut` code
is correct either way.

**Degradation principle:** silent fallback is allowed ONLY when a higher layer
provides equivalent protection (firewall → L7 guards, SO_MAX_PACING_RATE →
token bucket). Control-plane delivery/synchronization operations (`notify`,
`consistent: true`, and future strict-table writes) must surface failures for
the caller to handle. `Cache.set` is deliberately different: it has no error
channel, and collision eviction is part of its documented lossy semantics.

### 16.6 Mesh Three-Component Architecture

```
┌───────────────────────────────────────────────────┐
│                 Rut Control Plane                  │
│  K8s watch → generate .rut → compile .so + .bpf   │
│  Push endpoints, certs, eBPF maps                  │
└────┬─────────────────┬────────────────┬───────────┘
     │ push .bpf       │ push .so       │ push endpoints
     │ + map data      │               │ + certs
     ▼                 ▼                ▼
┌──────────┐    ┌───────────┐    ┌───────────┐
│Node Agent │    │  Sidecar  │    │  Sidecar  │
│(DaemonSet)│    │ (per pod) │    │ (per pod) │
│ ~2MB      │    │ ~5MB      │    │ ~5MB      │
│ CAP_BPF   │    │ no privs  │    │ no privs  │
│ XDP+eBPF  │    │ L7 handler│    │ L7 handler│
└─────┬─────┘    └───────────┘    └───────────┘
      │ XDP in kernel
      ▼
┌──────────────────────────────┐
│ NIC → XDP → DROP/PASS       │  ← blocked IPs dropped at line rate
│        ↓                     │
│    TCP stack → Sidecar       │  ← clean traffic to L7
└──────────────────────────────┘
```

**Three components:**

| Component | Size | Privileges | Role |
|-----------|------|-----------|------|
| Control Plane | ~50MB (has LLVM) | cluster admin | Compile .rut → .so + .bpf, push to nodes |
| Node Agent | ~2MB (has libbpf) | CAP_BPF + CAP_NET_ADMIN | Load XDP programs, manage eBPF maps |
| Sidecar | ~5MB (pure runtime) | none | Execute L7 handlers, zero-copy forward |

**Dynamic eBPF map updates:**

When a handler adds an IP to a blacklist, both userspace Set and kernel eBPF map
are updated:

```swift
post /admin/ban {
    guard let ip = req.body(IP) else { return 400 }
    blacklist.add(ip)               // userspace Set (immediate)
    // compiler auto-generates: update eBPF map via Node Agent
    return 200
}
```

Sidecar → Node Agent (HTTP on localhost) → `bpf_map_update_elem`. The IP is
blocked at kernel level within microseconds.

**Fallback:** if Node Agent is absent or kernel lacks XDP support, the system
works without eBPF — pure L7 filtering in sidecar. Same model as io_uring/epoll
fallback.

---

## 17. Design Decisions Log

| # | Decision | Alternatives Considered | Rationale |
|---|----------|------------------------|-----------|
| 1 | Custom runtime, not Seastar | Seastar | Only ~30% of Seastar is relevant; too complex; future/promise overhead unnecessary |
| 2 | io_uring, not DPDK | DPDK | DPDK gives <1% improvement for L7 proxy; requires dedicated cores (expensive in cloud); io_uring + DPDK is broken in Seastar (issue #1890) |
| 3 | io_uring preferred, epoll fallback | epoll-only | io_uring: completion-based, fewer syscalls, zero-copy; epoll: wider kernel support (3.9+); both behind compile-time abstraction |
| 4 | Kernel TCP, not userspace | Seastar native stack | Kernel TCP has mature congestion control (BBR, CUBIC); standard tooling works (tcpdump, ss); containers just work |
| 5 | `-nostdlib++` | Full C++ stdlib | Full memory control; faster compilation; no hidden allocations |
| 6 | LLVM ORC JIT | Cranelift, custom VM | Same C++ toolchain; zero FFI overhead; lazy compilation; mature |
| 7 | State machines, not coroutines | Stackful/stackless coroutines | Zero overhead; no stack allocation per connection; 48 bytes vs 2-8KB per connection |
| 8 | Share-nothing shards | Shared-memory with locks | Eliminates all race conditions; proven by Seastar/Envoy/nginx |
| 9 | SO_REUSEPORT accept | Single-thread accept + dispatch | Zero cross-shard communication; kernel handles distribution |
| 10 | Arena + Slab + Slice | malloc/free, tcmalloc | Zero allocation on hot path; predictable latency; zero fragmentation |
| 11 | Timer wheel | Priority queue, timerfd per connection | O(1) all operations; single timerfd per shard |
| 12 | RCU for config reload | Locks, fork new process | Lock-free hot path; no process restart; atomic swap |
| 13 | Per-shard rate limit partitioning | Global lock, distributed counter | Zero communication; ±N accuracy acceptable for rate limiting |
| 14 | Radix trie routing | Linear scan (Envoy), hash map | O(path length) lookup; supports prefix matching and parameters; JIT-compilable to jumps |
| 15 | Unified completion (proactor) API | Pure reactor or pure proactor | Upper layers written once; io_uring is native proactor; epoll backend wraps reactor as proactor adapter; no code duplication |
| 16 | Swift-inspired syntax | Go, TypeScript, Rust, custom DSL | guard + named params + trailing closures fit gateway patterns perfectly; high LLM accuracy; clean aesthetics; no commas in blocks |
| 17 | All functions compile-time inlined | Runtime function calls | Each route = one flat state machine; zero call overhead; compiler complexity low (just expand + find I/O points) |
| 18 | HTTP as native objects | Strings for everything | Status codes, methods, headers, CIDR, MediaType are typed; compiler catches typos, range errors, type mismatches |
| 19 | No async/await | Explicit async | User writes sequential code; compiler auto-detects I/O points and generates state machines; simpler mental model |
| 20 | Built-in security/encoding primitives | External dependencies | md5, sha256, hmac, jwt, base64, aes cover 95% of gateway needs; zero external deps |
| 21 | Custom IR (RIR) between AST and LLVM IR | Direct AST → LLVM IR | Enables domain-specific optimizations, backend independence (swap LLVM for Cranelift), debuggability (--emit-rir), and clean instrumentation insertion point |
| 22 | Security as language-level code, not runtime features | Built-in WAF/DDoS modules | WAF rules, bot detection, flood protection are all expressible in the DSL; no hardcoded security logic in runtime; users can customize everything |
| 23 | Response middleware via parameter signature | Separate `onResponse` keyword | `func f(req, resp)` = response middleware; compiler auto-detects; no new syntax needed |
| 24 | Connection-level protection in `listen` config | Runtime-only config | headerTimeout, maxConnsPerIP, minRecvRate, strictParsing are declared in .rut files; compile-time validated; visible alongside routing logic |

### Envoy helper boundary

Envoy bootstrap parsing and lowering live in `helpers/envoy/`, with a separate
`rut-envoy-convert` executable and a standalone CMake build. Neither the `rut`
executable nor `rut_compiler`, `rut_runtime`, or `rut_jit` depends on that helper.
It emits ordinary `.rut`; response header order, name casing, Date preservation,
connection headers, canonical status reasons, and local/failure reply layouts
are typed Rut policy fields available equally to handwritten programs.
The helper never interprets a request or selects a runtime compatibility flag.
Unsupported source configuration is rejected at conversion time.

## Builtin test workload responses

Use `return workload(bytes: N)` in a route to return HTTP 200 with a
compile-time generated deterministic binary body and `application/octet-stream`.
`N` must be a literal integer from 1 through 1048576. Generated workload bodies
are limited to 16 MiB per analysis tree, including imports. This contextual
builder does not reserve `workload` as a global keyword.

```swift
route GET "/static4k" { return workload(bytes: 4096) }
route GET "/static1m" { return workload(bytes: 1048576) }
route GET "/api4k" {
    wait(1ms)
    return workload(bytes: 4096)
}
```

This is a synthetic test handler, not filesystem serving or upstream proxying.
Each 4096-byte block starts with its little-endian 32-bit block index; subsequent
bytes are `(blockIndex * 17 + payloadOffset * 29) & 255`, with payloadOffset
starting at zero after the index. The final block may be partial. Bodies are
owned by the compiled program; generation performs no per-request allocation.
Use existing `wait` for application delay. Timed response fragments are not
provided by this builder.

### Original request field cardinality

`req.headerCount("Name") -> i32` counts all case-insensitive occurrences in
that original request. Its nonempty literal name must contain only HTTP token
bytes. A missing field returns 0; a single empty field still returns 1;
duplicates return 2 or more, including identical values. Invalid/incomplete
request parsing returns -1, never 0. Test `== 0` to prove absence, not `<= 0`.
The existing parser's 64-field bound is unchanged; overflowing it fails parsing
rather than hiding an extra credential. The native helper also rejects invalid
field names with -1. This count is not credential validation: combine count 1
with the corresponding singleton read and verifier. Counts observe original
headers even after set/add/remove mutations and work in ordinary helpers;
timer/request-free contexts reject the operation. No keyword or dependency is
added, and the synchronous bounded scan allocates no memory and retains no views.

The count has a dedicated I32 HIR/MIR/RIR operation and native helper symbol.
JIT functions using it prime and unprime the existing request parse cache, so
one invocation shares a parse while later requests cannot reuse stale counts.
The operation supplies the presence evidence needed for absence-only anonymous
policy; a nil singleton field by itself cannot distinguish absence from duplicates.

`req.headerAt("Name", index) -> str?` returns the zero-based occurrence in
original wire order, using case-insensitive HTTP-token matching. `req.queryCount("name")
-> i32` counts exact query-name matches, while `req.queryAt("name", index)
-> str?` returns the zero-based value in target order (including empty
values). Query names and values are matched in the raw request target; no
percent-decoding is performed. Header and query indices accept i32 or i64; negative or out-of-range
 indices return nil, invalid names and parse failures return nil (or -1 for the
 count), and successful values borrow the request without allocation. These
 indexed reads are unavailable in timer bodies and may be used in static-loop
 bindings because their values are borrowed and non-allocating; index expressions
 remain subject to ordinary analysis.

### Static authentication helper layer

JWT scope set helpers support forbidden-only checks, allowed subsets, exact
sets, and any/all required lists with explicit vetoes. They consume the
already-authenticated grant and apply the same strict bounded scope grammar.


`examples/middleware/auth.rut` provides API key, custom-header key, Basic and
current/previous-key rotation helpers over ordinary typed `Identity` structs.
The language card documents exact signatures and bounds. Identity and credential
IDs come from verified configuration, never from client identity headers.
The runtime supplies bounded `bearerMatches`, `basicMatches`, and borrowed-view
`bearerToken`; generic equality is reused as `constantTimeEqual` rather than
adding a second security equality builtin. HTTP scheme parsing and canonical
Basic encoding require these primitives; ordinary string equality cannot supply
those semantics. They reuse the existing crypto dependency with no hot-path
allocation, no new keyword, and no new library. Encoded Basic credentials are
cleansed after comparison. Imported helper challenge strings use the existing
expression-string decoder and its owned HIR buffers. Request header validation
runs on decoded bytes before lowering, preventing escaped CR/LF injection.
Configuration remains static; CLI restart activates rotation/revocation changes.

`auth.multiHeaderKey(presented, first, second)` applies the same singleton
custom-header rule to a bounded pair of `auth.HeaderKeyConsumer` records. Each
record supplies a nonempty Consumer ID and credential ID; the Consumer IDs must
differ, empty keys disable slots, and at least one key must be enabled. Equal
nonempty keys are an ambiguous configuration and return 503. A missing,
duplicate or unknown key returns 401 with an ApiKey challenge. Success publishes
the matched record's Consumer and credential IDs with method `apiKey`. Apply
Consumer/group authorization afterward. The helper does not read identity
headers, query values, body values or Authorization as fallbacks. See
`examples/multi-header-key-auth.rut`.

`header_auth.multiHeaderKeyOrAnonymous(count, presented, first, second, anonymousId)`
is provided by `examples/middleware/header_auth.rut` and combines the same
two-Consumer header policy with explicitly configured guest access.
`validHeaderKeyPair` shares whole-snapshot validation with
`multiHeaderKey`; optional access additionally requires a nonempty guest ID
distinct from both Consumer IDs, including disabled slots. Invalid configuration
returns 503 before fallback. Count and singleton value must describe the same
original selected header: only count 0 plus an empty value grants the guest
Identity (`anonymous`, empty credential ID). Count 1 must match one enabled key;
other counts, empty/wrong values and inconsistent arguments return an ApiKey
401. Identity metadata comes from the matched configuration. Separate Consumer
or group authorization can reject the guest with 403. Removal does not change
original reads, and no alternate credential source is tried. This is an ordinary
bounded Rut helper with no new syntax, primitive, dependency or state. See
`examples/optional-multi-header-key-auth.rut`.

### Online JWT token permits

The ordinary `jwt_session` module and `examples/jwt-session-auth.rut` compose
pinned HS256 signature/claims verification with the existing authenticated Redis
session library. The exact verified compact token is hashed with SHA-256 into a
trusted 1–128-byte namespace; the resulting Redis key is at most 193 bytes. The
raw token and JWT key are not forwarded to Redis. A token must be enrolled by a
trusted external session owner, even if its signature and claims are valid.

Only the terminal `.value(b"active")` result of `redisSessionGet` permits use;
missing/other bulk values return challenged 401, while every initialization,
protocol, transport, RESET or release failure returns 503. The root module maps
the typed result to 1/0/-1, and `jwt_session.requireActiveStatus` rejects all other
integers. This mapper/provenance obligation is explicit: caller-supplied status
numbers do not authenticate a session. Verification precedes service I/O, and
identity publication follows a successful GET and acknowledged cleanup. Existing
import depth, inlining and finite I/O limits remain unchanged.

There is no local positive cache or JWT-only offline allow. Permit deletion
rejects the next authoritative lookup; already-admitted requests may finish.
The external owner controls enrollment, finite permit expiry, namespace isolation,
persistence and replication/failover, including stale or restored permits. This
profile adds no login/refresh endpoint, cookie session, cross-node synchronization
protocol, keyword, builtin or dependency. Its `POST /logout` verifies the same
local token policy, then deletes only that token's derived permit through
AUTH/SELECT/DEL/RESET. Canonical single-key counts 0 and 1 share empty 204/no-store
after acknowledged cleanup. Failed or malformed acknowledgements and cleanup
return 503, even when deletion may already have taken effect. Semantic reply
failures poison the lease; the profile does not retry, restore permits, accept a
query/body target, or invalidate other tokens with the same subject/jti. See
`docs/jwt-sessions.md` for the exact contract and two-backend native/TLS evidence.

### Fixed-account browser session families

[Fixed-provider OIDC](docs/oidc-login.md) binds the callback to a signed
browser flow. A durable state claim precedes the code exchange. The same
route closes its Redis connection before the HTTPS call to stay within
the I/O budget. Discovery checks configured endpoints and the static RS256
policy owns signing trust. A verified subject receives a fresh local
enrollment ticket. The IdP and gateway own independent sessions.
`oauthPkceS256` and `oauthFormComponent` are optional string operations
using bounded scratch space and the request arena.

[Browser login and renewal](docs/browser-session-login.md) composes the
password worker and Redis client in separate routes. A 60-second signed
ticket selects a fresh login family. Atomic SET NX EXAT enrolls the pair once.
The family stores the exact access and refresh digests under one Redis key.
Rotation replaces both in one script and keeps the original expiration.
Each purpose can accept a second verification key during a rolling deployment.
Only the current keys sign, and Redis keeps a single pair across generations.
Authenticated refresh reuse and family logout revoke both.

`POST /logout-all` checks the current refresh digest before advancing the
fixed account's persistent cutoff to Redis time. The account owns its entire
namespace. Each grant checks that cutoff and the family in one two-key EVAL.
Confirming the cutoff with GETEX before granting access preserves its lifetime
and rejects operations on read-only replicas. Writable former primaries
still require deployment fencing.
The immutable original refresh expiry minus 3600 seconds identifies when
the family began. Enrollment also checks the signed ticket's issue time.
The cutoff is inclusive to handle same-second requests. Missing or invalid
cutoff state fails closed. This requires aligned clocks and intact Redis
history. No family index, per-shard cache or cross-shard broadcast is needed.

The deployment selects local AOF confirmation in `commitSession` or requires
confirmation by the writer and at least one replica. Both paths require
connection cleanup and check the barrier even when the script denies reuse.
Reads use the writer. Uncertain history requires fencing, a fresh namespace and rotation
of both signing keys before traffic resumes. This example keeps the existing
verifier rules, shard ownership and native ABI unchanged.

### Trusted fixed-subject session issuance

`POST /sessions` in the online JWT example accepts only an independent configured
service Bearer key, distinct from its JWT signing key. Original singleton reads
and process-shared peer-IP admission precede UUID generation and service I/O.
Subject, issuer, audience, signing key, namespace, scope list and 300-second TTL
are trusted configuration. The pure `jwt_session.issueHs256` helper retains a single token,
its hash-derived key and exact signed expiry as Bytes. It does not narrow the
expiry timestamp or let client metadata choose claims.

Authenticated SET NX EXAT must return exact simple OK, and RESET/release must
succeed before a no-store/no-cache token response. NX refusal or any fault returns
503 without token publication. An applied SET followed by failed acknowledgement
can leave an orphan only until its original signed expiry; no retry, overwrite
or renewal is attempted. Native tests independently check the signed output,
UUID, hash key, absolute expiry and subsequent access/logout across I/O resumes.
This is trusted issuance, not end-user password login or an OAuth grant. The
PBKDF2 prefix's prohibition on later network yields is retained. See
`docs/jwt-sessions.md` for configuration and deployment ownership.

### Online-session HS256 signing-key rotation

The online session wrapper validates mandatory current and optional previous
32–4096-byte keys, then evaluates both pinned HS256 decodes with independently
owned claims and selects current first. Invalid nonempty slots and empty current
are configuration errors even if another key could verify. The selected document
must still pass issuer/audience/subject/time policy before the unchanged online
permit check. Issuance always signs with current; the service issuer credential
must differ from both slots.

A grace-window token retains its exact compact bytes and permit key, and can
still authenticate/logout through previous. Removing previous in a later adopted
configuration rejects its signatures before Redis, without deleting/migrating
permits or affecting new-key tokens. Existing generation readers may finish;
configuration distribution and staged trust rollout are external responsibilities.
The fixed two-key profile adds no key fetch or automatic retirement timer. Native
sequential snapshots sharing one store test grace, retirement, current-only
signing and fail-closed malformed configurations; in-process RCU is not newly
claimed. See `docs/jwt-sessions.md`.

### Additional checks on verified JWT claims

A caller can also apply ordinary assurance predicates to verified JWT claims.
The predicates pin the authentication context, method reference, verified email
or signed session ID, and can impose an authentication-age limit from
`auth_time` without using the token issuance time as a freshness substitute.

### Scope-authorized online sessions


Online issuance pins a trusted 1–1024-byte `SESSION_SCOPES` list into the existing
seven-claim HS256 profile. Empty/malformed/oversize grant configuration returns
nil and 503 before registration; token expiry, namespace, UUID and key rotation
contracts are unchanged. No request metadata selects permissions.

`GET /read` and `POST /write` reuse the full signature/claims/permit/cleanup flow,
then apply exact `jwtHasScope` requirements for `orders:read` and `orders:write`.
An active session with a missing, malformed or insufficient grant receives
403/insufficient_scope; invalid or revoked tokens and service failures retain
401/503 precedence. Success is empty 204/no-store. The identity-only `/private`
route still publishes the verified subject without business permissions. Existing
claims/permits are not upgraded by changing issuer configuration. Signed-fixture
native tests, including old-key grace and issued read-only tokens, verify this
composition without new syntax, builtins, dependencies or runtime state. See
`docs/jwt-sessions.md`.

### Binding authenticated Consumer identities

`identity_auth.requireSameConsumer(first, second, policyId)` combines two already-verified
Identity values in the same trusted Consumer namespace. It is provided by
`examples/middleware/identity_auth.rut`, which imports the existing auth module.
Both require nonempty
Consumer ID, credential ID and method; `anonymous` and mismatched exact,
case-sensitive Consumer IDs receive 403 without a challenge. Empty trusted policy
ID receives 503 first. Success publishes only the shared Consumer ID, configured
pair policy ID as credential ID, and method `boundCredentials`. Individual
verifiers run before binding and retain their own 401/configuration failures;
Consumer/group authorization may still reject the resulting identity.

This is an ordinary imported helper with no new syntax, runtime state or
allocation mechanism. It checks consistency, not Identity provenance, independent
factor assurance, token claims or credential validity. Callers must run both
verifiers and establish an appropriate shared identity namespace; repeating an
Identity or matching unrelated JWT subject and Consumer strings supplies no extra
authentication assurance. See `examples/bound-credentials-auth.rut` for required
Basic + custom-header key with two Consumers and explicit cross-Consumer denial.

### Required custom-header key pair

`header_auth.requireBoth(firstPresented, secondPresented, config)` is an ordinary
imported Rut helper. Its trusted `RequiredHeaderKeys` record contains one Consumer
ID, two required opaque keys, and a policy ID for the pair. All fields must be
nonempty and keys must differ; invalid configuration returns 503 before matching.
Read both inputs with singleton `uniqueHeader(...).or("")` from distinct original
header names. Missing, empty, wrong or duplicated fields return 401 with ApiKey
challenge. Both constant-time comparisons must succeed before returning Identity
with the configured Consumer, policy ID and `apiKeyAndApiKey` method. There is no
fallback or disabled factor. Apply authorization afterward. Source-header choice
and trusted configuration are caller obligations, since arguments carry values,
not provenance. Leading credential removals preserve original singleton reads.
This bounded static pair adds no language syntax, runtime state or dependencies;
two shared secrets alone do not establish independent MFA. Use TLS and replace
configuration to rotate/revoke. See `examples/required-header-keys-auth.rut`.

### Custom-header API Key rotation and optional access

`auth.rotatingHeaderKey` uses the existing constant-time equality operation for
an opaque singleton custom-header key. Current/previous keys each have a stable,
nonempty credential ID; empty keys disable slots. Disabled slots are explicitly
excluded from matching, including when the presented value is empty. Current
wins a tie; replacing/removing the previous key and activating the static
configuration implements rotation/revocation. Missing metadata or two disabled
slots returns 503; authentication failure returns a challenged ApiKey 401.

`auth.headerKeyOrAnonymous` pairs original header cardinality with the matching
singleton read. Only count 0 plus an empty value creates the configured guest
Identity (empty credential ID, method `anonymous`). Count 1 must verify the
nonempty key. Duplicates, parse failures, empty/wrong credentials and inconsistent
count/value pairs return 401. Empty configuration and equal guest/authenticated
Consumer IDs return 503 even on absent requests. Authorization remains separate;
private routes may reject the guest with 403. Successful key identities retain
the existing `apiKey` method.

Both helpers use only the selected custom field: query, body and Authorization
are not fallback sources. Leading request-removal effects do not rewrite the
original count or singleton values used by authentication. This is the existing
bounded request/header machinery and typed Rut policy; it adds no primitive,
keyword, dependency or mutable registry. See `examples/header-key-policies-auth.rut`
and its JIT/native HTTP evidence.

### Absence-only anonymous API key policy

`auth.apiKeyOrAnonymous` requires the original Authorization field count together
with its singleton value. Count 0 and an empty value returns an explicit guest
Identity with method `anonymous` and empty credential ID. Count 1 must pass the
existing Bearer verifier. Other counts, including the -1 parse-error sentinel,
and inconsistent count/value inputs fail with 401. Invalid presented credentials
never become anonymous. Empty configuration and equal authenticated/guest IDs
return 503 before any fallback, preventing anonymous Consumer impersonation.
Metadata comes only from trusted configuration; client identity headers are ignored.

This is per-request optional authentication, not a session, login or proof that
an endpoint should allow guests. Run an explicit authorization helper afterward
to restrict a private route; it may return 403 for the guest identity. Request
mutations do not create absence, because both reads use the original buffer.
Configuration and key rotation still require compile/load and restart. The
helper uses ordinary existing Rut guards, match and Identity construction.

### Absence-only anonymous multi-Consumer policy

`auth.multiAuthOrAnonymous(count, authorization, first, second, anonymousId)`
composes optional authentication with the existing bounded two-Consumer
Bearer/Basic policy. It validates `validConsumerPair` and a nonempty guest ID
distinct from both configured Consumer IDs before considering absence. Invalid
configuration returns 503 on every path, including requests without credentials.

Only original Authorization count 0 with an empty singleton value publishes the
guest Identity (`method: "anonymous"`, empty credential ID). Count 1 uses the
same verifiers and trusted ownership/credential mapping as `multiAuth`.
Other counts, parse failures and inconsistent count/value inputs reject with
401 and ordered Bearer/Basic challenges. Wrong or disabled credentials never
downgrade to anonymous. Reads still use original headers after request removal.

This ordinary Rut helper adds no runtime primitive or keyword. The returned
identity still needs explicit API authorization: `requireAnyConsumer` can deny
the guest with 403 while preserving 401 for invalid credentials. Configuration
is static; this adds neither a Consumer registry nor session or replay state.
See `examples/optional-multi-auth.rut` for public/private route composition.

### Explicit credential header stripping

`req.remove("Name")` extends the existing statement-only request mutation surface
with a literal safe header name. The compiler emits an explicit removal effect
through HIR/MIR/RIR/JIT. Its bounded log slot uses a removal mode separate from
append/set, so empty header values keep their existing meaning. The forwarding
rewrite deletes all case-insensitive occurrences, updates header/send bounds,
and preserves bodies and pipelined bytes. HTTP/2 synthesized forwarding uses the
same implementation. Framing headers stay reserved; invalid/overflowing effects
fail closed. Every request/stream reset clears removal modes.

Effects are declared before authentication guards in the existing leading route
region (or in supported selected match arms) and apply only when forwarding.
Request reads retain the original credentials for verification; authentication
failure still returns locally. This provides explicit hide-credentials behavior
without new keywords or dependencies. A selected match arm can use `req.set` to
replace untrusted identity headers with a verified runtime string, copied into
bounded request-owned storage and validated before forwarding. Query/body credential
removal and a general ordered middleware effect model remain separate work. See
`examples/auth-proxy.rut` and the language card for current syntax.

### Inbound mTLS pinned identity

`--tls-client-ca PATH` enables mandatory client-certificate authentication for
the downstream TLS listener and requires the existing server certificate/key
options. The CA file is loaded at startup; an unreadable or invalid trust bundle
prevents startup. After a successful TLS handshake, the runtime copies the
verified peer certificate's DER SHA-256 fingerprint as 64 lowercase hex bytes
into connection-owned storage. `req.tlsClientCertSha256` is `str?`: it is nil
for cleartext and ordinary server-only TLS. Handshake verification and missing
certificates fail before HTTP parsing. Session caching, tickets and renegotiation
are disabled when client CA verification is configured.
The fingerprint reserves 64 inline bytes in every connection slot, including
cleartext and ordinary TLS slots (1 MiB per shard at the default 16,384 slots).
The valid flag is absorbed by existing struct padding, so measured `Connection`
growth is 64 bytes total.

`Crypto.sha256HexValid(value)` checks exactly 64 lowercase ASCII hexadecimal
bytes without allocation. `auth.pinnedMtlsIdentity(fingerprint, consumerId,
credentialId)` uses it with nonempty metadata before comparing the pin with the
verified connection value. Invalid pin configuration returns 503; missing or
mismatched client identity returns 403, as the certificate pin is an
authorization rule rather than an HTTP authentication challenge.
This follows [RFC 9110 §15.5.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.4).
Pin rotation follows route configuration RCU and
applies to the next request; an established connection retains the certificate
fingerprint captured at its handshake. Replacing the listener CA requires
restarting the listener. Optional `--tls-client-crl PATH` adds one bounded,
startup-static direct-issuer full leaf CRL with mandatory current time bounds.
Only CRLs are imported, CA-bundle CRLs cannot compete with the explicit CRL,
and new handshakes fail closed on revocation, unsuitable issuer/signature or
expiry. Optional `--tls-client-crl-verify-issuer` requires a unique direct CA
in the configured bundle and validates the CRL signature before startup.
Existing connections retain their handshake identity. Online refresh,
OCSP, intermediate revocation, dynamic mapping and immediate established-session
revocation remain separate; see `docs/mtls-client-crl.md`. See
[`mtls-pinned-auth.rut`](examples/mtls-pinned-auth.rut). OpenSSL verification
and session options follow the [verify API](https://docs.openssl.org/3.5/man3/SSL_CTX_set_verify/)
and [context options](https://docs.openssl.org/3.5/man3/SSL_CTX_set_options/).

Compiler expression storage for HIR helpers/routes and MIR functions uses
Arena-backed node pools. Nodes keep stable addresses across chunk growth; copies
own their storage and rebase node references. Allocation/copy failure invalidates
the pool and is reported as OutOfMemory before lowering. This removes the former
fixed expression/value ceilings without enlarging every route's inline storage.
LLVM codegen also grows its value/block maps beyond its small stack scratch buffers.
Other independent language and IR limits remain in effect.

`apiKeyOrBasic` is explicit OR composition of Bearer and Basic for one configured
consumer. Empty credentials disable a method; both disabled or any empty identity
ID returns 503. Each method verifies its own scheme and returns its own credential
ID and method. Rejection emits two ordered `WWW-Authenticate` fields, Bearer then
Basic. Duplicate Authorization rejects the entire request; there is no alternate
source or anonymous fallback. Existing verifiers supply all secret comparison.

`multiAuth` extends the static OR policy to two trusted `ConsumerCredentials`
values, each containing Bearer/Basic secrets and identity metadata. It evaluates
all four verifiers before selecting an identity. Distinct Consumer IDs and
nonempty credential IDs are mandatory. Empty secrets disable slots; all disabled
or shared same-method secrets across Consumers return 503. Ambiguous ownership
is never resolved by configuration order. It reuses existing primitives and
singleton Authorization reads with no runtime registry or new language surface.

`headerKeyAndBasic` supplies an explicit AND policy for a unique opaque header
key and a unique Basic Authorization field. Both verifiers must succeed; neither
can be disabled or satisfy the other source. Empty configuration returns 503;
any failed factor returns 401. The Identity names the configured Consumer and
required-pair policy ID, with method `apiKeyAndBasic`. It reuses constant-time
key comparison and the bounded native Basic verifier without new syntax.

`requireAnyConsumer` implements a two-ID allow union after authentication using
exact case-sensitive equality. It preserves the Identity; nonmembers return 403,
and empty policy IDs return 503. This complements intersection by sequential
single-ID checks, without adding a group registry or client-derived membership.

`requireConsumer` and `denyConsumer` apply exact, case-sensitive single-consumer
allow/deny rules to an already verified Identity. They return the original identity,
403 on policy rejection, or 503 for an empty policy ID. Multiple deny checks can
be chained; multiple allow checks are intersections. Authentication must run first,
so missing/invalid credentials remain 401. Identity is a constructible ordinary
struct, not a compiler-enforced proof of authentication. These helpers do not
provide a dynamic group/role registry or Consumer membership lifecycle.

### Bounded Consumer role/resource/action policy

`examples/middleware/rbac.rut` maps a trusted `consumerAuthenticate` identity's
groups to at most four exact tenant/role/resource/action rules. All rules and
trusted route selectors are validated before evaluation; any matching deny
overrides allows, and otherwise an exact allow is required. Tenant/resource/
action are route configuration, not identity claims; this layer does not assert
tenant ownership. Policy replacement loads a new program snapshot. This bounded
Rut helper is not a Casbin/Wolf-compatible model or a dynamic policy store.
See `examples/consumer-rbac-auth.rut`.

The same middleware can first call `requireTenant(identity, tenant, first,
second, third, fourth)` with four static `TenantBinding(consumerId, tenant)`
records. It validates every slot before matching; slots are fully empty or use a
printable ASCII Consumer ID (1–64 bytes) and tenant (1–128 bytes), with at least
one active binding and no repeated active Consumer ID. Invalid configuration
returns 503; an unknown authenticated Consumer or a tenant mismatch returns
403. Success returns the original verified identity, which then enters the
existing role/resource/action check. Tenant selection comes from trusted route
configuration, while ownership is an explicit static binding; this adds no
tenant claim to registry records and guarantees no storage isolation.
`examples/consumer-tenant-rbac-auth.rut` demonstrates two Consumers with the
same group names bound to separate route tenants.

### Two-Consumer mTLS identity mapping

The ordinary `mtls.Consumer` record contains trusted `consumerId`, `sha256`
and `credentialId` fields. `mtls.identity(first, second)` maps
one verified connection fingerprint to a bounded pair of Consumers. Validate
both nonempty/distinct Consumer IDs, both nonempty credential IDs, at least one
enabled pin, canonical enabled pins and unique pin ownership before examining
the request. Empty pins disable slots without disabling metadata validation.
Configuration errors return 503, including duplicate enabled pins even when the
presented certificate would otherwise match. Both slot comparisons use the
existing crypto equality helper; only matched configuration publishes Identity
metadata (`method: "mtls"`). Missing/unverified/unknown fingerprints return 403
at routing; handshake enforcement remains the listener's responsibility.

Consumer allow/deny/group policies compose after this mapping. Spoofed headers
never select identity. Records remain compiled immutable snapshots with existing
RCU adoption semantics; CA bundle updates still require listener restart.
Tests cover distinct identities, disabled/retired slots, ambiguous ownership,
invalid metadata before matching, failed TLS state and allow/deny composition.
Two-shard TLS/native tests use two different certificate DER fingerprints,
remove program/module sources after load, and exercise epoll and io_uring.
The second certificate fixture uses the existing test key with different
signed subject and serial number; it is not evidence of private-key rotation.
No registry, SAN mapping or revocation service is added.

### JWT claims policy over existing signature verification

`jwtDecode` continues to return signature-verified Json without silently imposing
new claims rules. The opt-in `jwtClaimsValid(claims, issuer, audience) -> bool`
profile requires nonempty sub, exact issuer and audience binding (including
string-array audiences), and unexpired exp, and validates optional nbf/iat.
It uses bounded existing JSON scratch, rejects duplicate decoded claim names,
and compares signed i64 integer NumericDates with CLOCK_REALTIME epoch seconds,
not monotonic process time. The strict profile has zero clock skew and rejects
fractional/exponent dates rather than rounding. Clock failure or malformed data
fails closed. It uses the existing JsonOp helper ABI to return a scalar with no
arena allocation, preserving rut_runtime's independence from LLVM. No keyword,
cryptographic algorithm, or dependency is added.

The example first calls auth.jwtDocument to extract the unique Authorization
Bearer token and verify its signature. The ordinary auth.jwtIdentity helper takes the verified Json, applies this
profile, and decodes the subject before publishing Identity. Signature verification
remains a distinct step from claims policy. Caller-configured credentialId remains independent of any
untrusted kid header. Dynamic JWKS and live token/key revocation remain separate
work; this profile is not a replacement for signature verification or a complete
OIDC implementation. Exact behavior and bounds are in the language card.

The Rut `jwtClaimsValidWithLifetime(claims, issuer, audience, maxAge, maxLifetime)`
policy and `auth.jwtIdentityWithLifetime` middleware expose this stricter profile
after signature verification. The builtin takes nonoptional `i64` seconds and
accepts dynamic values; the middleware takes positive `i32` configuration limits
and explicitly widens them before validation. The helper samples
CLOCK_REALTIME once and fails closed when the clock is invalid. The middleware
returns 503 for empty issuer, audience, credential ID, or nonpositive limits,
and 401 with a Bearer `invalid_token` challenge for invalid claims. The example
demonstrates both HS256 and configured RS256 verification before identity creation.

The native `jwt_claims_valid_with_lifetime` policy adds mandatory positive integer
`iat`, `iat <= now < exp`, and inclusive maximum token-age and token-lifetime
bounds to the existing strict profile. Its positive limits and ordered dates are
checked before subtraction, so signed i64 extremes fail closed without overflow.
This is a Rut-specific stricter profile; [RFC 7519 §4.1.6](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.6)
defines `iat` as optional in general and does not impose these lifetime limits.
The helper validates claims only and does not verify a signature. It currently
is exposed through the Rut builtin and middleware described above.

## Static JWT ID revocation

After signature and issuer/audience/time validation, the ordinary Rut helper
`auth.requireUnrevokedJwt` requires a nonempty string `jti` and rejects exact
matches against two configured revoked IDs with a Bearer invalid-token 401.
Each snapshot is scoped by the caller to the issuer already validated; empty
slots are disabled. This bounded configuration is neither a live revocation
registry nor durable cross-node state. The helper does not verify the document.

## JWT scope authorization (implemented)

`jwtHasScope(claims: Json, required: str) -> bool` checks one complete,
case-sensitive token in the top-level `scope` string. Use it only after
`jwtDecode` and `jwtClaimsValid` (or `auth.jwtDocument` and `auth.jwtIdentity`).
It does not authenticate a document. `&&` composes all-required scopes; `||`
composes alternatives. No implicit scopes or substring matching apply.

The full decoded list must follow [RFC 6749 section 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3):
nonempty ASCII scope tokens separated by one space. Quotes, backslashes,
control/non-ASCII bytes, empty tokens, missing/wrong-type claims, duplicate
JSON keys and invalid required tokens fail closed. Array-valued `scp`/`scope`
claims are not part of this profile. Parsing reuses bounded JSON scratch;
there is no allocation or retained view.

The `/orders` example in `examples/jwt-claims-auth.rut` first verifies the
signature and identity profile, then uses `guard jwtHasScope(...)` with a 403
response and `WWW-Authenticate: Bearer error="insufficient_scope"`, following
[RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1).
Invalid authentication remains 401; an authenticated identity lacking the
required scope is denied with 403. Validate dynamic policy configuration
separately; an empty required token always returns false.

`jwtHasGroup(claims: Json, required: str) -> bool` checks exact membership in
the top-level nonempty `groups` array. Every element must be a nonempty JSON
string; all entries are checked, so malformed trailing values fail closed.
Matching is length-sensitive and case-sensitive, and repeated array values are
allowed. Call it after authenticating the JWT and validating its issuer,
audience, and time claims. It only reads the verified claims document and does
not consume request identity headers. A missing required group is an
authorization failure (403), while invalid authentication remains 401. See
`examples/jwt-groups-auth.rut`.

Literal `response(..., headers: {...})` values decode string escapes like
ordinary expressions, including quoted challenge parameters. Decoded values
are validated again; escaped CR/LF/NUL cannot introduce header fields.

### Implemented HMAC verification surface

The executable `hmacSha256Matches(message, key, signature)` (or four arguments with an explicit
wire-format prefix) builtin returns a
nonoptional bool through a dedicated HIR/MIR/RIR instruction and a synchronous
native helper. Its exact message/key/signature contract, input limits and
failure behavior are specified in [the language card](docs/language-card.md#hmac-sha256-and-webhook-authentication-implemented).
It reuses the pinned OpenSSL SHA-256 primitive and the stack-based RFC 2104
construction already used by the JWT verifier; no request-path context is heap
allocated. Equal-length digest comparison is constant-time, temporary secret
buffers and hash state are cleansed, and no borrowed output survives the call.

Authentication and rotation remain ordinary Rut functions in
`examples/middleware/auth.rut`: hmac, rotatingHmac and githubWebhook. Verified
identity metadata comes from server configuration; callers must select a unique
signature field and sign the original bytes. Integrity verification alone does
not establish replay prevention or any OAuth/SAML/LDAP protocol. Track those independently in
[auth-coverage.md](docs/auth-coverage.md).

`standardWebhookValid(id, timestamp, signature, body, rawKey)` returns a nonoptional
`bool` and requires five unwrapped `str` arguments. It exposes the native bounded
Standard Webhooks symmetric profile with the exact original body and decoded secret
bytes (not `whsec_` serialization). The synchronous runtime samples `CLOCK_REALTIME`,
fails closed on clock failure or nonpositive time, and enforces the fixed inclusive
300-second freshness tolerance. Use `req.uniqueHeader(...).or("")` for each webhook
field to reject duplicates. This verifies freshness and integrity; callers must
deduplicate verified IDs durably across shards and nodes before side effects.
The builtin uses dedicated HIR/MIR/RIR lowering and adds no keyword or dependency.

### Fixed signed-request HMAC-SHA256 subprofile

`Crypto.signedRequestValid(method, target, authorization, date, digest, body,
keyId, key)` exposes a bounded native verifier, and
`auth.signedRequest(keyId, key, consumerId, credentialId)` binds it to the
implicit Rut request context. The helper reads `req.method`, the original `req.path` including
the query, the singleton Authorization/Date/Digest values, and the complete
raw body. Chunked HTTP/1 bodies are rejected; a `req.body` read marks the route
as requiring body completion before handler execution. The Rut helper rejects
bodies over 16 KiB; the native verifier supports up to 1 MiB.

Authorization is exactly `Signature` with four quoted parameters:
`keyId`, `algorithm="hmac-sha256"`,
`headers="@request-target date digest"`, and canonical padded Base64
`signature`; the fields may be reordered, but unknown, duplicate, missing, or
trailing data fails closed. The algorithm and signed-header list are fixed.
Only uppercase GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, and TRACE are
accepted; CONNECT and non-origin-form targets are rejected. The exact target
bytes, including query and percent encoding, are not normalized.

Date is strict 29-byte IMF-fixdate GMT with valid weekday and calendar date,
within an inclusive 300 seconds of the trusted runtime clock. Digest is
mandatory for empty and nonempty bodies and equals `SHA-256=` followed by
canonical padded Base64 of SHA-256 over exact raw body bytes. HMAC-SHA256 covers
the trusted key ID, method/target line, date line, and digest line, each
newline-terminated. Keys, IDs, Authorization, target and body have fixed
bounds; processing uses existing stack-based hash primitives without large
body concatenation. Empty configured key/identity metadata returns 503;
signature or request validation failure returns 401 with a Signature
challenge. Successful identity metadata comes only from trusted configuration.
Host/authority and nonce are not signed. Callers must configure trusted keys
for an endpoint/route scope, authorize the returned identity, remove
Authorization before forwarding when appropriate, and use durable replay
controls for side effects. This is a fixed native subprofile, not full HTTP
Message Signatures or APISIX/Kong compatibility, and adds no grammar,
dependency, remote key refresh, or replay store. See the
[language card](docs/language-card.md#hmac-sha256-and-webhook-authentication-implemented)
and [auth coverage](docs/auth-coverage.md).

`auth.rotatingSignedRequest(config)` accepts a bounded static
`SignedRequestRotation` containing current/previous key IDs and secrets, one
Consumer ID, and current/previous credential IDs. Each key-ID/secret pair is
enabled together or disabled together; at least one slot is required and
enabled key IDs must differ. All metadata is validated before request
verification, so invalid configuration returns 503 regardless of request
contents. Both enabled slots verify one captured method, exact target,
singleton headers, and complete body. A valid request returns the matching
configured credential ID; removing the previous pair revokes it. The same
secret may be used with distinct key IDs. This remains static route
configuration without remote key refresh or replay storage.

### Implemented generic digest and HMAC calls

The six MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 calls and their six HMAC
counterparts now have a dedicated HashDigest HIR/MIR/RIR operation. Function
spelling fixes the algorithm; HMAC takes key then exact byte data. The result
is Optional(str), lowercase hexadecimal. No HTTP-specific extraction or prefix
handling is part of these calls. The full limits, lifetime and supported call
contexts are in [the language card](docs/language-card.md#digest-and-hmac-builtins-implemented).

The runtime uses the existing pinned static OpenSSL streaming primitives and
RFC 2104 HMAC construction, with stack contexts and cleansed secret scratch.
`hash_digest` is shared with the JWT HS256/384/512 verifier, preserving its
existing algorithm/key rules. `hash_hex` enforces the public data/key limits;
the existing HMAC-SHA256 verification helper also reuses it. The compiler/JIT
helper copies each output into the request arena with a shared 256 KiB budget,
so multiple results stay independent. Missing storage or exceeding limits
returns nil rather than exposing stack or thread-local views.

Event waits and HTTP races preserve request-owned hashes across suspension.
Hashing in constants and timer callbacks remains unsupported, as do
additional SHA families. Existing SHA-256 HMAC verification and JWT identity
policies do not acquire an algorithm downgrade fallback when weak compatibility
digests are made available as general-purpose functions.


### Explicit JWT algorithm policy

`jwtDecode(token, secret, algorithm) -> Json?` binds verification to one trusted
algorithm string: exactly `HS256`, `HS384` or `HS512`. The third argument must
be provable at compile time (a literal, constant local or resolved `env()`);
request-derived values and dynamic helper parameters are rejected. Use the
fixed-algorithm middleware helpers when wrapping verification. The decoded JOSE `alg`
must match it. Empty, unsupported, case-mismatched or malformed policy returns
nil, even for an otherwise valid signature. The existing minimum key lengths
and strict JOSE/Base64url/JSON checks still apply. Algorithm policy is configuration,
never a value copied from the token or request. This follows
[RFC 8725 section 3.1](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1).

The two-argument overload retains its existing HS256/384/512 behavior for
compatibility. Prefer the three-argument overload for new deployments.
`auth.jwtDocumentHs256` / `auth.jwtDocumentHs384` / `auth.jwtDocumentHs512`
bind the selected algorithm in configuration; empty secrets map to 503 and
invalid tokens to a challenged 401.
`examples/jwt-claims-auth.rut` pins HS256 before checking issuer, audience,
expiry and scopes. Signature verification does not replace claims policy.
This adds no algorithm, keyword, dependency, allocation or key-refresh mechanism;
Other asymmetric algorithms remain separate work; configured RS256 verification
and its bounded remote-JWKS profile are described below.

### Static HS JWT secret rotation

The auth module adds `rotatingJwtDocumentHs256`, `rotatingJwtDocumentHs384` and
`rotatingJwtDocumentHs512` over the existing fixed-algorithm Crypto functions.
Each takes singleton Authorization plus trusted current/previous secrets and
returns the first successful signature-verified Json. Empty secrets disable
individual slots; both empty returns 503. Other invalid tokens return a Bearer
401. The existing 32/48/64-byte minimum key lengths and strict JOSE/Base64url/JSON
validation apply unchanged. No token-controlled algorithm or key selection is
introduced. Removing a secret requires reloading/restarting the static snapshot.

Both bounded verifiers run before selecting their optional results. The JSON helper copies each successful
claims value into independent request-arena storage before returning, preserving
the first result across a later unsuccessful verification. Equal keys may retain
two claims copies; the existing per-request JSON budget remains the bound.
Callers must still validate issuer, audience, subject, time and scope. Rotation
does not turn an expired or wrong-recipient signature into an authorized identity,
and these functions publish no matched-key metadata. See
`examples/jwt-secret-rotation-auth.rut`, the independently signed fixture matrix,
and native HTTP verification. No primitive, keyword or dependency is added.

### Public HTTP response cache

Implemented `@cache(ttl: Duration)` on explicit GET routes, using the existing
decorator grammar and route metadata through HIR/MIR/RIR and native artifacts.
The runtime executes route handlers before cache lookup. Each shard owns a
bounded 64-entry, four-way cache with fixed key/response storage, generation
checked fill tokens, and connection-owned copies for asynchronous sends.
Cancelled or invalidated fills cannot publish into reused entries. Cache
namespaces change with configuration installation, including native loads.

The initial policy is anonymous public responses only, conservative request
header variant keys, complete bounded 200/Content-Length responses, and HTTP
freshness/Age accounting capped by route TTL. Credential-bearing requests and
private/cookie responses bypass storage. Forwarded unsafe methods invalidate matching
host entries on the local shard; cross-shard coherence is deliberately absent.
See [the language card](docs/language-card.md#public-http-response-cache-implemented)
for policy limits, syntax and deferred capabilities. HTTP/1 and HTTP/2 both
copy cache hits before scheduling output, and cache routes bypass prebuilt
response shortcuts in both epoll and io_uring. HTTP/1 routes may cache with
validated CORS Set/Remove mutations and `Vary: Origin` Add: entries retain the
raw upstream wire response, and each hit applies the current request's mutation
log before sending. Other mutations, HTTP/2 mutations, and `only-if-cached`
requests with such mutations remain on the existing bypass path.

Cache storage is separated from HTTP policy. `HttpCachePolicy` builds keys,
checks request/response eligibility, accounts for freshness, and serializes
hits. `HttpResponseCache<Store>` coordinates that policy with the compile-time
store contract in `http_cache_store.h`; `HttpCache` selects
`MemoryHttpCacheStore` for the existing transport callbacks. Only the memory
store owns slots, replacement policy, copied keys/values and fill generations.
Store lookup/reservation failure bypasses caching (or returns 504 for
`only-if-cached`); failed publication discards that fill. Cancellation preserves
a previously stored record, while invalidation/discard also remove it.

The current store contract completes inline and forbids blocking I/O. Lookup
views live until the next store mutation; reserve/publish copy borrowed inputs
before returning. Cache hits are copied into connection-owned buffers before
any store mutation. Disk/Redis backends are not implemented: they will require
an asynchronous submission/completion adapter, owned operation buffers,
connection cancellation and a shared namespace/invalidation design. This
refactor adds no language syntax or runtime backend-selection configuration.

### HTTP response compression (`@compress`)

Implemented `@compress` as a built-in route decorator (no new keyword), lowered
as a compact POD `RouteCompressConfig` through AST/HIR/MIR/RIR into
`RouteEntry::compress` and applied on local HTTP/1.1 and HTTP/2 responses.
Supported encodings are `zstd` (vendored `third_party/zstd`), `br` (pinned
`google/brotli`), and `gzip`/`deflate` (safecpp-hardened `rutlang-ai/zlib-ng`),
all using custom pool-backed allocators (`SlicePool` bulk slices) with zero
process-heap `malloc`/`calloc` on the hot path and deterministic reclamation on
`destroy()`.

`http_negotiate_encoding` implements RFC 9110 `Accept-Encoding` negotiation
with `q`-values, `identity` weighting, `*` wildcard, `zstd > br > gzip >
deflate` tie-breaking, and `HttpEncoding::NotAcceptable` when all codings and
`identity` are excluded. Eligible responses emit `Content-Encoding`, weaken
strong `ETag` values to `W/"..."` (falling back to uncompressed if weakening
cannot fit), check every `Cache-Control` field for `no-transform`, and emit
`Vary: Accept-Encoding` (without duplication) on both compressed and negotiable
identity fallback responses. Over HTTP/2, compressed bodies are staged through
`h2_stage_owned_response` (`H2OutboundBodySource::JitDynamic`) and per-stream
compression policy/encoding is preserved across deferred-body and async-timer
suspensions.

`@compress` also supports a typed encoding list `@compress(encodings: [.zstd,
.br, .gzip, .deflate])`: the list must be non-empty and duplicate-free, and is
mutually exclusive with individual `gzip:`/`br:`/`zstd:`/`deflate:` boolean
flags. In `response(..., headers: { ... })` and `Response` mutations
(`resp.set`, `resp.add`, `resp.remove`), standard HTTP response header names
and `Content-Type` MIME types can be written as strongly-typed dot-enums
resolved at compile time to canonical wire strings:

- Header dot-enums: `.contentType`, `.cacheControl`, `.vary`, `.etag`,
  `.contentEncoding`, `.location`, `.server`, `.retryAfter`, `.setCookie`,
  `.contentDisposition`, `.xContentTypeOptions`, `.xFrameOptions`,
  `.strictTransportSecurity`.
- `Content-Type` MIME dot-enums: `.json`, `.text`, `.html`, `.xml`, `.js`,
  `.css`, `.svg`, `.wasm`, `.grpc`, `.octetStream`.

MIME shorthand dot-enums are restricted to `Content-Type` headers, and string
literals remain supported for custom header names and custom media types. See
[the language card](docs/language-card.md#http-response-compression-implemented)
for decorator syntax and defaults.

### Configuration-owned asymmetric public keys

`RsaPublicKey` in `rut_runtime` is a noncopyable configuration resource. It parses
bounded canonical SPKI DER before activation and owns the crypto key independently
of the input view. Its initial RSA profile accepts 2048–4096-bit odd moduli and
exponent 65537; key type, full consumption and canonical encoding are checked.
Loaded owners reject replacement; configuration reload creates a successor and
keeps the predecessor alive until its readers drain. `reset` and destruction
release the resource; parse failure publishes nothing and restores crypto errors.
`RsaSha256Verifier` retains a separate key reference and per-shard mutable BN
and Montgomery scratch. Initialize on the execution shard before it serves
requests, warming crypto thread-local state there. Activation reserves operands and warms full-width public
exponentiation; request verification parses no keys and uses no heap allocation
in the tested pinned crypto implementation. Allocation-hook regression tests
cover supported key widths, accepted signatures and rejected encodings. Never
share a verifier across concurrent shards; destroy/reset only after readers drain.
The fixed profile is RSASSA-PKCS1-v1_5 with SHA-256: exact raw signature width,
representative below modulus, complete canonical EMSA encoding comparison, and
bounded exact-byte input. No request-controlled algorithm selection is exposed.
There is no language surface in this foundation. Asymmetric JWT parsing, static
key integration, ES verification and JWKS activation remain pending.

### Unified CORS policy module

`examples/middleware/cors.rut` defines an ordinary `Policy` struct containing
`origins`, `methods`, `headers`, `exposeHeaders`, `maxAge`, and `credentials`.
A single policy-producing function is passed to the module's `requirePolicy`
chain-before step and `applyPolicy` chain-after step. Attach the chain to the
actual routes and an explicit OPTIONS route returning 204. Validation and
response generation then share the same fields; routes contain no duplicated
CORS literals or handwritten header effects. `examples/cors.rut` demonstrates
two exact credentialed origins. No language keyword or dependency is added.

`requirePolicy` validates configuration before processing a request (503 for
invalid policy), rejects duplicate Origin fields (400), and applies exact origin
membership (403). On OPTIONS it also rejects missing/malformed/duplicate requested
method/header fields (400) and requests outside the configured allow lists (403).
Preflight responses remain local. Methods are case-sensitive, header names use
ASCII case folding, and method/header/exposed-header wildcards are unsupported.
`maxAge` is a decimal seconds string with 1–5 digits (0–99999); using its wire
representation avoids introducing a numeric formatting API solely for CORS.

`httpTokenListAllows(allowed, requested, caseSensitive)` is the reusable low-level
primitive behind the policy. Both inputs must be complete comma-separated HTTP
token lists, optionally separated by SP/HTAB. It validates both complete inputs
before subset matching, rejects empty items and malformed suffixes, and treats
`*` as an ordinary token. Empty/OWS-only lists are valid. Each input is limited to
4096 bytes and 64 tokens; overflow returns false. Matching uses exact bytes for
methods and ASCII case folding for header names. The runtime borrows input views
only during the call and uses bounded stack storage without allocations,
retained state, additional libraries, or I/O.

`applyPolicy` emits exactly the approved incoming origin, or `*` for an anonymous
wildcard policy. It emits credentials only when configured, exposes configured
headers only on actual responses, and emits method/header/max-age fields only
on preflights. Absent Origin requests remain ordinary requests and remove any
upstream CORS fields. Empty exposeHeaders removes upstream exposure. Existing
Vary values are preserved; Origin is appended on actual responses, and Origin,
Access-Control-Request-Method and Access-Control-Request-Headers on preflights.
The response helper independently validates policy and unique Origin before
emitting permission headers, including on explicit local error-status returns
without a before step. Missing, duplicate or unapproved Origin and invalid
policy emit no permission headers. After-only OPTIONS decoration validates the
preflight method, request headers and field uniqueness. Explicit status returns
in guard failure bodies, including before-helper and match-arm guards, also
commit the request-derived chain-after headers. This does not run subsequent
route statements. Runtime-generated failures and guard forward/redirect
terminators retain their existing behavior, except that a policy-free legacy
502 synthesized for an upstream TCP connect failure may carry committed
chain-after headers before any upstream response bytes exist. Policy-free HTTP/1.1
and HTTP/2 ordinary upstream timeouts also commit these headers on their 504 before
response bytes arrive. Custom failure policies and other runtime failures remain
undecorated. CORS is browser
response-sharing policy, not authentication or CSRF protection; see the [Fetch CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol).

`httpOriginListAllows(allowed, origin, credentials)` validates the entire bounded
allow-list before returning an exact match. An empty origin checks configuration
alone. Each allow-list is at most 4096 bytes/32 entries, each origin at most 2048
bytes. Entries use SP/HTAB around comma separators. The origin profile accepts
HTTP(S) DNS/IPv4-style hosts, bracketed IPv6 and optional numeric ports (0–65535),
or the explicit opaque-origin value `null`. It rejects paths, userinfo, query,
fragments, control bytes, empty entries and malformed suffixes even after an
early match. No normalization, regex matching or subdomain matching occurs;
configuration should contain browser-serialized origins. `*` must be the exact
entire configuration string and credentials must be false. Arbitrary request
values are never reflected through wildcard mode. Avoid `null` for sensitive
routes because unrelated opaque origins share that value.

`httpTokenListAllows(allowed, requested, caseSensitive)` validates complete
comma-separated HTTP token lists before subset matching. Each input is at most
4096 bytes/64 tokens. Empty/OWS-only lists are valid; empty items, CR/LF, quoted
values and non-token bytes fail closed. `*` is an ordinary token in this primitive.
Both list helpers borrow views only during the call and use bounded stack
storage without allocations or retained state. Existing single-origin boolean
helpers remain available for manual policies.

Chain-after `Response.set` now also accepts an optional string: a present value
(including an empty string) replaces the field; nil records removal of all
upstream occurrences. Nil never reads the optional payload. Ordered effects,
capacity limits and wire validation are unchanged. Chain-after mutations commit
on normal terminators and explicit guard status returns; runtime-generated
failures still do not commit them. The policy-free legacy upstream-connect 502
may serialize already-committed mutations without changing mutation commit state.
`add` still requires a non-optional string. This general primitive lets the CORS module omit
credentials/preflight/exposure headers without adding conditional effect syntax.

On routes with explicit event waits, a two-arm HTTP race or a `for` loop,
HIR and MIR store up to 16 ordered chain-after header effects by expression
index. Keeping these indices separate from route locals preserves the
bindings of race arms and loop iterations.
Lowering emits the effects at each marked response terminator, including
nested decision leaves and explicit guard status returns. Only the selected
path evaluates the request-derived values. A yield leaves no pending header
mutations or borrowed header pointers in the continuation. Cancellation before
that terminator discards the request without running the effects.
Expressions that require ordered evaluation or another suspension remain
unsupported. See [wait-chain-after.rut](examples/wait-chain-after.rut).

For static array and bounded range loops, only a response exit runs the
chain. An early return or forward inside a nested loop selects that exit.
An explicit status rejection inside a timer branch also commits the headers,
even when MIR constructs the guard failure block directly. A back edge,
`break`, `continue` or suspended `httpCall` leaves the header log untouched.
If the loop finishes normally or has no iterations, the later route exit
runs the chain once. See [loop-chain-after.rut](examples/loop-chain-after.rut).

An HTTP route with guards may mutate a local Response's headers dynamically
in the final mutation sequence immediately before returning the builder.
After the first dynamic mutation, the sequence uses the bounded MIR block
effect list. Lowering emits it only in the block reached after all guards pass.
Guard failures never execute this sequence, even when a header value refers to
a guard-bound string. Static header values folded into the builder also apply
only to its return. This form excludes waits, loops, fallible bindings and
chain-after effects.

### Fixed-key RS256 compact JWT decoding

`jwt_rs256_decode` is a bounded native resource-server primitive using an
already activated shard-local `RsaSha256Verifier`. The caller selects the trusted
key; protected-header key hints cannot change it. Only RS256 compact JWS is
accepted, with strict unpadded base64url, a protected object header up to 1024
bytes, and object claims up to 8192 bytes. Unsupported `crit`/`b64` extensions and
duplicate decoded member names are rejected. The exact encoded signing input is
verified before decoding/publishing claims. Claims validation remains a separate
mandatory authorization policy (`jwt_claims_valid`), including issuer, audience,
clock and subject requirements.

Caller-provided JSON workspace and output preserve shard ownership and avoid
request allocation. Success returns a document borrowing that output; failure
sets length to zero and invalidates the document so no stack header view escapes.
Output must not alias token or JSON workspace. No language API, key lookup or
network operation is added in this slice.

### RS256 verification with claims policy

`jwt_rs256_validate` composes the fixed-key decoder with the strict
`jwt_claims_valid` resource-server profile. It publishes the output length and
claims document only after both checks succeed. Require a nonempty string
subject, an exact caller-configured issuer and audience, integer expiry strictly
after the caller's positive Unix time, and optional integer nbf/iat no later than
that time. Audience arrays use the same strict existing claims policy; clock
skew is zero. The caller remains responsible for obtaining a trusted clock and
applying scopes, revocation and replay policy.

Every failure, including a valid signature with rejected claims or invalid
policy configuration, returns zero output length and an invalid document.
Decoded bytes in caller storage remain unspecified on failure and must not be
used. Issuer/audience storage must not overlap output or JSON workspace. The
verifier and workspace remain shard-owned, with no new language surface or
network access.

### RS256 issuance and controlled reissue

`jwtIssueRs256` and `jwtReissueRs256` use the existing bounded resumable
request protocol and a per-shard signing worker. A single process-start key
is loaded from a private file, shared immutably with the workers and identified
in the compiled policy only by `kid`. Direct issuance requires an already
authorized subject. Reissue verifies the source using the complete configured
RS256 policy, rejects confirmation-bound tokens, projects only its subject,
requires every target scope in the source, and caps expiry at the source
expiry. Both generate a fresh random `jti`, enforce a bounded deadline and
check expiry again before publishing request-owned output. The fixed policy,
key constraints, cancellation and operational limits are documented in
[RS256 issuance](docs/jwt-rs256-issuance.md).

### Fixed-profile native HS256 JWT issuance

`jwt_hs256_issue` emits a compact HS256 token for exactly `sub`, `iss`, `aud`,
`iat` and `exp`, with the fixed `{"alg":"HS256","typ":"JWT"}` protected
header. The caller supplies a nonempty trusted subject, issuer and audience,
the current positive Unix second, a TTL from 1 through 86400 seconds, an HMAC
key from 32 through 4096 bytes, and caller-owned output storage. Addition is
checked before computing `exp`. The key minimum follows RFC 7518 section 3.2.

Claim strings must be nonempty valid UTF-8; NUL and ASCII controls are rejected,
while quotes and backslashes are JSON-escaped. The fixed JSON payload is at
most 8192 bytes and compact output at most 11004 bytes. The issuer writes only
to caller storage, uses the existing pinned SHA-256 HMAC C ABI, and retains no
input or output views. Output length is zeroed on failure; output bytes are
unspecified. Output storage must not overlap the key or claim inputs, and the
length must not overlap those spans or the output buffer. The Rut/JIT
`jwtIssueHs256(subject, issuer, audience, key, ttl)` builtin uses this five-claim
profile, samples realtime once, and stores successful output in the request-owned
JSON arena. `Crypto.issueJwtHs256` is the qualified wrapper. The optional
`auth.jwtForIdentityHs256` helper copies `identity.consumerId` into `sub`;
Identity values carry no provenance, so use that helper only after successful
authentication.

The native `jwt_hs256_issue_with_id` API adds exactly one caller-provided
`jti` string under the same bounds and validation. The Rut/JIT wrappers for
this six-claim profile are described below. Neither native API adds arbitrary
claims, key identifiers, algorithm selection, dependencies or request allocations.

`jwt_hs256_issue_with_id` and the Rut/JIT
`jwtIssueHs256WithId(subject, issuer, audience, tokenId, key, ttl)` operation
emit the same fixed profile with exactly one additional `jti` string. The ID
uses the same UTF-8 validation, escaping and payload bound as other claim
strings; the caller owns ID generation and uniqueness. `Crypto.issueJwtHs256WithId`
is the qualified wrapper, and `auth.jwtForIdentityHs256WithId` copies the
identity consumer ID into `sub`. Call the identity helper only after
authentication. Static two-ID revocation checks remain a configuration
snapshot and do not provide live revocation or replay protection.

`jwt_hs256_issue_with_id_and_scope` and the Rut/JIT
`jwtIssueHs256WithIdAndScope(subject, issuer, audience, tokenId, scope, key, ttl)`
operation emit exactly seven claims: `sub`, `iss`, `aud`, `jti`, `scope`, `iat`
and `exp`. Scope follows the OAuth list grammar `scope-token *( SP scope-token )`:
one or more nonempty ASCII tokens separated by exactly one ASCII space. The
shared bounded parser also serves `jwtHasScope`; leading/trailing/repeated
spaces, quotes, backslashes, controls and non-ASCII bytes are rejected. Order
and repeated token values are preserved exactly, without trimming or sorting;
permission checks still compare one complete, case-sensitive token. A single
scope retains its previous token bytes and signature. The full escaped payload
remains bounded to 8192 bytes. The scope list is issuer-provided trusted
configuration, not request input.
The identity helper is available only as a convenience after authentication;
`Identity` itself carries no authentication provenance. Consumers should
verify signature and issuer/audience/lifetime, check static ID revocation, then
authorize the scope. Wrong scope is 403; invalid signature or claims is 401.

The runnable issuer and receiver examples are split between
`examples/jwt-issue-auth.rut` and `examples/jwt-scope-authorization.rut` so each
stays within current module limits. Configure both with the same `JWT_ISSUER`,
`JWT_AUDIENCE` and `JWT_ISSUE_KEY`; the issuer listens on port 8080 and receiver
on 8081. Keep trusted `JWT_ISSUE_SCOPE` and static revocation IDs configured
for their respective handlers.

### Fixed RS256 public JWK configuration

The native configuration-only `RsaPublicKey::load_rs256_jwk` imports one public
RSA JWK into the existing owning key object. This deliberately restricted profile
requires `kty: "RSA"`, `alg: "RS256"`, minimally encoded unpadded base64urlUInt
`n`, and `e: "AQAB"` (65537). It retains the DER loader’s 2048–4096-bit odd
modulus bounds. Optional `use` must be `"sig"`; optional `key_ops` must be
exactly `["verify"]`. RSA private parameters, duplicate decoded JSON names,
noncanonical integers and inputs above 8192 bytes are rejected. A loaded owner
cannot be replaced without reset, and does not borrow the JSON input.

Unknown metadata is ignored and never establishes trust: no `kid` selection,
certificate processing, URL fetching, JWK-set handling or JWKS refresh occurs.
The caller must supply trusted configuration. Import allocates only during
configuration; request verification continues through the existing shard-owned
verifier. The configured RS256 integration below supplies the Rut/JIT
authorization surface around this native importer.
The representation follows [RFC 7518 §6.3.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.3.1)
and the usage fields follow [RFC 7517 §4](https://www.rfc-editor.org/rfc/rfc7517.html#section-4),
with the stricter mandatory algorithm policy described above.

### Trusted configuration selection from JWK Sets

`RsaPublicKey::load_rs256_jwks` selects one key from a trusted, locally supplied
JWK Set by an explicitly configured, case-sensitive `kid`. Input is bounded to
8192 bytes and 16 key objects. Every entry must have a nonempty decoded string
`kid` of at most 128 bytes; duplicate decoded IDs anywhere in the set reject
the whole configuration, including duplicate IDs unrelated to the selected key.
Unknown IDs fail without fallback. Selected keys must pass the fixed public
RSA/RS256 importer; unselected objects need only satisfy the ID constraints and
may represent other algorithms. The whole set is checked before publication.

This is configuration work with independent key ownership, not request-driven
selection or remote JWKS retrieval. Token header hints cannot trigger import,
fetching, fallback or refresh. Rotation still requires preparing a replacement
configuration generation and draining readers of the old generation. No Rut/JIT
key API or live JWKS lifecycle is added.

### Native Standard Webhooks symmetric profile

`standard_webhook_valid` authenticates singleton webhook ID, timestamp and raw
body bytes using the fixed HMAC-SHA256 `v1` profile. Its trusted key is decoded
configuration bytes; request version tags never change algorithms or establish
trust. A caller-provided positive Unix clock enforces an inclusive 0–300-second
past/future window. Timestamp parsing is overflow-safe canonical positive i64.

Bounded ID/signature/body parsing, complete signature-list validation and
constant-time MAC comparison reject malformed or tampered inputs. Existing
stack hash contexts now accept up to 16 borrowed spans through
`hash_digest_parts`, so signed metadata and a binary body need no concatenation
allocation. All views remain synchronous and shard-local. No language API,
network call, dependency or replay cache is introduced. Callers reject duplicate
HTTP fields, provide endpoint-specific strong keys, and durably deduplicate
verified IDs before side effects. See [auth coverage](docs/auth-coverage.md) for
wire-profile bounds, fixtures and remaining acceptance work.

### GitHub Webhook secret rotation

`auth.rotatingGithubWebhook` adds a current/previous window to the existing
GitHub-specific signature policy. Both slots verify the same original body and
singleton `X-Hub-Signature-256` value using the fixed `sha256=` prefix and full
lowercase hexadecimal SHA-256 digest. There is no bare-HMAC or SHA-1 fallback.
Empty keys disable slots; Consumer and both credential IDs remain nonempty.
Both disabled slots or missing metadata returns 503; failed verification returns
401. Both verifiers run, and current wins a tie. Removing the previous key and
activating a new static configuration revokes that slot.

The returned Identity uses only configured Consumer/credential IDs and method
`hmac`. Existing synchronous, bounded crypto helpers preserve exact empty and
binary body bytes. No primitive, keyword, dependency or mutable registry is
introduced. Verify before interpreting JSON; payload signatures alone do not
establish delivery uniqueness, freshness or authenticated delivery-ID binding.
Durable replay protection remains separate acceptance work. See
`examples/github-webhook-rotation-auth.rut` and independent signed JIT/native
HTTP fixtures.
HTTP/1 body-reading handlers retain their existing admission behavior: chunked
requests receive 400 before handler invocation. This policy adds no streaming
body signature support.

### Static Consumer groups

The imported `auth` module provides `ConsumerGroups(consumerId: ..., first: ...,
second: ...)`, `requireGroup(identity, required, first, second)`,
`requireAnyGroup(identity, firstRequired, secondRequired, first, second)`, and
`requireAllGroups(identity, firstRequired, secondRequired, first, second)`. Supply a
verified `auth.Identity` and trusted static membership records. This bounded
policy maps two distinct Consumers to up to two exact, case-sensitive groups
each. Empty slots disable membership. Unknown Consumers and missing membership
receive 403; invalid configuration receives 503. Replacing the trusted snapshot
revokes membership. Client identity/group headers never populate the registry.
`requireAnyGroup` accepts membership in either required group, while
`requireAllGroups` requires both distinct groups in one record belonging to the
same Consumer; equal required names are invalid configuration (503), while
`requireAnyGroup` permits equal names. Groups cannot be combined across
Consumers. See
`examples/consumer-group-auth.rut` and `examples/consumer-group-all-auth.rut`
(relative to the repository root).

The same bounded registry supports explicit group denials:
`denyGroup(identity, denied, first, second)` rejects one group, and
`denyAnyGroup(identity, firstDenied, secondDenied, first, second)` rejects either
group. Both return the original verified identity only when its Consumer is
registered and none of its configured memberships matches a denied name.
Unknown Consumers fail closed with 403; registered Consumers with empty
membership slots may pass the deny policy. Matching remains exact and
case-sensitive. Empty denied names, empty/duplicate Consumer IDs and duplicate
nonempty memberships in either record fail configuration validation with 503,
including records unrelated to the presented Consumer. Repeating a denied name
is valid. Authenticate before applying these functions, then chain deny before
allow: membership in an allowed group cannot override a preceding denial.
Anonymous Consumers must be explicitly registered to pass a deny policy. This
uses ordinary Rut functions and the existing snapshot; it adds no registry,
client-header-derived membership or new language syntax. See
`examples/consumer-group-deny-auth.rut` and the JIT negative matrix.


### Configured RS256 resource-server verification

`jwtVerifyRs256(token, policy) -> Json?` accepts an unwrapped token and a
compile-time JSON policy string (literal, constant, or resolved `env`). The
policy has exactly four members: `issuer`, `audience`, `kids` (explicit approved
key IDs), and `jwks` (a public JWK Set object). Invalid configuration fails
compilation/loading, including missing approved keys and duplicate decoded names.
The configured issuer and audience bind every approved rotation key to one trust
domain. No token-supplied URL, JWK, algorithm fallback, or unknown-key fallback is
used. RSA profile and compact-JWS bounds are specified in the language card.

The frontend normalizes policy arguments to literals. Configuration inventory
copies distinct policies into `RouteConfig`; each program owns a separate
`Rs256Policies` sidecar. Public keys load before publication; preallocated
verifier rows activate on their own shard before accepting requests or adopting
a reload. Failed or unactivated rows publish no claims. Request helpers read
only `ConnectionBase::request_config`, so suspended old requests retain the
matching generation through the existing RCU lifetime. Destroy after readers
retire; no global mutable key registry or request-time key parsing is involved.
Native artifacts serialize owned policy bytes and reconstruct key owners after
the compiler exits; crypto pointers and mutable shard workspaces are excluded.

Successful verification requires a protected approved `kid`, exactly RS256,
valid signature, nonempty `sub`, exact issuer/audience, integer `exp`, valid
optional `nbf`/`iat`, and a positive Unix clock with zero skew. The result is the
verified claims object with ordinary request-arena Json lifetime. Existing
`jwtHasScope` can then authorize it. `auth.jwtIdentityRs256` checks the requested
scope before mapping subject to Identity; its credential ID names trusted
configuration rather than a token claim. Static key rotation/revocation uses
configuration replacement. Remote JWKS refresh, OIDC discovery/login, token
revocation lists and replay tracking remain separate capabilities.


### Configuration-owned RS256 token revocation

The existing `Crypto.jwtRs256(token, policy)` static resource-server policy also
accepts optional `revokedJtis` and `issuedAfter`. No new keyword or verification
builtin is introduced. `revokedJtis` holds at most 64 distinct nonempty IDs of
at most 128 decoded UTF-8 bytes each; its presence (even an empty array) requires
a nonempty bounded string `jti`. Compare exact decoded bytes only after signature
and issuer/audience/time validation. `issuedAfter` is a positive i64 Unix second
and independently requires integer `iat > issuedAfter`; future `iat` remains
invalid. Invalid types, bounds, duplicate decoded configuration IDs or duplicate
JSON names reject the configuration. Omitting both controls preserves the existing
profile. The complete policy text still has the 8192-byte limit.

Revocation data belongs to the immutable configuration owner and is applied by
the shared runtime verifier for JIT and native handlers before claims publication.
Failure clears document validity/source/node count and output length. Verification
uses caller scratch and no additional allocation. A replacement RCU generation
changes revocation without removing signing keys; old in-flight readers keep their
original trust policy. Distribute and persist the source configuration explicitly:
this is snapshot revocation, not a mutable cross-shard/node store, replay prevention,
OAuth revocation/introspection or remote JWKS refresh. See the language card for
the executable contract and the auth ledger for remaining work.



### Configuration-owned remote JWKS refresh

An optional `remoteJwks` object with eight required fields extends the existing static RS256
and ES256 policies without a new language keyword, dependency or handler ABI.
See the language card for exact syntax and bounds. A fixed IPv4 endpoint, CA file,
certificate hostname and origin-form path define a trusted TLS GET. No Token
field selects endpoints/algorithms or triggers refresh. Initial JWKS keys only
establish the approved kid inventory in remote mode; with opt-in `admitNewKids`
that bootstrap inventory may be empty and the first authenticated set installs
matching-algorithm keys. No token verifies before the first authenticated
successful fetch.

`HttpsFetch` is a reusable bounded cold maintenance task. It reuses the pinned
OpenSSL client, HTTP response parser and chunk decoder. Its connection proceeds
through function-pointer callbacks with nonblocking sockets and no readiness
waits; each maintenance call makes at most 16 steps. It owns all buffers and has
no outstanding kernel buffer references, so cancellation closes its socket/TLS
session directly for both epoll and io_uring. The public TLS interface uses opaque
crypto handles, keeping OpenSSL headers out of configuration-only compiler units.

`Rs256Policies` and `Es256Policies` allocate remote workspaces before publication.
Both use the same strict endpoint parser and bounded HTTPS transport; their
approved key material and verifier banks remain algorithm-specific. Each shard
loads its own TLS context at activation, then polls maintenance between handler
batches.
A fresh response imports only configured kids and warms a separate verifier bank
before swapping the shard-local active bank. Verification is synchronous and
retains no key references; published Json payloads remain request-owned. No active
verifier is destroyed while a handler is executing. Static policies retain their
existing verification path and do not read an additional maintenance clock.

The HTTP profile accepts bounded 200 JSON/JWK-set responses with unambiguous
length, chunked or authenticated close framing. Wrong certificates, redirects,
compression, ambiguous/truncated/oversize messages and invalid keys never publish.
A valid empty trusted-key intersection immediately removes prior keys. Failed
refreshes preserve the last cache only within its monotonic maximum age; they do
not renew it. Missing/expired caches and failed clocks reject. Refresh cadence and
total connection timeout are explicit bounded configuration, independent of
untrusted Cache-Control and token traffic.
Optional `remoteJwks.retrySeconds` is a strict integer in 1–3600, defaulting to
`refreshSeconds`. RS256 and ES256 schedule successful activation, including an
empty trusted set, from completion plus the refresh interval. Every failed
attempt, including setup and key-import failures, schedules from completion plus
the retry interval. Deadlines saturate on overflow. Existing invalid-clock
handling cancels work and clears freshness; retry never renews last-success or
maximum key age. Attempt timeouts still span DNS, metadata and key-fetch stages
from their start. Optional `dnsTimeoutSeconds` and `discoveryTimeoutSeconds`
can shorten those stages without changing the outer deadline or permitting
failover on timeout. Optional `maxRetrySeconds` caps exponential backoff and
`maxRetryAfterSeconds` can honor bounded authenticated key-server throttle hints.
There is no jitter or request-driven fetch.

Optional Boolean `remoteJwks.conditionalRequests` enables bounded authenticated
ETag revalidation for both algorithms. Strong quoted ASCII tags (at most 128
bytes) commit atomically with accepted 200 key/empty-set activation and bind to
its selected address. Same-address initial-candidate GETs may send the owned tag
only before hard expiry. Changed addresses and failover are unconditional. A
bodyless 304 must repeat the exact sent tag and complete while the cache remains
fresh. It preserves verifier banks/empty state and renews successful age/cadence.
Cold/expired caches need a full 200. Malformed validators or ineligible 304s fail
without renewing age. Missing ETag on accepted 200 clears prior state.
Optional Boolean `conditionalDiscovery` lets a separate same-initial-address
strong ETag revalidate previously accepted discovery metadata before
`maxAgeSeconds`. The discovery path and TLS identity remain configuration-owned.
Optional `discoveryAddress`/`discoveryPort`/`discoveryServerName`/`discoveryCa`
move the discovery GET to a separately trusted fixed TLS origin; it does not use
the JWKS DNS resolver or allowlist, and the metadata's `jwks_uri` must still
match the main configured endpoint.
A successful discovery 200 or matching 304 may commit its own validator before
keys are fetched, and cannot renew key age. Optional `discoveryCacheSeconds`
skips discovery while the last proven metadata is fresh for the same initial
address. It never skips key acquisition. Discovery proofs are single-entry,
shard-owned and discarded on cancellation, clock reset or configuration
retirement. See [the exact contract](docs/jwks-discovery.md#conditional-key-refresh).

Both event-loop implementations poll this same task; the specialized epoll/kqueue
loops use the same maintenance hook. Config replacement cancels the retiring shard's
fetch while preserving its RCU-owned keys for existing readers until expiration;
shutdown/destruction close resources. No blocking DNS/network operation, request-
time key parsing, coroutine, virtual dispatch, external HTTP client library or
cross-shard mutable cache is introduced. HTTP/2 origin fetching and distributed
refresh coordination remain outside this bounded profile.

### Native password-storage foundation

The native C++ `password_hash`/`password_verify` APIs implement one fixed,
versioned PBKDF2-HMAC-SHA256 storage profile using existing stack-only HMAC:
600,000 rounds, a random 16-byte salt and a 32-byte key. The preferred native
overload generates the salt via the OS CSPRNG, using a single nonblocking
`getrandom` read on Linux or `getentropy` on macOS; entropy error/interruption
or short read fails closed without writing output. Trusted callers may still
supply an explicit salt.
Passwords are exact nonempty bytes up to 1024 bytes; output is a strict
123-byte ASCII record. Derived keys and HMAC scratch are cleansed, with
constant-time key comparison. This adds no language surface or dependency.
These deliberately slow synchronous APIs belong off the shard event loop.
The following sections define worker ownership and Rut integration; user
persistence and account/password lifecycle remain future work; Basic auth retains its existing
static credential contract. See [auth coverage](docs/auth-coverage.md#native-password-storage-primitive)
for the full format, ownership, validation and failure contract.

### Bounded native password worker

`PasswordWorker` owns a pthread and eight fixed-capacity job/result slots. One
shard producer copies credentials and exchanges state via acquire/release
publication; worker-local copies are wiped before a result is published or a
cancelled slot is released. No request views or connection pointers cross
threads. Owner/slot/generation tokens reject stale and foreign operations,
including after restart. Cancellation invalidates tokens immediately, skips
pending jobs when possible and discards running KDF results. Completed results
retain capacity until consumed or cancelled. Lifecycle start/stop run outside
active shard use; stop joins the active KDF and wipes all slots. No heap or
mutex waits are added to submission/poll/cancel. The worker uses one-millisecond
idle polling and a nonblocking completion pipe. `PasswordRequest` supplies
monotonic deadline checks (including completed-but-expired success), terminal
result consumption and explicit close/reload cancellation. The producer drains
notifications before polling adapters; worker stop joins before closing pipe
ends. No connection/request pointers cross threads. Gateway timer suspension and
reload-safe shard ownership are described below. See the auth ledger for exact
lifecycle and limits.

### Optional native HTTP/1 password bridge

A caller-owned `PasswordGateway` may be bound to the shared loop before run.
Trusted native handlers use `verify_password_for_request` under an invocation-
local binding and yield the existing Timer kind while Pending (at most 10 ms,
clamped to the original deadline). Worker entries use connection ID plus handler
generation and copied input. Non-Timer terminal dispatch, timer scheduling
failure, new request generation and the CRTP close path cancel abandoned work.
POD TLS bindings are saved/restored across nested handler calls; no connection
layout or packed handler ABI changes. Service ownership is independent of RCU
configuration lifetime and remains with the loop's caller. Native HTTP/2 support uses a stream-specific binding and the existing single
async slot as described below. Compiled Rut routes can require this service and activate it automatically
as described below. See the auth coverage ledger for the lifecycle
contract and disconnect-observation limits.

### Native HTTP/2 password stream ownership

HTTP/2 dispatch and resume bind the live client stream ID for the native
password helper. The service uses a protocol-tagged 64-bit key to keep stream
IDs distinct from HTTP/1 request generations. A competing stream is refused
before it can reset shared handler slots or displace the async owner's task.
A stream-scoped guard retains work only for successful Timer suspension/re-arm;
all other exits cancel that exact stream key. RST_STREAM cancels only its own
task, and connection close/free cancels the connection's entire task set. The
existing one-suspended-stream and RCU epoch contracts are preserved without
new connection fields or handler ABI values. The bounded Rut header prefix uses the same native service and stream binding.

### Rut password prefix and automatic shard ownership

`passwordVerifyHeader(header, record, timeoutMs) -> i32` uses a canonical
compile-time policy and a singleton request header. Only the first direct route
`let` may initialize from it; explicit waits in that route are rejected. Pending
returns an existing Timer yield (state zero, at most 10 ms), re-entering only
constants before polling the original job. No later effect runs before the
terminal result. Success/rejection/unavailable/deadline map to 1/0/-1/-2.
The RIR verifier and codegen independently validate the single entry prefix,
argument/result types, canonical policy and absence of backedges into it.
Parse/time scopes are released on the early suspension return. There is no new
keyword, handler ABI, dependency or synchronous shard KDF.

Compiled route metadata activates one embedded eight-slot `PasswordGateway` per
requiring shard. Startup and first requiring live reload prepare it on the
control thread; a service mailbox is published before its config. The consumer
exchanges config first, then service, and binds the service before config
adoption. Join drains leftover mailboxes. Service lifetime spans reloads,
retired RCU readers and stop/join; shutdown joins and wipes it after loop
termination. Native artifact version 16 preserves the requirement and uses the
shared helper relocation allowlist. Hash provisioning stays native/offline;
user persistence, password lifecycle and persistent sessions remain separate work.
See the language card and auth coverage ledger for the transport and limits.

### Fixed-account password-to-JWT composition

`auth.passwordIdentity` maps only terminal success `1` to a configured Identity;
rejection `0`, deadline `-2` and other/unavailable states become 401, 504 and 503.
Empty consumer/credential IDs fail closed. This pure Rut function carries no
provenance for arbitrary caller-supplied integers or constructible identities.
The shipped login example calls it immediately after the password prefix.

A process-shared peer-IP route decorator meters admission before the KDF. After
success, existing UUID and HS256 issuance helpers create a fresh jti and a
300-second token with a trusted subject, issuer, audience and scope. Token
responses disable caching; protected access pins HS256 and checks claims,
maximum age/lifetime and scope. This composes existing language/runtime behavior
without a new keyword, dependency or synchronous shard operation. Two-shard TLS
regressions use native-loaded code after source/import deletion on both backends.

The account is a compile-time configuration snapshot. Durable user storage,
registration/reset/change, account lockout, refresh/logout and session/revocation
persistence remain separate work. Password replacement does not invalidate
already-issued tokens by itself.

### Offline password provisioning command

`rut-password` links the existing native password/crypto implementation without
LLVM or a C++ standard/ABI runtime. It is available with JIT disabled and applies
the existing static-runtime link option. Passwords enter only through stdin;
interactive mode suppresses echo, handles configured erase/kill/EOF keys, and
restores terminal attributes after normal, error or caught cancellation exits.
Redirected input preserves 1–1024 exact bytes. Fixed stack scratch is cleansed.
Hashing remains off-shard.

Optional record files are newly created in a protected caller-owned directory.
A 0600 same-directory temporary record is synced, closed and atomically linked
into an absent destination, then unlinked and the directory synced. The target
is never replaced; publication/sync errors remain explicit, including a completed
record whose final cleanup or directory sync failed. Verification reads only a
bounded canonical regular record, without following final symlinks. These are
offline provisioning files, not a mutable account registry or session database.
See the provisioning guide for exact input, exit, persistence and cleanup limits.


### Configured ES256 resource-server verification

`jwtVerifyEs256(token, policy) -> Json?` and `Crypto.jwtEs256(token, policy)`
accept the same trusted compile-time four-field policy shape as RS256: `issuer`,
`audience`, approved `kids`, and a local public `jwks`. Optional `revokedJtis`
and `issuedAfter` have the same immutable snapshot semantics. Optional
`remoteJwks` uses the bounded authenticated HTTPS refresh contract above,
including its eight endpoint fields, approved-kid intersection and maximum age.
Remote mode rejects tokens until the first successful authenticated fetch;
selected keys must satisfy the ES256 public JWK profile below.

Approved keys require `kty=EC`, `alg=ES256`, `crv=P-256`, and canonical unpadded
base64url `x`/`y` coordinates of exactly 32 bytes each (including leading zeros).
Optional `use`/`key_ops` must be `sig`/`["verify"]`. Private parameters, invalid
points, wrong curves/algorithms, missing approved IDs, duplicate decoded keys
or IDs, and malformed policies fail compilation/loading. At most 16 approved
keys and 8192 policy bytes are accepted. No token header imports a key or URL.

The protected header requires exactly ES256 and a configured `kid`. Compact
JWS parsing retains the 1024-byte header / 8192-byte claims bounds and canonical
base64url rules; `crit` and `b64` extensions reject. Signatures are the 64-byte
JOSE `R || S` form, with both integers in 1..n-1. DER signatures reject. Both
mathematically valid S representatives are accepted; signature bytes are not a
replay/session identifier.

Verification applies the existing resource-server claims rules before publishing
Json: nonempty `sub`, exact issuer/audience, integer future `exp`, valid optional
`nbf`/`iat`, and a positive Unix clock with zero skew. Use the existing lifetime
and scope/group helpers for additional policy. `auth.jwtDocumentEs256` returns
verified claims or a challenged 401; `auth.jwtIdentityEs256` additionally checks
scope (403 on insufficient scope) before publishing method `jwtES256` and the
trusted credential ID. Duplicate Authorization fields fail closed through
`req.authorization.or("")`. See `examples/jwt-es256-auth.rut`.

Initial key parsing occurs before configuration publication; remote replacements
are parsed during shard maintenance, never during token verification. Each shard
activates its own preallocated and warmed curve/bignum workspace before
accepting or adopting that configuration. There is no lazy request-time initialization. Failed rows
remain unavailable. Configurations and request-owned Json follow the existing
RCU/arena lifetimes. Local key removal and revocation require configuration
adoption; remote key removal takes effect at the next successful refresh.
In-flight readers keep their generation and its cache expiration. Native artifact
version 17 serializes owned policy bytes and reconstructs keys after compiler
exit; mutable crypto workspaces and pointers are never serialized. This adds verification,
not ES256 signing, OIDC, online revocation, persistent sessions or replay state.



### Configuration-owned RS256 explicit token type

`Crypto.jwtRs256(token, policy)` accepts optional trusted `requiredType`. It is a
nonempty string of at most 128 decoded visible ASCII bytes, owned by the immutable
configuration. The shared compact JWS verifier requires an exact decoded match
against protected-header `typ` before publishing claims. Only the signature over
that header and payload together can authenticate the type; neither payload
claims, `cty`, nor HTTP headers can satisfy it. Missing/malformed/mismatching
values and duplicate decoded header names reject. Algorithm and approved-key
selection remain pinned; all existing claims/revocation/time rules still run.

The application policy intentionally uses case-sensitive exact bytes without
media-type aliases or normalization. Omission retains the previous behavior.
Malformed configuration fails loading; failure invalidates document/source/count,
output length and selected kid. The optional native verifier parameter uses the
same bounds, scratch and failure-publication contract. No new language keyword,
builtin, dependency, allocation or mutable shard state is needed. JIT and native
artifacts carry this policy through the existing configuration owner, including
remote-key refresh. See [RFC 8725 section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11)
for explicit typing; this is a bounded application policy, not full OAuth access
token profile conformance or nested-token support.

### Configuration-owned ES256 explicit token type

The trusted `Crypto.jwtEs256` policy accepts optional `requiredType`: 1–128
decoded visible ASCII bytes owned by the existing immutable configuration.
The compact-JWS verifier compares the decoded protected-header `typ` exactly,
with case-sensitive bytes and no media-type aliases/normalization. Missing,
non-string, duplicate or mismatching types reject before claims or identity
publication. Neither payload fields, HTTP metadata nor `cty` can satisfy it.
Signature/algorithm/approved-kid and existing claims/revocation policies still
apply. Omission preserves the original untyped profile.

The optional native `jwt_es256_validate_set` parameter has the same bounded
input, alias, output-clearing and scratch-lifetime contract. Enabled type strings
are validated before use; failure clears selected kid, payload length and document
validity/source/count. Invalid configured values fail loading. `load_jwks` retains
its existing untyped behavior, including after a failed policy-load attempt.

Type bytes follow existing RCU generation lifetimes. Remote-JWKS cache replacement
changes keys, never the configured token type. No new keyword, builtin, dependency,
request-path allocation or mutable cross-shard state is introduced. This implements
a bounded application type policy, not OAuth/OIDC profile conformance or nested
JWT handling. See the language card for exact behavior and the ES256 example.

### JWT client-bound identity policy

The imported `auth.jwtClientIdentity(verifiedClaims, issuer, audience,
allowedClientId, credentialId)` helper adds a fixed client allow policy over
signature-verified claims, using existing typed JSON decoding and claims checks.
It requires the standard nonempty subject/issuer/audience and valid expiry profile,
plus one nonempty string `client_id`, matched exactly after JSON decoding against
the trusted configured client. No client header, `azp`, subject or protected-header
field can stand in for this payload claim. Duplicate decoded JSON names reject.

Success preserves the verified subject in consumerId and configured credentialId
with method `jwt`. Empty configured strings produce 503 when the helper runs;
missing/malformed/empty client claims or invalid standard claims produce challenged
401 `invalid_token`. A valid signed token for another client produces 403. Scope,
group, lifetime and revocation policy remain explicit composable steps. Signature
verification must happen first; `Json` and `Identity` do not carry authentication
provenance enforced by the type system.

The implementation uses an ordinary two-field struct and the existing compiler,
JSON runtime and request arena. It adds no keyword, builtin, C++ runtime primitive,
crypto dependency, mutable state or network call. Configuration remains an immutable
snapshot adopted through the existing lifecycle. This is a static client access
policy using the RFC 9068 `client_id` claim, not complete OAuth/OIDC, sender binding,
a dynamic client registry or replay protection. See the language card and
`examples/jwt-client-auth.rut` for the executable contract.

### Bounded RS256/ES256 JWT access-token resource profile

The ordinary `jwt_access` Rut module composes the existing static or remote
`Crypto.jwtRs256` or `Crypto.jwtEs256` policy with
`jwtClaimsValidWithLifetime`, `jwtHasScope` and exact trusted `client_id`
matching. Its policy must require exactly `at+jwt` or
`application/at+jwt` in the signed protected-header `typ`; no normalization or
payload/header fallback applies. The module additionally requires nonempty
`client_id` (at most 1024 decoded bytes), nonempty `jti` (at most 128 bytes),
and positive bounded `iat`/lifetime claims. It returns challenged Bearer
`invalid_token` 401 for authentication or required-claim failures, 503 for
invalid trusted policy/limits, and 403 for client or scope denial. `requireScope`
accepts one well-formed RFC 6749 token and treats malformed trusted scope as 503.
This is a bounded RFC 9068-inspired resource profile, not complete RFC 9068 or
OIDC conformance, token issuance/login, sender proof, or online revocation.
Tests load native artifacts after source/module unlink on both backends/O0/O2
and H1.0/H1.1/H2, including real signed RSA/EC cross-algorithm rejection. The
remote access-profile tests use ephemeral RSA/EC keys and a local authenticated
origin to cover cold deny, discovery/DNS, approved-key rotation, access-claim
ordering, destination rejection, cache expiry and recovery on both backends.
They do not call live providers. See `docs/jwt-access-profile.md`.


### Static mTLS credential rotation

The ordinary `auth.rotatingPinnedMtlsIdentity` policy takes current/previous
certificate SHA-256 pins, one Consumer ID and two credential IDs. It reuses the
verified connection fingerprint, canonical pin validator and constant-time
comparison. Empty pin strings disable slots; all metadata remains mandatory and
at least one slot must be enabled. Every nonempty slot must validate before
matching either certificate, so a bad secondary pin cannot downgrade to a valid
primary slot. Configuration errors produce 503; missing or unmatched verified
identity produces 403 at the HTTP layer. Mandatory mTLS may reject missing or
untrusted certificates earlier during its handshake.

Success returns the configured Consumer ID, the matching configured credential
ID and method `mtls`; equal pins prefer current. The policy accepts current-only
or previous-only snapshots. It reads no identity from request headers. Remove a
slot and adopt replacement configuration to retire a credential. Existing RCU
readers retain their snapshot; no mutable state or cross-shard coordination is
added. Verified connection fingerprints continue to be checked on each request,
while CA trust remains listener-startup configuration.

The implementation introduces no keyword, builtin, runtime primitive, dependency
or allocation mechanism. TLS verification, fingerprint ownership/reset, HTTP/2
propagation and RCU lifetimes remain the existing runtime contracts. Pin rotation
is separate from certificate issuance, CA reload, CRL/OCSP, timer-based rotation
and distributed revocation. See the language card and rotation example.

### Implemented bounded Forward-auth prefix

`forwardAuthHeader(header, policy, timeoutMs) -> i32` is a direct-route first-let
asynchronous prefix with the same constant-only RIR replay verifier and native
feature requirement as password verification. The strict compile-time JSON policy
pins IPv4, TLS hostname/CA, path and one `X-*` identity response field. It sends a
bounded credential and trusted original method/URI to the fixed HTTPS service;
200 with one valid identity permits forwarding, 401/403 deny, and timeout or
unavailable service fail closed. Successful identity mutation owns its bytes and
replaces client spoofing; credentials are stripped from the forwarded request.
No arbitrary response headers or body are propagated.

Eight owned task slots and one background worker per requiring shard keep TLS
allocation and CA/network work off the request shard. Existing timer yields poll
without extending the original monotonic deadline. Connection generations and
HTTP/2 stream IDs, cancellation on request retirement, worker-owned transport
state and joined shutdown protect reuse/reload lifetimes. The existing shared
asynchronous authentication gateway retains its historical PasswordGateway and
native metadata names; password task admission and callout admission are separate.
The HTTPS parser has an explicit authorization profile; its default JWKS profile
still requires HTTP 200 JSON. See the language card's Forward-auth contract for
bounds and the currently unsupported protocol extensions.

### JWT group authorization composition

The ordinary `jwt_groups.requireAny` and `jwt_groups.requireAll` library helpers
compose the existing exact JWT group checks into a union or intersection of two
configured names. They return the same verified JSON; signature/claims policy
and identity mapping remain explicit in the calling route. The
[language card](docs/language-card.md#jwt-group-union-and-intersection-policies)
defines rejection status, trust boundary and configuration behavior. No syntax,
keyword, runtime ABI, allocation strategy or dependency changes are required.

### Composable bounded HTTPS calls

`httpCall(policy, request, timeoutMs)` is a normal function expression over the
existing optional-Json carrier. Configuration fixes an authenticated IPv4/TLS
endpoint; ordinary Rut code supplies a bounded method/header/body document and
consumes a complete status/header-array/body envelope. It adds no grammar,
plugin runtime, dependency or LLVM dependency to rut_runtime. The language card
specifies the exact admission, framing, UTF-8 and failure limits.

Unlike the constant-only authentication replay prefix, callout handlers have a
request-arena value frame and an immutable request snapshot. Generated code
resumes at the pending call site and loads previously evaluated values; it does
not rerun the route prelude. Compiler lowering retains lexical guard order for
locals and lowers selected callout branches as control flow. Phi inputs are
stored at incoming edges. This preserves request views across H2's initial
stack-built request and subsequent synthesized-buffer parking. Bounded runtime
range loops may make sequential calls with current loop-carried values, and a
terminal two-arm `wait any` statement may race either two `httpCall` arms or one
`httpCall` arm against a positive integer literal `timer(ms)` arm (`1..60000`).
The same callout frame saves live UUID, digest and HMAC results for either
winner. Even when checked arithmetic introduces persistent scalar locals,
RIR lowering skips ordinary event-wait initializer replay for HTTP races.
This keeps the original ID and avoids charging the arena again for the same
digest on resume.

Admission restricts `wait any` HTTP races to two arms without `where` arm
guards, forbids bindings on `timer` arms, requires HTTP `timeoutMs` in `1..60000`,
exposes an optional-Json binding on HTTP arms, caps arm decision trees at
depth 4 / 16 leaf arms per subtree / 8 route decisions ending in terminal
`return`/`forward`/`redirect`, and excludes `wait`/loop/sequential-callout,
time sampling, request mutation, helper, callback, and specialized auth
prefixes. Cache reads and leading writes follow §3.3.6.

Each request has at most 16 semantic dynamic HTTP invocations: sequential calls
and HTTP/`timer` races require 1 remaining invocation, two-HTTP `wait any` races
require and consume 2 before worker submission, and pending repolls consume 0.
Exceeding the remaining budget returns `capacity` on arm 0 without starting any
worker operation. Separate verifier and codegen checks enforce the resume-frame
and control-flow boundaries.

Two-HTTP races reserve 2 of the shard's 8 worker slots atomically and validate
both requests before publishing either; insufficient capacity (`< 2` free slots)
or `invalidRequest` fails on arm 0 without starting either call. Polls inspect
arms in source order (arm 0 wins same-poll ties), consume the winning HTTP
reply once or enter the winning timer arm, and immediately cancel the losing
HTTP arm while discarding any concurrent loser reply. Completed 2xx-5xx exchanges
and `transport` errors make an HTTP arm eligible to win; in two-HTTP races,
per-arm `timeoutMs` expiry cancels both arms and dispatches the timed-out arm
(arm 0 on a tie) with `{"ok":false,"status":0,"error":"timeout"}`. In HTTP/`timer`
races, an expired timer cancels the HTTP call and enters the timer arm, while an
HTTP arm finishing or timing out first enters that arm with its `Json?` envelope.

Each requiring shard owns a fixed-capacity HTTPS worker through the existing
asynchronous-service lifecycle host. Cold worker storage is allocated from the
existing mmap arena, never embedded as a large per-Shard array; request-path
values use slice arenas. A generation/stream fences each task. A per-call
monotonic deadline includes queueing and all network phases; terminal results
are copied into request-owned storage before a slot can be reused. Cancellation
and worker shutdown precede storage release. No response field changes identity,
request routing or downstream output without explicit Rut code.

### JWT group exclusion composition

`jwt_groups.requireExcept` composes positive membership with an explicit excluded
group over the same authenticated JSON document. Positive membership validates
the full groups array before a negative membership result can allow access;
exclusion wins for overlap and identical names. Signature and claims verification
remain mandatory caller responsibilities. The
[language card](docs/language-card.md#jwt-group-exclusion-policy) defines the
fail-closed behavior. No keyword, runtime ABI or dependency changes are needed.

### OPA authorization library and callout frame scope

The ordinary `middleware/opa.rut` library composes `httpCall` with OPA Data API
request envelopes and exact Boolean or structured decisions. Authentication
precedes explicitly selected input construction; undefined/false decisions deny,
and malformed/unavailable decisions fail closed. No OPA configuration syntax or
Rego engine is added. See [the executable contract](docs/opa-authorization.md).

Structured OPA allow decisions can be bound to the expected policy revision,
verified subject, requested resource/action, delegated scope and expiry before
forwarding. The decision fields use the application's trusted HTTPS schema.

MIR reserves 32 blocks for the existing eight route guards, call continuations
and terminal control. The MIR block plan uses a bounded count in [0, 32].
A nonempty reservation starts below capacity. Planning records the first
failed reservation and its source span, and lowering rejects the plan before
using its indices. Match arms share the same test, body, guard and fallback
layout across route shapes. Static loops retain source order for equal
positions and validate relative step offsets before resolving loop targets.

Callout codegen persists only values live across a call,
including arguments reused during polling and edge-specific Phi inputs. Other
values use ordinary LLVM SSA storage. This keeps pure validation/parser work
out of the suspension frame without raising its 8 KiB runtime bound or replaying
earlier effects. Dependency-aware emission supports RIR block IDs that are not
in producer order.


### OAuth2 introspection resource policy

Opaque access-token authentication composes `httpCall` with authenticated RFC 7662
form construction and active/expiry/audience validation. Two ordinary builtins
reuse the existing JSON helper ABI; the runtime implementation uses caller-owned
JSON scratch/output, bounded stack form storage and the existing Bearer/scope
parsers. It performs no I/O or heap allocation itself. Endpoint trust and the
monotonic call deadline remain owned by the existing callout worker.

The ordinary library separates AS/transport errors (503), rejected token metadata
(401) and missing permissions (403). Identity fields are projected explicitly
only after the checks. No cached allow is retained: policy updates or revocation
at the AS are visible on the next request. Required expiry/audience are local
resource policy; optional issuer, subject and issuance time are not fabricated
to make the response resemble JWT claims. See [the contract](docs/oauth-introspection.md).

### Introspection scope composition

The ordinary introspection library offers two-token scope union/intersection
policies after authenticated active/expiry/audience validation. Both configured
single scope tokens are validated with the existing scope parser before OR/AND
membership can succeed; malformed configuration and bounded arena failures fail
closed with 503. Insufficient permission retains the Bearer 403 challenge.
Successful metadata can feed issuer/client binding and subject projection without
changing identity. No compiler/runtime ABI, external dependency or cached allow
state is introduced. See [the contract](docs/oauth-introspection.md#composable-two-permission-authorization).

### Introspection issuer/client binding

The ordinary introspection library optionally binds already validated AS metadata
to exact configured issuer and OAuth client identifiers. The base active/expiry/
audience profile remains unchanged; route policy chooses whether the optional
fields are required. Binding composes with existing scope and subject validation
before identity forwarding, without raising compiler guard limits or adding a
builtin, ABI, dependency or allocation path. See
[the contract](docs/oauth-introspection.md#optional-issuer-and-oauth-client-binding).

### Upstream OAuth service-token acquisition

An ordinary source library composes existing fixed HTTPS calls with the OAuth
client-credentials grant, strict token response validation and explicit upstream
Authorization replacement. Caller authentication, AS service credentials and
upstream tokens have separate ownership. Per-request acquisition avoids adding
cache expiry, refresh or distributed state; existing request arenas and callout
cancellation own temporary secrets. The default-scope helper remains unchanged.
An explicit-scope variant adds `oauthClientCredentialsRequest` through the existing
JSON operation ABI: the source language has no general callable form encoder, and
raw concatenation could turn scope bytes into additional form fields. The native
builder reuses strict scope-list validation and bounded percent-encoding, accepting
1024 scope bytes and 2048 Basic authorization bytes. It preserves order, duplicate
tokens and case; the response policy still checks the route's required granted
scope. The append-only operation preserves previous operation IDs and the generic
C ABI. No keyword or dependency is added. See [the profile](docs/upstream-oauth.md)
for ownership, relative lifetime limits and two-backend native validation.

`oauthClientBasicAuthorization` adds optional-string construction from two raw
configured client credentials, exposed through `oauth_client.basicAuthorization`.
It uses OAuth form encoding for each component before the separating colon and
standard padded Base64. Inputs are 1–256 printable ASCII bytes each, including
space, with a 1530-byte combined encoded bound and at most 2046 header bytes.
Invalid inputs return nil and the wrapper responds 503 before endpoint contact.
The new operation is appended without changing existing IDs or the generic C ABI.
A dedicated raw-result branch copies into the existing request arena and clears
its bounded sensitive scratch. It does not add generic JSON scratch or request
state. Existing pre-encoded entry points are unchanged. The primitive is needed
because ordinary Rut has no callable Base64 or OAuth client component encoder.
See [the raw client contract](docs/upstream-oauth.md#raw-configured-client-credentials).

The existing request builtin also accepts a third string for a single configured
HTTPS resource identifier (RFC 8707). It appends an operation without changing old
operation IDs or the generic helper C ABI. Construction validates bounded URI
syntax and percent-encodes each form field independently under the existing 4096
body limit. The URI is never fetched or used for backend selection. Scope-only
requests remain unchanged. This profile excludes other URI schemes, userinfo,
fragments and multiple resources; it preserves accepted identifier bytes without
normalization. AS issuance and upstream token validation enforce the resource's
audience restriction; the gateway does not infer opaque token validity from the
request parameter. See [the contract](docs/upstream-oauth.md#configured-target-resource).

### Upstream OAuth access-token exchange

A fixed-profile RFC 8693 AS client exchanges a singleton Bearer subject token for
an upstream access token. The bounded constructor shares existing form encoding,
Basic credential validation, scope grammar and HTTPS resource admission. An exact
scope/resource Json policy fits the existing three-argument JSON helper ABI;
unknown/duplicate fields fail instead of exposing arbitrary grant/actor parameters.
Frontend Json typing and strict RIR shapes use an appended operation, preserving
old IDs without a keyword or dependency addition.

Source helpers require an exact access-token issued type before the shared token
metadata policy. The common document policy avoids repeated parsing and stays
within existing function/route guard limits. This does not authenticate arbitrary
JSON. The AS authenticates the service and subject and decides exchange rights;
the upstream enforces audience. Results remain request-owned, with no cached
allow, retries, refresh or persistent revocation linkage. See
[the contract](docs/oauth-token-exchange.md) for protocol bounds and native lifecycle tests.

### Authorization-server revocation client

An ordinary source helper composes the existing bounded token/hint form builder
and fixed HTTPS calls with RFC 7009 status-only acknowledgement. The AS owns
client/token ownership checks and authoritative revocation state; per-request
introspection observes that state without a local allow cache. Gateway timeout
or disconnect does not roll back a possibly committed AS mutation. No automatic
retry, persistent gateway state, grammar or runtime ABI is added. See
[the profile](docs/oauth-revocation.md) and its two-backend native lifecycle tests.

### Bounded source TCP and UDP clients

The implemented client surface is `tcp(policy, timeoutMs)` / `udp(policy,
timeoutMs)`, returning distinct request-owned TcpConnection/UdpSocket handles.
These are ordinary calls, without new keywords, and coexist with the existing
HTTP continuation. The earlier TCP/UDP sketches involving unrestricted runtime
addresses, defer, UDP bind/sendTo, submit/wait and arbitrary parsing loops remain
target designs. The current [net client contract](docs/net-clients.md) is narrower.

Generic runtime transport resolves configured ASCII hostnames through a bounded
worker-owned IPv4 A/CNAME stub (UDP and truncated-response TCP fallback), then
performs nonblocking connect, optional verified TLS,
full send, bounded receive/exact/line reads and connected UDP datagram I/O.
Application framing, commands, authentication and policy belong in ordinary Rut
libraries; no Redis-specific native operation is added. A source Redis RESP2 PING
helper demonstrates this split. Endpoint identity/trust is compile/load-time
configuration, while send payloads and bounded read counts may be dynamic.
DNS shares the open deadline, validates response ID/question/owners, bounds
packets/records/aliases, caches positive answers by TTL and configuration epoch,
and retires expired idle transports. It does not replace TLS server identity.
Resolver policy and remaining limits are specified in the net client contract.

Opaque source handle types lower to owner/generation-validated scalar tokens.
A bounded worker owns descriptors, TLS contexts and surplus input independently
of request memory. The shard only copies commands/results and yields through
existing continuations. Handler scope retains sessions on pending outbound calls
and cancels them on terminal exits; reset and shutdown retain their existing
request-generation lifecycle. TCP remains a stream and UDP remains datagrams,
including empty-message and oversize/truncation semantics. Dynamic response Bytes
locals reuse bounded body serialization. Pooling across requests, richer result
errors, general byte parsers and message subscriptions remain follow-ups.

### Read-only Bytes subscripts

`bytes[index]` is a custom, read-only subscript on an unwrapped `Bytes` receiver
and an unwrapped `i32` index. It yields `i32?`: present values are unsigned raw
octets 0–255, and negative or out-of-range indices yield nil. Positions start at
zero; NUL yields a present zero. Lookup does not decode UTF-8, allocate storage,
perform I/O or change the last network error. The receiver and index are
evaluated once, receiver first. This follows Swift's custom-subscript syntax
and optional-result model; Bytes is not an alias for Swift's Array or Data.
Array/string indexing, range subscripts, mutation and user-defined subscript
declarations remain absent.

The parser retains receiver/index operands, and analysis requires exact Bytes
and i32 source types before lowering a checked optional scalar intrinsic through
the existing expression pipeline. Code generation checks the bounds before
forming/loading the address and zero-extends the selected byte. JIT and native
artifacts share this lowering, including HTTP request bodies, WebSocket payloads,
helper-produced byte values and TCP/UDP results retained across continuations.

### Built-in Bytes integer reads

Bytes exposes built-in big/little endian methods such as `bytes.readU16BE(offset)`;
no import, new keyword or external dependency is required. The methods expose unsigned
16-bit reads as optional i32, unsigned 32-bit reads as optional i64, signed
16/32-bit reads as optional i32, and signed 64-bit reads as optional i64. Signed
decoding uses two's complement; unsigned 32-bit values use i64 so the entire
0–4294967295 range remains representable.

Each method requires an unwrapped Bytes receiver and one unwrapped zero-based
i32 offset. Negative offsets and incomplete fields yield nil. Code generation
checks `length >= width` and `0 <= offset <= length - width` before forming or
loading addresses, then assembles octets without aligned-load assumptions.
JIT and native compilation share the same optional scalar lowering and RIR
validation. Reads support unaligned offsets, never advance a cursor and
have no I/O or network-error side effects. Host byte order has no effect.
The methods' result types supply i64 values without introducing source i64
annotations. The full unsigned 64-bit range requires a future numeric design;
these methods neither add a u64 type nor silently represent that range as
negative i64 values. Streaming reads and serializers remain separate concerns.


### Checked Bytes field extraction

Bytes has custom built-in `slice(start, end) -> Bytes?` and
`find(delimiter[, start]) -> i32?` methods, using ordinary method-call syntax.
Both require unwrapped Bytes inputs and i32 indices. Slice accepts only
`0 <= start <= end <= count`, returning an immutable, zero-copy half-open view.
Equal bounds return present empty Bytes; invalid bounds return nil without
clamping. Find searches exact binary delimiters at or after start and returns
an absolute byte offset or nil. Start defaults to zero and must be in `[0,count]`;
an empty delimiter matches at start. NUL and high-bit bytes are ordinary data.
These methods compose transport `readLine` results with strict decimal parsing
without introducing UTF-8 conversion, general range syntax or a protocol parser.

Slice uses checked LLVM address formation and an optional Bytes carrier; find
uses the existing bounded libc byte search through an allowlisted pure helper.
Both avoid allocation and I/O and preserve `netError()`. The compiler validates
intrinsic operand/result types in the builder, verifier and direct codegen path.
Arguments retain source-order, single evaluation. Views inherit the input's
ownership and cannot escape request/callback lifetimes. Existing outbound
continuation storage retains live sliced values across a subsequent read.
JIT/native HTTP and WebSocket execution share this contract. See
[Bytes fields](docs/bytes-fields.md) for bounds, empty values and validation.


### Certificate-bound JWT resource policy

The resource-server profile admits exactly `cnf.x5t#S256` and binds verified JWT
metadata to the verified TLS connection's SHA-256 certificate fingerprint. The
runtime converts the canonical hex digest to canonical unpadded Base64url and
compares exact bytes with the existing constant-time primitive. It uses bounded
JSON scratch and stack buffers, with no heap allocation, I/O or retained views.
The builtin reuses the existing JSON operation carrier; the opcode is appended
so existing operation numbers stay stable. Signature/claims/scope policy remains
explicit, and the ordinary helper fails closed with challenged 401 when TLS or
confirmation evidence is missing. No token issuance, proxy-header trust, DPoP or
persistent revocation is implied. See [the contract](docs/mtls-bound-jwt.md).

The bounded RS256/ES256 access-token examples compose existing signature,
claims/lifetime, TLS-certificate binding, client and scope checks in that order.
They add no runtime primitive or token issuance path; see
`docs/jwt-access-profile.md` for the composed resource-server contract.


### Introspection certificate confirmation policy

The ordinary Rut `introspection.requireMtls` helper reuses `jwtCertificateBound`
on metadata returned by `requireActive` from a trusted HTTPS introspection
endpoint. RFC 8705 uses the same top-level `cnf.x5t#S256` confirmation structure
for JWT claims and opaque-token introspection responses. The trusted connection
fingerprint comes exclusively from `req.tlsClientCertSha256`; its absence fails
closed. Confirmation is checked before subject/scope forwarding. No builtin,
allocator, configuration lifecycle or runtime ABI is changed. See
[the protocol contract](docs/oauth-introspection.md#optional-mtls-certificate-binding).


### Bounded buffer parsing and collected results

`collectBytes(Bytes, State, literalLimit, namedStep)` is a compile-time parser
composition form using ordinary call syntax. The statically selected synchronous
step returns `(State, Item, bool)?`; each successful step commits one item, and
true completes the collection. The literal 1–64 limit bounds execution even
when user state makes no progress. Nil, work exhaustion and storage failure
produce no result, never a partial collection.

`Collected<T>` preserves its concrete element shape through helper signatures,
imports, HIR/MIR/RIR and native code, including the default `int` element domain.
`.count` and checked `.get(i32)` are the only
read surface. Published collections are immutable. Before committing an item,
the existing SliceArena owns every string/byte leaf, including nested record
leaves; source and scratch views cannot escape into a returned record. Existing
aggregate and contiguous arena bounds remain unchanged.

The initial lowering expands at most 64 steps into a forward-only graph, so the
native automaton verifier's existing termination checks remain applicable.
Collection accesses participate in reached branch semantics; missing values are
never speculatively dereferenced through guard continuations. Explicit typed RIR
operations validate capacity, element layout, operand/result shapes and checked
access before JIT/native emission. The collection runtime has no LLVM dependency,
C++ standard-library allocation, protocol parser or external dependency.

Steps reject I/O, request/response state, cache, randomness and nested collection,
including effects hidden in otherwise unused lexical bindings. Runtime function
values and general source loops remain absent. The first consumer is a pure Rut
RESP2 complete-buffer decoder with a typed preorder node result. Incremental
feeds now compose existing TCP receives; compact verified backedges remain
later work. See [the contract and limits](docs/bounded-parsing.md).

### Incremental parser state across network suspension

`concatBytes(Bytes, Bytes, i32) -> Bytes?` owns a fresh bounded binary buffer,
without mutation or text conversion. Existing SliceArena budgets and pool
allocation remain the only runtime storage mechanism. A pure Rut RESP2 framing
cursor retains pending aggregates, exact bulk boundaries and CRLF search
position across feeds. NeedMore, Complete and Invalid are distinct; complete
prefixes decode to typed tokens and preserve remaining pipelined bytes.

Finite `resp2Receive` compositions use existing TCP operations and deadlines.
Continuation liveness preserves only values crossing suspension, including the
arguments reused by polling and edge-specific phi inputs. Already-bound values
are references, not new resumable effects. Pure parser temporary growth does not
increase the 8 KiB continuation frame or request snapshot budget. Compiler SSA
and compact bitset scratch have independent finite limits. See
[streaming contracts and validation](docs/resp2-streaming.md).


### Binary request construction and typed Redis results

`formatInt` owns canonical signed i32/i64 decimal digits in the invocation arena;
`Bytes(str)` is an explicit immutable view with unchanged byte content/lifetime.
Ordinary Rut builds RESP2 array/bulk headers and exact binary arguments using
`concatBytes`, checking promised argument count and the existing byte limits.
No language keyword, protocol runtime opcode or dependency is introduced.

Request-scoped GET and plain SET return closed typed result variants. Missing
values and framed server errors are distinct from request, transport and reply
failure. Scalar framing/token decoding uses a one-node work limit with four
bounded receives. Transport/reply failure captures its code before invalidating
the handle; valid server errors permit another command. Nothing retries a write
or extends socket ownership beyond the existing request/shard generation.

Shared RESP2 source keeps the conservative import-depth bound. Concrete nominal
IDs in imported signatures/expressions and nested record/variant fields relocate
by visible name, preserving sibling/namespace composition. An arena-backed sorted
chunk directory accelerates compiler node-pointer rebasing; bound references do
not repeatedly traverse their owning initializer during named-error walks. See
[the contracts and validation](docs/resp2-commands.md).


### Explicit client transport pooling

`tcp` policy may enable `poolIdleMs` (1–60000); UDP remains unpooled. A request
owns a fresh, generation-fenced lease token. `TcpConnection.release() -> bool`
explicitly parks a clean TCP/TLS transport after protocol validation, invalidating
aliases; rejection closes instead. `close()` and automatic terminal cleanup always
destroy active leases. No write replay is added. Release uses the existing
resumable callout ABI and counts toward its sixteen-operation budget.

The existing per-shard nonblocking worker exclusively owns a separate bounded
sixteen-entry idle pool, including SSL/context ownership. No request pointer or
arena survives return. Exact endpoint, TLS identity/trust path, idle policy and
monotonic config epoch determine eligibility. Config adoption advances the epoch;
old idle entries are swept and old leases cannot return into new policy pools.
Idle deadlines and nonblocking pending-input/EOF checks run before reuse; TLS
control input is conservatively rejected. Application framing and session-state
restoration remain the protocol library's responsibility. Shutdown joins the
worker and reclaims both active and idle sockets on either I/O backend.


### Complete scope-list authorization

`jwtHasAnyScope(Json, str) -> bool` extends this profile to a configured allow
union. It uses the same 1–1024-byte policy bound and exact OAuth scope grammar as
`jwtHasAllScopes`. Both lists are validated in full before deciding membership;
an early matching token cannot hide an invalid suffix. The native implementation
shares parsing, scratch-alias preservation and bounded membership matching with
the all-required operation. It appends an opcode without renumbering existing
ones and uses the existing Boolean JSON helper dispatch for JIT/native execution.
It adds no keyword, dependency, I/O, heap allocation or shared state.

The existing two-permission OR helpers cannot express an arbitrarily configured
bounded list without enumerating it in source; no scope-list tokenizer or
iterator is currently exposed to Rut. This reusable metadata
primitive keeps signature and claims authentication separate. The ordinary
`jwt_scopes.requireAny`/`requireAll` helpers validate trusted policy lists before
authorization, return 503 for bad policy and challenged 403 for denied membership,
and preserve the verified document. The same helpers accept authenticated active
introspection metadata. See `examples/jwt-scope-lists-auth.rut` for signature and
issuer/audience/time validation before either authorization policy.

`jwtHasAllScopes(Json, str) -> bool` appends a JSON operation without renumbering
existing opcodes. It reuses the shared OAuth scope grammar and exact membership
matcher. Required policy is 1–1024 bytes and is copied to bounded stack storage
before parsing so document scratch views cannot be invalidated. The JSON scope
is decoded once, both lists are validated in full, then every required token must
occur. Runtime cost is bounded by required-list and existing JSON byte limits;
no heap allocation, retained views, I/O or shard-shared state is introduced.
The compiler requires unwrapped Json/string operands and preserves user-name
shadowing; JIT/native helper dispatch uses the existing scalar Boolean carrier.
The ordinary Rut upstream OAuth helper composes this with the unchanged response
metadata contract. See [language card](docs/language-card.md#requiring-a-complete-scope-list).

### Authenticated Redis session composition

Ordinary Rut helpers pipeline only AUTH and SELECT, require both exact simple
OK replies, then execute one GET/SET. Before a clean transport can re-enter the
generic TCP/TLS pool, the helpers send RESET and validate its exact simple RESET
acknowledgement. Redis 6.2+ RESET restores database zero and deauthenticates;
unsupported or failed cleanup closes the lease. Every acquisition reinitializes
identity/database, preventing a generic later borrower inheriting session state.
Low-level state-changing commands close on any failure, including server errors.

Initialization uses the existing incremental step with a two-node collection
bound and two receives; status/RESET replies use two receives and GET/SET four.
Together with open, failure-close branches and release, a session remains within
the existing sixteen-operation profile. Results distinguish authentication,
selection, business, transport/protocol and cleanup failure and retain owned Bytes
across reset. SET execution can precede a cleanup failure; no replay is added.
There are no runtime Redis fields/opcodes, new dependencies, keywords, loops or
budget increases. See [the session contract](docs/redis-sessions.md).

### Advanced Redis library composition

Ordinary source modules implement bounded MULTI/EXEC transactions and WATCH,
RESP3 framing/HELLO negotiation with explicit Push events, finite dedicated
subscriptions, configured Cluster redirects and Sentinel discovery plus ROLE
verification. MULTI and ASKING acknowledgements gate business writes. Remainders
and command errors remain explicit; unknown write outcomes never trigger replay.
Discovered addresses select only admitted fixed TCP/verified TLS policies.
The existing sixteen-I/O, byte/node, parser and arena limits remain in force;
there is no native Redis opcode or background topology/subscription task. See
[the advanced client contracts](docs/redis-advanced.md).

Pure Boolean, Bytes, collection and variant helper bodies retain lexical
initializer sharing like records and tuples. Normalization caches an initializer
across binding scopes only after proving it has no free outer lexical value;
dependent cache entries are cleared
when entering/leaving `let` and collector scopes. This bounds repeated helper
expansion without changing lexical capture or source evaluation semantics.

### Memcached basic-text client composition

The ordinary Memcached library composes generic TCP/verified TLS and bounded
Bytes operations for GET/GETS, CAS, unsigned counters, append/prepend,
GAT/GATS, multi-key retrieval, SET/ADD/REPLACE, DELETE and TOUCH. Requests
and complete replies are bounded to 8192 bytes; four receives each retain their
own fixed deadline. Keys are checked before sending, GET validates the echoed
key and declared payload length, and typed results distinguish a cache miss,
conditional non-storage, server errors and transport/framing failures. Server,
transport and framing failures close aliases; successful commands permit pool return without
introducing automatic retry or release. Flags preserve unsigned 32-bit decimal
spelling, and relative expiration rejects the wire protocol's greater-than-30-day
absolute-time interpretation. Additive typed expiry helpers accept explicit
signed-32-bit Unix seconds for storage, CAS, TOUCH and GAT/GATS, including
multi-key retrieval. Relative expiry APIs keep their existing bounds. Redis
SET options and SET GET similarly support explicit EXAT/PXAT decimal Bytes,
validated before I/O and without timestamp narrowing or clock conversion.
This is an unauthenticated source-library profile,
not a native protocol handler or distributed Cache backend. It adds no keywords,
dependencies or runtime operations. CAS and counter fields preserve decimal
unsigned-64-bit Bytes without signed narrowing. Multi-key requests admit at
most eight unique keys and revalidate public builders; replies validate all
echoed keys, payload boundaries, CAS fields and the final END before publishing
values. Append/prepend preserve flags/expiration, CAS distinguishes conflicts
from absent items, and no failed mutation is automatically replayed.
See [the contract](docs/memcache-client.md).


### Free auth foundations: bounded registries, replay claims and trusted discovery

`consumerAuthenticate` appends a JSON opcode without renumbering existing ones.
The compiler proves the registry's literal/configuration origin after helper
inlining and validates its complete bounded schema before publishing a program.
The runtime reuses strict Bearer/Basic and constant-time comparisons, evaluates
bounded credentials, and projects only identity/groups into the request arena.
No mutable registry state is shared across shards. Registry creation, disable,
rotation and membership changes are replacement configuration snapshots; existing
native-program/RouteConfig ownership and RCU retirement retain old readers.
The offline `rut-consumers` tool reuses the runtime validator for transactional
full-record upserts/removals, validated redacted previews and inspection. Its
`generate-key` command adds a 32-byte operating-system-random bearer/header key
to a new validated snapshot, refuses existing credential IDs and never writes
the secret to output streams. Bounded owned buffers hold all input and output;
no mutable state or allocator enters the request path.
Validated snapshots publish as new private files using synced no-replace links;
activation and RCU retirement remain the configuration host's responsibility.
See [the schema, administration and host publication boundary](docs/consumer-registry.md).

The signed-request and Standard Webhooks profiles also have a bounded eight-key
Rut registry in `middleware/signing_keys.rut`, grouped as four two-key snapshots.
Each enabled slot binds a stable key ID, secret, Consumer and credential ID;
fully empty slots are unused. Configuration validation rejects partial slots,
duplicate key IDs or secrets, empty identity metadata and an empty registry.
The signed-request path selects by the signed Authorization key ID; the webhook
path tries enabled keys in declaration order. Routes validate the snapshot for
503 and treat the empty returned Consumer as 401; the helpers themselves also
validate internally and return that sentinel for an invalid snapshot. The snapshot is replaced by
loading a new program; no per-request key loading, network refresh or new
keyword is introduced. Online key refresh and distributed coordination remain
separate. See [the registry example](examples/signing-key-registry.rut).

The standalone gateway accepts a trusted `@live` reference in a Consumer
configuration slot. The control thread validates a bounded private file
before serving and on SIGHUP. It owns two snapshots and publishes immutable
pointers through the shard control blocks. Each shard switches at a dispatch
boundary and acknowledges only after synchronous readers have finished.
Authentication returns request-owned JSON. Once every shard has acknowledged,
the control thread clears the retired buffer before reuse. Failed candidates
leave the previous generation active. The [publication contract](docs/consumer-registry.md#live-file-publication)
describes mixed generations during adoption and signal coalescing.

Offline `rut-consumers check-policy` evaluates a bounded private policy object
against a validated private registry snapshot. An explicit Unix-second argument
makes preflight decisions reproducible. Checks consume metadata and emit only
fixed rule names on failure.
`minimumContinuousValiditySeconds` checks whether each enabled Consumer's
enabled credential windows jointly cover the requested period. The start is
inclusive and the end is exclusive, matching request-time credential windows.
Adjacent windows permit a scheduled handoff at the same Unix second. The check
uses only the validated candidate snapshot and the supplied time.
`apply-checked` uses the same evaluator on the in-memory post-transaction
snapshot before publishing the exact validated bytes. A rejected rule leaves
input and destination state intact.

The Consumer guardrails can require a minimum number of active credentials,
cap enabled records per owner, enforce explicit group scopes and bound future
activation. They use the same offline deployment policy and candidate snapshot.

Offline `rut-consumers diff BEFORE AFTER` validates both private snapshots and
buffers a bounded redacted change report before stdout. Stable decoded IDs match
records; metadata compares decoded values and group sets while preserving optional
field presence. Added/removed records and before/after changed records omit all
credential key fields. Changed credentials report only key-material and
raw/verifier-representation booleans, including equivalent raw-to-SHA-256
conversion. The tool creates no files or deployment state and changes no runtime
or language semantics; the broader lifecycle foundation (#1072) remains open.

Bearer/header credentials can store either the existing raw key or a canonical
lowercase SHA-256 verifier of the exact presented text bytes. The runtime hashes
one validated presented key per authentication and compares in constant time;
Basic and mTLS records retain their raw-secret schemas. Full-snapshot validation
rejects raw/raw, digest/digest and raw/digest ambiguity even for disabled or
windowed records. `rut-consumers hash-keys` converts raw bearer/header keys only
when they match the generated-key 64-lowercase-hex profile, and publishes a
validated private replacement without modifying the input. This format
restriction is not proof of entropy: SHA-256 is not password hashing, low-entropy
keys remain vulnerable to offline guessing, and verifier digests still require
protection. Conversion leaves the original snapshot intact; Basic/mTLS secrets
and other unconverted raw fields remain in the output where present.

`rut-consumers generate-key-verifier` provisions a new bearer/header credential
as a hash-only record in its validated snapshot while writing the exact 64-byte
lowercase-hex key text to a separate private 0600 file. It opens and retains
both verified directory descriptors, checks they refer to the same owned
non-group/other-writable directory, rejects equal basenames and preexisting
outputs before generating the key, and validates the full replacement snapshot
before publishing anything. It publishes the key first and the snapshot second
with no-replace links. The two files are not an atomic pair: failures after key
publication can leave an orphan key, and directory-sync or temporary-cleanup
failures require operator inspection rather than automatic rollback. Neither
the key nor verifier appears in output streams or command arguments. This is an
offline provisioning facility, not completion of the broader Consumer lifecycle
foundation (#1072).

`rut-consumers rotate-key-verifier` reuses that paired private publication path
for an existing enabled bearer/header credential. It retains the complete old
record disabled and adds a new enabled hash-only record with a fresh generated
key. Owner, method, optional group subset and time bounds are copied exactly;
rotation never expands authority or renews an expired window. Disabled Consumers
remain disabled. New IDs must be globally unused, including disabled records,
and retaining history requires a free credential slot. The input and running
gateways are unchanged; deployment remains explicit and #1072 remains open.

Targeted `rut-consumers set-consumer-enabled`, `set-credential-enabled` and
`set-consumer-groups` preserve all unselected record fields in validated immutable
snapshots. The state commands accept exact booleans and never renew time bounds.
Private group arrays replace the Consumer set with no credential rewriting.
Inherited groups follow the replacement, while invalid explicit credential
subsets reject the whole update. Existing atomic private no-replace publication
is reused. No runtime or language semantics change, and deployment remains
explicit. See [targeted lifecycle updates](docs/consumer-registry.md#targeted-state-and-group-updates).

`rut-consumers provision-key-verifier` accepts an exact private provisioning
profile for new Consumer registration with a first key, or constrained key
creation under an existing owner. Optional new Consumer records are creation-only.
Credential metadata allows explicit groups and time bounds with their existing
runtime meanings, including disabled staging and omitted-field inheritance.
The tool generates the same CSPRNG key and SHA-256 verifier, validates the complete
replacement, then uses existing key-first/snapshot-second private no-replace
publication. No language or runtime semantics change. Online deployment and
broader lifecycle acceptance remain open in #1072. See [the provisioning profile](docs/consumer-registry.md#registering-consumers-and-provisioning-constrained-keys).

`rut-consumers prune-credentials` removes explicitly disabled credentials and
finite expiries at or before an operator-supplied canonical positive signed-64-bit
Unix-second cutoff. It does not read the clock. All Consumers and full retained
records stay in order; a disabled owner alone does not select an enabled key.
Input and result both pass full validation before private no-replace publication,
including a no-op copy. Removed IDs become reusable and capacity is reclaimed;
old snapshot files and running gateways are unchanged. This is offline snapshot
maintenance, not durable revocation or a history store (#1072 remains open).

Version-1 credential records optionally carry integer Unix-second `notBefore`
and `expiresAt` bounds; absent or zero values are unbounded. A finite start is
inclusive, while expiry is exclusive. The runtime validates the complete exact
credential schema, including disabled records, and rejects duplicate/unknown
fields, wrong numeric types, signed-64-bit overflow and inverted finite windows.
If any record has a finite bound, the centralized bearer/basic/header/query/form
and verified-mTLS matcher reads `CLOCK_REALTIME` once per authentication and
fails closed on clock error or invalid time. Unbounded-only snapshots retain
their prior no-clock path. Rut cannot provide a timestamp. These are host wall
clock windows: clock adjustment can change eligibility, and no monotonic rollback
pin, online scheduler or automatic reload is implied; each authentication checks
the current interval, so expiry takes effect without program reload.

Credential records may optionally narrow the owning Consumer's groups. An absent
field inherits the current Consumer groups, while an explicit empty list grants
none and a nonempty list must be a unique subset with at most 16 names. All
names use the existing printable ASCII 1–128 byte group-label rule, and the full
snapshot is checked even for disabled credentials. Explicit subsets remain
narrow when the Consumer gains groups; a parent group cannot be removed until
its explicit credential subsets are updated or removed in the same replacement.
Successful bearer, Basic, custom-header, query/form and verified-mTLS identities
project those effective groups. Caller-supplied group headers never contribute.

`consumerAuthenticateMtls(configuration)` appends a dedicated consumer-auth JSON
operation. Its runtime path obtains identity only through the existing verified
TLS fingerprint request helper; the generic presented-credential operation
continues to reject `mtls`, and query/form helpers remain header-key-only. The
version-1 registry stores a public lowercase 64-hex certificate fingerprint
under an `mtls` record's existing `secret` field, validating disabled records
and rejecting duplicate ownership. This joins bounded registry rotation,
groups, request-owned result projection and the existing native-program/RCU
snapshot lifetime without a new allocator or connection state.

Replay policy is composed in Rut over the existing RESP2/TCP/TLS client. One
atomic NX claim on an authoritative external store precedes side effects; a
successful write cannot allow before acknowledged session cleanup. Ambiguous
writes stay fail closed without retries or compensating deletion. Namespaces
bind logical signers/profiles, and the 601-second retention covers the existing
300-second past/future freshness tolerance under the declared clock assumptions.
This preserves shard ownership while letting one configured authority arbitrate
across shards and gateway restarts; persistence/failover is a store contract, not
a property of the lossy local Cache. See [replay semantics](docs/auth-replay.md).

An opt-in `redisReplayDurableClaim` composes the same SET with a same-connection
`WAITAOF 1 0 500` barrier before acknowledged cleanup. Both replies are bounded
to 128 bytes/four nodes and four receives, retaining the sixteen-I/O profile.
Only a confirmed local AOF count of 1 and nonnegative replica count can finish;
errors keep uncertain claims and never downgrade to the ordinary profile. Pinned
Redis SIGKILL/restart tests validate single-instance intact-volume recovery and
original TTL retention on both backends, including service TLS. This adds no
runtime operation or syntax, and provides no replica promotion or stale-restore
fencing. See [the recovery boundary](docs/auth-replay.md#confirmed-local-aof-profile).

`redisReplayReplicatedClaim` uses the same request and reply bounds with
`WAITAOF 1 1 1500`. It requires one primary and at least one replica AOF
confirmation before acknowledged cleanup. A controlled test stops the old
primary, recovers the single acknowledging replica from AOF and promotes it
explicitly, preserving the original replay claim TTL. Configuration chooses the
new authority, and the deployment owns promotion and fencing. During a
signer rotation, old and new gateway generations derive the same claim from
the signed event ID or fixed POST target, Date and Digest. Neither the key
ID nor the matched slot participates. The overlap and retirement tests use
two gateways against one writer and verify claim retention after promotion.
See
[the replicated profile](docs/auth-replay.md#confirmed-primary-and-replica-aof-profile).

The durable Standard Webhooks rotation example composes the static two-key verifier
with confirmed local AOF replay claims. Both keys share one stable signer namespace
and event identity across Redis and gateway restarts; see [the replay contract](docs/auth-replay.md).
The durable signed-request rotation example likewise shares one stable namespace
and the existing authenticated POST target/Date/Digest tuple across both key
slots and the original fixed-key deployment. Neither the signature nor the
matched key ID changes the replay identity.

`JwksFetch` extends the cold RS256/ES256 refresh lifecycle with a connected
nonblocking UDP A or AAAA query with a bounded CNAME answer chain and optional
authenticated metadata fetch before the JWKS GET. A single response permits at
most four alias hops and eight total answer records; every terminal address
must match the selected family and an explicit finite allowlist. TLS name/CA, issuer, endpoint URI and
kid/algorithm inventory remain configuration-owned. The validated terminal
addresses are tried in answer order after definitive TCP establishment failures.
Each address runs its own discovery and key exchange within the shared deadline.
The resolver supports bare IPv4 or IPv6 literals over UDP (default), explicit
TCP with RFC 7766 length framing, verified DNS-over-TLS, or verified
DNS-over-HTTPS via a fixed HTTP/1.1 POST target. Both encrypted modes use a
configured resolver CA and server name. The transport is selected explicitly
and has no fallback. The JWKS HTTPS origin also supports bare IPv4 or IPv6 literals.
The allowlist rejects duplicate binary addresses at configuration load. Optional
`requireNonEmptyKeys` treats a zero-approved-key refresh as failure, retaining
last-good keys only within their original maximum age; the default removes keys.
Optional `admitNewKids` lets the authenticated set admit matching new kids and
allows an empty bootstrap inventory. Other algorithms are ignored, while any
matching entry that fails the fixed key profile rejects the whole refresh. No
request- or token-selected destination, key or algorithm is introduced.

Optional `dnsCacheSeconds` caps reuse of the fully validated address set by its
shortest record TTL and the configured limit. The set is owned by the shard
policy and is discarded on cancellation, clock reset, or TCP candidate exhaustion.
DNS/discovery/key stages share one deadline and retry cadence; failures do not
renew key age. No libc DNS wait, redirects, request-selected endpoints, new
library or additional handler ABI is introduced. See [the bounded profile](docs/jwks-discovery.md).

Local retry starts at `retrySeconds` on failure and optionally doubles up to
`maxRetrySeconds` until successful publication. A fully framed authenticated
key-endpoint HTTP 429 or 503 can independently request a delay bounded by
`maxRetryAfterSeconds`. The greater delay sets the next completion-based
deadline. Neither throttle failures nor retries extend the approved key age.


### Explicit encoded Consumer credential sources

The query/form Consumer functions append JSON opcodes and reuse the existing
compile-time registry proof, request-arena identity carrier and raw-key matcher.
A bounded parser validates the whole ASCII URL-encoded field list, decodes names
once for duplicate detection, authenticates exactly one selected source, then
projects identity plus the untouched non-credential encoded fields. It never
returns the key. Empty/ambiguous/over-capacity input fails closed. Original
request bytes remain available to the handler. One example rebuilds a
fixed-endpoint HTTPS form POST from sanitized fields and authenticated identity.
The query forwarding example joins the original path-only view to the remaining
query fields and uses the existing owned `set_path` effect. It records request
lengths through the source `downstreamRequestBytes` log profile. Deployments
using legacy access logs can opt into `--access-log-path-only`. The form
forwarding example passes the sanitized remaining fields to the owned
`forward(..., set_body: body)` effect; the runtime replaces the Content-Length
field and body bytes on H1/H2, or fails closed before forwarding when the
request is not one complete, non-chunked Content-Length body. See
[the contract](docs/consumer-registry.md#explicit-query-and-form-credentials).

`JwksFetch` publishes initialized state only after both HTTPS contexts initialize.
Failed partial initialization cannot start a keys-only refresh, and a second init
cannot overwrite an active fetch's trusted configuration. Lifecycle tests exercise
DNS/discovery/keys, deadlines, cancellation, rebinding refusal and partial failure.

### Single-instance durable JWT session revocation

The free `jwt-session-auth.rut` profile adds opt-in `POST /logout-durable`.
Verified singleton Bearer identity determines the exact SHA-256 permit key and
original signed expiry. AUTH/SELECT precedes a bounded `SET key revoked EXAT exp`
and same-connection `WAITAOF 1 0 500` pipeline. Only exact OK, confirmed local AOF
and acknowledged RESET/release publish 204; every uncertainty returns 503.
An unconditional tombstone supplies a fresh connection write offset even for
repeated/absent-key logout, blocks NX re-enrollment while valid, and expires at
the signed exp without renewal. Resource GETs still accept only `active`.
The existing DEL endpoint and non-durable issuance contracts are unchanged.
The 128-byte/four-receive replay reader and existing session cleanup preserve
bounded I/O and lease ownership. Native fault and pinned Redis crash/recovery
fixtures cover both backends and verified TLS. Local AOF recovery does not claim
replica/failover linearizability, snapshot rollback prevention or cancellation
of already-admitted work. See `docs/jwt-sessions.md` for deployment assumptions.

### Replicated exact-token JWT revocation

The [replicated permit profile](docs/jwt-sessions.md#replicated-exact-token-logout)
uses the same exact-token key and signed expiry as single-instance logout.
It keeps the unconditional SET and `WAITAOF 1 1 1500` on one authenticated
lease, using the bounded replica reader shared with replay claims. Only
SET OK, one local and at least one replica fsync, then successful cleanup
publish 204. Failure returns 503 even if the write took effect. Every shard
and gateway reads the same fenced writer without a positive permit cache.
The lookup uses GETEX with no expiry options. Redis checks write eligibility
on the lookup itself, so a read-only replica returns an error and Rut denies
the request with 503. Deployments must still fence all stale writable nodes.
The deployment promotes a known acknowledging replica or starts a fresh
namespace if history is uncertain. Already-admitted requests can finish.

### CAS service ticket validation

The [CAS validation adapter](docs/cas-validation.md) authenticates a single
registered service by client certificate and pins the service URL independently
of the ticket. A bounded HTTPS form POST carries exactly the service and one
ticket to a configured CAS 1.0 validation endpoint. Only a complete positive
reply yields a subject. Expiry and atomic consumption belong to the CAS
authority. An uncertain response denies the call without retrying. No
credentials, cookie or session state are published by this adapter.

### Keycloak access-token role authorization

The free `keycloak` Rut module composes existing verified RS256 claims with
Keycloak's documented default realm/client role layout. Realm and selected
client roles are distinct exact namespaces; an explicit intersection requires
both in the same verified document. Required policy is a compile/load snapshot,
not request metadata. Client IDs are bounded to unambiguous ASCII JSON-pointer
components; realm/resource/client containers must be objects and the complete
selected nonempty string array is validated through the existing group helper.
Invalid policy responds 503; missing/malformed/nonmatching role membership
responds 403 after authentication. Role, azp and scope never substitute for issuer
or audience. No new builtin, keyword, dependency, network call, mutable state or
positive decision cache is introduced. Native two-shard tests cover both backends,
O0/O2, HTTP/1+HTTP/2 and successive policy snapshots; live Keycloak/Casdoor and
browser-session conformance are separate. See `docs/keycloak-roles.md`.

The example additionally calls `keycloak.requireBearerAccessToken(document)`
after RS256 validation: the signed payload `typ` must equal `Bearer` exactly.
Missing, non-string, ID-token and refresh-token types receive a challenged 401,
regardless of matching roles. This provider gate is separate from the JWS header
`typ` policy, and neither gate replaces signature/issuer/audience/time checks.
The role metadata helpers alone do not enforce token use.

### Casdoor DefaultJWT access-token authorization

The free `casdoor` Rut module is a bounded adapter for Casdoor v4.27.1's
`TokenFormat: "JWT"` source profile with the default/ID token-group format,
after configured RS256 signature, issuer, audience, subject, time and revocation
verification. `requireAccessToken` requires exact signed
`tokenType == "access-token"` and configured `owner` equality. `requireGroup`
and `requireAllGroups` compare exact `<owner>/<group>` values in the complete
signed `groups` array using the existing `jwtHasGroup` validator. Organization
and group components are bounded 1–128 ASCII `[A-Za-z0-9._:-]+`; each policy
helper validates selectors before provider token/owner claims, after the route
verifies the JWT. Invalid trusted policy returns 503, wrong token type/owner 401,
and missing or malformed membership 403. This does not dynamically detect a
format claim: the token does not carry the application setting. JWT-Standard
`UserStandard` omits groups and
the separately configured Name/Path token-group formats are outside the
profile. It adds no login, refresh, account status lookup, provider API, builtin,
keyword, dependency or live revocation. Native HTTP/1.0, HTTP/1.1 and HTTP/2
tests cover both backends and O0/O2 after source/module unlink; they validate the
claim contract, not live-provider conformance. See `docs/casdoor-access-token.md`.

### Bounded client diagnostics

Redis PING/ECHO/INFO compose the existing scalar RESP2 executor with expected
reply validation. Memcached VERSION/STATS use a separate ordinary source codec,
retain unknown fields as Bytes and publish only complete END-terminated reports.
STATS bounds are 128 records and 8192 bytes, scanned in two sequential 64-step
collections; transport remains four fixed-deadline receives. Returned frames
survive later I/O within an invocation. No diagnostics command reconnects or
replays, and existing protocol-specific error/alias-close rules apply.
See [client diagnostics](docs/client-diagnostics.md).

### Finite multi-key cache invalidation

Ordinary source helpers encode one Redis DEL/UNLINK for up to eight binary keys,
revalidate the complete command before I/O and require an integer in the request's
key-count range. Memcached composes up to eight ordered basic-text delete commands,
publishing per-key outcomes only after complete acknowledgement of the batch.
Public builders and accessors are revalidated. A partial write or reply is not
proof that no deletion occurred, and no failure automatically replays a batch.
The source library keeps the existing 8192-byte and four-receive transport profile.
See [cache invalidation](docs/client-invalidation.md).

### Authenticated RESP3 and Memcached text sessions

RESP3 HELLO authentication composes binary-safe AUTH/SETNAME arguments with the
existing strict map/proto validation, closing on any failed negotiation without
fallback. Memcached text-token authentication requires the exact fresh `-Y`
challenge before sending a fake SET credential payload, so ordinary cache
endpoints are not sent that payload. Close-after-use GET/SET helpers keep
identity out of generic pools, retain typed failure stages, validate business
requests before credentials and never replay an uncertain write. All helpers
use existing source/TCP/TLS facilities and remain within existing frame,
receive and sixteen-operation budgets. See [client authentication](docs/client-authentication.md).

### Atomic read mutations and metadata retrieval

Ordinary Redis source helpers expose GETEX with an exclusive typed expiry option
(including PERSIST) and GETDEL, preserving binary/empty/missing values through
`RedisGetResult`. The Memcached meta GET profile returns value, full-width flags
and CAS, and remaining TTL; it validates length framing and exactly one f/c/t
metadata token each in any order. Stale/unknown flags fail closed. These helpers
keep existing frame/read/deadline bounds, close uncertain connections, and never
replay mutations. See [read control and metadata](docs/client-read-control.md).

### Conditional expiry and version-protected deletion

The standalone `redis-expiry.rut` module adds EXPIRE/PEXPIRE with typed conditions
on the current expiry (including supported XX+GT/XX+LT combinations), exact 0/1
acknowledgements, and signed immediate-deletion durations. `memcache-meta.rut`
adds one-command deletion protected by an unsigned CAS token, distinguishing
success, version conflict and missing keys. GET and DELETE reply parsers remain
separate. Helpers preserve existing byte, receive, deadline and I/O budgets,
close uncertain handles and never replay mutations. See
[conditional cache mutations](docs/client-conditional-mutations.md).

### Ordered MGET and CAS-conditional retrieval

The standalone Redis MGET source module validates one to eight binary keys and
publishes a complete flat array of string/missing items in request order. Public
builders and indexed accessors revalidate their whole frames. Memcached's meta
module distinguishes changed values, unchanged metadata and missing items,
checking returned CAS consistency without narrowing unsigned version tokens.
All profiles keep the existing byte, read and deadline bounds, preserve explicit
session ownership, and close uncertain handles without retry. See
[cache reads](docs/client-cache-reads.md).

### Bounded Memcached meta mutations

`memcache-meta.rut` composes acknowledged Meta text stores, CAS-conditional
stores, increment/decrement with optional create-on-miss, plain and
CAS-protected deletion, a no-op round trip and item diagnostics over the
existing TCP/TLS and Bytes facilities. Store modes select set, add, replace,
append, prepend or an unsigned CAS comparison; append/prepend preserve stored
metadata. Counter policies select an existing item, a CAS precondition or
creation with an initial value and expiry. Full-width unsigned flags, CAS
tokens, deltas and counter values remain validated decimal Bytes. Each command
has its own reply grammar, so a delete or no-op acknowledgement cannot satisfy a
read, store or arithmetic result. Replies are published only after complete
frame validation, and requests and replies stay within 8192 bytes and four
fixed-deadline receives. Invalid inputs are rejected before I/O. Server,
transport and framing failures close the handle; no command is replayed. Quiet
or pipelined commands, stale serving and recache coordination are outside this
profile. See [Meta commands](docs/memcache-client.md#meta-commands).

Explicit normalized routing properties use the same bounded URI transform as
normalized prefix forwarding, with request-owned optional strings. Selection is
opt-in through Rut predicates; raw dispatch retains its existing semantics.
Connection port/TLS properties use accepted socket/listener state. TLS handshake
completion captures SNI into fixed connection-owned storage, cleared on slot
reuse and preserved across keep-alive/H2 streams; no HTTP header supplies it.

Host attributes create independent immutable route scopes, with cold mmap-backed
ART/segment indexes only for scopes actually used. Default routes keep the
existing index/JIT path. Scope matching allocates nothing and examines at most
16 descriptors. Each route stores its owned canonical Host; native loading
rebuilds sidecars and rate-limit namespaces include Host. RouteEntry remains at
config offset zero for native relocations. Owning indexes are last and excluded
from metadata-only rollback snapshots; metadata population never mutates them.


Regex capture results use the native `regexCapture(str, re"literal", group)`
builtin with an optional string result. This does not implement an approximate
Swift Regex.Match carrier. Vectorscan cannot expose capturing subexpressions;
a pinned static runtime-free RE2 fork at
`f18f70fc614a3abdc74fc6fcb1607c159141f3d1` is used only for captures, leaving
Boolean matching unchanged. Its source archive is verified by SHA-256
`c6f1f1b019479be26edb8114d4da525d4c7f802a02da0ff1beb872e407a0ceac`. The
engine is isolated behind `regex_capture.h`. The adapter returns checked byte
offsets and the JIT constructs the capture view from its subject. Native
artifacts save and recompile bounded source at startup (RUTCAP2 marker). The
serialized bytes have their own storage and cleanup information. Matching
uses Latin-1 byte semantics, leftmost-first captures
and no backreferences or lookaround. The configured 1 MiB budget bounds
compiled programs/DFA caches, not total allocations. Input/pattern/group limits
are 8192/1024/8.

The backend and first-party server remain free of the C++ standard runtime,
exceptions and RTTI. The fork still allocates through the C heap, including
matching scratch/cache paths; its allocation ABI aborts on exhaustion. The
adapter owns an mmap-placed RE2 object and calls its destructor on unload. This
is not a claim of allocation-free matching or graceful recovery from process-
wide heap exhaustion. The fork and its vendored components' licenses are kept
under `docs/third-party/`. The fork's global allocator/guard ABI shim is linked
only into the unsanitized server; compiler tools use their normal C++ runtime
without the fork overriding their allocator.

No-match/unparticipating groups are nil; participating empty groups are present.
Resource errors return 500 before fallback/negation can consume an absent value.

### OPA structured tenant binding

The optional `opa.tenantStatus` follows the existing trusted structured
OPA decision contract with an exact configured tenant comparison before forwarding.
Denied decisions and mismatches return 403; malformed or unavailable decisions and
invalid configuration return 503. See [the contract](docs/opa-authorization.md#optional-structured-decision-tenant-binding).


### Passive upstream health policy

An upstream may opt into `passive_health` with six explicit fields:
`tcp_failures`, `timeouts`, `http_failures`, `successes`, `healthy_statuses`, and
`unhealthy_statuses`. This is configuration data, propagated AST → HIR → MIR →
RIR → RouteConfig and serialized in native ABI 25. It introduces no keyword,
allocation, library dependency, handler operation or hidden suspension.

The HTTP/1 origin path records final headers once per fenced upstream episode;
HTTP/2 downstream translation shares the same observer. Connect failures and
upstream timer expiry have separate categories. Counters saturate at their
threshold, and listed healthy responses reset failure counters. An unhealthy
verdict is latched until an active probe reaches its recovery threshold or the
configuration is replaced; passive successes and elapsed time cannot recover it.
Health belongs to each shard and target. Results from replaced configurations
are ignored for configured passive health. All selection policies and the
healthy-weight floor consume the verdict. Without the option, existing passive
connect cooldown behavior is preserved. Native gRPC origins reject this policy
until a separate HTTP/2/`grpc-status` observation contract exists.

See [language contract](docs/language-card.md#passive-http-upstream-health-checks)
and [verification and compatibility boundaries](docs/passive-health.md).
### Active upstream probe types and deadlines

`health_check.type` is a contextual configuration field, with `.http` (the
existing default) and `.tcp` variants. TCP mode forbids HTTP path/status fields;
HTTP mode accepts either the existing scalar status (100–599, default 200) or a
nonempty unique set of status codes (200–599). A fixed bitset records exact
membership; a gap is a failure. TCP rejects both status forms. Native ABI 32
encodes the set and validates canonical unused bits. Both modes carry optional
whole-second `timeout` (1–60 seconds) through AST, HIR, MIR, RIR and owned
RouteConfig/native metadata (ABI 25). Omission retains the host loop timeout.
No language keyword, library dependency, handler operation or suspension is added.

HTTP probes on HTTP/1 TLS upstreams use the configured CA and server name
before sending the request. The TLS transport owns its configuration and connect
address through asynchronous completion; the original probe deadline remains
unchanged. TCP probes record a successful connect and close without sending application
bytes. They can target TLS and HTTP/2/gRPC origins because they do not negotiate
TLS/HTTP; they prove reachability rather than certificate or application health.
Normal business TLS validation is unchanged. Each probe owns its launch mode
and connect address, so configuration retirement cannot change its callback
protocol or expose kernel I/O to freed configuration storage. TCP probes skip
HTTP response-buffer allocation and automatic upstream TLS setup.

The existing per-shard probe guard, connection reserve, fixed sweep budget,
thresholds, healthy-weight floor, RCU identity fencing and exact I/O cancellation
ledger remain authoritative. The single timer-wheel deadline covers the entire
probe; progress does not extend it. HTTP and TCP paths share teardown, including
Connect cancellation when the timeout or drain wins before connect completion.
See [active health scope and verification](docs/kong-active-health.md).


## Implemented byte-string core

`str` operations count and preserve bytes, including NUL and non-UTF-8 data.
They do not provide Unicode case folding, normalization or grapheme indexing.
`trim()` removes only ASCII whitespace (space and bytes 0x09...0x0d) from both
ends and returns a borrowed view without allocating. Interior bytes remain
unchanged; empty/all-whitespace input yields an empty string.

`upper()` and `lower()` map only ASCII a...z/A...Z. They return request-owned
`str?`, including a present empty string for empty input. `replace(old, new)`
replaces every nonoverlapping literal byte sequence, left to right. Both
arguments may be dynamic strings; an empty `old` is invalid. The free forms
`upper(text)`, `lower(text)`, `trim(text)`, `replace(text, old, new)` and pipeline
forms such as `text | lower(_)` have the same behavior. User bindings shadow
these free builtin names.

`replace(re"pattern", new)` uses the existing pinned RE2 byte engine (Latin-1),
with a compile/load-time literal pattern of 1...1024 bytes and at most 8 capture
groups. Backreferences and lookaround are rejected. Replacement bytes are
literal: `$1` and backslashes do not expand captures. Every match is replaced,
with anchors/boundaries evaluated against the original subject. Empty matches
insert the replacement and advance the search by one byte, preserving that
byte; an empty match at end-of-input is processed once. At most 64 matches are
allowed; exceeding that bound returns `nil`, never partial output.

Owned operations accept input/replacement up to 8192 bytes, literal needles of
1...256 bytes and output up to 16384 bytes, subject also to available contiguous
arena storage and a shared 256 KiB request construction budget.
Missing/exhausted request storage, invalid limits or excessive
output return `nil`. Even unchanged output owns a copy. Bind an owned result
(including a helper returning it) to `let` before `guard let`/`if let` so the
allocation executes once. Owned operations currently require HTTP routes
without explicit `wait`; timers and WebSocket callbacks are rejected. Borrowed
`trim`, `slice` and prefix/suffix trimming retain the source lifetime.

```swift
route POST "/normalize" {
    let pending = req.body.trim().lower()
    guard let text = pending else { return 503 }
    let replaced = text.replace(re"/+", "/")
    guard let clean = replaced else { return 503 }
    return response(200, body: clean)
}
```

The core also includes concatenation, predicates, checked `slice`, optional
byte-offset `find`, `len`/`isEmpty`, bounded owned `split`, Vectorscan full-match
`matches`, and borrowed `regexCapture`. Swift's `Regex.Match` carrier and
`s.match(re"")` remain absent; use `regexCapture` for participating groups.
Runnable example: [string-core.rut](examples/string-core.rut).

### Connection-derived forwarding protocol

For the HTTP/1.1 `host: .preserve` request policy, `forwarded_proto: .connection`
sets `X-Forwarded-Proto` from the accepted connection (`https` for TLS, `http`
for cleartext), replacing any client-supplied value. The other fields and
admission rules of the preserve-host profile remain required. The existing
`forwarded_proto: .http` profile retains its cleartext-only behavior. The
upstream remains cleartext HTTP/1.1.


Active HTTP and verified HTTPS probes optionally accept `unhealthy_statuses`, a
nonempty, duplicate-free 200–599 list disjoint from the effective healthy set.
When present, listed statuses advance the failure threshold; unlisted final
statuses are neutral and preserve both streaks and readiness. The singleton
`status` must then be 200–599. Informational responses other than 101 are
consumed under the existing probe deadline; 101 is a failure. Omission retains
the legacy unexpected-status failure behavior. TCP forbids this field.


### Fixed-directory LDAPS simple Bind

The [LDAPS example](docs/ldaps-login.md) uses ordinary Rut TCP/TLS and BER
helpers for a single fixed-directory LDAPv3 name/password Bind. It confines
request-selected usernames to a safe RDN component, rejects empty passwords,
validates the complete bounded BindResponse and always closes the connection.
Search, StartTLS, SASL, arbitrary DN escaping and directory/group mapping remain
separate work.

### Version-pinned Casbin domain-RBAC adapter

Ordinary Rut `middleware/casbin.rut` composes `httpCall` with a fixed
`domain-rbac-v1` decision-service contract. It binds an authenticated subject,
trusted tenant/resource/action and pinned immutable policy revision to a
verified HTTPS response before allowing. The documented fixed Casbin model uses
flat domain role bindings and an allow-and-deny effect; mismatches, missing
values and service failures fail closed. The external service must evaluate a
single immutable snapshot and honestly report its revision. There is no Casbin
runtime dependency, automatic policy distribution or generic Casbin/Wolf API.
See [the adapter contract](docs/casbin-authorization.md).

### Wolf 0.8.0 direct access-check profile

A fixed-route ordinary Rut example verifies a Wolf v2 HS256 token and its
configured app, then calls Wolf 0.8.0's HTTPS POST access-check and binds a
successful returned identity to the verified token. The signing key is shared
only within one Wolf trust domain; nonmatching and failed checks deny. The
profile omits clientIP rather than inventing an address, so Wolf cannot audit
the original client. See [the Wolf contract](docs/wolf-authorization.md).


### Fixed-endpoint TCP proxy

Linux also provides a dedicated single-shard `--tcp-proxy` process mode. It
relays a TCP stream between one IPv4 listener and one fixed numeric IPv4
target using the selected epoll or io_uring backend. It is independent of the
`.rut` HTTP server and cannot be combined with its configuration, TLS or HTTP
options. It does not implement dynamic target selection, SNI routing,
protocol inspection or general L4 load balancing. See [usage](docs/usage.md).


### Fixed-endpoint UDP proxy

Linux also provides a dedicated single-shard `--udp-proxy` process mode. It
forwards datagrams between an explicit unicast IPv4 listener and a fixed
unicast IPv4 target using epoll or io_uring. Each client address and port has
a separate upstream socket. This bounded mode supports at most 128 peers,
16 KiB datagrams and 30-second idle expiry. It cannot be combined with the TCP
proxy or `.rut` HTTP server and does not provide dynamic targets, protocol
routing or general L4 load balancing. See [usage](docs/usage.md).


### Bounded MQTT client ID routing

The Linux `--mqtt-proxy` mode classifies a restricted plaintext MQTT 3.1.1
CONNECT before selecting one of two fixed IPv4 targets. It accepts distinct
1 to 23 byte ASCII alphanumeric client IDs, Clean Session, and no Will or
credentials. Unknown, invalid or incomplete CONNECT packets do not reach an
upstream. After selection, the original stream is relayed without inspection.
The ID is not an authentication claim. This profile does not expose a `.rut`
module or general MQTT routing. See [usage](docs/usage.md).


### Fixed JWE direct decryption

`jweDecryptDirA256Gcm(compact)` returns request-owned `Bytes?` for the fixed
`dir` and `A256GCM` profile. A synchronous HTTP route must bind the call
directly to a top-level `let` before unwrapping its result. Routes using this
builtin require a startup `--jwe-key-file` and cannot contain waits, HTTP
callouts or asynchronous authentication helpers. Timers, helpers and WebSocket
callbacks cannot invoke it. Authenticated empty plaintext is present and empty.
Sensitive request storage is erased on reset or destruction. Decryption does
not establish sender identity, authorization, freshness or replay protection.
See [the profile](docs/jwe-dir.md) and [fixture example](examples/jwe-fixture-check.rut).
