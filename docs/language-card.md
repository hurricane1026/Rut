# Rutlang Language Card

Canonical syntax reference for generating `.rut` code. One blessed idiom per
task — if a form is not on this card, do not invent it. Derived from DESIGN.md
§3 (the authoritative spec); keep the two in sync.

Core contract: **Swift-exact or absent** — anything that looks like Swift
behaves exactly like Swift; near-miss variants do not exist in this language.

**Implementation status**: this card documents the target surface. The
front-end migration is in progress (TODO.md → "Front-End Migration"); forms
marked ⏳ are specified but **not yet accepted by the current compiler** —
they fail to compile today rather than misbehave. Everything unmarked works.

## File anatomy

Before LLVM code generation, every handler passes RIR structure and modeled
wait-protocol checks. Yielding handlers also pass progress-cycle checks and
bounded completion/cancel/close exploration for two consecutive waits. Invalid
resume mappings, wait-arm mismatches, yielding progress cycles and exhausted
verification budgets are compile failures. Known finite peer contracts can be
attached through the compiler API for mutual-wait checks; unknown network peer
behavior is not inferred. See
[verification coverage](user-code-formal-verification.md#current-compiler-checks).

A `.rut` file is a flat list of top-level declarations (any order, no `main`):

```swift
// PR #184 adds standalone examples; no tokenBucket helper is importable yet.
import "middleware/auth"                            // prefers .rut; falls back to an existing suffixless file
// Explicit .rut suffixes remain supported; if both files exist, .rut wins.
import "middleware/auth.rut"                        // namespace: auth
import Crypto                                      // built-in, statically linked crypto module
// Imports nest at most 2 levels deep (main → a → b, kMaxImportNestingDepth);
// a deeper chain is a compile error at the offending `import`, never a crash.
// The built-in Crypto module is not a filesystem import and does not consume
// an import nesting level.

listen :8080                      // one cleartext IPv4 wildcard listener
tls "api.example.com", cert: env("CERT"), key: env("KEY")
defaults { clientMaxBodySize: 10mb }

let users = upstream { "10.0.0.1:8080" }            // ⏳ builder form; current: upstream users at "10.0.0.1:8080"
let buckets = Cache<IP, i64>(capacity: 100000)     // lossy per-key state

struct Ctx { userId: str }        // types
func auth(_ req: Request, role: str) { ... }     // middleware/helpers
timer cleanup, every: 1m { ... }  // background tasks (1ms+ intervals; body: no req/forward/wait)
timer push, every: 5s, shard: 0 { ... }   // shard-pinned singleton (default: every shard)
init { ... }    shutdown { ... }  // lifecycle hooks
route GET "/health" { return 200 } // zero or more top-level route declarations
accessLog { path: "/var/log/rut/access.log", format: downstreamRequestBytes, publication: live }
```

`var` is allowed only inside func/handler bodies — never at top level.

`accessLog` is optional process-start metadata in the main source file. The
current reliable `live` publisher accepts `downstreamRequestBytes` (the
existing request-length line) and `downstreamHost` (the bounded H1 Host
observation profile described below). Imported files cannot declare it.

## Lexical

```swift
// Literals
42  0b101010  0o52  0x2A                // integer literals, default int in unannotated bindings
1_000_000  0xFF_FF                      // integer digit separators
3.14                                    // ⏳ floating-point literals
"text"   "\(req.path)/x"                // strings, \() interpolation (ONLY form)
500ms  1s  5m  1h                       // Duration (1d ⏳ — lexer knows ms/s/m/h only)
64b  1kb  16kb  1mb  1gb  0b            // ByteSize (unit adjacent; `0b` is zero bytes,
                                        // a binary literal still needs a digit: 0b1)
10.0.0.0/8                              // CIDR
:8080                                   // Port
re"^/api/v\d+"                          // Regex (compile-time validated)
true  false  nil
json({ users: [], total: 0 })           // bounded JSON construction; failure is optional

// Operators — each symbol has exactly one meaning in expressions
&&  ||  !                               // boolean (identical to Swift)
|                                       // pipeline ONLY (see below)
+  -  *  /  %                           // checked at each arithmetic step
int(retries) + 1                        // ordinary signed integer, up to 128 bits
u8(value)                               // checked conversion to a compact unsigned byte
==  !=  <  >  <=  >=                    // comparison
=>                                      // single-expression body / match arm
->                                      // function return type
@                                       // decorator

// Bitwise functions take same-width integers. Out-of-range left shifts give
// zero. Right shifts fill with the sign bit for signed integers and zero for unsigned.
bitwise.and(a, b)  bitwise.or(a, b)  bitwise.xor(a, b)
bitwise.flip(a)    bitwise.shiftLeft(a, n)  bitwise.shiftRight(a, n)
```

Statements end at newline (no semicolons). Blocks need no commas between items.
Comments: `// line only`.

Unwrapped `str` values also support `+` concatenation, `.hasPrefix(str)`,
`.hasSuffix(str)`, `.contains(str)`, `.trimPrefix(str)`, `.trimSuffix(str)`
and `.isEmpty`. These operations compare bytes; concatenation owns bounded
arena storage and stops on allocation failure.
They do not implicitly convert Bytes or optional values. Source interpolation
remains restricted to the separately documented forms.

`text.trimPrefix(prefix)` and `text.trimSuffix(suffix)` return an unwrapped
`str` view into `text`, removing exactly one matching prefix/suffix. A nonmatching,
longer or empty affix leaves the view unchanged; a full match produces an empty
string. Matching is case-sensitive and byte-exact, including embedded NULs; no
Unicode normalization or repeated removal occurs in these affix methods. Both
operands must be unwrapped `str`. These methods allocate no storage and retain
the input's lifetime; compose them with helpers and consistent-hash keys like
other pure string expressions. Trimming alone does not validate a credential:
check its scheme and reject an empty token explicitly.

```swift
route GET "/token" {
    guard let header = req.uniqueHeader("Authorization") else { return 401 }
    guard header.hasPrefix("Bearer ") else { return 401 }
    let token = header.trimPrefix("Bearer ")
    guard !token.isEmpty else { return 401 }
    return 204
}
```


### Byte-string core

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
Runnable example: [string-core.rut](../examples/string-core.rut).

## Bindings and control flow

```swift
let x = 42                    // immutable (default)
var n = 0                     // mutable, route-handler-local only (reassigned with `n = expr`)
const key = env("SECRET")     // must be compile-time evaluable

// In bounded runtime-range handlers, local declarations and assignments execute
// in source order; a later binding observes the preceding mutation or loop state.
// Recover fallible local initializers explicitly in runtime-ordered handlers.

if cond { ... } else { ... }              // bool branch — always braces
if let v = expr { ... } else { ... }      // bind usable value in then-branch; error-capable AND
                                          // pure-optional exprs (req.query/header) both work
guard cond else { return 400 }            // cond MUST be bool; else must exit
guard let v = expr else { return 400 }    // bind or exit; error-capable AND pure-optional
                                          // exprs both work
guard let v else { ... }                  // Swift 5.7 shorthand: rebind v

match status {                            // general dispatch — no `case` keyword
    100..<200 => "info"                   // constant integer range arms (`...`, `..<`)
    404       => "gone"                   // specific arms precede wider ranges
    200...599 => "ok"                     // refine subject interval inside arm/guard
    _         => "other"                  // exhaustive: all cases or _ (range exhaustiveness ⏳)
}

for item in [1, 2, 3] {                   // static array literal or route-local alias,
                                          // unrolled at compile time; no runtime iterables
    guard item > 0 else { return 400 }    // break/continue: body stmt, guard else,
                                          // single-stmt if branch; outer-var assignment is
                                          // unsupported; still no while
}

for i in 0..<n {                          // bounded runtime integer range (`..<` or `...`,
                                          // verifier-proven bound <= 1024 iterations)
    n = n + 1                             // supports `var` reassignment, `break`, `continue`,
}                                         // `guard`, and `if` branches; still no `while`
                                          // a reachable next iteration is required; loops whose
                                          // body only returns/breaks, `match`, and compound
                                          // timer-if branches are unsupported

defer conn.close()                        // ⏳ runs on every exit path, LIFO (no defer in parser yet)
```

Named route tuple bindings cannot capture mutable locals. Snapshot a scalar into
an immutable `let` first if it needs to appear in a tuple:

```swift
var count = 0
let savedCount = count
let pair = (savedCount, 2)
```

Nil/error handling — pick by situation, nothing else exists:

| Situation | Write |
|---|---|
| fallback value | `req.query("page").or("1")` (eager sugar for `any(x, default)`) |
| branch if present | `if let v = expr { ... } else { ... }` |
| stop if absent/failed | `guard let v = expr else { return 400 }` |
| bare presence test | `x != nil` / `x == nil` (nil and error are uniformly "absent"; never-nil sources are a compile error) |
| failure *reason* matters | `match` on the error |

There is NO `x?` postfix, NO `?.`, NO `??`, NO force-unwrap `!x`/`x!`, no
exceptions, no try/catch. `!` is logical not only.

## return vs respond — the one asymmetry to remember

- **Handler** (route entry body): its value IS the response → `return 200`,
  `return 200, body`, `return resp`, `return forward(x, load_balance: .roundRobin)`.
- **Middleware/helper func**: `return` only produces the function's normal
  value (or passes through); to end the whole request immediately use
  **`respond`**: `respond 401` / `respond 401, "expired"` / `respond 401, b"\x00"` /
  `respond resp`.
  A helper-local Response may carry ordered literal `set`/`add`/`remove`
  mutations. A `chain after` helper may receive the runtime `Response` and add
  ordered header effects to the selected response, including an explicit guard rejection.

```swift
struct Claims { sub: str role: str }

func auth(_ req: Request, role: str) -> User {
    let token = req.header("X-JWT").or("")
    guard let document = jwtDecode(token, env("JWT_SECRET")) else {
        respond 401
    }
    guard let claims = json.decode(Claims, document) else { respond 401 }
    guard claims.role == role else { respond 403 }
    return User(id: claims.sub, role: claims.role)   // normal value
}
```

## Functions, UFCS, pipeline

```swift
func f(_ req: Request, limit: ByteSize) { ... }   // first param unlabeled, rest named
f(req, limit: 1mb)                // ⏳ mixed positional+named call args (parser rejects the label)
req.f(limit: 1mb)                 // UFCS: t.f(a) == f(t, a) — use when value
                                  // flows into the FIRST parameter
// ⏳ String prefix built-ins are planned; use the X-JWT extraction above today.

// Pipeline | — use when the value lands in a NON-first position.
// RHS must be a call with an explicit _ / _N placeholder (else compile error).
// ⏳ Prefix pipeline built-ins are planned; this syntax is not currently supported.
```

No closures, no function values (`let g = f` is an error), no recursion, no FFI.
All functions inline at compile time.

## Types

Domain types are first-class: `Duration ByteSize StatusCode Method IP CIDR Port
MediaType Regex Time`. Numeric: `i8..i64 u8..u64 f32 f64`, `str`, `[T]`,
tuples `(a, b)` — `.0`/`.1` projection (a generic element does not carry its
type parameter's constraints yet — pass it through a `T` helper parameter) and
`let (x, y) = pair` destructuring at route level and in static for-loop bodies
(other nested bodies pending)

`Bytes` is an immutable raw-byte view, distinct from `str`. Construct constants
with the existing `b"\x00\xff"` literal syntax (at most 4096 decoded bytes per
literal). `.count` is an `i32` byte count; `.isEmpty` is a Bool property.
Equality, inequality and generic `Eq` compare exact bytes, including NUL and
non-UTF-8 bytes. Helpers may accept/return Bytes, imports preserve its type,
and ordinary HTTP locals can hold Bytes values. `req.bodyBytes` borrows the
request body as Bytes under the same buffering/lifetime rules as `req.body`.
Checked single-byte [subscripts](#bytes-subscripts) and
[field slice/search methods](#bytes-field-extraction) are supported. There is no
implicit text conversion, ordering, `+` concatenation or regex API for Bytes.
Bounded owned concatenation is available with `concatBytes` below.

```swift
struct User {                 // fields: name: type — newline-separated, no commas
    id: str
    role: str
}
variant NetError {            // closed sum type
    timeout
    refused
    dns(str)                  // case with payload
}
match e {
    .timeout   => log.warn("timeout")
    .dns(host) => log.warn("dns", host: host)
    _          => log.warn("other")
}
protocol Hashable { func hash() -> i64 }
User impl Hashable { func hash() -> i64 => fnv64(self.id) }  // Type impl Protocol (NOT impl T: P)

parseInt("42")             // i32? — strict decimal, str or Bytes
parseInt64(b"9223372036854775807")  // i64? — inferred wide result
IP.parse("127.0.0.1")      // IP? — strict IPv4 dotted decimal
// ⏳ parseFloat, IPv6 parsing, CIDR.parse and Duration.parse remain pending
200 as str            // ⏳ infallible conversion (`as` / checked `as?` pending)
```

## Source integer literals

Integer literals use decimal digits, or the lowercase prefixes `0b` (binary),
`0o` (octal), and `0x` (hexadecimal). Hexadecimal digits accept either case.
Following the [Swift lexical grammar](https://docs.swift.org/latest/documentation/the-swift-programming-language/lexicalstructure/),
the first character after a prefix must be a radix digit; later characters may
be digits or underscores. Repeated and trailing underscores are accepted:
`1__000_`, `0xF__`. A leading underscore is an identifier character, not an
integer separator. Decimal leading zeros do not select octal (`0009 == 9`).

An unannotated integer binding has type `int` with range −2¹²⁷ through
2¹²⁷ − 1. Literal magnitudes outside that range are compile errors. The
compiler selects signed 64-bit arithmetic when it proves the operation fits
and otherwise checks the signed 128-bit result. Explicit signed and unsigned
8-, 16-, 32- and 64-bit fields keep their width in arithmetic.

```swift
struct Budget { retries: u8 deadline: int }
```

At 255 retries, `budget.retries + 1` produces a checked failure and
`int(budget.retries) + 1` produces 256. Converting 256 to `u8` fails. Each ordinary integer
operator exposes `.overflow` and `.value`. A successful check of the same
result makes `.value` available. A static range proof makes `.overflow`
constant `false` and removes the runtime overflow check. Checked chains evaluate
each operand once and propagate prior failure. The caller chooses how to handle
overflow, underflow and zero divisors. A signed minimum divided by −1 fails at the
operation's width and its remainder is zero. Intentional modular arithmetic
uses Swift-exact `&+`, `&-` and `&*`, which return the wrapped operand-width
scalar without an overflow status.

Standalone narrowing casts (`u8(x)`, `i32(x)`, etc.) keep their existing
trapping conversion behavior (eliding checks when static range analysis proves
the value fits); they are not replacements for checked arithmetic. After a
successful `.overflow` check, `.value` may be used in an ordinary tuple or branch
result, but a branch merge must not erase the checked carrier provenance.

Unified range-bounded integers (`Int<Lo...Hi>`, `Int<Lo..<Hi>`, `Int<Lo, Hi>`,
explicit-storage forms `Base<Lo...Hi>` / `Base<Lo..<Hi>` / `Base<Lo, Hi>` where
`Base` is `i8..i64`, `u8..u64`, or `int`, and transparent `type` aliases) are
implemented across Phases 1 and 2, with `i8..i64`, `u8..u64`, and `int` as
canonical aliases of `Int<Min...Max>`:

- **Checked conversion vs. infallible widening `Target(expr)`**: subset
  conversions (`[A, B] ⊆ [C, D]`) yield non-optional `Target` with zero runtime
  check; disjoint bounds are compile errors; partial overlaps yield `Target?`
  (omitting lower or upper checks already proven statically).
- **Exact interval inference & unwrapping**: range-bounded `+`, `-`, `*`, `/`,
  `%`, and unary `-` infer exact `i128` result bounds `Int<R_lo...R_hi>`
  (falling back to checked `int` if intermediate bounds exceed `i128` or divisor
  is always zero). When static intervals prove no overflow and `0 ∉ divisor`,
  `.overflow` folds to `false`, the expression unwraps directly as
  `Int<R_lo...R_hi>` (or via `.value`), runtime overflow/div-zero checks are
  omitted, and safe `int` operations fitting in `i64` execute in 64 bits.
- **Control-flow refinement & boundary checks**: `guard`, `if`, and constant
  `match` range arms (`Lo...Hi`, `Lo..<Hi`, `K`, endpoint `!=`, `&&`, `||`)
  narrow immutable local intervals across routes and helpers; `struct` literals
  and `json.decode` enforce `[Lo, Hi]` bounds. Wrapping (`&+`, `&-`, `&*`) stays
  restricted to unconstrained `i8..i64`, `u8..u64`, and `int`; `bitwise.*` stays
  restricted to unconstrained `i8..i64` and `u8..u64`.
- **Phase 3 (⏳ pending)**: LLVM `!range` metadata on narrow loads/returns,
  array/`Bytes` bounds-check elimination from index intervals, and wildcard-free
  bounded-range `match` exhaustiveness. See the
  [design specification](range-integers.md).

Direct integer variant payloads and integer bindings for generic type parameters
currently require `i32`. To carry another width in a variant, put it in a
concrete struct field and use that struct as the payload.

An unannotated `int` may cross a fallible helper boundary and be recovered with
`guard let`, `if let` or `.or(...)`. Its error carrier preserves the full
128-bit payload. A fallible `i64` result requires explicit recovery before it
crosses a helper's return boundary.

The same decoder and field-specific bounds apply to integer configuration
arguments, status codes, match patterns and bare integer `wait` milliseconds.

Numeric listener addresses and ports retain their plain decimal wire grammar.
Duration literals retain decimal digits followed immediately by `ms/s/m/h`;
radix prefixes and separators are not supported there. In the existing
ByteSize configuration positions, separate a radix integer and unit with
whitespace (`0x10 kb`); decimal forms such as `16kb` remain accepted.
Runtime `parseInt`/`parseInt64` continue to accept decimal text only.
Floating-point literals remain absent.

## Decimal integer parsing

`parseInt(value)` returns `i32?`; `parseInt64(value)` returns `i64?`.
Both accept an unwrapped `str` or `Bytes`, without imports, allocation or text
conversion. The **entire** input must match `[+-]?[0-9]+` and fit the signed
result range. Leading zeros and signed zero are accepted. Empty input, spaces,
CRLF, embedded NUL, non-ASCII digits, suffixes, fractions, exponents and overflow
return `nil`; there is no trimming, wrapping, clamping or partial parsing.
They do not modify `netError()`. Ordinary user functions can shadow these names.

```swift
route POST "/number" {
    guard let count = parseInt(req.query("count").or("20")) else { return 400 }
    guard let sequence = parseInt64(req.bodyBytes) else { return 400 }
    guard count > 0 && sequence >= 0 else { return 422 }
    return 204
}
```

Use `guard let`, `if let`, `== nil` or `.or(...)` to handle failure. The existing
`i64(...)` builtin widens an `i32`; it does not parse text. The decimal parsers return signed values. See
[the parsing contract and performance study](parse-integers.md).

## IPv4 text parsing

`IP.parse(text) -> IP?` accepts one unwrapped `str`. It consumes the whole span
as exactly four ASCII decimal octets (0–255), separated by dots. An octet with
more than one digit cannot start with zero. Empty input, whitespace, signs,
embedded NULs, hostnames, shorthand/integer/hex/octal forms, ports, CIDR suffixes,
IPv6 and mapped IPv6 return nil. `0.0.0.0` is a present IP value, distinct from
nil. This slice uses the current 32-bit IP carrier and does not add IPv6 support.

```swift
route POST "/peer" {
    guard let address = IP.parse(req.body) else { return 400 }
    guard address == req.remoteAddr else { return 403 }
    return 204
}
```

The parser allocates no storage, retains no input, performs no I/O and needs no
connection, arena, terminator or input padding. Its result uses the same network
byte order as `req.remoteAddr`, so equality, `Cache<IP, i64>` keys and bounded
consistent-hash keys use the existing IP representation. Optional results work
with `guard let`, `if let`, nil checks and `.or(anIP)`; string/integer fallbacks
are rejected. Inlined helpers and WebSocket callbacks can use this pure parse.
User bindings/types/import namespaces named `IP` shadow the builtin namespace.
Parsing a header does not establish trust in that header; forwarding policies
must separately decide which peers may supply client addresses.

## IPv4 CIDR matching

`ipInCidr(ip, cidr) -> bool` accepts an unwrapped `IP` and an unwrapped `str`.
The CIDR string must be a strict dotted-decimal IPv4 address (`0–255` octets, no
leading zeros) followed by `/` and a decimal prefix length `0–32` (no leading
zero on two-digit prefixes, no whitespace). Malformed CIDR strings return
`false`. Both arguments are non-optional; user bindings named `ipInCidr` shadow
the builtin.

```swift
route GET "/internal" {
    guard ipInCidr(req.remoteAddr, "10.0.0.0/8") else { return 403 }
    return 200
}
```

## GeoIP country lookup library

Build the standalone lookup tool with
`cmake -S . -B build -DRUT_ENABLE_GEOIP=ON` and
`cmake --build build --target rut-geoip`. Run it alongside Rut:

```bash
./build/helpers/geoip/rut-geoip /path/to/GeoLite2-Country.mmdb 9931
GEOIP_ENDPOINT='{"address":"127.0.0.1","port":9931}' ./build/src/rut gateway.rut
```

```rut
import * as geoip from "../lib/geoip.rut"

route POST "/region" {
    let pending = geoip.country(req.body)
    guard let country = pending else { return 404 }
    if country == b"DE" { return 204 } else { return 403 }
}
```

`geoip.country(str)` sends a strict IPv4 address over request-scoped UDP and
returns two ASCII country-code bytes as an optional `Bytes` result. Invalid
addresses, absent country codes and failed lookups yield `nil`. The endpoint is
resolved at compilation/load time. The lookup tool binds to IPv4 loopback
and opens one read-only MaxMind database mapping. Replace the database by
atomic rename and restart the lookup tool to load the new file.

## Process access log

```swift
accessLog {
    path: "/var/log/rut/host.log",
    format: downstreamHost,
    publication: live
}
```

`downstreamHost` emits one versioned ASCII line per completed strict HTTP/1
request:

```text
host1 request_bytes=<decimal> status=<decimal> host_state=<state> host_length=<decimal> host_hex=<hex-or-dash> upstream_history=unavailable
```

The Host value is the observed downstream semantic value after HTTP optional
whitespace trimming. `host_hex` uses lowercase hex so arbitrary bytes cannot
create a second line. States are `complete`, `empty`, `absent`, `duplicate`,
`over_limit`, `unavailable`, and `invalid`; only `complete` carries bytes.
`downstreamHost` does not change request acceptance, validate Host authority,
or claim upstream-attempt history. H2 stream publication is not part of this
profile. The existing `downstreamRequestBytes` output remains byte-identical.

When using the legacy CLI sink `--access-log PATH`, add
`--access-log-path-only` to omit queries from logged targets. The mode records
the original encoded path without the first literal `?` or anything after it.
Encoded `%3F` remains part of the path. It applies before the 128-byte output
bound to available strict HTTP/1 targets and admitted HTTP/2 gRPC targets.
Invalid and unavailable targets retain their markers. The option works with
`--access-log-compress` and is rejected with source `accessLog` or without a
legacy sink. Ordinary HTTP/2 target availability is unchanged.

## Request / Response

```swift
// Typed built-in properties (standard headers)
req.method == .GET          req.path (str)           req.remoteAddr (IP)
req.contentLength (ByteSize)  req.contentType (MediaType)
req.authorization (str?)   req.host  req.userAgent  req.origin (str?)

// Raw headers — function access ONLY (never req.X-Foo property syntax)
req.header("X-Request-ID")   // str?
req.uniqueHeader("X-API-Key") // str?; missing or duplicate fields yield nil
req.headerCount("X-Tag")     // i32; count of matching fields (-1 on parse/name error)
req.headerAt("X-Tag", i)     // str?; 0-based borrowed field value (nil if out of range)
req.set("X-User-ID", "123")  // ✅ replace/dedupe; statement-only; string values may be dynamic
req.add("X-Tag", "a")        // ✅ preserve existing fields and append; string values may be dynamic
req.remove("Authorization")  // ✅ delete every matching field before forwarding
req.getAll("Accept")         // Collected<str>?
// Literal nonempty HTTP token name; original values in wire order, case-insensitive.
// Absence is an empty collection; malformed requests or budget failure yield nil.
// Values are copied, including empty values; commas are not split.
// HTTP/2 uses the synthesized request view: :authority becomes Host, Cookie
// fields are joined, and Content-Length can be synthesized for the body bridge.
// Other repeated fields retain their order.
// Routes containing explicit wait do not support req.getAll yet.

// Route captures / query / cookies / body
req.params.id                // from :id — captures NEVER shadow built-ins
req.query("page")            // str? (first value)
req.queryCount("tags")       // i32; count of matching query params (-1 on parse/name error)
req.queryAt("tags", i)       // str?; 0-based borrowed query value (nil if out of range)
req.queryAll("tags")         // Collected<str>? — all raw matching values, in order
req.cookie("session")        // str? (first match)
req.uniqueCookie("session")  // str? (exactly one matching pair)
req.body(User)               // typed parse, error-capable → guard let
req.body                     // raw body as str
req.bodyBytes                // raw body as Bytes; same request-body buffering rules
req.bodyJson()               // dynamic Json, error-capable
req.ctx.userId               // typed per-request context (user declares struct Ctx)

// uniqueCookie requires a nonempty literal HTTP token name. Names are
// case-sensitive. Absent or duplicate pairs yield nil, even across Cookie
// fields; one empty value remains present. It reads the original parsed
// request with cookie() pair rules. HTTP/2 Cookie fields are joined in the
// synthesized request view.

// Response construction — names are literal; values may be runtime strings
let resp = response(429)          // ✅ literal status
return response(200, body: "static body") // ✅ configured local/static body, ≤ 1 MiB
resp.set("Retry-After", "60")     // ✅ literal replace/dedupe
resp.set("X-Request-Path", req.path) // ✅ dynamic value
resp.remove("Server")             // ✅ literal delete
resp.add("Set-Cookie", "a=1")     // ✅ literal append/multi-value
resp.header("Retry-After")        // ✅ str?; observes prior set/add/remove mutations
resp.body = json(data)            // body
resp.status                       // StatusCode, read/write
return resp
```

Unwrap the result of `req.getAll` before reading `.count` or using `.get(index)`.
Indexing starts at zero and returns `nil` outside the collection. The request
view used by `getAll` is limited to 128 header fields. The collection copies its
values into the existing request arena and shares its allocation budget.

`req.queryAll("tags")` requires a nonempty literal raw query key. Keys are
case-sensitive and cannot contain ASCII whitespace/control bytes, `&`, `=` or `#`.
Values follow request-target order; `?tags` and `?tags=` each contribute one
empty value, while empty `&` segments are ignored. Only `&` separates pairs;
the first `=` separates key and value. Parsing stops at `#`. Percent escapes,
`+`, semicolons and non-ASCII bytes are preserved without decoding or
normalization, matching `req.query`'s raw-value behavior.

The result is `Collected<str>?`, with `.count` and `.get(index)` after unwrap.
Bind the read (or a helper returning it) to `let` before `guard let`/`if let`,
as below. Fresh reads directly in these narrowing expressions are rejected
until they can be lowered with one evaluation.

No match, no query, or an empty query produces a present empty collection.
More than 64 matching values, a malformed request, missing arena storage,
SlicePool exhaustion or the shared 256 KiB arena budget produces nil; no
truncated collection is exposed. Unrelated query keys do not consume the
64-value limit. Collection strings are copied and remain valid until request
retirement/reset. HTTP/2 reads the synthesized request-target view. Explicit
`wait` routes, including hidden helper reads, and timer/WebSocket callbacks
cannot read this request-owned collection yet.

```swift
route GET "/tags" {
    let pending = req.queryAll("tag")
    guard let tags = pending else { return 503 }
    guard let first = tags.get(0) else { return 404 }
    return response(200, body: first)
}
```


`text.split(separator)` and `split(text, separator)` split byte strings into
`Collected<str>?`. Both operands must be unwrapped `str` values. The explicit
pipeline form is `text | split(_, separator)`. A user-defined `split` binding
keeps ordinary name resolution.

The separator is a complete byte sequence, matched left to right without
overlap. Leading, trailing and consecutive separators produce empty fields;
empty input produces one present empty field. Bytes, including NUL and percent
escapes, are preserved. The separator must contain 1–256 bytes, the input may
contain at most 8192 bytes, and the result may contain at most 64 fields. Invalid
bounds, missing storage, SlicePool exhaustion or the shared 256 KiB request
arena budget produce nil, with no truncated result.

Bind the split (including a helper returning it) to `let` before narrowing with
`guard let` or `if let`; fresh splits nested inside narrowing expressions are
also rejected to ensure one evaluation. After unwrap, use `.count` and
zero-based `.get(index)`; out-of-range indices return nil. Fields own copies
until request retirement/reset. Splitting is supported in HTTP routes and
helpers called by them; explicit `wait` routes and timer/WebSocket callbacks
cannot use it yet. General arrays and collection iteration remain unimplemented.

```swift
route POST "/fields" {
    let pending = req.body.split(",")
    guard let fields = pending else { return 503 }
    guard let first = fields.get(0) else { return 404 }
    return response(200, body: first)
}
```

Ordinary local HTTP/1 responses mirror the version of a complete strictly
parsed request (`HTTP/1.0` or `HTTP/1.1`). Responses to requests without a
captured valid version keep the HTTP/1.1 fallback. This does not change
keep-alive/close decisions or body framing. Configured strict-local,
redirect, and proxy/failure policy responses remain HTTP/1.1; generic
proxy/upstream errors keep their existing HTTP/1.1 default. Ordinary JIT-local
error publishers, including EventYield invalid-target errors, use the captured
request version. HTTP/2 uses its separate serializer.

`req.set` and `req.add` take literal header names and non-optional string
values. A request can record up to 16 header mutations and copy up to 8 KiB of
names and values for dynamic mutations into request-owned storage. Invalid
runtime values or exhausted bounds stop forwarding.

Dynamic handler-local Response mutations require a direct route with no guards,
decorators, `wait`, or `for`, exactly one builder, and that builder must be
returned directly. A `chain after` helper must have exactly one `Response`
parameter and may use `set`/`add`/`remove` with literal names and runtime string
values. For `set`, an optional string with value nil removes the header.
The selected direct response, forward or explicit guard status return commits
the mutations. A guard that forwards or redirects does not commit them.

[wait-chain-after.rut](../examples/wait-chain-after.rut) shows a chain with
two waits and early returns. Ordinary event waits and terminal two-arm HTTP
races evaluate the chain's header values once on the selected response path.
A suspended or cancelled request has no pending chain headers.

[loop-chain-after.rut](../examples/loop-chain-after.rut) applies the same
rule to `for`. Static array loops and bounded range loops run the chain once
when the route returns or forwards. This includes an explicit guard status
inside a loop and the response after a loop with zero iterations. A `break`,
`continue` or suspended `httpCall` does not run the chain.

On wait and loop routes, use literals or request reads such as `req.path` and
`req.header("X-Tag")`. Header values that require ordered evaluation (including
string concatenation) or another suspension remain unsupported. Redirects,
clean-prefix rewrites and explicit forward request/response policies keep
their existing restrictions. Buffered response body/status access remains ⏳.

After existing strict inventory and pre-route fail-closed fences, HTTP/1
request admission rejects unsupported or ambiguous `Transfer-Encoding` and
every request combining `Content-Length` with `Transfer-Encoding` using `400`
and connection close before route handlers or upstream effects. HTTP/1.0
requests with any `Transfer-Encoding` are rejected. For HTTP/1.1, a final
`chunked` coding remains supported, including `gzip, chunked`; the transparent
proxy path preserves those request header and body bytes and uses the chunk
boundary to keep any pipelined successor separate. Fragmented headers are
classified only after the complete header arrives. On the parse-error fallback
path, a complete header whose prefix, after optional OWS, begins with a line
break is rejected because its request-line boundary is not trustworthy.
Non-empty malformed first lines without a raw `Transfer-Encoding` field retain
the legacy fallback behavior.

The literal `response(status, body: "...")` form is limited to 1 MiB. Its bytes
are a non-owning view into the loaded program's RIR/module response-body
storage; `LoadedProgram` keeps that storage alive through teardown and reload
retirement. A runtime `str` body such as `req.body` is limited to one 16 KiB
`SlicePool` slice; HTTP/1 response headers share the bounded output buffer, so
the usable body limit can be lower. HTTP/2 copies a dynamic body into
stream-owned storage so it survives flow-control stalls. JSON construction
keeps its separate 8 KiB limit. Dynamic `resp.body` mutation remains ⏳.
For dynamic response headers, JSON content type is inferred from a typed `Json`
body or an immutable encoded-string alias. Mutable `str` locals do not preserve
JSON provenance through reassignment; add an explicit
`Content-Type: application/json` header when a mutable string contains JSON.

For HTTP/2, the current bounded `HEAD` support applies to ordinary local JIT
`ReturnStatus` responses with a configured representation body, including
immediate, deferred-request-body, and timer-resumed handlers. It keeps the
configured `Content-Length` and ends on HEADERS without DATA. Existing route
matching still decides whether a HEAD request reaches a handler. Static,
default, unmatched, firewall, validation, and other status-only results remain
status-only; redirect remains unsupported, and proxy/strict-local behavior is
unchanged. This does not claim HEAD equivalence for every HTTP/2 response path.

`body: "..."` keeps the raw source spelling of backslash sequences. To place
exact bytes — newline, quote, backslash, a `\xNN` byte, or a non-ASCII byte —
use the byte-string form `body: b"..."`, which decodes `\n`, `\r`, `\t`, `\\`,
`\"`, and `\xNN` and is limited to 4096 decoded bytes (the same exact-byte bound
as failure/strict response bodies). Invalid or truncated escapes reject at parse
time, so a bad literal never reaches a published config.

Statuses that cannot carry a representation body — `1xx`, `204`, `205`, and
`304` — are serialized with no representation body. HTTP/1 emits
`Content-Length: 0`; HTTP/2 emits an END_STREAM HEADERS frame with no DATA and
omits `content-length` for the zero length. A configured body for one of those
statuses is dropped on the wire (it is not a commit failure), matching the
ordinary local-response framing for the other no-body statuses.

For ordinary local HTTP/1 responses, a parsed `HEAD` request uses the selected
publisher's status and representation headers, including its representation
`Content-Length`, and emits no response body bytes. Large configured bodies do
not start memory, file, or TLS body continuations for HEAD. This contract also applies to the closing 500 fallback when a dynamic JSON response
cannot be published; that fallback preserves the captured HTTP/1 version.
This behavior does not change route matching, the explicit strict-local or proxy
response policies, or GET-only metrics and redirect admission. For HTTP/2, the
bounded ordinary local JIT `ReturnStatus` HEAD case described above is the only
ordinary response path changed; other HTTP/2 publishers and proxy/strict-local
behavior remain unchanged.

## State types (top-level, per-shard, bounded)

```swift
let buckets = Cache<IP, i64>(capacity: 100000)   // lossy per-key slots
let tat = buckets.get(req.remoteAddr).or(0)      // i64? — miss = never-seen OR evicted; ALWAYS handle
buckets.set(req.remoteAddr, v)                   // bare statement, before any guard/wait/for;
                                                 // may evict a colliding neighbor
// Never store anything whose absence yields a wrong answer (sessions,
// in-flight counts). Rate limiting over Cache is implemented in
// examples/ratelimit.rut; Counter<K> is deleted.
// A leading set is materialized in the entry prelude and meters every attempt.
// A set inside a selected if/match branch executes on that branch immediately
// before its terminal body, enabling meter-on-accept policies. Cache ops are
// rejected in routes containing wait; branch-local writes are also rejected
// in static-for routes until their unrolled step graph carries effects.
// `return forward(...)` is a terminator, NOT a wait — the rate-limit-then-
// forward proxy pattern composes fine. set is not an expression.

// Strict non-evicting per-shard hash table (eBPF BPF_MAP_TYPE_HASH model):
// fixed capacity (<= 2M entries, <= 256 MiB/shard), open-addressed with <=50%
// load factor and backward-shift deletion (zero tombstones). Keys are stored
// verbatim in fixed-stride slots (exact byte comparison; zero collision aliasing).
// Full table or oversized str key (> maxKeyBytes) fails visibly returning false.
let counts = Hash<str, i64>(capacity: 4096)                  // default maxKeyBytes: 256
let shortK = Hash<str, i64>(capacity: 4096, maxKeyBytes: 64) // maxKeyBytes in 1..4096
let byIp   = Hash<IP, i64>(capacity: 4096)
let byId   = Hash<i64, i64>(capacity: 4096)

let v      = counts.get(key)            // i64? — nil iff absent (never evicted)
let ok     = counts.set(key, 1)         // bool — false when full or key.len > maxKeyBytes
let gone   = counts.remove(key)         // bool — true if key existed and was removed
let live   = counts.count               // i64  — current live entry count

// Exact indexed per-shard in-flight concurrency counter (eBPF ARRAY model):
// fixed capacity (1..65536 slots), zero hashing, zero eviction. Each acquire()
// binds a value-only lease token to the request/connection lifecycle so
// completion, early return, timeout, or client disconnect releases it exactly
// once without `defer`.
let inflight = Gauge(capacity: 64)
let admitted = inflight.acquire(0, 10)  // bool — increments slot 0 iff < 10; auto-released
let active   = inflight.get(0)          // i64? — current in-flight count (nil if out of range)
let cap      = inflight.capacity        // i64  — declared slot count

let cache     = LRU<str, str>(capacity: 10000, ttl: 5m, coalesce: true)  // ⏳ pending
// Exact IPv4 LPM radix trie set (eBPF BPF_MAP_TYPE_LPM_TRIE model):
// preallocated 2*capacity+4 node pool with intrusive freelist; zero eviction,
// full capacity or malformed CIDR fails visibly returning false.
let blacklist = Set<IP>(capacity: 100000)      // exact IPv4 host set
let denyCidr  = Set<CIDR>(capacity: 10000)     // IPv4 CIDR LPM prefix set
let added     = denyCidr.add("10.0.0.0/8")     // bool (Set<IP>.add takes IP)
let matched   = denyCidr.contains(req.remoteAddr)  // bool — true if any covering prefix matches
let removed   = denyCidr.remove("10.0.0.0/8")  // bool — prunes and reclaims trie nodes
let total     = denyCidr.count                 // i64  — live prefix count
let seen      = Bloom<str>(capacity: 1000000, errorRate: 0.01)           // ⏳ pending
let flags     = Bitmap(size: 256)                                        // ⏳ pending

// ⏳ single-owner routing: consistent: true (+ // rut:allow(consistent)); Cache
// remains lossy and separate get/set operations are not an atomic update.
// ⏳ cross-node backend is unspecified until Cache has a freshness contract.
```

### Cross-shard notification

```swift
let flags = Cache<IP, i64>(capacity: 4096)

route POST "/propagate" {
    guard let target = parseInt(req.query("shard").or("")) else { return 400 }
    notify(target) flags.set(req.remoteAddr, 1)
    return 204
}
```

`notify(shard)` takes a non-optional, non-fallible `i32` or `i64` expression.
The target is a zero-based index into the configured shards. The caller
computes the index, and a local target applies the write immediately. For a
remote target, the sender evaluates the arguments and the destination applies
the copied values to its own cache. HTTP success confirms admission. An index
outside the configured range or a full or closed destination queue returns
HTTP 503. Updates already admitted by earlier statements remain admitted.

Use one or more consecutive notifications after the guards and immediately
before a direct return in a route or timer body. The supported operation is
`Cache<IP, i64>.set`. Within a sender and destination pair, delivery follows
send order. Pending updates apply across a reload when the cache declaration
keeps its identity and capacity. A removed or resized cache invalidates
pending updates for its previous incarnation.

## Routing

```swift
route GET "/health" { return 200 }
route "/" { return 404 }                          // all methods (omit METHOD)
route GET "/users/:id" {                         // capture: req.params.id
    return forward(userService, load_balance: .roundRobin)
}

@rateLimit(limit: 1000, window: 1m)               // official decorator applies
route POST "/form" { return 204 }                 // to this one route
```

The compiler admits at most 128 HTTP routes in total across global and Host
scopes, independently of up to 16 timers. For example, 16 API versions with eight
resource routes each use the full HTTP quota. Other limits, including tokens,
response bodies, policies, upstreams and Host scopes, remain independent and may
be reached first. Routes are configured statically. Dynamic version management
remains unsupported.

The shipped parser accepts repeated top-level `route METHOD "pattern"`
declarations and the method-omitted form `route "pattern"`, which matches all
HTTP methods. Literal routes match a complete segment prefix: `/api` matches
`/api` and `/api/x`, but not `/apifoo`; `/` supplies the fallback. This applies
to both scalar and JIT dispatch. Query strings do not affect this selection.
For HTTP/1, routing and deferred rematches retain the complete admitted path
within the request receive-buffer bound. Longer paths use connection-owned
storage. If it is unavailable, the connection closes before route dispatch.
The access-log path snapshot retains its existing separate size limit.
There is no `ANY` route keyword; write the omitted-method form.
The grouped `route { ... }` surface (middleware pattern
bindings, host/path groups, method unions, typed captures, expression entries,
and `_` catch-all) is ⏳ target syntax and must not be emitted yet.

Precedence: literal segment > `:param` > `*rest`; exact host > wildcard > `_`.
Indistinguishable routes are a compile error. Stable middleware uses an explicit
`chain` direction:

```swift
func add_trace(_ req: i32, _ resp: Response) -> i32 {
    resp.set("X-Request-Path", req.path)
    0
}
chain observability { after add_trace(req, resp) }
route GET "/users" use chain observability { return forward(users, load_balance: .roundRobin) }
```

`before` helpers may gate a route; `after` currently supports Response header
effects only. A chain-after helper whose lexical body contains checked arithmetic
or an integer cast in a local initializer is rejected during analysis; this keeps
evaluation ordering explicit until lexical checked-helper materialization is
implemented. Ordinary literal/string header expressions remain supported. Full
buffered body/status middleware remains ⏳.

## Explicit load balancing at each forward call

Every `forward` requires an explicit `load_balance` named argument. The accepted
values are `.roundRobin`, `.leastRequests` and `.consistentHash`. Legacy `forward(api)`
is a compile error, including for single-backend upstreams.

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

Every forward site must explicitly name one policy, including single-backend
and host-bound upstreams. `upstream` contains backend/connection configuration;
it does not contain or supply a selection policy. The `at "ip:port"` upstream
form can remain: its callers must supply the argument. There is no default,
inheritance, string spelling, numeric spelling, or policy alias.

Consistent hashing uses weighted rendezvous selection over distinct IPv4 endpoints, including DNS startup snapshots. Both `hash_key` and `hash_seed` are required only for `.consistentHash`:

```swift
route GET "/sticky" {
    guard let tenant = req.header("X-Tenant-ID") else { return 400 }
    return forward(api, load_balance: .consistentHash,
                   hash_key: tenant,
                   hash_seed: env("UPSTREAM_HASH_SEED"))
}
```

The key is a non-optional `str` or `IP`, evaluated once from bounded pure
expressions or already bound locals. Strings use exact bytes, including NUL;
empty or larger-than-4096-byte keys reject with HTTP 400 before upstream I/O.
Native gRPC uses HTTP 200 with trailers-only `grpc-status: 3` instead.
The seed must be a nonzero compile/load-time constant of 32 lowercase hex
characters. Set the same seed across instances for the same mapping; changing
it remaps keys. Backend declaration order, shard count and connection reuse do
not change selection. Weight zero, health, capacity and retry exclusions apply;
no eligible target returns 503. Explicit `wait(upstream(...).connect())` retains
its existing selection policy. WebSocket upgrades are rejected with 503 for this
policy; `websocket(...)` does not accept these arguments. Native ABI 28 requires
recompiling older artifacts. See [the implementation design](consistent-hash-design.md)
for the deterministic algorithm and compatibility boundaries.

A static IPv4 upstream accepts up to 16 backends. DNS snapshots remain limited to
eight addresses; connect attempts and active-probe concurrency remain capped at eight.

Weighted backends use a Swift dictionary literal:
`backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1]`.
Keys are endpoint string literals and values are literal integers (0–65535;
1–8 endpoints), kept in declaration order. Existing string arrays assign all
weights 1. There is no separate `weights` field. Duplicate dictionary keys,
mixed array/dictionary entries, empty collections, nonliteral, negative,
overflowing or out-of-range weights reject at compile time. A zero-weight
endpoint is disabled even during health fail-open and retry. An all-zero
dictionary is valid but has no eligible upstream; HTTP forwarding returns 503.
In HTTP/1 handlers, `wait(upstream(api).connect())` rotates among enabled
backends with health fail-open. If none is enabled, it ends the request with
HTTP 503 before opening an upstream connection.
No selection argument is inferred from the upstream weights.

`.roundRobin` uses smooth weighted selection. `.leastRequests` first compares
active-request/weight ratios exactly, then uses the same weighted selection
among equal-ratio candidates. Equal weights preserve the existing rotating
behavior. Selection credits are per forward site and shard; changes in health,
retry exclusions or least-request eligibility reset credits to avoid recovery
bursts. Credits are fixed-size and allocation-free; RCU replacement configurations
start with fresh credits while old requests retain their original active gauges.
See [weighted-upstream.rut](../examples/weighted-upstream.rut).

Round-robin cursors are per forward site and shard. Least-request counts are
shared across routes using the same upstream backend set on that shard and
count active requests/RPCs, not pooled connections. The policy is part of the
forward operation, including suspended JIT handlers and native gRPC streams.
Least-request ties use the weights at the forward site (rotating when equal). Connecting attempts count as
active; completion, failure, cancellation, and reset release the count once.
Retries release the failed attempt before selecting again. Both algorithms
skip ejected backends when healthy ones exist and retain the existing fail-open
behavior when all are ejected. Empty backend sets remain invalid. See [DESIGN.md §3.4.1](../DESIGN.md#341-listening-tls-and-upstream).

See the [consistent-hash implementation design](consistent-hash-design.md) for
weighted HRW encoding, remapping guarantees and acceptance boundaries.

HTTP/1 forwarding and HTTP/2 streams targeting HTTP/1 origins can fail over after
a TCP connect failure, before sending any application request bytes. The budget
is at most three distinct endpoints, using the original load-balancing policy
and hash digest, target weights and health restrictions. This includes POST
requests that have not reached the origin, within the existing buffered
forwarding profiles for HTTP/2 bodies. HTTP statuses, response resets,
timeouts and native HTTP/2/gRPC origin requests do not gain retries. See
[upstream connect failover](upstream-connect-failover.md).

## Active HTTP upstream health checks

```swift
upstream api {
    backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1]
    health_check: {
        path: "/healthz", interval: 1s, status: 200,
        failure_threshold: 3, success_threshold: 2
    }
}
```

An optional `host: "api.example:8080"` inside `health_check` selects the literal
HTTP Host authority sent on HTTP and HTTPS probes. It accepts a nonempty, valid
authority up to 260 bytes, including port 0; omission uses the probed IPv4
address and port. TCP probes reject this field. It does not change TLS SNI,
certificate verification, or forwarding requests.
An HTTP/1 TLS probe may set `https_sni: "probe.example"` in `health_check`.
This DNS name overrides both SNI and certificate hostname verification for the
probe only. The upstream CA and optional client certificate remain in use; the
business TLS identity, dial address and HTTP Host do not change. The name must
contain valid DNS labels and is rejected for plaintext, TCP and HTTP/2 probes.

Set `require_initial_success: true` in `health_check` to exclude each backend
until its active probes reach the configured consecutive `success_threshold` on
that shard and configuration generation. Business connections do not satisfy the
requirement. Pending endpoints cannot enter fail-open selection; with no eligible
endpoint the request receives 503. Reload resets the latch. The option defaults
to false and applies to supported TCP, HTTP and verified HTTPS probes.

Linux epoll and io_uring issue periodic HTTP/1 GET probes for plaintext upstreams.
A complete response with the expected status counts as success. `status` defaults to
200 and accepts 100–599. Alternatively, `healthy_statuses: [200, 302]` accepts a
nonempty, duplicate-free list of codes in 200–599 and matches exactly; it cannot
be combined with `status`. Optional `unhealthy_statuses: [429, 503]` is a
nonempty, duplicate-free list of 200–599 codes, disjoint from the healthy set
(or the effective singleton `status`, default 200). With this option `status`
must be 200–599; listed unhealthy responses count as failures and unlisted
final statuses leave health and streaks unchanged. Informational responses other
than 101 are consumed until a final response or the probe deadline; 101 counts
as a failure. Without the option, unexpected statuses count as failures as
before. Connect/read errors, malformed responses and timeouts count as failures.
`failure_threshold` ejects after that many consecutive failures, and
`success_threshold` restores after that many consecutive successes. Each
threshold accepts 1–255 and defaults to 1. Alternatively, set one or more of
`tcp_failures`, `timeouts`, and `http_failures` to 0–255. This mode cannot be
combined with `failure_threshold`, and at least one class must be nonzero.
Omitted or zero classes are neutral. TCP probes require `http_failures` to be
zero, and HTTP probes in this mode require `status` to be 200–599. Informational
responses are consumed until a final status; 101 is a protocol failure. Connect,
send, socket, TLS verification, and malformed or truncated response failures
count as TCP failures; expired probe
deadlines and socket timeouts count as timeouts; unexpected complete final HTTP
statuses count as HTTP failures. The optional `unhealthy_statuses` list still
leaves unlisted final statuses neutral. The three counters are independent and a
healthy result clears all of them. Disabled classes preserve all streaks.
In aggregate mode an opposite result resets the streak. Successful business
connections cannot restore an actively ejected target.
An optional `concurrency: 1` limits in-flight probes for this upstream on each
shard to 1–8, including cancellation drain. Omission retains the existing
scheduling behavior. Each shard/target has at most one probe, including cancellation drain. Weight 0
suppresses probes and forwarding. Probe capacity is bounded and reserved away
from client slots; drain starts no new probes. Configuration replacement drops
old results, including reuse of a configuration address. Existing all-ejected
fail-open selection remains unchanged. HTTP probes on TLS upstreams verify the configured CA and server name before sending HTTP/1.1. Application-level HTTP/2/gRPC probes are absent; TCP probes are described below.
See [active-health scope and verification](kong-active-health.md).

Active probes also accept `type: .tcp`:

```swift
upstream greeter {
    host: "127.0.0.1", port: 50051, protocol: .http2
    health_check: {
        type: .tcp, interval: 1s, timeout: 2s,
        failure_threshold: 3, success_threshold: 2
    }
}
```

`type` defaults to `.http`; `.http` may also be explicit. HTTP mode requires
`path` and accepts an optional `status` or `healthy_statuses`, and `unhealthy_statuses`. TCP mode forbids these fields, including
empty paths: a completed TCP connect is success, connection failure/timeout is
failure. TCP probes send no HTTP request, HTTP/2 preface, TLS handshake or other
application bytes, and close immediately after recording the connect result.
They work with plaintext, TLS and HTTP/2/gRPC upstream declarations. This tests
port reachability, not TLS identity or application/gRPC health; the business
connection still performs its configured TLS verification.

Both modes accept optional `timeout` in whole seconds, 1–60 seconds (`1000ms`
and `1m` are equivalent spellings). Zero, fractional seconds, duplicates,
unknown probe types and larger durations are compile/load errors. Omission
preserves the host loop's upstream timeout (30 seconds in ordinary `rut`). The
existing one-second timer wheel bounds the entire probe, not each read; expiry
may be dispatched up to one tick later. Partial HTTP input does not extend it.
TCP mode allocates no response receive slice. Slot reserve, submission budget,
one-probe-per-target guard, reload generation fencing, disabled-weight behavior,
and io_uring cancellation drain apply to both modes. Native ABI 28 requires
recompiling older artifacts. See [tcp-health.rut](../examples/tcp-health.rut).

An upstream can set `connect_timeout: 3s` for each fresh ordinary HTTP/1
TCP connect attempt to a plaintext or verified HTTPS HTTP/1 origin on Linux epoll and io_uring. It accepts whole seconds
from 1s through 63s; omission retains the global upstream timeout. The one-second
wheel may fire a tick late and unrelated activity cannot refresh it. On expiry
the connection retries a distinct eligible backend within the connect attempt
budget when the complete request is buffered and the client is still connected.
Incomplete requests, disconnected or half-closed clients, exhausted budgets,
and failed retirement close without a response. For HTTPS the deadline ends when TCP completes and does not cover the TLS handshake. Completed connect failures
retain their normal retry behavior. HTTP/2, health probes, explicit connect
waits and strict timeout-policy owners keep their existing timing. Native
artifact version 29 requires recompilation.

Static backup targets are opt-in: `failover: ["127.0.0.1:9002"]` names a
nonempty subset of explicit `backends` by normalized IPv4 address and port.
All configured endpoints must have distinct normalized addresses; duplicate or
unknown entries are rejected, and each tier must contain at least one
nonzero-weight target. The healthy-weight floor is evaluated over all
enabled targets first. Selection uses healthy regular targets while any exist,
even if already tried; only when none are healthy may healthy backup targets
be selected. Ejected and zero-weight targets are never used by this policy.
The existing connection attempt limit applies. Recovery immediately restores
regular preference. `roundRobin` and `leastRequests` are supported;
`consistentHash` cannot be combined with failover. The native payload version
changes with this feature; existing native artifacts must be recompiled.

An upstream can set `minimum_healthy_weight_percent: 50` to require a minimum
healthy share of its configured weight. The field accepts integers from 0
through 100. The default, 0, keeps fail-open selection. A positive value counts
only enabled targets and uses both active and passive health. A request's retry
history leaves the percentage unchanged, but selection skips targets already
tried. When the healthy share falls below the threshold, new forwarding and
explicit `wait(upstream(api).connect())` requests receive 503. A retry that
cannot select another target retains its earlier failure result. Health verdicts
start fresh on each shard after a configuration reload.

An upstream may set `connect_attempts: N` to allow 1 through 8 fresh TCP
connection attempts for HTTP/1 upstream forwarding, including the first attempt.
This applies to both HTTP/1 and HTTP/2 downstream clients.
The default is 3; attempts are also limited by available distinct backends.
Only failed connects before sending a request are retried. Backend eligibility,
health capacity, and existing policy exclusions still apply. This does not alter
HTTP/2 or gRPC upstream forwarding or explicit `connect()`. Pooled-connection
replay retains its existing rules; if its fresh reconnect fails, subsequent
backend selection uses this budget.

A route may declare `@requestBodyLimit(max: 4kb)` to enforce a positive
ByteSize limit before executing its handler or contacting an upstream. A validated
Content-Length above the limit receives 413. HTTP/1 Transfer-Encoding receives
411 and rejected HTTP/1 connections close. HTTP/2 requests with an open stream and
no Content-Length receive 411; an END_STREAM request without a length is empty.
HTTP/2 counts actual unpadded DATA bytes and rejects an over-limit stream with 413
before END_STREAM. Declared-length mismatches within the limit still receive 400.
HTTP/2 rejection is stream-local. Omission leaves the route unlimited. Values
must fit 1 through 4294967295 bytes. Native artifact version 28 records the
combined connect-attempt and route metadata layout; older artifacts (including
version 27) must be rebuilt.

The CLI option `--allow-limited-chunked-requests` opts eligible HTTP/1.1
routes into accepting a single `Transfer-Encoding: chunked` field. The entire
framed request must fit the bounded receive buffer and pass validation before
the handler or upstream runs. The limit counts decoded chunk data; exceeding it
or filling the receive buffer returns 413 and closes the connection. Malformed
framing returns 400. Requests with Expect or upgrade, routes requiring
`req.body`, and other transfer encodings remain unsupported. Without the option,
HTTP/1 Transfer-Encoding on a limited route still receives 411. HTTP/2 upstream
forwarding is not supported by this path. A pending request keeps its matched
configuration until validation completes; the CLI does not hot-reload `.rut`.

## Passive HTTP upstream health checks

```swift
upstream api {
    backends: ["127.0.0.1:9001": 3, "127.0.0.1:9002": 1]
    minimum_healthy_weight_percent: 1
    passive_health: {
        tcp_failures: 3, timeouts: 2, http_failures: 3, successes: 1,
        healthy_statuses: [200, 201, 204, 302],
        unhealthy_statuses: [429, 500, 502, 503, 504]
    }
}
```

All six fields are required. Counters accept literal integers 0–255; zero
turns off that failure category. `successes` must be positive and at least one
failure threshold must be positive. Status lists contain distinct literal final
HTTP statuses (200–599), cannot overlap, and must include at least one healthy
status. A positive `http_failures` threshold requires an unhealthy status.
Duplicate fields, unknown fields and invalid policies fail compilation/load.
A policy-only upstream block can decorate a host-prebound endpoint.

Each shard and target owns independent, saturating TCP-connect-failure, timeout,
HTTP-failure and success counters. A configured healthy final response resets all
failure counters; an unhealthy final response increments only HTTP failures and
clears successes. Connection errors and dispatched pre-response upstream timeouts increment
only their category and clear successes. `ETIMEDOUT` on connect counts as a
timeout. Successful TCP connects, informational responses and unlisted final
statuses are neutral. Final headers count once per upstream attempt, including
pooled origins and fragmented responses. Local errors and cached replies do not
count as origin responses. HTTP status is observed at complete final headers,
not at body completion; a timeout dispatched before downstream response publication is a separate
observation. Post-publication stalls are excluded because downstream backpressure
can cause them.

Reaching any enabled failure threshold latches the target unhealthy. There is
no passive cooldown recovery: business traffic cannot clear the verdict. An
active probe's full success streak, or a configuration reload, restores it.
`successes` bounds the observed healthy-result counter; it does not enable
passive recovery. Active and passive verdicts both affect all load-balancing
policies and the configured healthy-weight floor. The default floor of zero
retains existing all-unhealthy fail-open behavior; use a positive floor when
all-unhealthy must reject with 503. Old requests cannot update replacement
configuration health when either configuration enables this policy.

Omitting `passive_health` preserves the legacy three-connect-failures / five-second
cooldown behavior. This option supports HTTP/1 upstreams with HTTP/1 or HTTP/2
downstreams on epoll and io_uring. Native HTTP/2/gRPC upstreams reject the option;
`grpc-status` is not interpreted as an HTTP status. Explicit socket operations
through `wait(upstream(...).connect())` use target eligibility but do not report
business HTTP verdicts. No retry-on-status, live DNS refresh, manual health API or
cross-shard health synchronization is not implied. Native ABI 28 requires rebuilding
older artifacts. See [passive-health implementation](passive-health.md).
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

For example, a dedicated SSE upstream can use the existing forwarding syntax:

```swift
upstream events {
    backends: ["127.0.0.1:9001"]
    response_body_idle_timeout: 2s
}
route GET "/events" { return forward(events, load_balance: .roundRobin) }
```

An upstream may set `write_timeout: 2s` (1–63 whole seconds) for stalled
plaintext HTTP/1 request-body writes. Partial writes refresh the idle deadline;
waiting for client data does not. Native artifact version 38 requires rebuilding
older artifacts.

An upstream may set `response_header_timeout: 2s` (1–63 whole seconds). For
ordinary HTTP/1 requests with a fully buffered upload, no buffered pipelined successor at send completion,
no WebSocket upgrade and no explicit response/failure policy, the wheel starts
when the upstream request send completes; a successor arriving later does not cancel
the deadline. It covers plaintext and verified HTTPS
origins; incomplete header fragments and interim 1xx responses do not extend it.
After final headers the ordinary upstream idle timer resumes. Timeout returns the
existing 504 and closes the upstream. Other profiles and the default retain their
existing timing. The wheel has one-second resolution.

## Native gRPC forwarding

Use the currently implemented upstream declaration below (the upstream binding
migration shown elsewhere on this card is not required). `protocol: .http2`
selects HTTP/2 to the upstream, using **prior-knowledge h2c** by default;
omitted / `.http11` retains the existing HTTP/1 forwarding path.

```swift
upstream greeter {
    host: "127.0.0.1"
    port: 50051
    protocol: .http2
}
route POST "/helloworld.Greeter/SayHello" { return forward(greeter, load_balance: .roundRobin) }
```

When the host application pre-binds an upstream endpoint, the declaration may
carry protocol metadata without an address:

```swift
upstream greeter { protocol: .http2 }
```

This form requires a matching pre-bound upstream slot at load time. The
compiler applies `.http2` to that slot while preserving its existing address;
an empty upstream block and an addressless configuration with no pre-bound slot
remain load errors.

Downstream native gRPC requires HTTP/2, via h2c or a TLS listener offering `h2`.
Unary, client-streaming, server-streaming and bidirectional RPCs use the same
`forward`. Bodies (including compressed messages) and metadata are opaque;
trailers including `grpc-status` are preserved. Header-only middleware may run
before forwarding; body-reading handlers and HTTP/1-specific forward policies
are outside this streaming path. HTTP/1 requests cannot use an HTTP/2 upstream.
No `.proto`, protobuf dependency, new route keyword or streaming modifier is
needed. The separate `--grpc-json-unary` listener option provides a fixed-schema
unary JSON bridge; see [usage](usage.md#fixed-schema-json-to-grpc-unary-bridge).
gRPC-Web and gRPC health probes are not implemented by this forwarding option; HTTP probes with `.http2` are rejected; `health_check: { type: .tcp, interval: 1s }` is supported.

For a TLS upstream, add a `tls` field with explicit trust and identity:

```swift
upstream secureGreeter {
    host: "127.0.0.1"
    port: 5443
    protocol: .http2
    tls: {
        ca: "/certs/ca.pem"
        server_name: "backend.example.com"
        cert: "/certs/client.pem"
        key: "/certs/client.key"
    }
}
```

`ca` and `server_name` are required. Omit both `cert` and `key` for ordinary
server-authenticated TLS; supply both for mTLS. Keys must be unencrypted PEM;
encrypted keys are rejected without an interactive password prompt. Certificate-chain validation and
DNS/IPv4 identity verification are mandatory. HTTP/2 additionally requires h2 ALPN. DNS identities also
send SNI. There is no insecure verification mode, system-CA fallback or protocol
downgrade. Paths are literal strings (maximum 255 bytes), relative to the
process working directory when not absolute. `server_name` is at most 253 ASCII
letters/digits/dots/hyphens; embedded controls and escaped literals are rejected.
TLS supports `.http2`, ordinary `.http11` forwarding, and H1 upstreams of the
H2 WebSocket bridge. For HTTPS origins using HTTP/1.1, omit `protocol` or select
`.http11`; the same `tls` block applies. Both HTTP/1.1 and HTTP/2 downstream
clients can reach an H1 HTTPS origin. Ordinary H1 HTTPS uses a dedicated pooled
Connection slot per request; idle TLS sessions are not returned to the plaintext
upstream socket pool. Request and response streaming retain the existing bounded
HTTP framing and request admission rules. Epoll and io_uring share the HTTP
callbacks; io_uring bounds each ciphertext receive by available TLS input space.

An H1 request is sent only after TLS handshake, certificate-chain, hostname/IP,
and ALPN checks succeed (`http/1.1` or no ALPN). A failed connect/handshake produces
the existing HTTP proxy failure (normally 502); the ordinary upstream timeout
still applies. Explicit `response_read_timeout` profiles are not yet supported
by this transport and fail before contacting the origin. H1-to-H1 WebSocket TLS
is unchanged; the existing H2 WebSocket bridge keeps its separate transport.
Files are loaded for each new TLS session, and its context outlives its SSL
object. HTTP/2 TLS/configuration-file failures retain gRPC UNAVAILABLE.

The optional Linux `--h1-tls-reuse` startup switch enables a bounded HTTPS
connection reuse profile; it is off by default. It can retain at most one idle
TLS connection per shard and lend it once for an eligible bodyless HTTP/1 GET
with a complete 200 Content-Length response. The idle lifetime is at most one
second. Pool size zero or an upstream keepalive maximum of one disables reuse.
Other traffic and any uncertain connection state use the existing close path.
The connection remains owned by its TLS transport and is never placed in the
plaintext socket pool. Fixed upstream identity and trust material must remain
unchanged for the configuration generation; replace the generation or restart
when changing CA material. See the [H1 integration test](../tests/test_h1_tls_source.py)
for the opt-in profile and its default-off controls.

### Runtime forwarding targets

`forward(upstream, load_balance: .roundRobin, set_path: target)` accepts an
unwrapped `str` expression, including a local computed from `req.params`,
request headers or ordinary string helpers. Optional values must be unwrapped
before the call. Literal targets retain their existing fast path. Runtime
values are copied into the request Arena before forwarding, so borrowed header
and path views survive request-buffer growth and asynchronous upstream connect.
Targets must be nonempty origin-form URIs beginning with `/`, at most 8192 bytes,
with no whitespace/control bytes or fragment and with well-formed percent
triplets. Invalid targets and allocation failures fail closed before upstream
connection; no URI normalization is implicit. Queries are part of the supplied
target, not automatically appended. Existing explicit request-policy combination
restrictions still apply. See [the capability ledger](kong-routing-capability-gaps.md).

### Fixed POST to PUT forwarding

A direct `route POST` may use `forward(upstream, load_balance: .roundRobin,
set_method: "PUT")` to delegate the upstream operation to the gateway. This
profile requires an HTTP/1.1 plaintext client with exactly one Content-Length
and a fixed plaintext IPv4 HTTP/1 upstream. The target, query and body are
preserved. Streaming may send a body prefix before a later disconnect, so the
operation is not transactional and is not automatically retried. Dynamic
method changes and combining this option with other route effects are absent.

The existing io_uring upload pump can return 413 when instantaneous undrained
bytes exceed the 16 KiB receive buffer. The Content-Length may be larger. A
256 KiB upload paced by origin acknowledgements in 4 KiB segments is covered
on both backends.

### Runtime request-body replacement

`forward(upstream, load_balance: .roundRobin, set_body: body)` accepts an
unwrapped `str` expression, including the sanitized `remaining` value returned by
`consumerAuthenticateForm`. Literal bodies are accepted; runtime values are
copied into the request Arena before forwarding. The runtime rewrites the single
`Content-Length` field and replaces the exact body bytes in place, preserving
the request target, method and all other headers.

The bounded profile requires a complete, fully buffered Content-Length request
with no `Transfer-Encoding`; chunked, partial, duplicate/ambiguous framing and
replacement bodies above 65536 bytes fail closed before the upstream request is
sent. A
missing `Content-Length`, an empty body and an empty replacement body are
distinct: the first two are not overridden, while an empty replacement sends
`Content-Length: 0`. HTTP/1 and HTTP/2 downstream requests are supported; the
HTTP/2 bridge applies the replacement while constructing the H1 upstream
request, within its existing 16 KiB synth budget. This is an explicit request mutation, not general body streaming,
multipart processing or form parsing. `set_body` may be combined with
`set_path`/`set_header`; `target_transform` and `request_policy` combinations
remain rejected. See [the query/form contract](consumer-registry.md#explicit-query-and-form-credentials).

### Explicit prefix rewrite modes

`target_transform` additionally accepts `mode: .rawPrefix` or
`mode: .normalizedPrefix`. Omitting `mode` retains the existing `.cleanPrefix`
admission contract used by the frozen converter profiles.

```swift
return forward(api, load_balance: .roundRobin, target_transform: {
    strip_prefix: "/catalog", replace_prefix: "/", mode: .rawPrefix
})
```

`.rawPrefix` replaces the literal byte prefix of the path and retains the
remaining path and raw query bytes. Prefixes need not end at a slash boundary;
`/catalogue` above forwards as `/ue`. `.normalizedPrefix` first normalizes the
incoming path and normalizes the resulting path after replacement: unreserved
percent escapes decode, remaining escapes use uppercase hex, repeated slashes
merge and dot segments resolve. Query bytes remain unchanged. Its configured
prefixes must already be canonical. Both modes require valid origin-form targets
and share the 128-byte configured-prefix and 8192-byte target bounds. These modes
transform forwarding targets; ordinary route selection retains its own contract.

General modes support HTTP/1 request bodies, explicit zero Content-Length,
downstream TLS, the existing cleartext `.preserve` Host profile and chain-after
response headers. HTTP/1 body forwarding remains streaming. For ordinary HTTP/2
proxying, owned dynamic targets and general prefix profiles buffer a request in
the existing `Http2Conn::kBodySynthCap` budget (headers plus body, 16 KiB); oversize
and inconsistent lengths reject before upstream contact. Buffered-body ownership
survives timer continuation, and peer reset releases the pending request. This
metadata does not turn HTTP/1 handlers into body readers. Existing explicit
HTTP/1 request-policy profiles are still not HTTP/2 serializers.

### Inbound mTLS pinned identity

The CLI option `--tls-identity-file PATH` loads a private startup identity
from one owner-only regular file containing a current server leaf certificate
and matching unencrypted PKCS#8 key. It cannot be combined with the separate
certificate/key or client CA/CRL options. Atomic file replacement followed by SIGHUP loads a new identity for new TLS
sessions. Existing sessions retain their identity. See [usage](usage.md#command-line-options).

The server accepts `--tls-client-ca PATH` with its existing TLS certificate
and key options and requires a client certificate during the TLS handshake.
The verified peer certificate's DER SHA-256 fingerprint is exposed as
`req.tlsClientCertSha256: str?`; it is nil on cleartext and ordinary
server-only TLS. The fingerprint is connection-owned and contains 64 lowercase
hexadecimal characters, with a fixed 64-byte inline slot cost even on cleartext
and ordinary TLS connections.
`auth.pinnedMtlsIdentity` compares it to a static canonical pin with
`Crypto.sha256HexValid`, returning 403 for a
missing/mismatched certificate and 503 for invalid pin configuration. The CA
file is read at listener startup; replacing
it requires listener restart. Route pin changes take effect for the next
request while the connection fingerprint remains fixed. Session resumption,
tickets and renegotiation are disabled for this profile. Optional
`--tls-client-crl PATH` adds a startup-static complete direct-issuer leaf CRL,
with mandatory current lastUpdate/nextUpdate, bounded input and fail-closed new
handshakes. See [the CRL contract](mtls-client-crl.md). Online refresh, OCSP,
SAN mapping and immediate established-connection revocation remain separate. See
[`mtls-pinned-auth.rut`](../examples/mtls-pinned-auth.rut).

`auth.rotatingPinnedMtlsIdentity(currentPin, previousPin, consumerId, currentId,
previousId)` provides a static two-pin renewal window for one Consumer. Empty
pin strings disable individual slots; at least one pin and all three metadata
strings must be nonempty. Every nonempty pin must be exactly 64 lowercase hex
characters, even when the other pin matches. Invalid configuration returns 503
before certificate matching. A missing/unverified or unmatched certificate returns
403 when HTTP routing is reached; a listener requiring client certificates may
reject it during the TLS handshake instead.

The helper reads only `req.tlsClientCertSha256`, never client-supplied headers.
Success returns method `mtls`, the configured Consumer ID, and the credential ID
for the matched slot. Both pins may be equal; current wins that tie. Current-only
and previous-only configurations are supported. Disabled slots still require
stable nonempty credential IDs. See [the rotation example](../examples/mtls-rotating-auth.rut).

Deploy both approved pins during renewal, then clear the old slot and adopt a
replacement configuration to end the window. In-flight requests retain their
original RCU generation; each node must adopt the new configuration. Existing
connections keep their verified fingerprint, but subsequent requests use the
adopted route policy. This rotates the route's pin allowlist, not the listener CA
bundle, which still requires restart to change. It provides no automatic rotation
timer, certificate issuance, CRL/OCSP service or cross-node revocation protocol.

### Two-Consumer mTLS identity mapping

Import `"middleware/mtls.rut"` for this composition. It imports the base auth
module and exposes the existing Identity and Consumer/group policy helpers
under the `mtls` namespace, for example `mtls.requireConsumer`. A separate base
`auth.rut` import is unnecessary.

`mtls.Consumer(consumerId: ..., sha256: ..., credentialId: ...)` is a
trusted static record. `mtls.identity(first, second)` maps the
verified TLS certificate fingerprint to one of two distinct Consumers. Both
Consumer IDs must be nonempty and different, and both credential IDs must be
nonempty even when a pin is disabled. Empty pins disable individual slots;
at least one must remain enabled. Every enabled pin must be exactly 64 lowercase
hex bytes. A nonempty pin cannot belong to both records. All configuration is
validated before reading or matching the connection identity; ambiguity or
invalid metadata returns 503 even if a different slot would match.

The helper reads only `req.tlsClientCertSha256` and returns the matched record's
Consumer/credential IDs with method `mtls`. Missing/unverified/unmatched
certificates return 403 if routing is reached; a mandatory-mTLS listener can
reject them during the handshake. Identity headers cannot select a record.
Use the returned Identity with `requireConsumer`, `denyConsumer` or group policy
to apply authorization after authentication. The [runnable example](../examples/mtls-consumers-auth.rut)
allows both Consumers at `/private` and only the first at `/first-only`.

Records are compiled configuration, not a Consumer registry. Disabling a pin
and adopting a replacement config retires it for subsequent requests; existing
RCU readers finish on their original snapshot. CA trust still belongs to the
listener and requires restart to change. This adds no guest fallback, CA reload,
SAN mapping, CRL/OCSP or durable revocation. Do not construct records from
untrusted request data; ordinary Identity values have no verification provenance.

Upstream connections are shared per shard/config/upstream/backend and multiplex
RPCs from different downstream clients. Incomplete HTTP/2 input promotes the
connection's receive slice to 256 KiB when less than 16 KiB of tail space remains;
allocation failure closes that connection. This receive budget is separate
from per-message limits. Each session is bounded to 64 active
streams, header blocks to 16 KiB, and each direction of an RPC to a 65,535-byte
pending DATA queue. Message/body length is not capped by that queue: flow control
returns credit as bytes drain. Client cancellation resets only the mapped RPC.
`grpc-timeout` is enforced with the existing precise timer mechanism (millisecond
granularity); failures use gRPC status trailers. Calls are never automatically
replayed. See [the complete example](../examples/grpc.rut).

Native gRPC exposes `rut_grpc_started_total`, `rut_grpc_active`,
`rut_grpc_completed_total{grpc_status="..."}` and the
`rut_grpc_duration_seconds` histogram through the existing metrics endpoint.
The existing access log records each admitted RPC's method path, payload byte
counts, lifetime and a separate `grpc_status` field (HTTP status remains 200).
Cancellation/disconnection is recorded as CANCELLED; local deadlines as
DEADLINE_EXCEEDED. RPC retirement means the final response was staged into owned
output or the RPC was cancelled, not delivery acknowledgement. Metrics use
bounded status labels; service/method paths are recorded in logs. Existing
source live-log bytes-only output remains bytes-only. No protobuf decoding is
involved.


## I/O

HTTP policy selectors use contextual enum members (`.case`, lowerCamelCase).
Quoted selectors and bare identifiers are rejected; diagnostics list the
members allowed for the field. There are no legacy string aliases.

| Field | Implemented members (subject to the policy's combination constraints) |
| --- | --- |
| `version` | `.http11` |
| Request `host` | `.upstream`, `.preserve` |
| `connection` | Request: `.omit`; response: `.keepAlive`, `.request`; local/failure: `.request`; redirect: `.close` |
| `framing` | `.contentLength` |
| `date` | `.current`; response also `.preserveOrCurrent` |
| `head_mode` | `.reject`, `.suppressBody` |
| `header_names` | `.lowercase` |
| Request `forwarded_proto` | `.http`, `.connection` |
| Response `header_order`, `status_reason` | `.upstream`, `.canonical`, respectively |
| Response/local/failure `connection_header` | `.closeOnly` |
| Local `header_order` | `.dateServerLength`, `.lengthTypeDateServer` |
| Failure `header_order` | `.lengthTypeDateServer` |
| `content_length_position` | `.afterHost` |
| `retained_header_value` | `.trimSpPreserveHtab` |
| `response_buffering` | `.completeContentLength`, `.bounded` |
| Request `strip_headers` elements | `.connection`, `.keepAlive`, `.te`, `.expect`, `.upgrade`, `.proxyConnection` (last member only with `.preserve`) |
| Redirect `scheme`, `path` | `.http`, `.static`, respectively |
| Redirect `authority` | `.requestHost`, `.static` |
| Redirect `port` | `.actualListener`, `.omit` |
| Redirect `query` | `.preserveRaw`, `.discard` |
| Redirect `header_order` | `.locationThenConnection`, `.connectionThenLocation` |

Header names in open header APIs (`hide_headers`, `set_header`, response
headers), header values, media types, reason phrases, addresses and paths are
data and remain strings; bodies retain their string/byte-literal forms.
Status codes keep their existing checked integer syntax. A request's closed
`strip_headers` policy is not an API for arbitrary header names. Enum members
do not enable a protocol or policy combination absent from this card.

```swift
// Proxy — the transparent forms plus the explicit header-only policy form
return forward(users, load_balance: .roundRobin)                          // zero-copy, terminal
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .upstream, connection: .omit,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade]
})                                               // ID1: fixed header-only rebuild
// ID2 adds content_length_position: .afterHost (Content-Length pinned
// right after the rewritten Host line; a request with no Content-Length at
// all is admitted unchanged -- only an explicit Content-Length: 0 is
// rejected).
// ID3 adds retained_header_value: .trimSpPreserveHtab (retained values
// keep leading/trailing HTAB while SP is trimmed; bounded to bodyless GET).
// The two are mutually exclusive and both require host: .upstream.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .upstream, connection: .omit,
    content_length_position: .afterHost,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade]
})
// host: .preserve is a separate closed combination (Envoy-compatible H1,
// ID4): keeps the client's Host verbatim (fails closed unless exactly one
// non-empty, syntactically valid-authority Host header is present),
// lowercases every forwarded header name, and requires forwarded_proto and
// the six-name strip list together. Drops every header the client's
// Connection value nominates except content-length/host/x-forwarded-for/
// x-forwarded-host/x-forwarded-proto, nominating any of which (or a
// pseudo-header-shaped token starting with `:`) fails closed; keeps `te`
// when any physical TE field's comma-separated tokens contain `trailers` --
// a request-wide decision, not a per-field one: exactly one canonical
// `te: trailers` line (rewritten to that exact lowercase token) is emitted
// at the *first* physical TE field's position whenever any TE field carries
// the token, and every other physical TE field is suppressed (e.g.
// `TE: gzip`, then `X-Middle`, then `TE: trailers` forwards `te: trailers`
// before `x-middle`, not the `gzip` field dropped in place with `trailers`
// kept separately); Transfer-Encoding is NOT canonicalized or dropped the
// way TE is -- any Transfer-Encoding field fails the whole request closed
// (400, no upstream contact) before this serializer runs at all, even on a
// bodyless request, matching every other supported policy's own closed
// contract for it. A Connection nomination of `te` itself does not force a
// drop -- this same trailers check decides its fate, matching Envoy's own
// nomination special case; rejects Connection nominating `upgrade` alongside an Upgrade header
// whose trimmed raw value is non-empty (even with `close`) but admits a bare
// Upgrade header otherwise -- including an Upgrade header present with an
// empty/OWS-only value alongside an `upgrade` nomination -- and always
// strips it (and any nominated Upgrade) from the forwarded request; presence
// is based on the field's trimmed raw value, not the parser's own
// token-skipping flag, so a comma/OWS-only value such as "," or ", ," still
// counts as non-empty and fails closed alongside a nominating Connection
// value;
// rejects more than one X-Forwarded-Proto field, unconditionally, with no
// Connection-nomination exception (nominating x-forwarded-proto is itself
// protected, so it can never be dropped away as an escape hatch); a single
// field's value that
// is not (case-insensitively) exactly "http" or "https" -- empty, OWS-only,
// or otherwise invalid such as "http,https" -- is overwritten in place, at
// that field's original position, with "http" rather than dropped and
// forwarded blank or malformed; a valid value passes through unchanged in
// place; a trailing "x-forwarded-proto: http" is appended only when the
// client sent no such field at all; this "http" fallback is
// connection-derived, so ID4 targets a cleartext (non-TLS) listener only and
// is rejected closed (no upstream contact) on a connection this runtime
// terminated with TLS, rather than ever synthesizing "https"; separately
// rejects a duplicated physical occurrence of any *other* header name Envoy
// stores as a single inline slot (e.g. Content-Type, User-Agent,
// Authorization, Referer, and the remaining X-Forwarded-*/X-Envoy-* names)
// unless the client's Connection value also nominates that name, in which
// case every physical occurrence is dropped instead; rejects a fragment-bearing request
// target; and drops the sixteen client-supplied headers Envoy itself strips
// for external requests, plus one Rut-side hardening addition, seventeen in
// total (`x-envoy-internal`, fourteen more `x-envoy-*` names,
// `x-forwarded-client-cert`, and `x-envoy-external-address`;
// docs/envoy-compatibility.md). ID4 is ordinary-forward-only: pairing it with
// a response read timeout, response buffering, or a target_transform
// (forward(upstream, load_balance: .roundRobin, set_path: "...")) request-target rewrite fails at
// compile time with a dedicated diagnostic -- none of the three has a
// proven interaction with this profile.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .preserve, connection: .omit,
    header_names: .lowercase, forwarded_proto: .http,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade, .proxyConnection]
})
// Bounded response-policy serialization currently accepts only a cleartext
// HTTP/1.1, origin-form, bodyless non-HEAD request and one final upstream
// HTTP/1.1 response framed by exactly one Content-Length. Requests with a
// body, TLS/H2, interim/Upgrade responses, chunking/trailers, close-delimited
// framing, or unsupported status/header controls fail closed; transparent
// forward(...) remains the default for all other routes. One exception: a
// fixed-Content-Length request paired with `host: .preserve` (ID4) or the
// plain `host: .upstream` strip (ID1) is admitted alongside a
// response_policy too — fully buffered, unchunked, with no pipelined
// successor bytes, and never served from a reused idle upstream socket (see
// `request_policy_body_response_admitted` in callbacks_impl.h).
// response_read_timeout: <1..63s> plus response_buffering: .completeContentLength
// commits the entire upstream response before any downstream byte is sent.
// response_buffering: .bounded (nginx proxy_buffering-on semantics) releases
// body bytes when the cumulative raw upstream response reaches whole 4 KiB
// units; the rewritten header accompanies the first positive release, and a
// complete Content-Length response flushes its final partial unit. A timeout
// or short EOF after release drops the unreleased partial unit and closes.
// The 4 KiB unit controls publication, not retained-memory capacity; slow
// readers still use the existing response-size bound.
// On io_uring, a depth-0 bodyless plaintext GET with .bounded may borrow an
// idle origin connection. A complete, persistent response may return it to
// the pool after its receive ownership settles, even if the client closes.
// Live receive/cancel owners, surplus bytes, EOF, truncation and timeout
// prevent pooling. Fixed uploads and pipelined successors still connect fresh.

return forward(users, load_balance: .roundRobin, response_policy: {
    version: .http11, framing: .contentLength, connection: .request,
    server: "nginx/1.29.7", date: .current, hide_headers: ["Date", "Server", "X-Pad"]
})
// Public HEAD suppression is an explicit paired source contract:
return forward(users, load_balance: .roundRobin,
    response_policy: {
        version: .http11, framing: .contentLength, connection: .request,
        head_mode: .suppressBody, server: "nginx/1.29.7", date: .current,
        hide_headers: ["Date", "Server", "X-Pad"]
    },
    failure_policy: {
        version: .http11, status: 502, reason: "Bad Gateway",
        content_type: "text/html", server: "nginx/1.29.7", date: .current,
        connection: .request, head_mode: .suppressBody, body: b"<html>...</html>"
    })
// head_mode defaults to .reject. .suppressBody is accepted in source only
// when both policies select it; it remains bounded to cleartext H1.1, bodyless
// HEAD with either no Connection field (the HTTP/1.1 default-keepalive shape)
// or exactly one `Connection: close`, one IPv4 upstream, strict success, and
// connect-establishment failure. On a `host: .preserve` (ID4) route only,
// this Connection grammar widens to the same nomination rule the ordinary
// ID4 request-policy path already applies, and to any number of physical
// Connection fields, not just one: every comma-separated, case-insensitive
// token across every physical field present is admitted -- and, along with
// its own field, dropped -- unless it names a protected header
// (`content-length`, `host`,
// the three forwarded-provenance headers, or a pseudo-header-shaped token
// starting with `:`, each of which fails the whole request closed instead),
// is `te` (never dropped along with its field regardless of nomination --
// the TE-trailers canonicalization rule alone decides its fate, exactly as
// without a nomination; a nominated `TE: trailers` still forwards one
// canonical `te: trailers` line, Codex sweep-13 review, PR #696),
// or is a genuine upgrade (a nominated `upgrade` token together with a
// semantically present, non-empty/OWS `Upgrade` field anywhere on the
// request -- e.g. `Connection: close, upgrade` with an absent or
// empty/OWS-only `Upgrade` header is not genuine and is admitted, both
// fields then stripped). Persistence is decided by the `close` token alone,
// independent of whatever else is nominated in the same value --
// `Connection: close, X-Foo` behaves like the plain `Connection: close`
// shape, and `Connection: X-Foo` alone (no `close`) behaves like no
// `Connection` field at all; the same union applies across physical fields,
// e.g. `Connection: TE` followed by a separate `Connection: X-Foo` is
// admitted exactly like one `Connection: TE, X-Foo` field would be -- since
// a nomination such as `te`, `X-Foo`, or
// a genuine-upgrade-free `upgrade` never affects persistence and ID4's own
// request-policy path already forwards the request correctly regardless of
// this response-side contract (canonicalizing a paired `TE` field when
// nominated, for example). While the broader failure rendezvous is not
// part of this contract, timeout, malformed/incomplete/excess response, and
// upload/send/recv failure close before emitting downstream bytes.
// response_policy.connection: .keepAlive requires a keep-alive downstream
// request and emits keep-alive. "request" follows the parsed downstream
// HTTP/1.1 intent, emitting keep-alive by default and close for
// Connection: close. The strict response-domain limits above remain unchanged.
// Valid downstream Upgrade requests are rejected by this policy; Upgrade
// passthrough remains PARTIAL in the first slice.
// header_order: .upstream is a separate closed combination (Envoy-compatible
// H1): preserves upstream header order and lowercases every forwarded name,
// keeps an upstream `date` in place (or appends one when absent), replaces
// the first `server` value in place (a later duplicate is dropped, or
// appends when absent), appends `connection: close` last only when the
// downstream connection is closing, and uses the canonical reason phrase
// instead of the upstream's — including when the upstream sent an empty
// reason phrase, since it is never forwarded. `hide_headers` cannot suppress
// `Content-Length` (the fixed-order profile above is immune the same way, by
// never routing Content-Length through its own hide check). Unlike the
// unchanged fixed-order `header_order: .synthesized` profile (which admits
// only single-Content-Length final responses), `header_order: .upstream` also
// admits: (1) bodyless 204/205/304 responses (204 strips content-length: 0,
// unlengthened 205 synthesizes content-length: 0 to keep keep-alive framing
// valid per RFC 9112 §6.3, 304 preserves optional metadata content-length;
// non-zero 204/205 Content-Length, TE on 204/205/304, and trailing bytes fail
// closed), (2) single `Transfer-Encoding: chunked` streaming responses with
// optional response trailers (rejecting CL+TE, duplicate TE, and non-chunked
// or compound codings), (3) bounded non-101 1xx informational responses
// (100/102/103 consumed before the final response; 101 remains rejected), and
// (4) close-delimited responses (forcing `connection: close` downstream and
// streaming until upstream EOF). All five fields below are required together;
// `response_read_timeout` / `response_buffering` / `timeout_failure_policy`
// are rejected with it (ordinary-forward-only, like request_policy
// host: .preserve). The fixed-order layout above (`header_order` omitted)
// is unchanged.
return forward(users, load_balance: .roundRobin, request_policy: {
    version: .http11, host: .preserve, connection: .omit,
    header_names: .lowercase, forwarded_proto: .http,
    strip_headers: [.connection, .keepAlive, .te, .expect, .upgrade, .proxyConnection]
}, response_policy: {
    version: .http11, framing: .contentLength, connection: .request,
    header_order: .upstream, header_names: .lowercase,
    connection_header: .closeOnly, status_reason: .canonical,
    server: "envoy", date: .preserveOrCurrent, hide_headers: []
})
// local_response and failure_policy each accept an Envoy-compatible H1
// header-order combination too: `header_names: .lowercase`,
// `connection_header: .closeOnly`, and `header_order` are optional as a
// closed trio (any one present requires all three); the fixed-order layout
// above (all three omitted) is unchanged. `connection_header: .closeOnly`
// means `connection: close` is appended immediately after `server` only when
// the downstream connection is closing; it is omitted entirely otherwise
// (unlike the fixed-order layout, which always sends one or the other). Its
// place in the overall wire order is layout-specific: last for
// length_type_date_server, but followed by a trailing `content-length: 0` for
// date_server_length below.
//
// local_response header_order: .dateServerLength is the empty-body
// no-route shape (`date, server, [connection: close,] content-length: 0`):
// requires `body: b""` and `content_type` absent, 4xx/5xx status only.
unmatched { return local_response({
    version: .http11, status: 404, reason: "Not Found", server: "envoy",
    date: .current, connection: .request, connection_header: .closeOnly,
    header_names: .lowercase, header_order: .dateServerLength,
    head_mode: .suppressBody, body: b""
}) }
// local_response header_order: .lengthTypeDateServer is the bodied
// shape (`content-length, content-type, date, server, [connection: close]`):
// follows the fixed-order layout's content_type/body rules on a 4xx/5xx
// status (content_type required, body may be non-empty).
//
// failure_policy accepts the same `length_type_date_server` layout, and only
// it: status 503 is admitted paired with it and a non-empty body (Envoy's
// connect-failure representation); 502 stays exactly the fixed-order-only
// contract above. timeout_failure_policy stays fixed-order-only (400..599).
return forward(users, load_balance: .roundRobin, failure_policy: {
    version: .http11, status: 503, reason: "Service Unavailable",
    content_type: "text/plain", server: "envoy", date: .current,
    connection: .request, connection_header: .closeOnly,
    header_names: .lowercase, header_order: .lengthTypeDateServer,
    body: b"upstream connect error or disconnect/reset before headers. reset reason: remote connection failure"
})

// Explicit request-derived redirects are fully specified (no defaults). The
// first source slice accepts the generic Redirect terminator in the existing
// terminal route/control forms; H1 cleartext serialization is bounded by the
// policy/runtime domain above, while H2 and simulator execution remain
// unsupported.
return redirect({
    scheme: .http, authority: .requestHost, port: .actualListener,
    path: .static, query: .preserveRaw, date: .current, connection: .close,
    status: 301, reason: "Moved Permanently", server: "nginx/1.29.7",
    content_type: "text/html", target_path: "/api/", body: b"<p>moved</p>"
})
let resp = forward(users, load_balance: .roundRobin, buffered: true)      // buffered Response, then return resp
return forward(users, load_balance: .roundRobin, streaming: true)         // ⏳ explicit flag; current transparent forward(users, load_balance: .roundRobin) streams

// Static files / pipes
return read(root: "/var/www")                  // zero-copy (uses *catch-all capture)
guard let content = read(path: "/a/b.html") else { return 404 }   // buffered

// WebSocket uses HTTP/1.1 Upgrade or HTTP/2 Extended CONNECT. Bare websocket(chat)
// is opaque passthrough; the same trailing message/lifecycle callbacks inspect H2 streams.
// HTTP/2 downstream routes are methodless (wire CONNECT), with an H2 or H1 upstream:
upstream chatH2 { host: "127.0.0.1", port: 9001, protocol: .http2 }
route "/ws" { return websocket(chatH2) }
// Ordinary header/path admission and local rejection run before the tunnel opens.
// H2 peers negotiate SETTINGS_ENABLE_CONNECT_PROTOCOL. Acceptance is HTTP 2xx,
// without Key/Accept or Connection/Upgrade headers; DATA carries WebSocket frames.
// H1 upstreams receive a fresh GET Upgrade; a validated 101 becomes H2 status 200.
// Each H2 stream owns its callbacks, buffers, negotiated subprotocol and per-leg codecs.
// Dynamic output, connection/close facts and message limits match HTTP/1.1 behavior.
// Independent flow control, END_STREAM and RST_STREAM preserve sibling requests.
// TLS H1 upstreams validate identity and negotiate http/1.1 (or no ALPN); H2 requires h2.
// Ordinary request-body consumers still get 503: CONNECT DATA belongs to the tunnel.
// H1 GET Upgrade also bridges to H2 upstreams, translating H2 2xx back to a validated 101.
// Both directions retain bounded DATA buffering, cancellation and per-leg close semantics.
// No frame binding, opcode, FIN, masking, continuation or ping/pong API is exposed.
return websocket(chat)

// `message` is a borrowed WebSocketMessage (any parameter name is valid).
// fromClient/isText/isBinary: bool; len: i64; text: str; payload: Bytes.
// Text is validated UTF-8 before dispatch. Binary can contain arbitrary bytes;
// text is still its raw byte view, not an assertion that Binary is UTF-8.
// payload.count / payload.isEmpty measure bytes; no implicit Bytes/String cast.
// kind: WebSocketMessageKind.text / .binary; direction:
// WebSocketDirection.clientToUpstream / .upstreamToClient. Closed domains share
// ordinary Eq, matching, contextual case names and coverage checks with HTTP/helpers.
func fromDownstream(_ direction: WebSocketDirection) -> bool {
    match direction {
        .clientToUpstream => true
        .upstreamToClient => false
    }
}
func allowedMessage(_ message: WebSocketMessage) -> bool =>
    !fromDownstream(message.direction) || (message.isText && message.len <= 2048)

// The route runs ordinary HTTP admission before its final top-level websocket:
// Request lets/guards/helpers, JSON/regex, mutations, decorators and chain-before
// keep normal typing/evaluation/limits. Rejection opens no WebSocket upstream.
// chain-after Response headers apply to rejection and accepted 101, with ordinary
// HTTP wait/for restrictions. Handshake-critical headers cannot be invalidated.
route GET "/ws" {
    guard let origin = req.uniqueHeader("Origin") else { return 403 }
    guard origin == "https://allowed.example" else { return 403 }
    return websocket(chat, maxMessageSize: 4kb) { message in
        guard allowedMessage(message) else { message.drop() }
        message.forward()
    }
}
// Runtime HTTP bindings cannot escape into callbacks. Proven scalar/String/Bytes
// constants can cross admission. Request/Response reads, mutations and HTTP yields
// are unavailable after upgrade, including hidden reads through helpers or dead arms.
// Whole message/connection/close values are invocation-borrowed: project fields;
// do not compare/publish/store them or retain views for another callback.

// General callbacks use shared MIR/RIR and the ordinary helper analyzer:
// arithmetic/bitwise/comparison, immutable lets, guards, if/else, if let, closed
// matches, optional/error carriers, String/Bytes, JSON and digest/HMAC operations.
// Selected arms are lazy; reached initializers and actual arguments run once,
// including unused producers. False, zero, empty String and JSON null stay present.
// guard let / if let / .or(default) keep ordinary recovery. Named-error guard match
// keeps HTTP's final-wildcard rule. Unwrap before using a plain success value.
// uuid() retains the ordinary direct-let initializer and optional unwrap contract.
// Ordinary parser/local bounds apply; recipe tables do not cap general callbacks.
// String + / hasPrefix / hasSuffix / contains require unwrapped str; isEmpty is a
// property. Construction uses bounded arena storage. Allocation failure stops work.
// matches(re"...") uses Vectorscan full-match; reached scan failures close before
// Boolean negation can turn them into acceptance. No second regex engine is used.

// Ordinary optional JSON APIs include parse/get/at, scalar/kind/count/keys,
// exact numberText, stringify, member/set/remove/append, value construction and
// concrete struct decoding. Runtime RFC 6901 pointers and independent Json values
// are supported. Default parser limits are 8192 bytes / 2048 nodes / depth 64;
// configured input/parser limits remain separate from retained output storage.
// Locals preserve decoded/edited values across later JSON operations in the callback.
// Copied results share a 256 KiB request budget. One copied result is limited to
// 262,112 bytes (one 256 KiB pool block minus the 32-byte arena header, already
// 8-byte aligned).
// Exceeding either output bound returns nil.
func messageLabel(_ message: WebSocketMessage) -> str {
    guard let document = json.parse(message.text) else { nil }
    guard let name = json.string(document) else { nil }
    "hello:" + name
}
return websocket(chat) { message in
    if let label = messageLabel(message) { message.forward(label) }
    else { message.drop() }
}
// General source interpolation, mutable local syntax and Bytes `+` concatenation
// are not introduced here. Checked Bytes slicing is available as described below. Non-response statement effects inside ordinary helpers
// remain unsupported in HTTP and WebSocket alike. No alternate WS-only syntax.

// connection: borrowed WebSocketConnection. remoteAddr: IP, remotePort: i32,
// isTls: bool and subprotocol: str describe the downstream client in BOTH directions.
// The port is host order. subprotocol is the actual selected token, including
// optional peer selection without a required route token; none is empty String.
// IP can be passed through ordinary helper signatures, just like other scalar fields.
// Cache<IP,i64> reads and bare writes use the callback shard. Writes run at their
// reached statement (including after guards/inside selected branches), not as a
// prelude; set is not an expression. Cache values occupy one signed 64-bit slot.
let messages = Cache<IP, i64>(capacity: 1024)
return websocket(chat) { message in
    let key = message.connection.remoteAddr
    let count = messages.get(key).or(0)
    guard count < 100 else { message.drop() }
    messages.set(key, count + 1)
    message.forward()
}
// Compiled cache access keeps declaration identity across registry reorder/removal.
// time.nowMicros() latches once per invocation and refreshes for the next message.

// Verdicts terminate each message path. Bare forward preserves kind and payload;
// a str argument emits Text, a Bytes argument emits Binary. Dynamic values can
// come from literals, payloads, aliases, optional bindings or ordinary helpers.
return websocket(chat) { message in
    if message.fromClient { message.forward("echo:" + message.text) }
    else { message.forward(message.payload) }
}
// message.forward(b"\x00\xff") emits exact Binary octets, including NUL/invalid UTF-8.
// Byte literals use adjacent b"...", at most 4096 decoded bytes, with \n/\r/\t,
// \\, \" and \xHH escapes; Unicode escapes/interpolation are unavailable in Bytes.
// message.drop() discards one complete application message.
// close(), close(code), close(code, reason) accept plain runtime i32/str values.
// Status must be valid on wire and reason <=123 UTF-8 bytes. Invalid runtime
// arguments close with 1002; invalid Text with 1007; oversized output with 1009.
// Known invalid literals fail compilation. Codes 1005/1006 are observations only.
// Output is copied before asynchronous I/O; close reasons own separate drain bytes.
// Backpressure precedes another callback. io_uring output survives target/cancel
// retirement in either order; callback/JSON/input views never become send owners.

// maxMessageSize: explicit 1b...262130b; default 16370 bytes. This bounds complete
// decoded input and rewritten output. Large routes atomically acquire four existing
// 256 KiB bulk message/output buffers; exhaustion cannot silently lower the limit.
// Both Linux backends stream I/O slices into complete-message storage.
// Optional subprotocol: "chat" requires that client offer before upstream connect,
// restricts the backend offer to it and requires selection. Without it, selection
// may be one offered token or absent. Both named arguments are optional/unique.
return websocket(chat, subprotocol: "chat", maxMessageSize: 64kb) { message in
    message.forward()
}
// Terminate admission validates GET/HTTP/1.1, one nonempty Host, exact Upgrade/
// Connection tokens, canonical 16-byte Base64 key and WebSocket Version 13. One
// Content-Length: 0 is allowed; positive/duplicate length, TE/Transfer-Encoding and
// Expect fail with 400. A canonical decimal version 0...255 other than 13 gets 426
// with version 13/Upgrade/Connection headers. Malformed versions fail with 400. Origin
// remains explicit policy. A backend 101 needs matching Accept, complete headers,
// valid selected protocol and independent extension agreement before publication.
// Non-101 stays ordinary HTTP. Coalesced early frames are retained until acceptance.

// RFC 7692 permessage-deflate is independently negotiated with each leg, with no
// new DSL option. The callback sees decoded bytes. Windows 8...15 and received
// context takeover (including across dropped messages) are supported. Controls
// and continuations cannot set RSV1. Output compresses only when smaller and bounded;
// incompressible output falls back without lowering the message limit. Compressed
// wire work is limited separately to max+max/8+1024 bytes per message. Before 101,
// each negotiated leg reserves one 256 KiB codec slice in addition to large-route
// data buffers. The private pinned static C codec uses existing pools, no heap.

// Swift multiple trailing closures expose optional lifecycle entries.
return websocket(chat) { message in
    message.forward()
} onOpen: { connection in
    guard connection.remotePort > 0 else { connection.close(1008, "peer port") }
} onClose: { closed in
    let peer: IP = closed.connection.remoteAddr
    let code: i32 = closed.code
    let reason: str = closed.reason
    let clean: bool = closed.wasClean
}
// Open runs after accepted 101/resources, before buffered messages; it can close
// but cannot forward data. Close runs exactly once for an opened session before
// config/TLS/resource teardown, including on failure/timeout, and cannot reopen it.
// Failed admission/upgrade has neither event. Bare return ends a hook; fallthrough
// is void. Ordinary helper/guard/if/match/optional/error/Cache/time semantics apply.
// WebSocketClose.code/reason are the first downstream peer Close; upstreamCode/
// upstreamReason are the other leg. Empty Close is 1005, absent is 1006; wasClean
// requires both complete WebSocket handshakes. Local policy remains independent.
// Closing preserves peer payloads, acknowledges legs independently, handles controls
// locally and discards bounded application data without decoder/callback dispatch.
// One fixed approximately 5s deadline bounds closing/EOF drain; progress cannot
// extend it. Quiet healthy sessions have no idle timeout. TLS drains close_notify
// before downstream FIN while allowing the other leg to finish independently.
// The message/lifecycle callback surface above currently applies to HTTP/1.1.

// HTTP calls — native syntax, async is invisible (no await anywhere)
let res = post http://orders/create {
    Content-Type: application/json
    Body: order
    Timeout: 10s
}
guard let res else { return 502 }
guard res.status == 200 else { return 502 }

fire post http://audit/log { Body: json(evt) } // fire-and-forget, non-terminal

// ⏳ Target concurrency syntax: handles, submit, all/any are not implemented.
let h1 = submit get http://svc-a/x
let h2 = submit get http://svc-b/y
let (r1, r2) = wait(h1, h2)
guard let r1 else { return 502 }
guard let resp = any(wait(h1, 5s)) else { return 504 }   // timeout race

// Implemented event waits suspend the handler and return to the shard loop.
// A matching event resumes the continuation; other connections can progress.
wait(2s) // timer sleep
wait(downstream.recv())
wait(downstream.send()) // even an empty send resumes on a later loop turn
// Scheduler safety/progress has bounded TLC coverage plus concrete runtime tests.

// Implemented bounded OR waits: downstream recv vs timer (integer ms),
// or terminal two-arm httpCall/httpCall and httpCall/timer races.
wait any {
    downstream.recv() => { return 204 }
    timer(250) => { return 408 }
}
// Every handler passes native CFG/protocol checks before LLVM emission.
// CI also cross-checks protocol models exported from actual compiled fixtures.
// io_uring retirement has separate bounded TLC and concrete completion-order checks.
// Known peer contracts can reject mutual waits; unknown network peers retain
// an eventual completion/failure assumption. TLA+ is a CI design/reference
// check, not proof of arbitrary source programs or kernel/backend behavior.

// TCP/UDP clients — configured IPv4/DNS endpoints, request-owned handles (implemented).
// DNS: bounded A/CNAME, TTL cache, UDP/TCP fallback; no AAAA/SRV or dynamic targets.
// See net-clients.md for resolver bounds, UDP and TLS policies.
let pending = tcp(env("SERVICE_ENDPOINT"), 1000)
guard let conn = pending else { return 502 }
let pendingSend = conn.send(b"PING\r\n", 1000)
guard let sent = pendingSend else { return 502 }
let pendingRead = conn.readLine(128, 1000)
guard let data = pendingRead else { return 502 }
let closed = conn.close()                       // also automatic on terminal exit

// Bandwidth limit (inside handler, before the I/O)
throttle(downstream: 100kb per 1s, burst: 256kb)

// Background / lifecycle
timer refresh { return 204 }                   // manual callback; no startup firing
timer checkHealth, every: 5s, shard: 0 { ... }   // shard: omitted = every shard
timer once, after: 250ms, shard: 0 { return 204 } // one attempt per config activation
timer sample, every: 250ms { ... }             // millisecond interval, scheduled by shard 0
init { ... }         // per-shard, before accepting
shutdown { ... }     // per-shard, after drain
```

Shard 0 schedules background timers and wakes the selected shards. Each selected
shard executes callbacks locally in order of earliest start deadline among
admitted work. Timers use normal priority. A trigger must start before one
interval has elapsed from its scheduled firing time. A busy shard keeps at
most one queued firing per timer and skips expired triggers. Timers restart
their intervals on reload and a shard discards messages for a different
configuration.

A named background timer supports `name.cancel()` immediately before a direct
return in a route or timer body. Cancellation applies to the current shard,
including queued triggers, and lasts until configuration reload. A callback
may cancel itself. Cancellation is idempotent and does not interrupt a running
callback.

A named timer provides dynamic one-shot instances. Omit both `every:` and
`after:` to register a manual callback with no startup, periodic or reload
firing. `timer refresh, shard: 1 { ... }` restricts manual admission to shard 1.
A callback may schedule itself; other timer names must be declared before use.
Names must be unique across automatic and manual timers and occupy 1...31 bytes.
All forms share the existing 16-callback limit.

For example:

```swift
timer refresh { return 204 }
route POST "/refresh" {
    guard req.header("X-Allow") == "yes" else { return 403 }
    let handle = refresh.schedule(after: 250ms)
    guard handle.scheduled else { return 503 }
    let changed = handle.reschedule(after: 1s)
    let cancelled = handle.cancel()
    if cancelled { return 204 } else { return 503 }
}
```

Scheduling creates an instance on the calling shard. For a declaration with
`every:` or `after:`, its automatic firing is independent of dynamic instances.
A manual declaration has no automatic firing. A timer restricted to another shard
cannot be scheduled locally. Delays accept duration literals or integer
milliseconds in `1...4294967295`. Each shard admits at most 64 pending dynamic
instances. Admission failure returns an invalid opaque handle. Its `scheduled`
Bool and `error` string retain the original admission outcome. `error` is empty
on success; failures are `invalid_delay`, `capacity`, `sequence_exhausted`,
`cancelled`, `shard_mismatch`, `shutdown`, or `unavailable`. These fields describe
admission, so a successful handle keeps `scheduled == true` after cancellation
or firing; they are not a pending-instance query. `cancel()` and
`reschedule(after:)` return `Bool`; invalid, expired or canceled handles return
`false`. Invalid rescheduling leaves a live instance unchanged. Handles cannot
be used as integers. Firing, named-timer cancellation, reload and shutdown
invalidate the affected instances; rescheduling preserves the handle.

Operations accept direct `let` bindings and handle method statements, including
after guards, inside guard failure bodies, and inside selected `if`/`match`
branches. They execute at their source control boundary: a failed guard skips
later operations, and an unselected branch has no timer effects. Branch method
statements follow the branch's bindings and guards, using the existing bounded branch-effect list.
Explicit wait routes also support these dynamic operations before and after a
wait. Timer handles and nonoptional Bool/i32/i64 locals retain their values
across up to four waits; their initializers execute once at the source boundary.
This profile rejects optional, string/view and composite locals rather than
re-evaluating them on resume. Wait-result event fields use separate frame slots.
The background instance may fire while the request waits; canceling it then
returns false. A request ending does not implicitly cancel an admitted instance.

```swift
let h = refresh.schedule(after: 500ms)
wait(10ms)
let changed = h.reschedule(after: 1s)
wait(10ms)
let cancelled = h.cancel()
```

Static `for` bodies also support direct timer bindings and handle method
statements. Each operation executes once per reached iteration, including
nested static loops; aliases and repeated reads reuse that iteration's result.
Guards, `break` and `continue` keep their existing loop-control behavior. Timer
operations before or after a loop keep their source order. The existing body
local and unrolled-block limits apply, and bare timer methods count as effectful
bindings. A loop guard's failure body may also bind and call timer operations
before a direct return or a final `if` with returning branches. Its bindings
execute once, in order, only on the failing iteration; aliases and admission
fields reuse the evaluated handle. These timer failure bodies accept
nonoptional Bool/i32/i64/Str and timer-handle locals; recover optional/fallible
initializers before binding. The existing four-entry failure-body and
unrolled-block limits apply. This includes guards inside nested static loops.
Loop `if` branches also support direct timer bindings and method statements
when the compound branch ends with a return, or a final `if` whose branches
return. The same local types and four-entry limit apply. A selected branch
executes its bindings once and then ends the request; the other branch has no
timer effects. The opposite branch may use a direct `break` or `continue`.
Loop-if branches may also end a timer sequence with a direct `break` or
`continue`. Operations run once in the selected branch before leaving the
innermost loop or advancing its iteration. Earlier boolean timer-body guards
may return a failure status. The same bounds apply, and no statements may
follow the loop-control statement. Loop guards and compound timer-if branches
share two body slots per loop; each compound branch uses one slot. Their
initializer and return blocks count toward the existing unroll budget.
Returning loop `match` arms support a terminal sequence of direct timer bindings and
method statements, followed by a return or a final returning `if`. Patterns,
arm guards and preceding body guards must pass before timer operations run.
Pure prefix locals and timer-sequence entries share the four-entry arm limit;
timer-sequence locals use the same nonoptional scalar/string/handle profile
as loop-if branches. The timer sequence occupies one of the arm's two guard/body
slots, leaving room for one preceding body guard. Its blocks count toward the
existing unroll budget. After a timer operation, loop failure bodies, returning loop-if branches and
loop-match timer sequences may use boolean `guard` checks with a bare HTTP
status return on failure, for example `guard h.scheduled else { return 503 }`.
The condition runs once at its source position. Failure skips later operations;
earlier admitted instances remain scheduled unless explicitly canceled.
Bindings, method statements and these checks share the four-entry body/arm
budget. Each check also uses two blocks from the existing unroll budget.
Guard-let/match conditions, timer calls inside the condition, and richer failure
bodies remain unsupported in this profile. A nested `match` in the timer
sequence or loop control ending a guard-failure sequence remains unsupported.
A loop match with exactly one Bool/i32/Str pattern followed by `_` may also
end a timer sequence in direct `break`/`continue`. At least one arm must contain
timer operations; the other arm may return or use direct loop control. This
profile excludes arm guards, payload bindings, prefix locals/body guards and
additional arms. Boolean guards after timer operations remain supported.
The selector uses the same iteration-ending conditional path as loop-if,
including its two shared guard/body slots and checked unroll budget. Each
selected arm executes its operations once before the innermost-loop target.
Loops cannot be combined with wait in the same route.

```swift
for delay in [100, 200, 300] {
    let h = refresh.schedule(after: delay)
    guard h.scheduled else { return 503 }
}
```

```swift
for delay in [100, 200, 300] {
    guard req.header("X-Allow") == "yes" else {
        let h = refresh.schedule(after: delay)
        let cancelled = h.cancel()
        if cancelled && h.scheduled { return 403 } else { return 503 }
    }
}
```

```swift
for delay in [100, 200, 300] {
    if delay == 200 {
        let h = refresh.schedule(after: delay)
        let cancelled = h.cancel()
        if cancelled { return 204 } else { return 503 }
    } else { continue }
}
return 404
```

```swift
for delay in [100, 200] {
    match delay {
        100 => {
            guard req.header("X-Allow") == "yes" else { return 403 }
            let h = refresh.schedule(after: delay)
            guard h.scheduled else { return 503 }
            let cancelled = h.cancel()
            if cancelled { return 204 } else { return 503 }
        }
        _ => return 404
    }
}
return 404
```

```swift
for delay in [100, 200, 300] {
    if delay == 200 {
        let h = refresh.schedule(after: delay)
        h.cancel()
        break
    } else {
        let h = refresh.schedule(after: delay)
        h.cancel()
        continue
    }
}
return 204
```

```swift
for delay in [100, 200, 300] {
    match delay {
        200 => { let h = refresh.schedule(after: delay) h.cancel() break }
        _ => { let h = refresh.schedule(after: delay) h.cancel() continue }
    }
}
return 204
```

Operations nested inside other expressions and WebSocket callbacks remain rejected. Any fallible locals must be explicitly recovered. Handles cannot
be stored across requests or sent to another shard. Dynamic callbacks have the same synchronous restrictions as
declared timers.

One-shot background timers use `after:` in place of `every:`. Their delay
starts at configuration activation and restarts on reload. Each selected shard
receives at most one trigger per activation. The trigger has a start window
equal to its delay, matching periodic timer expiry. Queue-full, stale-config,
shutdown and expired triggers are discarded under the same bounded scheduling
rules as periodic timers.

With `--metrics`, GET `/metrics` exposes the process-wide counter
`rut_background_timer_triggers_total{outcome="..."}`. The fixed outcomes are
`started`, `coalesced`, `queue_full`, `stale`, and `expired`. Outcomes are
counted per target shard. The counter
`rut_background_timer_late_starts_total` counts callbacks that started after
their scheduled time and are also counted as `started`.

## Rate limiting in Rut (the blessed algorithms — examples/ratelimit.rut)

A route supports at most four stacked `@rateLimit` decorators. A fifth is a
compile-time error reported at that decorator; rules are never silently omitted.
The limit is per route, not per file.

An active `@rateLimit(..., scope: global)` rule requires the process-shared
limiter. If a runtime caller omits it, enforcement fails closed with 429 before
spending any other rule's budget; it never falls back to per-shard enforcement.
Disabled rules do not require shared state. Normal `rut` startup supplies it.

Names in rate-limit `by: header/query/cookie/param("name")` components are
limited to 32 bytes. A longer name is a compile-time error at the name literal,
not a truncated lookup. The native key-spec builder also rejects it without
appending a component.

Invalid `by:` source kinds, a fifth key component, invalid `scope` values, and
unknown named arguments are compile-time errors at the offending token. Their
diagnostics list the accepted source forms, the four-component limit, the two
scope values, or the accepted named arguments respectively.

Key extraction follows the corresponding request accessors: header names are
case-insensitive (including the persisted rate-limit namespace) and optional whitespace around values is ignored; duplicate
`Authorization` fields are ambiguous, matching `req.header`; query,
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
The compiler diagnoses a zero limit, a window whose rounded whole-second value
falls outside 1..4294967295, and a burst too large for the selected
limit/window with actionable parameter errors. Sub-second windows such as
`1ms` remain valid and round up to one second.
The shard limiter table belongs to its event-loop instance: HTTP/1 and HTTP/2
dispatch on that loop share the table, while separate loop instances remain
isolated even when they run on the same thread.

Limiter buckets are identified by an immutable semantic namespace, not by the
route's array index. The namespace serializes the route method and stored path,
the complete rule policy and scope, the ordered key components, and the
duplicate-rule rank. Therefore a config reload preserves history for an
unchanged route/rule when routes or stacked rules are reordered, while a
changed or new policy gets a distinct namespace. The bounded shard/global
tables may still collide or reject under capacity pressure, so this does not
promise a fresh physical slot. Removing and later re-adding the same semantic
rule may retain its old history while that slot remains live.
Native hand-built configs must finalize rate-limit IDs before publication;
missing IDs fail closed before spending any budget. A process-shared global
limiter is retained across shard config adoption and is never reset per shard.

Stacked built-in rules meter each request attempt independently. Enforcement
checks every active rule even if an earlier rule rejects: each conforming rule
consumes one token, with no rollback when the final response is 429. A rule
already over limit does not advance its own GCRA timestamp or accumulate debt.
The request passes only when every rule passes. Disabled rules consume nothing;
a missing required global limiter fails preflight without spending any budget.
This does not change the policy chosen by Rut code over Cache.

When a built-in rule rejects with a known finite wait, HTTP/1 and HTTP/2 return
429 with an integer-second `Retry-After` advisory rounded up from the remaining
GCRA wait. The wait is the maximum post-charge recovery wait across every active
stacked rule, including rules that accepted and consumed a token. Missing semantic
IDs, missing global state, and timestamp overflow omit the header. The value is a
snapshot and is not a reservation under concurrent traffic. The runtime exposes
fixed-cardinality per-shard attempt, rejection, and rejection reason counters
through `/metrics`; reason counters have stable labels and never include routes
or metering keys. Rule-level counters are likewise fixed-cardinality, labelled
only by `scope` (`shard`/`global`) and the three actual rule reasons
(`budget`, `shard_collision`, `state_overflow`). They count every
active stacked rule reached, including rules after an earlier rejection;
missing semantic IDs or global state fail in preflight and add no rule counts.

```swift
let buckets = Cache<IP, i64>(capacity: 100000)

route GET "/api" {                                   // GCRA token bucket
    let now = time.nowMicros()                       // latched per request
    let tat = max(buckets.get(req.remoteAddr).or(0), now)
    if tat - now <= 600000 {                         // tau = emit
        buckets.set(req.remoteAddr, tat + 600000)    // emit = 600ms/token
        return 200
    } else { return 429 }
}
```

For equivalent parameters, this matches `@rateLimit`, including leaving TAT
unchanged after a rejection (verified by JIT execution tests). Move the set to
the leading statement region when a deliberately punitive policy should meter
every attempt. The Rut form also supports custom policies such as per-tier
limits and composite conditions. See
examples/ratelimit.rut for the packed fixed-window variant, which permits
boundary bursts and is not a sliding-window limit.

## Cache state (per-key counters/timestamps — DESIGN.md §3.3.6)

```swift
let buckets = Cache<IP, i64>(capacity: 100000)   // top-level; per-shard lossy slots

route GET "/api" {
    let prev = buckets.get(req.remoteAddr).or(0) // i64? — a MISS IS NORMAL
    let next = prev + 1
    if next.overflow { return 429 } else {
        buckets.set(req.remoteAddr, next.value)
        if next.value > 100 { return 429 } else { return 200 }
    }
}
```

- `get -> i64?`: nil means never-seen OR evicted — the two are indistinguishable
  by design; `.or(default)` / `guard let` are the only ways to consume it.
- Entries may be evicted by colliding writes at any occupancy: never store
  anything whose absence gives a wrong answer. Capacity = slot count (rounded
  up to a power of two); provision ~2× your expected key count.
- A leading `set` must precede guards, waits and loops. Branch writes in
  `if`/`match` run only on the selected branch after its guards. They require
  a route without explicit waits or static loops. Each shard has its own state.
- [wait-cache.rut](../examples/wait-cache.rut) reads and marks an IP before
  suspending. A leading write runs once and is visible to other requests
  during suspension. Cancellation does not roll it back. A bound read keeps
  the original value or miss. A new `get` after resumption reads the current
  shard table, including any intervening writes, eviction or registry reload.
  This applies to ordinary event waits and two-arm HTTP races. Writes after
  suspension and cross-shard `notify` in wait routes remain unsupported.
- Synchronous WebSocket callbacks share this Cache API, including pure read
  predicates accepting `IP`. Counter values have type `i64`. Bare writes execute at their reached source
  position, after successful guards and only on selected branches. Cache remains
  lossy per-shard state; it does not retain connection/session objects.
- Compiled reads/writes carry their declaration name identity across hot reload.
  A moved declaration is resolved in the current registry snapshot; a removed
  declaration reads as a miss and ignores writes. Old handlers cannot address
  another named cache merely because its slot was reused. Moving/resizing a
  declaration may discard entries, as with other cache eviction.

## Constant-time equality

`constantTimeEqual(a, b) -> bool` accepts two unwrapped `str` values. Use
`guard let` or `.or(default)` before passing optional/error-capable values.
For equal public lengths up to 16 KiB it calls the existing static OpenSSL
`CRYPTO_memcmp`, with no early exit based on contents. Different lengths or
lengths above 16 KiB return false; lengths are not secret. Empty strings compare
equal and embedded NULs are ordinary bytes. No normalization or encoding
conversion occurs. The call allocates no storage and keeps no references.

```swift
route GET "/compare" {
    guard let left = req.header("X-Left") else { return 400 }
    guard let right = req.header("X-Right") else { return 400 }
    guard constantTimeEqual(left, right) else { return 403 }
    return 200
}
```

Explicit-placeholder pipes work: `left | constantTimeEqual(_, right)`. A user
function/binding with the same name shadows the builtin. Equality alone is not
authentication: credential policies must also reject missing/empty credentials
and supply a trusted expected value.

## UUID v4 (implemented)

Runnable example: [examples/uuid.rut](../examples/uuid.rut).

`uuid() -> str?` generates 36 lowercase ASCII bytes using the OS CSPRNG (RFC 9562, version 4 and RFC variant). Handle entropy failure, missing usable arena, shared-budget exhaustion and SlicePool exhaustion explicitly:

```swift
route GET "/id" {
    let pending = uuid()
    guard let id = pending else { return 503 }
    return response(200, body: id)
}
```

Linux makes one nonblocking `getrandom` call; macOS uses `getentropy`. Failures, including short reads, return nil without fallback or retry. Each call is fresh; reusing a bound local preserves its value. Results use the existing request-owned JSON arena and share its 256 KiB used-byte budget (40 bytes per UUID after alignment). Views remain valid until request retirement/reset, and HTTP/2 local responses copy their body into stream-owned storage before that reset.

The call must directly initialize a top-level route `let`, as above. Calls in `guard let`/`if let` expressions, inside helpers, and nested in larger expressions are rejected until single evaluation of fresh values is supported there. ID values already generated may be passed to ordinary helpers or forwarded using `req.set` or `req.add` after unwrapping. No arguments or implicit pipe stage are accepted. User functions/bindings named `uuid` shadow it. Generate the ID before the first wait. It keeps its value across up to four ordinary event waits or a terminal two-arm HTTP race. Dynamic timer handles use a separate scalar-only wait profile. Timer callbacks and randomness inside `chain after` header effects are unsupported. Random UUIDs do not promise absolute uniqueness or ordered IDs. `randomBytes(n)` is implemented separately with its own bounded byte-string contract.

## Math library (implemented)

Import the ordinary source library relative to your file. From `examples/`:

```swift
import * as math from "../lib/math.rut"

// All arguments to each helper must have the same type conforming to Ord.
let low = math.min(3, 5)
let high = math.max(3, 5)
let bounded = math.clamp(9, 2, 6)  // 6
```

Use a namespace alias to keep the global integer `min` and `max` builtins
available alongside the generic helpers. Ordinary or selective imports named
`min`/`max` shadow those unqualified builtins.

The library exports `min<T: Ord>`, `max<T: Ord>` and `clamp<T: Ord>` through
the existing file namespace and selective-import mechanisms. Helpers inline
through the normal compiler pipeline; no runtime math ABI or dependency is
added. Current generic type binding supports i32 and other ordered types such
as strings, but rejects i64. For i64, use the existing global integer `min/max`
builtins and compose clamping as `max(lower, min(value, upper))`.

`clamp(value, lower, upper)` is `max(lower, min(value, upper))`. The interval
is closed; equal or reversed bounds return `lower`. Validate `lower <= upper`
separately when configuration requires rejection of reversed bounds.

Existing global integer `min/max` builtins remain available with their literal
width adoption and single-evaluation behavior. The source library uses ordinary
helper inlining and its existing evaluation rules. `abs`, `sqrt` and `pow` are
not provided. Runnable example: [math.rut](../examples/math.rut).

## Built-ins (call them, never reimplement)

```
string:  s.len s.isEmpty s.contains s.trim()
         s.upper()/lower() -> str? (ASCII, owned)
         s.replace/split/slice s.matches(re"")
         s.find(str[, i32 start]) -> i32? (absolute byte offset)
         regexCapture(s, re"...", 1) -> str?
         ⏳ s.match(re"")
         s.hasPrefix(str) s.hasSuffix(str)
         s.trimPrefix(str) s.trimSuffix(str)
hash:    md5/sha1/sha224/sha256/sha384/sha512(data) -> str? (lowercase hex)
         hmacMd5/hmacSha1/hmacSha224/hmacSha256/hmacSha384/hmacSha512(key, data) -> str?
         fnv32(data) -> i32  fnv64(data) -> i64
jwt:     jwtDecode(tok, secret) -> Json? (HS256/384/512 verified claims;
         decode with json.decode/json.get). jwtVerifyRs256(tok, policy) -> Json?
         (static JWKS + claims policy); jwtVerifyEs256(tok, policy) -> Json?
         (local P-256 JWKS + claims policy). jwtHasGroup(claims, required) -> bool.
         Fixed-profile HS256 jwtIssueHs256(subject, issuer, audience, key,
         ttl:i32) -> str?; Crypto.issueJwtHs256 qualified wrapper;
         jwtIssueHs256WithId(subject, issuer, audience, tokenId, key,
         ttl:i32) -> str?; Crypto.issueJwtHs256WithId qualified wrapper;
         jwtIssueHs256WithIdAndScope(subject, issuer, audience, tokenId, scope,
         key, ttl:i32) -> str?; Crypto.issueJwtHs256WithIdAndScope wrapper;
         ⏳ other RS/ES algorithms and arbitrary-claims DSL jwtEncode
crypto:  aesGcmEncrypt/Decrypt uuid()
         randomBytes(n) -> str? (one unwrapped i32 length, 1..4096 CSPRNG
         bytes; request-arena owned; nil on invalid bounds, missing usable arena,
         budget/pool/entropy failure; direct top-level route-let initializer;
         rejected in wait/timer/chain-after effects)
encode:  base64 base64url hex urlEncode urlDecode htmlDecode unicodeNormalize
time:    time.nowMicros() -> i64 (monotonic µs; latched per invocation — all
         uses in one request or message callback see the same value)
         time.nowUnix() -> i64? (wall-clock Unix seconds via CLOCK_REALTIME;
         nil on clock failure or non-positive epoch; rejected in wait routes)
         — time(s)/Duration arithmetic still ⏳
math:    max(a, b) min(a, b) (integer builtins; imported lib/math.rut also
         provides generic math.min/max/clamp)
misc:    env(k) json(v) log.info/warn/error(msg, key: val, ...)
admin:   stats() metrics() reload() upstream_status() config_dump() shard_stats()
```

`env("NAME")` is resolved when the program is analyzed/loaded, not per
request. The name must be a string literal and the variable must exist; a
missing variable is a compile error. The resolved value is embedded as a
constant, so changing the environment requires recompilation or reload.

## Do NOT write (compile errors — with the fix)

| Wrong (foreign habit) | Right |
|---|---|
| `and` / `or` / `not` | `&&` / `\|\|` / `!` |
| `x?` , `x?.y` , `a ?? b` , `x!` | `guard let` / `if let` / `.or(default)` / `!= nil` |
| `guard claims else {}` (non-bool) | `guard let claims else {}` |
| `req.X-Request-ID` | `req.header("X-Request-ID")` |
| `resp.Server = nil` | `resp.remove("Server")` |
| `req.id` (route capture) | `req.params.id` |
| `return 401` inside middleware | `respond 401` |
| `respond 200` inside handler | `return 200` |
| `case 200 => ...` | `200 => ...` (no `case` keyword) |
| `switch` | `match` |
| `while cond {}` | `for x in xs {}` (bounded) or `timer` |
| `a & b`, `a << 2`, `~a` | `bitwise.and(a, b)`, `bitwise.shiftLeft(a, 2)`, `bitwise.flip(a)` |
| `x \| f(y)` (no placeholder) | `x \| f(y, _)` — show where the value lands |
| `cond ? a : b` | `if cond { ... } else { ... }` or `match` |
| `async` / `await` / callbacks / closures | plain sequential code — compiler handles async |
| `let g = f` (function value) | call `f` directly; no function values |
| recursion | unroll or restructure; all calls inline |

## Minimal complete example

```swift
listen :80                         // one cleartext IPv4 wildcard listener
let users = upstream { "10.0.0.1:8080" }          // ⏳ current: upstream users at "10.0.0.1:8080"
// A standalone Cache/GCRA implementation lives in examples/ratelimit.rut.
// ⚠ Unmatched methods/paths currently use Rut's default 200 OK handler; there
// is no shipped top-level catch-all syntax yet. Configure the surrounding
// listener/proxy to return 404 for traffic outside these declared routes.

route GET "/health" { return 200 }

@rateLimit(limit: 1000, window: 1m)
route GET "/users/:id" { return forward(users, load_balance: .roundRobin) }

route POST "/users" {
    guard let user = req.body(User) else { return 400 }
    return forward(users, load_balance: .roundRobin)
}

struct User {
    id: str
    role: str
}
```

## Request values across event waits

[wait-request-id.rut](../examples/wait-request-id.rut) generates an ID and
computes its SHA-256 digest before two timer waits. A route can also retain
these values across I/O waits and `wait any` on downstream receive versus a
timer. The initializers run once when reached. Optional results keep their
original success or failure. Bind a new UUID only before the first wait.

Routes combining ordinary event waits with UUID, digest, HMAC or Cache
operations store live values and an immutable request snapshot in the shared 256 KiB
request arena. The frame and snapshot are each limited to 8192 bytes.
Insufficient frame or snapshot storage returns 503 before the first wait.
Routes without these operations keep their existing storage rules.
The four-wait limit, dynamic timer handle restrictions and prohibition on
dynamic response bodies across waits still apply.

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

## Experimental compiler eBPF diagnostics

Linux builds with `-DRUT_ENABLE_EBPF=ON` (and `RUT_ENABLE_JIT=ON`) support
`rut app.rut --ebpf-plan` and `rut app.rut --emit-ebpf PREFIX`.
These analyze verified, inlined RIR and optionally export raw body-transfer
bytecode; they add no language syntax. Fixed terminal forwards can be body
candidates while routing and headers stay in userspace. A candidate does not
activate kernel forwarding: live socket handoff remains ⏳. `firewall {}`/XDP and
kTLS integration also remain unimplemented. See [ebpf.md](ebpf.md).

## Unique credential headers

`req.uniqueHeader("Name") -> str?` accepts a literal HTTP token field name and
returns a value only when exactly one case-insensitive occurrence exists.
Duplicate identical values are also absent. Use this read for custom API key
headers; ordinary `req.header` keeps its first-field behavior for other fields.
Authorization is always a singleton: both `req.authorization` and
`req.header("Authorization")` return nil for duplicate Authorization fields.
Request-header mutation does not change these original-request reads.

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

## Static authentication helpers

See [examples/authentication.rut](../examples/authentication.rut) and
[examples/middleware/auth.rut](../examples/middleware/auth.rut). These are ordinary
Rut functions returning `Identity { consumerId, credentialId, method }`:

- `auth.apiKey(authorization, key, consumerId, credentialId)` verifies an opaque
  Bearer key. Scheme spelling is case-insensitive and accepts 1*SP.
- `auth.apiKeyOrAnonymous(count, authorization, key, consumerId, credentialId, anonymousId)`
  takes `req.headerCount("Authorization")` and `req.authorization.or("")`
  from the same original request field. Only count 0 with an empty value returns
  `Identity(consumerId: anonymousId, credentialId: "", method: "anonymous")`.
  Count 1 requires valid Bearer verification; empty/invalid/duplicate fields or
  parsing failure return 401 with a Bearer challenge, never an anonymous fallback.
  Empty configuration or identical authenticated/anonymous Consumer IDs returns
  503. The anonymous ID must be explicitly allowed by downstream policy; an
  existing `requireConsumer` check can reject it with 403.
  See [anonymous-auth.rut](../examples/anonymous-auth.rut).
- `auth.multiAuthOrAnonymous(count, authorization, first, second, anonymousId)`
  combines the two-Consumer Bearer/Basic policy below with absence-only anonymous
  access. Read count and singleton value from the same original Authorization
  field. Count 0 and an empty value returns the configured guest with empty
  credential ID and method `anonymous`; count 1 must pass `multiAuth`.
  Empty, malformed, wrong or duplicate credentials, parse failures and
  inconsistent count/value inputs return 401 with both Bearer and Basic
  challenges. Invalid Consumer configuration, an empty guest ID, or a guest ID
  equal to either configured Consumer ID returns 503 even without credentials.
  Disabled slots cannot authenticate and never trigger guest fallback.
  Authorization remains explicit: `requireAnyConsumer(identity, firstId, secondId)`
  can reject guests with 403. Request credential removal does not change the
  original presence evidence. See [optional-multi-auth.rut](../examples/optional-multi-auth.rut).
- `auth.headerKey(req.uniqueHeader("X-API-Key").or(""), key, consumerId, credentialId)`
  verifies a custom header key. Do not replace uniqueHeader with first-field reads.
- `auth.multiHeaderKey(presented, first, second)` accepts one singleton custom
  header key for either of two configured Consumers. Use
  `auth.HeaderKeyConsumer(consumerId: ..., key: ..., credentialId: ...)` values;
  pass `req.uniqueHeader("X-API-Key").or("")`. Empty keys disable a Consumer,
  but both IDs must be nonempty and distinct, and at least one key must be
  enabled. Identical enabled keys are a 503 configuration error. Failure is a
  challenged 401; success uses configured identity metadata and method `apiKey`.
  Strip the credential explicitly with `req.remove("X-API-Key")` before
  forwarding when the upstream should not receive it.
- `header_auth.multiHeaderKeyOrAnonymous(count, presented, first, second, anonymousId)`
  is provided by `import "middleware/header_auth.rut"`, which also exposes
  `header_auth.HeaderKeyConsumer` and existing auth policy helpers. It extends
  the two-Consumer policy with absence-only guest access. Pass
  `req.headerCount("X-API-Key")` and `req.uniqueHeader("X-API-Key").or("")`
  from the same original field. Only count 0 plus an empty value creates the
  configured guest with empty credential ID and method `anonymous`. Count 1
  must verify one enabled key. Empty, wrong or duplicate credentials, parsing
  failure and inconsistent count/value arguments receive 401 with an ApiKey
  challenge, never anonymous fallback. The full pair is validated before guest
  access; invalid configuration, an empty guest ID or a guest ID matching either
  Consumer returns 503. Successful key identities retain configured metadata
  and method `apiKey`. Authorization remains separate and may deny guests with
  403. Leading removal effects preserve original presence evidence; other
  headers, query and body are not fallback sources. See
  [optional-multi-header-key-auth.rut](../examples/optional-multi-header-key-auth.rut).
- `header_auth.requireBoth(firstPresented, secondPresented, config)` requires two
  distinct nonempty opaque keys for one Consumer. Import `middleware/header_auth.rut`;
  config is `header_auth.RequiredHeaderKeys(consumerId: ..., firstKey: ...,
  secondKey: ..., policyId: ...)`. Read each input with `uniqueHeader(...).or("")`
  from its own distinct original custom header. Missing/empty/duplicate/wrong
  credentials return 401 plus `WWW-Authenticate: ApiKey`. Empty config fields or
  identical configured keys return 503; no slot can be disabled. Success preserves
  the configured Consumer, names the pair with credential ID `policyId`, and uses
  method `apiKeyAndApiKey`. Authorize afterward; client headers cannot supply
  metadata. The helper receives values and cannot enforce distinct source names.
  Use TLS, strip both secrets before forwarding, and replace config to rotate or
  revoke. Two shared keys do not imply MFA. See
  [required-header-keys-auth.rut](../examples/required-header-keys-auth.rut).
- `auth.rotatingHeaderKey(presented, currentKey, previousKey, consumerId, currentId, previousId)`
  reads the same singleton custom field and verifies either configured opaque
  key. Empty keys disable slots, even for an empty/missing presented field.
  Both credential IDs must remain nonempty; current wins when both keys match.
  Removing the previous key revokes it after configuration reload/restart.
  Failure returns 401 with `WWW-Authenticate: ApiKey`; missing metadata or two
  disabled slots return 503. Unlike Bearer authentication, the presented value
  is the raw key with no scheme prefix or Base64 transformation.
- `auth.headerKeyOrAnonymous(count, presented, key, consumerId, credentialId, anonymousId)`
  pairs `req.headerCount("X-API-Key")` with
  `req.uniqueHeader("X-API-Key").or("")` from the same original request field.
  Only count 0 and an empty value returns the configured guest, empty credential
  ID and method `anonymous`. Count 1 must match the nonempty configured key.
  Empty/wrong/duplicate fields, parsing failure and inconsistent count/value
  arguments return a challenged 401. Empty configuration or equal authenticated
  and guest IDs returns 503, including on the anonymous path. Successful key
  authentication retains method `apiKey`. Downstream authorization may deny
  the guest with 403. Removal effects do not change original presence evidence.
  Only the selected custom header participates: Authorization, query and body
  values are not alternative sources. See
  [header-key-policies-auth.rut](../examples/header-key-policies-auth.rut).
- `auth.basic(authorization, credentials, consumerId, credentialId)` takes configured
  `user:password` bytes; password may contain colons or be explicitly empty.
- `auth.rotatingBasic(authorization, currentCredentials, previousCredentials, consumerId, currentId, previousId)`
  checks both configured `user:password` slots. Empty slots are disabled; both
  IDs must be nonempty. Current wins a tie; removing the previous slot revokes it.
  Invalid credentials receive a Basic challenge; invalid configuration returns 503.
- `auth.rotatingApiKey(authorization, currentKey, previousKey, consumerId, currentId, previousId)`
  supports two credential slots. Empty keys disable slots; both IDs must be nonempty.
  Current wins if both keys match. Clear the old key and activate new configuration
  to revoke it; the current CLI requires restart.
- `auth.apiKeyOrBasic(authorization, key, credentials, consumerId, keyId, passwordId)`
  accepts either Bearer or Basic for the same configured consumer. Empty credentials
  disable that method; both IDs are required even for a disabled method. Both
  methods disabled returns 503. Rejection returns 401 with two ordered
  `WWW-Authenticate` fields (Bearer, then Basic). Read only the unique
  `req.authorization` field: duplicates reject the whole request, with no fallback
  to another header, query parameter, or anonymous identity.
- `auth.multiAuth(authorization, first, second)` accepts two trusted
  `auth.ConsumerCredentials(consumerId: ..., key: ..., credentials: ...,
  keyId: ..., passwordId: ...)` values. Each Consumer may use Bearer or Basic;
  empty secrets disable slots. Consumer IDs must be distinct, all IDs nonempty,
  and at least one slot enabled. Sharing a nonempty same-method secret across
  Consumers returns 503. Missing/invalid/duplicate Authorization returns 401;
  success returns the matched Consumer, credential ID and method. This is a
  fixed two-Consumer configuration, with restart-based rotation/revocation.
  See [multi-consumer-auth.rut](../examples/multi-consumer-auth.rut).
- `auth.headerKeyAndBasic(presentedKey, authorization, key, credentials, consumerId, policyId)`
  requires both an opaque header key and Basic credentials for the configured
  Consumer. Use `req.uniqueHeader("X-API-Key").or("")` and
  `req.authorization.or("")`; neither factor is optional. Either failure returns
  401; empty configuration returns 503. The returned method is `apiKeyAndBasic`,
  and credentialId is the configured ID of the required pair.
- `identity_auth.requireSameConsumer(firstIdentity, secondIdentity, policyId)` binds two
  successful verifier results in the same trusted Consumer ID namespace. Import
  `middleware/identity_auth.rut`, which also exposes the existing auth helpers. Both
  identities need nonempty Consumer/credential/method fields; `anonymous` and
  unequal Consumer IDs return 403 without a challenge. Matching is exact and
  case-sensitive. Empty trusted `policyId` returns 503. Success returns the shared
  Consumer, credential ID `policyId`, and method `boundCredentials`. Authenticate
  both sources first, preserving their 401 failures, then apply Consumer/group
  authorization. This helper does not verify credentials, prove provenance or
  guarantee independent MFA. Never construct inputs from client identity headers
  or equate unrelated issuer/local identity namespaces. See
  [bound-credentials-auth.rut](../examples/bound-credentials-auth.rut).
- `auth.requireAnyConsumer(identity, first, second)` permits either exact,
  case-sensitive configured Consumer ID after authentication. It preserves the
  Identity, returns 403 outside the set and 503 for an empty policy ID.
  This is a two-member allow union; chained single-consumer allow checks remain
  intersections. It does not provide dynamic group membership.
- `auth.requireConsumer(identity, allowedConsumerId)` permits one exact,
  case-sensitive consumer ID; `auth.denyConsumer(identity, deniedConsumerId)`
  excludes one exact ID. Both return the unchanged verified identity on success,
  403 on policy rejection, and 503 for an empty policy ID. Chain deny checks for
  multiple exclusions. Chain allow checks mean AND, not an allow-list union.
  Authenticate first: these ordinary helpers trust the supplied Identity and do
  not prove its origin. They do not implement a Consumer/group registry or RBAC.

Use `req.authorization.or("")` for authorization arguments. Invalid credentials
return 401 with a Bearer, Basic (realm `rut`), or ApiKey challenge. Empty credentials,
consumer/credential IDs, or two disabled rotation slots return 503. Other malformed
configured credentials never authenticate. Identity comes from verified configuration,
not client identity headers, and never includes a secret.

`bearerMatches(authorization, key)` and `basicMatches(authorization, credentials)`
accept two unwrapped strings and return bool. Bearer keys use RFC 6750 b64token
syntax and are limited to 4096 bytes. Basic credentials require a nonempty user-id,
a colon, no control bytes, and at most 1024 bytes. Encoding is byte-exact without
normalization. Comparing canonical Base64 rejects malformed encoding, nonzero pad
bits and missing/extra padding, without decoding attacker bytes. Encoded temporary
credentials are cleansed; equal-length comparisons use the existing crypto primitive.
Both operations allocate no memory and preserve no references.

`bearerToken(authorization) -> str?` extracts a borrowed, validated Bearer token
(up to 24 KiB) for the existing `jwtDecode`. Missing/malformed input returns nil;
use guard-let or `.or("")`. Its lifetime is that of the input string. The builtin
reuses the optional-string helper ABI and can compose with existing JSON/JWT calls.
All three builtins can be shadowed by user functions. No keyword or library is added.

The example resolves secrets with existing compile-time `env()`. Missing variables
reject compilation, and compiled artifacts contain these constants. Serve credentials
through TLS. Dynamic Consumer storage, live revocation, and automatic identity or
credential forwarding are outside this static helper layer.

## Credential stripping before forwarding (implemented)

This covers the header-credential hiding use case documented by
[Kong Key Auth](https://docs.konghq.com/hub/kong-inc/key-auth/configuration/)
and [APISIX key-auth](https://apisix.apache.org/docs/apisix/plugins/key-auth/),
using explicit Rut request mutations.

`req.remove("Authorization")` and `req.remove("X-API-Key")` delete all fields
with that name, case-insensitively, from the upstream request. Missing fields
are a no-op; removal is distinct from setting an empty value. Ordered
set/add/remove effects share the existing bounded request mutation log. Overflow,
invalid direct-IR names/modes, aliased views, or unusable request framing fail
closed before forwarding. Content-Length, Transfer-Encoding and Connection remain
reserved. The HTTP/1 path and HTTP/2-to-HTTP/1 bridge share the same rewrite.

Place removals in the leading route statements before guards/auth helper calls,
or in an already-supported selected match arm; names must be literal safe
HTTP tokens. Like set/add, removal after guards/waits/for remains rejected.
Authentication reads (`req.authorization`, `req.uniqueHeader`) still observe the
original request. Therefore declare stripping first, then verify credentials,
then forward only on success. A rejected authentication response is never
forwarded. Removal modes reset at each request/HTTP/2 stream boundary.

See [examples/auth-proxy.rut](../examples/auth-proxy.rut). Explicitly remove each
configured credential source and any client identity fields you do not trust.
Query/body credentials require separate handling. To forward a verified Identity,
use `req.set("X-Consumer-ID", identity.consumerId)` in a selected match arm
after authentication, as in the example. Replacement removes every client-supplied
field with that name. Runtime values are validated and copied into bounded
request-owned storage; invalid values or exhausted storage fail forwarding closed.

## Password verification prefix

`passwordVerifyHeader(header, record, timeoutMs) -> i32` is supported as the
initializer of the first direct route `let`. All three arguments must resolve
at compile time: a 1–128-byte HTTP field-name token, a canonical fixed-profile
password record, and an integer timeout of 1–60000 milliseconds. `env("...")`
may supply the record at compilation/load time. A user function may shadow the
builtin. Calls in helpers, guards, later statements, timers or pipelines, and
routes containing explicit `wait`, are rejected. No new keyword is added.

```rut
route POST "/login" {
    let result = passwordVerifyHeader("X-Password", env("PASSWORD_HASH"), 5000)
    guard result != -1 else { return 503 }
    guard result != -2 else { return 504 }
    guard result == 1 else { return 401 }
    return 200
}
```

The helper reads exactly one case-insensitive matching request header. Missing,
duplicate, empty or over-1024-byte credentials return `0`. HTTP parsing applies
its normal field-value whitespace rules; this transport is not an arbitrary
binary password API. Serve credential routes over TLS.

The result is `1` for a match, `0` for rejection, `-1` for unavailable service
or exhausted capacity, and `-2` when the original monotonic deadline expires.
Only `1` authenticates. Pending verification suspends before later route effects
and retries the constant-only prefix using existing timer yields (at most 10 ms).
It never runs PBKDF2 on the shard, extends a deadline on retry or exposes Pending
to Rut. At exact expiry even a completed match is rejected.

Each requiring shard automatically owns one worker and eight task slots. Startup
or the first requiring reload starts it off-shard before publishing the config.
The service survives config retirement and stop/join, and joins/wipes on shard
shutdown. HTTP/1 request generations and HTTP/2 stream IDs fence abandoned work;
HTTP/2 retains its existing single suspended stream limit. Compiler/JIT/native
artifact metadata carries this requirement. See
[the password example](../examples/password-header-auth.rut) and
[auth coverage](auth-coverage.md#rut-password-verification-and-worker-lifecycle).

Hash creation remains offline, through the native API or the
[`rut-password` provisioning tool](password-provisioning.md). The tool is not a
Rut builtin and cannot run on the shard. This prefix uses one fixed record;
user lookup/persistence, registration, reset/change, automatic rehash and session
or JWT login orchestration are not implemented by it. Basic auth keeps its
existing static credential semantics.

### Fixed-account password/JWT composition

`auth.passwordIdentity(result, consumerId, credentialId)` maps the terminal result
of the prefix to an `Identity` with method `"password"`. Only result `1` succeeds;
`0` returns 401 with `Cache-Control: no-store`, `-2` returns 504, and unavailable
or unknown states return 503. Empty configured IDs return 503. This pure Rut
helper performs no KDF and accepts an ordinary integer; call it only with the
actual verifier result. Neither integers nor constructible Identity values carry
authentication provenance.

[password-jwt-login.rut](../examples/password-jwt-login.rut) composes existing
primitives for one configured account. `PASSWORD_HASH`, `PASSWORD_SUBJECT` and
`JWT_ISSUE_KEY` resolve at load/compile time. Its POST `/login` route uses the
actual peer IP with a process-shared `@rateLimit`: five initial attempts, then
one per twelve seconds. Admission runs before the handler/KDF; missing,
duplicate and incorrect credentials spend the same budget. Forwarding and
identity headers do not select the account or limiter key. Limits are bounded
and process-local, with the collision semantics documented above; there is no
cross-node quota or durable lockout.

After verification, the route generates a UUID v4 `jti` and issues HS256 for
the trusted subject, issuer `rut-password-login`, audience `orders`, scope
`orders.read` and a 300-second lifetime. The compact JWT response has Content-Type
`application/jwt`, `Cache-Control: no-store` and `Pragma: no-cache`. The GET
`/private` route pins HS256, validates issuer/audience and age/lifetime, then
requires the configured scope. Serve the login route over TLS. Provision hashes
offline with the native random-salt API and protect resolved native artifacts.

This is a fixed-account composition, without registration, password reset/change,
a user database, refresh tokens, cookies or a durable session/revocation store.
Changing the password prevents future login with the previous password; already
issued tokens retain their original lifetime unless separately revoked or their
signing key is removed. There is no implicit logout or password-change revocation.

## JWT resource-server claims profile

`jwtDecode(token, secret)` retains its existing signature-only semantics.
After verifying the signature, `jwtClaimsValid(claims, issuer, audience) -> bool`
applies an explicit strict resource-server profile. Arguments are an unwrapped
Json and two unwrapped strings; user functions can shadow the builtin.

The profile requires a nonempty string `sub`, an exact case-sensitive decoded
`iss` match, a matching `aud` string or nonempty array of nonempty strings, and
`exp > now`. Optional `nbf` and `iat` must be integer dates no later than now.
All dates are signed 64-bit integer Unix seconds; fractions, exponents and
out-of-range values are rejected. Clock skew is zero. The shared JSON parser
rejects duplicate decoded member names (including escaped aliases), malformed
UTF-8, and byte/node/depth overflows. Empty configuration, invalid input, a failed
CLOCK_REALTIME read, or an invalid/nonpositive epoch clock returns false.
This profile does not verify a signature or provide revocation/JWKS by itself.

The check borrows its inputs, reuses existing bounded per-shard JSON scratch,
and returns a scalar without requiring a request arena or allocation. It does
not use monotonic `time.nowMicros()` for NumericDate comparisons.

`auth.jwtIdentity(verifiedClaims, issuer, audience, credentialId)` in the middleware
library applies this profile and typed subject decoding, then returns `Identity`
with method `"jwt"` and consumerId from the verified `sub`. Pass only the output
of a successful `jwtDecode`, never arbitrary parsed JSON. The credentialId is
trusted configuration, not an attacker-supplied JOSE header. Empty configuration
returns 503 and invalid claims return 401 with a Bearer challenge. The runnable
example first calls `auth.jwtDocument(authorization, secret)`, which composes
`bearerToken` and `jwtDecode` and returns verified Json or a challenged 401.
Then it calls the separate identity helper. Existing HS256/384/512 support is unchanged.
See [examples/jwt-claims-auth.rut](../examples/jwt-claims-auth.rut).

`jwtClaimsValidWithLifetime(claims, issuer, audience, maxAge, maxLifetime) -> bool`
adds mandatory positive integer `iat`, `iat <= now < exp`, and inclusive maximum
token-age and token-lifetime limits. The builtin takes nonoptional `i64` seconds
and can use dynamic `i64` values; convert an `i32` explicitly with `i64(value)`.
The helper samples CLOCK_REALTIME once and fails closed on an
invalid clock or claims. It has the same strict issuer, audience, and expiry
profile described above. The middleware
`auth.jwtIdentityWithLifetime(verifiedClaims, issuer, audience, credentialId,
maxAge, maxLifetime)` takes positive `i32` configuration limits, applies the
policy to signature-verified JSON, decodes
the typed subject and returns `Identity` with method `"jwt"`; invalid config
returns 503 and invalid claims return 401 with Bearer `invalid_token`.
As with `auth.jwtIdentity`, verify the signature first and pass only that
verified document. See [examples/jwt-lifetime-auth.rut](../examples/jwt-lifetime-auth.rut).

The native `jwt_claims_valid_with_lifetime` API additionally requires a
positive integer `iat`, `iat <= now < exp`, and inclusive maximum token-age and
token-lifetime limits. This is a stricter Rut policy choice; [RFC 7519 §4.1.6](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.6)
does not make `iat` mandatory or define these bounds for every JWT. The helper
checks claims only and does not verify signatures.

`auth.requireUnrevokedJwt(document, first, second)` rejects a verified JWT with
an absent, non-string or empty `jti`, or an exact case-sensitive match to either
nonempty configured revoked ID, with a Bearer `invalid_token` 401. Empty slots
are disabled. Call it only after signature and issuer/audience/time validation,
and keep each static revoked-ID snapshot scoped to that trusted issuer. Updating
the snapshot requires configuration replacement; it is limited to two IDs and
does not provide live, durable, cross-node revocation. [RFC 7519 §4.1.7](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7)
defines `jti` as a JWT identifier, but does not itself provide a revocation store.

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

`jwtHasGroup(claims: Json, required: str) -> bool` checks an exact,
case-sensitive nonempty string in the top-level `groups` array. Every array
entry must be a nonempty string; a malformed entry fails the whole check even
after a match. Repeated array values are allowed. Use it only after signature
verification and the required issuer, audience, and time checks. Authentication
failures remain 401; a verified identity without the required group receives
403. It does not authenticate a document or read client-supplied identity
headers. See [examples/jwt-groups-auth.rut](../examples/jwt-groups-auth.rut).

Literal `response(..., headers: {...})` values decode string escapes like
ordinary expressions, including quoted challenge parameters. Decoded values
are validated again; escaped CR/LF/NUL cannot introduce header fields.

## Crypto system module (implemented)

`import Crypto` exposes bounded operations backed by Rut's statically linked C
crypto ABI. It does not allow arbitrary foreign symbols or dynamic libraries.
Functions can be called as `Crypto.digestSha256(data)` or by their unqualified
names. A local declaration with the same name takes precedence unqualified;
the qualified form still selects the module function. Digest and MAC functions
return optional lowercase hex strings with request-owned storage:

- `digestMd5`, `digestSha1`, `digestSha224`, `digestSha256`, `digestSha384`, `digestSha512` take one `str`.
- `macMd5`, `macSha1`, `macSha224`, `macSha256`, `macSha384`, `macSha512` take key and data `str` values.
- `equal(a, b)` compares bounded strings in constant time; `hmacSha256Valid(message, key, signature, prefix)` and `webhookValid(id, timestamp, signature, body, rawKey)` verify the profiles below.
- `signedRequestValid(method, target, authorization, date, digest, body, keyId, key)` verifies the fixed signed-request subprofile below.
- `jwtAny(token, secret)`, `jwtHs256`, `jwtHs384`, `jwtHs512`, and `jwtRs256(token, policy)` retain the existing JWT verification profiles and return optional `Json`.

The existing global operations remain available for compatibility. The module
is compiler-owned and does not depend on a source file in the deployment.

## HMAC-SHA256 and webhook authentication (implemented)

`hmacSha256Matches(message, key, signature)` returns bool. An optional fourth
string argument sets an exact wire-format prefix. All arguments are unwrapped
`str` values. It verifies HMAC-SHA256 over exact message bytes, including NUL
and non-UTF-8 bytes. The
signature must be exactly 64 lowercase hex characters, optionally preceded by
the exact fourth argument (a trusted prefix up to 64 bytes, empty by default). The
algorithm is fixed; no attacker-selected digest, decoding, normalization or
truncation is supported. Empty messages are valid; empty keys, invalid spans,
keys over 4096 bytes and messages over 1 MiB return false. Hashing uses stack
scratch with the pinned static OpenSSL SHA-256 primitive; equal-length digest
contents use `CRYPTO_memcmp`, and secret scratch is cleansed before return.
This builtin adds no grammar or dependency.

`standardWebhookValid(id, timestamp, signature, body, rawKey)` returns a nonoptional
`bool` and requires five unwrapped `str` arguments. It exposes the native bounded
Standard Webhooks symmetric profile with the exact original body and decoded secret
bytes (not `whsec_` serialization). The synchronous runtime samples `CLOCK_REALTIME`,
fails closed on clock failure or nonpositive time, and enforces the fixed inclusive
300-second freshness tolerance. Use `req.uniqueHeader(...).or("")` for each webhook
field to reject duplicates. This verifies freshness and integrity; callers must
deduplicate verified IDs durably across shards and nodes before side effects.
`auth.standardWebhook(id, timestamp, signature, body, rawKey, consumerId, credentialId)`
returns a configured `Identity` after verification; empty key configuration or
empty identity metadata returns 503, while malformed input, an oversized key,
or invalid signatures return 401.
The [durable rotation example](../examples/webhook-durable-rotation-replay-auth.rut)
combines static current/previous keys with confirmed local AOF replay claims and
a stable signer namespace.

`auth.rotatingStandardWebhook(id, timestamp, signature, body, config)` with an
`auth.WebhookRotation` configuration checks both configured key
slots and reports the matching configured credential ID; current wins a tie.
Empty keys disable individual slots, and two disabled slots or empty identity
metadata return 503. Removing the previous key revokes that slot.
See [standard-webhook-auth.rut](../examples/standard-webhook-auth.rut). The builtin
uses dedicated HIR/MIR/RIR lowering and adds no keyword or dependency.

`Crypto.signedRequestValid(method, target, authorization, date, digest, body,
keyId, key)` and `auth.signedRequest(keyId, key, consumerId, credentialId)`
implement a fixed native APISIX-style HMAC-SHA256 signed-request subprofile.
The low-level `Crypto` call verifies only the values supplied to it; use the
request-bound `auth.signedRequest` policy or reject unsupported framing and
ensure the supplied body is complete yourself.
`auth.signedRequest` reads the implicit request's actual `req.method`, original `req.path` including
query, unique Authorization/Date/Digest fields, and complete `req.body`; it
rejects chunked HTTP/1 bodies and requires the compiler/runtime body completion
gate. Rut-exposed bodies are limited to 16 KiB; larger bodies fail closed. The
native API independently supports up to 1 MiB bodies. Unknown, duplicate, or
missing Authorization parameters, duplicate singleton headers, malformed
canonical Date/Digest/signature values, stale or future dates, and unsupported
methods fail with 401 and `WWW-Authenticate: Signature`. Empty trusted key or
identity metadata returns 503. Identity fields come only from configuration;
downstream authorization remains explicit and can return 403. Remove the
Authorization field before forwarding credentials to an upstream. Freshness
does not prevent replay. This is not full APISIX or Kong plugin compatibility
or full HTTP Message Signatures, and does not add remote key discovery or
replay storage. Host/authority and nonce are not signed; scope trusted keys to
an endpoint or route, and use durable deduplication for replay-sensitive side
effects. See
[signed-request-auth.rut](../examples/signed-request-auth.rut).

`auth.SignedRequestRotation` provides trusted `currentKeyId`, `currentKey`,
`previousKeyId`, `previousKey`, `consumerId`, `currentId`, and `previousId`
fields for `auth.rotatingSignedRequest(config)`. A key ID and its key must both
be empty to disable a slot, or both nonempty to enable it. At least one slot is
required, and enabled key IDs must differ. All identity metadata is required
even when its slot is disabled. Configuration errors return 503 before request
verification; invalid or revoked credentials return 401 with the Signature
challenge. Both enabled slots verify the same captured request fields, and the
matching credential ID is returned. Clearing the previous pair revokes it.
This policy has no remote key refresh or replay store. See
[`signed-request-rotation.rut`](../examples/signed-request-rotation.rut).

### Bounded multi-key signing registry (implemented)

`middleware/signing_keys.rut` extends the static current/previous window to an
eight-key registry grouped as four `SigningKeyPair` snapshots. Each enabled slot
contains a stable `keyId`, secret, `consumerId` and `credentialId`; a fully empty
slot is unused. `validSigningKeyPairs(first, second, third, fourth)` rejects
partially filled slots, empty identity metadata, duplicate key IDs, duplicate
secrets, no enabled key and bounds violations before request verification.

`signedRequestKeyRegistry(first, second, third, fourth)` selects the slot by the
signed Authorization `keyId` and verifies the original request fields;
`standardWebhookKeyRegistry(id, timestamp, signature, body, first, second,
third, fourth)` tries the enabled webhook keys in declaration order. Both return
the matched configured Identity. Configuration errors must be checked with
`validSigningKeyPairs` first (503); an empty returned `consumerId` is the
authentication-failure sentinel, after which the route returns 401. The
helpers also validate internally and fail closed with that sentinel, so a direct
caller cannot authenticate through an invalid snapshot. See
[signing-key-registry.rut](../examples/signing-key-registry.rut).

This is an immutable trusted snapshot adopted by loading a new program. It adds
no per-request key loading, network refresh, new keyword or external dependency;
online key refresh and dynamic collection syntax remain separate. The registry
does not change replay identity, so keep the replay namespace stable when keys
rotate.
The [durable rotation example](../examples/signed-request-durable-rotation-replay-auth.rut)
composes it with `redisReplayDurableClaim` and retains claims from the fixed-key
durable POST profile under the same namespace and Redis database.

`auth.hmac(message, signature, key, consumerId, credentialId)` publishes an
Identity only after verification. `auth.rotatingHmac(...)` evaluates current
and previous slots, prefers current on a tie, and supports revocation by
removing the previous key. Both disabled slots or empty identity metadata
return 503; verification failure returns 401.

`auth.githubWebhook(body, signature, key, consumerId, credentialId)` requires
the exact `sha256=` prefix before the digest. Supply raw `req.body` and
`req.uniqueHeader("X-Hub-Signature-256").or("")`; duplicate headers reject even
when identical. See [webhook-auth.rut](../examples/webhook-auth.rut). Verify
before parsing or transforming JSON; payload signatures do not prevent replay.
Durable delivery deduplication remains the receiving application's duty.

`auth.rotatingGithubWebhook(body, signature, currentKey, previousKey, consumerId,
currentId, previousId)` adds a static two-key window with that same strict wire
profile. Supply the same original raw body and singleton signature field to both
slots. Empty keys disable slots; both credential IDs must stay nonempty even for
a disabled slot. Current wins if both keys match. Two disabled keys or empty
identity metadata returns 503; all verification failures return 401. Removing
the previous key revokes it after configuration reload/restart. Successful
identity metadata comes from the matched configuration, with method `hmac`.
Neither slot accepts bare hex, SHA-1, uppercase hex, duplicate fields or changed
body bytes. No delivery-ID, timestamp or replay store is added. See
[github-webhook-rotation-auth.rut](../examples/github-webhook-rotation-auth.rut).
The example inherits the existing HTTP/1 buffered-body admission profile:
chunked requests receive 400 before the authentication handler runs.
The 1 MiB primitive bound does not extend the runtime's request-body limit.

Kong/APISIX canonical HTTP-signature protocols define additional signed header
lists, timestamp/nonce validation, encoding and replay state; those profiles
remain pending in [auth coverage](auth-coverage.md). Standard Webhooks freshness
does not enforce ID uniqueness, so durable replay storage remains the receiver's responsibility.

## Digest and HMAC builtins (implemented)

The six digest calls `md5(data)`, `sha1(data)`, `sha224(data)`, `sha256(data)`,
`sha384(data)` and `sha512(data)` each take one unwrapped `str`. Their HMAC
counterparts `hmacMd5`, `hmacSha1`, `hmacSha224`, `hmacSha256`, `hmacSha384`
and `hmacSha512` take **key first, data second**. Each returns `str?`, containing
lowercase hexadecimal on success. The algorithm is fixed by the function name;
there is no default algorithm or implicit protocol decoding.

```swift
route POST "/sha256" {
    guard let digest = sha256(req.body) else { return 503 }
    return response(200, body: digest)
}
route POST "/signed" {
    let key = env("HMAC_SECRET")
    guard key != "" else { return 503 }
    guard let expected = hmacSha256(key, req.body) else { return 503 }
    guard constantTimeEqual(expected, req.uniqueHeader("X-Signature").or("")) else { return 401 }
    return 204
}
```

This example's custom X-Signature field contains bare lowercase hex. Protocols
such as GitHub Webhooks need their own header parsing policy. Hash/HMAC calls
accept no HTTP headers, prefixes or algorithm parameter. Use constant-time
comparison, rather than ordinary equality, for authentication signatures.

Input strings are exact byte spans: embedded NUL, non-UTF-8 and empty data are
valid. HMAC also mathematically supports an empty key; authentication modules
must explicitly reject disabled/empty credentials as above. No Unicode
normalization, JSON reserialization, base64 conversion or truncation occurs.
Digest lengths are 32/40/56/64/96/128 hex characters respectively.

Runtime data is limited to 1 MiB per call and HMAC keys to 4096 bytes. Exceeding
limits, unavailable result storage or exhausting the shared 256 KiB request
arena budget yields nil. Each result owns separate arena storage until request
retirement; later calls cannot overwrite it. Scratch hashing is allocation-free
and secret context/intermediates are cleansed. Request-body ingress limits are
independent. No new dependency or language keyword is added.

Calls may appear in ordinary request helpers, nested expressions after optional
unwrapping, and route local bindings. User functions/bindings shadow builtin
names. Ordinary event waits and a terminal two-arm HTTP `wait any` preserve
precomputed digest and HMAC results across suspension. Hashing in `const`
and timer callbacks fails at compilation. SHA-3, SHA-512/224, SHA-512/256 and arbitrary digest
selection are not part of this implemented set. MD5/SHA-1 remain compatibility
algorithms; authentication modules select their permitted algorithms explicitly.
See [hashing.rut](../examples/hashing.rut).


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

`jwtIssueRs256(policy, subject, timeoutMs) -> str?` and
`jwtReissueRs256(policy, sourceToken, timeoutMs) -> str?` use a single
process-start RSA signer. `policy` is trusted compile-time JSON; input is an
unwrapped string and timeout is a literal 1–60000 milliseconds. Both are
resumable route calls, sharing the HTTP-call continuation limits; they cannot
be combined with an explicit `wait`. Failure, missing signer, exhausted capacity,
timeout or cancellation produces nil. Bind the result before unwrapping.

The trusted policy has exact `issuer`, `audience`, `kid`, `scope` and integer
`ttl` fields; `ttl` is 1–86400 seconds, and `scope` is a nonempty OAuth scope
list. Reissue additionally requires `source`, an existing RS256 verification
policy object with explicit `requiredType`. The process operator supplies
`--jwt-signing-key-file` and `--jwt-signing-key-id`; the ID must equal policy
`kid`. The private file is read once at startup and never embedded in the
compiled program. Rotation requires a process restart.

Direct issuance signs the supplied subject, so the caller must authenticate
and authorize it first. Reissue authenticates the source with the complete
configured verifier, rejects `cnf`, requires all target scopes on the source,
and projects only `sub`. It emits a fresh random `jti` and expires no later
than the verified source; it checks the deadline again before publishing.
See [RS256 issuance and reissue](jwt-rs256-issuance.md).

The native `jwt_hs256_issue` API and Rut/JIT `jwtIssueHs256` builtin emit a
compact HS256 token with only
`sub`, `iss`, `aud`, `iat` and `exp`, and a fixed `alg=HS256`, `typ=JWT`
header. It requires a 32–4096-byte key, nonempty valid UTF-8 claim strings,
positive Unix time, and a 1–86400-second TTL with checked expiry addition.
NUL and ASCII controls are rejected; quotes and backslashes are escaped.
Payload and output are bounded to 8192 and 11004 bytes respectively. The
builtin samples realtime once per request and stores successful output in the
request-owned JSON arena. The qualified `Crypto.issueJwtHs256` wrapper and
`auth.jwtForIdentityHs256` helper use the same five-claim profile. `Identity`
is constructible and carries no authentication provenance; call that helper
only after successful authentication.

The C++ API `jwt_hs256_issue_with_id` adds exactly one caller-provided `jti`
string under the same bounds and validation rules, using caller-owned output
and retaining no input or output views. Rut/JIT wrappers for this six-claim
profile are described below.

`jwt_hs256_issue_with_id` and the Rut/JIT
`jwtIssueHs256WithId(subject, issuer, audience, tokenId, key, ttl)` variant add
exactly one nonempty `jti` string claim. The ID follows the same UTF-8, control
character, escaping, payload-size and output-lifetime rules as other claim
strings. Issuance provides no ID uniqueness or replay protection.
`auth.jwtForIdentityHs256WithId` uses `identity.consumerId` as `sub` and the
provided token ID as `jti`; call it only after successful authentication,
because Identity has no authentication provenance.

`jwtIssueHs256WithIdAndScope` emits exactly `sub`, `iss`, `aud`, `jti`, `scope`,
`iat` and `exp`. Scope is a nonempty OAuth scope list, for example
`"orders:read orders:write"`, using the same list grammar as `jwtHasScope`:
ASCII tokens separated by exactly one ASCII space. Leading/trailing/repeated
spaces, tabs, controls, quotes, backslashes and non-ASCII bytes fail issuance,
including malformed suffixes after a valid token. Order and duplicate token
values are preserved exactly. Single-scope inputs retain their previous bytes
and signature; the combined escaped payload remains capped at 8192 bytes.
The list comes from trusted issuer configuration, not request input. The identity
helper `auth.jwtForIdentityHs256WithIdAndScope` uses `identity.consumerId` as
`sub` and should be called only after authentication. Validate signature,
issuer/audience/lifetime and configured jti revocation before scope policy.

Set `JWT_ISSUE_SCOPE="orders:read orders:write"` for the shipped
[jwt-issue-auth.rut](../examples/jwt-issue-auth.rut) issuer to grant both
permissions. Resource routes can require either exact token, or require both
with `jwtHasScope(claims, "orders:read") && jwtHasScope(claims, "orders:write")`.
This broadens the existing issuance argument, adding no keyword, builtin,
claim, algorithm, or OAuth endpoint. Missing or invalid authentication remains
401; authenticated callers lacking a permission receive 403. The password/JWT
example keeps its existing single read permission by default.

### Static HS JWT secret rotation

`auth.rotatingJwtDocumentHs256(authorization, currentSecret, previousSecret)`
and the corresponding `Hs384` / `Hs512` helpers accept either configured secret
while pinning exactly one algorithm. Pass `req.authorization.or("")` so duplicate
Authorization fields fail closed. Empty secrets disable slots; two disabled slots
return 503 before token verification. Removing the previous secret revokes that
slot after reloading/restarting the compiled configuration. Nonempty secrets
retain the verifier's minimum lengths (32/48/64 bytes); short or incorrect
keys cannot verify. Token `kid` and URL hints do not select or fetch keys.

Both verification calls run eagerly; the first successful optional Json is
selected. Each successful result has independent request-arena-owned claims
bytes, so a later failed verification cannot invalidate earlier claims. Equal
secrets are valid. Two successful decodes can retain two bounded claims copies;
an allocation failure cannot publish claims from that decode.
The result proves signature verification only: apply `jwtIdentity` for the trusted
issuer/audience/time/subject policy and `jwtHasScope` for authorization before
using or forwarding an identity. These helpers do not report which secret matched.

See [the rotation example](../examples/jwt-secret-rotation-auth.rut), which resolves
separate algorithm-specific secrets from compile-time environment values. Protect
the resulting artifacts, which contain those secrets. This is a static two-key
window, not remote JWKS refresh, live revocation or persistent key storage.

## Public HTTP response cache (implemented)

```rut
@cache(ttl: 30s)
route GET "/assets" {
    return forward(origin, load_balance: .roundRobin)
}
```

`@cache` accepts one `ttl:` argument: a whole-second duration from `1s` to
`24h` (`s`, `m`, `h`). It requires an explicit GET route without `wait`.
Handlers, guards and rate limits run before lookup. Only forwarded responses
are cached; local `return` responses are not cached.

## HTTP response compression (implemented)

```rut
@compress
route GET "/api/data" {
    return response(200, body: payload, headers: {.contentType: .json})
}

@compress(encodings: [.zstd, .br, .gzip], minSize: 512, level: 4)
route GET "/api/custom" {
    let resp = response(200)
    resp.set(.contentType, .json)
    resp.set(.cacheControl, "public, max-age=60")
    return resp
}
```

`@compress` is a built-in route decorator (no new keyword) enabling RFC 9110
`Accept-Encoding` negotiation (`zstd > br > gzip > deflate` tie-break) and
response compression on local HTTP/1.1 and HTTP/2 responses. Optional named
arguments: `minSize` (`0..16777216`, default `1024`), `level` (`1..9`), and
either `encodings: [...]` (non-empty, duplicate-free list of `.zstd`, `.br`,
`.gzip`, `.deflate`) or individual boolean flags `gzip` (default `true`),
`br` (default `true`), `zstd` (default `true`), `deflate` (default `false`).
At least one encoding must be enabled. Compressed responses automatically emit
`Content-Encoding`, add `Vary: Accept-Encoding` when absent, weaken strong
`ETag` values to `W/"..."`, and fall back to the uncompressed body if
compression is not smaller.

In `response(..., headers: { ... })` and `Response` mutations (`resp.set`,
`resp.add`, `resp.remove`), standard response header names and `Content-Type`
MIME types can be written as strongly-typed dot-enums alongside string literals
(for custom headers/media types):

- Header names: `.contentType`, `.cacheControl`, `.vary`, `.etag`,
  `.contentEncoding`, `.location`, `.server`, `.retryAfter`, `.setCookie`,
  `.contentDisposition`, `.xContentTypeOptions`, `.xFrameOptions`,
  `.strictTransportSecurity`.
- `Content-Type` values: `.json`, `.text`, `.html`, `.xml`, `.js`, `.css`,
  `.svg`, `.wasm`, `.grpc`, `.octetStream`.

This is a bounded, per-shard, in-memory cache for public anonymous content.
Requests with `Authorization`, `Proxy-Authorization`, `X-API-Key`, cookies,
bodies, range headers, unsupported conditional headers, or `no-cache`/`no-store` bypass it. Use it
only on public routes: custom credentials in query parameters or other header
names are not recognized automatically. A single quoted `If-None-Match` entity
tag of at most 1024 bytes after trimming whitespace, optionally prefixed by `W/`,
is compared weakly against a fresh cached
response's single valid `ETag`. A match returns a bodyless 304; a mismatch
returns the cached 200. Lists and `*` bypass the cache. A conditional miss,
expired entry or missing, invalid or duplicate stored `ETag` is forwarded
without a cache fill. `Vary: If-None-Match` responses are not stored.
Request `only-if-cached` returns 504 on a miss. Request `max-age` and `min-fresh` can tighten freshness.

Only complete 200 responses with `Content-Length`, a valid IMF-fixdate `Date`,
and a wire size at most 16 KiB minus 256 bytes are stored. `private`,
`no-cache`, `no-store`, `Set-Cookie`, `Vary: *`, chunked, incomplete and
unsupported responses are forwarded without storage. Origin `s-maxage`,
`max-age`, `Expires`, `Date` and `Age` affect freshness; `ttl` is the default
and upper bound. Hits include an updated `Age` header. HTTP/1 requests can use the cache with
committed Set/Remove mutations for `Access-Control-Allow-Origin`,
`Access-Control-Allow-Credentials`, `Access-Control-Allow-Methods`,
`Access-Control-Allow-Headers`, `Access-Control-Max-Age`, or
`Access-Control-Expose-Headers`, and Add of `Vary: Origin`. The raw
upstream response is stored and the current request's mutations are applied on
each hit. If the decorated hit exceeds the bounded send buffer, the connection
closes before sending its response. Other response mutations and HTTP/2 response
mutations bypass the cache. Conditional requests also bypass with response mutations.
For requests with these committed mutations, `only-if-cached` retains
the bypass behavior and can contact upstream.

Keys include configuration, route, upstream, peer address, transport, exact
path/query and end-to-end request headers, so header variants remain separate.
Each shard holds up to 64 entries; capacity pressure may evict entries before
TTL. Forwarded unsafe requests invalidate that shard's entries for the same host, both
at dispatch and on successful response headers. Other shards are independent;
this is not cross-shard write coherence. Configuration reloads start a new
cache namespace. HTTP/1.1 and HTTP/2 clients work with both I/O backends.

Origin revalidation and `If-Modified-Since`, stale serving, request coalescing,
private caches, persistence and distributed invalidation are not implemented.

### Unified CORS policy

Import `middleware/cors.rut` from the examples directory. Define the policy once,
then use the same function in both chain steps:

```swift
import "middleware/cors.rut"
func browserPolicy() -> cors.Policy {
    cors.Policy(origins: "https://app.example.com, https://admin.example.com",
                methods: "GET, POST", headers: "Authorization, Content-Type",
                exposeHeaders: "X-Request-ID", maxAge: "600", credentials: true)
}
chain browser {
    before requirePolicy(req, browserPolicy())
    after applyPolicy(req, resp, browserPolicy())
}
route OPTIONS "/api" use chain browser { return 204 }
route GET "/api" use chain browser { return 200 }
```

Declare OPTIONS explicitly; the shared chain supplies preflight validation and
headers. Every actual route that should participate must use the same chain.
The module's functions are ordinary imported helpers, not new keywords or
built-in decorators. See `examples/cors.rut` for a proxy example.

`origins` is a comma-separated exact allow-list, at most 4096 bytes/32 entries.
HTTP(S) DNS/IPv4-style and bracketed IPv6 origins with optional ports (0–65535)
are supported; origins are compared exactly without normalization. Use browser-
serialized values. Paths, userinfo, query, fragments and malformed entries reject.
An explicit `null` is supported but shared by unrelated opaque origins. Public
wildcard mode uses exactly `origins: "*", credentials: false`; wildcard plus
credentials, wildcard mixed with origins, or other invalid policy returns 503.

`methods`, `headers`, and `exposeHeaders` are explicit HTTP token lists, each
limited to 4096 bytes/64 tokens, with no wildcard semantics. Methods must be
nonempty and match case-sensitively. Header names match ASCII case-insensitively;
empty header/exposure lists are allowed. `maxAge` is a 1–5 digit decimal **seconds
string**, e.g. `"600"` or `"0"`, representing 0–99999 seconds. `credentials` is bool.

Malformed or duplicate preflight fields return 400; nonmatching origin/method/
headers return 403. Duplicate actual Origin returns 400. Preflights never reach
the upstream. Successful actual responses emit the approved Origin and configured
exposed headers; credentialed mode adds Allow-Credentials: true. Anonymous mode
removes upstream credential headers. Preflight-only fields are removed from
actual responses. Missing Origin removes upstream CORS fields. Existing Vary
values are preserved. `applyPolicy` independently validates the policy and unique
Origin, so it can decorate explicit local `return 401`, `return 403`,
`return 429`, or `return 503` routes even without a before step. Invalid policy,
missing/duplicate Origin, and unapproved Origin emit no CORS permission headers.
After-only OPTIONS decoration also requires a valid, permitted preflight method
and request-header list, with unique preflight fields. Explicit status returns
in guard failure bodies (including `respond` in before helpers) also commit
chain-after headers. The response helper still independently validates
Origin and policy on these paths. A policy-free upstream TCP connect failure
that synthesizes the legacy 502 also applies committed chain-after headers when
no upstream response bytes exist. Policy-free HTTP/1.1 and HTTP/2 ordinary
upstream timeouts that synthesize the legacy 504 also apply committed chain-after
headers before any upstream response bytes arrive. Custom failure/timeout
policies, cache-only 504s, and other runtime failures remain undecorated. Guard
forward/redirect terminators do not gain automatic CORS decoration. CORS does not
replace auth.

For chain-after helpers, `resp.set("Name", optionalString)` now replaces when
present and removes when nil. Present empty strings remain empty header values.
`add` still requires a non-optional string. In a guarded HTTP route, a local
Response builder can use dynamic header values after the final guard. The first
dynamic mutation starts a sequence of up to two runtime mutations immediately
before returning the builder. Only the builder's return executes this sequence.
Waits, loops, fallible bindings and chain-after effects are unsupported with
this guarded form.

The lower-level boolean helpers remain available:

```swift
httpOriginListAllows("https://a.example, https://b.example", "https://b.example", true)
httpOriginListAllows("*", "https://a.example", true)              // false
httpTokenListAllows("GET, POST", "POST", true)                    // true
httpTokenListAllows("GET, POST", "post", true)                    // false
httpTokenListAllows("Authorization, X-Trace", "x-trace", false)   // true
httpTokenListAllows("X-Trace", "X-Trace,", false)                 // false
```

Both builtins take two unwrapped `str` values and an unwrapped `bool`, returning
`bool`. The third origin-list argument controls credential mode; the third token-
list argument controls case sensitivity. An empty origin validates configuration
alone. Token-list empty inputs are valid, and `*` is an ordinary token. Both
validate complete lists, fail closed at their bounds and retain no views or
mutable state. `uniqueHeader(...).or("")` alone cannot distinguish absence from
duplicates when empty is allowed; the policy module checks uniqueness explicitly.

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
`requireAnyGroup` allows membership in either of its two required groups;
`requireAllGroups` requires both distinct groups in one record belonging to the
same Consumer; equal required names are invalid configuration (503), while
`requireAnyGroup` permits equal names. Groups from separate Consumers cannot be
combined. `requireGroup` checks one group. See `examples/consumer-group-auth.rut` and
`examples/consumer-group-all-auth.rut` (relative to the repository root).

`denyGroup(identity, denied, first, second)` rejects one exact group;
`denyAnyGroup(identity, firstDenied, secondDenied, first, second)` rejects either
of two exact groups. Both preserve the full verified identity on success. The
Consumer must exist in the same trusted two-Consumer snapshot: an unregistered
Consumer receives 403 even when neither denied group matches. A registered
Consumer with no memberships may pass a deny check. Empty denied names, empty
or duplicate Consumer IDs, and duplicate nonempty memberships within a record
are configuration errors (503); repeating a denied name is valid and idempotent.
Authenticate first, then chain deny checks before allow checks: a Consumer in
both an allowed and denied group still receives 403. Missing, malformed or
duplicate credentials remain 401, and an anonymous identity is not implicitly
registered. Membership names are case-sensitive exact bytes, not prefixes.
See [the deny-policy example](../examples/consumer-group-deny-auth.rut). These
ordinary functions require a verified identity; they do not establish its origin
or provide dynamic membership storage.

### Static Consumer-to-tenant binding

`middleware/rbac.rut` also exposes `TenantBinding(consumerId, tenant)` and
`requireTenant(identity, tenant, first, second, third, fourth)`. Call it after
authentication with trusted route tenant configuration. It validates the
requested tenant and all four binding slots before matching: a slot is either
fully empty or has a printable ASCII Consumer ID of 1–64 bytes and a tenant of
1–128 bytes. At least one slot is required, and Consumer IDs must be unique
across active slots. Invalid, partial, duplicate or all-empty configuration
returns 503; an unknown verified Consumer or a different tenant returns 403.
Success returns the same verified JSON identity. Client headers, groups and
claims do not create or override bindings. This is a static route-policy map,
not a tenant claim in the Consumer registry or a general storage-isolation
guarantee. It can be composed before the existing role/resource/action policy;
see `examples/consumer-tenant-rbac-auth.rut`.


### Additional checks on verified JWT claims

`middleware/jwt_assurance.rut` provides independent checks on verified JWT
claims. `requireAcr` and `requireSession` pin exact `acr` and `sid` strings.
`requireAmr` requires one exact method in a fully valid string array.
`requireVerifiedEmail` requires a case-sensitive `email` plus boolean true
`email_verified`. String selectors must contain 1–256 bytes.
`requireAuthenticationAge` requires positive integer `auth_time`, a signed
`iat` at or after it, and an age no greater than the positive configured
number of seconds at the gateway clock. These route policies return 403 when a
verified claim fails the check and 503 for invalid configured limits or
selectors. They consume the document from signature, issuer, audience and time
verification. The session pin concerns the signed claim. See
[jwt-assurance-auth.rut](../examples/jwt-assurance-auth.rut) and
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0-errata2.html).


### RS256 with a configured trust policy

`jwtVerifyRs256(token, policy) -> Json?` verifies RS256 and claims together.
Both arguments are unwrapped `str`; policy must be compile-time configuration,
including through inlined helpers. Use a literal, constant, or `env()` snapshot.
A request-derived policy is a compile error. The JSON policy requires these four fields, with optional revocation and
remote-JWKS controls described below:

```json
{"issuer":"https://issuer.example","audience":"orders","kids":["current","previous"],"jwks":{"keys":[]}}
```

Replace the empty example `keys` with public RSA JWKs whose `kid` matches every
approved ID. Empty/missing/duplicate kids, invalid selected keys, empty issuer or
audience, extra policy members and duplicate decoded JSON names are rejected
before serving. Policy text is at most 8192 bytes; at most 8 distinct policies
per configuration, 16 keys per JWKS, kid 1–128 decoded bytes, issuer/audience
1–1024 decoded bytes each. Approved keys require `kty=RSA`, `alg=RS256`, exponent
65537, 2048–4096 bit modulus, canonical base64urlUInt; private parameters are
rejected. Optional `use`/`key_ops` must be `sig`/`["verify"]`.

The protected JOSE header must contain exactly RS256 and an approved kid. URLs
and embedded keys never create trust. No algorithm, default-key or unknown-kid
fallback occurs. Compact tokens use canonical unpadded base64url, object header
≤1024 bytes, claims ≤8192 bytes, and total input ≤24 KiB; duplicate member names
and `crit`/`b64` extensions fail closed. Claims require nonempty string `sub`,
exact trusted `iss`, matching string or string-array `aud`, integer `exp` later
than the current Unix second, and optional integer `nbf`/`iat` no later than now.
Clock failure rejects. No skew is allowed. Any signature/claims failure returns
nil; no partially verified document is published. Success returns claims as Json
with the existing request-arena lifetime.

`auth.jwtDocumentRs256(authorization, policy)` challenges invalid Bearer input
with 401. Pass `req.authorization.or("")` to reject duplicate Authorization
fields. `auth.jwtIdentityRs256(authorization, policy, scope, credentialId)` also
requires an exact scope (403 plus Bearer insufficient_scope on rejection) before
returning Identity with verified subject, configured credentialId, and method
`jwtRS256`. Empty scope/credentialId configuration returns 503. See
[jwt-rs256-auth.rut](../examples/jwt-rs256-auth.rut).

Key parsing runs during configuration loading; each shard activates independent
verification scratch before serving, including reloads. Policy bytes and keys
are retained through in-flight requests, for both JIT and native programs.
Replace configuration to rotate/remove approved keys; old in-flight readers
finish against their original policy. The bounded remote-JWKS and revocation-snapshot extensions are described below.
OIDC, online revocation, replay prevention, other RSA/EC algorithms and broader
JWT signing policies remain separate work.


### RS256 policy revocation snapshots

Optional `revokedJtis` is a trusted array of at most 64 distinct, nonempty JWT
IDs, each at most 128 decoded UTF-8 bytes. Its presence, including `[]`, requires
every accepted token to carry a nonempty string `jti` within the same byte limit.
Matching uses exact decoded, case-sensitive bytes; duplicate decoded IDs in the
configuration are invalid. A matching token is rejected before claims/identity
publication. Omitting the field preserves the existing optional `jti` behavior.

Optional `issuedAfter` is a positive signed-64-bit integer Unix second. It
requires an integer `iat` strictly greater than that cutoff; equality, an older
issuance, or a missing `iat` rejects. The existing `iat <= now` rule still applies.
It works independently of `revokedJtis` and can invalidate older tokens without
removing their signing key. For example, add
`"revokedJtis":["compromised-token-id"],"issuedAfter":1700000000` to the policy.
Malformed controls reject the configuration, rather than disabling revocation.
These are application policy controls over the registered `jti`/`iat` claims in
[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html), not an OAuth revocation endpoint.

Revocation is an immutable configuration snapshot. Adopt a replacement configuration
to update it; in-flight requests retain their old policy under the existing RCU
rules. Every node must receive the new configuration before revocation is effective
there. Persist and distribute the source policy through the configuration system;
this API supplies no mutable denylist, background synchronization or replay store.
Omitting an ID in a later snapshot permits it again until expiry unless another
policy rejects it. Signature, issuer, audience, time and revocation checks must all
succeed before any claims are returned; revocation failure is the usual nil/401.


### Remote RS256 and ES256 JWKS refresh

The compile-time `Crypto.jwtRs256(token, policy)` and
`Crypto.jwtEs256(token, policy)` policies can include an optional `remoteJwks`
object with these eight required members plus the optional retry,
conditional and trusted DNS/discovery settings described below:

```json
{"address":"192.0.2.10","port":443,"serverName":"issuer.example",
 "ca":"/etc/rut/issuer-ca.pem","path":"/.well-known/jwks.json",
 "refreshSeconds":60,"maxAgeSeconds":300,"timeoutSeconds":10}
```

The enclosing policy still requires `issuer`, `audience`, `kids` and `jwks`.
With `admitNewKids` the `kids` array may be empty and `jwks` may contain no
bootstrap keys. The initial public JWKS validates the explicitly approved kid
inventory; remote
mode **rejects all tokens until its first successful authenticated fetch**. It
never serves those initial keys as an offline cache. Endpoint fields are trusted
configuration, never token/HTTP-request data. The address is a bare IPv4 or IPv6
literal. Optional `dnsAddress` and `allowedAddresses` enable bounded
UDP, TCP, DNS-over-TLS or DNS-over-HTTPS with CNAME chains. `dnsTransport`
accepts `"udp"` (default), `"tcp"`, `"tls"` or `"https"` with no transport
fallback. `dnsPort` applies to UDP and TCP. TLS and HTTPS require
`dnsTlsServerName`/`dnsTlsCa`. For `"tls"`,
`dnsTlsPort` defaults to 853. For `"https"`, configure `dnsHttpsPath` and
optionally `dnsHttpsPort` (default 443) for the bounded binary POST profile.
The default `dnsRecordType` is `"A"`. Choose `"AAAA"`
to use an IPv6 allowlist. Duplicate addresses, including equivalent IPv6 spellings, fail
configuration validation. Optional `requireNonEmptyKeys` rejects refreshes
with no approved keys and keeps the last snapshot only within its original maximum
age; its default is false. Optional `admitNewKids` lets the authenticated refresh
inventory admit new matching RS256/ES256 kids and permits an empty bootstrap
`kids` array; other algorithms are ignored, and every admitted key must still
satisfy the fixed public-key profile. Optional
`discoveryPath`/`discoveryIssuer` enable exact issuer and pre-authorized JWKS URI
validation. Optional `discoveryAddress`, `discoveryPort`, `discoveryServerName`
and `discoveryCa` move discovery to a separately trusted fixed TLS origin. The
address is a bare IP literal, the port defaults to 443, and
`discoveryAddress`/`discoveryServerName`/`discoveryCa` must appear together.
That origin does not use the JWKS DNS resolver or allowlist and never follows a
redirect; `jwks_uri` must still match the main configured endpoint. In DNS mode
`dnsCacheSeconds` (1–3600) enables per-shard reuse up
to the earlier of the configured cap and the shortest validated record TTL.
Neither profile accepts request-selected destinations. See
[JWKS DNS/discovery](jwks-discovery.md) for schema, ownership and failure limits.
The CA file and TLS server name are mandatory and certificate verification cannot
be disabled. Only HTTP/1.1 is offered over TLS; absent ALPN is allowed. HTTPS is
implicit and cleartext endpoints are unavailable.

`port` is 1–65535; `refreshSeconds` is 1–3600; `maxAgeSeconds` is 1–86400 and
strictly greater than the refresh interval; `timeoutSeconds` is 1–60.
Optional `dnsTimeoutSeconds` and `discoveryTimeoutSeconds` require their
respective stages and cap stage time at 1–`timeoutSeconds` seconds while
preserving the original total deadline. Optional
`retrySeconds` is an integer from 1–3600 and defaults to `refreshSeconds`.
Successful refreshes (including valid empty sets) wait `refreshSeconds` from
completion. Failures default to waiting `retrySeconds` from completion.
Optional `maxRetrySeconds` (at least `retrySeconds`, up to 3600) doubles the
local delay on consecutive failures until the cap. Success resets it.
Retry never extends maximum key age.
Optional `maxRetryAfterSeconds` (1–3600) allows one bounded decimal
`Retry-After` on authenticated key HTTP 429 and 503 responses. This can delay
the next maintenance attempt without renewing the cache.
Address, server name, CA path and request path are owned, bounded strings with no
embedded
NUL; paths start with `/` and cannot contain whitespace, controls, fragments or
backslashes. The entire enclosing policy retains its 8192-byte bound. CA files
are loaded at shard activation. Failure leaves that shard's policy row unavailable.

Each shard owns its own bounded fetch and verification workspace. Between handler
batches, a function-pointer state machine advances at most 16 nonblocking I/O
steps per maintenance call. It never waits for readiness or retains a kernel I/O
buffer. Progress follows gateway batch/timer wakeups, so a quiescent gateway can
advance at one-second intervals; configure a timeout that allows several such
steps. There is at most one outstanding request per policy per shard. Requests
and unknown kids cannot trigger extra refreshes. No network I/O or key import
occurs in the token verifier.

The response must be status 200 with one `application/json` or
`application/jwk-set+json` Content-Type. Headers are bounded to 8192 bytes, body
to 8192 bytes, and total decoded HTTP wire bytes to 16384. Content-Length,
chunked and authenticated TLS-close-delimited bodies are supported. Duplicate or
conflicting framing, truncated headers, redirects, compression, malformed
chunks and unclean EOF are rejected. By default 304 is also rejected. Optional
Boolean `conditionalRequests` enables strong quoted ASCII ETags bounded to 128
bytes and exact authenticated 304 revalidation. Validators commit only with a
successful 200 key activation. Missing ETag clears them. Duplicate/weak or
malformed ETag rejects the enabled-profile attempt. Conditional GETs require the
same initial IPv4 candidate and a still-fresh cache. Changed-IP/failover GETs are
unconditional. A 304 requires the exact sent tag and fresh cache at completion,
keeps the verifier bank/empty state, and renews age on success. Cold/expired caches
need full 200 responses. Discovery remains unconditional unless
`conditionalDiscovery` enables a separate, same-address strong ETag and hard
metadata age under `maxAgeSeconds`. Discovery revalidation still fetches keys
and never renews key age. Optional `discoveryCacheSeconds` (1–3600 and at
most `maxAgeSeconds`) skips only fresh same-initial-address discovery. Key GETs
continue and cache hits never extend metadata age. See
[the conditional contract](jwks-discovery.md#conditional-key-refresh).
Cache-Control-derived lifetimes, HTTP/2 origin fetches and compressed responses
remain outside this profile.

A fetched set contains at most 16 objects with distinct nonempty bounded kids.
By default only the intersection with the configured approved kids can become
trusted; unknown keys never expand trust. Opt-in `admitNewKids` instead trusts
every entry whose `kty`/`alg` matches this policy from the authenticated set,
permits an empty bootstrap `kids` array and ignores other algorithms. Selected
keys retain their algorithm-specific strict RS256 or ES256 public JWK profile.
Preapprove future kids through replacement configuration before rotating to them
when admission is off. An otherwise valid empty
intersection is authoritative removal and immediately denies all tokens, rather
than falling back to old keys.

A replacement verifier is completely prepared on the owning shard before its
cache is switched. Signature/claims/revocation checks remain unchanged. Fetch,
HTTP, JSON, key-import and activation failures retain the last successful cache
only until its configured maximum age. Successful validation of a fresh 200 or
an eligible opt-in 304 before hard expiry renews that age. At exact expiry, before first success, after clock
failure or after authoritative key removal, verification returns nil (the auth
wrapper challenges with 401). A failed refresh never extends a lease. Age uses
monotonic time; JWT claim dates still use realtime. There is no stale-forever or
static-key fallback.

Configuration adoption cancels the retired generation's fetch on its shard;
shutdown and destruction also release pending TLS/socket resources. Existing
claims documents own their payload bytes and do not borrow mutable key-cache
storage. Retired generation readers retain that generation's own policy/cache
and its expiration. Each shard refreshes independently; this API does not provide
cross-node synchronization, OIDC discovery, online Token revocation or signing.


### Configured ES256 resource-server verification

`jwtVerifyEs256(token, policy) -> Json?` and `Crypto.jwtEs256(token, policy)`
accept the same trusted compile-time four-field policy shape as RS256: `issuer`,
`audience`, approved `kids`, and a local public `jwks`. Optional `revokedJtis`
and `issuedAfter` have the same immutable snapshot semantics. Optional
`remoteJwks` uses the bounded authenticated HTTPS refresh contract above,
including its eight endpoint fields, approved-kid intersection (or opt-in
`admitNewKids` inventory), and maximum age.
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
`req.authorization.or("")`. See [jwt-es256-auth.rut](../examples/jwt-es256-auth.rut).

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



### RS256 protected token type policy

The `Crypto.jwtRs256(token, policy)` configuration accepts an explicit type:

Optional `requiredType` pins the signed protected-header `typ` to one trusted
nonempty string of at most 128 decoded visible ASCII bytes (0x21–0x7e). For
example, add `"requiredType":"at+jwt"` when that is the exact type your issuer
uses. Missing, wrong-type, empty or mismatching token `typ` rejects before claims
publication; duplicate decoded header names also reject. Escaped JSON names and
values compare after decoding. A payload `typ`, `cty` or HTTP header cannot
satisfy this policy. Signature, approved kid, issuer/audience/time, revocation
and scope checks still apply.

Matching is exact and case-sensitive: `JWT`, `AT+JWT` and `application/at+jwt`
are distinct from `at+jwt`. This deliberately narrow allowlist performs no media
type normalization or alias expansion. Pin the precise wire value agreed with
the issuer. Invalid configuration (empty, non-string, whitespace/control/non-ASCII,
oversize or duplicate names) rejects loading; omission preserves existing header
handling. Configuration owns the type bytes under the same RCU lifecycle as its
keys. This implements explicit application type binding following
[RFC 8725 section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11),
not the complete OAuth JWT access-token profile or nested JWT handling.

### Bounded RS256/ES256 access-token resource helper

`middleware/jwt_access.rut` provides `requireRs256` and `requireEs256` with
`(authorization, policy, maxAge, maxLifetime) -> Json`, plus
`requireClient(document, clientId) -> Json` and `requireScope(document, scope) -> Json`.
Each invokes its algorithm-specific verifier directly so invalid credentials
receive Bearer `invalid_token`. The trusted policy must set `requiredType` to
exactly `at+jwt` or `application/at+jwt`; there is no normalization or aliasing.
The helpers require bounded nonempty `client_id`
(≤1024 decoded bytes), `jti` (≤128 bytes), and the existing positive-`iat`
claims-lifetime policy. Invalid profile limits and an otherwise usable policy with
missing/unsupported `requiredType` return 503; structurally invalid algorithm policy
may fail compilation/loading. Invalid tokens return 401; wrong client or scope
returns 403. `requireScope` accepts one RFC
6749 scope token; malformed trusted scope configuration returns 503. This is
an RFC 9068-inspired resource profile, not full OAuth/OIDC conformance. See
[the access-token contract](jwt-access-profile.md).
The underlying verifier may use static keys or the trusted bounded remote JWKS
extension, including optional bounded A/AAAA DNS with CNAME support and exact
issuer/JWKS-URI discovery.
Remote mode still requires a successful authenticated fetch before accepting
tokens; destination fields are never taken from a request. See
[remote JWKS discovery](jwks-discovery.md) and the runnable [RS256](../examples/jwt-access-remote-rs256-auth.rut)/[ES256](../examples/jwt-access-remote-es256-auth.rut)
resource examples.

### ES256 protected token type policy

`Crypto.jwtEs256(token, policy)` optionally accepts `"requiredType":"at+jwt"`
in its trusted configuration. This requires the signed protected header `typ`
to match that exact decoded string. Types are 1–128 decoded visible ASCII bytes
(0x21–0x7e). Invalid configuration, including empty/non-string values, whitespace,
controls, non-ASCII, excessive length or duplicate decoded field names, fails
compilation/loading. The policy owns the bytes until its configuration generation
retires; native handlers reconstruct the policy from the serialized snapshot.

Enabled policies reject missing, non-string or mismatching `typ` before claims
publication. Escaped JSON names and values compare after decoding; duplicate
header names reject. Payload `typ`, HTTP headers and JOSE `cty` cannot satisfy the
policy. Matching is case-sensitive and performs no media-type normalization or
alias expansion: `JWT`, `AT+JWT` and `application/at+jwt` do not match `at+jwt`.
Configure the precise type your issuer emits. Omitting the field preserves
existing ES256 behavior. Signature, approved kid, issuer/audience/time, revocation
and scope/group authorization remain required at their existing layers.

The type policy applies to static keys and refreshed remote JWKS on each shard,
without request-time key parsing, allocation or I/O. This is explicit application
type binding as described in [RFC 8725 section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11),
not full OAuth access-token profile conformance, nested JWT support or replay
protection. See [the example](../examples/jwt-es256-auth.rut).

### Client-bound JWT identity

`auth.jwtClientIdentity(verifiedClaims, issuer, audience, allowedClientId,
credentialId) -> auth.Identity` is ordinary imported Rut policy. Verify the
signature first with a pinned `Crypto.jwtHs*`, `Crypto.jwtRs256` or
`Crypto.jwtEs256` policy (or the corresponding auth document wrapper). The
helper validates the existing issuer/audience/subject/expiry profile and requires
a nonempty string `client_id` in the signed payload. It compares exact decoded,
case-sensitive bytes against the trusted configured `allowedClientId`.

Success returns consumerId from verified `sub`, configured credentialId and
method `jwt`. `client_id` never replaces the user identity, and neither subject,
`azp`, a protected-header `client_id`, nor HTTP fields substitute for it. Escaped
names/values compare after JSON decoding; duplicate decoded names reject under
the shared strict JSON parser. Empty configuration returns 503 when the helper
runs; invalid claims and missing/empty/non-string client IDs return 401 with
Bearer `invalid_token`. A valid token naming a different client returns 403.
Apply scope/group authorization separately; the example challenges insufficient
scope with 403. Existing lifetime/revocation policies may also be applied before
publishing identity.

```rut
let document = auth.jwtDocumentHs256(req.authorization.or(""), env("JWT_SECRET"))
let identity = auth.jwtClientIdentity(document, "https://issuer.example", "orders",
                                      "orders-web", "issuer-key")
```

The signed client identifier follows the `client_id` claim in
[RFC 9068 section 2.2](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.2).
This is a fixed resource authorization policy, not an OAuth/OIDC login flow,
full access-token profile validator, `azp` inference, or sender proof of possession.
A bearer token remains replayable by anyone holding it until other policy rejects
it. `Json` has no compiler-enforced verification provenance: never pass arbitrary
parsed request JSON. All policy arguments must come from trusted configuration,
not request fields. See [the runnable example](../examples/jwt-client-auth.rut).

## Forward-auth prefix

`forwardAuthHeader(header, policy, timeoutMs) -> i32` consumes an external HTTPS
response before continuing a direct route. Like `passwordVerifyHeader`, it must
initialize the first direct route `let`, with compile-time arguments and no
explicit `wait`, helper wrapping or pipeline. User functions may shadow it.
No keyword or dependency is added. JIT and exported native handlers use the same
verified, constant-only replay prefix and asynchronous authentication service.

```rut
route GET "/private" {
    let decision = forwardAuthHeader("Authorization", env("RUT_FORWARD_AUTH_POLICY"), 1000)
    guard decision != -2 else { return 504 }
    guard decision != -1 else { return 503 }
    guard decision != -3 else { return 403 }
    guard decision == 1 else { return 401 }
    return forward(backend, load_balance: .roundRobin)
}
```

`policy` is a strict JSON object, resolved at load/compile time:

```json
{"address":"127.0.0.1","port":9443,"serverName":"auth.example.com","caFile":"/etc/rut/auth-ca.pem","path":"/authorize","identityHeader":"X-Consumer-ID"}
```

All fields except `port` (default 443) are required. Unknown/duplicate fields,
invalid fixed IPv4/HTTPS endpoint, unsafe header names, identical credential and
identity fields, and timeouts outside 1–60000 ms are rejected. `identityHeader`
is exactly one allowlisted `X-*` response/request field, excluding transport and
original-context fields. There is no DNS, discovery, redirect, HTTP fallback,
client-supplied URL or fail-open mode.

The service receives `GET` at the fixed path, exactly one selected credential
field (maximum 2048 bytes), and gateway-produced `X-Original-Method` and
`X-Original-URI` (including query, maximum 2048 bytes). Client-supplied original
context and identity fields are never copied to this request. Other headers,
cookies, body and forwarding IP/host claims are not sent. Protect the configured
service and avoid putting secrets in query strings. Missing, empty, oversized or
duplicate credentials return `0` without a callout.

Result `1` requires a completely framed HTTP 200 response with exactly one
nonempty, valid allowlisted identity field (maximum 1024 bytes). The field name
and value are copied into request-owned storage, replacing every client field
of that name; the selected credential field is removed before upstream
forwarding. Other response headers, cookies and response body are not propagated.
Reads such as `req.header` still observe the original client request; do not use
them as authenticated identity. Applications must trust only the configured
identity field downstream and strip any other identity conventions themselves.
Always gate forwarding on the actual result being `1`; ordinary integers carry
no authentication provenance.

A complete 401 returns `0`, 403 returns `-3`, timeout returns `-2`; TLS failure,
capacity exhaustion, invalid/missing identity, other status codes or malformed
responses return `-1`. No external response body is exposed. Framing remains
bounded to 8 KiB headers/body and 16 KiB wire, with ambiguous lengths,
compression and hop-by-hop identity nomination rejected. Close-delimited bodies
require authenticated TLS close_notify. The JWKS JSON-only profile is unchanged.

Each requiring shard's existing asynchronous authentication service owns eight
callout slots and a background worker. TLS allocation, CA loading and nonblocking
network progression occur off-shard. The shard copies bounded inputs and polls
via existing timer yields (at most 10 ms); one original monotonic deadline covers
queueing, connect, TLS and response. Exact expiry rejects even completed allows.
Request generations and HTTP/2 stream IDs fence abandoned results; close/reset
cancels work, worker shutdown joins before storage is released, and configuration
views are never retained by the worker. HTTP/2 keeps its existing single
suspended-stream restriction. This profile does not implement OAuth introspection,
OPA JSON envelopes, multiple identity fields, response challenges or auth caching.
See [the example](../examples/forward-auth.rut).

## JWT group union and intersection policies

Import `middleware/jwt_groups.rut` alongside the existing auth library.
`jwt_groups.requireAny(document, first, second)` permits either exact signed
`groups` membership; `jwt_groups.requireAll` requires both in the same document.
Both return that document unchanged. A repeated name requires that group once.
They authorize only: first verify the signature and issuer/audience/subject/time
claims, for example with `auth.jwtDocumentHs256` followed by `auth.jwtIdentity`.
Use the same verified JSON for the group check, and publish identity only after
it succeeds. RS256/ES256 verified documents can use the same helpers.

Missing, empty, non-array or malformed `groups` and insufficient memberships
return 403 with `Bearer error="insufficient_scope"`. An invalid array element
rejects the entire membership check even after a match. Empty configured group
names return 503. Matching is case-sensitive; neither a `scope` claim nor client
identity/group headers supply membership. Authentication remains separate: the
example rejects invalid signatures/claims and duplicate Authorization with 401
before evaluating group authorization. These helpers do not prove JSON origin.

See [jwt-group-policies.rut](../examples/jwt-group-policies.rut). The focused
`test_jwt_group_policies` matrix exercises JIT and relocated native artifacts,
including deletion of the importing source and helper modules before execution.
The policy is configuration-owned; no dynamic group registry, OIDC session or
persistent membership lifecycle is added.

## Composable HTTPS calls

`httpCall(policy, request, timeoutMs)` returns optional `Json`. It is an ordinary
function call, with no new keyword or `await`. Bind its result with `let` before
an optional guard. It can occur after earlier guards, inside ordinary helpers,
and in selected helper branches. Later calls can consume earlier results. A
suspended call resumes at its own continuation: completed calls, random values,
request mutations and other earlier computations are not replayed.

```rut
func authorize(_ request: Json) -> Json {
    httpCall(env("AUTH_ENDPOINT"), request, 1000)
}
route POST "/check" {
    guard let request = json.parse(req.body) else { return 400 }
    let result = authorize(request)
    guard let reply = result else { return 503 }
    guard let encoded = json(reply) else { return 503 }
    return response(200, body: encoded)
}
```

`policy` must resolve at compilation/load time to a JSON string:

```json
{"address":"127.0.0.1","port":9443,"serverName":"auth.example.com","caFile":"/certs/ca.pem","path":"/authorize"}
```

The path, address and TLS trust/identity are fixed; `port` defaults to 443.
Unknown/duplicate fields, invalid IPv4 addresses, unsafe paths, missing CA or
identity, and literal timeouts outside 1–60000 ms are rejected. Requests cannot
choose a URL, Host, CA, SNI, redirect destination or framing. This profile has no
DNS/discovery, redirects, HTTP fallback, client certificates or connection pool.

The request is an unwrapped `Json` object:

```json
{"method":"POST","headers":{"Authorization":"Bearer explicitly-selected-token","Content-Type":"application/json"},"body":"{\"resource\":\"orders\"}"}
```

`method` is required: GET, POST, PUT, PATCH, DELETE or OPTIONS. `headers` and
`body` are optional (empty by default). Header values and body are strings.
At most 16 fields, 128 bytes per name, 2048 bytes per value, 4096 body bytes and
6144 complete wire bytes are accepted. Header names must be unique ignoring
case. Transport/framing fields are forbidden; the worker produces Host,
Content-Length, Accept-Encoding: identity and Connection: close. No client
credentials, cookies, identity fields or request body are forwarded implicitly.

A fully framed HTTP response, including 3xx/4xx/5xx, produces:

```json
{"ok":true,"status":403,"headers":{"x-role":["reader","writer"]},"body":"denied"}
```

Names are lowercase, values are arrays preserving duplicates and their order;
applications decide which duplicate/empty fields to accept. `ok` means the HTTP
exchange completed, not that authorization succeeded. Response headers/body are
never automatically applied to the downstream response or forwarded request.
Use existing `json.get`, `json.string`, `json.parse`/`json.decode` and request
mutation APIs to map multiple fields or interpret a JSON response body. The
[composition example](../examples/http-call.rut) feeds two selected identity
fields into a second call. Existing request-mutation placement rules still apply.

Failures return `{"ok":false,"status":0,"error":"..."}` with `timeout`,
`capacity`, `invalidRequest` or `transport`. `nil` means result storage
could not be published. A timeout does not prove that a remote POST had no
side effects; there is no automatic retry. One monotonic deadline per call covers
queueing, connect, verified TLS, send and complete response, and cannot be
extended by progress. HTTP headers/body are bounded to 8192 bytes each, wire to
16384 and the complete UTF-8 JSON envelope to 8192. Invalid/ambiguous framing,
compression, informational responses, invalid UTF-8 or excessive envelope size
fail with `transport`; close-delimited bodies require authenticated close_notify.

HTTP/1 and HTTP/2 downstreams use the same eight-slot per-shard service. Network,
TLS allocation and CA loading run on a bounded worker; the shard uses existing
Timer yields (up to 10 ms) without blocking. Close/reset cancels the matching
request generation/stream, and shutdown joins the worker before reclaiming its
storage. Immutable request bytes and live values belong to a bounded request
arena, including across HTTP/2 synthesis and sequential calls. The original
request snapshot and generated value frame are each limited to 8192 bytes,
within the shared 256 KiB request budget; frame exhaustion returns 503 before a
call. HTTP/2 retains its single suspended-stream restriction.

This slice supports sequential calls, bounded runtime range loops, bounded
multi-handle parallel fanout (`submit httpCall(...)` + `wait(h1, ...)` for
1–4 handles), and a terminal two-arm `wait any` race combining either two
`httpCall(...)` arms or one `httpCall(...)` arm with one `timer(ms)` arm (in
either source order):

```rut
route POST "/fanout" {
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("PRIMARY"), request, 500)
    let h1 = submit httpCall(env("SECONDARY"), request, 500)
    let (r0, r1) = wait(h0, h1)
    guard let doc0 = r0 else { return 502 }
    guard let doc1 = r1 else { return 502 }
    return 200
}
```

```rut
route POST "/race" {
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        reply = httpCall(env("PRIMARY"), request, 500) => {
            guard let doc = reply else { return 502 }
            guard let value = json.get(doc, "/status") else { return 502 }
            if json.int(value).or(0) == 200 { return 204 } else { return 502 }
        }
        timer(250) => { return 504 }
    }
}
```

- **Values across suspension.** A direct top-level `let pending = uuid()`
  before the race runs once. Both arms can use the same unwrapped ID and any
  precomputed digest or HMAC. This includes a winning `timer(ms)` arm.
  [http-race-id.rut](../examples/http-race-id.rut) sends an ID and its SHA-256
  digest to two HTTPS echo endpoints and checks the first reply.
- **Shared per-request HTTP budget (16 max):** every request permits at most 16
  semantic dynamic HTTP invocations, including immediate `invalidRequest`,
  `capacity` and `transport` outcomes. Sequential calls and HTTP/`timer` races
  consume 1 invocation; two-HTTP `wait any` races consume 2; `wait(h1, ..., hN)`
  fanouts check and consume `N` (`2..4`) before worker submission. Pending
  repolls consume 0; exceeding the remaining budget returns `capacity` without
  starting any worker call.
- **Parallel fanout (`submit` + `wait`):** `let h = submit httpCall(policy,
  request, timeoutMs)` binds a linear route-local handle (contextual `submit`,
  no new lexer keyword) that must be awaited exactly once by `let r = wait(h)`
  or `let (r1, ..., rN) = wait(h1, ..., hN)` (`2 <= N <= 4`, matching arity, no
  duplicates). All `N` arms reserve worker slots atomically and execute in
  parallel with independent per-arm timeouts and error envelopes; client
  disconnect or HTTP/2 `RST_STREAM` cancels all pending arms. Fanout routes
  compose with sequential `httpCall`, `Cache`, `uuid()`, `sha256()`/`hash`, and
  `chain after` response-header effects.
- **Race admission limits:** `wait any` with `httpCall` requires exactly 2 arms,
  no `where` arm guards, literal `httpCall` timeouts and `timer(ms)` literals in
  `1..60000` ms (no timer binding), optional `name = httpCall(...)` binding
  (optional `Json`), and one race at route tail with no preceding/nested
  sequential calls, loops, other waits, cache writes in arms or specialized
  password/forward-auth prefix, outside helpers and timer/WebSocket
  callbacks. Each arm body admits bounded `let`, `guard`, `if`, `if let`, and
  nested `match` (decision depth <= 4, <= 16 leaf arms per subtree, <= 8 route
  decisions) ending in terminal `return`, `forward`, or `redirect`. Dynamic
  response bodies require a direct route terminator and cannot be returned
  from a race arm.
- **Source-order selection & loser cancellation:** polls check arms in source
  order, so arm 0 wins same-poll ties. Two-HTTP races reserve 2 of the 8
  per-shard slots atomically and validate both requests before publishing either
  (insufficient free slots returns `capacity` and validation errors return
  `invalidRequest` on arm 0 without starting either call). Once a winner is
  selected (or on downstream close/`RST_STREAM`), the losing HTTP slot is
  cancelled immediately and any late loser reply is discarded.
- **Timeouts & error handling:** completed 2xx–5xx exchanges and `transport`
  failures complete their HTTP arm as eligible to win. In a two-HTTP race, per-arm
  `timeoutMs` expiry cancels both arms and runs the timed-out arm (arm 0 on a
  tie) with `{"ok":false,"status":0,"error":"timeout"}`. In an HTTP/`timer`
  race, `timer` expiration cancels the HTTP arm and enters the timer arm
  (when `timer` is arm 0 and already expired on poll entry, it wins before HTTP),
  while an HTTP arm completing or hitting `timeoutMs` first enters that HTTP arm
  with its normal optional `Json` envelope.

Loop payloads are evaluated from the current iteration and completed responses
may feed the next iteration. Explicit `wait(...)` mixed with sequential
calls, streaming callout bodies, helper `wait any`, timer or WebSocket callbacks,
and the specialized password/forward-auth prefix in the same handler remain
outside this profile. Direct `guard let x = httpCall(...)` and equivalent unbound
calls in conditions are rejected: use `let result = ...` then `guard let x = result`.

## JWT group exclusion policy

`jwt_groups.requireExcept(document, required, excluded)` requires a nonempty
valid signed `groups` array containing `required` and not containing `excluded`.
Both configured names must be nonempty (503 otherwise). Exact case-sensitive
exclusion wins on overlap or identical names; malformed or absent groups fail
closed with 403 and the Bearer insufficient-scope challenge. It returns the same
JSON document; authenticate signature and claims first, and publish identity
after success. This ordinary library helper adds no language syntax or runtime
ABI. See [auth coverage](auth-coverage.md#jwt-required-group-with-exclusion) and
[jwt-group-policies.rut](../examples/jwt-group-policies.rut).

### OPA authorization composition

Import `middleware/opa.rut`. `opa.request(input)` constructs an optional OPA Data
API POST request with a serialized `input` envelope; send it with `httpCall` to
a trusted fixed HTTPS policy. Pass the unwrapped callout result to
`opa.requireAllow` for a Boolean `result`, or `opa.requireDecision` for an object
`result` with Boolean `allow`. Explicit false or an undefined result responds
403; malformed/type-mismatched replies, non-200 status and transport failures
respond 503. Success returns the parsed document or authorized decision object,
respectively. Additional fields require explicit validation and mapping. These
are ordinary library functions, not new syntax or implicit authentication. See
[the contract and example](opa-authorization.md). MIR has 32 bounded blocks to
accommodate the existing eight route guards plus continuations and match arms.


### OAuth components and OIDC code flow

`oauthPkceS256(verifier: str) -> str?` accepts 43–128 unreserved ASCII
characters (letters, digits, `-`, `.`, `_`, `~`). It returns the 43-character
unpadded Base64URL encoding of the binary SHA-256 digest.
`oauthFormComponent(value: str) -> str?` percent-encodes 1–512 bytes,
leaving only unreserved bytes literal and using uppercase hex and `%20`.
Both require an unwrapped string, return nil on invalid input or allocation
failure, and can be shadowed by ordinary declarations. Each result uses
request-owned storage.

The [fixed-provider login](oidc-login.md) combines these functions with
verified HTTPS discovery, a signed callback cookie, a single-use Redis
claim and RS256 ID-token verification. Its enrollment ticket feeds the
[local session routes](browser-session-login.md).

### OAuth2 introspection composition

Import `middleware/introspection.rut` and follow
[the executable profile](oauth-introspection.md). `introspection.request` constructs
a bounded RFC 7662 form POST with separate configured service authorization.
Bind its `httpCall` result before unwrapping; `introspection.requireActive` checks
a completed HTTP 200 and exact active/expiry/audience policy, then returns metadata.
`introspection.requireScope` applies existing exact OAuth scope membership.
Missing/invalid client credentials and inactive/invalid metadata produce 401;
missing permission produces 403; service/transport or request-storage errors
produce 503. There is no local allow cache.

The native operations `oauthIntrospectionRequest(token, serviceAuthorization)`
return optional Json; `oauthIntrospectionValid(document, audience)` returns Bool
and uses the current Unix clock. Both retain the existing lexical function-call
syntax and Json carrier. The validator requires `exp`/audience as a local resource
policy, while `iss`, `sub` and `iat` need not be present. Callers must trust the
response source before validating or projecting its identity. No OAuth grants,
OIDC session, automatic identity propagation or new language keyword is added.

### Introspection scope combinations

After `introspection.requireActive`, `requireEitherScope(document, first, second)`
requires at least one configured permission; `requireBothScopes(document, first,
second)` requires both. Success preserves the metadata Json. Both configuration
values must be single valid OAuth scope tokens; invalid configuration or bounded
policy construction failure returns 503 before membership evaluation. Missing
permissions return challenged 403. Case/prefix matching and request-header scope
selection are unavailable; malformed AS metadata still fails the active policy.
These are ordinary library helpers with no new syntax or ABI. See
[the two-permission contract](oauth-introspection.md#composable-two-permission-authorization).

### Introspection issuer/client binding

`introspection.requireBinding(document, issuer, clientId)` is an ordinary library
helper applied after `requireActive`. Both trusted expected strings must be
nonempty (503 otherwise). Exact decoded top-level `iss` and `client_id` string
matches return the same Json; absent, malformed or mismatching fields return
challenged 401. Case, URI spelling and prefixes are not normalized. This does not
change which metadata the base validator requires, authenticate arbitrary Json,
or replace audience/scope checks. See
[the binding example and contract](oauth-introspection.md#optional-issuer-and-oauth-client-binding).

### Upstream OAuth client credentials

Import `middleware/oauth_client.rut`.
`oauthClientBasicAuthorization(clientId: str, clientSecret: str) -> str?` accepts
trusted raw configured ASCII credentials. Each is 1–256 bytes from space through
`~`. It form encodes each component independently with spaces as `+` and literal
alphanumeric/`* - . _`, joins them with one colon and uses standard padded Base64
with a `Basic ` prefix. Combined encoded userinfo is limited to 1530 bytes and the
header to 2046 bytes. Invalid input or capacity returns nil. The source wrapper
`oauth_client.basicAuthorization` responds 503 on failure before AS contact.
Results are request-owned through later builtin calls and network yields, and
sensitive intermediates are cleared. See [raw client credentials](upstream-oauth.md#raw-configured-client-credentials)
and the [runnable example](../examples/upstream-oauth-client-basic.rut).

`oauth_client.clientCredentials(auth)`
constructs a `grant_type=client_credentials` form POST using trusted configured
Basic service authorization and the AS's default scope. Bind and unwrap its
`httpCall` result, then `oauth_client.authorization(reply, requiredScope)` returns
an upstream Bearer header only after strict status/JSON/token/type/expiry/scope
checks. Service token failures return 503; downstream authentication is explicit.
`req.set` replaces Authorization only in the selected authorized forwarding arm.
`oauth_client.clientCredentialsForScope(auth, scopes)` adds an explicit trusted
scope list using `oauthClientCredentialsRequest(scopes: str, serviceAuthorization: str) -> Json?`.
The builtin accepts at most 1024 scope bytes with strict single-space ASCII scope
grammar and at most 2048 visible ASCII bytes of Basic service authorization;
invalid input returns nil and the source helper responds 503. Reserved form bytes
are percent-encoded, preserving order, duplicates and case. The required response
scope check remains mandatory. No keyword, dependency, token cache or refresh flow
is added. See [the contract](upstream-oauth.md), [default example](../examples/upstream-oauth.rut)
and [scoped example](../examples/upstream-oauth-scoped.rut).

`oauth_client.clientCredentialsForResource(auth, scopes, resource)` uses the
three-string overload `oauthClientCredentialsRequest(scopes, auth, resource) -> Json?`.
It adds exactly one independently encoded `resource` form field. The resource is a
trusted HTTPS identifier, not a fetch destination: at most 1024 ASCII bytes, DNS
labels or bracketed IPv6, optional port 1–65535, no userinfo or fragment, and valid
path/query bytes and percent escapes. Combined encoded body is bounded to 4096 bytes.
Malformed inputs return nil; the source helper responds 503 before a call. The AS
and upstream own token audience enforcement; sending the parameter is not proof
of a valid audience. Other schemes and multiple resource parameters are unsupported.
See [the resource contract](upstream-oauth.md#configured-target-resource) and
[example](../examples/upstream-oauth-resource.rut).

### Upstream OAuth access-token exchange

`oauthTokenExchangeRequest(subjectToken: str, serviceAuthorization: str, policy: Json) -> Json?`
constructs a fixed RFC 8693 access-token request. `policy` is exactly
`{scope: str, resource: str}` using trusted configuration; unwrap fallible JSON
construction before calling. Subject, scope and HTTPS resource are bounded to
1024 bytes each, Basic service auth to 2048 bytes, and encoded body to 4096 bytes.
Unknown/duplicate policy fields or invalid input return nil.

`oauth_client.tokenExchange(authorization, serviceAuth, policy)` extracts a singleton
Bearer subject (401 on syntax failure) and responds 503 on construction failure.
Send the result to a fixed verified HTTPS AS using `httpCall`, then call
`oauth_client.exchangeAuthorization(reply, requiredScope)`. It accepts only exact
access-token `issued_token_type`, followed by the shared strict Bearer/expiry/scope
response policy. AS/response failures return 503 without forwarding. The AS owns
subject validation and exchange authorization; the upstream owns audience checks.
No actor token, cache, refresh, new keyword or dependency is added. See
[the contract](oauth-token-exchange.md) and [example](../examples/upstream-oauth-exchange.rut).

### Binding an OPA decision to its context

`middleware/opa.rut` can check an accepted structured allow result for its
revision, authenticated subject, resource/action, delegated scope list and
expiration. Callers use the returned status before forwarding. See
[structured decision bindings](opa-authorization.md#optional-structured-decision-bindings).

### OAuth authorization-server revocation client

`oauth_revocation.revokeRequest(authorization, serviceAuthorization)` builds the
bounded percent-encoded token/access-token-hint form using trusted Basic service
credentials. Send it with `httpCall` to a fixed verified HTTPS revocation policy.
`oauth_revocation.requireSuccess(reply)` accepts completed status 200, regardless
of admitted body contents, and otherwise responds 503. The example returns the
same empty 204/no-store response for revoked and unknown tokens. Invalid client
Bearer syntax returns 401 before a call with valid service configuration.
There is no automatic retry, local blacklist or rollback on timeout/disconnect.
See [the contract](oauth-revocation.md) and
[example](../examples/oauth-revocation.rut). No syntax, builtin or ABI is added.

## mTLS-bound JWT policy

`jwtCertificateBound(document: Json, fingerprint: str) -> bool` compares the
strict `cnf.x5t#S256` claim with a canonical lowercase SHA-256 certificate
fingerprint. Both inputs must be unwrapped; malformed input returns false.
This is metadata validation, not signature or TLS verification.

Import `middleware/jwt_binding.rut` and call `jwt_binding.requireMtls(document)`
after signature verification. It uses only `req.tlsClientCertSha256` from the
verified TLS connection and returns the same Json on success; missing/mismatched
binding returns challenged 401. Apply issuer/audience/time/subject and scope
policies separately. Cleartext and ordinary TLS cannot supply identity through
headers. This adds an ordinary builtin using the existing Json carrier, with no
keyword or dependency. See [the contract](mtls-bound-jwt.md) and
[example](../examples/mtls-bound-jwt.rut).

The bounded RS256/ES256 access-token examples compose this binding check after
signature, type and lifetime validation, and before client/scope authorization.
They require mandatory TLS client-certificate verification and bind the token
to the complete certificate DER digest. This adds no token issuance or proxy
certificate trust. See the [RS256](../examples/mtls-access-bound-rs256-auth.rut)
and [ES256](../examples/mtls-access-bound-es256-auth.rut) examples.


## Request-scoped TCP and UDP clients

`tcp(policy, timeoutMs) -> TcpConnection?` and
`udp(policy, timeoutMs) -> UdpSocket?` expose generic client I/O for ordinary
`.rut` protocol libraries. Endpoint policy is fixed at compile/load time:
`{"address":"127.0.0.1","port":6379}`; TCP may add verified TLS with `tls:true`,
`caFile` and `serverName`. UDP is connected to one configured peer.

Unwrapped handles provide `send(Bytes-or-str, timeoutMs) -> i32?`,
`receive(maxBytes, timeoutMs) -> Bytes?` and `close() -> bool`. TCP additionally
provides `readExactly(count, timeoutMs)` and `readLine(maxBytes, timeoutMs)`, both
returning optional Bytes. Line reads include LF; surplus bytes remain buffered.
Each operation is bounded to 8192 bytes and a literal 1–60000 ms timeout.
UDP preserves empty datagrams and fails oversized messages without truncation.
Bind before optional guard. Handles can be typed helper parameters and belong
to the current request/stream; automatic cleanup handles every terminal exit.
`netError()` exposes the immediate failure status. There is no automatic retry.
The existing `httpCall` continuation restrictions also apply.

Dynamic `response(200, body: local)` additionally accepts an unwrapped Bytes
local, preserving arbitrary octets through the existing bounded serializer.
See [the full contract](net-clients.md),
[the executable example](../examples/tcp-udp-clients.rut) and
[the Redis PING library](../examples/clients/redis.rut). Generic TCP listeners,
unrestricted destinations, DNS and general-purpose streaming
parsing/iteration are not introduced by this profile. Single-byte subscripting
is supported separately below.

## Bytes subscripts

`bytes[index] -> i32?` reads one raw octet using a zero-based, unwrapped `i32`
index. The receiver must be an unwrapped `Bytes`. A present result is in 0–255;
negative indices and indices greater than or equal to `bytes.count` return nil.
An empty Bytes has no valid index. NUL is the present value 0, never absence;
no UTF-8 decoding or signed-byte conversion takes place.

```rut
route POST "/resp" {
    let bytes = req.bodyBytes
    guard let kind = bytes[0] else { return 400 }
    guard kind == 43 else { return 422 } // ASCII '+': RESP simple string
    let last = bytes[bytes.count - 1].or(-1)
    guard last == 10 else { return 400 } // LF
    return 204
}
```

Subscripts work on byte literals, helper results, `req.bodyBytes`, WebSocket
payloads and unwrapped TCP/UDP read results. Receiver and index are evaluated
once in source order. Use `guard let`, `if let`, a nil test or `.or(...)` before
using the optional byte as an integer. This is the custom read-only Bytes
subscript contract, not Swift Array subscripting: Swift custom subscripts can
[return optional values](https://docs.swift.org/swift-book/documentation/the-swift-programming-language/subscripts/).
No string/array subscripts, subscript assignment, range syntax, or new numeric
types are added. Checked Bytes slice methods are supported separately below.

## Bytes field extraction

`data.slice(start, end) -> Bytes?` extracts a checked half-open byte range:
`0 <= start <= end <= data.count`. Invalid bounds return nil; equal bounds yield
present empty Bytes. `data.find(delimiter[, start]) -> i32?` returns the first
exact match's absolute byte offset at or after start (default zero), or nil.
Starts must be between zero and count inclusive; an empty delimiter matches at
start. Receivers/delimiters are unwrapped Bytes and indices are unwrapped i32.
NUL/high-bit bytes remain binary. There is no implicit str conversion.

```rut
guard let end = line.find(b"\r\n") else { return 400 }
guard let digits = line.slice(1, end) else { return 400 }
guard let count = parseInt(digits) else { return 400 }
```

Slice is a zero-copy immutable view with its input's lifetime. Find reuses the
existing bounded byte search; neither operation allocates, performs I/O or changes
`netError()`. Ordinary helper, HTTP, WebSocket and native execution share the same
contract. These custom Bytes methods use existing call syntax; Swift collection
range syntax is not added. See [the full contract](bytes-fields.md).

## String byte search

`text.len -> i32` is the byte count of an unwrapped `str`, including NUL and
individual bytes of multibyte text. It reads the existing span length without
allocation or decoding. Optional strings must be unwrapped before reading len.

`text.find(delimiter[, start]) -> i32?` locates the first exact byte match at or
after `start` (default zero). The result is an absolute byte offset into `text`,
not an offset relative to `start`. Both text and delimiter must be unwrapped
`str`; start must be unwrapped `i32`. A missing match or start outside
`0...text.len` returns nil. An empty delimiter matches at start, including the
end of the input; a match at byte zero is present zero.
Spans longer than the representable i32 length return nil.

Search is case-sensitive and binary-safe, with no percent decoding, Unicode
normalization or character-boundary adjustment. Dynamic delimiters and starts
are supported. It allocates no storage and shares the checked `Bytes.find`
intrinsic, including HTTP, WebSocket, helper and native execution. This custom
Rut method adds no Swift String index API or implicit Bytes conversion. It may
compose inline with slice in consistent-hash keys. Unwrap the result before
using it as an integer:

```rut
route POST "/field" {
    guard let end = req.body.find(":") else { return 400 }
    guard let field = req.body.slice(0, end) else { return 400 }
    return response(200, body: field)
}
```

See [byte field extraction](bytes-fields.md) and the
[runnable example](../examples/string-find.rut).

## String byte slices

`text.slice(start, end) -> str?` returns a checked half-open **byte** range
`[start, end)`. The receiver must be an unwrapped `str`; both bounds must be
unwrapped `i32` values. It succeeds when `0 <= start <= end <= text.len`.
Negative, reversed or out-of-range bounds return nil without clamping. Equal
bounds produce a present empty string, including `"".slice(0, 0)` and a slice
at the end of the input.

This is an immutable borrowed view: no allocation, copy, decoding or Unicode
boundary adjustment occurs. NUL and non-UTF-8 bytes are preserved; a range can
split a multibyte character. The view keeps its source's lifetime and the
existing request, callback and continuation storage rules. It uses the same
checked intrinsic as `Bytes.slice`, while preserving `str` as the source-level
result type. This custom Rut method adds no Swift range/index syntax or
implicit Bytes/text conversion. It can be used inline in a consistent-hash key,
for example `hash_key: req.path.slice(1, 9).or("fallback")`. See
[byte field extraction](bytes-fields.md).

```rut
func middle(_ text: str) -> str => text.slice(1, 3)
route POST "/field" {
    guard let field = middle(req.body) else { return 400 }
    return response(200, body: field)
}
```

## Bounded buffer parsing

`collectBytes(input, initialState, maxItems, step) -> Collected<Item>?` scans a
complete Bytes buffer with a literal 1–64 step budget. `step` is a compile-time
named ordinary function taking `(Bytes, State)` and returning `(State, Item,
bool)?`. A true Boolean completes after including that item; nil, exhausted
budget or storage failure returns nil for the whole result.

`Collected<T>` is an immutable, invocation-owned result type. Unwrap it before
using `.count -> i32` or `.get(i32) -> T?`. Negative/out-of-range indices return
nil. Typed helper parameters/returns and local annotations preserve the exact
element type, including the default `int` type (up to 128 bits). str/Bytes
leaves in collected records are copied into the existing
bounded arena. This does not add general Array mutation, source `for` loops,
function values, recursion or streaming network reads.

The step must be synchronous and independent of request/response state, I/O,
cache, randomness and nested collection. State/items use concrete scalar/plain
struct shapes; optional/error leaves and nested collections are absent. See
[the full contract](bounded-parsing.md), [RESP2 library](../examples/clients/resp2.rut)
and [executable example](../examples/resp2-decoder.rut).

## Decimal output and explicit Bytes views

`formatInt(value) -> str?` emits canonical signed decimal from an unwrapped i32
or inferred i64, including both signed limits. It owns the actual digits in the
invocation arena; allocation/storage failure returns nil. `Bytes(str) -> Bytes`
exposes an immutable exact byte view without allocation, validation or transcoding;
`Bytes(Bytes)` is identity. Optional inputs must be unwrapped and ordinary user
bindings shadow these builtins. Direct calls are supported; pipe/UFCS forms are
absent. There is no implicit numeric/text conversion or Bytes `+` operator.
See [bounded command construction](resp2-commands.md).

## Incremental byte buffers and parsing

`concatBytes(left, right, maxBytes) -> Bytes?` copies two unwrapped Bytes into a
new immutable invocation-owned buffer. The unwrapped i32 limit must be 1–8192;
invalid bounds or arena/pool exhaustion return nil. There is no text conversion
or mutation, and previous views survive subsequent appends and network reads.
This ordinary builtin supports direct calls; pipe/UFCS forms are absent.

The [incremental RESP2 library](resp2-streaming.md) composes this with
`collectBytes`: `resp2Stream`, `resp2Feed` and `resp2Receive` retain bounded state
across reads. Status 0 means NeedMore, 1 Complete, -1 Invalid. Completed frames
provide typed tokens and exact pipelined remainder bytes. NeedMore at EOF fails.
Network/HTTP operation, arena and verifier budgets still apply; callers choose a
finite read budget. This does not introduce source loops or persistent sessions.

## Built-in Bytes integer reads

Bytes has built-in methods for fixed-width integer reads, with explicit byte
order and byte offsets. No import is required:

```rut
route POST "/number" {
    guard let value = req.bodyBytes.readU16BE(0) else { return 400 }
    guard value == 300 else { return 422 } // bytes 0x01,0x2c
    return 204
}
```

`readU16BE/LE` and `readI16BE/LE` return `i32?`; `readI32BE/LE` also return
`i32?`. `readU32BE/LE` and `readI64BE/LE` return inferred `i64?`. Both BE
(most significant byte first) and LE (least significant byte first) support
unaligned zero-based i32 offsets. Signed reads use two's complement. Negative
offsets or incomplete input return nil without advancing a cursor or doing I/O.
Unsigned 32-bit values retain the full 0–4294967295 range. These methods operate
on unwrapped Bytes and take one unwrapped i32 offset. Unsigned 64-bit decoding remains pending. See [ranges and complete semantics](binary-integers.md).


### Certificate-bound opaque-token introspection

`introspection.requireMtls(document)` in `middleware/introspection.rut` returns
the same authenticated AS metadata after matching its `cnf.x5t#S256` to
`req.tlsClientCertSha256`. Call `requireActive` first, then apply this opt-in policy
before subject/scope authorization. Missing client TLS identity, malformed or
mismatching confirmation fails with challenged 401; forwarded certificate headers
cannot satisfy it. Uses the existing `jwtCertificateBound` primitive; no language
or native ABI change is added. See [the contract](oauth-introspection.md#optional-mtls-certificate-binding)
and [the runnable example](../examples/mtls-introspection.rut).


## Explicit TCP/TLS connection pooling

TCP policy accepts optional `poolIdleMs: 1...60000` (UDP rejects it).
`tcp(policy, timeoutMs)` may borrow a matching idle transport; the returned
`TcpConnection` still belongs to the current request/stream and has a fresh token.
After consuming a complete reply in reusable protocol state, bind
`let returned = connection.release()`. This TCP-only resumable method returns
bool, invalidates all aliases, and either parks a clean transport or closes it.
`close()` always destroys; request completion and cancellation do not auto-pool.
There are sixteen idle entries per shard worker, independent of sixteen active
leases; endpoint/TLS identity and configuration epoch isolate pools. Reload
retires idle transports and prevents old-config leases returning into new pools.
No command replay or application-state reset is performed. See
[pooling ownership and limits](net-clients.md#explicit-cross-request-tcptls-pooling).


### Requiring a complete scope list

`middleware/jwt_scopes.rut` adds five set policies for an authenticated document.
`requireNone` excludes a forbidden list. `requireOnly` allows a subset of a
configured list. `requireExact` requires set equality. `requireAnyWithout` and
`requireAllWithout` combine an allowed list with a forbidden list that vetoes a
positive match. Policies use the existing case-sensitive list grammar and
1–1024 byte configuration limit. The first three checks require a valid,
nonempty grant within the same bound. The combined checks use the existing
full-claim validation. Malformed policy returns 503. Missing, malformed or
insufficient scope returns challenged 403. See
[jwt-scope-lists-auth.rut](../examples/jwt-scope-lists-auth.rut).


`jwtHasAnyScope(verifiedDocument, candidateScopes) -> bool` permits any exact
permission from a nonempty configured OAuth scope list, bounded to 1024 bytes.
It shares the grammar and whole-list validation below with `jwtHasAllScopes`.
Both the candidate list and granted `scope` must be valid in full, even when an
early token matches. Missing/non-string/malformed scopes and invalid policy lists
return false; ordering and duplicates do not change membership. This is metadata
authorization only, after signature/claims policy or authenticated introspection.
It requires unwrapped `Json`/`str` operands and allows user-name shadowing.

`jwtHasAllScopes(verifiedDocument, requiredScopes) -> bool` checks every exact
permission in a nonempty OAuth scope list. The required string is bounded to
1024 bytes; the granted top-level `scope` string retains existing JSON bounds.
Both lists must use the shared strict scope grammar: nonempty ASCII tokens
separated by single spaces. Empty lists, leading/trailing/repeated spaces, tabs,
controls, quotes, backslashes and non-ASCII bytes fail closed. Every list is
validated in full, including suffixes after a match. JSON names and granted values
are decoded before comparison. Matching is case-sensitive, with no prefix match;
ordering and duplicate tokens do not affect the result. Extra granted permissions
are allowed. A malformed/missing/non-string scope or duplicate JSON member returns
false. The original `jwtHasScope` continues to accept exactly one token.

This is metadata authorization, not signature or claims authentication. Apply it
only to the document already admitted by signature and issuer/audience/time
policy, or to an authenticated AS response. Keep required permissions in trusted
route configuration. The operation is synchronous, has no I/O or heap allocation,
retains no views and returns no optional value. User bindings can shadow its name.

`oauth_client.authorizationForScopes(reply, requiredScopes)` applies this policy
to a completed trusted HTTPS token-endpoint reply, then enforces the existing
Bearer grammar/type, positive integer expiry and absence of OAuth errors. Any
failure produces 503 without forwarding; only the returned Bearer header may
replace downstream Authorization. See
[upstream-oauth-all-scopes.rut](../examples/upstream-oauth-all-scopes.rut).

The ordinary `jwt_scopes` module provides `requireAny(document, scopes)` and
`requireAll(document, scopes)`. Import `"middleware/jwt_scopes.rut"` from an
example. Both validate the complete trusted policy first (invalid/empty/oversized
lists return 503), return 403 with `Bearer error="insufficient_scope"` for missing
membership, and preserve the input document on success. Authenticate first:
invalid signatures, issuer/audience/time or duplicate Authorization remain 401.
The module also accepts authenticated active introspection metadata; it does not
perform network calls or authenticate arbitrary JSON. See
[jwt-scope-lists-auth.rut](../examples/jwt-scope-lists-auth.rut).

## Authenticated Redis library sessions

The ordinary Rut Redis library provides binary AUTH/SELECT builders and typed
state-changing commands, plus `redisSessionGet` / `redisSessionSet`. Each session
validates AUTH/SELECT before its business command, then acknowledges RESET before
returning a clean TCP/TLS transport to the pool. This is library composition,
with no new keyword, builtin or change to the sixteen-I/O profile. Status/setup
replies have a two-receive bound; GET/SET keep four. RESET requires Redis 6.2+;
failures close instead of sharing authentication/database state. See
[session results, budgets and ownership](redis-sessions.md).

## Advanced Redis library profiles

Ordinary source modules add bounded MULTI/EXEC and WATCH controls, RESP3 values
and HELLO 3, dedicated finite Pub/Sub consumption, Cluster MOVED/ASK and Sentinel
master discovery/ROLE verification. They retain the existing sixteen-I/O,
8192-byte and 64-token limits. Topology destinations must match preconfigured
TCP/verified TLS policies; ambiguous writes are never replayed. These add no
source keyword, runtime protocol operation or persistent background task. See
[APIs, ownership and finite limits](redis-advanced.md).

Helper normalization may share local initializers proven independent of outer
lexical bindings. Initializers capturing a `let` or collector binding are
reinstantiated in the active scope; source evaluation semantics are unchanged.

## Memcached library client

Import `"clients/memcache-client.rut"` from an example for bounded GET/GETS,
CAS, multi-key retrieval, unsigned counters, append/prepend, GAT/GATS,
SET/ADD/REPLACE, DELETE and TOUCH. These are ordinary Rut functions over
the existing TCP/TLS and Bytes surface. Typed results preserve misses, empty
binary values, conditional non-storage and distinct failure classes. Successful
commands allow explicit pool return; server/transport/framing errors close the
handle. Four receives and 8192-byte request/reply bounds remain within the
existing I/O profile. CAS/counter fields retain the full unsigned 64-bit range
as validated decimal Bytes; multi-key replies publish only after END and retain
each echoed key. Explicit `MemcacheExpiry` choices distinguish relative seconds
from signed 32-bit Unix timestamps; `WithExpiry` storage/CAS/TOUCH/GAT/GATS
helpers preserve the existing relative-TTL entry points. Redis SET expiry also
supports EXAT/PXAT via validated decimal Bytes, including timestamps beyond i32.
See [Redis SET options](redis-commands.md) and
[Memcache options, TTL limits and examples](memcache-client.md).

The `clients/memcache-meta.rut` module also provides acknowledged Meta stores,
CAS-conditional stores, increment/decrement with optional create-on-miss,
plain and CAS-protected deletion, a no-op round trip, and item diagnostics.
These ordinary Rut functions share the same TCP/TLS, frame, deadline and
ownership limits.
See [Meta commands](memcache-client.md#meta-commands).

## Client diagnostics

Redis `redisPing`, `redisEcho` and `redisInfo` reuse the scalar RESP2 executor.
The separate `clients/memcache-info.rut` library provides VERSION and bounded
STATS (general/settings/items/slabs), publishing at most 128 records only after
END. Both retain 8192-byte frames and four fixed-deadline receives. They add no
language or runtime operations. See [contracts and examples](client-diagnostics.md).

## Bounded multi-key deletion

Redis `redisKeys`/`redisKeysAdd` and `redisDeleteKeys` encode one DEL or UNLINK
command for up to eight binary keys and validate the returned deletion count.
The separate `clients/memcache-delete-batch.rut` library sends up to eight basic
text delete commands and publishes ordered per-key outcomes only after all
acknowledgements. Failures never trigger replay; Memcached batches are not atomic.
Existing frame/I/O limits remain unchanged. See [cache invalidation](client-invalidation.md).

## Authenticated client handshakes

`redisHello3Auth` adds AUTH and optional SETNAME to strict RESP3 negotiation.
`clients/memcache-auth.rut` validates a fresh `-Y` challenge before sending its
credential payload. Its GET/SET session helpers always close after use and never
pool authenticated state. Existing framing/I/O bounds and no-replay behavior
remain unchanged. See [authenticated clients](client-authentication.md).

## CAS service ticket validation

[cas-validate.rut](../examples/cas-validate.rut) accepts a single service ticket
in the POST body from a pinned mTLS service. It uses `httpCall` with a fixed
HTTPS policy for CAS 1.0 validation. The authority must accept form POSTs,
bind the configured service, expire tickets and consume each ticket once.
See [the exact response and failure contract](cas-validation.md). This example
returns an identity for one call and issues no session.

## Fixed-account browser session example

The [browser login program](../examples/browser-session-login.rut) puts
`passwordVerifyHeader` first in `POST /login`. The compiler disallows combining
this worker prefix and TCP calls in the same route. `POST /session` exchanges
the signed ticket for an access and refresh pair after Redis enrollment.
`POST /refresh` rotates both credentials and `POST /logout` revokes the
family. `POST /logout-all` requires the current refresh credential and
advances a [permanent account cutoff](browser-session-login.md#provision-the-account-cutoff)
in the same Redis script that checks the family. A positive access decision requires
GETEX permission and fails closed on a read-only replica. In `commitSession`, use
`redisLocalAofExecute` for writer confirmation or `redisReplicatedAofExecute`
to require a replica as well. See the
[signing key rollout](browser-session-login.md#rotate-signing-keys) and
[persistence and recovery rules](browser-session-login.md#persistence-and-recovery).

## Online HS256 JWT session permits

Import `middleware/jwt_session.rut` alongside `clients/redis-client.rut`.
`documentHs256(token, secret, previousSecret, issuer, audience)` pins HS256 and verifies the
existing strict claims policy before any lookup. Invalid tokens return 401;
empty issuer/audience or invalid secrets return 503. Current is mandatory at
32–4096 bytes; previous may be empty or within the same range. Validate both
before selecting current-first pinned HS256 verification.
`key(token, namespace) -> Bytes?` constructs the trusted 1–128-byte namespace,
colon, and lowercase SHA-256 of the exact compact token. An invalid namespace or
hash/storage failure returns nil. It hashes bytes and does not authenticate them.

Use the example's `sessionPermitStatus` only with the terminal `redisSessionGet`
result: exact `.value(b"active")` maps to 1, missing/other values to 0, every
service/protocol/cleanup error to -1. `requireActiveStatus(status)` permits only
1, returns challenged 401 for 0, and returns 503 for every other integer. Supplying
1 manually does not prove a verified session. Authenticate before querying and
wait for acknowledged Redis cleanup before publishing identity. Delete a permit
to reject its next authoritative lookup; a missing permit never enables offline
JWT-only fallback. Provisioning, persistence and failover are external policy.
See [jwt-session-auth.rut](../examples/jwt-session-auth.rut) and
[the full contract](jwt-sessions.md), including TLS and in-flight limitations.

### Self-service JWT logout

The [online session example](../examples/jwt-session-auth.rut) now provides
`POST /logout`. Local HS256 signature/claims verification precedes Redis I/O;
the key comes only from that exact Bearer token and trusted namespace. The
example's `sessionDelete` composes authenticated initialization, one bounded DEL
and acknowledged RESET/release. Only canonical integer 0/1 replies allow its
terminal `.ok` result; only that completed result may reach
`sessionWriteSucceeded`. Both present and already-absent permits receive empty
204 plus `Cache-Control: no-store`. Invalid credentials receive 401; service,
protocol and cleanup failures receive 503, even after deletion may have occurred.
Other tokens for the same subject/jti are untouched. Query/body target selection,
enrollment, automatic retries and cookie/OIDC logout are absent. See
[ownership and ambiguous failure behavior](jwt-sessions.md#self-service-logout).

### Local-AOF durable JWT logout

The online session example additionally provides `POST /logout-durable` for
Redis 7.2+. It verifies the same Bearer JWT before service I/O, writes `revoked`
under the exact-token key with the original signed `EXAT`, and requires
same-connection `WAITAOF 1 0 500` plus acknowledged RESET/release before 204.
Every repeated or absent-key logout writes a tombstone; it never extends the
signed expiry. Only `active` permits authorize resource requests. Every write,
barrier, protocol or cleanup uncertainty returns 503. This composes existing
Rut functions and bounded Redis parsing; it introduces no new builtin or syntax.
The local-instance AOF contract excludes stale replicas, failover, snapshot
rollback and in-flight cancellation. See [durable logout](jwt-sessions.md#local-aof-durable-logout).

### Replicated JWT logout

The separate [replicated permit example](../examples/jwt-session-replicated.rut)
checks the online permit at `GET /private` using GETEX without expiry options.
Grant GETEX to the service account. A read-only replica or missing permission
returns a gateway 503 without falling back to GET. Its only logout route,
`POST /logout-replicated`, requires the signed-expiry tombstone and
same-connection `WAITAOF 1 1 1500` with both primary and replica confirmation.
Cleanup must finish before 204. An uncertain write returns 503. The deployment
must fence old writers and select a confirmed recovery point.
See [replicated exact-token logout](jwt-sessions.md#replicated-exact-token-logout).

### Trusted JWT issuance with online enrollment

The [online session example](../examples/jwt-session-auth.rut) also exposes
`POST /sessions`. Set an independent `SESSION_ISSUE_KEY` Bearer service key
(32–4096 valid bytes, distinct from both signing-key slots) and `SESSION_SUBJECT`; both
are load-time environment snapshots. Singleton Authorization verification and
the process-shared five-attempt peer-IP limiter precede enrollment. Client
metadata cannot choose claims, keys or expiry.

`jwt_session.issueHs256(subject, issuer, audience, tokenId, secret, namespace, scopes)`
returns optional `IssuedSession { token: str, key: Bytes, expiry: Bytes }`, using
the fixed 300-second/seven-claim profile and the caller's once-generated UUID jti.
The signed expiry is preserved as decimal Bytes without i32 narrowing.
Authenticated `SET key active NX EXAT exp` and RESET/release must complete before
200/application-jwt/no-store/no-cache token publication. NX refusal and every
service/protocol/cleanup failure return 503 without a token, even if a bounded
orphan permit was already written. The endpoint does not overwrite permits or
renew tokens. This is trusted fixed-subject issuance, not a password/OAuth login.
See [the full contract](jwt-sessions.md#trusted-fixed-subject-issuance-and-enrollment).

### Online-session HS256 key rotation

The example resolves mandatory `JWT_SECRET` and `JWT_PREVIOUS_SECRET` snapshots;
set the latter to `""` when disabled. Current must contain 32–4096 bytes, and each
nonempty previous slot must satisfy the same bound. Invalid configuration returns
503 before lookup; a valid previous slot cannot replace an empty current slot.
Both HS256 verifications run, with independently owned claims and current-first
selection followed by the unchanged claims and permit policies. Issuance always
signs with current. `SESSION_ISSUE_KEY` must differ from both signing keys.

Old tokens keep their hash-derived permit keys during the grace period and can
still log out. Removing the previous key rejects those signatures before Redis
I/O under the adopted configuration, even with an active permit. There is no
automatic key retirement, token rewriting or permit migration. Coordinate staged
trust/configuration rollout and retain one issuer/audience trust domain. See
[key rotation and in-flight limitations](jwt-sessions.md#hs256-signing-key-rotation).

### Scoped online sessions

Set trusted `SESSION_SCOPES` to a nonempty OAuth scope list of at most 1024 bytes.
The complete list is validated before issuance; malformed/empty/oversize values
return 503 without enrollment. The signed `scope` claim comes only from this
configuration. Client headers, query and body cannot request additional grants.

The example's `GET /read` and `POST /write` require exact `orders:read` and
`orders:write`, respectively. Signature/claims verification, online permit lookup
and acknowledged cleanup precede `jwtHasScope`. Invalid/revoked tokens retain
401, service/cleanup errors retain 503, and missing or malformed grants receive
403 with `Bearer error="insufficient_scope"`. Success is empty 204/no-store.
Whole-list validity, case and exact tokens matter; no prefix/case folding or
client metadata fallback occurs. A valid read-only session cannot write.
Existing scope-less tokens remain identity-only on `/private`; issuer changes do
not rewrite their claims or permits. See [the full policy](jwt-sessions.md#scope-authorization-for-online-sessions).


## Consumer registry authentication (implemented bounded profile)

`consumerAuthenticate(presented, configuration, method) -> Json?` supports
`bearer`, `basic` and exact custom `header` credentials in a version-1 bounded
registry. Registry and method must resolve to trusted compile-time `str` configuration;
invalid JSON/schema or request-derived configuration rejects compilation/loading.
The exact configuration string `@live` selects the standalone gateway's
[private registry](consumer-registry.md#live-file-publication). The control thread
validates that file at startup and on SIGHUP. An unbound reference denies access.
The helper returns only request-owned `consumerId`, `credentialId`, `method` and `groups`.
Authentication failure is nil; group authorization stays explicit. Pass singleton
request header accessors; duplicates do not become guest access. No query/body
credential source is implicitly enabled by this profile. See [Consumer registry](consumer-registry.md)
for the exact schema, 32-Consumer/64-credential bounds, rotation, disabled state,
RCU/native-program ownership, redaction and current publication interfaces.
Bearer/header records may use exactly one raw `secret` or lowercase 64-hex
`secretSha256` verifier of the presented text bytes. Basic/mTLS retain their raw
secret schema. The offline `hash-keys` command converts only 64-lowercase-hex
bearer/header keys; it does not prove key entropy. SHA-256 verifiers are
sensitive configuration and are not a password hashing scheme.
The offline `generate-key-verifier` command stores a new bearer/header verifier
in its snapshot and writes the corresponding 64-byte lowercase-hex key to a
separate 0600 file. It publishes the key first, then the snapshot; a failure
between those publications can leave an orphan key file, so operators inspect
both outputs before retrying. This adds no Rut syntax or runtime API.
`rotate-key-verifier INPUT OLD_CREDENTIAL_ID NEW_CREDENTIAL_ID SNAPSHOT_OUTPUT
KEY_OUTPUT` uses the same output contract to disable an existing enabled
bearer/header credential and add a new hash-only credential. It preserves the
exact owner, method, optional groups and time bounds, including expired windows,
and does not enable a disabled Consumer. The new ID must be unused even among
disabled records; retaining the old record requires a free credential slot.
Rotation is offline and deployment remains explicit (#1072 remains open).
Targeted offline `set-consumer-enabled INPUT ID true|false OUTPUT`,
`set-credential-enabled INPUT ID true|false OUTPUT` and
`set-consumer-groups INPUT ID GROUPS_FILE OUTPUT` update existing records while
preserving other metadata and key material. Private group arrays replace owner
membership. Inherited groups follow the new set, explicit credential groups stay
unchanged, and invalid subsets reject the complete replacement. Reactivation
never renews windows or bypasses owner state. No command deploys to gateways.
See [targeted updates](consumer-registry.md#targeted-state-and-group-updates).

`provision-key-verifier INPUT PROFILE SNAPSHOT_OUTPUT KEY_OUTPUT` accepts a private
exact JSON profile. It can register a new Consumer with its first generated key,
or add a key under an existing owner with explicit credential groups/time bounds.
The optional Consumer record is creation-only. Credential IDs remain unique,
secrets/verifier fields are rejected in the profile, and omitted versus empty
groups retain existing semantics. Generated key delivery and full validated
snapshot publication use the same private output-pair contract. No clock is read.
See [the profile](consumer-registry.md#registering-consumers-and-provisioning-constrained-keys).
`prune-credentials INPUT CUTOFF_UNIX_SECONDS OUTPUT` writes a validated private
replacement without explicitly disabled credentials or positive `expiresAt`
values at/before the supplied cutoff. It accepts canonical positive decimal
1–9223372036854775807 and never reads the clock. All Consumers and full retained
credentials remain; disabled ownership alone does not prune an enabled key.
No-op copies are published too. Pruning frees slots and IDs, while old files and
running gateways retain their snapshots until explicitly retired/replaced.
This adds no Rut syntax or durable revocation/history service.

Offline `rut-consumers diff BEFORE AFTER` validates both existing private
snapshots and emits structured added/removed/changed metadata. Credential key
fields are omitted; changed records expose only key-material and representation
change booleans. Decoded IDs/strings and group sets ignore encoding/order-only
edits, while optional groups/window presence is retained. It creates no files
and does not publish to gateways; see [the audit contract](consumer-registry.md#offline-administration).

Credentials may optionally set `groups`: omission inherits the Consumer's
groups, `[]` removes all group authority, and a nonempty list may only select
unique existing owner groups. This least-privilege subset is validated for the
entire snapshot, including disabled credentials. An explicit subset does not
grow when the Consumer receives new groups; removing an explicit member requires
updating that credential in the same replacement snapshot.

Credentials may include optional `notBefore` and `expiresAt` integer Unix-second
bounds (`0` or absence is unbounded). Start is inclusive and expiry exclusive.
When any bound is finite, every auth method checks one host `CLOCK_REALTIME`
sample and fails closed if the read is invalid; unbounded-only snapshots preserve
the old no-clock behavior. The Rut API never accepts request time. Clock changes
can change window decisions, and no monotonic rollback pin or scheduler is added.
The offline `rut-consumers check-policy` command evaluates candidate snapshots
against explicit deployment rules. `minimumContinuousValiditySeconds` verifies
that each enabled Consumer has uninterrupted credential coverage over a
specified period, including scheduled handoffs. See [deployment rules](consumer-registry.md#deployment-policy-checks).

The offline `rut-consumers` executable validates, previews redacted replacements,
inspects and transactionally updates immutable private snapshot files; it adds no Rut syntax or automatic
running-gateway publication. See [offline administration](consumer-registry.md#offline-administration).

Deployment checks can enforce per-Consumer active minima and enabled credential
caps, explicit group restrictions, and a ceiling on scheduled activation.

`consumerAuthenticateMtls(configuration) -> Json?` is the only registry entry
point for `method: "mtls"`. That record's `secret` field is a public canonical
64-character lowercase hexadecimal SHA-256 certificate fingerprint pin. The
builtin reads only the verified connection's `req.tlsClientCertSha256` internally;
it has no caller-supplied presented-value parameter. Cleartext, ordinary TLS,
missing/unknown pins and disabled records return nil. Generic
`consumerAuthenticate(..., "mtls")` is rejected at compile time and denied by
the runtime matcher; query/form APIs remain restricted to raw-key `header`
records. All records, including disabled pins, are validated for exact
fingerprint format and unique method/pin ownership.

## Bounded Consumer RBAC policy

`middleware/rbac.rut` maps a verified Consumer identity's exact `groups` to a
trusted route's tenant, resource and action using at most four `Rule` values.
Each active rule has nonempty tenant, role, resource, action (each at most 128
bytes) and exact effect `allow` or `deny`; an unused slot must be entirely empty.
The full policy and route selectors are validated before evaluation. Any matching
deny takes precedence over all matching allows; otherwise an exact allow is
required, with default 403. Invalid policy is 503. Authentication remains
separate and must precede `rbac.require`; pass only `consumerAuthenticate` output.

Tenant/resource/action arguments are trusted route configuration, not request
headers. Consumer records have groups but no tenant claim, so this module does
not establish tenant ownership or isolation. Use tenant-qualified group names
in both policy and registry where role namespaces need separation. The policy
is a bounded static mapping in the loaded program; replacing it requires loading
a new program. See [the runnable example](../examples/consumer-rbac-auth.rut)
and [authorization coverage](auth-coverage.md#bounded-consumer-rbac).

## Persistent replay claim composition (implemented bounded profile)

The ordinary Rut Redis module exposes `redisReplayClaim` for atomic authenticated
`SET NX EX 601` claims, with terminal status after RESET/release. `replay.key` and
`replay.requireClaimed` compose it after Standard Webhooks, fixed signed-request
or GitHub body verification. Claims use stable signer/profile namespaces and
SHA-256 identities;
no gateway Cache or GET-before-SET fallback is used. See [replay claims](auth-replay.md)
for the freshness/retention assumption, failure uncertainty, persistence ownership
and distinction from exactly-once business delivery. These are Rut functions,
not new language keywords or runtime protocol opcodes.

`redisReplayDurableClaim(connection, username, password, database, key) -> i32`
is the optional local AOF-confirmed variant from the same Redis module. Redis
7.2+ must confirm `WAITAOF 1 0 500` after the SET on the same connection, then
RESET/release must succeed before status 1/0. A missing acknowledgement,
unsupported command, disabled AOF, malformed reply or cleanup failure returns -1;
it never falls back to the ordinary claim. The bounded pipeline fits sixteen I/O
operations and leaves uncertain claims in place. See the
[local persistence/recovery contract](auth-replay.md#confirmed-local-aof-profile).

`redisReplayReplicatedClaim(connection, username, password, database, key) -> i32`
uses `WAITAOF 1 1 1500` and requires one local AOF confirmation plus at least
one replica confirmation. It uses the same 1/0/-1 statuses and waits for the
same acknowledged cleanup. The endpoint is the configured writable primary.
The [signed-request](../examples/signed-request-replicated-rotation-replay-auth.rut)
and [Standard Webhooks](../examples/webhook-replicated-rotation-replay-auth.rut)
examples share one claim identity across current and previous keys.
See [primary and replica AOF replay claims](auth-replay.md#confirmed-primary-and-replica-aof-profile).


### Explicit Consumer query/form sources

`consumerAuthenticateQuery(req.path, configuration, name)` and
`consumerAuthenticateForm(req.body, configuration, name)` return optional Json.
Registry/name must be compile-time strings. They authenticate one explicitly
selected URL-encoded raw-key field against registry method `header`, reject all
decoded duplicate names/malformed fields, and return identity plus sanitized
`remaining` fields. The ASCII profile is bounded to 4096 input bytes, 64 fields,
64-byte field names and 512 decoded credential bytes. Form callers require a
singleton expected Content-Type. They do not mutate the original request or add
implicit fallback. A query route can pass the verified identity and
`req.pathOnly` to `consumer_query.forwardingTarget` from
`examples/middleware/consumer_query.rut` and supply the result to
`forward(..., set_path: target)`. A form route can pass the remaining fields to
`forward(..., set_body: body)`, which replaces the forwarded Content-Length body
without rebuilding the request. See
[the source/redaction contract](consumer-registry.md#explicit-query-and-form-credentials).

### Keycloak access-token role helpers

`middleware/keycloak.rut` supplies `hasRealmRole(document, role)` and
`hasClientRole(document, client, role)` for already verified access-token claims.
`requireRealmRole`, `requireClientRole` and `requireRealmAndClientRole` preserve
that document on success, respond 503 for invalid trusted policy and 403 for
missing/malformed/nonmatching selected memberships. Client IDs are bounded
ASCII `[A-Za-z0-9._:-]+`; role names are nonempty exact strings up to 128 bytes.
Realm/client containers are objects and whole role arrays are validated. The
[example](../examples/keycloak-role-auth.rut) authenticates through configured
RS256 before calling them. Roles, azp, headers and query parameters never replace
issuer/audience/signature checks. These are ordinary Rut helpers with no added
builtin or syntax. See [Keycloak role policies](keycloak-roles.md).

The example additionally calls `keycloak.requireBearerAccessToken(document)`
after RS256 validation: the signed payload `typ` must equal `Bearer` exactly.
Missing, non-string, ID-token and refresh-token types receive a challenged 401,
regardless of matching roles. This provider gate is separate from the JWS header
`typ` policy, and neither gate replaces signature/issuer/audience/time checks.
The role metadata helpers alone do not enforce token use.

### Casdoor DefaultJWT access-token helpers

`middleware/casdoor.rut` expects the verified Json returned by
`auth.jwtDocumentRs256`. `requireAccessToken(document, org)` accepts only exact
`tokenType == "access-token"` and exact `owner == org`. `requireGroup` and
`requireAllGroups` authorize exact `<org>/<group>` values in the whole signed
`groups` array. Org and group components are each 1–128 ASCII bytes from
`[A-Za-z0-9._:-]+`; each helper validates its complete trusted selector set
before the provider token/owner gate, after the calling route has verified the
JWT. Invalid trusted configuration responds 503, token/owner failure 401, and
missing/malformed/mismatching groups 403. This profile assumes
Casdoor `TokenFormat: "JWT"` with its default/ID group format; JWT-Standard,
Name and Path group formats are unsupported. See
[Casdoor access-token policy](casdoor-access-token.md).

### Atomic read mutations and metadata retrieval

Ordinary Redis source helpers expose GETEX with an exclusive typed expiry option
(including PERSIST) and GETDEL, preserving binary/empty/missing values through
`RedisGetResult`. The Memcached meta GET profile returns value, full-width flags
and CAS, and remaining TTL; it validates length framing and exactly one f/c/t
metadata token each in any order. Stale/unknown flags fail closed. These helpers
keep existing frame/read/deadline bounds, close uncertain connections, and never
replay mutations. See [read control and metadata](client-read-control.md).

### Conditional expiry and version-protected deletion

The standalone `redis-expiry.rut` module adds EXPIRE/PEXPIRE with typed conditions
on the current expiry (including supported XX+GT/XX+LT combinations), exact 0/1
acknowledgements, and signed immediate-deletion durations. `memcache-meta.rut`
adds one-command deletion protected by an unsigned CAS token, distinguishing
success, version conflict and missing keys. GET and DELETE reply parsers remain
separate. Helpers preserve existing byte, receive, deadline and I/O budgets,
close uncertain handles and never replay mutations. See
[conditional cache mutations](client-conditional-mutations.md).

### Ordered MGET and CAS-conditional retrieval

The standalone Redis MGET source module validates one to eight binary keys and
publishes a complete flat array of string/missing items in request order. Public
builders and indexed accessors revalidate their whole frames. Memcached's meta
module distinguishes changed values, unchanged metadata and missing items,
checking returned CAS consistency without narrowing unsigned version tokens.
All profiles keep the existing byte, read and deadline bounds, preserve explicit
session ownership, and close uncertain handles without retry. See
[cache reads](client-cache-reads.md).

### Explicit normalized targets and connection metadata

`req.normalizedPath: str?` normalizes the origin-form path; `req.normalizedTarget:
str?` adds its unchanged query. Both use bounded request Arena storage and return
nil for invalid input or exhaustion. They decode unreserved escapes, uppercase
remaining escape triplets, merge slash runs and remove dot segments. Default
route dispatch and `req.path` remain raw. To select and forward consistently,
guard the two optionals, predicate on normalizedPath and forward normalizedTarget
with `set_path:`. This is an explicit route policy, not global canonicalization.

`req.remotePort: i32` and `req.localPort: i32` come from the accepted socket and
bound listener. `req.isTls: bool` reports a completed TLS transport; it ignores
Forwarded, X-Forwarded-Proto and H2 :scheme. `req.sni: str?` is the handshake's
connection-owned server name (at most 253 bytes), absent on cleartext or absent
SNI. SNI is client-selected routing metadata, not an authenticated identity.

### Independent Host route scopes

`@host("api.example") route GET "/api" { ... }` allows independent handlers,
chains, decorators and rate policies for identical method/path keys. A declaration
accepts one DNS name, bracketed IPv6 literal or one edge wildcard (`*.example`, `example.*`), up to 253
bytes. Matching folds ASCII case, ignores a valid authority port and trailing
dot. Exact Host beats wildcard; longer fixed wildcard text beats shorter text;
equal wildcard specificity retains declaration order. Only scopes containing a
matching method/path participate; a miss falls through to global routes. Within
a scope the configured route trie keeps ordinary Rut path semantics. At most 128
Host scopes share the existing 128 route limit. Duplicate Host fields or invalid
authorities reject before scoped policy lookup. Host is client routing input,
not an authenticated identity. Request headers cannot supply transport SNI.

### Bounded regex capture builtin

`regexCapture(subject, re"pattern", group): str?` returns a capture from the
first byte-oriented RE2 match. Group 0 is the whole matched span; 1...8 are
parenthesized capture ordinals, including named groups. No match or an optional
group that did not participate returns nil; an empty participating group returns
present empty `str`. Unwrap before concatenating or passing `set_path:`. This is
a native Rut builtin; Swift's `Regex.Match` carrier/API remains absent.

Patterns and group indexes must be literals; patterns are at most 1024 bytes,
with at most 8 groups. Input is at most 8192 bytes. Compilation occurs during
configuration/startup, never from runtime input. Captures borrow their subject;
`set_path:` copies the final target into request Arena storage. Capture matching
uses the pinned runtime-free RE2 fork at
`f18f70fc614a3abdc74fc6fcb1607c159141f3d1`, with Latin-1 byte semantics and an
approximate 1 MiB compiled-program/DFA-cache budget. Backreferences and
lookaround are not supported and reject at compile time. The fork does not
require the C++ standard runtime, but it uses C heap allocation, including on
some matching paths, and aborts on allocation failure; request Arena does not
account for those allocations. Invalid patterns/group indexes reject at compile
time. Adapter-detected resource/bound failures return 500 immediately, before
nil recovery can accept them; this does not cover C heap exhaustion, which
aborts in the fork.
Available in HTTP handlers/helpers, not timers or WebSocket callbacks. Existing
`matches(re"...")` retains its Vectorscan full-match Boolean behavior.

### Connection-derived forwarding protocol

For the HTTP/1.1 `host: .preserve` request policy, `forwarded_proto: .connection`
sets `X-Forwarded-Proto` from the accepted connection (`https` for TLS, `http`
for cleartext), replacing any client-supplied value. The other fields and
admission rules of the preserve-host profile remain required. The existing
`forwarded_proto: .http` profile retains its cleartext-only behavior. The
upstream remains cleartext HTTP/1.1.


### Fixed-directory LDAPS simple Bind

The ordinary Rut [LDAPS login example](../examples/ldaps-login.rut) uses a
verified fixed TLS TCP endpoint and bounded LDAPv3 BER for one name/password
Bind. Username mapping, empty-password rejection, response validation,
cancellation, secret lifetime and the intentionally unsupported directory
features are specified in the [LDAPS contract](ldaps-login.md). This adds no
language syntax or native LDAP dependency.

### Version-pinned Casbin domain-RBAC adapter

`middleware/casbin.rut` composes the existing `httpCall` with a fixed verified
HTTPS decision service. `casbin.request(subject, tenant, resource, action,
revision)` builds an optional request for `domain-rbac-v1`;
`casbin.requireAllow(reply, subject, tenant, resource, action, revision)` permits
only an exact, fully bound Boolean allow. An explicit deny is 403; missing,
malformed, mismatched or failed results are 503. Supply an authenticated subject
and trusted route selectors/revision. The adapter must evaluate the documented
flat-domain Casbin model on one immutable snapshot, returning its actual
revision. This is ordinary Rut, not an embedded Casbin engine or generic service
API. See [Casbin authorization](casbin-authorization.md).

### Wolf 0.8.0 direct access-check profile

The fixed-route [Wolf example](../examples/wolf-auth.rut) uses existing
`jwtDecode(..., "HS256")`, `time.nowUnix()` and `httpCall` to verify a
same-domain Wolf v2 token, pin its application and call Wolf 0.8.0's native
HTTPS POST access-check. A successful response must bind its identity to the
verified token. Sharing the Wolf signing key grants token-signing authority;
clientIP is omitted, so Wolf cannot audit the original client. This does not add
Rut syntax or a Wolf runtime library. See [the contract](wolf-authorization.md).

### Fixed public GraphQL cache

The [GraphQL cache example](../examples/graphql-cache.rut) caches one fixed
anonymous availability operation in Redis and bypasses its cache for one
fixed mutation. See [the cache contract](graphql-cache.md).

### Fixed AI proxy profile

The [AI proxy example](../examples/ai-proxy.rut) uses ordinary Rut helpers and
verified HTTPS calls for two fixed non-streaming provider contracts. The
[profile](ai-proxy.md) describes the closed request and response formats and
operational limits. No new syntax or generic provider library is added.

### Consumer subscription gate

The fixed-route [subscription example](../examples/consumer-subscription-auth.rut)
combines Bearer Consumer authentication with a per-request verified HTTPS
subscription lookup. Its exact bound response and expiry contract is described
in [Consumer subscription gate](consumer-subscription.md). This uses ordinary
Rut helpers and does not add syntax or a subscription management service.

### Fixed AI request rewrite profile

The [rewrite example](../examples/ai-rewrite.rut) validates a closed translation
request, calls the fixed chat adapter, and constructs a fresh business request
from its checked answer. See [the contract](ai-rewrite.md). This uses existing
Rut helpers and HTTPS calls; it does not mutate or forward the original request.

### Fixed AI response rewrite profile

The [article example](../examples/ai-response-rewrite.rut) validates a fixed
public article source response, requests a summary from the fixed chat adapter,
and returns a fresh response. See [the contract](ai-response-rewrite.md).

### Fixed shared AI output quota

The [AI quota example](../examples/ai-token-quota.rut) reserves a requested
maximum against one Redis fixed window before calling the chat adapter. See
[the quota contract](ai-token-quota.md) for validation, failure and sharing
limits. This uses existing Rut, Redis and HTTPS capabilities.

### Fixed AI output metering

The [AI metering example](../examples/ai-token-meter.rut) reserves output
tokens in Redis, validates a fixed chat response and settles its reported usage.
See [the metering contract](ai-token-meter.md) for limits and failure handling.

### Fixed public AI result cache

The [AI result cache example](../examples/ai-result-cache.rut) caches labels
for a bounded public prompt lexicon using exact decoded input bytes. See [the
cache contract](ai-result-cache.md) for key isolation and failure handling.

### Fixed public AI semantic cache

The [semantic cache example](../examples/ai-semantic-cache.rut) uses a fixed
public prompt vocabulary and trusted lookup and store services. See [the
contract](ai-semantic-cache.md) for score validation and operational limits.

### Fixed AI model pool

The [model pool example](../examples/ai-model-pool.rut) composes the existing
AI proxy helpers with a verified HTTPS health decision and per-shard weighted
selection. Its [contract](ai-model-pool.md) describes freshness, trust and
failure behavior. This adds no language syntax.

### Fixed AI redaction profile

The [AI redaction example](../examples/ai-redaction.rut) composes existing
regex replacement and the AI proxy helpers around one verified HTTPS provider.
The [profile](ai-redaction.md) defines its narrow heuristic and failure limits.
This adds no language syntax.

### Fixed AI topic guard

The [AI topic guard example](../examples/ai-topic-guard.rut) composes the
existing HTTPS client and AI proxy helpers with a trusted external classifier.
Its [contract](ai-topic-guard.md) defines binding, failure behavior and limits.
This adds no language syntax.

### Fixed AI prompt compression

The [AI compression example](../examples/ai-compression.rut) composes the
existing HTTPS client and AI proxy helpers with a trusted external compressor.
Its [contract](ai-compression.md) defines size limits, binding and failure
behavior. This adds no language syntax.

### Fixed public-reference AI retrieval

The [AI RAG example](../examples/ai-rag.rut) composes the existing HTTPS
client and AI proxy helpers with an external retriever and two pinned public
references. Its [contract](ai-rag.md) defines scoring, binding and limitations.
This adds no language syntax.

### Fixed AI output judge

The [AI judge example](../examples/ai-judge.rut) composes the existing HTTPS
client and AI proxy helpers with a separate synchronous evaluation endpoint.
Its [contract](ai-judge.md) defines score, binding and failure behavior. This
adds no language syntax.

### Fixed Azure Shield Prompt check

The [AI shield example](../examples/ai-shield.rut) uses the existing verified
HTTPS client for one bounded Azure Shield Prompt request. Its
[contract](ai-shield.md) defines the accepted shapes, key handling and limits.
This adds no language syntax.

### Fixed MCP product tool

The [MCP product example](../examples/mcp-product.rut) and its
[middleware helpers](../examples/middleware/mcp.rut) expose one static tool
through a bounded stateless HTTP profile. Its [contract](mcp-product.md)
describes validation, transport and limitations. This adds no language syntax.

### Fixed MCP tool aggregation

The [MCP aggregation example](../examples/mcp-aggregate.rut) reuses the MCP
helpers for two static, stateless upstream tools. Its
[contract](mcp-aggregate.md) defines the per-call handshake, validation and
observability limits. This adds no language syntax.

### Fixed protected MCP resource

The [protected MCP example](../examples/mcp-protected.rut) composes MCP helpers
with verified HTTPS token introspection and static resource metadata. Its
[contract](mcp-protected.md) defines the resource, policy and deployment limits.
This adds no language syntax.

### Fixed A2A agent profile

The [A2A agent example](../examples/a2a-agent.rut) composes the existing
Consumer registry with a verified HTTPS agent call. Its
[contract](a2a-agent.md) defines the public card, bounded messages and policy.
This adds no language syntax.

### Fixed read-only traffic mirror

The [traffic mirror example](../examples/traffic-mirror.rut) uses a bounded
parallel HTTPS fanout with a primary-selected response. Its
[contract](traffic-mirror.md) explains waiting, cancellation and resource cost.
This adds no language syntax.

### Fixed W3C and Zipkin tracing

The [Zipkin tracing example](../examples/zipkin-trace.rut) propagates a bounded
version 00 traceparent and can send a single span to a fixed verified HTTPS
collector. Its [contract](zipkin-trace.md) defines sampling trust and costs.
This adds no language syntax.

### Fixed Splunk HEC audit event

The [Splunk audit example](../examples/splunk-audit.rut) sends one fixed event
after a validated read-only lookup. Its [contract](splunk-audit.md) describes
acknowledgement, failure and secret handling. This adds no language syntax.

### Fixed Kafka REST produce

The [Kafka REST produce example](../examples/kafka-produce.rut) uses the
[reusable source module](../lib/clients/kafka_rest.rut) to submit one JSON
record to a fixed verified HTTPS endpoint. The [contract](kafka-rest-produce.md)
defines record-level validation and delivery uncertainty. This adds no syntax.

### Fixed Kafka audit event

The [Kafka audit example](../examples/kafka-audit.rut) uses the existing
Kafka REST module to submit one fixed event after a validated read-only lookup.
Its [contract](kafka-audit.md) describes redaction and delivery limits. This
adds no language syntax.

### Fixed Kafka REST poll

The [Kafka REST poll example](../examples/kafka-poll.rut) validates a complete
batch of at most two records from one preconfigured consumer. Its
[contract](kafka-rest-poll.md) defines instance ownership and cursor uncertainty.
This adds no language syntax.

### Fixed Solace REST publish

The [Solace publish example](../examples/solace-publish.rut) sends one bounded
one-way persistent message to a fixed verified HTTPS endpoint. Its
[contract](solace-publish.md) defines acknowledgement and delivery limits.
This adds no language syntax.

### Fixed Google Cloud Logging event

The [Cloud Logging example](../examples/cloud-logging.rut) writes one fixed
event after a validated read-only lookup. Its [contract](cloud-logging.md)
defines acknowledgement, secret handling and delivery limits. This adds no syntax.

### Fixed Azure Functions adapter

The [Azure Functions example](../examples/azure-function.rut) sends one
bounded lookup to a fixed verified HTTPS function endpoint. Its
[contract](azure-function.md) defines validation, secret handling and limits.
This adds no language syntax.

### Fixed OpenFunction adapter

The [OpenFunction example](../examples/openfunction.rut) makes one fixed GET
request to a verified HTTPS endpoint. Its [contract](openfunction.md) defines
response validation, Basic credential handling and limits. This adds no syntax.

### Fixed Dynatrace metric

The [Dynatrace metrics example](../examples/dynatrace-metrics.rut) sends one
fixed metric after a validated lookup. Its [contract](dynatrace-metrics.md)
defines acknowledgement, secret handling and delivery limits. This adds no syntax.

### Fixed Consul discovery

The [Consul discovery example](../examples/consul-discovery.rut) selects from
two fixed verified HTTPS endpoints using a bounded Consul health response. Its
[contract](consul-discovery.md) defines checks, trust and failure behavior.
This adds no language syntax.

### Fixed public developer portal

The [developer portal example](../examples/developer-portal.rut) serves a
static HTML page, its bounded OpenAPI document and one public report route.
The [contract](developer-portal.md) explains source generation and limits.
This adds no language syntax.

### Fixed application approval example

The [application approval example](application-approval.md) combines the
existing consumer registry and Redis client with one atomic EVAL script. It
binds one application and report resource to a stable owner and a separate
reviewer. The contract covers its state transitions, report decision point,
persistence responsibilities and fixed scope. It adds no language syntax.

### Fixed usage metering example

The [usage metering example](usage-metering.md) combines the consumer registry
and Redis client for atomic idempotent report-call counting in one configured
period. The contract defines its capacity, authorization, failure behavior and
persistence responsibilities. It adds no language syntax.

### Single-shard configuration receipts

The runtime's internal [single-shard installation receipt](shard-config-receipts.md)
tracks one borrowed configuration with a monotonic ticket and explicit terminal
result. The [batch helper](shard-config-batches.md) coordinates a fixed local
shard array with explicit partial outcomes. The Linux/JIT runtime can also
precompile two restricted route-only sources and select either by signal with
batch receipts. See the same batch contract. This
is not a Rut language feature or an external management API.

### Fixed direct-key JWE decryption

`jweDecryptDirA256Gcm(compact)` returns `Bytes?` for the fixed direct-key
A256GCM profile described in [JWE decryption](jwe-dir.md). Pass one unwrapped
`str` and bind the call directly to a top-level HTTP route `let`. Unwrap the
result in a subsequent `guard let` or `if let`. A route using this builtin
must not wait, make an HTTP call, or use asynchronous password or authorization
helpers. It is unavailable in helpers, timers and WebSocket callbacks. A
configured `--jwe-key-file` is required when activating a route that uses it.
Authentication failure returns nil. A successfully authenticated empty
plaintext is present and empty. Decryption alone does not establish sender
identity, authorization, freshness or replay protection. The output is owned
by the request and erased when its sensitive arena is released.

See [the fixed fixture example](../examples/jwe-fixture-check.rut).
