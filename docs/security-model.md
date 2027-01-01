# Rutlang security model for external data

**Design proposal.** This document proposes checks for the compiler, gateway
and API authors. It adds no syntax or runtime guarantees. The
[language card](language-card.md) describes today's supported surface.

## Decision to review

Track where a value came from and check what each operation requires. Keep
ordinary strings convenient to read, pass to helpers and compare. Require
evidence before an operation can interpret those bytes as instructions,
write them into bounded storage, disclose them or exercise authority.

Consider a search for `O'Connor`. Rejecting apostrophes would discard a
legitimate name. A database driver can bind it as data, an HTML renderer
must encode it for the destination context, and a fixed buffer must have
room for the encoded bytes. Passing any one check leaves the other two
obligations open. [OWASP's input validation guidance](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
explains the limits of filtering at input time.

Use **UnTrust** as shorthand for external provenance in this proposal.
Defer a public `UnTrust<T>` wrapper, a regex type grammar and any new
keywords. There is no universal conversion to a trusted string.

## What route authors write

This example uses existing request, guard and string operations. The
compiler facts described below are proposed.

```swift
route GET "/search" {
    guard req.queryCount("q") == 1 else { return 400 }
    guard let term = req.query("q") else { return 400 }
    guard term.len >= 1 && term.len <= 64 else { return 422 }
    return 204
}
```

The route chooses a duplicate policy and a size limit. After the guards,
the compiler can record that this particular span contains 1–64 bytes.
[The length operation](language-card.md#string-byte-search) counts bytes,
including embedded NUL. The check establishes neither UTF-8 validity nor
a character count. Apply the limit to the representation the consumer
uses. Bound the original input separately before allocating or decoding.

For a product identifier, the business may additionally require a full
match against `re"[A-Z][A-Z0-9]*"`. Check length before scanning. Require a
successful match on the same bytes, rejecting scan errors. A search term
has no such alphabet requirement. A display name may need UTF-8 validation
and a separate limit in grapheme clusters. Choose those rules per field.

### Which checks belong where?

| Operation | Required protection | Owner |
| --- | --- | --- |
| Read one request field | Define missing, duplicate and malformed cases separately | Route and parser |
| Write a buffer or index a slice | Prove capacity, bounds and lifetime, or check before access | Compiler and runtime |
| Build SQL or invoke a process | Separate fixed instructions from dynamic values | API and compiler |
| Render HTML, JSON, a URL component or a log field | Encode for the precise output context and enforce output limits | Writer |
| Forward HTTP | Validate header names and values, reject ambiguous framing and regenerate framing consistently | Protocol implementation |
| Connect, redirect or open a file | Restrict targets to permitted origins, upstreams or directory handles | Configuration and runtime |
| Read a tenant's resource | Authorize the principal for this tenant, action and resource | Application policy |
| Export credentials or tokens | Permit only declared recipients, redact diagnostics | Compiler and API |
| Loop, decompress, retry or buffer | Bound aggregate work, elapsed time and storage | Compiler and shard runtime |

## When may a request value be used?

Treat every externally supplied payload as unverified on arrival. A route can
inspect it, reject it, pass it to a helper that preserves its origin, or
give it to an API that enforces the required checks. Before a protected
effect, the compiler must establish one of two conditions.

1. The operation's requirements hold on every path reaching the effect.
2. The receiving API checks the missing conditions on the actual value
   before committing the effect, with a defined failure path.

Otherwise reject the use. An unknown API has no implicit authority to
consume unchecked values in the proposed strict mode. A checked writer
can accept external data directly. Requiring every caller to run a regex
first would duplicate work without establishing the writer's guarantees.

### Independent facts about the same value

| Evidence | What it establishes | What remains unknown |
| --- | --- | --- |
| Successful optional binding | A value was returned | Whether duplicate inputs were accepted |
| Successful [unique header read](language-card.md#unique-credential-headers) | Exactly one occurrence in the original request | Whether it is nonempty or authentic |
| Byte interval | Size of this representation | Encoded size, alphabet and meaning |
| Successful full match | Membership in a specific format | Identity, ownership and authorization |
| Checked integer conversion | Numeric interval | Original spelling and permitted business action |
| Verified credential bound to a configured account | Principal for this request under that policy | Permission to access another tenant's resource |

Treat query, path, header, cookie, body and derived JSON fields consistently
across indexed access, collections, aliases and helpers. Reading from a
cache or receiving a response over TLS does not automatically establish a
business invariant. A parsed count or protocol enum may have structural
guarantees while remaining caller-controlled.

For a field that must occur once, check multiplicity on the same request
and key using the consumer's interpretation of names. If the gateway and
upstream decode names differently, rebuild the forwarded field from the
validated value or reject the ambiguity. Check the representation resulting
from decoding before use. Keep the original byte cap as a separate limit.

### Example policy for a protected upstream

Suppose an upstream uses `X-Consumer-ID` as authenticated identity. Require
exactly one such field on every request forwarded to this upstream. Its
value must come from verification of this request against configured
credentials. Strip all configured credential headers before forwarding.
Only the gateway may reach that upstream with this authority.
This is an example deployment policy, not a reserved header name in Rut.

Today [the auth proxy example](../examples/auth-proxy.rut) removes
credentials and replaces client identity fields in a selected match arm.
[The authentication helpers](../examples/middleware/auth.rut) return an
ordinary `Identity`. The current type alone carries no verification evidence.
The proposed check must cover the final forwarded request, including fields
the route never reads.

| Outbound action | Decision under this policy |
| --- | --- |
| Forward unchanged, even after authenticating | Reject. A caller can supply the identity field or omit it. |
| Set the ID from a unique, length-checked request header | Reject. The caller still chooses the principal. |
| Use a literal ID, a manually constructed Identity or a fallback on authentication failure | Reject. None proves a credential-to-account binding. |
| Verify against a key or account ID supplied by the same caller | Reject. The account mapping must come from the configured policy. |
| Replace all occurrences with the verified ID and strip credentials | Allow if the final writer also accepts the bytes and capacity. |
| Append another ID after replacement, including a differently cased field name | Reject. The final field is ambiguous. |

Model the outbound field at each forward site. Start in an unknown state
because the client may have supplied any number of occurrences. Removal
establishes absence. Replacement establishes one value with the replacement's
origin. Append invalidates a singleton guarantee unless absence was proven.
Merge only guarantees shared by every incoming path. A local rejection has
no forward obligation. Recheck the final state after all rewrites, including
implicit forwarding. If a path cannot be analyzed, keep it out of the
protected profile until a runtime gate can enforce the same contract.
Apply the same analysis to each credential header, requiring absence
at publication. Removing a header changes only the outbound request.
Verification still reads the original request.

The compiler must recognize a verified result through a checked implementation
or a narrowly defined built-in contract. A function's name, return type or
user assertion cannot grant that privilege. Bind the evidence to the current
request, credential policy and resulting principal. Never infer it from
string equality alone. Until such a verifier exists, the proposed strict
profile must report this case as unsupported.

### What a diagnostic should explain

```text
Cannot forward to the protected backend.
X-Consumer-ID must identify the authenticated principal for this request.
The value came from req.uniqueHeader("X-Consumer-ID").
Uniqueness and byte length were checked. Authentication is missing.
```

Report source locations for the read, lost proof and protected operation
when available. Exclude credential bytes and request values.

## Two boundaries in detail

### SQL injection

For a future SQL client, keep the statement and the bound values separate
through the driver call. The following illustrates a driver contract only.

```text
statement    SELECT id FROM users WHERE name = ?
parameters   [term]
```

A template API could preserve interpolation boundaries during compilation.
Reject a preassembled dynamic statement before it reaches the driver.
A placeholder in a value position accepts data. For a column name or sort
direction, select among fixed statement fragments. A length check or regex
cannot grant permission to supply SQL syntax. Verify the actual driver
receives the same statement for every search term and a separate parameter
containing the original value. See [OWASP SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).

The gateway cannot enforce parameter binding inside an independent upstream
service. That service must enforce the contract at its own database call.

### Buffer overflow

A 64-byte term with a five-byte `user:` prefix needs up to 69 bytes.
A C API requiring a trailing NUL needs 70 and may also require rejecting
embedded NUL. A length-delimited Rut view needs no terminator. Encoding
can expand the output, so the source bound alone cannot justify a copy.

1. Propagate byte intervals through known operations using checked
   arithmetic. For an unknown encoded size, use a bounded writer.
2. At each write, establish `used <= capacity` before computing remaining
   space. Require `needed <= capacity - used` before advancing. Include
   delimiters, framing and terminators in the budget.
3. On failure, abandon the incomplete result. If bytes have already gone
   on the wire, follow the protocol's abort path. Never publish a truncated
   credential or partially constructed header as a valid result.
4. Validate spans at native and JIT boundaries. Length evidence cannot
   keep a borrowed view alive across a wait or buffer reuse.

Build on [range integers](range-integers.md) and
[bounded parsing](bounded-parsing.md). See also
[CWE-120](https://cwe.mitre.org/data/definitions/120.html).

## Compiler rules and limits

- **Provenance.** Mark request payloads, decoded fields, upstream responses
  and external store reads as external by default. Optional binding proves
  presence. Parsing establishes the parser's contract. Neither erases the
  source. Preserve facts by field through helpers, generics and collections.
- **Evidence.** Track facts on immutable values. At a branch join retain
  guarantees common to every path and include all possible origins.
  A default does not erase the external path. Recompute bounds after
  transformations. A validated copy cannot certify the original. A helper
  returning `true` supplies no proof by itself.
- **Confidentiality.** A submitted password is both external and secret.
  Propagate sensitivity through interpolation and serialization. Block
  release to ordinary logs, responses and diagnostics, even after format
  checks. Permit explicit uses such as a configured credential verifier.
- **Enforcement.** Give protected operations explicit contracts. If evidence
  is missing, insert a defined fallible check where the API supports it.
  Otherwise reject the use and identify the source, operation and missing
  fact without printing input bytes. Unknown calls cannot certify results.

For example, a checked conversion to `Int<1...100>` can enforce a page-size
limit after [decimal parsing](language-card.md#decimal-integer-parsing).
A helper returning 20 unconditionally also satisfies the range. If the
policy requires the submitted value, test that input 7 reaches the consumer
as 7 and that 101 never reaches it. Reserve any stronger claim about origin
for a pipeline that binds the exact read, parse and checked result together.

The model covers explicit data flow. It cannot infer omitted business
rules, prove all information flows through branch choices or certify
arbitrary native code. Transparent proxying needs independent protocol
checks even when a route never reads a request field.

## Authority and resource limits

- Prefer configured upstreams. Encode individual path components and
  enforce destination policy at connection time and on every redirect.
  Keep redirect policy for clients separate from outbound connection
  permissions. See [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- Bind authorization to a verified principal, tenant, action, resource and
  validity period. A well-formed ID cannot confer access. Recheck when
  the target or policy changes. See [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).
- Compose nested loop costs and charge retries, decompressed bytes,
  buffered output and concurrent work to explicit budgets. Enforce limits
  before consuming resources. Release reservations on success, failure,
  cancellation and close. Keep shard accounting local. Existing
  [handler verification](user-code-formal-verification.md) covers specific
  control-flow properties. A total request budget remains a separate goal.

## First implementation experiment

Start with an opt-in analysis of query reads, immutable local bindings,
byte-length guards and one bounded output writer. Track facts in HIR,
check them before lowering, and keep runtime capacity checks at external
boundaries. Compare generated code and throughput with equivalent manual
checks. Defer public type syntax until diagnostics and migration costs
have been evaluated on existing routes.

| Experiment | Expected observation |
| --- | --- |
| Missing, repeated, empty and 65-byte search terms | Reject before the writer runs |
| 1 and 64 bytes, including a multibyte boundary | Enforce byte counts exactly |
| Prefix plus 64 bytes, with capacities 68 and 69 | Fail at 68 and succeed at 69 for length-delimited output |
| Replace a guard with an always-true helper or guard a different value | No static proof for the write |
| Join a checked path with an unchecked path | Require a runtime check or reject at the protected operation |
| Cancel during buffered output on epoll and io_uring | No leaked reservation or use of a recycled span |

Use independent expected outcomes. Remove a required check in a test
variant and verify that compilation fails or a boundary test catches the
change. Observe the value delivered and whether the operation ran, since
an HTTP status alone can hide substitution or a partial write.

### Follow-up experiment for authenticated forwarding

Use the existing [JIT tests](../tests/test_jit.cc) as a starting point for
unique credential reads and request header mutations. Add end-to-end cases
for HTTP/1 and the HTTP/2-to-HTTP/1 bridge. Observe the upstream request
and the number of deliveries, including zero on rejection.

- With valid credentials and two client-supplied identity fields, forward
  exactly one verified ID and no credential fields.
- With missing, duplicated or invalid required credentials, never forward.
  Include identical duplicates and differently cased names.
- Replace verification with an always-true helper, substitute an unverified
  field on one branch, or skip replacement on an early forward. Each
  variant must lose the static guarantee.
- Exhaust the mutation budget and cancel before publication. Verify that
  neither path falls back to forwarding the original request. Reuse the
  connection for a different principal and check for stale evidence.

Open questions for review include which existing writer to pilot, how
imported functions expose checked facts, and how to report a missing
bound without forcing annotations into ordinary helpers.
