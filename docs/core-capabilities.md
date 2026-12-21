# Core Capabilities

Rut should keep the gateway capabilities needed for production, but each
capability needs one canonical syntax and one verifier-visible meaning.

The pinned `main` baseline for the current capability audit is
`0d7649160` (through `#1475`). It includes the merged S1.2/S1.3 primitive
batches (`#1380`/`#1381`/`#1383`/`#1387`/`#1389`/`#1391`/`#1392`), S2.1a/S2.1b
HTTP callout composition and two-arm `wait any` races (`#1395`/`#1396`),
checked/range-bounded integers and on-demand `i64->i128` width selection
(`#1394`/`#1401`/`#1466`), bounded enterprise auth/session profiles
(`#1404`/`#1408`/`#1411`/`#1416`/`#1417`/`#1420`/`#1427`), and streaming HTTP
response compression (`#1467`/`#1468`). These additions do not make the whole M1
surface or the 140-item compatibility map complete.

## Core Surface

The stable core surface should prioritize features that lower directly to a
route automaton:

- route matching,
- domain-typed request inspection,
- `let` and handler-local `var`,
- `guard`, `if`, and `match`,
- terminal `return`,
- terminal `return forward(upstream, load_balance: .roundRobin)`,
- explicit `wait(...)` and `wait any { ... }`,
- route `chain` `before` (and header-only `after`) handler steps,
- bounded per-shard state.

## Async Boundaries

Rut code may look sequential, but every operation that can suspend must be
visible at the source boundary.

Canonical core forms:

```rut
return forward(api, load_balance: .roundRobin)

let ev = wait(downstream.recv())

wait any {
    downstream.recv() => { return 204 }
    timer(2000) => { return 408 }
}
```

Non-terminal concurrent work such as `submit`, detached work such as `fire`, and
one-off outbound HTTP calls are required capabilities, but they should share the
same explicit async discipline before they are treated as stable core syntax.
They must produce verifier-visible operations, replay events, and fail-closed
paths.

S2.1a (`#1395`) and S2.1b (`#1396`) are merged: bounded sequential `httpCall`
composition inside handler-local `var`/range loops (dynamic budget of 16
semantic `httpCall` invocations per request, independent of the static combined
HTTP/network limit of 16 and loop limit of 1024; the 17th call returns
bounded-capacity JSON without submitting network work) and bounded two-arm HTTP
callout races in `wait any`. Generalized multi-handle `submit`/parallel fanout,
callback mixing, and non-blocking `fire` remain future, unimplemented forms.

## Optional And Fallback

Rut Core should prefer named fallback over symbolic optional chaining:

```rut
let page = req.query("page").or("1")

guard let user = req.body(User) else {
    return 400
}
```

The symbolic forms `?.` and `??` are deprecated and intentionally unsupported.
Use named fallback such as `.or(default)`, `guard let`, or `match` instead.

`any` and `all` should be reserved for race/concurrency meanings, not ordinary
optional fallback.

## State Consistency

The first stable state model should be the smallest useful production set:

- per-shard bounded state for fast local decisions,
- one exact mode for request-visible consistency when needed.

Additional modes such as broadcast notification, targeted notification, or
external backing stores should be added only when their ordering, failure,
replay, and verifier semantics are explicit.

## Handler Chains

Decorator-style middleware is too flexible for Rut Core because binding,
ordering, return-value conventions, and execution timing are not obvious from a
route entry. Core middleware should use explicit chains instead:

```rut
chain secure_upload {
    before decode_body(req) else 400
    before require_auth(req) else 401
}

route {
    use chain secure_upload

    POST "/data" {
        return 204
    }
}
```

The implemented chain boundary is `before` handler (fail-closed gating) plus
header-only `after` mutations (`set`/`add`/`remove` on direct and forwarded
routes without `wait` or `for`). Full buffered response body/status `after`
steps remain pending until a stream-owned `Response` exists. Group chains and
entry chains compose in source order.

See [chains.md](chains.md) for the current design direction.

## AI-First Single Canonical Surface

Rut optimizes for AI code generation rather than human shorthand:
- One canonical syntax per capability; avoid duplicate sugar or alternate forms.
- Keep the C++23 runtime minimal and orthogonal (freestanding, zero heap on hot
  paths, verified under `safecpp` AST/UAF gates); express gateway policies in
  `.rut` modules.
- See [kong-plan.md](kong-plan.md) and [kong-mapping.md](kong-mapping.md) for
  the converged roadmap and 140-item status ledger.

## Deferred Risks

The current decorator design has two known risks:

- execution order is not yet a strict first-instruction guard chain,
- magic request binding through a parameter named `req` can be shadowed.

These are not blockers for compatibility, but decorators should not become
stable core syntax unless they can mechanically lower to the same chain model
without adding hidden ordering or binding rules.
