# Core Capabilities

Rut should keep the gateway capabilities needed for production, but each
capability needs one canonical syntax and one verifier-visible meaning.

The pinned `main` baseline for the current capability audit is
`cf0b5ae6b3b062da1b7608bc67d5deb12bb7a4e3`. It includes the merged S1.2
primitive batches (#1380/#1381/#1383/#1387), indexed reads and timer loop
control (#1389/#1391), and FNV builtins (#1392). These additions do not make
the whole M1 surface or the 140-item compatibility map complete.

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

The next proposed S2.1a slice is narrower: bounded sequential `httpCall`
composition using the existing canonical syntax and loop model. Its observable
contract must cover different bounded request inputs per iteration, an immutable
inbound `frame->request` snapshot, zero-trip loops, pending-resume without
replay, response consumption, failure short-circuit, and cancellation on both
backends. The dynamic per-request HTTP budget applies only to `httpCall` and is
16 semantic invocations per request, including immediate invalid/capacity/
transport outcomes; pending repoll is not charged. It is independent of the
unchanged static combined HTTP/network limit (16), loop limit (1024), and
network-client semantics. The seventeenth call returns bounded-capacity JSON
without submitting worker/network work; only arena-copy allocation failure is
`nil`. `submit`, parallel fanout, `wait any`, and callback mixing remain future,
unimplemented forms.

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

The implemented chain boundary supports `before` steps and `Response`-header
`after` steps (`set`/`add`/`remove` on direct and forwarded routes without
`wait` or `for`). More precise sequencing belongs inside the handler body.
`before` steps may fail closed with an explicit status. Full buffered
body/status `after` lowering remains pending until a stream-owned `Response`
exists. Group chains and entry chains compose in source order.

See [chains.md](chains.md) for the current design direction.

## Deferred Risks

The current decorator design has two known risks:

- execution order is not yet a strict first-instruction guard chain,
- magic request binding through a parameter named `req` can be shadowed.

These are not blockers for compatibility, but decorators should not become
stable core syntax unless they can mechanically lower to the same chain model
without adding hidden ordering or binding rules.

## AI-First Single Canonical Surface

Rut's primary authors are AI agents rather than humans typing by hand.
Explicit, slightly verbose code is acceptable and preferred over multiple
equivalent idioms or convenience syntax.

Therefore, each gateway capability should have **one canonical form** in the
language and runtime:

- Prefer plain typed built-in functions over dedicated syntax sugar (no
  dedicated `post http://... { ... }` grammar, no numeric/size literal
  variants, no `as` cast sugar).
- Prefer connection-scoped automatic resource cleanup over general `defer`
  syntax so disconnect/cancel paths cannot leak sockets or concurrency leases.
- Prefer bounded indexed reads / existing `HeaderAll` / `QueryAll` /
  `json.count`+`at` plus one bounded integer loop over introducing
  unbounded dynamic collections on the hot path.
- Keep route declarations flat (`route METHOD "/path"`, optional `host:` when
  indexed) and express header/query/expression routing with ordinary `if`,
  `guard`, and `match` inside handlers instead of nested route-group DSLs.
- Expose irreducible runtime primitives (such as explicit `backend: idx`
  selection, strict bounded state tables, and async `httpCall`/`fire`/`tcp`)
  rather than adding competing C++ algorithms or per-plugin runtime features.

See [kong-plan.md](kong-plan.md) for the converged development plan and
progress tracker derived from this rule.
