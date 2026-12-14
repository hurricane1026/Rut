# Casbin domain-RBAC decision adapter

Rut can use a trusted HTTPS decision adapter for the fixed Casbin model in
[model.conf](../examples/casbin/model.conf). This is a private adapter contract,
not a claim that arbitrary Casbin servers expose this HTTP API. Rut does not
embed Casbin or load policy files. The adapter must actually evaluate the
specified model and securely own its model and policy snapshots.

The request is `(subject, tenant, resource, action)`; the Casbin model names
these `sub, dom, obj, act`. Policy records are `(role, domain, object, action,
effect)` and `g` binds a subject to a role in one domain. The matcher uses
exact, case-sensitive domain, object and action equality and Casbin's `g`.
The effect requires at least one matching `allow` and no matching `deny`.
No matching allow is denial; deny overrides allow. This is the documented
[Casbin domain model](https://casbin.apache.org/docs/rbac-with-domains/) and
[built-in allow-and-deny effect](https://casbin.apache.org/docs/syntax-for-models/).

This bounded profile permits only flat subject-to-role `g` records. Principal
and role names must use disjoint namespaces: Casbin's role manager also treats
identical names as matching. Role hierarchies, domain patterns, wildcard rules,
custom matchers, arbitrary model changes and Wolf RBAC are outside this profile.
The example [v1](../examples/casbin/policy-v1.csv) and
[v2](../examples/casbin/policy-v2.csv) policy files are illustrative snapshots,
not deployed policy management.

## Wire contract and trust

Configure `CASBIN_ENDPOINT` as the existing compile/load-time `httpCall`
policy, for example:

```json
{"address":"127.0.0.1","port":9443,"serverName":"auth.internal","caFile":"/etc/rut/adapter-ca.pem","path":"/casbin/enforce"}
```

The endpoint must serve verified HTTPS under that configured name and CA.
There is no plaintext fallback, redirect, client-certificate support or automatic
service authentication. Restrict access to the adapter and, if required, add
explicit service authentication using the existing callout request facilities;
never pass the downstream credential to the adapter. The adapter, deployment
pipeline and policy source are trusted to enforce this contract. TLS does not
prove that the service evaluated the claimed model or revision.

`casbin.request(subject, tenant, resource, action, revision)` constructs one
JSON POST with six fields: `subject`, `tenant`, `resource`, `action`, `model`
(`domain-rbac-v1`) and `revision`. Values are nonempty UTF-8 strings, bounded
to 256 bytes each except action (64 bytes). JSON serialization handles escaping.
`casbin.requireAllow` requires a completed HTTP 200 response with a JSON object
that echoes all six fields exactly and has an exact Boolean `allow`. The adapter
must capture one immutable model/policy snapshot for the entire evaluation and
return the revision of that same snapshot, never merely echo the requested
version. A mismatch, malformed/missing field, duplicate JSON field, wrong type,
HTTP error, TLS/transport failure, timeout or exhaustion returns 503. A valid
`allow: false` returns 403; only exact `true` after every binding check allows.
No adapter response header or identity is automatically forwarded.

The application must authenticate the subject before making the call and supply
the tenant, resource, action and revision from trusted route policy. Do not use
client identity headers or let a downstream request choose a revision. The
[example](../examples/casbin-auth.rut) verifies an API key, selects fixed
`tenant-a/report/read`, pins `env("CASBIN_POLICY_REVISION")` as the single trusted
revision used for both the call and its response check, strips Authorization and replaces the forwarded identity
header only after an allow. For this sample `/report`, query strings are
forwarded unchanged and are **not** part of the authorization selector; use it
only when the upstream treats every query as the same authorized `report/read`
operation. Bind a stricter route or validate the query if it changes access.

The sample accepts the API key only over inbound TLS. Start the listener
with `rut 8443 examples/casbin-auth.rut --tls-cert server.pem --tls-key server-key.pem`.
The adapter's TLS policy is independent of the listener configuration.

## Policy revisions and failure

Set `CASBIN_POLICY_REVISION` to the intended nonempty immutable revision before
loading the example; it is deployment configuration, not a request parameter.
An empty or invalid value fails closed with 503. To change it, load a new
gateway configuration with the desired value and coordinate the adapter rollout.

A deployment pins an immutable revision per route. Each request calls the
adapter; there is no gateway decision cache or allow fallback. An adapter update
from `policy-v1` to `policy-v2` must publish each immutable snapshot and its
unique revision atomically. A gateway still pinned to v1 rejects a v2 response;
roll out a gateway pinned to v2 or keep serving v1 at the old endpoint during a
coordinated transition. A call already in flight may complete against v1 after
v2 is published, provided it returns the v1 result and revision captured together.
A service that lies about a revision or reuses one for different content breaks
the trust contract; no distributed consensus, stale-response detection across
restarts or policy rollback registry is provided.

## Validation

`test_casbin_auth` runs the shipped Rut helper and example through native-loaded
gateways on epoll and io_uring with a real TLS fixture. An independent, fixed
matrix exercises allow/deny conflict, unknown subjects, tenant isolation,
policy update through the shipped `/report` route, a held old-generation
callout across publication and a separately loaded v2 pin, mismatched
bindings, malformed/duplicate/escaped-alias JSON, HTTP/TLS/timeout errors,
client disconnect, recovery and no forwarding after cancellation. It also sends
a downstream HTTP/2 request. The fixture implements only the flat model above;
it does not launch Casbin or test a deployed adapter. Existing `test_http_call`
adds backend-specific reset/disconnect and callout lifecycle coverage.

An optional separate test runs the same model and hand-specified matrices on
real Casbin Go `v2.100.0`, pinned by `go.mod`/`go.sum`:

```bash
cd tests/fixtures/casbin-oracle && go test -v ./...
```

It may fetch Go modules and is not part of the normal build or CI. It checks
model/fixture semantics, not the wire adapter or other Casbin versions.
