# RS256 issuance and controlled reissue

`jwtIssueRs256(policy, subject, timeoutMs)` issues a fixed-profile RS256 JWT.
`jwtReissueRs256(policy, sourceToken, timeoutMs)` authenticates a source token
and issues a new one under a separate target policy. Both return `str?`; nil
means the request could not be completed. They do not create a login endpoint
or authenticate the subject supplied to direct issuance. Call direct issuance
only after an application has authenticated and authorized that subject.

The compile-time `policy` is an exact JSON object with `issuer`, `audience`,
`kid`, `scope`, and integer `ttl` fields. Issuer and audience are nonempty
valid UTF-8 strings without controls, each at most 1024 bytes; kid is 1–128
visible ASCII bytes. Scope is a nonempty OAuth scope list of at most 1024 bytes
separated by single spaces, and TTL is 1–86400 seconds. The complete policy
is bounded to 8192 bytes, and output to 14000 bytes. Reissue also requires
`source`, an [RS256 verifier policy](jwt-access-profile.md) object with an explicit nonempty `requiredType`.

```swift
let pending = jwtReissueRs256(env("REISSUE_POLICY"), sourceToken, 1000)
guard let token = pending else { return 503 }
```

The [reissue example](../examples/jwt-rs256-reissue.rut) requires a TLS
connection and returns the token with `Cache-Control: no-store`. For example,
run it as `rut 8443 examples/jwt-rs256-reissue.rut --tls-cert CERT --tls-key
TLS_KEY --jwt-signing-key-file SIGNING_KEY --jwt-signing-key-id ID`. Configure
source and target policies as trusted deployment configuration, not request
values. The source verifier enforces its approved keys, signature,
protected type, issuer, audience, timestamps and existing revocation and remote
JWKS freshness policy at submission. Revocation and JWKS freshness are a
submission-time snapshot; while signing, the gateway rechecks only the clock,
source-capped expiry and request deadline. Reissue requires a positive `iat`
and limits source age and lifetime to 86400 seconds. It rejects any `cnf` member, requires the source
to contain every target scope, and copies only `sub`. Target issuer, audience,
kid and scope come from trusted policy; `jti` is a new random UUID. Target
expiry is the earlier of the configured TTL and source expiry. Both monotonic
deadline and realtime expiry are checked before publishing the signed result.
A source token with proof-of-possession binding is unsupported by this profile.

Start `rut` with `--jwt-signing-key-file PATH --jwt-signing-key-id ID`. The
file must be a regular, owner-only file owned by the effective user; a symlink
at the final path component, encrypted keys and files over 16 KiB are rejected. The key must be an RSA
private key of 2048–4096 bits with exponent 65537. It is loaded once before
shards start and retained immutably by their workers. `ID` must match the
trusted policy's `kid`. Private material and the path are not part of the Rut
native artifact. Online private-key reload is not supported; replace the
process to rotate it, and arrange verifier key overlap separately.

Each shard has eight bounded worker slots. Work copies its signing input, uses
OpenSSL on the worker thread and clears its slots after consumption or
cancellation. No private-key operation runs on the shard. Output belongs to the
request arena. The calls use the HTTP-call continuation budget: at most 16
resumable calls per route execution, a literal timeout of 1–60000 milliseconds,
and no explicit `wait` in the same handler. Connection close and HTTP/2 stream
reset cancel pending work; a running signature is discarded after completion.
Queue exhaustion, missing signer, policy mismatch, invalid source, timeout,
clock failure and output allocation failure return nil. There is no implicit
retry or key fallback.

The result is a compact JWT with protected `alg=RS256`, `typ=JWT`, `kid` and
exactly `sub`, `iss`, `aud`, `jti`, `scope`, `iat` and `exp` claims. Issuance
does not provide revocation, a token endpoint, or resource-server policy. Use
TLS for delivery and independently verify signature, issuer, audience, time
and authorization when accepting the result.
