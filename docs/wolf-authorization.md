# Wolf 0.8.0 access-check profile

The [example](../examples/wolf-auth.rut) uses the native Wolf 0.8.0
`POST /wolf/rbac/access_check` protocol, not the Casbin adapter or the APISIX
`V1#appid#token` wrapper. Its input is exactly one raw Wolf token in the
singleton `X-RBAC-Token` request header; query, cookie and Authorization token
sources are not accepted. It checks one configured `reports-app` and one fixed
`GET /report` operation. A Wolf `401` or `403` denies; transport, malformed
responses and any other error fail closed. Wolf's own authentication,
revocation, resource matching, permissions and policy updates remain authoritative.

The supported reference is Wolf tag `0.8.0`, commit
[`6f8daaa2dd98976a82b15beecb0549f9758d8313`](https://github.com/iGeeky/wolf/tree/6f8daaa2dd98976a82b15beecb0549f9758d8313).
Its [official API](https://github.com/iGeeky/wolf/blob/6f8daaa2dd98976a82b15beecb0549f9758d8313/docs/admin-api.md#permission-checking-interface)
describes the POST body. Its [argument parser](https://github.com/iGeeky/wolf/blob/6f8daaa2dd98976a82b15beecb0549f9758d8313/server/src/util/args-util.js)
uses JSON body arguments for POST, and the
[controller](https://github.com/iGeeky/wolf/blob/6f8daaa2dd98976a82b15beecb0549f9758d8313/server/src/controllers/rbac.js)
requires `action` and `resName`. The request body here is
`{"action":"GET","resName":"/report"}`; the token is explicitly sent in
`x-rbac-token` over verified HTTPS. Configure `WOLF_ENDPOINT` at load time:

```json
{"address":"127.0.0.1","port":9443,"serverName":"wolf.internal","caFile":"/etc/rut/wolf-ca.pem","path":"/wolf/rbac/access_check"}
```

The configured peer must be the intended Wolf service or a trusted TLS
terminator protecting it. No client-selected endpoint, plaintext fallback,
redirect or automatic retry is used. The sample accepts tokens only over inbound TLS.
Use `rut 8443 examples/wolf-auth.rut --tls-cert server.pem --tls-key server-key.pem`.
The sample removes the original token, Authorization and Cookie before
forwarding and replaces `X-Wolf-User` with the checked username. Wolf's
response fields and headers are not copied implicitly. Other client headers
are still forwarded; the upstream must ignore client-supplied identity headers
or the route must explicitly remove every header it treats as identity.

## Same-domain token and application binding

Wolf 0.8.0 takes `appid` from the validated token in preference to request
arguments. A fixed `appID` in the POST body alone therefore cannot bind the
app. Its [token implementation](https://github.com/iGeeky/wolf/blob/6f8daaa2dd98976a82b15beecb0549f9758d8313/server/src/util/token-util.js)
issues a signed JWT with `id`, `username`, `version`, `appid`, `iat` and `exp`;
its lockfile pins `jsonwebtoken` 8.5.1. This profile requires HS256 and uses
`jwtDecode(token, env("WOLF_TOKEN_KEY"), "HS256")`, then checks `appid` equals
`reports-app`, version is exactly 2, id is positive, username nonempty, and
`0 < iat <= now < exp` with `exp > iat`. A clock failure fails closed. This
is stricter than merely accepting every token the server accepts; clock skew,
other algorithms, token versions and alternative token formats are unsupported.
This profile requires a key of 32–4096 bytes and a token of at most 2048 bytes.
Usernames must match `[A-Za-z0-9_.@-]{1,256}` before use in an HTTP header.

After that local check, the same raw token is sent to Wolf for its online token
and permission checks. Only HTTP 200 with a JSON object containing exact
Boolean `ok: true` and a `data.userInfo` whose numeric id and username match
the locally verified JWT permits forwarding. Missing/mistyped data, duplicate
JSON, mismatched identity and failed calls return 503. Local invalid/missing or
wrong-application tokens return 401. Server 401 and 403 remain denials. No
success or error body from Wolf becomes an upstream identity without these
checks. The sample pins one route and application; a different action,
resource or app requires an independently reviewed route/policy configuration.
Query strings on `/report` are forwarded unchanged and are not part of Wolf's
resource selector; use this sample only if all query variants have the same
permission meaning.

**Trust boundary**

 `WOLF_TOKEN_KEY` is Wolf's signing secret. Sharing it gives
the gateway the cryptographic ability to mint tokens and must be limited to the
same Wolf signing trust domain. It is not a verifier-only public key. Treat
configuration, environment, compiled native artifacts, crash dumps and backups
that can contain it as sensitive; rotate Wolf and gateway together. Do not use
this profile across organizations or applications that must not share signing
authority. If sharing is unacceptable, use a trusted external mediator that
verifies the Wolf token and attests its actual app identity; this sample does
not implement that mediator. Rut does not log the token or key as part of this
helper. Wolf 0.8.0's own token verification code can log a complete invalid
token on errors; configure/patch and protect the Wolf logging path before using
real credentials. Avoid emitting raw requests, JWTs or configuration in logs.

## Client address and policy lifecycle

Wolf's controller does not require `clientIP` for the POST access check; the
[access-log code](https://github.com/iGeeky/wolf/blob/6f8daaa2dd98976a82b15beecb0549f9758d8313/server/src/controllers/rbac-pub.js)
reads it for auditing. This sample omits it rather than fabricate a client IP
or trust a client-supplied forwarding header. When access logging is enabled,
Wolf 0.8.0 records the missing value as `undefined`; Wolf audit logs do not
identify the real client for these calls. Do not use this profile when Wolf must audit or make policy based
on the original client address. Rut's `req.remoteAddr` is an IP value; this
profile does not introduce a string conversion or untrusted IP header.

A new decision is made online on every request; there is no gateway allow cache.
The precise propagation and cache lifetime of Wolf user/permission changes are
owned by Wolf and its deployment. No snapshot version, cross-node consistency,
policy administration, login, password change, Wolf OAuth2, APISIX token wrapper
or general dynamic resource mapping is provided.

## Validation and limits

`test_wolf_auth` starts a local independent TLS fixture for the fixed 0.8.0
wire profile, with ephemeral test-only keys and tokens. Native-loaded epoll and
io_uring tests cover valid and invalid local tokens, cross-app rejection before
callout, known/unknown users, allow/deny, online revocation, bad/missing fields,
response identity mismatch, duplicate JSON, transport/timeouts, HTTP/2,
disconnect and late-result recovery. A persistent HTTP/1.1 TLS connection is
also tested across fixture-side token revocation: its next request is denied.
Test logs are checked for the generated
key and token. The fixture models the contract; it does not run a real Wolf
server, Redis, database or console and does not establish compatibility with
other Wolf versions. Existing `test_http_call` supplies further two-backend
cancellation and close-path coverage.

An optional local check can set `RUT_WOLF_NODE_ORACLE` to the absolute path of a
separately installed `jsonwebtoken@8.5.1` package and run `test_wolf_auth.py`.
The test signs a fresh synthetic token using that release and submits it through
Rut and the local fixture. It neither prints the token nor adds Node or npm to
the runtime, normal build or CI dependencies. This checks the issuer format,
not a live Wolf server deployment.
