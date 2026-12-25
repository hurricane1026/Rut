# Fixed public availability with Redis

[redis-availability-cache.rut](../examples/redis-availability-cache.rut) serves
one public `GET /availability` response with the exact value `open` or `closed`.
It is not a general gateway cache and must never be used for authorization or
access control. The route rejects query strings, ranges, conditional requests,
representation-changing headers and the common credential headers
`Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`, `X-API-Key`,
`X-Auth-Token` and `X-Access-Token`. It cannot enumerate arbitrary custom
credential fields, so do not deploy it where those fields imply personalized
access. Request headers are never forwarded to the origin. Every response,
including failures, has `Cache-Control: no-store`.

Set `REDIS_ENDPOINT` to a fixed TCP policy and `AVAILABILITY_ORIGIN` to a fixed
verified HTTPS `httpCall` policy before compilation or loading. Both use the
existing [TCP](language-card.md#request-scoped-tcp-and-udp-clients) and
[HTTPS call](language-card.md#composable-https-calls) contracts. The origin path,
address, TLS identity and CA are configuration-owned. Callers cannot select or
supply them. The Redis key is the constant `rut:example:availability:v1`.
Use a dedicated Redis instance for this deployment and restrict who can access
and write it. A shared instance or an untrusted writer able to poison this key
breaks the example's isolation. The TCP policy can enable verified TLS. This
example does not perform Redis AUTH or select a database.

On an exact Redis hit, the gateway returns the value without updating its TTL.
Only an explicit RESP missing result causes a single origin GET. The origin
must return 200 with exactly one `Cache-Control: public, max-age=2` field, no
`Vary`, `Set-Cookie`, `Set-Cookie2`, `Content-Range`, `Content-Encoding` or
`Age` field, and an exact admitted body. This narrow contract grants a fixed
two-second application status window from the Redis write. It is not a general
HTTP freshness calculation. The example does not implement origin revalidation,
stale responses, Vary handling or Purge.

The gateway sends `SET` with `NX EX 2` and publishes the fetched value only
after the `OK` reply. A competing `notSet`, malformed or incomplete reply,
connection error, timeout, unacknowledged write or ineligible origin returns
503 without retry or stale fallback. Existing bounded RESP helpers permit up to
four receive operations per command. Incomplete replies beyond that budget
fail closed. A failed or timed-out write may nevertheless have reached Redis.
A lost acknowledgement does not establish whether the write took effect.
