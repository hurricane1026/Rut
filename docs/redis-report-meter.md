# Fixed metered public report

[redis-report-meter.rut](../examples/redis-report-meter.rut) serves one fixed,
non-sensitive read-only `GET /report`. It is not a billing system and must not
be used for financial decisions, user balances, authorization or personal
accounts. The example accepts only the exact source body `report-ok` and never
forwards incoming request credentials to the source. It rejects HEAD, range,
conditional, client-supplied `X-Usage-Units`, body-framing and query variants.
Every route response has `Cache-Control: no-store`.

Set `REPORT_ORIGIN` to a fixed verified [HTTPS call policy](language-card.md#composable-https-calls)
and `REPORT_REDIS_ENDPOINT` to a fixed [TCP policy](language-card.md#request-scoped-tcp-and-udp-clients)
before compilation or loading. Neither endpoint is selected by the request.
The source receives a fixed GET with no caller headers or body. The complete
response must be 200, contain exactly one canonical `X-Usage-Units` decimal
from 1 through 1000, a single `Content-Length: 9` and the exact body above. It
must not contain transfer encoding, trailer, Proxy-Connection, content encoding,
content range, Set-Cookie or Vary. A Connection field may only be a single
`close` or `keep-alive` token, ignoring case, so it cannot nominate the metering
field as hop-by-hop. Invalid, ambiguous, truncated and ineligible responses
fail with 503 before Redis is contacted.

An administrator must pre-provision the fixed Redis key
`rut:example:report:balance:v1` with a canonical decimal integer from 0 through
1000000 and no TTL. Reserve the key exclusively for this service and restrict
other writers. Use a single Redis primary with `noeviction` and suitable network
access controls. The TCP policy can enable verified TLS. This example does not
perform Redis AUTH or select a database.

One single-key EVAL validates the balance and absence of a TTL. It returns 0
without mutation if funds are insufficient, or atomically decrements the
balance and returns 1. Only the exact RESP integer `:1` releases the report.
`:0` returns 429. Missing, corrupt or expiring balances, malformed replies,
timeouts and disconnects return 503. There are no retries, refunds, replica
fencing or failover durability guarantees. The read-only source runs before the
debit. A lost acknowledgement or client cancellation can consume balance
without delivering the report. This fixed `httpCall` profile is not a generic
meter for `forward()` responses.
