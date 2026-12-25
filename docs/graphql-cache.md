# Fixed public GraphQL cache

[The example](../examples/graphql-cache.rut) accepts only `POST /graphql` with
no query string, one exact `application/json` Content-Type, no Content-Encoding
and a body limited to 2 KiB. Its closed JSON envelope contains `query`,
`operationName` and `variables`. The sole variable is an `id` of 1–32 ASCII
letters, digits, underscores or hyphens. IDs must be public product identifiers
and must not contain personal or secret data. The only cacheable operation is the
exact document `query ProductAvailability($id:ID!){product(id:$id){id available}}`
with operation name `ProductAvailability`. This is a fixed public operation
profile. It does not parse arbitrary GraphQL documents or use persisted queries.

Requests containing `Authorization`, `Cookie`, `X-API-Key`, `Cache-Control`,
`Pragma` or `Range` are rejected. HTTP/1 requests containing
`Proxy-Authorization` are also rejected. The existing HTTP/2 downgrade removes
`Proxy-Authorization` before the Rut handler sees it, so an HTTP/2 request
carrying that header is handled as anonymous. The field is never sent to the
origin and does not affect the cache key. The endpoint and source must contain
only public data and must not authorize or personalize using this field. The
example forwards no incoming headers to the origin.

A miss issues a fresh POST to fixed verified HTTPS `GRAPH_ENDPOINT` using the
validated envelope. A cacheable response must be HTTP 200 JSON with the exact
object shape `data.product.id` and Boolean `data.product.available`, a matching
ID and no extra fields or GraphQL errors. Its single Cache-Control header must
be exactly `public, max-age=2`. Content encoding, duplicate media or cache
headers, `Vary`, cookies, `Age`, `Content-Range`, `Trailer`, authentication
challenge or authentication-info headers and unsafe connection nominations
are rejected. Invalid or unavailable origin responses return 502 and are never
cached. The response is rebuilt as a canonical JSON object with a downstream
`Cache-Control` value of `no-store`.

Redis key `rut:gql:availability:v1:<id>` contains one of the two canonical
same-ID JSON encodings for a Boolean result. An atomic EVAL checks the exact
value and a remaining TTL in 1–2000 ms. A malformed value, wrong type, missing
expiry, excessive TTL or Redis error returns 503 without an origin call. Hits do
not renew expiry. On a miss, a verified origin result is stored with `SET NX PX
2000`. Concurrent misses can both call the origin. The winner creates the entry
and a losing caller returns its own validated fresh result without changing the
winner. Responses may therefore differ during that race. A failed store returns
503 and may have committed despite a lost Redis reply. No call is retried.

The exact mutation `mutation RecordView($id:ID!){recordView(id:$id){id accepted}}`
with operation name `RecordView` always calls the origin and never reads or
writes Redis. It requires a same-ID response with Boolean `accepted` equal to
true. The source contract must ensure this mutation records a view and does not
change availability. Other changes to availability can remain invisible until
the 2-second TTL expires. There is no mutation-driven invalidation or guarantee
against changes outside this route.

All gateways must share the same trusted Redis primary and key namespace.
`REDIS_ENDPOINT` uses the existing `tcp` endpoint configuration and sends no
Redis authentication command. Protect the endpoint and restrict writers. Redis
loss, eviction, failover or administrative changes affect cache behavior. The
fixed `GRAPH_ENDPOINT` uses verified HTTPS with a 1000 ms timeout. The origin
must provide this public-only contract and enforce any independent protection it
needs. Tests use isolated Redis and local HTTPS fixtures.
