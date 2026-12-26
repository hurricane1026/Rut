# Fixed read-only traffic mirror

The [example](../examples/traffic-mirror.rut) accepts only `POST /mirror` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, extra or duplicate fields and invalid IDs are rejected before
any upstream call. The request body limit is 2 KiB.

Each accepted request submits two parallel verified HTTPS calls using fixed
`PRIMARY` and `MIRROR` endpoint configurations. Both receive the same JSON body
and only explicit `Content-Type` and `Accept` application headers. Client
Authorization, cookies, API keys, trace headers and other incoming headers are
not copied. The transport supplies its own framing and connection headers.
Both calls use POST and must be configured against trusted services whose
operation is read-only. The gateway cannot prove that either upstream is
side-effect-free, so do not use this profile for mutations.

Each call has a 500 ms deadline. The gateway waits for both to finish or time
out, then returns only the validated primary result. A successful primary must
return HTTP 200 with one JSON Content-Type, safe connection headers and a closed
JSON object with the same `id` and a lowercase ASCII `name` of one to 32 bytes.
Invalid or failed primary responses return 502. The mirror response is discarded
and its success, failure or timeout does not become the primary response.
Client disconnect or HTTP/2 stream cancellation cancels pending fanout arms.
Cancellation does not prove that an upstream did not receive or process a
request.

This is a bounded synchronous fanout, so a slow mirror can add up to its
500 ms deadline to downstream latency. Both calls consume shared per-shard
worker slots and network, TLS and upstream capacity. Atomic admission can fail
when capacity is exhausted. There is no separate mirror quota, drop counter,
nonblocking fire-and-forget mode, retry, sampling or generic traffic copying.
The sample does not compare primary and mirror results. Protect the listener and
select trusted endpoints before deployment. Tests use local TLS fixtures and do
not contact external services.
