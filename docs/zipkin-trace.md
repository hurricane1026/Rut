# Fixed W3C and Zipkin tracing

The [example](../examples/zipkin-trace.rut) accepts only `POST /trace` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings and invalid bodies are rejected. The body limit is 2 KiB. It sends
a fixed lookup request to the verified HTTPS `PRIMARY` endpoint and returns only
a validated primary response. The fixed `ZIP` endpoint is a verified HTTPS
Zipkin v2 collector path such as `/api/v2/spans`.

The example accepts one `traceparent` in the exact lowercase version `00` format
from [W3C Trace Context](https://www.w3.org/TR/trace-context/). A valid trace ID
and parent ID must both be nonzero. It retains the trace ID and creates a fresh
nonzero child span ID. It propagates the sampled bit as `01` or `00` and clears
other flag bits. Missing, duplicate, malformed, unsupported-version and
all-zero IDs produce a fresh nonzero trace and child with flag `00`. It does not
propagate `tracestate` or `baggage`. Entropy, clock or request construction
failure can reject before the primary call.

Only a valid incoming sampled context triggers export. This is a trusted-entry
profile, so a trusted edge must strip or control client-provided `traceparent`
and enforce an appropriate sampling and rate policy. The gateway does not
independently limit sampling. An untrusted caller able to set the sampled bit can
cause an export on every request and increase load and latency. A fresh context
is never sampled by this example.

For sampled requests, the gateway sends one JSON span in an array to ZIP after
the primary call. The span contains the trace ID, new span ID, original parent
ID, fixed name `lookup`, kind `CLIENT`, fixed local service name `rut` and a
Unix timestamp in microseconds with whole-second precision. It has no duration,
request body, credentials, cookies, query, baggage or arbitrary headers. The
primary receives only the fixed JSON lookup body, Content-Type and generated
traceparent. The collector receives the fixed span fields and explicit JSON
headers. Both destinations are fixed configuration. No client Authorization,
cookies, API keys or identity headers are copied.

The primary and export calls each have a 500 ms timeout and execute sequentially.
The gateway waits for the export attempt before returning. Export failure,
including an unexpected status, disconnect or timeout, does not change the
primary result. A failed or malformed primary returns 502, and a sampled span
may still be attempted. The call path consumes shared worker and network
resources and can add up to the export deadline to latency. There is no batch
queue, retry, export success metric, independent sampling, B3, OTLP or general
tracing implementation. The [Zipkin v2 API](https://github.com/openzipkin/zipkin-api/blob/master/zipkin2-api.yaml)
defines the collector's span format. Tests use local TLS fixtures and do not
contact an external collector.
