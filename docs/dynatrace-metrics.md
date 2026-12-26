# Fixed Dynatrace metric

The [example](../examples/dynatrace-metrics.rut) accepts `POST /audit` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before a call.
The request body limit is 2 KiB.

The gateway sends one JSON lookup to the verified HTTPS `PRIMARY` endpoint with
a 500 ms timeout. The configured operation must be read-only. Its response must
be HTTP 200 with a single JSON Content-Type and a closed object containing the
matching `id` and a lowercase ASCII `name` of one to 32 bytes. Invalid or failed
primary responses return 502 and cause no metric call. The service owns its
operation semantics and the gateway cannot independently prove it has no side
effects.

After a validated primary response, the gateway sends the fixed text line
`rut.lookup.validated.count,operation=lookup count,delta=1` to the verified HTTPS
`METRICS` endpoint at `/api/v2/metrics/ingest`. It uses `Content-Type:
text/plain`, `Authorization: Api-Token <token>` from `DT_TOKEN` and a 500 ms
timeout. The token is nonempty, at most 1024 ASCII bytes and limited to letters,
digits, `.`, `_`, `~` and `-`. The metric contains no request ID, credentials,
identity, query or response data. Client Authorization, cookies, API keys,
trace headers and other incoming headers are excluded from both calls. The
[Dynatrace ingest API](https://docs.dynatrace.com/latest/reference/api-environment-v2/metrics/metrics-ingest-post)
and [metric ingestion protocol](https://docs.dynatrace.com/latest/ingest/extend-dynatrace/extend-metrics/metric-ingestion-protocol)
describe the endpoint and line format.

The metrics response must be HTTP 202 with one JSON Content-Type, safe connection
headers and a closed JSON object containing integer `linesOk` equal to 1,
integer `linesInvalid` equal to 0 and optional `error` and `warnings` fields
that must be absent or JSON `null`. Any non-null `error` or `warnings`,
additional field, malformed response, timeout or service failure returns 503. A
valid acknowledgement returns the validated primary body. Neither call is
retried. Dynatrace describes
202 as accepted for background processing. A timeout can happen after acceptance
and a client retry can increase the counter again. This synchronous profile has
no deduplication, durable queue, batching or exactly-once guarantee. Both calls
consume shared worker and network capacity and can each take up to 500 ms.

`DT_TOKEN` is resolved during compilation or loading and may be embedded in
compiled artifacts or present in process memory. Protect the environment,
artifacts and process as secrets. Rotate by loading a new program and retiring
old artifacts and processes. Configure a trusted metrics endpoint and a token with
the required ingest scope, and protect the listener before deployment. This fixed
metric is a bounded example of external reporting. General APM, other vendors and
background export remain outside its scope. Tests use only the fake token `test`
and local TLS fixtures without contacting Dynatrace.
