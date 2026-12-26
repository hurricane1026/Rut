# Fixed Google Cloud Logging event

The [example](../examples/cloud-logging.rut) accepts only `POST /audit` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before a call.
The request body limit is 2 KiB.

The gateway sends a fixed JSON lookup to the verified HTTPS `PRIMARY` endpoint
with a 500 ms timeout. The configured operation must be read-only. The gateway
cannot establish that the upstream POST has no side effects. A successful
primary must return HTTP 200, a single JSON Content-Type with optional UTF-8
charset, safe connection headers and a closed object containing the matching
`id` and a lowercase ASCII `name` of one to 32 bytes. Invalid or failed primary
responses return 502 and do not trigger a logging call.

After a valid primary response, the gateway sends one fixed Cloud Logging entry
to the verified HTTPS `LOGGING` endpoint at `/v2/entries:write`. It uses
`Authorization: Bearer <token>` from `LOG_TOKEN` and a 500 ms timeout. The
example fixes the log name to `projects/rut-sample/logs/gateway`, the global
resource project to `rut-sample`, and the JSON payload to `operation` equal to
`lookup` and `upstreamStatus` equal to 200. The event contains no request ID,
identity, credentials, query or raw primary response. Client Authorization,
cookies, API keys, trace headers and other incoming headers are not copied.
The token must be a nonempty RFC 6750-style bearer token of at most 1024 ASCII
bytes. It is a separately configured service credential.

The [Cloud Logging entries.write reference](https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/write)
describes the request and an empty successful response. This profile accepts
only HTTP 200 with safe connection headers, no Content-Encoding and either an
empty body or an empty JSON object with a single `application/json` Content-Type
and optional UTF-8 charset. The latter is an additional compatibility case, as
[protobuf Empty](https://protobuf.dev/reference/protobuf/google.protobuf/#empty)
uses `{}` as its JSON representation. Other bodies, duplicate content types,
errors and timeouts return 503. A valid acknowledgement returns the primary
body. Neither call is retried.

The logging response is a synchronous service acknowledgement, not a guarantee
of downstream export or retention. A timeout or disconnect can happen after the
service accepted an entry. Client retries can create duplicates. This example
has no deduplication, persistent queue, asynchronous delivery or exactly-once
guarantee. Both calls use shared worker and network capacity and can each take
up to 500 ms. It does not implement other cloud logging providers.

`LOG_TOKEN` is resolved during compilation or loading and may be embedded in
compiled artifacts or present in process memory. Protect the environment,
artifacts and process as secrets. To rotate it, load a new program and retire
old artifacts and processes. There is no automatic token refresh. Configure a
trusted endpoint and an appropriately scoped credential before deployment.
Tests use only the fake token `test-token` and local TLS fixtures. They do not
contact Google Cloud.
