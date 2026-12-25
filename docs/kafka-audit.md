# Fixed Kafka audit event

The [example](../examples/kafka-audit.rut) accepts only `POST /audit` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before any
upstream call. The request body limit is 2 KiB.

The gateway sends a fixed JSON lookup to the verified HTTPS `PRIMARY` endpoint
with a 500 ms timeout. The configured operation must be read-only. The gateway
cannot prove that the upstream POST has no side effects. A successful primary
response must have HTTP 200, one JSON Content-Type, safe connection headers and
a closed object containing the matching `id` and a lowercase ASCII `name` of
one to 32 bytes. Invalid or failed primary responses return 502 without sending
a Kafka record.

Only after a validated primary result, the gateway submits one fixed record to
`KAFKA`, the verified HTTPS REST proxy endpoint configured with path
`/topics/lookup`. The record value contains only `operation` equal to `lookup`
and `upstreamStatus` equal to 200. It contains no request ID, identity,
credentials, query, raw response or arbitrary headers. Client Authorization,
cookies, API keys and trace headers are not copied to either service. The
existing [Kafka REST module](kafka-rest-produce.md) performs the 500 ms produce
call and validates the complete one-record result. A valid result returns the
primary body. A failed or ambiguous produce returns 503 without returning the
primary body. Neither call is retried.

This is one fixed success event rather than a general access log or audit trail.
It does not log rejected or failed requests, identify callers, preserve request
IDs, buffer events or provide background delivery. The primary lookup already
completed when Kafka fails. A timeout or disconnect can happen after the proxy
accepted the record, and a client retry can duplicate the fixed event. There is
no deduplication or exactly-once guarantee. Sequential calls use shared worker
and network capacity and can each take up to their 500 ms deadline. Protect the
listener and configure trusted upstreams before deployment. Tests use local TLS
fixtures and do not contact Kafka or external services.
