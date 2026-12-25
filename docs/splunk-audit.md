# Fixed Splunk HEC audit event

The [example](../examples/splunk-audit.rut) accepts only `POST /audit` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid bodies are rejected. The request
body limit is 2 KiB.

The gateway sends a fixed JSON lookup to the verified HTTPS `PRIMARY` endpoint
with a 500 ms timeout. This is a POST to a configured service that must be
read-only. The gateway cannot enforce that service's side-effect behavior. A
successful response must have HTTP 200, one JSON Content-Type, safe connection
headers and a closed object containing the matching `id` and a lowercase ASCII
`name` of one to 32 bytes. Invalid or failed primary responses return 502 and do
not trigger an audit event.

After a successful primary response, the gateway submits exactly one fixed event
to the verified HTTPS `HEC` endpoint, typically `/services/collector/event`,
with a 500 ms timeout. The envelope contains `source` equal to `rut`,
`sourcetype` equal to `rut:lookup` and an event containing only `operation`
equal to `lookup` and `upstreamStatus` equal to 200. It contains no request ID,
query, identity, client credentials or arbitrary headers. The HEC request uses
`Authorization: Splunk <token>` from `HEC_TOKEN`. The token must contain 1 to
128 ASCII letters, digits, underscores or hyphens. Client credentials and
cookies are not copied to either destination.

The HEC response must have HTTP 200, one `application/json` Content-Type with
optional `charset=utf-8`, safe connection headers and a closed JSON object with
exactly integer `code` 0 and string `text` equal to `Success`. The same media
type rule applies to the primary. A valid HEC response allows the primary body
to be returned. Invalid configuration, a malformed acknowledgement, service
failure or timeout returns 503. The gateway does not retry. The
[Splunk HEC troubleshooting reference](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-data-with-http-event-collector/troubleshoot-http-event-collector)
describes HEC response codes.

This checks the synchronous HEC response and does not request or poll indexer
acknowledgement. It does not prove that an event was indexed or durably stored.
A timeout or disconnect can occur after HEC received an event. A client retry can
therefore produce another event, and the fixed event has no deduplication ID.
This example provides no exactly-once guarantee, durable queue or background
retry. The synchronous call consumes a shared worker slot and can add up to its
500 ms deadline to response latency.

`HEC_TOKEN` is resolved during compilation or loading and can be embedded in
compiled artifacts or present in process memory. Protect the environment,
artifacts and process as secrets. Rotate by loading a new program and retiring
old artifacts and processes. Configure trusted endpoints and protect the listener
before deployment. Tests use a fake token and local TLS fixtures and do not
contact Splunk.
