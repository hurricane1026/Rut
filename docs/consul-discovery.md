# Fixed Consul discovery

The [example](../examples/consul-discovery.rut) accepts `POST /lookup` with a
closed JSON object containing an `id` string of one to four ASCII digits. It
requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, duplicate fields and invalid input are rejected before a call.
The request body limit is 2 KiB.

Each valid request makes a verified HTTPS GET to the fixed `CONSUL` endpoint at
`/v1/health/service/lookup?passing=true`, with a 500 ms timeout and an
`X-Consul-Token` from `ACL_TOKEN`. The token must contain 1 to 1024 ASCII
letters, digits, `.`, `_`, `~` or `-`. Client credentials, cookies and
caller-provided Consul headers are excluded. The [Consul health API](https://developer.hashicorp.com/consul/api-docs/health)
describes the service query and `passing` filter.

The response must be HTTP 200 with one JSON Content-Type and safe connection
headers. Presence of `X-Consul-Results-Filtered-By-ACLs` rejects the response,
including a false value. The body must contain one or two service rows. Each
accepted row has `Service.Service` equal to `lookup`, ID `a` or `b`, and an
address and port matching the corresponding fixed `PRIMARY` or `SECOND` JSON
configuration. Each row’s matching configuration must explicitly specify a
nonempty address and an integer port from 1 through 65535. TLS server name, CA, path and actual
connection endpoint come from that fixed configuration. Consul data cannot select
a new URL, certificate authority or host identity.

Each row must contain one passing service check with matching service ID and
name. A second check may be the passing `serfHealth` node check with an empty
service ID. The two checks may appear in either order. One valid row selects its
matching endpoint. Two rows must contain one valid `a` and one valid `b`, and
`a` is selected. Empty, duplicate, unknown, unhealthy, mismatched, filtered,
malformed or failed responses return 503 without a business call.

The selected fixed endpoint receives one JSON lookup with a 500 ms timeout. Its
HTTP 200 JSON response must contain exactly the requested `id` and a lowercase
ASCII `name` of one to 32 bytes. Invalid or failed responses return 502. There is
no retry or replay to the other endpoint after selection. Client credentials and
the Consul token are excluded from the business request.

`ACL_TOKEN` is resolved during compilation or loading and may be embedded in
compiled artifacts or present in process memory. Protect the environment,
artifacts and process as secrets. Rotate by loading a new program and retiring
old artifacts and processes. Configure a trusted Consul service, appropriately
scoped token and trusted fixed endpoints before deployment. This profile queries
per request and provides no dynamic endpoints, local cache, background refresh,
load balancing or general registry client. A passing result reflects the
registry's observation at query time. Tests use a fake token and local TLS
fixtures without contacting an external registry.
