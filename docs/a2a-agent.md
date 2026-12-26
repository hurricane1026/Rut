# Fixed A2A agent profile

The [example](../examples/a2a-agent.rut) exposes a narrow synchronous JSON-RPC
profile of [A2A v0.3.0](https://a2a-protocol.org/v0.3.0/specification/). Public
GET `/.well-known/agent-card.json` returns a static Agent Card for one public
catalog skill. It advertises `https://catalog.example/a2a`, JSON-RPC, text input
and output, Bearer security, and no streaming or push notifications. The card
contains no Consumer identities or credentials. Its public URL is a fixed
example deployment value and must be mapped to the protected listener by a
trusted HTTPS edge.

POST `/a2a` requires one exact `application/json` Content-Type, no
Content-Encoding and no query string. The body limit is 2 KiB. A singleton Bearer
Authorization header is checked against `AUTH_REGISTRY` using the existing
[Consumer registry](consumer-registry.md). The authenticated credential must
have the exact `agent` group. Missing or invalid credentials return a challenged
401. An authenticated identity without that group returns 403. Explicit
credential group restrictions and disabled records are enforced by the
registry. Authorization precedes JSON-RPC processing and any agent call.

The only supported method is `message/send`. The request is a closed JSON-RPC
2.0 object with a string ID of at most 128 UTF-8 bytes or a signed integer ID,
method and object params. Params contain exactly one user message. A message has
exactly `kind`, `messageId`, `role` and `parts`. Kind must be `message`, role
must be `user`, and messageId is 1 to 64 ASCII letters, digits, underscores or
hyphens. Parts must contain exactly one closed text part with kind `text` and a
nonempty, non-whitespace text of at most 512 UTF-8 bytes. Unknown methods return
JSON-RPC `-32601`. Invalid supported-method params return `-32602`. Malformed
JSON or invalid envelopes return HTTP 400.

The gateway sends the validated JSON-RPC request once to the fixed verified HTTPS
`AGENT_ENDPOINT` with a 1000 ms timeout. The upstream receives the message but
not the client's Authorization, cookies or other client headers. An upstream
response must be HTTP 200 with one JSON Content-Type, safe connection headers
and a closed JSON-RPC result. Its ID must match both the type and value of the
request ID. The result must be a closed `agent` message with the same bounded
single-text-part profile. Invalid, mismatched, failed or timed-out upstream
responses return 502 without publishing their contents. No retry occurs.

The upstream is trusted with the message and receives no authenticated Consumer
identity. This example does not provide upstream per-user authorization. The
registry and compiled artifacts may contain credential material and require
secret handling and explicit rotation. Protect the listener and the edge before
deployment. This profile does not implement general agent discovery, asynchronous
tasks, task IDs, streaming, files, multiple parts, push notifications or general
A2A conformance. Tests use fake registry credentials and local TLS fixtures and
do not contact external agents.
