# Fixed MCP product tool

The [example](../examples/mcp-product.rut) exposes a bounded stateless subset of
MCP protocol version `2025-06-18` through HTTP POST `/mcp`. It uses JSON-RPC
JSON responses and supports `initialize`, `notifications/initialized`, `ping`,
`tools/list` and `tools/call`. The protocol references are the MCP
[transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports),
[lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)
and [tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
specifications. This is a narrow profile, not a complete MCP server.

The listener accepts Host `localhost` or `127.0.0.1` with an optional numeric
port. Origin may be absent or exactly `https://app.example`. Both are fixed
example policy and must be adapted to the deployment. GET `/mcp` returns 405.
POST requires one `Content-Type` of `application/json`, optionally with UTF-8
charset, no Content-Encoding and one Accept field listing both
`application/json` and `text/event-stream`. The request body limit is 4 KiB.
The server only emits JSON and never opens an SSE stream. Initialize accepts
no protocol-version header or the supported version. Other requests require
exactly one `MCP-Protocol-Version` with value `2025-06-18`.

Requests are single closed JSON-RPC objects with `jsonrpc`, `method`, an ID and
optional object `params`. IDs are strings of at most 128 UTF-8 bytes or signed
integers. Null, Boolean, fractional and container IDs are rejected. The sole
notification is `notifications/initialized`, which has no ID and may have empty
object params. It receives an empty HTTP 202 with `Cache-Control: no-store`.
Malformed JSON or envelopes return HTTP 400. Unknown methods return JSON-RPC
`-32601`. Invalid supported-method parameters return `-32602`. Initialize requires
exactly protocolVersion, capabilities and clientInfo. ClientInfo contains only
nonempty name and version. The requested protocol version can differ and the
server returns `2025-06-18`. Ping and tools/list accept no params or an empty
object. No cursor is issued or accepted, including unknown cursors.

The single static tool `product_lookup` accepts exactly one `id` argument from
one to 32 ASCII letters, digits, underscores or hyphens. It sends a JSON POST
containing only that ID to the fixed verified HTTPS `PRODUCT_ENDPOINT` with a
1000 ms timeout. Client credentials and headers are not forwarded. A successful
upstream response must have HTTP 200, one JSON Content-Type, safe connection
headers and a closed JSON object with the requested `id` and a nonempty `name`
of at most 256 UTF-8 bytes. The tool returns the name as text content. Invalid
responses and transport failures produce a generic `isError` tool result without
publishing the upstream body. No retry is made.

The server does not track initialization or sessions. It does not support SSE,
server notifications, pagination, arbitrary tool registration, authentication
or per-user authorization. Origin and Host checks do not authenticate clients.
The tool exposes public data and the upstream must be trusted. Protect the
listener and implement appropriate access controls before deployment. The tests
use local verified TLS fixtures and do not contact an external product service.
