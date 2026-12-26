# Fixed MCP tool aggregation

The [example](../examples/mcp-aggregate.rut) exposes the same bounded stateless
JSON-RPC HTTP profile as the [MCP product example](mcp-product.md). It lists two
static tools named `catalog_lookup` and `stock_lookup`. Each takes exactly one
`id` argument containing one to 32 ASCII letters, digits, underscores or
hyphens. A call selects only its configured upstream. No discovery, dynamic
registration or cross-upstream fanout takes place.

Configure `PRODUCT_ENDPOINT` and `SECOND_ENDPOINT` as fixed verified HTTPS
`httpCall` endpoints. Every tool invocation performs a fresh MCP initialize,
`notifications/initialized` and `tools/call` sequence with protocol version
`2025-06-18`. The downstream name maps to the fixed upstream tool name `lookup`.
Each request has a 1000 ms timeout. The initialized notification must receive
an empty HTTP 202. All three responses must have safe HTTP framing and headers
and no `MCP-Session-Id`. Initialize must return a matching JSON-RPC ID, the
expected protocol version, a tools capability and a closed serverInfo with
nonempty bounded name and version. Calls require a matching JSON-RPC ID and one
closed text content item of at most 256 UTF-8 bytes. A result may omit `isError`
or set it to Boolean false. Other values fail closed.

Any invalid response, session identifier, failed handshake, timeout or tool
failure returns a generic `isError` tool result. The gateway does not retry,
forward an upstream error body or fall back to the other upstream. Client
credentials, cookies and arbitrary headers are not forwarded. Repeating the
handshake on every invocation costs three upstream requests and the gateway does
not cache or share a session. The fixed upstreams must support this stateless
profile. An endpoint that requires a session is rejected.

The profile provides no per-tool counters, timing metrics, structured audit log
or distributed traces. HTTP status alone cannot distinguish the two tool names
or failure stages. Operators needing tool-level observability must instrument a
trusted upstream or add an explicit bounded telemetry mechanism. The example has
no general MCP session proxy, SSE, pagination, authentication, authorization or
dynamic tool aggregation. Protect the listener and apply access controls before
deployment. Tests use local TLS fixtures and do not contact external services.
