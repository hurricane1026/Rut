# Fixed legacy MCP HTTP+SSE to stdio example

This Linux loopback example connects one trusted MCP client to one fixed stdio
fixture through the legacy MCP 2024-11-05 HTTP+SSE transport. It consists of
[`mcp-stdio-bridge.rut`](../examples/mcp-stdio-bridge.rut), an independently
managed [Python adapter](../examples/mcp_stdio/bridge.py), and its fixed
[stdio fixture](../examples/mcp_stdio/fixture_server.py). Rut does not spawn
processes. The only tool is `echo_label`, which accepts a bounded public label.

Start the adapter independently, then configure the source's fixed loopback
upstream to its port. The default adapter port is 9000. For a temporary port,
`python3 -I examples/mcp_stdio/bridge.py --port 0` reports the selected port.
Set `MCP_BRIDGE_KEY` to an independently generated high-entropy secret before
loading the Rut program. The default gateway listener and exact Host are
`127.0.0.1:8080`. The secret is embedded in the compiled program; protect the
artifact and avoid logging credentials, request bodies, or session URLs.

The adapter must be accessible only to the gateway in an isolated network or
other equivalent access-control boundary. Loopback alone does not isolate
other local processes. Run the gateway and adapter under separate accounts and
use a supervisor to restart the adapter after each session. The adapter starts
only its fixed fixture with a fixed executable and arguments, no shell and a
minimal environment. Process separation is not a sandbox. Do not substitute an
arbitrary tool server without a separate security design.

The gateway accepts only a unique `X-Bridge-Key`, exact Host, no Origin or
Cookie, and either `GET /sse` with `Accept: text/event-stream` or
`POST /messages?session_id=<32 lowercase hex digits>` with a single JSON
Content-Type and Content-Length, no transfer or content encoding and a 4 KiB
body limit. It removes the bridge key and Authorization before forwarding.
The random session ID correlates the two HTTP connections; it is not an
authentication credential. GET opens the SSE stream and provides the POST
endpoint. The adapter forwards validated JSON-RPC over real stdin and stdout,
with one request in flight and no unbounded queue. A client disconnect or
service failure ends the session and reclaims the fixture. Session idle and
absolute limits are 60 and 300 seconds respectively; one session is allowed
per adapter process.

The local integration test exercises Rut, the adapter and the real stdio
fixture on epoll and io_uring, including early SSE delivery, initialize,
notification, list, call, input rejection and child failure. Optional SDK
coverage uses an already installed `@modelcontextprotocol/sdk` package. Set
`MCP_SDK_ROOT` to its package root and run
`ctest --test-dir build -R '^test_mcp_stdio_bridge_sdk_' --output-on-failure`.
SDK 1.32.0 was checked locally on both Linux backends. Tests do not install
Node packages or add a runtime dependency to Rut.

This migration example has one trusted client and does not implement
Streamable HTTP, OAuth, general MCP servers, multiple sessions or production
process isolation. Prefer the modern MCP transport for new deployments.
