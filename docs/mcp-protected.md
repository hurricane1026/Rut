# Fixed protected MCP resource

The [example](../examples/mcp-protected.rut) applies OAuth token introspection to
the stateless [MCP product tool](mcp-product.md). It serves protected resource
metadata at `/.well-known/oauth-protected-resource/mcp`. The static document
identifies `https://catalog.example/mcp` as the resource,
`https://auth.example` as its authorization server and `catalog:read` as the
supported scope. Its resource metadata URL is included in each 401 Bearer
challenge. These values and the access policy are fixed example configuration.
The relevant standards are [MCP authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
and [RFC 9728 section 3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3).

The advertised resource and metadata URLs are public HTTPS URLs. The example's
local MCP Host policy accepts only `localhost` or `127.0.0.1`, with an optional
port. A deployment must configure a trusted HTTPS edge for `catalog.example`
that maps the public paths to this listener and rewrites Host to an accepted
loopback value. Restrict direct listener access and trust only that edge. The
example does not derive resource identity from Host or forwarded headers. The
Origin policy and remaining MCP transport limitations are the same as the
product profile.

Each protected GET or POST `/mcp` requires exactly one valid Bearer Authorization
header. Before processing the MCP operation, the gateway sends the token to the
configured verified HTTPS `INTROSPECTION_ENDPOINT` using the distinct service
credential in `INTROSPECTION_AUTH`. Configure `PRODUCT_ENDPOINT` separately for
the product tool. The [introspection contract](oauth-introspection.md) specifies
the form request, endpoint configuration and validator bounds. The fixed
introspection endpoint must be trusted to authenticate tokens and to supply
correct metadata. There is no local allow cache or retry.

The response must have HTTP 200, a single JSON Content-Type, safe connection
headers and valid JSON. The existing introspection validator requires exact
Boolean active true, an unexpired integer `exp`, and an `aud` containing exactly
the expected resource value as one audience. It validates optional timing,
scope and token-type metadata as described in the introspection contract. This
example additionally requires exact `iss` equal to `https://auth.example` and
exact scope membership for `catalog:read`. Missing or invalid credentials and
invalid token metadata return 401 with the resource metadata challenge. A valid
token lacking the required scope returns 403 with an insufficient-scope Bearer
challenge. Introspection transport, response or service failures return 503.
No product call occurs before a successful authorization decision.

The incoming token is sent only to the introspection service in its form body.
The introspection service credential is separate and is never copied from the
client. Neither credential nor client cookies are forwarded to the product
service or returned to the caller. Protect `INTROSPECTION_AUTH`, compiled
artifacts and process memory as secrets. Rotate the credential by loading a new
program and retiring old artifacts and processes. The resource metadata route
is public and does not introspect.

This is a resource server example. It does not issue tokens, host authorization
or token endpoints, register clients, perform login or implement an authorization
server. It does not supply sessions or SSE. Configure a real trusted authorization
server and protect the edge before deployment. Tests use fake credentials and
local TLS fixtures, and do not contact an external authorization server.
