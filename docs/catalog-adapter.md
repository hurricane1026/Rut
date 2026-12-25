# Fixed REST and GraphQL Product adapter

[catalog-adapter.rut](../examples/catalog-adapter.rut) composes the
[catalog_adapter.rut](../examples/middleware/catalog_adapter.rut) helpers for
one fixed Product operation in each direction. `GRAPH_ORIGIN` and `REST_ORIGIN`
are separate deployment-owned [`httpCall` TLS policies](language-card.md#composable-https-calls).
Each policy fixes the address, port, verified server name, CA and upstream path.
The example sends POST requests to these fixed paths and never forwards client
credentials or other client headers.

`GET /products/:id` accepts an ID of 1–32 ASCII letters, digits, underscores or
hyphens. The raw path must match exactly, without a query string. It sends a
JSON GraphQL request whose `operationName` is `Product`, whose variables object
contains only that ID. Its query must match the following operation.

```graphql
query Product($id:ID!){product(id:$id){id name}}
```

A valid GraphQL `200` response has exactly `data.product`. The product is either
null or a closed object with `id` and `name`. Its ID must equal the requested ID
and its name must contain 1–256 UTF-8 bytes. A valid object becomes a REST JSON
200. A valid `product: null` becomes REST 404. Any GraphQL `errors` member,
including alongside data, causes 502.

`POST /graphql` accepts a closed JSON object containing exactly `query`,
`operationName` and `variables`. The query must be the exact text above and
`operationName` must be `Product`. Variables must be a closed object with only
one string `id` satisfying the same ID rule. The route requires exactly one
`application/json` Content-Type without parameters, no Content-Encoding, no
query string and a body at most 2 KiB. It sends the fixed REST lookup endpoint a
JSON POST containing only `{"id": "..."}`. A valid REST 200 product becomes
`{"data":{"product": ...}}`. A REST 404 maps to a null product only when its
JSON body is exactly `{"code":"NOT_FOUND","id":"..."}` and its ID matches
the request. An infrastructure 404 or a wrong-ID witness is a 502.

Both callouts require a completed exchange with the expected status, exactly
one `application/json` Content-Type without parameters and no Content-Encoding.
Connection may be absent or contain a single `close` or `keep-alive` value.
Proxy-Connection, repeated Connection fields and other connection tokens are
rejected. Source JSON is limited to 2048 bytes and must pass the closed-shape
checks. The `httpCall` UTF-8 envelope has its separate 8192-byte limit, including
headers and escaped body. The adapter returns 502 on invalid source status,
headers, framing, JSON, ID binding, TLS failure, timeout or resource failure.
It does not return upstream errors, headers or bodies on these failures. Each
callout is made at most once, with a 1000 ms deadline and no retry.
Failure to construct the local callout message returns 503 before contacting
the endpoint.

Successful JSON 200 responses carry `Content-Type: application/json` and
`Cache-Control: no-store`. Local request errors return 400 for malformed JSON or
an invalid raw path, 415 for unsupported content metadata, 422 for invalid
GraphQL shape or values, and 413 for an oversized declared GraphQL body.
Unmatched routes and methods return 404. Default HTTP/1 chunked requests and
open HTTP/2 requests without Content-Length on the limited POST route receive
411. The output JSON is serialized from validated values, so original source
spacing is not retained.

This is a fixed, non-authenticating adapter for one operation and two fixed
endpoints. It does not parse arbitrary GraphQL, resolve aliases or fragments,
perform schema discovery, map arbitrary REST resources, or inspect streaming
responses. Authenticate and authorize clients separately before using it for
protected data.
