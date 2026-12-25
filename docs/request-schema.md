# Bounded JSON request validation

[request-schema.rut](../examples/request-schema.rut) composes the reusable
[request_schema.rut](../examples/middleware/request_schema.rut) helpers for a
fixed `POST /orders` route. The route accepts one `Content-Type` field whose
value is exactly `application/json` (case-insensitive), and no
`Content-Encoding` field. Unsupported or duplicate content metadata receives
415. The route limits the request body to 4 KiB; malformed JSON receives 400.
The parser also rejects duplicate decoded object names, including escaped
aliases, and documents exceeding its depth limit.

An order must be an object with exactly `id` and `items`. `id` is a string of
1–32 UTF-8 bytes. `items` is an array of 1–16 objects, each with exactly `sku`
and `qty`. `sku` is a string of 1–32 UTF-8 bytes and `qty` is a JSON integer
from 1 through 100. Decimal and exponent forms, strings and booleans do not
coerce to integers. Missing, null, extra or incorrectly typed fields receive
422. Every item is checked, including the last. A valid request forwards its
original bytes once to the configured backend. The explicit identity
`rawPrefix` target transform selects the existing bounded HTTP/2 request-body
forwarding profile.

The helpers accept JSON pointers and configurable sizes or integer bounds.
`objectSize` and `arraySize` check the container kind before its count, and
required fields do not fall back to the root on lookup failure. The accompanying
tests also compose the helpers for a different object with string, Boolean,
integer and array fields. This example covers a fixed JSON structure; it is not
a general JSON Schema or XML validator. Normal HTTP framing and route body-limit
restrictions still apply, including the default 411 for HTTP/1 chunked requests
and open HTTP/2 requests without Content-Length.
