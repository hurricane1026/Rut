# Offline OpenAPI request validator generation

[helpers/openapi/convert.py](../helpers/openapi/convert.py) converts a bounded
OpenAPI 3.0.3 JSON subset into ordinary, self-contained `.rut` source. It uses
only the Python standard library and is separate from the runtime.

The default mode validates request bodies and forwards to a loopback upstream.
The separate [`--validate-response` mode](openapi-response.md) uses a fixed
HTTPS callout and validates a bounded JSON response.

These commands generate and run the request-validation example:

```sh
python3 helpers/openapi/convert.py helpers/openapi/fixtures/orders.json \
  --upstream-port 9000 -o /tmp/orders.rut
build/src/rut 8080 /tmp/orders.rut
```

The upstream address is always `127.0.0.1`; the port must be 1–65535 and
defaults to 9000. Without `-o`, validated source is written to stdout. With
`-o`, the helper validates the whole document before atomically replacing the
output. Validation failure writes no source to stdout and leaves an existing
output unchanged. Errors identify the relevant JSON Pointer. Input is UTF-8
JSON of at most 65536 bytes and 64 nesting levels. Duplicate decoded object
names, invalid Unicode and non-standard numeric literals are rejected.

The accepted contract contains only `openapi`, `info` and `paths`. `openapi`
must be `3.0.3`, and `info` contains only nonempty `title` and `version`.
There are one or two static paths with one `post` operation each. Paths use
slash-separated ASCII letters, digits, `_`, `~` and `-`, with no empty segment.
The whole path is at most 63 bytes, each segment at most 62 bytes and the path
at most 31 segments. Placeholders, dot segments, percent escapes, controls and
query strings are rejected. These bounds keep the generated route reachable on
both downstream protocols. The generated handler compares the raw path without
its query to the declared path exactly, because normal route matching is
prefix-based.

Each operation contains only a required `requestBody` and `responses`. The
body has only `application/json` content and one inline schema. The root schema
is an object with `additionalProperties: false` and 1–4 properties, all listed
exactly once in `required`. Property names use an ASCII letter or underscore
followed by up to 31 ASCII letters, digits or underscores. Scalar properties
are `boolean`, `string`, or `integer`. Integers require explicit integral
`minimum` and `maximum` within signed 32-bit range. Strings can optionally have
1–8 distinct enum values containing only ASCII letters, digits, `_`, `.`, `~`
and `-`, each 1–64 bytes. Unconstrained strings have no additional length rule.

At most one root property may be an array. It requires `minItems` and
`maxItems` between 0 and 16, and its items are closed objects with 1–4 required
scalar properties under the same rules. Unknown fields and unsupported OpenAPI
features are rejected, including `$ref`, `parameters`, `security`, `servers`,
compositions, `nullable`, `format`, `pattern`, `minLength` and `maxLength`.
Responses consist of HTTP status keys and nonempty descriptions only. Titles,
versions and descriptions are not inserted into generated code. The converter
checks those response declarations only. Default-mode handlers do not validate
the upstream response status, headers or body.

Generated POST handlers require exactly one `application/json` Content-Type,
without parameters, and no Content-Encoding. They return 415 for unsupported
content metadata, 413 above the 4 KiB body limit, 400 for malformed JSON and
422 for schema violations. JSON integers are strict: `1.0`, `1e0`, strings and
booleans do not coerce to integer values. Objects and all array items are
validated before forwarding the original body once. The identity `rawPrefix`
transform selects the existing bounded HTTP/2 request-body forwarding profile.
Undeclared paths or methods never reach the generated upstream. Unmatched
requests retain the gateway's ordinary fallback response.

The default mode validates request bodies only. Query parameters, authentication,
OpenAPI response bodies and full JSON Schema semantics are outside its scope.
Normal HTTP framing limits apply, including the default 411 for HTTP/1 chunked
requests and open HTTP/2 requests without Content-Length.
