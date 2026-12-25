# Fixed Azure Functions adapter

The [example](../examples/azure-function.rut) accepts `POST /azure` with a closed
JSON object containing an `id` string of one to four ASCII digits. It requires
one exact `application/json` Content-Type and no Content-Encoding. Query strings,
duplicate fields and invalid input are rejected before a call. The request body
limit is 2 KiB.

Configure `AZURE` as a fixed verified HTTPS `httpCall` endpoint with path
`/api/Lookup`. The gateway sends one JSON POST with a 500 ms timeout and an
`x-functions-key` header from `AZ_KEY`. The key must be a nonempty ASCII string
of at most 1024 bytes using letters, digits, `.`, `_`, `~`, `+`, `/`, `-` and
optional trailing `=` padding. Invalid key configuration causes a 502 without a
function call. The caller's Authorization, cookies, API keys, trace headers and
`x-functions-key` are excluded from the upstream request. The
[Azure Functions HTTP trigger reference](https://learn.microsoft.com/en-us/azure/azure-functions/functions-bindings-http-webhook-trigger)
describes function-key authorization.

A valid function response has HTTP 200, a single `application/json` Content-Type
with optional UTF-8 charset, safe connection headers and a closed JSON object
containing the requested `id` and a lowercase ASCII `name` of one to 32 bytes.
The gateway validates and serializes that object before returning it. Unexpected
status, malformed content, mismatched ID, unsafe headers, disconnect and timeout
return 502. The request is sent once with no automatic retry. A timeout can occur
after the function has run. Client retries can repeat any function side effect.

`AZ_KEY` is resolved during compilation or loading and may be embedded in
compiled artifacts or present in process memory. Protect the environment,
artifacts and process as secrets. Rotate by loading a new program and retiring
old artifacts and processes. Configure a trusted function and protect the
listener before deployment. This bounded example covers one function and one
request shape. Other serverless platforms, dynamic function routing and automatic
credential refresh remain outside the profile. Tests use the fake key `test-key`
and local TLS fixtures without contacting Azure.
