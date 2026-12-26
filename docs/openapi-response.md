# Bounded OpenAPI response validation

The OpenAPI converter's `--validate-response` mode generates a self-contained
Rut route for one fixed HTTPS callout. It uses the same closed object and scalar
schema rules as the [request-validation mode](openapi-subset.md), with at most
four items in the optional object array on each side. The contract must declare
exactly one static POST path and exactly one response, status `200`. That
response contains only `description` and `content`, with a single
`application/json` schema. Other response statuses, headers, `$ref` and
unsupported schema keywords fail conversion. The `--validate-response` and
`--upstream-port` options are mutually exclusive.

```sh
python3 helpers/openapi/convert.py helpers/openapi/fixtures/response-checked.json \
  --validate-response -o /tmp/checked.rut
export OPENAPI_ENDPOINT='{"address":"127.0.0.1","port":9443,"serverName":"localhost","caFile":"/path/to/ca.pem","path":"/fixed"}'
build/src/rut 8080 /tmp/checked.rut
```

`OPENAPI_ENDPOINT` is a deployment-owned, fixed TLS policy accepted by
[`httpCall`](language-card.md#composable-https-calls). It fixes the address,
port, verified server name, CA and upstream path. The generated route requires
the exact declared downstream path and rejects any downstream query, including
a bare `?`. It does not copy client credentials, cookies or other downstream
headers to the callout. Only the original validated JSON body and a fixed
`Content-Type: application/json` header are sent in a POST.

The request must have exactly one `application/json` Content-Type without
parameters, no Content-Encoding and at most 2 KiB of body. Invalid content
metadata returns 415, malformed JSON returns 400, schema violations return 422
and an oversized declared body returns 413. Request validation completes
before the callout. Normal HTTP framing restrictions apply, including the
default 411 for HTTP/1 chunked requests and open HTTP/2 requests without
Content-Length.

A successful callout must return status 200, exactly one Content-Type equal to
`application/json` without parameters and no Content-Encoding. Connection may
be absent or a single `close` or `keep-alive` value. Proxy-Connection, repeated
Connection fields and other connection tokens are rejected. The response body
must be valid UTF-8 JSON of at most 4096 bytes and satisfy the declared response
schema, including every array item. The gateway returns those original body
bytes with status 200, a fixed JSON Content-Type and `Cache-Control: no-store`.
Upstream headers and status metadata are not copied to the downstream reply.

The 4096-byte body limit is an upper bound, not a guarantee that every body of
that size fits the transport. The `httpCall` result also requires the complete
UTF-8 JSON envelope, including response headers and the escaped body, to fit
8192 bytes. Escape-heavy bodies or large headers can exceed that bound. TLS,
framing, capacity and timeout failures, non-200 statuses, unsupported headers,
oversize responses and schema failures all return 502 without returning the
upstream body. The callout is never retried. Since it is a POST, a timeout does
not prove that the upstream performed no side effect.

This mode validates a fixed, bounded JSON request and response at an explicit
callout boundary. It does not inspect arbitrary transparent proxy responses,
other status codes, streaming bodies or full OpenAPI and JSON Schema features.
