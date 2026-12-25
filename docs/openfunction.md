# Fixed OpenFunction adapter

The [example](../examples/openfunction.rut) accepts `GET /open` with an empty
body and no Content-Encoding. Query strings and nonempty bodies return 400.
Content-Encoding returns 415. Configure `OPEN` as a fixed verified HTTPS
`httpCall` endpoint with path `/default/function-sample/test`.

The gateway makes one GET with a 500 ms timeout and `Authorization: Basic`
followed by the configured `OPEN_BASIC` value. That value is a nonempty,
canonical standard Base64 string of at most 1368 ASCII bytes, including correct
padding and pad bits. Local validation checks the encoding structure. The
configured upstream authenticates the decoded credential. The caller's
Authorization, cookies, API keys, trace and other incoming headers are excluded
from the function request. The [APISIX OpenFunction reference](https://apisix.apache.org/docs/apisix/plugins/openfunction/)
describes an OpenFunction integration and its Basic service credential.

A valid function response has HTTP 200, a single `text/plain` Content-Type with
optional UTF-8 charset, safe connection headers, no Content-Encoding and the
exact body `hello, test!`. The gateway returns that body with `Cache-Control:
no-store`. Invalid configuration returns 503 before a call. Unexpected status,
body, media, headers, disconnect and timeout return 502. The gateway makes one
attempt with no automatic retry. A timeout can occur after the function ran.
Client retries can repeat any function side effect.

`OPEN_BASIC` is resolved during compilation or loading and may be embedded in
compiled artifacts or present in process memory. Base64 is an encoding and the
value remains a credential. Protect the environment, artifacts and process as
secrets. Rotate by loading a new program and retiring old artifacts and processes.
Configure a trusted endpoint and protect the listener before deployment. This
bounded profile covers one function and one response. Dynamic routing, arbitrary
request forwarding and credential refresh remain outside the profile. Tests use
the dummy Basic value `dGVzdDp0ZXN0` and local TLS fixtures without contacting
an external function.
