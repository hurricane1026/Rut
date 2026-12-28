# Fixed external WAF decision example

[`waf-auth.rut`](../examples/waf-auth.rut) demonstrates a fixed HTTPS policy
service for one `POST /orders` route. The application must permit disclosure of
the entire order body to that service and use an order format without sensitive
fields. Configure `WAF_ENDPOINT` as a trusted fixed HTTPS policy, for example

```json
{"address":"127.0.0.1","port":9443,"serverName":"localhost","caFile":"/certs/ca.pem","path":"/inspect/orders"}
```

Set the address, certificate authority, server identity and policy path for the
deployment. The example's application upstream is fixed at `127.0.0.1:9000`.
The policy service receives a POST with `Content-Type: application/json` and
the original body bytes. It does not receive the client's query, Cookie,
Authorization, Host, IP address or other request headers from this adapter.
The policy endpoint and path define the resource and method being checked.

The route requires the exact path `/orders` with no query, a single exact
`application/json` Content-Type, no Content-Encoding, and a valid JSON object.
The body limit is 1 KiB. Invalid target or JSON yields 400, invalid media or
encoding yields 415, and the runtime rejects oversized bodies. The 1 KiB
limit is below the `httpCall` body and wire limits, but request snapshot and
JSON wrapping still consume bounded memory. Construction or publication failure
returns 503.

Only an HTTP 200 response with the exact body `allow` permits forwarding. HTTP
200 with the exact body `deny` returns 403. All other replies, transport errors
and timeouts return 503. Decisions are made per request, without retries or
caching. The service must be trusted and must not return policy commands,
redirects or client-facing response headers. On allow, the same inspected body snapshot is forwarded with `set_body`, which
also enables buffered HTTP/2 forwarding after the policy call. Authorization
and Cookie are removed. The upstream must not
interpret any client-supplied header as evidence that the WAF allowed a request.

This is a custom fixed policy protocol, not a SafeLine SDK or native SafeLine
integration. It does not supply WAF rules or inspect other routes, streaming
bodies, client headers or responses. See the [integration test](../tests/test_waf_auth.py)
for the local policy and upstream fixtures.
