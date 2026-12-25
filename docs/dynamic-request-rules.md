# Dynamic request rules example

[request-rules.rut](../examples/request-rules.rut) fetches a complete rule list
from a fixed, certificate-verified HTTPS endpoint for each GET to
`/reports/:id`. Configure `RULES_ENDPOINT` as an `httpCall` policy JSON with a
fixed address, port, server name, CA file and path, as described in the
[language card](language-card.md#composable-https-calls). The policy request is
a GET with no downstream path, headers, credentials or body. The example
forwards allowed requests to its configured backend.

The response must be a complete HTTP 200 with a UTF-8 body of at most 4096
bytes. It contains 1–64 nonempty lines, separated by LF, with no trailing LF.
Each line uses one of these byte-sensitive rules:

- `P:` followed by a nonempty prefix of the raw `req.pathOnly`, before the query.
- `U:` followed by a nonempty substring of the User-Agent value.
- `R:` followed by a nonempty prefix of the Referer value.

ASCII control bytes, Unicode C1 controls, unknown types, empty values and empty
lines invalidate the entire policy. The complete list is validated even if an
earlier line matched. A match returns 403; malformed or unavailable policies,
including a failed TLS exchange, timeout, non-200 response or more than 64
lines, return 503. Missing User-Agent or Referer values are empty. Duplicate
fields or a header-count error return 400 before contacting the policy source.

The example uses no policy cache, retry, policy distribution or generic rule
language. It requires the fixed policy service to be available for each request.
It demonstrates these three comparisons on one route; operators must establish
whether raw path and header matching meet their application's security needs.
The backend still receives the normal forwarded client request.
