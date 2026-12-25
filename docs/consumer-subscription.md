# Consumer subscription gate

The [example](../examples/consumer-subscription-auth.rut) protects one fixed
`GET /report` operation. It authenticates exactly one TLS Bearer credential
against the configured Consumer registry and uses the returned Consumer ID as
the subscription subject. It then queries a configuration-owned, verified HTTPS
endpoint on every request. There is no gateway decision cache. `AUTH_REGISTRY`
is the existing registry JSON and `SUBSCRIPTION_ENDPOINT` is the existing
`httpCall` endpoint JSON with address, port, serverName, caFile and path.
Operators must secure the registry and endpoint configuration and use a trusted
subscription service. The example's business upstream is fixed at
`127.0.0.1:9000` and should be changed by deployment configuration.

The request body has exactly `subject` and `feature`, with `feature` fixed to
`reports`. No bearer credential, groups, request headers or query parameters
are sent to the subscription service. Its JSON response must have exactly five
fields `subject`, `feature`, `active`, `notBefore` and `expiresAt`. The first
two must match exactly, `active` must be Boolean and the times must be positive
integer Unix seconds with `notBefore < expiresAt`. A grant is valid while
`notBefore ≤ now < expiresAt`. An inactive or out-of-window grant returns 403.
A bad or unavailable response, mismatched binding, invalid window, non-200,
timeout or unacceptable media and connection headers returns 503. An absent or
invalid credential returns 401. No denied request reaches the business source.
The runtime JWT claims validator checks the clock and also rejects if the clock
cannot be read, which is reported as 403 for this time-window decision.

Revocation and renewal take effect on the next query once the service publishes
them. Each response is a snapshot and cannot revoke a request already admitted.
Key rotation preserves the Consumer ID and does not itself change entitlement.
This profile addresses subscription validity and is independent of group or
role membership. Service-side authentication and durable subscription management
are outside this example.

Before forwarding the gateway removes `Authorization`, `Proxy-Authorization`,
`Cookie`, `X-API-Key`, `X-Consumer-ID`, `X-Credential-ID`,
`X-Consumer-Username`, `X-Consumer-Group`, `X-Consumer-Groups`,
`X-Authenticated-User` and `X-Authenticated-Groups`. Other client headers are
forwarded, so the business source must not trust any additional client-supplied
identity or credential header unless its deployment strips it separately. The
exact path check rejects query strings and the fixed forwarding target prevents
client-selected business paths. Only the configured GET route is protected.
