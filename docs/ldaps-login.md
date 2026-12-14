# Fixed-directory LDAPS simple Bind

[ldaps-login.rut](../examples/ldaps-login.rut) is a bounded direct LDAPv3
name/password Bind over verified TLS. It opens one fresh TCP connection to a
trusted, load-time configured directory. It never uses an HTTP bridge, directory
service-account credential, search, referral or anonymous Bind. The example
accepts HTTPS `POST /ldap/login` with a JSON `username` and `password`; success
returns status 200 with the authenticated username as its body. Status 401 denotes
invalid local input or the directory's `invalidCredentials` result. TLS,
transport, malformed response and all other directory result codes yield 503.

| Variable | Trusted deployment configuration |
| --- | --- |
| `LDAPS_ENDPOINT` | TCP policy JSON with `tls: true`, fixed address and port, `caFile`, and `serverName`; no `poolIdleMs` |
| `LDAPS_BASE_DN` | Fixed, nonempty base DN, at most 400 bytes. This example permits ASCII letters, digits, `=`, comma, dot, underscore, space and hyphen. Configure a valid DN for the directory. |

The username is 1–64 ASCII letters, digits, dots, underscores or hyphens. The
Bind name is exactly `uid=<username>,<LDAPS_BASE_DN>`, so request input cannot
introduce DN separators or escape sequences. The directory must use that fixed
mapping; this profile does not canonicalize users or resolve aliases. The
password is a nonempty JSON string of at most 512 UTF-8 bytes. Empty passwords
are rejected before a connection, avoiding LDAP's unauthenticated Bind mode.
The entire HTTP request body is at most 2048 bytes. The application must add
appropriate login rate limits and protect the caller-facing endpoint; the example
requires the actual downstream connection to be TLS and does not trust forwarded
headers. Returning a username is an authentication result, not an authorization
or group membership decision.

The request uses message ID 1 and LDAPv3 simple authentication. Its BER encoder
emits definite, minimal lengths, with each constructed buffer bounded to 2048
bytes. The response reader accepts one message of at most 2048 bytes, with
minimal definite short, one-byte or two-byte long lengths. It requires the exact
message ID, BindResponse tag, single-byte result code, matched-DN and diagnostic
string fields, and exact parent boundaries. Optional controls, referrals and SASL
fields are outside this profile and fail closed. Diagnostic strings are consumed
but never returned to the caller. A peer's other BER encodings, even if legal in
a broader LDAP profile, may be rejected. Connections are always closed after
this one attempt and are never pooled, retried or replayed.

Each connect/TLS handshake, send, two-byte header read, optional long-length
read and response-body read has its own 1000 ms deadline. Thus the protocol
steps can consume up to five seconds in aggregate, plus scheduling and cleanup;
there is no single end-to-end deadline. Cancellation or a failed step closes
the request-owned transport. TCP handle and operation limits remain those of
[the client API](net-clients.md).

Passwords and responses are never intentionally logged, cached, reflected or
forwarded to another application. They do exist transiently in the HTTP request,
request-scoped construction buffers, TLS and peer process; the example does not
promise immediate memory zeroization. Configure log pipelines and upstream
clients to avoid recording request bodies. TLS authenticates the configured
server using the configured CA and server name; there is no cleartext fallback.

The independent TLS fixture tests correct and incorrect credentials, DN injection,
empty and maximum-size inputs, response framing and long lengths, bad CA and
server name, connection failure, timeout, H1 and H2 cancellation, resource
recovery, no password logging and execution after source removal on epoll and
io_uring. It is a protocol fixture, not evidence of interoperability with every
LDAP product.

## Direct group authorization

[ldaps-group-login.rut](../examples/ldaps-group-login.rut) is a separate
entry point for deployments that require membership in one group. Deploy it
in place of the Bind-only example on the protected listener. It uses the same
HTTPS endpoint, credentials, input limits and directory configuration. Also
set `LDAPS_GROUP_DN` to the directory's exact returned DN, for example
`cn=readers,ou=groups,dc=example,dc=test`. The value must be 1–512 bytes
using the same character set as the base DN. An absent or invalid setting
disables login. The caller cannot select a group.

After a successful Bind the gateway sends one [LDAPv3 SearchRequest](https://www.rfc-editor.org/rfc/rfc4511.html#section-4.5)
with message ID 2 on that connection. The fixed group DN is the base,
scope is baseObject, dereferencing is disabled and the filter tests
`member` equality against the authenticated user DN. Both DNs are encoded
as binary BER values. No string filter is interpolated. Configure directory
ACLs to allow this specific membership test by the bound user. The server's
matching rules determine membership. The client does not traverse nested
groups, aliases or referrals. The size and time limits are one entry and
one second. The selector `1.1` requests no attributes.

The gateway accepts exactly one entry for the configured DN, byte for byte,
with an empty attribute list, followed by successful SearchResultDone. Both
messages must have the expected ID and minimal definite lengths. A successful
empty search yields 403. Invalid credentials yield 401. Duplicate or unexpected
entries, referrals, controls, directory errors, partial results and missing
completion yield 503. Each message body is bounded to 2048 bytes, and each
read and send retains the 1000 ms deadline. Search adds at most one send and
six reads. Membership is evaluated anew at each login. No credential or
membership result is cached.

The independent TLS test decodes the search on the authenticated socket and
checks its exact fields. It covers combined and fragmented responses, 512-byte
DNs, an empty result, protocol errors, cancellation while waiting for completion,
transport cleanup and a successful follow-up HTTP/2 stream. Only this direct
membership profile is covered. General search, arbitrary DN escaping, StartTLS,
SASL and multi-directory mapping remain open.
