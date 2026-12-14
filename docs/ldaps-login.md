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

Search, StartTLS, SASL, multi-directory lookup, escaping arbitrary user-selected
DNs, groups, nested groups and enterprise mapping remain unimplemented. The
independent TLS fixture tests correct and incorrect credentials, DN injection,
empty and maximum-size inputs, response framing and long lengths, bad CA and
server name, connection failure, timeout, H1 and H2 cancellation, resource
recovery, no password logging and execution after source removal on epoll and
io_uring. It is a protocol fixture, not evidence of interoperability with every
LDAP product.
