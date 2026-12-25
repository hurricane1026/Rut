# External SAML SP identity adapter

[`saml-sp-auth.rut`](../examples/saml-sp-auth.rut) accepts a bounded identity
projection from one dedicated external SAML service provider (SP). It does not
parse SAML or establish browser sessions. A real Shibboleth SP and IdP SSO
flow has not been tested with this example.

The browser accesses a dedicated HTTPS Apache httpd and Shibboleth SP virtual
host. The SP requires a live session for `GET /saml/me`, starts SP-initiated
login when needed, and handles the ACS, SAMLResponse, RelayState, metadata and
cookies itself. Configure a fixed local return path. The ACS and login handlers
must never proxy to Rut.

The SP must verify signed assertions, signed-content coverage, the fixed IdP
issuer and SP audience, response status, destination, recipient, request
correlation, time bounds, subject confirmation and required authentication
context. Pin trusted metadata and plan key rotation. Disable external XML
entities and unnecessary network resolution, and bound parsing and clock skew.
Require SP-initiated login and reject unsolicited or ambiguous identities.
Shibboleth SP3 MessageFlow must enable `checkReplay`, `checkCorrelation` and
`blockUnsolicited`.

Before establishing a session, the SP deployment must atomically consume each
assertion ID in an IdP-scoped authoritative store for its full acceptance
window including clock skew. Cluster nodes must share this non-evicting store,
check response replay as well, and fail closed on store failure. The default
node-local ReplayCache alone does not establish cluster-wide assertion replay
protection. Validate concurrent consumption, restart and failure behavior in
the deployed SP. Repeated requests using a still-valid SP session are expected;
they do not reuse a SAML assertion to create a new session.

Every request must pass through the dedicated SP proxy, which verifies the
session, expiry, logout status and access policy. Configure ShibUseEnvironment
On and ShibUseHeaders Off. Strip all incoming identity fields and normalized
aliases, then construct a clean outgoing header whitelist from verified SP
environment values. Reject missing or multivalued attributes at the SP. Never
forward browser Cookie, Authorization, SAMLResponse, RelayState, assertions or
client-supplied identity and authorization fields. The following are local proxy
headers, not SAML protocol fields.

| Header | Source and Rut check |
| --- | --- |
| `X-Rut-SP-App` | `Shib-Application-ID`, exactly matches `SAML_SP_APPLICATION` |
| `X-Rut-SP-IdP` | `Shib-Identity-Provider`, exactly matches `SAML_IDP_ENTITY_ID` |
| `X-Rut-SP-Subject` | A configured single-valued stable subject-id, 1–128 ASCII letters, digits, dot, underscore, `@` or hyphen, starting with a letter or digit; `unset` is rejected |

The SP must establish that the subject is stable and unique within the fixed
IdP and application namespace. Do not use an assertion ID, session ID, cookie,
or an inferred role as the subject. Rut does not turn this subject into an
administrator or Consumer.

Connect the dedicated SP proxy to Rut over private mutual TLS. Configure the
proxy to verify the Rut server certificate and hostname. Start Rut with
`--tls-cert`, `--tls-key` and `--tls-client-ca`, and set `SAML_SP_PIN` to the
canonical lowercase SHA-256 DER fingerprint of the SP proxy client certificate.
Set nonempty `SAML_SP_APPLICATION` and `SAML_IDP_ENTITY_ID` to the exact
expected values. The example accepts an application ID of 1–128 ASCII letters,
digits, dot, underscore or hyphen and a 1–512 byte printable ASCII IdP ID
without spaces. Protect the client key and prohibit other proxy paths or direct
public access to Rut. Any service possessing the client key and able to create
requests is part of the trusted computing base. mTLS authenticates that proxy,
not the SAML assertion or the freshness of its session.

The example explicitly registers `POST /saml/me` and a method-independent
`/` fallback that return 404. Preserve these routes when adapting the example.
The runtime can otherwise return a default 200 response for an unmatched route
or method, so a 200 alone must not be treated as identity authorization.

Rut checks the pinned client certificate, exact GET path with no query, empty body,
single-valued identity headers and absence of Cookie, Authorization,
SAMLResponse and RelayState headers. It returns only the approved subject with
`Cache-Control: no-store`. It creates no cookie, token or session and caches no
login result. The proxy-contract tests do not validate real SSO, XML signatures,
ACS, SLO, dynamic metadata or shared assertion replay protection.
