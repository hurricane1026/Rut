# Keycloak access-token role policies

The [resource-server example](../examples/keycloak-role-auth.rut) composes the
existing configured RS256 verifier with [Keycloak role helpers](../examples/middleware/keycloak.rut).
It accepts Keycloak's default access-token role claim layout, described in the
[Keycloak 26.2.5 administration guide](https://www.keycloak.org/docs/26.2.5/server_admin/#_token_role_mappings):

```json
{
  "realm_access": {"roles": ["member"]},
  "resource_access": {"orders": {"roles": ["read"]}}
}
```

This is a bounded claim adapter. Verification covers independently signed RS256
fixtures and tokens issued by a pinned local Keycloak deployment. The adapter
adds no OAuth grant, OIDC browser login, refresh flow, management API, Casdoor
adapter or external role lookup. The token-use gate
follows [Keycloak 26.2.5 token generation](https://github.com/keycloak/keycloak/blob/26.2.5/services/src/main/java/org/keycloak/protocol/oidc/TokenManager.java).

## Authentication and trust

`JWT_RS256_POLICY` is the existing trusted compile/load-time JSON policy: exact
realm issuer, intended resource audience, approved key IDs and public JWKS.
The example calls `auth.jwtDocumentRs256` before any role policy. Signature,
algorithm/key binding, issuer, audience, subject, time and configured revocation
policy must succeed first. Duplicate/missing/malformed Authorization returns a
Bearer-challenged 401. Role checks cannot authenticate an arbitrary JSON document.

The example additionally calls `keycloak.requireBearerAccessToken(document)`
after RS256 validation: the signed payload `typ` must equal `Bearer` exactly.
Missing, non-string, ID-token and refresh-token types receive a challenged 401,
regardless of matching roles. This provider gate is separate from the JWS header
`typ` policy, and neither gate replaces signature/issuer/audience/time checks.
The role metadata helpers alone do not enforce token use.

Configure the resource's actual `aud` in the issuer and gateway policy. A matching
client role or `azp` does not substitute for audience validation. Each realm has
its own issuer trust. A token for another realm or audience cannot authorize a
role even when it contains identically named roles. Existing approved-kid,
remote-JWKS freshness and failure behavior remain with the RS256 policy; this
adapter introduces no fetch or positive decision cache.

`KEYCLOAK_CLIENT`, `KEYCLOAK_REALM_ROLE`, `KEYCLOAK_CLIENT_ROLE` and
`KEYCLOAK_AUTHORIZED_PARTY` and `KEYCLOAK_SUBJECT` are explicit
trusted configuration snapshots. Requests cannot select them through headers,
query parameters, body fields, `azp` or another claim. Bearer clients should use
HTTPS. The example defines authorization responses, not an application backend.

## Exact independent role namespaces

| Route | Required signed membership |
| --- | --- |
| `GET /realm` | Configured role in `realm_access.roles` |
| `GET /client` | Configured role in `resource_access[configured client].roles` |
| `GET /both` | Both memberships in the same verified token |
| `GET /either` | At least one membership in its configured namespace |
| `GET /subject` | The signed stable `sub` matches the configured subject and the realm role matches |
| `GET /party` | The signed `azp` matches the configured authorized party |

A realm role does not become a client role, and another client's role cannot
satisfy the selected client. Top-level `groups`, OAuth `scope`, realm roles,
`X-Role` headers and client metadata supply no fallback. Composite/inherited
roles count only when the issuer includes them in the selected signed array;
the gateway does not traverse a role graph or infer administrator privileges.

Required roles are nonempty, at most 128 UTF-8 bytes, and compared exactly with
case sensitivity. No splitting, normalization, prefix, wildcard or coercion is
performed. Selected role arrays must be nonempty arrays of nonempty strings;
every element is validated, including suffixes after a matching role. A malformed
selected array denies. Duplicate role names do not increase privilege. Unselected
role namespaces do not affect a route's independent policy.

Realm and resource containers must be objects; a selected client entry must also
be an object. Arrays cannot masquerade as a map when a numeric client ID is
configured. This profile restricts client IDs to 1–128 ASCII bytes from
`A–Z a–z 0–9 . _ : -`. Slash, tilde and all other characters reject configuration
with 503, so dynamic JSON-pointer construction cannot select another path.
Deployments with other client-ID spellings need a separately validated escaped
lookup profile; they must not rename client IDs based on request input.

`hasRealmRole(document, role)` and `hasClientRole(document, client, role)` return
bool and deny invalid policy inputs. `requireRealmRole`, `requireClientRole` and
`requireRealmAndClientRole` return the same verified document on success, respond
503 for invalid required configuration, and respond 403 for missing/nonmatching
or malformed selected claims. The example authenticates before policy validation,
so invalid credentials still return 401. Role denial is plain 403 and does not
mislabel a Keycloak role as an OAuth scope. JSON/storage projection failures deny;
no identity or allow is published from an unchecked intermediate value.

`requireRealmOrClientRole` treats the realm and client memberships as
independent ways to authorize the request. It validates all configured selectors
before checking either membership. A missing or malformed role array cannot
satisfy its branch. A verified role in the other namespace can satisfy its
own branch.

`requireAuthorizedParty(document, party)` requires the signed `azp` to match a
nonempty trusted value of at most 128 UTF-8 bytes. Apply it to a verified
Bearer access token. This gate restricts which OAuth client obtained the token.
The resource audience still comes from the verified `aud` claim. A missing,
non-string or mismatching `azp` returns challenged 401. Invalid configuration
returns 503.

## Snapshots and validation

Helpers use ordinary Rut JSON projection and the existing whole-array group
validator. They introduce no keywords, builtins, external libraries, service
calls or shared mutable state. The verified document and projections are
request-owned. Role changes become visible only in newly issued tokens or
explicit revocation, not through an online directory query. New trusted policy
snapshots affect newly admitted requests; in-flight requests can finish with
their original policy. There is no cross-node synchronization guarantee.

Registered native tests exercise epoll/io_uring at O0/O2, two shards, both HTTP/1
versions and HTTP/2. They delete the source/modules after native loading, verify
independent realm/client/intersection/alternative matrices, cross-client and
cross-realm isolation, and exact authorized-party validation after audience checks, exact names, malformed suffixes and
containers, signature/algorithm/kid rejection, credential duplication and policy
replacement. Replacement tests load successive gateway snapshots; they do not
claim to exercise in-process RCU publication. Existing
RS256/JWKS tests own key activation, refresh, TLS and remote-service failures.

`requireSubject(document, expected)` pins the signed stable `sub` exactly and
returns the unchanged document. Call it only after signature, issuer, audience
and time verification and the Bearer access-token gate. The trusted expected
subject must be nonempty and at most 128 UTF-8 bytes; invalid configuration
returns 503. Missing, non-string or unequal subjects return a Bearer-challenged
401. Usernames and request metadata do not supply a substitute.

`requireRealmRoleWithout(document, required, forbidden)` requires the exact
realm role and denies the distinct forbidden role in the same fully validated
role array. Invalid or equal trusted selectors return 503; a missing, malformed
or nonmatching array or present forbidden role returns 403. It returns the
unchanged verified Bearer access-token document.

`requireClientRoleWithout(document, client, allowed, forbidden)` selects one
client's `resource_access` role array, requires the exact allowed role and denies
the exact forbidden role. The entire array must be valid even after a match.
Invalid client or role selectors, including equal roles, return 503; missing or
malformed claims and failed role checks return 403. Verify the token and apply
the Bearer access gate first.

`requireAllClientRoles(document, client, first, second)` requires both exact
roles in the selected client's complete valid role array. Roles in other
clients do not contribute. Invalid selectors or equal role names return 503;
missing, malformed or nonmatching roles return 403. Verify the token and apply
the Bearer access gate first.

## Live provider fixture

`ctest --test-dir build -R test_keycloak_live --output-on-failure` starts
Keycloak 26.2.5 by image digest, imports two isolated test realms and uses each
realm's authenticated token endpoint on loopback. The test-only clients use
direct access grants to obtain real access, ID and refresh tokens. The Rut route
tests static approved RS256 keys, independent role namespaces, the expected
resource audience, realm isolation and rejection of ID and refresh tokens over
HTTP/1.1 and HTTP/2. Docker is required. This fixture leaves key rotation and
provider availability to the independent local fixture described below.

## Local key lifecycle matrix

`test_idp_remote_jwks` runs this adapter against an independent loopback HTTPS
JWKS origin and locally signed Keycloak-shaped claims. On epoll and io_uring,
HTTP/1.1 and HTTP/2 exercise overlapping and removed RSA signing keys, the
role gate, configured `revokedJtis` and `issuedAfter`, cold and warm provider failure, cache
expiry and recovery, and an authoritative empty key set. The fixture uses
separate test keys and the local test TLS certificate. Its revocation controls
are trusted Rut policy snapshots; they do not call a provider revocation API.
The HTTPS origin simulates provider availability and does not establish live
Keycloak key-rotation, logout or administrative revocation conformance.

## Live browser login fixture

`ctest --test-dir build -R test_keycloak_browser --output-on-failure` starts
the same pinned Keycloak image with the project's loopback TLS certificate and
a confidential client requiring S256 PKCE. It drives the real Keycloak login
form using an HTTP client and cookie jar, verifies the callback and one-time
enrollment, and exercises local browser session rotation and logout on epoll and
io_uring. After local logout it reuses the Keycloak cookies for a second
authorization without another login form, then creates an independent local
session while the old one remains revoked. This is HTTP-level automation, not
a browser engine test of JavaScript, rendering or browser cookie enforcement. The OIDC configuration selects
`callbackProfile: "keycloak"` and requires the ID token payload type `ID`; the
signature policy requires JOSE type `JWT`. A pinned local Redis container
stores the session state. Both containers require Docker. The refresh and logout
operations affect Rut's local session; they do not refresh a Keycloak token or
terminate the Keycloak SSO session. The fixture pins the provider signing key
at gateway startup and does not test remote key rotation.

## Delegated SAML login

The [integration fixture](../tests/test_saml_broker.py) runs multiple realms
in the same pinned Keycloak 26.2.5 container. The `employee` realm authenticates
the user. The `shop` realm acts as the SAML service provider and the sole OIDC
issuer trusted by Rut. Only the upstream realm has the user's password. The
broker account has a preconfigured link to the provider and NameID. Its fixed
UUID is the OIDC subject. In production, use a stable, non-reassignable
identifier and prevent automatic account linking based on matching email.

Set `requiredBroker` to `staff` in `OIDC_ISSUER` alongside
`callbackProfile=keycloak` and `idTokenClaimType=ID`. On this client, configure
a User Session Note mapper from Keycloak's `identity_provider` to a string
claim named `rut_idp` in the ID token. Reserve that claim for the broker.
Prevent user attributes, client input or other mappers from supplying it.
Rut requires an exact match in the verified ID token, including during SSO.
This records the source of the broker session. It cannot prove fresh upstream
authentication on each login.

An isolated browser first obtains a signed response from the trusted fixture.
The test checks its issuer, audience, destination and request identifier
against the local flow. The fixture sets an eight-second assertion lifetime
using the [Keycloak SAML client setting](https://github.com/keycloak/keycloak/blob/26.2.5/services/src/main/java/org/keycloak/protocol/saml/SamlConfigAttributes.java).
It checks the interval from `NotBefore` to `NotOnOrAfter` and waits until
the latter has passed before its first POST. The broker must reject the
unchanged response without an OIDC authorization code. A fresh browser
starts a separate flow for the positive case. These checks read only
fixture-generated XML in the test process. They exercise broker expiry
handling and leave general XML validation with the broker.

The HTTP driver follows the selected provider link, posts the AuthnRequest,
submits the upstream login form and posts the signed SAML response and relay
state only to the configured broker endpoint. A separate `rotated` realm uses
an independent signing key while the broker still trusts the old certificate.
This login must fail before any OIDC code reaches the application. Reposting a
consumed response must produce an error or restart authentication at the broker
without issuing a second code. The ordinary [OIDC login](oidc-login.md) tests
then check the successful callback, one-time local enrollment, session rotation,
logout and a new login using the broker's remaining SSO session. If the
Redis writer refuses the OIDC state claim, the gateway returns 503 without
issuing an enrollment cookie or redirect. Restoring write permission allows
a fresh flow to succeed. This covers the gateway store. The broker's own
database remains available throughout the test. A second gateway requires
a different alias and must refuse enrollment for the same
subject and SSO session, even when a request header supplies that alias.

Run `ctest --test-dir build -R test_saml_broker --output-on-failure` with Docker.
The test reuses the repository's public TLS fixture as the test IdP signing
key. Use separate private keys and managed signing certificate rollover in
deployment. Configure exact entity IDs, ACS and redirect URLs and require
signed assertions from the trusted IdP. Restrict login methods and account
linking at the broker if access requires this specific upstream provider.
The gateway authenticates the broker-issued identity. It cannot infer the
upstream authentication method from the OIDC subject alone.

The broker owns XML parsing, metadata trust, signature validation, audience,
destination, time, request correlation and replay policy. This test exercises
a selected interoperability path and leaves native SAML, XML parser assurance,
signed AuthnRequests and federated single logout outside the verified scope.
See the [Keycloak identity brokering guide](https://www.keycloak.org/docs/26.2.5/server_admin/).
