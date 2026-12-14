# Gateway authentication and authorization coverage

This ledger extends the existing M4 scope. A matching plugin name or successful
HTTP request is insufficient evidence of protocol equivalence. Status describes the implementation and tests on this branch. Open integration
PRs are tracked separately below; native-only APIs do not count as executable Rut
features, and this ledger does not claim the whole auth milestone is complete.

Sources: [Kong authentication](https://developer.konghq.com/gateway/authentication/),
[Kong plugin catalog](https://developer.konghq.com/plugins/),
[APISIX plugin catalog](https://apisix.apache.org/plugins/),
[APISIX multi-auth](https://apisix.apache.org/docs/apisix/plugins/multi-auth/).
Enterprise-only capabilities are within the comparison scope, independently of
whether a competing open-source edition includes them.

| Capability | Current evidence | Remaining acceptance scope |
| --- | --- | --- |
| API Key / Basic / mTLS Consumer | Bounded 32-Consumer/64-credential snapshots with stable IDs, enable/disable, rotation, Consumer groups and optional per-credential least-privilege group subsets; identity-only projection and optional strict Unix-second credential windows; exact inclusive activation/exclusive expiry across Bearer/Basic/header/query/form and verified mTLS; raw or SHA-256 bearer/header key verifier profiles with ambiguity rejection; offline `rut-consumers` snapshot administration, OS-CSPRNG key generation, all-or-nothing verifier conversion, separate key/verifier provisioning and constrained rotation preserving owner/groups/windows in validated private outputs, an opt-in sanitized forwarding target for query credentials, an explicit bounded `set_body` replacement for form credentials, and opt-in legacy access logs without queries | Online administrative registry APIs, online scheduling/revocation; the two-file key/snapshot publication is not atomic, SHA-256 verifiers do not protect low-entropy keys from offline guessing, and host wall-clock rollback can change window decisions |
| Password storage | Native C++ fixed-cost PBKDF2-HMAC-SHA256 record hashing and verification; OS-generated or caller-provided 16-byte salt, an offline hash/verify provisioning CLI with private no-replace files, bounded password bytes, strict canonical records, constant-time derived-key comparison and an eight-slot off-shard verification worker with deadline/completion-FD adapters, HTTP/1 + HTTP/2 timer bridges, a bounded Rut/JIT/native-artifact header prefix and automatic shard lifecycle | User registry, password lifecycle and durable sessions |
| Password/JWT login | Fixed-account Rut composition: strict terminal-result Identity mapping, process-shared peer-IP admission before KDF, UUID jti, short-lived HS256 token with a trusted single- or multi-scope list and strict protected-route policy; native-loaded two-shard TLS tests | User registry, registration, password reset/change and account policies remain external. The optional [fixed-account IdP lifecycle receiver](idp-account-lifecycle.md) applies reset/disable/enable events; see the [browser flow](browser-session-login.md) for renewal and logout. |
| Bearer and multi-auth | Basic/Bearer OR for one Consumer or a bounded pair; required header-key AND Basic policy and a required pair of distinct custom-header keys; disabled slots and ambiguous ownership rejection; absence-only guest access for the bounded pair without invalid-credential downgrade | Dynamic Consumer registry and credential lifecycle |
| JWT verification and issuance | HS256/384/512 policy helpers with static two-secret rotation; configured RS256/JWKS and ES256/P-256 verification through Rut, JIT and native programs; approved kid selection with opt-in authenticated new-kid admission from the configured refresh set, bounded remote TLS refresh, bounded A/AAAA DNS over UDP, TCP, DNS-over-TLS or DNS-over-HTTPS with CNAME support and exact issuer/JWKS-URI discovery; static rotation and policy revocation snapshots; strict claims policy through Rut, JIT and native programs with mandatory `iat` and bounded age/lifetime; RFC 9068-inspired bounded RS256/ES256 resource profile with exact protected-header type, `client_id`, `jti`, scope and revocation checks composed with remote JWKS; two-ID static JWT revocation helper; exact scope and `groups` authorization after verification, including two-group union/intersection policies; fixed-profile native and Rut/JIT HS256 issuance with five, six or seven claims and request-owned Rut/JIT results | Other EC profiles, live/durable token revocation; arbitrary claims and non-HS256 signing |
| HMAC and webhooks | Generic MD5/SHA-1/SHA-2 digest/HMAC primitives, fixed SHA-256 verification, exact binary bytes, two-key rotation including the strict GitHub sha256 profile; native bounded Standard Webhooks v1 verification and freshness; fixed APISIX-style HMAC-SHA256 signed-request native verifier plus Rut/JIT `auth.signedRequest`, static two-key `auth.rotatingSignedRequest` and a bounded eight-key signed-request/Standard Webhooks registry snapshot; authoritative Redis atomic replay claims for bounded signed-message profiles, plus GitHub signed-body digest claims, opt-in local AOF confirmation and single-instance crash recovery | Full Kong/APISIX plugin compatibility, online signing-key refresh and replicated persistence/failover |
| ACL / Consumer restriction | Exact Consumer allow/deny and two-Consumer allow union; static two-Consumer/two-group membership, single/either/both-group allow, single/either-group deny, deny-before-allow composition and unknown-Consumer default deny; bounded verified-Consumer role to tenant/resource/action rules with exact matching, deny override and default deny; optional exact static Consumer-ID-to-route-tenant binding before RBAC | Larger policy sets, intrinsic tenant claims/ownership and storage isolation, administrative membership management; bounded registry snapshots can replace memberships |
| JWE | Partial | [Fixed nested dir/A256GCM and independently signed RS256 JWT](jwe-nested-auth.md); broader JWE algorithms, key management and claim policies remain pending |
| JWT signing / re-signing | Fixed-profile five-claim HS256 issuance through native and Rut/JIT APIs; six-claim `jti` variant through native and Rut/JIT; static two-ID revocation helper | General token re-signing, arbitrary claims, non-HS256 signing, live or durable revocation |
| Replicated webhook and signed-request replay | Opt-in primary and replica AOF confirmation, [cross-gateway key rotation](auth-replay.md#key-rotation-across-gateways) and controlled promotion of an acknowledging replica. Both Linux backends are tested. | Automatic failover and stale-replica fencing |
| Forward auth / OPA | **Bounded profiles implemented** | `forwardAuthHeader` retains its specialized fixed HTTPS prefix. Composable `httpCall` plus `opa.request`, `opa.requireAllow` and `opa.requireDecision` implement OPA Data API Boolean/structured authorization, explicit JSON input and decision-field consumption, fail-closed deny/undefined/error handling and native-loaded two-backend TLS tests. See [OPA authorization](opa-authorization.md). Embedded Rego, automatic arbitrary field mapping and distributed decision caching are outside this slice. |
| OAuth2 introspection | **Bounded per-request profile implemented** | Authenticated RFC 7662 form POST over fixed verified HTTPS; exact active/expiry/audience and optional time/scope/token-type/subject checks; explicit single/either/both and bounded any/all/deny scope policy, exact principal binding and optional token age/lifetime limits; no cached allows, so remote revocation applies on the next request; fail-closed outage and native-loaded two-backend HTTP/1 + HTTP/2 tests. See [the contract](oauth-introspection.md). Cached refresh/invalidation, discovery and other endpoint client-auth methods remain outside this profile. |
| OAuth2 revocation client | **Bounded AS-client profile implemented** | Configured authenticated RFC 7009 form POST, status-only 200 acknowledgement, identical known/unknown-token client success, no-store logout response and end-to-end introspection refusal after AS revocation. See [the contract](oauth-revocation.md). AS ownership/durability/replication, public clients and local JWT invalidation remain separate. |
| OIDC login / session | [Fixed-provider code flow](oidc-login.md) with pinned discovery, PKCE S256, one-time Redis state, nonce, RS256 ID token, fixed subject and local browser enrollment, refresh and logout | Provider token refresh, federated logout, multi-provider and multi-account onboarding |
| Gateway OAuth2 endpoints | [Optional standalone example](oauth-code-authority.md) for one pre-approved mTLS owner/client pair, exact redirect and scope, S256 code redemption, locally durable opaque access and rotating refresh tokens, introspection and family revocation | Interactive consent, dynamic registration, replicated state and general AS interoperability remain open |
| Upstream OAuth token | **Per-request client credentials and access-token exchange profiles implemented** | Fixed verified HTTPS token endpoint, configured Basic service credentials, default AS scope or explicit bounded configured scopes, a single configured HTTPS resource indicator, strict Bearer/expiry/scope response policy, full configured scope enforcement for exchange and explicit upstream Authorization replacement; two-backend native HTTP/1 + HTTP/2 evidence. See [the contract](upstream-oauth.md). Other URI schemes/multiple resources, provider-specific audience parameters, actor tokens/other token types, caching and refresh coordination remain outside these profiles. See [token exchange](oauth-token-exchange.md) for fixed access-token types and strict issued-token validation. |
| mTLS identity | Inbound mandatory client certificate verification with startup CA bundle and optional bounded direct-issuer leaf CRL; verified SHA-256 fingerprint exposed to Rut/JIT/native requests; static pinned identity, two-pin credential rotation and two-Consumer certificate mapping helpers; epoll and io_uring HTTP/1 and HTTP/2 loopback tests; TLS 1.2/1.3 valid, absent, wrong-CA and expired certificate cases; ordinary TLS and cleartext spoof-header rejection; keepalive/reset, pin RCU update, bounded HTTP/2 refusal/retry, and source-unlinked native artifact evidence | Dynamic identity mapping, online CRL refresh/OCSP and distributed revocation |
| Certificate-bound JWT | **Bounded RFC 8705 resource policy implemented** | Exact signed `cnf.x5t#S256` binding to the verified TLS client certificate, strict canonical encoding, native/JIT and two-backend HTTP/1 + HTTP/2 tests; composed RS256/ES256 access-token policies with client/scope checks and distinct-DER same-key certificate replay cases. See [the contract](mtls-bound-jwt.md) and [access-token profile](jwt-access-profile.md). AS issuance, OAuth mTLS client authentication, refresh binding, DPoP and proxy certificate assertions remain outside this profile. |
| LDAP | Partial | [Fixed-directory LDAPS simple Bind](ldaps-login.md) is implemented; search, StartTLS, arbitrary DN escaping and directory/group mapping remain pending. An HTTP bridge does not satisfy those gaps. |
| SAML / CAS | [CAS 1.0 service ticket validation](cas-validation.md) over verified HTTPS form POST for one pinned mTLS caller, with independent expiry, concurrency and failure tests | CAS browser login and single logout, proxy tickets, XML validation, SAML SP flow, signed assertions, audience/destination/time checks, XML entity restrictions, signature wrapping and replay protection |
| Keycloak / Casdoor | Default access-token claim adapters implemented | Keycloak realm/client role gates, realm-or-client policy and exact authorized-party binding, plus Casdoor v4.27.1 DefaultJWT exact owner/tokenType, qualified-group alternatives and deny override compose with verified RS256; native two-backend HTTP/1 + HTTP/2 matrices and pinned Casdoor provider-issued DefaultJWT integration. See [Keycloak roles](keycloak-roles.md) and [Casdoor access-token policy](casdoor-access-token.md). Live-provider conformance, OIDC/browser login and provider management remain separate. |
| Casbin / Wolf RBAC | **Bounded profiles** | Fixed Casbin domain-RBAC decision adapter with revision binding and optional real-Casbin model oracle; [Wolf 0.8.0 fixed-route access check](wolf-authorization.md) with same-domain HS256 key, app and identity binding. Generic Casbin models, Wolf token wrappers, dynamic resources, source-IP audit and policy management remain open. |
| Shared identity / sessions | Bounded online HS256 token permits: exact-token SHA-256 keys, mandatory authenticated Redis lookup on every request, fail-closed missing/error/cleanup paths, trusted fixed-subject/scoped issuance with atomic NX/EXAT enrollment, online read/write scope authorization, current/previous HS256 verification with current-only signing, idempotent self-service exact-token logout, local and [replicated AOF logout](jwt-sessions.md#replicated-exact-token-logout), verified TLS and controlled promotion | Automatic writer fencing, arbitrary replica selection and distributed consensus. See [JWT sessions](jwt-sessions.md). |
| Browser sessions | [Cookie exchange](../examples/browser-session-exchange.rut) for an enrolled bearer and [fixed-account password login](browser-session-login.md) with one-time enrollment, host-bound cookies, same-origin checks, [signing key rollover](browser-session-login.md#rotate-signing-keys), paired renewal, family logout, [fixed-account logout across devices](browser-session-login.md#sign-out-all-devices) and [optional replica AOF confirmation](browser-session-login.md#persistence-and-recovery) | Automatic failover, provider sessions, OIDC logout and multi-account administration |
| Refresh credentials | [Single-family rotation](refresh-family.md), absolute family expiry, atomic reuse revocation and explicit family logout. The browser profile manages both credentials in a single family record. | The standalone bearer profile requires external enrollment. |

`auth.rotatingBasic` provides a static current/previous Basic credential window
for one configured Consumer. Both slots are evaluated, current wins a tie, and
removing the previous credential revokes it. Empty slots are disabled; empty
metadata or two disabled slots are configuration errors. Authentication still
uses singleton Authorization headers and rejects malformed or duplicate fields.

## Bounded Consumer RBAC

`middleware/rbac.rut` consumes only an identity already returned by trusted
`consumerAuthenticate`. Up to four exact rules map tenant, role (a Consumer
group), resource and action to `allow` or `deny`; validation covers every slot
and every route selector before policy evaluation. Any matching deny overrides
allows, and no matching allow returns 403. Invalid configuration returns 503.
Routes supply tenant/resource/action as trusted program configuration. The
Consumer registry does not claim a tenant for the identity, so matching a route
tenant alone is not evidence of tenant ownership; tenant-qualified group names
can separate role namespaces. `requireTenant` optionally adds a static map from
verified Consumer ID to route tenant, validating four slots as a complete
snapshot and requiring unique active IDs. This mapping is still program
configuration, not an intrinsic registry tenant claim or a storage-isolation
guarantee. Updated rules/bindings require a newly loaded program. The native
tests cover independent old/new program snapshots, not in-process RCU mutation.
See [the language contract](language-card.md#static-consumer-to-tenant-binding),
[the RBAC example](../examples/consumer-rbac-auth.rut), and
[the tenant-binding example](../examples/consumer-tenant-rbac-auth.rut).

## Audit of executable gaps

The shared metadata scope primitives now include `jwtHasAnyScope` alongside
`jwtHasScope` and `jwtHasAllScopes`. The any-list operation admits at least one
exact configured permission from a 1–1024-byte policy list, while validating the
whole policy and whole granted scope string before allowing access. Missing,
malformed or non-string claims, duplicate JSON names and invalid policy fail
closed. Case/prefix/wildcard matching is not introduced.

`jwt_scopes.requireAny` and `requireAll` preserve an already authenticated
document, distinguish invalid policy (503) from missing permission (403 with an
insufficient-scope challenge), and can consume authenticated active introspection
metadata. They do not verify signatures or contact an AS. The native/JIT tests
cover an independent permission-set oracle, malformed suffixes after a match,
policy bounds, scratch aliases and document preservation. The registered epoll
and io_uring native HTTP tests use real signed HS256 fixtures, wrong/expired
tokens, duplicate Authorization, and valid/malformed/oversized route policies.
See [jwt-scope-lists-auth.rut](../examples/jwt-scope-lists-auth.rut).

The 2026-10-27 audit separates these layers:

- Header stripping is implemented: `req.remove` removes every case-insensitive
  occurrence before forwarding while auth reads the original request. See
  `examples/auth-proxy.rut` and the language card's credential-stripping section.
  Verified identity values can be explicitly replaced in a selected match arm.
- `apiKeyOrBasic` supports one Consumer. `multiAuth` now checks four configured
  slots (Bearer/Basic for each of two Consumers), rejects ambiguous ownership,
  and returns metadata from the matched configuration. This is a static bounded
  policy, not a persistent Consumer registry or a claim of plugin equivalence.
- RS256/ES256 JWK/JWKS policies support bounded authenticated refresh, optional
  trusted bounded A/AAAA DNS with CNAME support and exact issuer/JWKS-URI discovery.
  The remote access-token integration composes that cache with strict `at+jwt` claims,
  client and scope
  checks. Live and durable token revocation remain outstanding.
- Anonymous access uses `req.headerCount("Authorization")` to distinguish
  absence (0) from a singleton empty field (1) and duplicates (2+, or -1 for
  parse failure). `auth.apiKeyOrAnonymous` returns the explicit guest identity
  only for proven absence; malformed, duplicate or invalid credentials never
  downgrade to anonymous.
- External authorization now has bounded response-consuming `httpCall` with
  cancellation/close tests, and an OPA Data API authorization library. OAuth2
  introspection now has its own authenticated request and metadata-policy
  helpers; cached authorization/refresh remains outside that per-request profile.

The Standard Webhooks identity middleware is integrated here. Persistent replay
claims now exist separately for Standard Webhooks, fixed signed requests and
GitHub signed-body digests; freshness checks alone still do not prove replay
protection. The bounded Consumer policy work from #924, required credentials
from #925, and header-count primitive from #926 are also present.

### Signed-request HMAC-SHA256 subprofile

`signed_request_hmac_sha256_valid` verifies a fixed native profile inspired by
APISIX HMAC Authentication. `auth.signedRequest(keyId, key, consumerId,
credentialId)` is the Rut policy helper. It reads the implicit request context,
binding the parsed request's actual method and original target, unique
Authorization/Date/Digest fields, and full
body; it rejects chunked HTTP/1 bodies and requires body completion before
handler execution. Rut/JIT exposes a 16 KiB body limit and fails closed above
it; the native verifier limit remains 1 MiB. It does not claim full APISIX or
Kong plugin compatibility.

The caller supplies the exact method, origin-form request target, singleton
Authorization/Date/Digest values, exact raw body bytes, trusted key ID/secret,
and trusted UTC epoch seconds. `Authorization` must contain exactly four
quoted parameters, in any order:

```text
Signature keyId="...",algorithm="hmac-sha256",headers="@request-target date digest",signature="..."
```

Unknown, duplicate, missing, malformed, or trailing parameters fail closed.
The only accepted method tokens are uppercase GET, POST, PUT, DELETE, PATCH,
HEAD, OPTIONS, and TRACE; CONNECT is rejected because this profile signs only
origin-form targets. The target must start with `/`, may include its original
query bytes, and is never decoded or normalized; whitespace, controls, `#`,
and targets over 8192 bytes are rejected.

Date must be a canonical 29-byte IMF-fixdate in GMT with a valid calendar date
and matching weekday. Its timestamp must be within 300 seconds of the supplied
clock, inclusive. Digest is mandatory even for an empty body and must equal
`SHA-256=` followed by canonical padded Base64 of SHA-256 over the exact raw
body. The signature is canonical padded Base64 of the HMAC-SHA256 result over
these exact bytes (each line ends in LF):

```text
trusted-key-id
UPPERCASE-METHOD exact-origin-form-target
date: exact-Date-value
digest: SHA-256=canonical-padded-Base64-body-hash
```

Trusted key IDs are 1–128 visible ASCII bytes excluding quote, backslash, and
comma; secrets are 1–4096 bytes; native bodies are at most 1 MiB; Authorization
is at most 4096 bytes. Verification uses fixed stack buffers and existing
crypto primitives, with no heap allocation or retained input views; the native
verifier returns only a boolean. The Rut `auth.signedRequest` policy returns
503 for empty configured key or identity metadata and 401 with
`WWW-Authenticate: Signature` for rejected requests. Successful identity
fields come only from trusted configuration. Freshness checks do not prevent replay; callers
processing non-idempotent actions need durable replay state. The signed fields
do not include Host/authority or a nonce. Configure trusted keys for a bounded
endpoint/route scope and use durable deduplication if an authenticated request
can trigger a replay-sensitive side effect. This is not full HTTP Message
Signatures, APISIX, or Kong equivalence. See
[`signed-request-auth.rut`](../examples/signed-request-auth.rut).

`auth.rotatingSignedRequest` adds a static two-slot key-ID/key window for the
same signed-request profile. It validates all metadata and slot pairing before
examining the request, rejects duplicate enabled key IDs, verifies both slots
against one captured request, and returns the matched configured credential
ID. Clearing the previous slot revokes it. This does not add dynamic key
refresh or replay persistence. See
[`signed-request-rotation.rut`](../examples/signed-request-rotation.rut).

`middleware/signing_keys.rut` provides a bounded eight-key registry grouped as
four two-key snapshots for both the signed-request and Standard Webhooks
profiles. Enabled slots require a stable key ID, secret, Consumer and credential
ID; fully empty slots are unused. Configuration validation rejects partial
slots, duplicate key IDs/secrets, empty identity metadata and a registry with no
enabled key. The signed-request helper selects by the signed Authorization key
ID and verifies the original request; the webhook helper tries enabled keys in
declaration order. Routes must validate the snapshot first (503) and treat the empty
returned Consumer ID as 401; the helpers also validate internally and fail
closed with that sentinel. This is a trusted immutable snapshot adopted by
loading a new program: it adds no per-request key loading, remote refresh or new
syntax. See [signing-key-registry.rut](../examples/signing-key-registry.rut).

## Bounded multi-Consumer authentication

`auth.ConsumerCredentials` contains trusted `consumerId`, `key`, `credentials`
(`user:password`), `keyId` and `passwordId` strings. Pass two configurations and
`req.authorization.or("")` to `auth.multiAuth`. Both Consumers must have distinct,
nonempty IDs, and all credential IDs must be nonempty, even for disabled slots.
Empty secrets disable individual slots; at least one slot must remain enabled.
A shared nonempty Bearer key or Basic credential across the two Consumers is a
503 configuration error, independently of the presented request. This prevents
configuration order from deciding credential ownership.

Each enabled method retains its native syntax/size validation. Matching uses
only one singleton Authorization field, with no query/header fallback. Invalid,
missing, duplicate or unknown credentials return 401 with Bearer and Basic
challenges. Successful identity/credential IDs come only from the matched
configuration, including when the client supplies spoofed identity headers.
Disabled Consumer slots cannot authenticate. Configuration is compiled in; change
and restart to rotate/revoke credentials. See `examples/multi-consumer-auth.rut`.

The JIT request matrix checks both methods for both Consumers, exact identity
mapping, cross-method confusion, duplicate Authorization, disabled slots,
ambiguous ownership and bad metadata. Consumer authorization remains a separate
step after verification.

## Two-Consumer custom-header key policy

`auth.multiHeaderKey(presented, first, second)` checks one raw singleton custom
header key against two `auth.HeaderKeyConsumer(consumerId: ..., key: ...,
credentialId: ...)` records. Consumer IDs must be nonempty and distinct, both
credential IDs must be nonempty, at least one key must be enabled, and duplicate
nonempty keys are rejected as ambiguous configuration with 503 before checking
the request. Empty keys disable their slots. A missing, wrong, duplicate or
otherwise unmatched key returns 401 with `WWW-Authenticate: ApiKey`; success
publishes the matched configuration's identity metadata and method `apiKey`.
The helper does not retry Authorization, query or body values. Authenticate
before Consumer/group authorization, and call `req.remove("X-API-Key")` before
forwarding when the upstream must not receive the key. The JIT matrix covers
both Consumers, disabled/conflicting configurations, exact value matching,
spoofed identity headers, duplicate fields, authorization order and removal
from forwarded requests. See
[the runnable example](../examples/multi-header-key-auth.rut).

## Binding multiple verified credentials to one Consumer

Import `middleware/identity_auth.rut`.
`identity_auth.requireSameConsumer(first, second, policyId)` binds two successful
`auth.Identity` results in the same trusted Consumer ID namespace. Both
identities must have nonempty Consumer IDs, credential IDs and methods, neither
may have method `anonymous`, and Consumer IDs must match exactly, including
case. Mismatching Consumers, guests or incomplete metadata return 403 without an
authentication challenge. An empty trusted policy ID returns 503 before the
binding checks. Success returns the matched Consumer, the configured policy ID
as credential ID, and method `boundCredentials`. Subsequent Consumer/group
checks remain separate authorization steps.

Run both actual verifiers first. A missing, invalid or duplicate credential
retains that verifier's 401 response and challenges; never catch failure and
substitute a guest. This helper does not verify credentials or prove Identity
provenance. A constructed Identity, repeated verifier result, matching credential
ID or method name does not establish two independent factors. Callers must choose
the credential sources, enforce their individual trust policies, and map both
results into the same Consumer namespace. Do not bind an arbitrary external JWT
subject to a local Consumer merely because the strings happen to match.

[bound-credentials-auth.rut](../examples/bound-credentials-auth.rut) requires
Basic and a custom-header key through separate two-Consumer registries. Alice's
password plus Bob's valid key returns 403; either invalid credential returns 401;
matching Alice or Bob credentials succeed, while `/alice-only` still rejects Bob.
The JIT matrix checks both HTTP/1 versions, source duplication, spoofed metadata,
query/body non-fallback, original reads after stripping, exact ID matching,
malformed/guest identities, policy failures and authentication-before-binding
precedence. Registered native-loaded HTTP tests exercise the real example on
epoll and io_uring: both HTTP/1 versions, both Consumer pairs, swapped ownership,
each invalid or duplicate source, challenge ordering, stripping and policy errors.
No registry, session, replay state or language primitive is added.

## Required custom-header key pair

`header_auth.requireBoth(firstPresented, secondPresented, config)` requires two
opaque header keys for one Consumer. Import `middleware/header_auth.rut` and use
`RequiredHeaderKeys(consumerId: ..., firstKey: ..., secondKey: ..., policyId: ...)`
from trusted configuration. Both keys must be nonempty and distinct; empty keys
never disable a factor. Empty Consumer/policy IDs and reused keys return 503
before evaluating credentials. The policy ID names the required pair.

Read each credential with `req.uniqueHeader("...").or("")` from two distinct
original header names. Missing, empty, duplicate, wrong, swapped or combined
values return 401 with `WWW-Authenticate: ApiKey`; there is no Authorization,
query, body or guest fallback. Exact constant-time comparisons authenticate both
keys. Success returns the configured Consumer, policy ID as credential ID, and
method `apiKeyAndApiKey`. Apply Consumer/group authorization afterward; it can
still return 403. Do not construct either configuration or identity from client
metadata. Callers are responsible for choosing distinct header names; the value
helper cannot verify where its inputs originated.

Use TLS and remove both credential headers before forwarding. Original singleton
reads still work after removal. Replace the static configuration to rotate or
revoke; this helper adds no registry, session or replay state. Requiring two shared
secrets does not establish independent multi-factor authentication. See
[required-header-keys-auth.rut](../examples/required-header-keys-auth.rut).
The JIT matrix covers both HTTP/1 versions, each missing/invalid factor, duplicates
in either header, swapped credentials, spoofed metadata, configuration failures,
original reads after stripping, and authentication before authorization.

## Required credentials and bounded authorization union

`auth.headerKeyAndBasic(presentedKey, authorization, key, credentials, consumerId,
policyId)` requires both an exact opaque header key and valid Basic credentials.
There are no disabled slots or fallback methods. Pass the header key from
`req.uniqueHeader("X-API-Key").or("")` and the Basic field from
`req.authorization.or("")`. Missing, malformed, duplicate or wrong input in either
source returns 401, even when the other source verifies. Empty trusted keys,
credentials, Consumer IDs or policy IDs return 503. The published Identity uses
method `apiKeyAndBasic` and the configured policy ID as its credential ID, naming
the required pair. This is an explicit pair of shared credentials, not a claim
of independent multi-factor assurance. Both verifiers reuse the existing runtime.

`auth.requireAnyConsumer(identity, first, second)` allows either of two exact,
case-sensitive configured Consumer IDs and preserves the verified Identity.
Empty policy IDs return 503; an identity outside the set returns 403. A case or
prefix match does not count. Repeating `requireConsumer` applies intersection,
so it cannot implement this union. Authenticate before either policy helper:
missing/invalid credentials remain 401. Chained explicit deny checks still take
precedence when they occur first. No group membership is inferred from client
headers, and these ordinary functions do not prove the origin of a constructed
Identity. See the `/both-credentials` and `/allowed-consumers` example routes.

The JIT matrix covers each missing/wrong/duplicate factor, both valid factors,
configuration failures, each allow-set member, case/prefix mismatches, invalid
auth before authorization, and deny-before-allow composition.

## Current audit: executable optional authentication

The missing-versus-duplicate distinction is now available through
`req.headerCount("Authorization")`: 0 proves absence, 1 includes an empty field,
2+ reports duplicates, and -1 reports parsing failure. The field name is a
literal HTTP token, counts use original headers, and header overflow cannot
silently report absence. A nil singleton value alone is still insufficient.

`auth.apiKeyOrAnonymous(count, authorization, key, consumerId, credentialId,
anonymousId)` takes that count and `req.authorization.or("")` from the same
request. Only count 0 with an empty value returns the explicit anonymous
Consumer with method `anonymous` and no credential ID. Count 1 must verify the
configured Bearer key. Empty or malformed presented fields, wrong schemes/keys,
duplicates, parse failures and inconsistent count/value combinations return
401, with no retry using a different source. Empty configuration or equal guest
and authenticated Consumer IDs returns 503 even when credentials are absent.
The guest ID is intentionally distinct, and all metadata comes from configuration.

This is optional authentication for an explicitly public route, not a session
or permission to bypass authorization. Applying `requireConsumer` afterward can
reject the guest with 403; invalid authentication still returns 401. Leading
credential-removal effects cannot turn a presented credential into absence.
See `examples/anonymous-auth.rut`. The JIT matrix covers identity spoofing,
empty/duplicate/malformed input, body/header separation, config errors, private
route authorization and original reads after removal.

The audit retains these separate outstanding gates:

- Token-level live/durable revocation remains separate from the configuration-owned
  RS256/ES256 verifier and bounded remote access-token profile.
- Forward-auth/OPA/introspection need reusable bounded response-consuming callouts
  with both-backend failure/cancel/close and buffer-lifetime evidence.
- OAuth/OIDC login, replay prevention and dynamic identity lifecycle require
  persistent state and explicit shard/node consistency, not local best-effort cache.
- mTLS identity mapping, expanded LDAP directory profiles and SAML/CAS need complete protocol-specific evidence.

This branch is based on main with the bounded Consumer policy work from
[#924](https://github.com/hurricane1026/Rut/pull/924), required credential pairs
and the exact Consumer allow union from
[#925](https://github.com/hurricane1026/Rut/pull/925), and the header-count
primitive from [#926](https://github.com/hurricane1026/Rut/pull/926). The
Standard Webhooks middleware still has a separate main integration tracked by
[#934](https://github.com/hurricane1026/Rut/pull/934), which is not included here.
## Optional multi-Consumer authentication

`auth.multiAuthOrAnonymous(count, authorization, first, second, anonymousId)`
extends absence-only optional access to both Bearer and Basic across the two
configured Consumers. Count and singleton value must come from the same original
Authorization field. Only count 0 with an empty value returns the configured
guest, with no credential ID and method `anonymous`. A presented field must
verify through `multiAuth`: empty/wrong/malformed input, duplicates, parse
failures and inconsistent count/value combinations return 401 with ordered
Bearer and Basic challenges. Disabled credentials cannot fall back to guests.

Consumer-pair validation applies even to absent credentials. An empty or colliding
guest ID, ambiguous secret ownership, duplicate/empty Consumer IDs, missing
credential IDs or all methods disabled returns 503. Identities and credential
metadata come only from configuration; client identity headers have no authority.
Private routes still authorize explicitly and can deny a valid guest with 403.
Removing Authorization before calling the helper cannot manufacture absence.

The JIT request matrix covers both methods for both Consumers, guest metadata,
spoofed identity, duplicates, malformed input, body/header separation, disabled
Consumer slots, configuration failure before fallback, challenge fields and
public/private authorization on HTTP/1.0 and HTTP/1.1 request buffers. This is
handler-level coverage; the existing network backends are unchanged. See
[optional-multi-auth.rut](../examples/optional-multi-auth.rut).

## Custom-header API Key rotation and optional access

`header_auth.multiHeaderKeyOrAnonymous` accepts the same two trusted `HeaderKeyConsumer`
records as `multiHeaderKey`, exposed as `header_auth.HeaderKeyConsumer`, plus
original selected-header count, singleton value and an explicit guest ID.
Only count 0 with an empty value publishes the guest;
count 1 must verify an enabled key. Empty, wrong or duplicate fields, parse errors
and inconsistent evidence return 401 with an ApiKey challenge. The whole pair is
validated first: nonempty distinct Consumer IDs, nonempty credential IDs even for
disabled slots, at least one enabled key and no shared enabled key. An empty
guest ID or one equal to either configured Consumer also returns 503, including
when no credential was presented. Disabled Consumers cannot become guests.

Successful identities retain the selected Consumer and credential IDs; guests
have method `anonymous` and an empty credential ID. Authorization can still deny
a valid guest with 403. Header removal preserves original reads, and query,
body, Authorization and client identity headers cannot supply alternate keys or
metadata. The JIT matrix covers both HTTP/1 versions, disabled slots, ambiguous
ownership, duplicate/empty fields, configuration failures on absent requests,
inconsistent count/value pairs and public/private/removal composition. See
[optional-multi-header-key-auth.rut](../examples/optional-multi-header-key-auth.rut).
The registered epoll/io_uring integration tests exercise the native-loaded
example with both HTTP/1 versions under enabled, disabled and ambiguous key
configurations, checking public/private routes, original reads after removal,
identity metadata and challenge fields.

`auth.rotatingHeaderKey` adds a current/previous opaque key window for a single
configured Consumer. Use `req.uniqueHeader("X-API-Key").or("")`; disabled slots
never authenticate an empty value. Both credential IDs stay nonempty even when
a slot is disabled. Current wins a tie; removing the previous key revokes it
after configuration reload/restart. Successful metadata comes only from the
configured Consumer and selected credential ID. Invalid credentials receive an
ApiKey challenge with 401; invalid configuration returns 503.

`auth.headerKeyOrAnonymous` requires count and singleton value from the same
original custom header. Only count 0 with an empty value grants the explicit,
distinct guest Identity with empty credential ID and method `anonymous`.
Empty/wrong/duplicate fields, parser errors and inconsistent arguments receive
401, never guest fallback. Empty trusted configuration or colliding Consumer IDs
returns 503 even when the field is absent. Authenticate before applying explicit
Consumer/group authorization; a guest can still receive 403.

Both functions select exactly the configured header source. Authorization,
query and body values do not supply fallback credentials. Reads continue to use
the original request after leading credential-removal effects. The JIT matrix
covers both HTTP/1 versions, disabled and revoked slots, equal keys, opaque
values, metadata spoofing, duplicate/malformed input, configuration failures,
inconsistent presence evidence and denial of guests on private routes. See
[the runnable example](../examples/header-key-policies-auth.rut). These are
compiled-in policies, not a dynamic credential registry.

## Static Consumer groups

`auth.ConsumerGroups` binds one verified Consumer ID to up to two exact,
case-sensitive group names. `auth.requireGroup(identity, group, first, second)`
checks one group, while `auth.requireAnyGroup(identity, first, second, member1,
member2)` allows either exact group. `auth.requireAllGroups(identity, first,
second, member1, member2)` requires both distinct exact groups in the same
Consumer record. None combines memberships across Consumers, and every helper
preserves the full verified identity on success; empty membership slots are
disabled. Empty group names, equal `requireAllGroups` required names, or invalid
membership configuration return 503. Equal required names remain valid for
`requireAnyGroup`. Missing, malformed, duplicate or invalid credentials remain
authentication failures, while a valid identity outside the requested groups is
denied with 403. Empty or duplicate Consumer IDs are configuration failures.
Group membership comes only from trusted configuration, not client identity or
group headers, and is compiled in until restart.

The JIT matrix covers successful single, either-group and both-group membership
in either slot order; rejects groups split across Consumers, empty slots,
case/prefix mismatches, unknown Consumers, malformed group configuration,
spoofed identity/group headers, invalid and duplicate credentials, and deny
before allow. See `examples/consumer-group-auth.rut` and
`examples/consumer-group-all-auth.rut`.

### Explicit group denial and precedence

`auth.denyGroup(identity, denied, first, second)` rejects a single exact group;
`auth.denyAnyGroup(identity, firstDenied, secondDenied, first, second)` rejects
either group. Both use the same trusted membership snapshot and preserve the
verified Consumer, credential ID and method on success. Unknown Consumers deny
with 403 rather than bypassing the policy; a registered Consumer with no groups
can pass. Empty denied names and invalid membership records return 503, even if
the invalid record belongs to a different Consumer. Repeated denied names are
idempotent; names remain case-sensitive with no prefix or wildcard matching.

Run authentication first and denial before an allow check. A Consumer belonging
to both a denied and allowed group receives 403; missing, malformed or duplicate
credentials still receive 401. Anonymous identities are not implicitly added to
the membership registry. Removing a denied membership can permit a registered
Consumer again; removing the Consumer record does not grant access. This remains
a compiled-in, bounded policy, not a dynamic registry or membership lifecycle.

The JIT request matrix covers Bearer/Basic metadata preservation, both Consumer
positions and membership slots, case/prefix distinctions, empty slots, malformed
configuration, spoofed identity/group headers, deny-before-allow composition,
unknown verified Consumers and optional-auth guests. See
[the runnable example](../examples/consumer-group-deny-auth.rut).

## Static HS JWT secret rotation

`auth.rotatingJwtDocumentHs256` / `Hs384` / `Hs512` verify against an explicit
current/previous secret window, preserving a fixed trusted algorithm. Empty
secrets disable slots; both disabled returns 503. Nonempty keys retain the
existing 32/48/64-byte verifier minimums. Removing the previous secret revokes
that slot after configuration reload/restart. Token `kid`/URL hints do not select
or fetch keys, and no algorithm fallback is performed.

Both bounded decoders run, with independently request-owned claims bytes; their
first successful result is selected. A failed second decode cannot erase a
successful first result. This is signature verification only. The example
composes issuer/audience/time/subject validation and exact scope authorization;
signed but expired, premature or wrong-recipient tokens remain 401, and missing
scope returns 403. The policy credential ID comes from trusted configuration,
not token headers or the matched key. Live rotation and durable revocation remain
separate work.

The JIT matrix uses independently Python-signed tokens for all three algorithms
and covers slot disabling/revocation, equal keys, wrong-key/algorithm signatures,
malformed JOSE/claims, duplicate Authorization, spoofed identity headers and
claims preservation after the second verification. See
[the native-capable example](../examples/jwt-secret-rotation-auth.rut).

## Implementation order and gates

1. Complete local credential foundations and signed-message primitives. Add
   independent RFC vectors, binary/empty/oversize inputs, duplicate fields,
   rotation/revocation and JIT-to-runtime evidence.
2. Complete signed-request freshness/replay policy, remaining asymmetric algorithms,
   and remote JWKS refresh.
   Canonicalization and supported algorithms must be explicit profiles, with
   negative interoperability vectors; do not accept token-controlled algorithms.
3. Build reusable bounded response-consuming callouts, then forward-auth, OPA
   and introspection. Both epoll and io_uring must cover failure, cancellation,
   close and buffer lifetime before authentication depends on the response.
4. Build sessions and persistent single-use state, then OIDC/OAuth2/upstream
   tokens. Test concurrent refresh, rotation, replay and IdP outages.
5. Add direct LDAP, mTLS mapping and SAML/CAS/provider adapters with full protocol
   fixtures. Existing TLS server support is insufficient proof of client identity.

Use Rut modules for policy; add only reusable bounded primitives to C++.
Preserve shard-owned state and RCU configuration. No new keywords, external
libraries, synchronous network calls or secret-bearing logs are introduced.
Every completed row needs focused negative tests and actual end-to-end evidence.

## HMAC profile delivered here

The builtin verifies full lowercase hexadecimal HMAC-SHA256 over exact bytes.
Input limits are 4096 key bytes and 1 MiB message bytes; the request-body ingress
limit remains independent. Empty messages are valid, empty keys disable a slot,
and no arbitrary algorithm is accepted by the primitive. An optional fourth argument
sets the exact trusted prefix (up to 64 bytes); omitted means no prefix. The GitHub
Rut helper separately requires `sha256=` and a unique signature header.

Fixtures: [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) cases 1/2/6 and the
[published GitHub vector](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries).
Tests cover tampering, canonical signature syntax, binary/empty inputs, bounds,
ambiguous fields, configuration errors and previous-key revocation. Verification
alone intentionally makes no delivery replay guarantee. A duplicate delivery can
still verify successfully; receiving applications must deduplicate durable side
effects until a complete gateway replay policy is implemented.

### GitHub Webhook secret rotation

`auth.rotatingGithubWebhook` evaluates trusted current/previous keys against the
same raw body and singleton `X-Hub-Signature-256` value. Both slots retain the
exact `sha256=` prefix and full lowercase SHA-256 digest requirement. Empty keys
disable slots, while Consumer and both credential IDs must be nonempty. Current
wins a tie; removing the previous key revokes it after configuration reload or
restart. Both disabled keys or empty metadata returns 503, and verification
failures return 401. Successful identity uses configured Consumer/credential IDs
and method `hmac`, never client identity headers.

The JIT matrix uses independently Python-signed ordinary, empty and binary body
fixtures. It covers both HTTP/1 versions, disabled/revoked/equal keys, metadata
errors and spoofing, duplicate signature fields, wrong algorithms/prefixes,
noncanonical/truncated hex and body tampering. The native-capable
[example](../examples/github-webhook-rotation-auth.rut) verifies before JSON
processing. Repeated authenticated deliveries can still verify during the
window: this adds no timestamp policy, delivery-ID binding or durable replay
store, and does not complete the signed-request/replay acceptance gates.
HTTP/1 delivery in the example retains the current buffered-body profile:
chunked requests are rejected with 400 at admission, before verification.

## Native fixed-profile HS256 issuance

`jwt_hs256_issue` and the Rut/JIT `jwtIssueHs256(subject, issuer, audience,
key, ttl)` builtin emit a compact token with exactly `sub`, `iss`, `aud`, `iat`
and `exp`, using the fixed `{"alg":"HS256","typ":"JWT"}` protected header.
It accepts only a 32–4096-byte HMAC key, nonempty valid UTF-8 claim strings,
positive caller-supplied Unix seconds, and TTL 1–86400 seconds with checked
expiry addition. NUL and ASCII controls reject; quotes and backslashes are
escaped. Claims and output are bounded to 8192 and 11004 bytes respectively.
The native APIs use existing pinned static SHA-256 HMAC support, write only to
caller-owned buffers, retain no views and reject buffer aliasing. The native
`jwt_hs256_issue_with_id` adds exactly one caller-supplied `jti` string under
the same validation and size bounds; the caller is responsible for ID
uniqueness. The Rut/JIT five-claim builtin samples realtime once and stores a
successful token in the request JSON arena; failure returns nil.
`Crypto.issueJwtHs256` is its qualified wrapper. `auth.jwtForIdentityHs256`
uses `identity.consumerId` as `sub`, but Identity values carry no authentication
provenance, so call it only after successful authentication.

The Rut/JIT `jwtIssueHs256WithId` and `Crypto.issueJwtHs256WithId` variant adds
one caller-supplied `jti` string; `auth.jwtForIdentityHs256WithId` provides the
same identity-based subject convenience. Issuance does not guarantee
uniqueness or prevent replay. `auth.requireUnrevokedJwt` checks only its
configured static two-ID snapshot. Tests cover strict claims round-trip,
failures, tampering, zero allocations, and JIT request-arena ownership.
Arbitrary claims and other signing algorithms are not supported.

The native and Rut/JIT `jwtIssueHs256WithIdAndScope` APIs add exactly one
trusted `scope` string claim to the `jti` profile. The value is a nonempty
list of ASCII OAuth scope tokens separated by single spaces, sharing the
strict grammar used by `jwtHasScope`; malformed or non-ASCII lists fail issuance.
Identity helpers require callers to authenticate first.
Consumers verify signature and issuer/audience/lifetime, apply the static jti
snapshot check, then authorize scope. There is no live revocation or replay
protection.

## Asymmetric key ownership foundation

The internal `RsaPublicKey` owner loads one canonical SubjectPublicKeyInfo DER
object during configuration preparation. It bounds input to 8192 bytes and
accepts ordinary RSA public keys with 2048–4096-bit odd moduli and exponent
65537. Wrong key types, RSA-PSS-restricted keys, trailing data, noncanonical
encodings and unsupported parameters fail before publication. Input storage
may be released after loading; crypto resources remain with the owner.

An owner cannot be copied or overwritten while loaded. Build a new owner for a
replacement configuration generation; retain the old generation until its last
reader drains, then destroy it. Parsing and destruction are configuration work,
never request-path operations. Failure does not leave a partially published key
or pollute the caller's crypto error queue.

The native `RsaSha256Verifier` retains a key reference and initializes mutable
BN/Montgomery scratch before activation. Each shard initializes its own verifier on that shard before serving requests,
including warming crypto thread-local state.
It verifies raw fixed-width RSASSA-PKCS1-v1_5 SHA-256 signatures over exact bytes
(up to 1 MiB), comparing the entire canonical encoded message. It rejects
out-of-range representatives, malformed padding and DigestInfo, and mismatches.
Tests cover the RFC 7515 A.2 vector, 2048/2049/3072/4096-bit generated keys,
empty/binary/bounded messages, owner release, and crypto allocation hooks that
observe zero request-path allocations after initialization.

The native decoder and trusted configuration importers below build on this
foundation. A Rut key type, request-driven key selection and JWKS refresh remain
acceptance work; the native slices do not complete asymmetric authorization.

## Fixed-key RS256 compact JWT decoding

The native `jwt_rs256_decode` verifies compact JWS with a caller-selected,
shard-owned RSA verifier. It requires RS256, canonical unpadded base64url, an
object protected header (1024 bytes maximum) and object claims (8192 bytes
maximum). Duplicate decoded JSON names fail closed. `crit` and `b64` extensions
are rejected; `kid`, `jku` and other hints never select or fetch a key. The exact
encoded header and payload are authenticated before claims are published.

The caller supplies output and JSON workspace. On failure output length is zero
and the document is invalidated; on success the document borrows the output.
Signature verification alone is not authorization: apply issuer/audience/time
and subject policy using `jwt_claims_valid`. This is native coverage, with RFC
7515 A.2 and authenticated negative-profile tests. Rut configuration/JIT wiring,
request-driven key selection and JWKS refresh remain pending.

### Fixed RS256 public JWK configuration

The native configuration-only `RsaPublicKey::load_rs256_jwk` imports one public
RSA JWK into the existing owning key object. This deliberately restricted profile
requires `kty: "RSA"`, `alg: "RS256"`, minimally encoded unpadded base64urlUInt
`n`, and `e: "AQAB"` (65537). It retains the DER loader’s 2048–4096-bit odd
modulus bounds. Optional `use` must be `"sig"`; optional `key_ops` must be
exactly `["verify"]`. RSA private parameters, duplicate decoded JSON names,
noncanonical integers and inputs above 8192 bytes are rejected. A loaded owner
cannot be replaced without reset, and does not borrow the JSON input.

Unknown metadata is ignored and never establishes trust: no `kid` selection,
certificate processing, URL fetching, JWK-set handling or JWKS refresh occurs.
The caller must supply trusted configuration. Import allocates only during
configuration; request verification continues through the existing shard-owned
verifier. The configured RS256 integration below supplies the Rut/JIT
authorization surface around this native importer.
The representation follows [RFC 7518 §6.3.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.3.1)
and the usage fields follow [RFC 7517 §4](https://www.rfc-editor.org/rfc/rfc7517.html#section-4),
with the stricter mandatory algorithm policy described above.

### Trusted configuration selection from JWK Sets

`RsaPublicKey::load_rs256_jwks` selects one key from a trusted, locally supplied
JWK Set by an explicitly configured, case-sensitive `kid`. Input is bounded to
8192 bytes and 16 key objects. Every entry must have a nonempty decoded string
`kid` of at most 128 bytes; duplicate decoded IDs anywhere in the set reject
the whole configuration, including duplicate IDs unrelated to the selected key.
Unknown IDs fail without fallback. Selected keys must pass the fixed public
RSA/RS256 importer; unselected objects need only satisfy the ID constraints and
may represent other algorithms. The whole set is checked before publication.

This is configuration work with independent key ownership, not request-driven
selection or remote JWKS retrieval. Token header hints cannot trigger import,
fetching, fallback or refresh. Rotation still requires preparing a replacement
configuration generation and draining readers of the old generation. No Rut/JIT
key API or live JWKS lifecycle is added.

The native integration fixture exercises JWK Set import, verifier activation,
configuration/owner release, compact JWT verification, issuer/audience/expiry
policy and exact scope checks together. It also confirms that signed token key
hints do not change the configured key and observes no crypto allocations on
that verification path. This is native integration evidence, not Rut/JIT or HTTP
end-to-end coverage.

### Approved multi-key ownership and per-shard activation

The native `Rs256KeySet` prepares an explicitly approved subset of a local JWK
Set: 1–16 unique, nonempty decoded IDs, each at most 128 bytes, with source JSON
at most 8192 bytes. Every approved entry must satisfy the existing fixed RSA/
RS256 public-key importer. Unapproved entries never become trusted merely by
appearing in the source; the existing whole-set ID shape/uniqueness checks still
apply. A missing approved key or any invalid selected key rolls back all prepared
entries. A loaded set cannot be overwritten without explicit reset.

`Rs256VerifierSet` initializes separate mutable verification workspaces on each
execution shard before serving requests. Each retains independent key references
and copies the canonical IDs. Configuration JSON, approval-list storage and the
source key owner may then be released. Selection compares exact decoded ID bytes
with no case folding, prefix match, empty/default key or unknown-key fallback.
The returned pointer and ID view belong to that verifier set and expire at its
reset/destruction; a selection is not proof of authentication.

Generation changes require preparing new owners and shard-local workspaces,
then retaining old ones until their readers drain. This foundation adds no live
JWKS refresh, Rut key/configuration surface or automatic token `kid` selection.
Tests cover subset trust, failure rollback/reuse, source lifetime, 16-key/128-byte
bounds, embedded-NUL IDs, the independent RFC 7515 verification vector, and two
concurrent threads activating their own verification state.

## RS256 verification and claims publication

The native `jwt_rs256_validate` entry point verifies the fixed-key compact JWS
and applies the existing strict `jwt_claims_valid` policy before publishing its
claims document and output length. Caller-configured issuer/audience, nonempty
subject, integer expiry, optional nbf/iat and a positive caller-supplied clock
are mandatory policy checks with zero skew. Signed but expired, premature or
wrong-recipient tokens fail with an invalid document and zero output length.
The caller must still enforce scopes, revocation and replay policy, and must
not use unspecified output bytes after failure. Tests cover signed claim-policy
failures, malformed/tampered tokens, stale-publication invalidation and crypto
allocation hooks. The configured Rut/JIT/native integration below uses this same
profile with approved protected-header kid selection.

## Standard Webhooks symmetric verification

The native `standard_webhook_valid` implements a bounded HMAC-SHA256 `v1`
profile over the exact `id.timestamp.body` bytes, following the
[Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md).
The caller supplies trusted decoded secret bytes (1–4096 bytes, not a `whsec_`
string), a positive Unix clock and a tolerance of 0–300 seconds. Both past and
future boundaries are inclusive. Use endpoint-specific strong keys; signature
headers never supply keys or select an algorithm.

The ID is 1–256 visible ASCII bytes without a period; timestamps are canonical
positive signed-64-bit decimal seconds. Raw bodies may be empty or binary and
are bounded to 1 MiB. Signature headers are bounded to 4096 bytes and 16 entries
separated by exactly one space. `v1` entries require canonical padded standard
Base64; unknown alphanumeric version tags with nonempty visible opaque values
are ignored. Malformed entries anywhere reject the entire header, including
suffixes after an otherwise valid signature. Multiple valid-format signatures
support sender key rotation. Callers may independently try another trusted key
within their configured rotation window.

A [durable rotation example](../examples/webhook-durable-rotation-replay-auth.rut)
combines current/previous keys with confirmed local AOF claims under one stable
signer namespace; the claim survives Redis and gateway restarts.

`auth.rotatingStandardWebhook` accepts current and previous decoded keys and
their configured credential IDs. Both slots are checked; the current slot wins
when both match. Empty keys disable slots, and removing the previous key revokes
that slot. Empty identity metadata or two disabled slots returns 503; invalid
signatures and malformed or duplicate headers return 401. Freshness is not
replay protection: verified IDs still need durable deduplication.

`hash_digest_parts` reuses existing stack digest/HMAC contexts over at most 16
borrowed spans, avoiding a body-sized concatenation buffer or request allocation.
Inputs are borrowed synchronously; no body JSON parsing or network operation
is needed. Rut callers must obtain singleton
`webhook-id`, `webhook-timestamp` and `webhook-signature` fields and reject
ambiguous HTTP fields before invoking the primitive.

Freshness does not guarantee uniqueness: a repeated ID can still verify inside
the time window. Applications must durably deduplicate authenticated IDs before
side effects, including cross-shard/node coordination. This slice adds no replay
store. Tests use fixed Python HMAC/Base64 oracle outputs with upstream Python
fixture inputs, tampering and malformed lists, rotation, size/clock boundaries,
and zero observed crypto allocations after warmup. HTTP/Rut end-to-end tests
exercise the identity helpers; persisted replay handling remains pending.

## Request-owned identity header storage foundation

The internal `rut_helper_req_set_owned_header` copies header names and values to
request-arena storage before recording a replace/dedupe operation. It validates
HTTP bytes and framing-reserved names before copying, limits copies to 8192 bytes
per request and retains the existing 16-operation limit. Invalid values, exhausted
storage or overflow poison forwarding rather than silently omitting an identity
header. Source buffers may be released or overwritten after recording; the
request arena must live through forwarding. HTTP/1 request and HTTP/2 stream
boundaries reset the copy budget. No inline per-connection byte buffer or new
allocator/dependency is added.

Rut `req.set` accepts non-optional runtime strings and uses this storage for
nonliteral values. A selected match arm after an authentication helper can replace
spoofed identity fields with verified metadata. Credential stripping remains
explicit, and callers choose the identity fields they trust and forward.


## Configured RS256 end-to-end integration

The native configuration-time `Rs256Policy::load_jwks` additionally accepts
JWKS bytes separately from trusted issuer, audience and approved key IDs. It
reuses the bounded key importer, rejects malformed or ambiguous key sets, and
owns the selected keys and trust metadata after a successful load. Failed
preparation leaves the key set invalid; a loaded policy is not overwritten.
This is an import boundary for a future refresh path: it does not fetch a URL,
authenticate a server, schedule refresh, publish an RCU generation, or expose
remote JWKS to Rut programs.

`jwtVerifyRs256(token, policy)` now connects approved public JWK Sets to Rut,
JIT handlers and exported native programs. The static policy binds issuer,
audience, approved kids and public JWKS. Invalid policies fail at compilation or
loading. Mutable verification state belongs to individual shards, activates
before accepts/config adoption, and is retained with its configuration generation
until readers retire. Unactivated/failed rows reject without lazy key import.

`auth.jwtDocumentRs256` verifies the Bearer signature and mandatory claims;
`auth.jwtIdentityRs256` additionally authorizes scope before publishing subject
and a trusted policy credential ID. HTTP tests cover valid tokens, signature
modification, wrong algorithms, unknown/missing kid, wrong issuer/audience,
expiry/future nbf, empty subject, scope rejection, duplicate Authorization and
clock failure. Native artifact tests remove the source after compiler exit and
verify against reconstructed configuration owners. Native crypto tests cover
approved multi-key rotation, removed-key rejection, independent generations and
zero crypto allocations during warmed verification.

See [the language card](language-card.md#rs256-with-a-configured-trust-policy)
for exact bounds and [the runnable example](../examples/jwt-rs256-auth.rut).
The bounded remote-JWKS and revocation-snapshot extensions are described below.
OAuth/OIDC and persistent online revocation/replay state remain separate work.


## Configuration-owned RS256 token revocation

The trusted policy accepts optional `revokedJtis` (up to 64 distinct, nonempty
IDs of at most 128 decoded bytes) and `issuedAfter` (positive i64 Unix seconds).
Supplying `revokedJtis`, even `[]`, requires a bounded nonempty string `jti`;
exact decoded matches reject. Supplying `issuedAfter` independently requires
integer `iat` strictly later than the cutoff, in addition to the existing
no-future-issuance rule. Configuration errors fail before activation. Signature,
claims and revocation must all pass before claims or identity are published.

Native tests cover escaped and binary IDs, exact case/prefix behavior, missing
and malformed claims, duplicate decoded IDs, bounds, cutoff equality, zero
observed warmed crypto allocations, independent shard rows, owned configuration
bytes and old/new generations. HTTP/JIT tests check 401 Bearer challenges and no
identity-body publication after revocation; native artifact tests apply the same
policy after compiler exit and source removal.

This is immutable snapshot revocation through the existing configuration/RCU
lifecycle. It does not add an online mutation API, distributed persistence,
remote JWKS refresh, or token replay protection. Old readers retain old policy;
operators must durably retain and distribute the source revocation configuration.
The complete JSON policy remains bounded to 8192 bytes. See the language card
for syntax and rollout semantics.



## Targeted Consumer lifecycle updates

Offline state and exact validity-window changes for existing Consumers and credentials preserve other fields,
including key representation and time bounds. Private group-array updates retain
explicit credential subsets and reject invalid memberships. CLI regressions cover
all four methods, raw/verifier records, strict arguments, private files, races and
publication failures. Native H1/H2 fixtures on both backends exercise owner and
credential disable/reactivation, inherited versus explicit group changes, expired
reactivation denial, and independently loaded snapshot isolation. See [the contract](consumer-registry.md#targeted-state-and-group-updates).
Online administration and deployment remain open in #1072.

## Consumer registration and constrained key provisioning

Offline `rut-consumers provision-key-verifier` supports new Consumer registration
with its first generated key and explicit key groups/time bounds for existing
owners. Exact private profiles reject secrets, verifier fields, duplicate names,
unknown names, existing IDs and cross-owner registration. Complete runtime
validation precedes private no-replace key/snapshot publication. CLI regressions
cover metadata preservation, disabled staging, capacity, filesystem guards, races
and publication failures. Native H1/H2 fixtures exercise generated keys, inherited
and narrowed groups, disabled owners/keys, and future/expired windows on both
backends. See [the provisioning contract](consumer-registry.md#registering-consumers-and-provisioning-constrained-keys).
Online administration and deployment remain open in #1072.

### Consumer deployment policy checks

Five opt-in guardrails enforce per-owner active credential redundancy, an enabled
credential cap, owner group presence, explicit per-credential group subsets and a
future activation ceiling. Validation runs on the candidate before publication.

The private, offline `rut-consumers check-policy` gate validates candidate
snapshots against opt-in deployment rules at an explicit Unix-second sample.
The continuous-validity rule checks each enabled Consumer for gaps between
enabled credentials over a requested interval, including credential rotations
scheduled at exact expiry boundaries. `apply-checked` validates the complete
candidate before publishing its private snapshot.
See [deployment policy checks](consumer-registry.md#deployment-policy-checks).

## Configured OAuth client Basic construction

`oauthClientBasicAuthorization` and `oauth_client.basicAuthorization` construct
a bounded Basic header from raw configured ASCII client ID/secret. Components
are independently form encoded before colon joining and padded Base64. Each input
is 1–256 bytes, combined encoded userinfo is at most 1530 bytes, and output is at
most 2046 bytes. Invalid configuration fails before AS contact. Request-owned
results survive subsequent builtins and HTTPS yields, with sensitive intermediates
cleared. Existing pre-encoded APIs remain supported. Native HTTP/1 and HTTP/2
fixtures on both Linux backends independently decode the AS credential and check
caller isolation and no downstream credential propagation. See [the contract](upstream-oauth.md#raw-configured-client-credentials).
Credential provisioning and other endpoint authentication methods remain open.

## Bounded remote JWKS refresh

Compiled RS256 and ES256 policies accept a trusted `remoteJwks` endpoint with
a fixed IPv4/IPv6 address, TLS hostname, CA, path, refresh interval, maximum cache
age and total fetch timeout. The initial JWKS defines approved IDs but does not authenticate
remote-mode requests before the first successful fetch. By default only configured
approved kids can be imported; opt-in `admitNewKids` instead trusts every matching
RS256/ES256 entry from the authenticated set and permits an empty bootstrap
inventory, while ignoring other algorithms and rejecting malformed matching keys.
A valid empty intersection immediately removes cached keys by default. Optional
`requireNonEmptyKeys` instead fails that refresh and retains the last snapshot
only until its original maximum age, delaying empty-set revocation.
The cold refresh lifecycle supports bounded A/AAAA DNS over UDP, TCP,
DNS-over-TLS or authenticated DNS-over-HTTPS POST with CNAME and exact
issuer/JWKS URI discovery validation.
Duplicate DNS allowlist entries fail
configuration load. See [the trust contract](jwks-discovery.md).
Optional integer `retrySeconds` (1–3600, defaulting to `refreshSeconds`) separates
failure delay from successful refresh cadence for both algorithms. All failures
wait from completion, including slow timeouts and import failures; successful
empty sets use the refresh interval. Retry never renews cache age. Fixed-endpoint
native fixtures measure failure spacing and HTTP/1.1/HTTP/2 expiry and recovery.
Optional Boolean `conditionalRequests` adds same-address, initial-candidate strong
ETag revalidation. Authenticated matching 304s retain keys/empty state and renew
age only before hard expiry. Cold/expired caches require full 200. Duplicate,
weak, malformed or mismatching validators fail closed. Validators commit with
accepted keys and never change issuer, TLS or kid trust. Native conditional
RS256/ES256 tests cover both Linux backends, HTTP/1.1/HTTP/2 verification, delayed
expiry and unconditional address-change/failover. Discovery can independently
revalidate authenticated metadata using a strong ETag, reuse it within a shorter
same-address lifetime, or bound DNS and discovery stage timeouts beneath the
shared attempt deadline. These options preserve key acquisition and hard key
age. Full OIDC workflows remain separate under #1066.

The reusable bounded HTTPS state machine and existing HTTP/chunk parsers accept
200 JSON bodies with strict framing, byte limits and authenticated transport.
Each shard prepares a separate verifier bank before replacing its cache. Failures
retain old keys only until monotonic maximum age; no failed response renews it.
Verification performs no I/O/import, and config adoption/shutdown cancel the
retired task. TLS/socket ownership has no in-flight kernel buffer dependency.

Unit tests cover fragmentation, framing ambiguity, media/size limits, TLS hostname
and CA failures, timeout/cancel, cache expiry, HTTP/JSON failures, key replacement,
authoritative removal and shard isolation. Real gateway tests are registered
separately for each algorithm on epoll and io_uring; unavailable io_uring is
explicitly skipped. They execute compiled native policy after source removal,
fetch from a local certificate-authenticated HTTPS origin and verify idle-shard
rotation, empty-set removal, outage/malformed-response expiry, recovery and
shutdown while a fetch is waiting on the origin. Control-plane tests verify
config adoption cancels only the retiring shard's fetch and activates only its
new verifier row. A running-shard test additionally exercises held TLS refresh,
HTTP verification traffic, `Shard::reload_config`, cold new endpoint/key
activation and retirement after shard stop/join for RS256 and ES256 on both
backends. ES256 coverage includes in-flight TCP DNS and DoH cancellation and
a late UDP reply during adoption on both backends. General online reclamation
of outstanding requests and gateway CLI route reload remain open. See the language card for exact supported scope.

This includes the documented bounded remote discovery and conditional
revalidation profiles. Compressed JWKS responses, cross-node synchronization,
online token revocation, other signing profiles and JWE remain separate.

## Native password-storage primitive

`rut::password_hash` and `rut::password_verify` in
[`password.h`](../include/rut/runtime/password.h) are synchronous native C++
primitives for offline provisioning or an independently scheduled worker. Hash creation remains native; request verification uses the bounded Rut header
prefix described below. These synchronous primitives are not Basic auth helpers.
Do not invoke them on an event-loop shard: 600,000 HMAC rounds can block other
connections. `PasswordWorker` supplies the bounded worker used by the gateway timer bridge.

The fixed profile is PBKDF2-HMAC-SHA256 (RFC 8018), 600,000 iterations, a
16-byte salt and a 32-byte derived key. No dependency or
language keyword is added: it reuses the existing stack-only HMAC and pinned
static OpenSSL constant-time comparison/cleansing utilities. All scratch is
stack-owned and derived-key/HMAC scratch is wiped before return.

Passwords are 1–1024 exact bytes, including embedded NUL; there is no implicit
truncation, Unicode normalization or NUL termination. The preferred
`password_hash(password, output, capacity, output_len)` overload
generates a fresh 16-byte salt using the OS CSPRNG. Linux uses one nonblocking
`getrandom` call; macOS uses one `getentropy` call. Entropy failure, interruption
or a short read fails closed with zero output length and unchanged output. No
retry, partial-salt acceptance or fallback PRNG is used. Invalid input/output
is rejected before requesting entropy. The explicit-salt overload remains for
trusted callers, which must provide a fresh cryptographically random salt per
password. The deterministic test salt is exclusively a fixture, not an example
production salt. Hashing does
not enforce password strength or persist credentials.

The 123-byte ASCII record (without a terminating NUL) is:

```text
$rut-pbkdf2-sha256$600000$<32 lowercase salt hex digits>$<64 lowercase key hex digits>
```

Only this exact profile is accepted: uppercase hex, alternate costs or
algorithms, extra fields, embedded NUL and trailing bytes are rejected before
performing the expensive derivation. The record is project-specific, not a
claim of compatibility with PHC, modular crypt or another application's record
format. `password_hash` sets the length to zero on failure and leaves the
output buffer unchanged; `password_verify` returns false for invalid records
and wrong passwords. Their timings differ for malformed and valid records;
only the derived-key comparison is constant-time. Account enumeration, abuse
controls and uniform authentication responses belong to the application policy.

The existing `test_hash` target includes independent Python `hashlib` PBKDF2
vectors, binary and long-key passwords, rejection/buffer bounds, and incorrect
password cases. User registration, password changes/resets, automatic rehash,
pepper management, a durable user registry and persistent sessions/refresh remain
unimplemented. The fixed-account password/JWT composition below is supported.

The salt-generating overload is exercised through the same internal callback
pattern as `generate_uuid`: deterministic entropy and partial/error injection
verify the stored record and unchanged-output failure contract. A real OS
entropy smoke test verifies that the generated record authenticates correctly;
no probabilistic distribution or collision assertions are used.

## Bounded native password verification worker

[`PasswordWorker`](../include/rut/runtime/password_worker.h) provides one private
background thread and eight fixed-capacity slots per caller-owned instance.
Exactly one producer shard uses `submit`, `poll` and `cancel`; a lifecycle owner
starts the instance before transfer to the shard, reclaims it after the shard
quiesces, and stops it off the request path. No mutex wait or heap allocation
occurs in the shard API. Startup reports thread-creation errors through the
existing `Expected<void, Error>` type. No worker is attached to gateway loops
or created automatically by a connection or request.

Submission copies a 1–1024-byte password and a fixed-length record into owned
slot storage before release-publishing the job. A full or stopped worker and
invalid spans return an invalid token. Completed but unpolled results retain
their slot, so neither queue nor result storage grows. Tokens carry their
worker owner, slot and a monotonically increasing generation, preserved across
restart; stale or foreign tokens cannot observe or cancel reused slots. Token
validity ends at worker destruction. Generation exhaustion rejects further
submissions instead of wrapping to a reusable generation.

The worker verifies only copied bytes, wipes inputs before publishing its
boolean result, and never touches a connection, request arena, policy object
or shard allocator. Only the owning shard consumes results. `poll` returns
Queued/Running while pending, and consumes Matched/Rejected exactly once.
Malformed records and incorrect passwords both produce Rejected.

Cancellation makes the token invalid immediately. Queued work is skipped if it
has not started; an already running fixed-cost KDF is allowed to finish on the
background thread, its result is discarded and its inputs are wiped before
capacity is released. There is no unsafe pthread cancellation or slot reuse
while the worker owns inputs. Stop rejects future submissions, skips queued
work, joins at most the currently executing fixed-cost KDF and wipes all slots.
It is idempotent and must run off-shard with the producer quiescent. Violating
exclusive lifecycle ownership such that join fails is fatal rather than
releasing storage still potentially used by a worker. No wall-clock completion
bound is promised when the OS deschedules the thread.

The idle worker scans at one-millisecond intervals, following the existing
background flusher polling model. A borrowed nonblocking, close-on-exec pipe FD
now signals completion and cancellation cleanup. The gateway bridge supplies timer suspension,
deadlines and connection/stream cancellation. The Rut prefix adds automatic
shard ownership and explicit status mapping as described below. Password
hash creation remains an offline synchronous operation, not a worker job.

`test_hash` covers copied-input lifetime, queue saturation, cancellation of
pending/running/completed work, result consumption, stale and foreign tokens,
shutdown with pending work, restart and invalid submissions. Running-cancel
coverage permits an already-completed result if the producer was descheduled,
without relying on a fragile fixed sleep.

## Native request completion and deadline adapter

[`PasswordRequest`](../include/rut/runtime/password_request.h) provides a native
single-shard request state machine around the worker. It owns only a worker
token and a monotonic deadline; the worker never accesses the adapter. A begin
must use a 1–60,000 ms budget and reject overflowing deadlines. Queue pressure,
invalid input or a stopped worker becomes Unavailable. A deadline check runs
before result consumption: at equality or later, even a completed matching
result is cancelled and reported as TimedOut. Terminal results are consumed
once through `take`; active requests cannot be overwritten by another begin.
Explicit `reset` is the close/reload detach operation, cancelling pending work
before forgetting the worker. Destruction also cancels pending work.

The owner must keep the worker alive through pending adapter use, reset adapters
before worker stop/replacement, and arm a separate deadline timer. The adapter
accepts caller-supplied CLOCK_MONOTONIC milliseconds; it does not itself register
callbacks, store connection pointers or extend any configuration lifetime.

`PasswordWorker::completion_fd()` exposes a borrowed readable notification FD.
The worker release-publishes completion or cancellation cleanup before a
nonblocking one-byte write. A full pipe coalesces notifications instead of
blocking the worker. The producer drains notifications before scanning pending
requests; signal bytes are not task IDs or an exact count of results. The FD
is owned by the worker and must be unregistered before stop; callers must not
close it or change flags. Stop joins before closing both pipe ends, avoiding
writes after reader destruction. Restart creates new pipe endpoints. Setup
failure returns a Pipe error; thread-creation failure closes both endpoints.

Tests block on the real notification FD while no gateway traffic or active task
polling occurs, verify success and cancellation cleanup wakeups, exact-deadline
rejection of already-completed success, pending timeout, saturation, once-only
consumption, close/reset reuse and descriptor closure across restarts. This is
native adapter coverage, not a claim of epoll/io_uring handler integration.
The optional native HTTP/1 bridge below reuses existing timers for resume/close
wiring; direct gateway FD registration and the Rut/JIT/native-artifact API remain
outstanding.

## Optional native gateway bridge

[`PasswordGateway`](../include/rut/runtime/password_gateway.h) connects the native
worker/request adapters to trusted native HTTP/1 and HTTP/2 `HandlerFn` routes. The lifecycle
owner starts one service, binds `loop.password_gateway` after loop init and
before run, and keeps it alive until the loop and all connections are stopped.
It is independent of RCU configuration objects; task inputs are copied rather
than retaining policy records or request views. Native embedders can bind a service explicitly; requiring compiled Rut routes
automatically create one per shard, as described below.

Shared HTTP/1 dispatch and resume establish an invocation-local service binding
using POD thread-local pointers, restoring the previous binding on every exit.
Explicit nested scopes can mask the service and restore it on exit. Ordinary
handlers with no bound service retain their original path without TLS binding
work. No handler ABI or
connection layout changes are made. A helper call for a foreign connection,
without a binding, or with invalid request/stream identity returns Unavailable.
There is no shared cross-shard password service or worker-global request state.

`verify_password_for_request(connection, password, record, timeout_ms)` returns
an explicit status and, for Pending, a bounded retry interval (at most 10 ms,
clamped to the remaining deadline). The native handler returns the existing
Timer yield and calls the helper again when resumed. Epoll/io_uring retain their
existing millisecond timer semantics, including idle wakeups and stale timer
filtering; no new IoEvent type or yield ABI is introduced. Gateway completion
FD registration is not used by this profile: signals are drained during helper
polls, while timers guarantee progress without unrelated gateway traffic.

Entries are keyed by loop-local connection ID and handler generation. Resuming
an existing task polls its copied inputs and original deadline; changing helper
arguments cannot replace the credentials or extend the budget. Shared dispatch
cancels leftover tasks before a new HTTP/1 request generation, when a handler
returns a non-Timer outcome, on timer scheduling failure, and when the CRTP
close/free paths retire a connection. A peer disconnect not yet observed by
the existing transport may complete verification before send/close detects it;
results cannot migrate to a later request or reused connection slot.

Only Matched authorizes. Rejected, TimedOut and Unavailable remain distinct for
the caller's response policy; the bridge neither chooses an identity nor emits
a login/session token. Worker backpressure and input/lifecycle failure do not
become credential success. Native handlers must not proxy or busy-loop while
pending. The test handler uses a local fixture header solely to exercise runtime
behavior; it is not a shipped credential-extraction policy.

This is not a Rut built-in, middleware function or an exported native-artifact
helper. Those require compiler/loader integration and explicit async semantics.
Automatic application lifecycle/configuration remains unimplemented. HTTP/2
native verification follows the bounded extension below.

Runtime validation for the bridge is registered in the existing `test_network`
target: real quiet epoll and io_uring HTTP/1 success/rejection, timeout, abandoned
work, disconnect and slot reuse; mock tests cover invocation binding, HTTP/2
refusal, timer failure cancellation and generation/deadline fencing. The full
network/hash regression passed. A complete no-JIT ASan/UBSan runtime build passed
the nine gateway tests; focused TSan testing instruments the new service, worker,
hash/password code and gateway fixture while linking ordinary runtime/OpenSSL
archives for the other components. macOS/kqueue and compiler/JIT exposure were
not validated locally.

## Native HTTP/2 password verification

The optional native bridge also supports HTTP/2 `HandlerFn` invocations. Dispatch
binds the actual stream ID, and resume reuses the same stream binding and original
deadline. Service keys are widened to 64 bits: HTTP/1 generations occupy the low
32-bit domain, while HTTP/2 uses a separate protocol tag plus the 31-bit stream
ID. A live, odd client stream is mandatory. The worker still retains only copied
credentials and an opaque token, not an Http2Stream/Connection pointer.

The runtime's existing single suspended-stream contract remains in force.
With the service enabled, a competing native handler is refused before resetting
the connection-owned handler context. The helper independently rejects a stream
binding that conflicts with the existing async owner. Another stream cannot
replace a pending task's password, deadline, synthesized request or frame slots.

An H2 task guard cancels only the current stream's task on terminal or failed
invocation. Successful Timer suspension/re-arm retains the task; RST_STREAM
cancels only the reset stream. Thus a reset/503 on another stream cannot cancel
the current owner. Connection close/free still cancels every task for that
connection. Stream reset is acted on when the existing transport observes it:
control frames coalesced after the suspending HEADERS are processed immediately,
while later network frames follow the runtime's existing parked-stream read
behavior. The existing async slot pins the RCU config epoch and synthesized
request across waits. No new stream/connection fields or packed handler ABI
values are introduced.

The gateway fixture exercises HTTP/1 and HTTP/2 over real epoll and io_uring:
verified success, wrong password, timeout, terminal abandonment, disconnect and
stream/slot reuse. HTTP/2 additionally sends HEADERS + RST_STREAM + another
stream's wrong credentials in one batch and requires no response for the reset
stream. Focused tests cover stream-binding restoration, busy-context integrity
and unrelated-stream reset isolation. Rut/JIT/native-artifact helper exposure
and automatic service configuration remain outstanding.

## Rut password verification and worker lifecycle

`passwordVerifyHeader(header, record, timeoutMs) -> i32` is a bounded asynchronous
prefix, supported by Rut, ORC JIT and relocated native artifacts. The
[language card](language-card.md#password-verification-prefix) defines its exact
placement, compile-time policy, transport and status contract. The compiler
requires the first route `let` and no explicit waits. The independent RIR
verifier and code generator also require a single constant-only entry prefix,
valid canonical policy, scalar i32 result and no branch back into entry. Pending
returns the existing Timer yield with state zero; later effects execute only
once a terminal result is consumed. Parse-cache and time-latch scopes are
released on both suspension and ordinary return. The packed handler ABI is
unchanged. Native artifact version 16 records the route's worker requirement;
the helper is in the shared ORC/native relocation allowlist.

`Shard` lazily starts its embedded service on the lifecycle/control thread before
spawning a requiring config or publishing the first requiring reload. The loop
consumes the config mailbox before the service mailbox, then binds the service
before adopting that config. This preserves publication ordering even if a reload
races with a maintenance pass. `join()` also drains unconsumed mailboxes. The
worker survives reload, disabling routes and stop/join so older RCU readers and
pending request deadlines retain their service. Final shutdown cancels tasks,
joins the active KDF, wipes slots and closes descriptors after shard termination.
Ordinary shards that never require password verification start no extra worker.

Tests cover frontend placement/policy rejection, forged RIR and independent
codegen rejection, no route effects while suspended, correct and incorrect
credentials, duplicate/missing fields, automatic startup/reload/join/shutdown,
and relocated execution after compiler exit and source removal. A real CLI
smoke test covers epoll and io_uring without manual service binding. Existing
native bridge tests cover HTTP/2 stream isolation, cancellation and deadlines.

This is a fixed-record verifier, not a durable account system. Provision hashes
offline using the random-salt native API; use TLS for credential transport and
apply application abuse controls. Registration, lookup, password reset/change,
rehash migration and persistent session/refresh orchestration remain open work.
The fixed-account JWT composition below is supported.

## Fixed-account password-to-JWT login

The shipped [password/JWT example](../examples/password-jwt-login.rut) combines
the existing prefix, `auth.passwordIdentity`, UUID generation, scoped HS256
issuance and strict resource-server checks. The [language card](language-card.md#fixed-account-passwordjwt-composition)
records its transport, status mapping, identity provenance and lifetime contract.
No keyword, dependency, worker mechanism or token algorithm is added.

The login decorator shares one peer-IP quota across this process's shards. It
runs before worker submission, so rejected requests do not allocate a password
task. Missing, duplicate and incorrect credentials also spend admission budget;
spoofed `X-Forwarded-For` and identity headers do not select the bucket/account.
The built-in limiter remains bounded and process-local; account lockout and
cross-node abuse controls are separate acceptance work.

`test_password_login_epoll` and `test_password_login_io_uring` start the actual
CLI with two shards and verified local TLS using the pinned-library certificate
fixture. They compile the shipped program and import, remove both source files,
then verify login and protected access. Python's standard-library HMAC and JSON
code independently checks the issued signature, exact claims, UUID v4 jti,
trusted subject, scope and 300-second lifetime. Repeated login must issue
different IDs. Tests also cover invalid/missing/duplicate credentials, aggregate
quota and Retry-After, spoofed identity/forwarding fields, tampered signatures,
algorithm pinning, issuer/audience/time/lifetime rejection, insufficient scope,
duplicate Authorization, empty configured subject, short signing key and password
timeout. Failed login never emits a token response. JIT policy tests require
unknown result values to fail closed and validate both configured IDs.

Password replacement only changes future password verification. Previously
issued JWTs keep their original expiry unless separately revoked or their
signing key is removed. This profile adds no refresh token, cookie, logout,
registration or password-change endpoint, account database, persistent session
or durable token-revocation state. The [browser session example](browser-session-login.md)
provides separate login, enrollment, renewal and logout routes.

## Offline password provisioning

[`rut-password`](password-provisioning.md) exposes the existing native hash/verify
profile as a standalone administrative command, also in no-JIT builds. It reads
passwords only from stdin, hides/restores terminal echo for interactive input,
preserves exact redirected bytes, and cleanses bounded input storage. Verification
accepts only bounded canonical regular record files, refusing final symlinks and
special files. Exit codes distinguish mismatch from input/OS/crypto failure.

Optional file output uses a protected owned parent directory, 0600 temporary
records, file sync, atomic no-replace hard-link publication and directory sync.
Concurrent creators cannot overwrite a winner or an existing symlink/file. Errors
after publication explicitly report that the destination may already exist.
No plaintext is written to files, placed in arguments or logged. This is an
offline provisioning interface, not a user registry or password-change endpoint.

`test_password_cli` independently derives PBKDF2 records with Python's standard
library and covers binary/whitespace/newline passwords, bounds, malformed records,
symlink/FIFO rejection, file permissions, concurrent creation, occupied targets,
closed output pipes, hidden terminal echo, terminal erase/kill/EOF handling,
valid 1024-byte input, rejected oversized input with delayed-tail echo checks,
and SIGINT restoration. It is registered with CTest and the `check` target.
Linux ELF tests verify the ordinary executable has no C++ runtime dependencies;
sanitizer builds exercise the same CLI suite separately.

## Local ES256 verification

The ES256 profile adds configuration-owned P-256 public JWK/SPKI import,
approved-kid selection, compact JWT verification, claims and revocation snapshots,
shard activation, and Rut/JIT/native-artifact entry points. The language card's
[ES256 contract](language-card.md#configured-es256-resource-server-verification)
defines bounds and lifecycle. It reuses pinned static OpenSSL field/bignum
operations with preallocated shard scratch; it adds no crypto dependency.

Public-key tests use RFC 7515 A.3's independent vector and reject wrong algorithms,
curves, private fields, malformed points/encodings and signature integer bounds.
Allocation hooks check the first request and adversarial signatures after shard
activation. JWT tests use the library's independent signer for authenticated
header/claims rejection. Frontend and relocated native tests cover static policy,
compiler exit/source removal, shard activation, scope/group denial and revocation.
ES256 also supports bounded remote JWKS refresh and the discovery profiles
described above. Other signing profiles, online revocation and durable sessions
remain open; full OIDC workflows are tracked separately under #1066.



## RS256 protected token type binding

Optional trusted `requiredType` binds a route's RS256 policy to an exact signed
protected-header `typ`. This helps separate token uses under an issuer/key trust
domain, following [RFC 8725 section 3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11).
The type is 1–128 decoded visible ASCII bytes; matching is case-sensitive with
no media-type normalization or alias expansion. Omission preserves prior behavior.
It is not a complete OAuth access-token or OIDC ID-token profile.

Runtime tests cover two approved keys, two shards, independent typed/untyped
policies, escaped names/values, duplicate keys, absent/non-string/wrong types,
case/prefix/media-type mismatches, forged signatures, strict configuration bounds,
owned bytes and warmed allocation-free verification. HTTP/JIT tests verify 401
Bearer challenges and no identity publication; payload/HTTP `typ` and JOSE `cty`
cannot substitute for the protected field. Native artifacts preserve type checks
after compiler exit and source removal. All ordinary signature, claims, snapshot
revocation and token time limits still apply, including remote-JWKS mode.

## ES256 protected token type binding

The ES256 policy supports optional trusted `requiredType`, an exact signed
protected-header `typ` of 1–128 decoded visible ASCII bytes. No payload, HTTP
field or JOSE `cty` fallback applies. Case and media-type aliases remain distinct;
omission preserves the original untyped profile. This is application type
binding, not full OAuth/OIDC profile support.

Focused ES256 tests cover typed/untyped policies, shard isolation, escaped and
duplicate field names, missing/non-string/mismatching types, forged signatures,
strict configuration bounds and ownership, and zero observed crypto allocations
during verification. HTTP/JIT tests verify Bearer challenges and absence of
identity publication on rejection. Native artifact tests retain the rule after
compiler exit/source removal. The two-shard TLS gateway tests exercise configured
types, wrong/missing/duplicate types, signature and ordinary claims failures for
epoll and io_uring; unavailable backends are reported as skips.

The configured type stays with the policy during remote key replacement.
Signature, approved keys, issuer/audience/time, snapshot revocation and scope/group
checks continue to compose. Persistent replay state remains outstanding.

## Fixed JWT client authorization

The separate `jwt_assurance` module adds exact `acr`, bounded `amr`,
`auth_time` age, verified email and `sid` checks on verified JWT claims.
The executable HS256 example covers HTTP/1 and HTTP/2 on both Linux backends.


`auth.jwtClientIdentity` applies the existing standard claims policy to verified
JWT JSON and requires an exact nonempty signed payload `client_id` matching
trusted configuration. It preserves the verified subject as consumerId and the
configured credentialId; client identity never substitutes for the user subject.
Other client IDs receive 403, missing/malformed client claims receive challenged
401, and empty configured policy fields produce 503. Header/`azp`/subject fallback
is unavailable. This uses existing Rut/JSON primitives with no new dependency.

HTTP/JIT tests cover correct and escaped client values, distinct subjects, audience
arrays, absent/wrong/empty/non-string IDs, duplicates, case/prefix/NUL mismatches,
issuer/audience/expiry/future-issuance failures, configuration errors, tampered
signatures, duplicate Authorization and spoofed identity headers. Two-shard native
TLS gateway tests on epoll/io_uring use an independent Python HMAC oracle, remove
the source/module after loading, verify scope/client denial and Bearer challenges,
and reject protected-header client IDs and `azp` fallback. Unavailable backends are
reported as skips by the existing test convention.

The client allow policy is static until configuration adoption. It neither proves
the presenter's possession of a client secret/key nor implements full RFC 9068,
OAuth/OIDC login, token exchange, durable revocation or replay tracking.


## Bounded mTLS Consumer mapping

`mtls.identity` accepts two trusted `mtls.Consumer` records,
matching only the verified connection's certificate fingerprint and returning
that record's Consumer/credential IDs. Empty pins disable slots, while Consumer
IDs must remain nonempty/distinct and credential IDs nonempty. Enabled pins
must be canonical lowercase SHA-256 hex and have unique ownership. Bad metadata,
two disabled slots or duplicate enabled pins return 503 before matching; no
verified/matching certificate returns 403 when the request reaches routing.
Client headers cannot supply identity. Existing Consumer/group authorization
remains separate and can reject an authenticated Consumer with 403.

The JIT request matrix exercises both identities, disabled/unknown fingerprints,
ambiguous ownership, every metadata field, invalid TLS connection states, forged
headers and Consumer allow/deny ordering. Native-loaded two-shard TLS tests use
two distinct certificate DER fingerprints on epoll/io_uring, remove source and
module files after load, check exact identity/credential output and denied
cross-Consumer access, and reject missing client certificates. The second public
certificate reuses the test key with different signed subject and serial number; no new
private key or system OpenSSL CLI dependency is introduced.

Mapping is static until replacement config adoption, with existing RCU reader
semantics. It adds no persistent Consumer registry, SAN mapping, automatic CA
reload, online CRL refresh/OCSP or distributed revocation. Optional startup-static
leaf CRLs are covered [separately](mtls-client-crl.md). See
[mtls-consumers-auth.rut](../examples/mtls-consumers-auth.rut).

## Static mTLS pin rotation

`auth.rotatingPinnedMtlsIdentity` accepts current and previous canonical SHA-256
pins for one configured Consumer. Empty pins disable slots; at least one pin and
both credential IDs remain required. Invalid nonempty slots return 503 before
any credential match, even when the other slot verifies. Only the verified TLS
connection fingerprint is accepted. Missing/unmatched identity returns 403 at
HTTP routing, while mandatory mTLS can reject earlier during handshake. Equal
pins select current, and successful metadata comes only from configuration.

HTTP/JIT tests cover both distinct fingerprints and credential IDs, disabled
slots, current preference on ties, old-pin removal, malformed active slots,
metadata errors and forged headers/connection-state rejection. Real two-shard
TLS/native gateway tests exercise the fixture certificate in each slot, source
and module removal after loading, current-only/previous-only/tied/revoked
snapshots, bad-config refusal, missing client certificates and shutdown on epoll
and io_uring. The two-backend tests are registered in CMake; unavailable backends
are explicitly skipped.

Rotation is an immutable route policy update. Existing RCU readers finish with
the old snapshot, and all nodes must adopt the replacement policy for retirement
to take effect. This neither changes the startup CA bundle nor implements CA
reload, online CRL refresh/OCSP, automatic certificate renewal or durable distributed revocation.
The separate listener CRL profile is documented [here](mtls-client-crl.md).

## HS256 issuance with multiple permissions

The existing native `jwt_hs256_issue_with_id_and_scope`, Rut
`jwtIssueHs256WithIdAndScope`, `Crypto.issueJwtHs256WithIdAndScope`, and
`auth.jwtForIdentityHs256WithIdAndScope` accept one or more OAuth scope tokens
separated by single ASCII spaces. The shared issuer/receiver parser follows
[RFC 6749 section 3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
It rejects empty lists, leading/trailing/repeated spaces and all other whitespace,
quotes, backslashes, controls and non-ASCII bytes. It preserves exact ordering
and duplicate values; a list never becomes a valid single required token.
The seven-claim HS256 profile, 8192-byte escaped payload limit, alias rejection,
request-owned output and failure cleanup are unchanged. Signing does not decide
which permissions a caller may grant: keep the list in trusted issuer policy.

Native tests check a Python-generated HMAC vector, allocation-free multi-scope
issuance and the full payload boundary; single-scope vectors remain covered.
JIT and relocated artifacts exercise both direct and qualified APIs and reject
malformed lists. Two-shard TLS password-login tests independently verify the
issued signature and exact list, then require either permission and their
intersection on epoll/io_uring after source removal. Signed narrower claims
cannot acquire the other permission through spoofed headers; invalid issuer
configuration emits no token. This does not add OAuth grants, requested-scope
negotiation, arbitrary claims or persistent sessions.

## JWT group union and intersection policies

Import `middleware/jwt_groups.rut` alongside the existing auth library.
`jwt_groups.requireAny(document, first, second)` permits either exact signed
`groups` membership; `jwt_groups.requireAll` requires both in the same document.
Both return that document unchanged. A repeated name requires that group once.
They authorize only: first verify the signature and issuer/audience/subject/time
claims, for example with `auth.jwtDocumentHs256` followed by `auth.jwtIdentity`.
Use the same verified JSON for the group check, and publish identity only after
it succeeds. RS256/ES256 verified documents can use the same helpers.

Missing, empty, non-array or malformed `groups` and insufficient memberships
return 403 with `Bearer error="insufficient_scope"`. An invalid array element
rejects the entire membership check even after a match. Empty configured group
names return 503. Matching is case-sensitive; neither a `scope` claim nor client
identity/group headers supply membership. Authentication remains separate: the
example rejects invalid signatures/claims and duplicate Authorization with 401
before evaluating group authorization. These helpers do not prove JSON origin.

See [jwt-group-policies.rut](../examples/jwt-group-policies.rut). The focused
`test_jwt_group_policies` matrix exercises JIT and relocated native artifacts,
including deletion of the importing source and helper modules before execution.
The policy is configuration-owned; no dynamic group registry, OIDC session or
persistent membership lifecycle is added.

## JWT required group with exclusion

`jwt_groups.requireExcept(document, required, excluded)` requires the exact
signed `required` group and rejects the exact `excluded` group. Exclusion wins
when both occur, including when the configured names are identical. The helper
returns the original verified document unchanged. Authenticate and validate claims
before calling it, then publish identity only after authorization succeeds.

The positive membership check validates the whole nonempty string array first:
missing, empty, malformed or mixed-type `groups` return 403 rather than becoming
an allow through a negated membership check. Rejection includes the existing
Bearer insufficient-scope challenge. Matching remains case-sensitive, with JSON
escapes decoded; prefixes and forged group headers confer no membership. Either
empty configured name returns 503 after the caller's authentication check.

The JIT and relocated-native matrix checks allow/deny overlap, order, repeated
names and memberships, malformed arrays, escaping, wrong signatures/claims and
duplicate Authorization. Native tests remove source and imported modules before
execution. See the `/active-reports` route in
[jwt-group-policies.rut](../examples/jwt-group-policies.rut). This is signed-claim
authorization, not live group revocation: token contents remain valid until the
existing signature/time/revocation policy rejects them.

## Structured OPA decision binding

The OPA Data API example enforces policy revision, subject, resource and action,
delegated scopes and expiry before forwarding an allowed request. The two Linux
backends exercise matching and rejected decisions over verified service TLS.

## Introspection issuer and client restrictions

Opaque-token routes can additionally call `introspection.requireBinding` after
`requireActive` to require exact trusted `iss` and `client_id` metadata. Missing,
wrong-type or mismatching fields deny with challenged 401; empty configured
bindings return 503. The opt-in policy leaves the base introspection profile
unchanged. Service credentials and downstream identity headers cannot substitute
for token metadata. The shipped bound route composes subject and scope checks
before forwarding within existing compiler limits. See
[the binding contract](oauth-introspection.md#optional-issuer-and-oauth-client-binding).

The native-loaded integration matrix covers verified TLS, HTTP/1 and HTTP/2,
source removal, exact/escaped comparisons, invalid metadata/configuration and no
upstream forwarding on failure, for epoll and io_uring.

## Upstream OAuth client credentials

`oauth_client.clientCredentials` constructs the default-scope client-credentials
form request; `clientCredentialsForScope` adds a bounded trusted scope list with
strict grammar and native percent-encoding. `clientCredentialsForResource` additionally
sends one configured HTTPS resource identifier; it never selects a connection destination.
AS issuance and upstream enforcement own the audience restriction. Caller scope/resource headers/query parameters
do not control the scoped example. Invalid configuration fails before a call;
`oauth_client.authorization` accepts a completed trusted token endpoint result
only after Bearer grammar/type, positive integer expiry, explicit exact scope and
absence of OAuth errors succeed. Downstream credentials authenticate separately.
The example replaces the upstream Authorization field and never returns AS
cookies, service credentials or token JSON to its caller. Each request obtains a
fresh token with no caching or automatic retry.

Independent TLS/native tests execute after source/module removal on epoll and
io_uring, including HTTP/2, malformed/error responses, timeout, cancellation,
concurrent fresh tokens, credential separation and secret-safe logging. See
[the bounded profile and limitations](upstream-oauth.md).

## Authorization-server token revocation

`oauth_revocation.revokeRequest` reuses the bounded token/hint form builder with
a fixed HTTPS revocation endpoint and separate Basic service credentials.
`requireSuccess` accepts completed status 200 without parsing its body. The
example returns 204/no-store for known, unknown and previously revoked tokens;
errors/timeouts remain 503 without automatic retry or a rollback claim. Existing
per-request introspection observes the AS's revoked state on the next request.

Native-loaded two-backend TLS tests retain source/module-removal evidence and
cover protocol fields, credential separation, transport limits, HTTP/2,
concurrency, disconnect/timeout uncertainty and no secret logging. See
[the profile and state boundary](oauth-revocation.md).

## Access-token exchange client

`oauth_client.tokenExchange` constructs a bounded RFC 8693 request with fixed
access-token subject/requested types, a trusted Basic service credential and an
exact two-field configured scope/resource policy. `exchangeAuthorization` checks
issued_token_type before the shared Bearer/lifetime/granted-scope/error policy.
The AS authenticates subjects and authorizes exchanges; the upstream enforces
issued-token audience. Two-backend TLS/native HTTP/1+HTTP/2 tests cover malformed
credentials/configuration, type confusion, subject isolation, cancellation and
fail-closed AS errors after source/module removal. See [the profile](oauth-token-exchange.md).


## Certificate-bound opaque access tokens

`introspection.requireMtls` composes RFC 8705 certificate confirmation with the
existing authenticated RFC 7662 callout. It compares the AS's canonical
`cnf.x5t#S256` with the verified TLS client certificate for this request; a stolen
token presented with another trusted certificate fails. Active state, expiry,
audience, subject and permission policies still apply before forwarding checked
identity. Missing client identity or malformed/mismatching confirmation returns
challenged 401, while AS/transport/parser failures retain 503. Existing bearer
routes are unchanged. This reuses bounded confirmation validation, with no new
builtin, dependency or runtime state.

The native-loaded two-shard fixture covers both backends, HTTP/1+HTTP/2,
source/module removal, two same-key/different-DER client certificates, spoofing,
malformed metadata, permissions, revocation, timeout, cancellation and concurrency.
See [the contract and limits](oauth-introspection.md#optional-mtls-certificate-binding).


## Complete required-scope list policy

The signed-token scope examples now exercise five additional set policies:
forbidden-only, allowed subset, exact match, any with veto and all with veto.
All return a challenged 403 for rejected verified grants.


`jwtHasAllScopes` authorizes every permission in a trusted nonempty list, bounded
to 1024 bytes, against the verified document's top-level scope. It validates both
whole lists under the existing strict grammar before granting permission. Exact
case-sensitive token membership accepts reordering/duplicates and rejects partial
grants, malformed suffixes or missing metadata. It does not authenticate JSON.
`oauth_client.authorizationForScopes` composes the primitive with the existing
trusted token-endpoint/Bearer/expiry/error policy, returning 503 without forwarding
when any required permission is absent. No language keyword, dependency, I/O or
cache is added. See [the contract](upstream-oauth.md#require-all-configured-permissions)
and [the example](../examples/upstream-oauth-all-scopes.rut).

## Credential rotation and group policy regression examples

[credential-rotation.rut](../examples/credential-rotation.rut) demonstrates Basic
and singleton custom-header credential windows, selected credential IDs and
retiring the previous slot through a configuration change and restart.
[group-policies.rut](../examples/group-policies.rut) demonstrates a two-group
allow union and explicit deny-before-allow composition using trusted memberships.

The JIT regression matrices exercise 220 rotation and 168 group-policy request
combinations through the imported auth module. They cover disabled slots,
configuration metadata, duplicate fields, canonical Basic encoding, spoofed
identity/group headers, unknown Consumers and authentication-before-authorization
behavior, including method-specific challenges and identity preservation.
These examples reuse the existing static policies; dynamic credential and
membership lifecycle remain outside their scope.

## Online JWT session permits

[jwt-session-auth.rut](../examples/jwt-session-auth.rut) now combines pinned HS256
signature/claims verification with a per-request authenticated Redis permit.
Only the exact bulk string `active` allows, after successful AUTH/SELECT/GET and
acknowledged RESET/release. Missing permits reject with 401; service, parsing,
timeout and cleanup failures reject with 503. Unknown tokens and store loss
cannot fall back to local signature verification. Keys contain a trusted bounded
namespace and SHA-256 of the complete token, not client-selected subject/jti keys.

The trusted session owner can use `POST /sessions` with an independent configured
issuer Bearer credential: UUID-backed fixed-subject HS256 issuance must complete
atomic SET NX EXAT and acknowledged cleanup before publishing a token. The signed
expiry and permit expiry match exactly; failed/NX-refused registration cannot
publish or overwrite a token. The shipped peer-IP admission rule limits attempts.
The gateway's `POST /logout` verifies
the token before deleting only its own permit. Present/absent permits share empty
204/no-store after an acknowledged canonical single-key DEL and RESET/release.
Framing, service and cleanup failures return 503, including ambiguous failures
after an applied deletion. Other same-subject/same-jti tokens remain independent.
End-user password/OAuth login and renewal are separate. Revocation affects the
next authoritative lookup, while
already-admitted requests can finish. Persistence, stale-replica/rollback behavior
and failover remain the operator's responsibility. There is no positive cache.
The JIT mapper/bounds tests and registered epoll/io_uring O0/O2 and service-TLS
native tests cover rejection, deletion/re-enrollment, source-unlinked execution,
invalid-token non-I/O, same-jti token isolation, protocol faults and cleanup after
a previously successful GET. See [the exact contract](jwt-sessions.md).

### Online-session signing-key rotation

The same online permit profile now accepts a validated current/previous HS256
key pair with current-first claims selection. Current remains mandatory; an
empty previous slot disables it, and every nonempty slot is 32–4096 bytes.
Malformed configuration fails with 503 before lookup. Issuance uses only current,
and the independent issuer credential cannot reuse either signing key.

Existing old-key tokens retain their exact-token permits during grace, including
logout. After adopting a snapshot that removes previous, old signatures fail
before service I/O even if a permit exists. Registered native snapshot tests
share one store across grace/retirement configurations, verify new signatures
independently, preserve claims/expiry checks and cover invalid key slots. These
are configuration-snapshot tests, not RCU or distributed rollout tests. See
[the contract](jwt-sessions.md#hs256-signing-key-rotation).

### Scope-authorized online sessions

The trusted issuer now signs an explicitly configured `SESSION_SCOPES` list into
the seven-claim token. Its 1–1024-byte complete OAuth grammar validates before
any registration I/O. Client scope hints never select or enlarge the grant.
`GET /read` and `POST /write` require separate exact permissions after signature,
claims, active permit and acknowledged cleanup. Valid active but insufficient
or malformed grants receive 403/insufficient_scope; revoked permits and service
failures retain 401/503 precedence. Identity-only `/private` is unchanged.

Native HTTP/1.0 and HTTP/1.1 matrices include independently signed grant shapes,
whole-list/case/prefix failures, spoofed scope metadata, read-only issued tokens,
logout and service/cleanup failures. Grace-period old-key tokens obey the same
permissions. A malformed configured grant fails issuance before touching Redis;
JIT tests also cover the 1024/1025-byte bound. See
[scoped session policy](jwt-sessions.md#scope-authorization-for-online-sessions).


## Free auth foundation profiles

- [Offline credential pruning](consumer-registry.md#offline-administration):
  `prune-credentials` reclaims disabled or expired-at-cutoff records with a strict
  operator-supplied timestamp, preserving all Consumers and full retained records.
  It validates before private publication, reads no clock and does not update
  running gateways. Pruned IDs can be reused; durable history and revocation are
  not supplied by this operation (#1072 remains open).
- [Consumer registry snapshots](consumer-registry.md): 32 Consumers, 64 credentials,
  exact stable IDs, disabled/retired credentials and group updates, compiler
  validation, identity-only results and native-program lifetime isolation. This
  adds a bounded registry plus opt-in query/form authentication and sanitized
  fields for explicitly rebuilt requests and opt-in query target replacement.
  Offline `rut-consumers` administration
  supports full-record updates/removals, credential rotation, group replacement,
  redacted inspection, deployment-policy validation of a replacement before
  publication, structured snapshot diff and validated atomic
  private files. The paired `rotate-key-verifier` command retains the old disabled
  record and creates a fresh hash-only replacement with the exact owner, method,
  optional groups and time bounds. It requires an unused ID and free slot,
  preserves expired windows, and uses private key-first/snapshot-second publication.
  Diff validates both private inputs before output, omits key fields and reports
  only metadata plus key-material/representation booleans. It creates no files.
  The standalone gateway supports [live file publication](consumer-registry.md#live-file-publication)
  with per-shard adoption, concurrent authentication and rejection of invalid
  updates. Administrative HTTP APIs remain open under #1072.
- [Replay claims](auth-replay.md): authenticated Redis NX arbitration after signed
  Standard Webhooks, fixed HMAC requests and GitHub body digests,
  cleanup-before-allow, two-shard concurrency and gateway-restart retention. The
  opt-in local-AOF profile adds a confirmed
  WAITAOF barrier and pinned Redis SIGKILL/restart/TTL tests with verified TLS on
  both backends. The opt-in replicated profile waits for primary and replica
  AOF fsync. Its pinned Redis fixture verifies fail-closed replica loss and
  controlled recovery/promotion of the acknowledging replica on both backends.
  Eviction policy, volume integrity and automatic failover remain deployment
  responsibilities (#1076).
  Static current/previous key rotation preserves existing durable claims for
  Standard Webhooks and fixed POST signed requests across provider key changes
  and both single-instance recovery and controlled replica promotion.
- [Signing-key registry](../examples/signing-key-registry.rut): eight enabled
  slots across four two-key snapshots for signed requests and Standard
  Webhooks, stable key/credential IDs, duplicate key-ID/secret rejection and
  per-key identity mapping. The snapshot is adopted by loading a new program;
  no remote refresh or per-request key loading is added (#1076 online refresh
  remains open).
- [JWKS DNS/discovery](jwks-discovery.md) provides bounded nonblocking A or AAAA
  resolution with CNAME support, including verified DNS-over-TLS and
  DNS-over-HTTPS POST, an opt-in dual-stack policy that validates both
  families and prefers IPv6, a finite address allowlist, sequential failover
  after definitive TCP connect
  failures, exact issuer and pre-authorized URI, optional separately trusted
  fixed discovery origin, opt-in TTL-bounded DNS reuse, capped exponential
  retries and bounded authenticated Retry-After hints. Both asymmetric
  algorithms and both Linux backends are covered (#1077).

These profiles are proposed free foundations. Their security fixes and necessary
failure protection do not depend on a commercial tier. Enterprise governance,
full browser SSO/identity platform and managed distributed services remain separate.


Explicit Consumer query/form key admission uses separate opt-in APIs,
compile-time registry/name proof and whole-list duplicate/encoding validation.
The returned `remaining` content removes the selected credential. The executable
fixed-HTTPS form adapter rebuilds an outbound request. The query forwarding
example passes an explicitly sanitized target to the existing owned forward
effect. [consumer-form-forward-auth.rut](../examples/consumer-form-forward-auth.rut)
passes the sanitized form fields to `forward(..., set_body: body)`; the bounded
runtime replaces the Content-Length field and body bytes on H1/H2 or fails closed
before forwarding. Both examples verify upstream redaction on native H1/H2 and
both Linux backends. The original request remains available to the handler. The
`--access-log-path-only` legacy CLI option omits queries before target capture
on strict H1 and admitted H2 gRPC, including denied strict H1 requests.
See [the precise input/redaction bounds](consumer-registry.md#explicit-query-and-form-credentials).
`consumerAuthenticateMtls(configuration)` maps the existing verified TLS peer
fingerprint to a Consumer record in the bounded registry. `mtls` records require
unique canonical public SHA-256 pins even while disabled. The generic presented
credential API rejects `mtls`, and query/form sources remain header-only.
Native/JIT and relocated-program tests cover disabled/unknown pins, group
authorization, identity headers that cannot spoof identity, and old/new snapshot
dispatch with an existing TLS connection. See
[mTLS Consumer registry authentication](consumer-registry.md#mtls-consumer-authentication).
JWKS initialization is all-or-nothing before refresh admission; native cold-path
tests cover successful DNS/discovery, denied answers, timeout, cancel and recovery.

### Browser session cookie clearing

A fixed HTTPS response expires the host-bound `__Host-rut_session` cookie
after exact Origin and same-origin Fetch Metadata guards. Native HTTP/1
fixtures verify the cookie attributes and rejection of missing, duplicate or
nonmatching guard headers on both Linux backends. The browser response can be
composed after acknowledged session revocation. See [the contract](browser-origin.md#clearing-the-host-bound-session-cookie).

### Durable session revocation

The free online session profile exposes `POST /logout-durable`: verified exact-token
`SET revoked EXAT <signed-exp>` plus same-connection `WAITAOF 1 0 500` and acknowledged
cleanup. Repeated logout performs a new write without extending signed expiry.
Native protocol fault tests and pinned Redis SIGKILL/AOF recovery tests cover
failure-closed behavior and TLS. The existing acknowledged-DEL logout remains
available. See [the durability boundary](jwt-sessions.md#local-aof-durable-logout);
replica/failover consensus and cancellation of admitted work remain outside it.

The [replicated profile](jwt-sessions.md#replicated-exact-token-logout) adds
a separate `POST /logout-replicated` route. Both gateways use GETEX without
expiry options. A read-only replica or missing GETEX permission produces 503.
Pinned Redis tests verify expiry and exact-token isolation after controlled
promotion, 503 when replica confirmation is unavailable, and a fresh namespace
after loss of a revocation. Automatic failover remains deployment-owned.

The [browser session exchange](jwt-sessions.md#exchange-an-enrolled-bearer-session-for-a-browser-cookie)
converts an already enrolled Bearer session into a host-bound HTTPS cookie.
It checks the same-origin browser headers, JWT and exact-token Redis permit
before emitting the cookie. Redis errors and rejected requests emit no cookie.

The [browser logout profile](jwt-sessions.md#browser-logout-with-durable-revocation)
requires the fixed cookie, exact Origin and same-origin Fetch Metadata. It
reuses exact-token durable revocation and sends the clear cookie only after
the AOF barrier and connection cleanup succeed. HTTPS fixtures on both Linux
backends cover malformed and ambiguous cookies and retention on storage failure.
The same profile checks the exact token's permit before returning a private
response, including denial after logout and after failed store cleanup.

The [fixed-account browser family](browser-session-login.md#persistence-and-recovery)
uses a separate key for each login. The table lists CTest patterns for the
two replicated profiles. Each runs on epoll and io_uring.

| Scenario | Exact-token permit | Browser family |
| --- | --- | --- |
| Missing acknowledgement or failed cleanup | `test_jwt_session_replicated_*_wire_tls_opt*` checks 503 and held in-flight reads, then verifies fresh GETEX on the same TLS HTTP/1.1 connection or HTTP/2 stream | `test_browser_login_replicated_wire_*` checks 503 without issuing or clearing cookies, including a nil script result |
| Revocation, expiry, capacity and restart | `test_jwt_session_replicated_*_live_tls` verifies isolation of tokens sharing a subject and ID | `test_browser_login_replicated_live_*` verifies both digests, reuse and logout tombstones and the original family deadline |
| Promotion and stale state | The live test rejects reads from a read-only replica and isolates a missed logout with a fresh permit namespace | The live test rejects read-only replica access and rotates the namespace and both signing keys after a missed logout and ticket consumption |

### Keycloak role claim adapter

The free `keycloak` Rut module maps the documented `realm_access.roles` and
`resource_access[configured client].roles` layouts after existing RS256
signature/issuer/audience/time verification. Realm/client roles remain separate;
explicit intersection, whole-array validation, trusted bounded client lookup,
default denial and policy replacement have native two-backend HTTP/1+HTTP/2
fixtures. No external dependency or language surface is added. See
[the supported contract](keycloak-roles.md); this is not live-provider or full
OIDC/Casdoor conformance.

### Additional Keycloak role combinations

The [Keycloak role example](../examples/keycloak-role-auth.rut) includes
`requireAnyRealmRole`, `requireAllRealmRoles`, `requireAllRealmRolesWithout`,
`requireAnyClientRole` and `requireAnyClientRoleWithout`. These policies apply
after signature, issuer, audience, time and Bearer token-use checks.
Realm policies use only `realm_access.roles`. Client policies use only the
selected client under `resource_access`. The selected array is validated in
full. Role values are exact and case-sensitive. An invalid route selector
returns 503. Missing, malformed or disallowed roles return 403.

### Casdoor DefaultJWT claim adapter

The free `casdoor` Rut module supports the pinned Casdoor v4.27.1 DefaultJWT
claims shape only. After the existing RS256 verifier, it requires exact signed
`tokenType: "access-token"` and the configured exact `owner`; configured group
components match exact `<owner>/<group>` values through `jwtHasGroup`, which
validates every array element. Invalid selectors produce 503, wrong token type
or owner 401, and missing/malformed/nonmatching groups 403. It adds no grant,
provider API, builtin, dependency or live account lookup. Native two-backend
HTTP/1+HTTP/2 tests cover O0/O2 after source/module unlink; they do not establish
full live Casdoor conformance. A pinned v4.27.1 provider fixture also exercises issuance and selected authorization outcomes on both backends. JWT-Standard's `UserStandard` lacks groups and is
outside this adapter. See [the contract](casdoor-access-token.md).

### Inbound mTLS leaf CRL checking

The free inbound mTLS profile supports `--tls-client-crl` with the existing
client CA and server certificate/key flags. One bounded complete direct-issuer
PEM CRL is loaded at startup; current lastUpdate/nextUpdate are mandatory and
new handshakes enforce issuer/signature/serial/time checks before publishing
client identity. Optional `--tls-client-crl-verify-issuer` checks a unique direct
CA issuer and the CRL signature before startup. Session resumption remains disabled.
Local fixtures cover both
backends, TLS1.2/1.3, HTTP1/2, malformed input, revocation and snapshot/keep-alive
boundaries. See [the exact contract](mtls-client-crl.md). Online refresh, OCSP,
intermediate revocation and cancellation of established connections remain open.

### Optional upstream grant lifetime ceiling

`oauth_grant_lifetime.documentWithMaxLifetime(document, seconds)` rejects a
nonpositive configured ceiling and missing, malformed, nonpositive or greater
than ceiling `expires_in`. Apply it only to a document from a verified HTTPS
token response, along with the usual token and scope validation before forwarding.
The bound is an inclusive number of seconds, limited to positive i32 values.
Existing grant helpers remain unchanged; no token caching or clock is involved.

### JWT assurance alternatives and session principal

The [JWT assurance example](../examples/jwt-assurance-auth.rut) also exposes
`requireAnyAcr`, `requireAnyAmr`, `requireAllAmr`, `requireAmrWithout` and
`requireSessionPrincipal`. After JWT verification, routes can accept either of
two authentication classes, accept either authentication method, require both
methods, require one method while excluding another, or bind a session ID to an
exact signed subject. Each AMR lookup validates the full array. Unusable route
selectors return 503. A missing or mismatched claim returns 403.


## Fixed-account IdP lifecycle events

A separate pinned-mTLS [receiver](idp-account-lifecycle.md) applies ordered
reset, disable and enable events to one provisioned account. It atomically
writes cutoff and event watermark, confirms the local AOF and retains safe
idempotent retries. Registration, passwords, authentication decisions, event
delivery and recovery remain external IdP/operator responsibilities. This does
not provide a local user directory or multi-account control plane.

## Delegated account recovery

The [fixed-account admission and dispatch profile](account-recovery.md)
tests shared cooldown across two gateways, concurrent claims, lost AOF
acknowledgement, Redis restart and delivery failure. A local Keycloak worker
fixture verifies the password-change link and replay outcome. Its service
account has user management rights on one synthetic account and receives 403
for a second account. A test observer reads the actual credential change,
retries an interrupted cutoff update and checks both old browser credentials.
The public receipt does not expose delivery status. Timing equivalence,
general directory lookup, action-only permissions and durable event delivery
remain open.
