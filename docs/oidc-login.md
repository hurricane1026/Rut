# Single-provider OIDC login

[The login example](../examples/oidc-login.rut) maps one trusted issuer and
one exact subject to one local account. The IdP owns authentication, consent,
authorization codes and the IdP session. Rut exchanges the code as a
confidential client. The [browser session program](browser-session-login.md)
owns the local session, refresh and logout. Neither program persists provider
access, ID or refresh tokens.

## Deployment

Use a dedicated HTTPS application origin. Route only `POST /oidc/login` and
`GET /oidc/callback` to the login example. Serve the browser session routes
on the **same origin**, preserving TLS, the original target, Cookie, Origin
and Sec-Fetch-Site. Restrict the listener or ingress to that exact authority.
Block the password `/login` route when SSO is mandatory. Keep query strings,
cookies, credentials and response headers out of logs. Protect compiled
artifacts as secrets. Both programs load configuration at compile or load time.

Configure the [browser account and cutoff](browser-session-login.md#configure-the-example)
first. Use the same `BROWSER_ORIGIN`, `PASSWORD_SUBJECT`, current `JWT_SECRET`
and `REFRESH_SECRET`, `JWT_SESSION_NAMESPACE`, and Redis connection settings.
Only the password program consumes `PASSWORD_HASH`. The login example needs
the following additional configuration.

| Setting | Required value |
| --- | --- |
| `OIDC_ISSUER` | A fixed HTTPS issuer URL or the provider JSON below |
| `OIDC_DISCOVERY`, `OIDC_TOKEN` | Fixed verified HTTPS `httpCall` policy JSON with explicit port, matching serverName, pinned address and CA, and exact discovery and token paths |
| `OIDC_CLIENT`, `OIDC_SECRET` | Confidential client ID and secret for client_secret_basic, each 1–256 printable ASCII bytes |
| `OIDC_ID_POLICY` | [RS256 policy](language-card.md#rs256-protected-token-type-policy) with the exact issuer URL, audience equal to `OIDC_CLIENT`, `requiredType` set to `JWT`, and static or remote public JWKS |
| `OIDC_SUBJECT` | Exact, nonempty IdP subject allowed to enroll as the fixed local subject |
| `OIDC_FLOW_SECRET` | Independent random 32–4096 byte signing key dedicated to this provider, client, mapping and application |

Register exactly `BROWSER_ORIGIN/oidc/callback` as the redirect URI. Require
single-use codes and S256 PKCE at the provider. This profile expects a
provider that separates ID and resource tokens by type or signing trust
and issues a single string audience for ID tokens.

### Choose one provider at load time

The plain URL form of `OIDC_ISSUER` keeps the original suffixes `/authorize`,
`/token` and `/jwks`. For a provider with different paths, set the **same
variable** to a JSON object. For example, a deployment with a realm can use

```json
{
  "issuer": "https://id.example/realms/shop",
  "authorization": "https://id.example/realms/shop/protocol/openid-connect/auth",
  "token": "https://id.example/realms/shop/protocol/openid-connect/token",
  "jwks": "https://id.example/realms/shop/protocol/openid-connect/certs",
  "callbackProfile": "keycloak",
  "idTokenClaimType": "ID"
}
```

Keep the issuer on a dedicated origin. Use HTTPS URLs without query,
fragment, trailing slash or dot segments. Configure the discovery GET for
the issuer URL followed by `/.well-known/openid-configuration`. For the
example above, the path is `/realms/shop/.well-known/openid-configuration`.
The token POST policy must point to the exact configured token URL. The
HTTPS policies carry the explicit port, server name, address and CA file.
Discovery must confirm all four URLs before Rut issues a browser redirect.
It cannot select the network address, install keys or change the return URL.

Use the issuer **URL** in the ID policy, including the realm path. For
[remote key refresh](jwks-discovery.md), set `remoteJwks.serverName`,
`port` and `path` to the configured JWKS URL. Each shard needs an
authenticated fetch before verification can succeed. The last accepted
keys expire at the configured maximum age. Keep the approved kid list
unless the deployment explicitly delegates new kid admission to the
trusted endpoint.

The optional `idTokenClaimType` setting accepts only `ID` and requires
that exact `typ` in the verified **payload**. The protected header still
requires `typ=JWT`. The optional `callbackProfile` setting selects the
four-parameter callback described below. Omit both for the original profile.

For a [delegated login](keycloak-roles.md#delegated-saml-login), optionally
set `"requiredBroker": "staff"`. It requires the Keycloak callback profile,
the ID payload type, and a 1–64 character ASCII alias containing only letters,
digits, underscores or hyphens. The verified ID token must include that
exact string as `rut_idp`. Missing or non-string claims fail enrollment.
Omitting this option leaves upstream selection to the issuer.

## Browser flow

1. Submit a same-origin form POST to `/oidc/login` without a query. After
   verified discovery, a 303 redirects the browser to the provider for the
   `openid` scope. A fresh signed `__Host-rut_oidc` cookie is Secure,
   HttpOnly, Path=/ and SameSite=Lax for the top-level callback. It expires
   in 300 seconds. A second login in the same browser replaces this cookie.
   Its signed ID is the state. Separate SHA-256 inputs over the full cookie
   derive the nonce and the 64-character verifier. Only the S256 challenge
   travels in the authorization request.
2. By default the provider returns exactly `code` and `state` in either order.
   With `callbackProfile` set to `keycloak`, require exactly one each of
   `code`, `state`, `session_state` and `iss`, in any order. The issuer must
   equal the configured issuer URL encoded with `oauthFormComponent`.
   The code and session state are 1–512 unreserved ASCII characters each.
   Missing or additional fields, duplicates,
   a mismatched state or a missing unique flow cookie fail. A Redis
   `SET NX EX 601` under `<namespace>:oidc:<SHA-256 of state>` must succeed
   and pass local WAITAOF before any code exchange. The connection closes
   after the barrier to fit the sixteen-operation route limit. The callback
   uses the fixed token endpoint, original redirect URI and derived verifier.
3. A 200 JSON response must contain a distinct Bearer access token and an
   `id_token`. Only the latter enters RS256 verification. Require the pinned
   issuer, client audience, subject, nonce, matching azp when present,
   mandatory iat and exp, age up to 300 seconds, lifetime up to 600 seconds
   and applicable nbf. On success the callback clears the flow cookie,
   issues a new 60-second Strict enrollment ticket and redirects to the
   fixed application root with no credentials in the URL.
4. From that page, make a same-origin POST to `/session` to consume the
   ticket. The browser receives a new local family. Use `/private`,
   `/refresh`, `/logout` and `/logout-all` as described in the
   [session contract](browser-session-login.md). Local logout leaves the
   IdP session intact. A later provider login may authenticate silently.

## Failure and rotation

Start a new login after failure. A rejected callback or identity returns
401. An unsuccessful token exchange, unavailable writer or uncertain barrier
returns 503. There is no automatic retry, rollback or cookie issuance on
these paths. A client disconnect can leave a consumed state or code.
Keep clocks aligned and all gateways on the same non-evicting AOF writer.
On possible claim loss, remove the old flow key on **every** gateway before
resuming service. Follow the browser recovery procedure for lost family state.

For static JWKS, replace the provider policy with overlapping approved keys before
changing the provider signer. Retire old keys once old ID tokens are no
longer acceptable. Replacing the flow secret cancels in-flight logins.
Change it when changing provider, client or account mapping. For local
[signing key rollover](browser-session-login.md#rotate-signing-keys), include
the login program among the ticket issuers. Mapping changes also require
isolating the prior account namespace and signing keys.

This profile omits dynamic issuer selection, provider refresh, federated
logout, arbitrary callback parameters, general identity provisioning and
automatic Redis failover. [The integration fixture](../tests/test_oidc_login.py)
uses a separate TLS IdP and Redis writer, removes source files after load and
exercises both Linux backends.
