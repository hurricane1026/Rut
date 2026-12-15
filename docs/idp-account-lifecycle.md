# Fixed-account IdP lifecycle events

[The dedicated receiver](../examples/idp-account-revoke.rut) lets one trusted
identity provider revoke or disable the one fixed account served by
[browser-session-login.rut](browser-session-login.md). It is an optional
standalone program with its own mTLS listener, not a public browser route or a
multi-account administration API. The IdP owns registration, password storage,
password reset, account disable/enable and event delivery. For IdP-only login,
do not deploy the local password `/login` route; compose enrollment with an
independently verified IdP login. This receiver does not change passwords,
register accounts or verify users itself.

Set `IDP_CLIENT_PIN` to the 64-character lowercase SHA-256 fingerprint of the
one allowed client certificate. Start with `--tls-cert`, `--tls-key`, and
`--tls-client-ca` on a dedicated listener. The CA verifies the client certificate
and the route checks its connection-derived fingerprint; headers cannot supply
it. The configured `PASSWORD_SUBJECT` and `JWT_SESSION_NAMESPACE` must match
the browser program's single account and dedicated namespace. `REDIS_ENDPOINT`,
`REDIS_USERNAME`, `REDIS_PASSWORD` and `REDIS_DATABASE` point at its same
fenced Redis 7.2+ writer. Restrict connectivity to the IdP and grant the Redis
identity only that namespace and AUTH, SELECT, GET, PTTL, TIME, EVAL, MSET,
WAITAOF and RESET. The Redis endpoint must enable verified TLS. Redis credentials
resolved through `env()` are present in compiled artifacts; protect the artifacts
and keep credentials and request bodies out of logs.

## Provision once

The existing permanent `<namespace>:logout-all` cutoff must already be present
and valid. Before accepting the first event for a new, intact namespace, create
`<namespace>:idp-event-seq` with `SET ... 0:init NX` and durably confirm it.
Both keys must be persistent and have no expiry. Never recreate a missing key
on a running or previously provisioned namespace. Missing, expiring, malformed
or future state denies the event with 503 and is not silently reset. If either
history is lost, fence all writers and old gateways and follow the browser
profile's recovery procedure with a new namespace and new signing keys.

## Event protocol

Send an empty `POST /idp/revoke` over the pinned mTLS connection. The raw path
must have no query. Each header must appear exactly once:

- `X-Idp-Sequence`: canonical decimal from 1 to 999999999999.
- `X-Idp-Event`: exactly `reset`, `disable` or `enable`.

No request field selects an account, namespace, Redis key or cutoff. A password
change or reset uses `reset`. An account disable uses `disable`; the IdP must
also stop authenticating that account. `enable` represents an authorized IdP
re-enable. The IdP must invalidate outstanding authorization codes and SSO
grants on disable and credential reset, so a flow begun before disable cannot
produce a newly issued local ticket after enable. This receiver only revokes
already issued local tickets; it cannot inspect or revoke IdP-side grants. Successful events return 204 and `Cache-Control: no-store`. Invalid
headers return 400, failed transport identity/path checks 403, stale, conflicting
or nonconsecutive events 409, and invalid state, Redis or durability uncertainty
503. All failures are closed and no token or account data is returned.

Events must be delivered in strictly consecutive sequence order, starting at 1.
A later event cannot skip a missing disable. The persisted watermark is
`<number>:<event>`. A retry of the same number and event is idempotent; the same
number with a different event and older or future numbers are rejected. A
`disable` watermark with a numeric cutoff, or an `enable` watermark with a
disabled cutoff, is inconsistent and returns 503 even on replay; `reset` may
retain either state. Retain and retry the same event after a 503: it may have committed before acknowledgement
was lost. The retry reasserts the current cutoff and watermark without moving
cutoff backwards and obtains a new local AOF acknowledgement. An old event whose
successor has already committed returns 409. The IdP is responsible for durable,
ordered event storage, retry and alerting. Exhausting the sequence requires a
controlled move to a new namespace and signing keys.

A single Redis EVAL validates both permanent values, sequence and Redis TIME,
then makes **one MSET** as its only mutation. Thus a second write cannot fail
after an earlier write in the script. The receiver acknowledges 204 only after
`WAITAOF 1 0 500` and Redis cleanup succeed on that connection. Failure or
cancellation can leave either the old state or the complete new state, including
when the caller did not see an acknowledgement. Local AOF acknowledgement is not
replica acknowledgement; configure and fence failover according to the browser
profile's persistence contract. An event that has not yet committed has not yet
revoked access, and an already admitted request may finish.

`reset` advances the account cutoff to Redis TIME while enabled. `disable`
stores the permanent marker `d:<Redis Unix second>` as cutoff. The unmodified
browser example rejects that marker before enrollment, access, refresh and
account-wide logout; these operations return 503 while disabled. A `reset`
while disabled preserves the marker. `enable` changes it to the current Redis
second, invalidating families and enrollment tickets at or before that cutoff.
Per-family logout may still write a tombstone; it cannot remove the marker.
Issuing a ticket alone never grants access. No local endpoint can turn a disabled
marker into an enabled cutoff.

This composition inherits the browser profile's clock contract: Rut signing
clocks and Redis TIME must be synchronized. Every local ticket or family issued
before a reset must have an `iat` no later than Redis TIME at that reset; every
ticket minted during disable must have an `iat` no later than Redis TIME at
enable. If those conditions cannot be established, stop issuance and wait until
the writer clock has passed the latest possible signed `iat` before applying
the event, or fence old issuers and rotate signing keys with a new namespace. Unbounded clock skew or rollback cannot be made
safe by the cutoff alone. The protocol does not claim to detect lost IdP events
before a later event arrives, guarantee immediate cross-node consistency, or
implement a general account directory.

The integration fixture uses two certificates with distinct fingerprints but
a shared test-only private key; that verifies fingerprint selection, not key
isolation. In production issue separate client keys and protect each key
independently.

## Local Keycloak integration evidence

The Docker integration fixture runs the pinned Keycloak 26.2.5 image over
localhost TLS and a temporary TLS Redis writer. Its test administrator creates
one synthetic user, checks duplicate registration, replaces the password,
and disables and re-enables the account. It checks the known old and new
passwords only for that account. A test-only adapter sends the corresponding
ordered mTLS events after successful administration operations, including a
failed delivery and retry; the receiver invalidates existing local enrollment
tickets and session families and permits new sessions after recovery.

This fixture does not install a Keycloak event listener or implement a
production event bridge. Its local password login creates session test material
and is not an IdP login integration. The administrator's password replacement
is not itself a self-service reset. Production requires an independently
authenticated IdP login and a durable ordered event delivery integration,
including handling the interval before an event commits.

A separate fixture exercises Keycloak's standard self-service password reset
using an in-memory SMTP mailbox restricted to the test container and synthetic
recipient. An SMTP connection closed before the greeting leaves the existing
password valid; after
delivery is restored, the delivered link changes the password, the old password
fails, and a later replay cannot open the password form. In one concurrent test,
two submissions of the same form produced one successful redirect and only one
of the two proposed passwords authenticated. These are observations of the
pinned, single-node test configuration, not a guarantee of atomic consumption
under every schedule, Keycloak deployment or failure. Mail delivery is simulated
locally; no external notification, distributed failure, or production event
delivery is tested. A completed self-service reset is not automatically
connected to the receiver in this fixture. The fixture also configures the
user-initiated action lifetime to eight seconds, checks that a link cannot open
the password form after ten seconds and the current password remains valid,
then restores a longer lifetime and successfully resets using a fresh link.
The eight-second lifetime is a test setting, not a production recommendation.

With working SMTP, one known synthetic account and one fixed nonexistent test
identity received the same HTTP status and visible feedback. This does not
establish timing or general enumeration resistance. With SMTP unavailable,
the pinned Keycloak returned HTTP 500 for the existing account and HTTP 200
for the nonexistent identity. Its [reset email authenticator](https://github.com/keycloak/keycloak/blob/26.2.5/services/src/main/java/org/keycloak/authentication/authenticators/resetcred/ResetCredentialEmail.java)
also has distinct paths for these cases. Therefore the tested IdP deployment
does not meet a uniform public recovery-receipt contract during delivery
failure; a production integration must address that behavior and verify status,
body and timing across failure modes without hiding operational failures from
operators.

The receiver is not on Keycloak's reset route and does not rate-limit account
recovery. In the default test realm, two successive valid requests for the
synthetic account produced two messages; this establishes no immediate
one-request cooldown, not the absence of every possible limit. Keycloak's
[brute-force protection](https://www.keycloak.org/docs/26.2.5/server_admin/#brute-force-attacks)
concerns failed login attempts and is disabled by default; it is not evidence
of an account-level limit on password-reset requests. A deployment needs an
independently verified, shared account-level recovery abuse control, including
its keying, denial response, availability, recovery and multi-node semantics.
Neither that control nor its interaction with generic receipts is implemented
or tested by these fixtures. Rut's general route limits are not automatically
an account-level limit for the IdP's form body.

The optional [separate recovery entry point](account-recovery.md) replaces
the public built-in form for a single configured account. It uses a shared
cooldown and a private delivery worker. The direct-form observations above
still apply when deploying Keycloak's own public reset endpoint.
