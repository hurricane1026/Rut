# Fixed-account recovery requests

This profile adds a public request endpoint and a separate authenticated
dispatch endpoint to the [external IdP lifecycle](idp-account-lifecycle.md).
The IdP owns address verification, action links, password policy, the password
change itself and any upstream session invalidation. Rut stores neither the
password nor the action link. An external worker must supply the delivery
integration.

## Deployment

One deployment maps a canonical login identifier to one immutable account
and one previously verified delivery destination at the IdP. Never accept
the recipient, issuer, realm, user ID or redirect URL from this request.
Use separate programs, listeners and Redis users.

| Program | Access | Additional configuration |
| --- | --- | --- |
| [Public request](../examples/account-recovery.rut) | HTTPS POST `/account/recovery` | `RECOVERY_MATCH_KEY`, `RECOVERY_ACCOUNT_MAC`, `RECOVERY_COOLDOWN` |
| [Dispatch](../examples/account-recovery-dispatch.rut) | Private mTLS POST `/recovery/claim` | Require `--tls-client-ca` and set `RECOVERY_WORKER_PIN` to the expected client's lowercase SHA-256 DER fingerprint |

Both programs use `RECOVERY_NAMESPACE` (1–96 ASCII letters, digits, underscores
or hyphens), `REDIS_ENDPOINT` (fixed verified TLS TCP endpoint),
`REDIS_DATABASE`, `REDIS_USERNAME` and `REDIS_PASSWORD`. Choose an opaque,
account-specific namespace independent of the login name. Route all instances
to one fenced Redis 7.2+ writer with AOF enabled and no eviction. Protect the
deployment configuration and compiled artifacts. Reusing a namespace for a
different account could redirect an outstanding job. Drain the old queue and
keep old gateways fenced before changing the mapping.

Configure a random independent 32–4096 byte HMAC key. Provision the lower-case
hex HMAC-SHA256 of the exact canonical identifier as `RECOVERY_ACCOUNT_MAC`.
The public program MACs the submitted bytes and uses constant-time comparison.
The request body consists solely of 1–64 ASCII letters, digits, underscores,
dots or hyphens. There is no trimming, case folding or alias lookup. Use a
fixed account that has only the configured canonical recovery name. Protect the
endpoint separately against excessive overall request volume. Keep request
bodies, credentials and email contents out of logs.

## Requests and claims

Set the shared cooldown to 5–3600 seconds. A matching submission uses
`SET recovery:<namespace>:inbox pending NX EX <seconds>`. A nonmatch follows
the same operation on `:other`, which the dispatcher never consumes. The two
bounded keys retain no submitted identifier. Concurrent requests, including
requests to different gateways, cannot extend an unexpired key or occupy the
other slot. Keep Redis time synchronized. An expired pending request is
discarded. A stopped worker cannot dispatch it later.

A new submission, duplicate or nonmatch receives the same empty 202 with
`Cache-Control: no-store`, no session cookie and no redirect. The response
does not promise that a message will arrive. Invalid syntax returns 400,
and failed transport/path checks return 403. Configuration, storage, local
AOF acknowledgement or cleanup errors return 503. A write may already exist
after a 503 or disconnect. Both slots require identical access and storage
policies. Response timing, key occupancy and failures specific to a single
slot are outside the uniform-receipt guarantee.

The pinned worker sends an empty request without a query. The private endpoint
uses a Redis script to change only a live `pending` slot to `claimed`, keeping
its original TTL. It refuses malformed or persistent state. The worker may
act only after receiving 204. A 404 means there is no eligible action, a 403
denies access, and 503 signals failure or an uncertain result. A failed or
lost claim acknowledgement can leave the slot consumed. Never send on an
unknown outcome. Monitor failures separately from the public response.

Grant both Redis users AUTH, SELECT, SET, WAITAOF and RESET. Limit the public
user to the two exact keys and the dispatch user to the inbox key alone.
The latter also needs EVAL, GET and PTTL. Use ACLs to isolate unrelated
credentials, databases and namespaces. Successful claims require local AOF
confirmation. A rollback, failover to an old replica, clock jump or deletion
of a live key can invalidate cooldown and delivery assumptions. Stop admission
and reconcile outstanding actions before serving from restored state.

## Delivery contract

Run one trusted worker and poll more frequently than the cooldown. On 204,
request one short-lived password-update action for the preconfigured verified
account. Use an isolated service identity with narrowly scoped management
rights. Do not retry an ambiguous send automatically. Leave the claim intact
even if mail delivery fails. Another request can be accepted after expiry.
This is a limit on claims per admission window. It does not ensure exactly-once
email delivery or spacing between two actual sends near a window boundary.
Disable other public recovery paths that would bypass the cooldown.

The [integration adapter](../tests/test_recovery_keycloak.py) uses Keycloak
26.2.5 with the built-in forgot-password entry disabled. It calls the
[execute-actions-email operation](https://www.keycloak.org/docs-api/26.2.5/rest-api/index.html)
for a fixed synthetic user with `UPDATE_PASSWORD`, a fixed client/redirect
and a 300-second lifespan. In the disposable realm, a separate confidential
client authenticates as a service account with no `realm-management` roles.
Keycloak fine-grained admin permissions v2 grants that client the `manage`
scope for the one synthetic user. The test confirms dispatch succeeds for
that user and receives 403 for a second synthetic user before any SMTP
delivery. Bootstrap administrator credentials configure the fixture. The
adapter sends using the delegated client. Rut receives neither credential.

Keycloak limits this permission to a single account. It also permits
operations beyond UPDATE_PASSWORD. Keycloak 26.2.5 requires user `manage` for
`execute-actions-email`. The test demonstrates that this permission can also
change the target user's profile. The API accepts other required actions. The
worker's fixed request body is enforced by the application. Production must
independently provision and audit the IdP permissions and protect the worker
credential. Use a narrower broker or IdP capability when action-only
authorization is required. The test covers local users in Keycloak 26.2.5 and
the operations described above. Federated users, other versions and other
administrative APIs require separate evaluation.

An email request, claim or successful send does not revoke sessions.
After the IdP actually changes a credential, deliver the ordered reset event
to the [lifecycle receiver](idp-account-lifecycle.md).

The integration test also starts a browser session and the mTLS receiver.
A test observer uses the fixture administrator to read the disposable realm's
event history. It selects the one password `UPDATE_CREDENTIAL` event for the
configured realm and user. Keycloak 26.2.5 can emit `UPDATE_PASSWORD` for the
same change, so the observer consumes only one event family. Failed delivery
and opening the form leave the session active. After the change, the first
attempt to update the Redis cutoff fails and the session remains usable.
Retrying the same reset over mTLS commits the cutoff and invalidates access
and refresh. Reading the same event again leaves the cutoff unchanged.

The fixture maps one event ID to sequence 1 in memory. It exercises a local
session created for the test account. Production needs an authenticated login
integration, a durable ordered event source, a restricted reader and recovery
of the event cursor across restarts. The test establishes no bound on the
delay between a password change and a successful cutoff update.

Run `ctest --test-dir build -R test_account_recovery --output-on-failure`.
Tests require Docker, access to the local Docker bridge and the existing pinned
Redis and Keycloak images. Two public gateways and an mTLS dispatcher share
real TLS Redis. A local in-memory mailbox exercises failed delivery, cooldown,
successful delivery, password change, old-password rejection and link reuse.
