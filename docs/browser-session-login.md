# Fixed-account browser login and renewal

[The example](../examples/browser-session-login.rut) serves one configured
account on a dedicated HTTPS origin. Each successful login starts a fresh
session family. A family contains exactly one current access token and one
current refresh token. Devices have independent families. A user can end one
family with `POST /logout` or end all of them with `POST /logout-all`.

## Configure the example

| Environment variable | Value at compile or load time |
| --- | --- |
| `PASSWORD_HASH`, `PASSWORD_SUBJECT` | [Provisioned password record](password-provisioning.md) and a fixed subject of 1–128 bytes valid for HS256 issuance |
| `BROWSER_ORIGIN` | Exact serialized HTTPS application origin, including a nondefault port |
| `JWT_SECRET`, `REFRESH_SECRET` | Two distinct, independently generated signing keys of 32–4096 bytes dedicated to this profile. The second signs enrollment and refresh credentials with separate audiences. |
| `JWT_SESSION_NAMESPACE` | Dedicated Redis prefix of 1–128 bytes, separate from the bearer permit and standalone refresh examples |
| `REDIS_ENDPOINT` | [TCP endpoint JSON](net-clients.md) for the authoritative Redis 7.2+ writer with verified TLS |
| `REDIS_USERNAME`, `REDIS_PASSWORD`, `REDIS_DATABASE` | Service identity and database for that authority |

Use AOF, persistent storage that honors fsync and `noeviction`. Limit the Redis
account to the configured namespace and AUTH, SELECT, EVAL, GET, GETEX, PTTL, SET,
EXPIRETIME, TIME, WAITAOF and RESET. Keep the Redis and gateway clocks aligned.
Protect compiled artifacts, which contain the configured secrets. Keep
passwords, cookies and token values out of logs.

### Rotate signing keys

By default each purpose has one key. For a planned rollover, replace the
empty return value of `previousAccessKey()` with `env("JWT_PREVIOUS_SECRET")`
or that of `previousRefreshKey()` with `env("REFRESH_PREVIOUS_SECRET")`,
or enable both. Supply the selected variables at compile or load time.
A secondary key is verification-only and follows the same length bounds.
Never share keys across purposes, including between generations. Invalid
configuration returns 503 before issuing credentials or changing Redis.

1. Keep the account, Redis namespace and cutoff unchanged. Deploy the next
   keys as secondary verifiers on every gateway while still signing with the
   original keys.
2. Swap primary and secondary keys. New tickets and pairs use the new
   primary keys. A refresh with an old key still checks the exact digest,
   replaces both tokens and preserves the original family deadline. Reuse
   during overlap still revokes the family.
3. After the last old issuer stops, allow up to 300 seconds for access
   credentials and 3600 seconds for refresh credentials (including the
   60-second ticket window), plus deployment clock uncertainty. Then remove
   the old verifiers. Early retirement rejects old tokens even on live families.

If a signing key is compromised, remove it immediately on every gateway.
For uncertain history, follow [recovery](#persistence-and-recovery) with
fresh keys, no secondary keys and a new namespace.

### Provision the account cutoff

Reserve one namespace per fixed account. Before serving a **new** namespace,
initialize its permanent logout cutoff once in the selected Redis database.
For example, with `JWT_SESSION_NAMESPACE=browser:alice`, run the following
through the deployment's authenticated Redis connection and confirm the
write under the chosen [persistence policy](#persistence-and-recovery).

```redis
SET browser:alice:logout-all 0 NX
```

Do not reset this value at startup. For a first upgrade from the family-only
example, stop all old gateways, grant TIME and EXPIRETIME, then initialize
the cutoff once if the family history is intact. The existing 128-byte
records and deadlines are compatible. Old gateways ignore the cutoff and
must stay fenced. If a previously provisioned cutoff is lost or history is
uncertain, follow [recovery](#controlled-promotion) with a fresh namespace
and keys. Recreating a lost cutoff as zero can restore old sessions.

With those variables supplied by the deployment, run the gateway with the
application certificate and key.

```sh
build/src/rut 8443 examples/browser-session-login.rut --h2 \
  --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY"
```

## Browser flow

All POSTs require TLS and exactly one matching Origin and one
`Sec-Fetch-Site: same-origin` header. A browser application can submit the two
login requests in sequence with same-origin credentials. It never has to read
a token from JavaScript. Each cookie uses the `__Host-` prefix, `Path=/`,
`Secure`, `HttpOnly` and `SameSite=Strict`, with no Domain. Successful responses
use `Cache-Control: no-store`.

| Request | Required input | Success |
| --- | --- | --- |
| `POST /login` | Singleton `X-Password` | 204 sets a 60-second `__Host-rut_enroll` ticket with a fresh UUID. Existing cookies cannot select a family. |
| `POST /session` | Enrollment cookie | 204 clears the ticket and sets `__Host-rut_access` and `__Host-rut_refresh` after atomic enrollment. A second exchange of the same ticket returns 401. |
| `GET /private` | Access cookie over TLS | 200 returns the configured subject after a fresh Redis check of the exact token and family lifetime. |
| `POST /refresh` | Refresh cookie | 204 replaces both cookies together. The old access token immediately loses its permit. An expired access token need not accompany the refresh. |
| `POST /logout` | Still-valid signed refresh cookie | 204 clears all three cookies after revoking that family. A previously rotated refresh credential can also end its family. Repeated logout and an absent family are acknowledged. |
| `POST /logout-all` | Current refresh cookie for an active family | 204 clears the three cookies on this device and invalidates all families of the configured account. A stale or already revoked credential gets 401. |

The compiler keeps the password worker prefix and TCP calls in separate
routes. The login route applies the process-wide peer-IP admission rule before
the worker, then checks the browser headers before acting on the result.
The ticket alone grants no resource access. The remaining POST routes check
the browser headers before contacting Redis. Each route reads only its
designated singleton cookie. Missing, duplicate or invalid credentials yield
401, and failed browser guards yield 403. Password worker timeout yields 504.

## State and failure behavior

All tokens use HS256 with issuer `rut-browser` and the configured subject.
Audience, scope and maximum lifetime are fixed per purpose.

| Purpose | Audience | Scope | Maximum lifetime |
| --- | --- | --- | --- |
| Enrollment | `enroll` | `enroll` | 60 seconds |
| Access | `access` | `private:read` | 300 seconds |
| Refresh | `refresh` | `refresh` | 3600 seconds |

The signed ticket ID identifies the family. Each pair's signed IDs combine
that family UUID, a fresh rotation UUID and a purpose suffix. The Redis key
is the namespace, a colon and the lowercase SHA-256 of the family UUID.
Its active value concatenates the two 64-byte hexadecimal SHA-256 digests
of the exact compact tokens, access first. Enrollment uses SET NX EXAT with
the first refresh token's signed expiry. Rotation and revocation preserve
that absolute deadline with KEEPTTL. Later JWT expiries cannot extend it.

One Redis script compares the presented refresh digest and installs both
replacement digests atomically. Reuse of a valid noncurrent refresh token
writes `revoked` and returns 401. Concurrent refreshes can therefore produce
one success followed by revocation of its newly issued pair. Serialize
refresh in the browser. A concurrent logout also revokes any winning pair.
A request already admitted before revocation may finish, including on an
existing TLS connection. A subsequent request on that connection performs a
new check and is denied. If a refresh mutation commits but its caller
disconnects before confirmation, the replacement cookies may be lost. The
old pair no longer grants access; retrying the old refresh revokes the family.
Start a new login after an uncertain refresh.

## Sign out all devices

Redis checks the caller's exact refresh digest and family lifetime and sets
`<namespace>:logout-all` to the Redis Unix second in one script. Only the
configured account uses that namespace. No request field selects the account.
The script leaves each family's record to expire on its original deadline.
Other devices may retain cookies, but their next access or refresh fails.

Enrollment, access, renewal and account logout check the cutoff in the same
script as their family operation. A missing, malformed, expiring or future
cutoff yields 503. Before returning a positive decision the access script
confirms the cutoff with [GETEX](https://redis.io/docs/latest/commands/getex/)
without expiry options. Grant GETEX to the service account before upgrading.
Redis checks write eligibility on this command even inside EVAL. If a gateway
is sent to a read-only replica, the operation returns 503 even when the
replica still has both a valid family and the permanent cutoff. The lookup
does not change the cutoff or family expiry. Scripts that mutate a family
continue to read with GET so that SET is their first write-class command.
This preserves the tested noeviction behavior on capacity exhaustion.
Keep replicas read-only and fence
old writers before promotion. A stale writable node may still authorize a
session from its own history.

The original family issue time equals its Redis EXPIRETIME
minus the fixed 3600-second refresh lifetime. Rotation preserves that deadline,
so even a refresh that wins a race with logout cannot extend the family past
the cutoff. Keep that lifetime fixed for the namespace and never extend
family TTLs externally.

Enrollment also checks the signed ticket's `iat`. Both the ticket and the
family must be strictly newer than the cutoff. A ticket issued in the logout
second gets 401 even if the password check completed later in that second.
Sign in again after the clock advances. This boundary assumes aligned clocks.
After a confirmed account logout, the caller needs a new login before
using this route again. A 503 leaves the outcome uncertain even if the
caller subsequently sees 401. A fresh login and another confirmed account
logout can establish a new cutoff on a healthy writer.

## Persistence and recovery

Choose the policy in `commitSession` before loading the program. Use the
same policy, writer, database and dedicated namespace on every gateway.
Keep all reads on that writer. The next check sees a completed rotation or
revocation without waiting for a gateway cache to expire.

| Call in `commitSession` | Same-connection barrier | Required AOF fsyncs |
| --- | --- | --- |
| `redisLocalAofExecute(connection, request)` (default) | `WAITAOF 1 0 500` | Writer |
| `redisReplicatedAofExecute(connection, request)` | `WAITAOF 1 1 1500` | Writer and at least one replica |

To enable replica confirmation, replace the default call with the second
call and reload. This selects the barrier, receive timeout and reply checks
together for enrollment, renewal, reuse revocation and both logout routes. The browser
cannot select the policy. The initial password check issues only a ticket.
Protected reads perform a fresh EVAL without a persistence barrier.

The gateway pipelines EVAL and WAITAOF on one authenticated connection.
Even a nil EVAL result needs confirmation because refresh reuse can write
a tombstone while denying renewal. An absent family denies reads and renewal.
Logout leaves an absent key absent. A barrier after a no-op cannot establish
that the store has the latest history.

An insufficient fsync count, timeout, capacity error, invalid response or
failed RESET or release yields 503 without issuing or clearing cookies.
The mutation may already have applied. The gateway never retries it
automatically. Start a fresh login after an uncertain enrollment or renewal.

### Controlled promotion

The tested topology uses one primary and one replica, TLS replication,
`appendfsync always`, `noeviction`, persistent volumes and aligned clocks.

1. Stop traffic and fence the old writer. Check whether the promotion
   candidate has the required history. WAITAOF reports a count and cannot
   identify a particular replica among several.
2. Keep the existing namespace only when that history is known to be intact.
   A stale copy can restore a logged-out pair or lose the marker that
   consumed a ticket. If history is uncertain, retire all old gateway
   generations, use a fresh namespace and rotate both signing keys. A
   namespace change alone leaves signed enrollment tickets valid. Require
   a fresh login after this reset.
3. Promote the selected node and point every gateway at it. Restore a
   synchronized AOF replica before resuming mutations. A primary-only
   acknowledgement never suffices in the replicated profile.

The deployment owns fencing, endpoint selection and promotion. The gateway
cannot detect a stale writer. Changing the password record alone does not
revoke existing families.

## Verification

```sh
ctest --test-dir build -R '^test_browser_login_' --output-on-failure
```

The wire tests use a TLS RESP2 peer without Docker. The live tests use the
pinned Redis image, including two gateways racing renewal with account logout,
pending tickets, same-second denial, corrupt cutoffs, concurrent exchanges,
malformed state, AOF failure and crash recovery. Replicated tests check
capacity exhaustion, loss of the replica, recovery of the original expiry
and both digests, promotion and isolation of stale state. Both Linux
backends run with two shards after removal of the Rut files. HTTP/1.1
tests inspect the actual cookies. HTTP/2 checks include protected reads,
duplicate cookie rejection and logout.
An independent stateful TLS RESP fixture holds an already decided access
while another connection confirms account logout, then checks a new request
on the original connection. It also pauses the AOF reply after a rotation has
committed and disconnects the caller. These ordering tests cover HTTP/1.1 and
HTTP/2 on both backends; the fixture models the relevant store decisions and
does not execute Redis Lua or prove actual disk durability.
