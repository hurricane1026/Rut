# Fixed-account browser login and renewal

[The example](../examples/browser-session-login.rut) serves one configured
account on a dedicated HTTPS origin. Each successful login starts a fresh
session family. A family contains exactly one current access token and one
current refresh token. Multiple devices can have independent families.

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
account to the configured namespace and AUTH, SELECT, EVAL, GET, PTTL, SET,
WAITAOF and RESET. Protect compiled artifacts, which contain the configured
secrets. Keep passwords, cookies and token values out of logs.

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
A request already admitted before revocation may finish.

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
together for enrollment, renewal, reuse revocation and logout. The browser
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
pinned Redis image, including concurrent exchanges, renewal and logout races,
malformed state, AOF failure and crash recovery. Replicated tests check
capacity exhaustion, loss of the replica, recovery of the original expiry
and both digests, promotion and isolation of stale state. Both Linux
backends run with two shards after removal of the Rut files. HTTP/1.1
tests inspect the actual cookies. HTTP/2 checks include protected reads,
duplicate cookie rejection and logout.
