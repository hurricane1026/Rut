# Authenticated message replay claims

[webhook-replay-auth.rut](../examples/webhook-replay-auth.rut) composes the existing
Standard Webhooks v1 signature/freshness verifier with an authenticated Redis
atomic claim. [signed-request-replay-auth.rut](../examples/signed-request-replay-auth.rut)
provides the same claim lifecycle for the existing fixed HMAC-SHA256 signed-request
profile, and [github-webhook-replay-auth.rut](../examples/github-webhook-replay-auth.rut)
does so for the GitHub body-only signature. These are free authentication
foundations (#1076), not a managed event queue or business transaction engine.

Only authenticate first, then call `replay.key` and `redisReplayClaim`. Invalid
signatures, stale/future timestamps, duplicate singleton fields and unsupported
framing never reach the claim store. The Standard Webhooks key is the SHA-256 of
its signed event ID under a trusted signer/profile namespace. Changing the body,
timestamp or signing key cannot re-admit the same event ID. Keep this namespace
stable across key rotation; configure a different one for independent signers.
The gateway exposes no secret-bearing store key.

The signed-request profile lacks a separate nonce. It uses a trusted fixed-POST
namespace and an unambiguous authenticated target/Date/Digest tuple. Changing
Authorization parameter order does not change its key; body/method/target/date
changes describe another signed request. This prevents exact signed-request replay,
not repeated business operations deliberately signed with a fresh timestamp.
Other methods need independent namespaces and method binding.

The separate [method-bound example](../examples/signed-method-replay-auth.rut)
uses a new `:signed-method-v1` namespace and places the verified actual POST or
PUT method before the target, Date and Digest in the claim identity. The method
route is checked explicitly before verification and each method has a distinct
claim for an otherwise identical signed tuple. Keep its namespace stable across
key rotation. It does not alter the legacy fixed-POST key. Switching an existing
endpoint to this new key format requires draining the full 601-second replay
window before accepting traffic under the new profile; otherwise outstanding
claims in the old namespace do not protect the new one.

## GitHub body claims

[github-webhook-replay-auth.rut](../examples/github-webhook-replay-auth.rut)
composes the existing GitHub `X-Hub-Signature-256` verifier with the same atomic
claim lifecycle. GitHub signs the body only; `X-GitHub-Delivery` is not covered
by that signature and must **not** be used as the replay identity. An attacker
holding a captured request could otherwise keep the valid signature and choose a
new delivery header. Claim the exact signed body digest under a stable
`REPLAY_NAMESPACE` instead. `X-GitHub-Delivery` must still be a singleton when the
route requires it for protocol hygiene, but it carries no replay authority.

Authenticate the exact body first, then call `sha256`/`replay.key` and
`redisReplayClaim`; never issue side effects before admission. Keep the namespace
stable across secret rotation, and use a distinct namespace for independent GitHub
endpoints. Two legitimate deliveries with byte-identical bodies are treated as one
signed message and the second is rejected. The ordinary claim has the same
601-second retention and uncertain-write semantics above; replace
`redisReplayClaim` with `redisReplayDurableClaim` if local AOF confirmation is
required. This profile does not claim full GitHub webhook plugin equivalence or
cross-node persistence.

## Claim and failure contract

`SET key claimed NX EX 601` is one atomic operation on a single authoritative
Redis service. One concurrent request may obtain `OK`; null bulk means an existing
claim. No GET-then-SET race, positive cache, eviction fallback or retry is used.
Every session must finish AUTH/SELECT, the claim, and acknowledged RESET/release
before reporting success. Status 1 means admitted, 0 means duplicate, -1 means any
service, parsing, transport or cleanup uncertainty. The policy maps these to
204, 409 and 503. An integer, aggregate, extra reply, failed initialization or
cleanup never becomes success. Damaged connections are discarded.

The existing verifiers accept at most 300 seconds past/future skew. Retaining a
claim for 601 seconds after admission covers the entire remaining freshness
window, including an initially future-dated message. This requires bounded,
non-adversarial gateway/store clocks; arbitrary backwards clock steps or manual
claim removal invalidate that retention guarantee. There is no promise to fix
clock rollback with a TTL or to reject reuse of an ID forever after expiration.

Claim occurs before side effects. A failed cleanup, disconnect or crash after
SET may retain a claim even though no business action ran. Fail closed, do not
retry automatically, and do not delete the claim to compensate: that could permit
a concurrent replay. This is admission at most once within retention, **not
exactly-once business delivery**. Operators must provision an authoritative store
with no live-key eviction, suitable persistence, and defined failover/rollback
semantics; Redis loss or a stale replica is not durable replay protection.

Use a verified TLS endpoint in deployment. The fixture covers service TLS and
both gateway backends, concurrent requests across two shards, retained claims
across gateway restart, authentication failures, malformed replies, timeout,
applied-but-unacknowledged writes and cleanup failure. Native artifacts execute
after source/module deletion. Claim-store restart/persistence/failover guarantees
belong to the configured service, not an in-memory gateway Cache.

## Confirmed local AOF profile

`redisReplayDurableClaim(connection, username, password, database, key) -> i32`
adds an opt-in local persistence boundary. It uses the same authentication,
database selection, identity key and 601-second claim as `redisReplayClaim`, then
requires acknowledged RESET/release before returning the same 1/0/-1 statuses.
Use [webhook-durable-replay-auth.rut](../examples/webhook-durable-replay-auth.rut)
or [signed-request-durable-replay-auth.rut](../examples/signed-request-durable-replay-auth.rut).
The ordinary profile remains available with its original contract.
[webhook-durable-rotation-replay-auth.rut](../examples/webhook-durable-rotation-replay-auth.rut)
combines the same confirmed claim with static current/previous Standard Webhooks
keys. Both slots share the configured signer namespace and event ID; the matched
key is never part of the claim. Keep the namespace and Redis database stable when
switching keys or restarting the gateway. The overlap and removal are configured
at restart; this does not create a dynamic key registry or extend claim retention.

[signed-request-durable-rotation-replay-auth.rut](../examples/signed-request-durable-rotation-replay-auth.rut)
uses `SIGNED_REQUEST_CURRENT_KEY_ID` and `SIGNED_REQUEST_CURRENT_KEY` for the
current key, plus `SIGNED_REQUEST_PREVIOUS_KEY_ID` and `SIGNED_REQUEST_PREVIOUS_KEY`
for overlap. Clear both previous values together to retire that slot. Both keys
are for the same logical signer and share the fixed POST claim derived from the
authenticated target, Date and Digest. Key IDs and signatures are excluded from
the claim, so re-signing the same tuple during rotation cannot admit it again.
Keep `REPLAY_NAMESPACE` and the Redis database stable to preserve claims from
the fixed-key durable example. The TLS fixture verifies that transition across
gateway restart and Redis SIGKILL/AOF recovery on epoll and io_uring, including
preserved TTL, overlap, and removal of the previous key.

The trusted endpoint must be Redis 7.2 or newer, with local AOF enabled, no
live-key eviction and an ACL permitting AUTH, SELECT, SET and WAITAOF. RESET
must remain available for acknowledged cleanup.
Use verified TLS for deployed service connections. The module introduces no new
library, protocol opcode or language syntax; it composes the existing RESP2,
Bytes, bounded collection and TCP/TLS primitives.

After successful initialization, one bounded send contains two sequential
commands on the **same physical connection**, outside MULTI:

```text
SET <identity-key> claimed NX EX 601
WAITAOF 1 0 500
```

The [Redis WAITAOF contract](https://redis.io/docs/latest/commands/waitaof/)
confirms preceding writes from this connection have been fsynced to local AOF.
The 500 ms server wait is finite and stays below each 1000 ms client I/O deadline.
The pinned deployment uses `appendfsync always`. An `everysec`/disabled fsync
policy can exhaust this wait and leave a claimed message with a 503 result;
there is no automatic retry or weaker durability fallback.
Both complete replies must fit 128 bytes and four RESP nodes: one exact SET
`OK`/null-bulk result, one two-element array, and its integer children. The local
count must be exactly 1 and the replica count nonnegative. The client consumes
at most four receives and rejects trailing frames, wrong types/counts, truncated
replies and negative/overflowing acknowledgement counts. This fits the existing
sixteen-I/O initialization/business/cleanup profile without extra round trips.

A timeout count of zero, unavailable/unsupported WAITAOF, disabled AOF, read-only
role, store capacity failure, malformed reply, transport failure or failed cleanup
returns -1/503. There is no downgrade to the ordinary profile. Even a duplicate
requires a successful barrier and cleanup before returning 0/409. A SET may have
applied before any of these failures: keep its claim, do not compensate with DEL,
and do not automatically retry. A held barrier cannot publish 204 before its reply;
successful barrier confirmation alone cannot bypass a failed RESET.

The TLS rotation fixture verifies old-key admission, Redis SIGKILL/AOF recovery,
same-ID rejection under the new key, overlap, and previous-key removal across
gateway restarts.

The tested recovery boundary is a **single authoritative instance and its intact
AOF volume**, with normal clocks and no live-key eviction. Pinned Redis 7.2.11
fixtures force SIGKILL after acknowledged admission, restart the same container
and volume, verify the claim and decreasing original TTL, and reject the message
through the still-running gateway and after gateway restart. Both Linux backends,
HTTP/1 and HTTP/2, and verified service TLS are exercised. Independent wire peers
also cover partial/lost acknowledgements, concurrency, permission/shape/timeouts
and cleanup uncertainty; source/modules are removed after native loading. An
isolated real instance with RESET disabled verifies 503 after fsync and retention
of that uncertain claim across SIGKILL/recovery without renewing its TTL.

The helper does not inspect or lock the server's eviction configuration. Local
fsync confirmation does not fence a stale promoted replica, prevent an operator
from restoring old state, preserve a lost/corrupt volume or repair clock rollback.

## Confirmed primary and replica AOF profile

`redisReplayReplicatedClaim(connection, username, password, database, key) -> i32`
uses the same authenticated claim and cleanup path with the stronger barrier
`WAITAOF 1 1 1500`. After a successful `SET ... NX EX 601`, the primary and at
least one replica must confirm AOF fsync before the gateway allows the request.
The gateway requires exactly one local acknowledgement and a positive replica
count, and waits for acknowledged RESET/release. An existing claim also requires
the configured barrier and cleanup before returning 0/409. Insufficient counts,
invalid replies and cleanup failures return -1/503. An uncertain claim stays
in the store if the SET applied. [Redis WAITAOF](https://redis.io/docs/latest/commands/waitaof/)

Use [webhook-replicated-replay-auth.rut](../examples/webhook-replicated-replay-auth.rut)
with the same namespace, database and credentials as the local AOF example.
Point `REDIS_ENDPOINT` at the current writable Redis 7.2+ primary using verified
TLS. Enable AOF on the primary and at least one replica and keep live-key
eviction disabled. The 1500 ms server wait accommodates asynchronous replica
acknowledgements. Each client receive has a 2000 ms deadline, with the same
128-byte, four-node and four-receive bounds. The reference deployment uses
`appendfsync always` on both nodes.

### Key rotation across gateways

Both examples below require replica confirmation even when the previous slot
is empty. Keep one signing identity per namespace. All gateway generations
must agree on the writer, database, namespace and message identity.

| Example | Current slot | Optional previous slot | Claim identity |
| --- | --- | --- | --- |
| [Fixed POST signed request](../examples/signed-request-replicated-rotation-replay-auth.rut) | `SIGNED_REQUEST_CURRENT_KEY_ID`, `SIGNED_REQUEST_CURRENT_KEY` | `SIGNED_REQUEST_PREVIOUS_KEY_ID`, `SIGNED_REQUEST_PREVIOUS_KEY` | Signed target, Date and Digest under the existing `:signed-post` suffix |
| [Standard Webhooks](../examples/webhook-replicated-rotation-replay-auth.rut) | `STANDARD_WEBHOOK_RAW_KEY` | `STANDARD_WEBHOOK_PREVIOUS_RAW_KEY` | Signed event ID |

Set unused previous variables to empty strings. For the single-key signed
request example's existing signer, use `billing-key` as the current ID.
To rotate, load a generation with the successor in the current slot and
the original key in the previous slot. Switch the sender after all serving
gateways accept the successor. Then retire the previous slot on every
gateway. The settings are captured at program load.

A signature change leaves the claim key unchanged. The two-gateway tests
race requests signed with different keys over HTTP/1.1 and HTTP/2. One gets
204 and the other 409. After controlled promotion, the retired key gets 401
and the successor still sees 409 for the original message. The original TTL
continues running throughout rotation.

Run `ctest --test-dir build -R 'replicated_rotation_' --output-on-failure`
for the wire and pinned Redis fixtures on both Linux backends.

### Live signing credentials

[The live example](../examples/live-signing-replay-auth.rut) uses the same
replicated Redis claim with [Consumer signing credentials](consumer-registry.md#signed-post-credentials).
Bind `SIGNING_CONSUMER` to one stable Consumer and dedicate a nonempty
`REPLAY_NAMESPACE` to it across all gateways and generations. Keep both
unchanged through overlap and retirement. Webhooks claim the event ID.
Signed POSTs use the `:signed-post` suffix and hash the exact target, Date
and Digest separated by LF. Neither claim includes a credential ID.

Publish an overlapping private file, signal each gateway with SIGHUP and
wait for adoption on every shard before switching senders. Retire the old
record in a second publication. A rejected file leaves the previous keys
active on that gateway. Operators coordinate publication across nodes.
A claim made before retirement still suppresses the same message under a
new key for the remainder of its retention window. The claim does not
guarantee completion of downstream work.

### Recovery

The pinned Redis 7.2.11 fixture stops the replica and verifies 503 on writes
that only reach local AOF. It then stops the old primary, restarts the
acknowledging replica with its original AOF and promotes it explicitly. The
replica recovers the acknowledged claim with its original expiry. After a new
standby connects, the gateway rejects the replay and accepts a new event with
both acknowledgements. Both Linux backends exercise this sequence over
verified gateway-to-Redis TLS.

Promotion and endpoint selection belong to the deployment. The acknowledgement
reports a replica count, so operators must fence the old writer and select a
replica known to hold the acknowledged history. The tested profile uses one
replica before promotion, normal clocks and intact volumes. Automatic failover,
arbitrary replica selection and exactly-once business delivery remain outside
this profile.
