# Fixed shared service admission quota

[redis-service-quota.rut](../examples/redis-service-quota.rut) shares one
fixed admission quota between `/orders` and `/inventory`. Each admitted request
is forwarded to the configured service. The first admission creates a
60-second window. The service accepts at most three admissions in that window.
The separate `/other-service` route demonstrates an independent fixed key.
These routes are examples with fixed names and a fixed limit. They do not add a
general quota decorator or per-consumer policy.

Set `QUOTA_REDIS_ENDPOINT` to a fixed [TCP policy](language-card.md#request-scoped-tcp-and-udp-clients)
before compilation or loading. Change the example's upstream address for the
deployment. Redis EVAL operates atomically on one key at a single primary. The
script creates the first count with a 60-second expiry, then accepts only the
stored values `1`, `2` or `3` with a remaining TTL from 0 to 60000 ms. It
increments an admitted count without resetting that TTL. It returns 0 once the
limit is reached. Exactly the RESP integer `1` permits forwarding, `0` returns
429, and malformed state or replies and transport failures return 503.

Reserve the key namespace `rut:example:quota:*` for this service and prevent
other writers from altering it. Use a single Redis primary with `noeviction` and
appropriate network access controls. A TLS-enabled TCP policy can verify the
Redis peer. The example does not authenticate to Redis or select a database.
It does not provide failover fencing, replication or persistence guarantees. An
admitted request is counted even if forwarding subsequently fails. There are
no retries, refunds, or stale allowances. If the EVAL acknowledgement is lost,
the request fails closed and the quota may already have been consumed.
