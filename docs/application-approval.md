# Fixed application approval example

[application-approval.rut](../examples/application-approval.rut) demonstrates a
single application approval workflow. TLS is required. `AUTH_REGISTRY` is the
existing consumer registry JSON used by `consumerAuthenticate` with bearer
credentials. Enabled credentials must resolve to the stable consumer IDs
`alice` or `bob`. Multiple enabled credentials may resolve to the same ID, so
credential rotation preserves ownership. Protect the compiled configuration,
including credential secrets, and rebuild and restart when rotating it.

`PORTAL_STORE` is the Redis TCP endpoint configuration consumed by the existing
Redis client, for example `{"address":"127.0.0.1","port":6379}`. Use an
isolated trusted network and appropriately restricted Redis access. The example
does not authenticate or encrypt its Redis connection. The Redis service must
support EVAL and the fixed key `portal:v1:alice:reports`. Isolate that key from
untrusted writers. An atomic script binds the hash to application `demo`, owner
`alice`, and resource `reports`. It stores only `app` and `state` fields.

Each operation requires `Authorization: Bearer <credential>` and the exact
body `demo`. The request paths and allowed transitions are as follows.

| POST path | Consumer | Prior state | New state |
| --- | --- | --- | --- |
| `/applications/register` | alice | absent | registered |
| `/applications/apply` | alice | registered | apply |
| `/applications/approve` | bob | apply | approve |
| `/applications/deny` | bob | apply | deny |
| `/applications/revoke` | bob | approve | revoke |

A successful transition returns 204. An out-of-order transition returns 409,
and an unauthorized consumer returns 403. Other or malformed credentials return
401. `GET /applications/status` gives Alice and Bob the fixed request state as
JSON, with 404 before registration. A denied or revoked application is terminal
in this example. There is no reset or application management API.

Only Alice may call `POST /reports`, with an empty body. It returns the fixed
JSON `{"orders":12}` after an atomic check of approved state. Other states
return 409. Every call checks Redis and there is no usage metering. The Redis
check is the decision point. A concurrent revoke can complete after a report
check has passed. An unavailable or malformed Redis response returns 503. A
connection failure after a write can leave the result uncertain, so a client
must query state before deciding what to do next. The gateway does not retry.

The script serializes competing approvals, so exactly one transition from apply
can succeed. Redis persistence, backups, availability, secure deployment, and
operational recovery are deployment responsibilities. Configure and verify
persistence if approvals must survive restart. This fixed example does not
provide a general control plane, arbitrary applications, credential issuance,
notifications, audit history, or distributed transaction across the report
response and a later revoke.
