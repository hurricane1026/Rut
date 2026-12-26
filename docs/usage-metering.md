# Fixed usage metering example

[usage-metering.rut](../examples/usage-metering.rut) counts authorized report
calls for the fixed consumer `alice` and product `reports`. The listener must
use TLS. `AUTH_REGISTRY` supplies the existing bearer consumer registry JSON.
Enabled credentials that resolve to the same stable `alice` consumer share the
same usage, including during credential rotation. Protect the compiled registry
and rebuild and restart the service when rotating credentials.

Set trusted build configuration `BILLING_PERIOD` to a calendar month in
`YYYY-MM` form. Change it deliberately at a billing boundary and retain the
old Redis data for any required reporting. This example does not derive the
period from a clock or accept one from a request. Each configured period uses
its own key `usage:v1:alice:reports:YYYY-MM`.

`PORTAL_STORE` is the Redis TCP endpoint JSON, for example
`{"address":"127.0.0.1","port":6379}`. Run Redis on an isolated trusted
network and restrict access to the metering keys. This example does not
implement Redis authentication or transport encryption. Redis must support
EVAL. Each event is one hash field named `use:<idempotency-key>` with value `1`.
An atomic script checks for that field, enforces a hard limit of 1024 fields per
period, and inserts it with HSETNX. Only this example should write the hash.

`POST /reports` requires Alice's bearer credential, an empty body, and one
`Idempotency-Key` header containing 8 to 32 lowercase ASCII letters or digits.
A newly recorded call returns the fixed JSON `{"orders":12}` with status 200.
A duplicate returns 409, including when the hash is full. A new key at capacity
returns 429. Invalid credentials return 401, another consumer returns 403, and
invalid request data returns 400. Store failures and invalid period configuration
return 503. The gateway does not retry an ambiguous store operation.

`GET /usage` authenticates Alice and returns JSON with `period`, `product`, and
`count`. The count is the current number of hash fields. It is a read-only
snapshot and can change immediately after the read. A malformed Redis response,
wrong key type, or count above the capacity returns 503.

A recorded event means a report call was authorized and admitted. It does not
prove the response reached the client. If the connection fails after the Redis
write, the event may already exist. Retry with the same idempotency key and
inspect the count when reconciling. Redis persistence, backups, security,
availability, and recovery are deployment responsibilities. Configure and
verify persistence for restart survival. This example has no settlement,
payments, rate calculation, per-user billing, or AI token accounting.
