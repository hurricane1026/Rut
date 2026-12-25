# Fixed AI output metering

[The example](../examples/ai-token-meter.rut) accepts `POST /generate` with no
query, one exact `application/json` Content-Type, no Content-Encoding and a
body limited to 2 KiB. The closed JSON object contains one nonempty `prompt`
string of at most 512 UTF-8 bytes. Invalid input is rejected before any Redis
or model call. The fixed chat request carries a maximum of 128 completion
tokens. Client headers and credentials are not forwarded.

The gateway reserves 128 output tokens under a fresh UUID v4 before calling the
fixed verified HTTPS `CHAT_ENDPOINT`. A single atomic Redis EVAL maintains the
hash `rut:example:tokens:v1` on a shared primary. Its first hold starts a
60-second window with a 256-token budget. Each outstanding hold counts as 128.
A settled entry counts the reported completion tokens. The script validates
all UUIDs, values, the bounded field count and remaining TTL on each operation.
It permits at most 129 entries and checks the full ledger before changing it.
Admission beyond the budget returns 429 without a model call. Invalid ledger
state, entropy failure and Redis failures during admission return 503 without a
model call.

The [AI proxy](ai-proxy.md) helper checks the fixed non-streaming chat response
and the output text bounds. The response must additionally contain one closed
`usage` object with integer `prompt_tokens` in 1–4096, `completion_tokens` in
1–128 and `total_tokens` equal to their sum. The gateway atomically replaces
its own hold with the reported prompt and completion counts. Only a confirmed
settlement returns the normalized `model` and `text` JSON with `Cache-Control`
set to `no-store`. Model failure or invalid output returns 502. Failed or
uncertain settlement returns 503 and withholds the model output. The gateway
may return its standard error body.

No operation is retried. A failed hold may have committed despite a lost reply.
A failed settlement may have committed despite a lost reply. The gateway never
refunds a hold after model failure, timeout or client disconnect. After a
disconnect, a valid in-flight model response may still be settled. A settlement
arriving after its window expired fails closed when its UUID is
absent from the newer window. A same-window UUID collision is rejected. UUIDs
are random and do not guarantee uniqueness across windows, so a collision with a
new hold could bind an old settlement to it. Expiry is the original Redis
deadline and is never extended by settlement or later admissions.

The usage figures are provider assertions. This example validates their format
and bounds but cannot independently verify token counts or enforce provider
behavior. Prompt tokens are recorded in the ledger and only completion tokens
consume its output budget. There is no streaming, input-token budget, per-user
isolation, durable billing or provider credential management.

All participating gateways must share the same trusted Redis primary and key.
`TOKEN_REDIS_ENDPOINT` uses existing `tcp` endpoint configuration and sends no
Redis authentication command. Protect the Redis endpoint and restrict its
writers. Data loss, eviction, failover, independent primaries or administrative
mutation can undermine the budget. Redis expiry controls the window and follows
that server's clock behavior.

`CHAT_ENDPOINT` and `MESSAGES_ENDPOINT` must both be configured for the imported
AI proxy module. Only the fixed chat endpoint is called, with a 1000 ms timeout.
Apply authentication, quotas and content policy appropriate to the listener.
Tests use an isolated Redis container and local TLS fixture. No live provider is
contacted.
