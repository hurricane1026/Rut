# Fixed AI model pool

The [example](../examples/ai-model-pool.rut) accepts only `POST /generate`
with a closed JSON object containing a nonempty `prompt` of at most 512 UTF-8
bytes. It requires one exact `application/json` Content-Type and no
Content-Encoding. Query strings and client-selected models are rejected. The
existing [AI proxy profile](ai-proxy.md) defines the two fixed provider requests,
strict responses and normalized output.

For every valid request the gateway generates a fresh UUID and sends only
`pool` with value `alpha-beta-v1` and `nonce` to the configured verified HTTPS
`HEALTH_ENDPOINT`. It uses the same endpoint configuration format as the
provider endpoints and a 500 ms timeout. The trusted health service must return
an HTTP 200 JSON object with exactly `pool`, `nonce`, `chat`, `messages`,
`issued` and `expires`. The pool and nonce must match exactly, both health
values must be Booleans, and the Unix-second interval must pass the existing
claims validator with a maximum age of five seconds and a maximum lifetime of
ten seconds. The issue time cannot be in the future and expiry is exclusive. The TLS trust configuration and the service must protect the integrity
of the decision. A missing, stale, malformed or failed response and a decision
with no healthy model return 503 without a provider attempt.

Each shard holds its own three-position cursor. When both models are healthy,
positions zero and one select `chat`, and position two selects `messages`. A
single healthy model is always selected. Every successful health decision
advances the cursor, including decisions with only one healthy model. The
weights describe attempts on each shard over complete cycles, with no global
fairness guarantee under concurrent requests or changing health. The cursor is
volatile and resets on restart.

The selected provider receives one attempt. Transport, timeout, status and
response validation failures return 502 without retry or failover, because the
provider may already have performed billable work. Incoming credentials and
headers are never copied to either service. Protect the listener and configure
trusted health and provider services before deployment. This bounded example
does not offer discovery, active background probes, circuit breaking, generic
pools, retries, usage accounting or streaming. Tests use local TLS fixtures and
never contact live providers.
