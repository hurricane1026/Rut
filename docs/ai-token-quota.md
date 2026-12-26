# Fixed shared AI output quota

[The example](../examples/ai-token-quota.rut) accepts `POST /generate` with no
query, one exact `application/json` Content-Type, no Content-Encoding and a
body limited to 2 KiB. The closed JSON object contains a nonempty `prompt` of
at most 512 UTF-8 bytes and an integer `maxTokens` equal to 32 or 128. Other
values, duplicate keys and extra fields are rejected before any Redis or model
call. Both the Redis reservation and the fixed chat request use the same
validated integer. Client headers and credentials are not forwarded.

One Redis primary holds a shared key `rut:example:token:v1`. An atomic EVAL
creates a 60 second window at the first reservation and admits at most 192
reserved output tokens in that window. A reservation charges the requested
maximum before the HTTPS call. The key expires at the original deadline and
subsequent reservations do not extend it. A full window returns 429 without a
model call. Invalid existing values, missing or excessive TTL, Redis errors and
transport failures return 503 without a model call. No reservation is refunded
or retried, including provider errors, timeout or client disconnect. A failed
Redis exchange may have committed its charge even when the gateway saw no reply.

The selected limit becomes the JSON integer `max_completion_tokens` in the
fixed [chat adapter](ai-proxy.md) request. Provider responses pass the existing
strict AI proxy validation. Success returns the normalized JSON with
`Cache-Control` set to `no-store`. Provider errors return 502 and retain the
reservation. The example has no actual token usage measurement, settlement,
streaming, tenant isolation or provider credential management. The limit is a
conservative requested output cap and depends on the configured provider
honoring its request contract.

All participating gateway processes must use the same trusted Redis primary
and key. The example connects through `TOKEN_REDIS_ENDPOINT` using the existing
`tcp` endpoint configuration and sends no Redis authentication command. Protect
that endpoint and restrict writers to trusted services. Redis data loss,
eviction, failover, a changed key, independent primaries or administrative
mutation can reset or undermine the shared limit. The window is governed by
Redis expiry, and its wall-clock behavior follows the Redis server. This example
does not implement durable or globally replicated quota accounting.

`CHAT_ENDPOINT` and `MESSAGES_ENDPOINT` must both be configured for the imported
AI proxy module. Only the fixed `CHAT_ENDPOINT` is called. It uses verified HTTPS
and a 1000 ms timeout. Apply authentication, quotas and appropriate content
policy to the listener before deployment. Tests use an isolated Redis container
and a local TLS fixture and do not contact live model providers.
