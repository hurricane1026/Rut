# Fixed public AI result cache

[The example](../examples/ai-result-cache.rut) accepts `POST /classify` with no
query string, one exact `application/json` Content-Type, no Content-Encoding and
a body limited to 2 KiB. Its closed JSON object contains only `prompt`. A prompt
contains one to six lowercase words separated by single ASCII spaces. Each word
must be `ship`, `send`, `package`, `parcel`, `charge`, `bill`, `payment`,
`invoice`, `track` or `find`. Other input is rejected before Redis or model I/O.
These words form a public support-intent demonstration. Callers must use only
public, non-sensitive prompts and must not encode secrets in word sequences.

Requests containing `Authorization`, `Cookie`, `X-API-Key`, `Cache-Control`,
`Pragma` or `Range` are rejected. HTTP/1 requests containing
`Proxy-Authorization` are also rejected. Existing HTTP/2 request synthesis
removes `Proxy-Authorization` before the Rut handler sees it. Such requests are
handled as anonymous, the field is never sent to the model, and it does not
affect cache identity. The listener and model adapter must be public-only and
must not use that field to personalize or authorize data. The example forwards
no client headers to the model.

The fixed chat adapter receives the instruction `Classify: delivery or billing
only. Input: ` followed by the validated prompt. The existing
[AI proxy](ai-proxy.md) helper validates its non-streaming response. The answer
must be exactly `delivery` or `billing`. The response must also carry one exact
`Cache-Control` value `public, max-age=2`. Cookies, `Vary`, `Age`,
`Content-Range`, `Trailer`, authentication challenges and authentication-info,
`Pragma`, `Surrogate-Control`, `CDN-Cache-Control` and `Expires` are rejected.
Unexpected media, encoding, connection headers, response fields, transport
errors and invalid labels return 502 with no cache write. A successful response
contains only the chosen `label` and uses downstream `Cache-Control: no-store`.
The provider may return either allowed label. This profile does not verify the
semantic correctness of its classification.

The key is `rut:classify:alpha:v1:` followed by lowercase SHA-256 hex of the
exact decoded prompt bytes. JSON escape differences that decode to the same bytes
share a key. Each candidate value is checked against the exact prompt, including
when distinct inputs have the same digest. No similarity matching is performed.
The fixed namespace identifies this deployment profile,
model and instruction template. Use a distinct namespace or isolated Redis for
any different deployment, model, prompt template or policy. Change the version
when the profile changes.

Redis stores the canonical `delivery:<prompt>` or `billing:<prompt>` value in
plaintext. The digest does not hide the prompt. Use a trusted Redis primary and
restrict access to its data and writers. `REDIS_ENDPOINT` uses the existing
`tcp` endpoint configuration and sends no Redis authentication command.

A Redis EVAL reads value and TTL atomically and accepts only the two canonical
values for the exact prompt with remaining TTL in 1–2000 ms. Hits do not extend
the TTL. Wrong values, wrong types, missing or excessive expiry and Redis
failures return 503 without a model call. On a miss, the validated response is
stored with `SET NX PX 2000`. Concurrent misses may each call the model. An NX
loser returns its own validated result while the winning entry remains intact.
A failed store returns 503 and may have committed despite a lost reply. Calls
are not retried. Redis loss, eviction, failover or administrative changes affect
cache behavior.

`CHAT_ENDPOINT` and `MESSAGES_ENDPOINT` must both be configured for the imported
AI proxy module. Only the fixed verified HTTPS chat endpoint is called, with a
1000 ms timeout. No upstream credentials are provided. Use a trusted adapter if
upstream authentication is needed. Tests use isolated Redis and local TLS
fixtures and do not contact live model providers.
