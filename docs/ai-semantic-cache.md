# Fixed public AI semantic cache

[The example](../examples/ai-semantic-cache.rut) accepts `POST /classify` with
no query, one exact `application/json` Content-Type, no Content-Encoding and a
body limited to 2 KiB. The closed object has one `prompt` of one to six lowercase
words separated by single ASCII spaces. Each word must be `ship`, `send`,
`package`, `parcel`, `charge`, `bill`, `payment`, `invoice`, `track` or `find`.
Inputs and labels are public. Callers must not encode secrets in word sequences.

Requests containing `Authorization`, `Cookie`, `X-API-Key`, `Cache-Control`,
`Pragma` or `Range` are rejected. HTTP/1 requests containing
`Proxy-Authorization` are also rejected. Existing HTTP/2 synthesis strips that
field before the handler sees it. Such requests are treated as anonymous and
no client headers are sent to any service. The listener and all three services
must use only public data and must not personalize results from that field.

The fixed verified HTTPS lookup receives a closed JSON object with `space`
`alpha-v1-syn-v1`, the SHA-256 hex `key` of decoded prompt bytes and `text`.
Its response binds the same space and key and carries a nullable `candidate`.
A candidate has exactly `label`, `top`, `runner` and `ttlMs`. Label must be
`delivery` or `billing`. Scores are integers from 0 through 10000 with top at
least runner. TTL must be an integer from 1 through 2000 ms. A hit requires top
at least 9000 and a lead of at least 1000. A valid lower or ambiguous score is a
miss. Malformed, expired or mismatched lookup results return 503.

A miss calls the fixed verified HTTPS chat adapter with the instruction
`Classify: delivery or billing only. Input: ` and the prompt. The existing
[AI proxy](ai-proxy.md) helper validates the reply. The label must be exactly
`delivery` or `billing` and the response must have one exact
`Cache-Control: public, max-age=2`. A model fault returns 502. The gateway then
POSTs space, key, text, label and `ttlMs` 2000 to the fixed store endpoint. A
successful closed acknowledgment must bind the same space, key and label and
have `stored` true. A store fault or mismatch returns 503. A failed exchange can
have committed despite a lost reply. Calls are not retried. Successful output
contains only `label` with downstream `Cache-Control: no-store`.

Lookup and store replies must be successful JSON and pass the existing strict
media and connection checks. When a Cache-Control header is present, it must be
the single exact value `public, max-age=2`. All services reject cookies, `Vary`, `Age`,
`Content-Range`, `Trailer`, authentication challenge and authentication-info,
`Pragma`, `Surrogate-Control`, `CDN-Cache-Control` and `Expires` response
headers. The gateway does not calculate embeddings or independently verify
similarity, expiration or classification. The trusted service must implement
those claims, keep the specified version and prevent stale or private data.
Scores and labels can be wrong even when their shape passes validation.

Use isolated trusted lookup and store services for each deployment, model,
template and similarity version. These services receive plaintext prompts. The
digest is not a privacy mechanism. All endpoints use 1000 ms timeouts. Configure
`CHAT_ENDPOINT`, `MESSAGES_ENDPOINT`, `LOOKUP_ENDPOINT` and `STORE_ENDPOINT`.
Only chat is called from the imported AI proxy module. No credentials are sent.
Tests use a local TLS fixture with a small hand-built cosine vector space, which
exercises the protocol and is not a production embedding model.
