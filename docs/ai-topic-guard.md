# Fixed AI topic guard

The [example](../examples/ai-topic-guard.rut) accepts only `POST /generate`
with a closed JSON object containing a nonempty `prompt` of at most 512 UTF-8
bytes. It requires one exact `application/json` Content-Type and no
Content-Encoding. Query strings, control characters and whitespace-only text
are rejected. It uses the fixed `chat` provider from the
[AI proxy profile](ai-proxy.md). Client headers and credentials are not copied.

Before calling the provider the gateway sends the prompt to the fixed verified
HTTPS `CLASSIFIER_ENDPOINT`. The request contains exactly `stage`, `text`,
`digest` and `policy`. The stage is `input`, the digest is the lowercase SHA-256
hex digest of the exact decoded UTF-8 text, and the policy is `delivery-v1`.
The classifier has a 500 ms timeout. After a valid provider response, the same
check runs on the exact answer with stage `output`. An answer must be nonempty,
no more than 1024 UTF-8 bytes, contain no ASCII control characters and not be
whitespace only. The classifier receives both the prompt and the answer and
must be trusted with their contents.

Each classifier response must be an HTTP 200 JSON object containing exactly
`stage`, `digest`, `policy`, `label` and `confidence`. The stage, digest and
policy must match the request. Confidence must be an integer from 9000 through
10000 inclusive. The exact label `delivery` permits the text and `other` rejects
it. Unknown labels, low confidence, malformed responses, transport failures and
timeouts fail closed with 503. An explicit `other` returns 403. Input rejection
happens before the provider call. Output rejection happens after the provider
call and does not disclose its answer. Provider failure or invalid provider
output returns 502. Successful output is a normalized JSON object with model
`chat` and the approved `text`.

Configure `CLASSIFIER_ENDPOINT` and `CHAT_ENDPOINT` with the verified HTTPS
endpoint format described by the AI proxy profile. The imported middleware also
requires `MESSAGES_ENDPOINT` at load time even though this route never calls it.
The digest binds a decision to the exact text. The stage and policy are
checked separately. The digest is neither a signature nor a nonce. Repeated identical text can have the same digest, so the trusted
classifier and its TLS endpoint must provide the decision integrity and policy
versioning. The gateway does not verify the semantic correctness of the label.

This example enforces one static topic and relies entirely on the external
classifier's quality. It does not provide a classifier model, configurable topic
policies, prompt-injection protection, streaming or a general safety guarantee.
Provider work can already be billable when an output is rejected. Protect the
listener and apply application-specific authentication and policy. Tests use
local TLS fixtures and do not contact live providers.
