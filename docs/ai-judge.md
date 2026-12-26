# Fixed AI output judge

The [example](../examples/ai-judge.rut) accepts only `POST /generate` with a
closed JSON object containing a `prompt` of at most 512 UTF-8 bytes. It requires
one exact `application/json` Content-Type and no Content-Encoding. Query strings,
empty or whitespace-only text, and ASCII controls other than tab, line feed and
carriage return are rejected. The request body limit is 2 KiB.

The gateway first calls the fixed verified HTTPS `CHAT_ENDPOINT` using the
`chat` provider from the [AI proxy profile](ai-proxy.md). The candidate answer
must pass the existing strict provider response checks, be nonempty and at most
512 UTF-8 bytes, and follow the same whitespace and control-character rules as
the prompt. Each text must also fit within 1800 bytes after it is encoded as a
JSON string, serialized, then encoded as a JSON string and serialized again.
The fixed evaluator envelope uses 371 bytes, so two strings at this limit keep
the complete request to 3971 bytes. The existing 4096-byte full-request check
remains in place. An oversized prompt returns 422 before the provider call; an
oversized answer returns 502 before evaluation. A failed or invalid provider
response also returns 502 before evaluation.

The gateway constructs a Rut compact JSON object with `prompt` first and
`answer` second, then computes its SHA-256 as lowercase hex. JSON strings use
UTF-8, escape quotes and backslashes, and encode control characters as lowercase
four-digit Unicode escapes such as `\u000a`. This byte sequence matters for the
key. The fixed verified HTTPS `AUX_ENDPOINT` receives a second model request
with a system instruction for relevance scoring and a user JSON object containing
`rubric` equal to `relevance-v1`, the computed `key`, `prompt` and `answer`.
The evaluator should echo the supplied key exactly. Both endpoints have a
1000 ms timeout and receive the submitted content. They must be trusted with it.

The evaluator must return the strict `chat` provider response carrying a JSON
string of at most 256 bytes. That JSON object must contain exactly `rubric`,
`key` and integer `score`. Rubric and key must match the request and the score
must be from 0 through 100. A score of 80 or higher returns the candidate and
score. A valid lower score returns 403. Invalid, mismatched, malformed, failed
or timed out evaluation returns 503. The candidate is not published without a
valid passing evaluation. Client headers and credentials are not copied to
either endpoint.

Configure `CHAT_ENDPOINT` and `AUX_ENDPOINT` using the verified HTTPS endpoint
format from the AI proxy profile. The imported middleware also requires
`MESSAGES_ENDPOINT` at load time even though this route never calls it. The
key binds the prompt and answer bytes, and the rubric is checked separately.
The key is neither a signature nor a nonce. Identical pairs produce identical
keys, so TLS and the trusted evaluator provide response integrity.

This fixed rubric and threshold depend on the evaluator's judgment. The gateway
does not verify factual accuracy or enforce the system instruction against
prompt injection. The candidate and evaluation can both incur provider costs,
even when publication fails. There is no streaming or asynchronous evaluation.
Protect the listener and apply application-specific authentication and policy.
Tests use local TLS fixtures and do not contact live providers.
