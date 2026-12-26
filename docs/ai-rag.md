# Fixed public-reference AI retrieval

The [example](../examples/ai-rag.rut) accepts only `POST /generate` with a
closed JSON object containing a `prompt` of at most 512 UTF-8 bytes. It requires
one exact `application/json` Content-Type and no Content-Encoding. Query strings,
empty or whitespace-only text, and ASCII controls other than tab, line feed and
carriage return are rejected. The request body limit is 2 KiB.

Every valid prompt goes to the fixed verified HTTPS `AUX_ENDPOINT` with a
1000 ms timeout. The JSON request contains exactly `index` with value `help-v1`,
`digest` with the lowercase SHA-256 hex of the decoded prompt, `text` with that
prompt and `limit` equal to 2. The external retriever receives the prompt and
must be trusted with it. The digest binds the result to the text. The index is
checked separately. The digest is neither a signature nor a nonce, so identical
prompts can produce the same digest. TLS and the trusted service provide response
integrity.

The response must be HTTP 200 JSON with exactly `index`, `digest`, `id`,
`excerpt`, `score` and `runner`. Index and digest must match the request. Both
scores must be integers. The best score must be 8000 through 10000 inclusive,
the runner must be between zero and the best score, and the best score must
exceed the runner by at least 1000. The only accepted ID and excerpt pairs are
`shipping` with `Orders ship in two working days.` and `refund` with
`Returns are accepted for thirty days.` Any missing, invalid, low-scoring,
ambiguous, mismatched or failed response returns 503 without a model call.
There is no fallback to the original prompt.

The gateway sends the pinned excerpt in a system message and the original
prompt in a user message to the fixed `chat` provider from the
[AI proxy profile](ai-proxy.md). Provider failures and invalid responses return
502. Successful output uses the normalized `chat` model and text described by
that profile. Client headers and credentials are not copied to either service.
Configure `AUX_ENDPOINT` and `CHAT_ENDPOINT` using the verified HTTPS endpoint
format from the AI proxy profile. The imported middleware also requires
`MESSAGES_ENDPOINT` at load time even though this route never calls it.

This example contains two static public excerpts. It has no dynamic corpus,
tenant isolation, per-document access control, index management or built-in
vector search. Score and text checks cannot verify relevance or make the model
obey the reference. They do not establish factual correctness, citation quality
or protection against prompt injection. The retrieval service's scores and the
provider's response remain trusted inputs. Protect the listener and apply
application-specific authentication and policy. Tests use local TLS fixtures and
do not contact live providers.
