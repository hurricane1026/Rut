# Fixed AI prompt compression

The [example](../examples/ai-compression.rut) accepts only `POST /generate`
with a closed JSON object containing a `prompt` of at most 1024 UTF-8 bytes.
It requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings, empty or whitespace-only text, and ASCII controls other than tab,
line feed and carriage return are rejected. The listener has a 2 KiB request
body limit. These limits count bytes, including UTF-8 encoding and JSON wire
bytes where applicable.

Prompts of at most 512 bytes go directly to the fixed `chat` provider from the
[AI proxy profile](ai-proxy.md). Longer prompts go first to the fixed verified
HTTPS `AUX_ENDPOINT` with a 1000 ms timeout. Its JSON request contains exactly
`policy` with value `extract-v1`, `digest` with the lowercase SHA-256 hex of
the exact decoded prompt, `text` with that prompt and `maxBytes` equal to 512.
The compressor receives the original prompt and must be trusted with it. The
digest binds the returned decision to the text. The policy is checked separately.
The digest is neither a signature nor a nonce, so identical prompts can produce
the same digest. TLS and the trusted service provide response integrity.

The compressor must return HTTP 200 JSON with exactly `policy`, `digest` and
`compressed`. The policy and digest must match the request. Compressed text
must be nonempty, not whitespace only, at most 512 UTF-8 bytes and subject to
the same control-character rules. Malformed, mismatched, oversized or failed
responses return 503. There is no retry or fallback to the original prompt.
Successful compressed text is sent once to the provider. Provider failures and
invalid responses return 502. Successful output uses the normalized `chat`
model and text described by the AI proxy profile. Client headers and
credentials are not copied to either service.

Configure `AUX_ENDPOINT` and `CHAT_ENDPOINT` using the verified HTTPS endpoint
format from the AI proxy profile. The imported middleware also requires
`MESSAGES_ENDPOINT` at load time even though this route never calls it. The
compressor is external and its semantic fidelity is not verified. It can omit or
alter important instructions and can incur its own cost. This example offers no
built-in compression model, streaming, automatic provider failover or general
semantic preservation guarantee. Protect the listener and apply application
specific authentication and policy. Tests use local TLS fixtures and do not
contact live providers.
