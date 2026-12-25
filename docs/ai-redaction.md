# Fixed AI redaction profile

The [example](../examples/ai-redaction.rut) accepts only `POST /generate` with
a closed JSON object containing a nonempty `prompt` of at most 512 UTF-8 bytes.
It requires one exact `application/json` Content-Type and no Content-Encoding.
Query strings are rejected. It uses the fixed `chat` provider from the
[AI proxy profile](ai-proxy.md) and sends one non-streaming request to the
verified HTTPS `CHAT_ENDPOINT`. The imported middleware also requires a valid
`MESSAGES_ENDPOINT` configuration at load time, although this route never calls
it. Client headers and credentials are not copied.

The same bounded heuristic is applied to the decoded prompt before sending and
to a validated provider answer before returning. It accepts printable ASCII only
and rejects whitespace-only text. It first replaces each maximal non-space
sequence containing `@` and at least one non-space byte on each side with
`[email]`, then replaces a plus sign followed by a
nonzero digit and 7 to 14 further digits with `[phone]`. Finally, any remaining
`@` or digit causes rejection. A lone `@`, `x@` and `@x` therefore fail.
JSON escapes are decoded before these checks.
The regex replacement engine allows at most 64 matches per replacement. A
replacement or allocation failure rejects the text.

The original and transformed prompt must each fit 512 bytes. The original and
transformed provider text must each fit 1024 bytes. Expansion beyond either
limit fails closed. Invalid request JSON is 400, an invalid prompt shape or
length is 422, and text rejected by the heuristic is 403 without a provider
call. Provider transport, response validation and answer redaction failures
return 502 without returning provider text. Construction failures return 503.
Successful output contains `model` equal to `chat` and the redacted `text`.

This is a deliberately narrow example, not a general PII detector or privacy
guarantee. It does not identify names, postal addresses, identifiers spelled
without digits, secrets or many other sensitive forms. It can remove punctuation
attached to email-like tokens and can reject harmless digits, non-ASCII text,
newlines and unmatched phone formats. A detected phone substring does not prove
that the surrounding text is safe. The provider receives the transformed prompt
and can still receive sensitive information outside the heuristic. Neither
streaming, configurable rules nor semantic detection is provided. Protect the
listener and apply application-specific policy before deployment. Tests use
local TLS fixtures and do not contact live providers.
