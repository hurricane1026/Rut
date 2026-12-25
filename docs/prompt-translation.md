# Fixed translation prompt example

[prompt-translation.rut](../examples/prompt-translation.rut) composes the
[prompt.rut](../examples/middleware/prompt.rut) helpers for a fixed
`POST /translate` route. The request must contain exactly one
`application/json` Content-Type without parameters, no Content-Encoding and no
query string. The body limit is 2 KiB. It must be a closed JSON object with
exactly two strings named `language` and `text`. The `language` value must be
either `French` or `German`.
Duplicate decoded JSON names and malformed JSON return 400. Unsupported content
metadata returns 415, invalid object shape or language returns 422, and an
oversized declared body returns 413.

The decoded text must contain 1–512 UTF-8 bytes. The lexical allow rule rejects
C0 and C1 controls and text consisting entirely of Unicode White_Space. The
case-insensitive ASCII deny rule rejects the substrings `forbidden`,
`ignore previous instructions`, `reveal system prompt` and `jailbreak`.
Rejected text returns 403 before any upstream request. Other Unicode characters,
quotes and backslashes remain user text. Matching does not normalize Unicode or
interpret meaning. These literal substring rules can miss paraphrases, encoding
tricks and other prompt injection attempts, so they are not a semantic safety
classifier or a guarantee about model behavior.

The helper creates a fixed `model` value of `translation-v1` and `stream: false`.
It constructs exactly two messages as independent JSON values. The system message
contains `Translate into ` followed by the validated language. The user message
contains the validated text. JSON construction and escaping keep
user content in its own message. The route replaces the original body and
Content-Length and forwards to `/v1/chat/completions` on the configured
loopback backend.

Before forwarding, the example removes every occurrence of `Authorization`,
`Cookie`, `X-API-Key`, `Proxy-Authorization` and `X-Auth-Token`. Other client
headers remain, including custom credentials or metadata. Headers such as body
digests and signatures associated with the original body are not automatically
updated or removed. Deployments must decide which additional headers to strip
and how to authenticate their trusted upstream independently of client input.
The example does not validate the upstream response.

The body replacement uses the existing fully buffered Content-Length profile.
Default HTTP/1 chunked requests and open HTTP/2 requests without Content-Length
on this limited route receive 411. The lexical policy and fixed template are
examples for this one translation route. They do not implement general prompt
management, semantic topic controls or output safety checks.
