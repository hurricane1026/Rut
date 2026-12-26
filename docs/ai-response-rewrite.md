# Fixed AI response rewrite

[The example](../examples/ai-response-rewrite.rut) accepts `GET /articles/:id`
with a 1–32 byte identifier of ASCII letters, digits, underscores or hyphens.
The request target
must match that exact path with no query. It sends a verified HTTPS POST to the
fixed `ARTICLE_ENDPOINT` with a fresh JSON body containing only `id`. Client
headers and credentials are never forwarded. This source must serve public
articles because the example performs no per-user authorization.

A successful source response has HTTP 200, a single JSON media type, no content
encoding and the safe connection behavior checked by the AI proxy helper. Its
closed JSON object contains exactly `id` and `text`. The ID must equal the
requested ID and text must be a nonempty string of at most 400 UTF-8 bytes.
Transport failures, timeouts, invalid media, malformed JSON, extra fields and
mismatched IDs return 502 with no model call.

The gateway prepends the fixed instruction “Summarize the following article.
Return only the summary.” to the validated text and sends one user message to
the fixed verified HTTPS `CHAT_ENDPOINT` using the [AI proxy](ai-proxy.md)
chat contract. Its `checkedAnswer` helper validates the response. The summary
must be nonempty and at most 1024 UTF-8 bytes. Model faults return 502. Successful
responses contain exactly `id` and `summary` as JSON with `Cache-Control`
`no-store`. The provider may echo the article text as its answer. The gateway
uses the validated provider answer to build the response and never falls back to
the raw source response.

Both endpoints use trusted `httpCall` configuration with address, port,
serverName, caFile and path. Each call has a 1000 ms timeout. The imported AI
proxy module also needs `MESSAGES_ENDPOINT` set at load time even though the
route calls only the chat endpoint. The calls carry no upstream credentials.
Use a trusted adapter when upstream authentication is needed.

This profile provides a fixed non-streaming public article summary. Validation
checks structure and size. It does not establish summary quality or semantic
safety. Apply authentication, quotas and content policy appropriate to the
service before deployment.
