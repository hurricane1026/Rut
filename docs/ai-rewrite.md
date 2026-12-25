# Fixed AI request rewrite

[The example](../examples/ai-rewrite.rut) accepts only `POST /rewrite` with no
query and one exact `application/json` Content-Type, no Content-Encoding and a
body limited to 2 KiB. Its JSON object contains exactly one `text` string of
1–512 UTF-8 bytes. Duplicate keys and extra fields are rejected. Invalid input
causes no outbound calls.

The gateway prepends the fixed instruction “Translate the following text to
English. Return only the translation.” and sends the result as the sole user
message to the fixed, verified HTTPS `CHAT_ENDPOINT`, using the chat request
contract from [AI proxy](ai-proxy.md). Its existing `checkedAnswer` helper
validates the complete provider response. A missing, malformed, rejected, timed
out or otherwise invalid response returns 502 and makes no business call. The
answer must be 1–1024 bytes and fit the existing JSON construction limits.

Only after validation does the gateway construct a new JSON body containing
exactly `translation` and POST it to the fixed verified HTTPS
`BUSINESS_ENDPOINT`. It copies no client headers, original request body, or raw
provider response. The provider may return the same text as the input, but the
gateway does not copy the input into the business request itself. A 204 business
response produces 204. Other statuses and transport failures produce 502. A
business timeout can leave the business operation's outcome unknown. There is
no retry or exactly-once guarantee.
Both endpoints use the `httpCall` configuration object with address, port,
serverName, caFile and path, and a 1000 ms timeout. The imported AI proxy module
also requires `MESSAGES_ENDPOINT` to be set at compile/load time, although this
route does not call it. Both endpoints come from trusted configuration. Authentication of either upstream belongs at a trusted
adapter, as these calls carry no credentials.

This illustrative pipeline supports a fixed translation request and one fixed
business endpoint. It provides no streaming or translation quality guarantee.
Model instructions and output are untrusted. Validation checks structure and size
and does not establish semantic safety. Apply authentication, quotas and
application-specific content policy before deployment.
