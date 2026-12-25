# Fixed AI proxy profile

The [example](../examples/ai-proxy.rut) exposes only `POST /generate` with a
closed JSON object containing `model` and `prompt`. Model is `chat` or
`messages` and prompt is a nonempty UTF-8 JSON string of at most 512 bytes.
Extra fields, duplicate JSON keys, unsupported aliases and empty or oversized
prompts are rejected before a provider call. The request requires one exact
`application/json` Content-Type and no Content-Encoding. Query strings are
not accepted.

Each alias selects its own configuration-owned verified HTTPS endpoint through
`CHAT_ENDPOINT` or `MESSAGES_ENDPOINT`. The first sends fixed model `alpha`, a
single user message, `stream` false and `max_completion_tokens` 128. The second
sends fixed model `beta`, the same user message, `stream` false and `max_tokens`
128. These are illustrative adapter contracts, not claims of compatibility with
current commercial APIs. No incoming headers or credentials are copied. The
endpoint configuration must contain the address, port, serverName, caFile and
path expected by `httpCall`. Only one endpoint is called per request. Set up
provider authentication at a trusted adapter if needed, since this profile does
not send provider credentials.

Successful provider responses must be JSON with the exact fields accepted by the
corresponding helper. Chat requires model `alpha`, exactly one choice, stop
finish reason and a two-field assistant message. Messages requires model `beta`,
assistant role, end_turn stop reason and exactly one text content item. Extra
fields, tool calls, refusals, errors, duplicate keys, unexpected media or
encoding, unsafe connection nominations and transport failures are rejected.
Successful output is normalized as a JSON object with alias `model` and `text`.
Provider failures and malformed responses return 502, while gateway construction
failures return 503. The text must be nonempty and at most 1024 UTF-8 bytes, subject to existing JSON
and HTTP limits.

This is a non-streaming example with no model discovery, retries, failover,
conversation history, tool execution, usage accounting or provider key
management. Protect the listener and apply application-specific authentication,
quotas and content policy before deploying it. The tests use local TLS fixtures
and do not contact live providers.
