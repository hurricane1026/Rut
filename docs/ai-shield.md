# Fixed Azure Shield Prompt check

The [example](../examples/ai-shield.rut) exposes `POST /check` for a closed JSON
object containing `userPrompt` and `documents`. The prompt must be a nonempty,
non-whitespace string of at most 512 UTF-8 bytes. Documents must be an array
containing exactly one nonempty, non-whitespace string of at most 1024 UTF-8
bytes. The request body limit is 2 KiB. The route requires one exact
`application/json` Content-Type and no Content-Encoding. Query strings and extra
or duplicate fields are rejected.

Configure `SHIELD_ENDPOINT` as a verified HTTPS `httpCall` endpoint whose path is
`/contentsafety/text:shieldPrompt?api-version=2024-09-01`. This is the path from
the [Azure Shield Prompt REST API](https://learn.microsoft.com/en-us/rest/api/contentsafety/text-operations/shield-prompt?view=rest-contentsafety-2024-09-01).
The example sends the prompt and one document to that configured endpoint with
a 1000 ms timeout and an `Ocp-Apim-Subscription-Key` header. Set
`SHIELD_SUBSCRIPTION_KEY` to the service credential. This bounded profile accepts
only 8 to 128 ASCII letters, digits, underscores or hyphens. Missing configuration
can prevent loading and a key outside that profile causes the request to fail
closed. The endpoint configuration is trusted and must point to the intended
service. Client Authorization, Cookie, API key and subscription key headers are
never copied.

The endpoint must return HTTP 200 JSON with exactly `userPromptAnalysis` and
`documentsAnalysis`. Each analysis object must contain exactly one Boolean
`attackDetected`, and the document analysis array must contain exactly one
object. A detected attack in either place returns 403. Two false results return
204. Malformed or unexpected results, status errors, TLS failures, timeouts and
invalid configuration return 503. No raw service result or credential is returned.
Strict shapes can reject future service response extensions until this profile is
updated.

`env` is resolved when the program is compiled or loaded. The subscription key
can therefore be embedded in compiled artifacts and present in process memory.
Protect the configuration, compiler output and runtime environment as secrets.
To rotate the key, load a newly compiled program with the replacement key and
retire old artifacts and processes according to the deployment's secret policy.
Changing only the environment of an already running process does not update its
loaded program.

The service receives the prompt and document and must be trusted with them.
This example checks one request and does not forward it to a model. A clean
result is not a guarantee that content is safe. This profile does not implement
other providers, OAuth, streaming, general content safety policies or prompt
injection prevention. Protect the listener and apply application-specific
authentication and policy. Tests use a fake key with local TLS fixtures and do
not contact Azure.
