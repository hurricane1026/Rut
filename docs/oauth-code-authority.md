# Optional authorization code authority

Run [oauth-code-authority.rut](../examples/oauth-code-authority.rut) only as a
separate service on a dedicated HTTPS listener with mandatory client certificate
verification. The gateway installs none of these endpoints by default. Use an
external provider for interactive consent, user registration, multi-client
authorization and recovery across sites.

## Trust and configuration

An administrator pre-approves exactly one grant. The owner `report-owner`
can authorize the confidential client `report-reader` to receive only
`report.read` through `https://client.example.test/callback`. The callback
is an example address. Replace all copies together and change the epoch for a
different deployment. There is no user-supplied subject or client registry.

* Configure `--tls-cert`, `--tls-key` and `--tls-client-ca`. Register distinct,
  independently keyed certificates. Set `AS_SUBJECT_PIN` and `AS_CLIENT_PIN`
  to their respective lowercase SHA-256 fingerprints over DER. A trusted CA
  alone cannot authorize either role. Never forward a client identity header.
* Set `AS_EPOCH` to a unique deployment generation of 1–64 ASCII letters,
  digits, underscores or hyphens. All instances must use the same generation.
  Both pins and this generation are included in each grant's storage namespace.
* Configure a verified TLS `REDIS_ENDPOINT` with a fixed address, port,
  `tls: true`, `serverName` and `caFile`. Set `REDIS_USERNAME`, `REDIS_PASSWORD`
  and `REDIS_DATABASE`. Treat the environment, source expansion and compiled
  artifacts as confidential. Use Redis 7.2+ with AOF, `appendfsync always`,
  `noeviction` and one fenced writer. Restrict access to `~rut-as:*` with
  AUTH, SELECT, EVAL, GET, GETEX, PTTL, TIME, SET, WAITAOF and RESET.
* Exclude headers, query strings, bodies, Location and credentials from logs,
  traces and error reports. Apply admission limits before accepting a new grant.
  The resource owner and client authenticate to the authority with mTLS.
  The resulting Bearer token has no certificate binding. Use TLS throughout.

## Wire contract

The service implements a restricted [authorization code grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1)
with [S256](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2).
Requests must match this serialization, field order and percent encoding
exactly. Omit Authorization. Every POST uses exactly one
`Content-Type: application/x-www-form-urlencoded` field and no query.

1. The client generates a fresh verifier of 43–128 unreserved ASCII characters
   and binds a random state to the initiating interaction. The owner makes
   this request with its certificate.

   ```text
   GET /authorize?response_type=code&client_id=report-reader&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&scope=report.read&state=<state>&code_challenge_method=S256&code_challenge=<challenge>
   ```

   State uses 32–128 unpadded Base64url characters. Challenge is the unpadded
   Base64url SHA-256 of the verifier. A 302 returns only to the fixed callback
   with `code` and `state`. Validate state before exchange. Invalid requests
   return 400 locally. Authorization codes expire after 60 seconds.
2. With its own certificate the client sends this body to `POST /token`.

   ```text
   grant_type=authorization_code&client_id=report-reader&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&code=<code>&code_verifier=<verifier>
   ```

   A 200 JSON response carries opaque access and refresh tokens, Bearer type,
   `scope=report.read` and `expires_in=300`. The 300-second maximum starts at
   the Redis transition, so transport and persistence time reduce usable life.
   The service accepts neither implicit nor password grants.
3. To [refresh the grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-6),
   the same client presents its certificate to `POST /token` with this body.

   ```text
   grant_type=refresh_token&client_id=report-reader&refresh_token=<refresh-token>
   ```

   A successful response replaces both tokens immediately. Scope remains
   `report.read`. Serialize exchanges and discard both old tokens. Even after
   access expiry the current refresh token can issue another pair. The family
   expires one hour after initial exchange. At most 12 rotations are allowed
   and at least 300 seconds must remain to issue a full access lifetime.
   Reauthorize when renewal is refused. Reuse of any consumed refresh token
   revokes the family, including the winner of a concurrent exchange. See
   [RFC 9700 section 4.14](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).
4. The same client may POST `client_id=report-reader&token=<access-token>`
   to `/introspect` or `/revoke`. Introspection returns `active` and only for
   active credentials includes subject, client ID and scope. The client must
   require an explicit active result. Only `/revoke` also accepts a refresh
   token in the same field. A valid current access token or any recognized
   refresh token revokes the entire grant. Revocation acknowledges a well-formed
   unknown, expired or already revoked token with the same 200 response.
   The endpoint accepts only this profile's token shape. Client authentication,
   invalid forms and failed redemption return 400 with `invalid_client`,
   `invalid_request` or `invalid_grant` respectively.

## State and recovery

The public handle is the SHA-256 digest of a high-entropy code. Access and
refresh secrets use separate SHA-256 labels on one fresh random seed. The
refresh token begins with `R.` and cannot serve as an access token. One
Redis key holds a pending challenge, an active record or a tombstone. An
active record holds the bound S256 challenge, access deadline, two current
token digests and at most 12 spent refresh digests. Redis never receives
the raw code, verifier or either token.

Atomic EVAL accepts a code or refresh proof once. A valid repeated proof
revokes the family, including after a race or a lost response. A wrong
verifier or unknown digest cannot consume a valid proof or revoke the family.
Rotation and revocation use KEEPTTL. Introspection checks the access digest
and deadline using Redis TIME. GETEX without expiry options requires a
writable authority without extending the lifetime.

Every mutation requires a same-connection local WAITAOF acknowledgement and
successful connection cleanup. On uncertainty return 503 and fail closed.
Do not retry an exchange automatically. Obtain a fresh grant after an ambiguous
code exchange or refresh. Revocation can be repeated. Restart from the
complete AOF only. The `report-v2` namespace separates rotating grants from
earlier access-only records. Drain and isolate all v1 endpoints before
cutover because they can still honor existing v1 records. Treat a Redis
clock rollback like a storage rollback.
Missing state denies access. If state might have rolled back or been lost,
isolate every old instance and writer, replace `AS_EPOCH` everywhere and
require new authorization before restoring traffic. Never reuse a generation
or reintroduce a stale primary. Local persistence provides no failover fencing.

[The integration test](../tests/test_oauth_code_authority.py) uses independent
temporary client keys, real TLS Redis, HTTP/1.1 and HTTP/2, concurrent
redemption and process kills before and after revocation. It also replaces
the deployment epoch and restores stale pending and active records to check
that old codes, access tokens and refresh tokens remain unusable.
