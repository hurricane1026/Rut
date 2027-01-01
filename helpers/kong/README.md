# Rut Kong DB-less Declarative Translator (`helpers/kong`)

Pure Go standard-library offline translator that compiles Kong DB-less
declarative JSON configurations (`_format_version: "3.0"`) into ordinary,
idiomatic `.rut` source code.

- **Zero third-party dependencies** (`go.mod` has no `require` directives).
- **Fail-closed semantics**: unknown JSON fields, unsupported plugins,
  conflicting allow/deny lists, invalid CIDRs/weights, colliding route keys,
  local response bodies exceeding 4096 bytes (`UNSUPPORTED_RESPONSE_BODY_TOO_LARGE`),
  routes exceeding 20 statements (`UNSUPPORTED_ROUTE_STATEMENT_BUDGET`),
  modules exceeding 6144 lexed tokens (`UNSUPPORTED_TOKEN_BUDGET`),
  modules exceeding 256 top-level declarations (`UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET`),
  modules exceeding 16 distinct `target_transform` entries or 2048 prefix bytes
  (`UNSUPPORTED_TARGET_TRANSFORM_BUDGET`),
  route paths exceeding 127 bytes (`UNSUPPORTED_ROUTE_PATH_TOO_LONG`),
  modules exceeding 16 distinct `@host` scopes (`UNSUPPORTED_HOST_SCOPE_BUDGET`),
  or modules exceeding 320 emitted helper functions (`UNSUPPORTED_FUNCTION_BUDGET`)
  produce explicit diagnostics instead of silent no-ops.
- **Kong plugin scope precedence**: `route` > `service` > `global`. Disabled
  entries (`enabled: false`) are ignored per Kong 3.9.1 `plugins_iterator.lua`
  and do not suppress enabled ancestors.

## Supported Kong Entities & Plugins

| Kong Entity / Plugin | Generated Rut Construct |
|---|---|
| `services` (single host / Kong `upstreams`) | `upstream <name> { host: ..., port: ... }` / `backends: ["ip:port": weight, ...]` (only `_format_version: "3.0"` and IPv4 endpoints accepted; IPv6 fails closed with `UNSUPPORTED_IPV6_ENDPOINT`; omitted `read_timeout` fails closed unless `--allow-default-service-timeouts` is passed or `read_timeout: 30000` is set; explicit `connect_timeout`, `read_timeout != 30000`, `write_timeout`, `retries` fail closed) |
| `upstreams` (`round-robin`, `consistent-hashing`) | `forward(up, load_balance: .roundRobin \| .consistentHash, hash_key: kong_hash_key \| req.remoteAddr, hash_seed: ...)` (missing/empty header resolves once via `kongPickNonEmpty(..., " ")` because Rut rejects empty hash keys; `hash_fallback` and mutated `hash_on_header` fail closed) |
| `routes` (`paths`, `methods`, `hosts`, `headers`, `protocols`, `strip_path`, `preserve_host`) | `@host(...)`, `route [METHOD] "/path"`, `req.normalizedPath` fail-closed guards (`400`), `guard req.isTls else { return 426 }` for `protocols: ["https"]`, case-insensitive `.lower()` `req.header(...)` (requires `--allow-first-header-match`; unsupported methods outside `GET`/`POST`/`PUT`/`DELETE`/`PATCH`/`HEAD`/`OPTIONS`, port-qualified/invalid hosts, regex `~*` predicates, overlapping broader fallback routes including wildcard hosts, cross-scope and wildcard-specificity host-precedence conflicts, and same-scope method/path/category precedence conflicts fail closed), literal paths with `:`/`*` segments fail closed, non-root paths fail closed unless `--allow-segment-prefix-paths` is passed, `target_transform: { ..., mode: .rawPrefix }` (branching on `req.pathOnly` for non-trailing-slash `strip_path` and root `/` with non-trailing-slash `service.path`; fails closed if `strip_prefix`/`replace_prefix` exceeds 128 bytes or fails `forward_target_valid`), `req.set("Host", ...)` when `preserve_host: false` (uses `upstream.host_header` appending the backend non-default port when omitted, or single active backend authority; multi-target upstreams with varying authorities/ports and `proxy-cache` routes fail closed); fails closed if a route exceeds 16 `HirLocal`s or 8 top-level guards |
| `request-transformer` | `req.remove(...)`, `req.set(...)` (requires matching `remove.headers` for `add.headers`; keeps first entry for repeated `add.headers`; `Host` transforms, reserved/invalid headers `Content-Length`/`Transfer-Encoding`/`Connection`, `$(...)` templates, and `replace.headers` fail closed), `req.add(...)` (for `append.headers`); runs after `correlation-id` when paired |
| `response-transformer` | `chain ... { after ... }` with `resp.remove(...)`, `resp.set(...)` (requires matching `remove.headers` for `add.headers`; keeps first entry for repeated `add.headers`; reserved/invalid headers `Content-Length`/`Transfer-Encoding`/`Connection` and `replace.headers` fail closed), `resp.add(...)` (for `append.headers`); fails closed if total response-chain effects (including CORS) exceed 16 |
| `request-termination` | `return response(status, body: b"...", headers: { "Content-Type": ... })` (exact-byte literal; explicit `body: ""` is preserved without default message or JSON `Content-Type`; omitted `body`/`message` supplies Kong 3.9.1 default JSON messages for `401`/`404`/`405`/`500`/`502`/`503`; defaults `Content-Type` to `application/json; charset=utf-8` for JSON-encoded `message` bodies, scoped solely to the termination response) |
| `key-auth` + `consumers` | Header-only presence-based lookup across every configured `key_names` entry (`key_in_query: false` required; stops at the first present, duplicate, or invalid header via `req.headerCount` + `req.uniqueHeader` so valid primary keys ignore duplicate secondary keys and failures return `401` JSON with `WWW-Authenticate: Key` or fall back to `anonymous`), optional `hide_credentials` (requires `--allow-header-only-hide-credentials` because Rut cannot scrub query args), trusted `X-Consumer-Username` / `X-Consumer-Custom-ID`, scrubs `X-Consumer-ID` / `X-Credential-Identifier` / `X-Anonymous` / `X-Anonymous-Consumer` / `X-Consumer-Groups` (restores `X-Anonymous` and `X-Anonymous-Consumer: true` on anonymous fallback; replaces `X-Consumer-Groups` with trusted ACL groups when `acl` sets `hide_groups_header: false`) |
| `acl` | Enforced after `key-auth` against consumer groups (`allow` / `deny`), `403` JSON on mismatch (terminates the route cleanly when denying all consumers), sets trusted `X-Consumer-Groups` when `hide_groups_header: false` (default) and strips it when `true` |
| `ip-restriction` | Single combined `ipInCidr(req.remoteAddr, "...")` guard per allow/deny list returning JSON `{"message": ...}` (`b"..."` literal) with `Content-Type: application/json; charset=utf-8` |
| `rate-limiting` | `@rateLimit(limit: N, window: 1s\|1m\|1h, burst: N, by: ip, scope: global)` (requires explicit `limit_by: "ip"` and `--allow-gcra-rate-limiting`; omitted/`"consumer"` `limit_by`, multi-route/inherited scopes, and combinations with pre-metering guards fail closed) |
| `cors` | `OPTIONS` preflight `204` (only with `Origin` + `Access-Control-Request-Method`, else `404`; routes accepting `OPTIONS`, synthetic preflights overlapping existing `OPTIONS`-accepting routes, and conflicting shared/overlapping preflight policies fail closed) + `chain after` CORS headers (reflects `Access-Control-Request-Headers` when `headers` omitted; regex origins, multi-origin, and `credentials: true` with `*`/omitted origin fail closed) |
| `proxy-cache` | `@cache(ttl: Ns)` on `GET` routes (plus uncached fallback `route` when `methods` is omitted; requires `--allow-broad-proxy-cache`; explicit `request_method`/`response_code`/`content_type` filters and combinations with request-header mutations such as `key-auth`/`correlation-id`/`request-transformer` fail closed) |
| `correlation-id` | `uuid()` generation when absent (requires explicit `generator: "uuid"`; omitted/`"uuid#counter"` generator, `echo_downstream: true`, `header_name: "Host"`, collisions with `key-auth`/`acl` headers, and 2+ `request-transformer` effects targeting the correlation header fail closed; unrelated transformer ops stay pre-guard) |

## Usage

```bash
cd helpers/kong
go build ./cmd/rut-kong-translate

./rut-kong-translate \
  --input kong.json \
  --out-rut gateway.rut \
  --listen 127.0.0.1:8080
# Pass --allow-segment-prefix-paths to accept non-root paths (Rut normalizes trailing slashes and uses segment-prefix matching)
# Pass --allow-gcra-rate-limiting to lower Kong rate-limiting to Rut continuous GCRA @rateLimit
# Pass --allow-header-only-hide-credentials to accept header-only key-auth hide_credentials scrubbing
# Pass --allow-broad-proxy-cache to accept @cache without Kong's default content_type/response_code filters
# Pass --allow-first-header-match to accept first-occurrence-only route header matching
# Pass --allow-default-service-timeouts to accept Rut's 30s upstream_timeout when service read_timeout is omitted (Kong defaults to 60s)
```

## Verification

```bash
cd helpers/kong
go vet ./...
go test -v -race ./...
gofmt -l .
```
