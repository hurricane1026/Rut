> Architecture: the standalone pure-Go helper lives in `helpers/kong/` with zero
> third-party dependencies and emits ordinary `.rut` source. The `rut` binary,
> compiler, JIT, and runtime do not depend on Kong schemas or Lua.

# Kong DB-less Declarative Translator (`helpers/kong`)

## Goal

`helpers/kong` wraps up the static declarative migration path from Kong OSS
DB-less (`_format_version: "3.0"`) JSON configurations to Rut `.rut` programs.
It follows the same fail-closed contract as [envoy-converter.md](envoy-converter.md)
and [k8s-gateway](../helpers/k8s-gateway/README.md):

- Strict JSON decoding (`DisallowUnknownFields`) rejects unrecognized fields,
  and only `_format_version: "3.0"` is accepted (legacy `"1.1"` and `"2.1"`
  path migration is not implemented; `UNSUPPORTED_FORMAT_VERSION`).
- Unsupported Kong plugins, conflicting `allow`/`deny` lists, invalid CIDRs,
  all-zero target weights, ACL without authentication, colliding route keys,
  overlapping header-constrained routes shadowing a broader fallback (including
  wildcard host overlap such as `api.example.test` vs `*.example.test`),
  cross-scope and wildcard-specificity host-precedence conflicts where Rut's
  `route_host_match_score` ordering (exact `512` > wildcard fixed-part length
  > none `0`, or distinct equal-score overlapping wildcards) disagrees with Kong
  (`OVERLAPPING_HOST_PRECEDENCE_CONFLICT`),
  same-scope method/path precedence conflicts where Rut's deeper-path terminal
  or equal-depth method-specific `pick_terminal` disagrees with Kong's criteria
  count and category-bit tie-breaker (`headers > host > path > method`, keeping
  whether `paths` was originally specified;
  `OVERLAPPING_METHOD_PATH_PRECEDENCE_CONFLICT`),
  invalid or port-qualified route hosts (`UNSUPPORTED_ROUTE_HOST_PATTERN`),
  route methods outside Rut's 7 supported HTTP keywords (`GET`, `POST`, `PUT`,
  `DELETE`, `PATCH`, `HEAD`, `OPTIONS`; `UNSUPPORTED_ROUTE_METHOD`),
  routes exceeding 16 `HirLocal`s across bindings, path/header guards, and
  pre-guard request mutations (`UNSUPPORTED_ROUTE_LOCAL_BUDGET`, matching
  `HirRoute::kMaxLocals`),
  routes exceeding 8 top-level `guard` / `guard let` statements
  (`UNSUPPORTED_ROUTE_GUARD_BUDGET`, matching `HirRoute::kMaxGuards`;
  `ip-restriction` `deny` CIDRs are combined into a single guard),
  routes exceeding 20 top-level statements (`UNSUPPORTED_ROUTE_STATEMENT_BUDGET`,
  matching `AstLimits::max_route_statements`),
  modules exceeding 6144 lexed tokens including EOF (`UNSUPPORTED_TOKEN_BUDGET`,
  matching `LexedTokens::kMaxTokens`),
  modules exceeding 256 top-level declarations (`UNSUPPORTED_TOP_LEVEL_ITEM_BUDGET`,
  matching `AstLimits::max_items`, counting `listen`, `upstream`, `func`, `chain`,
  and `route` declarations),
  transformer, `correlation-id`, `key-auth` `hide_credentials`,
  `request-termination` `content_type`, or `cors` header mutations targeting
  Rut-reserved or invalid header names/values (`Content-Length`,
  `Transfer-Encoding`, `Connection`, non-token names, or control chars;
  `UNSUPPORTED_RESERVED_HEADER_MUTATION`),
  response-phase `chain after` helpers exceeding 16 header effects
  (`UNSUPPORTED_RESPONSE_HEADER_EFFECT_BUDGET`, matching
  `HirTerminator::kMaxHeaders`),
  modules exceeding 320 emitted top-level helper functions
  (`UNSUPPORTED_FUNCTION_BUDGET`, matching `HirModule::kMaxFunctions`),
  `request-termination` or `ip-restriction` serialized response bodies exceeding
  4096 bytes (`UNSUPPORTED_RESPONSE_BODY_TOO_LARGE`, matching
  `kMaxStrictLocalResponseBodyLen`),
  `preserve_host: false` against a multi-target declared upstream without
  `host_header` or with a port-less `host_header` across differing active
  target ports (`UNSUPPORTED_DYNAMIC_UPSTREAM_HOST_HEADER`; single-target and
  shared-port upstreams append non-default backend ports per Kong, and
  explicit `host:port` `host_header` is forwarded verbatim),
  route paths exceeding 127 bytes (`UNSUPPORTED_ROUTE_PATH_TOO_LONG`, matching
  `RouteEntry::kMaxPathLen - 1` enforced by `register_verified_jit_routes`),
  modules exceeding 16 distinct non-empty `@host` scopes
  (`UNSUPPORTED_HOST_SCOPE_BUDGET`, matching `RouteConfig::kMaxHostScopes` and
  `route_host_equal`),
  generated `target_transform` `strip_prefix` / `replace_prefix` exceeding
  128 bytes or failing `forward_target_valid`
  (`UNSUPPORTED_TARGET_TRANSFORM_PREFIX`, matching
  `kMaxForwardTargetTransformPrefixLen`),
  modules exceeding 16 distinct interned `target_transform` entries or
  2048 bytes of shared `strip_prefix` + `replace_prefix` storage
  (`UNSUPPORTED_TARGET_TRANSFORM_BUDGET`, matching
  `kMaxForwardTargetTransforms` and `kForwardTargetTransformBytes`),
  IPv6 upstream targets or direct service endpoints
  (`UNSUPPORTED_IPV6_ENDPOINT`; static Rut upstreams support IPv4 only),
  route `headers` predicates without `--allow-first-header-match` /
  `Options{AllowFirstHeaderMatch: true}`
  (`UNSUPPORTED_MULTI_VALUE_HEADER_PREDICATE`; Rut `req.header` only checks the
  first occurrence while Kong checks all repeated fields),
  `rate-limiting` omitted or `"consumer"` `limit_by` (`UNSUPPORTED_LIMIT_BY`;
  Kong defaults to `"consumer"`), `rate-limiting` without
  `--allow-gcra-rate-limiting` / `Options{AllowGcraRateLimiting: true}`
  (`UNSUPPORTED_RATE_LIMIT_ALGORITHM`; Rut `@rateLimit` uses GCRA rather than
  Kong's calendar-aligned fixed window), multi-route or inherited
  `rate-limiting` scopes (`UNSUPPORTED_MULTI_ROUTE_RATE_LIMIT`),
  `rate-limiting` combined with pre-metering guards (`key-auth`, `acl`,
  `ip-restriction`, `route.protocols`, `route.headers`;
  `UNSUPPORTED_RATE_LIMIT_PRE_GUARD_ORDER`), `key-auth`
  `key_in_query` enabled or omitted (`UNSUPPORTED_QUERY_AUTH`), `key-auth`
  `hide_credentials: true` without `--allow-header-only-hide-credentials` /
  `Options{AllowHeaderOnlyHideCredentials: true}`
  (`UNSUPPORTED_HIDE_CREDENTIALS_QUERY_SCRUB`; Kong also clears query args even
  when `key_in_query` is false),
  `preserve_host: false` combined with `proxy-cache`, `proxy-cache` combined
  with request-header mutations (`key-auth`, `correlation-id`, or
  `request-transformer`; `UNSUPPORTED_CACHE_WITH_REQUEST_MUTATION`, since
  `http_cache_lookup` returns `Bypass` when `req_header_override_count != 0`),
  `proxy-cache` without
  `--allow-broad-proxy-cache` / `Options{AllowBroadProxyCache: true}`
  (`UNSUPPORTED_PROXY_CACHE_CONTENT_TYPE_FILTER`; Kong defaults `content_type`
  to `["text/plain", "application/json"]`), explicit `proxy-cache`
  filters (`request_method`, `response_code`, `content_type`), regex `cors`
  `origins` (`UNSUPPORTED_CORS_REGEX_ORIGIN`), multi-origin
  `cors`, `cors` `credentials: true` with wildcard `"*"` or omitted `origins`,
  `cors` on routes accepting `OPTIONS` (`UNSUPPORTED_CORS_WITH_OPTIONS_METHOD`),
  synthetic `cors` `OPTIONS` preflights overlapping existing `OPTIONS`-accepting
  routes (`CONFLICTING_CORS_PREFLIGHT_OPTIONS_ROUTE`),
  any non-root route path (`p != "/"`, including trailing-slash paths) unless
  `--allow-segment-prefix-paths` / `Options{AllowSegmentPrefixPaths: true}` is
  passed (Rut normalizes trailing slashes and uses segment-prefix rather than
  Kong byte-prefix matching), literal route paths containing Rut capture or
  wildcard segments (`:` or `*`, `UNSUPPORTED_CAPTURE_LIKE_LITERAL_PATH`),
  `request-transformer` mutations targeting `Host`
  (`UNSUPPORTED_HOST_HEADER_TRANSFORM`), `request-transformer` `$(...)` template
  expressions (`UNSUPPORTED_TRANSFORMER_TEMPLATE`), conditional transformer
  `replace.headers` or `add.headers` without matching `remove.headers`,
  `consistent-hashing` `hash_fallback`, mutating `hash_on_header`
  (`UNSUPPORTED_MUTATED_HASH_HEADER`), regex route header predicates starting
  with `~*` (`UNSUPPORTED_REGEX_HEADER_PREDICATE`), `correlation-id`
  `echo_downstream: true` (`UNSUPPORTED_CORRELATION_ID_ECHO_DOWNSTREAM`),
  `correlation-id` omitted or `"uuid#counter"` `generator`
  (`UNSUPPORTED_CORRELATION_ID_GENERATOR`; Kong defaults to `"uuid#counter"`),
  `correlation-id` `header_name` colliding with `key-auth`/`acl` identity or
  credential headers (`UNSUPPORTED_CORRELATION_ID_AUTH_HEADER_CONFLICT`),
  `correlation-id` `header_name: "Host"` (`UNSUPPORTED_CORRELATION_ID_HOST_HEADER`;
  `req.header("Host")` reads the original request and would overwrite the
  service `Host` rewrite),
  `key-auth` `anonymous` combined with `correlation-id` or a
  `request-transformer` mutating `X-Anonymous` / `X-Anonymous-Consumer`
  (`UNSUPPORTED_ANONYMOUS_KEY_AUTH_EFFECT_BUDGET`, due to Rut's 2-effect
  `match` arm limit), `correlation-id` combined with 2+ `request-transformer`
  effects targeting the correlation header
  (`UNSUPPORTED_CORRELATION_ID_EFFECT_BUDGET`; unrelated transformer headers
  stay in pre-guard step 2),
  conflicting `cors` preflight policies sharing a route or overlapping hosts
  (`CONFLICTING_CORS_PREFLIGHT_POLICY`), omitted service `read_timeout` without
  `--allow-default-service-timeouts` / `Options{AllowDefaultServiceTimeouts: true}`
  (`UNSUPPORTED_SERVICE_TIMEOUT`; Kong 3.9.1 defaults to `60000ms` while Rut
  defaults `upstream_timeout` to `30000ms`; explicit `read_timeout: 30000` is
  accepted), and
  other explicit service transport settings
  (`connect_timeout`, `read_timeout != 30000`, `write_timeout`, `retries`) fail
  closed with structured diagnostics rather than being silently dropped.
- Every translated route emits fail-closed path normalization guards
  (`guard let norm_path = req.normalizedPath else { return 400 }` and
  `guard req.pathOnly == norm_path else { return 400 }`), rejecting dot-segment
  traversals, duplicate slashes, and unreserved percent-encodings with `400`.
- Plugin scope precedence matches Kong (`route` > `service` > `global`);
  disabled plugin entries (`enabled: false`) are ignored per Kong 3.9.1
  `plugins_iterator.lua` and do not suppress an enabled ancestor.

## Supported Classic Kong Capabilities

| Kong Capability | Rut Lowering | Live E2E Status (`epoll` & `io_uring`) |
|---|---|---|
| Weighted `upstreams` + weight `0` disablement | `upstream { backends: ["ip:port": w, ...] }` + `.roundRobin` | Verified (`3:1:0` -> `6:2:0` across 8 requests) |
| `consistent-hashing` (`hash_on: header` / `ip`) | `let kong_hash_key = kongPickNonEmpty(req.header(...).or(""), " ")` + `forward(..., load_balance: .consistentHash, hash_key: kong_hash_key \| req.remoteAddr, hash_seed:)` (missing/empty header uses a non-colliding `" "` sentinel because Rut rejects empty hash keys; `hash_fallback` and mutated `hash_on_header` fail closed) | Verified (6/6 sticky to same backend for `header`, missing/empty/whitespace header -> 200 sticky; unit-verified for `ip`) |
| Host / Method / Header / Path / Protocol routing + `strip_path` + `preserve_host` | `@host(...)`, `route [METHOD] "/path"`, `req.normalizedPath` fail-closed guards (`400`), `guard req.isTls else { return 426 }` for `protocols: ["https"]`, case-insensitive `.lower()` `req.header(...)` (requires `--allow-first-header-match`; rejects overlapping broader fallback routes and cross-scope host-precedence conflicts), non-root paths gated by `--allow-segment-prefix-paths`, `target_transform: { ..., mode: .rawPrefix }` (branches on `req.pathOnly` for non-trailing-slash `strip_path` and for root `/` with non-trailing-slash `service.path`) | Verified (`/api/orders/item-0` -> `/item-0`, `/v1/items` -> `/`, `/v1/items?a=1` -> `/?a=1`, `/v1/items/sku-9` -> `/sku-9`, `/` -> `/base`, `/?x=1` -> `/base?x=1`, `/items` -> `/base/items`, `X-Variant: BLUE`, `/api/orders/../other` & `/api/orders//item` -> `400`, `protocols: ["https"]` -> `426` on plaintext HTTP, `Host` preserved or rewritten) |
| `request-transformer` (global / service / route override, `append`) | Pre-guard `req.remove(...)` / `req.set(...)` / `req.add(...)` (`add.headers` keeps first occurrence for repeated names; `Host` transforms, `$(...)` templates, `replace`, or `add` without matching `remove` fail closed) | Verified (`global` < `service` < `route`, spoofed headers stripped) |
| `response-transformer` (`remove`, `add`+`remove`, `append`) | `chain ... { after ... }` (`resp.remove`, `resp.set`, `resp.add`; `add.headers` keeps first occurrence for repeated names; `replace` or `add` without matching `remove` fails closed) | Verified (`X-Internal` stripped, `X-Powered-By` added, multiple `Set-Cookie` appends preserved) |
| `request-termination` | `return response(status, body: b"...", headers: { "Content-Type": ... })` (exact-byte literal; explicit `body: ""` is preserved without default message or JSON `Content-Type`; omitted `body`/`message` supplies Kong 3.9.1 default JSON messages for `401`/`404`/`405`/`500`/`502`/`503`; defaults `Content-Type` to `application/json; charset=utf-8` for JSON-encoded `message` bodies without polluting `chain after`) | Verified (`403 {"message":"denied"}` with `Content-Type: application/json`, zero upstream hits) |
| `key-auth` + `consumers` + `acl` | Top-level lookup funcs across all `key_names` by presence (`req.headerCount` + `req.uniqueHeader`, `key_in_query: false` required; stops at first present/duplicate/invalid header so valid primary keys ignore duplicate secondary keys, and duplicate/empty/invalid keys return `401` JSON with `WWW-Authenticate: Key` or fall back to `anonymous`) + `guard` (`401`/`403` JSON with `application/json; charset=utf-8`; deny-all ACL terminates the route cleanly) + `hide_credentials` (requires `--allow-header-only-hide-credentials` because Rut cannot scrub query args) + trusted `X-Consumer-Username` / `X-Consumer-Custom-ID` + trusted `X-Consumer-Groups` when `hide_groups_header: false` (scrubbed when `true`) + scrubs `X-Consumer-ID`, `X-Credential-Identifier`, `X-Anonymous`, `X-Anonymous-Consumer` (and restores `X-Anonymous` / `X-Anonymous-Consumer: true` on anonymous fallback) | Verified (missing/bad/duplicate/empty-first key -> 401 JSON + `WWW-Authenticate: Key`, secondary `X-API-Key` -> 200 & stripped, spoofed identity headers scrubbed, trusted `X-Consumer-Groups: orders` forwarded, unauthorized group -> 403 JSON, authorized -> 200; anonymous fallback & deny-all ACL verified) |
| `ip-restriction` (`allow` / `deny` IPv4/CIDR) | Single combined `ipInCidr(req.remoteAddr, "...")` guard per list returning JSON `{"message": ...}` (`b"..."` literal, defaults to `"Your IP address is not allowed"`) with `Content-Type: application/json; charset=utf-8` | Verified (`allow` admits loopback, `deny` returns 403 JSON with `application/json`; 7 deny CIDRs compile as 1 guard) |
| `rate-limiting` (`local`, `second`/`minute`/`hour`, explicit `limit_by: "ip"`) | `@rateLimit(limit:, window:, burst:, by: ip, scope: global)` (requires `--allow-gcra-rate-limiting`; omitted/`"consumer"` `limit_by`, multi-route/inherited scopes, and combinations with pre-metering guards fail closed) | Verified (`3/min` -> `[200, 200, 200, 429]`) |
| `cors` | Explicit `OPTIONS` preflight (`204` only when `Origin` + `Access-Control-Request-Method` present, else `404`; routes accepting `OPTIONS` and conflicting shared/overlapping preflight policies fail closed) + `chain after` CORS headers (reflects `Access-Control-Request-Headers` when `headers` is omitted; regex origins, multi-origin, and `credentials: true` with `*`/omitted origin fail closed) | Verified (`204` preflight + reflected `Access-Control-Allow-Headers` + non-preflight `404`) |
| `proxy-cache` (`memory`, `cache_ttl`) | `@cache(ttl: Ns)` on `GET` routes + uncached fallback `route` when `methods` is omitted (requires `--allow-broad-proxy-cache`; explicit `request_method` / `response_code` / `content_type` filters fail closed) | Verified (2 GETs -> 1 upstream hit, POST reaches upstream uncached) |
| `correlation-id` (explicit `generator: "uuid"`) | `uuid()` + `req.set(...)` (emitted before `request-transformer` ops targeting the correlation header; unrelated transformer headers stay pre-guard; 2+ transformer effects on the correlation header, `header_name: "Host"`, omitted/`"uuid#counter"` generator, and `echo_downstream: true` fail closed) | Verified (generates 36-char UUID to upstream; preserves client-supplied ID) |

## Observed Rut Semantic Boundaries (Important Notes)

Running real translated Kong configs on `build/src/rut` highlighted four
concrete Rut compiler/runtime behaviors that the translator accounts for:

1. **Pre-guard request header mutations**: Rut's type checker requires
   `req.remove` / `req.set` to execute before `guard`s (or inside a selected
   `match` arm). The translator computes auth values and emits static header
   mutations before guards, and places post-`uuid()` `correlation-id` header
   injection in a `match` arm.
2. **Decoupled middleware header budget (`HirRoute::kMaxLocals = 16` + `response_commit_effects = 16`)**:
   Pure `chain after` response header mutations (`resp.set`, `resp.add`,
   `resp.remove` without fallible/ordered sub-expressions) evaluate via
   `response_commit_effects` rather than consuming `HirRoute::kMaxLocals` slots,
   so stacked middleware (CORS + `response-transformer` + security headers +
   `correlation-id` echo alongside `key-auth` + `acl` + `request-transformer`)
   compose without exhausting per-route local slots. The translator also
   deduplicates `req.remove(k)` when immediately followed by `req.set(k, v)`.
3. **`@cache` with request mutations**: Rut's `@cache` conservatively bypasses
   caching when a route mutates outgoing request headers (`req.set`), and
   honors RFC 9111 `Cache-Control` response headers. Cached routes should
   disable inherited `request-transformer` if caching is intended, and must set
   `preserve_host: true` (otherwise `preserve_host: false` would emit
   `req.set("Host", ...)` and fails closed with `UNSUPPORTED_PRESERVE_HOST`).
4. **`correlation-id` `echo_downstream`**: Rut's `chain after` helpers read
   original incoming `req.header(...)` and cannot capture runtime `uuid()`
   results from the request phase (and route-body `resp.set` applies only to
   local `Response` builders, not `forward(...)`). Accordingly,
   `echo_downstream: true` fails closed with
   `UNSUPPORTED_CORRELATION_ID_ECHO_DOWNSTREAM`.

## Verification

```bash
# 1. Pure-Go translator unit tests
cd helpers/kong && go vet ./... && go test -v -race ./...

# 2. Translate the classic gateway example
go build -o /tmp/rut-kong-translate ./cmd/rut-kong-translate
/tmp/rut-kong-translate \
  --allow-segment-prefix-paths \
  --allow-gcra-rate-limiting \
  --allow-header-only-hide-credentials \
  --allow-broad-proxy-cache \
  --allow-first-header-match \
  --allow-default-service-timeouts \
  --input examples/classic-gateway.json \
  --out-rut /tmp/classic-gateway.rut \
  --listen 127.0.0.1:8080

# 3. Live Rut E2E verification across both epoll and io_uring
# (registered in CTest as test_kong_converter_e2e_epoll / test_kong_converter_e2e_io_uring;
# omitting --translator auto-builds helpers/kong via go)
cd ../..
python3 tests/test_kong_converter_e2e.py \
  --rut build/src/rut \
  --backends epoll io_uring
```
