# Rut Kong DB-less Declarative Translator (`helpers/kong`)

Pure Go standard-library offline translator that compiles Kong DB-less
declarative JSON configurations (`_format_version: "3.0"`) into ordinary,
idiomatic `.rut` source code.

- **Zero third-party dependencies** (`go.mod` has no `require` directives).
- **Fail-closed semantics**: unknown JSON fields, unsupported plugins,
  conflicting allow/deny lists, invalid CIDRs/weights, or colliding route keys
  produce explicit diagnostics instead of silent no-ops.
- **Kong plugin scope precedence**: `route` > `service` > `global`, with
  `enabled: false` disabling inherited plugins of the same name.

## Supported Kong Entities & Plugins

| Kong Entity / Plugin | Generated Rut Construct |
|---|---|
| `services` (single host / Kong `upstreams`) | `upstream <name> { host: ..., port: ... }` / `backends: ["ip:port": weight, ...]` |
| `upstreams` (`round-robin`, `consistent-hashing`) | `forward(up, load_balance: .roundRobin \| .consistentHash, hash_key: ..., hash_seed: ...)` |
| `routes` (`paths`, `methods`, `hosts`, `headers`, `strip_path`, `preserve_host`) | `@host(...)`, `route [METHOD] "/path"`, `req.header(...)`, `target_transform: { ..., mode: .rawPrefix }`, `request_policy: { host: .preserve, ... }` |
| `request-transformer` | `req.remove(...)`, `req.set(...)` |
| `response-transformer` | `chain ... { after ... }` with `resp.remove(...)`, `resp.set(...)` |
| `request-termination` | `return response(status, body: ...)` |
| `key-auth` + `consumers` | Header/query key lookup, optional `hide_credentials`, `anonymous` fallback, trusted `X-Consumer-Username` / `X-Consumer-Custom-ID` |
| `acl` | Enforced after `key-auth` against consumer groups (`allow` / `deny`), `403` on mismatch |
| `ip-restriction` | `ipInCidr(req.remoteAddr, "...")` allow/deny guards |
| `rate-limiting` | `@rateLimit(limit: N, window: 1s\|1m\|1h, burst: N, by: ip \| header("X-Consumer-Username"), scope: global)` |
| `cors` | `OPTIONS` preflight `204` + `chain after` CORS headers |
| `proxy-cache` | `@cache(ttl: Ns)` on `GET` routes |
| `correlation-id` | `uuid()` generation when absent + optional `chain after` downstream echo |

## Usage

```bash
cd helpers/kong
go build ./cmd/rut-kong-translate

./rut-kong-translate \
  --input kong.json \
  --out-rut gateway.rut \
  --listen 127.0.0.1:8080
```

## Verification

```bash
cd helpers/kong
go vet ./...
go test -v -race ./...
gofmt -l .
```
