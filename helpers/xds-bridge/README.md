# Rut Envoy v3 xDS Bridge & Migration Analyzer (`helpers/xds-bridge`)

Pure Go standard-library control-plane bridge that translates Envoy v3 xDS
snapshots (LDS, RDS, CDS, EDS) into:

1. **Slow-Path `.rut` source** (`TranslateSnapshot`): deterministic cluster-to-`upstream_id`
   mapping, `@host(...)` virtual-host routing, `req.pathOnly` exact matching,
   header presence/exact guards, `DirectResponse`, `Redirect`, `PrefixRewrite`,
   and ancestor `Prefix` fallback chaining.
2. **Fast-Path `RUTE` v1 + `RUTH` v1 binary snapshots** (`BuildEndpointSnapshot`,
   `EncodeEndpointSnapshot`, `BuildControlFrame`): byte-exact wire compatibility
   with Rut's C++ runtime:
   - `RUTE` v1 EndpointTable snapshot (`include/rut/runtime/endpoint_table.h`,
     little-endian, SHA-256 over zeroed-digest header + payload)
   - `RUTH` v1 HotloadControlFrame (`include/rut/runtime/hotload_controller.h`,
     big-endian, `ApplyEndpointSnapshot` op = 3, payload-only SHA-256)
3. **Envoy Migration Compatibility Analyzer** (`AnalyzeSnapshot`): classifies
   listeners, HTTP filters, virtual hosts, routes, and clusters into
   `Supported`, `Adapted`, and `Unsupported` with remediation guidance and
   `readyForDirectMigration`.

- **Zero third-party dependencies** (`go.mod` has no `require` directives;
  completely offline-buildable and testable).
- **Fail-closed safety**: rejects TLS/HTTPS listeners, multiple distinct HTTP
  ports, `safe_regex` matchers, literal `:` / `*` capture-like path segments,
  multi-cluster `weighted_clusters` splits, and unknown cluster references
  rather than silently degrading behavior.

## Architecture

- `pkg/xds`: Typed Envoy v3 xDS snapshot JSON model (`Snapshot`, `Listener`,
  `HttpFilter`, `RouteConfiguration`, `VirtualHost`, `Route`, `Cluster`,
  `ClusterLoadAssignment`) with strict JSON decoding (`DisallowUnknownFields`).
- `pkg/bridge`:
  - `bridge.go`: Fail-closed LDS/RDS/CDS slow-path translator & `.rut` emitter.
  - `snapshot.go`: EDS -> `RUTE` v1 binary snapshot & `RUTH` v1 control frame
    codecs + atomic file writer (`temp file + fsync + rename`).
  - `analyze.go`: `AnalyzeSnapshot` migration compatibility classifier.
- `cmd/rut-xds-bridge`: Offline one-shot CLI.

## Usage

```bash
cd helpers/xds-bridge
go build ./cmd/rut-xds-bridge

# Translate xDS snapshot to .rut + RUTE v1 + RUTH v1 control frame
./rut-xds-bridge \
  --input xds.json \
  --out-rut routes.rut \
  --out-endpoints endpoints.bin \
  --out-frame frame.bin \
  --generation 1

# Run migration compatibility analysis (JSON report to stdout)
./rut-xds-bridge --input xds.json --analyze
```

## Verification

```bash
cd helpers/xds-bridge
go vet ./...
go test -v -race -count=1 ./...
gofmt -l .
```
