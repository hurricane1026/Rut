# Rut Kubernetes Gateway & Endpoint Snapshot Translator (`helpers/k8s-gateway`)

Pure Go standard-library control-plane translator and binary snapshot encoder
for Rut's Kubernetes Gateway API, `networking.k8s.io/v1` Ingress, and
`discovery.k8s.io/v1` EndpointSlice fast-path.

- **Zero third-party dependencies** (`go.mod` has no `require` directives;
  completely offline-buildable and testable).
- **Byte-exact wire compatibility** with Rut's C++ runtime:
  - `RUTE` v1 EndpointTable binary snapshot (`include/rut/runtime/endpoint_table.h`)
  - `RUTH` v1 HotloadControlFrame (`include/rut/runtime/hotload_controller.h`)

## Architecture

- `pkg/model`: Strict JSON models (`DisallowUnknownFields`) for `GatewayClass`,
  `Gateway`, `HTTPRoute`, `ReferenceGrant`, `Ingress`, `EndpointSlice`, and
  `ClusterSnapshot`.
- `pkg/translator`:
  - Fail-closed `ReferenceGrant` validation for cross-namespace `backendRef`s.
  - Unified deterministic sorting for `HTTPRoute` + `Ingress v1` (`Exact` before
    `PathPrefix`, longer paths first, specific host before wildcard, stable tie-breaks).
  - Deterministic `upstream_id` assignment (`1..N`) and valid `.rut` codegen.
  - Gateway and HTTPRoute status summaries (`Accepted`, `ResolvedRefs`,
    `RefNotPermitted`, `BackendNotFound`).
- `pkg/snapshot`:
  - `RUTE` v1 EndpointTable binary encoder/decoder (dual-stack IPv4/IPv6,
    `Draining`/`Terminating` flags, zone IDs, weights, sorted `upstream_id`s,
    SHA-256 over zeroed-digest header + payload).
  - `RUTH` v1 HotloadControlFrame big-endian encoder/decoder (`PrepareProgram`,
    `Commit`, `ApplyEndpointSnapshot`, `ApplySniSnapshot`, `Ack`, `Nack`,
    payload SHA-256).
  - `WriteAtomicSnapshot` (`temp file + fsync + rename`).
- `cmd/rut-gateway-translate`: Offline one-shot CLI.

## Usage

```bash
cd helpers/k8s-gateway
go build ./cmd/rut-gateway-translate

./rut-gateway-translate \
  --input snapshot.json \
  --out-rut routes.rut \
  --out-endpoints endpoints.bin \
  --generation 1
```

## Verification

```bash
cd helpers/k8s-gateway
go vet ./...
go test -v -race ./...
gofmt -l .
```
