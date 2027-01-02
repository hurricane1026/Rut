# Rut Kubernetes Gateway & Endpoint Snapshot Controller (`helpers/k8s-gateway`)

Pure Go standard-library control-plane translator, binary snapshot encoder, and
live UDS push controller for Rut's Kubernetes Gateway API,
`networking.k8s.io/v1` Ingress, and `discovery.k8s.io/v1` EndpointSlice
fast-path.

- **Zero third-party dependencies** (`go.mod` has no `require` directives;
  completely offline-buildable and testable).
- **Byte-exact wire compatibility** with Rut's C++ runtime:
  - `RUTE` v1 EndpointTable binary snapshot (`include/rut/runtime/endpoint_table.h`)
  - `RUTH` v1 HotloadControlFrame (`include/rut/runtime/hotload_controller.h`)
  - `HotloadUdsServer` Unix Domain Socket protocol (`include/rut/runtime/hotload_uds.h`)

## Architecture

- `pkg/model`: Strict JSON models (`DisallowUnknownFields`) for `GatewayClass`,
  `Gateway`, `HTTPRoute`, `ReferenceGrant`, `Ingress`, `Service`,
  `EndpointSlice`, and `ClusterSnapshot`.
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
    `Rollback`, payload SHA-256).
  - `WriteAtomicSnapshot` (`temp file + fsync + rename`).
- `pkg/compiler`: Pure-Go `rut-compile` subprocess wrapper (`ExecCompiler`) with
  private temp-file cleanup, validated `0..3` optimization level, bounded
  timeout, bounded stdout/stderr capture (`MaxPayloadBytes`), and `StreamHeader`
  framing validation.
- `pkg/uds`: Pure-Go Unix Domain Socket client for `HotloadUdsServer` (`RUTH` v1
  frame transmit, `PushEndpointSnapshot`, `PrepareProgram`, `CommitProgram`,
  `RollbackProgram`, SHA-256 verified response decoding, `Nack` status reporting,
  generation verification, and context/deadline enforcement).
- `pkg/controller`: Fail-closed, SHA-256 deduplicated, debounced reconciler and
  live Kubernetes watcher supporting both fast-path endpoint-only UDS pushes and
  slow-path `.so` program hotload (`Compile` → `PrepareProgram` → `Commit` →
  `ApplyEndpointSnapshot`, with best-effort `Rollback` on commit failure), plus
  `/healthz`, `/readyz`, and Prometheus `/metrics` HTTP probes.
- `cmd/rut-gateway-translate`: Offline one-shot translator CLI.
- `cmd/rut-gateway-controller`: Live sidecar controller CLI (`--once` or watch
  mode with graceful `SIGINT`/`SIGTERM` shutdown).

## Usage

```bash
cd helpers/k8s-gateway
go build ./cmd/rut-gateway-translate
go build ./cmd/rut-gateway-controller

# One-shot offline translation
./rut-gateway-translate \
  --input snapshot.json \
  --out-rut routes.rut \
  --out-endpoints endpoints.bin \
  --generation 1

# Live UDS push controller (with optional slow-path .so program hotload)
./rut-gateway-controller \
  --snapshot /etc/rut/snapshot.json \
  --out-rut /run/rut/routes.rut \
  --out-endpoints /run/rut/endpoints.bin \
  --uds-socket /run/rut/hotload.sock \
  --rut-compile-bin /usr/local/bin/rut-compile \
  --opt-level 2 \
  --compile-timeout 30s \
  --health-addr :8081
```

## Verification

```bash
cd helpers/k8s-gateway
go vet ./...
go test -v -race -count=1 ./...
gofmt -l .
```
