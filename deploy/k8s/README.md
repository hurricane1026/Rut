# Rut Kubernetes Gateway Deployment (`deploy/k8s`)

Minimal, least-privilege manifests for running Rut as a Kubernetes Gateway API
data plane (`rut-serve`) paired with the pure-Go `rut-gateway-controller`
sidecar.

## Files

- `gatewayclass.yaml`: Registers `GatewayClass/rut` (`rut.dev/gateway-controller`).
- `rbac.yaml`: Minimal least-privilege `ServiceAccount`, `ClusterRole` (read-only
  access to `gatewayclasses`, `gateways`, `httproutes`, `referencegrants`,
  `ingresses`, `services`, `endpointslices`; status-only writes to
  `gateways/status` and `httproutes/status`), and `ClusterRoleBinding`.
- `deployment.yaml`: Two-container Pod (`rut-serve` + `rut-gateway-controller`)
  with a `rut-gateway-bootstrap` `initContainer` that generates initial
  `/run/rut/routes.rut` and `/run/rut/endpoints.bin` before `rut-serve` starts,
  sharing an in-memory `emptyDir` volume at `/run/rut`. On current `main`, the
  sidecar runs in atomic snapshot-file mode (`--out-rut`, `--out-endpoints`);
  `--uds-socket=/run/rut/hotload.sock` is ready in `rut-gateway-controller` for
  live `RUTH` v1 UDS endpoint pushing once data-plane `EndpointTableStore` UDS
  consumer wiring is enabled in `rut serve`.

## Security Model

- **Same-UID Pod-local shared runtime dir**: Both containers run as non-root
  UID/GID `65532` sharing the memory-backed `/run/rut` `emptyDir`. When live
  UDS push is enabled, `HotloadUdsServer` binds `/run/rut/hotload.sock` with
  mode `0600`, preventing cross-UID access.
- **Hardened container contexts**: `runAsNonRoot: true`,
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: [ALL]`, and `seccompProfile.type: RuntimeDefault`.
  `rut-serve` mounts a bounded memory-backed `emptyDir` (`rut-tmp`, 64Mi) at
  `/tmp` with `TMPDIR=/tmp` so `rut-compile` can create temporary build
  directories without relaxing `readOnlyRootFilesystem: true`.
- **Fail-closed reconciliation**: Invalid snapshots or UDS `Nack` responses do
  not advance the applied generation or overwrite the last known-good state.
- **Probes & Metrics**: The controller exposes `/healthz`, `/readyz` (503 until
  the first valid snapshot is applied, then 200), and Prometheus `/metrics` on
  `:8081`.

## Apply

```bash
kubectl create namespace rut-system --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/k8s/gatewayclass.yaml
kubectl apply -f deploy/k8s/rbac.yaml
kubectl apply -f deploy/k8s/deployment.yaml
```
