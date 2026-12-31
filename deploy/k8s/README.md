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
  sharing an in-memory `emptyDir` volume at `/run/rut` for the `0600` UDS
  control socket (`/run/rut/hotload.sock`) and atomic artifacts.

## Security Model

- **Same-UID Pod-local UDS**: Both containers run as non-root UID/GID `65532`
  sharing the memory-backed `/run/rut` `emptyDir`. `HotloadUdsServer` binds
  `/run/rut/hotload.sock` with mode `0600`, preventing cross-UID access.
- **Hardened container contexts**: `runAsNonRoot: true`,
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: [ALL]`, and `seccompProfile.type: RuntimeDefault`.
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
