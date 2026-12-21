# Deployment, RBAC & Security Guide

[English](./deployment-and-security.md) · [简体中文](../zh-CN/deployment-and-security.md) · [← Back to README](../../../README.md)

---

## 1. Deployment Topologies

| Mode | Topology | Best For |
| :--- | :--- | :--- |
| **Mode A** | Single static binary (`evoregistry server`) + `memory_wal` or `embedded` | Local dev, single-node teams, air-gapped environments |
| **Mode B** | 6-microservice split (`core`, `runtime`, `gateway`, `sandbox`, `telemetry`, `worker`) + PostgreSQL + NATS JetStream | Production multi-replica HA clusters |
| **Mode C** | Mode A/B + `registry-policy.yaml` BYO bidirectional HMAC webhooks | Enterprise CI/CD, SecOps scanners, PagerDuty/Slack/WeCom |

### Docker Compose (Mode B — Hardened Dual-Network Cluster)

[`deployments/docker-compose.yml`](../../../deployments/docker-compose.yml) builds two digest-pinned container targets from [`Dockerfile`](../../../Dockerfile):
- **`control-plane`** (`gcr.io/distroless/static-debian12:nonroot`, UID `65532`, zero shell/interpreters) for `core`, `telemetry`, and `worker`.
- **`runtime`** (`alpine:3.21.3`, UID `65532`, with `python3` & `nodejs`) for `gateway`, `runtime-pool`, and `sandbox-runner`.

```bash
export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"

# Optional external PostgreSQL & NATS:
# export EVOREGISTRY_STORAGE_DRIVER=postgres
# export EVOREGISTRY_PG_DSN="postgres://user:pass@pg:5432/evoregistry?sslmode=verify-full"
# export EVOREGISTRY_EVENT_BUS=nats_jetstream
# export EVOREGISTRY_NATS_URL="nats://nats:4222"

docker compose -f deployments/docker-compose.yml up -d
```

All services run `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`. `runtime-pool` and `sandbox-runner` join only `internal_net` (`internal: true`), blocking direct outbound internet access by default.

### Kubernetes Helm Chart

Chart location: [`deployments/helm/evoregistry`](../../../deployments/helm/evoregistry).

```bash
# Create required secret first
kubectl create namespace evoregistry
kubectl -n evoregistry create secret generic evoregistry-secrets \
  --from-literal=internal-token="$(openssl rand -hex 24)" \
  --from-literal=admin-token="$(openssl rand -hex 24)" \
  --from-literal=webhook-secret="$(openssl rand -hex 24)" \
  --from-literal=storage-dsn="postgres://user:pass@pg:5432/evoregistry?sslmode=verify-full"

# Lint, render, and install
helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry \
  --namespace evoregistry \
  --set storage.driver=postgres \
  --set networkPolicy.enabled=true \
  --set observability.serviceMonitor.enabled=true
```

Key `values.yaml` highlights:
- Non-root `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, `drop: [ALL]`.
- Optional `controlPlaneImage` to run `core`/`telemetry`/`worker` on Distroless.
- Per-component `NetworkPolicy`, `HPA` (`2..10` replicas @ 70% CPU), `PDB` (`minAvailable: 1`), and optional Prometheus `ServiceMonitor`.

---

## 2. Five-Role RBAC & Segregation of Duties

Defined in [`internal/authz/rbac.go`](../../../internal/authz/rbac.go):

| Permission | `viewer` | `developer` | `release_manager` | `security_admin` | `super_admin` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `artifact:read`, `route:read`, `approval:read`, `audit:read` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `artifact:write`, `skill:write` | — | ✅ | — | — | ✅ |
| `approval:release`, `route:manage` | — | — | ✅ | — | ✅ |
| `approval:security_manifest`, `audit:export`, `vcr:read`, `policy:read` | — | — | — | ✅ | ✅ |

- Token comparison uses **SHA-256 + constant-time `subtle.ConstantTimeCompare`**.
- **SoD (Segregation of Duties)**: artifact submitters cannot self-approve their own `non_idempotent` write tools or `security_manifest` changes.
- Multi-tenant namespaces isolate `tools/list`, `tools/call`, routes, VCR entries, and approvals.

---

## 3. Defense-in-Depth Security Controls

- **Fail-Closed Startup**: Non-`dev` modes refuse to start without `AdminToken` / `RBACPrincipals` (and Mode B services refuse without `EVOREGISTRY_INTERNAL_TOKEN`).
- **PostgreSQL TLS Baseline**: Production DSNs default to `verify-full` (no silent downgrade to plaintext).
- **SSRF & DNS Rebinding Guard**: `internal/netsec` and `internal/egress` block loopback, private RFC 1918/6598, link-local, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64 (`64:ff9b::...`), and redirect hops to forbidden IPs.
- **Dual-Lock + Isolated AST**: Python submissions are parsed with `python -I -X utf8` outside `dev` mode (Fail-Closed if `python3` is missing); `darwin` cannot touch `security_manifest`, `contract`, `side_effect_level`, or `runtime_fingerprint`.
- **Supply Chain & CI**: All GitHub Actions are pinned to full commit SHAs; releases run `govulncheck`, container non-root/fail-closed checks, and digest-pinned `Trivy` scans.

---

## 4. Observability & Alerting

Ready-to-import assets live under `deployments/observability/`:
- [`grafana-dashboard.json`](../../../deployments/observability/grafana-dashboard.json)
- [`prometheus-alerts.yaml`](../../../deployments/observability/prometheus-alerts.yaml) — pre-configured alerts for:
  - `EvoRegistryRoutingSLABreach` (`< 99.99%`)
  - `EvoRegistryRollbackMTTRHigh` (`P99 > 500ms`)
  - `EvoRegistryRouteQuarantined`
  - `EvoRegistryApprovalsBacklog` (`> 10` for 15m)
  - `EvoRegistryOutboxBacklog` (`> 100` for 5m)
  - `EvoRegistryHTTPHighErrorRate` (`5xx > 1%`)

---

## 5. Offline Verification & Fuzzing

```bash
go vet ./...
go test -race -count=1 ./...
make fuzz   # Runs all 7 native Go fuzz targets (10s each)
```
