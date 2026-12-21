# 部署模式、RBAC 权限矩阵与安全加固手册

[简体中文](./deployment-and-security.md) · [English](../en/deployment-and-security.md) · [← 返回 README](../../../README.zh-CN.md)

---

## 1. 三种部署拓扑

| 模式 | 部署形态 | 适用场景 |
| :--- | :--- | :--- |
| **模式 A** | 单静态二进制（`evoregistry server`）+ `memory_wal` / `embedded` | 本地研发、单节点团队、离线内网环境 |
| **模式 B** | 六微服务拆分布署（`core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker`）+ PostgreSQL + NATS JetStream | 生产级多副本高可用集群 |
| **模式 C** | 模式 A/B + `registry-policy.yaml` BYO 双向 HMAC Webhook | 企业 CI/CD、安全扫描平台、企微/Slack/PagerDuty 告警联动 |

### Docker Compose（模式 B — 双网络隔离集群）

[`deployments/docker-compose.yml`](../../../deployments/docker-compose.yml) 基于 digest 固定的 [`Dockerfile`](../../../Dockerfile) 构建双阶段目标镜像：
- **`control-plane`**（`gcr.io/distroless/static-debian12:nonroot`，UID `65532`，零 Shell/零解释器）：运行 `core`、`telemetry`、`worker`。
- **`runtime`**（`alpine:3.21.3`，UID `65532`，含 `python3` 与 `nodejs`）：运行 `gateway`、`runtime-pool`、`sandbox-runner`。

```bash
export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"

# 可选外置 PostgreSQL 与 NATS：
# export EVOREGISTRY_STORAGE_DRIVER=postgres
# export EVOREGISTRY_PG_DSN="postgres://user:pass@pg:5432/evoregistry?sslmode=verify-full"
# export EVOREGISTRY_EVENT_BUS=nats_jetstream
# export EVOREGISTRY_NATS_URL="nats://nats:4222"

docker compose -f deployments/docker-compose.yml up -d
```

全部容器均默认启用 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`；`runtime-pool` 与 `sandbox-runner` 仅接入 `internal_net`（`internal: true`），默认阻断直连外网。

### Kubernetes Helm Chart

Chart 位于 [`deployments/helm/evoregistry`](../../../deployments/helm/evoregistry)。

```bash
# 先创建必需密钥 Secret
kubectl create namespace evoregistry
kubectl -n evoregistry create secret generic evoregistry-secrets \
  --from-literal=internal-token="$(openssl rand -hex 24)" \
  --from-literal=admin-token="$(openssl rand -hex 24)" \
  --from-literal=webhook-secret="$(openssl rand -hex 24)" \
  --from-literal=storage-dsn="postgres://user:pass@pg:5432/evoregistry?sslmode=verify-full"

# 校验与安装
helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry \
  --namespace evoregistry \
  --set storage.driver=postgres \
  --set networkPolicy.enabled=true \
  --set observability.serviceMonitor.enabled=true
```

关键 `values.yaml` 特性：非 root UID `65532`、只读根盘、`seccompProfile: RuntimeDefault`、可选 `controlPlaneImage`（Distroless）、按组件 `NetworkPolicy`、`HPA`、`PDB` 与 `ServiceMonitor`。

---

## 2. 五角色 RBAC 与职责分离（SoD）

定义于 [`internal/authz/rbac.go`](../../../internal/authz/rbac.go)：

| 权限项 | `viewer` | `developer` | `release_manager` | `security_admin` | `super_admin` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `artifact:read`、`route:read`、`approval:read`、`audit:read` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `artifact:write`、`skill:write` | — | ✅ | — | — | ✅ |
| `approval:release`、`route:manage` | — | — | ✅ | — | ✅ |
| `approval:security_manifest`、`audit:export`、`vcr:read`、`policy:read` | — | — | — | ✅ | ✅ |

- 令牌校验采用 **SHA-256 + 常量时间比较**。
- **职责分离 (SoD)**：严禁制品提交者自提自批 `non_idempotent` 写工具或 `security_manifest` 变更。
- 多租户 Namespace 全面覆盖 `tools/list`、`tools/call`、路由、VCR 与审批队列。

---

## 3. 纵深安全防线

- **Fail-Closed 默认启动策略**：非 `dev` 模式缺失 `AdminToken` / `RBACPrincipals` 直接拒绝启动；模式 B 微服务缺失 `EVOREGISTRY_INTERNAL_TOKEN` 拒绝启动。
- **PostgreSQL TLS 基线**：生产 DSN 默认 `verify-full`，禁止静默降级至明文。
- **SSRF / DNS Rebinding 防护**：`internal/netsec` 与 `internal/egress` 默认阻断回环、私网 RFC 1918/6598、链路本地、云元数据（`169.254.169.254`）、IPv4 映射 IPv6（`::ffff:127.0.0.1`）、NAT64（`64:ff9b::...`）及重定向跳板。
- **双锁与隔离态 AST**：非 `dev` 模式下提交 Python 制品强制调用 `python -I -X utf8` 解析（缺失解释器直接 Fail-Closed）；严禁 `darwin` 篡改权限清单、契约、副作用等级与运行时指纹。
- **供应链安全**：GitHub Actions 全部锁定完整 Commit SHA；Release 流水线集成 `govulncheck`、非 root/Fail-Closed 镜像断言与 digest 固定 `Trivy` 扫描。

---

## 4. 可观测性与告警

开箱即用的模板位于 `deployments/observability/`：
- [`grafana-dashboard.json`](../../../deployments/observability/grafana-dashboard.json)
- [`prometheus-alerts.yaml`](../../../deployments/observability/prometheus-alerts.yaml)（预置 `EvoRegistryRoutingSLABreach`、`EvoRegistryRollbackMTTRHigh`、`EvoRegistryRouteQuarantined`、`EvoRegistryApprovalsBacklog`、`EvoRegistryOutboxBacklog`、`EvoRegistryHTTPHighErrorRate`）

---

## 5. 离线安全验证与 Fuzzing

```powershell
go vet ./...
go test -race -p 2 -count=1 ./...
make fuzz   # 运行全部 7 个原生 Go Fuzz 目标（各 10 秒）
```
