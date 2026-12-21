# REST 控制面 API、MCP 协议与 CloudEvents 目录

[简体中文](./api-and-mcp.md) · [English](../en/api-and-mcp.md) · [← 返回 README](../../../README.zh-CN.md)

---

## 1. 鉴权与租户命名空间请求头

- **`--dev` 模式**：免令牌本地开发演示。
- **非 `--dev` 模式**：所有控制面写接口、`/mcp`、`/mcp/sse` 与 `/metrics` 均强制 `Authorization: Bearer <token>`（Fail-Closed）。
- 可选请求头 `X-EvoRegistry-Namespace: <ns>` 指定租户命名空间（若制品名含 `<ns>/` 前缀，必须严格一致）。

---

## 2. REST 控制面 API 清单

### 健康检查与运行时开关

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /` | 内嵌零外链单文件可视化控制台（`enable_console: true`） |
| `GET /v1/health` | 最小暴露健康检查探针（`status`、`mode`、`version`、组件就绪状态，不泄露内部地址或 LLM 配置） |
| `GET /v1/runtime/modes` | 查询当前运行时特性开关 |
| `POST /v1/runtime/modes` | 切换 `read_only_mode`、`auto_heal`、`pii_redaction`、`outbox_relay`、`policy_live_delivery`（演示开关） |

### 不可变工具制品与别名路由

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /v1/tools` | 列出工具制品（支持 `?namespace=<ns>`） |
| `POST /v1/tools` | 提交 `ToolArtifact`（触发双锁安全审计、JSON Schema 校验与隔离态 Python AST 扫描） |
| `GET /v1/tools/{hash}` | 按 `sha256:...` 内容哈希查询制品与 `Attestation` |
| `POST /v1/tools/{hash}/deprecate` | 废弃指定制品 |
| `DELETE /v1/tools/{hash}` | 删除未引用制品 |
| `GET /v1/routes` | 列出语义别名 `@alias` 路由 |
| `POST /v1/routes` | 绑定 `@alias` 至 `active` 状态的 `primary_hash` |
| `PATCH /v1/routes` | 更新路由模式（`direct` / `shadow_mirror` / `canary_split` / `probation`）及灰度权重 |
| `DELETE /v1/routes?alias_uri=...` | 删除路由绑定 |
| `POST /v1/routes/promote` | 将候选版本晋升为主版 |
| `POST /v1/routes/rollback` | 毫秒级原子回滚至上一稳定版本 |
| `POST /v1/routes/unquarantine` | 人工解封 `quarantined_open` 熔断路由（需 `release_manager`） |

### Skill DAG 编排

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /v1/skills` | 列出已注册复合 `SkillSpec` DAG |
| `POST /v1/skills` | 校验（Kahn 环检测与 `@alias` 引用检查）并注册 Skill DAG |
| `DELETE /v1/skills/{name}` | 删除指定 Skill DAG |
| `POST /v1/skills/{name}/execute` | 并发执行 Skill DAG（支持 JSONPath 数据映射与失败降级策略） |

### 故障现场、审批队列、VCR 与 Outbox

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /v1/incidents` | 查询脱敏崩溃现场快照与 Darwin 演化工单 |
| `DELETE /v1/incidents/runs/{id}` | 删除演化工单 |
| `DELETE /v1/incidents/snapshots/{id}` | 删除崩溃快照 |
| `GET /v1/approvals` | 查询人工审批队列（`non_idempotent` 写工具 / `security_manifest` 变更） |
| `POST /v1/approvals/{id}/approve` | 批准审批单（强制 SoD，禁止自提自批） |
| `POST /v1/approvals/{id}/reject` | 驳回审批单 |
| `DELETE /v1/approvals/{id}` | 删除审批记录 |
| `GET /v1/vcr` / `POST /v1/vcr` / `DELETE /v1/vcr?key=...` | 管理跨重启脱敏 VCR 录制回放库 |
| `GET /v1/outbox` | 查看 `Transactional Outbox` 事件队列 |
| `POST /v1/outbox/{id}/replay` | 重放死信 Outbox 事件 |
| `DELETE /v1/outbox/{id}` | 删除 Outbox 事件 |
| `GET /v1/events` / `POST /v1/events/ingest` | 查看最近事件 / 内部 HMAC 签名事件接入 |
| `POST /v1/policy/callback` / `GET /v1/policy/callbacks` | 企业 BYO 双向异步回调接收端（HMAC + 时间戳防重放）与记录查询 |

### 审计、预算与可观测性

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /v1/audit/logs` | 查询 SHA-256 哈希链审计日志 |
| `GET /v1/audit/verify` | 校验审计哈希链完整性（`chain_verified: true`） |
| `GET /v1/audit/export?format=ndjson\|csv` | 导出审计日志（CSV 已做公式注入防护） |
| `GET /v1/darwin/budget` | 查询 `BudgetGuard` 小时/日 Token 与成本用量 |
| `GET /metrics` | Prometheus 0.0.4 指标抓取端点（非 `dev` 需 `PermAuditRead`） |
| `GET /v1/observability/traces` | 查看最近 50 条 W3C TraceContext Span |
| `POST /v1/demo/trigger-evolution` | 仅限 `dev` 模式：触发自愈或熔断演示场景（`{"mode":"heal"\|"quarantine"}`） |

---

## 3. 原生 MCP 协议

### 传输层

- **Streamable HTTP**：`POST /mcp`、`GET /mcp`（SSE 长连接）、`DELETE /mcp`（关闭会话）
- **传统 SSE**：`GET /mcp/sse`
- **Stdio**：`evoregistry mcp-stdio`

服务端内置 `Host`/`Origin` 防 DNS Rebinding 校验（回环监听自动放行 `127.0.0.1`、`localhost`、`[::1]`）；处于 `quarantined_open` 状态的路由会自动从 `tools/list` 隐藏。

### 支持的 JSON-RPC 2.0 方法

| 方法 | 说明 |
| :--- | :--- |
| `initialize` | 协商协议版本（`2024-11-05` / `2025-03-26`），声明 `tools.listChanged: true`。 |
| `ping` | 保活心跳。 |
| `tools/list` | 列出当前主体有权限访问的 `@alias` 工具及其 JSON Schema `inputSchema`。 |
| `tools/call` | 按 Draft 2020-12 校验入参（非法参数返回 `-32602`），经无锁路由器执行、按需触发 `shadow_mirror` 并上报遥测。 |
| `notifications/tools/list_changed` | 路由绑定、晋升或回滚时向活跃客户端主动推送。 |

---

## 4. CloudEvents v1.0 统一事件目录

定义于 [`pkg/cloudevents/envelope.go`](../../../pkg/cloudevents/envelope.go)：

- `io.evoregistry.artifact.draft_created.v1`
- `io.evoregistry.artifact.audit_passed.v1`
- `io.evoregistry.artifact.audit_rejected.v1`
- `io.evoregistry.artifact.test_passed.v1`
- `io.evoregistry.artifact.test_failed.v1`
- `io.evoregistry.telemetry.sla_breached.v1`
- `io.evoregistry.route.bound.v1`
- `io.evoregistry.route.promoted.v1`
- `io.evoregistry.route.rolled_back.v1`
- `io.evoregistry.route.unquarantined.v1`
- `io.evoregistry.evolution.quarantined.v1`
- `io.evoregistry.approval.requested.v1`
- `io.evoregistry.approval.resolved.v1`
