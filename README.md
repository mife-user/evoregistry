# EvoRegistry（智体工具舱）v1.0.0

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](file:///D:/vscode/AI/Evoregistry/LICENSE)

**EvoRegistry** 是面向多智能体（Multi-Agent）生产环境的工具资产治理、零信任执行与有界自愈演进基础设施（智能体时代的 `npm + Git + CI/CD`）。

> **开源协议与依赖合规红线**：本项目基于 **[MIT License](file:///D:/vscode/AI/Evoregistry/LICENSE)** 开源。所有直接及传递依赖必须严格为**纯 MIT 协议**，否则一律采用纯 Go 标准库自研实现（当前 `go.mod` 保持 100% 零第三方依赖）。

---

## 核心文档索引

- 项目全景路线图与实时任务进度总表：[roadmap.md](file:///D:/vscode/AI/Evoregistry/docs/roadmap.md)
- MySQL 级安全审查与加固计划（Wave 1–4）：[mysql_grade_audit_and_hardening_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mysql_grade_audit_and_hardening_plan.md)
- 混沌工程与 SLO 基准压测报告：[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md)
- 原始产品规格（v3.1）：[evoregistry_v0.0.1_prd.md](file:///D:/vscode/AI/Evoregistry/docs/evoregistry_v0.0.1_prd.md)
- v4.0 架构重构评估与技术栈选型报告：[architecture_v4_redesign.md](file:///D:/vscode/AI/Evoregistry/docs/architecture_v4_redesign.md)
- MVP (v0.1.0) 完整工程实现计划书：[mvp_implementation_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mvp_implementation_plan.md)
- 单文件内嵌可视化控制台（支持直接打开离线演示）：[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html)

---

## 当前项目阶段与流程状态速览

> 实时细粒度任务状态与变更记录请以 [roadmap.md](file:///D:/vscode/AI/Evoregistry/docs/roadmap.md) 与 [mysql_grade_audit_and_hardening_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mysql_grade_audit_and_hardening_plan.md) 为准。

- [x] **Phase 0 (`v0.0.1-skeleton`)**：PRD 深度评估、v4.0 四平面架构重构、Go 单二进制骨架、全量单测与端到端自愈/3 次熔断闭环验证 —— **`✅ 已完成 (100%)`**
- [x] **Phase 1 (`v0.1.0-mvp`)**：MVP 生产硬化（跨平台 Python/Node 受限子进程执行器、HTTP/HTTPS CONNECT 透明 Egress 代理、OpenAI/Anthropic HTTP LLMProvider、隔离态 Python AST 审计、WAL/Outbox 重放与 SLO 压测） —— **`✅ 已完成 (100%)`**
- [x] **Phase 2 (`v0.2.0`)**：纯 Go MIT 零依赖 6+1 关系型 DDL/`SQLStore`/崩溃安全 `EmbeddedStore`、YAML 1.2 子集解析器、Transactional Outbox 中继、JSON Schema Draft 2020-12 校验器、Tier 1 `ContainerDriver`、Skill DAG 编排与 MCP SSE/Streamable HTTP —— **`✅ 已完成 (100%, 6/6)`**
- [x] **Phase 3 (`v0.3.0`)**：PG v3 线协议与 NATS/Webhook 分布式事件总线、六微服务 HTTP/Webhook RPC 拆分布署、Postgres Advisory Lock / RESP2 Redis Redlock 与 `BudgetGuard`、跨重启脱敏 VCR 与审批/解封流、零外链单文件控制台 Diff/DAG 升级 —— **`✅ 已完成 (100%, 5/5)`**
- [x] **Phase 4 (`v1.0.0` GA)**：Tier 2 Firecracker/Wasmtime MicroVM、企业 BYO Webhook 双向验签与官方插件、多租户 Namespace + 五角色 RBAC 与哈希链审计、OpenTelemetry Metrics/Traces、Helm Chart / Release 流水线与混沌工程 SLO 基准 —— **`✅ 已完成 (100%, 5/5)`**
- [x] **MySQL 级安全审查与加固（Wave 1–4）**：`H1-01 ~ H4-06` 全部闭环（零信任鉴权/RBAC、PG Wire/SSRF/沙盒/AST、持久性与并发状态机、三阶段 digest 固定 `Dockerfile`、Helm 按组件 `NetworkPolicy`、CI SHA 锁定与 Trivy 扫描、7 大原生 Go Fuzz 目标、可控时钟/故障注入、真实子进程混沌回归及 `80.1%` / `80.08%` 全量语句覆盖率） —— **`✅ 已完成 (100%)`**

---

## v4.0 四平面架构速览

1. **控制面 (Control Plane)**：`internal/ledger` + `internal/alias` + `internal/policy` + `internal/authz`
   - 不可变内容寻址账本（RFC 8785 Canonical JSON SHA-256）、追加式签名证明（`Attestation`）、事务性发件箱（`Outbox`）；
   - 基于 `atomic.Pointer` 的零锁语义别名路由表，支持 `direct` / `shadow_mirror` / `canary_split` / `probation` 与毫秒级原子回滚；
   - 多租户 Namespace 隔离、五角色最小权限 RBAC（SoD 职责分离）与防篡改 SHA-256 哈希链审计日志。
2. **数据面 (Data Plane)**：`internal/mcp` + `internal/runtime` + `internal/egress` + `internal/netsec`
   - 原生 MCP 协议网关（`POST/GET/DELETE /mcp`、`GET /mcp/sse` 与 `mcp-stdio`）、生产执行器与 `Skill` DAG 并发编排引擎；
   - 统一受控出向代理（SSRF/IPv6 映射/DNS Rebinding 拦截、4xx/5xx 现场抓包与写操作 VCR 桩化）。
3. **验证面 (Verification Plane)**：`internal/gateway` + `internal/sandbox` + `internal/schema`
   - 权限与契约双锁（严禁 `darwin` 角色篡改 `security_manifest`、`contract`、`side_effect_level` 与 `runtime_fingerprint`）+ 隔离态 Python AST 安全扫描；
   - 三级可插拔 `SandboxDriver`（Tier 0 子进程 / Tier 1 容器 / Tier 2 Firecracker & Wasmtime MicroVM）与真实崩溃现场回放。
4. **自治与可观测面 (Autonomy & Observability Plane)**：`internal/telemetry` + `internal/darwin` + `internal/observability`
   - 递归结构化 PII/凭证脱敏流水线 + O(1) LRU 滑动窗口 SLA 与观察期极敏熔断；
   - 分布式锁（Postgres Advisory Lock / Redis Redlock）+ Token/成本 `BudgetGuard` + 最多 3 次有界自愈闭环；
   - 原生 Prometheus `/metrics`、OTLP/HTTP JSON 导出与 W3C `traceparent` 传播。

---

## 目录结构

```text
Evoregistry/
├── cmd/evoregistry/         # 单一静态二进制多模式 CLI 入口（含 healthcheck 子命令）
├── pkg/
│   ├── api/v1/              # 公共契约 DTO (ToolArtifact, SkillSpec, AliasRoute, Attestation...)
│   └── cloudevents/         # CloudEvents v1.0 标准事件信封与统一事件常量
├── internal/
│   ├── alias/               # atomic.Pointer 无锁双层寻址路由器
│   ├── app/                 # 全组件组装器、HTTP REST/MCP 服务、混沌 SLO 与端到端集成测试
│   ├── authz/               # 多租户 Namespace 隔离、五角色 RBAC 与哈希链审计日志
│   ├── cluster/             # 六微服务拆分 RPC 服务端与远程 Store/Executor/Telemetry 适配器
│   ├── config/              # 多模式 YAML 1.2 子集解析与配置加载（含 FuzzParseYAML）
│   ├── darwin/              # 达尔文有界自愈引擎、分布式锁、BudgetGuard（含 FuzzRESPDecode）
│   ├── egress/              # 受控透明出向代理、白名单/SSRF 拦截与 VCR 桩（含 FuzzEgressParse）
│   ├── events/              # EventBus 抽象、Memory/NATS/Webhook 总线（含 FuzzRESPAndNATSLine）
│   ├── gateway/             # 双锁安全审计网关与隔离态 Python AST 扫描
│   ├── hash/                # RFC 8785 Canonical JSON 与 SHA-256（含 FuzzCanonicalJSON）
│   ├── ledger/              # 核心不可变账本与 Transactional Outbox 中继
│   ├── mcp/                 # 原生 MCP JSON-RPC 2.0 服务（Streamable HTTP / SSE / Stdio）
│   ├── model/               # 三维解耦状态机与权限契约双锁规则
│   ├── netsec/              # 零信任 IP/CIDR 封禁与 DNS Rebinding 安全拨号器
│   ├── observability/       # 原生 Prometheus /metrics、OTLP JSON 导出与 W3C TraceContext
│   ├── policy/              # BYO 企业 Webhook 双向验签策略路由引擎与官方插件
│   ├── runtime/             # Tier 0/1/2 执行器与 Skill DAG 并发编排引擎
│   ├── sandbox/             # 阅后即焚真实崩溃回放沙盒驱动
│   ├── schema/              # 纯 Go JSON Schema Draft 2020-12 校验器（含 FuzzSchemaValidate）
│   ├── store/               # Memory+WAL / EmbeddedStore / SQLStore 与 pgwire（含 FuzzPGWireDecode）
│   └── telemetry/           # PII/凭证脱敏引擎与 O(1) LRU 滑动窗口健康治理
├── web/console/             # 零外链单文件内嵌可视化控制台
├── configs/                 # dev / prod / BYO registry-policy 配置模板
├── deployments/
│   ├── docker-compose.yml   # 六服务网络隔离与 Distroless/Alpine 双镜像编排
│   ├── helm/evoregistry/    # 生产级 Helm Chart（按组件 NetworkPolicy/HPA/PDB/ServiceMonitor）
│   └── observability/       # Grafana 看板与 Prometheus 告警规则模板
├── .github/workflows/       # 跨平台五架构 Release 构建、govulncheck、Trivy 与 Helm 校验流水线
└── docs/                    # PRD、架构重构报告、MVP 计划、Roadmap、安全审计与混沌压测报告
```

---

## 快速构建、测试与本地运行（零外部网络依赖）

> 当前 `v1.0.0` 版本 100% 基于 Go 标准库构建（零任何第三方依赖，完全符合 MIT 开源协议），无需联网下载依赖即可离线完成编译、全量竞态测试、Fuzzing 压测与本地运行。

```powershell
# 1. 静态检查
go vet ./...

# 2. 运行全部单元测试、竞态检测与端到端闭环集成测试（Windows 推荐 -p 2）
go test -race -p 2 -count=1 ./...

# 3. 运行 7 大原生 Go Fuzzing 回归（各 10 秒）
make fuzz

# 4. 编译单一静态二进制
make build

# 5. 启动本地 --dev 一体化研发模式（默认演示模式）
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080

# 6. 启动真实子进程 + 透明 Egress 代理 + 真实大模型自愈模式（需通过环境变量设置 API Key）
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080 --executor subprocess --egress-addr 127.0.0.1:0 --llm-provider openai --llm-model gpt-4o-mini
```

启动后访问：
- 可视化控制台：`http://127.0.0.1:8080/`
- 健康检查：`GET http://127.0.0.1:8080/v1/health`
- Prometheus 指标：`GET http://127.0.0.1:8080/metrics`
- MCP HTTP 端点：`POST http://127.0.0.1:8080/mcp`

---

## 开源协议

本项目采用 **[MIT License](file:///D:/vscode/AI/Evoregistry/LICENSE)** 开源，并严格执行纯 MIT 依赖合规策略（非纯 MIT 第三方库一律自研替代）。
