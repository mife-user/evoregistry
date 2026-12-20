# EvoRegistry（智体工具舱）项目演进路线图与实时任务进度总表 (Roadmap)

**文档定位**：项目全局演进路线图与单一权威任务进度账本（Single Source of Truth）  
**最后更新时间**：2026-12-20  
**关联核心文档**：
- MySQL 级安全审查与加固计划：[mysql_grade_audit_and_hardening_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mysql_grade_audit_and_hardening_plan.md)
- 混沌工程与 SLO 压测报告：[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md)
- 原始产品规格（v3.1）：[evoregistry_v0.0.1_prd.md](file:///D:/vscode/AI/Evoregistry/docs/evoregistry_v0.0.1_prd.md)
- v4.0 架构重构与技术栈决策：[architecture_v4_redesign.md](file:///D:/vscode/AI/Evoregistry/docs/architecture_v4_redesign.md)
- MVP (v0.1.0) 实现计划书：[mvp_implementation_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mvp_implementation_plan.md)
- 可视化控制台（离线/实时双模）：[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html)

---

## 1. 任务流程状态标记规范 (Workflow Tracking Protocol)

为确保每一次迭代推进、代码提交与验收验证均可追溯，所有任务项统一遵循以下状态标记约定：

| 复选框 | 状态徽章 | 含义与流转规则 |
| :--- | :--- | :--- |
| `- [x]` | `✅ 已完成` | 代码/文档已落盘并通过对应验证（须附完成日期与产物链接） |
| `- [-]` | `🚧 进行中` | 当前正在实施或已具备骨架/内存闭环、正推进生产化硬化 |
| `- [ ]` | `⏳ 待启动` | 规划已完成、尚未进入研发实施 |
| `- [!]` | `⛔ 待授权/阻塞` | 需外部前置条件（如用户显式授权联网拉取第三方开源依赖或架构拍板） |

> **协作纪律**：在任何开发与文档任务启动前，先将对应任务标记为 `🚧 进行中`；任务验证通过后立即勾选 `[x]` 标记为 `✅ 已完成`，并在文末“流程推进变更日志”追加记录。

---

## 2. 全局演进总览仪表盘 (Executive Progress Dashboard)

```mermaid
flowchart LR
    P0["Phase 0: 架构重构与骨架基线<br/>v0.0.1-skeleton (✅ 100%)"]
    P1["Phase 1: MVP 生产就绪硬化<br/>v0.1.0-mvp (✅ 100%)"]
    P2["Phase 2: 持久化与容器隔离<br/>v0.2.0 (✅ 100%)"]
    P3["Phase 3: 分布式云原生自治<br/>v0.3.0 (✅ 100%)"]
    P4["Phase 4: 企业生态与 GA<br/>v1.0.0 (✅ 100%)"]

    P0 --> P1 --> P2 --> P3 --> P4

    style P0 fill:#14532d,stroke:#22c55e,color:#dcfce7
    style P1 fill:#14532d,stroke:#22c55e,color:#dcfce7
    style P2 fill:#14532d,stroke:#22c55e,color:#dcfce7
    style P3 fill:#14532d,stroke:#22c55e,color:#dcfce7
    style P4 fill:#14532d,stroke:#22c55e,color:#dcfce7
```

| 演进阶段 | 目标版本 | 核心战略目标 | 当前进度 | 当前状态 | 关键出口准则 (Exit Criteria) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | `v0.0.1-skeleton` | PRD 诊断、v4.0 四平面重构、技术栈 ADR 与零依赖可编译测试全链路骨架 | **100% (10/10)** | `✅ 已完成` | `go vet` / `go test` 全绿，端到端自愈与 3 次熔断闭环通过 |
| **Phase 1** | `v0.1.0-mvp` | MVP 核心工程硬化（真实子进程执行、透明 Egress 代理、真实 LLM HTTP 适配、压测基线） | **100% (12/12)** | `✅ 已完成` | 单二进制 `--dev` 接入真实 Python 工具与 LLM 跑通完整自愈，路由 `P99 < 1ms` |
| **Phase 2** | `v0.2.0` | 关系型持久化（SQLite/PG）、Tier 1 容器沙盒、完整 Skill DAG 并行编排、MCP SSE 推送 | **100% (6/6)** | `✅ 已完成` | 支持重启强持久、Docker 容器隔离回放与多节点 DAG 调度 |
| **Phase 3** | `v0.3.0` | NATS/Webhook 分布式事件总线、六服务独立拆分布署、分布式演化互斥锁与预算治理 | **100% (5/5)** | `✅ 已完成` | 多副本高可用集群压测通过，防并发造物风暴与成本封顶生效 |
| **Phase 4** | `v1.0.0` | Tier 2 Firecracker/Wasmtime 微虚拟机、BYO 企业 Webhook 双向验签、多租户 RBAC 与 Helm GA | **100% (5/5)** | `✅ 已完成` | 满足 `99.99%` 路由 SLA、`MTTR-Rollback < 500ms` 与安全红蓝渗透审计 |

---

## 3. 分阶段详细任务清单与实时状态追踪

### Phase 0：PRD 深度评估、v4.0 架构重构与完整项目骨架 (`v0.0.1-skeleton`) — `✅ 已完成`

- [x] **P0-01** `✅ 已完成 (2026-12-05)`：完成原版 PRD v3.1 评估，识别生产执行面缺失、坏死主版 95/5 死锁、Darwin 越权改清单等 6 大工程盲区 → [architecture_v4_redesign.md](file:///D:/vscode/AI/Evoregistry/docs/architecture_v4_redesign.md)
- [x] **P0-02** `✅ 已完成 (2026-12-05)`：完成 EvoRegistry v4.0 四平面六模块重构设计与统一 CloudEvents v1.0 事件目录 → [envelope.go](file:///D:/vscode/AI/Evoregistry/pkg/cloudevents/envelope.go)
- [x] **P0-03** `✅ 已完成 (2026-12-05)`：完成 Go / Rust / TypeScript / Python 六维量化对比与 Go 单二进制零外网依赖 ADR 决策 → [go.mod](file:///D:/vscode/AI/Evoregistry/go.mod)
- [x] **P0-04** `✅ 已完成 (2026-12-05)`：实现核心契约 DTO 与递归排序 Canonical JSON SHA-256 确定性哈希及单测 → [types.go](file:///D:/vscode/AI/Evoregistry/pkg/api/v1/types.go)、[canonical.go](file:///D:/vscode/AI/Evoregistry/internal/hash/canonical.go)、[canonical_test.go](file:///D:/vscode/AI/Evoregistry/internal/hash/canonical_test.go)
- [x] **P0-05** `✅ 已完成 (2026-12-05)`：实现三维解耦状态机（制品 / 演化工单 / 路由）与权限/契约双锁（Dual-Lock）规则及单测 → [state.go](file:///D:/vscode/AI/Evoregistry/internal/model/state.go)、[state_test.go](file:///D:/vscode/AI/Evoregistry/internal/model/state_test.go)
- [x] **P0-06** `✅ 已完成 (2026-12-05)`：实现控制面不可变账本、Memory+WAL 存储与 Outbox、进程内事件总线及 `atomic.Pointer` 零锁四态路由器与单测 → [service.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/service.go)、[memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go)、[router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go)、[router_test.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router_test.go)
- [x] **P0-07** `✅ 已完成 (2026-12-05)`：实现数据面原生 MCP 协议服务（HTTP & Stdio）、Skill DAG Kahn 环检测与受控 Egress/VCR 骨架 → [server.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/server.go)、[executor.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/executor.go)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go)
- [x] **P0-08** `✅ 已完成 (2026-12-05)`：实现验证面双锁安全审计网关（含词边界高危调用校验）与 Tier 0 真实崩溃现场回放沙盒 → [analyzer.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/analyzer.go)、[runner.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/runner.go)
- [x] **P0-09** `✅ 已完成 (2026-12-05)`：实现自治面结构化 PII/凭证脱敏引擎与单测、滑动窗口 SLA 监控、Darwin 3 次有界自愈引擎与 BYO 策略引擎 → [redactor.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/redactor.go)、[redactor_test.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/redactor_test.go)、[collector.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/collector.go)、[worker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/worker.go)、[engine.go](file:///D:/vscode/AI/Evoregistry/internal/policy/engine.go)
- [x] **P0-10** `✅ 已完成 (2026-12-05)`：完成单文件内嵌可视化控制台、单一静态二进制构建（`evoregistry.exe`）、MCP Stdio 冒烟测试及端到端自愈/3 次熔断闭环集成测试，并输出 MVP 计划书与本 Roadmap → [index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html)、[bootstrap_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap_test.go)、[main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go)、[mvp_implementation_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mvp_implementation_plan.md)

---

### Phase 1：MVP 生产就绪硬化 (`v0.1.0-mvp`) — `✅ 已完成 (12/12)`

**已完成基线（核心逻辑与内存闭环验证通过）**：
- [x] **P1-01** `✅ 已完成 (2026-12-05)`：不可变制品入库、状态跃迁校验与追加式 `Attestation` 存证
- [x] **P1-02** `✅ 已完成 (2026-12-05)`：`atomic.Pointer` 无锁路由解析、`probation` 紧急止血晋升与毫秒级回滚
- [x] **P1-03** `✅ 已完成 (2026-12-05)`：Darwin 权限与契约双锁（拦截越权改白名单/Schema）与高危符号/URL 静态审计
- [x] **P1-04** `✅ 已完成 (2026-12-05)`：PII/凭证递归脱敏流水线（保持 JSON 结构完整性）
- [x] **P1-05** `✅ 已完成 (2026-12-05)`：Darwin 演化互斥锁、离线确定性修复器与 3 次失败刚性熔断 (`quarantined`)
- [x] **P1-06** `✅ 已完成 (2026-12-05)`：原生 MCP JSON-RPC 2.0（`POST /mcp` 与 `mcp-stdio`）及 REST Control API
- [x] **P1-07** `✅ 已完成 (2026-12-05)`：零外链单文件内嵌可视化控制台（支持 `file://` 离线演示与 `--dev` 实时联调）
- [x] **P1-08** `✅ 已完成 (2026-12-05)`：端到端黄金闭环与 3 次熔断集成测试（`go vet` & `go test -count=1 ./...` 100% 通过）

**待推进的 MVP 硬化任务**：
- [x] **P1-09** `✅ 已完成 (2026-12-05)`：实现跨平台真实 Python/Node 受限子进程执行驱动（环境变量白名单清洗、临时目录隔离、超时强杀与 `stdout/stderr` 采集），替换演示模拟执行器 → [subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go)
- [x] **P1-10** `✅ 已完成 (2026-12-05)`：将 [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go) 升级为本地独立监听的 HTTP/HTTPS CONNECT 透明出向代理，通过 `HTTP_PROXY` 注入沙盒与生产子进程实现 L2 运行时拦截与真实抓包 → [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go)
- [x] **P1-11** `✅ 已完成 (2026-12-05)`：实现真实 OpenAI / Anthropic 兼容 HTTP `LLMProvider`（支持环境变量配置 API Key、结构化 JSON Patch 提取与超时重试），并补充安全网关调用隔离态 `python -I` AST 解析增强 → [llm_provider.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/llm_provider.go)、[python_ast.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/python_ast.go)
- [x] **P1-12** `✅ 已完成 (2026-12-05)`：补充 Go Benchmark 性能压测套件（验证路由解析 `P99 < 1ms`、回滚 `< 50ms`、常驻内存 `< 64MB`）及控制台/二进制完整冒烟验收 → [router_bench_test.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router_bench_test.go)、[memory_wal_test.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal_test.go)

---

### Phase 2：持久化存储、容器隔离与完整 Skill DAG 编排 (`v0.2.0`) — `✅ 已完成 (6/6)`

- [x] **P2-01** `✅ 已完成 (2026-12-06)`：纯 Go MIT 自研实现 6+1 关系表事务存储（`database/sql` 方言适配器 + 带 CRC32 与原子压缩快照的 `EmbeddedStore`）及零依赖 YAML 1.2 子集解析器，替代 BSD-3-Clause `modernc.org/sqlite` 与混合协议 `gopkg.in/yaml.v3` → [sql_schema.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_schema.go)、[sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go)、[yaml.go](file:///D:/vscode/AI/Evoregistry/internal/config/yaml.go)、[loader.go](file:///D:/vscode/AI/Evoregistry/internal/config/loader.go)
- [x] **P2-02** `✅ 已完成 (2026-12-06)`：实现 `Transactional Outbox` 后台轮询补偿协程与死信队列重试机制，确保进程异常崩溃重启后状态机零卡死 → [outbox_relay.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/outbox_relay.go)、[memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go)
- [x] **P2-03** `✅ 已完成 (2026-12-06)`：纯 Go MIT 自研严格 JSON Schema Draft 2020-12 校验器，升级沙盒输出断言、注册预检与 MCP/Skill 入参校验精度，替代 Apache-2.0 `jsonschema/v6` → [validator.go](file:///D:/vscode/AI/Evoregistry/internal/schema/validator.go)、[formats.go](file:///D:/vscode/AI/Evoregistry/internal/schema/formats.go)、[service.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/service.go)、[runner.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/runner.go)、[server.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/server.go)
- [x] **P2-04** `✅ 已完成 (2026-12-06)`：实现 Tier 1 `ContainerDriver`（基于 Docker / Rootless Podman 只读根文件系统、禁用特权与自定义隔离网桥对接 Egress Proxy） → [container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go)、[container_driver.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/container_driver.go)
- [x] **P2-05** `✅ 已完成 (2026-12-06)`：实现 `Skill` 多节点 DAG 并发编排执行引擎（支持 JSONPath 节点间数据映射、分支失败降级策略与超时传播） → [skill_dag.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/skill_dag.go)、[jsonpath.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/jsonpath.go)
- [x] **P2-06** `✅ 已完成 (2026-12-06)`：扩展 MCP Server 支持 SSE / Streamable HTTP 长连接与 `notifications/tools/list_changed` 路由变更主动推送 → [sse.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/sse.go)、[server.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/server.go)、[router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go)

---

### Phase 3：分布式云原生拆分与高阶自治治理 (`v0.3.0`) — `✅ 已完成 (5/5)`

- [x] **P3-01** `✅ 已完成 (2026-12-09)`：纯 Go MIT 自研实现 PostgreSQL v3 线协议驱动（SCRAM-SHA-256/MD5/TLS/扩展查询）、NATS Core/JetStream 线协议总线与 HTTP Webhook 总线（HMAC 验签/SSRF 防护/幂等去重）、`SQLStore` 跨副本 Outbox 原子租约与 `Router` 多副本实时同步 → [driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go)、[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go)、[webhook_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/webhook_bus.go)、[sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go)
- [x] **P3-02** `✅ 已完成 (2026-12-09)`：打通 `core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker` 六个微服务子命令的完整远程 HTTP/Webhook RPC 通信与 [docker-compose.yml](file:///D:/vscode/AI/Evoregistry/deployments/docker-compose.yml) / [Dockerfile](file:///D:/vscode/AI/Evoregistry/Dockerfile) 生产级联调 → [services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go)、[remote_store.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/remote_store.go)、[cluster_test.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/cluster_test.go)
- [x] **P3-03** `✅ 已完成 (2026-12-09)`：升级 Darwin 演化互斥锁为分布式锁（`PostgresAdvisoryLocker` 与纯 Go MIT RESP2 `RedisRedlock`），实现固定分钟分桶 + `Reserve`/`Settle` 全局 Token 与成本预算守卫及 `policy.Engine` 滑动窗口限流/去重 → [locker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/locker.go)、[redis_redlock.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/redis_redlock.go)、[budget.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/budget.go)、[engine.go](file:///D:/vscode/AI/Evoregistry/internal/policy/engine.go)
- [x] **P3-04** `✅ 已完成 (2026-12-09)`：实现跨重启持久化与头/URL 凭据脱敏的 VCR 录制回放库（沙盒写操作未命中 Fail-Closed）、`non_idempotent` 写工具人工审批门禁与 `quarantined_open` 人工解封工作流（含鉴权、防跨工具替换与全存储后端覆盖） → [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go)、[runner.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/runner.go)、[router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go)
- [x] **P3-05** `✅ 已完成 (2026-12-09)`：控制台升级支持制品代码行级 Diff 对比视图（前后缀剥离 LCS + 行号 + `SecurityManifest` 规范化对比）、纯 SVG Skill DAG 拓扑可视化（环/悬空依赖告警、节点执行与详情检视）及人工审批/熔断解封操作台（防重复提交、目标哈希选择、`401/403` 鉴权提示与 `file://` 离线双模对齐） → [index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html)、[bootstrap_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap_test.go)

---

### Phase 4：企业级零信任生态与 GA 正式版 (`v1.0.0`) — `✅ 已完成 (5/5)`

- [x] **P4-01** `✅ 已完成 (2026-12-19)`：实现 Linux 生产级 Tier 2 `MicroVMDriver`（Firecracker MicroVM 冷启动/温快照恢复 + vsock RPC + Wasmtime WASI 双后端，控制面温快照恢复 `0.64 ms/op < 500ms`，含全量配置/CLI/微服务接线与 Egress Fail-Closed） → [microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go)、[microvm_driver.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/microvm_driver.go)、[microvm_runner_test.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner_test.go)
- [x] **P4-02** `✅ 已完成 (2026-12-19)`：完善模式 C `registry-policy.yaml` 企业 BYO Webhook 双向异步回调（HMAC-SHA256 常量时间验签与时间戳防重放、SSRF/DNS Rebinding/重定向防护、原子防并发重放与 `Transport` 连接池复用）及企业微信 / Slack / PagerDuty 官方插件 → [hmac.go](file:///D:/vscode/AI/Evoregistry/internal/policy/hmac.go)、[plugins.go](file:///D:/vscode/AI/Evoregistry/internal/policy/plugins.go)、[dispatcher.go](file:///D:/vscode/AI/Evoregistry/internal/policy/dispatcher.go)、[callback.go](file:///D:/vscode/AI/Evoregistry/internal/policy/callback.go)、[webhook_plugins_test.go](file:///D:/vscode/AI/Evoregistry/internal/policy/webhook_plugins_test.go)
- [x] **P4-03** `✅ 已完成 (2026-12-19)`：构建多租户 Namespace 隔离、五角色 RBAC 职责分离审批流（安全清单变更须 `security_admin` 审批，发布/解封须 `release_manager` 审批）与不可篡改 SHA-256 哈希链审计日志导出（NDJSON/CSV 防公式注入 + 持久化断链/截断检出） → [rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go)、[audit.go](file:///D:/vscode/AI/Evoregistry/internal/authz/audit.go)、[rbac_audit_test.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac_audit_test.go)、[rbac_audit_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/rbac_audit_test.go)
- [x] **P4-04** `✅ 已完成 (2026-12-19)`：原生接入 OpenTelemetry Metrics / Traces（Prometheus 0.0.4 `/metrics` + OTLP/HTTP JSON 批量导出 + W3C `traceparent` 传播中间件 + SSE `Flusher` 兼容 + 高基数保护），并交付 Grafana 看板与 Prometheus 告警规则模板 → [metrics.go](file:///D:/vscode/AI/Evoregistry/internal/observability/metrics.go)、[tracer.go](file:///D:/vscode/AI/Evoregistry/internal/observability/tracer.go)、[middleware.go](file:///D:/vscode/AI/Evoregistry/internal/observability/middleware.go)、[grafana-dashboard.json](file:///D:/vscode/AI/Evoregistry/deployments/observability/grafana-dashboard.json)、[prometheus-alerts.yaml](file:///D:/vscode/AI/Evoregistry/deployments/observability/prometheus-alerts.yaml)
- [x] **P4-05** `✅ 已完成 (2026-12-19)`：交付生产级 Kubernetes Helm Chart（Core + 5 Worker Deployment、HPA/PDB/ServiceMonitor/NetworkPolicy）、跨平台五架构 Release 构建流水线（防表达式注入与 SHA256 校验）与混沌工程 SLO 基准压测报告（单机实测 `32,000/32,000 = 100.0000%` 可用性、`max rollback = 612.6µs < 500ms`） → [Chart.yaml](file:///D:/vscode/AI/Evoregistry/deployments/helm/evoregistry/Chart.yaml)、[release.yml](file:///D:/vscode/AI/Evoregistry/.github/workflows/release.yml)、[chaos_slo_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/chaos_slo_test.go)、[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md)

---

## 4. 流程推进变更日志 (Workflow Progress Changelog)

| 日期 | 阶段/编号 | 变更与验收摘要 | 状态 |
| :--- | :--- | :--- | :--- |
| `2026-12-05` | `P0-01 ~ P0-03` | 完成原版 PRD v3.1 六大缺陷诊断、EvoRegistry v4.0 四平面重构设计与 Go 技术栈选型决策 | `✅ 已完成` |
| `2026-12-05` | `P0-04 ~ P0-09` | 交付零外部依赖 Go 标准库完整项目骨架，覆盖核心账本、双锁安全网关、无锁路由器、MCP 服务、Egress/VCR、回放沙盒、脱敏遥测与 Darwin 闭环 | `✅ 已完成` |
| `2026-12-05` | `P0-10` | 内嵌零外链单文件控制台；修复安全网关 `exec` 词边界误报；`go vet`、`go test -count=1 ./...`、`go build` 与 `mcp-stdio` 冒烟全部通过 | `✅ 已完成` |
| `2026-12-05` | `Roadmap 建档` | 创建本全景路线图与实时任务进度总表，并与 [mvp_implementation_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mvp_implementation_plan.md) 及 [README.md](file:///D:/vscode/AI/Evoregistry/README.md) 完成状态同步 | `✅ 已完成` |
| `2026-12-05` | `Git 基线建仓` | 初始化 Git 仓库（`main` 分支）并提交 `v0.0.1-skeleton` 完整架构文档与可测试骨架基线 | `✅ 已完成` |
| `2026-12-05` | `P1-09` | 实现跨平台 Python/Node.js 受限子进程执行器（含 `-I -X utf8` 隔离、`.mjs` ESM、最小白名单 env、强超时与 `EgressHook` 衔接）并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-05` | `P1-10` | 升级 [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go) 为独立监听 HTTP/HTTPS CONNECT 透明出向代理（Per-Session 鉴权、VCR 完整头体回放、CONNECT 哨兵防绕过、隧道回收）并通过子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-05` | `P1-11` | 交付 OpenAI/Anthropic HTTP `LLMProvider`（纵深脱敏、重试、Worker 失败推进熔断）与隔离态 `python -I -X utf8` 两遍 AST 安全扫描（拦截后置/别名/反射/`__dict__` 绕过）并通过子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-05` | `P1-12` | 补齐原子 WAL/Outbox 批量持久化与重放单测、Router SLO 压测（非 `-race` 并发 `Resolve` `34.21 ns/op` / 均摊 `P99=1.586µs`、千条路由回滚 max `571µs`、KeepAlive `HeapAlloc=0.97 MB`；`-race` 均摊 `P99=7.988µs`、回滚 `3.0761ms`、`HeapAlloc=0.98 MB`）、控制台 JS 与全 REST API/二进制冒烟，并通过独立子 agent 审查与修复，Phase 1 100% 收口 | `✅ 已完成` |
| `2026-12-06` | `P2-02` | 实现 `Transactional Outbox` 后台轮询补偿中继（指数退避、死信队列、`/v1/outbox` 与定向重放、纯内存租约防双发、消费端/状态机幂等并发锁护栏），并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-06` | `P2-04` | 实现 Tier 1 `ContainerExecutor` 与 `ContainerDriver`（Docker/Podman 只读根盘、`--cap-drop=ALL`、`--entrypoint=`、OCI 镜像与私有仓库校验、Egress fail-closed 强门禁、FIFO/symlink 读取防护及 `TransparentProxy` 隧道跟踪竞态修复），并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-06` | `P2-05` | 实现 `SkillOrchestrator` 并发 DAG 编排引擎、纯 Go JSONPath 映射与深拷贝隔离、4 种 `OnFailure` 策略、全局/节点超时传播、`/v1/skills` 落盘与执行接口（含全局超时防吞没、遥测取消隔离与严格 `@Alias` 校验），并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-06` | `P2-06` | 扩展 MCP Server 支持 Streamable HTTP（`POST`/`GET`/`DELETE /mcp`）、传统 `GET /mcp/sse` 与 `ServeStdio` 并发安全推送 `notifications/tools/list_changed`（含 `mirrorWG` 锁保护、跨模式会话隔离、`Origin`/`Content-Type`/`Accept ;q=` 校验及 `quarantined_open` 列表过滤），并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-06` | `P2-01` | 纯 Go 零外部依赖 MIT 自研实现 6+1 关系表 DDL & `SQLStore`（兼容 SQLite/PostgreSQL、真实 `python -I sqlite3` DDL 验收）、崩溃安全 `EmbeddedStore`（`Seq+Batch` CRC32 帧校验、fsync、尾残帧精确截断修复、深拷贝隔离、主外键唯一约束与原子压缩快照）与 YAML 1.2 子集解析器（含 `--config`/`--policy`/`--storage`/`mcp-stdio` 全量接线），并通过独立子 agent 审查与修复 | `✅ 已完成` |
| `2026-12-06` | `P2-03` | 纯 Go 零外部依赖 MIT 自研实现严格 JSON Schema Draft 2020-12 校验器（支持布尔模式、`$defs`/`definitions` 与 RFC 6901 本地 `$ref`、步数预算防爆炸、`math/big.Rat` 精确 `multipleOf`、typed-nil 识别、全 9 类 `format`、有界并发编译缓存），并完成控制面入库预检、验证面沙盒输出断言与数据面 MCP (`-32602`/`-32603`) / `SkillEngine` 入参校验集成（零 SLA 误污染），通过独立子 agent 审查与修复，Phase 2 100% 收口 | `✅ 已完成` |
| `2026-12-09` | `P3-01` | 纯 Go MIT 零依赖实现 PostgreSQL v3 线协议 `database/sql/driver`（支持 URI/libpq DSN、TLS `verify-ca`/`verify-full`、Cleartext/MD5/SCRAM-SHA-256、扩展查询预编码、ErrorResponse 流恢复与 Context 取消保护）、NATS Core/JetStream 线协议总线、HTTP Webhook 总线（HMAC-SHA256、SSRF/重定向防护、防回环与有界去重）、`SQLStore` 跨副本原子 Outbox 租约与 `Router` 多副本实时同步，并通过独立子 agent 审查与全部 13 项修复 | `✅ 已完成` |
| `2026-12-09` | `P3-02` | 打通 `core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker` 六微服务真实 HTTP/Webhook RPC 通信（`RemoteStore`/`RemoteEventBus`/`RemoteExecutor`/`RemoteTelemetryRecorder`）、默认 Fail-Closed 内部鉴权、5xx 传输错误快照隔离、多阶段零依赖 `Dockerfile` 与 `docker-compose.yml` 编排，通过六服务全链路自愈与 3 次熔断集成测试及独立子 agent 审查与 14 项修复 | `✅ 已完成` |
| `2026-12-09` | `P3-03` | 实现 `PostgresAdvisoryLocker`（SHA-256 折叠锁 ID、取消上下文安全解锁）与纯 Go MIT RESP2 多节点 `RedisRedlock`（并发多数派抢占、失败自动回滚）、1440 分钟分桶 + `Reserve`/`Settle` 消解 TOCTOU 的 `BudgetGuard`、OpenAI/Anthropic 用量采集及 `policy.Engine` 告警限流去重，通过独立子 agent 审查与全部 11 项修复 | `✅ 已完成` |
| `2026-12-09` | `P3-04` | 实现跨重启持久化 VCR 库（URL Query 与敏感头脱敏落盘、写操作未命中 Fail-Closed）、`non_idempotent` 写工具确定性审批门禁、熔断路由 `Unquarantine` 人工解封（含防跨工具替换、鉴权兜底、先落盘后切换回滚保护与集群 `SandboxService` VCR Egress 注入），通过独立子 agent 审查与全部 15 项修复 | `✅ 已完成` |
| `2026-12-09` | `P3-05` | 升级零外链单文件控制台（纯原生前后缀优化 LCS 行级 Diff 与行号、纯 SVG Skill DAG 拓扑与环/缺失依赖告警、人工审批队列与可选目标哈希熔断解封、Admin Token 鉴权错误提示、防重复提交与离线双模同步），并通过独立子 agent 审查与全部 13 项修复，Phase 3 100% 收口 | `✅ 已完成` |
| `2026-12-19` | `P4-01` | 纯 Go 零依赖实现 Tier 2 `MicroVMExecutor` 与 `MicroVMDriver`（Firecracker 冷启动/温快照恢复 REST 客户端 + vsock 握手/流式 JSON RPC + Wasmtime WASI Fuel/内存/隔离目录执行器），完成 `config`/`loader`/`app`/`cluster`/`cli` 全量接线与 `BenchmarkMicroVMSnapshotRestore`（`0.64 ms/op`）验收，并通过独立子 agent 审查及全部 12 项修复 | `✅ 已完成` |
| `2026-12-19` | `P4-02` | 实现模式 C 企业 BYO Webhook HMAC-SHA256 双向签名验签（防重放时间戳偏斜与空密钥 Fail-Closed）、SSRF/重定向防护安全调度器、双向异步回调端（`POST /v1/policy/callback` 与鉴权 `GET /v1/policy/callbacks`）、企业微信/Slack/PagerDuty/通用 BYO 官方插件及 `config`/`app`/`cluster` 全量接线，并通过独立子 agent 审查（Zero High）及全部 15 项 Medium/Low 修复 | `✅ 已完成` |
| `2026-12-19` | `P4-03` | 纯 Go 实现多租户 Namespace 隔离、五角色最小权限 RBAC（SHA-256 + 常量时间 Token 校验、内存脱敏）、职责分离审批流（`approve_security_manifest` / `promote_write_tool` / `unquarantine`）及防篡改 SHA-256 哈希链审计日志与 NDJSON/CSV 安全导出，并通过独立子 agent 审查及全部 High/Medium/Low 安全修复 | `✅ 已完成` |
| `2026-12-19` | `P4-04` | 纯 Go 零依赖实现原生 OpenTelemetry Metrics/Traces（Prometheus 0.0.4 `/metrics` + OTLP/HTTP JSON 批量导出与失败回填 + W3C `traceparent` 中间件 + 高基数 DoS 防护），交付 Grafana 看板与 Prometheus 告警模板，并完成 `app`/`cluster` 全量实时 Gauge 与回滚 MTTR 指标接线，通过独立子 agent 审查及全部 14 项修复 | `✅ 已完成` |
| `2026-12-19` | `P4-05` | 交付生产级 Kubernetes Helm Chart（10 个模板文件，含 Chart.yaml/values.yaml 共 12 个文件）、GitHub Actions 跨平台五架构 Release 流水线、升级 `Makefile` 与混沌工程 SLO 压测报告（实测 `100.0000%` 可用性、`max rollback 612.6µs`），并通过独立子 agent 审查及全部 High/Medium/Low 安全与配置修复，Phase 4 (`v1.0.0` GA) 100% 收口 | `✅ 已完成` |
| `2026-12-19` | `Wave 1–3 加固` | 完成 `H1-01 ~ H1-10`、`H2-01 ~ H2-07`、`H3-01 ~ H3-08` 零信任鉴权/RBAC、PG Wire/SSRF/沙盒/AST、持久性与并发状态机全量加固，每轮均通过独立子 agent 安全审查与修复 | `✅ 已完成` |
| `2026-12-20` | `H4-01 ~ H4-03` | 三阶段 digest 固定 `Dockerfile`（`control-plane` Distroless + `runtime` Alpine，UID `65532`）、`evoregistry healthcheck` 子命令、Helm 按组件严格 `NetworkPolicy` 与全量接线、`docker-compose.yml` 双网隔离、`CoreService` OTLP 接线及 `release.yml` SHA 锁定与 Trivy/govulncheck 扫描 | `✅ 已完成` |
| `2026-12-20` | `H4-04` | 新增 7 个纯 Go 原生 Fuzzing 目标（`FuzzPGWireDecode`、`FuzzParseYAML`、`FuzzSchemaValidate`、`FuzzCanonicalJSON`、`FuzzEgressParse`、`FuzzRESPAndNATSLine`、`FuzzRESPDecode`），各 10 秒压测合计 ~456 万次执行零崩溃，并修复 `ExpandEnvString`/`splitAuthorityBranches` $O(N^2)$、`validateCanonicalInput` DAG 指数遍历、线协议盲预分配与分号查询串脱敏绕过 | `✅ 已完成` |
| `2026-12-20` | `H4-05 / H4-06` | 存储层可控时钟与 `ENOSPC`/短写故障注入（含 Windows/POSIX 分流回滚与 `tainted` 保护）、消除脆弱 `time.Sleep`、真实 Python 子进程混沌自愈回归、`/v1/health` 最小暴露、`Makefile` 跨 Shell 兼容与文档同步，全量语句覆盖率达 **`80.1%`**（`15,498 / 19,353 = 80.08%`），Wave 1–4 全部闭环 | `✅ 已完成` |
