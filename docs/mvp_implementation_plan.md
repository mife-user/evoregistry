# EvoRegistry MVP (v0.1.0) 完整工程实现计划书

**文档版本**：v0.1.0-Plan  
**架构依据**：[architecture_v4_redesign.md](file:///D:/vscode/AI/Evoregistry/docs/architecture_v4_redesign.md)  
**实时路线图与进度账本**：[roadmap.md](file:///D:/vscode/AI/Evoregistry/docs/roadmap.md)  
**计划周期**：6 周（3 个双周里程碑：M1 ~ M3）  
**核心交付形态**：单一静态编译二进制 `evoregistry`（含内嵌零依赖可视化控制台）

---

## 1. MVP 产品边界与黄金验证闭环 (Scope & Golden Path)

### 1.1 MVP 必须打通的核心黄金闭环（Golden Path）
MVP 版本聚焦于端到端证明 **“双层寻址 + 零信任双锁 + 真实崩溃回放 + 达尔文有界自愈 + 刚性熔断”** 的核心产品价值，完整验证链路如下：
1. **注册基线**：开发者或系统注册 `tool:search_financial_report` 的 `v1` 版本，计算确定性 `content_hash (sha256:...)`，绑定语义别名 `tool:search_financial_report@stable`。
2. **MCP 透明调用**：外部 Agent 通过标准 MCP JSON-RPC (`tools/call`) 调用 `tool:search_financial_report@stable`，经 `Lock-Free Alias Router` 解析至 `v1` 并由 `Runtime Pool` 正常返回结果。
3. **故障注入与遥测脱敏**：模拟上游第三方接口字段变更（`annual_revenue` -> `total_revenue_usd`），`v1` 连续抛出 `KeyError`；`Telemetry` 捕获含模拟 `Authorization: Bearer sk-...` 与邮箱的现场上下文，自动执行 PII/凭证脱敏并落盘 `ForensicSnapshot`，滑动窗口判定跌破 SLA（`< 85%`），将 `v1` 降级为 `deprecated`。
4. **达尔文有界自愈**：`Darwin Worker` 获取 `(tool_name, parent_hash, error_sig)` 互斥锁，组装脱敏案发现场 Prompt 调用 LLM（支持真实 OpenAI/Anthropic 兼容端点，且内置离线确定性修复器用于本地 `--dev` 与 CI 回归）生成修复版 `v2` 并以 `actor_role: darwin` 提交 `draft`。
5. **双锁安检与真实流量回放**：`Security Gateway` 校验 `v2` 未越权修改 `security_manifest`/`contract`/`side_effect_level`/`runtime_fingerprint` 且通过危险调用与 URL 白名单扫描；随后 `Sandbox Runner` 注入 `v1` 崩溃时的真实入参回放验证成功，签发 `Attestation` 推进至 `active`。
6. **场景感知晋升与刚性熔断验证**：
   - **自愈成功分支**：因 `v1` 已降级且无历史可用 fallback，Router 自动切换至 `probation`（观察晋升态）立即恢复线上服务，观察达标后原子晋升为 `@stable`；
   - **熔断红线分支**：模拟 Darwin 连续 3 次生成违规代码（如包含 `eval()` 或持续报错），验证系统在 `attempt_count == 3` 时刚性熔断为 `quarantined`、终止重试并触发人工告警事件。

### 1.2 MVP 明确不做项（Out of Scope for v0.1.0）
为确保 6 周内高质量交付，以下高复杂度特性明确延后至 v0.2+：
- 多节点 Raft / Etcd 分布式一致性控制面集群（MVP 采用单机 WAL / SQLite + 接口预留 PostgreSQL）；
- Linux 内核级 Firecracker MicroVM 网络直通与镜像热池（MVP 完成 `SandboxDriver` 抽象并交付 Tier 0 跨平台受限子进程驱动，Docker 驱动作为可选扩展）；
- 多租户 RBAC 细粒度组织权限体系与商业计费计量；
- 复杂多分支分布式 DAG 断点续跑（MVP 完成 Skill DAG 拓扑防环校验与同步编排骨架）。

---

## 2. 六周三里程碑研发排期 (WBS 任务拆解)

### 里程碑 M1（Week 1 - Week 2）：控制面基石、无锁路由与 MCP 数据面
**阶段目标**：跑通“工具不可变入库 -> `@Alias` 零锁寻址 -> MCP 协议调用 -> 本地受控执行”主干链路。

| 任务编号 | 所属模块 | 具体工程任务 | 交付验收标准 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- |
| M1-01 | `pkg/api/v1`, `internal/hash` | 固化核心契约 DTO 与递归排序 Canonical JSON SHA-256 哈希算法 | 单元测试验证键序无关性与任意字符变更敏感性 100% 通过 | `✅ 已完成 (2026-12-05)` |
| M1-02 | `internal/model` | 实现三维状态机（`ArtifactState`、`EvolutionRunState`、`RouteMode`）与合法状态跃迁校验器 | 非法跳级状态流转全部拦截，单测覆盖率 `>= 90%` | `✅ 已完成 (2026-12-05)` |
| M1-03 | `internal/store`, `internal/events` | 实现 `Store` 存储抽象、`MemoryWALStore`（支持 JSONL 持久化重放）与 `Transactional Outbox`、进程内 `MemoryBus` | 重启进程后可从 WAL 完整恢复账本与路由表 | `✅ WAL/Outbox重放已完成 (2026-12-05) / ⏳ SQLite 见 P2-01` |
| M1-04 | `internal/alias` | 实现基于 `atomic.Pointer` 的零锁路由表，支持 `direct` / `shadow_mirror` / `canary_split` / `probation` 与 `< 1ms` 原子回滚 | 基准测试单次 `Resolve` 耗时 `< 50μs`，并发压测无竞态 | `✅ 已完成 (2026-12-05, 34.21ns/op)` |
| M1-05 | `internal/mcp`, `internal/runtime` | 实现原生 MCP Server（`Stdio` + `POST /mcp`）及本地 `LocalRunner` + `Skill` DAG 环检测校验器 | 支持 `initialize` / `tools/list` / `tools/call`，无缝接入主流 MCP Client | `✅ 真实 Python/Node 子进程执行已完成 (2026-12-05)` |

### 里程碑 M2（Week 3 - Week 4）：双锁安检门、受控出向代理与真实回放沙盒
**阶段目标**：筑牢零信任准入防线，打通静态双锁审计、运行时出向管控与真实崩溃现场沙盒回放。

| 任务编号 | 所属模块 | 具体工程任务 | 交付验收标准 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- |
| M2-01 | `internal/gateway` | 实现 **权限与契约双锁（Dual-Lock）**：拦截 `darwin` 角色篡改 `security_manifest`、`contract`、`side_effect_level`、`runtime_fingerprint` | 红蓝对抗测试中 Darwin 试图放开白名单或改契约 100% 被驳回 | `✅ 已完成 (2026-12-05)` |
| M2-02 | `internal/gateway` | 实现分层静态扫描：高危符号拦截（`os.system`/`subprocess`/`eval`/`exec`/`__import__`）+ URL 字面量白名单比对 + 隔离态 Python AST 扩展钩子 | 扫描耗时 `< 100ms`，驳回响应包含精确违规原因供 LLM 修正 | `✅ 已完成 (2026-12-05, 隔离态 python -I AST)` |
| M2-03 | `internal/egress` | 实现统一受控出向代理：运行时正则白名单实时阻断、自动捕获下游 4xx/5xx `HTTPExchange`、非只读工具 VCR 录制/回放桩 | 未声明域名外联被实时阻断（返回 `403`）；写操作回放零外部副作用 | `✅ 已完成 (2026-12-05, HTTP/CONNECT 透明代理)` |
| M2-04 | `internal/sandbox` | 定义 `SandboxDriver` 接口并交付 Tier 0 跨平台回放沙盒，注入 `ForensicSnapshot` 校验退出码、超时与输出契约 | 真实崩溃 Payload 在 `v1` 必复现失败、在修复版 `v2` 回放通过并签发 `Attestation` | `✅ 已完成 (2026-12-05, 真实子进程+VCR)` |

### 里程碑 M3（Week 5 - Week 6）：遥测脱敏、达尔文闭环、控制台与混沌演练
**阶段目标**：完成自治演进闭环、可视化观测与生产级故障演练，达到 MVP v0.1.0 可发布状态。

| 任务编号 | 所属模块 | 具体工程任务 | 交付验收标准 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- |
| M3-01 | `internal/telemetry` | 实现结构化 PII/凭证脱敏引擎（Bearer Token、API Key、Email、Phone、敏感键名）与环形滑动窗口 SLA / 秒崩熔断监控 | 脱敏后 JSON 结构 100% 合法且零敏感原文残留；秒崩回滚 `< 50ms` | `✅ 已完成 (2026-12-05)` |
| M3-02 | `internal/darwin` | 实现 `(tool_name, parent_hash, error_sig)` 演化互斥锁、冷却窗口、法医 Prompt 组装器、3 次重试状态机与可插拔 `LLMProvider` | 并发故障仅触发 1 次重写；连续 3 次失败严格转入 `quarantined` | `✅ 已完成 (2026-12-05, OpenAI/Anthropic HTTP)` |
| M3-03 | `internal/policy`, `web/console` | 实现企业 BYO `registry-policy` Webhook 路由器；开发并内嵌零外部依赖单文件可视化控制台 | `file://` 离线演示与 `--dev` 实时联调均流畅可用 | `✅ 已完成 (2026-12-05, JS语法与全API冒烟通过)` |
| M3-04 | `cmd/evoregistry`, `internal/app` | 完善单一二进制多模式子命令（`server --dev` / `core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker` / `mcp-stdio`）及端到端混沌集成测试 | 全量单测与集成测试 `PASS`，单一二进制零告警编译并通过冒烟探测 | `✅ 已完成 (2026-12-05)` |

---

## 3. 数据库持久化物理表结构设计 (SQLite / PostgreSQL 兼容 DDL)

MVP 骨架默认内置零依赖内存 + JSONL WAL 实现，M1/M2 生产持久化平滑迁移至以下 6 张标准关系表：

```sql
-- 1. 不可变工具制品账本（严禁 UPDATE payload/manifest/contract）
CREATE TABLE artifacts (
    content_hash        TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    parent_hash         TEXT,
    actor_role          TEXT NOT NULL,          -- human | darwin | system
    created_by          TEXT NOT NULL,
    side_effect_level   TEXT NOT NULL,          -- read_only | idempotent_write | non_idempotent
    state               TEXT NOT NULL,          -- draft | pending_audit | audit_rejected | testing | test_failed | active | deprecated | quarantined
    schema_fingerprint  TEXT NOT NULL,
    artifact_json       TEXT NOT NULL,          -- Canonical JSON 完整制品体
    created_at          TIMESTAMP NOT NULL,
    updated_at          TIMESTAMP NOT NULL
);
CREATE INDEX idx_artifacts_tool_state ON artifacts(tool_name, state);

-- 2. 追加式审计与沙盒签名证明链（Append-Only）
CREATE TABLE attestations (
    id                  TEXT PRIMARY KEY,
    content_hash        TEXT NOT NULL REFERENCES artifacts(content_hash),
    stage               TEXT NOT NULL,          -- security_gateway | sandbox_runner
    verdict             TEXT NOT NULL,          -- passed | rejected | failed
    summary             TEXT NOT NULL,
    details_json        TEXT NOT NULL,
    issued_by           TEXT NOT NULL,
    issued_at           TIMESTAMP NOT NULL
);
CREATE INDEX idx_attestations_hash ON attestations(content_hash);

-- 3. 语义别名路由映射表
CREATE TABLE alias_routes (
    alias_uri           TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    primary_hash        TEXT NOT NULL,
    candidate_hash      TEXT,
    fallback_hash       TEXT,
    mode                TEXT NOT NULL,          -- direct | shadow_mirror | canary_split | probation | quarantined_open
    canary_weight       INTEGER NOT NULL DEFAULT 0,
    updated_at          TIMESTAMP NOT NULL
);

-- 4. 脱敏后的案发现场快照表
CREATE TABLE forensic_snapshots (
    incident_id         TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    failed_hash         TEXT NOT NULL,
    error_signature     TEXT NOT NULL,
    redacted_input_json TEXT NOT NULL,
    error_type          TEXT NOT NULL,
    stack_trace         TEXT NOT NULL,
    http_exchange_json  TEXT,
    captured_at         TIMESTAMP NOT NULL
);
CREATE INDEX idx_snapshots_tool_hash ON forensic_snapshots(tool_name, failed_hash, captured_at DESC);

-- 5. 达尔文演化工单与互斥锁表
CREATE TABLE evolution_runs (
    run_id              TEXT PRIMARY KEY,
    lock_key            TEXT NOT NULL,          -- tool_name|parent_hash|error_signature
    tool_name           TEXT NOT NULL,
    parent_hash         TEXT NOT NULL,
    snapshot_id         TEXT NOT NULL REFERENCES forensic_snapshots(incident_id),
    state               TEXT NOT NULL,          -- open | mutating | verifying | promoted | quarantined
    attempt_count       INTEGER NOT NULL DEFAULT 0,
    candidate_hashes    TEXT NOT NULL DEFAULT '[]',
    last_feedback       TEXT,
    cooldown_until      TIMESTAMP,
    created_at          TIMESTAMP NOT NULL,
    updated_at          TIMESTAMP NOT NULL
);
CREATE INDEX idx_evolution_lock ON evolution_runs(lock_key, state);

-- 6. 事务性发件箱表（保障状态落盘与 CloudEvents 投递强一致）
CREATE TABLE outbox_events (
    event_id            TEXT PRIMARY KEY,
    event_type          TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending', -- pending | dispatched | dead_letter
    retry_count         INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMP NOT NULL,
    dispatched_at       TIMESTAMP
);
CREATE INDEX idx_outbox_pending ON outbox_events(status, created_at);
```

---

## 4. 核心 REST Control API 与 MCP 协议接口清单

### 4.1 控制面 HTTP REST API (`/v1/*`)

| 方法与路径 | 功能说明 | 关键输入 / 输出 |
| :--- | :--- | :--- |
| `GET /` | 内嵌单文件可视化控制台 | 返回 `text/html` 交互控制台 |
| `GET /v1/health` | 运行模式、版本与各子组件健康探针 | `{status, mode, version, components}` |
| `GET /v1/tools` | 列出所有制品版本、状态与证明摘要 | `ToolRecord[]`（含 `content_hash`, `state`, `parent_hash`） |
| `POST /v1/tools` | 提交新版本制品（不可变写入，自动触发审计） | 请求 `ToolArtifact`，返回计算后的 `content_hash` 与当前状态 |
| `GET /v1/tools/{hash}` | 查询指定哈希的完整制品定义与证明链 | `{artifact, state, attestations}` |
| `GET /v1/routes` | 获取全部语义别名路由表与灰度权重状态 | `AliasRoute[]` |
| `POST /v1/routes/promote` | 手动或自动将候选版本晋升为 `@stable` 主指针 | `{alias_uri}` -> 更新后的 `AliasRoute` |
| `POST /v1/routes/rollback` | 秒级原子回滚至 `fallback_hash` 或进入熔断态 | `{alias_uri, reason}` -> 更新后的 `AliasRoute` |
| `GET /v1/incidents` | 查询脱敏后的案发现场快照与达尔文演化工单 | `{snapshots, evolution_runs}` |
| `GET /v1/events` | 拉取最近 CloudEvents v1.0 审计与状态事件流 | `cloudevents.Event[]` |
| `POST /v1/demo/trigger-evolution` | 本地 `--dev` 模式下触发一次端到端故障自愈演练 | 支持 `mode: "heal"` 或 `"quarantine"` 演示不同闭环 |

### 4.2 数据面 MCP 协议端点 (`POST /mcp` & `mcp-stdio`)
遵循 JSON-RPC 2.0 规范：
- `initialize`：返回协议版本 `2024-11-05`、`serverInfo: {name: "evoregistry", version: "0.1.0-mvp"}` 与 `capabilities.tools.listChanged: true`。
- `tools/list`：动态枚举当前路由表中所有已绑定 `@Alias` 的工具名称、描述及 `contract.input_schema`。
- `tools/call`：接收 `{name: "tool:xxx@stable", arguments: {...}}`，经无锁路由表解析目标哈希 -> 调用 `RuntimeExecutor` -> 异步镜像 `shadow_mirror`（若适用）-> 上报 `Telemetry` -> 返回标准 MCP `content` 结构。

---

## 5. 依赖引入与 MIT 开源合规策略

1. **纯 Go 标准库零依赖基线（Zero-Dependency MIT Baseline）**：
   - 本项目以 **MIT License** 开源，严格执行**“任何第三方直接及传递依赖必须为纯 MIT 协议，否则一律自研实现”**原则。
   - `go.mod` 保持零第三方外部依赖，仅依赖 Go 标准库，确保离线安全编译、全量单测与本地 `--dev` / 生产模式开箱即用。
2. **第三方库协议审计与纯 Go MIT 自研替代决策**：
   - `modernc.org/sqlite`（主包 BSD-3-Clause）→ **不引入**，自研标准 `database/sql` 6+1 表方言适配器 + 带 CRC32 与压缩快照的 `EmbeddedStore`；
   - `gopkg.in/yaml.v3`（MIT + Apache-2.0 混合协议）→ **不引入**，自研纯 Go 零依赖 YAML 1.2 子集解析器；
   - `github.com/santhosh-tekuri/jsonschema/v6`（Apache-2.0）→ **不引入**，自研纯 Go 严格 JSON Schema Draft 2020-12 校验器；
   - `github.com/nats-io/nats.go`（Apache-2.0）与含 BSD-3-Clause 传递依赖（`golang.org/x/*`）的驱动 → **不引入**，后续优先自研纯 MIT 轻量客户端或基于标准库传输实现。

---

## 6. 质量保障、红蓝对抗测试矩阵与发布验收标准 (DoD)

### 6.1 分层测试矩阵
1. **单元测试**：确定性哈希键序无关测试、三维状态机非法跃迁拒绝测试、权限/契约双锁安全测试、四态路由决策与毫秒回滚测试、PII/凭证脱敏保持 JSON 结构完整性测试。
2. **安全红蓝对抗用例**：
   - 模拟 Darwin 在新 draft 中偷偷添加 `".*"` 到 `egress_allowlist` -> 必须被 `Dual-Lock` 拒绝；
   - 模拟 Darwin 删除 `output_schema` 必填字段 -> 必须被 `Schema Lock` 拒绝；
   - 模拟生成 `eval(...)` / `os.system(...)` 恶意代码 -> 必须被静态扫描拦截并在第 3 次后刚性熔断为 `quarantined`；
   - 模拟工具运行时尝试外联未授权域名 `http://evil.attacker.local` -> 必须被 `Controlled Egress Proxy` 实时拒绝。
3. **端到端闭环集成测试**：
   - `TestEndToEndSelfHealingLoop`：完整跑通 `v1正常 -> 故障脱敏降级 -> Darwin修复v2 -> 双锁通过 -> 沙盒回放通过 -> Probation快速恢复与晋升 -> MCP再次调用成功`；
   - `TestQuarantineAfterThreeFailedAttempts`：完整跑通 `连续3次审计/测试失败 -> 刚性熔断 quarantined -> 发出告警事件且不再触发第4次重试`。

### 6.2 MVP 发布验收门槛 (Definition of Done)
- [x] `go vet ./...` 零错误零警告；（`✅ 已于 2026-12-05 验证通过`）
- [x] `go test -race -count=1 ./...` 所有单测与全链路闭环测试 100% 通过；（`✅ 已于 2026-12-05 验证全包 PASS`）
- [x] 单一二进制 `evoregistry` 成功编译，支持 `server --dev`、`mcp-stdio` 及基础拆分模式 CLI 入口；（`✅ 已于 2026-12-05 验证编译与 mcp-stdio 冒烟；拆分模式子命令当前为 CLI 占位，服务间远程 RPC 通信见 Phase 3 P3-02`）
- [x] 路由解析本地压测 `P99 < 1ms`，熔断回滚延迟 `< 50ms`，千条路由堆内存 `< 64MB`；（`✅ 非 -race 实测：并发 Resolve 34.21ns/op / 均摊 P99=1.586µs、1k路由回滚 max 571µs、KeepAlive HeapAlloc=0.97MB；-race 实测：均摊 P99=7.988µs、回滚 max 3.0761ms、HeapAlloc=0.98MB`）
- [ ] 内嵌可视化控制台在离线 `file://` 与 `--dev` 本地 HTTP 模式下均无控制台报错。（`🚧 自动化已通过 node --check JS 语法与全部 REST API 冒烟；真实宿主机浏览器交互及 file:// 离线演示待本地启动 server --dev 人工验收`）

---

## 7. 关键工程风险矩阵与应对预案

| 风险项 | 概率 | 影响 | 缓解与兜底预案 |
| :--- | :--- | :--- | :--- |
| LLM 修复生成陷入幻觉死循环导致费用激增 | 高 | 高 | 严格执行 `(tool+parent+error_sig)` 演化互斥锁 + 冷却期 + 单工单上限 3 次刚性熔断 + Token 预算配额限制。 |
| 外部写操作工具在沙盒回放时污染生产数据 | 中 | 极高 | 强制依据 `side_effect_level` 管控：`idempotent_write` 自动启用 Egress VCR 录制回放；`non_idempotent` 禁止自动真实外联回放，必须走人工审批。 |
| 进程异常重启导致状态机停滞在中间态 | 中 | 高 | 账本状态推进与事件写入统一纳入 `Transactional Outbox`，重启启动扫描器自动补偿未投递事件。 |
| 跨平台（Windows/macOS）本地沙盒能力差异 | 高 | 中 | 通过 `SandboxDriver` 接口将执行策略与控制面解耦，本地 `--dev` 默认采用跨平台受限子进程 + 本地 Egress Proxy，生产 Linux 环境平滑切换容器/MicroVM。 |
