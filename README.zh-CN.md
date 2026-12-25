<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/banner-light.svg" />
  <img alt="EvoRegistry — AI 原生多智能体工具资产治理与有界自愈基础设施" src="./docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

<p>
  <strong>面向生产级多智能体（Multi-Agent）时代的 <code>npm + Git + CI/CD</code> 控制面。</strong><br />
  不可变内容寻址账本 · 零信任三级沙盒执行 · 有界 3 次自愈闭环 · 原生 MCP 与 OpenTelemetry。
</p>

<p>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/release.yml"><img src="https://img.shields.io/badge/release-v1.0.0--GA-059669?style=flat-square&logo=github" alt="Release v1.0.0 GA" /></a>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/pages.yml"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-1664c0?style=flat-square&logo=githubpages&logoColor=white" alt="在线文档" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%20%7C%200%20外部依赖-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24 零依赖" />
  <img src="https://img.shields.io/badge/覆盖率-80.1%25-10b981?style=flat-square" alt="语句覆盖率 80.1%" />
  <img src="https://img.shields.io/badge/MCP-HTTP%20%7C%20SSE%20%7C%20Stdio-0284c7?style=flat-square" alt="MCP 原生" />
  <img src="https://img.shields.io/badge/OpenTelemetry-Prometheus%20%7C%20OTLP-8b5cf6?style=flat-square" alt="OpenTelemetry 原生" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
  <a href="https://m8ven.ai/mcp/mife-user-evoregistry-fd67zg?s=readme"><img src="https://m8ven.ai/badge/mcp/mife-user-evoregistry-fd67zg?v=4c1698590ad923e2a9ffcfdb9069fd1d" alt="M8ven Score" /></a>
</p>

<p>
  <a href="./README.md">English</a> ·
  <a href="./README.zh-CN.md"><strong>简体中文</strong></a> ·
  <a href="./README.ja.md">日本語</a>
</p>

<p>
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心架构">核心架构</a> ·
  <a href="./docs/manual/zh-CN/getting-started.md">使用手册</a> ·
  <a href="./docs/manual/zh-CN/api-and-mcp.md">API 与 MCP</a> ·
  <a href="./docs/manual/zh-CN/deployment-and-security.md">生产部署</a> ·
  <a href="https://mife-user.github.io/evoregistry/">文档站点</a>
</p>

</div>

---

## 为什么选择 EvoRegistry（智体工具舱）？

生产环境中的多智能体系统常面临传统包管理器无法解决的故障：上游 API 字段静默变更、LLM 生成的修复补丁试图越权扩张网络权限、错误版本直接污染 100% 线上流量、工具崩溃日志泄露敏感凭证。

**EvoRegistry** 以单个 **100% 纯 Go 1.24 标准库** 静态二进制（**零任何第三方外部依赖**）提供工具资产治理、零信任执行隔离与有界自治自愈的一体化基础设施：

| 核心能力 | 工程实现亮点 |
| :--- | :--- |
| **不可变供应链账本** | RFC 8785 Canonical JSON SHA-256 内容寻址制品、追加式签名证明（`Attestation`）与 `Transactional Outbox` 事务性发件箱重放。 |
| **无锁双层路由** | 基于 `atomic.Pointer` 的语义别名路由器，支持 `direct` / `shadow_mirror` / `canary_split` / `probation` / `quarantined_open` 五态切换与亚毫秒级原子回滚。 |
| **权限与契约双锁** | 严禁 `darwin` 角色篡改 `security_manifest`、`contract`、`side_effect_level` 与 `runtime_fingerprint`；内置隔离态 `python -I` AST 安全扫描（非 `dev` 默认 Fail-Closed）。 |
| **三级可插拔沙盒** | **Tier 0** 受限子进程（Python/Node）· **Tier 1** Docker/Podman 只读容器 · **Tier 2** Firecracker MicroVM / Wasmtime WASI。 |
| **有界自愈闭环（≤ 3 次）** | 递归 PII/凭证脱敏 → 崩溃现场抓包（VCR 桩化）→ 分布式锁（`Postgres Advisory` / `Redis Redlock`）→ `BudgetGuard` 成本封顶 → 最多 3 次失败刚性熔断。 |
| **原生 MCP 与 Skill DAG** | Streamable HTTP（`POST/GET/DELETE /mcp`）、传统 `GET /mcp/sse` 与 `mcp-stdio`（实时推送 `notifications/tools/list_changed`），以及带 JSONPath 映射的并发 `Skill` DAG 编排。 |
| **零依赖全自研底座** | 纯 Go 实现 PostgreSQL v3 线协议（SCRAM-SHA-256/TLS）、CRC32 `EmbeddedStore`、YAML 1.2 子集解析器、JSON Schema Draft 2020-12 校验器、NATS/Webhook 总线与 RESP2 Redlock。 |
| **多租户 RBAC 与可观测** | 多租户 Namespace 隔离、五角色最小权限 RBAC（职责分离 SoD）、防篡改 SHA-256 哈希链审计日志（NDJSON/CSV 导出）、Prometheus `/metrics`、OTLP/HTTP JSON 与 W3C `traceparent`。 |

> **开源协议与依赖合规红线**：本项目基于 **[MIT License](./LICENSE)** 开源。所有直接及传递依赖必须严格为**纯 MIT 协议**，否则一律采用纯 Go 标准库自研实现（当前 `go.mod` 保持 **100% 零第三方依赖**）。

---

## 核心架构

<p align="center">
  <img src="./docs/assets/architecture.svg" alt="EvoRegistry v4.0 四平面零信任架构图" width="100%" />
</p>

| 架构平面 | 核心包 | 职责说明 |
| :--- | :--- | :--- |
| **控制面 (Control Plane)** | `ledger` · `alias` · `policy` · `authz` | 不可变账本、Outbox 补偿中继、无锁语义别名路由器、BYO HMAC Webhook 策略路由、多租户 RBAC 与哈希链审计。 |
| **数据面 (Data Plane)** | `mcp` · `runtime` · `egress` · `netsec` | 原生 MCP 网关、三级执行器、并发 Skill DAG 编排引擎、透明 HTTP/HTTPS CONNECT 出向代理（SSRF/DNS Rebinding 阻断与 VCR 录制回放）。 |
| **验证面 (Verification Plane)** | `gateway` · `sandbox` · `schema` | 双锁安全审计网关、隔离态 Python AST 解析扫描、纯 Go JSON Schema Draft 2020-12 校验器与真实崩溃现场回放沙盒。 |
| **自治与可观测面** | `telemetry` · `darwin` · `observability` | 结构化 PII/凭证脱敏、O(1) LRU 滑动窗口 SLA 监控、3 次有界自愈引擎与 `BudgetGuard`、Prometheus `/metrics` 及 OTLP JSON 导出。 |

### 有界自愈状态机

```mermaid
stateDiagram-v2
    [*] --> direct: 工具注册并绑定别名 (@alias)
    direct --> SLA突破: 错误率 / 延迟突破滑动窗口阈值
    SLA突破 --> 现场快照: PII/凭证递归脱敏 + VCR 抓取
    现场快照 --> Darwin补丁: 分布式锁 + BudgetGuard (第 1..3 次)
    Darwin补丁 --> 双锁审计: 隔离态 Python AST + 权限/契约校验
    双锁审计 --> 沙盒回放: 回放崩溃现场（写操作未命中 VCR Fail-Closed）
    沙盒回放 --> probation: 通过 → 原子切流观察期
    沙盒回放 --> Darwin补丁: 失败（次数 < 3）
    双锁审计 --> Darwin补丁: 拦截（次数 < 3）
    Darwin补丁 --> quarantined_open: 达到上限（3/3）→ 刚性熔断
    probation --> direct: 观察窗口通过 → 晋升主版
    probation --> direct: 连续报错 → 毫秒级原子回滚
    quarantined_open --> direct: 人工解封（release_manager）
```

---

## 快速开始

### 1. 60 秒本地构建与运行（零外网依赖）

需要 **Go 1.24+**，无需下载任何第三方依赖即可离线完成编译、测试与启动。

```powershell
# 1. 静态检查
go vet ./...

# 2. 运行全部单元测试、竞态检测与端到端集成测试（Windows 推荐 -p 2）
go test -race -p 2 -count=1 ./...

# 3. 编译单一静态二进制
make build

# 4. 启动模式 A：一体化研发模式（内置可视化控制台）
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080
```

> Linux / macOS 下直接运行 `go test -race -count=1 ./...` 和 `./bin/evoregistry server --dev --addr 127.0.0.1:8080`。

启动后访问：
- **可视化控制台**：`http://127.0.0.1:8080/`（亦可直接双击打开 [`web/console/index.html`](./web/console/index.html) 离线演示）
- **健康检查**：`GET http://127.0.0.1:8080/v1/health`
- **MCP 端点**：`POST http://127.0.0.1:8080/mcp`（传统 SSE：`GET /mcp/sse`）
- **Prometheus 指标**：`GET http://127.0.0.1:8080/metrics`

### 2. 真实子进程 + 透明 Egress 代理 + 大模型自愈

```powershell
$env:OPENAI_API_KEY = "sk-..."   # 使用 Anthropic 时改为 ANTHROPIC_API_KEY
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080 `
  --executor subprocess `
  --egress-addr 127.0.0.1:0 `
  --llm-provider openai `
  --llm-model gpt-4o-mini
```

### 3. 挂载至 MCP 智能体（`mcp-stdio`）

```json
{
  "mcpServers": {
    "evoregistry": {
      "command": "/path/to/evoregistry",
      "args": ["mcp-stdio", "--executor", "subprocess", "--egress-addr", "127.0.0.1:0"]
    }
  }
}
```

### 4. 生产集群部署（Docker Compose / Helm）

```bash
# 模式 B：六微服务网络隔离部署（控制面 Distroless + 执行面 Alpine，非 root UID 65532）
export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"
docker compose -f deployments/docker-compose.yml up -d

# Kubernetes Helm Chart（含按组件 NetworkPolicy、HPA、PDB 与 ServiceMonitor）
helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry \
  --namespace evoregistry --create-namespace
```

> 完整生产配置、密钥管理与 RBAC 矩阵详见：[部署与安全加固手册](./docs/manual/zh-CN/deployment-and-security.md)。

---

## 多语言使用手册与文档中心

| 手册主题 | 简体中文 | English |
| :--- | :--- | :--- |
| **快速入门与端到端演练** | [getting-started.md](./docs/manual/zh-CN/getting-started.md) | [getting-started.md](./docs/manual/en/getting-started.md) |
| **CLI 参数、YAML 与环境变量** | [cli-and-config.md](./docs/manual/zh-CN/cli-and-config.md) | [cli-and-config.md](./docs/manual/en/cli-and-config.md) |
| **REST API、MCP 与事件目录** | [api-and-mcp.md](./docs/manual/zh-CN/api-and-mcp.md) | [api-and-mcp.md](./docs/manual/en/api-and-mcp.md) |
| **部署模式、RBAC 与安全实践** | [deployment-and-security.md](./docs/manual/zh-CN/deployment-and-security.md) | [deployment-and-security.md](./docs/manual/en/deployment-and-security.md) |

### 核心工程与审计文档

- [项目全景路线图与任务进度总表](./docs/roadmap.md) — Phase 0 (`v0.0.1-skeleton`) 至 Phase 4 (`v1.0.0` GA)
- [MySQL 级安全审查与加固计划](./docs/mysql_grade_audit_and_hardening_plan.md) — Wave 1–4（`H1-01 ~ H4-06` 全部闭环）
- [混沌工程与 SLO 单机基准压测报告](./docs/chaos_slo_report.md) — 原始测试记录与基准口径说明
- [v4.0 架构重构报告](./docs/architecture_v4_redesign.md) · [MVP 计划书](./docs/mvp_implementation_plan.md) · [原始 PRD](./docs/evoregistry_v0.0.1_prd.md)
- [更新日志](./CHANGELOG.md) · [贡献指南](./CONTRIBUTING.md) · [安全策略](./SECURITY.md)

---

## CLI 子命令速览

单一静态二进制同时覆盖研发一体化、MCP Stdio 与六微服务拆分部署：

```text
evoregistry server       # 模式 A：单进程全组件 + 内嵌控制台 + MCP HTTP/SSE
evoregistry mcp-stdio    # 标准 MCP JSON-RPC 2.0 Stdio 传输模式
evoregistry core         # 模式 B：控制面账本、路由、RBAC、Outbox 与审批流
evoregistry runtime      # 模式 B：受控工具执行池 + 透明出向代理
evoregistry gateway      # 模式 B：双锁安全审计 + 隔离态 Python AST 扫描
evoregistry sandbox      # 模式 B：崩溃现场回放沙盒驱动（subprocess/container/microvm）
evoregistry telemetry    # 模式 B：PII 脱敏 + O(1) LRU 滑动窗口 SLA 监控
evoregistry worker       # 模式 B：有界 Darwin 自愈引擎（最多 3 次尝试）
evoregistry healthcheck  # 兼容零 Shell Distroless 镜像的 HTTP 健康检查
evoregistry version      # 打印构建版本信息
```

---

## 基准压测与质量指标

基于 **Windows amd64 / Go 1.24.0 / Intel Core i7-13650HX** 实测（原始输出与口径见 [chaos_slo_report.md](./docs/chaos_slo_report.md)）：

| 指标 | GA 目标 | 实测结果 | 基准口径 |
| :--- | :--- | :--- | :--- |
| 路由可用性 SLA | `>= 99.99%` | **`100.0000%`** (`32,000 / 32,000`) | 单机内存态 `atomic.Pointer` |
| 路由解析延迟 (`P99`) | `< 1 ms` | **`p50=0s, p99=0s, max=618.2µs`** | 单机内存态 |
| 即时回滚 MTTR (100 次) | `< 500 ms` | **`avg=6.126µs, max=612.6µs`** | 单机内存态 |
| MicroVM 温快照恢复调度 | `< 500 ms` | **`0.64 ms/op`** (`639,856 ns/op`) | 本地 REST/vsock 桩基准（非 Linux KVM） |
| 真实 Python 子进程故障自愈 | 自动切流 | **`967.6 ms` 端到端** | 真实 `python -I`（2 次崩溃 → AST → 回放 → `probation`） |
| 并发审计链完整性 | `verified=true` | **`true`** (`107` 条记录) | 多租户生产 RBAC 模式 |
| 全量语句覆盖率 | `>= 80%` | **`80.1%`** (`15,498 / 19,353`) | 全仓竞态测试覆盖率 |
| 原生 Go Fuzzing 目标 | 零崩溃 | **7 / 7 通过** | PGWire、YAML、Schema、Canonical JSON、Egress、NATS/RESP、Darwin RESP |

> **口径透明声明**：`BenchmarkMicroVMSnapshotRestore` 仅测量控制面调度开销（本地 mock HTTP/vsock 桩），不包含真实 Linux `/dev/kvm` 内核页表映射耗时；生产 KVM 基准请在具备 `/dev/kvm` 的宿主上独立验收。

---

## 目录结构

```text
Evoregistry/
├── cmd/evoregistry/         # 多模式 CLI 入口（server / mcp-stdio / 6 微服务 / healthcheck）
├── pkg/
│   ├── api/v1/              # 公共契约 DTO (ToolArtifact, SkillSpec, AliasRoute, Attestation...)
│   └── cloudevents/         # CloudEvents v1.0 信封与 13 类统一事件常量
├── internal/
│   ├── alias/               # atomic.Pointer 无锁双层寻址路由器
│   ├── app/                 # 全组件组装器、REST/MCP 服务、混沌 SLO 与 RBAC 测试
│   ├── authz/               # 多租户 Namespace、五角色 RBAC 与 SHA-256 哈希链审计
│   ├── cluster/             # 六微服务 HTTP/Webhook RPC 服务端与远程适配器
│   ├── config/              # 纯 Go YAML 1.2 子集解析器与环境变量展开
│   ├── darwin/              # 有界自愈引擎、分布式锁（Advisory/Redlock）与 BudgetGuard
│   ├── egress/              # 透明 HTTP/CONNECT 出向代理、SSRF 防护与 VCR 桩
│   ├── events/              # EventBus 抽象（Memory / NATS Core & JetStream / Webhook）
│   ├── gateway/             # 双锁安全审计网关与隔离态 Python AST 扫描
│   ├── hash/                # RFC 8785 Canonical JSON 与 SHA-256 哈希
│   ├── ledger/              # 核心不可变账本与 Transactional Outbox 中继
│   ├── mcp/                 # 原生 MCP JSON-RPC 2.0 服务（Streamable HTTP / SSE / Stdio）
│   ├── model/               # 三维解耦状态机与双锁规则
│   ├── netsec/              # 零信任 IP/CIDR 封禁与 DNS Rebinding 安全拨号器
│   ├── observability/       # Prometheus /metrics、OTLP/HTTP JSON 与 W3C TraceContext
│   ├── policy/              # BYO 企业 Webhook 策略引擎（企微 / Slack / PagerDuty / 通用）
│   ├── runtime/             # Tier 0/1/2 执行器与 Skill DAG 并发编排引擎
│   ├── sandbox/             # 阅后即焚崩溃回放沙盒驱动
│   ├── schema/              # 纯 Go JSON Schema Draft 2020-12 校验器
│   ├── store/               # Memory+WAL、CRC32 EmbeddedStore、SQLStore 与 pgwire 驱动
│   └── telemetry/           # 递归 PII/凭证脱敏与 O(1) LRU 滑动窗口 SLA 监控
├── web/console/             # 零外链单文件内嵌控制台（LCS Diff 与纯 SVG Skill DAG）
├── configs/                 # dev / prod / BYO registry-policy YAML 模板
├── deployments/             # docker-compose.yml、Helm Chart、Grafana 看板与 Prometheus 告警
├── docs/
│   ├── assets/              # 产品 Logo、亮/暗主题 Banner 与四平面架构 SVG
│   ├── manual/{en,zh-CN}/   # 多语言完整使用与运维手册
│   └── *.md                 # PRD、架构重构、MVP 计划、Roadmap、安全审计与混沌压测报告
├── scripts/build_pages.go   # 零依赖纯 Go GitHub Pages 静态文档门户构建器
└── .github/workflows/       # 五架构 Release 流水线（govulncheck/Trivy）与 GitHub Pages CI/CD
```

---

## 参与贡献、安全与开源协议

- **参与贡献**：请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)，提交 PR 前须满足纯 MIT 零第三方依赖原则并通过 `go vet ./...`、`go test -race -count=1 ./...` 与 `make fuzz`。
- **安全披露**：请参阅 [SECURITY.md](./SECURITY.md)。非 `--dev` 模式下系统默认采用 **Fail-Closed** 鉴权与静态分析策略。
- **开源协议**：[MIT License](./LICENSE) © 2026 EvoRegistry Contributors。
