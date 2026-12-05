# EvoRegistry v4.0 架构深度评估、重构设计蓝图与技术栈选型报告

**文档版本**：v4.0.0-Arch  
**基线输入**：[evoregistry_v0.0.1_prd.md](file:///D:/vscode/AI/Evoregistry/docs/evoregistry_v0.0.1_prd.md)（v3.1 PRD）  
**定位**：AI 原生多智能体工具资产治理、零信任执行与有界自愈演进基础设施

---

## 1. 原版 PRD (v3.1) 深度评估与六大核心架构缺陷诊断

### 1.1 原版架构值得保留的四大核心基因
1. **双层寻址模型（Content-Addressed Hash + Semantic Alias）**：底层通过 `sha256(Code + Env + Security + Contract)` 锁定执行确定性，顶层通过 `tool:name@stable` 语义指针屏蔽版本演进，使 Agent Prompt 彻底与底层脚本实现解耦。
2. **基于真实案发现场的验证哲学（Forensic Traffic Replay）**：摒弃 LLM 自己造测试数据自测的“伪闭环”，要求使用真实线上崩溃现场（脱敏后的 Input Payload + 外部 API 报错上下文）在隔离沙盒中回放验证。
3. **有界自治与刚性熔断红线（Bounded Autonomy）**：限定单次故障链路最多重试 3 次，连续失败或上线秒崩立即转入 `quarantined` 人工接管，防止 Token 黑洞与故障循环。
4. **单二进制渐进式部署体验（Single Binary, Multiple Modes）**：同一静态二进制同时支撑 `--dev` 本地单进程、生产微服务拆分以及企业 BYO Webhook 替换。

---

### 1.2 深度诊断：原版 v3.1 必须重构的六大深水区工程缺陷

在将 v3.1 蓝图落地为可运行的生产架构时，存在六个结构性矛盾与安全盲区：

#### 缺陷一：生产执行数据面（Production Runtime Data Plane）缺失悖论
- **原版现状**：PRD 第 1.1 与 4.1 节严格要求 `EvoRegistry Core` “零代码执行、零扫描、零健康度计算”，而第 4.3 节 `CI/CD Sandbox Runner` 被定位为“测试阶段阅后即焚试车场”。
- **结构性矛盾**：
  1. 当外部 Agent 通过 MCP `tools/call` 调用 `tool:search_financial_report@stable` 时，源码存储在 `Tool.payload.source_code` 中，究竟**由哪个组件在生产环境实例化并执行该代码**？
  2. `Skill`（第 3.2 节）定义了多节点有向无环图（DAG）与 JSONPath 数据映射，Core 不执行代码，**谁负责生产期的 DAG 拓扑并发调度**？
  3. Telemetry（第 4.4 节）宣称可捕获工具执行时访问第三方 API 的真实 HTTP Status Code 与 4xx/5xx Response Body（`http_exchange`），若无统一的生产执行运行时与出向代理网关，根本无法在不侵入业务脚本的前提下捕获外联报文。
- **v4.0 重构方案**：明确拆分**控制面（Control Plane）**与**数据面（Data Plane）**，新增独立的 **`Runtime Execution Pool & Skill DAG Engine`** 与 **`Unified Controlled Egress Proxy`**，生产执行与 CI 回放共享同一套运行时能力契约。

#### 缺陷二：主版本已坏死场景下的“95% / 5% 灰度死锁”悖论
- **原版现状**：PRD 第 5.3 节规定，每当 `v1 (sha256:AAA)` 演化出修复版 `v2 (sha256:BBB)` 进入 `active` 后，Core 必须保持 `@stable` 主指针 95% 流量继续发往 `AAA`，仅将 5% 流量发往 `BBB`，直到 `BBB` 收集满 `>= 50` 次真实调用后再切换。
- **灾难性后果**：当上游第三方 API 发生破坏性变更（如 `annual_revenue` 改名为 `total_revenue_usd`）导致线上 `AAA` **100% 崩溃（已降级为 `deprecated`）且不存在历史健康 `fallback_hash`** 时，若仍强制保留 95% 流量在坏死的 `AAA` 上，为了凑齐 `BBB` 的 50 次观测样本，系统必须承受总计 **1,000 次请求（其中 950 次生产调用必然崩溃）** 才能完成晋升！
- **v4.0 重构方案**：建立**场景感知的四态路由策略（Context-Aware Routing Modes）**：
  - **场景 A（主版本健康的主动升级）**：`read_only` 工具优先启用 **异步影子镜像 (`shadow_mirror`)**（主流量 100% 返回 `AAA`，后台异步镜像 5% 至 `BBB` 零业务风险）；写操作工具采用 **95%/5% 金丝雀分流 (`canary_split`)** 并支持失败透明回退。
  - **场景 B（主版本已降级，但存在健康 `fallback_hash`）**：Core 在 `< 1ms` 内原子切回 `fallback_hash` 恢复业务，再以 `fallback_hash` 为主指针向 `BBB` 执行 5% 灰度。
  - **场景 C（主版本已降级且无任何健康历史版本）**：`BBB` 在通过真实崩溃流量沙盒回放后，直接进入 **紧急观察晋升态 (`probation`)** —— 承接 100% 流量但挂载极敏熔断跳闸器（前 20 次请求或 60s 内只要连续报错即瞬间熔断转入 `quarantined_open`），既立即止血又不牺牲安全护栏。

#### 缺陷三：Darwin 越权篡改安全清单漏洞与纯静态 AST 的“伪零信任”幻觉
- **原版现状**：PRD 第 4.2 节增设了 Schema Lock 防止大模型破坏输入输出契约，但**未限制 Darwin Worker 修改 `security_manifest`、`side_effect_level` 或 `runtime_fingerprint`**；同时依赖源码 AST 与 URL 正则字面量扫描拦截外联。
- **安全后果**：
  1. **权限提升漏洞**：当修复代码需要访问未授权域名或绕过白名单时，LLM 可直接在新提交的 `draft` JSON 中将 `egress_allowlist` 改为 `".*"` 或将 `side_effect_level` 降级为 `read_only`，从而绕过安全门禁。
  2. **静态绕过与误报**：动态语言通过字符串拼接（如 `f"https://{host}/..."`）或 `getattr(__builtins__, ...)` 极易绕过静态扫描，而合法拼接域名又会产生高误报。
- **v4.0 重构方案**：
  1. 引入 **权限与契约双锁（Privilege & Contract Dual-Lock）**：严格校验提交者角色（`ActorRole`）。当角色为 `darwin` 时，**只允许变更 `payload.source_code`**，`security_manifest`、`contract.schema_fingerprint`、`side_effect_level`、`runtime_fingerprint` 必须与 `parent_hash` 保持严格一致，任何篡改立即在网关被硬拒绝。
  2. 确立**纵深防御边界**：静态分析定位为 **L1 快速启发式门禁**（毫秒级拦截明显高危调用并给 LLM 明确反馈）；真正的 **L2 零信任边界** 落在 **统一受控出向代理（Controlled Egress Proxy）+ 运行时隔离驱动**，所有出向 HTTP/HTTPS 请求在网络层按 `egress_allowlist` 实时强校验，一石三鸟同时完成白名单管控、4xx/5xx 现场抓包与非只读工具的 VCR 录制回放。

#### 缺陷四：三维状态机耦合混乱（制品哈希 vs 演化会话 vs 路由指针）
- **原版现状**：PRD 第 5.1/5.2 节将 `attempt_count` 绑定在不可变 `content_hash` 上，并定义 `pending_audit -> draft (新哈希)` 的跃迁，逻辑上自相矛盾（旧哈希不可变，无法“跃迁为新哈希”）。
- **v4.0 重构方案**：彻底解耦为**三维独立状态机**：
  1. **制品状态机 (`ArtifactState`)**：单个 `content_hash` 严格单向演进，审计失败进入不可逆终态 `audit_rejected`，沙盒失败进入终态 `test_failed`，所有准入结果以不可篡改的 `Attestation` 签名证明追加存证。
  2. **演化工单状态机 (`EvolutionRunState`)**：按 `(tool_name, parent_hash, error_signature)` 唯一建单，承载分布式演化互斥锁与 `attempt_count (1..3)`，关联每次尝试生成的候选哈希列表，累计 3 次失败后将工单置为 `quarantined`。
  3. **路由状态机 (`RouteMode`)**：独立管理 `@Alias` 指向、`PrimaryHash` / `CandidateHash` / `FallbackHash` 与流量策略，支持无锁原子切换。

#### 缺陷五：双写一致性风险与 CloudEvents 命名分裂
- **原版现状**：第 4 章架构图、4.4.3、5.2、6.1 节中事件名存在多套命名（`threshold_breached` / `evolution_requested` / `degraded` 等）；且数据库状态更新与事件发送之间缺乏事务保障，进程崩溃会导致状态机永久卡死在 `draft` 或 `testing`。
- **v4.0 重构方案**：统一标准化 CloudEvents v1.0 命名体系 `io.evoregistry.<domain>.<event>.v1`，在 Core 存储层引入 **事务性发件箱（Transactional Outbox）**，确保状态变更与事件入队同事务提交。

#### 缺陷六：Firecracker 强绑定破坏跨平台本地研发体验
- **原版现状**：Sandbox Runner 强依赖 Linux KVM/Firecracker，导致 Windows 与 macOS 开发者无法一键运行 `evoregistry server --dev`。
- **v4.0 重构方案**：抽象三级可插拔隔离驱动接口 **`SandboxDriver`**：
  - **Tier 0 (`local-subprocess`)**：跨平台（Windows/macOS/Linux）零依赖受限子进程 + 本地受控 Egress 代理，开箱支撑 `--dev` 与 MVP 验证；
  - **Tier 1 (`container`)**：Docker / Rootless Podman 容器 + 隔离网络命名空间；
  - **Tier 2 (`microvm`)**：Linux 生产级 Firecracker / gVisor / Wasmtime 强隔离微虚拟机。

---

## 2. EvoRegistry v4.0 重构架构蓝图（四平面六组件模型）

### 2.1 系统全景架构图

```mermaid
flowchart TB
    subgraph Clients["外部智能体与客户端"]
        Agent["External Agent Cluster<br/>(Prompt 仅绑定 tool:xxx@stable)"]
        Ops["运维控制台 / 企业告警<br/>(Web Console / Slack / 企微)"]
    end

    subgraph DataPlane["数据面 (Data Plane)"]
        MCP["MCP Transparent Gateway<br/>(Stdio / Streamable HTTP / SSE)"]
        Runtime["Runtime Execution Pool<br/>& Skill DAG Orchestrator"]
        Egress["Unified Controlled Egress Proxy<br/>(白名单强控 / 4xx-5xx抓包 / VCR桩化)"]
    end

    subgraph ControlPlane["控制面 (Control Plane)"]
        Router["Lock-Free Alias Router<br/>(atomic.Pointer 零锁读路径)"]
        Core["EvoRegistry Ledger Core<br/>(不可变制品仓 + Attestation + Outbox)"]
        Policy["BYO Policy Engine<br/>(registry-policy Webhook 路由)"]
    end

    subgraph VerifyPlane["验证面 (Verification Plane)"]
        Gateway["Dual-Lock Security Gateway<br/>(权限/契约双锁 + 分层静态扫描)"]
        Sandbox["Pluggable Sandbox Runner<br/>(Tier0 进程 / Tier1 容器 / Tier2 MicroVM)"]
    end

    subgraph AutonomyPlane["自治与治理面 (Autonomy & Governance Plane)"]
        Telemetry["Telemetry Forensic Engine<br/>(PII 脱敏 + 滑动窗口 SLA + 极敏熔断)"]
        Darwin["Darwin Evolution Orchestrator<br/>(演化互斥锁 + 3次有界 LLM 修复)"]
    end

    Agent -->|"1. MCP tools/call (@Alias)"| MCP
    MCP -->|"2. O(1) 无锁解析"| Router
    MCP -->|"3. 执行 Tool / Skill DAG"| Runtime
    Runtime -->|"4. 受控出向请求"| Egress
    Egress -.->|"5. 异常报文 & 执行日志"| Telemetry
    MCP -.->|"异步执行遥测"| Telemetry

    Telemetry -->|"6. 跌破 SLA / 秒崩熔断"| Core
    Telemetry -->|"7. 脱敏 CrashSnapshot"| Darwin
    Darwin -->|"8. 提交候选 draft"| Core
    Core -->|"9. CloudEvent: draft_created"| Gateway
    Gateway -->|"10. 双锁 & 静态审计通过"| Core
    Core -->|"11. CloudEvent: audit_passed"| Sandbox
    Sandbox -->|"经由 Egress/VCR 回放真实崩溃"| Egress
    Sandbox -->|"12. 沙盒验签通过 -> active"| Core
    Core -->|"13. 更新路由策略"| Router
    Core -->|"14. 熔断/自定义事件"| Policy
    Policy --> Ops
    Core --> Ops
```

### 2.2 四大平面核心职责边界

| 架构平面 | 核心组件 | 核心职责与设计原则 | 关键性能/安全指标 |
| :--- | :--- | :--- | :--- |
| **控制面 (Control Plane)** | **Ledger Core** + **Lock-Free Alias Router** + **Policy Engine** | 维护不可变 `ToolArtifact` 内容寻址账本、签名 `Attestation` 链与 `Transactional Outbox`；维护 `atomic.Pointer` 零锁内存路由快照，负责四态灰度编排与毫秒级回滚。严格做到**不执行用户代码、不调用 LLM**。 | 路由寻址 `P99 < 1ms`（内存读 `< 50μs`）；回滚 `< 50ms`；常驻内存 `< 64MB`。 |
| **数据面 (Data Plane)** | **MCP Transparent Gateway** + **Runtime Pool / Skill DAG** + **Controlled Egress Proxy** | 对外暴露标准 MCP JSON-RPC 2.0（支持 `Stdio` 与 `Streamable HTTP`）；执行原子 Tool 与多节点 Skill DAG；所有出向网络强制经由受控代理执行实时白名单校验、失败响应体抓包与非只读工具 VCR 桩化。 | 代理转发开销 `< 3ms`；`notifications/tools/list_changed` 自动推送。 |
| **验证面 (Verification Plane)** | **Dual-Lock Security Gateway** + **Pluggable Sandbox Runner** | 网关强制执行 Darwin 权限/契约双锁及高危调用静态扫描；沙盒拉取脱敏后的真实 `ForensicSnapshot` 进行流量回放，校验退出码、超时上限与输出 Schema 契约。 | 静态扫描 `< 100ms`；支持 Tier 0/1/2 三级跨平台隔离驱动。 |
| **自治与治理面 (Autonomy Plane)** | **Telemetry Forensic Engine** + **Darwin Evolution Orchestrator** | 结构化清洗 PII 与敏感凭证；滑动窗口计算 SLA 并监控 `probation`/`canary` 极敏熔断；基于 `(tool_name, parent_hash, error_sig)` 加演化互斥锁并附带审计/沙盒反馈驱动最多 3 次 LLM 自动修复。 | 脱敏零漏放敏感凭证；防并发造物风暴；单次自愈闭环 `P90 < 45s`。 |

---

## 3. 重构后的三维状态机与统一 CloudEvents v1.0 契约

### 3.1 制品状态机 (`ArtifactState`)

```mermaid
stateDiagram-v2
    [*] --> draft: 提交新 content_hash
    draft --> pending_audit: Outbox 自动触发审计
    pending_audit --> audit_rejected: 权限双锁 / AST / 白名单不通过
    pending_audit --> testing: 静态审计签名通过
    testing --> test_failed: 真实崩溃回放失败 / 超时 / 输出违约
    testing --> active: 沙盒回放通过并签发 Attestation
    active --> deprecated: 线上滑动窗口跌破 SLA
    active --> quarantined: 灰度/观察期秒级连续崩溃
    audit_rejected --> [*]
    test_failed --> [*]
    quarantined --> [*]
```

### 3.2 演化工单状态机 (`EvolutionRunState`) 与路由决策规则

```mermaid
stateDiagram-v2
    [*] --> open: Telemetry 捕获 SLA 跌破并加演化互斥锁
    open --> mutating: Darwin 组装脱敏现场 Prompt (Attempt 1)
    mutating --> verifying: 提交候选 draft 等待双锁审计与沙盒回放
    verifying --> mutating: 审计驳回或回放失败且 Attempt < 3 (携带错误反馈)
    verifying --> promoted: 沙盒通过且路由观察期达标
    verifying --> quarantined: 连续 3 次失败 (Attempt == 3) 或观察期秒崩
    promoted --> [*]
    quarantined --> [*]: 发送人工接管告警并释放锁(进入冷却期)
```

### 3.3 统一规范化 CloudEvents v1.0 事件目录

所有跨组件异步通信及企业 Webhook 统一遵循以下命名空间规范 `io.evoregistry.<domain>.<event>.v1`：

| 标准事件类型 (`type`) | 生产方 | 消费方 | 核心载荷 (`data`) |
| :--- | :--- | :--- | :--- |
| `io.evoregistry.artifact.draft_created.v1` | `core` | `gateway`, `policy` | `tool_name`, `content_hash`, `parent_hash`, `actor_role`, `run_id` |
| `io.evoregistry.artifact.audit_passed.v1` | `gateway` | `core`, `sandbox`, `policy` | `content_hash`, `run_id`, `attestation_id`, `checks_passed` |
| `io.evoregistry.artifact.audit_rejected.v1` | `gateway` | `core`, `darwin` | `content_hash`, `run_id`, `violations[]`（精确规则与原因反馈） |
| `io.evoregistry.artifact.test_passed.v1` | `sandbox` | `core`, `router` | `content_hash`, `run_id`, `replay_count`, `duration_ms` |
| `io.evoregistry.artifact.test_failed.v1` | `sandbox` | `core`, `darwin` | `content_hash`, `run_id`, `stderr_tail`, `contract_errors[]` |
| `io.evoregistry.telemetry.sla_breached.v1` | `telemetry` | `core`, `darwin` | `tool_name`, `failed_hash`, `error_signature`, `snapshot_id`, `success_rate` |
| `io.evoregistry.route.promoted.v1` | `core` | `mcp`, `policy` | `alias_uri`, `new_primary_hash`, `fallback_hash`, `mode` |
| `io.evoregistry.route.rolled_back.v1` | `core` | `mcp`, `policy` | `alias_uri`, `rolled_back_hash`, `restored_hash`, `reason` |
| `io.evoregistry.evolution.quarantined.v1` | `core` / `darwin` | `policy` (企微/Slack/PagerDuty) | `tool_name`, `run_id`, `attempt_count`, `last_error`, `snapshot_id` |

---

## 4. 技术栈选型深度对比与架构决策记录 (ADR)

### 4.1 候选技术栈六维量化评估

| 评估维度（权重） | 方案 A：Go 单二进制架构 ⭐ | 方案 B：Rust 微内核架构 | 方案 C：TypeScript / Node.js | 方案 D：Python (FastAPI) |
| :--- | :--- | :--- | :--- | :--- |
| **单一静态二进制与跨平台分发 (20%)** | **9.5/10**：原生交叉编译 `linux/darwin/windows`，单文件 10~20MB，`embed.FS` 直接打包控制台。 | **10/10**：极小体积单二进制，无运行时依赖。 | **5/10**：依赖 Node/Bun 运行时打包体积大（>80MB），系统调用控制弱。 | **3/10**：难以生成干净轻量单静态二进制，冷启动与依赖分发痛点大。 |
| **路由延迟与内存画像 (20%)** | **9/10**：`atomic.Pointer` 无锁读 `< 50μs`，常驻内存 `25~45MB`，远超 `P99 < 2ms` 与 `< 128MB` 目标。 | **10/10**：零 GC 抖动，内存 `< 15MB`。 | **6/10**：V8 堆内存基线偏高（>80MB），GC 易产生尾延迟抖动。 | **4/10**：GIL 与解释器开销导致高并发下 P99 延迟与内存不达标。 |
| **MCP 协议、透明 Egress 代理与高并发编排 (20%)** | **9.5/10**：标准库 `net/http` 与 goroutine 堪称编写代理、MCP 网关、DAG 并发调度的黄金标准。 | **8.5/10**：`Tokio/Hyper` 性能极高，但动态 JSON/代理中间件生命周期代码复杂度显著偏高。 | **8/10**：官方 MCP SDK 完善，但构建透明 HTTPS/VCR 拦截代理稳定性不如 Go。 | **6/10**：异步生态碎片化，不适合做高吞吐 L7 网关。 |
| **云原生生态契合度 (15%)** | **10/10**：Docker、K8s、Etcd、NATS、Traefik 同源语言，与企业运维栈天然无缝对接。 | **8/10**：与 Firecracker/Wasmtime 高度契合，但企业侧二次开发门槛较高。 | **6.5/10**：偏应用层，基础设施运维认可度低于 Go。 | **5/10**：偏算法/脚本层，非云原生网关首选。 |
| **多语言 AST 扫描与沙盒驱动集成 (10%)** | **8/10**：纯 Go 词法/规则引擎零依赖兜底 + 可插拔调用隔离态 `python -I` AST 或未来 Wasm/Ruff 插件。 | **9.5/10**：可直接静态链接 `ruff_python_parser` 与 `oxc` 实现纯内存多语言 AST。 | **7/10**：JS AST 友好，Python AST 仍需外部桥接。 | **7.5/10**：Python AST 原生友好，JS/其他语言需外接。 |
| **MVP 交付效率与团队可维护性 (15%)** | **9.5/10**：语法简洁、编译秒级、强类型接口清晰，单人或小团队 6 周即可交付生产级 MVP。 | **6/10**：复杂异步所有权与编译时长使 MVP 研发周期拉长至 2~3 倍。 | **9/10**：前后端同构开发极快。 | **8.5/10**：原型极快，但大型基础设施可维护性弱于静态强类型语言。 |
| **综合加权得分** | **9.30 / 10（首选采用）** | **8.75 / 10（远期插件化补充）** | **6.85 / 10** | **5.30 / 10** |

### 4.2 最终架构决策记录 (ADR-001)
- **核心底座**：选用 **Go (`1.24+`)** 构建单一可执行二进制 `evoregistry`，所有核心组件通过清晰的 Go Interface（`Store`、`EventBus`、`SandboxDriver`、`ToolExecutor`、`LLMProvider`）解耦。
- **零外部依赖 MVP 基线**：项目骨架与 `--dev` 本地研发模式仅依赖 Go 标准库（`net/http`、`crypto/sha256`、`encoding/json`、`sync/atomic`、`embed`、本地 JSONL WAL 存储与进程内总线），确保任何开发者克隆代码后**零外部环境、零网络下载即可在秒级完成编译、全量测试与本地体验**。
- **生产级可插拔升级路径**：
  - 存储引擎：`MemoryWALStore`（MVP / `--dev`）→ `SQLite`（单机持久化）→ `PostgreSQL + Redis/Etcd`（高可用集群）；
  - 事件总线：`MemoryBus`（`--dev`）→ `HTTP CloudEvents Webhook` / `NATS JetStream`（生产解耦）；
  - 安全隔离：`LocalSubprocessDriver`（跨平台 `--dev`）→ `Docker/Podman ContainerDriver` → `Firecracker / Wasmtime MicroVMDriver`（Linux 生产多租户）；
  - 可视化控制台：纯原生 HTML/CSS/JS 单文件控制台经由 `//go:embed` 内置打包进二进制，同时兼容 `file://` 直接离线演示。
