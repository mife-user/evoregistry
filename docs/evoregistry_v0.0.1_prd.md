# EvoRegistry (智体工具舱) v3.1 架构评估分析与产品规格说明书 (PRD)

**文档版本**：v3.1.0-PRD  
**面向受众**：AI 基础设施架构师、Agent 平台研发团队、DevSecOps 工程师、技术产品经理  
**系统定位**：AI 原生的多智能体工具包元数据账本与版本路由中心（智能体时代的 `npm + Git + CI/CD`）

## 1. 架构深度评估与战略诊断 (Architecture Evaluation)

在对《智体工具舱 (EvoRegistry) 架构设计蓝图 v3.1》进行全面审视后，我们将从**核心架构优势**、**工程落地隐患（深水区挑战）**以及**v3.2 演进建议**三个维度给出客观的技术评估。

### 1.1 核心架构优势 (Architectural Strengths)

1. **控制面与执行面极致解耦（The Ledger Purist）**
   将 Core 严格收敛为“只管哈希账本与 Alias 路由映射，不执行代码、不做扫描、不算健康度”的轻量守护进程，避免了传统 Agent 平台控制面因沙盒逃逸或高负载计算导致全局雪崩的问题，使 Core 具备极高的并发吞吐与 SLA 保障能力。
2. **双层寻址模型彻底解决“Prompt 脆弱性”与“版本漂移”矛盾**
   底层基于 `sha256(Code + Env)` 的内容寻址保证了每次执行环境的严格可复现性（消灭了 SemVer 下偷偷覆盖 tag 的工程乱象）；顶层基于语义别名（如 `tool:search_web@stable`）的动态路由，使上层 Agent 无需修改 Prompt 即可无感享受底层工具的自动修复与平滑升级。
3. **基于“真实案发现场”的边界自治（Bounded Autonomy）**
   抛弃了 LLM 盲目自测（自己写代码、自己编 Mock 用例）的伪闭环，强制要求 CI/CD Sandbox Runner 使用 Telemetry 捕获的“上一次崩溃真实 Payload”进行流量回放（Traffic Replay），并配合“连续 3 次失败或上线秒崩即转入 `quarantined` 人工接管”的刚性熔断机制，在自动化演进与生产安全之间划出了清晰的工程红线。
4. **极具亲和力的开发者体验（Single Binary, Multiple Modes）**
   从 `evoregistry server --dev` 的单进程内存总线模式，平滑过渡到生产级 K8s 微服务模式与 BYO（自带企业插件）模式，大幅降低了开发者的本地调试心智负担与企业的渐进式采纳门槛。

### 1.2 潜在工程风险与架构盲区 (Critical Risks & Blind Spots)

在将该蓝图转化为生产级系统时，以下五个工程盲区必须在产品规格中予以补齐：

| 风险域 | 蓝图现状与盲区分析 | 生产环境潜在后果 | 架构补齐方案 (已纳入本 PRD) |
| :--- | :--- | :--- | :--- |
| **有状态流量回放的副作用 (Side-Effect Replay)** | 蓝图规定 Sandbox 直接回放“真实崩溃 Payload”。若该 Tool 是写操作（如发邮件、扣款、删库、调用第三方 POST 接口），回放测试将产生真实外部脏数据。 | 测试环境重复触发生产环境的外部写操作，造成资损或数据污染。 | 引入 **工具幂等性分级 (`SideEffectLevel`)** 与 **外部 Egress 录制/桩化网关 (VCR Proxy)**，对非只读工具自动拦截并回放录制好的 HTTP 响应。 |
| **Schema 契约漂移 (Schema Drift)** | Darwin Worker 在修复代码时，大模型极易顺手修改函数的入参或出参 JSON Schema 结构。 | 即使 Sandbox 回放通过，下游消费该 Tool 或 DAG 编排中的后续 Skill 节点也会因字段不兼容而大面积崩溃。 | 在 Security Gateway 增加 **Schema 兼容性门禁 (Schema Lock)**：自动自愈默认严禁破坏性修改 Input/Output Schema。 |
| **案发现场敏感数据泄露 (PII & Secrets in Telemetry)** | Telemetry 实时抓取真实 Payload 与 HTTP Body 并直接拼入 Prompt 发给外部大模型（Darwin Worker）。 | 用户的 API Key、个人隐私数据 (PII) 或企业机密通过 Prompt 泄露给外部 LLM 供应商。 | 在 Telemetry 与 Darwin Worker 之间强制增设 **数据脱敏流水线 (Data Redaction Pipeline)**，基于正则与 NER 剥离敏感字段与凭证。 |
| **MCP 协议长连接路由缓存 (MCP Schema Caching)** | MCP (Model Context Protocol) 客户端通常在会话初始化 (`tools/list`) 时拉取并缓存 Tool 定义。 | Core 切换 `@stable` 指针或做 5% 影子路由时，已建立长连接的 Agent 可能感知不到或出现 Schema 与路由目标不一致。 | 明确 Core 层的 **MCP 透明代理机制 (Transparent Call Proxy)** 与 `notifications/tools/list_changed` 推送策略。 |
| **并发造物风暴 (Darwin Stampede)** | 某高频 Tool 崩溃时，Telemetry 会在短时间内捕获数千次异常，若无去重锁，会瞬间触发数百个 Darwin Worker 并发重写同一个 Tool。 | Token 预算瞬间烧穿，且产生大量冲突的 `draft` 分支。 | 引入基于 **(Tool_Hash + Error_Signature)** 的分布式演化互斥锁 (Evolution Mutex) 与冷却窗口。 |

## 2. 产品全景与核心定位 (Product Overview)

### 2.1 产品定义
**EvoRegistry（智体工具舱）** 是一套面向多智能体（Multi-Agent）生产环境的工具资产治理、版本路由与自愈演进基础设施。它不直接承担常规业务算力，而是作为 Agent 与底层执行代码之间的**不可变账本（Immutable Ledger）+ 零信任安检门（Zero-Trust Gateway）+ 自治演化闭环（Autonomous CI/CD）**。

### 2.2 目标用户画像与核心价值

| 目标角色 | 核心痛点 | EvoRegistry 提供的核心价值 |
| :--- | :--- | :--- |
| **Agent 应用开发者** | 外部 API 改版或网页结构微调导致爬虫/工具脚本崩溃，需频繁手动改代码、发版、改 Prompt。 | 本地一行命令启动全套环境；线上工具故障由 Darwin Worker 自动抓包修复，Prompt 绑定 `@stable` 永不改动。 |
| **AI 平台架构师** | 多团队共用的数千个 Tool 版本混乱，缺乏统一寻址与编排规范，升级一个底层工具引发上层 Agent 级联雪崩。 | 内容寻址哈希 (`sha256`) + 语义别名 (`@Alias`) 双层隔离；原生暴露标准 MCP Server 接口，支持 5% 影子流量灰度。 |
| **企业安全与运维 (SecOps/SRE)** | LLM 动态生成的代码存在严重 RCE（远程代码执行）、越权访问与死循环风险，不敢在生产环境开启自愈。 | AST 静态拦截 + 网络白名单 + 真实流量隔离沙盒 + 连续 3 次失败刚性熔断 (`quarantined`) + BYO 企业插件无缝对接。 |

## 3. 核心数据模型规范 (Data Model Specification)

系统在逻辑上严格区分**原子执行单元 (`Tool`)**、**复合编排蓝图 (`Skill`)** 与**语义路由指针 (`Alias`)**。

### 3.1 原子工具 (`Tool`) Schema 规范
`Tool` 是不可变的最小版本实体。任何代码字符、依赖锁文件或超时配置的变更，均会生成全新的 `content_hash`。

```json
{
  "$schema": "https://evoregistry.io/schemas/v3.1/tool.json",
  "content_hash": "sha256:8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  "name": "tool:search_financial_report",
  "parent_hash": "sha256:3a1f9c2b4e5d6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b",
  "created_by": "darwin-worker:claude-3-5-sonnet",
  "created_at": "2026-12-05T10:00:00Z",
  "status": "active",
  "side_effect_level": "read_only",
  "runtime_fingerprint": {
    "base_image": "ghcr.io/evoregistry/python-runner:3.11-slim@sha256:9c2e...",
    "lockfile_type": "Pipfile.lock",
    "lockfile_hash": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "timeout_ms": 5000,
    "memory_limit_mb": 256
  },
  "security_manifest": {
    "egress_allowlist": [
      "^https://api\\.sec\\.gov/v1/.*",
      "^https://query1\\.finance\\.yahoo\\.com/.*"
    ],
    "forbidden_syscalls": ["os.system", "subprocess.Popen", "eval", "exec"]
  },
  "contract": {
    "schema_fingerprint": "sha256:1c2d3e...",
    "input_schema": {
      "type": "object",
      "required": ["ticker", "year"],
      "properties": {
        "ticker": { "type": "string", "pattern": "^[A-Z]{1,5}$" },
        "year": { "type": "integer", "minimum": 2000 }
      }
    },
    "output_schema": {
      "type": "object",
      "required": ["revenue_usd", "source_url"],
      "properties": {
        "revenue_usd": { "type": "number" },
        "source_url": { "type": "string", "format": "uri" }
      }
    }
  },
  "payload": {
    "entrypoint": "main:execute",
    "source_code": "def execute(params):\n    # 具体实现代码...\n    pass"
  }
}
```

*关键字段设计说明*：
- `content_hash`：由 `canonical_json(runtime_fingerprint + security_manifest + contract + payload)` 计算得出的 SHA-256 值，彻底杜绝环境不一致导致的“本地能跑、线上报错”。
- `parent_hash`：记录该版本由哪一个旧版本演化而来，构成完整的 Git-like DAG 演化血缘树（Lineage Tree）。
- `side_effect_level`：枚举值 `read_only`（纯查询，可直接回放真实网络请求）、`idempotent_write`（幂等写，需沙盒桩化外部响应）、`non_idempotent`（非幂等高危写操作，禁止 Darwin 自动触发真实外部回放，必须走录制 Mock 或人工审批）。

### 3.2 复合技能 (`Skill`) DAG 规范
`Skill` 不包含任何可执行业务代码，仅定义多个 `Tool` 之间的有向无环图（DAG）拓扑、数据映射（JSONPath）与降级策略。**重要约束**：Skill 内部引用的所有 Tool 必须使用顶层语义别名（`@Alias`），禁止硬编码底层哈希，从而隔离底层演进带来的级联变更。

```yaml
kind: Skill
apiVersion: evoregistry.io/v3.1
metadata:
  name: skill:analyze_company_health
  content_hash: sha256:7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e
spec:
  nodes:
    - id: fetch_report
      tool_ref: tool:search_financial_report@stable
      timeout_ms: 6000
      input_mapping:
        ticker: "$.input.company_ticker"
        year: "$.input.fiscal_year"
    - id: sentiment_check
      tool_ref: tool:news_sentiment_analyzer@stable
      input_mapping:
        query: "$.input.company_ticker"
    - id: synthesize_risk
      tool_ref: tool:financial_risk_calculator@stable
      depends_on: ["fetch_report", "sentiment_check"]
      input_mapping:
        revenue: "$.nodes.fetch_report.output.revenue_usd"
        sentiment_score: "$.nodes.sentiment_check.output.score"
```

### 3.3 双层寻址与路由映射表 (`Alias Routing Table`)
Core 内部维护的高速内存路由表（持久化于嵌入式 KV 或 Etcd/PostgreSQL），支持主指针与影子流量（Shadow Routing）分流配置：

| 语义别名 (`Alias URI`) | 主目标哈希 (`Primary Hash`) | 影子目标哈希 (`Shadow Hash`) | 流量策略 (`Routing Mode`) | 上一个健康哈希 (`Fallback Hash`) | 更新时间 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `tool:search_web@stable` | `sha256:a1b2...` | `sha256:c3d4...` | `canary_split` (95% / 5%) | `sha256:00ff...` | `2026-12-05T09:45:00Z` |
| `tool:search_web@latest` | `sha256:c3d4...` | `null` | `direct` (100%) | `sha256:a1b2...` | `2026-12-05T09:40:00Z` |
| `tool:sql_query@stable` | `sha256:e5f6...` | `null` | `direct` (100%) | `sha256:99aa...` | `2026-12-04T18:20:00Z` |

## 4. 功能架构与五大核心组件规格 (Component Specifications)

系统由五大逻辑隔离的组件构成，组件间通过 **CloudEvents v1.0** 标准事件信封与 HTTP/gRPC Webhook 解耦通信。

```
+-----------------------------------------------------------------------------------+
|                               External Agent Cluster                              |
|                     (Prompt Hardcodes: tool:search_web@stable)                    |
+-----------------------------------+-----------------------------------------------+
                                    | 1. MCP Protocol (tools/call)
                                    v
+-----------------------------------------------------------------------------------+
| 1. EvoRegistry Core ("保险库与路由枢纽")                                          |
|    - 职责: 维护 SHA256 状态机与 Alias 路由表，执行 95%/5% 影子分流与秒级回滚      |
|    - 原则: 零代码执行、零健康度计算、零安全扫描                                   |
+-----------------+-----------------------------------------------+-----------------+
                  | 2. Async Execution Logs                       ^ 7. Promote / Quarantine
                  v                                               |
+-----------------------------------+           +-----------------+-----------------+
| 4. Telemetry Governance           |           | 3. CI/CD Sandbox Runner           |
|    ("监工与法医")                 |           |    ("阅后即焚试车场")             |
|    - 语义化捕获崩溃现场 Payload   |           |    - 强隔离微虚拟机/容器          |
|    - PII 敏感数据自动脱敏         |           |    - 注入崩溃现场真实 Payload 回放|
|    - 跌破阈值触发造物事件         |           |    - 验证通过后推进至 active      |
+-----------------+-----------------+           +-----------------+-----------------+
                  | 3. CloudEvent:                                ^ 6. CloudEvent:
                  |    evoregistry.telemetry.threshold_breached   |    evoregistry.gateway.audit_passed
                  v                                               |
+-----------------------------------+           +-----------------+-----------------+
| 5. Darwin Worker ("达尔文造物主") |           | 2. Security Gateway ("安检员")    |
|    - 分布式演化锁防并发风暴       | --------> |    - AST 静态语法树高危调用拦截   |
|    - 组装案发现场 Prompt 请求 LLM | 4. Submit |    - Egress 正则白名单静态校验    |
|    - 生成修复代码提交 draft       |   Draft   |    - Input/Output Schema 兼容锁   |
+-----------------------------------+           +-----------------------------------+
```

### 4.1 组件一：EvoRegistry Core（核心账本 —— “保险库与路由枢纽”）
- **性能与资源画像**：常驻守护进程，纯内存索引 + WAL 日志落地，单节点内存占用 `< 128MB`，路由解析延迟 `P99 < 2ms`。
- **核心功能需求**：
  1. **不可变版本仓库**：提供 `/v1/tools` 与 `/v1/skills` 的 CRUD 接口（注：没有 Update Payload 接口，仅允许 Update Status；任何 Payload 修改必须作为新 Hash 写入）。
  2. **原生 MCP Server 接口**：对外暴露标准 Model Context Protocol (SSE / Stdio / Streamable HTTP)。当 Agent 调用 `tools/call` 并传入 `name: "tool:search_web@stable"` 时，Core 实时解析 Alias 映射表，返回或路由至对应 `sha256` 版本的执行端点。
  3. **状态机唯一权威源**：严格校验状态流转合法性（例如：未经过 `pending_audit` 与 `testing` 签名的版本，绝不允许直接跳入 `active`）。

### 4.2 组件二：Security Gateway（安全与审计网关 —— “安检员”）
- **性能与资源画像**：无状态旁路反向代理，单次扫描耗时 `< 150ms`。
- **核心功能需求**：
  1. **AST 抽象语法树静态扫描**：针对 Python/Node.js 等脚本构建 AST 解析器，精准识别并阻断危险函数调用（如 `os.system`、`subprocess.*`、`eval`、`exec`、`__import__` 动态加载、未授权本地文件系统读写 `open('/etc/...')`）。
  2. **网络 Egress 白名单校验**：扫描代码中的 URL 字面量与 HTTP 客户端调用，强制比对 `security_manifest.egress_allowlist` 正则列表；凡包含未声明外部域名或硬编码 IP 的代码一律驳回。
  3. **Schema 契约一致性门禁（Schema Lock）**：比对新版本与 `parent_hash` 版本的 `contract.input_schema` 和 `contract.output_schema`。对于 Darwin Worker 自动提交的修复版本，若发现必填字段增删或字段类型变更，直接拦截并返回明确错误原因供 Worker 重试。

### 4.3 组件三：CI/CD Sandbox Runner（沙盒执行器 —— “试车场”）
- **性能与资源画像**：基于 Firecracker MicroVM、gVisor 或 Kata Containers 的阅后即焚强隔离沙盒，单次冷启动 `< 500ms`，测试完毕后立即销毁全部卷与网络命名空间。
- **核心功能需求**：
  1. **真实案发现场流量回放（Traffic Replay）**：拒绝静态 Mock。从 Telemetry 拉取触发上一版本降级的 `CrashContext`（包含真实入参 Payload、环境变量快照及必要的时间戳锚点），注入沙盒执行待测 Tool。
  2. **运行时 Egress 强管控与副作用隔离**：沙盒内所有出向网络流量经过透明代理（Egress Proxy），实时拦截违反白名单的请求；对于标记为 `idempotent_write` 的工具，自动启用录制回放模式，防止测试流量污染外部生产系统。
  3. **多维断言判定**：仅当满足以下全部条件时，向 Core 发送 `audit_and_test_passed` 签名凭证：
     - 进程退出码为 `0` 且无未捕获异常；
     - 返回值严格通过 `contract.output_schema` 校验；
     - 执行耗时未超过 `runtime_fingerprint.timeout_ms`；
     - 零越权系统调用与零违规网络外联。

### 4.4 组件四：Telemetry Governance（遥测与治理引擎 —— “监工与法医”）
- **性能与资源画像**：流式数据分析服务，支持高吞吐异步日志摄入（OpenTelemetry 兼容）。
- **核心功能需求**：
  1. **全息案发现场抓拍（Forensic Snapshot）**：当 Agent 调用 Tool 发生失败时，不仅记录失败计数，更实时捕获 structured context：
     - 触发崩溃的原始 Input Payload；
     - 完整异常堆栈（Stack Trace）与 `stdout` / `stderr` 尾部日志；
     - 外部依赖 API 返回的原始 HTTP Status Code、Headers 及 4xx/5xx Response Body（如第三方接口报错 `"field 'page_token' is deprecated, use 'cursor'"`）。
  2. **PII 与凭证脱敏引擎（Redaction Pipeline）**：在将案发现场落盘或发送给 Darwin Worker 前，自动将 `Authorization` 头、API Key 以及符合邮箱、手机号、身份证号特征的字符串替换为 `<REDACTED_SECRET>` 或同格式掩码，同时保留 JSON 结构完整性。
  3. **健康度滑动窗口与造物触发**：按 `content_hash` 统计滑动时间窗口（如最近 5 分钟或最近 100 次调用）的成功率与 P95 延迟。一旦跌破预设 SLA 阈值（如成功率 `< 85%`），立即向 Core 发起 `deprecated` 降级指令，并发布 `evoregistry.telemetry.evolution_requested` 事件。

### 4.5 组件五：Darwin Worker（达尔文造物主 —— “印钞厂”）
- **性能与资源画像**：事件驱动、无状态弹性伸缩的 Serverless 工作节点。
- **核心功能需求**：
  1. **演化互斥锁（Evolution Mutex）**：消费造物事件时，基于 `(tool_name, parent_hash, error_signature_hash)` 获取分布式锁，确保同一故障在同一时刻仅有一个 Worker 进程在执行重写。
  2. **结构化法医 Prompt 组装**：将旧版源码、Input/Output Schema 强约束、Telemetry 捕获的 HTTP 4xx/5xx 响应体与异常堆栈，以及前序失败尝试的审计/沙盒报错 feedback（若处于第 2、3 次重试）组装为高信噪比 Prompt，调用指定 LLM（如 Claude 3.5 Sonnet）生成修复代码。
  3. **重试计数与预算控制**：跟踪当前故障链路的 `attempt_count`（上限为 3），每次生成新代码后计算全新 `sha256` 并作为 `draft` 提交至 Core 与 Security Gateway。

## 5. 状态机流转、影子路由与刚性熔断闭环 (Lifecycle & Resilience)

### 5.1 核心状态机定义 (The State Machine)

每一个 `content_hash` 版本在 Core 账本中严格遵循以下六态流转：

```
                     +---------------------------------------+
                     |     Telemetry 捕获真实崩溃现场        |
                     |   (触发 evolution_requested 事件)     |
                     +-------------------+-------------------+
                                         |
                                         v
                                  +-------------+
                     +----------->| 1. draft    |<-----------+
                     |            +------+------+            |
                     |                   | 提交静态审计      |
                     |                   v                   |
            审计驳回 |            +---------------+          | 沙盒回放失败
         (Attempt<3) +------------| 2. pending_   |          | (Attempt<3)
                                  |    audit      |          |
                                  +------+--------+          |
                                         | AST与白名单通过   |
                                         v                   |
                                  +---------------+          |
                                  | 3. testing    |----------+
                                  +------+--------+
                                         |
                          +--------------+--------------+
                          | 真实流量回放成功            | 连续 3 次失败 (Attempt==3)
                          v                             v
                   +--------------+             +------------------+
                   | 4. active    |             | 6. quarantined   |
                   | (5% -> 100%) |             | (刚性熔断/转人工)|
                   +------+-------+             +------------------+
                          |                             ^
                          | 运行期间报错率超标          | 强行上线后秒级崩溃
                          v                             |
                   +--------------+                     |
                   | 5. deprecated|---------------------+
                   +--------------+ (若无可用回滚版本或处于灰度秒崩)
```

### 5.2 状态流转规则与触发契约表

| 起始状态 | 目标状态 | 触发源组件 | 准入条件与系统动作 |
| :--- | :--- | :--- | :--- |
| `(New)` | `draft` | Darwin Worker / 人类开发者 | 计算 `sha256` 写入 Core 账本，绑定 `parent_hash` 与 `attempt_count`（初始为 1）。 |
| `draft` | `pending_audit` | EvoRegistry Core | 自动触发 `evoregistry.status.pending_audit` 事件，将代码推送至 Security Gateway。 |
| `pending_audit` | `testing` | Security Gateway | AST 扫描零高危调用、网络正则白名单校验通过、Schema 兼容性校验通过。 |
| `pending_audit` | `draft` (新哈希) | Security Gateway -> Darwin | 静态扫描不通过且 `attempt_count < 3`；将具体违规行号与原因反馈给 Darwin Worker 重新生成。 |
| `testing` | `active` | CI/CD Sandbox Runner | 沙盒注入上一版本崩溃时的真实 Payload 回放成功，且输出符合 JSON Schema。 |
| `testing` | `draft` (新哈希) | Sandbox Runner -> Darwin | 回放测试抛错或超时且 `attempt_count < 3`；将沙盒 `stderr` 反馈给 Darwin Worker 进行下一轮修正。 |
| `pending_audit` / `testing` | `quarantined` | Core / Telemetry | **熔断红线 1**：同一故障链路的 `attempt_count >= 3` 均未通过审计或沙盒测试，立即终止 Darwin 循环。 |
| `active` | `deprecated` | Telemetry Governance | 运行期滑动窗口报错率超过阈值；Core 剥夺其 `@stable` 指针（若有 healthy fallback 则先切回 fallback），并触发新一轮 `draft` 造物事件。 |
| `active` | `quarantined` | Telemetry Governance | **熔断红线 2**：新版本进入 `active`（含影子流量阶段）后在极短时间窗口内（如 `< 60s` 或前 20 次请求）发生秒级连续崩溃，立即回滚指针至旧版并进入 `quarantined`。 |

### 5.3 平滑升级与影子流量机制 (Shadow & Canary Routing)
当 Tool 从 `v1 (sha256:AAA)` 演化出修复版 `v2 (sha256:BBB)` 并通过 Sandbox 进入 `active` 状态时，Core 严禁立即将 100% 生产流量切往 `BBB`，而是执行三阶段平滑演进：

1. **阶段一：自动克隆影子别名（Shadow Cloning）**
   Core 自动创建内部影子路由规则，保持 `@stable` 主指针指向 `sha256:AAA`（承载 95% 流量），同时将 **5% 的真实 Agent 请求**（或旁路镜像流量，视 `side_effect_level` 而定）路由至 `sha256:BBB`。
2. **阶段二：遥测观察期（Telemetry Bake Time）**
   Telemetry Governance 对 `sha256:BBB` 的 5% 真实流量进行独立健康度核算。要求观察期内满足最小样本量（例如 `>= 50` 次真实调用）且错误率低于阈值、无级联下游异常。
3. **阶段三：主指针原子切换或秒级回滚（Atomic Promotion / Instant Rollback）**
   - **晋升**：观察期达标后，Core 原子更新路由表，将 `@stable` 100% 流量切换至 `sha256:BBB`，并将 `sha256:AAA` 记录为 `fallback_hash`。
   - **熔断回滚**：若 5% 流量在观察期内发生秒级崩溃，Core 在毫秒级内将 5% 影子权重归零（100% 切回 `sha256:AAA`），同时将 `sha256:BBB` 标记为 `quarantined`，彻底阻断故障扩散，并通过 Webhook 发送告警通知人类工程师接管。

## 6. 标准接口与事件契约 (API & CloudEvents Contracts)

为保障“事件驱动的插件化（Pluggable Event-Driven）”，所有组件间的异步通知与 Webhook 均严格遵循 **CloudEvents v1.0** 规范。企业内部自研组件只需实现以下 JSON 契约即可无缝替换官方组件。

### 6.1 核心 CloudEvents 事件清单

| 事件类型 (`type`) | 生产方 (`source`) | 消费方 | 触发时机 |
| :--- | :--- | :--- | :--- |
| `io.evoregistry.tool.draft_created` | `core` | `gateway` | 新代码片段入库为 `draft` 时触发。 |
| `io.evoregistry.tool.status_testing` | `core` / `gateway` | `sandbox-runner` (或企业 K8s Webhook) | 静态安全审计通过，请求启动沙盒真实流量回放。 |
| `io.evoregistry.telemetry.degraded` | `telemetry` | `core`, `darwin-worker` | 线上工具报错率超标，携带脱敏后的案发现场 `crash_context`。 |
| `io.evoregistry.tool.quarantined` | `core` | 企微 / Slack / PagerDuty 插件 | 连续 3 次自动修复失败或上线秒崩，触发人工接管告警。 |

### 6.2 案发现场回放事件 Payload 示例 (`io.evoregistry.tool.status_testing`)

```json
{
  "specversion": "1.0",
  "type": "io.evoregistry.tool.status_testing",
  "source": "https://core.evoregistry.internal",
  "id": "evt-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "time": "2026-12-05T10:02:15Z",
  "datacontenttype": "application/json",
  "data": {
    "tool_name": "tool:search_financial_report",
    "candidate_hash": "sha256:8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    "parent_hash": "sha256:3a1f9c2b4e5d6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b",
    "attempt_count": 2,
    "replay_snapshots": [
      {
        "incident_id": "inc-20261205-0019",
        "captured_at": "2026-12-05T09:58:40Z",
        "input_payload": {
          "ticker": "NVDA",
          "year": 2025
        },
        "previous_failure_context": {
          "error_type": "KeyError",
          "stack_trace": "File 'main.py', line 42, in execute\n    rev = resp_json['data']['annual_revenue']\nKeyError: 'annual_revenue'",
          "http_exchange": {
            "request_url": "https://api.sec.gov/v1/company/NVDA/financials",
            "response_status": 200,
            "response_body_sample": "{\"status\":\"ok\",\"data\":{\"total_revenue_usd\":120500000000}}"
          }
        }
      }
    ],
    "callback_webhook_url": "https://core.evoregistry.internal/v1/callbacks/sandbox-result"
  }
}
```

## 7. 部署形态与开发者体验规格 (Deployment & DX)

官方构建并分发单一静态编译二进制文件 `evoregistry`（支持 `linux/amd64`、`linux/arm64`、`darwin/arm64`），通过 CLI 子命令驱动三种渐进式部署形态：

### 7.1 三大运行模式对比

| 维度 | 模式 A：All-in-One 本地研发模式 | 模式 B：微服务容器化生产模式 | 模式 C：企业级插件替换模式 (BYO) |
| :--- | :--- | :--- | :--- |
| **适用阶段** | 个人开发者笔记本本地编写与调试 Agent | 生产环境高可用、高并发多智能体集群 | 拥有成熟 CI/CD、K8s 测试集群与安全平台的企业 |
| **启动方式** | `evoregistry server --dev` | Docker Compose / K8s Helm Chart | `registry-policy.yaml` 声明式覆盖路由 |
| **进程拓扑** | 单进程内拉起 5 大组件协程 | 5 大组件作为独立 Deployment 独立扩缩容 | Core + 自选官方组件 + 外部企业 Webhook |
| **事件总线** | 进程内内存通道 (In-Memory Channel) | NATS JetStream / Kafka / Redis Streams | 标准 HTTP CloudEvents Webhook |
| **存储引擎** | 内置 SQLite / BadgerDB (零外部依赖) | PostgreSQL + Etcd / Redis | 企业自管高可用数据库与秘钥管理服务 |

### 7.2 模式 A：本地研发极速体验 (`--dev`)
开发者执行一行命令即可在本地 `localhost:8080` 暴露 MCP Server 与可视化控制台：

```bash
# 一键拉起全套 5 大组件（内置内存总线与本地轻量沙盒）
evoregistry server --dev --llm-provider anthropic --model claude-3-5-sonnet
```

### 7.3 模式 B：微服务容器化生产部署 (`docker-compose.yml`)
同一镜像通过不同子命令拆分为独立微服务，支持针对计算密集的 `sandbox` 和 `darwin-worker` 独立配置弹性副本数：

```yaml
version: "3.9"
services:
  core:
    image: evoregistry:v3.1
    command: ["evoregistry", "core", "--config", "/etc/evoregistry/config.yaml"]
    ports:
      - "8080:8080" # MCP Server & Control API
    deploy:
      replicas: 3

  gateway:
    image: evoregistry:v3.1
    command: ["evoregistry", "gateway", "--target-core", "http://core:8080"]
    deploy:
      replicas: 2

  sandbox-runner:
    image: evoregistry:v3.1
    command: ["evoregistry", "sandbox", "--isolation", "firecracker", "--target-core", "http://core:8080"]
    privileged: true
    deploy:
      replicas: 5

  telemetry:
    image: evoregistry:v3.1
    command: ["evoregistry", "telemetry", "--target-core", "http://core:8080", "--redact-pii=true"]
    deploy:
      replicas: 2

  darwin-worker:
    image: evoregistry:v3.1
    command: ["evoregistry", "worker", "--llm", "claude-3-5-sonnet", "--max-attempts", "3"]
    environment:
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}
    deploy:
      replicas: 2
```

### 7.4 模式 C：企业级插件替换契约 (`registry-policy.yaml`)
企业无需修改 EvoRegistry 源码，仅需挂载策略配置文件，即可将特定命名空间下的测试、审计或告警环节桥接至企业内部基础设施：

```yaml
apiVersion: policy.evoregistry.io/v3.1
kind: RegistryPolicy
pipelines:
  production/*:
    - trigger: on_status_pending_audit
      plugin: internal_sec_scanner
      url: https://secops.internal.company.com/api/v2/ast-scan
      timeout_ms: 3000

    - trigger: on_status_testing
      plugin: custom_webhook
      url: https://internal.ci.company.com/k8s_replay_test
      headers:
        X-Cluster-Env: "staging-replay-pool"

    - trigger: on_status_quarantined
      plugin: pagerduty_alert
      escalation_policy: "agent-platform-team"
      notify_channels: ["wecom://agent-oncall-group", "slack://#ai-ops-alerts"]
```

## 8. 非功能性需求与实施路线图 (SLA & Roadmap)

### 8.1 核心服务等级目标 (SLA / SLO)
1. **Core 路由可用性与延迟**：Core 账本服务可用性 `>= 99.99%`；MCP `@Alias` 路由寻址开销 `P99 < 2ms`，确保不成为 Agent 推理链路的延迟瓶颈。
2. **故障隔离恢复时间 (MTTR - Rollback)**：当 5% 影子流量触发秒级崩溃时，从 Telemetry 判定异常到 Core 自动切回 100% 旧版健康哈希的端到端延迟 `< 500ms`。
3. **自动自愈闭环耗时 (MTTR - Evolution)**：从触发 `deprecated` 造物事件，经 Darwin Worker 生成代码、Gateway 静态扫描到 Sandbox 流量回放通过并上线 5% 影子流量，全链路 P90 耗时 `< 45s`。

### 8.2 分阶段实施路线图 (Phased Rollout)
- **Phase 1：基石账本与双层路由 (M1)**
  交付 `EvoRegistry Core` 与单一二进制 CLI（支持 `--dev` 模式），实现 `sha256` 内容寻址存储、`@Alias` 动态映射表以及原生 MCP Server 协议对接。
- **Phase 2：零信任防线与真实回放沙盒 (M2)**
  交付 `Security Gateway`（AST 扫描 + 网络白名单 + Schema 锁）与 `CI/CD Sandbox Runner`，打通从 `Telemetry` 抓包脱敏到沙盒真实 Payload 回放的准入流水线。
- **Phase 3：达尔文自治闭环与企业插件生态 (M3)**
  上线 `Darwin Worker` 自动重写闭环、5% 影子流量灰度晋升、`quarantined` 3 次熔断告警机制，并开放 `registry-policy.yaml` BYO 企业级 Webhook 插件体系。
