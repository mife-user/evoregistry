# EvoRegistry v1.0+ MySQL 级代码审计、网络安全加固与工程硬化完整计划书

**文档版本**：v1.0.1-Hardening-Plan  
**创建日期**：2026-12-19  
**审计基准**：MySQL / PostgreSQL 内核级 ACID 与崩溃一致性、零信任沙盒隔离、OWASP / SLSA 网络与供应链安全标准、100% 纯 Go 标准库 MIT 零第三方依赖红线  
**关联核心文档**：
- v4.0 架构重构报告：[architecture_v4_redesign.md](file:///D:/vscode/AI/Evoregistry/docs/architecture_v4_redesign.md)
- MVP (v0.1.0) 实现计划书：[mvp_implementation_plan.md](file:///D:/vscode/AI/Evoregistry/docs/mvp_implementation_plan.md)
- 全局路线图与进度账本：[roadmap.md](file:///D:/vscode/AI/Evoregistry/docs/roadmap.md)
- 混沌工程与 SLO 压测报告：[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md)

> **协作纪律与文档定位**：本文档完整固化了 2026-12-19 多维并发子代理代码审计（存储与线协议、沙盒与 Egress 安全、API 鉴权与前端安全、高并发与解析器、DevSecOps 与 QA）及交叉实测核验的全部发现与可执行修复规划。所有任务项当前标记为 `- [ ] ⏳ 待启动`，待架构决策（第 6 章）拍板后按波次实施并同步回写状态。

---

## 1. 全局质量评估与实测基线诊断 (Executive Audit & Test Baseline)

### 1.1 已达到高工程水准的设计亮点

在 **100% 零第三方依赖（纯 Go 标准库 MIT 自研）** 的严苛约束下，代码库已具备多项扎实的基础工程设计：

1. **读热路径无锁与写序严谨**：[router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go#L97-L110) 严格执行“先落库、后 `atomic.Pointer` 替换不可变快照”，读路径零锁；[remote_store.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/remote_store.go#L180-L210) 区分 `404` 未找到与网络/服务端错误，避免瞬时抖动清空健康路由快照。
2. **EmbeddedStore CRC32 帧校验与精确尾部容错**：[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L180-L295) 采用 `snapshot.json` + `delta.wal` 检查点模型，区分“尾部半截残帧（容忍并截断）”与“中间帧损坏（拒绝启动防静默丢帧）”，并先关闭只读句柄再写入（契合 Windows 句柄语义）。
3. **PG Wire 基础边界与参数化防注入**：[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L465-L475) 严格限定帧头长度 `4 <= totalLen <= 64 MiB`，全部业务 SQL 均通过 `? -> $n` 参数绑定传递（无业务层 SQL 拼接），`armDeadline()` 正确消除取消回调与 `stop()` 竞态；[scram.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/scram.go#L96-L119) 使用 `crypto/rand` 144-bit nonce 与 `hmac.Equal` 常量时间验签。
4. **分布式锁会话绑定与 RESP2 编码安全**：[locker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/locker.go#L130-L198) 的 `PostgresAdvisoryLocker` 正确使用 `db.Conn(ctx)` 获取并固定专属 `*sql.Conn` 执行加/解锁（非连接池混用），解锁失败时强制关闭底层物理连接；[redis_redlock.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/redis_redlock.go#L237-L244) 采用长度前缀 Bulk String 免疫参数 CRLF 注入，释放时用 Lua 脚本原子比对随机令牌。
5. **前端零直接 DOM XSS 与内存令牌保护**：经逐处核验，[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L486-L493) 全部 `innerHTML` 渲染点（路由表、制品表、事件流、LCS Diff、SVG DAG、审批队列）均统一经 `esc()` 转义 `& < > " '`，所有 `onclick` 均使用 `data-*` + `this.dataset.*` 传参；`#adminTokenInput` 仅驻留 DOM 内存，不落入 `localStorage`/`sessionStorage`/`cookie`。
6. **容器隔离基线与观测归并规范**：[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L590-L645) 默认启用 `--rm`、`--read-only`、`--cap-drop=ALL`、`--security-opt=no-new-privileges:true`、`--pids-limit` 与非特权用户 `65534:65534`；[metrics.go](file:///D:/vscode/AI/Evoregistry/internal/observability/metrics.go#L143-L391) 对 Prometheus Label Value 正确转义 `\`、`\n`、`"` 并使用长度前缀键消除标签碰撞；[middleware.go](file:///D:/vscode/AI/Evoregistry/internal/observability/middleware.go#L33-L121) 支持路由归并、`http.Flusher` 与 `Unwrap()`。

### 1.2 静态检查与竞态覆盖率实测数据

| 检查项目 | 执行命令 / 范围 | 实测结果 |
| :--- | :--- | :--- |
| Windows 静态检查 | `go vet ./...` | `0` 告警通过 |
| Linux (`amd64`) 静态检查 | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...` | `0` 告警通过 |
| macOS (`arm64`) 静态检查 | `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./...` | `0` 告警通过 |
| 满并发竞态测试（22 包默认并发） | `go test -race -count=1 ./...` | **偶发失败**：`internal/app` 中 `TestSubprocessModeMCPAndSandboxExecution` 超时（`9347ms > 5000ms`），单跑 `0.46s` 通过 |
| 受控并发竞态测试与覆盖率 | `go test -race -p 4 -count=1 -coverprofile=... ./...` | 全绿通过，全局语句覆盖率 **`66.7%`** |
| 函数级覆盖率盲区 | `go tool cover -func=...` | **841 个函数中 171 个（`20.3%`）单包覆盖率为 `0.0%`**（如 `authz.ExtractNamespaceStrict`、`alias.Unquarantine`、`alias.RegisterSubscriptions`、`audit.Query` 及大量 `RemoteStore` 方法） |

**分包语句覆盖率明细表**：

| 包路径 | 语句覆盖率 | 风险评级 / 备注 |
| :--- | :---: | :--- |
| `cmd/evoregistry` | **0.0%** | **高风险盲区**：CLI 参数解析、模式回退与服务启动接线无测试 |
| `pkg/cloudevents` | **0.0%** | **低/中**：信封构造与事件 ID 生成无单测 |
| `internal/telemetry` | **32.0%** | **高风险盲区**：`collector.go` 滑动窗口、晋升/回滚与快照落盘缺测 |
| `internal/alias` | **48.8%** | **高风险盲区**：`Unquarantine`、`ListRoutes`、`RegisterSubscriptions`、`FindAliasByTool` 0% |
| `internal/cluster` | **51.1%** | **高风险盲区**：`RemoteStore` 大量 RPC 方法与 `RuntimeService.Prepare` 0% |
| `internal/model` | **52.9%** | **中风险**：状态机边界与 `ValidateAliasRef` 异常路径待补全 |
| `internal/sandbox` | **55.7%** | **中风险**：容器/MicroVM 驱动异常分支与审批门禁缺测 |
| `internal/ledger` | **56.5%** | **中风险**：`Service` 错误分支与 `OutboxRelay` 并发抢占缺测 |
| `internal/store` | **61.7%** | **高风险**：崩溃恢复边界、`SQLStore` 错误路径与并发租约待补强 |
| `internal/events` | **63.2%** | 中 |
| `internal/app` | **63.4%** | **高风险**：鉴权 Fail-Closed、跨租户 IDOR、SoD 审批路径缺测 |
| `internal/policy` | **67.5%** | 中 |
| `internal/egress` | **70.0%** | 中（缺 SSRF / DNS Rebinding / 隧道关闭回归测试） |
| `internal/gateway` | **70.1%** | 中（缺无 Python Fail-Closed 与 4 类 AST 绕过回归测试） |
| `internal/store/pgwire` | **71.7%** | 中（缺 SCRAM 跳过 `SASLContinue`、`prefer` 降级与 `SearchPath` 注入测试） |
| `internal/runtime` | **71.9%** | 良（缺 Symlink 清理、TOCTOU、进程树强杀与深度限制测试） |
| `internal/darwin` | **73.0%** | 良（缺 `BudgetGuard` `NaN`/负数/溢出与多副本锁 TTL 测试） |
| `internal/config` | **76.6%** | 良（缺块标量 `#`/Shebang 与深层嵌套防 Stack Overflow 测试） |
| `internal/schema` | **77.1%** | 良（缺 `1e999999999` `big.Rat` OOM 与非 `$ref` 深度测试） |
| `internal/authz` | **78.7%** | 良（缺落盘短写恢复、>4MB 单行重载与 `ExtractNamespaceStrict` 单测） |
| `internal/observability` | **80.3%** | 良 |
| `internal/hash` | **80.8%** | 良 |
| `internal/mcp` | **81.6%** | 良（缺会话上限、Origin DNS Rebinding 与 `args` 并发竞态测试） |
| `pkg/api/v1` / `web/console` | `[no test files]` | 纯 DTO 定义 / 内嵌 HTML 由 `internal/app` 间接校验 |

### 1.3 测试工程质量差距（对标 MySQL 测试标准）

1. **高负载环境脆弱超时（Flaky Test）**：[bootstrap_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap_test.go#L224-L316) 的 `TestSubprocessModeMCPAndSandboxExecution` 在 Windows 22 包满并发 `-race` 编译与杀软扫描争用下触发硬编码 `5000ms` 超时（`9347ms`），单独运行仅 `0.46s`。
2. **依赖 `time.Sleep` 的脆弱时序断言**：
   - [sql_store_test.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store_test.go#L715-L728)（`60ms` 租约 TTL + `time.Sleep(80ms)`）
   - [embedded_store_test.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store_test.go#L237-L240)（`time.Nanosecond` TTL + `time.Sleep(5ms)`）
   - [server_test.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/server_test.go#L579)（`time.Sleep(2ms)` 触发 `srv.Close()`）
   - [skill_dag_test.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/skill_dag_test.go#L398)、[cluster_test.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/cluster_test.go#L254)、[outbox_relay_test.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/outbox_relay_test.go#L241)、[bus_test.go](file:///D:/vscode/AI/Evoregistry/internal/events/bus_test.go#L352)
3. **静默跳过盲区**：[bootstrap_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap_test.go#L355)（及 L1459）在无 `node` 环境时静默跳过约 1,000 行控制台 JS 语法与运行时单测，未输出显式 `t.Skipf` 或 CI 强门禁。
4. **零模糊测试（Fuzzing）与故障注入缺口**：全仓 `func Fuzz*(f *testing.F)` 数量为 **0**。自研的 6 套协议/解析器（PG Wire、NATS、RESP2、YAML 1.2、JSON Schema、Egress HTTP/CONNECT）均未经 Fuzzing 压测，直接漏掉了 `1e999999999` OOM、无界行读取 OOM 和深层递归栈溢出。存储层缺少磁盘满（`ENOSPC`）/ 短写 / 网络半包抖动故障注入测试。
5. **混沌与性能口径偏差**：[chaos_slo_test.go](file:///D:/vscode/AI/Evoregistry/internal/app/chaos_slo_test.go#L158-L193) 的 `TestChaosFaultInjectionHealingAndCircuitBreaker` 并未真实注入故障验证 Darwin 3 次自愈熔断，而是直接 `Store.PutRoute` 写入 `quarantined_open` 后调用 `Unquarantine`；[microvm_runner_test.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner_test.go#L681-L701) 的 `BenchmarkMicroVMSnapshotRestore` 测得 `0.64 ms/op`（[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md#L14-L18)）实为纯 Go 内存 `fakeFirecrackerAPIClient` 桩开销而非真实 KVM/Firecracker 恢复耗时。

---

## 2. 网络安全威胁矩阵 (Cybersecurity & Zero-Trust Threat Matrix)

```mermaid
flowchart TB
    EXT["外部攻击者 / 恶意 Agent"] --> API["控制面 API / MCP / SSE / Console"]
    EXT --> WEBHOOK["策略回调 / 入站 Webhook 总线"]
    TOOL["不可信工具代码 (Python / Node / Wasm)"] --> GW["静态代码网关 (gateway)"]
    TOOL --> RUN["执行面 (Subprocess / Container / MicroVM)"]
    RUN --> EGRESS["透明 Egress 代理"]
    EGRESS --> META["宿主机回环 / 内网 / 169.254.169.254"]
    CORE["核心服务 / 拆分集群 (CoreService)"] --> PG["自研 PG Wire v3 / 嵌入式存储"]
    CORE --> BUS["NATS / Webhook 事件总线 / Redis Redlock"]
    CORE --> LLM["外部 LLM API (OpenAI / Anthropic)"]

    style EXT fill:#7f1d1d,stroke:#ef4444,color:#fee2e2
    style TOOL fill:#7f1d1d,stroke:#ef4444,color:#fee2e2
    style META fill:#78350f,stroke:#f59e0b,color:#fef3c7
```

| 攻击面编号 | 威胁域 | 核心攻击路径 / 脆弱点 | 对应缺陷编号 | 潜在影响 |
| :---: | :--- | :--- | :--- | :--- |
| **T1** | 线协议与认证伪造 | PG Wire SCRAM 跳过 `SASLContinue` 空密钥绕过双向认证、明文口令降级、TLS `prefer` 剥离与 `verify-ca` 死代码、GUC `search_path` 注入 | `P0-01`, `P0-02`, `P1-02` | 中间人窃听、伪造数据库、凭证泄露 |
| **T2** | 出向代理与内网穿透 | Egress Proxy 零 IP/CIDR 封禁与 DNS Rebinding、`ControlledProxy` 302 SSRF、`CONNECT` 隧道在 `EndSession` 后存活泄漏、`WebhookBus`/`PolicyDispatcher` 漏拦 `100.64.0.0/10` 与 `64:ff9b::/96` | `P0-06`, `P0-13`, `P1-13`, `P1-20` | 穿透宿主机回环管理接口、窃取云元数据、持续外泄数据 |
| **T3** | 沙盒与代码网关逃逸 | `removeTempDirBestEffort` 跟随 Symlink `Chmod 0644`、`readLimitedFile` TOCTOU、超时未杀进程组、无 Python 时 Fail-Open、`Entrypoint` 未锁、`python_ast.go` 4 类绕过、容器默认 `bridge`、Wasmtime `/workspace/code` 可写 | `P0-07`, `P0-08`, `P0-09`, `P0-10` | 宿主机敏感文件权限破坏与读取、逃逸执行任意系统命令 |
| **T4** | 控制面与 MCP 未授权 | `/mcp`、`/mcp/sse`、`/v1/incidents`、`/v1/events`、`/v1/outbox`、`/v1/skills`、`/v1/darwin/budget` 与集群 `CoreService` 无鉴权；非 `dev` 模式漏配 Token 或漏写 `mode` 时 Fail-Open | `P0-11`, `P1-26` | 任意调用写工具、枚举全租户工具源码与崩溃现场 |
| **T5** | 多租户 IDOR 与 SoD 击穿 | `promote`/`rollback`/`vcr`/`outbox replay`/`skills` 跨租户越权；自提自批；伪造 `reviewed_by`/`created_by`；省略 `parent_hash` 绕过安全清单审批且工单不阻断 `active` | `P0-12`, `P1-19` | 跨租户劫持路由/VCR、绕过合规双人复核 |
| **T6** | 集群横向移动与密钥混用 | 单一 `InternalToken` 全能信任、`RuntimeService /v1/execute` 执行未入库代码、动态订阅 SSRF 附带 `WebhookSecret`、`PolicyWebhookSecret` 复用内部密钥 | `P0-13`, `P1-21` | 单节点失陷波及全集群、外部供应商反向伪造内部事件 |
| **T7** | 远程 DoS / OOM / 栈溢出 | `validator.go` `1e999999999` `big.Rat` OOM、`s.sessions` 无界 OOM + $O(N^2)$ 锁阻塞、深层递归 Stack Overflow、NATS/RESP2 无界行读 OOM、NATS 无写超时死锁、HTTP 缺 `ReadTimeout`/`IdleTimeout` | `P0-14`, `P0-15`, `P1-10`, `P1-12` | 单请求或恶意对端直接打挂控制面进程 |
| **T8** | 防重放、脱敏与云原生边界 | `HMAC` `math.MinInt64` 溢出绕过、`WebhookBus` 缺时间戳与随机驱逐去重表、`Redactor` Base64 Bearer `+/=~` 截断与 `X-Api-Key`/URL/`ParentCode` 漏脱敏、Helm `NetworkPolicy` 缺 `to:` 放行 `0.0.0.0/0`、`Dockerfile` 默认公网 `--dev` | `P0-15`, `P0-16`, `P1-20` | 密钥泄露至快照与外部 LLM、沙盒直连数据库与公网 443 |

---

## 3. 全量分级缺陷台账 (Comprehensive Defect Ledger: P0 / P1 / P2)

### 3.1 重大 Bug 与高危安全漏洞（P0，共 16 大项）

#### `P0-01` [高危安全漏洞] PG Wire SCRAM-SHA-256 状态机缺失，可绕过服务端双向认证并泄露口令
- **位置**：[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L362-L409)、[scram.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/scram.go#L96-L119)
- **根因**：`authenticate()` 仅维护 `scram != nil` 与 `scramVerified bool`，未强制 SASL 阶段状态机（`init -> expectContinue -> expectFinal -> done`）。`case 12` 未校验已处理 `SASLContinue(11)`，`verifyServerFinal()` 未断言 `len(s.saltedPassword) > 0 && s.authMessage != ""`。
- **攻击路径**：恶意服务端发送 `AuthenticationSASL(10)` 后**跳过 `SASLContinue(11)`** 直接发送 `SASLFinal(12)`，携带空密钥 HMAC 签名的 `v=` 即可 100% 通过验签；或在 `SASL` 后下发 `authType=3/5` 诱导客户端提前发出明文密码或 MD5 哈希；重复发 `authType=11` 可放大 PBKDF2 CPU DoS。
- **修复要点**：引入显式 SASL 状态枚举，拒绝跳步、重入与认证降级；在 `verifyServerFinal` 中强制断言 `saltedPassword` 与 `authMessage` 非空。

#### `P0-02` [高危安全漏洞] PG Wire 默认 TLS 静默明文降级、`verify-ca` 证书池死代码与 GUC 参数注入
- **位置**：[dsn.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/dsn.go#L50-L89)、[dsn.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/dsn.go#L211-L240)、[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L207-L295)、[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L312-L315)、[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L484-L487)
- **根因**：① 默认 `SSLMode = "prefer"`，服务端回 `'N'` 时静默降级明文 TCP；② `prefer`/`require` 设 `InsecureSkipVerify = true` 且 `require` 忽略 `sslrootcert`；③ `verify-ca` 的 `RootCAs` 加载因 `InsecureSkipVerify = true` 成为死代码，且 `VerifyPeerCertificate` 每次握手重读磁盘证书（TOCTOU + I/O 浪费）；④ 仅 `verify-full` 设置 `ServerName`（缺失 SNI）；⑤ `applyOption` 静默忽略 `channel_binding=require` 等安全参数；⑥ `"-c search_path=" + c.cfg.SearchPath` 未转义空白可注入任意会话级 GUC；`writeCString` 未拒绝 `\x00`。
- **修复要点**：禁用隐式明文降级（或在配置/生产层强制 `verify-full`）；`verify-ca` 复用预加载 `RootCAs` 并校验证书链；`SearchPath` 做严格标识符白名单校验，`writeCString` 拒绝 `\x00`。

#### `P0-03` [重大 Bug] `EmbeddedStore` 缺少父目录 `fsync`、失败复用 `seq` 致“幻影提交”与恢复期 OOM
- **位置**：[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L123)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L210-L225)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L287-L292)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L390-L428)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L464-L504)
- **根因**：① `compactLocked()` 在 `os.Rename(tmpPath, snapshotPath)` 后**未对父目录执行 POSIX `fsync`** 即 `O_TRUNC` 清空 `delta.wal`（新建 `delta.wal` 亦无目录 `fsync`）；② `commitDeltaLocked()` 在 `f.Write` 后若 `f.Sync()` 失败，未 `Truncate` 回原偏移量且未推进 `s.seq`，下次写入复用同 `seq`，重启时旧失败帧被“幻影复活”；③ `recover()` 使用无界 `os.ReadFile(snapshotPath)`、`r.ReadBytes('\n')` 及 `io.ReadAll(r)`（仅用于判尾空白却读入整个剩余 WAL），并吞掉截断后 `Sync()` 错误。
- **修复要点**：实现平台兼容的 `syncDir(dir)`（POSIX 必做 `fsync`，Windows 跳过不支持的 errno）；写入/`Sync` 失败前记录原文件大小并回滚 `Truncate`；改为有界流式读帧（单行/单帧及快照文件硬上限）并逐块扫描尾空白，严格校验 `frame.Seq` 递增。

#### `P0-04` [重大 Bug] `MemoryWALStore` 无 `fsync`、无批次原子帧、短写不回滚文件偏移
- **位置**：[memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go#L79-L106)、[memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go#L193-L209)
- **根因**：`appendWALBatch()` 完全未调用 `f.Sync()` 及目录同步，且未包裹为带长度与 CRC32 的单事务帧；遇到 `ENOSPC` 短写时仅返回 error 不更新内存，但部分行（如 `artifact` 写入、`outbox` 截断）已落盘，重启重放导致状态分裂或掉电静默丢失。
- **修复要点**：补充 `f.Sync()`（支持测试/dev 配置显式关闭）、失败 `Truncate` 回滚原偏移量、将多条同事务记录打包为单一 CRC32 校验事务帧。

#### `P0-05` [重大 Bug] Outbox 租约无 Owner / Fencing Token，且 `SQLStore` 先 Claim 后 Insert 100% 失效
- **位置**：[repository.go](file:///D:/vscode/AI/Evoregistry/internal/store/repository.go#L69-L70)、[memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go#L513-L542)、[embedded_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/embedded_store.go#L893-L922)、[sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go#L772-L857)、[service.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/service.go#L105-L112)、[service.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/service.go#L171-L178)、[outbox_relay.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/outbox_relay.go#L211-L249)
- **根因**：① `TryClaimOutbox`/`ReleaseOutboxClaim` 无持有者标识，超时慢副本结束时无条件清空租约会误释新副本活跃租约造成并发双发；② `SQLStore` 使用各副本本地 `time.Now().UTC()` 而非数据库时钟 `NOW()`，叠加本地 `s.leases` 缓存竞态漂移；③ `ledger.Service` 在 `PutArtifact`/`UpdateArtifactState` **插入行之前**调用 `TryClaimOutbox`，在 `SQLStore` 上 `UPDATE` 命中 0 行 100% 失效，且冲突失败时 `defer ReleaseOutboxClaim` 反而误删他人租约。
- **修复要点**：扩展租约带唯一 `ownerToken` 与条件释放 `WHERE event_id = ? AND claimed_by = ?`；`SQLStore` 全部租约时间判定切换至 DB 时钟；移除“先 claim 后 insert”，改为事务写入 Outbox 行时原子写入 `claimed_by` 与 `claimed_until`。

#### `P0-06` [高危安全漏洞] Egress 代理缺失 SSRF / DNS Rebinding 防护，`ControlledProxy` 自动重定向，`EndSession` 泄漏 `CONNECT` 隧道
- **位置**：[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L330-L396)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L495-L535)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L632-L655)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L813-L824)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L1023-L1068)
- **根因**：① 全文件零 IP/网段阻断，未封禁 `127.0.0.0/8`、`::1/128`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`fe80::/10`、`fc00::/7`、`0.0.0.0/8`、`100.64.0.0/10`、`64:ff9b::/96` 及 IPv4-mapped IPv6 `::ffff:127.0.0.1`，且拨号期未做单次解析绑定，可被 DNS Rebinding 绕过；② `NewControlledProxy` 使用裸 `&http.Client{}`，自动跟随 302 重定向、继承环境代理且无超时；③ `EndSession(sessID)` 仅从 map 移除会话，未关闭已 Hijack 的活跃 `CONNECT` 隧道。
- **修复要点**：抽取共享安全拨号器（基于 `netip.Addr.Unmap()` 一次解析直连并阻断全部保留/私网/元数据段，仅测试模式显式白名单放行回环）；`ControlledProxy` 禁用重定向（`ErrUseLastResponse`）与环境代理并设超时；`proxySession` 追踪关联 `net.Conn`，`EndSession` 时原子强关全部活跃隧道。

#### `P0-07` [高危安全漏洞] 执行器超时强杀仅杀父进程，遗留孙进程
- **位置**：[subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L154-L166)、[subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L289-L300)、[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L53-L62)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L558-L560)
- **根因**：直接使用 `exec.CommandContext` + `WaitDelay`，未创建 Unix 进程组（`Setpgid: true` + `syscall.Kill(-pid, SIGKILL)`）或 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），工具派生的孙进程（如 `multiprocessing`/`child_process`）在超时后沦为孤儿继续耗资源并占锁临时目录。
- **修复要点**：拆分平台文件 `proc_kill_unix.go` 与 `proc_kill_windows.go`，纯 Go 标准库/syscall 实现进程树级联强杀（零第三方依赖）。

#### `P0-08` [高危安全漏洞] 静态代码网关无 Python Fail-Open、`ValidateMutationLocks` 漏锁 `Entrypoint` 及 4 类 AST 绕过
- **位置**：[python_ast.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/python_ast.go#L41-L54)、[python_ast.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/python_ast.go#L161-L383)、[analyzer.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/analyzer.go#L20-L29)、[analyzer.go](file:///D:/vscode/AI/Evoregistry/internal/gateway/analyzer.go#L194-L222)、[state.go](file:///D:/vscode/AI/Evoregistry/internal/model/state.go#L85-L138)
- **根因与可复现绕过**：
  1. `FindPythonBinary()` 失败时 `Inspect()` 返回 `(nil, false)`，`SecurityGateway` 静默跳过 AST 审计并放行；
  2. `ValidateMutationLocks` 未锁定 `Payload.Entrypoint`、`Name` 与 `ParentHash == parent.ContentHash`，Darwin 可将 `main.py:execute` 改为 `main.js:execute` 切换至无 AST 保护的 Node 运行时；
  3. **扁平全局别名污染（死代码遮蔽）**：`import os as o; if False: import math as o; o.system("id")` 覆写全局 `aliases` 绕过拦截；
  4. **通配导入**：`from os import *; system("id")` 未被 `visit_ImportFrom` 拦截；
  5. **容器/高阶函数间接引用**：`[eval][0]("...")`、`{"e": eval}["e"]("...")` 因 `visit_Name` 仅在 `resolved != node.id` 时检查而被放行；
  6. **高危模块与反射面缺失**：缺失 `sys`（`sys.modules['os']`）、`pathlib`、`io.FileIO`、`codecs`、`shutil`、`asyncio`、`operator`、`urllib`/`http.client`/`ssl`、`__getattribute__`、`vars`、`globals()`、`posix_spawn` 等，且 `open()` 仅检字面量 `str`；
  7. `defaultForbidden` 写入 `"eval("` 而非裸名，无 Python 时 `eval ("...")` 带空格绕过。
- **修复要点**：非 `dev` 模式提交 Python 制品无可用解释器时 Fail-Closed；`ValidateMutationLocks` 严格锁定 `Entrypoint`、`Name`、`ParentHash` 并归一化 `ActorRole`；重构 `python_ast.go` 采用词法作用域栈、阻断 `from os import *` 与高危模块白/黑名单、无条件在 `visit_Name` 校验内建危险符号；补充基础 JS/Node 静态审计或收紧运行时准入。

#### `P0-09` [高危安全漏洞] `removeTempDirBestEffort` 跟随符号链接 `os.Chmod` 与 `readLimitedFile` TOCTOU 竞态
- **位置**：[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L715-L731)、[subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L606-L633)
- **根因**：① `removeTempDirBestEffort` 在 `WalkDir` 回退清理中未判断 `d.Type()&os.ModeSymlink != 0` 即调用 `os.Chmod(path, 0o644)`，容器/Wasm 在 `/workspace/out` 放置只读子目录 + 指向宿主机私钥/配置/WAL 的软链即可将其权限篡改为全局可读 `0o644`；② `readLimitedFile` 先 `os.Lstat` 再 `os.Open`（无 `O_NOFOLLOW` 或 `os.OpenRoot`），竞态窗口内替换为指向宿主机常规文件的软链即可读取最多 1MB 内容并回显泄漏。
- **修复要点**：`removeTempDirBestEffort` 显式跳过 `os.ModeSymlink` 与特殊设备文件；`readLimitedFile` 升级为 Go 1.24 原生 `os.OpenRoot(dir)` 或 `O_NOFOLLOW` 打开（并对目录结构做边界核验）。

#### `P0-10` [高危安全漏洞] 容器/MicroVM 网络隔离非默认 Fail-Closed、代理接线断链与 Wasmtime/Firecracker 缺陷
- **位置**：[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L269-L277)、[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L610-L620)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L457-L464)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L851-L869)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L933-L956)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L1102-L1128)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L795)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L982-L1005)
- **根因**：① `RequireIsolatedNetwork` 默认为 `false`（回退 Docker 默认 `bridge` 可绕过代理直连公网/内网）；② `bootstrap.go` 与 `SandboxService` 默认将代理绑在 `127.0.0.1:0`（容器内不可达），且 `SandboxService` 未透传 `NetworkName`/`ProxyHost`/`ContainerEngine`；③ Firecracker 快照恢复未重配 `vsockPath`/TAP/内存（无白名单工具恢复自带网卡快照仍留网络出口）且无并发分配器；④ Wasmtime `--dir=codeDir::/workspace/code` 可写、`-W memory-reservation` 非硬性上限、`base64` 解码无最大体积限制，`-S http=y` 存在绕过 guest `HTTP_PROXY` 直连宿主机网络风险。
- **修复要点**：生产态强制 `RequireIsolatedNetwork=true` 且核验网络为 `--internal`；补齐 `SandboxService` 容器配置透传；`codeDir` 改为只读挂载、限制 Wasm 载荷大小、校验 Firecracker 快照网络隔离与并发槽位互斥。

#### `P0-11` [高危安全漏洞] `/mcp`、`CoreService` 及多个控制面接口零鉴权；非 `dev` 模式漏配 Token 时 Fail-Open
- **位置**：[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L727)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L865-L905)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1032-L1199)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1538-L1619)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1789-L1791)、[rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go#L186-L187)、[rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go#L259)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L272-L302)、[loader.go](file:///D:/vscode/AI/Evoregistry/internal/config/loader.go#L33-L36)、[main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go#L118-L125)
- **根因**：① `POST /mcp`、`GET /mcp/sse`、`/v1/skills`、`/v1/incidents`、`/v1/darwin/budget`、`/v1/events`、`/v1/outbox`、`/metrics` 及拆分集群 `CoreService` 全量公开端点均未挂载鉴权；② `/v1/tools`、`/v1/routes`、`/v1/audit/*`、`/v1/approvals` 均以 `if a.Authz.Enabled()` 为前置分支，而 `config.prod.yaml` 未定义 Token，导致生产漏配时匿名裸奔；③ `NewAuthorizer` 将空 `mode` 视作 `devMode = true`；④ `LoadConfigFile` 从 `DefaultDevConfig()` 起步，YAML 漏写 `mode` 时静默降级为 `dev`。
- **修复要点**：非 `dev` 模式启动阶段强制检查存在有效 `AdminToken` 或 `RBACPrincipals`（否则 Fail-Closed 拒绝启动）；`LoadConfigFile` 显式校验 `mode` 或默认 `standalone`；`/mcp`、`/mcp/sse` 与全部控制面/集群 `CoreService` 端点统一接入 `authz.Authorizer` 与命名空间过滤。

#### `P0-12` [高危安全漏洞] 多租户 RBAC 跨租户越权（IDOR）、审批 SoD 失效、`reviewed_by` 伪造与安全清单绕过
- **位置**：[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L801-L855)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L907-L1030)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1201-L1536)、[rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go#L45-L87)
- **根因**：① `promote`/`rollback`、`/v1/skills`、`/v1/vcr`（错用 `PermRouteManage` 而非 `PermVCRRead`）、`/v1/outbox/{id}/replay` 缺失命名空间归属校验，`/v1/policy/callbacks` 与 `/v1/observability/traces` 硬编码 `DefaultNamespace`；② 审批/解封未校验 `ap.RequestedBy != p.ID`（允许自提自批）；③ 请求体显式传入 `reviewed_by`/`approver`/`created_by` 会覆盖真实身份 `p.ID` 污染存证；④ `POST /v1/tools` 省略 `parent_hash` 可跳过 `approve_security_manifest` 工单创建（且即便创建也不阻断进入 `active`，还吞掉 `PutApproval` 错误）；⑤ `unquarantine` 批量关单未校验 `ap.TargetHash == req.TargetHash`；⑥ `approvalMu` 仅限单进程，多副本下存在重复审批 TOCTOU。
- **修复要点**：全路径强制提取并校验目标资源 `namespace`；审批/解封严格执行 `ap.RequestedBy != p.ID` 并无条件使用 `p.ID` 覆写 `ReviewedBy`/`CreatedBy`；对同名工具自动检索父版本对比 `SecurityManifest` 并在审批完成前阻断上线；`unquarantine` 校验 `TargetHash` 精确匹配；存储层为 `ApprovalRequest` 增加状态 CAS 更新。

#### `P0-13` [高危安全漏洞] 集群单共享 `InternalToken` 全能信任、动态订阅 SSRF 与密钥域混用
- **位置**：[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L95-L100)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L123-L126)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L314-L715)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L856-L866)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L369-L372)、[webhook_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/webhook_bus.go#L355-L378)、[webhook_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/webhook_bus.go#L498-L500)
- **根因**：六组件共享同一 `InternalToken` 无按服务作用域限制；`RuntimeService /v1/execute` 直接执行请求体源码而不校验账本存在性与 `active` 状态；`POST /v1/internal/events/subscribe` 仅拦 LinkLocal（未拦私网与 `100.64.0.0/10`）、无数量上限、并将集群 `WebhookSecret` 附加至任意注册 URL；`PolicyWebhookSecret` 为空时自动复用 `EventBusWebhookSecret` 混淆信任域；`WebhookBus` 签名无时间戳防重放。
- **修复要点**：分离 `PolicyWebhookSecret` 与 `EventBusWebhookSecret`（禁止跨信任域回退）；`RuntimeService` 校验制品 `content_hash` 与账本 `active` 状态；动态订阅增加端点数量上限、TTL、URL 白名单与完整 SSRF 校验；规划拆分服务级 Scoped Token（或 mTLS）。

#### `P0-14` [高危安全漏洞] 4 处单请求 / 线协议远程 OOM 与栈溢出崩溃簇
- **位置与根因**：
  1. **JSON Schema 超大指数 OOM**：[validator.go](file:///D:/vscode/AI/Evoregistry/internal/schema/validator.go#L1264-L1270) 对 `json.Number("1e999999999")`（仅 11 字节）直接调用 `new(big.Rat).SetString(s)` 触发数 GB 内存分配；
  2. **MCP 会话无界堆积 OOM + $O(N^2)$ 锁阻塞**：[sse.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/sse.go#L64-L83) `s.sessions` 无容量上限，且每次 `initialize` 在全局写锁下全表线性扫描；
  3. **深层递归 Stack Overflow（不可 `recover()`）**：[jsonpath.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/jsonpath.go#L210-L311) `deepCopyValue`（缺环检测与深度限制）、[yaml.go](file:///D:/vscode/AI/Evoregistry/internal/config/yaml.go#L174-L345) 与 [validator.go](file:///D:/vscode/AI/Evoregistry/internal/schema/validator.go#L229-L590)（非 `$ref` 嵌套无深度限制，且 `uniqueItems`/`enum` 绕过步数预算）；
  4. **线协议无界控制行 OOM**：[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L214)、[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L275)、[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L609) 及 [redis_redlock.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/redis_redlock.go#L252) 调用无上限 `ReadString('\n')`。
- **修复要点**：限制 `toBigRat` 科学计数法指数范围（如 `|exp| <= 1000`）；`s.sessions` 增加最大容量与 LRU/最小堆淘汰并避免全表扫描；全部递归路径强制 `maxDepth = 64` 及 `visited` 环检测；实现 `readLineBounded(r, maxBytes)` 替代无上限 `ReadString('\n')`。

#### `P0-15` [重大 Bug / 高危漏洞] 高并发容错、预算绕过、HMAC 溢出与脱敏泄漏簇
- **位置与根因**：
  1. **Router 冷启动 Panic**：[router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go#L38-L80) 未预置空快照 map，远端瞬断导致 `r.snapshot` 为 `nil`，后续 `Resolve`/`Commit` 空指针崩溃；
  2. **NATSBus 全局死锁**：[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L210-L211)、[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L429-L456) 握手后清除连接 Deadline，阻塞写长期占用 `connMu` 死锁 `readLoop` 与 `Close()`；
  3. **Darwin 锁 TTL 过短与卡死**：[worker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/worker.go#L107)、[worker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/worker.go#L171)、[worker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/worker.go#L344-L460) 硬编码 `cooldown = 5s` 直接作锁 TTL（真实 LLM 调用常超 30s），并发写覆盖 `AttemptCount`，`SubmitArtifact` 失败致工单永久卡死在 `verifying`；
  4. **BudgetGuard `NaN` 毒化与溢出**：[budget.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/budget.go#L135-L233) 未拦 `NaN`/`Inf`（毒化当日 `dayCost` 使 24h 配额失效）、负数（清空整分钟分桶）及 `int64` 加法溢出，`res.settled` 无锁竞态；
  5. **HMAC 时间戳溢出绕过**：[hmac.go](file:///D:/vscode/AI/Evoregistry/internal/policy/hmac.go#L62-L68) 远未来时间戳致 `now.Sub(...) == math.MinInt64`，`-diff` 有符号溢出仍为负数，绕过 `diff > maxSkew` 防重放；
  6. **Redactor 截断与漏检**：[redactor.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/redactor.go#L11-L25)、[redactor.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/redactor.go#L60-L96) 中 `bearerPattern` 缺 `+/=~`（截断泄露 Base64 Token）、`sensitiveKeyFragments` 缺 `x-api-key`/URL userinfo/PEM/JWT/嵌套 JSON 字符串/具体类型 `map[string]string`；[llm_provider.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/llm_provider.go#L123) 直接拼接未脱敏 `ParentCode` 外发外部 LLM。
- **修复要点**：逐项补齐空快照预置、写超时、合理 TTL/续租与工单状态回滚、`math.IsNaN`/`IsInf`/负值/溢出守卫、`math.MinInt64` 安全绝对值差、以及 `Redactor` 全模式脱敏升级。

#### `P0-16` [高危部署缺陷] Helm 生产网络隔离失效、微服务断链退化与 `Dockerfile` 默认公网 `--dev`
- **位置**：[networkpolicy.yaml](file:///D:/vscode/AI/Evoregistry/deployments/helm/evoregistry/templates/networkpolicy.yaml#L9-L48)、[service.yaml](file:///D:/vscode/AI/Evoregistry/deployments/helm/evoregistry/templates/service.yaml#L1-L17)、[deployment-core.yaml](file:///D:/vscode/AI/Evoregistry/deployments/helm/evoregistry/templates/deployment-core.yaml#L36-L98)、[values.yaml](file:///D:/vscode/AI/Evoregistry/deployments/helm/evoregistry/values.yaml#L18-L30)、[Dockerfile](file:///D:/vscode/AI/Evoregistry/Dockerfile#L2-L24)
- **根因**：① `NetworkPolicy` 未区分 Pod 角色且出向规则缺失 `to:` 选择器，等价放行 `0.0.0.0/0`（不可信沙盒/runtime 可直连公网 443、PG `5432`、NATS `4222`）；② 未给 `runtime`/`telemetry` 创建 K8s Service 且 `core` 未传 `--runtime-url`/`--telemetry-url`，静默退化为本地 Mock 且 `tel=nil`；③ `deployment-core.yaml` 未注入 `auth.adminTokenKey` Secret；④ `Dockerfile` 默认 `CMD ["server", "--dev", "--addr", "0.0.0.0:8080"]`，基础镜像未固定 `@sha256` digest，运行 UID `10001` 与 Helm `65532` + 只读根盘无 `/data` 挂载冲突。
- **修复要点**：按组件拆分严格 `NetworkPolicy`；补齐 `runtime`/`telemetry` Service 与 `core` 接线；注入 Secret；`Dockerfile` 改为安全非 `--dev` 启动、统一 UID `65532`、固定基础镜像 digest 并挂载 `/data`。

---

### 3.2 中型 Bug 与中高风险隐患（P1，共 24 项）

| 编号 | 模块与精确位置 | 缺陷描述与触发场景 | 修复方向 |
| :--- | :--- | :--- | :--- |
| `P1-01` | [locker.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/locker.go#L130-L206)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L332) | `PostgresAdvisoryLocker` 与 `SQLStore` 共用 16 连接池存在池级自死锁；取消路径忽略解锁失败未强关连接；`Raw` 关闭未返回 `driver.ErrBadConn` | 为锁分配独立小型连接池；取消失败与异常强制返回 `ErrBadConn` |
| `P1-02` | [driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L405)、[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L564-L572)、[driver.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/driver.go#L757-L916) | 丢弃 `'Z'` `ReadyForQuery` 事务状态字节且 `ResetSession` 不回滚脏事务；丢弃 `'K'` 无 `CancelRequest`；`resultRows` 无上限、`parseRowDescription` 直接按 `numCols` 预分配、`parseDataRow` 32 位加法溢出 | 追踪 `txStatus` 并在 `ResetSession` 回滚 `'T'`/`'E'`；保存 `BackendKeyData`；约束结果集/列数上限 |
| `P1-03` | [memory_wal.go](file:///D:/vscode/AI/Evoregistry/internal/store/memory_wal.go#L119-L426) | `Artifact`/`Snapshot`/`Run` 读写缺深拷贝导致共享引用逃逸与 Data Race；`replayWAL` `Scanner` 4MB 硬限导致写入 >4MB 后永久无法重启；重放吞错且未护 `dead_letter` 单调性 | 全量读写补齐 `clone*`；改用流式帧读；保护 `dead_letter` 不被旧 `pending` 覆盖 |
| `P1-04` | [clone.go](file:///D:/vscode/AI/Evoregistry/internal/store/clone.go#L29-L164) | 遗漏 `[]byte`/`[]int64`/`[]bool`/`[]map[string]any` 等类型；`append([]string(nil), ...)` 将非 nil 空切片 `[]string{}` 转为 `nil`，触发 `CanonicalJSON` 哈希漂移与双锁误报 | 补全引用类型克隆并保留非 nil 空切片语义 |
| `P1-05` | [sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go#L105-L169)、[sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go#L215-L1120)、[sql_schema.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_schema.go#L65-L121) | 所有 `Get*`/`List*` 吞掉 DB 错误并缺 `context.Context`；`PutArtifact` 忽略 `RowsAffected` err；`PutApproval` `ON CONFLICT` 缺列更新与 CAS；SQLite 未开 `foreign_keys`；`idx_snapshots_tool_hash`/`idx_outbox_pending` 索引不匹配；PG 每次启动 `ALTER TABLE` 锁表 | 演进 `*Context` 方法并透传错误；修复索引、DDL 与 `PutApproval` CAS |
| `P1-06` | [router.go](file:///D:/vscode/AI/Evoregistry/internal/alias/router.go#L212-L450)、[sql_store.go](file:///D:/vscode/AI/Evoregistry/internal/store/sql_store.go#L416-L480) | 路由读-改-写无乐观锁/版本号 CAS，多副本并发晋升与回滚出现 Lost Update；路由事件未走 Outbox；`SQLStore.GetRoute` 吞错致回退陈旧快照 | 为 `AliasRoute` 增加 `version` 列与 CAS 更新，路由事件纳入 Outbox |
| `P1-07` | [canonical.go](file:///D:/vscode/AI/Evoregistry/internal/hash/canonical.go#L15-L71) | 默认转义 `< > &` 为 `\u003c`（违背 RFC 8785 跨语言哈希一致）、保留 `json.Number` 原始词法（`1.0` vs `1`、`-0.0` vs `0`）、非法 UTF-8 静默替换为 `U+FFFD` 存碰撞风险 | 禁用 HTML 转义、校验 UTF-8 合法性、规整数值字面量（需第 6 章决策确认） |
| `P1-08` | [audit.go](file:///D:/vscode/AI/Evoregistry/internal/authz/audit.go#L89-L360)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1081-L1194) | `Record()` 吞掉落盘错误（Fail-Open 审计）；短写破坏磁盘链且无 `fsync`；4MB `Scanner` 重启死锁；超过 10000 条后 `VerifyChain`/`Export*` 丢弃磁盘历史；`RLock` 下全量验链阻塞写且整包缓冲导出；`computeAuditHash`/`cloneAuditEntry` 吞错 | 关键写操作改用 `RecordErr()` 并加 `fsync`/偏移回滚；改为流式读取与导出 |
| `P1-09` | [yaml.go](file:///D:/vscode/AI/Evoregistry/internal/config/yaml.go#L37)、[yaml.go](file:///D:/vscode/AI/Evoregistry/internal/config/yaml.go#L362-L496)、[yaml.go](file:///D:/vscode/AI/Evoregistry/internal/config/yaml.go#L649-L678) | 块标量首行 `#` 注释/shebang（如 `#!/usr/bin/env python3`）被预处理静默删除；普通标量撇号（`It's ok # note`）破坏注释剥离；未知转义静默吞反斜杠（`"C:\data"` -> `"C:data"`）；重复键静默覆盖 | 重构块标量原始行解析、限制引号态仅于标量首字符触发、拒绝非法转义与重复安全键 |
| `P1-10` | [main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go#L259-L263)、[main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go#L468-L472) | `http.Server` 缺失 `ReadTimeout`、`IdleTimeout`、`MaxHeaderBytes` 及原生 TLS 支持（易受慢速 POST/空闲连接耗尽攻击） | 补齐超时与头大小上限（SSE 路径按需豁免写超时），新增可选 TLS 证书配置 |
| `P1-11` | [sse.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/sse.go#L511-L529) | `validateMCPOrigin` 无条件放行任意端口 `localhost`/`127.0.0.1` 且剥离 scheme/port，无法防御 DNS Rebinding | 增加严格 `Origin` + `Host` 白名单校验，默认比对完整 origin（scheme+host+port） |
| `P1-12` | [server.go](file:///D:/vscode/AI/Evoregistry/internal/mcp/server.go#L347-L379)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L446-L479) | `shadow_mirror` 在获取 `mirrorSem` **前**无界起 goroutine 堆积大参数，且与主调用/遥测共享可变 `args` map | 改为非阻塞尝试获取信号量（满则跳过并计数）并对 `args` 做深拷贝 |
| `P1-13` | [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L388-L393)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L645-L683)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L1029-L1068) | `ValidateConnectAuthority` 端口哨兵仅测 `"1"` 和 `"65534"` 可被 `[0-9]{2,4}` 正则放行 `22`/`3306`/`6379`；转发请求/响应体与 `CONNECT` 隧道均缺超时与字节上限；`p.sessions` 无上限 | 严格要求端口显式字面匹配 `443`；为代理流加 idle/total 超时与流量配额及会话上限 |
| `P1-14` | [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L111-L258)、[proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L937-L960) | VCR 键仅 `Method + URL`（缺租户/工具/哈希/请求体摘要）致跨工具污染；`Delete` 未调 `redactVCRKey` 删不掉脱敏记录；响应体与 `addExchange` 头未脱敏；持久化在锁外执行存在乱序竞态 | VCR 键纳入租户+工具+请求体哈希；`Delete` 统一脱敏；响应体与内存样本全脱敏 |
| `P1-15` | [container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L252-L267)、[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L555-L648) | `AllowedImagePrefixes` 无尾 `/` 可被 `registry.internal.evil.com` 绕过；`NetworkName` 允许 `"host"`/`"container:<id>"`；`User` 未禁 `"0:0"`/`"root"`；`-e HTTP_PROXY` 在 `/proc/cmdline` 暴露令牌 | 强制前缀边界 `/` 或主机精确匹配；禁止危险网络与 root；令牌改走 `0600` `--env-file` |
| `P1-16` | [subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L212-L290)、[subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L436-L525) | 相对 `WorkBaseDir` 未转 `filepath.Abs` 导致路径双拼必失败；保留环境变量黑名单漏掉 `COMSPEC`/`LD_AUDIT`/`GLIBC_TUNABLES`/`NODE_EXTRA_CA_CERTS`/`SOCKS_PROXY` 等；未拒 `NO_PROXY=*` | 统一 `filepath.Abs`；补齐敏感环境变量黑名单并校验 `NO_PROXY`；`egress_allowlist` 非空且 `Egress==nil` 时 Fail-Closed |
| `P1-17` | [microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L537-L565)、[microvm_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/microvm_runner.go#L1417-L1448) | `waitForSocket` 消费了容量 1 的 `procDone`，导致 Firecracker 早退时 `waitProcessExit` 必卡满 3 秒 | 改为 `close(done)` 广播退出状态 |
| `P1-18` | [subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L283-L285)、[container_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/container_runner.go#L424-L426)、[skill_dag.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/skill_dag.go#L134-L185) | 全链路 `TimeoutMS` 无上限钳位可挂死或 `int64` 溢出；`SkillOrchestrator` 宽扇出获取 `sem` 前一次性深拷贝全图 $O(N^2 \times \text{Scope})$ 且下游忽略 `ctx.Done()` 时无限阻塞 | 统一钳位 `TimeoutMS <= 300_000`；获取信号量后再按依赖祖先切片拷贝并支持 `ctx.Done()` 提前解脱 |
| `P1-19` | [runner.go](file:///D:/vscode/AI/Evoregistry/internal/sandbox/runner.go#L188-L267) | `non_idempotent` 写工具在人工审批前已推进为 `model.ArtifactActive`，按 Hash 直调可能提前执行未获批写工具 | 调整为待审批门禁态或阻塞直至人工审批通过（见第 6 章决策 5） |
| `P1-20` | [callback.go](file:///D:/vscode/AI/Evoregistry/internal/policy/callback.go#L185-L243)、[engine.go](file:///D:/vscode/AI/Evoregistry/internal/policy/engine.go#L159-L380)、[dispatcher.go](file:///D:/vscode/AI/Evoregistry/internal/policy/dispatcher.go#L78-L150)、[webhook_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/webhook_bus.go#L161-L456) | 回调未核对 `ContentHash == rec.Subject`；`dispatcher`/`webhook_bus` 漏拦 CGNAT `100.64.0.0/10`、NAT64 `64:ff9b::/96`、废弃 IPv4 兼容 IPv6；去重表满后 Go Map 随机驱逐活跃键；`dispatcher` 空密钥未 Fail-Closed；`WebhookBus` 退避位移 `attempt >= 57` 溢出且 `Publish` 同步阻塞 | 强绑定回调元数据；统一安全拨号器；改用有序/到期淘汰；空密钥 Fail-Closed；退避封顶 |
| `P1-21` | [services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L305-L311)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L551)、[services.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/services.go#L1252-L1297)、[remote_store.go](file:///D:/vscode/AI/Evoregistry/internal/cluster/remote_store.go#L30-L32) | 拆分集群未配 `WebhookSecret` 时 `WebhookBus` 投递全量 401；`TTLMS` 无上下界可溢出；`httpCaller` 未禁重定向且除路由外其余方法吞 RPC 错误 | `WebhookBus` 支持 Bearer 或强制要求密钥；钳位 `TTLMS`；禁重定向并透传关键错误 |
| `P1-22` | [redis_redlock.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/redis_redlock.go#L107-L212)、[nats_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/nats_bus.go#L320-L718)、[memory_bus.go](file:///D:/vscode/AI/Evoregistry/internal/events/memory_bus.go#L29-L53) | `Redlock` 仅解锁 `acquiredNodes`（漏解锁超时节点）、`once.Do` 封死失败重试、无节点去重与 TLS；`NATSBus` `dispatchCh` 满静默丢消息、无 `recover()`、重连丢 `inboxes`、未校验帧尾 `\r\n` 与通配符；`MemoryBus` 无超时/`recover()` 且共享 `evt.Data` | `Redlock` 全节点解锁并允许失败重试；`NATSBus` 补齐丢弃告警、`recover()`、帧尾与通配符校验 |
| `P1-23` | [collector.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/collector.go#L85-L199)、[llm_provider.go](file:///D:/vscode/AI/Evoregistry/internal/darwin/llm_provider.go#L162-L289)、[metrics.go](file:///D:/vscode/AI/Evoregistry/internal/observability/metrics.go#L68-L391)、[tracer.go](file:///D:/vscode/AI/Evoregistry/internal/observability/tracer.go#L150-L499)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1658-L1664) | `collector` 窗口无限累积且 `Publish` 失败后永久不重触发自愈；`ExtractPatchedSource` $O(N^2)$ CPU 耗尽；`evoregistry_darwin_runs` 标签错用 `fixing`/`resolved`（应为 `mutating`/`promoted`）；`metrics` 未拦 `NaN`/`Inf` 毒化 OTLP、缺 `\r` 转义与指标名校验、写响应持 `RLock`；`middleware` 未限 `r.Method` 高基数；`tracer.Stop` 超时泄漏与双循环竞态 | 窗口 LRU 上限、失败不置通知标志；单遍 JSON 扫描提取补丁；对齐指标状态名、拦截 `NaN`/`Inf`/非法 `Method`、释放锁后再写 HTTP 响应、修复 `tracer.Stop` 状态锁 |
| `P1-24` | [index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L814-L842)、[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L1003-L1018)、[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L1168-L1175)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L687-L692)、[bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1595-L1613)、[release.yml](file:///D:/vscode/AI/Evoregistry/.github/workflows/release.yml#L22-L125) | `refreshAll()` 漏传 `authHeaders()`（开启 RBAC 后刷新 401）；`renderSkillDAG` 无记忆化 DFS 遇 ~30 节点环图指数级挂死浏览器；缺 `X-Frame-Options: DENY` / `CSP` / `nosniff`；生产态暴露 `/v1/demo/trigger-evolution` 且多路由在鉴权前读 Body / 暴露 404 Oracle；CI Actions 未固定 Commit SHA 且漏上传 `dist-helm/SHA256SUMS` | 全请求补齐 `authHeaders()`、DFS 记忆化 + 展示审批上下文；加安全响应头；生产态禁用演示路由、前置鉴权；Actions 锁 SHA 并上传 `SHA256SUMS` |

---

### 3.3 微型 Bug 与工程卫生项（P2，共 15 项）

1. [local_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/local_runner.go#L112)：`artifact.ContentHash[:15]` 未检查长度，短哈希或空串引发切片越界 Panic。
2. [proxy.go](file:///D:/vscode/AI/Evoregistry/internal/egress/proxy.go#L1086)：`hopByHopHeaders` 误写复数 `"Trailers"`（RFC 7230/9110 标准为单数 `"Trailer"`）。
3. [subprocess_runner.go](file:///D:/vscode/AI/Evoregistry/internal/runtime/subprocess_runner.go#L550)：`parseEntrypoint` 未拦截 Windows 保留设备名（`CON`/`NUL`/`PRN`/`AUX`/`COM1`/`LPT1`）。
4. [state.go](file:///D:/vscode/AI/Evoregistry/internal/model/state.go#L150)：`ValidateAliasRef` 对 `sha512:` 误用 `HasPrefix` 而非 `Contains`，`tool:foo@sha512:...` 可绕过禁哈希硬编码校验；`ValidateArtifactTransition` 允许未知或终态自流转（`from == to`）。
5. [rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go#L134-L145)、[rbac.go](file:///D:/vscode/AI/Evoregistry/internal/authz/rbac.go#L203-L256)：`ExtractNamespace` 对非法前缀静默回落 `"default"`；`NewAuthorizer` 未检测重复 Token 或重复 Principal ID（如撞名 `"admin-token"`）；`audit.go:371-385` CSV 公式注入防线建议补齐 `\v`/`\f`/`\u00a0`/`|`/`%`。
6. [plugins.go](file:///D:/vscode/AI/Evoregistry/internal/policy/plugins.go#L112-L196)：企微/Slack 插件拼接不可信 `Subject`/错误摘要时未转义 Markdown 与 `<!channel>`/`<https://evil|link>` 注入。
7. [dsn.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/dsn.go#L175-L199)、[dsn.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/dsn.go#L228-L234)：`splitLibpqPairs` 闭合单引号后未校验空白分隔符；`connect_timeout` 大整数转 `time.Duration` 可溢出为负数；[scram.go](file:///D:/vscode/AI/Evoregistry/internal/store/pgwire/scram.go#L42-L94) 未按 RFC 5802 §5.1 拒绝 `m=` 扩展、未校验 salt 最小长度与 serverNonce 字符集，`maxSCRAMIterations = 1000000` 偏高且未复用 HMAC 对象。
8. [validator.go](file:///D:/vscode/AI/Evoregistry/internal/schema/validator.go#L596)、[formats.go](file:///D:/vscode/AI/Evoregistry/internal/schema/formats.go#L38-L78)：`email` 放行 `a@.b`/`a@b..c`、`uri` 未拦控制字符；步数耗尽错误 Keyword 误标为 `"$ref"`；忽略 `unevaluatedProperties`/`dependentSchemas` 等 Draft 2020-12 关键字。
9. [index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L232)、[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L760)、[index.html](file:///D:/vscode/AI/Evoregistry/web/console/index.html#L1041)：`#adminTokenInput` 缺 `autocomplete="off"`；前端 `canonicalJSON` 对比 `security_manifest` 未对数组排序；离线审批写入 `rt.mode = "canary"`（正确枚举为 `"canary_split"`）。
10. [bootstrap.go](file:///D:/vscode/AI/Evoregistry/internal/app/bootstrap.go#L1707)：`defaultSeedSource` 遗漏 `microvm`/`firecracker`/`wasmtime` 模式；`/v1/health` 暴露内部 `EgressProxy.Addr()`/`llm_provider`。
11. [main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go#L94-L95)、[main.go](file:///D:/vscode/AI/Evoregistry/cmd/evoregistry/main.go#L277-L283)：支持通过 CLI Flag 传密钥易在 `/proc/<pid>/cmdline` 与 `ps` 暴露；异常退出分支漏调 `stop()`。
12. [README.md](file:///D:/vscode/AI/Evoregistry/README.md#L29-L86)：文档状态漂移（仍写 `Phase 4 待启动` 与 `当前 v0.2.0`），目录树遗漏 `internal/authz`、`internal/observability`、`internal/cluster` 与 Helm 清单。
13. [docker-compose.yml](file:///D:/vscode/AI/Evoregistry/deployments/docker-compose.yml#L7-L48)：镜像标签仍为 `evoregistry:v4.0`；`core` 未挂载 `config.prod.yaml`；`runtime-pool` 监听 `0.0.0.0:18081` 建议划入 `internal: true` 隔离网桥。
14. [Makefile](file:///D:/vscode/AI/Evoregistry/Makefile#L8-L30)：`clean` 使用 POSIX `rm -rf`，Windows `build` 产物缺失 `.exe` 后缀。
15. [envelope.go](file:///D:/vscode/AI/Evoregistry/pkg/cloudevents/envelope.go#L58-L64)、[collector.go](file:///D:/vscode/AI/Evoregistry/internal/telemetry/collector.go#L193-L199)、[service.go](file:///D:/vscode/AI/Evoregistry/internal/ledger/service.go#L229-L235)：随机 ID 熵位数偏低（`IncidentID` 仅 32-bit、`AttestationID` 48-bit、`EventID` 64-bit），建议统一升级为 128-bit 且 `rand.Read` 失败不再静默退化为可预测时间戳。

---

## 4. 四波次分阶段实施路线图与 WBS 任务拆解 (4-Wave Execution Plan)

> 为控制单次变更半径与回归风险，按 **4 个独立可验收波次（Waves）** 推进，每波次完成后均须通过第 5 章全部离线验证门禁。

### Wave 1：零信任网络安全、沙盒隔离与多租户 RBAC 封堵（最高优先级）

- [x] **H1-01** `✅ 已完成 (2026-12-19)`：抽取纯 Go 共享安全拨号器（基于 `netip.Addr.Unmap()` 一次解析直连并阻断环回/私网/云元数据/`100.64.0.0/10`/`64:ff9b::/96`），统一接入 `egress.TransparentProxy`、`egress.ControlledProxy`、`events.WebhookBus` 与 `policy.Dispatcher`（解决 `P0-06`, `P1-13`, `P1-20`）
- [x] **H1-02** `✅ 已完成 (2026-12-19)`：`ControlledProxy` 禁用 3xx 重定向与环境代理并设超时；`TransparentProxy.EndSession` 原子强关该会话全部活跃 `CONNECT` 隧道；修复 `hopByHopHeaders` `"Trailer"` 拼写与端口字面校验 `443`（解决 `P0-06`, `P1-13`, `P2-02`）
- [x] **H1-03** `✅ 已完成 (2026-12-19)`：`removeTempDirBestEffort` 显式跳过 `os.ModeSymlink`；`readLimitedFile` 升级 `os.OpenRoot`/`O_NOFOLLOW`；实现跨平台进程树强杀（Unix `Setpgid` + 负 PID `SIGKILL` / Windows Job Object）；修复相对 `WorkBaseDir` 双拼与保留设备名/环境变量黑名单（解决 `P0-07`, `P0-09`, `P1-16`, `P2-03`）
- [x] **H1-04** `✅ 已完成 (2026-12-19)`：`model.ValidateMutationLocks` 锁定 `Entrypoint`/`Name`/`ParentHash` 并归一化 `ActorRole`；修复 `ValidateAliasRef` `sha512:`；`python_ast.go` 改为作用域栈分析、阻断 `from os import *`/`[eval][0]`/`sys.modules` 等 4 类绕过，非 `dev` 模式无 Python 时 Fail-Closed（解决 `P0-08`, `P2-04`）
- [x] **H1-05** `✅ 已完成 (2026-12-19)`：容器/MicroVM 生产态默认开启 `RequireIsolatedNetwork=true` 与 `--internal` 校验；补齐 `SandboxService` 容器配置透传与 `--env-file` 令牌保护；Wasmtime `/workspace/code` 只读与载荷上限、Firecracker 快照网络隔离校验（解决 `P0-10`, `P1-15`, `P1-17`）
- [x] **H1-06** `✅ 已完成 (2026-12-19)`：非 `dev` 模式无 `AdminToken`/`RBACPrincipals` 启动 Fail-Closed；`LoadConfigFile` 不再静默继承 `dev`；将 `/mcp`、`/mcp/sse`、`/v1/skills`、`/v1/incidents`、`/v1/darwin/budget`、`/v1/events`、`/v1/outbox` 与集群 `CoreService` 纳入多租户 RBAC；生产态关闭 `/v1/demo/trigger-evolution` 与前置鉴权（解决 `P0-11`, `P1-24`）
- [x] **H1-07** `✅ 已完成 (2026-12-19)`：补齐 `promote`/`rollback`/`vcr`/`outbox replay`/`skills`/`policy/callbacks`/`traces` 命名空间隔离；审批/解封强制 SoD（`RequestedBy != p.ID`）、无条件绑死 `p.ID` 覆写 `ReviewedBy`/`CreatedBy`、核验 `TargetHash`、阻断未获批 `SecurityManifest`/`non_idempotent` 制品进入 `active`（解决 `P0-12`, `P1-19`）
- [x] **H1-08** `✅ 已完成 (2026-12-19)`：分离 `PolicyWebhookSecret` 与 `EventBusWebhookSecret`；`RuntimeService /v1/execute` 校验账本 `active` 准入；动态订阅加限额/TTL/SSRF 防护；`WebhookBus` 加时间戳防重放与空密钥 Fail-Closed（解决 `P0-13`, `P1-20`, `P1-21`）
- [x] **H1-09** `✅ 已完成 (2026-12-19)`：修复 `policy/hmac.go` `math.MinInt64` 溢出；升级 `telemetry/redactor.go`（Base64 Bearer `+/=~`、`x-api-key`、URL userinfo/query、嵌套 JSON、`map[string]string`、PEM/JWT）与 `ParentCode` 脱敏；修复企微/Slack Markdown 注入（解决 `P0-15`, `P2-06`）
- [x] **H1-10** `✅ 已完成 (2026-12-19)`：修复控制台 `refreshAll()` 携带 `authHeaders()`、安全响应头（`X-Frame-Options: DENY`/`CSP`/`nosniff`）、`renderSkillDAG` 记忆化防环图卡死、展示完整审批上下文、`autocomplete="off"` 与 `canary_split` 枚举修正（解决 `P1-24`, `P2-09`）

### Wave 2：MySQL 级存储持久性、PG Wire 状态机与审计链硬化

- [x] **H2-01** `✅ 已完成 (2026-12-19)`：重构 `pgwire` `authenticate()` 与 `scramClient` 为严格 SASL 状态机（拦截跳过 `SASLContinue` 与明文降级）；按 RFC 5802 校验 `m=`/salt/nonce 并降低默认迭代上限/复用 HMAC（解决 `P0-01`, `P2-07`）
- [x] **H2-02** `✅ 已完成 (2026-12-19)`：加固 `pgwire` TLS（禁用隐式明文降级、修复 `verify-ca` 复用预加载 `RootCAs` 与 SNI）、严格校验 `SearchPath` 与 C-String `\x00`、在 `'Z'` 追踪事务状态并在 `ResetSession` 自动回滚脏事务、保存 `BackendKeyData` 支持 `CancelRequest`、限制 `resultRows`/`numCols`（解决 `P0-02`, `P1-02`, `P2-07`）
- [x] **H2-03** `✅ 已完成 (2026-12-19)`：`EmbeddedStore` 增加跨平台 POSIX 父目录 `fsync`、写入/`Sync` 失败 `Truncate` 回滚偏移量并防 `seq` 复用、移除 `recover()` 的 `io.ReadAll(r)` 与无界 `ReadBytes`、引入进程排他文件锁与唯一临时文件名（解决 `P0-03`）
- [x] **H2-04** `✅ 已完成 (2026-12-19)`：`MemoryWALStore` 补充 `f.Sync()`、单事务 CRC32 原子帧与短写 `Truncate` 回滚；补齐全量读写深拷贝并替换 4MB `Scanner` 为有界流式读；保护 `dead_letter` 单调性（解决 `P0-04`, `P1-03`）
- [x] **H2-05** `✅ 已完成 (2026-12-19)`：改造 Outbox 租约接口引入 `ownerToken` 与 DB 服务端时钟 `NOW()`；`ledger.Service` 改为事务插入 Outbox 行时原子预占，消除 `SQLStore` 先 Claim 后 Insert 失效与跨副本误释租约（解决 `P0-05`）
- [x] **H2-06** `✅ 已完成 (2026-12-19)`：`clone.go` 补全全部引用类型并保留非 nil 空切片；`AuditLog` 关键写路径改用 `RecordErr()` 并加 `fsync`/偏移回滚、流式读与流式导出、解除 4MB 行死锁并支持全量磁盘验链（解决 `P1-04`, `P1-08`）
- [x] **H2-07** `✅ 已完成 (2026-12-19)`：`SQLStore` 演进 `*Context` 方法并透传 DB 读错误、补充 `ListApprovalsErr`/`RecordAttestation` 消除 `RemoteStore` 吞错与 `ArtifactTesting` 重复回放、修正 `PutApproval` 全列更新与状态 CAS、补齐 SQLite `foreign_keys` 与复合/部分索引；按决策结果推进 `CanonicalJSON` RFC 8785 规范化（解决 `P1-05`, `P1-07`）

### Wave 3：高并发容错、自研解析器抗 DoS 与自治引擎闭环

- [x] **H3-01** `✅ 已完成 (2026-12-19)`：`Router` 启动预置空快照 map 防冷启动 Nil Panic；为 `AliasRoute` 增加 `version` 列实现跨副本乐观锁 CAS，路由变更事件纳入 Outbox 广播（解决 `P0-15`, `P1-06`）
- [x] **H3-02** `✅ 已完成 (2026-12-19)`：`NATSBus` 写路径补齐写超时防 `connMu` 全局死锁、限制单行读取长度、丢消息告警、`recover()`、重连补 `inboxes`、校验帧尾 `\r\n` 与通配符；`RedisRedlock` 限制行长、向全部节点释放、支持失败重试与节点去重（解决 `P0-14`, `P0-15`, `P1-22`）
- [x] **H3-03** `✅ 已完成 (2026-12-19)`：`mcp.Server` `s.sessions` 增加最大容量与 LRU/到期淘汰；`validateMCPOrigin` 严格校验完整 origin 防 DNS Rebinding；`shadow_mirror` 非阻塞抢信号量并深拷贝 `args`；`http.Server` 补齐 `ReadTimeout`/`IdleTimeout`/`MaxHeaderBytes`（解决 `P0-14`, `P1-10`, `P1-11`, `P1-12`）
- [x] **H3-04** `✅ 已完成 (2026-12-19)`：`schema/validator.go` 限制 `toBigRat` 科学计数法指数范围防 `1e999999999` OOM，全部递归关键字与 `deepCopyValue` 增加 `maxDepth=64` 与环检测，`uniqueItems`/`enum` 计入 `evalBudget`（解决 `P0-14`）
- [x] **H3-05** `✅ 已完成 (2026-12-19)`：`yaml.go` 增加最大递归深度保护、修复块标量误删首行 `#`/Shebang Bug、限制引号态触发条件、拒绝非法转义与重复安全键（解决 `P0-14`, `P1-09`）
- [x] **H3-06** `✅ 已完成 (2026-12-19)`：`PostgresAdvisoryLocker` 隔离独立小型连接池防池级死锁并在异常路径返回 `driver.ErrBadConn`；`Darwin` 调整锁 TTL 并支持续租、工单状态 CAS、`SubmitArtifact` 失败回滚与非递归重试（解决 `P0-15`, `P1-01`）
- [x] **H3-07** `✅ 已完成 (2026-12-19)`：`BudgetGuard` 严格拦截 `NaN`/`±Inf`/负数/`int64` 溢出并修复 `res.settled` 并发竞态；`collector` 加窗口上限并修复 `Publish` 失败不重触发；`llm_provider` 改为单遍 JSON 扫描提取补丁（解决 `P0-15`, `P1-23`）
- [x] **H3-08** `✅ 已完成 (2026-12-19)`：修复 `evoregistry_darwin_runs` 状态标签为 `mutating`/`promoted`；`MetricsRegistry` 拦截 `NaN`/`Inf`/非法 `Method`、转义 `\r`、先解锁再写 HTTP 响应；修复 `OTLPExporter.Stop` 超时泄漏与双循环竞态；`TimeoutMS` 全链路钳位；`SkillOrchestrator` 依赖切片拷贝；升级随机 ID 至 128-bit（解决 `P1-18`, `P1-23`, `P2-01`, `P2-15`）

### Wave 4：云原生部署闭环、MySQL 级 Fuzzing / 故障注入测试与文档同步

- [x] **H4-01** `✅ 已完成 (2026-12-20)`：加固 `Dockerfile`（默认非 `--dev` 安全启动、固定基础镜像 `@sha256` digest、对齐 UID `65532`、注入构建 `VERSION`、分离执行器与控制面最小镜像选项）（解决 `P0-16`）
- [x] **H4-02** `✅ 已完成 (2026-12-20)`：重构 Helm 模板（按组件拆分严格 `NetworkPolicy` 补齐 `to:` 选择器、为 `runtime`/`telemetry` 建 Service 并在 `core` 接线、注入 `adminTokenKey` 与 LLM Secret、挂载 `/data`、清理幽灵配置与更新 `docker-compose.yml` 内部隔离网络）（解决 `P0-16`, `P2-13`）
- [x] **H4-03** `✅ 已完成 (2026-12-20)`：`.github/workflows/release.yml` 第三方 Action 锁定完整 Commit SHA、修复 `dist-helm/SHA256SUMS` 漏传、补充 `govulncheck` / 镜像扫描步骤（解决 `P1-24`）
- [x] **H4-04** `✅ 已完成 (2026-12-20)`：新增纯 Go 原生 **Fuzzing 测试套件**（7 大目标：`FuzzPGWireDecode`、`FuzzParseYAML`、`FuzzSchemaValidate`、`FuzzCanonicalJSON`、`FuzzEgressParse`、`FuzzRESPAndNATSLine` 与 `internal/darwin` 的 `FuzzRESPDecode`），每个目标均验证零 Panic、零 OOM、有界耗时，并修复压测评审发现的 `ExpandEnvString`/`splitAuthorityBranches` $O(N^2)$、`validateCanonicalInput` DAG 指数遍历、线协议盲预分配与分号查询串脱敏绕过（解决 1.3 节差距）
- [x] **H4-05** `✅ 已完成 (2026-12-20)`：为 `SQLStore`/`EmbeddedStore`/`MemoryWALStore` 注入可控时钟消除全仓脆弱 `time.Sleep`（含 `memory_wal_test.go` 时区安全 `defer SetClock(nil)` 修复），使用通道屏障替代 `mcp/server_test.go` 竞态 sleep；优化 `TestSubprocessModeMCPAndSandboxExecution` 满载超时容限；新增 `ENOSPC`/短写故障注入单测（含 Windows `O_APPEND` 关闭截断回滚与 POSIX fd 截断回滚分流及 `cErr` 置 `tainted` 保护）与真实子进程故障自愈混沌回归测试；补充全仓覆盖率测试使全量语句覆盖率达到 **`80.1%`**（`15,498 / 19,353 = 80.08%`）（解决 1.2/1.3 节差距）
- [x] **H4-06** `✅ 已完成 (2026-12-20)`：同步更新 [README.md](file:///D:/vscode/AI/Evoregistry/README.md)（v1.0.0 状态与完整目录树）、[roadmap.md](file:///D:/vscode/AI/Evoregistry/docs/roadmap.md)、[chaos_slo_report.md](file:///D:/vscode/AI/Evoregistry/docs/chaos_slo_report.md)（区分桩基准与真实 KVM/子进程基准口径）及 [Makefile](file:///D:/vscode/AI/Evoregistry/Makefile) Windows `.exe`/PowerShell 与 Git Bash 兼容清理（解决 `P2-10`, `P2-12`, `P2-14`）

---

## 5. 验收出口准则与验证命令清单 (Verification & Exit Criteria)

每个波次合并前，必须在离线环境下（零外网下载依赖）逐项通过以下 PowerShell 验证命令：

```powershell
# 1. 三端静态检查（均须 Exit 0 且无告警）
go vet ./...
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"; go vet ./...
$env:CGO_ENABLED="0"; $env:GOOS="darwin"; $env:GOARCH="arm64"; go vet ./...
Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue

# 2. 全量竞态检测与覆盖率基线（Wave 4 出口门槛：总语句覆盖率 >= 80%，满并发零 Flaky）
go test -race -count=1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | Select-Object -Last 1
Remove-Item -Force coverage.out

# 3. 6 大自研解析器/协议原生 Fuzzing 回归（Wave 4 新增后执行）
go test -fuzz=FuzzPGWireDecode -fuzztime=10s ./internal/store/pgwire
go test -fuzz=FuzzParseYAML -fuzztime=10s ./internal/config
go test -fuzz=FuzzSchemaValidate -fuzztime=10s ./internal/schema
go test -fuzz=FuzzCanonicalJSON -fuzztime=10s ./internal/hash
go test -fuzz=FuzzEgressParse -fuzztime=10s ./internal/egress
go test -fuzz=FuzzRESPAndNATSLine -fuzztime=10s ./internal/events
```

**核心安全红队回归断言清单（全部通过方可闭环）**：
- [x] PG Wire：`SCRAM` 跳过 `SASLContinue`、认证降级 `authType=3`、`sslmode=prefer` 降级、`SearchPath` 注入与 `\x00` 截断 **100% 拒绝**；
- [x] Egress Proxy：`127.0.0.1`、`169.254.169.254`、`10.0.0.1`、`100.64.0.1`、`::ffff:127.0.0.1`、`64:ff9b::169.254.169.254`、302 重定向至元数据、DNS Rebinding 与 `EndSession` 后 `CONNECT` 续传 **100% 阻断**；
- [x] 沙盒与网关：无 Python 模式下提交 Python 制品（非 `dev`）、Darwin 改 `Entrypoint`、`import os as o; if False: import math as o; o.system("id")`、`from os import *`、`[eval][0](...)`、Symlink `Chmod` 攻击、超限 `json.Number("1e999999999")` 与 2000 层嵌套 JSON/YAML **100% 拦截且进程不崩溃**；
- [x] RBAC 与审批：非 `dev` 空 Token 启动、匿名调用 `/mcp`/`/v1/incidents`/`CoreService`、跨租户 `rollback`/`vcr`/`promote`、自提自批、`reviewed_by` 伪造与省略 `parent_hash` 绕过安全清单审批 **100% 拒绝**；
- [x] 持久性与自治：压缩掉电/写 `Sync` 失败无幻影复活、Outbox 跨副本抢占零双发、`BudgetGuard` `NaN`/负数/`MaxInt64` 不绕过配额、`Router` 冷启动断连不 Panic。

---

## 6. 待拍板架构与兼容性决策清单 (Open Architectural Decisions for Review)

在正式启动 **Wave 1** 代码改动前，请确认以下 6 项关键设计取舍：

| 序号 | 决策议题 | 推荐方案 `(Recommended)` | 备选方案 / 兼容性影响 |
| :---: | :--- | :--- | :--- |
| **D1** | 非 `--dev` 模式鉴权与 `/mcp` 策略 | **(Recommended)** 非 `--dev` 模式若未配置 `AdminToken`/`RBACPrincipals` 直接拒绝启动（Fail-Closed）；`/mcp` 与 `/mcp/sse` 统一接入 Bearer RBAC 并按 `Namespaces` 过滤 `tools/list` / `tools/call`，仅 `--dev` 允许免密 | 备选：允许内网无鉴权启动 `/mcp`（不推荐，违背零信任红线） |
| **D2** | 非 `--dev` 模式无 Python 时静态网关策略 | **(Recommended)** 提交 Python 制品但无可用 `python3` 时强制 Fail-Closed 拒绝过审；同步将镜像拆分为无解释器的最小控制面镜像与带 Python/Node 的 Gateway/Runtime 镜像 | 备选：允许退化为纯正则扫描（易被 AST 别名/全角/换行绕过） |
| **D3** | `pgwire` 默认 `SSLMode` 基线 | **(Recommended)** 生产模式默认 `verify-full` 并禁止静默降级明文；本地开发 DSN 须显式声明 `sslmode=disable` | 备选：保留默认 `prefer`（存在 SSL Stripping 中间人降级风险） |
| **D4** | `CanonicalJSON` RFC 8785 规范化切换 | **(Recommended)** 一次性禁用 HTML 转义（`< > &`）、校验合法 UTF-8 并规范化数字字面量，同步更新存量测试哈希快照（当前项目未绑定线上历史不可迁移账本） | 备选：保留 `encoding/json` 转义并引入 `hash_version` 双轨制（增加复杂度） |
| **D5** | `non_idempotent` 与安全清单审批状态机 | **(Recommended)** 审批通过前阻断进入 `ArtifactActive`（停留在待审批门禁态，禁止按 Hash 直调），同时强制 `SecurityManifest` 变更须经 `security_admin` 审批通过后才推进上线 | 备选：允许先标 `active` 仅拦截路由绑点（存在直调风险） |
| **D6** | 集群内部 RPC 最小权限与实施节奏 | **(Recommended)** 第一步完成 `PolicyWebhookSecret` 域隔离与 `RuntimeService` 账本 `active` 强校验，后续补齐服务级 Scoped Token；整体按 **Wave 1 → Wave 2 → Wave 3 → Wave 4** 依次实施与验收 | 备选：优先插入 Wave 2 存储层修复（若近期优先上线持久化集群） |

> **决策固化记录（2026-12-19）**：已确认采用 D1–D6 全部 `(Recommended)` 方案，按 **Wave 1 → Wave 2 → Wave 3 → Wave 4** 逐轮循环实施、独立子 Agent 审查与修复闭环。
