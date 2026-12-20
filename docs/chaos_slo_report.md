# EvoRegistry v1.0.0 混沌工程与 SLO 单机基准压测报告

**测试日期**：2026-12-20（2026-12-19 基线 + Wave 4 真实子进程混沌回归）  
**目标版本**：`v1.0.0` (Phase 4 GA + Wave 1–4 加固)  
**运行环境**：Windows amd64 / Go 1.24.0 / 13th Gen Intel(R) Core(TM) i7-13650HX  
**外部依赖**：零第三方外部依赖（纯 Go 1.24 标准库）

---

## 1. 核心 GA 出口指标达标总览（区分内存/桩基准与真实执行）

| SLO 指标 | GA 目标阈值 | 本次实测结果 | 基准口径 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
| **路由可用性 SLA** (`TestChaosRoutingSLAAvailability9999`) | `>= 99.99%` | **`100.0000%`** (`32,000 / 32,000`) | 单机内存态 `atomic.Pointer` 无锁路由 | ✅ 达标 |
| **无锁路由解析延迟 P99** (`Resolve`) | `< 1 ms` | **`p50=0s, p99=0s, max=618.2µs`** | 单机内存态 | ✅ 达标 |
| **紧急回滚 MTTR** (`InstantRollback`, 100 次) | `< 500 ms` | **`avg=6.126µs, max=612.6µs`** | 单机内存态 | ✅ 达标 |
| **Tier 2 MicroVM 温快照恢复调度开销** (`BenchmarkMicroVMSnapshotRestore`) | `< 500 ms` | **`0.64 ms/op`** (`639,856 ns/op`) | 本地 REST/vsock **桩基准**（非真实 Linux KVM） | ✅ 达标（控制面） |
| **真实 Python 子进程故障自愈回归** (`TestChaosRealSubprocessFaultHealingRegression`) | 自动切流并成功执行 | **`967.6ms`（端到端，含 2 次崩溃、AST 审计与沙盒回放）** | **真实 Python 子进程**（本地隔离态 `python -I`） | ✅ 达标 |
| **并发审计链完整性与 `/metrics` 稳定性** (`TestChaosAuditChainAndMetricsUnderConcurrentLoad`) | `chain_verified=true` | **`chain_verified=true`** (`107` 条审计记录, `4,376` 字节 Prometheus 输出) | 单机生产 RBAC 模式 | ✅ 达标 |

> **口径说明**：`BenchmarkMicroVMSnapshotRestore` 测量的是 EvoRegistry 控制面温快照恢复、manifest 校验与 vsock RPC 调度开销（本地 mock HTTP/vsock 桩），**不包含**真实 Linux KVM / Firecracker 内核页表映射耗时。真实 KVM 集群 SLO 基准需在具备 `/dev/kvm` 的 Linux 宿主上独立验收。

---

## 2. 原始测试输出记录

### 2.1 全链路混沌工程与 SLA 测试 (`go test -v -run TestChaos ./internal/app`)

```text
=== RUN   TestChaosRoutingSLAAvailability9999
    chaos_slo_test.go:141: CHAOS_SLO_RESOLVE: total=32000 success=32000 availability=100.0000% p50=0s p99=0s max=618.2µs
    chaos_slo_test.go:143: CHAOS_SLO_ROLLBACK: count=100 avg=6.126µs max=612.6µs
--- PASS: TestChaosRoutingSLAAvailability9999 (0.00s)
=== RUN   TestChaosFaultInjectionHealingAndCircuitBreaker
    chaos_slo_test.go:190: CHAOS_CIRCUIT_BREAKER: trip_and_unquarantine_dur=0s
--- PASS: TestChaosFaultInjectionHealingAndCircuitBreaker (0.00s)
=== RUN   TestChaosAuditChainAndMetricsUnderConcurrentLoad
    chaos_slo_test.go:249: CHAOS_AUDIT_METRICS: chain_verified=true total_audit_entries=107 metrics_bytes=4376
--- PASS: TestChaosAuditChainAndMetricsUnderConcurrentLoad (0.05s)
PASS
ok  	github.com/evoregistry/evoregistry/internal/app	1.206s
```

### 2.2 真实 Python 子进程故障自愈混沌回归 (`go test -v -count=1 -run TestChaosRealSubprocessFaultHealingRegression ./internal/app`)

```text
=== RUN   TestChaosRealSubprocessFaultHealingRegression
    chaos_slo_test.go:387: CHAOS_REAL_SUBPROCESS_HEAL: elapsed=967.6028ms old_hash=sha256:e91055240e2c94ec38cbb13d3a65fa63fb45f2a19cc3f474066963ce22b6a43d new_hash=sha256:4d87db570d93c3d591022e65ec198bb5b57c1bca37bb799fb931d017a20b127e mode=probation result=map[result:42]
--- PASS: TestChaosRealSubprocessFaultHealingRegression (1.05s)
PASS
ok  	github.com/evoregistry/evoregistry/internal/app	2.347s
```

### 2.3 Tier 2 MicroVM 温快照恢复与 Wasmtime 调度桩基准 (`go test -bench=BenchmarkMicroVM -benchmem -count=1 ./internal/runtime`)

```text
goos: windows
goarch: amd64
pkg: github.com/evoregistry/evoregistry/internal/runtime
cpu: 13th Gen Intel(R) Core(TM) i7-13650HX
BenchmarkMicroVMSnapshotRestore-20     	    1795	    639856 ns/op	    8181 B/op	     103 allocs/op
BenchmarkMicroVMWasmtimeDispatch-20    	      26	  44248942 ns/op	  168456 B/op	    2203 allocs/op
PASS
ok  	github.com/evoregistry/evoregistry/internal/runtime	8.331s
```

---

## 3. 测试覆盖范围说明

- **高并发读写无锁路由稳定性**：32 个并发工作协程执行 32,000 次 `atomic.Pointer` 路由解析，同时后台协程持续注入 100 次灰度晋升 (`StartCandidateRollout`) 与即时回滚 (`InstantRollback`)，零失败、零数据竞态。
- **真实子进程故障自愈与 `/v1/health` 安全断言**：真实运行 Python 子进程触发 2 次 `KeyError` → 遥测脱敏留证并突破 SLA → Darwin 补丁 → Gateway 真实 Python AST 审计 → Sandbox 真实 Python 沙盒回放 → 原子切流至 `probation` → 后续调用返回 `result=42`；同时断言未鉴权 `/v1/health` 不泄露 `EgressProxy.Addr()` 或 `llm_provider`。
- **熔断与人工解封闭环**：验证路由进入 `quarantined_open` 后严格拒绝调用，人工调用 `Unquarantine` 后即时恢复 `direct` 模式与正常解析。
- **多租户 RBAC、哈希链审计与监控并发压测**：16 个并发协程混合发起合法工具列表查询、越权审计导出与 `/metrics` 抓取，最终 SHA-256 哈希链校验 `chain_verified=true` 且 Prometheus 输出完整。

> **说明**：在真实 Kubernetes + PostgreSQL + NATS + Firecracker KVM 生产集群部署时，建议配合 [grafana-dashboard.json](file:///D:/vscode/AI/Evoregistry/deployments/observability/grafana-dashboard.json) 与 [prometheus-alerts.yaml](file:///D:/vscode/AI/Evoregistry/deployments/observability/prometheus-alerts.yaml) 持续观测真实网络与磁盘延迟下的 P99 SLO。
