<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/banner-light.svg" />
  <img alt="EvoRegistry — AI-Native Multi-Agent Tool Registry" src="./docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

<p>
  <strong>The <code>npm + Git + CI/CD</code> control plane for production Multi-Agent tools.</strong><br />
  Immutable content-addressed ledger · Zero-trust execution · Bounded self-healing · Native MCP &amp; OpenTelemetry.
</p>

<p>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/release.yml"><img src="https://img.shields.io/badge/release-v1.0.0--GA-059669?style=flat-square&logo=github" alt="Release v1.0.0 GA" /></a>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/pages.yml"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-1664c0?style=flat-square&logo=githubpages&logoColor=white" alt="Documentation" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%20%7C%200%20External%20Deps-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24 Zero Dependencies" />
  <img src="https://img.shields.io/badge/coverage-80.1%25-10b981?style=flat-square" alt="Statement Coverage 80.1%" />
  <img src="https://img.shields.io/badge/MCP-HTTP%20%7C%20SSE%20%7C%20Stdio-0284c7?style=flat-square" alt="MCP Native" />
  <img src="https://img.shields.io/badge/OpenTelemetry-Prometheus%20%7C%20OTLP-8b5cf6?style=flat-square" alt="OpenTelemetry Native" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
  <a href="https://m8ven.ai/mcp/mife-user-evoregistry-fd67zg?s=readme"><img src="https://m8ven.ai/badge/mcp/mife-user-evoregistry-fd67zg?v=4c1698590ad923e2a9ffcfdb9069fd1d" alt="M8ven Score" /></a>
</p>

<p>
  <a href="./README.md"><strong>English</strong></a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md">日本語</a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="./docs/manual/en/getting-started.md">Usage Manual</a> ·
  <a href="./docs/manual/en/api-and-mcp.md">API &amp; MCP</a> ·
  <a href="./docs/manual/en/deployment-and-security.md">Deployment</a> ·
  <a href="https://mife-user.github.io/evoregistry/">Docs Portal</a>
</p>

</div>

---

## Why EvoRegistry?

Production multi-agent systems fail in ways traditional package managers were never built to handle: upstream API schemas shift silently, LLM-generated patches try to widen network permissions, bad rollouts poison 100% of agent traffic, and raw tool failures leak credentials into logs.

**EvoRegistry** (智体工具舱) solves this with a single, **100% pure Go 1.24 standard-library** binary (**zero third-party dependencies**) that unifies tool governance, zero-trust sandboxing, and bounded autonomous healing:

| Capability | What EvoRegistry Delivers |
| :--- | :--- |
| **Immutable Supply Chain** | RFC 8785 Canonical JSON SHA-256 content-addressed artifacts, append-only signed `Attestation` records, and `Transactional Outbox` replay. |
| **Lock-Free Traffic Routing** | `atomic.Pointer` dual-layer alias router supporting `direct`, `shadow_mirror`, `canary_split`, `probation`, and `quarantined_open` with sub-millisecond rollback. |
| **Dual-Lock Security** | Blocks `darwin` actors from mutating `security_manifest`, `contract`, `side_effect_level`, or `runtime_fingerprint`; runs isolated `python -I` AST audits (Fail-Closed outside `dev`). |
| **3-Tier Pluggable Sandboxes** | **Tier 0** Subprocess (Python/Node) · **Tier 1** Docker/Podman read-only containers · **Tier 2** Firecracker MicroVM / Wasmtime WASI. |
| **Bounded Self-Healing (≤ 3×)** | Recursive PII/secret redaction → redacted forensic snapshot → distributed lock (`Postgres Advisory` / `Redis Redlock`) → `BudgetGuard` → max 3 attempts before hard `quarantined_open`. |
| **Native MCP & Skill DAG** | Streamable HTTP (`POST/GET/DELETE /mcp`), legacy `GET /mcp/sse`, and `mcp-stdio` with live `notifications/tools/list_changed`, plus concurrent `Skill` DAG orchestration with JSONPath mapping. |
| **Zero-Dependency Enterprise Stack** | Built-in pure-Go PostgreSQL v3 wire driver (SCRAM-SHA-256/TLS), CRC32-framed `EmbeddedStore`, YAML 1.2 subset parser, JSON Schema Draft 2020-12 validator, NATS/Webhook event buses, and RESP2 Redlock. |
| **Zero-Trust Governance & OTel** | Multi-tenant namespaces, 5-role RBAC with Segregation of Duties (SoD), tamper-evident SHA-256 hash-chained audit logs (NDJSON/CSV), Prometheus `/metrics`, OTLP/HTTP JSON traces, and W3C `traceparent`. |

> **Open-Source License & Dependency Redline**: Released under the **[MIT License](./LICENSE)**. Every direct and transitive dependency must be strictly MIT-licensed — otherwise it is implemented natively in the Go standard library (`go.mod` currently maintains **0 external dependencies**).

---

## Architecture

<p align="center">
  <img src="./docs/assets/architecture.svg" alt="EvoRegistry v4.0 Four-Plane Architecture" width="100%" />
</p>

| Plane | Packages | Responsibilities |
| :--- | :--- | :--- |
| **Control Plane** | `ledger` · `alias` · `policy` · `authz` | Immutable ledger, transactional outbox relay, lock-free semantic alias router, BYO HMAC webhook policy engine, multi-tenant RBAC & hash-chained audit log. |
| **Data Plane** | `mcp` · `runtime` · `egress` · `netsec` | Native MCP gateway, Tier 0/1/2 executors, concurrent Skill DAG engine, transparent HTTP/HTTPS CONNECT egress proxy with SSRF/DNS-rebinding protection and VCR stubbing. |
| **Verification Plane** | `gateway` · `sandbox` · `schema` | Dual-Lock permission & contract enforcement, isolated Python AST scanner, pure-Go JSON Schema Draft 2020-12 validator, crash-replay sandboxes. |
| **Autonomy & Observability** | `telemetry` · `darwin` · `observability` | Structured PII/credential redactor, O(1) LRU sliding-window SLA monitor, bounded 3-attempt Darwin healer with `BudgetGuard`, Prometheus `/metrics` & OTLP JSON export. |

### Bounded Self-Healing Loop

```mermaid
stateDiagram-v2
    [*] --> direct: Tool Registered & Bound (@alias)
    direct --> SLA_Breach: Error Rate / Latency Exceeds SLA
    SLA_Breach --> Forensic_Snapshot: PII/Secret Redacted + VCR Captured
    Forensic_Snapshot --> Darwin_Patch: Distributed Lock + BudgetGuard (Attempt 1..3)
    Darwin_Patch --> Dual_Lock_Audit: Isolated Python AST + Contract Check
    Dual_Lock_Audit --> Sandbox_Replay: Replay Crash Snapshot (Fail-Closed VCR)
    Sandbox_Replay --> probation: Pass → Atomic Cutover
    Sandbox_Replay --> Darwin_Patch: Fail (attempt < 3)
    Dual_Lock_Audit --> Darwin_Patch: Reject (attempt < 3)
    Darwin_Patch --> quarantined_open: Exhausted (3/3) → Circuit Breaker Open
    probation --> direct: Healthy Window Passed (Promote)
    probation --> direct: Consecutive Errors (Instant Rollback)
    quarantined_open --> direct: Human Unquarantine (release_manager)
```

---

## Quick Start

### 1. Run Locally in 60 Seconds (Zero Network Required)

Requires **Go 1.24+**. No external packages are downloaded.

```bash
# Static check & full race test suite
go vet ./...
go test -race -count=1 ./...

# Build single static binary
make build

# Start Mode A: All-in-One dev server with embedded console
./bin/evoregistry server --dev --addr 127.0.0.1:8080
```

> **Windows PowerShell**: use `go test -race -p 2 -count=1 ./...` and `.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080`.

Open in your browser:
- **Embedded Console**: `http://127.0.0.1:8080/` (also works offline by opening [`web/console/index.html`](./web/console/index.html) directly)
- **Health Check**: `GET http://127.0.0.1:8080/v1/health`
- **MCP Endpoint**: `POST http://127.0.0.1:8080/mcp` (legacy SSE: `GET /mcp/sse`)
- **Prometheus Metrics**: `GET http://127.0.0.1:8080/metrics`

### 2. Real Subprocess + Egress Proxy + LLM Self-Healing

```bash
export OPENAI_API_KEY="sk-..."   # or ANTHROPIC_API_KEY for anthropic
./bin/evoregistry server --dev --addr 127.0.0.1:8080 \
  --executor subprocess \
  --egress-addr 127.0.0.1:0 \
  --llm-provider openai \
  --llm-model gpt-4o-mini
```

### 3. Mount into an MCP Agent (`mcp-stdio`)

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

### 4. Production Deployment (Docker Compose / Helm)

```bash
# Mode B: 6-service isolated cluster (Distroless control-plane + Alpine runtime, UID 65532)
export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"
docker compose -f deployments/docker-compose.yml up -d

# Kubernetes Helm Chart (HPA / PDB / per-component NetworkPolicy / ServiceMonitor)
helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry \
  --namespace evoregistry --create-namespace
```

> Full production guide, required secrets, and RBAC matrix: [Deployment & Security Manual](./docs/manual/en/deployment-and-security.md).

---

## Documentation & Usage Manual

| Guide | English | 简体中文 |
| :--- | :--- | :--- |
| **Getting Started** | [getting-started.md](./docs/manual/en/getting-started.md) | [getting-started.md](./docs/manual/zh-CN/getting-started.md) |
| **CLI Flags & YAML Config** | [cli-and-config.md](./docs/manual/en/cli-and-config.md) | [cli-and-config.md](./docs/manual/zh-CN/cli-and-config.md) |
| **REST API, MCP & Events** | [api-and-mcp.md](./docs/manual/en/api-and-mcp.md) | [api-and-mcp.md](./docs/manual/zh-CN/api-and-mcp.md) |
| **Deployment, RBAC & Security** | [deployment-and-security.md](./docs/manual/en/deployment-and-security.md) | [deployment-and-security.md](./docs/manual/zh-CN/deployment-and-security.md) |

### Engineering & Audit Records

- [Project Roadmap & Task Ledger](./docs/roadmap.md) — Phase 0 (`v0.0.1-skeleton`) through Phase 4 (`v1.0.0` GA)
- [MySQL-Grade Security Audit & Hardening Plan](./docs/mysql_grade_audit_and_hardening_plan.md) — Waves 1–4 (`H1-01` ~ `H4-06`, 100% closed)
- [Chaos Engineering & SLO Benchmark Report](./docs/chaos_slo_report.md) — Full raw output and methodology
- [v4.0 Architecture Redesign Report](./docs/architecture_v4_redesign.md) · [MVP Plan](./docs/mvp_implementation_plan.md) · [Original PRD](./docs/evoregistry_v0.0.1_prd.md)
- [Changelog](./CHANGELOG.md) · [Contributing](./CONTRIBUTING.md) · [Security Policy](./SECURITY.md)

---

## CLI Modes Overview

A single static binary serves every deployment topology:

```text
evoregistry server       # Mode A: All-in-One server + embedded web console + MCP HTTP/SSE
evoregistry mcp-stdio    # Standard MCP JSON-RPC 2.0 over stdio
evoregistry core         # Mode B: Control plane ledger, router, RBAC, outbox, approvals
evoregistry runtime      # Mode B: Controlled execution pool + transparent egress proxy
evoregistry gateway      # Mode B: Dual-Lock security audit + isolated Python AST scanner
evoregistry sandbox      # Mode B: Crash-replay sandbox driver (subprocess/container/microvm)
evoregistry telemetry    # Mode B: PII redaction + O(1) LRU sliding-window SLA monitor
evoregistry worker       # Mode B: Bounded Darwin self-healing worker (≤ 3 attempts)
evoregistry healthcheck  # Distroless-safe HTTP readiness probe (no shell/curl required)
evoregistry version      # Print build version
```

---

## Benchmarks & Quality Metrics

Measured on **Windows amd64 / Go 1.24.0 / Intel Core i7-13650HX** (see [chaos_slo_report.md](./docs/chaos_slo_report.md) for raw logs and test scope):

| Metric | GA Target | Result | Benchmark Scope |
| :--- | :--- | :--- | :--- |
| Routing Availability SLA | `>= 99.99%` | **`100.0000%`** (`32,000 / 32,000`) | In-memory lock-free `atomic.Pointer` |
| Route Resolve Latency (`P99`) | `< 1 ms` | **`p50=0s, p99=0s, max=618.2µs`** | In-memory |
| Instant Rollback MTTR (×100) | `< 500 ms` | **`avg=6.126µs, max=612.6µs`** | In-memory |
| MicroVM Snapshot Restore Dispatch | `< 500 ms` | **`0.64 ms/op`** (`639,856 ns/op`) | Local REST/vsock stub (not Linux KVM) |
| Real Python Subprocess Self-Heal | Auto-cutover | **`967.6 ms` end-to-end** | Real `python -I` (2 crashes → AST → replay → `probation`) |
| Concurrent Audit Chain Integrity | `verified=true` | **`true`** (`107` entries) | Multi-tenant RBAC mode |
| Statement Coverage | `>= 80%` | **`80.1%`** (`15,498 / 19,353`) | Full repository (`go test -race -coverprofile`) |
| Native Go Fuzz Targets | Zero panics | **7 / 7 passing** | PGWire, YAML, Schema, Canonical JSON, Egress, NATS/RESP, Darwin RESP |

> **Scope transparency**: `BenchmarkMicroVMSnapshotRestore` measures control-plane snapshot orchestration against a mock REST/vsock stub — real Linux `/dev/kvm` Firecracker page-table restore benchmarks should be validated independently on KVM-capable hosts.

---

## Project Structure

```text
Evoregistry/
├── cmd/evoregistry/         # Multi-mode CLI entrypoint (server, mcp-stdio, 6 split services, healthcheck)
├── pkg/
│   ├── api/v1/              # Public DTO contracts (ToolArtifact, SkillSpec, AliasRoute, Attestation...)
│   └── cloudevents/         # CloudEvents v1.0 envelope & 13 unified event constants
├── internal/
│   ├── alias/               # Lock-free atomic.Pointer semantic alias router
│   ├── app/                 # Composition root, REST/MCP HTTP handlers, chaos SLO & RBAC tests
│   ├── authz/               # Multi-tenant namespaces, 5-role RBAC & SHA-256 hash-chained audit log
│   ├── cluster/             # 6-microservice HTTP/Webhook RPC servers & remote adapters
│   ├── config/              # Pure-Go YAML 1.2 subset parser & env var expansion
│   ├── darwin/              # Bounded self-healing engine, Advisory/Redlock locks & BudgetGuard
│   ├── egress/              # Transparent HTTP/CONNECT egress proxy, SSRF guard & VCR cassette store
│   ├── events/              # EventBus abstraction (Memory, NATS Core/JetStream, HMAC Webhook)
│   ├── gateway/             # Dual-Lock audit gateway & isolated Python AST analyzer
│   ├── hash/                # RFC 8785 Canonical JSON & SHA-256 content hashing
│   ├── ledger/              # Immutable ledger service & Transactional Outbox relay
│   ├── mcp/                 # Native MCP JSON-RPC 2.0 server (Streamable HTTP / SSE / Stdio)
│   ├── model/               # 3D decoupled state machines & Dual-Lock rules
│   ├── netsec/              # Zero-trust IP/CIDR blocker & DNS-rebinding safe dialer
│   ├── observability/       # Prometheus 0.0.4 /metrics, OTLP/HTTP JSON & W3C TraceContext
│   ├── policy/              # BYO enterprise webhook router (WeCom / Slack / PagerDuty / Generic)
│   ├── runtime/             # Tier 0/1/2 executors & concurrent Skill DAG orchestrator
│   ├── sandbox/             # Ephemeral crash-replay sandbox drivers
│   ├── schema/              # Pure-Go JSON Schema Draft 2020-12 validator
│   ├── store/               # Memory+WAL, CRC32 EmbeddedStore, SQLStore & pure-Go pgwire driver
│   └── telemetry/           # Recursive PII/secret redactor & O(1) LRU SLA sliding window
├── web/console/             # Zero-external-link single-file embedded management console (LCS Diff & SVG DAG)
├── configs/                 # dev, prod & BYO registry-policy YAML templates
├── deployments/             # docker-compose.yml, Helm Chart, Grafana dashboard & Prometheus alerts
├── docs/
│   ├── assets/              # Product logo, light/dark banners & architecture SVG
│   ├── manual/{en,zh-CN}/   # Multi-language user & operations manuals
│   └── *.md                 # PRD, v4 redesign, MVP plan, roadmap, hardening audit & SLO report
├── scripts/build_pages.go   # Zero-dependency Go generator for the GitHub Pages docs portal
└── .github/workflows/       # SHA-pinned Release pipeline (5 arches, govulncheck, Trivy) & Pages CI/CD
```

---

## Contributing, Security & License

- **Contributing**: See [CONTRIBUTING.md](./CONTRIBUTING.md) — remember our **zero-third-party-dependency MIT policy** and run `go vet ./...`, `go test -race -count=1 ./...`, and `make fuzz` before opening a PR.
- **Security**: Please report vulnerabilities privately following [SECURITY.md](./SECURITY.md). Outside `--dev` mode, EvoRegistry defaults to **Fail-Closed** authentication and static analysis.
- **License**: [MIT License](./LICENSE) © 2026 EvoRegistry Contributors.
