# CLI Flags, YAML Configuration & Environment Variables

[English](./cli-and-config.md) · [简体中文](../zh-CN/cli-and-config.md) · [← Back to README](../../../README.md)

---

## 1. Subcommands

A single static `evoregistry` binary supports all deployment topologies:

| Subcommand | Mode | Description |
| :--- | :--- | :--- |
| `server` | Mode A | All-in-One server (all 4 planes + embedded web console + MCP HTTP/SSE). Pass `--dev` for zero-auth local development. |
| `mcp-stdio` | Stdio | Runs native MCP JSON-RPC 2.0 over `stdin`/`stdout` for direct Agent mounting. |
| `core` | Mode B | Split control-plane microservice (Ledger, Router, RBAC, Outbox, Approvals). |
| `runtime` | Mode B | Split tool execution pool + transparent HTTP/CONNECT egress proxy. |
| `gateway` | Mode B | Split Dual-Lock security audit gateway + isolated Python AST scanner. |
| `sandbox` | Mode B | Split ephemeral crash-replay sandbox driver. |
| `telemetry` | Mode B | Split PII/credential redactor + O(1) LRU sliding-window SLA monitor. |
| `worker` | Mode B | Split bounded Darwin self-healing worker (`--max-attempts`, default `3`). |
| `healthcheck` | Probe | Shell-free HTTP readiness check compatible with Distroless images (`--url`, `--timeout`). |
| `version` | Info | Prints the compiled version injected via `-ldflags`. |

---

## 2. Common Runtime Flags

Shared across `server`, `mcp-stdio`, and the 6 split microservice subcommands:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config` | `""` | Path to YAML configuration file (e.g. `configs/config.dev.yaml`). Defaults to `mode: standalone` (Fail-Closed) unless `mode: dev` is set. |
| `--policy` | `""` | Path to BYO policy routing YAML (e.g. `configs/registry-policy.example.yaml`). |
| `--node-id` | `""` | Unique node ID for multi-replica event loop prevention. |
| `--storage` | `memory_wal` | Storage engine: `memory_wal` \| `embedded` \| `postgres`. |
| `--dsn` | `""` | PostgreSQL DSN (required when `--storage=postgres`). |
| `--wal` | `""` | Optional JSONL WAL file path for `memory_wal` persistence. |
| `--data-dir` | `""` | Directory for `embedded` CRC32-framed store (default `./data/embedded`). |
| `--event-bus` | `memory` | Event bus driver: `memory` \| `nats` \| `nats_jetstream` \| `webhook`. |
| `--nats-url` | `""` | NATS server URL (e.g. `nats://127.0.0.1:4222`). |
| `--nats-stream` | `EVOREGISTRY_EVENTS` | NATS JetStream stream name. |
| `--webhook-endpoints` | `""` | Comma-separated remote webhook event endpoints. |
| `--webhook-secret` | `""` | HMAC-SHA256 secret (prefer `EVOREGISTRY_WEBHOOK_SECRET`). |
| `--admin-token` | `""` | Control-plane Bearer admin token (prefer `EVOREGISTRY_ADMIN_TOKEN`). |
| `--executor` | `mock` | Execution driver: `mock` \| `subprocess` \| `container` \| `microvm`. |
| `--container-engine` | `auto` | Tier 1 container runtime: `auto` \| `docker` \| `podman`. |
| `--container-network` | `""` | Isolated container network name (empty defaults to `--network=none` when no egress allowlist). |
| `--container-proxy-host` | `""` | Host alias for egress proxy inside container (`host.docker.internal` / `host.containers.internal`). |
| `--microvm-backend` | `auto` | Tier 2 backend: `auto` \| `firecracker` \| `wasmtime`. |
| `--firecracker-kernel` | `""` | Firecracker Linux kernel image path. |
| `--firecracker-rootfs` | `""` | Firecracker read-only rootfs image path. |
| `--firecracker-snapshot` | `""` | Firecracker warm snapshot state path. |
| `--firecracker-memfile` | `""` | Firecracker warm snapshot memory file path. |
| `--firecracker-tap` | `""` | Controlled TAP network device name for Firecracker egress. |
| `--microvm-proxy-host` | `""` | Egress proxy host/IP reachable from inside the MicroVM. |
| `--wasmtime-bin` | `""` | Path to `wasmtime` CLI binary. |
| `--wasm-python-module` | `""` | Path to WASI Python `.wasm` module. |
| `--wasm-node-module` | `""` | Path to WASI Node/JS `.wasm` module. |
| `--egress-addr` | `127.0.0.1:0` | Listen address for the transparent HTTP/CONNECT egress proxy. |
| `--llm-provider` | `deterministic_local` | Darwin repair provider: `deterministic_local` \| `openai` \| `openai_compatible` \| `anthropic`. |
| `--llm-model` | `""` | Model name override (defaults to provider default). |
| `--llm-base-url` | `""` | Custom API Base URL for OpenAI-compatible or Anthropic endpoints. |

### Subcommand-Specific Flags

- **`server`**: `--dev` (local All-in-One zero-auth mode), `--addr` (default `127.0.0.1:8080`).
- **Split services (`core`, `runtime`, `gateway`, `sandbox`, `telemetry`, `worker`)**:
  - `--addr` (default `:8080`), `--target-core` (default `http://127.0.0.1:8080`), `--advertise-url`
  - `--runtime-url`, `--telemetry-url` (used by `core`)
  - `--allowed-subscribe-hosts`, `--allow-private-subscribe` (used by `core` for SSRF-safe internal webhook subscriptions)
  - `--internal-token` (or `EVOREGISTRY_INTERNAL_TOKEN`; **required** unless `--allow-insecure-no-auth`)
  - `--allow-insecure-no-auth` (local debugging only)
  - `--driver` (`sandbox`), `--max-attempts` (default `3`, `worker`), `--redact-pii` (default `true`, `telemetry`), `--seed-demo` (default `true`, `core`)
- **`healthcheck`**: `--url` (default `http://127.0.0.1:8080/v1/health`), `--timeout` (default `2s`).

---

## 3. Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `EVOREGISTRY_ADMIN_TOKEN` | Bearer admin token for control-plane write APIs outside `--dev`. |
| `EVOREGISTRY_INTERNAL_TOKEN` | Shared internal Bearer token for Mode B microservice RPC (Fail-Closed if unset). |
| `EVOREGISTRY_WEBHOOK_SECRET` | HMAC-SHA256 signing secret for Webhook EventBus & BYO policy callbacks. |
| `EVOREGISTRY_PG_DSN` | Referenced by `${EVOREGISTRY_PG_DSN}` in `configs/config.prod.yaml`. |
| `EVOREGISTRY_NATS_URL` | Referenced by `${EVOREGISTRY_NATS_URL}` in `configs/config.prod.yaml`. |
| `OPENAI_API_KEY` | API key for `--llm-provider openai` or `openai_compatible`. |
| `ANTHROPIC_API_KEY` | API key for `--llm-provider anthropic`. |

---

## 4. YAML Configuration Reference

EvoRegistry uses a **pure-Go YAML 1.2 subset parser** supporting `${VAR:-default}` environment variable expansion.

### Production Template (`configs/config.prod.yaml`)

```yaml
mode: production
server:
  addr: "0.0.0.0:8080"
  enable_console: false

auth:
  admin_token: "${EVOREGISTRY_ADMIN_TOKEN}"
  # Optional multi-tenant RBAC principals:
  # principals:
  #   - id: alice
  #     token: "${ALICE_TOKEN}"
  #     roles: ["developer"]
  #     namespaces: ["finance", "default"]

storage:
  driver: "postgres" # memory_wal | embedded | postgres
  dsn: "${EVOREGISTRY_PG_DSN}"
  data_dir: "/data/embedded"
  outbox_poll_interval_ms: 200

event_bus:
  driver: "nats_jetstream" # memory | nats | nats_jetstream | webhook
  url: "${EVOREGISTRY_NATS_URL}"
  stream: "EVOREGISTRY_EVENTS"

egress_proxy:
  addr: "0.0.0.0:18081"

telemetry:
  window_size: 100
  min_samples: 20
  sla_success_rate: 0.85
  probation_window_calls: 20
  probation_max_consecutive_failures: 2

sandbox:
  driver: "firecracker" # mock | subprocess | container | microvm | firecracker | wasmtime

darwin:
  provider: "anthropic"
  model: "claude-3-5-sonnet-latest"
  # Optional distributed lock & budget guard:
  # lock_driver: "postgres" # or "redis"
  # redis_addrs: ["127.0.0.1:6379"]
  # budget:
  #   max_tokens_per_hour: 50000
  #   max_tokens_per_day: 500000
  #   max_cost_usd_per_day: 25.0

observability:
  service_name: "evoregistry"
  otlp_traces_endpoint: ""
  otlp_metrics_endpoint: ""
  flush_interval_sec: 15
```

### BYO Policy Routing (`configs/registry-policy.example.yaml`)

Route CloudEvents per namespace glob to external security scanners, CI replay pipelines, or incident paging plugins (`internal_sec_scanner`, `custom_webhook`, `pagerduty_alert`, WeCom, Slack) with HMAC-SHA256 verification and rate-limiting/deduplication.
