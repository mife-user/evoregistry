# CLI 参数、YAML 配置与环境变量手册

[简体中文](./cli-and-config.md) · [English](../en/cli-and-config.md) · [← 返回 README](../../../README.zh-CN.md)

---

## 1. 子命令总览

单一静态 `evoregistry` 二进制支持研发一体化、MCP Stdio 与六微服务拆分三种拓扑：

| 子命令 | 运行模式 | 功能说明 |
| :--- | :--- | :--- |
| `server` | 模式 A | 单进程 All-in-One 服务（四平面全组件 + 内嵌控制台 + MCP HTTP/SSE）。传 `--dev` 开启免密本地研发模式。 |
| `mcp-stdio` | Stdio | 通过 `stdin`/`stdout` 提供标准 MCP JSON-RPC 2.0 协议，可直接挂载至 Agent 客户端。 |
| `core` | 模式 B | 控制面微服务（不可变账本、无锁路由、RBAC、Outbox 中继与人工审批）。 |
| `runtime` | 模式 B | 受控工具执行池 + 透明 HTTP/CONNECT 出向代理。 |
| `gateway` | 模式 B | 双锁安全审计网关 + 隔离态 Python AST 扫描器。 |
| `sandbox` | 模式 B | 阅后即焚崩溃现场回放沙盒驱动。 |
| `telemetry` | 模式 B | PII/凭证递归脱敏 + O(1) LRU 滑动窗口 SLA 监控。 |
| `worker` | 模式 B | 有界 Darwin 自愈引擎（`--max-attempts`，默认 `3` 次）。 |
| `healthcheck` | 探针 | 零 Shell 容器健康检查子命令（兼容 Distroless 镜像），支持 `--url` 与 `--timeout`。 |
| `version` | 信息 | 打印通过 `-ldflags` 注入的构建版本号。 |

---

## 2. 通用运行时参数

以下参数在 `server`、`mcp-stdio` 及六个拆分微服务子命令中通用：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--config` | `""` | YAML 配置文件路径（如 `configs/config.dev.yaml`）。未显式声明 `mode: dev` 时默认进入 `standalone`（Fail-Closed）。 |
| `--policy` | `""` | BYO 策略路由 YAML 文件路径（如 `configs/registry-policy.example.yaml`）。 |
| `--node-id` | `""` | 节点唯一标识（多副本防事件回环）。 |
| `--storage` | `memory_wal` | 持久化引擎：`memory_wal` \| `embedded` \| `postgres`。 |
| `--dsn` | `""` | PostgreSQL DSN（`--storage=postgres` 时必填）。 |
| `--wal` | `""` | `memory_wal` 模式的本地 JSONL WAL 路径（留空则纯内存运行）。 |
| `--data-dir` | `""` | `embedded` 存储引擎数据目录（默认 `./data/embedded`）。 |
| `--event-bus` | `memory` | 事件总线：`memory` \| `nats` \| `nats_jetstream` \| `webhook`。 |
| `--nats-url` | `""` | NATS 地址（如 `nats://127.0.0.1:4222`）。 |
| `--nats-stream` | `EVOREGISTRY_EVENTS` | NATS JetStream 流名称。 |
| `--webhook-endpoints` | `""` | 逗号分隔的远端 Webhook 事件接收端点。 |
| `--webhook-secret` | `""` | Webhook HMAC-SHA256 签名密钥（建议改用 `EVOREGISTRY_WEBHOOK_SECRET`）。 |
| `--admin-token` | `""` | 控制面写接口 Bearer 令牌（建议改用 `EVOREGISTRY_ADMIN_TOKEN`）。 |
| `--executor` | `mock` | 执行驱动：`mock` \| `subprocess` \| `container` \| `microvm`。 |
| `--container-engine` | `auto` | Tier 1 容器引擎：`auto` \| `docker` \| `podman`。 |
| `--container-network` | `""` | 容器隔离网络名（无出向白名单时自动强制 `--network=none`）。 |
| `--container-proxy-host` | `""` | 容器内访问宿主机 Egress Proxy 的主机名（默认 `host.docker.internal` / `host.containers.internal`）。 |
| `--microvm-backend` | `auto` | Tier 2 微虚拟机后端：`auto` \| `firecracker` \| `wasmtime`。 |
| `--firecracker-kernel` | `""` | Firecracker Linux 内核镜像路径。 |
| `--firecracker-rootfs` | `""` | Firecracker 只读 rootfs 镜像路径。 |
| `--firecracker-snapshot` | `""` | Firecracker 温快照状态文件路径。 |
| `--firecracker-memfile` | `""` | Firecracker 温快照内存文件路径。 |
| `--firecracker-tap` | `""` | Firecracker 受控出向 TAP 网络设备名。 |
| `--microvm-proxy-host` | `""` | MicroVM 内部访问宿主机 Egress Proxy 的主机名或 IP。 |
| `--wasmtime-bin` | `""` | `wasmtime` CLI 可执行文件路径。 |
| `--wasm-python-module` | `""` | Wasmtime Python WASI `.wasm` 模块路径。 |
| `--wasm-node-module` | `""` | Wasmtime Node/JS WASI `.wasm` 模块路径。 |
| `--egress-addr` | `127.0.0.1:0` | 透明出向代理监听地址。 |
| `--llm-provider` | `deterministic_local` | Darwin 修复模型提供方：`deterministic_local` \| `openai` \| `openai_compatible` \| `anthropic`。 |
| `--llm-model` | `""` | 模型名称覆盖（留空使用提供方默认模型）。 |
| `--llm-base-url` | `""` | OpenAI 兼容或 Anthropic 自定义 API BaseURL。 |

### 子命令专属参数

- **`server`**：`--dev`（免密本地研发模式）、`--addr`（默认 `127.0.0.1:8080`）。
- **六微服务子命令（`core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker`）**：
  - `--addr`（默认 `:8080`）、`--target-core`（默认 `http://127.0.0.1:8080`）、`--advertise-url`
  - `--runtime-url`、`--telemetry-url`（供 `core` 委托远程执行与遥测上报）
  - `--allowed-subscribe-hosts`、`--allow-private-subscribe`（供 `core` 限定内网动态 Webhook 订阅白名单，始终阻断链路本地/云元数据）
  - `--internal-token`（或 `EVOREGISTRY_INTERNAL_TOKEN`，未设置且未传 `--allow-insecure-no-auth` 时默认 **Fail-Closed 拒绝启动**）
  - `--allow-insecure-no-auth`（仅限本地调试）
  - `--driver`（`sandbox`）、`--max-attempts`（默认 `3`，`worker`）、`--redact-pii`（默认 `true`，`telemetry`）、`--seed-demo`（默认 `true`，`core`）
- **`healthcheck`**：`--url`（默认 `http://127.0.0.1:8080/v1/health`）、`--timeout`（默认 `2s`）。

---

## 3. 环境变量

| 变量名 | 用途 |
| :--- | :--- |
| `EVOREGISTRY_ADMIN_TOKEN` | 非 `--dev` 模式下控制面写接口 Bearer 管理员令牌。 |
| `EVOREGISTRY_INTERNAL_TOKEN` | 模式 B 微服务间内部 RPC 共享 Bearer 令牌。 |
| `EVOREGISTRY_WEBHOOK_SECRET` | Webhook 事件总线与 BYO 策略回调 HMAC-SHA256 签名密钥。 |
| `EVOREGISTRY_PG_DSN` | 供 `configs/config.prod.yaml` 中的 `${EVOREGISTRY_PG_DSN}` 展开。 |
| `EVOREGISTRY_NATS_URL` | 供 `configs/config.prod.yaml` 中的 `${EVOREGISTRY_NATS_URL}` 展开。 |
| `OPENAI_API_KEY` | `--llm-provider openai` / `openai_compatible` 的 API Key。 |
| `ANTHROPIC_API_KEY` | `--llm-provider anthropic` 的 API Key。 |

---

## 4. YAML 配置说明

EvoRegistry 内置**纯 Go YAML 1.2 子集解析器**，支持 `${VAR:-default}` 环境变量展开。完整模板见 [`configs/config.dev.yaml`](../../../configs/config.dev.yaml)、[`configs/config.prod.yaml`](../../../configs/config.prod.yaml) 与 [`configs/registry-policy.example.yaml`](../../../configs/registry-policy.example.yaml)。

常见可选高级配置块：
- `auth.principals[]`：定义多租户 RBAC 身份（`id`、`token`、`roles`、`namespaces`）。
- `audit.log_path`：哈希链审计日志持久化路径。
- `storage.auto_compact_ops` / `storage.disable_fsync`：`EmbeddedStore` 压缩阈值与刷盘策略。
- `darwin.lock_driver` / `darwin.redis_addrs` / `darwin.budget`：Postgres Advisory Lock 或 RESP2 Redis Redlock 与 Token/成本 `BudgetGuard`。
- `observability`：`service_name`、`otlp_traces_endpoint`、`otlp_metrics_endpoint`、`flush_interval_sec`。
- `policy`：`live_delivery`、`webhook_secret`、`callback_base_url`、`allow_private_ips`。
