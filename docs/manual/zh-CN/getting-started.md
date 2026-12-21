# 快速入门与端到端演练指南

[简体中文](./getting-started.md) · [English](../en/getting-started.md) · [← 返回 README](../../../README.zh-CN.md)

---

## 1. 环境准备

- **Go 1.24+**（零第三方 Go 模块依赖，支持完全离线构建）。
- 可选：**Python 3.11+**（运行 `executor=subprocess` 的 Python 工具及非 `dev` 模式下强制隔离态 `python -I` AST 扫描）。
- 可选：**Node.js 18+**（运行 JavaScript/ESM `.mjs` 工具）。
- 可选：**Docker / Podman**、**Firecracker**（Linux `/dev/kvm`）或 **Wasmtime**（用于 Tier 1 / Tier 2 沙盒隔离）。

---

## 2. 离线构建与自检

```powershell
git clone https://github.com/mife-user/evoregistry.git
cd evoregistry

# 1. 静态检查
go vet ./...

# 2. 全量单元、竞态检测与端到端集成测试（Windows 推荐 -p 2）
go test -race -p 2 -count=1 ./...

# 3. 编译单一静态二进制（产出 bin/evoregistry.exe 或 bin/evoregistry）
make build
```

---

## 3. 启动模式 A（`--dev` 一体化本地模式）

```powershell
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080
```

立即可访问：
- **内嵌控制台**：`http://127.0.0.1:8080/`（亦可直接双击 [`web/console/index.html`](../../../web/console/index.html) 离线体验）
- **健康检查**：`GET http://127.0.0.1:8080/v1/health`
- **Prometheus 指标**：`GET http://127.0.0.1:8080/metrics`

如需启用真实 Python/Node 子进程、透明 Egress 代理与真实大模型自愈：

```powershell
$env:OPENAI_API_KEY = "sk-..."   # 使用 Anthropic 时改为 ANTHROPIC_API_KEY
.\bin\evoregistry.exe server --dev --addr 127.0.0.1:8080 `
  --executor subprocess `
  --egress-addr 127.0.0.1:0 `
  --llm-provider openai `
  --llm-model gpt-4o-mini
```

---

## 4. 注册第一个工具并绑定语义别名 (`@alias`)

### 提交不可变工具制品

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/tools \
  -H "Content-Type: application/json" \
  -d '{
    "name": "tool:price_lookup",
    "description": "Compute discounted unit price",
    "actor_role": "human",
    "created_by": "human:dev",
    "side_effect_level": "read_only",
    "runtime_fingerprint": {
      "base_image": "python:3.11-slim",
      "lockfile_type": "Pipfile.lock",
      "lockfile_hash": "sha256:demo",
      "timeout_ms": 5000,
      "memory_limit_mb": 128
    },
    "security_manifest": {
      "egress_allowlist": [],
      "forbidden_syscalls": ["execve"]
    },
    "contract": {
      "input_schema": {
        "type": "object",
        "required": ["price"],
        "properties": { "price": { "type": "number" } }
      },
      "output_schema": {
        "type": "object",
        "properties": { "total": { "type": "number" } }
      }
    },
    "payload": {
      "entrypoint": "main:execute",
      "source_code": "def execute(p):\n    return {\"total\": round(p[\"price\"] * 0.9, 2)}"
    }
  }'
```

记录响应中的 `content_hash`（形如 `sha256:...`），并绑定到稳定别名路由：

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/routes \
  -H "Content-Type: application/json" \
  -d '{
    "alias_uri": "tool:price_lookup@stable",
    "primary_hash": "sha256:<替换为实际哈希>",
    "mode": "direct"
  }'
```

### 一键触发有界自愈演示（仅 `--dev` 模式）

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/demo/trigger-evolution \
  -H "Content-Type: application/json" \
  -d '{"mode":"heal"}'
```

将 `"heal"` 改为 `"quarantine"` 可观察连续 3 次失败后刚性熔断进入 `quarantined_open` 的全过程。

---

## 5. 通过 MCP 协议调用

### Streamable HTTP (`POST /mcp`)

```bash
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### 挂载至 Agent 客户端（`mcp-stdio`）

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

延伸阅读：
- [CLI 参数、YAML 配置与环境变量](./cli-and-config.md)
- [REST API、MCP 与 CloudEvents 目录](./api-and-mcp.md)
- [部署模式、RBAC 与安全加固手册](./deployment-and-security.md)
