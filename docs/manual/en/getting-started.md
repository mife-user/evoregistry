# Getting Started Guide

[English](./getting-started.md) · [简体中文](../zh-CN/getting-started.md) · [← Back to README](../../../README.md)

---

## 1. Prerequisites

- **Go 1.24+** (for building from source; **zero third-party Go modules** are downloaded).
- Optional: **Python 3.11+** (needed for `executor=subprocess` Python tools and isolated `python -I` AST audits outside `--dev`).
- Optional: **Node.js 18+** (for JavaScript/ESM `.mjs` tools).
- Optional: **Docker / Podman**, **Firecracker** (`/dev/kvm` on Linux), or **Wasmtime** for Tier 1 / Tier 2 sandboxes.

---

## 2. Build & Verify Offline

```bash
git clone https://github.com/mife-user/evoregistry.git
cd evoregistry

# Static analysis
go vet ./...

# Unit, race detector & end-to-end tests (use -p 2 on Windows)
go test -race -count=1 ./...

# Build single static binary -> bin/evoregistry (or bin/evoregistry.exe)
make build
```

---

## 3. Start Mode A (`--dev` All-in-One)

```bash
./bin/evoregistry server --dev --addr 127.0.0.1:8080
```

Explore immediately:
- **Web Console**: `http://127.0.0.1:8080/` (you can also open [`web/console/index.html`](../../../web/console/index.html) offline in a browser)
- **Health Probe**: `curl http://127.0.0.1:8080/v1/health`
- **Metrics**: `curl http://127.0.0.1:8080/metrics`

For real Python/Node subprocess execution, transparent egress proxy, and live LLM repair:

```bash
export OPENAI_API_KEY="sk-..."   # or ANTHROPIC_API_KEY for anthropic
./bin/evoregistry server --dev --addr 127.0.0.1:8080 \
  --executor subprocess \
  --egress-addr 127.0.0.1:0 \
  --llm-provider openai \
  --llm-model gpt-4o-mini
```

---

## 4. Register Your First Tool & Bind an `@alias`

### Submit an Immutable Tool Artifact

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

Copy the returned `content_hash` (e.g. `sha256:...`), then bind a semantic alias route:

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/routes \
  -H "Content-Type: application/json" \
  -d '{
    "alias_uri": "tool:price_lookup@stable",
    "primary_hash": "sha256:<YOUR_CONTENT_HASH>",
    "mode": "direct"
  }'
```

### Trigger the Bounded Self-Healing Demo (`--dev` only)

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/demo/trigger-evolution \
  -H "Content-Type: application/json" \
  -d '{"mode":"heal"}'
```

Replace `"heal"` with `"quarantine"` to observe the hard 3-attempt circuit breaker opening `quarantined_open`.

---

## 5. Call via MCP

### Streamable HTTP (`POST /mcp`)

```bash
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Mount via `mcp-stdio`

Add this block to your MCP client configuration (Claude Desktop, Cursor, etc.):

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

Next steps:
- [CLI Flags & YAML Configuration](./cli-and-config.md)
- [REST API, MCP & CloudEvents Catalog](./api-and-mcp.md)
- [Production Deployment & Security Guide](./deployment-and-security.md)
