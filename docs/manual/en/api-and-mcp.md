# REST Control API, MCP Protocol & CloudEvents Catalog

[English](./api-and-mcp.md) · [简体中文](../zh-CN/api-and-mcp.md) · [← Back to README](../../../README.md)

---

## 1. Authentication & Namespace Header

- In **`--dev`** mode, requests work without tokens for local experimentation.
- Outside **`--dev`** mode, control-plane APIs, `/mcp`, `/mcp/sse`, and `/metrics` require `Authorization: Bearer <token>` (Fail-Closed).
- Optional header `X-EvoRegistry-Namespace: <ns>` scopes requests to a tenant namespace (must match any `<ns>/` prefix in the artifact/route name).

---

## 2. REST Control API

### Health & Runtime

| Method & Path | Permission | Purpose |
| :--- | :--- | :--- |
| `GET /` | Public (`enable_console: true`) | Embedded single-file web management console |
| `GET /v1/health` | Public | Minimal readiness probe (`status`, `mode`, `version`, component map — no secrets/internal addresses) |
| `GET /v1/runtime/modes` | Read | Inspect runtime feature toggles |
| `POST /v1/runtime/modes` | Admin | Toggle `read_only_mode`, `auto_heal`, `pii_redaction`, `outbox_relay`, `policy_live_delivery` (dev demos) |

### Immutable Tool Artifacts & Alias Routes

| Method & Path | Purpose |
| :--- | :--- |
| `GET /v1/tools` | List tool artifacts (supports `?namespace=<ns>`) |
| `POST /v1/tools` | Submit a `ToolArtifact` (Dual-Lock audit, JSON Schema check, isolated Python AST scan) |
| `GET /v1/tools/{hash}` | Fetch artifact record and attestations by `sha256:...` content hash |
| `POST /v1/tools/{hash}/deprecate` | Mark an artifact deprecated |
| `DELETE /v1/tools/{hash}` | Delete an unreferenced artifact |
| `GET /v1/routes` | List semantic `@alias` routes |
| `POST /v1/routes` | Bind an `@alias` URI to an `active` `primary_hash` |
| `PATCH /v1/routes` | Update route mode (`direct`, `shadow_mirror`, `canary_split`, `probation`) or weights |
| `DELETE /v1/routes?alias_uri=...` | Remove a route binding |
| `POST /v1/routes/promote` | Promote candidate hash to primary |
| `POST /v1/routes/rollback` | Instant atomic rollback to previous stable hash |
| `POST /v1/routes/unquarantine` | Manually unquarantine a `quarantined_open` route (`release_manager` role) |

### Skill DAGs

| Method & Path | Purpose |
| :--- | :--- |
| `GET /v1/skills` | List registered composite `SkillSpec` DAGs |
| `POST /v1/skills` | Validate (Kahn cycle check, `@alias` reference check) and register a Skill DAG |
| `DELETE /v1/skills/{name}` | Delete a Skill DAG |
| `POST /v1/skills/{name}/execute` | Execute a Skill DAG concurrently with JSONPath mapping & `OnFailure` policies |

### Incidents, Approvals, VCR & Outbox

| Method & Path | Purpose |
| :--- | :--- |
| `GET /v1/incidents` | List forensic crash snapshots and Darwin evolution runs |
| `DELETE /v1/incidents/runs/{id}` | Delete an evolution run record |
| `DELETE /v1/incidents/snapshots/{id}` | Delete a forensic snapshot |
| `GET /v1/approvals` | List pending/resolved human approvals (`non_idempotent` write tools / `security_manifest` changes) |
| `POST /v1/approvals/{id}/approve` | Approve request (enforces SoD — creator cannot self-approve) |
| `POST /v1/approvals/{id}/reject` | Reject request |
| `DELETE /v1/approvals/{id}` | Delete approval record |
| `GET /v1/vcr` / `POST /v1/vcr` / `DELETE /v1/vcr?key=...` | Manage redacted persistent VCR cassettes |
| `GET /v1/outbox` | Inspect Transactional Outbox events |
| `POST /v1/outbox/{id}/replay` | Replay a dead-letter outbox event |
| `DELETE /v1/outbox/{id}` | Delete an outbox event |
| `GET /v1/events` / `POST /v1/events/ingest` | View recent events / internal HMAC-authenticated webhook ingestion |
| `POST /v1/policy/callback` / `GET /v1/policy/callbacks` | Bidirectional BYO webhook callback receiver (HMAC + timestamp anti-replay) & callback log |

### Governance, Budget & Observability

| Method & Path | Purpose |
| :--- | :--- |
| `GET /v1/audit/logs` | Query SHA-256 hash-chained audit logs |
| `GET /v1/audit/verify` | Verify hash-chain integrity (`chain_verified: true`) |
| `GET /v1/audit/export?format=ndjson\|csv` | Export audit logs (CSV formula-injection hardened) |
| `GET /v1/darwin/budget` | Inspect `BudgetGuard` hourly/daily token & USD usage |
| `GET /metrics` | Prometheus 0.0.4 scrape endpoint (`PermAuditRead` required outside dev) |
| `GET /v1/observability/traces` | Recent W3C TraceContext spans (latest 50) |
| `POST /v1/demo/trigger-evolution` | Dev-only endpoint (`{"mode":"heal"\|"quarantine"}`) |

---

## 3. Native MCP Protocol

### Transports

- **Streamable HTTP**: `POST /mcp`, `GET /mcp` (SSE stream), `DELETE /mcp` (session close)
- **Legacy SSE**: `GET /mcp/sse`
- **Stdio**: `evoregistry mcp-stdio`

Host/Origin validation guards against DNS Rebinding (`127.0.0.1`, `localhost`, `[::1]` allowed automatically on loopback binds). Routes in `quarantined_open` are automatically excluded from `tools/list`.

### Supported JSON-RPC 2.0 Methods

| Method | Description |
| :--- | :--- |
| `initialize` | Negotiates protocol version (`2024-11-05` or `2025-03-26`) and advertises `tools.listChanged: true`. |
| `ping` | Keep-alive check. |
| `tools/list` | Lists active, namespace-authorized `@alias` tools with their JSON Schema `inputSchema`. |
| `tools/call` | Validates arguments against Draft 2020-12 schema (`-32602` on invalid args), executes via lock-free router, triggers async `shadow_mirror` when configured, and reports telemetry. |
| `notifications/tools/list_changed` | Server-initiated push whenever routes are bound, promoted, or rolled back. |

---

## 4. CloudEvents v1.0 Event Catalog

Defined in [`pkg/cloudevents/envelope.go`](../../../pkg/cloudevents/envelope.go):

- `io.evoregistry.artifact.draft_created.v1`
- `io.evoregistry.artifact.audit_passed.v1`
- `io.evoregistry.artifact.audit_rejected.v1`
- `io.evoregistry.artifact.test_passed.v1`
- `io.evoregistry.artifact.test_failed.v1`
- `io.evoregistry.telemetry.sla_breached.v1`
- `io.evoregistry.route.bound.v1`
- `io.evoregistry.route.promoted.v1`
- `io.evoregistry.route.rolled_back.v1`
- `io.evoregistry.route.unquarantined.v1`
- `io.evoregistry.evolution.quarantined.v1`
- `io.evoregistry.approval.requested.v1`
- `io.evoregistry.approval.resolved.v1`
