# Changelog

All notable changes to **EvoRegistry** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-20 (GA + Waves 1–4 Hardening)

### Added
- **Wave 1–4 MySQL-Grade Security Audit & Hardening (`H1-01 ~ H4-06`)**:
  - Fail-Closed authentication & RBAC enforcement across REST APIs, `/mcp`, `/mcp/sse`, `/metrics`, and 6-service internal RPCs.
  - Hardened pure-Go PostgreSQL v3 wire driver (`verify-full` default TLS, strict SCRAM verification, anti-downgrade).
  - Hardened SSRF/DNS-rebinding/redirect defenses across Egress Proxy and Webhook dispatchers.
  - Three-stage digest-pinned `Dockerfile` (`control-plane` Distroless + `runtime` Alpine, UID `65532`) and `evoregistry healthcheck` subcommand.
  - Per-component Kubernetes Helm `NetworkPolicy`, dual-network `docker-compose.yml` isolation, SHA-pinned `release.yml` with `govulncheck` and digest-pinned Trivy scans.
  - **7 native Go fuzz targets**: `FuzzPGWireDecode`, `FuzzParseYAML`, `FuzzSchemaValidate`, `FuzzCanonicalJSON`, `FuzzEgressParse`, `FuzzRESPAndNATSLine`, `FuzzRESPDecode`.
  - Controllable storage clocks, `ENOSPC`/short-write fault injection tests, real Python subprocess fault-healing chaos regression, and **`80.1%`** statement coverage (`15,498 / 19,353`).
- **Phase 4 (`v1.0.0` GA)**:
  - Tier 2 `MicroVMExecutor` / `MicroVMDriver` (Firecracker REST/vsock & Wasmtime WASI).
  - Mode C `registry-policy.yaml` BYO bidirectional HMAC-SHA256 webhook router + WeCom / Slack / PagerDuty plugins.
  - Multi-tenant Namespace isolation, 5-role RBAC with Segregation of Duties, and SHA-256 hash-chained audit logs (NDJSON/CSV).
  - Native OpenTelemetry Metrics/Traces (Prometheus 0.0.4 `/metrics`, OTLP/HTTP JSON, W3C `traceparent`), Grafana dashboard & Prometheus alerts.
  - Production Helm Chart (12 files) and 5-architecture Release pipeline.
- **Documentation & GitHub Pages**:
  - Vector brand logo, light/dark hero banners, and four-plane architecture SVG.
  - Multi-language READMEs (`README.md`, `README.zh-CN.md`, `README.ja.md`) and EN/ZH-CN usage manuals.
  - Zero-dependency pure-Go GitHub Pages documentation portal builder (`scripts/build_pages.go`) and `.github/workflows/pages.yml`.

## [0.3.0] — 2026-12-09 (Phase 3)

- Pure-Go PostgreSQL v3 wire driver (`pgwire`), NATS Core/JetStream & HMAC Webhook event buses.
- Six-microservice split RPC mode (`core`, `runtime`, `gateway`, `sandbox`, `telemetry`, `worker`).
- Distributed Darwin locks (`PostgresAdvisoryLocker` & pure-Go RESP2 `RedisRedlock`) and `BudgetGuard`.
- Persistent redacted VCR store, `non_idempotent` human approval gate & `quarantined_open` unquarantine workflow.
- Console upgrade with LCS line-level diff view, pure SVG Skill DAG visualizer & approval desk.

## [0.2.0] — 2026-12-06 (Phase 2)

- Pure-Go 6+1 relational `SQLStore`, CRC32-framed `EmbeddedStore`, and YAML 1.2 subset parser.
- `Transactional Outbox` background relay with exponential backoff & dead-letter replay.
- Pure-Go JSON Schema Draft 2020-12 validator.
- Tier 1 `ContainerDriver` (Docker / Rootless Podman) and concurrent `Skill` DAG orchestrator.
- MCP Streamable HTTP / legacy SSE with `notifications/tools/list_changed`.

## [0.1.0-mvp] — 2026-12-05 (Phase 1)

- Cross-platform restricted Python/Node subprocess executor.
- Transparent HTTP/HTTPS CONNECT egress proxy with per-session auth & VCR capture.
- OpenAI / Anthropic HTTP `LLMProvider` and isolated `python -I -X utf8` AST audit.
- Benchmark suite verifying sub-millisecond in-memory routing and rollback.

## [0.0.1-skeleton] — 2026-12-05 (Phase 0)

- Four-plane v4.0 architecture redesign, RFC 8785 Canonical JSON SHA-256 ledger, Dual-Lock gateway, `atomic.Pointer` router, PII redactor, bounded 3-attempt Darwin healer, and single-file embedded console.
