<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/banner-light.svg" />
  <img alt="EvoRegistry — AIネイティブ・マルチエージェントツール基盤" src="./docs/assets/banner-light.svg" width="100%" />
</picture>

<br />

<p>
  <strong>本番マルチエージェント時代の <code>npm + Git + CI/CD</code> コントロールプレーン。</strong><br />
  不変コンテンツアドレス台帳 · ゼロトラスト3層サンドボックス · 有界自己修復（最大3回）· MCP / OpenTelemetry ネイティブ。
</p>

<p>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/release.yml"><img src="https://img.shields.io/badge/release-v1.0.0--GA-059669?style=flat-square&logo=github" alt="Release v1.0.0 GA" /></a>
  <a href="https://github.com/mife-user/evoregistry/actions/workflows/pages.yml"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-1664c0?style=flat-square&logo=githubpages&logoColor=white" alt="Documentation" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%20%7C%20外部依存%200-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24 Zero Dependencies" />
  <img src="https://img.shields.io/badge/coverage-80.1%25-10b981?style=flat-square" alt="Coverage 80.1%" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
  <a href="https://m8ven.ai/mcp/mife-user-evoregistry-fd67zg?s=readme"><img src="https://m8ven.ai/badge/mcp/mife-user-evoregistry-fd67zg?v=4c1698590ad923e2a9ffcfdb9069fd1d" alt="M8ven Score" /></a>
</p>

<p>
  <a href="./README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.ja.md"><strong>日本語</strong></a>
</p>

<p>
  <a href="#クイックスタート">クイックスタート</a> ·
  <a href="#アーキテクチャ">アーキテクチャ</a> ·
  <a href="./docs/manual/en/getting-started.md">利用マニュアル (EN)</a> ·
  <a href="./docs/manual/zh-CN/getting-started.md">利用マニュアル (中文)</a> ·
  <a href="https://mife-user.github.io/evoregistry/">ドキュメントサイト</a>
</p>

</div>

---

## EvoRegistry とは？

本番運用のマルチエージェントシステムでは、外部 API スキーマの突然の変更、LLM パッチによる権限逸脱、障害バージョンへの全量トラフィック流出、ログへの認証情報漏洩といった課題が頻発します。

**EvoRegistry** は、**外部依存ゼロの純粋な Go 1.24 標準ライブラリ**だけで実装された単一静的バイナリにより、ツール資産ガバナンス・ゼロトラスト実行・有界自己修復を提供します。

- **不変台帳と署名証跡**: RFC 8785 Canonical JSON SHA-256 コンテンツアドレッシング、`Attestation` 追記、`Transactional Outbox`。
- **ロックフリー二重ルーティング**: `atomic.Pointer` による `direct` / `shadow_mirror` / `canary_split` / `probation` / `quarantined_open` の5状態切替とサブミリ秒ロールバック。
- **Dual-Lock セキュリティ**: `darwin` ロールによる `security_manifest`・`contract`・`side_effect_level`・`runtime_fingerprint` の改ざんを拒否。隔離 `python -I` AST 解析（非 `dev` では Fail-Closed）。
- **3層サンドボックス**: Tier 0 サブプロセス（Python/Node）、Tier 1 Docker/Podman 読み取り専用コンテナ、Tier 2 Firecracker MicroVM / Wasmtime WASI。
- **有界自己修復（最大3回）**: PII/秘密情報の再帰マスキング → 分散ロック（Postgres Advisory / Redis Redlock）→ `BudgetGuard` → 3回連続失敗で自動遮断（`quarantined_open`）。
- **MCP・Skill DAG ネイティブ**: Streamable HTTP（`/mcp`）、従来型 SSE（`/mcp/sse`）、`mcp-stdio`（`notifications/tools/list_changed` 対応）および JSONPath マッピング付き DAG 実行エンジン。
- **マルチテナント RBAC と可観測性**: Namespace 分離、5ロール最小権限 RBAC（職務分掌 SoD）、SHA-256 ハッシュチェーン監査ログ、Prometheus `/metrics`・OTLP/HTTP JSON・W3C `traceparent`。

> **ライセンス方針**: **[MIT License](./LICENSE)** のもとで公開されています。直接・間接を問わずすべての依存関係は MIT のみに制限し、非 MIT 機能は Go 標準ライブラリで内製しています（現在の外部依存は **0** です）。

---

## アーキテクチャ

<p align="center">
  <img src="./docs/assets/architecture.svg" alt="EvoRegistry v4.0 Four-Plane Architecture" width="100%" />
</p>

4つのプレーン（Control Plane / Data Plane / Verification Plane / Autonomy & Observability Plane）は、単一バイナリの All-in-One モードでも、6つのマイクロサービス（`core` / `runtime` / `gateway` / `sandbox` / `telemetry` / `worker`）としても稼働できます。

---

## クイックスタート

```bash
# 静的検査・競合検出テスト（ネットワーク接続不要）
go vet ./...
go test -race -count=1 ./...

# 静的バイナリのビルドと All-in-One 開発モード起動
make build
./bin/evoregistry server --dev --addr 127.0.0.1:8080
```

起動後の主なエンドポイント：
- 管理コンソール：`http://127.0.0.1:8080/`（[`web/console/index.html`](./web/console/index.html) を直接開くことも可能）
- ヘルスチェック：`GET http://127.0.0.1:8080/v1/health`
- MCP エンドポイント：`POST http://127.0.0.1:8080/mcp`
- Prometheus メトリクス：`GET http://127.0.0.1:8080/metrics`

### Docker Compose / Helm

```bash
export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"
docker compose -f deployments/docker-compose.yml up -d

helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry --namespace evoregistry --create-namespace
```

---

## 詳細ドキュメント・ベンチマーク

- 📘 **英語マニュアル**: [Getting Started](./docs/manual/en/getting-started.md) · [CLI & Config](./docs/manual/en/cli-and-config.md) · [API & MCP](./docs/manual/en/api-and-mcp.md) · [Deployment & Security](./docs/manual/en/deployment-and-security.md)
- 📗 **中国語マニュアル**: [入门指南](./docs/manual/zh-CN/getting-started.md) · [CLI 与配置](./docs/manual/zh-CN/cli-and-config.md) · [API 与 MCP](./docs/manual/zh-CN/api-and-mcp.md) · [部署与安全](./docs/manual/zh-CN/deployment-and-security.md)
- 📊 **主要ベンチマーク（[chaos_slo_report.md](./docs/chaos_slo_report.md)）**: ルーティング可用性 `100.0000%`（32,000/32,000、メモリ内）、ロールバック MTTR 最大 `612.6µs`、実 Python サブプロセス自己修復 E2E `967.6ms`、ステートメントカバレッジ `80.1%`、ネイティブ Go Fuzz 7 ターゲット通過。
- 🤝 [CONTRIBUTING.md](./CONTRIBUTING.md) · 🔐 [SECURITY.md](./SECURITY.md) · 📝 [CHANGELOG.md](./CHANGELOG.md) · ⚖️ [MIT License](./LICENSE)
