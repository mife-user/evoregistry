package store

// SQLDialect 标识标准 database/sql 适配的目标 SQL 方言。
type SQLDialect string

const (
	DialectSQLite   SQLDialect = "sqlite"
	DialectPostgres SQLDialect = "postgres"
)

// SchemaStatements 返回完整的 6+1 关系表 DDL 语句（与 docs/mvp_implementation_plan.md 第 3 章对齐，并补充 skills 表与 Outbox 重试字段）。
func SchemaStatements(dialect SQLDialect) []string {
	tsType := "TIMESTAMP"
	verType := "INTEGER"
	if dialect == DialectPostgres {
		tsType = "TIMESTAMPTZ"
		verType = "BIGINT"
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS artifacts (
    content_hash        TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    parent_hash         TEXT,
    actor_role          TEXT NOT NULL,
    created_by          TEXT NOT NULL,
    side_effect_level   TEXT NOT NULL,
    state               TEXT NOT NULL,
    schema_fingerprint  TEXT NOT NULL,
    artifact_json       TEXT NOT NULL,
    created_at          ` + tsType + ` NOT NULL,
    updated_at          ` + tsType + ` NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_tool_state ON artifacts(tool_name, state)`,
		`CREATE TABLE IF NOT EXISTS attestations (
    id                  TEXT PRIMARY KEY,
    content_hash        TEXT NOT NULL REFERENCES artifacts(content_hash),
    stage               TEXT NOT NULL,
    verdict             TEXT NOT NULL,
    summary             TEXT NOT NULL,
    details_json        TEXT NOT NULL,
    issued_by           TEXT NOT NULL,
    issued_at           ` + tsType + ` NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS idx_attestations_hash_issued ON attestations(content_hash, issued_at ASC)`,
		`CREATE TABLE IF NOT EXISTS alias_routes (
    alias_uri           TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    primary_hash        TEXT NOT NULL,
    candidate_hash      TEXT,
    fallback_hash       TEXT,
    mode                TEXT NOT NULL,
    canary_weight       INTEGER NOT NULL DEFAULT 0,
    side_effect_level   TEXT NOT NULL DEFAULT 'read_only',
    version             ` + verType + ` NOT NULL DEFAULT 1,
    updated_at          ` + tsType + ` NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS forensic_snapshots (
    incident_id         TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    failed_hash         TEXT NOT NULL,
    error_signature     TEXT NOT NULL,
    redacted_input_json TEXT NOT NULL,
    error_type          TEXT NOT NULL,
    stack_trace         TEXT NOT NULL,
    http_exchange_json  TEXT,
    captured_at         ` + tsType + ` NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_tool_hash ON forensic_snapshots(tool_name, failed_hash, captured_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_failed_hash ON forensic_snapshots(failed_hash, captured_at DESC)`,
		`CREATE TABLE IF NOT EXISTS evolution_runs (
    run_id                   TEXT PRIMARY KEY,
    lock_key                 TEXT NOT NULL,
    tool_name                TEXT NOT NULL,
    alias_uri                TEXT NOT NULL DEFAULT '',
    parent_hash              TEXT NOT NULL,
    snapshot_id              TEXT NOT NULL,
    state                    TEXT NOT NULL,
    attempt_count            INTEGER NOT NULL DEFAULT 0,
    candidate_hashes         TEXT NOT NULL DEFAULT '[]',
    processed_event_ids_json TEXT NOT NULL DEFAULT '[]',
    last_feedback            TEXT,
    version                  ` + verType + ` NOT NULL DEFAULT 1,
    created_at               ` + tsType + ` NOT NULL,
    updated_at               ` + tsType + ` NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS idx_evolution_lock ON evolution_runs(lock_key, state)`,
		`CREATE TABLE IF NOT EXISTS outbox_events (
    event_id            TEXT PRIMARY KEY,
    event_type          TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    retry_count         INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    next_attempt_at     ` + tsType + `,
    claimed_by          TEXT NOT NULL DEFAULT '',
    claimed_until       ` + tsType + `,
    created_at          ` + tsType + ` NOT NULL,
    updated_at          ` + tsType + ` NOT NULL,
    dispatched_at       ` + tsType + `
)`,
		`CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events(status, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_outbox_pending_ready ON outbox_events(status, created_at, event_id)`,
		`CREATE TABLE IF NOT EXISTS skills (
    name                TEXT PRIMARY KEY,
    content_hash        TEXT NOT NULL,
    spec_json           TEXT NOT NULL,
    updated_at          ` + tsType + ` NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS vcr_cassettes (
    cassette_key        TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL DEFAULT '',
    content_hash        TEXT NOT NULL DEFAULT '',
    cassette_json       TEXT NOT NULL,
    recorded_at         ` + tsType + ` NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS approvals (
    id                  TEXT PRIMARY KEY,
    tool_name           TEXT NOT NULL,
    alias_uri           TEXT NOT NULL,
    target_hash         TEXT NOT NULL,
    action              TEXT NOT NULL,
    status              TEXT NOT NULL,
    approval_json       TEXT NOT NULL,
    created_at          ` + tsType + ` NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS idx_approvals_target_status ON approvals(target_hash, status)`,
		`CREATE INDEX IF NOT EXISTS idx_approvals_created_at ON approvals(created_at DESC)`,
	}
	return stmts
}
