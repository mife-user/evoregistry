package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store/pgwire"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// SQLStore 基于 Go 标准库 database/sql 实现 Store 接口，兼容 SQLite 与 PostgreSQL 6+1 关系表模型。
type SQLStore struct {
	db      *sql.DB
	dialect SQLDialect
}

// NewSQLStore 创建标准 database/sql 存储适配器。
func NewSQLStore(db *sql.DB, dialect SQLDialect) *SQLStore {
	if dialect == "" {
		dialect = DialectSQLite
	}
	return &SQLStore{
		db:      db,
		dialect: dialect,
	}
}

// OpenPostgres 使用纯 Go MIT pgwire 驱动连接 PostgreSQL 并初始化 6+1 关系表结构。
func OpenPostgres(ctx context.Context, dsn string) (*SQLStore, error) {
	return OpenPostgresWithDialer(ctx, dsn, nil)
}

// OpenPostgresWithDialer 允许注入自定义 DialContext 打开 PostgreSQL 后端。
func OpenPostgresWithDialer(ctx context.Context, dsn string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*SQLStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := pgwire.OpenDBWithDialer(dsn, dialFn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	st := NewSQLStore(db, DialectPostgres)
	if err := st.InitSchema(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// Close 关闭底层数据库连接池（实现 io.Closer）。
func (s *SQLStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// DB 返回底层 *sql.DB（供分布式 Advisory Lock 等复用连接池）。
func (s *SQLStore) DB() *sql.DB { return s.db }

// InitSchema 幂等初始化 6+1 关系表与索引。
func (s *SQLStore) InitSchema(ctx context.Context) error {
	if s.db == nil {
		return errors.New("sql store db is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, stmt := range SchemaStatements(s.dialect) {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("init schema statement: %w", err)
		}
	}
	if s.dialect == DialectSQLite {
		if err := s.ensureSQLiteOutboxColumns(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) ensureSQLiteOutboxColumns(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(outbox_events)`)
	if err != nil {
		// 轻量级内存 stub 驱动未实现 PRAGMA 时安全跳过
		return nil
	}
	defer rows.Close()
	cols := make(map[string]bool)
	hasAnyCol := false
	for rows.Next() {
		hasAnyCol = true
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk) == nil {
			cols[name] = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasAnyCol {
		return nil
	}
	if !cols["claimed_until"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE outbox_events ADD COLUMN claimed_until TIMESTAMP`); err != nil {
			return err
		}
	}
	if !cols["claimed_by"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE outbox_events ADD COLUMN claimed_by TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) rebind(query string) string {
	if s.dialect != DialectPostgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	inSingle := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if inSingle {
			b.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(query) && query[i+1] == '\'' {
					i++
					b.WriteByte('\'')
				} else {
					inSingle = false
				}
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			b.WriteByte(ch)
			continue
		}
		if ch == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func (s *SQLStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	return s.PutArtifactWithOutboxClaim(rec, outbox, "", 0)
}

func (s *SQLStore) PutArtifactWithOutboxClaim(rec ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if strings.TrimSpace(rec.Artifact.ContentHash) == "" {
		return errors.New("artifact content_hash is required")
	}
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return errors.New("outbox event id is required")
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	artBytes, err := json.Marshal(rec.Artifact)
	if err != nil {
		return err
	}
	createdAt := rec.Artifact.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}

	res, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO artifacts (
		content_hash, tool_name, parent_hash, actor_role, created_by, side_effect_level,
		state, schema_fingerprint, artifact_json, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(content_hash) DO NOTHING`),
		rec.Artifact.ContentHash,
		rec.Artifact.Name,
		rec.Artifact.ParentHash,
		string(rec.Artifact.ActorRole),
		rec.Artifact.CreatedBy,
		string(rec.Artifact.SideEffectLevel),
		string(rec.State),
		rec.Artifact.Contract.SchemaFingerprint,
		string(artBytes),
		createdAt.UTC(),
		now,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return fmt.Errorf("artifact %s already exists (immutable ledger)", rec.Artifact.ContentHash)
	}

	if outbox != nil {
		if err := s.insertOutboxTx(ctx, tx, *outbox, now, ownerToken, ttl); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLStore) insertOutboxTx(ctx context.Context, tx *sql.Tx, evt cloudevents.Event, now time.Time, ownerToken string, claimTTL time.Duration) error {
	payloadBytes, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken != "" && claimTTL > 0 {
		ttlMS := claimTTL.Milliseconds()
		if ttlMS <= 0 {
			ttlMS = 1
		}
		var q string
		if s.dialect == DialectPostgres {
			q = `INSERT INTO outbox_events (
		event_id, event_type, payload_json, status, retry_count, last_error, next_attempt_at, claimed_by, claimed_until, created_at, updated_at, dispatched_at
	) VALUES (?, ?, ?, ?, 0, '', NULL, ?, NOW() + (? * INTERVAL '1 millisecond'), ?, ?, NULL)`
		} else {
			q = `INSERT INTO outbox_events (
		event_id, event_type, payload_json, status, retry_count, last_error, next_attempt_at, claimed_by, claimed_until, created_at, updated_at, dispatched_at
	) VALUES (?, ?, ?, ?, 0, '', NULL, ?, strftime('%Y-%m-%dT%H:%M:%fZ', julianday('now') + (? / 86400000.0)), ?, ?, NULL)`
		}
		_, err = tx.ExecContext(ctx, s.rebind(q),
			evt.ID,
			evt.Type,
			string(payloadBytes),
			OutboxStatusPending,
			ownerToken,
			ttlMS,
			now,
			now,
		)
		return err
	}
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO outbox_events (
		event_id, event_type, payload_json, status, retry_count, last_error, next_attempt_at, claimed_by, claimed_until, created_at, updated_at, dispatched_at
	) VALUES (?, ?, ?, ?, 0, '', NULL, '', NULL, ?, ?, NULL)`),
		evt.ID,
		evt.Type,
		string(payloadBytes),
		OutboxStatusPending,
		now,
		now,
	)
	return err
}

func (s *SQLStore) GetArtifact(contentHash string) (ArtifactRecord, bool) {
	var artJSON, stateStr string
	var updatedAt time.Time
	err := s.db.QueryRow(s.rebind(`SELECT artifact_json, state, updated_at FROM artifacts WHERE content_hash = ?`), contentHash).
		Scan(&artJSON, &stateStr, &updatedAt)
	if err != nil {
		return ArtifactRecord{}, false
	}
	var art v1.ToolArtifact
	if err := json.Unmarshal([]byte(artJSON), &art); err != nil {
		return ArtifactRecord{}, false
	}
	return ArtifactRecord{
		Artifact:  art,
		State:     model.ArtifactState(stateStr),
		UpdatedAt: updatedAt.UTC(),
	}, true
}

func (s *SQLStore) ListArtifacts() []ArtifactRecord {
	rows, err := s.db.Query(`SELECT artifact_json, state, updated_at FROM artifacts`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []ArtifactRecord
	for rows.Next() {
		var artJSON, stateStr string
		var updatedAt time.Time
		if rows.Scan(&artJSON, &stateStr, &updatedAt) != nil {
			continue
		}
		var art v1.ToolArtifact
		if json.Unmarshal([]byte(artJSON), &art) != nil {
			continue
		}
		out = append(out, ArtifactRecord{
			Artifact:  art,
			State:     model.ArtifactState(stateStr),
			UpdatedAt: updatedAt.UTC(),
		})
	}
	if rows.Err() != nil {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Artifact.CreatedAt.After(out[j].Artifact.CreatedAt)
	})
	return out
}

func (s *SQLStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
	return s.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, outbox, "", 0)
}

func (s *SQLStore) UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (ArtifactRecord, error) {
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return ArtifactRecord{}, errors.New("outbox event id is required")
	}
	now := time.Now().UTC()
	var attCopy *v1.Attestation
	if att != nil {
		c := cloneAttestation(*att)
		if strings.TrimSpace(c.ID) == "" {
			return ArtifactRecord{}, errors.New("attestation id is required")
		}
		if strings.TrimSpace(c.ContentHash) == "" {
			c.ContentHash = contentHash
		} else if c.ContentHash != contentHash {
			return ArtifactRecord{}, fmt.Errorf("attestation foreign key mismatch: %s != %s", c.ContentHash, contentHash)
		}
		if c.IssuedAt.IsZero() {
			c.IssuedAt = now
		}
		attCopy = &c
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ArtifactRecord{}, err
	}
	defer tx.Rollback()

	query := `SELECT artifact_json, state FROM artifacts WHERE content_hash = ?`
	if s.dialect == DialectPostgres {
		query += ` FOR UPDATE`
	}
	var artJSON, stateStr string
	err = tx.QueryRowContext(ctx, s.rebind(query), contentHash).
		Scan(&artJSON, &stateStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ArtifactRecord{}, fmt.Errorf("artifact %s not found", contentHash)
	}
	if err != nil {
		return ArtifactRecord{}, err
	}

	curState := model.ArtifactState(stateStr)
	if curState == to && (attCopy != nil || outbox != nil) {
		return ArtifactRecord{}, fmt.Errorf("%w: artifact %s already in state %s", ErrArtifactTransitionConflict, contentHash, to)
	}
	if err := model.ValidateArtifactTransition(curState, to); err != nil {
		return ArtifactRecord{}, err
	}

	var art v1.ToolArtifact
	if err := json.Unmarshal([]byte(artJSON), &art); err != nil {
		return ArtifactRecord{}, err
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE artifacts SET state = ?, updated_at = ? WHERE content_hash = ?`),
		string(to), now, contentHash); err != nil {
		return ArtifactRecord{}, err
	}

	if attCopy != nil {
		detailsBytes, err := json.Marshal(attCopy.Details)
		if err != nil {
			return ArtifactRecord{}, err
		}
		if _, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO attestations (
			id, content_hash, stage, verdict, summary, details_json, issued_by, issued_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
			attCopy.ID, attCopy.ContentHash, attCopy.Stage, attCopy.Verdict, attCopy.Summary, string(detailsBytes), attCopy.IssuedBy, attCopy.IssuedAt.UTC(),
		); err != nil {
			return ArtifactRecord{}, err
		}
	}

	if outbox != nil {
		if err := s.insertOutboxTx(ctx, tx, *outbox, now, ownerToken, ttl); err != nil {
			return ArtifactRecord{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return ArtifactRecord{}, err
	}
	return ArtifactRecord{
		Artifact:  art,
		State:     to,
		UpdatedAt: now,
	}, nil
}

func (s *SQLStore) ListAttestations(contentHash string) []v1.Attestation {
	rows, err := s.db.Query(s.rebind(`SELECT id, content_hash, stage, verdict, summary, details_json, issued_by, issued_at FROM attestations WHERE content_hash = ? ORDER BY issued_at ASC`), contentHash)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []v1.Attestation
	for rows.Next() {
		var a v1.Attestation
		var detailsJSON sql.NullString
		var issuedAt time.Time
		if rows.Scan(&a.ID, &a.ContentHash, &a.Stage, &a.Verdict, &a.Summary, &detailsJSON, &a.IssuedBy, &issuedAt) != nil {
			continue
		}
		if detailsJSON.Valid && detailsJSON.String != "" && detailsJSON.String != "null" {
			_ = json.Unmarshal([]byte(detailsJSON.String), &a.Details)
		}
		a.IssuedAt = issuedAt.UTC()
		out = append(out, a)
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) PutRoute(route v1.AliasRoute) error {
	if strings.TrimSpace(route.AliasURI) == "" {
		return errors.New("route alias_uri is required")
	}
	now := time.Now().UTC()
	_, err := s.db.Exec(s.rebind(`INSERT INTO alias_routes (
		alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(alias_uri) DO UPDATE SET
		tool_name = excluded.tool_name,
		primary_hash = excluded.primary_hash,
		candidate_hash = excluded.candidate_hash,
		fallback_hash = excluded.fallback_hash,
		mode = excluded.mode,
		canary_weight = excluded.canary_weight,
		side_effect_level = excluded.side_effect_level,
		updated_at = excluded.updated_at`),
		route.AliasURI, route.ToolName, route.PrimaryHash, route.CandidateHash, route.FallbackHash,
		route.Mode, route.CanaryWeight, string(route.SideEffect), now,
	)
	return err
}

func (s *SQLStore) GetRoute(aliasURI string) (v1.AliasRoute, bool) {
	var r v1.AliasRoute
	var candHash, fallHash, sideEffect sql.NullString
	var updatedAt time.Time
	err := s.db.QueryRow(s.rebind(`SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, updated_at FROM alias_routes WHERE alias_uri = ?`), aliasURI).
		Scan(&r.AliasURI, &r.ToolName, &r.PrimaryHash, &candHash, &fallHash, &r.Mode, &r.CanaryWeight, &sideEffect, &updatedAt)
	if err != nil {
		return v1.AliasRoute{}, false
	}
	r.CandidateHash = candHash.String
	r.FallbackHash = fallHash.String
	r.SideEffect = v1.SideEffectLevel(sideEffect.String)
	r.UpdatedAt = updatedAt.UTC()
	return r, true
}

func (s *SQLStore) ListRoutes() []v1.AliasRoute {
	rows, err := s.db.Query(`SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, updated_at FROM alias_routes ORDER BY alias_uri ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []v1.AliasRoute
	for rows.Next() {
		var r v1.AliasRoute
		var candHash, fallHash, sideEffect sql.NullString
		var updatedAt time.Time
		if rows.Scan(&r.AliasURI, &r.ToolName, &r.PrimaryHash, &candHash, &fallHash, &r.Mode, &r.CanaryWeight, &sideEffect, &updatedAt) != nil {
			continue
		}
		r.CandidateHash = candHash.String
		r.FallbackHash = fallHash.String
		r.SideEffect = v1.SideEffectLevel(sideEffect.String)
		r.UpdatedAt = updatedAt.UTC()
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) PutSnapshot(snap v1.ForensicSnapshot) error {
	if strings.TrimSpace(snap.IncidentID) == "" {
		return errors.New("snapshot incident_id is required")
	}
	inBytes, err := json.Marshal(snap.InputPayload)
	if err != nil {
		return err
	}
	var exJSON string
	if snap.HTTPExchange != nil {
		b, err := json.Marshal(snap.HTTPExchange)
		if err != nil {
			return err
		}
		exJSON = string(b)
	}
	capturedAt := snap.CapturedAt
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	_, err = s.db.Exec(s.rebind(`INSERT INTO forensic_snapshots (
		incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(incident_id) DO UPDATE SET
		tool_name = excluded.tool_name,
		failed_hash = excluded.failed_hash,
		error_signature = excluded.error_signature,
		redacted_input_json = excluded.redacted_input_json,
		error_type = excluded.error_type,
		stack_trace = excluded.stack_trace,
		http_exchange_json = excluded.http_exchange_json,
		captured_at = excluded.captured_at`),
		snap.IncidentID, snap.ToolName, snap.FailedHash, snap.ErrorSignature, string(inBytes), snap.ErrorType, snap.StackTrace, exJSON, capturedAt.UTC(),
	)
	return err
}

func scanSnapshot(scanner interface{ Scan(...any) error }) (v1.ForensicSnapshot, error) {
	var snap v1.ForensicSnapshot
	var inJSON, stackTrace, exJSON sql.NullString
	var capturedAt time.Time
	if err := scanner.Scan(&snap.IncidentID, &snap.ToolName, &snap.FailedHash, &snap.ErrorSignature, &inJSON, &snap.ErrorType, &stackTrace, &exJSON, &capturedAt); err != nil {
		return v1.ForensicSnapshot{}, err
	}
	snap.StackTrace = stackTrace.String
	if inJSON.Valid && inJSON.String != "" && inJSON.String != "null" {
		_ = json.Unmarshal([]byte(inJSON.String), &snap.InputPayload)
	}
	if exJSON.Valid && exJSON.String != "" && exJSON.String != "null" {
		var ex v1.HTTPExchange
		if json.Unmarshal([]byte(exJSON.String), &ex) == nil {
			snap.HTTPExchange = &ex
		}
	}
	snap.CapturedAt = capturedAt.UTC()
	return snap, nil
}

func (s *SQLStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	row := s.db.QueryRow(s.rebind(`SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots WHERE incident_id = ?`), incidentID)
	snap, err := scanSnapshot(row)
	if err != nil {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *SQLStore) LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool) {
	row := s.db.QueryRow(s.rebind(`SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots WHERE failed_hash = ? ORDER BY captured_at DESC LIMIT 1`), failedHash)
	snap, err := scanSnapshot(row)
	if err != nil {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *SQLStore) ListSnapshots() []v1.ForensicSnapshot {
	rows, err := s.db.Query(`SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots ORDER BY captured_at DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []v1.ForensicSnapshot
	for rows.Next() {
		if snap, err := scanSnapshot(rows); err == nil {
			out = append(out, snap)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) PutEvolutionRun(run v1.EvolutionRun) error {
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
	now := time.Now().UTC()
	createdAt := run.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	candBytes, err := json.Marshal(run.CandidateHashes)
	if err != nil {
		return err
	}
	procBytes, err := json.Marshal(run.ProcessedEventIDs)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(s.rebind(`INSERT INTO evolution_runs (
		run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(run_id) DO UPDATE SET
		lock_key = excluded.lock_key,
		tool_name = excluded.tool_name,
		alias_uri = excluded.alias_uri,
		parent_hash = excluded.parent_hash,
		snapshot_id = excluded.snapshot_id,
		state = excluded.state,
		attempt_count = excluded.attempt_count,
		candidate_hashes = excluded.candidate_hashes,
		processed_event_ids_json = excluded.processed_event_ids_json,
		last_feedback = excluded.last_feedback,
		updated_at = excluded.updated_at`),
		run.RunID, run.LockKey, run.ToolName, run.AliasURI, run.ParentHash, run.SnapshotID,
		run.State, run.AttemptCount, string(candBytes), string(procBytes), run.LastFeedback, createdAt.UTC(), now,
	)
	return err
}

func scanEvolutionRun(scanner interface{ Scan(...any) error }) (v1.EvolutionRun, error) {
	var r v1.EvolutionRun
	var candJSON, procJSON, lastFeedback sql.NullString
	var createdAt, updatedAt time.Time
	if err := scanner.Scan(&r.RunID, &r.LockKey, &r.ToolName, &r.AliasURI, &r.ParentHash, &r.SnapshotID, &r.State, &r.AttemptCount, &candJSON, &procJSON, &lastFeedback, &createdAt, &updatedAt); err != nil {
		return v1.EvolutionRun{}, err
	}
	r.LastFeedback = lastFeedback.String
	if candJSON.Valid && candJSON.String != "" && candJSON.String != "null" {
		_ = json.Unmarshal([]byte(candJSON.String), &r.CandidateHashes)
	}
	if procJSON.Valid && procJSON.String != "" && procJSON.String != "null" {
		_ = json.Unmarshal([]byte(procJSON.String), &r.ProcessedEventIDs)
	}
	r.CreatedAt = createdAt.UTC()
	r.UpdatedAt = updatedAt.UTC()
	return r, nil
}

func (s *SQLStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	row := s.db.QueryRow(s.rebind(`SELECT run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, created_at, updated_at FROM evolution_runs WHERE run_id = ?`), runID)
	r, err := scanEvolutionRun(row)
	if err != nil {
		return v1.EvolutionRun{}, false
	}
	return r, true
}

func (s *SQLStore) ListEvolutionRuns() []v1.EvolutionRun {
	rows, err := s.db.Query(`SELECT run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, created_at, updated_at FROM evolution_runs ORDER BY created_at DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []v1.EvolutionRun
	for rows.Next() {
		if r, err := scanEvolutionRun(rows); err == nil {
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) PutSkill(skill v1.SkillSpec) error {
	if strings.TrimSpace(skill.Name) == "" {
		return errors.New("skill name is required")
	}
	specBytes, err := json.Marshal(skill)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = s.db.Exec(s.rebind(`INSERT INTO skills (name, content_hash, spec_json, updated_at)
	VALUES (?, ?, ?, ?)
	ON CONFLICT(name) DO UPDATE SET
		content_hash = excluded.content_hash,
		spec_json = excluded.spec_json,
		updated_at = excluded.updated_at`),
		skill.Name, skill.ContentHash, string(specBytes), now,
	)
	return err
}

func (s *SQLStore) GetSkill(name string) (v1.SkillSpec, bool) {
	var specJSON string
	if err := s.db.QueryRow(s.rebind(`SELECT spec_json FROM skills WHERE name = ?`), name).Scan(&specJSON); err != nil {
		return v1.SkillSpec{}, false
	}
	var sk v1.SkillSpec
	if json.Unmarshal([]byte(specJSON), &sk) != nil {
		return v1.SkillSpec{}, false
	}
	return sk, true
}

func (s *SQLStore) ListSkills() []v1.SkillSpec {
	rows, err := s.db.Query(`SELECT spec_json FROM skills ORDER BY name ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []v1.SkillSpec
	for rows.Next() {
		var specJSON string
		if rows.Scan(&specJSON) != nil {
			continue
		}
		var sk v1.SkillSpec
		if json.Unmarshal([]byte(specJSON), &sk) == nil {
			out = append(out, sk)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func scanOutboxRecord(scanner interface{ Scan(...any) error }) (OutboxRecord, error) {
	var rec OutboxRecord
	var payloadJSON string
	var lastErr sql.NullString
	var nextAt, dispatchedAt sql.NullTime
	var createdAt, updatedAt time.Time
	if err := scanner.Scan(&payloadJSON, &rec.Status, &rec.RetryCount, &lastErr, &nextAt, &createdAt, &updatedAt, &dispatchedAt); err != nil {
		return OutboxRecord{}, err
	}
	if err := json.Unmarshal([]byte(payloadJSON), &rec.Event); err != nil {
		return OutboxRecord{}, err
	}
	rec.LastError = lastErr.String
	rec.CreatedAt = createdAt.UTC()
	rec.UpdatedAt = updatedAt.UTC()
	if nextAt.Valid {
		t := nextAt.Time.UTC()
		rec.NextAttemptAt = &t
	}
	if dispatchedAt.Valid {
		t := dispatchedAt.Time.UTC()
		rec.DispatchedAt = &t
	}
	return rec, nil
}

func (s *SQLStore) ListOutbox() []OutboxRecord {
	rows, err := s.db.Query(`SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events ORDER BY created_at ASC, event_id ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []OutboxRecord
	for rows.Next() {
		if rec, err := scanOutboxRecord(rows); err == nil {
			out = append(out, rec)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) GetOutbox(eventID string) (OutboxRecord, bool) {
	row := s.db.QueryRow(s.rebind(`SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE event_id = ?`), eventID)
	rec, err := scanOutboxRecord(row)
	if err != nil {
		return OutboxRecord{}, false
	}
	return rec, true
}

func (s *SQLStore) ListPendingOutbox(now time.Time) []OutboxRecord {
	nowUTC := now.UTC()
	var q string
	if s.dialect == DialectPostgres {
		q = `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE status = ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?) AND (claimed_until IS NULL OR claimed_until <= NOW()) ORDER BY created_at ASC, event_id ASC`
	} else {
		q = `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE status = ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?) AND (claimed_until IS NULL OR julianday(claimed_until) <= julianday('now')) ORDER BY created_at ASC, event_id ASC`
	}
	rows, err := s.db.Query(s.rebind(q), OutboxStatusPending, nowUTC)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []OutboxRecord
	for rows.Next() {
		rec, err := scanOutboxRecord(rows)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) TryClaimOutbox(eventID string, ttl time.Duration) bool {
	return s.TryClaimOutboxOwned(eventID, "__legacy__", ttl)
}

func (s *SQLStore) TryClaimOutboxOwned(eventID, ownerToken string, ttl time.Duration) bool {
	if eventID == "" || strings.TrimSpace(ownerToken) == "" {
		return false
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = 1
	}
	var q string
	if s.dialect == DialectPostgres {
		q = `UPDATE outbox_events SET claimed_by = ?, claimed_until = NOW() + (? * INTERVAL '1 millisecond'), updated_at = NOW() WHERE event_id = ? AND status = ? AND (claimed_until IS NULL OR claimed_until <= NOW())`
	} else {
		q = `UPDATE outbox_events SET claimed_by = ?, claimed_until = strftime('%Y-%m-%dT%H:%M:%fZ', julianday('now') + (? / 86400000.0)), updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE event_id = ? AND status = ? AND (claimed_until IS NULL OR julianday(claimed_until) <= julianday('now'))`
	}
	res, err := s.db.Exec(s.rebind(q), strings.TrimSpace(ownerToken), ttlMS, eventID, OutboxStatusPending)
	if err != nil {
		return false
	}
	aff, err := res.RowsAffected()
	return err == nil && aff > 0
}

func (s *SQLStore) ReleaseOutboxClaim(eventID string) {
	if eventID == "" {
		return
	}
	_, _ = s.db.Exec(s.rebind(`UPDATE outbox_events SET claimed_by = '', claimed_until = NULL WHERE event_id = ?`), eventID)
}

func (s *SQLStore) ReleaseOutboxClaimOwned(eventID, ownerToken string) {
	if eventID == "" || strings.TrimSpace(ownerToken) == "" {
		return
	}
	_, _ = s.db.Exec(s.rebind(`UPDATE outbox_events SET claimed_by = '', claimed_until = NULL WHERE event_id = ? AND claimed_by = ?`), eventID, strings.TrimSpace(ownerToken))
}

func (s *SQLStore) MarkOutboxDispatched(eventID string) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	selQuery := `SELECT status FROM outbox_events WHERE event_id = ?`
	if s.dialect == DialectPostgres {
		selQuery += ` FOR UPDATE`
	}
	var status string
	err = tx.QueryRowContext(ctx, s.rebind(selQuery), eventID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == OutboxStatusDispatched {
		return nil
	}
	if status == OutboxStatusDeadLetter {
		return fmt.Errorf("outbox event %s is %s; requeue before marking dispatched", eventID, status)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE outbox_events SET status = ?, last_error = '', next_attempt_at = NULL, claimed_by = '', claimed_until = NULL, updated_at = ?, dispatched_at = ? WHERE event_id = ?`),
		OutboxStatusDispatched, now, now, eventID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	return s.RecordOutboxFailureOwned(eventID, "", lastErr, nextAttempt, maxRetries)
}

func (s *SQLStore) RecordOutboxFailureOwned(eventID, ownerToken, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OutboxRecord{}, err
	}
	defer tx.Rollback()

	selQuery := `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE event_id = ?`
	if s.dialect == DialectPostgres {
		selQuery += ` FOR UPDATE`
	}
	row := tx.QueryRowContext(ctx, s.rebind(selQuery), eventID)
	rec, err := scanOutboxRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, fmt.Errorf("outbox event %s not found", eventID)
	}
	if err != nil {
		return OutboxRecord{}, err
	}
	if rec.Status == OutboxStatusDispatched || rec.Status == OutboxStatusDeadLetter {
		return rec, nil
	}

	now := time.Now().UTC()
	rec.RetryCount++
	rec.LastError = lastErr
	rec.UpdatedAt = now
	if maxRetries > 0 && rec.RetryCount >= maxRetries {
		rec.Status = OutboxStatusDeadLetter
		rec.NextAttemptAt = nil
	} else {
		rec.Status = OutboxStatusPending
		t := nextAttempt.UTC()
		rec.NextAttemptAt = &t
	}
	owner := strings.TrimSpace(ownerToken)
	var res sql.Result
	if owner != "" {
		var upd string
		if s.dialect == DialectPostgres {
			upd = `UPDATE outbox_events SET status = ?, retry_count = ?, last_error = ?, next_attempt_at = ?, claimed_by = '', claimed_until = NULL, updated_at = ? WHERE event_id = ? AND (claimed_by = '' OR claimed_by = ? OR claimed_until IS NULL OR claimed_until <= NOW())`
		} else {
			upd = `UPDATE outbox_events SET status = ?, retry_count = ?, last_error = ?, next_attempt_at = ?, claimed_by = '', claimed_until = NULL, updated_at = ? WHERE event_id = ? AND (claimed_by = '' OR claimed_by = ? OR claimed_until IS NULL OR julianday(claimed_until) <= julianday('now'))`
		}
		res, err = tx.ExecContext(ctx, s.rebind(upd), rec.Status, rec.RetryCount, rec.LastError, rec.NextAttemptAt, now, eventID, owner)
	} else {
		res, err = tx.ExecContext(ctx, s.rebind(`UPDATE outbox_events SET status = ?, retry_count = ?, last_error = ?, next_attempt_at = ?, claimed_by = '', claimed_until = NULL, updated_at = ? WHERE event_id = ?`),
			rec.Status, rec.RetryCount, rec.LastError, rec.NextAttemptAt, now, eventID)
	}
	if err != nil {
		return OutboxRecord{}, err
	}
	if owner != "" {
		if aff, aErr := res.RowsAffected(); aErr == nil && aff == 0 {
			return OutboxRecord{}, ErrOutboxLeaseLost
		}
	}
	if err := tx.Commit(); err != nil {
		return OutboxRecord{}, err
	}
	return rec, nil
}

func (s *SQLStore) RequeueDeadLetter(eventID string) (OutboxRecord, error) {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OutboxRecord{}, err
	}
	defer tx.Rollback()

	selQuery := `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE event_id = ?`
	if s.dialect == DialectPostgres {
		selQuery += ` FOR UPDATE`
	}
	row := tx.QueryRowContext(ctx, s.rebind(selQuery), eventID)
	rec, err := scanOutboxRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, fmt.Errorf("outbox event %s not found", eventID)
	}
	if err != nil {
		return OutboxRecord{}, err
	}
	if rec.Status != OutboxStatusDeadLetter {
		return OutboxRecord{}, fmt.Errorf("outbox event %s is %s, not %s", eventID, rec.Status, OutboxStatusDeadLetter)
	}
	now := time.Now().UTC()
	rec.Status = OutboxStatusPending
	rec.RetryCount = 0
	rec.LastError = ""
	rec.NextAttemptAt = nil
	rec.UpdatedAt = now
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE outbox_events SET status = ?, retry_count = 0, last_error = '', next_attempt_at = NULL, claimed_by = '', claimed_until = NULL, updated_at = ? WHERE event_id = ?`),
		OutboxStatusPending, now, eventID); err != nil {
		return OutboxRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return OutboxRecord{}, err
	}
	return rec, nil
}

func (s *SQLStore) PutVCRCassette(c v1.VCRCassette) error {
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("vcr cassette key is required")
	}
	cp := cloneVCRCassette(c)
	if cp.RecordedAt.IsZero() {
		cp.RecordedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(s.rebind(`INSERT INTO vcr_cassettes (
		cassette_key, tool_name, content_hash, cassette_json, recorded_at
	) VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(cassette_key) DO UPDATE SET
		tool_name = excluded.tool_name,
		content_hash = excluded.content_hash,
		cassette_json = excluded.cassette_json,
		recorded_at = excluded.recorded_at`),
		cp.Key, cp.ToolName, cp.ContentHash, string(raw), cp.RecordedAt.UTC(),
	)
	return err
}

func (s *SQLStore) GetVCRCassette(key string) (v1.VCRCassette, bool) {
	if strings.TrimSpace(key) == "" {
		return v1.VCRCassette{}, false
	}
	var raw string
	if err := s.db.QueryRow(s.rebind(`SELECT cassette_json FROM vcr_cassettes WHERE cassette_key = ?`), key).Scan(&raw); err != nil {
		return v1.VCRCassette{}, false
	}
	var c v1.VCRCassette
	if json.Unmarshal([]byte(raw), &c) != nil {
		return v1.VCRCassette{}, false
	}
	return c, true
}

func (s *SQLStore) ListVCRCassettes() []v1.VCRCassette {
	rows, err := s.db.Query(`SELECT cassette_json FROM vcr_cassettes ORDER BY cassette_key ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []v1.VCRCassette
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var c v1.VCRCassette
		if json.Unmarshal([]byte(raw), &c) == nil {
			out = append(out, c)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) DeleteVCRCassette(key string) error {
	if strings.TrimSpace(key) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM vcr_cassettes WHERE cassette_key = ?`), key)
	return err
}

func (s *SQLStore) PutApproval(req v1.ApprovalRequest) error {
	if strings.TrimSpace(req.ID) == "" {
		return errors.New("approval id is required")
	}
	cp := cloneApprovalRequest(req)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(s.rebind(`INSERT INTO approvals (
		id, tool_name, alias_uri, target_hash, action, status, approval_json, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		status = excluded.status,
		approval_json = excluded.approval_json`),
		cp.ID, cp.ToolName, cp.AliasURI, cp.TargetHash, cp.Action, cp.Status, string(raw), cp.CreatedAt.UTC(),
	)
	return err
}

func (s *SQLStore) GetApproval(id string) (v1.ApprovalRequest, bool) {
	if strings.TrimSpace(id) == "" {
		return v1.ApprovalRequest{}, false
	}
	var raw string
	if err := s.db.QueryRow(s.rebind(`SELECT approval_json FROM approvals WHERE id = ?`), id).Scan(&raw); err != nil {
		return v1.ApprovalRequest{}, false
	}
	var ap v1.ApprovalRequest
	if json.Unmarshal([]byte(raw), &ap) != nil {
		return v1.ApprovalRequest{}, false
	}
	return ap, true
}

func (s *SQLStore) ListApprovals() []v1.ApprovalRequest {
	rows, err := s.db.Query(`SELECT approval_json FROM approvals ORDER BY created_at DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []v1.ApprovalRequest
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var ap v1.ApprovalRequest
		if json.Unmarshal([]byte(raw), &ap) == nil {
			out = append(out, ap)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func (s *SQLStore) DeleteArtifact(contentHash string) error {
	if strings.TrimSpace(contentHash) == "" {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(s.rebind(`DELETE FROM attestations WHERE content_hash = ?`), contentHash); err != nil {
		return err
	}
	if _, err := tx.Exec(s.rebind(`DELETE FROM artifacts WHERE content_hash = ?`), contentHash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) DeleteRoute(aliasURI string) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM alias_routes WHERE alias_uri = ?`), aliasURI)
	return err
}

func (s *SQLStore) DeleteSkill(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM skills WHERE name = ?`), name)
	return err
}

func (s *SQLStore) DeleteSnapshot(incidentID string) error {
	if strings.TrimSpace(incidentID) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM forensic_snapshots WHERE incident_id = ?`), incidentID)
	return err
}

func (s *SQLStore) DeleteEvolutionRun(runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM evolution_runs WHERE run_id = ?`), runID)
	return err
}

func (s *SQLStore) DeleteApproval(id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM approvals WHERE id = ?`), id)
	return err
}

func (s *SQLStore) DeleteOutbox(eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return nil
	}
	_, err := s.db.Exec(s.rebind(`DELETE FROM outbox_events WHERE event_id = ?`), eventID)
	return err
}
