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
	"sync"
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
	clockMu sync.RWMutex
	nowFn   func() time.Time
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

// SetClock 注入可控时钟（传 nil 恢复 time.Now().UTC()），仅影响应用侧写入时间戳而不改变数据库端 NOW() 租约语义。
func (s *SQLStore) SetClock(fn func() time.Time) {
	s.clockMu.Lock()
	s.nowFn = fn
	s.clockMu.Unlock()
}

func (s *SQLStore) nowUTC() time.Time {
	s.clockMu.RLock()
	fn := s.nowFn
	s.clockMu.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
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
		// 限制单连接避免多连接池上连接级 PRAGMA foreign_keys 漂移。
		s.db.SetMaxOpenConns(1)
		if _, err := s.db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
			return fmt.Errorf("enable sqlite foreign_keys: %w", err)
		}
		if err := s.ensureSQLiteOutboxColumns(ctx); err != nil {
			return err
		}
		if err := s.ensureSQLiteRouteVersionColumn(ctx); err != nil {
			return err
		}
		if err := s.ensureSQLiteEvolutionRunVersionColumn(ctx); err != nil {
			return err
		}
	}
	if s.dialect == DialectPostgres {
		if err := s.ensurePostgresOutboxColumns(ctx); err != nil {
			return err
		}
		if err := s.ensurePostgresRouteVersionColumn(ctx); err != nil {
			return err
		}
		if err := s.ensurePostgresEvolutionRunVersionColumn(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) ensurePostgresEvolutionRunVersionColumn(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = COALESCE(current_schema(), 'public') AND table_name = 'evolution_runs' AND column_name = 'version'`)
	if err != nil {
		return fmt.Errorf("check postgres evolution_runs version column: %w", err)
	}
	defer rows.Close()
	hasVersion := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == "version" {
			hasVersion = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasVersion {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE evolution_runs ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) ensureSQLiteEvolutionRunVersionColumn(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(evolution_runs)`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	hasAnyCol := false
	hasVersion := false
	for rows.Next() {
		hasAnyCol = true
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk) == nil && name == "version" {
			hasVersion = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasAnyCol || hasVersion {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `ALTER TABLE evolution_runs ADD COLUMN version INTEGER NOT NULL DEFAULT 1`)
	return err
}

func (s *SQLStore) ensurePostgresRouteVersionColumn(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = COALESCE(current_schema(), 'public') AND table_name = 'alias_routes' AND column_name = 'version'`)
	if err != nil {
		return fmt.Errorf("check postgres alias_routes version column: %w", err)
	}
	defer rows.Close()
	hasVersion := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == "version" {
			hasVersion = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasVersion {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE alias_routes ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) ensureSQLiteRouteVersionColumn(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(alias_routes)`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	hasAnyCol := false
	hasVersion := false
	for rows.Next() {
		hasAnyCol = true
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk) == nil && name == "version" {
			hasVersion = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasAnyCol || hasVersion {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `ALTER TABLE alias_routes ADD COLUMN version INTEGER NOT NULL DEFAULT 1`)
	return err
}

func (s *SQLStore) ensurePostgresOutboxColumns(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = COALESCE(current_schema(), 'public') AND table_name = 'outbox_events' AND column_name IN ('claimed_until', 'claimed_by')`)
	if err != nil {
		return fmt.Errorf("check postgres outbox_events columns: %w", err)
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !cols["claimed_until"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS claimed_until TIMESTAMPTZ`); err != nil {
			return err
		}
	}
	if !cols["claimed_by"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS claimed_by TEXT NOT NULL DEFAULT ''`); err != nil {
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

	now := s.nowUTC()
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
	if err != nil {
		return fmt.Errorf("check artifact insert rows affected: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: artifact %s", ErrArtifactAlreadyExists, rec.Artifact.ContentHash)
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
	rec, ok, err := s.GetArtifactContext(context.Background(), contentHash)
	if err != nil || !ok {
		return ArtifactRecord{}, false
	}
	return rec, true
}

func (s *SQLStore) GetArtifactErr(contentHash string) (ArtifactRecord, bool, error) {
	return s.GetArtifactContext(context.Background(), contentHash)
}

func (s *SQLStore) GetArtifactContext(ctx context.Context, contentHash string) (ArtifactRecord, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var artJSON, stateStr string
	var updatedAt time.Time
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT artifact_json, state, updated_at FROM artifacts WHERE content_hash = ?`), contentHash).
		Scan(&artJSON, &stateStr, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ArtifactRecord{}, false, nil
	}
	if err != nil {
		return ArtifactRecord{}, false, err
	}
	var art v1.ToolArtifact
	if err := json.Unmarshal([]byte(artJSON), &art); err != nil {
		return ArtifactRecord{}, false, err
	}
	return ArtifactRecord{
		Artifact:  art,
		State:     model.ArtifactState(stateStr),
		UpdatedAt: updatedAt.UTC(),
	}, true, nil
}

func (s *SQLStore) ListArtifacts() []ArtifactRecord {
	out, err := s.ListArtifactsContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListArtifactsContext(ctx context.Context) ([]ArtifactRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT artifact_json, state, updated_at FROM artifacts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ArtifactRecord, 0)
	for rows.Next() {
		var artJSON, stateStr string
		var updatedAt time.Time
		if err := rows.Scan(&artJSON, &stateStr, &updatedAt); err != nil {
			return nil, err
		}
		var art v1.ToolArtifact
		if err := json.Unmarshal([]byte(artJSON), &art); err != nil {
			return nil, err
		}
		out = append(out, ArtifactRecord{
			Artifact:  art,
			State:     model.ArtifactState(stateStr),
			UpdatedAt: updatedAt.UTC(),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Artifact.CreatedAt.After(out[j].Artifact.CreatedAt)
	})
	return out, nil
}

func (s *SQLStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
	return s.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, outbox, "", 0)
}

func (s *SQLStore) UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (ArtifactRecord, error) {
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return ArtifactRecord{}, errors.New("outbox event id is required")
	}
	now := s.nowUTC()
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

func (s *SQLStore) RecordAttestation(contentHash string, expectedState model.ArtifactState, att v1.Attestation) error {
	return s.RecordAttestationContext(context.Background(), contentHash, expectedState, att)
}

func (s *SQLStore) RecordAttestationContext(ctx context.Context, contentHash string, expectedState model.ArtifactState, att v1.Attestation) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(contentHash) == "" {
		return errors.New("content_hash is required")
	}
	if strings.TrimSpace(att.ID) == "" {
		return errors.New("attestation id is required")
	}
	if att.ContentHash != "" && att.ContentHash != contentHash {
		return fmt.Errorf("attestation content_hash %q does not match %q", att.ContentHash, contentHash)
	}
	attCopy := cloneAttestation(att)
	attCopy.ContentHash = contentHash
	if attCopy.IssuedAt.IsZero() {
		attCopy.IssuedAt = s.nowUTC()
	}
	detailsBytes, err := json.Marshal(attCopy.Details)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := `SELECT state FROM artifacts WHERE content_hash = ?`
	if s.dialect == DialectPostgres {
		query += ` FOR UPDATE`
	}
	var stateStr string
	err = tx.QueryRowContext(ctx, s.rebind(query), contentHash).Scan(&stateStr)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("artifact %s not found", contentHash)
	}
	if err != nil {
		return err
	}
	if expectedState != "" && model.ArtifactState(stateStr) != expectedState {
		return fmt.Errorf("%w: artifact %s in state %s, want %s", ErrArtifactTransitionConflict, contentHash, stateStr, expectedState)
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO attestations (
		id, content_hash, stage, verdict, summary, details_json, issued_by, issued_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		attCopy.ID, attCopy.ContentHash, attCopy.Stage, attCopy.Verdict, attCopy.Summary, string(detailsBytes), attCopy.IssuedBy, attCopy.IssuedAt.UTC(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) ListAttestations(contentHash string) []v1.Attestation {
	out, err := s.ListAttestationsContext(context.Background(), contentHash)
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListAttestationsContext(ctx context.Context, contentHash string) ([]v1.Attestation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT id, content_hash, stage, verdict, summary, details_json, issued_by, issued_at FROM attestations WHERE content_hash = ? ORDER BY issued_at ASC`), contentHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]v1.Attestation, 0)
	for rows.Next() {
		var a v1.Attestation
		var detailsJSON sql.NullString
		var issuedAt time.Time
		if err := rows.Scan(&a.ID, &a.ContentHash, &a.Stage, &a.Verdict, &a.Summary, &detailsJSON, &a.IssuedBy, &issuedAt); err != nil {
			return nil, err
		}
		if detailsJSON.Valid && detailsJSON.String != "" && detailsJSON.String != "null" {
			if err := json.Unmarshal([]byte(detailsJSON.String), &a.Details); err != nil {
				return nil, err
			}
		}
		a.IssuedAt = issuedAt.UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLStore) PutRoute(route v1.AliasRoute) error {
	if strings.TrimSpace(route.AliasURI) == "" {
		return errors.New("route alias_uri is required")
	}
	now := s.nowUTC()
	ver := route.Version
	if ver <= 0 {
		ver = 1
	}
	_, err := s.db.Exec(s.rebind(`INSERT INTO alias_routes (
		alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(alias_uri) DO UPDATE SET
		tool_name = excluded.tool_name,
		primary_hash = excluded.primary_hash,
		candidate_hash = excluded.candidate_hash,
		fallback_hash = excluded.fallback_hash,
		mode = excluded.mode,
		canary_weight = excluded.canary_weight,
		side_effect_level = excluded.side_effect_level,
		version = alias_routes.version + 1,
		updated_at = excluded.updated_at`),
		route.AliasURI, route.ToolName, route.PrimaryHash, route.CandidateHash, route.FallbackHash,
		route.Mode, route.CanaryWeight, string(route.SideEffect), ver, now,
	)
	return err
}

func (s *SQLStore) PutRouteCAS(expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error) {
	return s.PutRouteCASContext(context.Background(), expectedVersion, route, outbox, ownerToken, ttl)
}

func (s *SQLStore) PutRouteCASContext(ctx context.Context, expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(route.AliasURI) == "" {
		return v1.AliasRoute{}, errors.New("route alias_uri is required")
	}
	if expectedVersion < 0 {
		return v1.AliasRoute{}, errors.New("expected route version must be non-negative")
	}
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return v1.AliasRoute{}, errors.New("outbox event id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return v1.AliasRoute{}, err
	}
	defer tx.Rollback()

	now := s.nowUTC()
	var res sql.Result
	var nextVer int64
	if expectedVersion == 0 {
		nextVer = 1
		res, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO alias_routes (
			alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		ON CONFLICT(alias_uri) DO NOTHING`),
			route.AliasURI, route.ToolName, route.PrimaryHash, route.CandidateHash, route.FallbackHash,
			route.Mode, route.CanaryWeight, string(route.SideEffect), now,
		)
	} else {
		nextVer = expectedVersion + 1
		res, err = tx.ExecContext(ctx, s.rebind(`UPDATE alias_routes SET
			tool_name = ?,
			primary_hash = ?,
			candidate_hash = ?,
			fallback_hash = ?,
			mode = ?,
			canary_weight = ?,
			side_effect_level = ?,
			version = version + 1,
			updated_at = ?
		WHERE alias_uri = ? AND version = ?`),
			route.ToolName, route.PrimaryHash, route.CandidateHash, route.FallbackHash,
			route.Mode, route.CanaryWeight, string(route.SideEffect), now,
			route.AliasURI, expectedVersion,
		)
	}
	if err != nil {
		return v1.AliasRoute{}, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return v1.AliasRoute{}, fmt.Errorf("check route CAS rows affected: %w", err)
	}
	if aff == 0 {
		return v1.AliasRoute{}, ErrRouteConflict
	}
	if outbox != nil {
		if err := s.insertOutboxTx(ctx, tx, *outbox, now, ownerToken, ttl); err != nil {
			return v1.AliasRoute{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return v1.AliasRoute{}, err
	}
	route.Version = nextVer
	route.UpdatedAt = now
	return route, nil
}

func (s *SQLStore) DeleteRouteWithOutbox(aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	return s.DeleteRouteWithOutboxContext(context.Background(), aliasURI, outbox, ownerToken, ttl)
}

func (s *SQLStore) DeleteRouteWithOutboxContext(ctx context.Context, aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return errors.New("outbox event id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM alias_routes WHERE alias_uri = ?`), aliasURI)
	if err != nil {
		return err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check delete route rows affected: %w", err)
	}
	if aff == 0 {
		return nil
	}
	if outbox != nil {
		if err := s.insertOutboxTx(ctx, tx, *outbox, s.nowUTC(), ownerToken, ttl); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLStore) GetRoute(aliasURI string) (v1.AliasRoute, bool) {
	r, ok, err := s.GetRouteContext(context.Background(), aliasURI)
	if err != nil || !ok {
		return v1.AliasRoute{}, false
	}
	return r, true
}

func (s *SQLStore) GetRouteErr(aliasURI string) (v1.AliasRoute, bool, error) {
	return s.GetRouteContext(context.Background(), aliasURI)
}

func (s *SQLStore) GetRouteContext(ctx context.Context, aliasURI string) (v1.AliasRoute, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var r v1.AliasRoute
	var candHash, fallHash, sideEffect sql.NullString
	var updatedAt time.Time
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at FROM alias_routes WHERE alias_uri = ?`), aliasURI).
		Scan(&r.AliasURI, &r.ToolName, &r.PrimaryHash, &candHash, &fallHash, &r.Mode, &r.CanaryWeight, &sideEffect, &r.Version, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.AliasRoute{}, false, nil
	}
	if err != nil {
		return v1.AliasRoute{}, false, err
	}
	r.CandidateHash = candHash.String
	r.FallbackHash = fallHash.String
	r.SideEffect = v1.SideEffectLevel(sideEffect.String)
	r.UpdatedAt = updatedAt.UTC()
	return r, true, nil
}

func (s *SQLStore) ListRoutes() []v1.AliasRoute {
	out, err := s.ListRoutesContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListRoutesErr() ([]v1.AliasRoute, error) {
	return s.ListRoutesContext(context.Background())
}

func (s *SQLStore) ListRoutesContext(ctx context.Context) ([]v1.AliasRoute, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at FROM alias_routes ORDER BY alias_uri ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]v1.AliasRoute, 0)
	for rows.Next() {
		var r v1.AliasRoute
		var candHash, fallHash, sideEffect sql.NullString
		var updatedAt time.Time
		if err := rows.Scan(&r.AliasURI, &r.ToolName, &r.PrimaryHash, &candHash, &fallHash, &r.Mode, &r.CanaryWeight, &sideEffect, &r.Version, &updatedAt); err != nil {
			return nil, err
		}
		r.CandidateHash = candHash.String
		r.FallbackHash = fallHash.String
		r.SideEffect = v1.SideEffectLevel(sideEffect.String)
		r.UpdatedAt = updatedAt.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
		capturedAt = s.nowUTC()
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
	snap, ok, err := s.GetSnapshotContext(context.Background(), incidentID)
	if err != nil || !ok {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *SQLStore) GetSnapshotContext(ctx context.Context, incidentID string) (v1.ForensicSnapshot, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, s.rebind(`SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots WHERE incident_id = ?`), incidentID)
	snap, err := scanSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.ForensicSnapshot{}, false, nil
	}
	if err != nil {
		return v1.ForensicSnapshot{}, false, err
	}
	return snap, true, nil
}

func (s *SQLStore) LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool) {
	snap, ok, err := s.LatestSnapshotForHashContext(context.Background(), failedHash)
	if err != nil || !ok {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *SQLStore) LatestSnapshotForHashContext(ctx context.Context, failedHash string) (v1.ForensicSnapshot, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, s.rebind(`SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots WHERE failed_hash = ? ORDER BY captured_at DESC LIMIT 1`), failedHash)
	snap, err := scanSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.ForensicSnapshot{}, false, nil
	}
	if err != nil {
		return v1.ForensicSnapshot{}, false, err
	}
	return snap, true, nil
}

func (s *SQLStore) ListSnapshots() []v1.ForensicSnapshot {
	out, err := s.ListSnapshotsContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListSnapshotsContext(ctx context.Context) ([]v1.ForensicSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots ORDER BY captured_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]v1.ForensicSnapshot, 0)
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLStore) PutEvolutionRun(run v1.EvolutionRun) error {
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
	now := s.nowUTC()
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
		run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, version, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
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
		version = evolution_runs.version + 1,
		updated_at = excluded.updated_at`),
		run.RunID, run.LockKey, run.ToolName, run.AliasURI, run.ParentHash, run.SnapshotID,
		run.State, run.AttemptCount, string(candBytes), string(procBytes), run.LastFeedback, createdAt.UTC(), now,
	)
	return err
}

func (s *SQLStore) PutEvolutionRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
	return s.PutEvolutionRunCASContext(context.Background(), expectedVersion, run)
}

func (s *SQLStore) PutEvolutionRunCASContext(ctx context.Context, expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return v1.EvolutionRun{}, errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
	if expectedVersion < 0 {
		return v1.EvolutionRun{}, errors.New("expected evolution run version must be non-negative")
	}
	candBytes, err := json.Marshal(run.CandidateHashes)
	if err != nil {
		return v1.EvolutionRun{}, err
	}
	procBytes, err := json.Marshal(run.ProcessedEventIDs)
	if err != nil {
		return v1.EvolutionRun{}, err
	}
	now := s.nowUTC()
	createdAt := run.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	var res sql.Result
	var nextVer int64
	if expectedVersion == 0 {
		nextVer = 1
		res, err = s.db.ExecContext(ctx, s.rebind(`INSERT INTO evolution_runs (
			run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, version, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(run_id) DO NOTHING`),
			run.RunID, run.LockKey, run.ToolName, run.AliasURI, run.ParentHash, run.SnapshotID,
			run.State, run.AttemptCount, string(candBytes), string(procBytes), run.LastFeedback, createdAt.UTC(), now,
		)
	} else {
		nextVer = expectedVersion + 1
		res, err = s.db.ExecContext(ctx, s.rebind(`UPDATE evolution_runs SET
			lock_key = ?,
			tool_name = ?,
			alias_uri = ?,
			parent_hash = ?,
			snapshot_id = ?,
			state = ?,
			attempt_count = ?,
			candidate_hashes = ?,
			processed_event_ids_json = ?,
			last_feedback = ?,
			version = ?,
			updated_at = ?
		WHERE run_id = ? AND version = ?`),
			run.LockKey, run.ToolName, run.AliasURI, run.ParentHash, run.SnapshotID,
			run.State, run.AttemptCount, string(candBytes), string(procBytes), run.LastFeedback,
			nextVer, now, run.RunID, expectedVersion,
		)
	}
	if err != nil {
		return v1.EvolutionRun{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return v1.EvolutionRun{}, err
	}
	if affected == 0 {
		return v1.EvolutionRun{}, ErrEvolutionRunConflict
	}
	out := cloneEvolutionRun(run)
	out.Version = nextVer
	if expectedVersion == 0 {
		out.CreatedAt = createdAt.UTC()
	} else if !run.CreatedAt.IsZero() {
		out.CreatedAt = run.CreatedAt.UTC()
	}
	out.UpdatedAt = now
	return out, nil
}

func scanEvolutionRun(scanner interface{ Scan(...any) error }) (v1.EvolutionRun, error) {
	var r v1.EvolutionRun
	var candJSON, procJSON, lastFeedback sql.NullString
	var version int64
	var createdAt, updatedAt time.Time
	if err := scanner.Scan(&r.RunID, &r.LockKey, &r.ToolName, &r.AliasURI, &r.ParentHash, &r.SnapshotID, &r.State, &r.AttemptCount, &candJSON, &procJSON, &lastFeedback, &version, &createdAt, &updatedAt); err != nil {
		return v1.EvolutionRun{}, err
	}
	r.LastFeedback = lastFeedback.String
	if candJSON.Valid && candJSON.String != "" && candJSON.String != "null" {
		_ = json.Unmarshal([]byte(candJSON.String), &r.CandidateHashes)
	}
	if procJSON.Valid && procJSON.String != "" && procJSON.String != "null" {
		_ = json.Unmarshal([]byte(procJSON.String), &r.ProcessedEventIDs)
	}
	if version <= 0 {
		version = 1
	}
	r.Version = version
	r.CreatedAt = createdAt.UTC()
	r.UpdatedAt = updatedAt.UTC()
	return r, nil
}

func (s *SQLStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	r, ok, err := s.GetEvolutionRunContext(context.Background(), runID)
	if err != nil || !ok {
		return v1.EvolutionRun{}, false
	}
	return r, true
}

func (s *SQLStore) GetEvolutionRunContext(ctx context.Context, runID string) (v1.EvolutionRun, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, s.rebind(`SELECT run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, version, created_at, updated_at FROM evolution_runs WHERE run_id = ?`), runID)
	r, err := scanEvolutionRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.EvolutionRun{}, false, nil
	}
	if err != nil {
		return v1.EvolutionRun{}, false, err
	}
	return r, true, nil
}

func (s *SQLStore) ListEvolutionRuns() []v1.EvolutionRun {
	out, err := s.ListEvolutionRunsContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListEvolutionRunsContext(ctx context.Context) ([]v1.EvolutionRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, version, created_at, updated_at FROM evolution_runs ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]v1.EvolutionRun, 0)
	for rows.Next() {
		r, err := scanEvolutionRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLStore) PutSkill(skill v1.SkillSpec) error {
	if strings.TrimSpace(skill.Name) == "" {
		return errors.New("skill name is required")
	}
	specBytes, err := json.Marshal(skill)
	if err != nil {
		return err
	}
	now := s.nowUTC()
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
	sk, ok, err := s.GetSkillContext(context.Background(), name)
	if err != nil || !ok {
		return v1.SkillSpec{}, false
	}
	return sk, true
}

func (s *SQLStore) GetSkillContext(ctx context.Context, name string) (v1.SkillSpec, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var specJSON string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT spec_json FROM skills WHERE name = ?`), name).Scan(&specJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.SkillSpec{}, false, nil
	}
	if err != nil {
		return v1.SkillSpec{}, false, err
	}
	var sk v1.SkillSpec
	if err := json.Unmarshal([]byte(specJSON), &sk); err != nil {
		return v1.SkillSpec{}, false, err
	}
	return sk, true, nil
}

func (s *SQLStore) ListSkills() []v1.SkillSpec {
	out, err := s.ListSkillsContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListSkillsContext(ctx context.Context) ([]v1.SkillSpec, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT spec_json FROM skills ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]v1.SkillSpec, 0)
	for rows.Next() {
		var specJSON string
		if err := rows.Scan(&specJSON); err != nil {
			return nil, err
		}
		var sk v1.SkillSpec
		if err := json.Unmarshal([]byte(specJSON), &sk); err != nil {
			return nil, err
		}
		out = append(out, sk)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
	out, err := s.ListOutboxContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListOutboxContext(ctx context.Context) ([]OutboxRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events ORDER BY created_at ASC, event_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]OutboxRecord, 0)
	for rows.Next() {
		rec, err := scanOutboxRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLStore) GetOutbox(eventID string) (OutboxRecord, bool) {
	rec, ok, err := s.GetOutboxContext(context.Background(), eventID)
	if err != nil || !ok {
		return OutboxRecord{}, false
	}
	return rec, true
}

func (s *SQLStore) GetOutboxContext(ctx context.Context, eventID string) (OutboxRecord, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.db.QueryRowContext(ctx, s.rebind(`SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE event_id = ?`), eventID)
	rec, err := scanOutboxRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, false, nil
	}
	if err != nil {
		return OutboxRecord{}, false, err
	}
	return rec, true, nil
}

func (s *SQLStore) ListPendingOutbox(now time.Time) []OutboxRecord {
	out, err := s.ListPendingOutboxContext(context.Background(), now)
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListPendingOutboxContext(ctx context.Context, now time.Time) ([]OutboxRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	nowUTC := now.UTC()
	var q string
	if s.dialect == DialectPostgres {
		q = `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE status = ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?) AND (claimed_until IS NULL OR claimed_until <= NOW()) ORDER BY created_at ASC, event_id ASC`
	} else {
		q = `SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE status = ? AND (next_attempt_at IS NULL OR next_attempt_at <= ?) AND (claimed_until IS NULL OR julianday(claimed_until) <= julianday('now')) ORDER BY created_at ASC, event_id ASC`
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(q), OutboxStatusPending, nowUTC)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]OutboxRecord, 0)
	for rows.Next() {
		rec, err := scanOutboxRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
	now := s.nowUTC()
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

	now := s.nowUTC()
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
	now := s.nowUTC()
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
		cp.RecordedAt = s.nowUTC()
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
	c, ok, err := s.GetVCRCassetteContext(context.Background(), key)
	if err != nil || !ok {
		return v1.VCRCassette{}, false
	}
	return c, true
}

func (s *SQLStore) GetVCRCassetteContext(ctx context.Context, key string) (v1.VCRCassette, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(key) == "" {
		return v1.VCRCassette{}, false, nil
	}
	var raw string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT cassette_json FROM vcr_cassettes WHERE cassette_key = ?`), key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.VCRCassette{}, false, nil
	}
	if err != nil {
		return v1.VCRCassette{}, false, err
	}
	var c v1.VCRCassette
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return v1.VCRCassette{}, false, err
	}
	return c, true, nil
}

func (s *SQLStore) ListVCRCassettes() []v1.VCRCassette {
	out, err := s.ListVCRCassettesContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListVCRCassettesContext(ctx context.Context) ([]v1.VCRCassette, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT cassette_json FROM vcr_cassettes ORDER BY cassette_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]v1.VCRCassette, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c v1.VCRCassette
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
		cp.CreatedAt = s.nowUTC()
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(s.rebind(`INSERT INTO approvals (
		id, tool_name, alias_uri, target_hash, action, status, approval_json, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		tool_name = excluded.tool_name,
		alias_uri = excluded.alias_uri,
		target_hash = excluded.target_hash,
		action = excluded.action,
		status = excluded.status,
		approval_json = excluded.approval_json`),
		cp.ID, cp.ToolName, cp.AliasURI, cp.TargetHash, cp.Action, cp.Status, string(raw), cp.CreatedAt.UTC(),
	)
	return err
}

func (s *SQLStore) UpdateApprovalCAS(expectedStatus string, updated v1.ApprovalRequest) error {
	return s.UpdateApprovalCASContext(context.Background(), expectedStatus, updated)
}

func (s *SQLStore) UpdateApprovalCASContext(ctx context.Context, expectedStatus string, updated v1.ApprovalRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(updated.ID) == "" {
		return errors.New("approval id is required")
	}
	if strings.TrimSpace(expectedStatus) == "" {
		return errors.New("expected approval status is required")
	}
	if strings.TrimSpace(updated.Status) == "" {
		return errors.New("approval status is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	cp := cloneApprovalRequest(updated)
	if cp.CreatedAt.IsZero() {
		selQ := `SELECT created_at FROM approvals WHERE id = ? AND status = ?`
		if s.dialect == DialectPostgres {
			selQ += ` FOR UPDATE`
		}
		var existingCreatedAt time.Time
		if err := tx.QueryRowContext(ctx, s.rebind(selQ), cp.ID, expectedStatus).Scan(&existingCreatedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrApprovalConflict
			}
			return err
		}
		cp.CreatedAt = existingCreatedAt.UTC()
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE approvals SET
		tool_name = ?,
		alias_uri = ?,
		target_hash = ?,
		action = ?,
		status = ?,
		approval_json = ?
	WHERE id = ? AND status = ?`),
		cp.ToolName, cp.AliasURI, cp.TargetHash, cp.Action, cp.Status, string(raw), cp.ID, expectedStatus,
	)
	if err != nil {
		return err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check approval CAS rows affected: %w", err)
	}
	if aff == 0 {
		return ErrApprovalConflict
	}
	return tx.Commit()
}

func (s *SQLStore) GetApproval(id string) (v1.ApprovalRequest, bool) {
	ap, ok, err := s.GetApprovalContext(context.Background(), id)
	if err != nil || !ok {
		return v1.ApprovalRequest{}, false
	}
	return ap, true
}

func (s *SQLStore) GetApprovalErr(id string) (v1.ApprovalRequest, bool, error) {
	return s.GetApprovalContext(context.Background(), id)
}

func (s *SQLStore) GetApprovalContext(ctx context.Context, id string) (v1.ApprovalRequest, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(id) == "" {
		return v1.ApprovalRequest{}, false, nil
	}
	var raw string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT approval_json FROM approvals WHERE id = ?`), id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v1.ApprovalRequest{}, false, nil
	}
	if err != nil {
		return v1.ApprovalRequest{}, false, err
	}
	var ap v1.ApprovalRequest
	if err := json.Unmarshal([]byte(raw), &ap); err != nil {
		return v1.ApprovalRequest{}, false, err
	}
	return ap, true, nil
}

func (s *SQLStore) ListApprovals() []v1.ApprovalRequest {
	out, err := s.ListApprovalsContext(context.Background())
	if err != nil {
		return nil
	}
	return out
}

func (s *SQLStore) ListApprovalsErr() ([]v1.ApprovalRequest, error) {
	return s.ListApprovalsContext(context.Background())
}

func (s *SQLStore) ListApprovalsContext(ctx context.Context) ([]v1.ApprovalRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT approval_json FROM approvals ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]v1.ApprovalRequest, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var ap v1.ApprovalRequest
		if err := json.Unmarshal([]byte(raw), &ap); err != nil {
			return nil, err
		}
		out = append(out, ap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
