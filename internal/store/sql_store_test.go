package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// stubSQLDriver 实现标准 database/sql/driver，用于零外部依赖验证 SQLStore 的事务、方言占位符与完整 CRUD 路径。
type stubSQLDriver struct {
	state *stubDBState
}

type stubDBState struct {
	mu           sync.Mutex
	queries      []string
	artifacts    map[string]stubArtifactRow
	attestations []stubAttRow
	routes       map[string]v1.AliasRoute
	outbox       map[string]stubOutboxRow
	skills       map[string]v1.SkillSpec
}

type stubArtifactRow struct {
	artJSON   string
	state     string
	updatedAt time.Time
}

type stubAttRow struct {
	att v1.Attestation
}

type stubOutboxRow struct {
	payloadJSON  string
	status       string
	retryCount   int
	lastError    string
	nextAttempt  *time.Time
	createdAt    time.Time
	updatedAt    time.Time
	dispatchedAt *time.Time
}

func newStubDB(dialect SQLDialect) *sql.DB {
	st := &stubDBState{
		artifacts: make(map[string]stubArtifactRow),
		routes:    make(map[string]v1.AliasRoute),
		outbox:    make(map[string]stubOutboxRow),
		skills:    make(map[string]v1.SkillSpec),
	}
	_ = dialect
	return sql.OpenDB(&stubConnector{state: st})
}

type stubConnector struct{ state *stubDBState }

func (c *stubConnector) Connect(_ context.Context) (driver.Conn, error) {
	return &stubConn{state: c.state}, nil
}
func (c *stubConnector) Driver() driver.Driver { return &stubSQLDriver{state: c.state} }
func (d *stubSQLDriver) Open(_ string) (driver.Conn, error) {
	return &stubConn{state: d.state}, nil
}

type stubConn struct{ state *stubDBState }

func (c *stubConn) Prepare(_ string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *stubConn) Close() error                          { return nil }
func (c *stubConn) Begin() (driver.Tx, error)             { return &stubTx{}, nil }

type stubTx struct{}

func (t *stubTx) Commit() error   { return nil }
func (t *stubTx) Rollback() error { return nil }

func (c *stubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.queries = append(c.state.queries, query)

	q := strings.TrimSpace(query)
	switch {
	case strings.HasPrefix(q, "CREATE TABLE"), strings.HasPrefix(q, "CREATE INDEX"):
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "INSERT INTO artifacts"):
		h := args[0].Value.(string)
		c.state.artifacts[h] = stubArtifactRow{
			artJSON:   args[8].Value.(string),
			state:     args[6].Value.(string),
			updatedAt: args[10].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE artifacts SET state"):
		to := args[0].Value.(string)
		upd := args[1].Value.(time.Time)
		h := args[2].Value.(string)
		row := c.state.artifacts[h]
		row.state = to
		row.updatedAt = upd
		c.state.artifacts[h] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO attestations"):
		var details map[string]any
		_ = json.Unmarshal([]byte(args[5].Value.(string)), &details)
		c.state.attestations = append(c.state.attestations, stubAttRow{
			att: v1.Attestation{
				ID:          args[0].Value.(string),
				ContentHash: args[1].Value.(string),
				Stage:       args[2].Value.(string),
				Verdict:     args[3].Value.(string),
				Summary:     args[4].Value.(string),
				Details:     details,
				IssuedBy:    args[6].Value.(string),
				IssuedAt:    args[7].Value.(time.Time),
			},
		})
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO outbox_events"):
		c.state.outbox[args[0].Value.(string)] = stubOutboxRow{
			payloadJSON: args[2].Value.(string),
			status:      args[3].Value.(string),
			createdAt:   args[4].Value.(time.Time),
			updatedAt:   args[5].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET status = ?, last_error = '', next_attempt_at = NULL, updated_at = ?, dispatched_at = ?"):
		id := args[3].Value.(string)
		row := c.state.outbox[id]
		row.status = args[0].Value.(string)
		row.lastError = ""
		row.nextAttempt = nil
		row.updatedAt = args[1].Value.(time.Time)
		dt := args[2].Value.(time.Time)
		row.dispatchedAt = &dt
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET status = ?, retry_count = 0"):
		id := args[2].Value.(string)
		row := c.state.outbox[id]
		row.status = args[0].Value.(string)
		row.retryCount = 0
		row.lastError = ""
		row.nextAttempt = nil
		row.updatedAt = args[1].Value.(time.Time)
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET status = ?, retry_count = ?, last_error = ?, next_attempt_at = ?, updated_at = ?"):
		id := args[5].Value.(string)
		row := c.state.outbox[id]
		row.status = args[0].Value.(string)
		row.retryCount = int(args[1].Value.(int64))
		row.lastError = args[2].Value.(string)
		if args[3].Value != nil {
			tVal := args[3].Value.(time.Time)
			row.nextAttempt = &tVal
		} else {
			row.nextAttempt = nil
		}
		row.updatedAt = args[4].Value.(time.Time)
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO skills"):
		var sk v1.SkillSpec
		_ = json.Unmarshal([]byte(args[2].Value.(string)), &sk)
		c.state.skills[sk.Name] = sk
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(0), nil
}

func (c *stubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.queries = append(c.state.queries, query)

	q := strings.TrimSpace(query)
	switch {
	case strings.HasPrefix(q, "SELECT content_hash FROM artifacts WHERE content_hash"):
		h := args[0].Value.(string)
		if _, ok := c.state.artifacts[h]; ok {
			return &stubRows{cols: []string{"content_hash"}, rows: [][]driver.Value{{h}}}, nil
		}
		return &stubRows{cols: []string{"content_hash"}}, nil
	case strings.HasPrefix(q, "SELECT artifact_json, state, updated_at FROM artifacts WHERE content_hash"):
		h := args[0].Value.(string)
		if r, ok := c.state.artifacts[h]; ok {
			return &stubRows{cols: []string{"artifact_json", "state", "updated_at"}, rows: [][]driver.Value{{r.artJSON, r.state, r.updatedAt}}}, nil
		}
		return &stubRows{cols: []string{"artifact_json", "state", "updated_at"}}, nil
	case strings.HasPrefix(q, "SELECT artifact_json, state FROM artifacts WHERE content_hash"):
		h := args[0].Value.(string)
		if r, ok := c.state.artifacts[h]; ok {
			return &stubRows{cols: []string{"artifact_json", "state"}, rows: [][]driver.Value{{r.artJSON, r.state}}}, nil
		}
		return &stubRows{cols: []string{"artifact_json", "state"}}, nil
	case strings.HasPrefix(q, "SELECT id, content_hash, stage, verdict, summary, details_json, issued_by, issued_at FROM attestations"):
		h := args[0].Value.(string)
		var rows [][]driver.Value
		for _, r := range c.state.attestations {
			if r.att.ContentHash == h {
				b, _ := json.Marshal(r.att.Details)
				rows = append(rows, []driver.Value{r.att.ID, r.att.ContentHash, r.att.Stage, r.att.Verdict, r.att.Summary, string(b), r.att.IssuedBy, r.att.IssuedAt})
			}
		}
		return &stubRows{cols: []string{"id", "content_hash", "stage", "verdict", "summary", "details_json", "issued_by", "issued_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT status FROM outbox_events WHERE event_id"):
		id := args[0].Value.(string)
		if r, ok := c.state.outbox[id]; ok {
			return &stubRows{cols: []string{"status"}, rows: [][]driver.Value{{r.status}}}, nil
		}
		return &stubRows{cols: []string{"status"}}, nil
	case strings.HasPrefix(q, "SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE event_id"):
		id := args[0].Value.(string)
		if r, ok := c.state.outbox[id]; ok {
			var nextV, dispV driver.Value
			if r.nextAttempt != nil {
				nextV = *r.nextAttempt
			}
			if r.dispatchedAt != nil {
				dispV = *r.dispatchedAt
			}
			return &stubRows{
				cols: []string{"payload_json", "status", "retry_count", "last_error", "next_attempt_at", "created_at", "updated_at", "dispatched_at"},
				rows: [][]driver.Value{{r.payloadJSON, r.status, int64(r.retryCount), r.lastError, nextV, r.createdAt, r.updatedAt, dispV}},
			}, nil
		}
		return &stubRows{cols: []string{"payload_json", "status", "retry_count", "last_error", "next_attempt_at", "created_at", "updated_at", "dispatched_at"}}, nil
	case strings.HasPrefix(q, "SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events WHERE status"):
		var rows [][]driver.Value
		for _, r := range c.state.outbox {
			if r.status == OutboxStatusPending {
				var nextV, dispV driver.Value
				if r.nextAttempt != nil {
					nextV = *r.nextAttempt
				}
				if r.dispatchedAt != nil {
					dispV = *r.dispatchedAt
				}
				rows = append(rows, []driver.Value{r.payloadJSON, r.status, int64(r.retryCount), r.lastError, nextV, r.createdAt, r.updatedAt, dispV})
			}
		}
		return &stubRows{cols: []string{"payload_json", "status", "retry_count", "last_error", "next_attempt_at", "created_at", "updated_at", "dispatched_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT spec_json FROM skills WHERE name"):
		name := args[0].Value.(string)
		if sk, ok := c.state.skills[name]; ok {
			b, _ := json.Marshal(sk)
			return &stubRows{cols: []string{"spec_json"}, rows: [][]driver.Value{{string(b)}}}, nil
		}
		return &stubRows{cols: []string{"spec_json"}}, nil
	}
	return &stubRows{}, nil
}

type stubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestSQLStoreSchemaPlaceholdersAndTransactions(t *testing.T) {
	db := newStubDB(DialectSQLite)
	defer db.Close()

	st := NewSQLStore(db, DialectSQLite)
	if err := st.InitSchema(context.Background()); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}

	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:sql-1", nil)
	rec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:sql-1",
			Name:            "tool:sql_demo",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			CreatedAt:       time.Now().UTC(),
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st.PutArtifact(rec, &evt); err != nil {
		t.Fatalf("PutArtifact failed: %v", err)
	}
	if got, ok := st.GetArtifact("sha256:sql-1"); !ok || got.State != model.ArtifactPendingAudit {
		t.Fatalf("GetArtifact unexpected: ok=%v got=%+v", ok, got)
	}

	att := &v1.Attestation{
		ID:          "att-sql-1",
		ContentHash: "sha256:sql-1",
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "ok",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st.UpdateArtifactState("sha256:sql-1", model.ArtifactTesting, att, nil); err != nil {
		t.Fatalf("UpdateArtifactState failed: %v", err)
	}
	if atts := st.ListAttestations("sha256:sql-1"); len(atts) != 1 || atts[0].ID != "att-sql-1" {
		t.Fatalf("unexpected attestations: %+v", atts)
	}

	// Outbox 失败 -> dead_letter -> 拒绝直接 dispatched -> Requeue -> dispatched
	obFail, err := st.RecordOutboxFailure(evt.ID, "boom", time.Now().UTC().Add(time.Second), 1)
	if err != nil || obFail.Status != OutboxStatusDeadLetter {
		t.Fatalf("expected dead_letter, got ob=%+v err=%v", obFail, err)
	}
	if err := st.MarkOutboxDispatched(evt.ID); err == nil {
		t.Fatal("expected MarkOutboxDispatched to reject dead_letter")
	}
	if _, err := st.RequeueDeadLetter(evt.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkOutboxDispatched(evt.ID); err != nil {
		t.Fatal(err)
	}

	if err := st.PutSkill(v1.SkillSpec{Name: "skill:sql", ContentHash: "sha256:sk", Nodes: []v1.SkillNode{{ID: "a", ToolRef: "tool:sql_demo@stable"}}}); err != nil {
		t.Fatal(err)
	}
	if sk, ok := st.GetSkill("skill:sql"); !ok || sk.Name != "skill:sql" {
		t.Fatalf("GetSkill failed: ok=%v sk=%+v", ok, sk)
	}

	// PostgreSQL 方言占位符 $1,$2 转换校验
	pgStore := NewSQLStore(nil, DialectPostgres)
	if got := pgStore.rebind("SELECT * FROM a WHERE x = ? AND y = ?"); got != "SELECT * FROM a WHERE x = $1 AND y = $2" {
		t.Fatalf("unexpected postgres rebind: %q", got)
	}

	// 若宿主机有 python sqlite3，使用隔离态 python -I 在内存库执行真实 SQLite DDL 校验语法 100% 合法
	if pyPath, err := exec.LookPath("python"); err == nil {
		ddl := strings.Join(SchemaStatements(DialectSQLite), ";\n") + ";"
		cmd := exec.Command(pyPath, "-I", "-c", "import sqlite3, sys; conn = sqlite3.connect(':memory:'); conn.executescript(sys.stdin.read()); print('SQLITE_DDL_OK')")
		cmd.Stdin = strings.NewReader(ddl)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SQLITE_DDL_OK") {
			t.Fatalf("real sqlite3 DDL validation failed: err=%v out=%s", err, string(out))
		}
	}
}
