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
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// stubSQLDriver 实现标准 database/sql/driver，用于零外部依赖验证 SQLStore 的事务、方言占位符与完整 CRUD 路径。
type stubSQLDriver struct {
	state *stubDBState
}

type stubDBState struct {
	mu            sync.Mutex
	nowFn         func() time.Time
	queries       []string
	pgColsPresent bool
	pgColsErr     error
	artifacts     map[string]stubArtifactRow
	attestations []stubAttRow
	routes       map[string]v1.AliasRoute
	snapshots    map[string]stubSnapshotRow
	runs         map[string]stubRunRow
	outbox       map[string]stubOutboxRow
	skills       map[string]v1.SkillSpec
	vcr          map[string]v1.VCRCassette
	approvals    map[string]v1.ApprovalRequest
}

func (st *stubDBState) nowUTC() time.Time {
	if st.nowFn != nil {
		return st.nowFn().UTC()
	}
	return time.Now().UTC()
}

type stubSnapshotRow struct {
	snap   v1.ForensicSnapshot
	nullEx bool
}

type stubRunRow struct {
	run          v1.EvolutionRun
	nullFeedback bool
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
	claimedBy    string
	claimedUntil *time.Time
	createdAt    time.Time
	updatedAt    time.Time
	dispatchedAt *time.Time
}

func newStubDB(dialect SQLDialect) *sql.DB {
	st := &stubDBState{
		artifacts: make(map[string]stubArtifactRow),
		routes:    make(map[string]v1.AliasRoute),
		snapshots: make(map[string]stubSnapshotRow),
		runs:      make(map[string]stubRunRow),
		outbox:    make(map[string]stubOutboxRow),
		skills:    make(map[string]v1.SkillSpec),
		vcr:       make(map[string]v1.VCRCassette),
		approvals: make(map[string]v1.ApprovalRequest),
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
	case strings.HasPrefix(q, "CREATE TABLE"), strings.HasPrefix(q, "CREATE INDEX"), strings.HasPrefix(q, "ALTER TABLE"):
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "INSERT INTO artifacts"):
		h := args[0].Value.(string)
		if _, exists := c.state.artifacts[h]; exists {
			return driver.RowsAffected(0), nil
		}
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
		now := c.state.nowUTC()
		if strings.Contains(q, "INTERVAL '1 millisecond'") || strings.Contains(q, "julianday('now')") {
			ttl := time.Duration(args[5].Value.(int64)) * time.Millisecond
			until := now.Add(ttl)
			c.state.outbox[args[0].Value.(string)] = stubOutboxRow{
				payloadJSON:  args[2].Value.(string),
				status:       args[3].Value.(string),
				claimedBy:    args[4].Value.(string),
				claimedUntil: &until,
				createdAt:    args[6].Value.(time.Time),
				updatedAt:    args[7].Value.(time.Time),
			}
		} else {
			c.state.outbox[args[0].Value.(string)] = stubOutboxRow{
				payloadJSON: args[2].Value.(string),
				status:      args[3].Value.(string),
				createdAt:   args[4].Value.(time.Time),
				updatedAt:   args[5].Value.(time.Time),
			}
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET claimed_by = '', claimed_until = NULL") && strings.Contains(q, "AND claimed_by ="):
		id := args[0].Value.(string)
		owner := args[1].Value.(string)
		if row, ok := c.state.outbox[id]; ok && row.claimedBy == owner {
			row.claimedBy = ""
			row.claimedUntil = nil
			c.state.outbox[id] = row
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET claimed_by = '', claimed_until = NULL"):
		id := args[0].Value.(string)
		if row, ok := c.state.outbox[id]; ok {
			row.claimedBy = ""
			row.claimedUntil = nil
			c.state.outbox[id] = row
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET claimed_by ="):
		now := c.state.nowUTC()
		owner := args[0].Value.(string)
		ttl := time.Duration(args[1].Value.(int64)) * time.Millisecond
		id := args[2].Value.(string)
		wantStatus := args[3].Value.(string)
		row, ok := c.state.outbox[id]
		if !ok || row.status != wantStatus || (row.claimedUntil != nil && row.claimedUntil.After(now)) {
			return driver.RowsAffected(0), nil
		}
		until := now.Add(ttl)
		row.claimedBy = owner
		row.claimedUntil = &until
		row.updatedAt = now
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET status = ?, last_error = '', next_attempt_at = NULL"):
		id := args[3].Value.(string)
		row := c.state.outbox[id]
		row.status = args[0].Value.(string)
		row.lastError = ""
		row.nextAttempt = nil
		row.claimedBy = ""
		row.claimedUntil = nil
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
		row.claimedBy = ""
		row.claimedUntil = nil
		row.updatedAt = args[1].Value.(time.Time)
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE outbox_events SET status = ?, retry_count = ?, last_error = ?, next_attempt_at = ?"),
		strings.HasPrefix(q, "UPDATE outbox_events SET status = $1, retry_count = $2, last_error = $3, next_attempt_at = $4"):
		id := args[5].Value.(string)
		row := c.state.outbox[id]
		if len(args) >= 7 {
			owner := args[6].Value.(string)
			now := c.state.nowUTC()
			if row.claimedBy != "" && row.claimedBy != owner && row.claimedUntil != nil && row.claimedUntil.After(now) {
				return driver.RowsAffected(0), nil
			}
		}
		row.status = args[0].Value.(string)
		row.retryCount = int(args[1].Value.(int64))
		row.lastError = args[2].Value.(string)
		if args[3].Value != nil {
			tVal := args[3].Value.(time.Time)
			row.nextAttempt = &tVal
		} else {
			row.nextAttempt = nil
		}
		row.claimedBy = ""
		row.claimedUntil = nil
		row.updatedAt = args[4].Value.(time.Time)
		c.state.outbox[id] = row
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO skills"):
		var sk v1.SkillSpec
		_ = json.Unmarshal([]byte(args[2].Value.(string)), &sk)
		c.state.skills[sk.Name] = sk
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO vcr_cassettes"):
		var vc v1.VCRCassette
		_ = json.Unmarshal([]byte(args[3].Value.(string)), &vc)
		c.state.vcr[vc.Key] = vc
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM vcr_cassettes"):
		delete(c.state.vcr, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM attestations"):
		h := args[0].Value.(string)
		filtered := c.state.attestations[:0]
		for _, a := range c.state.attestations {
			if a.att.ContentHash != h {
				filtered = append(filtered, a)
			}
		}
		c.state.attestations = filtered
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM artifacts"):
		delete(c.state.artifacts, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM alias_routes"):
		delete(c.state.routes, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM skills"):
		delete(c.state.skills, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM forensic_snapshots"):
		delete(c.state.snapshots, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM evolution_runs"):
		delete(c.state.runs, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM approvals"):
		delete(c.state.approvals, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM outbox_events"):
		delete(c.state.outbox, args[0].Value.(string))
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE approvals SET"):
		id := args[6].Value.(string)
		wantStatus := args[7].Value.(string)
		cur, ok := c.state.approvals[id]
		if !ok || cur.Status != wantStatus {
			return driver.RowsAffected(0), nil
		}
		var ap v1.ApprovalRequest
		_ = json.Unmarshal([]byte(args[5].Value.(string)), &ap)
		c.state.approvals[id] = ap
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO approvals"):
		var ap v1.ApprovalRequest
		_ = json.Unmarshal([]byte(args[6].Value.(string)), &ap)
		c.state.approvals[ap.ID] = ap
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE alias_routes SET"):
		uri := args[8].Value.(string)
		wantVer := args[9].Value.(int64)
		cur, ok := c.state.routes[uri]
		if !ok || cur.Version != wantVer {
			return driver.RowsAffected(0), nil
		}
		c.state.routes[uri] = v1.AliasRoute{
			AliasURI:      uri,
			ToolName:      args[0].Value.(string),
			PrimaryHash:   args[1].Value.(string),
			CandidateHash: args[2].Value.(string),
			FallbackHash:  args[3].Value.(string),
			Mode:          args[4].Value.(string),
			CanaryWeight:  int(args[5].Value.(int64)),
			SideEffect:    v1.SideEffectLevel(args[6].Value.(string)),
			Version:       cur.Version + 1,
			UpdatedAt:     args[7].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO alias_routes"):
		uri := args[0].Value.(string)
		if strings.Contains(q, "DO NOTHING") {
			if _, exists := c.state.routes[uri]; exists {
				return driver.RowsAffected(0), nil
			}
			rt := v1.AliasRoute{
				AliasURI:      uri,
				ToolName:      args[1].Value.(string),
				PrimaryHash:   args[2].Value.(string),
				CandidateHash: args[3].Value.(string),
				FallbackHash:  args[4].Value.(string),
				Mode:          args[5].Value.(string),
				CanaryWeight:  int(args[6].Value.(int64)),
				SideEffect:    v1.SideEffectLevel(args[7].Value.(string)),
				Version:       1,
				UpdatedAt:     args[8].Value.(time.Time),
			}
			c.state.routes[uri] = rt
			return driver.RowsAffected(1), nil
		}
		nextVer := args[8].Value.(int64)
		if cur, exists := c.state.routes[uri]; exists {
			nextVer = cur.Version + 1
		}
		rt := v1.AliasRoute{
			AliasURI:      uri,
			ToolName:      args[1].Value.(string),
			PrimaryHash:   args[2].Value.(string),
			CandidateHash: args[3].Value.(string),
			FallbackHash:  args[4].Value.(string),
			Mode:          args[5].Value.(string),
			CanaryWeight:  int(args[6].Value.(int64)),
			SideEffect:    v1.SideEffectLevel(args[7].Value.(string)),
			Version:       nextVer,
			UpdatedAt:     args[9].Value.(time.Time),
		}
		c.state.routes[uri] = rt
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO forensic_snapshots"):
		var inPayload map[string]any
		_ = json.Unmarshal([]byte(args[4].Value.(string)), &inPayload)
		var ex *v1.HTTPExchange
		if rawEx := args[7].Value.(string); rawEx != "" {
			var parsed v1.HTTPExchange
			if json.Unmarshal([]byte(rawEx), &parsed) == nil {
				ex = &parsed
			}
		}
		snap := v1.ForensicSnapshot{
			IncidentID:     args[0].Value.(string),
			ToolName:       args[1].Value.(string),
			FailedHash:     args[2].Value.(string),
			ErrorSignature: args[3].Value.(string),
			InputPayload:   inPayload,
			ErrorType:      args[5].Value.(string),
			StackTrace:     args[6].Value.(string),
			HTTPExchange:   ex,
			CapturedAt:     args[8].Value.(time.Time),
		}
		c.state.snapshots[snap.IncidentID] = stubSnapshotRow{snap: snap, nullEx: snap.HTTPExchange == nil}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO evolution_runs"):
		runID := args[0].Value.(string)
		if existing, ok := c.state.runs[runID]; ok {
			if strings.Contains(q, "DO NOTHING") {
				return driver.RowsAffected(0), nil
			}
			var cand, proc []string
			_ = json.Unmarshal([]byte(args[8].Value.(string)), &cand)
			_ = json.Unmarshal([]byte(args[9].Value.(string)), &proc)
			nextVer := existing.run.Version
			if nextVer <= 0 {
				nextVer = 1
			}
			run := v1.EvolutionRun{
				RunID:             runID,
				LockKey:           args[1].Value.(string),
				ToolName:          args[2].Value.(string),
				AliasURI:          args[3].Value.(string),
				ParentHash:        args[4].Value.(string),
				SnapshotID:        args[5].Value.(string),
				State:             args[6].Value.(string),
				AttemptCount:      int(args[7].Value.(int64)),
				CandidateHashes:   cand,
				ProcessedEventIDs: proc,
				LastFeedback:      args[10].Value.(string),
				Version:           nextVer + 1,
				CreatedAt:         existing.run.CreatedAt,
				UpdatedAt:         args[12].Value.(time.Time),
			}
			c.state.runs[run.RunID] = stubRunRow{run: run, nullFeedback: run.LastFeedback == ""}
			return driver.RowsAffected(1), nil
		}
		var cand, proc []string
		_ = json.Unmarshal([]byte(args[8].Value.(string)), &cand)
		_ = json.Unmarshal([]byte(args[9].Value.(string)), &proc)
		run := v1.EvolutionRun{
			RunID:             runID,
			LockKey:           args[1].Value.(string),
			ToolName:          args[2].Value.(string),
			AliasURI:          args[3].Value.(string),
			ParentHash:        args[4].Value.(string),
			SnapshotID:        args[5].Value.(string),
			State:             args[6].Value.(string),
			AttemptCount:      int(args[7].Value.(int64)),
			CandidateHashes:   cand,
			ProcessedEventIDs: proc,
			LastFeedback:      args[10].Value.(string),
			Version:           1,
			CreatedAt:         args[11].Value.(time.Time),
			UpdatedAt:         args[12].Value.(time.Time),
		}
		c.state.runs[run.RunID] = stubRunRow{run: run, nullFeedback: run.LastFeedback == ""}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE evolution_runs SET"):
		runID := args[12].Value.(string)
		expectedVer := args[13].Value.(int64)
		existing, ok := c.state.runs[runID]
		if !ok {
			return driver.RowsAffected(0), nil
		}
		curVer := existing.run.Version
		if curVer <= 0 {
			curVer = 1
		}
		if curVer != expectedVer {
			return driver.RowsAffected(0), nil
		}
		var cand, proc []string
		_ = json.Unmarshal([]byte(args[7].Value.(string)), &cand)
		_ = json.Unmarshal([]byte(args[8].Value.(string)), &proc)
		run := v1.EvolutionRun{
			RunID:             runID,
			LockKey:           args[0].Value.(string),
			ToolName:          args[1].Value.(string),
			AliasURI:          args[2].Value.(string),
			ParentHash:        args[3].Value.(string),
			SnapshotID:        args[4].Value.(string),
			State:             args[5].Value.(string),
			AttemptCount:      int(args[6].Value.(int64)),
			CandidateHashes:   cand,
			ProcessedEventIDs: proc,
			LastFeedback:      args[9].Value.(string),
			Version:           args[10].Value.(int64),
			CreatedAt:         existing.run.CreatedAt,
			UpdatedAt:         args[11].Value.(time.Time),
		}
		c.state.runs[run.RunID] = stubRunRow{run: run, nullFeedback: run.LastFeedback == ""}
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
	case strings.HasPrefix(q, "SELECT created_at FROM approvals WHERE id"):
		id := args[0].Value.(string)
		wantStatus := args[1].Value.(string)
		if ap, ok := c.state.approvals[id]; ok && ap.Status == wantStatus {
			return &stubRows{cols: []string{"created_at"}, rows: [][]driver.Value{{ap.CreatedAt}}}, nil
		}
		return &stubRows{cols: []string{"created_at"}}, nil
	case strings.HasPrefix(q, "SELECT state FROM artifacts WHERE content_hash"):
		h := args[0].Value.(string)
		if r, ok := c.state.artifacts[h]; ok {
			return &stubRows{cols: []string{"state"}, rows: [][]driver.Value{{r.state}}}, nil
		}
		return &stubRows{cols: []string{"state"}}, nil
	case strings.HasPrefix(q, "SELECT column_name FROM information_schema.columns"):
		if c.state.pgColsErr != nil {
			return nil, c.state.pgColsErr
		}
		var rows [][]driver.Value
		if c.state.pgColsPresent {
			if strings.Contains(q, "alias_routes") || strings.Contains(q, "evolution_runs") {
				rows = append(rows, []driver.Value{"version"})
			} else {
				rows = append(rows, []driver.Value{"claimed_until"}, []driver.Value{"claimed_by"})
			}
		}
		return &stubRows{cols: []string{"column_name"}, rows: rows}, nil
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
	case strings.HasPrefix(q, "SELECT artifact_json, state, updated_at FROM artifacts"):
		var rows [][]driver.Value
		for _, r := range c.state.artifacts {
			rows = append(rows, []driver.Value{r.artJSON, r.state, r.updatedAt})
		}
		return &stubRows{cols: []string{"artifact_json", "state", "updated_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at FROM alias_routes WHERE alias_uri"):
		uri := args[0].Value.(string)
		if r, ok := c.state.routes[uri]; ok {
			return &stubRows{
				cols: []string{"alias_uri", "tool_name", "primary_hash", "candidate_hash", "fallback_hash", "mode", "canary_weight", "side_effect_level", "version", "updated_at"},
				rows: [][]driver.Value{{r.AliasURI, r.ToolName, r.PrimaryHash, r.CandidateHash, r.FallbackHash, r.Mode, int64(r.CanaryWeight), string(r.SideEffect), r.Version, r.UpdatedAt}},
			}, nil
		}
		return &stubRows{cols: []string{"alias_uri", "tool_name", "primary_hash", "candidate_hash", "fallback_hash", "mode", "canary_weight", "side_effect_level", "version", "updated_at"}}, nil
	case strings.HasPrefix(q, "SELECT alias_uri, tool_name, primary_hash, candidate_hash, fallback_hash, mode, canary_weight, side_effect_level, version, updated_at FROM alias_routes"):
		var rows [][]driver.Value
		for _, r := range c.state.routes {
			rows = append(rows, []driver.Value{r.AliasURI, r.ToolName, r.PrimaryHash, r.CandidateHash, r.FallbackHash, r.Mode, int64(r.CanaryWeight), string(r.SideEffect), r.Version, r.UpdatedAt})
		}
		return &stubRows{cols: []string{"alias_uri", "tool_name", "primary_hash", "candidate_hash", "fallback_hash", "mode", "canary_weight", "side_effect_level", "version", "updated_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT incident_id, tool_name, failed_hash, error_signature, redacted_input_json, error_type, stack_trace, http_exchange_json, captured_at FROM forensic_snapshots"):
		var rows [][]driver.Value
		for _, row := range c.state.snapshots {
			s := row.snap
			if strings.Contains(q, "WHERE incident_id =") && s.IncidentID != args[0].Value.(string) {
				continue
			}
			if strings.Contains(q, "WHERE failed_hash =") && s.FailedHash != args[0].Value.(string) {
				continue
			}
			inB, _ := json.Marshal(s.InputPayload)
			var exV any
			if !row.nullEx && s.HTTPExchange != nil {
				exB, _ := json.Marshal(s.HTTPExchange)
				exV = string(exB)
			}
			rows = append(rows, []driver.Value{s.IncidentID, s.ToolName, s.FailedHash, s.ErrorSignature, string(inB), s.ErrorType, nil, exV, s.CapturedAt})
		}
		return &stubRows{cols: []string{"incident_id", "tool_name", "failed_hash", "error_signature", "redacted_input_json", "error_type", "stack_trace", "http_exchange_json", "captured_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT run_id, lock_key, tool_name, alias_uri, parent_hash, snapshot_id, state, attempt_count, candidate_hashes, processed_event_ids_json, last_feedback, version, created_at, updated_at FROM evolution_runs"):
		var rows [][]driver.Value
		for _, row := range c.state.runs {
			r := row.run
			if strings.Contains(q, "WHERE run_id =") && r.RunID != args[0].Value.(string) {
				continue
			}
			candB, _ := json.Marshal(r.CandidateHashes)
			procB, _ := json.Marshal(r.ProcessedEventIDs)
			var fbV any
			if !row.nullFeedback {
				fbV = r.LastFeedback
			}
			ver := r.Version
			if ver <= 0 {
				ver = 1
			}
			rows = append(rows, []driver.Value{r.RunID, r.LockKey, r.ToolName, r.AliasURI, r.ParentHash, r.SnapshotID, r.State, int64(r.AttemptCount), string(candB), string(procB), fbV, ver, r.CreatedAt, r.UpdatedAt})
		}
		return &stubRows{cols: []string{"run_id", "lock_key", "tool_name", "alias_uri", "parent_hash", "snapshot_id", "state", "attempt_count", "candidate_hashes", "processed_event_ids_json", "last_feedback", "version", "created_at", "updated_at"}, rows: rows}, nil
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
	case strings.HasPrefix(q, "SELECT payload_json, status, retry_count, last_error, next_attempt_at, created_at, updated_at, dispatched_at FROM outbox_events"):
		var rows [][]driver.Value
		for _, r := range c.state.outbox {
			if strings.Contains(q, "WHERE status =") {
				if r.status != OutboxStatusPending {
					continue
				}
				dbNow := c.state.nowUTC()
				if r.claimedUntil != nil && r.claimedUntil.After(dbNow) {
					continue
				}
				if len(args) >= 2 {
					nextLimit := args[1].Value.(time.Time)
					if r.nextAttempt != nil && r.nextAttempt.After(nextLimit) {
						continue
					}
				}
			}
			var nextV, dispV driver.Value
			if r.nextAttempt != nil {
				nextV = *r.nextAttempt
			}
			if r.dispatchedAt != nil {
				dispV = *r.dispatchedAt
			}
			var errV driver.Value
			if r.lastError != "" {
				errV = r.lastError
			}
			rows = append(rows, []driver.Value{r.payloadJSON, r.status, int64(r.retryCount), errV, nextV, r.createdAt, r.updatedAt, dispV})
		}
		return &stubRows{cols: []string{"payload_json", "status", "retry_count", "last_error", "next_attempt_at", "created_at", "updated_at", "dispatched_at"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT spec_json FROM skills WHERE name"):
		name := args[0].Value.(string)
		if sk, ok := c.state.skills[name]; ok {
			b, _ := json.Marshal(sk)
			return &stubRows{cols: []string{"spec_json"}, rows: [][]driver.Value{{string(b)}}}, nil
		}
		return &stubRows{cols: []string{"spec_json"}}, nil
	case strings.HasPrefix(q, "SELECT spec_json FROM skills"):
		var rows [][]driver.Value
		for _, sk := range c.state.skills {
			b, _ := json.Marshal(sk)
			rows = append(rows, []driver.Value{string(b)})
		}
		return &stubRows{cols: []string{"spec_json"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT cassette_json FROM vcr_cassettes WHERE cassette_key"):
		k := args[0].Value.(string)
		if vc, ok := c.state.vcr[k]; ok {
			b, _ := json.Marshal(vc)
			return &stubRows{cols: []string{"cassette_json"}, rows: [][]driver.Value{{string(b)}}}, nil
		}
		return &stubRows{cols: []string{"cassette_json"}}, nil
	case strings.HasPrefix(q, "SELECT cassette_json FROM vcr_cassettes"):
		var rows [][]driver.Value
		for _, vc := range c.state.vcr {
			b, _ := json.Marshal(vc)
			rows = append(rows, []driver.Value{string(b)})
		}
		return &stubRows{cols: []string{"cassette_json"}, rows: rows}, nil
	case strings.HasPrefix(q, "SELECT approval_json FROM approvals WHERE id"):
		id := args[0].Value.(string)
		if ap, ok := c.state.approvals[id]; ok {
			b, _ := json.Marshal(ap)
			return &stubRows{cols: []string{"approval_json"}, rows: [][]driver.Value{{string(b)}}}, nil
		}
		return &stubRows{cols: []string{"approval_json"}}, nil
	case strings.HasPrefix(q, "SELECT approval_json FROM approvals"):
		var rows [][]driver.Value
		for _, ap := range c.state.approvals {
			b, _ := json.Marshal(ap)
			rows = append(rows, []driver.Value{string(b)})
		}
		return &stubRows{cols: []string{"approval_json"}, rows: rows}, nil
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
	// 重复 PutArtifact 必须通过 ON CONFLICT DO NOTHING 原子拒绝
	if err := st.PutArtifact(rec, nil); err == nil {
		t.Fatal("expected duplicate PutArtifact conflict")
	}
	if arts := st.ListArtifacts(); len(arts) != 1 {
		t.Fatalf("expected 1 artifact in ListArtifacts, got %d", len(arts))
	}
	// 空主键校验
	if err := st.PutRoute(v1.AliasRoute{AliasURI: ""}); err == nil {
		t.Fatal("expected empty alias_uri error")
	}
	if err := st.PutSnapshot(v1.ForensicSnapshot{IncidentID: ""}); err == nil {
		t.Fatal("expected empty incident_id error")
	}
	if err := st.PutEvolutionRun(v1.EvolutionRun{RunID: ""}); err == nil {
		t.Fatal("expected empty run_id error")
	}
	if err := st.PutSkill(v1.SkillSpec{Name: ""}); err == nil {
		t.Fatal("expected empty skill name error")
	}

	if got, ok := st.GetArtifact("sha256:sql-1"); !ok || got.State != model.ArtifactPendingAudit {
		t.Fatalf("GetArtifact unexpected: ok=%v got=%+v", ok, got)
	}

	// 空 ContentHash 证明自动回填 + 状态转换验证
	att := &v1.Attestation{
		ID:       "att-sql-1",
		Stage:    "security_gateway",
		Verdict:  "passed",
		Summary:  "ok",
		IssuedBy: "test",
		IssuedAt: time.Now().UTC(),
	}
	if _, err := st.UpdateArtifactState("sha256:sql-1", model.ArtifactTesting, att, nil); err != nil {
		t.Fatalf("UpdateArtifactState failed: %v", err)
	}
	if atts := st.ListAttestations("sha256:sql-1"); len(atts) != 1 || atts[0].ContentHash != "sha256:sql-1" {
		t.Fatalf("unexpected attestations: %+v", atts)
	}

	// 路由、可空快照列、可空进化记录与技能列表
	if err := st.PutRoute(v1.AliasRoute{AliasURI: "tool:sql_demo@stable", ToolName: "tool:sql_demo", PrimaryHash: "sha256:sql-1", Mode: string(model.RouteModeDirect)}); err != nil {
		t.Fatal(err)
	}
	if r, ok := st.GetRoute("tool:sql_demo@stable"); !ok || r.PrimaryHash != "sha256:sql-1" {
		t.Fatalf("GetRoute with NULL candidate/fallback failed: ok=%v r=%+v", ok, r)
	}
	if len(st.ListRoutes()) != 1 {
		t.Fatalf("expected 1 route")
	}
	if err := st.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-sql-1", ToolName: "tool:sql_demo", FailedHash: "sha256:sql-1", ErrorSignature: "sig", CapturedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if snap, ok := st.LatestSnapshotForHash("sha256:sql-1"); !ok || snap.IncidentID != "inc-sql-1" {
		t.Fatalf("LatestSnapshotForHash failed with NULL http_exchange_json: ok=%v snap=%+v", ok, snap)
	}
	if len(st.ListSnapshots()) != 1 {
		t.Fatal("expected 1 snapshot")
	}
	if err := st.PutEvolutionRun(v1.EvolutionRun{RunID: "run-sql-1", ToolName: "tool:sql_demo", ParentHash: "sha256:sql-1", State: string(model.RunOpen)}); err != nil {
		t.Fatal(err)
	}
	if run, ok := st.GetEvolutionRun("run-sql-1"); !ok || run.RunID != "run-sql-1" {
		t.Fatalf("GetEvolutionRun with NULL last_feedback failed: ok=%v run=%+v", ok, run)
	}
	if len(st.ListEvolutionRuns()) != 1 {
		t.Fatal("expected 1 evolution run")
	}

	// Outbox 失败 -> dead_letter -> 拒绝直接 dispatched -> Requeue -> lease过滤 -> dispatched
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
	if !st.TryClaimOutbox(evt.ID, time.Minute) {
		t.Fatal("expected TryClaimOutbox true")
	}
	if pending := st.ListPendingOutbox(time.Now().UTC()); len(pending) != 0 {
		t.Fatalf("expected claimed event hidden, got %+v", pending)
	}
	st.ReleaseOutboxClaim(evt.ID)
	if pending := st.ListPendingOutbox(time.Now().UTC()); len(pending) != 1 {
		t.Fatalf("expected 1 pending event after release, got %d", len(pending))
	}
	if len(st.ListOutbox()) != 1 {
		t.Fatal("expected 1 outbox record in ListOutbox")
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
	if len(st.ListSkills()) != 1 {
		t.Fatal("expected 1 skill")
	}

	// 验证 VCR 与 Approval 表 CRUD 及 ON CONFLICT 更新
	if err := st.PutVCRCassette(v1.VCRCassette{Key: "POST https://api.example/v1", Method: "POST", URL: "https://api.example/v1", StatusCode: 201}); err != nil {
		t.Fatalf("PutVCRCassette failed: %v", err)
	}
	if vc, ok := st.GetVCRCassette("POST https://api.example/v1"); !ok || vc.StatusCode != 201 {
		t.Fatalf("GetVCRCassette failed: ok=%v vc=%+v", ok, vc)
	}
	if len(st.ListVCRCassettes()) != 1 {
		t.Fatal("expected 1 vcr cassette")
	}
	_ = st.DeleteVCRCassette("POST https://api.example/v1")
	if _, ok := st.GetVCRCassette("POST https://api.example/v1"); ok {
		t.Fatal("expected vcr cassette deleted")
	}

	ap := v1.ApprovalRequest{ID: "apr-1", ToolName: "tool:w", AliasURI: "tool:w@stable", TargetHash: "sha256:w1", Action: "promote_write_tool", Status: "pending"}
	if err := st.PutApproval(ap); err != nil {
		t.Fatalf("PutApproval failed: %v", err)
	}
	ap.Status = "approved"
	ap.ReviewedBy = "human:alice"
	if err := st.PutApproval(ap); err != nil {
		t.Fatalf("PutApproval ON CONFLICT update failed: %v", err)
	}
	if gotAp, ok := st.GetApproval("apr-1"); !ok || gotAp.Status != "approved" || gotAp.ReviewedBy != "human:alice" {
		t.Fatalf("expected updated approval, got ok=%v ap=%+v", ok, gotAp)
	}

	// 验证新增的 7 个 Delete* 方法
	if err := st.DeleteApproval("apr-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetApproval("apr-1"); ok {
		t.Fatal("expected approval deleted")
	}
	if err := st.DeleteSkill("skill:sql"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetSkill("skill:sql"); ok {
		t.Fatal("expected skill deleted")
	}
	if err := st.DeleteOutbox(evt.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetOutbox(evt.ID); ok {
		t.Fatal("expected outbox deleted")
	}
	if err := st.DeleteRoute("tool:sql_demo@stable"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSnapshot("inc-sql"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEvolutionRun("run-sql"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteArtifact("sha256:sql1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetArtifact("sha256:sql1"); ok {
		t.Fatal("expected artifact deleted")
	}

	// PostgreSQL 方言占位符 $1,$2 转换校验（引号字面量中的 ? 保持不变）
	pgStore := NewSQLStore(nil, DialectPostgres)
	if got := pgStore.rebind("SELECT * FROM a WHERE x = ? AND note = 'why?' AND y = ?"); got != "SELECT * FROM a WHERE x = $1 AND note = 'why?' AND y = $2" {
		t.Fatalf("unexpected postgres rebind: %q", got)
	}

	// 若宿主机有 python sqlite3，使用隔离态 python -I 在内存库执行真实 SQLite DDL 与外键/新索引校验
	if pyPath, err := runtime.FindPythonBinary(); err == nil {
		ddl := "PRAGMA foreign_keys = ON;\n" + strings.Join(SchemaStatements(DialectSQLite), ";\n") + ";"
		script := `
import sqlite3, sys
conn = sqlite3.connect(':memory:')
conn.executescript(sys.stdin.read())
assert conn.execute('PRAGMA foreign_keys').fetchone()[0] == 1
idxs = {r[1] for r in conn.execute("SELECT type, name FROM sqlite_master WHERE type='index'").fetchall()}
for want in ['idx_attestations_hash_issued', 'idx_snapshots_failed_hash', 'idx_outbox_pending_ready', 'idx_approvals_target_status', 'idx_approvals_created_at']:
    assert want in idxs, f'missing index {want}: {idxs}'
print('SQLITE_DDL_OK')
`
		cmd := exec.Command(pyPath, "-I", "-c", script)
		cmd.Stdin = strings.NewReader(ddl)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SQLITE_DDL_OK") {
			t.Fatalf("real sqlite3 DDL validation failed: err=%v out=%s", err, string(out))
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("SQLStore.Close failed: %v", err)
	}
}

func TestSQLStoreCrossReplicaOutboxLease(t *testing.T) {
	var curTimeNano atomic.Int64
	curTimeNano.Store(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC).UnixNano())
	sharedState := &stubDBState{
		nowFn:     func() time.Time { return time.Unix(0, curTimeNano.Load()).UTC() },
		artifacts: make(map[string]stubArtifactRow),
		routes:    make(map[string]v1.AliasRoute),
		snapshots: make(map[string]stubSnapshotRow),
		runs:      make(map[string]stubRunRow),
		outbox:    make(map[string]stubOutboxRow),
		skills:    make(map[string]v1.SkillSpec),
		vcr:       make(map[string]v1.VCRCassette),
		approvals: make(map[string]v1.ApprovalRequest),
	}
	replicaA := NewSQLStore(sql.OpenDB(&stubConnector{state: sharedState}), DialectPostgres)
	replicaB := NewSQLStore(sql.OpenDB(&stubConnector{state: sharedState}), DialectPostgres)
	defer replicaA.Close()
	defer replicaB.Close()

	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "h1", nil)
	art := v1.ToolArtifact{
		Name:            "tool:ha",
		ContentHash:     "sha256:ha1",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:alice",
		SideEffectLevel: v1.SideEffectReadOnly,
	}
	if err := replicaA.PutArtifact(ArtifactRecord{Artifact: art, State: model.ArtifactDraft}, &evt); err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}

	if !replicaA.TryClaimOutbox(evt.ID, 60*time.Millisecond) {
		t.Fatal("replicaA should claim pending outbox event")
	}
	if replicaB.TryClaimOutbox(evt.ID, 60*time.Millisecond) {
		t.Fatal("replicaB must not double-claim active outbox lease")
	}
	if pending := replicaB.ListPendingOutbox(time.Unix(0, curTimeNano.Load()).UTC()); len(pending) != 0 {
		t.Fatalf("replicaB should not see claimed event, got %d", len(pending))
	}

	curTimeNano.Add(int64(80 * time.Millisecond))
	if !replicaB.TryClaimOutbox(evt.ID, 2*time.Second) {
		t.Fatal("replicaB should take over expired outbox lease")
	}
	replicaB.ReleaseOutboxClaim(evt.ID)
	if !replicaA.TryClaimOutbox(evt.ID, 2*time.Second) {
		t.Fatal("replicaA should claim after release")
	}

	// 验证原子预占租约（PutArtifactWithOutboxClaim）与 Fencing Token 防误释放
	evtPre := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "h2", nil)
	artPre := v1.ToolArtifact{
		Name:            "tool:preclaim",
		ContentHash:     "sha256:ha2",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:bob",
		SideEffectLevel: v1.SideEffectReadOnly,
	}
	if err := replicaA.PutArtifactWithOutboxClaim(ArtifactRecord{Artifact: artPre, State: model.ArtifactDraft}, &evtPre, "owner-a", 80*time.Millisecond); err != nil {
		t.Fatalf("PutArtifactWithOutboxClaim: %v", err)
	}
	if replicaB.TryClaimOutboxOwned(evtPre.ID, "owner-b", time.Second) {
		t.Fatal("replicaB must not claim pre-claimed outbox event")
	}
	// 非持有者 release 必须被忽略
	replicaB.ReleaseOutboxClaimOwned(evtPre.ID, "owner-b")
	if replicaB.TryClaimOutboxOwned(evtPre.ID, "owner-b", time.Second) {
		t.Fatal("stale owner release must not clear active lease")
	}
	// 租约过期后 B 可接管，且旧持有者 A 无法释放 B 的新租约
	curTimeNano.Add(int64(100 * time.Millisecond))
	if !replicaB.TryClaimOutboxOwned(evtPre.ID, "owner-b", time.Second) {
		t.Fatal("replicaB should take over expired pre-claimed lease")
	}
	replicaA.ReleaseOutboxClaimOwned(evtPre.ID, "owner-a")
	if replicaA.TryClaimOutboxOwned(evtPre.ID, "owner-a", time.Second) {
		t.Fatal("expired owner A must not release owner B's active lease")
	}
	replicaB.ReleaseOutboxClaimOwned(evtPre.ID, "owner-b")
	if !replicaA.TryClaimOutboxOwned(evtPre.ID, "owner-a-2", time.Second) {
		t.Fatal("replicaA should claim after owner B releases")
	}
	// 验证 SQLite 方言下也使用 CURRENT_TIMESTAMP 预占
	sqStore := NewSQLStore(newStubDB(DialectSQLite), DialectSQLite)
	defer sqStore.Close()
	evtSQ := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "hsq", nil)
	artSQ := v1.ToolArtifact{Name: "tool:sq", ContentHash: "sha256:sq1", ActorRole: v1.ActorHuman, CreatedBy: "human:sq", SideEffectLevel: v1.SideEffectReadOnly}
	if err := sqStore.PutArtifactWithOutboxClaim(ArtifactRecord{Artifact: artSQ, State: model.ArtifactDraft}, &evtSQ, "sq-owner", 2*time.Second); err != nil {
		t.Fatalf("sqlite PutArtifactWithOutboxClaim: %v", err)
	}
	if sqStore.TryClaimOutboxOwned(evtSQ.ID, "sq-other", time.Second) {
		t.Fatal("sqlite pre-claimed outbox must block second owner")
	}

	// 验证 UpdateArtifactStateWithOutboxClaim 原子预占与 RecordOutboxFailureOwned Fencing
	evtUpd := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "hupd", nil)
	if _, err := replicaA.UpdateArtifactStateWithOutboxClaim(artPre.ContentHash, model.ArtifactPendingAudit, nil, &evtUpd, "upd-a", time.Second); err != nil {
		t.Fatalf("UpdateArtifactStateWithOutboxClaim: %v", err)
	}
	if replicaB.TryClaimOutboxOwned(evtUpd.ID, "upd-b", time.Second) {
		t.Fatal("replicaB must not claim UpdateArtifactStateWithOutboxClaim pre-claimed lease")
	}
	if _, err := replicaB.RecordOutboxFailureOwned(evtUpd.ID, "upd-b", "stale-err", time.Now().UTC(), 3); !errors.Is(err, ErrOutboxLeaseLost) {
		t.Fatalf("expected ErrOutboxLeaseLost for stale owner failure, got %v", err)
	}
	recFail, err := replicaA.RecordOutboxFailureOwned(evtUpd.ID, "upd-a", "real-err", time.Now().UTC(), 3)
	if err != nil || recFail.RetryCount != 1 {
		t.Fatalf("expected owner RecordOutboxFailureOwned success, rec=%+v err=%v", recFail, err)
	}

	// 若宿主机有 python sqlite3，验证真实 SQLite 3 毫秒精度租约与旧格式/RFC3339 混用比较
	if pyPath, err := runtime.FindPythonBinary(); err == nil {
		script := `
import sqlite3
conn = sqlite3.connect(':memory:')
conn.execute("""CREATE TABLE outbox_events (
    event_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    claimed_until TIMESTAMP
)""")
# 验证 legacy 迁移补齐 claimed_by
cols = {r[1] for r in conn.execute("PRAGMA table_info(outbox_events)").fetchall()}
assert 'claimed_until' in cols and 'claimed_by' not in cols
conn.execute("ALTER TABLE outbox_events ADD COLUMN claimed_by TEXT NOT NULL DEFAULT ''")
# 500ms 毫秒级租约写入后绝不得立即过期
conn.execute("INSERT INTO outbox_events VALUES ('ms1', 'pending', strftime('%Y-%m-%dT%H:%M:%fZ', julianday('now') + (500 / 86400000.0)), 'owner-a')")
expired_now = conn.execute("SELECT COUNT(*) FROM outbox_events WHERE event_id='ms1' AND julianday(claimed_until) <= julianday('now')").fetchone()[0]
assert expired_now == 0, f"500ms lease expired immediately: {expired_now}"
# 过去时间戳（无论是 CURRENT_TIMESTAMP 空格格式还是 RFC3339）都必须被判定为过期
conn.execute("INSERT INTO outbox_events VALUES ('old_space', 'pending', '2020-01-01 00:00:00', 'owner-old')")
conn.execute("INSERT INTO outbox_events VALUES ('old_rfc', 'pending', '2020-01-01T00:00:00Z', 'owner-old')")
old_exp = conn.execute("SELECT COUNT(*) FROM outbox_events WHERE event_id IN ('old_space','old_rfc') AND julianday(claimed_until) <= julianday('now')").fetchone()[0]
assert old_exp == 2, f"expected 2 expired legacy rows, got {old_exp}"
print('SQLITE_LEASE_OK')
`
		cmd := exec.Command(pyPath, "-I", "-c", script)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "SQLITE_LEASE_OK") {
			t.Fatalf("real sqlite3 millisecond lease check failed: err=%v out=%s", err, string(out))
		}
	}
}

func TestH207SQLStoreContextCASAttestationAndPGMigration(t *testing.T) {
	ctx := context.Background()
	// 1. PG 条件迁移：列已存在时不得执行 ALTER TABLE 锁表
	pgState := &stubDBState{
		pgColsPresent: true,
		artifacts:     make(map[string]stubArtifactRow),
		routes:        make(map[string]v1.AliasRoute),
		snapshots:     make(map[string]stubSnapshotRow),
		runs:          make(map[string]stubRunRow),
		outbox:        make(map[string]stubOutboxRow),
		skills:        make(map[string]v1.SkillSpec),
		vcr:           make(map[string]v1.VCRCassette),
		approvals:     make(map[string]v1.ApprovalRequest),
	}
	pgStore := NewSQLStore(sql.OpenDB(&stubConnector{state: pgState}), DialectPostgres)
	defer pgStore.Close()
	if err := pgStore.InitSchema(ctx); err != nil {
		t.Fatalf("pg InitSchema (cols present): %v", err)
	}
	for _, q := range pgState.queries {
		if strings.HasPrefix(strings.TrimSpace(q), "ALTER TABLE outbox_events") {
			t.Fatalf("expected no ALTER TABLE when columns already exist, got: %s", q)
		}
	}
	// 列缺失时必须补齐 ALTER TABLE
	pgState.queries = nil
	pgState.pgColsPresent = false
	if err := pgStore.InitSchema(ctx); err != nil {
		t.Fatalf("pg InitSchema (cols missing): %v", err)
	}
	alterCount := 0
	for _, q := range pgState.queries {
		if strings.HasPrefix(strings.TrimSpace(q), "ALTER TABLE outbox_events") {
			alterCount++
		}
	}
	if alterCount != 2 {
		t.Fatalf("expected 2 conditional ALTER TABLE statements when columns missing, got %d", alterCount)
	}
	// information_schema 查询失败必须 Fail-Closed 报错
	pgState.pgColsErr = errors.New("permission denied for information_schema")
	if err := pgStore.InitSchema(ctx); err == nil {
		t.Fatal("expected InitSchema to fail closed when information_schema query errors")
	}
	pgState.pgColsErr = nil

	// 2. ApprovalStoreExt CAS 与 PutApproval 全列更新
	ap := v1.ApprovalRequest{ID: "apr-cas-1", ToolName: "tool:a", AliasURI: "tool:a@stable", TargetHash: "sha256:a1", Action: "promote_write_tool", Status: "pending"}
	if err := pgStore.PutApproval(ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = "approved"
	ap.ToolName = "tool:a-upd"
	if err := pgStore.UpdateApprovalCAS("pending", ap); err != nil {
		t.Fatalf("UpdateApprovalCAS pending->approved failed: %v", err)
	}
	if err := pgStore.UpdateApprovalCAS("pending", ap); !errors.Is(err, ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict on stale CAS, got %v", err)
	}
	gotAp, ok, err := pgStore.GetApprovalContext(ctx, "apr-cas-1")
	if err != nil || !ok || gotAp.Status != "approved" || gotAp.ToolName != "tool:a-upd" {
		t.Fatalf("GetApprovalContext mismatch: ok=%v err=%v ap=%+v", ok, err, gotAp)
	}
	listAp, err := pgStore.ListApprovalsContext(ctx)
	if err != nil || len(listAp) != 1 {
		t.Fatalf("ListApprovalsContext mismatch: err=%v len=%d", err, len(listAp))
	}

	// 3. RecordAttestation 同态追加与错态冲突
	art := v1.ToolArtifact{Name: "tool:att", ContentHash: "sha256:att1", ActorRole: v1.ActorHuman, CreatedBy: "h"}
	if err := pgStore.PutArtifact(ArtifactRecord{Artifact: art, State: model.ArtifactTesting}, nil); err != nil {
		t.Fatal(err)
	}
	att := v1.Attestation{ID: "att-1", Stage: "sandbox_runner", Verdict: "pending_approval", Summary: "awaiting", IssuedBy: "sb"}
	if err := pgStore.RecordAttestationContext(ctx, art.ContentHash, model.ArtifactTesting, att); err != nil {
		t.Fatalf("RecordAttestationContext on ArtifactTesting failed: %v", err)
	}
	if err := pgStore.RecordAttestationContext(ctx, art.ContentHash, model.ArtifactActive, att); !errors.Is(err, ErrArtifactTransitionConflict) {
		t.Fatalf("expected ErrArtifactTransitionConflict on wrong expectedState, got %v", err)
	}
	if err := pgStore.RecordAttestationContext(ctx, art.ContentHash, model.ArtifactTesting, v1.Attestation{}); err == nil {
		t.Fatal("expected empty attestation ID rejected")
	}
	if err := pgStore.RecordAttestationContext(ctx, art.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "att-bad", ContentHash: "sha256:other"}); err == nil {
		t.Fatal("expected mismatched attestation content_hash rejected")
	}
	// UpdateApprovalCAS 零值 CreatedAt 必须保留原值且拒绝空 Status
	apZero := v1.ApprovalRequest{ID: "apr-cas-1", ToolName: "tool:a-upd", Status: "rejected"}
	if err := pgStore.UpdateApprovalCAS("approved", apZero); err != nil {
		t.Fatalf("UpdateApprovalCAS zero CreatedAt failed: %v", err)
	}
	if err := pgStore.UpdateApprovalCAS("rejected", v1.ApprovalRequest{ID: "apr-cas-1", Status: ""}); err == nil {
		t.Fatal("expected empty status rejected by UpdateApprovalCAS")
	}
	if gotAfter, ok, err := pgStore.GetApprovalContext(ctx, "apr-cas-1"); err != nil || !ok || !gotAfter.CreatedAt.Equal(gotAp.CreatedAt) {
		t.Fatalf("expected CreatedAt preserved across UpdateApprovalCAS, got %v want %v err=%v", gotAfter.CreatedAt, gotAp.CreatedAt, err)
	}
	atts, err := pgStore.ListAttestationsContext(ctx, art.ContentHash)
	if err != nil || len(atts) != 1 || atts[0].Verdict != "pending_approval" {
		t.Fatalf("ListAttestationsContext mismatch: err=%v atts=%+v", err, atts)
	}

	// 4. Context 取消错误透传（非静默返回 nil/false）
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := pgStore.ListArtifactsContext(canceledCtx); err == nil {
		t.Fatal("expected canceled context error from ListArtifactsContext")
	}
	if _, _, err := pgStore.GetRouteContext(canceledCtx, "x"); err == nil {
		t.Fatal("expected canceled context error from GetRouteContext")
	}
	if _, err := pgStore.ListRoutesContext(canceledCtx); err == nil {
		t.Fatal("expected canceled context error from ListRoutesContext")
	}
	if _, err := pgStore.ListApprovalsContext(canceledCtx); err == nil {
		t.Fatal("expected canceled context error from ListApprovalsContext")
	}

	// 5. H3-01: PutRouteCAS 乐观锁与原子 Outbox + DeleteRouteWithOutbox
	rEvt1 := cloudevents.NewEvent(cloudevents.EventRouteBound, "router", "tool:cas@stable", nil)
	rt1, err := pgStore.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:cas@stable", ToolName: "tool:cas", PrimaryHash: "h1", Mode: "direct"}, &rEvt1, "rt-owner-1", time.Second)
	if err != nil || rt1.Version != 1 {
		t.Fatalf("PutRouteCAS insert failed: rt=%+v err=%v", rt1, err)
	}
	if _, err := pgStore.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:cas@stable", ToolName: "tool:cas", PrimaryHash: "h-dup", Mode: "direct"}, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on duplicate insert CAS, got %v", err)
	}
	rEvt2 := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "router", "tool:cas@stable", nil)
	rt2, err := pgStore.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:cas@stable", ToolName: "tool:cas", PrimaryHash: "h2", FallbackHash: "h1", Mode: "direct"}, &rEvt2, "rt-owner-2", time.Second)
	if err != nil || rt2.Version != 2 {
		t.Fatalf("PutRouteCAS update v1->v2 failed: rt=%+v err=%v", rt2, err)
	}
	if _, err := pgStore.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:cas@stable", ToolName: "tool:cas", PrimaryHash: "h-stale", Mode: "direct"}, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on stale version 1 CAS, got %v", err)
	}
	if _, ok := pgStore.GetOutbox(rEvt2.ID); !ok {
		t.Fatal("expected atomic outbox event created alongside PutRouteCAS")
	}
	delEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:cas@stable", nil)
	if err := pgStore.DeleteRouteWithOutbox("tool:cas@stable", &delEvt, "rt-del", time.Second); err != nil {
		t.Fatalf("DeleteRouteWithOutbox failed: %v", err)
	}
	if _, ok := pgStore.GetRoute("tool:cas@stable"); ok {
		t.Fatal("expected route deleted by DeleteRouteWithOutbox")
	}
	if _, ok := pgStore.GetOutbox(delEvt.ID); !ok {
		t.Fatal("expected delete outbox event persisted")
	}

	// 6. H3-06: PutEvolutionRunCAS 覆盖 SQLStore / MemoryWALStore / EmbeddedStore
	baseRun := v1.EvolutionRun{
		RunID:      "run-cas-1",
		LockKey:    "k",
		ToolName:   "tool:cas",
		ParentHash: "h1",
		State:      "open",
		CreatedAt:  time.Now().UTC(),
	}
	memSt, err := NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	embSt, err := NewEmbeddedStore(EmbeddedConfig{DataDir: t.TempDir(), DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer embSt.Close()
	for name, casSt := range map[string]EvolutionRunCASStore{
		"sql":      pgStore,
		"memory":   memSt,
		"embedded": embSt,
	} {
		r1, err := casSt.PutEvolutionRunCAS(0, baseRun)
		if err != nil || r1.Version != 1 {
			t.Fatalf("%s: insert CAS failed: r=%+v err=%v", name, r1, err)
		}
		if _, err := casSt.PutEvolutionRunCAS(0, baseRun); !errors.Is(err, ErrEvolutionRunConflict) {
			t.Fatalf("%s: expected conflict on duplicate insert CAS, got %v", name, err)
		}
		r1.State = "mutating"
		r2, err := casSt.PutEvolutionRunCAS(1, r1)
		if err != nil || r2.Version != 2 {
			t.Fatalf("%s: update v1->v2 CAS failed: r=%+v err=%v", name, r2, err)
		}
		if _, err := casSt.PutEvolutionRunCAS(1, r1); !errors.Is(err, ErrEvolutionRunConflict) {
			t.Fatalf("%s: expected conflict on stale version 1 CAS, got %v", name, err)
		}
	}
}
