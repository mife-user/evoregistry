package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type failingConnector struct{ err error }

func (c failingConnector) Connect(_ context.Context) (driver.Conn, error) { return failingConn{err: c.err}, nil }
func (c failingConnector) Driver() driver.Driver                          { return nil }

type failingConn struct{ err error }

func (c failingConn) Prepare(_ string) (driver.Stmt, error) { return nil, c.err }
func (c failingConn) Close() error                          { return nil }
func (c failingConn) Begin() (driver.Tx, error)             { return nil, c.err }
func (c failingConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return nil, c.err
}
func (c failingConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return nil, c.err
}

func TestSQLStoreValidationAndErrorPathsCoverage(t *testing.T) {
	// OpenPostgres empty / bad DSN + NewSQLStore nil DB
	if _, err := OpenPostgres(context.Background(), ""); err == nil {
		t.Error("expected error on empty postgres DSN")
	}
	if _, err := OpenPostgres(context.Background(), "not-a-dsn"); err == nil {
		t.Error("expected error on invalid postgres DSN")
	}
	if s := NewSQLStore(nil, DialectPostgres); s == nil {
		t.Error("expected non-nil SQLStore wrapper")
	}

	// Failing DB exercises error paths across CRUD & CAS & Outbox & Approval methods
	badDB := sql.OpenDB(failingConnector{err: errors.New("db offline")})
	defer func() { _ = badDB.Close() }()
	s := &SQLStore{db: badDB, dialect: DialectPostgres}
	s.SetClock(func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) })
	_ = s.DB()
	_ = s.nowUTC()
	_ = s.dialect

	if err := s.InitSchema(context.Background()); err == nil {
		t.Error("expected InitSchema error on failing DB")
	}
	if err := s.PutArtifact(ArtifactRecord{Artifact: v1.ToolArtifact{ContentHash: "h1", Name: "t"}}, nil); err == nil {
		t.Error("expected PutArtifact error")
	}
	if _, _, err := s.GetArtifactErr("h1"); err == nil {
		t.Error("expected GetArtifactErr error")
	}
	if _, err := s.UpdateArtifactState("h1", model.ArtifactActive, nil, nil); err == nil {
		t.Error("expected UpdateArtifactState error")
	}
	if err := s.DeleteArtifact("h1"); err == nil {
		t.Error("expected DeleteArtifact error")
	}
	if err := s.PutRoute(v1.AliasRoute{AliasURI: "a@s", ToolName: "a", PrimaryHash: "h"}); err == nil {
		t.Error("expected PutRoute error")
	}
	if _, err := s.PutRouteCAS(0, v1.AliasRoute{AliasURI: "a@s", ToolName: "a", PrimaryHash: "h"}, nil, "", 0); err == nil {
		t.Error("expected PutRouteCAS error")
	}
	if _, _, err := s.GetRouteErr("a@s"); err == nil {
		t.Error("expected GetRouteErr error")
	}
	if _, err := s.ListRoutesErr(); err == nil {
		t.Error("expected ListRoutesErr error")
	}
	if err := s.RecordAttestation("h1", model.ArtifactActive, v1.Attestation{Stage: "s", Verdict: "passed"}); err == nil {
		t.Error("expected RecordAttestation error")
	}
	failDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		return nil, errors.New("dial blocked in unit test")
	}
	if pgSt, err := OpenPostgresWithDialer(context.Background(), "postgresql://u:p@127.0.0.1:5432/db?sslmode=disable", failDial); err == nil {
		if pgSt != nil && pgSt.DB() != nil {
			_ = pgSt.DB().Close()
		}
		t.Fatal("expected OpenPostgresWithDialer to fail with failing dialer")
	}
	if err := s.DeleteRoute("a@s"); err == nil {
		t.Error("expected DeleteRoute error")
	}
	if err := s.DeleteRouteWithOutbox("a@s", nil, "", 0); err == nil {
		t.Error("expected DeleteRouteWithOutbox error")
	}
	if err := s.PutSnapshot(v1.ForensicSnapshot{IncidentID: "i1", ToolName: "t", FailedHash: "h"}); err == nil {
		t.Error("expected PutSnapshot error")
	}
	if err := s.DeleteSnapshot("i1"); err == nil {
		t.Error("expected DeleteSnapshot error")
	}
	if err := s.PutEvolutionRun(v1.EvolutionRun{RunID: "r1", ToolName: "t", ParentHash: "h"}); err == nil {
		t.Error("expected PutEvolutionRun error")
	}
	if _, err := s.PutEvolutionRunCAS(0, v1.EvolutionRun{RunID: "r1", ToolName: "t", ParentHash: "h"}); err == nil {
		t.Error("expected PutEvolutionRunCAS error")
	}
	if err := s.DeleteEvolutionRun("r1"); err == nil {
		t.Error("expected DeleteEvolutionRun error")
	}
	if err := s.PutSkill(v1.SkillSpec{Name: "sk1"}); err == nil {
		t.Error("expected PutSkill error")
	}
	if err := s.DeleteSkill("sk1"); err == nil {
		t.Error("expected DeleteSkill error")
	}
	if err := s.PutVCRCassette(v1.VCRCassette{Key: "k1"}); err == nil {
		t.Error("expected PutVCRCassette error")
	}
	if err := s.DeleteVCRCassette("k1"); err == nil {
		t.Error("expected DeleteVCRCassette error")
	}
	if err := s.PutApproval(v1.ApprovalRequest{ID: "a1"}); err == nil {
		t.Error("expected PutApproval error")
	}
	if _, _, err := s.GetApprovalErr("a1"); err == nil {
		t.Error("expected GetApprovalErr error")
	}
	if _, err := s.ListApprovalsErr(); err == nil {
		t.Error("expected ListApprovalsErr error")
	}
	if err := s.UpdateApprovalCAS("pending", v1.ApprovalRequest{ID: "a1", Status: "approved"}); err == nil {
		t.Error("expected UpdateApprovalCAS error")
	}
	if err := s.DeleteApproval("a1"); err == nil {
		t.Error("expected DeleteApproval error")
	}
	if err := s.MarkOutboxDispatched("e1"); err == nil {
		t.Error("expected MarkOutboxDispatched error")
	}
	if _, err := s.RecordOutboxFailure("e1", "err", time.Now().UTC(), 2); err == nil {
		t.Error("expected RecordOutboxFailure error")
	}
	if _, err := s.RecordOutboxFailureOwned("e1", "tok", "err", time.Now().UTC(), 2); err == nil {
		t.Error("expected RecordOutboxFailureOwned error")
	}
	if _, err := s.RequeueDeadLetter("e1"); err == nil {
		t.Error("expected RequeueDeadLetter error")
	}
	if err := s.DeleteOutbox("e1"); err == nil {
		t.Error("expected DeleteOutbox error")
	}
	if s.TryClaimOutbox("e1", time.Second) {
		t.Error("expected TryClaimOutbox false on failing DB")
	}
	if s.TryClaimOutboxOwned("e1", "tok", time.Second) {
		t.Error("expected TryClaimOutboxOwned false on failing DB")
	}
	s.ReleaseOutboxClaim("e1")
	s.ReleaseOutboxClaimOwned("e1", "tok")
	_ = s.ListArtifacts()
	_ = s.ListRoutes()
	_ = s.ListSnapshots()
	_ = s.ListEvolutionRuns()
	_ = s.ListSkills()
	_ = s.ListVCRCassettes()
	_ = s.ListApprovals()
	_ = s.ListOutbox()
	_ = s.ListPendingOutbox(time.Now().UTC())
	_, _ = s.GetSnapshot("i1")
	_, _ = s.LatestSnapshotForHash("h")
	_, _ = s.GetEvolutionRun("r1")
	_, _ = s.GetSkill("sk1")
	_, _ = s.GetVCRCassette("k1")
	_, _ = s.GetApproval("a1")
	_, _ = s.GetOutbox("e1")

	// Empty key deletes are idempotent no-ops
	for _, fn := range []func() error{
		func() error { return s.DeleteArtifact("") },
		func() error { return s.DeleteRoute("") },
		func() error { return s.DeleteSnapshot("") },
		func() error { return s.DeleteEvolutionRun("") },
		func() error { return s.DeleteSkill("") },
		func() error { return s.DeleteVCRCassette("") },
		func() error { return s.DeleteApproval("") },
		func() error { return s.DeleteOutbox("") },
	} {
		if err := fn(); err != nil {
			t.Errorf("expected nil on empty key delete, got %v", err)
		}
	}
	if err := s.UpdateApprovalCAS("", v1.ApprovalRequest{ID: "a1", Status: "approved"}); err == nil {
		t.Error("expected empty expectedStatus error")
	}
	if _, err := s.PutEvolutionRunCAS(-1, v1.EvolutionRun{RunID: "r1", ToolName: "t", ParentHash: "h"}); err == nil {
		t.Error("expected negative expectedVersion error")
	}
	if _, err := s.PutRouteCAS(-1, v1.AliasRoute{AliasURI: "a@s", ToolName: "a", PrimaryHash: "h"}, nil, "", 0); err == nil {
		t.Error("expected negative expectedVersion error")
	}
	_ = cloudevents.Event{}
}
