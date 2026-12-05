package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestMemoryWALReplayFullRecoveryAndImmutableGuard(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "nested", "evoregistry.wal.jsonl")
	st1, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("init store 1 failed: %v", err)
	}

	evt1 := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:v1", map[string]any{"n": 1})
	evt2 := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "sha256:v1", map[string]any{"n": 2})

	rec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:v1",
			Name:            "tool:wal_demo",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			CreatedAt:       time.Now().UTC(),
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st1.PutArtifact(rec, &evt1); err != nil {
		t.Fatalf("PutArtifact failed: %v", err)
	}
	// 不可变账本必须拒绝重复 ContentHash 写入
	if err := st1.PutArtifact(rec, nil); err == nil {
		t.Fatal("expected duplicate PutArtifact to fail")
	}

	att := &v1.Attestation{
		ID:          "att-1",
		ContentHash: "sha256:v1",
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "ok",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st1.UpdateArtifactState("sha256:v1", model.ArtifactTesting, att, &evt2); err != nil {
		t.Fatalf("UpdateArtifactState failed: %v", err)
	}
	if err := st1.MarkOutboxDispatched(evt1.ID); err != nil {
		t.Fatalf("MarkOutboxDispatched failed: %v", err)
	}

	if err := st1.PutRoute(v1.AliasRoute{
		AliasURI:    "tool:wal_demo@stable",
		ToolName:    "tool:wal_demo",
		PrimaryHash: "sha256:v1",
		Mode:        string(model.RouteModeDirect),
	}); err != nil {
		t.Fatal(err)
	}

	if err := st1.PutSnapshot(v1.ForensicSnapshot{
		IncidentID:     "inc-wal-1",
		ToolName:       "tool:wal_demo",
		FailedHash:     "sha256:v1",
		ErrorSignature: "sig-wal",
		ErrorType:      "KeyError",
		CapturedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := st1.PutEvolutionRun(v1.EvolutionRun{
		RunID:      "run-wal-1",
		LockKey:    "tool:wal_demo|sha256:v1|sig-wal",
		ToolName:   "tool:wal_demo",
		ParentHash: "sha256:v1",
		SnapshotID: "inc-wal-1",
		State:      string(model.RunOpen),
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 追加一行损坏的 WAL（模拟进程断电半截行），验证重放容错跳过
	f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupted-json-line\n")
	_ = f.Close()

	// 模拟进程重启，从同一 WAL 文件恢复全新实例
	st2, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("replay store 2 failed: %v", err)
	}

	gotArt, ok := st2.GetArtifact("sha256:v1")
	if !ok || gotArt.State != model.ArtifactTesting {
		t.Fatalf("expected restored artifact state testing, got ok=%v rec=%+v", ok, gotArt)
	}
	if atts := st2.ListAttestations("sha256:v1"); len(atts) != 1 || atts[0].ID != "att-1" {
		t.Fatalf("expected 1 attestation restored, got %+v", atts)
	}
	if rt, ok := st2.GetRoute("tool:wal_demo@stable"); !ok || rt.PrimaryHash != "sha256:v1" {
		t.Fatalf("expected route restored, got ok=%v rt=%+v", ok, rt)
	}
	if snap, ok := st2.GetSnapshot("inc-wal-1"); !ok || snap.ErrorType != "KeyError" {
		t.Fatalf("expected snapshot restored, got ok=%v snap=%+v", ok, snap)
	}
	if run, ok := st2.GetEvolutionRun("run-wal-1"); !ok || run.State != string(model.RunOpen) {
		t.Fatalf("expected evolution run restored, got ok=%v run=%+v", ok, run)
	}

	outbox := st2.ListOutbox()
	if len(outbox) != 2 {
		t.Fatalf("expected 2 outbox records restored, got %d", len(outbox))
	}
	statusByID := make(map[string]string, 2)
	for _, ob := range outbox {
		statusByID[ob.Event.ID] = ob.Status
	}
	if statusByID[evt1.ID] != "dispatched" || statusByID[evt2.ID] != "pending" {
		t.Fatalf("unexpected outbox statuses after replay: %+v", statusByID)
	}
}
