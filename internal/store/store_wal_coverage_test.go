package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestMemoryAndEmbeddedEdgeErrorsAndRecoveryCoverage(t *testing.T) {
	// MemoryWALStore: PutRouteCAS, DeleteRouteWithOutbox, invalid transitions, RequeueDeadLetter non-DLQ
	m, err := NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutRouteCAS(-1, v1.AliasRoute{AliasURI: "a@s"}, nil, "", 0); err == nil {
		t.Error("expected negative version error")
	}
	evt := cloudevents.NewEvent(cloudevents.EventRouteBound, "rt", "a@s", nil)
	rt, err := m.PutRouteCAS(0, v1.AliasRoute{AliasURI: "a@s", ToolName: "a", PrimaryHash: "h1", Mode: "direct"}, &evt, "own1", time.Second)
	if err != nil || rt.Version != 1 {
		t.Fatalf("PutRouteCAS insert failed: rt=%+v err=%v", rt, err)
	}
	if _, err := m.PutRouteCAS(0, v1.AliasRoute{AliasURI: "a@s", ToolName: "a", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict, got %v", err)
	}
	delEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "rt", "a@s", nil)
	if err := m.DeleteRouteWithOutbox("a@s", &delEvt, "own2", time.Second); err != nil {
		t.Fatalf("DeleteRouteWithOutbox failed: %v", err)
	}
	if _, err := m.RequeueDeadLetter(evt.ID); err == nil {
		t.Error("expected RequeueDeadLetter error on non-dead-letter")
	}
	// TryClaimOutbox & ReleaseOutboxClaim (0%-coverage non-owned wrappers)
	_ = m.TryClaimOutbox(evt.ID, time.Second)
	m.ReleaseOutboxClaim(evt.ID)
	if _, err := m.RequeueDeadLetter("missing"); err == nil {
		t.Error("expected RequeueDeadLetter error on missing event")
	}
	_ = m.MarkOutboxDispatched("missing")
	if _, err := m.PutEvolutionRunCAS(-1, v1.EvolutionRun{RunID: "r"}); err == nil {
		t.Error("expected negative version error on PutEvolutionRunCAS")
	}
	if _, err := m.UpdateArtifactState("missing", model.ArtifactActive, nil, nil); err == nil {
		t.Fatal("expected error updating missing artifact")
	}

	// EmbeddedStore: corrupt delta tail recovery + auto compaction + CAS
	dir := filepath.Join(t.TempDir(), "emb_edge")
	e, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dir, AutoCompactOps: 3, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		_ = e.PutRoute(v1.AliasRoute{AliasURI: "tool:e@s", ToolName: "tool:e", PrimaryHash: "h", Mode: "direct"})
	}
	if _, err := e.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:ec@s", ToolName: "tool:ec", PrimaryHash: "h1", Mode: "direct"}, &evt, "own", time.Second); err != nil {
		t.Fatalf("Embedded PutRouteCAS failed: %v", err)
	}
	if err := e.DeleteRouteWithOutbox("tool:ec@s", &delEvt, "own2", time.Second); err != nil {
		t.Fatalf("Embedded DeleteRouteWithOutbox failed: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	// Append corrupt line to delta.wal -> reopen truncates corrupt tail cleanly
	deltaPath := filepath.Join(dir, embeddedDeltaFile)
	f, err := os.OpenFile(deltaPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open %s failed: %v", deltaPath, err)
	}
	if _, err := f.WriteString("{corrupt\n"); err != nil {
		_ = f.Close()
		t.Fatalf("write corrupt tail failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s failed: %v", deltaPath, err)
	}
	e2, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dir, DisableFsync: true})
	if err != nil {
		t.Fatalf("reopen EmbeddedStore after corrupt tail failed: %v", err)
	}
	defer func() { _ = e2.Close() }()
	// MemoryWALStore WAL corrupt trailing line truncates cleanly; mid-file corruption fails
	walPath := filepath.Join(t.TempDir(), "bad_tail.jsonl")
	if err := os.WriteFile(walPath, []byte("{bad-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMemoryWALStore(walPath); err != nil {
		t.Fatalf("expected single trailing corrupt WAL line recovered cleanly, got %v", err)
	}
	midWalPath := filepath.Join(t.TempDir(), "bad_mid.jsonl")
	if err := os.WriteFile(midWalPath, []byte("{bad-json\n{also-bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMemoryWALStore(midWalPath); err == nil {
		t.Fatal("expected NewMemoryWALStore to reject mid-file corrupt WAL JSON")
	}
}
