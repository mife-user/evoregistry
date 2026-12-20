package ledger

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestLedgerServiceAndOutboxReplayCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	svc := NewService(st, bus)
	ctx := context.Background()

	// SeedActiveArtifact: happy + duplicate
	art := v1.ToolArtifact{
		Name:            "tool:ledger_cov",
		Description:     "coverage test",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:alice",
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p): return {}",
		},
	}
	rec, err := svc.SeedActiveArtifact(art)
	if err != nil {
		t.Fatalf("SeedActiveArtifact failed: %v", err)
	}
	if _, err := svc.SeedActiveArtifact(art); err == nil {
		t.Fatal("expected duplicate SeedActiveArtifact rejected")
	}
	if got, ok := svc.GetArtifact(rec.Artifact.ContentHash); !ok || got.State != model.ArtifactActive {
		t.Fatalf("GetArtifact failed: ok=%v rec=%+v", ok, got)
	}
	if len(svc.ListArtifacts()) != 1 {
		t.Fatalf("expected 1 artifact in ListArtifacts")
	}

	// Invalid contract schema rejected
	badSchemaArt := art
	badSchemaArt.Name = "tool:bad_schema"
	badSchemaArt.Contract.InputSchema = map[string]any{"type": "not_a_json_type"}
	if _, err := svc.SubmitArtifact(ctx, badSchemaArt, ""); err == nil {
		t.Fatal("expected invalid input schema rejected")
	}

	// RecordAttestation & ListAttestations
	if err := svc.RecordAttestation(ctx, rec.Artifact.ContentHash, model.ArtifactActive, v1.Attestation{
		ContentHash: rec.Artifact.ContentHash,
		Stage:       "test:stage",
		Verdict:     "passed",
		Summary:     "ok",
		IssuedBy:    "unit",
	}); err != nil {
		t.Fatalf("RecordAttestation failed: %v", err)
	}
	if atts := svc.ListAttestations(rec.Artifact.ContentHash); len(atts) != 1 || atts[0].ID == "" {
		t.Fatalf("unexpected attestation records: %+v", atts)
	}

	// TransitionWithAttestation: valid & invalid transitions
	draftArt := art
	draftArt.Name = "tool:ledger_draft"
	draftArt.Payload.SourceCode = "def execute(p): return {'draft': True}"
	dRec, err := svc.SubmitArtifact(ctx, draftArt, "run-1")
	if err != nil {
		t.Fatalf("SubmitArtifact failed: %v", err)
	}
	if _, err := svc.TransitionWithAttestation(ctx, dRec.Artifact.ContentHash, model.ArtifactActive, nil, nil); err == nil {
		t.Fatal("expected illegal draft->active transition rejected")
	}
	if _, err := svc.TransitionWithAttestation(ctx, dRec.Artifact.ContentHash, model.ArtifactTesting, &v1.Attestation{
		ContentHash: dRec.Artifact.ContentHash,
		Stage:       "gateway",
		Verdict:     "passed",
		IssuedBy:    "gw",
	}, nil); err != nil {
		t.Fatalf("expected pending_audit->testing transition ok, got %v", err)
	}
	if _, err := svc.TransitionWithAttestation(ctx, "sha256:nonexistent", model.ArtifactDeprecated, nil, nil); err == nil {
		t.Fatal("expected transition on missing artifact to fail")
	}

	// ValidateSkillReferences: valid + raw hash ref rejected
	if err := ValidateSkillReferences(v1.SkillSpec{
		Name:  "skill:ok",
		Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:ledger_cov@stable"}},
	}); err != nil {
		t.Fatalf("expected valid skill ref accepted, got %v", err)
	}
	if err := ValidateSkillReferences(v1.SkillSpec{
		Name:  "skill:bad",
		Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:ledger_cov@sha256:deadbeef"}},
	}); err == nil {
		t.Fatal("expected pinned sha256 skill ref rejected")
	}

	// OutboxRelay.ReplayEvent: missing + dead-letter/existing
	relay := NewOutboxRelay(st, bus, DefaultOutboxRelayConfig())
	if _, err := relay.ReplayEvent(ctx, "evt-missing"); err == nil {
		t.Fatal("expected missing ReplayEvent error")
	}
	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "test", "sub", nil)
	if err := st.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:replay", ContentHash: "sha256:replay-1", ActorRole: v1.ActorHuman},
		State:    model.ArtifactDraft,
	}, &evt); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordOutboxFailure(evt.ID, "injected", time.Now().UTC(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := relay.ReplayEvent(ctx, evt.ID); err != nil {
		t.Fatalf("expected ReplayEvent success, got %v", err)
	}

	// ReplayEvent with failing bus exercises backoff + failed/dead-letter counters
	failBus := &errPublishBus{err: errors.New("bus down")}
	failRelay := NewOutboxRelay(st, failBus, OutboxRelayConfig{
		PollInterval: 50 * time.Millisecond,
		BaseBackoff:  5 * time.Millisecond,
		MaxBackoff:   20 * time.Millisecond,
		MaxRetries:   1,
	})
	evt2 := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "test", "sub2", nil)
	_ = st.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:replay2", ContentHash: "sha256:replay-2", ActorRole: v1.ActorHuman},
		State:    model.ArtifactDraft,
	}, &evt2)
	_, _ = st.RecordOutboxFailure(evt2.ID, "prior", time.Now().UTC(), 1)
	if _, err := failRelay.ReplayEvent(ctx, evt2.ID); err == nil {
		t.Error("expected ReplayEvent error when bus.Publish fails")
	}
	stats := failRelay.Stats()
	if stats.FailedTotal < 1 {
		t.Errorf("expected FailedTotal >= 1, got %+v", stats)
	}
}

type errPublishBus struct{ err error }

func (b *errPublishBus) Subscribe(_ string, _ events.HandlerFunc) {}
func (b *errPublishBus) Publish(_ context.Context, _ cloudevents.Event) error {
	return b.err
}
func (b *errPublishBus) RecentEvents(_ int) []cloudevents.Event { return nil }
