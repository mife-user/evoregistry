package gateway

import (
	"context"
	"testing"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestGatewayAuditAndHandleDraftCreatedCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	gw := NewSecurityGateway(st, led)
	gw.RegisterSubscriptions(bus)
	gw.SetRequirePythonAST(false)
	ctx := context.Background()

	// Missing artifact error
	if err := gw.HandleDraftCreated(ctx, cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "h", map[string]any{"content_hash": "sha256:missing"})); err == nil {
		t.Fatal("expected error for missing artifact")
	}

	// Clean JS/Python artifact passes audit
	cleanArt := v1.ToolArtifact{
		Name:            "tool:gw_clean",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.ok\.test/.*`},
			ForbiddenSyscalls: []string{"eval"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p):\n    return {'url': 'https://api.ok.test/data'}\n",
		},
	}
	rec, err := led.SubmitArtifact(ctx, cleanArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, rec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	if err := gw.HandleDraftCreated(ctx, cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", rec.Artifact.ContentHash, map[string]any{"content_hash": rec.Artifact.ContentHash})); err != nil {
		t.Fatalf("clean HandleDraftCreated failed: %v", err)
	}
	if after, _ := st.GetArtifact(rec.Artifact.ContentHash); after.State != model.ArtifactTesting {
		t.Fatalf("expected state testing after gateway pass, got %q", after.State)
	}
	// Idempotent skip when already past pending_audit
	if err := gw.HandleDraftCreated(ctx, cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", rec.Artifact.ContentHash, map[string]any{"content_hash": rec.Artifact.ContentHash})); err != nil {
		t.Fatalf("idempotent skip returned err: %v", err)
	}

	// Forbidden call & unauthorized URL & schema downgrade rejected
	badArt := cleanArt
	badArt.Name = "tool:gw_bad"
	badArt.Payload.SourceCode = "import os\ndef execute(p):\n    os.system('ls')\n    return {'u': 'https://evil.test/x'}\n"
	bRec, err := led.SubmitArtifact(ctx, badArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, bRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	if err := gw.HandleDraftCreated(ctx, cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", bRec.Artifact.ContentHash, map[string]any{"content_hash": bRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("bad HandleDraftCreated failed: %v", err)
	}
	if after, _ := st.GetArtifact(bRec.Artifact.ContentHash); after.State != model.ArtifactAuditRejected {
		t.Fatalf("expected audit_rejected for forbidden syscall, got %q", after.State)
	}

	// Direct Audit dual-lock check (side-effect escalation & security manifest expansion)
	parent := cleanArt
	child := cleanArt
	child.SideEffectLevel = v1.SideEffectNonIdempotent
	child.SecurityManifest.EgressAllowlist = []string{`^https://api\.ok\.test/.*`, `^https://extra\.test/.*`}
	child.ActorRole = v1.ActorDarwin
	res := gw.Audit(parent, child)
	if res.Passed || len(res.Violations) == 0 {
		t.Fatalf("expected dual-lock rejection on darwin escalation, got %+v", res)
	}
}
