package sandbox

import (
	"context"
	"testing"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type stubReplayExec struct {
	res runtime.ExecutionResult
}

func (e stubReplayExec) Execute(_ context.Context, _ v1.ToolArtifact, _ map[string]any) runtime.ExecutionResult {
	return e.res
}

func TestSandboxRunnerApprovalFailureAndHelpersCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	ctx := context.Background()

	// NewLocalDriverWithName + nil safety
	drv := NewLocalDriverWithName(stubReplayExec{res: runtime.ExecutionResult{Success: true, Output: map[string]any{"ok": true}, DurationMS: 10}}, "custom-local")
	if drv.Name() != "custom-local" {
		t.Fatalf("expected custom driver name, got %q", drv.Name())
	}
	runner := NewRunner(drv, st, led, rt)
	runner.RegisterSubscriptions(bus)

	// 1. Read-only passes audit -> sandbox replay succeeds -> active
	roArt := v1.ToolArtifact{
		Name:            "tool:sb_ro",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:alice",
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{TimeoutMS: 1000},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object", "required": []string{"ok"}},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
	}
	roRec, err := led.SubmitArtifact(ctx, roArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, roRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, roRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", roRec.Artifact.ContentHash, map[string]any{"content_hash": roRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("HandleAuditPassed read-only failed: %v", err)
	}
	if after, _ := st.GetArtifact(roRec.Artifact.ContentHash); after.State != model.ArtifactActive {
		t.Fatalf("expected read-only artifact active after sandbox pass, got %q", after.State)
	}

	// 2. non_idempotent write tool stays in testing and creates approval request
	wArt := roArt
	wArt.Name = "tool:sb_write"
	wArt.SideEffectLevel = v1.SideEffectNonIdempotent
	wRec, err := led.SubmitArtifact(ctx, wArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, wRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, wRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", wRec.Artifact.ContentHash, map[string]any{"content_hash": wRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("HandleAuditPassed write failed: %v", err)
	}
	if after, _ := st.GetArtifact(wRec.Artifact.ContentHash); after.State != model.ArtifactTesting {
		t.Fatalf("expected non_idempotent tool held in testing pending approval, got %q", after.State)
	}
	if len(st.ListApprovals()) == 0 {
		t.Fatal("expected pending approval created for non_idempotent write tool")
	}

	// 3. Failure & timeout paths
	failDrv := NewLocalDriver(stubReplayExec{res: runtime.ExecutionResult{Success: false, ErrorType: "Boom", ErrorMessage: "bad", DurationMS: 5000}})
	failRunner := NewRunner(failDrv, st, led, rt)
	fArt := roArt
	fArt.Name = "tool:sb_fail"
	fArt.Payload.SourceCode = "def execute(p): return {'fail': True}"
	fRec, err := led.SubmitArtifact(ctx, fArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, fRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, fRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	if err := failRunner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", fRec.Artifact.ContentHash, map[string]any{"content_hash": fRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("HandleAuditPassed fail path returned err: %v", err)
	}
	if after, _ := st.GetArtifact(fRec.Artifact.ContentHash); after.State != model.ArtifactTestFailed {
		t.Fatalf("expected failed sandbox replay state test_failed, got %q", after.State)
	}

	// 4. Helpers: deterministicApprovalID, newApprovalID, schemaAllowsNull
	if id1 := deterministicApprovalID("sha256:0123456789abcdef0123"); id1 != "apr-0123456789abcdef" || id1 != deterministicApprovalID("sha256:0123456789abcdef0123") {
		t.Fatalf("unexpected deterministicApprovalID: %q", id1)
	}
	if nid := newApprovalID(); nid == "" || nid == newApprovalID() {
		t.Fatalf("expected unique non-empty approval ID, got %q", nid)
	}
	if !schemaAllowsNull(map[string]any{"type": "null"}) {
		t.Fatal("expected type:null schema allows null")
	}
	if !schemaAllowsNull(map[string]any{"type": []any{"string", "null"}}) {
		t.Fatal("expected type:[string,null] schema allows null")
	}
	if schemaAllowsNull(map[string]any{"type": "object"}) {
		t.Fatal("expected type:object schema rejects null")
	}
	if !schemaAllowsNull(map[string]any{"type": []string{"string", "null"}}) {
		t.Fatal("expected []string containing null allows null")
	}
	if schemaAllowsNull(map[string]any{"type": []string{"string"}}) {
		t.Fatal("expected []string without null rejects null")
	}
	if schemaAllowsNull(nil) {
		t.Fatal("expected nil schema rejects null")
	}
	if id := deterministicApprovalID("short"); id == "" {
		t.Fatal("expected fallback approval ID for short hash")
	}

	// 5. Missing artifact, idempotent skip, parent snapshot replay, output schema violation, route rollout
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", "sha256:missing", map[string]any{"content_hash": "sha256:missing"})); err == nil {
		t.Fatal("expected error for missing artifact")
	}
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", roRec.Artifact.ContentHash, map[string]any{"content_hash": roRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("expected idempotent nil on already-active artifact, got %v", err)
	}

	// Output schema violation (missing required "ok" field)
	badOutDrv := NewLocalDriverWithName(stubReplayExec{res: runtime.ExecutionResult{Success: true, Output: nil, DurationMS: 5}}, "")
	if badOutDrv.Name() != "tier0-local-subprocess" {
		t.Fatalf("expected default driver name, got %q", badOutDrv.Name())
	}
	badOutRunner := NewRunner(badOutDrv, st, led, rt)
	boArt := roArt
	boArt.Name = "tool:sb_bad_out"
	boArt.Payload.SourceCode = "def execute(p): return None"
	boRec, err := led.SubmitArtifact(ctx, boArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, boRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, boRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	if err := badOutRunner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", boRec.Artifact.ContentHash, map[string]any{"content_hash": boRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("bad output HandleAuditPassed failed: %v", err)
	}
	if after, _ := st.GetArtifact(boRec.Artifact.ContentHash); after.State != model.ArtifactTestFailed {
		t.Fatalf("expected test_failed on nil output schema violation, got %q", after.State)
	}

	// Pending approve_security_manifest holds read_only tool in testing
	secArt := roArt
	secArt.Name = "tool:sb_sec"
	secArt.Payload.SourceCode = "def execute(p): return {'ok': True, 's': 1}"
	secRec, err := led.SubmitArtifact(ctx, secArt, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, secRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, secRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	_ = st.PutApproval(v1.ApprovalRequest{
		ID:         "apr-sec-hold",
		ToolName:   secArt.Name,
		TargetHash: secRec.Artifact.ContentHash,
		Action:     "approve_security_manifest",
		Status:     "pending",
	})
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", secRec.Artifact.ContentHash, map[string]any{"content_hash": secRec.Artifact.ContentHash})); err != nil {
		t.Fatalf("HandleAuditPassed sec approval hold failed: %v", err)
	}
	if after, _ := st.GetArtifact(secRec.Artifact.ContentHash); after.State != model.ArtifactTesting {
		t.Fatalf("expected testing state while sec approval pending, got %q", after.State)
	}

	// Route rollout when parent active artifact has a bound alias and snapshot exists
	if _, err := rt.BindDirect("tool:sb_ro@stable", roArt.Name, roRec.Artifact.ContentHash, v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	_ = st.PutSnapshot(v1.ForensicSnapshot{
		IncidentID:   "inc-sb-1",
		ToolName:     roArt.Name,
		FailedHash:   roRec.Artifact.ContentHash,
		InputPayload: map[string]any{"ticker": "AAPL", "year": 2024},
	})
	v2Art := roArt
	v2Art.ParentHash = roRec.Artifact.ContentHash
	v2Art.Payload.SourceCode = "def execute(p): return {'ok': True, 'v': 2}"
	v2Rec, err := led.SubmitArtifact(ctx, v2Art, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = led.TransitionWithAttestation(ctx, v2Rec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = led.TransitionWithAttestation(ctx, v2Rec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	if err := runner.HandleAuditPassed(ctx, cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "gw", v2Rec.Artifact.ContentHash, map[string]any{"content_hash": v2Rec.Artifact.ContentHash})); err != nil {
		t.Fatalf("HandleAuditPassed v2 rollout failed: %v", err)
	}
	routeAfter, ok := st.GetRoute("tool:sb_ro@stable")
	if !ok || routeAfter.CandidateHash != v2Rec.Artifact.ContentHash {
		t.Fatalf("expected candidate rollout to %s, got %+v", v2Rec.Artifact.ContentHash, routeAfter)
	}

	// ContainerDriver & MicroVMDriver constructors and Name()
	cDrv := NewContainerDriver(runtime.NewContainerExecutor(runtime.ContainerConfig{}))
	if cDrv.Name() == "" {
		t.Fatal("expected non-empty ContainerDriver name")
	}
	mDrv := NewMicroVMDriver(runtime.NewMicroVMExecutor(runtime.MicroVMConfig{Backend: "wasmtime"}))
	if mDrv.Name() == "" {
		t.Fatal("expected non-empty MicroVMDriver name")
	}
}
