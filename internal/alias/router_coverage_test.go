package alias

import (
	"context"
	"testing"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestRouterFullPolicyAndEventCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	rt := NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)
	ctx := context.Background()

	// Seed v1 & v2 active artifacts
	for _, h := range []string{"sha256:rt1", "sha256:rt2"} {
		_ = st.PutArtifact(store.ArtifactRecord{
			Artifact: v1.ToolArtifact{Name: "tool:rtcov", ContentHash: h, ActorRole: v1.ActorHuman, SideEffectLevel: v1.SideEffectReadOnly},
			State:    model.ArtifactActive,
		}, nil)
	}
	if _, err := rt.BindDirect("tool:rtcov@stable", "tool:rtcov", "sha256:rt1", v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}

	// UpdateRoutePolicy error cases + shadow_mirror / canary / direct
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:missing@s", "direct", 0, nil); err == nil {
		t.Error("expected error updating missing route")
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", "invalid_mode", 0, nil); err == nil {
		t.Error("expected error on invalid mode")
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", "canary", 150, nil); err == nil {
		t.Error("expected error on canary weight > 100")
	}
	cand := "sha256:rt2"
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", string(model.RouteModeCanarySplit), 25, &cand); err != nil {
		t.Fatalf("UpdateRoutePolicy canary failed: %v", err)
	}
	if _, err := rt.Resolve("tool:rtcov@stable"); err != nil {
		t.Fatalf("Resolve canary failed: %v", err)
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", "shadow_mirror", 100, &cand); err != nil {
		t.Fatalf("UpdateRoutePolicy shadow_mirror failed: %v", err)
	}
	dec, err := rt.Resolve("tool:rtcov@stable")
	if err != nil || dec.MirrorHash != "sha256:rt2" {
		t.Fatalf("expected shadow mirror hash rt2, got %+v err=%v", dec, err)
	}
	empty := ""
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", "direct", 0, &empty); err != nil {
		t.Fatalf("UpdateRoutePolicy back to direct failed: %v", err)
	}

	// PromoteCandidate & InstantRollback & Quarantine & Unquarantine
	if _, err := rt.StartCandidateRollout(ctx, "tool:rtcov@stable", "sha256:rt2", true, 50); err != nil {
		t.Fatalf("StartCandidateRollout failed: %v", err)
	}
	if _, err := rt.PromoteCandidate(ctx, "tool:rtcov@stable"); err != nil {
		t.Fatalf("PromoteCandidate failed: %v", err)
	}
	if _, err := rt.InstantRollback(ctx, "tool:rtcov@stable", "regression"); err != nil {
		t.Fatalf("InstantRollback failed: %v", err)
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:rtcov@stable", string(model.RouteModeQuarantinedOpen), 0, nil); err != nil {
		t.Fatalf("quarantine via UpdateRoutePolicy failed: %v", err)
	}
	if _, err := rt.Resolve("tool:rtcov@stable"); err == nil {
		t.Error("expected Resolve error while quarantined")
	}
	if _, err := rt.Unquarantine(ctx, "tool:rtcov@stable", "sha256:rt1", "admin", "recovered"); err != nil {
		t.Fatalf("Unquarantine failed: %v", err)
	}

	// Event handlers + SyncFromStore + FindAliasByTool + DeleteRoute
	for _, et := range []string{
		cloudevents.EventRouteBound,
		cloudevents.EventRoutePromoted,
		cloudevents.EventRouteRolledBack,
		cloudevents.EventRouteUnquarantined,
	} {
		_ = bus.Publish(ctx, cloudevents.NewEvent(et, "peer", "tool:rtcov@stable", map[string]any{"alias_uri": "tool:rtcov@stable"}))
	}
	rt.SyncFromStore()
	if found, ok := rt.FindAliasByTool("tool:rtcov"); !ok || found.AliasURI != "tool:rtcov@stable" {
		t.Fatalf("FindAliasByTool failed: ok=%v route=%+v", ok, found)
	}
	if err := rt.DeleteRoute(ctx, "tool:rtcov@stable"); err != nil {
		t.Fatalf("DeleteRoute failed: %v", err)
	}
	if _, err := rt.Resolve("tool:rtcov@stable"); err == nil {
		t.Error("expected Resolve error after delete")
	}
}
