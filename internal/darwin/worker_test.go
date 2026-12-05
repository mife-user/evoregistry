package darwin

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestWorkerQuarantinesAfterThreeLLMProviderErrors(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(50)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)

	var hits atomic.Int32
	failingClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			hits.Add(1)
			return jsonResponse(http.StatusInternalServerError, `{"error":"upstream overloaded"}`), nil
		}),
	}
	prov := NewOpenAICompatibleProvider(HTTPProviderConfig{
		APIKey:     "sk-worker-test",
		HTTPClient: failingClient,
		MaxRetries: -1, // 每次尝试直接返回错误以测试 Worker 状态机 3 次熔断
		RetryDelay: time.Millisecond,
	})
	w := NewWorker(prov, st, led, rt, bus)
	w.RegisterSubscriptions(bus)

	parentArt := v1.ToolArtifact{
		Name:            "tool:worker_err_test",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	parentRec, err := led.SeedActiveArtifact(parentArt)
	if err != nil {
		t.Fatal(err)
	}
	aliasURI := "tool:worker_err_test@stable"
	if _, err := rt.BindDirect(aliasURI, parentArt.Name, parentRec.Artifact.ContentHash, parentArt.SideEffectLevel); err != nil {
		t.Fatal(err)
	}
	snap := v1.ForensicSnapshot{
		IncidentID:     "inc-worker-1",
		ToolName:       parentArt.Name,
		FailedHash:     parentRec.Artifact.ContentHash,
		ErrorSignature: "sig-1",
		ErrorType:      "KeyError",
		CapturedAt:     time.Now().UTC(),
	}
	if err := st.PutSnapshot(snap); err != nil {
		t.Fatal(err)
	}

	err = bus.Publish(context.Background(), cloudevents.NewEvent(
		cloudevents.EventTelemetrySLABreached,
		"evoregistry://autonomy/telemetry",
		parentRec.Artifact.ContentHash,
		map[string]any{
			"tool_name":       parentArt.Name,
			"alias_uri":       aliasURI,
			"failed_hash":     parentRec.Artifact.ContentHash,
			"error_signature": "sig-1",
			"snapshot_id":     snap.IncidentID,
		},
	))
	if err != nil {
		t.Fatalf("expected clean state machine handling without error, got %v", err)
	}

	if hits.Load() != model.MaxEvolutionAttempts {
		t.Fatalf("expected exactly %d LLM attempts, got %d", model.MaxEvolutionAttempts, hits.Load())
	}
	runs := st.ListEvolutionRuns()
	if len(runs) != 1 || runs[0].State != string(model.RunQuarantined) || runs[0].AttemptCount != model.MaxEvolutionAttempts {
		t.Fatalf("expected run quarantined after 3 LLM errors, got %+v", runs)
	}
	route, ok := st.GetRoute(aliasURI)
	if !ok || route.Mode != string(model.RouteModeQuarantinedOpen) {
		t.Fatalf("expected route quarantined_open, got %+v (ok=%v)", route, ok)
	}
}
