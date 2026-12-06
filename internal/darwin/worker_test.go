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

type mockContextErrProvider struct {
	calls atomic.Int32
}

func (p *mockContextErrProvider) Name() string { return "mock-ctx-err" }

func (p *mockContextErrProvider) GeneratePatch(ctx context.Context, _ RepairRequest) (string, error) {
	p.calls.Add(1)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return "def execute(p): return {'healed': True}", nil
}

func TestWorkerIdempotentFailureEventAndContextDeadlineGuard(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(50)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)

	prov := &mockContextErrProvider{}
	w := NewWorker(prov, st, led, rt, bus)

	parentArt := v1.ToolArtifact{
		Name:            "tool:worker_idem",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	parentRec, err := led.SeedActiveArtifact(parentArt)
	if err != nil {
		t.Fatal(err)
	}

	run := v1.EvolutionRun{
		RunID:        "run-idem-1",
		LockKey:      "k",
		ToolName:     parentArt.Name,
		AliasURI:     "tool:worker_idem@stable",
		ParentHash:   parentRec.Artifact.ContentHash,
		SnapshotID:   "snap-1",
		State:        string(model.RunVerifying),
		AttemptCount: 1,
		CreatedAt:    time.Now().UTC(),
	}
	if err := st.PutEvolutionRun(run); err != nil {
		t.Fatal(err)
	}

	// 1. 已超时的 Context 调用 HandleAttemptFailure 不得推进 AttemptCount、不得触发熔断且不得永久吞掉 evt.ID
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	failEvt := cloudevents.NewEvent(cloudevents.EventArtifactAuditRejected, "gateway", parentRec.Artifact.ContentHash, map[string]any{
		"run_id": run.RunID,
	})
	if err := w.HandleAttemptFailure(expiredCtx, failEvt); err == nil {
		t.Fatal("expected HandleAttemptFailure to propagate deadline error")
	}
	afterTimeout, _ := st.GetEvolutionRun(run.RunID)
	if afterTimeout.AttemptCount != 1 {
		t.Fatalf("expected AttemptCount unchanged on context deadline, got %d", afterTimeout.AttemptCount)
	}

	// 2. 使用健康 Context 重投同一条 failEvt 必须正常恢复执行并推进 AttemptCount=2
	if err := w.HandleAttemptFailure(context.Background(), failEvt); err != nil {
		t.Fatalf("HandleAttemptFailure recovery with healthy context failed: %v", err)
	}
	afterValid, _ := st.GetEvolutionRun(run.RunID)
	if afterValid.AttemptCount != 2 || prov.calls.Load() != 1 {
		t.Fatalf("expected AttemptCount=2 and 1 LLM call after recovery, got attempts=%d calls=%d", afterValid.AttemptCount, prov.calls.Load())
	}

	// 3. 对已成功处理过的 failEvt 再次重复投递必须被幂等跳过，不得重复消耗 AttemptCount
	if err := w.HandleAttemptFailure(context.Background(), failEvt); err != nil {
		t.Fatalf("duplicate event with same ID should be ignored idempotently: %v", err)
	}
	afterDup, _ := st.GetEvolutionRun(run.RunID)
	if afterDup.AttemptCount != 2 || prov.calls.Load() != 1 {
		t.Fatalf("expected duplicate failure event ignored, attempts=%d calls=%d", afterDup.AttemptCount, prov.calls.Load())
	}
}
