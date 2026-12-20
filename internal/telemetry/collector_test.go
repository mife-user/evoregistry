package telemetry

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type flakyPublishBus struct {
	*events.MemoryBus
	failOnce atomic.Bool
	attempts atomic.Int32
}

func (b *flakyPublishBus) Publish(ctx context.Context, evt cloudevents.Event) error {
	if evt.Type == cloudevents.EventTelemetrySLABreached {
		b.attempts.Add(1)
		if b.failOnce.CompareAndSwap(true, false) {
			return errors.New("injected event bus failure")
		}
	}
	return b.MemoryBus.Publish(ctx, evt)
}

func TestH307CollectorWindowCapAndPublishFailureRetry(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	baseBus := events.NewMemoryBus(32)
	bus := &flakyPublishBus{MemoryBus: baseBus}
	bus.failOnce.Store(true)

	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	cfg := DefaultConfig()
	cfg.MinSamples = 2
	cfg.SLASuccessRate = 0.8
	col := NewCollector(cfg, st, led, rt, bus)
	col.SetMaxWindows(3)

	// 1. 验证窗口上限 LRU 淘汰
	for _, h := range []string{"h1", "h2", "h3", "h4", "h5"} {
		col.RecordExecution(context.Background(), "tool:cap@stable", "tool:cap", h, false, nil, runtime.ExecutionResult{Success: true})
		time.Sleep(time.Millisecond)
	}
	col.mu.Lock()
	winLen := len(col.windows)
	_, hasH1 := col.windows["h1"]
	_, hasH5 := col.windows["h5"]
	col.mu.Unlock()
	if winLen != 3 || hasH1 || !hasH5 {
		t.Fatalf("expected window cap=3 with h1 evicted and h5 retained, len=%d hasH1=%v hasH5=%v", winLen, hasH1, hasH5)
	}

	// 2. 验证 128-bit IncidentID 及 Publish 失败后复位 degradedNotified 允许重触发
	art := v1.ToolArtifact{
		Name:            "tool:retry_sla",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	rec, err := led.SeedActiveArtifact(art)
	if err != nil {
		t.Fatal(err)
	}
	aliasURI := "tool:retry_sla@stable"
	_, _ = rt.BindDirect(aliasURI, art.Name, rec.Artifact.ContentHash, art.SideEffectLevel)

	failRes := runtime.ExecutionResult{Success: false, ErrorType: "KeyError", ErrorMessage: "boom"}
	col.RecordExecution(context.Background(), aliasURI, art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	// 第 2 次失败达到 MinSamples=2，但 Publish 注入失败 -> 必须复位 degradedNotified
	col.RecordExecution(context.Background(), aliasURI, art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	if bus.attempts.Load() != 1 {
		t.Fatalf("expected 1st publish attempt, got %d", bus.attempts.Load())
	}
	// 第 3 次失败应重新触发 Publish 并成功
	col.RecordExecution(context.Background(), aliasURI, art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	if bus.attempts.Load() != 2 {
		t.Fatalf("expected retry publish after failure, got %d attempts", bus.attempts.Load())
	}
	// 第 4 次失败不应再重复发送（已成功通知）
	col.RecordExecution(context.Background(), aliasURI, art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	if bus.attempts.Load() != 2 {
		t.Fatalf("expected no duplicate publish after success, got %d attempts", bus.attempts.Load())
	}

	snap, ok := st.LatestSnapshotForHash(rec.Artifact.ContentHash)
	if !ok {
		t.Fatal("expected forensic snapshot persisted")
	}
	if len(snap.IncidentID) != len("inc-20060102-")+32 {
		t.Fatalf("expected 128-bit IncidentID suffix, got %q", snap.IncidentID)
	}
	if artAfter, ok := st.GetArtifact(rec.Artifact.ContentHash); !ok || artAfter.State != model.ArtifactDeprecated {
		t.Fatalf("expected artifact deprecated on SLA breach, got %+v", artAfter)
	}
}

func TestCycle13CollectorLRUAndNilBus(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	led := ledger.NewService(st, nil)
	rt := alias.NewRouter(st, nil)
	cfg := DefaultConfig()
	cfg.MinSamples = 2
	cfg.SLASuccessRate = 0.8
	col := NewCollector(cfg, st, led, rt, nil)
	col.SetMaxWindows(3)

	// 1. 无需 Sleep 验证 O(1) LRU 访问刷新与淘汰顺序
	for _, h := range []string{"k1", "k2", "k3"} {
		col.RecordExecution(context.Background(), "tool:lru@stable", "tool:lru", h, false, nil, runtime.ExecutionResult{Success: true})
	}
	// 访问 k1 使其成为 MRU，k2 变成 LRU
	col.RecordExecution(context.Background(), "tool:lru@stable", "tool:lru", "k1", false, nil, runtime.ExecutionResult{Success: true})
	col.RecordExecution(context.Background(), "tool:lru@stable", "tool:lru", "k4", false, nil, runtime.ExecutionResult{Success: true})
	col.mu.Lock()
	_, hasK1 := col.windows["k1"]
	_, hasK2 := col.windows["k2"]
	_, hasK4 := col.windows["k4"]
	col.mu.Unlock()
	if !hasK1 || hasK2 || !hasK4 {
		t.Fatalf("expected O(1) LRU to evict k2 and keep k1/k4, hasK1=%v hasK2=%v hasK4=%v", hasK1, hasK2, hasK4)
	}

	// 2. SetMaxWindows 缩容必须立即裁剪
	col.SetMaxWindows(2)
	col.mu.Lock()
	trimmedLen := len(col.windows)
	col.mu.Unlock()
	if trimmedLen != 2 {
		t.Fatalf("expected SetMaxWindows(2) immediate trim, got len=%d", trimmedLen)
	}

	// 3. bus == nil 时不得复位 degradedNotified
	art := v1.ToolArtifact{
		Name:            "tool:nilbus",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	rec, err := led.SeedActiveArtifact(art)
	if err != nil {
		t.Fatal(err)
	}
	failRes := runtime.ExecutionResult{Success: false, ErrorType: "Err", ErrorMessage: "boom"}
	col.RecordExecution(context.Background(), "tool:nilbus@stable", art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	col.RecordExecution(context.Background(), "tool:nilbus@stable", art.Name, rec.Artifact.ContentHash, false, nil, failRes)
	col.mu.Lock()
	ws := col.windows[rec.Artifact.ContentHash]
	notified := ws != nil && ws.degradedNotified
	col.mu.Unlock()
	if !notified {
		t.Fatalf("expected degradedNotified to stay true when c.bus == nil")
	}
}

func TestCollectorCandidatePromotionRollbackAndRedactionToggleCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	cfg := DefaultConfig()
	cfg.ProbationPromoteSuccesses = 2
	cfg.ProbationMaxConsecutiveErrors = 2
	col := NewCollector(cfg, st, led, rt, bus)

	// Toggle PII redaction
	if !col.PIIRedactionEnabled() {
		t.Fatal("expected PII redaction enabled by default")
	}
	col.SetPIIRedactionEnabled(false)
	if col.PIIRedactionEnabled() {
		t.Fatal("expected PII redaction disabled")
	}
	col.SetPIIRedactionEnabled(true)

	baseArt := v1.ToolArtifact{
		Name:            "tool:prob_cov",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	v1Rec, err := led.SeedActiveArtifact(baseArt)
	if err != nil {
		t.Fatal(err)
	}
	v2Art := baseArt
	v2Art.Payload.SourceCode = "def execute(p): return {'v': 2}"
	v2Rec, err := led.SeedActiveArtifact(v2Art)
	if err != nil {
		t.Fatal(err)
	}
	aliasURI := "tool:prob_cov@stable"
	_, _ = rt.BindDirect(aliasURI, baseArt.Name, v1Rec.Artifact.ContentHash, baseArt.SideEffectLevel)
	_, _ = rt.StartCandidateRollout(context.Background(), aliasURI, v2Rec.Artifact.ContentHash, false, 100)

	// 1. Candidate succeeds twice -> promoted to @stable primary
	col.RecordExecution(context.Background(), aliasURI, baseArt.Name, v2Rec.Artifact.ContentHash, true, nil, runtime.ExecutionResult{Success: true})
	col.RecordExecution(context.Background(), aliasURI, baseArt.Name, v2Rec.Artifact.ContentHash, true, nil, runtime.ExecutionResult{Success: true})
	if dec, err := rt.Resolve(aliasURI); err != nil || dec.TargetHash != v2Rec.Artifact.ContentHash || dec.Mode != model.RouteModeDirect {
		t.Fatalf("expected candidate promoted to direct primary, got dec=%+v err=%v", dec, err)
	}

	// 2. New candidate v3 crashes twice consecutively -> instant rollback & quarantined
	v3Art := baseArt
	v3Art.Payload.SourceCode = "def execute(p): return {'v': 3}"
	v3Rec, err := led.SeedActiveArtifact(v3Art)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rt.StartCandidateRollout(context.Background(), aliasURI, v3Rec.Artifact.ContentHash, false, 100)
	crashRes := runtime.ExecutionResult{
		Success:      false,
		ErrorType:    "RuntimeError",
		ErrorMessage: "instant crash",
		StackTrace:   "Authorization: Bearer abc+def/ghi=123",
		HTTPExchange: &v1.HTTPExchange{
			RequestURL:     "https://api.example.com/v1?api_key=secret123",
			RequestHeaders: map[string]string{"X-Api-Key": "topsecret"},
		},
	}
	col.RecordExecution(context.Background(), aliasURI, baseArt.Name, v3Rec.Artifact.ContentHash, true, map[string]any{"token": "tok123"}, crashRes)
	col.RecordExecution(context.Background(), aliasURI, baseArt.Name, v3Rec.Artifact.ContentHash, true, map[string]any{"token": "tok123"}, crashRes)
	if afterV3, _ := st.GetArtifact(v3Rec.Artifact.ContentHash); afterV3.State != model.ArtifactQuarantined {
		t.Fatalf("expected crashing candidate quarantined, got %q", afterV3.State)
	}
	if snap, ok := st.LatestSnapshotForHash(v3Rec.Artifact.ContentHash); !ok || strings.Contains(snap.StackTrace, "abc+def") || strings.Contains(snap.HTTPExchange.RequestHeaders["X-Api-Key"], "topsecret") {
		t.Fatalf("expected redacted snapshot on crash, ok=%v snap=%+v", ok, snap)
	}
}
