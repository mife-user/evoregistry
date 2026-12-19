package telemetry

import (
	"context"
	"errors"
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
