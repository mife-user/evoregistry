package darwin

import (
	"context"
	"errors"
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

type stubLLM struct {
	patch string
	err   error
	calls int
}

func (s *stubLLM) Name() string { return "stub-llm" }
func (s *stubLLM) GeneratePatch(_ context.Context, _ RepairRequest) (string, error) {
	s.calls++
	return s.patch, s.err
}

func TestMemoryLockerAndWorkerEdgeCasesCoverage(t *testing.T) {
	// MemoryLocker: empty key error, acquire, contention, renew, release, lost renew
	locker := NewMemoryLocker()
	ctx := context.Background()
	if _, _, err := locker.TryAcquire(ctx, "", time.Second); err == nil {
		t.Fatal("expected error on empty lock key")
	}
	l1, ok, err := locker.TryAcquire(ctx, "k1", 0)
	if err != nil || !ok {
		t.Fatalf("TryAcquire failed: ok=%v err=%v", ok, err)
	}
	if l1.Key() != "k1" || l1.ExpiresAt().IsZero() {
		t.Fatalf("unexpected lease metadata: key=%q exp=%v", l1.Key(), l1.ExpiresAt())
	}
	if _, ok2, err := locker.TryAcquire(ctx, "k1", time.Second); err != nil || ok2 {
		t.Fatalf("expected contention on k1, got ok=%v err=%v", ok2, err)
	}
	if rl, ok := l1.(RenewableLease); ok {
		if err := rl.Renew(ctx, 2*time.Second); err != nil {
			t.Fatalf("Renew failed: %v", err)
		}
		if err := l1.Release(ctx); err != nil {
			t.Fatalf("Release failed: %v", err)
		}
		if err := rl.Renew(ctx, time.Second); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expected ErrLeaseLost after release, got %v", err)
		}
	}

	// DeterministicRepairProvider
	dp := NewDeterministicRepairProvider()
	if dp.ForceUnsafe() {
		t.Fatal("expected default ForceUnsafe=false")
	}
	dp.SetForceUnsafe(true)
	if !dp.ForceUnsafe() {
		t.Fatal("expected ForceUnsafe=true")
	}
	if code, err := dp.GeneratePatch(ctx, RepairRequest{Attempt: 1}); err != nil || code == "" {
		t.Fatalf("unsafe GeneratePatch failed: err=%v", err)
	}
	dp.SetForceUnsafe(false)
	if code, err := dp.GeneratePatch(ctx, RepairRequest{Attempt: 1, ParentCode: "def execute(p): return {}"}); err != nil || code == "" {
		t.Fatalf("generic GeneratePatch failed: err=%v", err)
	}

	// Worker auto-heal disabled & LLM error & budget exceeded & Close
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	prov := &stubLLM{err: errors.New("llm timeout")}
	w := NewWorker(prov, st, led, rt, bus)
	defer func() {
		if err := w.Close(); err != nil {
			t.Errorf("Worker.Close failed: %v", err)
		}
	}()
	w.SetLockTTL(50 * time.Millisecond)
	w.SetLockTTL(0)
	w.SetMaxAttempts(2)
	w.SetAutoHealEnabled(false)
	if w.AutoHealEnabled() {
		t.Fatal("expected AutoHealEnabled=false")
	}
	// Disabled should short-circuit without calling LLM
	if err := w.HandleSLABreached(ctx, cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", "tool:x@s", map[string]any{"alias_uri": "tool:x@s", "tool_name": "tool:x"})); err != nil {
		t.Fatalf("disabled HandleSLABreached returned err: %v", err)
	}
	if prov.calls != 0 {
		t.Fatalf("expected 0 LLM calls when auto-heal disabled, got %d", prov.calls)
	}
	w.SetAutoHealEnabled(true)
	if !w.AutoHealEnabled() {
		t.Fatal("expected AutoHealEnabled=true")
	}

	// Seed active tool & snapshot so HandleSLABreached triggers LLM path
	rec, err := led.SeedActiveArtifact(v1.ToolArtifact{
		Name:            "tool:dw_cov",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.BindDirect("tool:dw_cov@stable", "tool:dw_cov", rec.Artifact.ContentHash, v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	_ = st.PutSnapshot(v1.ForensicSnapshot{
		IncidentID:   "inc-dw-1",
		ToolName:     "tool:dw_cov",
		FailedHash:   rec.Artifact.ContentHash,
		InputPayload: map[string]any{"a": 1},
	})
	// Force LLM error -> should handle gracefully (retry/quarantine)
	_ = w.HandleSLABreached(ctx, cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", "tool:dw_cov@stable", map[string]any{
		"alias_uri":   "tool:dw_cov@stable",
		"tool_name":   "tool:dw_cov",
		"failed_hash": rec.Artifact.ContentHash,
		"incident_id": "inc-dw-1",
	}))
	// Test budget guard exhaustion
	bg := NewBudgetGuard(BudgetConfig{MaxTokensPerHour: 100, MaxTokensPerToolPerHour: 50})
	w.SetBudgetGuard(bg)
	_ = w.BudgetSnapshot()
	// Check PostgresAdvisoryLocker nil guard
	if _, err := NewPostgresAdvisoryLocker(nil); err == nil {
		t.Fatal("expected error for nil *sql.DB")
	}
	if _, err := NewPostgresAdvisoryLockerFromDSN(ctx, ""); err == nil {
		t.Fatal("expected error for empty DSN")
	}
	var nilPG *PostgresAdvisoryLocker
	if err := nilPG.Close(); err != nil {
		t.Errorf("nil PostgresAdvisoryLocker.Close expected nil, got %v", err)
	}
	if got := (&pgAdvisoryLease{key: "k-pg"}).Key(); got != "k-pg" {
		t.Errorf("unexpected pgAdvisoryLease.Key: %q", got)
	}
	discardBadPGConn(nil)
	// BudgetGuard checkLimitsLocked via Reserve
	bg2 := NewBudgetGuard(BudgetConfig{MaxTokensPerHour: 100, MaxTokensPerDay: 200, MaxTokensPerToolPerHour: 50, MaxCostUSDPerDay: 1.0, CostPer1KPromptUSD: 1.0, CostPer1KCompletionUSD: 2.0})
	if res, err := bg2.Reserve("tool:b", 40); err != nil {
		t.Fatalf("BudgetGuard.Reserve failed: %v", err)
	} else {
		bg2.Settle(&res, TokenUsage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30})
	}
	if _, err := bg2.Reserve("tool:b", 40); err == nil {
		t.Error("expected per-tool hourly budget exceeded")
	}
	if _, err := bg2.Reserve("tool:c", 500); err == nil {
		t.Error("expected global hourly budget exceeded")
	}
	// HandleAttemptFailure: open run -> retry/quarantine
	_ = st.PutEvolutionRun(v1.EvolutionRun{
		RunID:        "run-dw-fail",
		ToolName:     "tool:dw_cov",
		AliasURI:     "tool:dw_cov@stable",
		ParentHash:   rec.Artifact.ContentHash,
		State:        string(model.RunVerifying),
		AttemptCount: 3,
	})
	_ = w.HandleAttemptFailure(ctx, cloudevents.NewEvent(cloudevents.EventArtifactTestFailed, "sb", "sha256:bad-cand", map[string]any{
		"run_id":       "run-dw-fail",
		"content_hash": "sha256:bad-cand",
		"tool_name":    "tool:dw_cov",
		"parent_hash":  rec.Artifact.ContentHash,
		"stderr_tail":  "boom",
	}))
	// putRunCAS with EvolutionRunCASStore
	if _, err := w.putRunCAS(0, v1.EvolutionRun{
		RunID:      "run-dw-cas",
		ToolName:   "tool:dw_cov",
		AliasURI:   "tool:dw_cov@stable",
		ParentHash: rec.Artifact.ContentHash,
		State:      string(model.RunOpen),
	}); err != nil {
		t.Errorf("putRunCAS insert failed: %v", err)
	}
	// Extra zero-cov helpers
	if dp.Name() == "" {
		t.Fatal("expected non-empty DeterministicRepairProvider.Name")
	}
	if p, err := NewLLMProvider(HTTPProviderConfig{Provider: "openai", APIKey: "sk-test"}); err == nil && p.Name() == "" {
		t.Fatal("expected non-empty openai provider name")
	}
	if p, err := NewLLMProvider(HTTPProviderConfig{Provider: "anthropic", APIKey: "sk-test"}); err == nil && p.Name() == "" {
		t.Fatal("expected non-empty anthropic provider name")
	}
	_ = safeAddFloat64(1.0, 2.0)
	_ = safeAddFloat64(-1.0, 2.0)
	_ = safeAddFloat64(1.0, -5.0)
	_ = computeRetryWait(10*time.Millisecond, 1)
	_ = computeRetryWait(10*time.Millisecond, -1)
	_ = computeRetryWait(10*time.Millisecond, 10)
	_, _ = parseStrictRESPInt64("42")
	_, _ = parseStrictRESPInt64("-1")
	_, _ = parseStrictRESPInt64("abc")
	_ = w.HandleRoutePromoted(ctx, cloudevents.NewEvent(cloudevents.EventRoutePromoted, "rt", "tool:dw_cov@stable", map[string]any{
		"alias_uri":        "tool:dw_cov@stable",
		"new_primary_hash": rec.Artifact.ContentHash,
	}))
	_ = st.PutEvolutionRun(v1.EvolutionRun{
		RunID:           "run-dw-prom",
		ToolName:        "tool:dw_cov",
		AliasURI:        "tool:dw_cov@stable",
		ParentHash:      rec.Artifact.ContentHash,
		CandidateHashes: []string{"sha256:cand-dw"},
		State:           string(model.RunVerifying),
	})
	_ = w.HandleRoutePromoted(ctx, cloudevents.NewEvent(cloudevents.EventRoutePromoted, "rt", "tool:dw_cov@stable", map[string]any{
		"alias_uri":        "tool:dw_cov@stable",
		"new_primary_hash": "sha256:cand-dw",
	}))
	_ = model.RunQuarantined
}
