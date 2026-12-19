package darwin

import (
	"context"
	"errors"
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

type slowPatchProvider struct {
	delay time.Duration
	fail  bool
	calls atomic.Int32
}

func (p *slowPatchProvider) Name() string { return "slow-patch-provider" }

func (p *slowPatchProvider) GeneratePatch(ctx context.Context, _ RepairRequest) (string, error) {
	p.calls.Add(1)
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if p.fail {
		return "", errors.New("synthetic llm failure")
	}
	return "def execute(p): return {'ok': True}", nil
}

type failingArtifactStore struct {
	*store.MemoryWALStore
	failPut atomic.Bool
}

func (s *failingArtifactStore) PutArtifact(rec store.ArtifactRecord, outbox *cloudevents.Event) error {
	if s.failPut.Load() {
		return errors.New("injected disk full on SubmitArtifact")
	}
	return s.MemoryWALStore.PutArtifact(rec, outbox)
}

func (s *failingArtifactStore) PutArtifactWithOutboxClaim(rec store.ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if s.failPut.Load() {
		return errors.New("injected disk full on SubmitArtifact")
	}
	return s.MemoryWALStore.PutArtifactWithOutboxClaim(rec, outbox, ownerToken, ttl)
}

func TestH306DarwinWorkerLeaseRenewCASSubmitRollbackAndIterativeRetry(t *testing.T) {
	baseSt, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	st := &failingArtifactStore{MemoryWALStore: baseSt}
	bus := events.NewMemoryBus(64)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)

	parentArt := v1.ToolArtifact{
		Name:            "tool:h306_worker",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	parentRec, err := led.SeedActiveArtifact(parentArt)
	if err != nil {
		t.Fatal(err)
	}
	aliasURI := "tool:h306_worker@stable"
	_, _ = rt.BindDirect(aliasURI, parentArt.Name, parentRec.Artifact.ContentHash, parentArt.SideEffectLevel)

	// 1. 短 TTL (90ms) + 慢 LLM (220ms) 验证后台自动续租生效，期间并发请求仍被锁互斥拦截
	slowProv := &slowPatchProvider{delay: 220 * time.Millisecond}
	locker := NewMemoryLocker()
	w := NewWorker(slowProv, st, led, rt, bus)
	w.SetLocker(locker)
	w.SetLockTTL(90 * time.Millisecond)
	defer func() { _ = w.Close() }()

	evt := cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", parentRec.Artifact.ContentHash, map[string]any{
		"tool_name":       parentArt.Name,
		"alias_uri":       aliasURI,
		"failed_hash":     parentRec.Artifact.ContentHash,
		"error_signature": "sig-renew",
		"snapshot_id":     "snap-renew",
	})
	done := make(chan error, 1)
	go func() { done <- w.HandleSLABreached(context.Background(), evt) }()
	time.Sleep(150 * time.Millisecond) // 已超过初始 90ms TTL，但应已续租
	_, acq, lErr := locker.TryAcquire(context.Background(), parentArt.Name+"|"+parentRec.Artifact.ContentHash+"|sig-renew", time.Second)
	if lErr != nil || acq {
		t.Fatalf("expected lock still held via background renewal past initial TTL, acq=%v err=%v", acq, lErr)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleSLABreached failed: %v", err)
	}
	runs := st.ListEvolutionRuns()
	if len(runs) != 1 || len(runs[0].RunID) != len("run-")+32 {
		t.Fatalf("expected 128-bit RunID (32 hex chars), got %+v", runs)
	}

	// 2. SubmitArtifact 失败时工单不得卡死在 verifying，必须回滚并释放租约
	st.failPut.Store(true)
	rollbackEvt := cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", parentRec.Artifact.ContentHash, map[string]any{
		"tool_name":       parentArt.Name,
		"alias_uri":       aliasURI,
		"failed_hash":     parentRec.Artifact.ContentHash,
		"error_signature": "sig-submit-fail",
		"snapshot_id":     "snap-sf",
	})
	if err := w.HandleSLABreached(context.Background(), rollbackEvt); err == nil {
		t.Fatal("expected SubmitArtifact failure propagated")
	}
	st.failPut.Store(false)
	for _, r := range st.ListEvolutionRuns() {
		if r.LockKey == parentArt.Name+"|"+parentRec.Artifact.ContentHash+"|sig-submit-fail" {
			if r.State == string(model.RunVerifying) {
				t.Fatalf("expected run rolled back from verifying on SubmitArtifact error, got %+v", r)
			}
		}
	}

	// 3. 大次数 MaxAttempts=50 连续 LLM 失败以非递归 for 循环稳定收敛至 quarantined
	failProv := &slowPatchProvider{fail: true}
	wIter := NewWorker(failProv, st, led, rt, bus)
	wIter.SetMaxAttempts(50)
	defer func() { _ = wIter.Close() }()
	iterEvt := cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", parentRec.Artifact.ContentHash, map[string]any{
		"tool_name":       parentArt.Name,
		"alias_uri":       aliasURI,
		"failed_hash":     parentRec.Artifact.ContentHash,
		"error_signature": "sig-iter-50",
		"snapshot_id":     "snap-iter",
	})
	if err := wIter.HandleSLABreached(context.Background(), iterEvt); err != nil {
		t.Fatalf("iterative 50-attempt retry failed: %v", err)
	}
	if failProv.calls.Load() != 50 {
		t.Fatalf("expected exactly 50 iterative LLM attempts, got %d", failProv.calls.Load())
	}
	foundQ := false
	for _, r := range st.ListEvolutionRuns() {
		if r.LockKey == parentArt.Name+"|"+parentRec.Artifact.ContentHash+"|sig-iter-50" {
			if r.State == string(model.RunQuarantined) && r.AttemptCount == 50 {
				foundQ = true
			}
		}
	}
	if !foundQ {
		t.Fatal("expected 50-attempt run quarantined cleanly")
	}
}

type failingRenewLocker struct {
	canceled atomic.Bool
}

type failingRenewLease struct {
	parent *failingRenewLocker
	key    string
}

func (l *failingRenewLocker) TryAcquire(_ context.Context, key string, _ time.Duration) (LockLease, bool, error) {
	return &failingRenewLease{parent: l, key: key}, true, nil
}
func (l *failingRenewLease) Key() string          { return l.key }
func (l *failingRenewLease) ExpiresAt() time.Time { return time.Now().UTC().Add(time.Minute) }
func (l *failingRenewLease) Release(context.Context) error {
	return nil
}
func (l *failingRenewLease) Renew(context.Context, time.Duration) error {
	return ErrLeaseLost
}

type ctxWatchProvider struct {
	sawCancel atomic.Bool
}

func (p *ctxWatchProvider) Name() string { return "ctx-watch-provider" }
func (p *ctxWatchProvider) GeneratePatch(ctx context.Context, _ RepairRequest) (string, error) {
	<-ctx.Done()
	p.sawCancel.Store(true)
	return "", ctx.Err()
}

type duplicateCodeProvider struct {
	calls atomic.Int32
}

func (p *duplicateCodeProvider) Name() string { return "dup-code-provider" }
func (p *duplicateCodeProvider) GeneratePatch(_ context.Context, _ RepairRequest) (string, error) {
	p.calls.Add(1)
	return "def execute(p): return {}", nil // 与父版本完全相同，触发 ErrArtifactAlreadyExists
}

func TestH306ReviewFixesLeaseLossCancelsAndDuplicatePatchRetries(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(64)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)

	parentArt := v1.ToolArtifact{
		Name:            "tool:h306_rev",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	parentRec, err := led.SeedActiveArtifact(parentArt)
	if err != nil {
		t.Fatal(err)
	}
	aliasURI := "tool:h306_rev@stable"
	_, _ = rt.BindDirect(aliasURI, parentArt.Name, parentRec.Artifact.ContentHash, parentArt.SideEffectLevel)

	// 1. Renew 返回 ErrLeaseLost 时必须立即取消在途 attempt ctx
	watchProv := &ctxWatchProvider{}
	w1 := NewWorker(watchProv, st, led, rt, bus)
	w1.SetLocker(&failingRenewLocker{})
	w1.SetLockTTL(60 * time.Millisecond)
	defer func() { _ = w1.Close() }()
	err = w1.HandleSLABreached(context.Background(), cloudevents.NewEvent(
		cloudevents.EventTelemetrySLABreached, "tel", parentRec.Artifact.ContentHash, map[string]any{
			"tool_name": parentArt.Name, "alias_uri": aliasURI, "failed_hash": parentRec.Artifact.ContentHash,
			"error_signature": "sig-lost", "snapshot_id": "snap-lost",
		},
	))
	if !errors.Is(err, context.Canceled) || !watchProv.sawCancel.Load() {
		t.Fatalf("expected attempt canceled on ErrLeaseLost, err=%v sawCancel=%v", err, watchProv.sawCancel.Load())
	}

	// 2. LLM 重复生成与父版本相同代码（ErrArtifactAlreadyExists）必须推进重试直至 quarantined
	dupProv := &duplicateCodeProvider{}
	w2 := NewWorker(dupProv, st, led, rt, bus)
	w2.SetMaxAttempts(3)
	defer func() { _ = w2.Close() }()
	if err := w2.HandleSLABreached(context.Background(), cloudevents.NewEvent(
		cloudevents.EventTelemetrySLABreached, "tel", parentRec.Artifact.ContentHash, map[string]any{
			"tool_name": parentArt.Name, "alias_uri": aliasURI, "failed_hash": parentRec.Artifact.ContentHash,
			"error_signature": "sig-dup", "snapshot_id": "snap-dup",
		},
	)); err != nil {
		t.Fatalf("expected duplicate patch loop to quarantine cleanly, got %v", err)
	}
	if dupProv.calls.Load() != 3 {
		t.Fatalf("expected 3 retry calls on ErrArtifactAlreadyExists, got %d", dupProv.calls.Load())
	}
	foundQ := false
	for _, r := range st.ListEvolutionRuns() {
		if r.LockKey == parentArt.Name+"|"+parentRec.Artifact.ContentHash+"|sig-dup" && r.State == string(model.RunQuarantined) {
			foundQ = true
		}
	}
	if !foundQ {
		t.Fatal("expected run quarantined after 3 duplicate patches")
	}
}
