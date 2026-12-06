package ledger

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type controllableBus struct {
	mu      sync.Mutex
	failErr error
	events  []cloudevents.Event
}

func (b *controllableBus) SetError(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failErr = err
}

func (b *controllableBus) Publish(_ context.Context, evt cloudevents.Event) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failErr != nil {
		return b.failErr
	}
	b.events = append(b.events, evt)
	return nil
}

func (b *controllableBus) Subscribe(_ string, _ events.HandlerFunc) {}

func (b *controllableBus) RecentEvents(_ int) []cloudevents.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]cloudevents.Event(nil), b.events...)
}

func TestOutboxRelayExponentialBackoffAndDeadLetterRequeue(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "outbox.wal.jsonl")
	st, err := store.NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	bus := &controllableBus{}
	bus.SetError(errors.New("downstream bus unavailable"))

	led := NewService(st, bus)
	rec, err := led.SubmitArtifact(context.Background(), v1.ToolArtifact{
		Name:      "tool:outbox_backoff",
		ActorRole: v1.ActorHuman,
		Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}, "run-backoff")
	if err != nil {
		t.Fatalf("SubmitArtifact should persist state even if bus fails: %v", err)
	}
	if rec.State != model.ArtifactPendingAudit {
		t.Fatalf("expected pending_audit state, got %s", rec.State)
	}

	outboxList := st.ListOutbox()
	if len(outboxList) != 1 || outboxList[0].Status != store.OutboxStatusPending || outboxList[0].RetryCount != 1 {
		t.Fatalf("expected 1 pending outbox with retry_count=1, got %+v", outboxList)
	}
	evtID := outboxList[0].Event.ID
	if outboxList[0].NextAttemptAt == nil {
		t.Fatal("expected NextAttemptAt to be set after initial bus publish failure")
	}

	now := outboxList[0].NextAttemptAt.Add(-50 * time.Millisecond)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		defer nowMu.Unlock()
		now = now.Add(d)
	}

	relay := NewOutboxRelay(st, bus, OutboxRelayConfig{
		PollInterval: 50 * time.Millisecond,
		BaseBackoff:  100 * time.Millisecond,
		MaxBackoff:   1 * time.Second,
		MaxRetries:   3,
		Now:          clock,
	})

	// 1. NextAttemptAt 尚未到达，Sweep 应跳过，不提前消费重试配额
	d, f, dl := relay.Sweep(context.Background())
	if d != 0 || f != 0 || dl != 0 {
		t.Fatalf("expected no-op sweep before backoff deadline, got d=%d f=%d dl=%d", d, f, dl)
	}

	// 2. 推进至第 2 次重试到期（RetryCount 1 -> 2，仍为 pending）
	advance(1 * time.Second)
	d, f, dl = relay.Sweep(context.Background())
	if d != 0 || f != 1 || dl != 0 {
		t.Fatalf("expected 1 retry failure on 2nd attempt, got d=%d f=%d dl=%d", d, f, dl)
	}
	ob2, _ := st.GetOutbox(evtID)
	if ob2.Status != store.OutboxStatusPending || ob2.RetryCount != 2 || ob2.NextAttemptAt == nil {
		t.Fatalf("unexpected outbox after 2nd failure: %+v", ob2)
	}
	// 验证指数退避窗口为 100ms * 2^(1) = 200ms（在 150ms 时不应触发）
	advance(150 * time.Millisecond)
	if d, f, dl := relay.Sweep(context.Background()); d != 0 || f != 0 || dl != 0 {
		t.Fatalf("expected backoff gate at 150ms (<200ms), got d=%d f=%d dl=%d", d, f, dl)
	}

	// 3. 推进超过 200ms 后第 3 次失败 -> 达到 MaxRetries=3，转入 dead_letter
	advance(100 * time.Millisecond)
	d, f, dl = relay.Sweep(context.Background())
	if d != 0 || f != 1 || dl != 1 {
		t.Fatalf("expected dead-letter on 3rd failure, got d=%d f=%d dl=%d", d, f, dl)
	}
	obDL, _ := st.GetOutbox(evtID)
	if obDL.Status != store.OutboxStatusDeadLetter || obDL.RetryCount != 3 || obDL.NextAttemptAt != nil {
		t.Fatalf("expected dead_letter state, got %+v", obDL)
	}

	// 4. WAL 重启恢复仍保持 dead_letter；恢复总线后调用 RequeueDeadLetter 重入并成功派发
	stReloaded, err := store.NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	reloadedOb, ok := stReloaded.GetOutbox(evtID)
	if !ok || reloadedOb.Status != store.OutboxStatusDeadLetter || reloadedOb.RetryCount != 3 {
		t.Fatalf("expected dead_letter preserved after WAL reload, got ok=%v ob=%+v", ok, reloadedOb)
	}

	bus.SetError(nil)
	if _, err := stReloaded.RequeueDeadLetter(evtID); err != nil {
		t.Fatalf("RequeueDeadLetter failed: %v", err)
	}
	relayReloaded := NewOutboxRelay(stReloaded, bus, OutboxRelayConfig{
		BaseBackoff: 100 * time.Millisecond,
		MaxBackoff:  1 * time.Second,
		MaxRetries:  3,
		Now:         clock,
	})
	d, f, dl = relayReloaded.Sweep(context.Background())
	if d != 1 || f != 0 || dl != 0 {
		t.Fatalf("expected requeued dead-letter event to dispatch cleanly, got d=%d f=%d dl=%d", d, f, dl)
	}
	finalOb, _ := stReloaded.GetOutbox(evtID)
	if finalOb.Status != store.OutboxStatusDispatched {
		t.Fatalf("expected dispatched after requeue sweep, got %+v", finalOb)
	}
}

func TestOutboxRelayCanceledContextDoesNotIncrementRetries(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := &controllableBus{}
	led := NewService(st, nil) // 提交时不立即派发，保留 pending outbox
	_, err = led.SubmitArtifact(context.Background(), v1.ToolArtifact{
		Name:      "tool:cancel_guard",
		ActorRole: v1.ActorHuman,
		Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	evtID := st.ListOutbox()[0].Event.ID

	cancelCtx, cancel := context.WithCancel(context.Background())
	bus.SetError(context.Canceled)
	cancel()

	relay := NewOutboxRelay(st, bus, DefaultOutboxRelayConfig())
	d, f, dl := relay.Sweep(cancelCtx)
	if d != 0 || f != 0 || dl != 0 {
		t.Fatalf("expected canceled sweep to abort without counting failure, got d=%d f=%d dl=%d", d, f, dl)
	}
	ob, _ := st.GetOutbox(evtID)
	if ob.RetryCount != 0 || ob.Status != store.OutboxStatusPending {
		t.Fatalf("expected retry_count=0 and pending after canceled sweep, got %+v", ob)
	}
}

func TestOutboxRelayConcurrentStartSweepStopRace(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	bus := events.NewMemoryBus(64)
	bus.Subscribe(cloudevents.EventArtifactDraftCreated, func(_ context.Context, _ cloudevents.Event) error {
		if calls.Add(1) <= 2 {
			return fmt.Errorf("transient error")
		}
		return nil
	})

	led := NewService(st, bus)
	for i := 0; i < 4; i++ {
		_, err := led.SubmitArtifact(context.Background(), v1.ToolArtifact{
			Name:      fmt.Sprintf("tool:race_%d", i),
			ActorRole: v1.ActorHuman,
			Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: fmt.Sprintf("def execute(p): return {'i': %d}", i)},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
	}

	relay := NewOutboxRelay(st, bus, OutboxRelayConfig{
		PollInterval: 10 * time.Millisecond,
		BaseBackoff:  10 * time.Millisecond,
		MaxBackoff:   50 * time.Millisecond,
		MaxRetries:   5,
	})
	relay.Start(context.Background())
	// 幂等二次 Start 不得创建第二个协程
	relay.Start(context.Background())

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				relay.Sweep(context.Background())
				_ = relay.Stats()
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if relay.Stats().PendingCount == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pending := relay.Stats().PendingCount; pending != 0 {
		t.Fatalf("expected all outbox records dispatched, still pending=%d", pending)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := relay.Stop(stopCtx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
}

func TestOutboxRelayServiceConfigConsistencyAndLiveSubmitRace(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := &controllableBus{}
	bus.SetError(errors.New("immediate fail"))

	// 验证 NewServiceWithConfig 严格遵守 MaxRetries=1 边界
	cfg := OutboxRelayConfig{
		PollInterval: 10 * time.Millisecond,
		BaseBackoff:  50 * time.Millisecond,
		MaxBackoff:   200 * time.Millisecond,
		MaxRetries:   1,
	}
	led := NewServiceWithConfig(st, bus, cfg)
	if _, err := led.SubmitArtifact(context.Background(), v1.ToolArtifact{
		Name:      "tool:max_retry_1",
		ActorRole: v1.ActorHuman,
		Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}, ""); err != nil {
		t.Fatal(err)
	}
	ob := st.ListOutbox()[0]
	if ob.Status != store.OutboxStatusDeadLetter || ob.RetryCount != 1 {
		t.Fatalf("expected immediate dead_letter when MaxRetries=1, got %+v", ob)
	}

	// 验证运行中并发 SubmitArtifact 与后台 Sweep 无双发（每条事件仅精确投递 1 次）
	st2, _ := store.NewMemoryWALStore("")
	var mu sync.Mutex
	counts := make(map[string]int)
	bus2 := events.NewMemoryBus(256)
	bus2.Subscribe(cloudevents.EventArtifactDraftCreated, func(_ context.Context, evt cloudevents.Event) error {
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		counts[evt.ID]++
		mu.Unlock()
		return nil
	})
	relay := NewOutboxRelay(st2, bus2, OutboxRelayConfig{
		PollInterval: 2 * time.Millisecond,
		BaseBackoff:  10 * time.Millisecond,
		MaxBackoff:   50 * time.Millisecond,
		MaxRetries:   5,
	})
	relay.Start(context.Background())
	defer relay.Stop(context.Background())

	led2 := NewServiceWithConfig(st2, bus2, cfg)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := led2.SubmitArtifact(context.Background(), v1.ToolArtifact{
				Name:      fmt.Sprintf("tool:concurrent_%d", idx),
				ActorRole: v1.ActorHuman,
				Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: fmt.Sprintf("def execute(p): return {'i': %d}", idx)},
			}, "")
			if err != nil {
				t.Errorf("concurrent SubmitArtifact failed: %v", err)
			}
		}(i)
	}
	wg.Wait()

	mu.Lock()
	for id, c := range counts {
		if c != 1 {
			t.Errorf("event %s delivered %d times, expected exactly 1", id, c)
		}
	}
	if len(counts) != 8 {
		t.Errorf("expected 8 unique events delivered, got %d", len(counts))
	}
	mu.Unlock()
}

func TestOutboxRelayStopTimeoutPreservesStateAndRestartWorks(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	bus := events.NewMemoryBus(16)
	bus.Subscribe(cloudevents.EventArtifactDraftCreated, func(_ context.Context, _ cloudevents.Event) error {
		close(started)
		<-release
		return nil
	})

	led := NewService(st, nil)
	_, err = led.SubmitArtifact(context.Background(), v1.ToolArtifact{
		Name:      "tool:slow_stop",
		ActorRole: v1.ActorHuman,
		Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	relay := NewOutboxRelay(st, bus, OutboxRelayConfig{
		PollInterval: 20 * time.Millisecond,
		BaseBackoff:  20 * time.Millisecond,
		MaxBackoff:   100 * time.Millisecond,
		MaxRetries:   3,
	})
	go relay.Start(context.Background())
	<-started

	shortCtx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if err := relay.Stop(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected Stop to return DeadlineExceeded while handler blocked, got %v", err)
	}
	if !relay.Running() {
		t.Fatal("expected relay.Running() to remain true after timed-out Stop")
	}

	close(release)
	stopCtx, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := relay.Stop(stopCtx); err != nil {
		t.Fatalf("second Stop after handler release failed: %v", err)
	}
	if relay.Running() {
		t.Fatal("expected relay.Running() == false after clean Stop")
	}

	// Stop 后重新 Start 必须正常工作
	relay.Start(context.Background())
	if !relay.Running() {
		t.Fatal("expected relay.Running() == true after restart")
	}
	_ = relay.Stop(context.Background())
}

