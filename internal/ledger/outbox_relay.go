package ledger

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/store"
)

const (
	defaultOutboxPollInterval = 500 * time.Millisecond
	defaultOutboxBaseBackoff  = 200 * time.Millisecond
	defaultOutboxMaxBackoff   = 30 * time.Second
	defaultOutboxMaxRetries   = 5
	defaultOutboxClaimTTL     = 30 * time.Second
)

// OutboxRelayConfig 配置 Transactional Outbox 后台补偿协程与指数退避策略。
type OutboxRelayConfig struct {
	PollInterval time.Duration
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
	MaxRetries   int
	Now          func() time.Time
}

// DefaultOutboxRelayConfig 返回默认 Outbox 后台补偿参数。
func DefaultOutboxRelayConfig() OutboxRelayConfig {
	return OutboxRelayConfig{
		PollInterval: defaultOutboxPollInterval,
		BaseBackoff:  defaultOutboxBaseBackoff,
		MaxBackoff:   defaultOutboxMaxBackoff,
		MaxRetries:   defaultOutboxMaxRetries,
	}
}

func normalizeOutboxConfig(cfg OutboxRelayConfig) OutboxRelayConfig {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultOutboxPollInterval
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = defaultOutboxBaseBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultOutboxMaxBackoff
	}
	if cfg.MaxBackoff < cfg.BaseBackoff {
		cfg.MaxBackoff = cfg.BaseBackoff
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = defaultOutboxMaxRetries
	}
	return cfg
}

// OutboxRelayStats 汇总 Outbox 中继在当前进程生命周期内的投递计数与队列积压画像。
type OutboxRelayStats struct {
	DispatchedTotal int64 `json:"dispatched_total"`
	FailedTotal     int64 `json:"failed_total"`
	DeadLetterTotal int64 `json:"dead_letter_total"`
	PendingCount    int   `json:"pending_count"`
	DeadLetterCount int   `json:"dead_letter_count"`
}

// OutboxRelay 周期性扫描持久化 Outbox 中的 pending 记录并投递至 EventBus，
// 在进程重启恢复与下游瞬时异常时提供指数退避重试与死信队列隔离能力。
// 约束：EventBus 订阅者回调不得在同线程/同协程内同步反向调用 Sweep。
type OutboxRelay struct {
	store store.Store
	bus   events.EventBus
	cfg   OutboxRelayConfig

	sweepMu sync.Mutex

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}

	dispatchedTotal atomic.Int64
	failedTotal     atomic.Int64
	deadLetterTotal atomic.Int64
}

// NewOutboxRelay 创建 Outbox 补偿中继实例。
func NewOutboxRelay(st store.Store, bus events.EventBus, cfg OutboxRelayConfig) *OutboxRelay {
	return &OutboxRelay{
		store: st,
		bus:   bus,
		cfg:   normalizeOutboxConfig(cfg),
	}
}

func (r *OutboxRelay) nowUTC() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// Running 返回后台补偿协程当前是否处于运行状态。
func (r *OutboxRelay) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// Start 幂等启动后台补偿协程；在后台协程内首帧完成崩溃重启遗留事件的同步补偿扫描。
func (r *OutboxRelay) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	initialReady := make(chan struct{})
	r.running = true
	r.cancel = cancel
	r.done = done
	r.mu.Unlock()

	go func() {
		defer close(done)
		r.Sweep(runCtx)
		close(initialReady)

		ticker := time.NewTicker(r.cfg.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				r.Sweep(runCtx)
			}
		}
	}()

	select {
	case <-initialReady:
	case <-runCtx.Done():
	}
}

// Stop 优雅停止后台补偿协程；仅在协程彻底退出后清理运行句柄，防止超时后重入导致协程泄漏。
func (r *OutboxRelay) Stop(ctx context.Context) error {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return nil
	}
	cancel := r.cancel
	done := r.done
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		if ctx == nil {
			<-done
		} else {
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}

	r.mu.Lock()
	if r.done == done {
		r.running = false
		r.cancel = nil
		r.done = nil
	}
	r.mu.Unlock()
	return nil
}

// Sweep 扫描当前到期可投递的 pending Outbox 记录并按指数退避策略更新状态。
func (r *OutboxRelay) Sweep(ctx context.Context) (dispatched, failed, deadLettered int) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r.store == nil || r.bus == nil {
		return 0, 0, 0
	}

	r.sweepMu.Lock()
	defer r.sweepMu.Unlock()

	if ctx.Err() != nil {
		return 0, 0, 0
	}

	now := r.nowUTC()
	pending := r.store.ListPendingOutbox(now)
	fs, hasFenced := r.store.(store.OutboxFencedStore)
	for _, rec := range pending {
		if ctx.Err() != nil {
			break
		}
		var owner string
		if hasFenced {
			owner = newLeaseOwnerToken()
			if !fs.TryClaimOutboxOwned(rec.Event.ID, owner, defaultOutboxClaimTTL) {
				continue
			}
		} else if !r.store.TryClaimOutbox(rec.Event.ID, defaultOutboxClaimTTL) {
			continue
		}
		ok, dead := r.deliverOne(ctx, rec, owner)
		if hasFenced {
			fs.ReleaseOutboxClaimOwned(rec.Event.ID, owner)
		} else {
			r.store.ReleaseOutboxClaim(rec.Event.ID)
		}
		if ctx.Err() != nil && !ok && !dead {
			break
		}
		if ok {
			dispatched++
		} else if ctx.Err() == nil {
			failed++
			if dead {
				deadLettered++
			}
		}
	}
	return dispatched, failed, deadLettered
}

// ReplayEvent 针对单个 dead_letter 事件执行定向重入与投递，避免对其他到期记录产生连带副作用。
func (r *OutboxRelay) ReplayEvent(ctx context.Context, eventID string) (store.OutboxRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r.store == nil {
		return store.OutboxRecord{}, fmt.Errorf("outbox store unavailable")
	}
	rec, err := r.store.RequeueDeadLetter(eventID)
	if err != nil {
		return store.OutboxRecord{}, err
	}
	if r.bus == nil {
		return rec, nil
	}
	var owner string
	fs, hasFenced := r.store.(store.OutboxFencedStore)
	if hasFenced {
		owner = newLeaseOwnerToken()
		if !fs.TryClaimOutboxOwned(eventID, owner, defaultOutboxClaimTTL) {
			return store.OutboxRecord{}, fmt.Errorf("outbox event %s is currently in-flight", eventID)
		}
		defer fs.ReleaseOutboxClaimOwned(eventID, owner)
	} else {
		if !r.store.TryClaimOutbox(eventID, defaultOutboxClaimTTL) {
			return store.OutboxRecord{}, fmt.Errorf("outbox event %s is currently in-flight", eventID)
		}
		defer r.store.ReleaseOutboxClaim(eventID)
	}

	if pubErr := r.bus.Publish(ctx, rec.Event); pubErr == nil {
		if markErr := r.store.MarkOutboxDispatched(rec.Event.ID); markErr != nil {
			return store.OutboxRecord{}, markErr
		}
		r.dispatchedTotal.Add(1)
		updated, _ := r.store.GetOutbox(eventID)
		return updated, nil
	} else {
		if ctx.Err() != nil {
			updated, _ := r.store.GetOutbox(eventID)
			return updated, ctx.Err()
		}
		delay := computeOutboxBackoff(r.cfg.BaseBackoff, r.cfg.MaxBackoff, rec.RetryCount)
		var updated store.OutboxRecord
		var recErr error
		if hasFenced && owner != "" {
			updated, recErr = fs.RecordOutboxFailureOwned(rec.Event.ID, owner, pubErr.Error(), r.nowUTC().Add(delay), r.cfg.MaxRetries)
		} else {
			updated, recErr = r.store.RecordOutboxFailure(rec.Event.ID, pubErr.Error(), r.nowUTC().Add(delay), r.cfg.MaxRetries)
		}
		if recErr == nil {
			r.failedTotal.Add(1)
			if updated.Status == store.OutboxStatusDeadLetter {
				r.deadLetterTotal.Add(1)
			}
		} else if errors.Is(recErr, store.ErrOutboxLeaseLost) {
			return store.OutboxRecord{}, recErr
		}
		return updated, pubErr
	}
}

func (r *OutboxRelay) deliverOne(ctx context.Context, rec store.OutboxRecord, owner string) (dispatched bool, deadLettered bool) {
	err := r.bus.Publish(ctx, rec.Event)
	if err == nil {
		if markErr := r.store.MarkOutboxDispatched(rec.Event.ID); markErr == nil {
			r.dispatchedTotal.Add(1)
			return true, false
		}
		return false, false
	}
	if ctx.Err() != nil {
		return false, false
	}
	delay := computeOutboxBackoff(r.cfg.BaseBackoff, r.cfg.MaxBackoff, rec.RetryCount)
	var updated store.OutboxRecord
	var recErr error
	if fs, hasFenced := r.store.(store.OutboxFencedStore); hasFenced && owner != "" {
		updated, recErr = fs.RecordOutboxFailureOwned(rec.Event.ID, owner, err.Error(), r.nowUTC().Add(delay), r.cfg.MaxRetries)
	} else {
		updated, recErr = r.store.RecordOutboxFailure(rec.Event.ID, err.Error(), r.nowUTC().Add(delay), r.cfg.MaxRetries)
	}
	if recErr != nil {
		return false, false
	}
	r.failedTotal.Add(1)
	if updated.Status == store.OutboxStatusDeadLetter {
		r.deadLetterTotal.Add(1)
		return false, true
	}
	return false, false
}

// Stats 返回 Outbox 中继投递统计与当前队列积压状况。
func (r *OutboxRelay) Stats() OutboxRelayStats {
	stats := OutboxRelayStats{
		DispatchedTotal: r.dispatchedTotal.Load(),
		FailedTotal:     r.failedTotal.Load(),
		DeadLetterTotal: r.deadLetterTotal.Load(),
	}
	if r.store == nil {
		return stats
	}
	for _, rec := range r.store.ListOutbox() {
		switch rec.Status {
		case store.OutboxStatusPending:
			stats.PendingCount++
		case store.OutboxStatusDeadLetter:
			stats.DeadLetterCount++
		}
	}
	return stats
}

func computeOutboxBackoff(base, maxBackoff time.Duration, retryCount int) time.Duration {
	if retryCount < 0 {
		retryCount = 0
	}
	if retryCount > 20 {
		retryCount = 20
	}
	delay := base
	for i := 0; i < retryCount; i++ {
		if delay >= maxBackoff/2 {
			return maxBackoff
		}
		delay *= 2
	}
	if delay > maxBackoff {
		return maxBackoff
	}
	return delay
}
