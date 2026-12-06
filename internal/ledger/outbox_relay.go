package ledger

import (
	"context"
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

// OutboxRelayStats 汇总 Outbox 中继投递计数与当前队列积压画像。
type OutboxRelayStats struct {
	DispatchedTotal int64 `json:"dispatched_total"`
	FailedTotal     int64 `json:"failed_total"`
	DeadLetterTotal int64 `json:"dead_letter_total"`
	PendingCount    int   `json:"pending_count"`
	DeadLetterCount int   `json:"dead_letter_count"`
}

// OutboxRelay 周期性扫描持久化 Outbox 中的 pending 记录并投递至 EventBus，
// 在进程重启恢复与下游瞬时异常时提供指数退避重试与死信队列隔离能力。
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
	return &OutboxRelay{
		store: st,
		bus:   bus,
		cfg:   cfg,
	}
}

func (r *OutboxRelay) nowUTC() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// Start 幂等启动后台补偿协程；启动时先同步执行首轮扫描以完成崩溃重启补偿。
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
	r.running = true
	r.cancel = cancel
	r.done = done
	r.mu.Unlock()

	// 启动首帧即完成重启前遗留 pending 事件的同步补偿。
	r.Sweep(runCtx)

	go func() {
		defer close(done)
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
}

// Stop 优雅停止后台补偿协程并等待在途扫描退出。
func (r *OutboxRelay) Stop(ctx context.Context) error {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return nil
	}
	cancel := r.cancel
	done := r.done
	r.running = false
	r.cancel = nil
	r.done = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done == nil {
		return nil
	}
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
	for _, rec := range pending {
		if ctx.Err() != nil {
			break
		}
		err := r.bus.Publish(ctx, rec.Event)
		if err == nil {
			if markErr := r.store.MarkOutboxDispatched(rec.Event.ID); markErr == nil {
				dispatched++
				r.dispatchedTotal.Add(1)
			}
			continue
		}
		// 进程正在取消/关闭期间不误增加重试次数，留待下次重启继续补偿。
		if ctx.Err() != nil {
			break
		}
		delay := computeOutboxBackoff(r.cfg.BaseBackoff, r.cfg.MaxBackoff, rec.RetryCount)
		updated, recErr := r.store.RecordOutboxFailure(rec.Event.ID, err.Error(), r.nowUTC().Add(delay), r.cfg.MaxRetries)
		if recErr != nil {
			continue
		}
		failed++
		r.failedTotal.Add(1)
		if updated.Status == store.OutboxStatusDeadLetter {
			deadLettered++
			r.deadLetterTotal.Add(1)
		}
	}
	return dispatched, failed, deadLettered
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
