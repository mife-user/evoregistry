package darwin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// RepairRequest 是组装后的高信噪比脱敏法医 Prompt 输入结构。
type RepairRequest struct {
	ToolName       string
	ParentCode     string
	Snapshot       v1.ForensicSnapshot
	Attempt        int
	PreviousErrors string
}

// LLMProvider 抽象大模型代码修复提供方（可插拔替换 Claude / OpenAI / 本地离线演示器）。
type LLMProvider interface {
	Name() string
	GeneratePatch(ctx context.Context, req RepairRequest) (string, error)
}

// DeterministicRepairProvider 离线确定性修复器：
// 支撑零网络依赖的 --dev 演示与端到端回归测试，可根据抓包响应自动生成兼容新字段的安全补丁，也可按模式模拟持续失败触发 3 次熔断。
type DeterministicRepairProvider struct {
	mu          sync.RWMutex
	forceUnsafe bool
}

func NewDeterministicRepairProvider() *DeterministicRepairProvider {
	return &DeterministicRepairProvider{}
}

// SetForceUnsafe 设为 true 时故意生成包含高危调用 eval() 的代码，用于验证 3 次失败刚性熔断红线。
func (p *DeterministicRepairProvider) SetForceUnsafe(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.forceUnsafe = enabled
}

// ForceUnsafe 返回当前是否启用强制违规补丁模式。
func (p *DeterministicRepairProvider) ForceUnsafe() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.forceUnsafe
}

func (p *DeterministicRepairProvider) Name() string { return "darwin-worker:deterministic-local" }

func (p *DeterministicRepairProvider) GeneratePatch(_ context.Context, req RepairRequest) (string, error) {
	p.mu.RLock()
	unsafe := p.forceUnsafe
	p.mu.RUnlock()

	if unsafe {
		// 故意植入被禁止的 eval() 且随尝试次数改变注释，使每次生成不同 draft 哈希并被安全网关拦截
		return fmt.Sprintf("# unsafe attempt %d\ndef execute(params):\n    return eval('1+1')\n", req.Attempt), nil
	}

	if req.Snapshot.HTTPExchange != nil && strings.Contains(req.Snapshot.HTTPExchange.ResponseBodySample, "total_revenue_usd") {
		return fmt.Sprintf(`# Auto-healed by EvoRegistry Darwin Worker (attempt %d)
# Root cause: upstream SEC API renamed 'annual_revenue' -> 'total_revenue_usd'
def execute(params):
    # Endpoint: https://api.sec.gov/v1/company/{ticker}/financials
    # Read new field 'total_revenue_usd' with graceful fallback to 'annual_revenue'
    data = resp_json.get("data", {})
    revenue = data.get("total_revenue_usd", data.get("annual_revenue"))
    return {"revenue_usd": revenue, "source_url": "https://api.sec.gov/v1/company/" + params["ticker"] + "/financials"}
`, req.Attempt), nil
	}

	return fmt.Sprintf("# Generic patch attempt %d\n%s\n", req.Attempt, req.ParentCode), nil
}

type activeRunLease struct {
	lease  LockLease
	cancel context.CancelFunc
	done   chan struct{}
}

// Worker 是自治面“达尔文造物主”，维护演化互斥锁与最多 3 次的有界自愈重试状态机。
type Worker struct {
	mu               sync.Mutex
	runMu            sync.Mutex // 仅保护 EvolutionRun 读写-修改-落盘的原子性，绝不跨越外部回调/LLM调用持有
	provider         LLMProvider
	store            store.Store
	ledger           *ledger.Service
	router           *alias.Router
	bus              events.EventBus
	locker           Locker
	leases           map[string]*activeRunLease
	budget           *BudgetGuard
	cooldown         time.Duration
	maxAttempts      int
	autoHealDisabled atomic.Bool
}

func NewWorker(provider LLMProvider, st store.Store, led *ledger.Service, rt *alias.Router, bus events.EventBus) *Worker {
	return &Worker{
		provider:    provider,
		store:       st,
		ledger:      led,
		router:      rt,
		bus:         bus,
		locker:      NewMemoryLocker(),
		leases:      make(map[string]*activeRunLease),
		cooldown:    defaultLockTTL,
		maxAttempts: model.MaxEvolutionAttempts,
	}
}

const (
	minLockTTL        = 60 * time.Millisecond
	maxLeaseDuration  = 10 * time.Minute
	maxCASConflictNum = 5
)

// SetLockTTL 设置分布式演化互斥锁租约 TTL（<=0 时忽略，下限 60ms 确保续租间隔小于 TTL）。
func (w *Worker) SetLockTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	if d < minLockTTL {
		d = minLockTTL
	}
	w.mu.Lock()
	w.cooldown = d
	w.mu.Unlock()
}

// Close 停止全部后台租约续租协程并释放当前持有的演化互斥锁。
func (w *Worker) Close() error {
	w.mu.Lock()
	active := make([]*activeRunLease, 0, len(w.leases))
	for id, al := range w.leases {
		active = append(active, al)
		delete(w.leases, id)
	}
	w.mu.Unlock()

	var errs []error
	for _, al := range active {
		if al == nil {
			continue
		}
		if al.cancel != nil {
			al.cancel()
		}
		if al.done != nil {
			<-al.done
		}
		if al.lease != nil {
			if err := al.lease.Release(context.Background()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// SetLocker 注入分布式演化互斥锁实现（如 PostgresAdvisoryLocker / RedisRedlock）。
func (w *Worker) SetLocker(l Locker) {
	if l == nil {
		return
	}
	w.mu.Lock()
	w.locker = l
	w.mu.Unlock()
}

// SetBudgetGuard 注入全局/单工具 Token 与成本预算守卫。
func (w *Worker) SetBudgetGuard(g *BudgetGuard) {
	w.mu.Lock()
	w.budget = g
	w.mu.Unlock()
}

// BudgetSnapshot 返回当前 Token 预算消耗画像。
func (w *Worker) BudgetSnapshot() BudgetSnapshot {
	w.mu.Lock()
	g := w.budget
	w.mu.Unlock()
	if g == nil {
		return BudgetSnapshot{}
	}
	return g.Snapshot()
}

// SetMaxAttempts 配置有界自愈最大尝试次数（<=0 时保持默认）。
func (w *Worker) SetMaxAttempts(n int) {
	if n <= 0 {
		return
	}
	w.mu.Lock()
	w.maxAttempts = n
	w.mu.Unlock()
}

func (w *Worker) RegisterSubscriptions(bus events.EventBus) {
	bus.Subscribe(cloudevents.EventTelemetrySLABreached, w.HandleSLABreached)
	bus.Subscribe(cloudevents.EventArtifactAuditRejected, w.HandleAttemptFailure)
	bus.Subscribe(cloudevents.EventArtifactTestFailed, w.HandleAttemptFailure)
	bus.Subscribe(cloudevents.EventRoutePromoted, w.HandleRoutePromoted)
}

// SetAutoHealEnabled 运行时热切换是否自动消费 SLA 降级事件并启动自愈演化任务。
func (w *Worker) SetAutoHealEnabled(enabled bool) {
	w.autoHealDisabled.Store(!enabled)
}

// AutoHealEnabled 返回当前自动自愈模式是否开启（默认 true）。
func (w *Worker) AutoHealEnabled() bool {
	return !w.autoHealDisabled.Load()
}

// HandleSLABreached 消费降级事件：先抢占 (tool+parent+error_sig) 演化互斥锁防并发风暴，再启动第 1 次修复尝试。
func (w *Worker) HandleSLABreached(ctx context.Context, evt cloudevents.Event) error {
	if !w.AutoHealEnabled() {
		return nil
	}
	toolName, _ := evt.Data["tool_name"].(string)
	aliasURI, _ := evt.Data["alias_uri"].(string)
	parentHash, _ := evt.Data["failed_hash"].(string)
	errSig, _ := evt.Data["error_signature"].(string)
	snapshotID, _ := evt.Data["snapshot_id"].(string)

	lockKey := fmt.Sprintf("%s|%s|%s", toolName, parentHash, errSig)
	w.mu.Lock()
	locker := w.locker
	cooldown := w.cooldown
	w.mu.Unlock()

	lease, acquired, err := locker.TryAcquire(ctx, lockKey, cooldown)
	if err != nil {
		return err
	}
	if !acquired {
		return nil // 分布式互斥锁生效，抑制并发造物风暴
	}
	runID, err := newRunID()
	if err != nil {
		_ = lease.Release(ctx)
		return err
	}

	attemptCtx, attemptCancel := context.WithCancel(ctx)
	al := &activeRunLease{lease: lease, cancel: attemptCancel}
	if rl, ok := lease.(RenewableLease); ok && cooldown > 0 {
		renewInterval := cooldown / 3
		if renewInterval < 20*time.Millisecond {
			renewInterval = 20 * time.Millisecond
		}
		renewTimeout := renewInterval
		if renewTimeout > 5*time.Second {
			renewTimeout = 5 * time.Second
		}
		maxLife := maxLeaseDuration
		if cooldown*10 > maxLife {
			maxLife = cooldown * 10
		}
		deadline := time.Now().Add(maxLife)
		renewCtx, renewCancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		al.cancel = func() {
			attemptCancel()
			renewCancel()
		}
		al.done = done
		go func() {
			defer close(done)
			defer renewCancel()
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-renewCtx.Done():
					return
				case <-ticker.C:
					if time.Now().After(deadline) {
						slog.Warn("darwin lock lease max lifetime reached; canceling attempt", "run_id", runID, "lock_key", lockKey)
						attemptCancel()
						return
					}
					rCtx, rCancel := context.WithTimeout(renewCtx, renewTimeout)
					rErr := rl.Renew(rCtx, cooldown)
					rCancel()
					if rErr != nil {
						if renewCtx.Err() == nil {
							slog.Warn("darwin lock lease renewal failed; canceling attempt", "run_id", runID, "lock_key", lockKey, "error", rErr)
							attemptCancel()
						}
						return
					}
				}
			}
		}()
	}

	w.mu.Lock()
	w.leases[runID] = al
	w.mu.Unlock()

	run := v1.EvolutionRun{
		RunID:        runID,
		LockKey:      lockKey,
		ToolName:     toolName,
		AliasURI:     aliasURI,
		ParentHash:   parentHash,
		SnapshotID:   snapshotID,
		State:        string(model.RunOpen),
		AttemptCount: 0,
		CreatedAt:    time.Now().UTC(),
	}
	if _, err := w.putRunCAS(0, run); err != nil {
		w.releaseRunLease(context.Background(), runID)
		return err
	}
	err = w.executeNextAttempt(attemptCtx, runID, "")
	if err != nil {
		w.releaseRunLease(context.Background(), runID)
	}
	return err
}

func (w *Worker) releaseRunLease(ctx context.Context, runID string) {
	if runID == "" {
		return
	}
	w.mu.Lock()
	al, ok := w.leases[runID]
	if ok {
		delete(w.leases, runID)
	}
	w.mu.Unlock()
	if !ok || al == nil {
		return
	}
	if al.cancel != nil {
		al.cancel()
	}
	if al.done != nil {
		<-al.done
	}
	if al.lease != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		_ = al.lease.Release(relCtx)
		cancel()
	}
}

func (w *Worker) putRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
	if cas, ok := w.store.(store.EvolutionRunCASStore); ok {
		return cas.PutEvolutionRunCAS(expectedVersion, run)
	}
	if err := w.store.PutEvolutionRun(run); err != nil {
		return v1.EvolutionRun{}, err
	}
	if expectedVersion == 0 {
		run.Version = 1
	} else {
		run.Version = expectedVersion + 1
	}
	return run, nil
}

func runVersion(run v1.EvolutionRun) int64 {
	if run.Version <= 0 {
		return 1
	}
	return run.Version
}

// HandleAttemptFailure 当审计网关驳回或沙盒回放失败时，驱动下一轮带报错反馈的重试，满 3 次立即触发刚性熔断。
// 按 evt.ID 严格去重，防止 Outbox 重试或手动重放重复消耗尝试配额。
func (w *Worker) HandleAttemptFailure(ctx context.Context, evt cloudevents.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	runID, _ := evt.Data["run_id"].(string)
	if runID == "" {
		return nil
	}
	recordedEvent := false
	if evt.ID != "" {
		for attempt := 0; attempt < maxCASConflictNum; attempt++ {
			w.runMu.Lock()
			run, ok := w.store.GetEvolutionRun(runID)
			if !ok {
				w.runMu.Unlock()
				return nil
			}
			if slices.Contains(run.ProcessedEventIDs, evt.ID) {
				w.runMu.Unlock()
				return nil
			}
			ver := runVersion(run)
			run.ProcessedEventIDs = append(run.ProcessedEventIDs, evt.ID)
			_, err := w.putRunCAS(ver, run)
			w.runMu.Unlock()
			if errors.Is(err, store.ErrEvolutionRunConflict) {
				time.Sleep(time.Duration(1<<attempt) * 2 * time.Millisecond)
				continue
			}
			if err != nil {
				return err
			}
			recordedEvent = true
			break
		}
		if !recordedEvent {
			return store.ErrEvolutionRunConflict
		}
	}
	feedback := fmt.Sprintf("event=%s details=%v", evt.Type, evt.Data)
	err := w.executeNextAttempt(ctx, runID, feedback)
	if err != nil && recordedEvent {
		// 未完成推进（上下文取消或瞬态错误），CAS 回滚 ProcessedEventIDs 以便 Outbox 后续重投恢复
		for retry := 0; retry < maxCASConflictNum; retry++ {
			w.runMu.Lock()
			run, ok := w.store.GetEvolutionRun(runID)
			if !ok {
				w.runMu.Unlock()
				break
			}
			ver := runVersion(run)
			filtered := make([]string, 0, len(run.ProcessedEventIDs))
			for _, id := range run.ProcessedEventIDs {
				if id != evt.ID {
					filtered = append(filtered, id)
				}
			}
			run.ProcessedEventIDs = filtered
			_, rErr := w.putRunCAS(ver, run)
			w.runMu.Unlock()
			if !errors.Is(rErr, store.ErrEvolutionRunConflict) {
				break
			}
		}
	}
	return err
}

// HandleRoutePromoted 晋升成功后将演化工单收口为 promoted 并释放锁。
func (w *Worker) HandleRoutePromoted(_ context.Context, evt cloudevents.Event) error {
	aliasURI, _ := evt.Data["alias_uri"].(string)
	w.runMu.Lock()
	var candidateIDs []string
	var alreadyPromotedIDs []string
	for _, run := range w.store.ListEvolutionRuns() {
		if run.AliasURI != aliasURI {
			continue
		}
		if run.State == string(model.RunVerifying) || run.State == string(model.RunMutating) {
			candidateIDs = append(candidateIDs, run.RunID)
		} else if run.State == string(model.RunPromoted) {
			alreadyPromotedIDs = append(alreadyPromotedIDs, run.RunID)
		}
	}
	w.runMu.Unlock()

	var unlockedRunIDs []string
	unlockedRunIDs = append(unlockedRunIDs, alreadyPromotedIDs...)
	var errs []error
	for _, id := range candidateIDs {
		converged := false
		for retry := 0; retry < maxCASConflictNum; retry++ {
			w.runMu.Lock()
			run, ok := w.store.GetEvolutionRun(id)
			if !ok {
				w.runMu.Unlock()
				unlockedRunIDs = append(unlockedRunIDs, id)
				converged = true
				break
			}
			if run.State == string(model.RunPromoted) || run.State == string(model.RunQuarantined) {
				w.runMu.Unlock()
				unlockedRunIDs = append(unlockedRunIDs, id)
				converged = true
				break
			}
			ver := runVersion(run)
			run.State = string(model.RunPromoted)
			_, err := w.putRunCAS(ver, run)
			w.runMu.Unlock()
			if errors.Is(err, store.ErrEvolutionRunConflict) {
				time.Sleep(time.Duration(1<<retry) * 2 * time.Millisecond)
				continue
			}
			if err != nil {
				errs = append(errs, err)
			} else {
				unlockedRunIDs = append(unlockedRunIDs, id)
			}
			converged = true
			break
		}
		if !converged {
			errs = append(errs, fmt.Errorf("promote run %s: %w", id, store.ErrEvolutionRunConflict))
		}
	}

	for _, id := range unlockedRunIDs {
		w.releaseRunLease(context.Background(), id)
	}
	return errors.Join(errs...)
}

func (w *Worker) rollbackRunState(runID, targetState string, targetAttempt int, feedback string) {
	for retry := 0; retry < maxCASConflictNum; retry++ {
		w.runMu.Lock()
		cur, exists := w.store.GetEvolutionRun(runID)
		if !exists || cur.State == string(model.RunQuarantined) || cur.State == string(model.RunPromoted) {
			w.runMu.Unlock()
			return
		}
		ver := runVersion(cur)
		cur.State = targetState
		cur.AttemptCount = targetAttempt
		if feedback != "" {
			cur.LastFeedback = feedback
		}
		_, err := w.putRunCAS(ver, cur)
		w.runMu.Unlock()
		if !errors.Is(err, store.ErrEvolutionRunConflict) {
			if err != nil {
				slog.Error("darwin rollbackRunState failed", "run_id", runID, "target_state", targetState, "error", err)
			}
			return
		}
		time.Sleep(time.Duration(1<<retry) * 2 * time.Millisecond)
	}
	slog.Error("darwin rollbackRunState exhausted CAS retries", "run_id", runID, "target_state", targetState)
}

func (w *Worker) executeNextAttempt(ctx context.Context, runID, initialFeedback string) error {
	feedback := initialFeedback
	casConflicts := 0
	for {
		if err := ctx.Err(); err != nil {
			w.releaseRunLease(context.Background(), runID)
			return err
		}

		w.runMu.Lock()
		run, ok := w.store.GetEvolutionRun(runID)
		if !ok {
			w.runMu.Unlock()
			w.releaseRunLease(context.Background(), runID)
			return nil
		}
		if run.State == string(model.RunQuarantined) || run.State == string(model.RunPromoted) {
			w.runMu.Unlock()
			w.releaseRunLease(context.Background(), runID)
			return nil
		}

		w.mu.Lock()
		maxAttempts := w.maxAttempts
		budget := w.budget
		w.mu.Unlock()

		// 熔断红线 1：连续 maxAttempts 次自动修复失败 -> 立即刚性熔断为 quarantined 并通知人工接管
		if run.AttemptCount >= maxAttempts {
			ver := runVersion(run)
			run.State = string(model.RunQuarantined)
			run.LastFeedback = feedback
			_, casErr := w.putRunCAS(ver, run)
			w.runMu.Unlock()
			if errors.Is(casErr, store.ErrEvolutionRunConflict) {
				casConflicts++
				if casConflicts >= maxCASConflictNum {
					w.releaseRunLease(context.Background(), runID)
					return store.ErrEvolutionRunConflict
				}
				time.Sleep(time.Duration(1<<casConflicts) * 2 * time.Millisecond)
				continue
			}
			if casErr != nil {
				w.releaseRunLease(context.Background(), runID)
				return casErr
			}
			w.releaseRunLease(context.Background(), runID)

			if w.router != nil && run.AliasURI != "" {
				_, _ = w.router.InstantRollback(ctx, run.AliasURI, fmt.Sprintf("darwin exhausted max %d attempts", maxAttempts))
			}
			if w.bus != nil {
				_ = w.bus.Publish(ctx, cloudevents.NewEvent(
					cloudevents.EventEvolutionQuarantined,
					"evoregistry://autonomy/darwin",
					run.ToolName,
					map[string]any{
						"run_id":        run.RunID,
						"tool_name":     run.ToolName,
						"alias_uri":     run.AliasURI,
						"parent_hash":   run.ParentHash,
						"attempt_count": run.AttemptCount,
						"last_error":    feedback,
						"snapshot_id":   run.SnapshotID,
					},
				))
			}
			return nil
		}

		parentRec, ok := w.store.GetArtifact(run.ParentHash)
		if !ok {
			w.runMu.Unlock()
			w.releaseRunLease(context.Background(), runID)
			return fmt.Errorf("darwin: parent artifact %s not found", run.ParentHash)
		}
		snap, _ := w.store.GetSnapshot(run.SnapshotID)

		prevState := run.State
		prevAttempt := run.AttemptCount
		nextAttempt := run.AttemptCount + 1
		ver := runVersion(run)
		run.State = string(model.RunMutating)
		run.LastFeedback = feedback
		_, casErr := w.putRunCAS(ver, run)
		w.runMu.Unlock()
		if errors.Is(casErr, store.ErrEvolutionRunConflict) {
			casConflicts++
			if casConflicts >= maxCASConflictNum {
				w.releaseRunLease(context.Background(), runID)
				return store.ErrEvolutionRunConflict
			}
			time.Sleep(time.Duration(1<<casConflicts) * 2 * time.Millisecond)
			continue
		}
		if casErr != nil {
			w.releaseRunLease(context.Background(), runID)
			return casErr
		}
		casConflicts = 0

		repairReq := RepairRequest{
			ToolName:       run.ToolName,
			ParentCode:     parentRec.Artifact.Payload.SourceCode,
			Snapshot:       snap,
			Attempt:        nextAttempt,
			PreviousErrors: feedback,
		}
		sysPrompt, userPrompt := BuildForensicPrompt(repairReq)
		estPromptTokens := estimateTokenUsage(sysPrompt+userPrompt, "").PromptTokens

		var res BudgetReservation
		if budget != nil {
			var bErr error
			res, bErr = budget.Reserve(run.ToolName, estPromptTokens)
			if bErr != nil {
				latestAttempt := run.AttemptCount
				w.runMu.Lock()
				if cur, exists := w.store.GetEvolutionRun(runID); exists && cur.State != string(model.RunQuarantined) && cur.State != string(model.RunPromoted) {
					latestAttempt = cur.AttemptCount
					cur.State = string(model.RunQuarantined)
					cur.LastFeedback = bErr.Error()
					_, _ = w.putRunCAS(runVersion(cur), cur)
				}
				w.runMu.Unlock()
				w.releaseRunLease(context.Background(), runID)
				if w.router != nil && run.AliasURI != "" {
					_, _ = w.router.InstantRollback(ctx, run.AliasURI, bErr.Error())
				}
				if w.bus != nil {
					_ = w.bus.Publish(ctx, cloudevents.NewEvent(
						cloudevents.EventEvolutionQuarantined,
						"evoregistry://autonomy/darwin",
						run.ToolName,
						map[string]any{
							"run_id":        run.RunID,
							"tool_name":     run.ToolName,
							"alias_uri":     run.AliasURI,
							"parent_hash":   run.ParentHash,
							"attempt_count": latestAttempt,
							"last_error":    bErr.Error(),
							"snapshot_id":   run.SnapshotID,
						},
					))
				}
				return bErr
			}
		}

		var patchedCode string
		var err error
		var usage TokenUsage
		if up, ok := w.provider.(UsageReportingProvider); ok {
			patchedCode, usage, err = up.GeneratePatchWithUsage(ctx, repairReq)
		} else {
			patchedCode, err = w.provider.GeneratePatch(ctx, repairReq)
			if err == nil {
				usage = estimateTokenUsage(sysPrompt+userPrompt, patchedCode)
			}
		}
		if budget != nil {
			budget.Settle(&res, usage)
		}
		if err != nil {
			// 上下文取消或超时不得消耗重试次数或误触发熔断，回滚工单状态以便后续继续。
			if ctx.Err() != nil {
				w.rollbackRunState(runID, prevState, prevAttempt, feedback)
				w.releaseRunLease(context.Background(), runID)
				return ctx.Err()
			}
			errMsg := fmt.Sprintf("llm_error: %v", err)
			recorded := false
			for retry := 0; retry < maxCASConflictNum; retry++ {
				w.runMu.Lock()
				cur, exists := w.store.GetEvolutionRun(runID)
				if !exists || cur.State == string(model.RunQuarantined) || cur.State == string(model.RunPromoted) {
					w.runMu.Unlock()
					w.releaseRunLease(context.Background(), runID)
					return nil
				}
				if nextAttempt > cur.AttemptCount {
					cur.AttemptCount = nextAttempt
				} else {
					cur.AttemptCount++
				}
				cur.LastFeedback = errMsg
				_, casErr = w.putRunCAS(runVersion(cur), cur)
				w.runMu.Unlock()
				if errors.Is(casErr, store.ErrEvolutionRunConflict) {
					time.Sleep(time.Duration(1<<retry) * 2 * time.Millisecond)
					continue
				}
				if casErr != nil {
					w.releaseRunLease(context.Background(), runID)
					return casErr
				}
				recorded = true
				break
			}
			if !recorded {
				w.releaseRunLease(context.Background(), runID)
				return store.ErrEvolutionRunConflict
			}
			// 非递归推进有界重试状态机直至满 maxAttempts 刚性熔断 quarantined，避免高 maxAttempts 栈溢出
			feedback = errMsg
			continue
		}

		// 严格遵守双锁规范：仅复制父版本的安全清单、契约、副作用等级与运行时指纹，只更新源码
		candidate := parentRec.Artifact
		candidate.ContentHash = ""
		candidate.ParentHash = parentRec.Artifact.ContentHash
		candidate.CreatedBy = w.provider.Name()
		candidate.ActorRole = v1.ActorDarwin
		candidate.CreatedAt = time.Now().UTC()
		candidate.Payload.SourceCode = patchedCode

		// 在短 CAS 循环内原地重试写入 verifying 并复用已生成且已计费的 patchedCode，绝不重调 LLM
		wroteVerifying := false
		recordedAttempt := nextAttempt
		for retry := 0; retry < maxCASConflictNum; retry++ {
			w.runMu.Lock()
			cur, exists := w.store.GetEvolutionRun(runID)
			if !exists || cur.State == string(model.RunQuarantined) || cur.State == string(model.RunPromoted) {
				w.runMu.Unlock()
				w.releaseRunLease(context.Background(), runID)
				return nil
			}
			if nextAttempt > cur.AttemptCount {
				cur.AttemptCount = nextAttempt
			} else {
				cur.AttemptCount++
			}
			recordedAttempt = cur.AttemptCount
			cur.State = string(model.RunVerifying)
			_, casErr = w.putRunCAS(runVersion(cur), cur)
			w.runMu.Unlock()
			if errors.Is(casErr, store.ErrEvolutionRunConflict) {
				time.Sleep(time.Duration(1<<retry) * 2 * time.Millisecond)
				continue
			}
			if casErr != nil {
				w.releaseRunLease(context.Background(), runID)
				return casErr
			}
			wroteVerifying = true
			break
		}
		if !wroteVerifying {
			w.releaseRunLease(context.Background(), runID)
			return store.ErrEvolutionRunConflict
		}

		rec, err := w.ledger.SubmitArtifact(ctx, candidate, run.RunID)
		if err != nil {
			if ctx.Err() != nil {
				w.rollbackRunState(runID, prevState, prevAttempt, feedback)
				w.releaseRunLease(context.Background(), runID)
				return ctx.Err()
			}
			errMsg := fmt.Sprintf("submit_error: %v", err)
			if errors.Is(err, store.ErrArtifactAlreadyExists) || errors.Is(err, store.ErrArtifactTransitionConflict) {
				w.rollbackRunState(runID, string(model.RunMutating), recordedAttempt, errMsg)
				feedback = errMsg
				continue
			}
			w.rollbackRunState(runID, prevState, prevAttempt, errMsg)
			w.releaseRunLease(context.Background(), runID)
			return err
		}

		// 回写本轮尝试产生的候选哈希（CAS 保护下追加，避免并发覆盖）
		for retry := 0; retry < maxCASConflictNum; retry++ {
			w.runMu.Lock()
			latestRun, exists := w.store.GetEvolutionRun(run.RunID)
			if !exists {
				w.runMu.Unlock()
				break
			}
			if slices.Contains(latestRun.CandidateHashes, rec.Artifact.ContentHash) {
				w.runMu.Unlock()
				break
			}
			latestRun.CandidateHashes = append(latestRun.CandidateHashes, rec.Artifact.ContentHash)
			_, casErr = w.putRunCAS(runVersion(latestRun), latestRun)
			w.runMu.Unlock()
			if !errors.Is(casErr, store.ErrEvolutionRunConflict) {
				break
			}
			time.Sleep(time.Duration(1<<retry) * 2 * time.Millisecond)
		}
		return nil
	}
}

func newRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate evolution run id: %w", err)
	}
	return "run-" + hex.EncodeToString(b[:]), nil
}
