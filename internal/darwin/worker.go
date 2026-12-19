package darwin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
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

// Worker 是自治面“达尔文造物主”，维护演化互斥锁与最多 3 次的有界自愈重试状态机。
type Worker struct {
	mu          sync.Mutex
	runMu       sync.Mutex // 仅保护 EvolutionRun 读写-修改-落盘的原子性，绝不跨越外部回调/LLM调用持有
	provider    LLMProvider
	store       store.Store
	ledger      *ledger.Service
	router      *alias.Router
	bus         events.EventBus
	locker      Locker
	leases           map[string]LockLease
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
		leases:      make(map[string]LockLease),
		cooldown:    5 * time.Second,
		maxAttempts: model.MaxEvolutionAttempts,
	}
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
	w.mu.Lock()
	runID := newRunID()
	w.leases[runID] = lease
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
	if err := w.store.PutEvolutionRun(run); err != nil {
		w.releaseRunLease(ctx, runID)
		return err
	}
	return w.executeNextAttempt(ctx, runID, "")
}

func (w *Worker) releaseRunLease(ctx context.Context, runID string) {
	if runID == "" {
		return
	}
	w.mu.Lock()
	lease, ok := w.leases[runID]
	if ok {
		delete(w.leases, runID)
	}
	w.mu.Unlock()
	if ok && lease != nil {
		_ = lease.Release(ctx)
	}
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
	if evt.ID != "" {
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
		run.ProcessedEventIDs = append(run.ProcessedEventIDs, evt.ID)
		if err := w.store.PutEvolutionRun(run); err != nil {
			w.runMu.Unlock()
			return err
		}
		w.runMu.Unlock()
	}
	feedback := fmt.Sprintf("event=%s details=%v", evt.Type, evt.Data)
	err := w.executeNextAttempt(ctx, runID, feedback)
	if err != nil && ctx.Err() != nil && evt.ID != "" {
		// 上下文取消/超时未消耗重试次数，回滚 ProcessedEventIDs 以便 Outbox 后续重投同一事件恢复推进
		w.runMu.Lock()
		if run, ok := w.store.GetEvolutionRun(runID); ok {
			filtered := make([]string, 0, len(run.ProcessedEventIDs))
			for _, id := range run.ProcessedEventIDs {
				if id != evt.ID {
					filtered = append(filtered, id)
				}
			}
			run.ProcessedEventIDs = filtered
			_ = w.store.PutEvolutionRun(run)
		}
		w.runMu.Unlock()
	}
	return err
}

// HandleRoutePromoted 晋升成功后将演化工单收口为 promoted 并释放锁。
func (w *Worker) HandleRoutePromoted(_ context.Context, evt cloudevents.Event) error {
	aliasURI, _ := evt.Data["alias_uri"].(string)
	w.runMu.Lock()
	var unlockedRunIDs []string
	for _, run := range w.store.ListEvolutionRuns() {
		if run.AliasURI == aliasURI && (run.State == string(model.RunVerifying) || run.State == string(model.RunMutating)) {
			run.State = string(model.RunPromoted)
			_ = w.store.PutEvolutionRun(run)
			unlockedRunIDs = append(unlockedRunIDs, run.RunID)
		}
	}
	w.runMu.Unlock()

	for _, id := range unlockedRunIDs {
		w.releaseRunLease(context.Background(), id)
	}
	return nil
}

func (w *Worker) executeNextAttempt(ctx context.Context, runID, feedback string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	w.runMu.Lock()
	run, ok := w.store.GetEvolutionRun(runID)
	if !ok {
		w.runMu.Unlock()
		return nil
	}
	if run.State == string(model.RunQuarantined) || run.State == string(model.RunPromoted) {
		w.runMu.Unlock()
		return nil
	}

	w.mu.Lock()
	maxAttempts := w.maxAttempts
	budget := w.budget
	w.mu.Unlock()

	// 熔断红线 1：连续 3 次自动修复失败 -> 立即刚性熔断为 quarantined 并通知人工接管
	if run.AttemptCount >= maxAttempts {
		run.State = string(model.RunQuarantined)
		run.LastFeedback = feedback
		_ = w.store.PutEvolutionRun(run)
		w.runMu.Unlock()
		w.releaseRunLease(ctx, runID)

		if w.router != nil && run.AliasURI != "" {
			_, _ = w.router.InstantRollback(ctx, run.AliasURI, "darwin exhausted max 3 attempts")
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
		w.releaseRunLease(ctx, runID)
		return fmt.Errorf("darwin: parent artifact %s not found", run.ParentHash)
	}
	snap, _ := w.store.GetSnapshot(run.SnapshotID)

	prevState := run.State
	nextAttempt := run.AttemptCount + 1
	run.State = string(model.RunMutating)
	run.LastFeedback = feedback
	_ = w.store.PutEvolutionRun(run)
	w.runMu.Unlock()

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
			w.runMu.Lock()
			if cur, exists := w.store.GetEvolutionRun(runID); exists {
				cur.State = string(model.RunQuarantined)
				cur.LastFeedback = bErr.Error()
				_ = w.store.PutEvolutionRun(cur)
			}
			w.runMu.Unlock()
			w.releaseRunLease(ctx, runID)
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
						"attempt_count": run.AttemptCount,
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
			w.runMu.Lock()
			if cur, exists := w.store.GetEvolutionRun(runID); exists && cur.State == string(model.RunMutating) {
				cur.State = prevState
				_ = w.store.PutEvolutionRun(cur)
			}
			w.runMu.Unlock()
			return ctx.Err()
		}
		w.runMu.Lock()
		if cur, exists := w.store.GetEvolutionRun(runID); exists {
			if cur.State == string(model.RunQuarantined) || cur.State == string(model.RunPromoted) {
				w.runMu.Unlock()
				return nil
			}
			cur.AttemptCount = nextAttempt
			cur.LastFeedback = fmt.Sprintf("llm_error: %v", err)
			_ = w.store.PutEvolutionRun(cur)
		}
		w.runMu.Unlock()
		// HTTP LLM 失败/解析失败同样必须推进有界重试状态机直至满 3 次刚性熔断 quarantined，绝不将工单卡死在 mutating
		return w.executeNextAttempt(ctx, runID, fmt.Sprintf("llm_error: %v", err))
	}

	// 严格遵守双锁规范：仅复制父版本的安全清单、契约、副作用等级与运行时指纹，只更新源码
	candidate := parentRec.Artifact
	candidate.ContentHash = ""
	candidate.ParentHash = parentRec.Artifact.ContentHash
	candidate.CreatedBy = w.provider.Name()
	candidate.ActorRole = v1.ActorDarwin
	candidate.CreatedAt = time.Now().UTC()
	candidate.Payload.SourceCode = patchedCode

	w.runMu.Lock()
	cur, exists := w.store.GetEvolutionRun(runID)
	if !exists || cur.State == string(model.RunQuarantined) || cur.State == string(model.RunPromoted) {
		w.runMu.Unlock()
		return nil
	}
	cur.AttemptCount = nextAttempt
	cur.State = string(model.RunVerifying)
	_ = w.store.PutEvolutionRun(cur)
	w.runMu.Unlock()

	rec, err := w.ledger.SubmitArtifact(ctx, candidate, run.RunID)
	if err != nil {
		w.releaseRunLease(ctx, runID)
		return err
	}

	// 回写本轮尝试产生的候选哈希（在锁保护下追加，避免并发覆盖）
	w.runMu.Lock()
	if latestRun, exists := w.store.GetEvolutionRun(run.RunID); exists {
		if !slices.Contains(latestRun.CandidateHashes, rec.Artifact.ContentHash) {
			latestRun.CandidateHashes = append(latestRun.CandidateHashes, rec.Artifact.ContentHash)
			_ = w.store.PutEvolutionRun(latestRun)
		}
	}
	w.runMu.Unlock()
	return nil
}

func newRunID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("run-%d", time.Now().UnixNano())
	}
	return "run-" + hex.EncodeToString(b[:])
}
