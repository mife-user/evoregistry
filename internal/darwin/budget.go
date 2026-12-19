package darwin

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrBudgetExceeded 表示 Darwin 自愈调用触发全局或单工具 Token / 成本配额上限。
var ErrBudgetExceeded = errors.New("darwin token budget exceeded")

// BudgetConfig 配置 Darwin 全局与单工具滑动窗口 Token 及成本配额。
type BudgetConfig struct {
	MaxTokensPerHour        int64
	MaxTokensPerDay         int64
	MaxTokensPerToolPerHour int64
	MaxCostUSDPerDay        float64
	CostPer1KPromptUSD      float64
	CostPer1KCompletionUSD  float64
	Now                     func() time.Time `json:"-"`
}

// TokenUsage 记录单次 LLM 修复请求的 Token 消耗与估算成本。
type TokenUsage struct {
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
}

const budgetBuckets = 1440 // 24 小时 * 60 分钟，O(1) 空间无样本丢失

type minuteBucket struct {
	minuteEpoch int64
	tokens      int64
	costUSD     float64
	toolTokens  map[string]int64
}

// BudgetReservation 表示一次在发起外部 LLM 调用前预占的配额凭证。
type BudgetReservation struct {
	toolName    string
	tokens      int64
	costUSD     float64
	minuteEpoch int64
	settled     bool
}

// BudgetSnapshot 汇总当前小时/日窗口的 Token 消耗、成本及限流拦截次数。
type BudgetSnapshot struct {
	TokensLastHour int64            `json:"tokens_last_hour"`
	TokensLastDay  int64            `json:"tokens_last_day"`
	CostLastDayUSD float64          `json:"cost_last_day_usd"`
	BlockedTotal   int64            `json:"blocked_total"`
	ToolHourly     map[string]int64 `json:"tool_hourly,omitempty"`
	Config         BudgetConfig     `json:"config"`
}

// BudgetGuard 基于固定 1440 分钟分桶维护滑动窗口 Token 与成本配额，支持预占-结算消除 TOCTOU。
type BudgetGuard struct {
	mu           sync.Mutex
	cfg          BudgetConfig
	buckets      [budgetBuckets]minuteBucket
	blockedTotal int64
}

func NewBudgetGuard(cfg BudgetConfig) *BudgetGuard {
	return &BudgetGuard{cfg: cfg}
}

func (b *BudgetGuard) nowUTC() time.Time {
	if b.cfg.Now != nil {
		return b.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *BudgetGuard) summarizeLocked(now time.Time) (hourTokens, dayTokens int64, dayCost float64, toolHourly map[string]int64) {
	curMin := now.Unix() / 60
	hourCutoff := curMin - 60
	dayCutoff := curMin - budgetBuckets
	toolHourly = make(map[string]int64)

	for i := range b.buckets {
		bk := &b.buckets[i]
		if bk.minuteEpoch <= dayCutoff {
			continue
		}
		dayTokens += bk.tokens
		dayCost += bk.costUSD
		if bk.minuteEpoch > hourCutoff {
			hourTokens += bk.tokens
			for t, cnt := range bk.toolTokens {
				toolHourly[t] += cnt
			}
		}
	}
	return
}

func (b *BudgetGuard) addBucketLocked(minEpoch int64, toolName string, deltaTokens int64, deltaCost float64) {
	idx := int(minEpoch % budgetBuckets)
	if idx < 0 {
		idx += budgetBuckets
	}
	bk := &b.buckets[idx]
	if bk.minuteEpoch != minEpoch {
		bk.minuteEpoch = minEpoch
		bk.tokens = 0
		bk.costUSD = 0
		bk.toolTokens = make(map[string]int64)
	}
	bk.tokens += deltaTokens
	if bk.tokens < 0 {
		bk.tokens = 0
	}
	bk.costUSD += deltaCost
	if bk.costUSD < 0 {
		bk.costUSD = 0
	}
	if toolName != "" && deltaTokens != 0 {
		if bk.toolTokens == nil {
			bk.toolTokens = make(map[string]int64)
		}
		bk.toolTokens[toolName] += deltaTokens
		if bk.toolTokens[toolName] <= 0 {
			delete(bk.toolTokens, toolName)
		}
	}
}

func (b *BudgetGuard) checkLimitsLocked(now time.Time, toolName string, pendingTokens int64, pendingCost float64) error {
	hourTokens, dayTokens, dayCost, toolHourly := b.summarizeLocked(now)
	if b.cfg.MaxTokensPerHour > 0 && (hourTokens >= b.cfg.MaxTokensPerHour || (pendingTokens > 0 && hourTokens+pendingTokens > b.cfg.MaxTokensPerHour)) {
		b.blockedTotal++
		return fmt.Errorf("%w: hourly tokens %d+%d > %d", ErrBudgetExceeded, hourTokens, pendingTokens, b.cfg.MaxTokensPerHour)
	}
	if b.cfg.MaxTokensPerDay > 0 && (dayTokens >= b.cfg.MaxTokensPerDay || (pendingTokens > 0 && dayTokens+pendingTokens > b.cfg.MaxTokensPerDay)) {
		b.blockedTotal++
		return fmt.Errorf("%w: daily tokens %d+%d > %d", ErrBudgetExceeded, dayTokens, pendingTokens, b.cfg.MaxTokensPerDay)
	}
	if b.cfg.MaxTokensPerToolPerHour > 0 && (toolHourly[toolName] >= b.cfg.MaxTokensPerToolPerHour || (pendingTokens > 0 && toolHourly[toolName]+pendingTokens > b.cfg.MaxTokensPerToolPerHour)) {
		b.blockedTotal++
		return fmt.Errorf("%w: tool %s hourly tokens %d+%d > %d", ErrBudgetExceeded, toolName, toolHourly[toolName], pendingTokens, b.cfg.MaxTokensPerToolPerHour)
	}
	if b.cfg.MaxCostUSDPerDay > 0 && (dayCost >= b.cfg.MaxCostUSDPerDay || (pendingCost > 0 && dayCost+pendingCost > b.cfg.MaxCostUSDPerDay)) {
		b.blockedTotal++
		return fmt.Errorf("%w: daily cost $%.4f+$%.4f > $%.4f", ErrBudgetExceeded, dayCost, pendingCost, b.cfg.MaxCostUSDPerDay)
	}
	return nil
}

// CheckAllowed 检查当前是否允许为指定工具发起新的自愈修复调用。
func (b *BudgetGuard) CheckAllowed(toolName string) error {
	if b == nil {
		return nil
	}
	now := b.nowUTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkLimitsLocked(now, toolName, 0, 0)
}

// Reserve 原子检查配额并预占预估消耗，防止并发自愈调用出现 TOCTOU 超额。
func (b *BudgetGuard) Reserve(toolName string, estimatedTokens int64) (BudgetReservation, error) {
	if b == nil {
		return BudgetReservation{}, nil
	}
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}
	now := b.nowUTC()
	minEpoch := now.Unix() / 60
	estCost := (float64(estimatedTokens) / 1000.0) * b.cfg.CostPer1KPromptUSD

	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkLimitsLocked(now, toolName, estimatedTokens, estCost); err != nil {
		return BudgetReservation{}, err
	}
	b.addBucketLocked(minEpoch, toolName, estimatedTokens, estCost)
	return BudgetReservation{
		toolName:    toolName,
		tokens:      estimatedTokens,
		costUSD:     estCost,
		minuteEpoch: minEpoch,
	}, nil
}

// Settle 用真实消耗结算并替换预占配额（若调用失败未产生消耗，传入零值即回滚预占）。
func (b *BudgetGuard) Settle(res *BudgetReservation, actual TokenUsage) {
	if b == nil || res == nil || res.settled {
		return
	}
	res.settled = true
	actualTokens := actual.TotalTokens
	if actualTokens <= 0 {
		actualTokens = actual.PromptTokens + actual.CompletionTokens
	}
	actualCost := actual.EstimatedCostUSD
	if actualCost <= 0 && (b.cfg.CostPer1KPromptUSD > 0 || b.cfg.CostPer1KCompletionUSD > 0) {
		actualCost = (float64(actual.PromptTokens)/1000.0)*b.cfg.CostPer1KPromptUSD +
			(float64(actual.CompletionTokens)/1000.0)*b.cfg.CostPer1KCompletionUSD
	}

	b.mu.Lock()
	b.addBucketLocked(res.minuteEpoch, res.toolName, actualTokens-res.tokens, actualCost-res.costUSD)
	b.mu.Unlock()
}

// RecordUsage 直接记账单次 LLM 调用消耗（兼容无预占场景）。
func (b *BudgetGuard) RecordUsage(toolName string, usage TokenUsage) {
	if b == nil {
		return
	}
	total := usage.TotalTokens
	if total <= 0 {
		total = usage.PromptTokens + usage.CompletionTokens
	}
	if total <= 0 {
		return
	}
	cost := usage.EstimatedCostUSD
	if cost <= 0 && (b.cfg.CostPer1KPromptUSD > 0 || b.cfg.CostPer1KCompletionUSD > 0) {
		cost = (float64(usage.PromptTokens)/1000.0)*b.cfg.CostPer1KPromptUSD +
			(float64(usage.CompletionTokens)/1000.0)*b.cfg.CostPer1KCompletionUSD
	}
	minEpoch := b.nowUTC().Unix() / 60
	b.mu.Lock()
	b.addBucketLocked(minEpoch, toolName, total, cost)
	b.mu.Unlock()
}

// Snapshot 返回当前配额使用画像。
func (b *BudgetGuard) Snapshot() BudgetSnapshot {
	if b == nil {
		return BudgetSnapshot{}
	}
	now := b.nowUTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	hourTokens, dayTokens, dayCost, toolHourly := b.summarizeLocked(now)
	snap := BudgetSnapshot{
		TokensLastHour: hourTokens,
		TokensLastDay:  dayTokens,
		CostLastDayUSD: dayCost,
		BlockedTotal:   b.blockedTotal,
		ToolHourly:     toolHourly,
		Config:         b.cfg,
	}
	snap.Config.Now = nil
	return snap
}
