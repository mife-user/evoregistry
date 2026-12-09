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
	Now                     func() time.Time
}

// TokenUsage 记录单次 LLM 修复请求的 Token 消耗与估算成本。
type TokenUsage struct {
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
}

type usageSample struct {
	at       time.Time
	toolName string
	tokens   int64
	costUSD  float64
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

// BudgetGuard 维护滑动窗口 Token 与成本配额，防止死循环自愈烧穿大模型账单。
type BudgetGuard struct {
	mu           sync.Mutex
	cfg          BudgetConfig
	samples      []usageSample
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

func (b *BudgetGuard) pruneLocked(now time.Time) {
	cutoff := now.Add(-24 * time.Hour)
	idx := 0
	for idx < len(b.samples) && !b.samples[idx].at.After(cutoff) {
		idx++
	}
	if idx > 0 {
		b.samples = append([]usageSample(nil), b.samples[idx:]...)
	}
	const maxSamples = 10000
	if len(b.samples) > maxSamples {
		b.samples = append([]usageSample(nil), b.samples[len(b.samples)-maxSamples:]...)
	}
}

// CheckAllowed 检查当前是否允许为指定工具发起新的自愈修复调用。
func (b *BudgetGuard) CheckAllowed(toolName string) error {
	if b == nil {
		return nil
	}
	now := b.nowUTC()
	hourCutoff := now.Add(-1 * time.Hour)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)

	var hourTokens, dayTokens, toolHourTokens int64
	var dayCost float64
	for _, s := range b.samples {
		dayTokens += s.tokens
		dayCost += s.costUSD
		if s.at.After(hourCutoff) {
			hourTokens += s.tokens
			if s.toolName == toolName {
				toolHourTokens += s.tokens
			}
		}
	}

	if b.cfg.MaxTokensPerHour > 0 && hourTokens >= b.cfg.MaxTokensPerHour {
		b.blockedTotal++
		return fmt.Errorf("%w: hourly tokens %d >= %d", ErrBudgetExceeded, hourTokens, b.cfg.MaxTokensPerHour)
	}
	if b.cfg.MaxTokensPerDay > 0 && dayTokens >= b.cfg.MaxTokensPerDay {
		b.blockedTotal++
		return fmt.Errorf("%w: daily tokens %d >= %d", ErrBudgetExceeded, dayTokens, b.cfg.MaxTokensPerDay)
	}
	if b.cfg.MaxTokensPerToolPerHour > 0 && toolHourTokens >= b.cfg.MaxTokensPerToolPerHour {
		b.blockedTotal++
		return fmt.Errorf("%w: tool %s hourly tokens %d >= %d", ErrBudgetExceeded, toolName, toolHourTokens, b.cfg.MaxTokensPerToolPerHour)
	}
	if b.cfg.MaxCostUSDPerDay > 0 && dayCost >= b.cfg.MaxCostUSDPerDay {
		b.blockedTotal++
		return fmt.Errorf("%w: daily cost $%.4f >= $%.4f", ErrBudgetExceeded, dayCost, b.cfg.MaxCostUSDPerDay)
	}
	return nil
}

// RecordUsage 记账单次 LLM 调用消耗。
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

	now := b.nowUTC()
	b.mu.Lock()
	b.pruneLocked(now)
	b.samples = append(b.samples, usageSample{
		at:       now,
		toolName: toolName,
		tokens:   total,
		costUSD:  cost,
	})
	b.mu.Unlock()
}

// Snapshot 返回当前配额使用画像。
func (b *BudgetGuard) Snapshot() BudgetSnapshot {
	if b == nil {
		return BudgetSnapshot{}
	}
	now := b.nowUTC()
	hourCutoff := now.Add(-1 * time.Hour)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)

	snap := BudgetSnapshot{
		BlockedTotal: b.blockedTotal,
		ToolHourly:   make(map[string]int64),
		Config:       b.cfg,
	}
	snap.Config.Now = nil
	for _, s := range b.samples {
		snap.TokensLastDay += s.tokens
		snap.CostLastDayUSD += s.costUSD
		if s.at.After(hourCutoff) {
			snap.TokensLastHour += s.tokens
			snap.ToolHourly[s.toolName] += s.tokens
		}
	}
	return snap
}
