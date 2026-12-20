package darwin

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

func sanitizeNonNegFloat(v float64) (float64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

func satAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && (b == math.MinInt64 || a <= 0 || a < -b) {
		return 0
	}
	sum := a + b
	if sum < 0 {
		return 0
	}
	return sum
}

func safeAddFloat64(a, b float64) float64 {
	if math.IsNaN(a) || math.IsInf(a, 0) || a < 0 {
		a = 0
	}
	if math.IsNaN(b) || math.IsInf(b, 0) {
		return a
	}
	sum := a + b
	if math.IsNaN(sum) || sum < 0 {
		return 0
	}
	if math.IsInf(sum, 1) {
		return math.MaxFloat64
	}
	return sum
}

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
	owner       *BudgetGuard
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
	if cfg.MaxTokensPerHour < 0 {
		cfg.MaxTokensPerHour = 0
	}
	if cfg.MaxTokensPerDay < 0 {
		cfg.MaxTokensPerDay = 0
	}
	if cfg.MaxTokensPerToolPerHour < 0 {
		cfg.MaxTokensPerToolPerHour = 0
	}
	if v, ok := sanitizeNonNegFloat(cfg.MaxCostUSDPerDay); ok {
		cfg.MaxCostUSDPerDay = v
	} else {
		cfg.MaxCostUSDPerDay = 0
	}
	if v, ok := sanitizeNonNegFloat(cfg.CostPer1KPromptUSD); ok {
		cfg.CostPer1KPromptUSD = v
	} else {
		cfg.CostPer1KPromptUSD = 0
	}
	if v, ok := sanitizeNonNegFloat(cfg.CostPer1KCompletionUSD); ok {
		cfg.CostPer1KCompletionUSD = v
	} else {
		cfg.CostPer1KCompletionUSD = 0
	}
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
		dayTokens = satAddInt64(dayTokens, bk.tokens)
		dayCost = safeAddFloat64(dayCost, bk.costUSD)
		if bk.minuteEpoch > hourCutoff {
			hourTokens = satAddInt64(hourTokens, bk.tokens)
			for t, cnt := range bk.toolTokens {
				toolHourly[t] = satAddInt64(toolHourly[t], cnt)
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
	bk.tokens = satAddInt64(bk.tokens, deltaTokens)
	if !math.IsNaN(deltaCost) && !math.IsInf(deltaCost, 0) {
		bk.costUSD = safeAddFloat64(bk.costUSD, deltaCost)
	}
	if toolName != "" && deltaTokens != 0 {
		if bk.toolTokens == nil {
			bk.toolTokens = make(map[string]int64)
		}
		next := satAddInt64(bk.toolTokens[toolName], deltaTokens)
		if next <= 0 {
			delete(bk.toolTokens, toolName)
		} else {
			bk.toolTokens[toolName] = next
		}
	}
}

func (b *BudgetGuard) checkLimitsLocked(now time.Time, toolName string, pendingTokens int64, pendingCost float64) error {
	if pendingTokens < 0 {
		b.blockedTotal++
		return fmt.Errorf("%w: negative token request %d rejected", ErrBudgetExceeded, pendingTokens)
	}
	if math.IsNaN(pendingCost) || math.IsInf(pendingCost, 0) || pendingCost < 0 {
		b.blockedTotal++
		return fmt.Errorf("%w: invalid cost %v rejected", ErrBudgetExceeded, pendingCost)
	}
	hourTokens, dayTokens, dayCost, toolHourly := b.summarizeLocked(now)
	if b.cfg.MaxTokensPerHour > 0 && (hourTokens >= b.cfg.MaxTokensPerHour || pendingTokens > b.cfg.MaxTokensPerHour-hourTokens) {
		b.blockedTotal++
		return fmt.Errorf("%w: hourly tokens %d+%d > %d", ErrBudgetExceeded, hourTokens, pendingTokens, b.cfg.MaxTokensPerHour)
	}
	if b.cfg.MaxTokensPerDay > 0 && (dayTokens >= b.cfg.MaxTokensPerDay || pendingTokens > b.cfg.MaxTokensPerDay-dayTokens) {
		b.blockedTotal++
		return fmt.Errorf("%w: daily tokens %d+%d > %d", ErrBudgetExceeded, dayTokens, pendingTokens, b.cfg.MaxTokensPerDay)
	}
	if b.cfg.MaxTokensPerToolPerHour > 0 {
		curTool := toolHourly[toolName]
		if curTool >= b.cfg.MaxTokensPerToolPerHour || pendingTokens > b.cfg.MaxTokensPerToolPerHour-curTool {
			b.blockedTotal++
			return fmt.Errorf("%w: tool %s hourly tokens %d+%d > %d", ErrBudgetExceeded, toolName, curTool, pendingTokens, b.cfg.MaxTokensPerToolPerHour)
		}
	}
	if b.cfg.MaxCostUSDPerDay > 0 && (dayCost >= b.cfg.MaxCostUSDPerDay || (pendingCost > 0 && pendingCost > b.cfg.MaxCostUSDPerDay-dayCost)) {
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if estimatedTokens < 0 {
		b.blockedTotal++
		return BudgetReservation{}, fmt.Errorf("%w: negative estimated tokens %d rejected", ErrBudgetExceeded, estimatedTokens)
	}
	now := b.nowUTC()
	minEpoch := now.Unix() / 60
	estCost := (float64(estimatedTokens) / 1000.0) * b.cfg.CostPer1KPromptUSD
	if _, ok := sanitizeNonNegFloat(estCost); !ok {
		b.blockedTotal++
		return BudgetReservation{}, fmt.Errorf("%w: invalid estimated cost %v rejected", ErrBudgetExceeded, estCost)
	}
	if err := b.checkLimitsLocked(now, toolName, estimatedTokens, estCost); err != nil {
		return BudgetReservation{}, err
	}
	b.addBucketLocked(minEpoch, toolName, estimatedTokens, estCost)
	return BudgetReservation{
		owner:       b,
		toolName:    toolName,
		tokens:      estimatedTokens,
		costUSD:     estCost,
		minuteEpoch: minEpoch,
	}, nil
}

// Settle 用真实消耗结算并替换预占配额（若调用失败未产生消耗，传入零值即回滚预占）。
// 在 b.mu 内保护 res.settled，消除并发调用 Settle 的数据竞态并保持 BudgetReservation 值可复制。
func (b *BudgetGuard) Settle(res *BudgetReservation, actual TokenUsage) {
	if b == nil || res == nil {
		return
	}
	if res.owner != b {
		return
	}
	now := b.nowUTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	if res.settled {
		return
	}
	res.settled = true

	// 延迟超过 24 小时才结算的旧预占不再覆盖已轮转的新分钟桶
	curMin := now.Unix() / 60
	if res.minuteEpoch <= curMin-budgetBuckets {
		return
	}

	// 异常负数 Token 上报 fail-safe：保留原预占，避免恶意或错误上报退回配额
	if actual.PromptTokens < 0 || actual.CompletionTokens < 0 || actual.TotalTokens < 0 {
		return
	}

	prompt := actual.PromptTokens
	completion := actual.CompletionTokens
	actualTokens := actual.TotalTokens
	if actualTokens == 0 {
		actualTokens = satAddInt64(prompt, completion)
	}
	actualCost, okCost := sanitizeNonNegFloat(actual.EstimatedCostUSD)
	if !okCost {
		// 非法/非有限成本 fail-safe：保留原预占成本，防止 NaN/Inf/负数把预占清零退款
		actualCost = res.costUSD
	} else if actualCost == 0 && (b.cfg.CostPer1KPromptUSD > 0 || b.cfg.CostPer1KCompletionUSD > 0) {
		var calc float64
		hasBreakdown := prompt > 0 || completion > 0
		if hasBreakdown {
			calc = (float64(prompt)/1000.0)*b.cfg.CostPer1KPromptUSD +
				(float64(completion)/1000.0)*b.cfg.CostPer1KCompletionUSD
		} else if actualTokens > 0 {
			rate := math.Max(b.cfg.CostPer1KPromptUSD, b.cfg.CostPer1KCompletionUSD)
			calc = (float64(actualTokens) / 1000.0) * rate
		}
		if hasBreakdown || actualTokens > 0 {
			if math.IsInf(calc, 1) {
				actualCost = math.MaxFloat64
			} else if v, ok := sanitizeNonNegFloat(calc); ok {
				actualCost = v
			} else {
				actualCost = res.costUSD
			}
		}
	}
	b.addBucketLocked(res.minuteEpoch, res.toolName, actualTokens-res.tokens, actualCost-res.costUSD)
}

// RecordUsage 直接记账单次 LLM 调用消耗（兼容无预占场景；严格拒绝负数与 NaN/Inf）。
func (b *BudgetGuard) RecordUsage(toolName string, usage TokenUsage) {
	if b == nil {
		return
	}
	if usage.PromptTokens < 0 || usage.CompletionTokens < 0 || usage.TotalTokens < 0 {
		return
	}
	if math.IsNaN(usage.EstimatedCostUSD) || math.IsInf(usage.EstimatedCostUSD, 0) || usage.EstimatedCostUSD < 0 {
		return
	}
	total := usage.TotalTokens
	if total == 0 {
		total = satAddInt64(usage.PromptTokens, usage.CompletionTokens)
	}
	if total <= 0 && usage.EstimatedCostUSD <= 0 {
		return
	}
	cost := usage.EstimatedCostUSD
	if cost == 0 && (b.cfg.CostPer1KPromptUSD > 0 || b.cfg.CostPer1KCompletionUSD > 0) {
		calc := (float64(usage.PromptTokens)/1000.0)*b.cfg.CostPer1KPromptUSD +
			(float64(usage.CompletionTokens)/1000.0)*b.cfg.CostPer1KCompletionUSD
		if v, ok := sanitizeNonNegFloat(calc); ok {
			cost = v
		} else {
			return
		}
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
