package policy

import (
	"context"
	"path"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const (
	maxPolicyLogs       = 500
	maxSeenEventEntries = 10000
	maxRateLimitKeys    = 4096
)

// Rule 定义企业级 BYO 插件替换路由规则。
type Rule struct {
	NamespacePattern   string            `json:"namespace_pattern"`
	TriggerEvent       string            `json:"trigger"`
	Plugin             string            `json:"plugin"`
	WebhookURL         string            `json:"url"`
	TimeoutMS          int               `json:"timeout_ms"`
	RateLimitPerMinute int               `json:"rate_limit_per_minute,omitempty"`
	DedupeWindowSec    int               `json:"dedupe_window_sec,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
}

// DispatchLog 记录策略引擎命中的外部 Webhook 调度审计日志（含限流与去重状态）。
type DispatchLog struct {
	EventID    string    `json:"event_id"`
	EventType  string    `json:"event_type"`
	Plugin     string    `json:"plugin"`
	WebhookURL string    `json:"webhook_url"`
	DryRun     bool      `json:"dry_run"`
	Throttled  bool      `json:"throttled,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

// EngineStats 汇总策略引擎调度与限流统计。
type EngineStats struct {
	DispatchedTotal   int64 `json:"dispatched_total"`
	ThrottledTotal    int64 `json:"throttled_total"`
	DeduplicatedTotal int64 `json:"deduplicated_total"`
}

// Engine 实现模式 C (registry-policy.yaml) 声明式事件策略匹配引擎，含告警限流与去重保护。
type Engine struct {
	mu                sync.RWMutex
	rules             []Rule
	logs              []DispatchLog
	seenEvents        map[string]time.Time
	rateWindows       map[string][]time.Time
	dedupeUntil       map[string]time.Time
	dispatchedTotal   int64
	throttledTotal    int64
	deduplicatedTotal int64
	now               func() time.Time
}

func NewEngine(rules []Rule) *Engine {
	return NewEngineWithClock(rules, nil)
}

// NewEngineWithClock 允许测试注入确定性时钟。
func NewEngineWithClock(rules []Rule, nowFn func() time.Time) *Engine {
	return &Engine{
		rules:       rules,
		seenEvents:  make(map[string]time.Time),
		rateWindows: make(map[string][]time.Time),
		dedupeUntil: make(map[string]time.Time),
		now:         nowFn,
	}
}

func (e *Engine) nowUTC() time.Time {
	if e.now != nil {
		return e.now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) RegisterSubscriptions(bus events.EventBus) {
	bus.Subscribe("*", e.HandleEvent)
}

// HandleEvent 匹配命名空间与事件类型，执行幂等去重、告警静默窗口与每分钟滑动窗口限流。
func (e *Engine) HandleEvent(_ context.Context, evt cloudevents.Event) error {
	now := e.nowUTC()
	e.mu.Lock()
	defer e.mu.Unlock()

	if evt.ID != "" {
		if _, exists := e.seenEvents[evt.ID]; exists {
			return nil
		}
		if len(e.seenEvents) >= maxSeenEventEntries {
			cutoff := now.Add(-10 * time.Minute)
			for k, ts := range e.seenEvents {
				if ts.Before(cutoff) {
					delete(e.seenEvents, k)
				}
			}
			if len(e.seenEvents) >= maxSeenEventEntries {
				for k := range e.seenEvents {
					delete(e.seenEvents, k)
					if len(e.seenEvents) < maxSeenEventEntries/2 {
						break
					}
				}
			}
		}
		e.seenEvents[evt.ID] = now
	}

	subject := evt.Subject
	for _, r := range e.rules {
		if r.TriggerEvent != evt.Type {
			continue
		}
		matched, _ := path.Match(r.NamespacePattern, subject)
		if !(r.NamespacePattern == "" || r.NamespacePattern == "*" || matched) {
			continue
		}

		alertKey := r.Plugin + "|" + evt.Type + "|" + subject

		// 1. 告警静默去重窗口检查
		if r.DedupeWindowSec > 0 {
			e.pruneAlertMapsLocked(now)
			if until, ok := e.dedupeUntil[alertKey]; ok && until.After(now) {
				e.deduplicatedTotal++
				e.appendLogLocked(DispatchLog{
					EventID:    evt.ID,
					EventType:  evt.Type,
					Plugin:     r.Plugin,
					WebhookURL: r.WebhookURL,
					DryRun:     true,
					Throttled:  true,
					Reason:     "deduplicated",
					Timestamp:  now,
				})
				continue
			}
		}

		// 2. 每分钟滑动窗口限流检查
		if r.RateLimitPerMinute > 0 {
			e.pruneAlertMapsLocked(now)
			winStart := now.Add(-1 * time.Minute)
			hist := e.rateWindows[alertKey]
			kept := hist[:0]
			for _, ts := range hist {
				if ts.After(winStart) {
					kept = append(kept, ts)
				}
			}
			if len(kept) >= r.RateLimitPerMinute {
				e.rateWindows[alertKey] = kept
				e.throttledTotal++
				e.appendLogLocked(DispatchLog{
					EventID:    evt.ID,
					EventType:  evt.Type,
					Plugin:     r.Plugin,
					WebhookURL: r.WebhookURL,
					DryRun:     true,
					Throttled:  true,
					Reason:     "rate_limited",
					Timestamp:  now,
				})
				continue
			}
			e.rateWindows[alertKey] = append(kept, now)
		}

		if r.DedupeWindowSec > 0 {
			e.dedupeUntil[alertKey] = now.Add(time.Duration(r.DedupeWindowSec) * time.Second)
		}
		e.dispatchedTotal++
		e.appendLogLocked(DispatchLog{
			EventID:    evt.ID,
			EventType:  evt.Type,
			Plugin:     r.Plugin,
			WebhookURL: r.WebhookURL,
			DryRun:     true,
			Timestamp:  now,
		})
	}
	return nil
}

func (e *Engine) pruneAlertMapsLocked(now time.Time) {
	if len(e.dedupeUntil) >= maxRateLimitKeys {
		for k, until := range e.dedupeUntil {
			if !until.After(now) {
				delete(e.dedupeUntil, k)
			}
		}
		if len(e.dedupeUntil) >= maxRateLimitKeys {
			for k := range e.dedupeUntil {
				delete(e.dedupeUntil, k)
				if len(e.dedupeUntil) < maxRateLimitKeys/2 {
					break
				}
			}
		}
	}
	if len(e.rateWindows) >= maxRateLimitKeys {
		winStart := now.Add(-1 * time.Minute)
		for k, hist := range e.rateWindows {
			kept := hist[:0]
			for _, ts := range hist {
				if ts.After(winStart) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(e.rateWindows, k)
			} else {
				e.rateWindows[k] = kept
			}
		}
		if len(e.rateWindows) >= maxRateLimitKeys {
			for k := range e.rateWindows {
				delete(e.rateWindows, k)
				if len(e.rateWindows) < maxRateLimitKeys/2 {
					break
				}
			}
		}
	}
}

func (e *Engine) appendLogLocked(l DispatchLog) {
	e.logs = append(e.logs, l)
	if len(e.logs) > maxPolicyLogs {
		e.logs = e.logs[len(e.logs)-maxPolicyLogs:]
	}
}

func (e *Engine) Logs() []DispatchLog {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make([]DispatchLog, len(e.logs))
	copy(cp, e.logs)
	return cp
}

// Stats 返回策略引擎调度与限流统计快照。
func (e *Engine) Stats() EngineStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return EngineStats{
		DispatchedTotal:   e.dispatchedTotal,
		ThrottledTotal:    e.throttledTotal,
		DeduplicatedTotal: e.deduplicatedTotal,
	}
}
