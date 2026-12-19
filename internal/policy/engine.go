package policy

import (
	"context"
	"net/http"
	"path"
	"strings"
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
	Secret             string            `json:"-"`
	CallbackURL        string            `json:"callback_url,omitempty"`
	Async              bool              `json:"async,omitempty"`
	DryRun             bool              `json:"dry_run,omitempty"`
	MaxRetries         int               `json:"max_retries,omitempty"`
	RoutingKey         string            `json:"-"`
	Severity           string            `json:"severity,omitempty"`
	EscalationPolicy   string            `json:"escalation_policy,omitempty"`
	NotifyChannels     []string          `json:"notify_channels,omitempty"`
	Channel            string            `json:"channel,omitempty"`
	MentionedList      []string          `json:"mentioned_list,omitempty"`
}

// DeliveryConfig 配置策略引擎的真实 Webhook 出向投递、HMAC 验签与双向异步回调参数。
type DeliveryConfig struct {
	LiveDelivery     bool
	SigningSecret    string
	CallbackBaseURL  string
	AllowPrivateIPs  bool
	HTTPClient       *http.Client
	MaxSignatureSkew time.Duration
	CallbackTTL      time.Duration
}

// DispatchLog 记录策略引擎命中的外部 Webhook 调度审计日志（含限流、去重与投递结果）。
type DispatchLog struct {
	EventID      string    `json:"event_id"`
	EventType    string    `json:"event_type"`
	DeliveryID   string    `json:"delivery_id,omitempty"`
	Plugin       string    `json:"plugin"`
	WebhookURL   string    `json:"webhook_url"`
	DryRun       bool      `json:"dry_run"`
	Throttled    bool      `json:"throttled,omitempty"`
	AsyncPending bool      `json:"async_pending,omitempty"`
	StatusCode   int       `json:"status_code,omitempty"`
	Error        string    `json:"error,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Timestamp    time.Time `json:"timestamp"`
}

// EngineStats 汇总策略引擎调度、限流与双向回调统计。
type EngineStats struct {
	DispatchedTotal        int64 `json:"dispatched_total"`
	DeliveredTotal         int64 `json:"delivered_total"`
	FailedTotal            int64 `json:"failed_total"`
	ThrottledTotal         int64 `json:"throttled_total"`
	DeduplicatedTotal      int64 `json:"deduplicated_total"`
	CallbacksReceivedTotal int64 `json:"callbacks_received_total"`
	CallbacksRejectedTotal int64 `json:"callbacks_rejected_total"`
}

// Engine 实现模式 C (registry-policy.yaml) 声明式事件策略匹配引擎，含告警限流、去重、HMAC 签名出向投递与双向异步回调。
type Engine struct {
	mu                     sync.RWMutex
	rules                  []Rule
	deliveryCfg            DeliveryConfig
	sharedTransport        *http.Transport
	onCallback             CallbackHandler
	logs                   []DispatchLog
	seenEvents             map[string]time.Time
	rateWindows            map[string][]time.Time
	dedupeUntil            map[string]time.Time
	callbacks              map[string]CallbackRecord
	dispatchedTotal        int64
	deliveredTotal         int64
	failedTotal            int64
	throttledTotal         int64
	deduplicatedTotal      int64
	callbacksReceivedTotal int64
	callbacksRejectedTotal int64
	now                    func() time.Time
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
		callbacks:   make(map[string]CallbackRecord),
		now:         nowFn,
	}
}

// SetDeliveryConfig 更新引擎出向投递、HMAC 签名与回调参数。
func (e *Engine) SetDeliveryConfig(cfg DeliveryConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deliveryCfg = cfg
	e.sharedTransport = newPolicyTransport(cfg.AllowPrivateIPs)
}

// LiveDeliveryEnabled 返回策略引擎当前是否允许真实出向 HTTP Webhook 投递。
func (e *Engine) LiveDeliveryEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.deliveryCfg.LiveDelivery
}

// SetLiveDeliveryEnabled 运行时热切换策略引擎 Webhook 实时出向投递开关。
func (e *Engine) SetLiveDeliveryEnabled(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deliveryCfg.LiveDelivery = enabled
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

type pendingDispatch struct {
	rule        Rule
	deliveryID  string
	callbackURL string
	secret      string
	dryRun      bool
	now         time.Time
}

// HandleEvent 匹配命名空间与事件类型，执行幂等去重、告警静默窗口与每分钟滑动窗口限流。
// 绝不在持有 e.mu 锁期间发起外部网络 HTTP 请求。
func (e *Engine) HandleEvent(ctx context.Context, evt cloudevents.Event) error {
	now := e.nowUTC()
	e.mu.Lock()

	if evt.ID != "" {
		if _, exists := e.seenEvents[evt.ID]; exists {
			e.mu.Unlock()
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

	cfg := e.deliveryCfg
	ttl := cfg.CallbackTTL
	if ttl <= 0 {
		ttl = defaultCallbackTTL
	}
	subject := evt.Subject
	var work []pendingDispatch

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
					DryRun:     !cfg.LiveDelivery || r.DryRun,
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
					DryRun:     !cfg.LiveDelivery || r.DryRun,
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

		deliveryID := newDeliveryID()
		callbackURL := strings.TrimSpace(r.CallbackURL)
		if callbackURL == "" && r.Async {
			callbackURL = strings.TrimSpace(cfg.CallbackBaseURL)
		}
		secret := strings.TrimSpace(r.Secret)
		if secret == "" {
			secret = strings.TrimSpace(cfg.SigningSecret)
		}
		isDryRun := !cfg.LiveDelivery || r.DryRun || strings.TrimSpace(r.WebhookURL) == ""

		if r.Async {
			e.registerCallbackLocked(CallbackRecord{
				DeliveryID: deliveryID,
				EventID:    evt.ID,
				EventType:  evt.Type,
				Subject:    subject,
				Plugin:     r.Plugin,
				Secret:     secret,
				Status:     callbackStatusPending,
				CreatedAt:  now,
				ExpiresAt:  now.Add(ttl),
			}, now)
		}

		if isDryRun {
			e.appendLogLocked(DispatchLog{
				EventID:      evt.ID,
				EventType:    evt.Type,
				DeliveryID:   deliveryID,
				Plugin:       r.Plugin,
				WebhookURL:   r.WebhookURL,
				DryRun:       true,
				AsyncPending: r.Async,
				Timestamp:    now,
			})
			continue
		}

		work = append(work, pendingDispatch{
			rule:        r,
			deliveryID:  deliveryID,
			callbackURL: callbackURL,
			secret:      secret,
			dryRun:      false,
			now:         now,
		})
	}
	e.mu.Unlock()

	// 锁外执行实际 Webhook HTTP 出向投递，派生有界总超时避免串联阻塞控制面事件总线
	if len(work) == 0 {
		return nil
	}
	e.mu.RLock()
	tr := e.sharedTransport
	e.mu.RUnlock()
	batchCtx, batchCancel := context.WithTimeout(ctx, 15*time.Second)
	defer batchCancel()
	for _, item := range work {
		statusCode, err := dispatchWebhookWithTransport(batchCtx, cfg, tr, item.rule, evt, item.deliveryID, item.callbackURL, item.secret)
		logEntry := DispatchLog{
			EventID:      evt.ID,
			EventType:    evt.Type,
			DeliveryID:   item.deliveryID,
			Plugin:       item.rule.Plugin,
			WebhookURL:   item.rule.WebhookURL,
			DryRun:       false,
			AsyncPending: item.rule.Async && err == nil,
			StatusCode:   statusCode,
			Timestamp:    item.now,
		}
		e.mu.Lock()
		if err != nil {
			logEntry.Error = err.Error()
			e.failedTotal++
			if item.rule.Async {
				if cur, exists := e.callbacks[item.deliveryID]; exists && cur.Status == callbackStatusPending {
					delete(e.callbacks, item.deliveryID)
				}
			}
		} else {
			e.deliveredTotal++
		}
		e.appendLogLocked(logEntry)
		e.mu.Unlock()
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

// Stats 返回策略引擎调度、限流与双向回调统计快照。
func (e *Engine) Stats() EngineStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return EngineStats{
		DispatchedTotal:        e.dispatchedTotal,
		DeliveredTotal:         e.deliveredTotal,
		FailedTotal:            e.failedTotal,
		ThrottledTotal:         e.throttledTotal,
		DeduplicatedTotal:      e.deduplicatedTotal,
		CallbacksReceivedTotal: e.callbacksReceivedTotal,
		CallbacksRejectedTotal: e.callbacksRejectedTotal,
	}
}
