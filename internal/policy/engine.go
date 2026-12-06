package policy

import (
	"context"
	"path"
	"sync"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// Rule 定义企业级 BYO 插件替换路由规则。
type Rule struct {
	NamespacePattern string            `json:"namespace_pattern"`
	TriggerEvent     string            `json:"trigger"`
	Plugin           string            `json:"plugin"`
	WebhookURL       string            `json:"url"`
	TimeoutMS        int               `json:"timeout_ms"`
	Headers          map[string]string `json:"headers,omitempty"`
}

// DispatchLog 记录策略引擎命中的外部 Webhook 调度审计日志。
type DispatchLog struct {
	EventID    string `json:"event_id"`
	EventType  string `json:"event_type"`
	Plugin     string `json:"plugin"`
	WebhookURL string `json:"webhook_url"`
	DryRun     bool   `json:"dry_run"`
}

// Engine 实现模式 C (registry-policy.yaml) 声明式事件策略匹配引擎。
type Engine struct {
	mu         sync.RWMutex
	rules      []Rule
	logs       []DispatchLog
	seenEvents map[string]bool
}

func NewEngine(rules []Rule) *Engine {
	return &Engine{
		rules:      rules,
		seenEvents: make(map[string]bool),
	}
}

func (e *Engine) RegisterSubscriptions(bus events.EventBus) {
	bus.Subscribe("*", e.HandleEvent)
}

// HandleEvent 匹配命名空间与事件类型，按 evt.ID 去重并在离线/MVP 骨架中以安全 DryRun 记录触发审计。
func (e *Engine) HandleEvent(_ context.Context, evt cloudevents.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if evt.ID != "" {
		if e.seenEvents[evt.ID] {
			return nil
		}
		e.seenEvents[evt.ID] = true
	}
	subject := evt.Subject
	for _, r := range e.rules {
		if r.TriggerEvent != evt.Type {
			continue
		}
		matched, _ := path.Match(r.NamespacePattern, subject)
		if r.NamespacePattern == "" || r.NamespacePattern == "*" || matched {
			e.logs = append(e.logs, DispatchLog{
				EventID:    evt.ID,
				EventType:  evt.Type,
				Plugin:     r.Plugin,
				WebhookURL: r.WebhookURL,
				DryRun:     true,
			})
		}
	}
	return nil
}

func (e *Engine) Logs() []DispatchLog {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make([]DispatchLog, len(e.logs))
	copy(cp, e.logs)
	return cp
}
