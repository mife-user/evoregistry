package events

import (
	"context"
	"sync"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// MemoryBus 提供面向 --dev 与单元测试的进程内确定性事件总线。
// 采用顺序派发并维护最近 200 条事件审计环形缓存，既避免测试竞态又可供控制台实时观测。
type MemoryBus struct {
	mu       sync.RWMutex
	handlers map[string][]HandlerFunc
	recent   []cloudevents.Event
	maxKeep  int
}

func NewMemoryBus(maxKeep int) *MemoryBus {
	if maxKeep <= 0 {
		maxKeep = 200
	}
	return &MemoryBus{
		handlers: make(map[string][]HandlerFunc),
		maxKeep:  maxKeep,
	}
}

func (b *MemoryBus) Subscribe(eventType string, handler HandlerFunc) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventType] = append(b.handlers[eventType], handler)
}

func (b *MemoryBus) Publish(ctx context.Context, evt cloudevents.Event) error {
	b.mu.Lock()
	b.recent = append(b.recent, evt)
	if len(b.recent) > b.maxKeep {
		b.recent = b.recent[len(b.recent)-b.maxKeep:]
	}
	matched := make([]HandlerFunc, 0, len(b.handlers[evt.Type])+len(b.handlers["*"]))
	matched = append(matched, b.handlers[evt.Type]...)
	matched = append(matched, b.handlers["*"]...)
	b.mu.Unlock()

	var firstErr error
	for _, h := range matched {
		if err := h(ctx, evt); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (b *MemoryBus) RecentEvents(limit int) []cloudevents.Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.recent) {
		limit = len(b.recent)
	}
	out := make([]cloudevents.Event, limit)
	for i := 0; i < limit; i++ {
		out[i] = b.recent[len(b.recent)-1-i] // 按时间倒序返回最新事件
	}
	return out
}
