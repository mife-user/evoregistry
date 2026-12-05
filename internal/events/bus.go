package events

import (
	"context"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// HandlerFunc 处理 CloudEvents 事件的订阅回调函数。
type HandlerFunc func(ctx context.Context, evt cloudevents.Event) error

// EventBus 抽象跨组件事件总线（支持本地内存总线、NATS JetStream 或 HTTP Webhook）。
type EventBus interface {
	Publish(ctx context.Context, evt cloudevents.Event) error
	Subscribe(eventType string, handler HandlerFunc)
	RecentEvents(limit int) []cloudevents.Event
}
