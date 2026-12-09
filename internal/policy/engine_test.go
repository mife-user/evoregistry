package policy

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestPolicyEngineRateLimitAndDedupe(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	eng := NewEngineWithClock([]Rule{
		{
			NamespacePattern:   "*",
			TriggerEvent:       cloudevents.EventEvolutionQuarantined,
			Plugin:             "oncall_alert",
			WebhookURL:         "https://alerts.internal/hook",
			RateLimitPerMinute: 2,
		},
		{
			NamespacePattern: "*",
			TriggerEvent:     cloudevents.EventTelemetrySLABreached,
			Plugin:           "sla_pager",
			WebhookURL:       "https://pager.internal/hook",
			DedupeWindowSec:  30,
		},
	}, func() time.Time { return now })

	// 1. 同一分钟内触发 3 次熔断告警 -> 前 2 次放行，第 3 次限流
	for i := 0; i < 3; i++ {
		evt := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "darwin", "tool:a", nil)
		evt.ID = fmt.Sprintf("q-%d", i)
		if err := eng.HandleEvent(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
	}
	stats := eng.Stats()
	if stats.DispatchedTotal != 2 || stats.ThrottledTotal != 1 {
		t.Fatalf("unexpected rate limit stats: %+v", stats)
	}

	// 推进 61 秒后窗口重置，再次触发放行
	now = now.Add(61 * time.Second)
	evtAfter := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "darwin", "tool:a", nil)
	evtAfter.ID = "q-after"
	_ = eng.HandleEvent(context.Background(), evtAfter)
	if eng.Stats().DispatchedTotal != 3 {
		t.Fatalf("expected dispatch allowed after window reset, got %+v", eng.Stats())
	}

	// 2. 30 秒静默去重窗口内连续触发 SLA 告警 -> 仅放行 1 次，第 2 次去重
	s1 := cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", "tool:b", nil)
	s1.ID = "s-1"
	s2 := cloudevents.NewEvent(cloudevents.EventTelemetrySLABreached, "tel", "tool:b", nil)
	s2.ID = "s-2"
	_ = eng.HandleEvent(context.Background(), s1)
	_ = eng.HandleEvent(context.Background(), s2)
	if eng.Stats().DeduplicatedTotal != 1 {
		t.Fatalf("expected 1 deduplicated SLA alert, got %+v", eng.Stats())
	}
}
