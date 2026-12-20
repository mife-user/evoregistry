package events

import (
	"context"
	"testing"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestMemoryBusLifecycleAndRingBufferCoverage(t *testing.T) {
	b0 := NewMemoryBus(0)
	if b0 == nil {
		t.Fatal("expected non-nil MemoryBus")
	}
	bus := NewMemoryBus(3)
	var specific, wildcard int
	bus.Subscribe(cloudevents.EventRouteBound, func(_ context.Context, _ cloudevents.Event) error {
		specific++
		return nil
	})
	bus.Subscribe("*", func(_ context.Context, _ cloudevents.Event) error {
		wildcard++
		return nil
	})
	for i := 0; i < 5; i++ {
		if err := bus.Publish(context.Background(), cloudevents.NewEvent(cloudevents.EventRouteBound, "src", "s", map[string]any{"i": i})); err != nil {
			t.Fatalf("Publish failed: %v", err)
		}
	}
	if specific != 5 || wildcard != 5 {
		t.Fatalf("expected 5 specific and 5 wildcard deliveries, got %d/%d", specific, wildcard)
	}
	if got := bus.RecentEvents(0); len(got) != 3 {
		t.Fatalf("expected ring buffer capped at 3, got %d", len(got))
	}
	if got := bus.RecentEvents(2); len(got) != 2 {
		t.Fatalf("expected 2 recent events, got %d", len(got))
	}
}
