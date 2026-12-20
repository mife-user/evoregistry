package cloudevents

import (
	"strings"
	"testing"
)

func TestNewEventEnvelopeAnd128BitID(t *testing.T) {
	evtNil := NewEvent(EventArtifactDraftCreated, "evoregistry://test", "sha256:abc", nil)
	if evtNil.SpecVersion != SpecVersion {
		t.Fatalf("expected specversion %q, got %q", SpecVersion, evtNil.SpecVersion)
	}
	if evtNil.DataContentType != "application/json" {
		t.Fatalf("expected application/json, got %q", evtNil.DataContentType)
	}
	if evtNil.Type != EventArtifactDraftCreated || evtNil.Source != "evoregistry://test" || evtNil.Subject != "sha256:abc" {
		t.Fatalf("unexpected envelope metadata: %+v", evtNil)
	}
	if evtNil.Data == nil || len(evtNil.Data) != 0 {
		t.Fatalf("expected non-nil empty Data map when nil passed, got %#v", evtNil.Data)
	}
	if evtNil.Time.IsZero() {
		t.Fatal("expected non-zero UTC event timestamp")
	}
	if !strings.HasPrefix(evtNil.ID, "evt-") || len(evtNil.ID) != len("evt-")+32 {
		t.Fatalf("expected 128-bit hex event ID (evt-<32hex>), got %q", evtNil.ID)
	}

	evt2 := NewEvent(EventRoutePromoted, "router", "tool:a@stable", map[string]any{"k": "v"})
	if evt2.ID == evtNil.ID {
		t.Fatalf("expected unique random event IDs, got duplicate %q", evt2.ID)
	}
	if evt2.Data["k"] != "v" {
		t.Fatalf("expected preserved data map, got %#v", evt2.Data)
	}
}
