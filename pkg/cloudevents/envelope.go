package cloudevents

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// 标准 CloudEvents v1.0 规范统一事件类型目录。
const (
	SpecVersion = "1.0"

	EventArtifactDraftCreated  = "io.evoregistry.artifact.draft_created.v1"
	EventArtifactAuditPassed   = "io.evoregistry.artifact.audit_passed.v1"
	EventArtifactAuditRejected = "io.evoregistry.artifact.audit_rejected.v1"
	EventArtifactTestPassed    = "io.evoregistry.artifact.test_passed.v1"
	EventArtifactTestFailed    = "io.evoregistry.artifact.test_failed.v1"
	EventTelemetrySLABreached  = "io.evoregistry.telemetry.sla_breached.v1"
	EventRouteBound            = "io.evoregistry.route.bound.v1"
	EventRoutePromoted         = "io.evoregistry.route.promoted.v1"
	EventRouteRolledBack       = "io.evoregistry.route.rolled_back.v1"
	EventRouteUnquarantined    = "io.evoregistry.route.unquarantined.v1"
	EventEvolutionQuarantined  = "io.evoregistry.evolution.quarantined.v1"
	EventApprovalRequested     = "io.evoregistry.approval.requested.v1"
	EventApprovalResolved      = "io.evoregistry.approval.resolved.v1"
)

// Event 遵循 CloudEvents v1.0 JSON 信封规范。
type Event struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject,omitempty"`
	Time            time.Time      `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	Data            map[string]any `json:"data"`
}

// NewEvent 构造标准 CloudEvents v1.0 事件信封。
func NewEvent(eventType, source, subject string, data map[string]any) Event {
	if data == nil {
		data = map[string]any{}
	}
	return Event{
		SpecVersion:     SpecVersion,
		ID:              newEventID(),
		Source:          source,
		Type:            eventType,
		Subject:         subject,
		Time:            time.Now().UTC(),
		DataContentType: "application/json",
		Data:            data,
	}
}

func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evt-%d", time.Now().UnixNano())
	}
	return "evt-" + hex.EncodeToString(b[:])
}
