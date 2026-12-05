package store

import (
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// ArtifactRecord 组合不可变制品体与其当前受控状态。
type ArtifactRecord struct {
	Artifact  v1.ToolArtifact     `json:"artifact"`
	State     model.ArtifactState `json:"state"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// OutboxRecord 事务性发件箱记录，防止状态更新与事件发送双写不一致。
type OutboxRecord struct {
	Event        cloudevents.Event `json:"event"`
	Status       string            `json:"status"` // pending | dispatched
	CreatedAt    time.Time         `json:"created_at"`
	DispatchedAt *time.Time        `json:"dispatched_at,omitempty"`
}

// Store 抽象控制面持久化接口，便于在 MemoryWAL / SQLite / PostgreSQL 之间无缝替换。
type Store interface {
	PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error
	GetArtifact(contentHash string) (ArtifactRecord, bool)
	ListArtifacts() []ArtifactRecord
	UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error)
	ListAttestations(contentHash string) []v1.Attestation

	PutRoute(route v1.AliasRoute) error
	GetRoute(aliasURI string) (v1.AliasRoute, bool)
	ListRoutes() []v1.AliasRoute

	PutSnapshot(snap v1.ForensicSnapshot) error
	GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool)
	LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool)
	ListSnapshots() []v1.ForensicSnapshot

	PutEvolutionRun(run v1.EvolutionRun) error
	GetEvolutionRun(runID string) (v1.EvolutionRun, bool)
	ListEvolutionRuns() []v1.EvolutionRun

	ListOutbox() []OutboxRecord
	MarkOutboxDispatched(eventID string) error
}
