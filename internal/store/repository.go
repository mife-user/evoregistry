package store

import (
	"errors"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// ErrArtifactTransitionConflict 表示目标状态已被并发处理提交（附带证明或事件时视为幂等冲突）。
var ErrArtifactTransitionConflict = errors.New("artifact state transition conflict")

// ArtifactRecord 组合不可变制品体与其当前受控状态。
type ArtifactRecord struct {
	Artifact  v1.ToolArtifact     `json:"artifact"`
	State     model.ArtifactState `json:"state"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// Outbox 状态常量。
const (
	OutboxStatusPending    = "pending"
	OutboxStatusDispatched = "dispatched"
	OutboxStatusDeadLetter = "dead_letter"
)

// OutboxRecord 事务性发件箱记录，防止状态更新与事件发送双写不一致。
type OutboxRecord struct {
	Event         cloudevents.Event `json:"event"`
	Status        string            `json:"status"` // pending | dispatched | dead_letter
	RetryCount    int               `json:"retry_count,omitempty"`
	LastError     string            `json:"last_error,omitempty"`
	NextAttemptAt *time.Time        `json:"next_attempt_at,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at,omitempty"`
	DispatchedAt  *time.Time        `json:"dispatched_at,omitempty"`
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

	PutSkill(skill v1.SkillSpec) error
	GetSkill(name string) (v1.SkillSpec, bool)
	ListSkills() []v1.SkillSpec

	ListOutbox() []OutboxRecord
	GetOutbox(eventID string) (OutboxRecord, bool)
	ListPendingOutbox(now time.Time) []OutboxRecord
	TryClaimOutbox(eventID string, ttl time.Duration) bool
	ReleaseOutboxClaim(eventID string)
	MarkOutboxDispatched(eventID string) error
	RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error)
	RequeueDeadLetter(eventID string) (OutboxRecord, error)

	PutVCRCassette(c v1.VCRCassette) error
	GetVCRCassette(key string) (v1.VCRCassette, bool)
	ListVCRCassettes() []v1.VCRCassette
	DeleteVCRCassette(key string) error

	PutApproval(req v1.ApprovalRequest) error
	GetApproval(id string) (v1.ApprovalRequest, bool)
	ListApprovals() []v1.ApprovalRequest
}
