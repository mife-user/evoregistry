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

// ErrArtifactAlreadyExists 表示不可变账本中已存在相同 ContentHash 的制品。
var ErrArtifactAlreadyExists = errors.New("artifact already exists (immutable ledger)")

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
	DeleteArtifact(contentHash string) error
	UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error)
	ListAttestations(contentHash string) []v1.Attestation

	PutRoute(route v1.AliasRoute) error
	GetRoute(aliasURI string) (v1.AliasRoute, bool)
	ListRoutes() []v1.AliasRoute
	DeleteRoute(aliasURI string) error

	PutSnapshot(snap v1.ForensicSnapshot) error
	GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool)
	LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool)
	ListSnapshots() []v1.ForensicSnapshot
	DeleteSnapshot(incidentID string) error

	PutEvolutionRun(run v1.EvolutionRun) error
	GetEvolutionRun(runID string) (v1.EvolutionRun, bool)
	ListEvolutionRuns() []v1.EvolutionRun
	DeleteEvolutionRun(runID string) error

	PutSkill(skill v1.SkillSpec) error
	GetSkill(name string) (v1.SkillSpec, bool)
	ListSkills() []v1.SkillSpec
	DeleteSkill(name string) error

	ListOutbox() []OutboxRecord
	GetOutbox(eventID string) (OutboxRecord, bool)
	DeleteOutbox(eventID string) error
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
	DeleteApproval(id string) error
}

// ErrOutboxLeaseLost 表示当前调用方已不再持有 Outbox 租约（已被过期接管）。
var ErrOutboxLeaseLost = errors.New("outbox lease is held by another owner")

// ErrApprovalConflict 表示审批工单状态与 CAS 预期状态不匹配。
var ErrApprovalConflict = errors.New("approval status conflict")

// ErrRouteConflict 表示路由记录版本号与 CAS 预期版本不匹配。
var ErrRouteConflict = errors.New("route version conflict")

// ErrEvolutionRunConflict 表示演化工单版本号与 CAS 预期版本不匹配。
var ErrEvolutionRunConflict = errors.New("evolution run version conflict")

// EvolutionRunCASStore 提供基于版本号的演化工单乐观锁 CAS 更新能力。
type EvolutionRunCASStore interface {
	PutEvolutionRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error)
}

// RouteCASStore 提供基于版本号的路由乐观锁 CAS 与原子 Outbox 广播能力。
type RouteCASStore interface {
	PutRouteCAS(expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error)
	DeleteRouteWithOutbox(aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error
}

// OutboxFencedStore 为支持 Fencing Token（ownerToken）与事务内原子预占的存储扩展契约。
// 保留 Store 接口向后兼容性；ledger.Service 与 OutboxRelay 优先走此接口消除跨副本误释租约与先 Claim 后 Insert 失效。
type OutboxFencedStore interface {
	TryClaimOutboxOwned(eventID, ownerToken string, ttl time.Duration) bool
	ReleaseOutboxClaimOwned(eventID, ownerToken string)
	RecordOutboxFailureOwned(eventID, ownerToken, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error)
	PutArtifactWithOutboxClaim(rec ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error
	UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (ArtifactRecord, error)
}

// ApprovalStoreExt 提供不吞错的审批读取与状态 CAS 更新能力，供审批/解封等 Fail-Closed 路径使用。
type ApprovalStoreExt interface {
	GetApprovalErr(id string) (v1.ApprovalRequest, bool, error)
	ListApprovalsErr() ([]v1.ApprovalRequest, error)
	UpdateApprovalCAS(expectedStatus string, updated v1.ApprovalRequest) error
}

// AttestationRecorder 支持在保持制品当前状态不变时追加审计/证明记录（避免同态转移触发 ErrArtifactTransitionConflict）。
type AttestationRecorder interface {
	RecordAttestation(contentHash string, expectedState model.ArtifactState, att v1.Attestation) error
}

type outboxLease struct {
	owner string
	until time.Time
}
