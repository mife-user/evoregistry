package ledger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/hash"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/schema"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// Service 是控制面唯一状态权威源（The Ledger Purist），只维护内容寻址哈希、证明链与事务发件箱。
type Service struct {
	store     store.Store
	bus       events.EventBus
	outboxCfg OutboxRelayConfig
}

func NewService(st store.Store, bus events.EventBus) *Service {
	return NewServiceWithConfig(st, bus, DefaultOutboxRelayConfig())
}

// NewServiceWithConfig 允许注入与 OutboxRelay 保持一致的退避/最大重试配置。
func NewServiceWithConfig(st store.Store, bus events.EventBus, cfg OutboxRelayConfig) *Service {
	return &Service{
		store:     st,
		bus:       bus,
		outboxCfg: normalizeOutboxConfig(cfg),
	}
}

func (s *Service) nowUTC() time.Time {
	if s.outboxCfg.Now != nil {
		return s.outboxCfg.Now().UTC()
	}
	return time.Now().UTC()
}

// SubmitArtifact 校验并计算内容寻址哈希，以 draft 写入后推进至 pending_audit，并通过 Outbox 发布审计事件。
func (s *Service) SubmitArtifact(ctx context.Context, art v1.ToolArtifact, runID string) (store.ArtifactRecord, error) {
	if strings.TrimSpace(art.Name) == "" {
		return store.ArtifactRecord{}, fmt.Errorf("artifact name is required")
	}
	if art.SideEffectLevel == "" {
		art.SideEffectLevel = v1.SideEffectReadOnly
	}
	if art.ActorRole == "" {
		art.ActorRole = v1.ActorHuman
	}
	if art.CreatedAt.IsZero() {
		art.CreatedAt = time.Now().UTC()
	}

	if err := validateContractSchemas(art.Contract); err != nil {
		return store.ArtifactRecord{}, err
	}

	schemaSig, err := hash.ComputeSchemaFingerprint(art.Contract.InputSchema, art.Contract.OutputSchema)
	if err != nil {
		return store.ArtifactRecord{}, fmt.Errorf("compute schema fingerprint: %w", err)
	}
	art.Contract.SchemaFingerprint = schemaSig

	computedHash, err := hash.ComputeToolHash(
		art.SideEffectLevel,
		art.RuntimeFingerprint,
		art.SecurityManifest,
		art.Contract,
		art.Payload,
	)
	if err != nil {
		return store.ArtifactRecord{}, fmt.Errorf("compute content hash: %w", err)
	}
	if art.ContentHash != "" && art.ContentHash != computedHash {
		return store.ArtifactRecord{}, fmt.Errorf("content_hash mismatch: provided %s != computed %s", art.ContentHash, computedHash)
	}
	art.ContentHash = computedHash

	evt := cloudevents.NewEvent(
		cloudevents.EventArtifactDraftCreated,
		"evoregistry://core/ledger",
		art.ContentHash,
		map[string]any{
			"tool_name":    art.Name,
			"content_hash": art.ContentHash,
			"parent_hash":  art.ParentHash,
			"actor_role":   string(art.ActorRole),
			"run_id":       runID,
		},
	)

	rec := store.ArtifactRecord{
		Artifact:  art,
		State:     model.ArtifactPendingAudit, // draft -> pending_audit 原子推进
		UpdatedAt: time.Now().UTC(),
	}
	owner := ""
	fs, hasFenced := s.store.(store.OutboxFencedStore)
	if s.bus != nil && hasFenced {
		// 事务内原子写入并预占租约，彻底消除 SQLStore 先 Claim 后 Insert 失效与跨副本误释租约
		owner = newLeaseOwnerToken()
		if err := fs.PutArtifactWithOutboxClaim(rec, &evt, owner, defaultOutboxClaimTTL); err != nil {
			return store.ArtifactRecord{}, err
		}
		defer fs.ReleaseOutboxClaimOwned(evt.ID, owner)
	} else {
		if err := s.store.PutArtifact(rec, &evt); err != nil {
			return store.ArtifactRecord{}, err
		}
	}

	if s.bus != nil {
		if pubErr := s.bus.Publish(ctx, evt); pubErr == nil {
			if markErr := s.store.MarkOutboxDispatched(evt.ID); markErr != nil {
				slog.Warn("outbox mark dispatched failed after submit publish", "event_id", evt.ID, "error", markErr)
			}
		} else if ctx.Err() == nil {
			delay := computeOutboxBackoff(s.outboxCfg.BaseBackoff, s.outboxCfg.MaxBackoff, 0)
			if hasFenced && owner != "" {
				_, _ = fs.RecordOutboxFailureOwned(evt.ID, owner, pubErr.Error(), s.nowUTC().Add(delay), s.outboxCfg.MaxRetries)
			} else {
				_, _ = s.store.RecordOutboxFailure(evt.ID, pubErr.Error(), s.nowUTC().Add(delay), s.outboxCfg.MaxRetries)
			}
		}
	}
	// 返回最新状态（同步内存总线可能已在处理链中推进其状态）
	if updated, ok := s.store.GetArtifact(art.ContentHash); ok {
		return updated, nil
	}
	return rec, nil
}

// SeedActiveArtifact 用于本地 --dev 初始化预置演示工具，直接写入已验证的 active 基线版本。
func (s *Service) SeedActiveArtifact(art v1.ToolArtifact) (store.ArtifactRecord, error) {
	if art.CreatedAt.IsZero() {
		art.CreatedAt = time.Now().UTC()
	}
	if err := validateContractSchemas(art.Contract); err != nil {
		return store.ArtifactRecord{}, err
	}
	schemaSig, err := hash.ComputeSchemaFingerprint(art.Contract.InputSchema, art.Contract.OutputSchema)
	if err != nil {
		return store.ArtifactRecord{}, err
	}
	art.Contract.SchemaFingerprint = schemaSig
	computedHash, err := hash.ComputeToolHash(art.SideEffectLevel, art.RuntimeFingerprint, art.SecurityManifest, art.Contract, art.Payload)
	if err != nil {
		return store.ArtifactRecord{}, err
	}
	art.ContentHash = computedHash

	rec := store.ArtifactRecord{
		Artifact:  art,
		State:     model.ArtifactActive,
		UpdatedAt: time.Now().UTC(),
	}
	if err := s.store.PutArtifact(rec, nil); err != nil {
		return store.ArtifactRecord{}, err
	}
	return rec, nil
}

// TransitionWithAttestation 记录审计/沙盒签名证明并推进状态机，同步将事件写入 Outbox 并分发。
func (s *Service) TransitionWithAttestation(
	ctx context.Context,
	contentHash string,
	to model.ArtifactState,
	att *v1.Attestation,
	evt *cloudevents.Event,
) (store.ArtifactRecord, error) {
	if att != nil && att.ID == "" {
		att.ID = newAttestationID()
		att.IssuedAt = time.Now().UTC()
	}
	var rec store.ArtifactRecord
	var err error
	var owner string
	fs, hasFenced := s.store.(store.OutboxFencedStore)
	if evt != nil && s.bus != nil {
		if hasFenced {
			owner = newLeaseOwnerToken()
			rec, err = fs.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, evt, owner, defaultOutboxClaimTTL)
			if err != nil {
				return store.ArtifactRecord{}, err
			}
			defer fs.ReleaseOutboxClaimOwned(evt.ID, owner)
		} else {
			rec, err = s.store.UpdateArtifactState(contentHash, to, att, evt)
			if err != nil {
				return store.ArtifactRecord{}, err
			}
		}
	} else {
		rec, err = s.store.UpdateArtifactState(contentHash, to, att, evt)
		if err != nil {
			return store.ArtifactRecord{}, err
		}
	}
	if evt != nil && s.bus != nil {
		if pubErr := s.bus.Publish(ctx, *evt); pubErr == nil {
			if markErr := s.store.MarkOutboxDispatched(evt.ID); markErr != nil {
				slog.Warn("outbox mark dispatched failed after transition publish", "event_id", evt.ID, "error", markErr)
			}
		} else if ctx.Err() == nil {
			delay := computeOutboxBackoff(s.outboxCfg.BaseBackoff, s.outboxCfg.MaxBackoff, 0)
			if hasFenced && owner != "" {
				_, _ = fs.RecordOutboxFailureOwned(evt.ID, owner, pubErr.Error(), s.nowUTC().Add(delay), s.outboxCfg.MaxRetries)
			} else {
				_, _ = s.store.RecordOutboxFailure(evt.ID, pubErr.Error(), s.nowUTC().Add(delay), s.outboxCfg.MaxRetries)
			}
		}
	}
	if updated, ok := s.store.GetArtifact(contentHash); ok {
		return updated, nil
	}
	return rec, nil
}

// RecordAttestation 在保持制品预期状态不变的前提下追加证明记录（用于 ArtifactTesting 审批门禁等场景）。
func (s *Service) RecordAttestation(
	ctx context.Context,
	contentHash string,
	expectedState model.ArtifactState,
	att v1.Attestation,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(att.ID) == "" {
		att.ID = newAttestationID()
	}
	if att.IssuedAt.IsZero() {
		att.IssuedAt = time.Now().UTC()
	}
	if att.ContentHash != "" && att.ContentHash != contentHash {
		return fmt.Errorf("attestation content_hash %q does not match %q", att.ContentHash, contentHash)
	}
	att.ContentHash = contentHash
	if ar, ok := s.store.(store.AttestationRecorder); ok {
		return ar.RecordAttestation(contentHash, expectedState, att)
	}
	rec, found := s.store.GetArtifact(contentHash)
	if !found {
		return fmt.Errorf("artifact %s not found", contentHash)
	}
	if expectedState != "" && rec.State != expectedState {
		return fmt.Errorf("%w: artifact %s in state %s, want %s", store.ErrArtifactTransitionConflict, contentHash, rec.State, expectedState)
	}
	return fmt.Errorf("store does not support RecordAttestation for %s", contentHash)
}

// ValidateSkillReferences 强制校验 Skill DAG 仅可引用语义别名 (@Alias)，严禁硬编码底层哈希。
func ValidateSkillReferences(skill v1.SkillSpec) error {
	for _, n := range skill.Nodes {
		if err := model.ValidateAliasRef(n.ToolRef); err != nil {
			return fmt.Errorf("skill node %q violates alias-only rule: %w", n.ID, err)
		}
	}
	return nil
}

func (s *Service) GetArtifact(contentHash string) (store.ArtifactRecord, bool) {
	return s.store.GetArtifact(contentHash)
}

func (s *Service) ListArtifacts() []store.ArtifactRecord {
	return s.store.ListArtifacts()
}

func (s *Service) ListAttestations(contentHash string) []v1.Attestation {
	return s.store.ListAttestations(contentHash)
}

func validateContractSchemas(contract v1.ContractSpec) error {
	if len(contract.InputSchema) > 0 {
		if _, err := schema.Compile(contract.InputSchema); err != nil {
			return fmt.Errorf("invalid input_schema: %w", err)
		}
	}
	if len(contract.OutputSchema) > 0 {
		if _, err := schema.Compile(contract.OutputSchema); err != nil {
			return fmt.Errorf("invalid output_schema: %w", err)
		}
	}
	return nil
}

func newAttestationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("att-%d", time.Now().UnixNano())
	}
	return "att-" + hex.EncodeToString(b[:])
}

func newLeaseOwnerToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("lease-%d", time.Now().UnixNano())
	}
	return "lease-" + hex.EncodeToString(b[:])
}
