package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/schema"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// SandboxDriver 抽象三级隔离沙盒驱动接口：
// Tier 0: LocalSubprocessDriver (Windows/macOS/Linux 本地研发)
// Tier 1: ContainerDriver (Docker/Podman)
// Tier 2: MicroVMDriver (Firecracker/gVisor/Wasmtime)
type SandboxDriver interface {
	Name() string
	Replay(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult
}

// LocalDriver 基于受控本地执行器实现跨平台 Tier 0 回放驱动。
type LocalDriver struct {
	name     string
	executor runtime.ToolExecutor
}

func NewLocalDriver(exec runtime.ToolExecutor) *LocalDriver {
	return &LocalDriver{name: "tier0-local-subprocess", executor: exec}
}

// NewLocalDriverWithName 允许指定自定义 Tier 0 驱动名称（如 mock 与真实 subprocess 区分）。
func NewLocalDriverWithName(exec runtime.ToolExecutor, name string) *LocalDriver {
	if strings.TrimSpace(name) == "" {
		name = "tier0-local-subprocess"
	}
	return &LocalDriver{name: name, executor: exec}
}

func (d *LocalDriver) Name() string {
	if d.name != "" {
		return d.name
	}
	return "tier0-local-subprocess"
}

func (d *LocalDriver) Replay(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	timeout := artifact.RuntimeFingerprint.TimeoutMS
	if timeout <= 0 {
		timeout = 5000
	}
	tCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	return d.executor.Execute(tCtx, artifact, input)
}

// Runner 是验证面“阅后即焚试车场”，负责拉取真实崩溃现场快照对候选制品执行回放验证与契约断言。
type Runner struct {
	driver      SandboxDriver
	store       store.Store
	ledger      *ledger.Service
	router      *alias.Router
	busMu       sync.RWMutex
	bus         events.EventBus
	schemaCache *schema.Cache
}

func NewRunner(driver SandboxDriver, st store.Store, led *ledger.Service, rt *alias.Router) *Runner {
	return &Runner{
		driver:      driver,
		store:       st,
		ledger:      led,
		router:      rt,
		schemaCache: schema.NewCache(512),
	}
}

func (r *Runner) RegisterSubscriptions(bus events.EventBus) {
	r.busMu.Lock()
	r.bus = bus
	r.busMu.Unlock()
	bus.Subscribe(cloudevents.EventArtifactAuditPassed, r.HandleAuditPassed)
}

func (r *Runner) getBus() events.EventBus {
	r.busMu.RLock()
	defer r.busMu.RUnlock()
	return r.bus
}

// HandleAuditPassed 消费静态审计通过事件，执行真实崩溃现场流量回放并决定是否推进至 active 及开启灰度/观察晋升。
func (r *Runner) HandleAuditPassed(ctx context.Context, evt cloudevents.Event) error {
	contentHash, _ := evt.Data["content_hash"].(string)
	runID, _ := evt.Data["run_id"].(string)

	rec, ok := r.store.GetArtifact(contentHash)
	if !ok {
		return fmt.Errorf("sandbox: artifact %s not found", contentHash)
	}
	// 幂等保护：若 Outbox 重试投递到达时该制品已推进离开 testing 态，直接跳过避免重复回放。
	if rec.State != model.ArtifactTesting {
		return nil
	}

	// 1. 准备回放输入：优先使用父版本真实崩溃快照的 InputPayload
	replayInput := map[string]any{"ticker": "NVDA", "year": 2025}
	incidentID := "synthetic-baseline"
	if rec.Artifact.ParentHash != "" {
		if snap, found := r.store.LatestSnapshotForHash(rec.Artifact.ParentHash); found {
			replayInput = snap.InputPayload
			incidentID = snap.IncidentID
		}
	}

	// 2. 在隔离沙盒驱动中执行真实流量回放
	execRes := r.driver.Replay(ctx, rec.Artifact, replayInput)

	// 3. 多维断言判定（退出状态 + 超时边界 + 输出必填字段契约）
	var failures []string
	if !execRes.Success {
		failures = append(failures, fmt.Sprintf("execution failed: %s - %s", execRes.ErrorType, execRes.ErrorMessage))
	}
	if rec.Artifact.RuntimeFingerprint.TimeoutMS > 0 && execRes.DurationMS > int64(rec.Artifact.RuntimeFingerprint.TimeoutMS) {
		failures = append(failures, fmt.Sprintf("timeout exceeded: %dms > %dms", execRes.DurationMS, rec.Artifact.RuntimeFingerprint.TimeoutMS))
	}
	if execRes.Success && len(rec.Artifact.Contract.OutputSchema) > 0 {
		var outVal any = execRes.Output
		if execRes.Output == nil && !schemaAllowsNull(rec.Artifact.Contract.OutputSchema) {
			outVal = map[string]any{}
		}
		cacheKey := rec.Artifact.ContentHash + ":output:" + rec.Artifact.Contract.SchemaFingerprint
		vErrs, cErr := r.schemaCache.Validate(cacheKey, rec.Artifact.Contract.OutputSchema, outVal)
		if cErr != nil {
			failures = append(failures, fmt.Sprintf("output contract schema invalid: %v", cErr))
		} else {
			for _, ve := range vErrs {
				failures = append(failures, fmt.Sprintf("output contract violation: %s", ve.Error()))
			}
		}
	}

	if len(failures) > 0 {
		att := &v1.Attestation{
			ContentHash: contentHash,
			Stage:       "sandbox_runner",
			Verdict:     "failed",
			Summary:     strings.Join(failures, "; "),
			Details: map[string]any{
				"driver":      r.driver.Name(),
				"incident_id": incidentID,
				"stderr_tail": execRes.StackTrace,
				"failures":    failures,
			},
			IssuedBy: "evoregistry-sandbox",
		}
		failEvt := cloudevents.NewEvent(
			cloudevents.EventArtifactTestFailed,
			"evoregistry://verify/sandbox",
			contentHash,
			map[string]any{
				"content_hash":    contentHash,
				"tool_name":       rec.Artifact.Name,
				"parent_hash":     rec.Artifact.ParentHash,
				"run_id":          runID,
				"stderr_tail":     execRes.StackTrace,
				"contract_errors": failures,
			},
		)
		_, err := r.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactTestFailed, att, &failEvt)
		if errors.Is(err, store.ErrArtifactTransitionConflict) {
			return nil
		}
		return err
	}

	// 非幂等写工具：在推进状态前先幂等创建待审批工单，防止状态已变 active 后 PutApproval 失败导致孤儿状态
	var pendingApproval *v1.ApprovalRequest
	if rec.Artifact.SideEffectLevel == v1.SideEffectNonIdempotent {
		var aliasURI string
		if r.router != nil {
			if route, found := r.router.FindAliasByTool(rec.Artifact.Name); found {
				aliasURI = route.AliasURI
			}
		}
		detID := deterministicApprovalID(contentHash)
		var existing v1.ApprovalRequest
		var exists bool
		if ext, ok := r.store.(store.ApprovalStoreExt); ok {
			var gErr error
			existing, exists, gErr = ext.GetApprovalErr(detID)
			if gErr != nil {
				return fmt.Errorf("get approval %s for D5 gate: %w", detID, gErr)
			}
		} else {
			existing, exists = r.store.GetApproval(detID)
		}
		if !exists {
			ap := v1.ApprovalRequest{
				ID:          detID,
				ToolName:    rec.Artifact.Name,
				AliasURI:    aliasURI,
				TargetHash:  contentHash,
				Action:      "promote_write_tool",
				Status:      "pending",
				RequestedBy: "evoregistry-sandbox",
				Reason:      fmt.Sprintf("non_idempotent tool %s passed sandbox (%s); human approval required before production rollout", rec.Artifact.Name, incidentID),
				CreatedAt:   time.Now().UTC(),
			}
			if err := r.store.PutApproval(ap); err != nil {
				return err
			}
			pendingApproval = &ap
		} else if existing.Status == "pending" {
			pendingApproval = &existing
		}
	}

	// D5 门禁：若存在待审批安全清单工单，或为 non_idempotent 写工具，则在人工审批通过前阻断进入 ArtifactActive
	var approvals []v1.ApprovalRequest
	if ext, ok := r.store.(store.ApprovalStoreExt); ok {
		var listErr error
		approvals, listErr = ext.ListApprovalsErr()
		if listErr != nil {
			return fmt.Errorf("list approvals for D5 security gate: %w", listErr)
		}
	} else {
		approvals = r.store.ListApprovals()
	}
	var pendingSecApproval bool
	for _, ap := range approvals {
		if ap.TargetHash == contentHash && ap.Action == "approve_security_manifest" && ap.Status == "pending" {
			pendingSecApproval = true
			break
		}
	}
	if rec.Artifact.SideEffectLevel == v1.SideEffectNonIdempotent || pendingSecApproval {
		att := &v1.Attestation{
			ContentHash: contentHash,
			Stage:       "sandbox_runner",
			Verdict:     "pending_approval",
			Summary:     fmt.Sprintf("forensic replay (%s) passed in %dms via %s; awaiting human approval before activation", incidentID, execRes.DurationMS, r.driver.Name()),
			Details: map[string]any{
				"driver":            r.driver.Name(),
				"incident_id":       incidentID,
				"duration_ms":       execRes.DurationMS,
				"approval_required": true,
			},
			IssuedBy: "evoregistry-sandbox",
		}
		if err := r.ledger.RecordAttestation(ctx, contentHash, model.ArtifactTesting, *att); err != nil {
			if errors.Is(err, store.ErrArtifactTransitionConflict) {
				if cur, found := r.store.GetArtifact(contentHash); found && cur.State != model.ArtifactTesting {
					return nil
				}
			}
			return err
		}
		if bus := r.getBus(); bus != nil && pendingApproval != nil {
			_ = bus.Publish(ctx, cloudevents.NewEvent(
				cloudevents.EventApprovalRequested,
				"evoregistry://verify/sandbox",
				contentHash,
				map[string]any{
					"approval_id": pendingApproval.ID,
					"tool_name":   pendingApproval.ToolName,
					"alias_uri":   pendingApproval.AliasURI,
					"target_hash": pendingApproval.TargetHash,
					"action":      pendingApproval.Action,
				},
			))
		}
		return nil
	}

	// 回放通过：签发 Attestation 推进至 active，并依据主版本当前健康度自动启动灰度或 Probation 观察晋升
	att := &v1.Attestation{
		ContentHash: contentHash,
		Stage:       "sandbox_runner",
		Verdict:     "passed",
		Summary:     fmt.Sprintf("forensic replay (%s) passed in %dms via %s", incidentID, execRes.DurationMS, r.driver.Name()),
		Details: map[string]any{
			"driver":      r.driver.Name(),
			"incident_id": incidentID,
			"duration_ms": execRes.DurationMS,
		},
		IssuedBy: "evoregistry-sandbox",
	}
	passEvt := cloudevents.NewEvent(
		cloudevents.EventArtifactTestPassed,
		"evoregistry://verify/sandbox",
		contentHash,
		map[string]any{
			"content_hash": contentHash,
			"tool_name":    rec.Artifact.Name,
			"parent_hash":  rec.Artifact.ParentHash,
			"run_id":       runID,
			"incident_id":  incidentID,
			"duration_ms":  execRes.DurationMS,
		},
	)
	if _, err := r.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactActive, att, &passEvt); err != nil {
		if errors.Is(err, store.ErrArtifactTransitionConflict) {
			return nil
		}
		return err
	}

	if r.router != nil {
		if route, found := r.router.FindAliasByTool(rec.Artifact.Name); found {
			if route.PrimaryHash != contentHash && route.CandidateHash != contentHash {
				primaryHealthy := true
				if pRec, ok := r.store.GetArtifact(route.PrimaryHash); ok && pRec.State != model.ArtifactActive {
					primaryHealthy = false
				}
				if _, err := r.router.StartCandidateRollout(ctx, route.AliasURI, contentHash, primaryHealthy, 5); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func deterministicApprovalID(contentHash string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(contentHash), "sha256:")
	if len(trimmed) >= 16 {
		return "apr-" + trimmed[:16]
	}
	return newApprovalID()
}

func newApprovalID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("apr-%d", time.Now().UnixNano())
	}
	return "apr-" + hex.EncodeToString(b[:])
}

func schemaAllowsNull(raw map[string]any) bool {
	if raw == nil {
		return false
	}
	switch t := raw["type"].(type) {
	case string:
		return t == "null"
	case []string:
		for _, item := range t {
			if item == "null" {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && s == "null" {
				return true
			}
		}
	}
	return false
}
