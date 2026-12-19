package model

import (
	"errors"
	"fmt"
	"strings"

	"github.com/evoregistry/evoregistry/internal/hash"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// ArtifactState 单个内容寻址哈希制品的不可逆/受控生命周期状态机。
type ArtifactState string

const (
	ArtifactDraft         ArtifactState = "draft"
	ArtifactPendingAudit  ArtifactState = "pending_audit"
	ArtifactAuditRejected ArtifactState = "audit_rejected"
	ArtifactTesting       ArtifactState = "testing"
	ArtifactTestFailed    ArtifactState = "test_failed"
	ArtifactActive        ArtifactState = "active"
	ArtifactDeprecated    ArtifactState = "deprecated"
	ArtifactQuarantined   ArtifactState = "quarantined"
)

// EvolutionRunState 达尔文有界自愈工单状态机。
type EvolutionRunState string

const (
	RunOpen        EvolutionRunState = "open"
	RunMutating    EvolutionRunState = "mutating"
	RunVerifying   EvolutionRunState = "verifying"
	RunPromoted    EvolutionRunState = "promoted"
	RunQuarantined EvolutionRunState = "quarantined"

	MaxEvolutionAttempts = 3
)

// RouteMode 语义别名路由模式状态机。
type RouteMode string

const (
	RouteModeDirect          RouteMode = "direct"
	RouteModeShadowMirror    RouteMode = "shadow_mirror"
	RouteModeCanarySplit     RouteMode = "canary_split"
	RouteModeProbation       RouteMode = "probation"
	RouteModeQuarantinedOpen RouteMode = "quarantined_open"
)

var allowedArtifactTransitions = map[ArtifactState]map[ArtifactState]bool{
	ArtifactDraft: {
		ArtifactPendingAudit: true,
	},
	ArtifactPendingAudit: {
		ArtifactTesting:       true,
		ArtifactAuditRejected: true,
	},
	ArtifactTesting: {
		ArtifactActive:     true,
		ArtifactTestFailed: true,
	},
	ArtifactActive: {
		ArtifactDeprecated:  true,
		ArtifactQuarantined: true,
	},
	ArtifactDeprecated: {
		ArtifactQuarantined: true,
	},
}

// ValidateArtifactTransition 严格校验制品状态流转，杜绝跳过审计或沙盒直接上线，并禁止未知态与终态自流转。
func ValidateArtifactTransition(from, to ArtifactState) error {
	if from == to {
		switch from {
		case ArtifactDraft, ArtifactPendingAudit, ArtifactTesting, ArtifactActive, ArtifactDeprecated:
			return nil
		default:
			return fmt.Errorf("illegal artifact state transition: %s -> %s", from, to)
		}
	}
	targets, ok := allowedArtifactTransitions[from]
	if !ok || !targets[to] {
		return fmt.Errorf("illegal artifact state transition: %s -> %s", from, to)
	}
	return nil
}

// ValidateMutationLocks 实现 v4.0 权限与契约双锁：
// 当提交主体为 Darwin 自动演化引擎时，严禁修改安全清单、输入输出契约、副作用等级、入口点、工具名、父哈希与运行时指纹，仅允许重写 payload.source_code。
func ValidateMutationLocks(parent, candidate v1.ToolArtifact) error {
	normalizedRole := strings.ToLower(strings.TrimSpace(string(candidate.ActorRole)))
	if normalizedRole != string(v1.ActorDarwin) {
		return nil
	}
	if parent.ContentHash == "" {
		return errors.New("darwin mutation requires a valid parent artifact")
	}
	if candidate.ParentHash != parent.ContentHash {
		return fmt.Errorf("privilege lock violation: darwin parent_hash mismatch (%s != %s)", candidate.ParentHash, parent.ContentHash)
	}
	if candidate.Name != parent.Name {
		return fmt.Errorf("privilege lock violation: darwin cannot alter tool name (%s -> %s)", parent.Name, candidate.Name)
	}
	if strings.TrimSpace(candidate.Payload.Entrypoint) != strings.TrimSpace(parent.Payload.Entrypoint) {
		return fmt.Errorf("privilege lock violation: darwin cannot alter payload.entrypoint (%s -> %s)", parent.Payload.Entrypoint, candidate.Payload.Entrypoint)
	}
	if strings.TrimSpace(candidate.Description) != strings.TrimSpace(parent.Description) {
		return fmt.Errorf("privilege lock violation: darwin cannot alter description")
	}

	// 1. 副作用等级锁定（空值规范化为 read_only，避免 SeedActiveArtifact 基线差异误杀合法自愈）
	parentSE := parent.SideEffectLevel
	if parentSE == "" {
		parentSE = v1.SideEffectReadOnly
	}
	candSE := candidate.SideEffectLevel
	if candSE == "" {
		candSE = v1.SideEffectReadOnly
	}
	if parentSE != candSE {
		return fmt.Errorf("privilege lock violation: darwin cannot alter side_effect_level (%s -> %s)", parentSE, candSE)
	}

	// 2. 安全清单锁定（防止 LLM 自行放宽 egress_allowlist 或删除 forbidden_syscalls）
	parentSec, err := hash.CanonicalJSON(parent.SecurityManifest)
	if err != nil {
		return err
	}
	candSec, err := hash.CanonicalJSON(candidate.SecurityManifest)
	if err != nil {
		return err
	}
	if string(parentSec) != string(candSec) {
		return errors.New("privilege lock violation: darwin cannot modify security_manifest")
	}

	// 3. 运行时指纹锁定（防止 LLM 修改基础镜像、超时或内存配额）
	parentFP, err := hash.CanonicalJSON(parent.RuntimeFingerprint)
	if err != nil {
		return err
	}
	candFP, err := hash.CanonicalJSON(candidate.RuntimeFingerprint)
	if err != nil {
		return err
	}
	if string(parentFP) != string(candFP) {
		return errors.New("privilege lock violation: darwin cannot modify runtime_fingerprint")
	}

	// 4. Schema 契约双锁（防止 LLM 漂移 Input/Output JSON Schema）
	parentSchemaSig, err := hash.ComputeSchemaFingerprint(parent.Contract.InputSchema, parent.Contract.OutputSchema)
	if err != nil {
		return err
	}
	candSchemaSig, err := hash.ComputeSchemaFingerprint(candidate.Contract.InputSchema, candidate.Contract.OutputSchema)
	if err != nil {
		return err
	}
	if parentSchemaSig != candSchemaSig {
		return errors.New("schema lock violation: darwin cannot alter input_schema or output_schema")
	}

	return nil
}

// ValidateAliasRef 严格校验语义别名引用格式（如 tool:name@stable），禁止大小写 sha256: 哈希硬编码与畸形空段。
func ValidateAliasRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || trimmed != ref {
		return fmt.Errorf("invalid alias ref %q: empty or surrounding whitespace", ref)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return fmt.Errorf("invalid alias ref %q: contains whitespace", ref)
	}
	lower := strings.ToLower(trimmed)
	for _, algo := range []string{"sha256:", "sha512:", "sha384:", "sha3-256:", "sha1:", "blake3:", "md5:"} {
		if strings.Contains(lower, algo) {
			return fmt.Errorf("alias ref %q violates alias-only rule (content hash forbidden)", ref)
		}
	}
	parts := strings.Split(trimmed, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("invalid alias ref %q: expected <tool>@<tag>", ref)
	}
	if strings.HasSuffix(parts[0], ":") {
		return fmt.Errorf("invalid alias ref %q: missing tool name after ':'", ref)
	}
	return nil
}
