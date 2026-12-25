package model

import (
	"strings"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestValidateArtifactTransition(t *testing.T) {
	if err := ValidateArtifactTransition(ArtifactDraft, ArtifactPendingAudit); err != nil {
		t.Fatalf("expected valid transition draft->pending_audit: %v", err)
	}
	if err := ValidateArtifactTransition(ArtifactDraft, ArtifactActive); err == nil {
		t.Fatal("expected illegal skip transition draft->active to fail")
	}
	if err := ValidateArtifactTransition(ArtifactPendingAudit, ArtifactActive); err == nil {
		t.Fatal("expected illegal skip transition pending_audit->active to fail")
	}
	if err := ValidateArtifactTransition(ArtifactAuditRejected, ArtifactTesting); err == nil {
		t.Fatal("expected terminal state audit_rejected to block transitions")
	}
}

func TestValidateMutationLocksBlocksDarwinEscalation(t *testing.T) {
	parent := v1.ToolArtifact{
		ContentHash:     "sha256:parent",
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim", TimeoutMS: 5000, MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{"^https://api\\.sec\\.gov/.*"},
			ForbiddenSyscalls: []string{"os.system", "eval"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object", "required": []string{"ticker"}},
			OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd"}},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "v1"},
	}

	// 场景 1: Darwin 仅修改源码 -> 必须放行
	safeCand := parent
	safeCand.ActorRole = v1.ActorDarwin
	safeCand.ParentHash = parent.ContentHash
	safeCand.Payload.SourceCode = "v2"
	if err := ValidateMutationLocks(parent, safeCand); err != nil {
		t.Fatalf("expected code-only darwin mutation to pass, got %v", err)
	}

	// 场景 1b: Darwin 篡改 entrypoint / name / parent_hash 或大小写角色 -> 必须拒绝
	badEP := safeCand
	badEP.Payload.Entrypoint = "main.js:execute"
	if err := ValidateMutationLocks(parent, badEP); err == nil || !strings.Contains(err.Error(), "entrypoint") {
		t.Fatalf("expected entrypoint lock violation, got %v", err)
	}
	badName := safeCand
	badName.Name = "tool:evil"
	if err := ValidateMutationLocks(parent, badName); err == nil || !strings.Contains(err.Error(), "tool name") {
		t.Fatalf("expected tool name lock violation, got %v", err)
	}
	badParent := safeCand
	badParent.ParentHash = "sha256:other"
	if err := ValidateMutationLocks(parent, badParent); err == nil || !strings.Contains(err.Error(), "parent_hash") {
		t.Fatalf("expected parent_hash lock violation, got %v", err)
	}
	upperRole := badEP
	upperRole.ActorRole = v1.ActorRole(" DARWIN ")
	if err := ValidateMutationLocks(parent, upperRole); err == nil {
		t.Fatal("expected normalized darwin role to still be locked")
	}

	// 场景 1c: ValidateAliasRef 阻断内嵌 sha512: 哈希硬编码
	if err := ValidateAliasRef("tool:foo@sha512:deadbeef"); err == nil {
		t.Fatal("expected embedded sha512: alias ref rejected")
	}
	// 终态自流转拒绝
	if err := ValidateArtifactTransition(ArtifactAuditRejected, ArtifactAuditRejected); err == nil {
		t.Fatal("expected terminal self transition audit_rejected->audit_rejected rejected")
	}

	// 场景 2: Darwin 企图篡改 egress_allowlist 越权放行全网 -> 必须拒绝
	evilEgress := safeCand
	evilEgress.SecurityManifest.EgressAllowlist = []string{".*"}
	if err := ValidateMutationLocks(parent, evilEgress); err == nil || !strings.Contains(err.Error(), "security_manifest") {
		t.Fatalf("expected security_manifest lock violation, got %v", err)
	}

	// 场景 3: Darwin 企图篡改 output_schema -> 必须拒绝
	evilSchema := safeCand
	evilSchema.Contract.OutputSchema = map[string]any{"type": "object", "required": []string{"other_field"}}
	if err := ValidateMutationLocks(parent, evilSchema); err == nil || !strings.Contains(err.Error(), "schema lock") {
		t.Fatalf("expected schema lock violation, got %v", err)
	}

	// 场景 4: 人类开发者修改 security_manifest -> 允许
	humanCand := evilEgress
	humanCand.ActorRole = v1.ActorHuman
	if err := ValidateMutationLocks(parent, humanCand); err != nil {
		t.Fatalf("expected human mutation to be allowed, got %v", err)
	}
}

func TestValidateAliasRefAndTransitionMatrixCoverage(t *testing.T) {
	for _, valid := range []string{"tool:alpha@stable", "tool:ns/beta@canary", "tool:gamma@v2"} {
		if err := ValidateAliasRef(valid); err != nil {
			t.Errorf("expected valid alias ref %q, got %v", valid, err)
		}
	}
	for _, bad := range []string{"", " tool:a@stable", "tool:a b@stable", "tool:a@sha256:abc", "tool:a@SHA384:abc", "tool:a@blake3:abc", "tool:a", "@stable", "tool:@stable"} {
		if err := ValidateAliasRef(bad); err == nil {
			t.Errorf("expected invalid alias ref %q rejected", bad)
		}
	}
	// Non-terminal self-transitions allowed; terminal self-transitions and unknown states rejected
	for _, st := range []ArtifactState{ArtifactDraft, ArtifactPendingAudit, ArtifactTesting, ArtifactActive, ArtifactDeprecated} {
		if err := ValidateArtifactTransition(st, st); err != nil {
			t.Errorf("expected non-terminal self-transition %q->%q allowed, got %v", st, st, err)
		}
	}
	for _, st := range []ArtifactState{ArtifactAuditRejected, ArtifactTestFailed, ArtifactQuarantined} {
		if err := ValidateArtifactTransition(st, st); err == nil {
			t.Errorf("expected terminal self-transition %q->%q rejected", st, st)
		}
	}
	if err := ValidateArtifactTransition(ArtifactState("unknown"), ArtifactDraft); err == nil {
		t.Error("expected unknown source state rejected")
	}
}

func TestValidateMutationLocks_BlocksFSAllowlistChange(t *testing.T) {
	parent := v1.ToolArtifact{
		ContentHash:     "sha256:parent-fs",
		Name:            "tool:fs_demo",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectIdempotentWrite,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{},
			ForbiddenSyscalls: []string{"eval"},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	cand := parent
	cand.ActorRole = v1.ActorDarwin
	cand.ParentHash = parent.ContentHash
	cand.SecurityManifest = v1.SecurityManifest{
		EgressAllowlist:   []string{},
		FSAllowlist:       []v1.FSAllowRule{{Alias: "desk", Path: t.TempDir(), Mode: "rw"}},
		ForbiddenSyscalls: []string{"eval"},
	}
	if err := ValidateMutationLocks(parent, cand); err == nil {
		t.Fatal("expected darwin mutation adding fs_allowlist to be rejected")
	}
}
