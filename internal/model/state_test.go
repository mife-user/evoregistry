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
	safeCand.Payload.SourceCode = "v2"
	if err := ValidateMutationLocks(parent, safeCand); err != nil {
		t.Fatalf("expected code-only darwin mutation to pass, got %v", err)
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
