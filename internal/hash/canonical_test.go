package hash

import (
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestCanonicalJSONKeyOrderInvariance(t *testing.T) {
	a := map[string]any{
		"b": 2,
		"a": map[string]any{"z": true, "m": "hello"},
	}
	b := map[string]any{
		"a": map[string]any{"m": "hello", "z": true},
		"b": 2,
	}

	ca, err := CanonicalJSON(a)
	if err != nil {
		t.Fatalf("canonical a failed: %v", err)
	}
	cb, err := CanonicalJSON(b)
	if err != nil {
		t.Fatalf("canonical b failed: %v", err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("expected identical canonical json, got %s vs %s", ca, cb)
	}
}

func TestComputeToolHashSensitivity(t *testing.T) {
	fp := v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 5000, MemoryLimitMB: 256}
	sec := v1.SecurityManifest{EgressAllowlist: []string{"^https://api\\.sec\\.gov/.*"}}
	contract := v1.ContractSpec{
		InputSchema:  map[string]any{"type": "object", "required": []string{"ticker"}},
		OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd"}},
	}
	sig, err := ComputeSchemaFingerprint(contract.InputSchema, contract.OutputSchema)
	if err != nil {
		t.Fatalf("schema fingerprint error: %v", err)
	}
	contract.SchemaFingerprint = sig

	h1, err := ComputeToolHash(v1.SideEffectReadOnly, fp, sec, contract, v1.ToolPayload{
		Entrypoint: "main:execute",
		SourceCode: "def execute(p): return {'revenue_usd': 1}",
	})
	if err != nil {
		t.Fatalf("hash1 failed: %v", err)
	}

	h2, err := ComputeToolHash(v1.SideEffectReadOnly, fp, sec, contract, v1.ToolPayload{
		Entrypoint: "main:execute",
		SourceCode: "def execute(p): return {'revenue_usd': 2}",
	})
	if err != nil {
		t.Fatalf("hash2 failed: %v", err)
	}

	if h1 == h2 {
		t.Fatalf("expected different hashes when source code changes, got same %s", h1)
	}
}
