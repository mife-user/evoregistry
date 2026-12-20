package hash

import (
	"encoding/json"
	"math"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type badMarshaler struct{}

func (badMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`{"dup":1,"dup":2}`), nil
}

type invalidUTF8Marshaler struct{}

func (invalidUTF8Marshaler) MarshalJSON() ([]byte, error) {
	return []byte{'"', 0xff, '"'}, nil
}

func TestCanonicalJSONAndHashEdgeCasesCoverage(t *testing.T) {
	// Nested types, numbers, json.Number, unicode key ordering
	in := map[string]any{
		"b":    json.Number("1.500"),
		"a":    []any{true, false, nil, -0.0, 0, uint64(42), "hi<>&"},
		"ü":    1,
		"z":    map[string]any{"inner": "val"},
		"num":  json.Number("1e-7"),
		"big":  json.Number("1e25"),
		"zero": json.Number("-0"),
	}
	b, err := CanonicalJSON(in)
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	if string(b) == "" {
		t.Fatal("expected non-empty canonical JSON")
	}

	// Reject NaN / Inf / duplicate keys / invalid UTF-8 / cyclic map
	if _, err := CanonicalJSON(math.NaN()); err == nil {
		t.Fatal("expected NaN rejected")
	}
	if _, err := CanonicalJSON(math.Inf(1)); err == nil {
		t.Fatal("expected +Inf rejected")
	}
	if _, err := CanonicalJSON(badMarshaler{}); err == nil {
		t.Fatal("expected duplicate-key json.Marshaler rejected")
	}
	if _, err := CanonicalJSON(invalidUTF8Marshaler{}); err == nil {
		t.Fatal("expected invalid UTF-8 json.Marshaler rejected")
	}
	cyc := map[string]any{}
	cyc["self"] = cyc
	if _, err := CanonicalJSON(cyc); err == nil {
		t.Fatal("expected cyclic map rejected")
	}

	// Schema fingerprint & tool hash deterministic
	fp1, err := ComputeSchemaFingerprint(map[string]any{"type": "object", "b": 1, "a": 2}, map[string]any{"type": "object"})
	if err != nil {
		t.Fatalf("ComputeSchemaFingerprint failed: %v", err)
	}
	fp2, err := ComputeSchemaFingerprint(map[string]any{"a": 2, "b": 1, "type": "object"}, map[string]any{"type": "object"})
	if err != nil || fp1 != fp2 {
		t.Fatalf("expected deterministic schema fingerprint: fp1=%q fp2=%q err=%v", fp1, fp2, err)
	}
	h1, err := ComputeToolHash(
		v1.SideEffectReadOnly,
		v1.RuntimeFingerprint{BaseImage: "python:3.11"},
		v1.SecurityManifest{EgressAllowlist: []string{"^https://a"}},
		v1.ContractSpec{SchemaFingerprint: fp1},
		v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	)
	if err != nil || h1 == "" {
		t.Fatalf("ComputeToolHash failed: h=%q err=%v", h1, err)
	}
	sig1 := ComputeErrorSignature("KeyError", "missing key annual_revenue")
	sig2 := ComputeErrorSignature("KeyError", "missing key annual_revenue")
	if sig1 == "" || sig1 != sig2 {
		t.Fatalf("expected deterministic non-empty error signature, got %q / %q", sig1, sig2)
	}
}
