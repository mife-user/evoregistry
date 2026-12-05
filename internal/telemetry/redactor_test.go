package telemetry

import (
	"strings"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestRedactorStripsSecretsAndPIIPreservingStructure(t *testing.T) {
	red := NewRedactor()
	input := map[string]any{
		"ticker":  "NVDA",
		"api_key": "sk-live-verysecret12345",
		"contact": "ceo@nvidia.example",
		"nested": map[string]any{
			"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload",
			"phone":         "13812345678",
			"safe_note":     "revenue query",
		},
	}

	cleaned := red.RedactMap(input)
	if cleaned["ticker"] != "NVDA" {
		t.Fatalf("expected non-sensitive field preserved, got %v", cleaned["ticker"])
	}
	if cleaned["api_key"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected api_key redacted, got %v", cleaned["api_key"])
	}
	if cleaned["contact"] != "<REDACTED_PII>" {
		t.Fatalf("expected email redacted, got %v", cleaned["contact"])
	}
	nested := cleaned["nested"].(map[string]any)
	if nested["authorization"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected nested authorization redacted, got %v", nested["authorization"])
	}
	if nested["phone"] != "<REDACTED_PII>" {
		t.Fatalf("expected phone redacted, got %v", nested["phone"])
	}
	if nested["safe_note"] != "revenue query" {
		t.Fatalf("expected safe_note intact, got %v", nested["safe_note"])
	}

	ex := red.RedactHTTPExchange(&v1.HTTPExchange{
		RequestMethod:  "GET",
		RequestURL:     "https://api.sec.gov/v1/company/NVDA",
		RequestHeaders: map[string]string{"Authorization": "Bearer sk-abc123456789", "X-Email": "a@b.com"},
		ResponseStatus: 400,
	})
	if strings.Contains(ex.RequestHeaders["Authorization"], "sk-") || ex.RequestHeaders["X-Email"] != "<REDACTED_PII>" {
		t.Fatalf("expected http exchange headers redacted, got %+v", ex.RequestHeaders)
	}
}
