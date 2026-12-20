package telemetry

import (
	"strings"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestRedactorAllPatternsAndJSONDepthCoverage(t *testing.T) {
	r := NewRedactor()
	samples := []string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc_def-123",
		"token=sk-1234567890abcdef",
		"aws=AKIAIOSFODNN7EXAMPLE gh=ghp_123456789012345678901234 slack=xoxb-123456789012",
		"https://admin:hunter2@db.example.com/path?api_key=mysecret&ok=1",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----",
		"contact alice@example.com or 13812345678",
	}
	for _, s := range samples {
		out := r.RedactString(s)
		if out == s {
			t.Errorf("expected redaction for %q, got unchanged", s)
		}
		if !strings.Contains(out, "<REDACTED_") {
			t.Errorf("expected <REDACTED_ marker in %q, got %q", s, out)
		}
	}

	// JSON string embedded inside string
	jIn := `{"api_key":"sk-abcdef123456","nested":{"email":"bob@example.com","list":["13912345678",123,true,null]}}`
	jOut := r.RedactString(jIn)
	if strings.Contains(jOut, "sk-abcdef123456") || strings.Contains(jOut, "bob@example.com") || strings.Contains(jOut, "13912345678") {
		t.Fatalf("JSON string not fully redacted: %s", jOut)
	}

	// RedactMap with nil, sensitive keys, nested map[string]string, slices
	if r.RedactMap(nil) != nil {
		t.Fatal("expected nil for RedactMap(nil)")
	}
	m := r.RedactMap(map[string]any{
		"password":   "p@ss",
		"headers":    map[string]string{"Authorization": "Bearer secret", "Accept": "application/json"},
		"payload":    `{"token":"tok-123"}`,
		"items":      []any{"alice@example.com", map[string]any{"secret": "s1"}},
		"str_slice":  []string{"13800138000", "safe"},
		"plain_num":  42,
		"plain_bool": true,
		"map_slice":  []map[string]any{{"token": "abc"}, {"ok": "bob@example.com"}},
		"smap_slice": []map[string]string{{"Authorization": "Bearer xyz", "k": "13812345678"}},
	})
	if m["password"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected password redacted, got %v", m["password"])
	}
	if m["headers"].(map[string]string)["Authorization"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected Authorization header redacted, got %v", m["headers"])
	}

	// HTTPExchange redaction helper
	if r.RedactHTTPExchange(nil) != nil {
		t.Fatal("expected nil for RedactHTTPExchange(nil)")
	}
	ex := r.RedactHTTPExchange(&v1.HTTPExchange{
		RequestURL:         "https://u:p@api.test/x?access_token=zzz",
		RequestHeaders:     map[string]string{"Cookie": "sid=1", "X-Other": "bob@example.com"},
		ResponseBodySample: `{"email":"a@b.com"}`,
	})
	if ex.RequestHeaders["Cookie"] != "<REDACTED_SECRET>" || strings.Contains(ex.RequestURL, "zzz") || strings.Contains(ex.ResponseBodySample, "a@b.com") {
		t.Fatalf("HTTPExchange not fully redacted: %+v", ex)
	}
	if got := r.redactValue(map[string]any{"email": "alice@example.com", "secret": "s"}); got == nil {
		t.Fatal("expected non-nil redactValue result")
	}
}
