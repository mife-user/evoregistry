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

func TestRedactorUpgradedPatternsAndTypes(t *testing.T) {
	red := NewRedactor()

	// 1. Base64 Bearer (+/=), JWT, PEM, URL userinfo, sensitive query params, cloud keys
	raw := strings.Join([]string{
		"Authorization: Bearer abc+def/ghi=jkl~123",
		"jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----",
		"postgres://admin:supersecret@db.internal:5432/evo?token=xyz999&api_key=k123&ok=1",
		"aws=AKIAIOSFODNN7EXAMPLE",
		"gh=ghp_1234567890abcdefghij123456",
		"sl=xoxb-123456-abcdef-xyz",
		"Basic dXNlcjpzZWNyZXQ=",
		"redis://:redispass@cache.internal:6379/0",
		"https://app.example/cb#access_token=fragsecret&code=oauthcode1",
		"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEITRUNCATEDSECRET",
		"jwtpad=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc==",
	}, "\n")
	cleaned := red.RedactString(raw)
	for _, leaked := range []string{"abc+def/ghi=jkl~123", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "MIIEowIBAAKCAQEAsecret", "supersecret", "xyz999", "k123", "AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghij123456", "xoxb-123456-abcdef-xyz", "dXNlcjpzZWNyZXQ=", "redispass", "fragsecret", "oauthcode1", "MHcCAQEEITRUNCATEDSECRET", "abc=="} {
		if strings.Contains(cleaned, leaked) {
			t.Fatalf("expected secret %q redacted, got:\n%s", leaked, cleaned)
		}
	}
	if !strings.Contains(cleaned, "ok=1") {
		t.Fatalf("expected benign query param preserved, got:\n%s", cleaned)
	}
	usageOut := red.RedactMap(map[string]any{"prompt_tokens": 120, "total_tokens": 200})
	if usageOut["prompt_tokens"] != 120 || usageOut["total_tokens"] != 200 {
		t.Fatalf("expected benign token count fields preserved, got %+v", usageOut)
	}

	// 2. 扩展类型 (map[string]string, []string, []map[string]any) 与嵌套 JSON 字符串
	in := map[string]any{
		"headers": map[string]string{
			"X-API-Key": "secret-header-key",
			"Trace":     "Bearer tok+1/2=",
		},
		"tags":       []string{"safe", "call me 13912345678"},
		"items":      []map[string]any{{"client_secret": "cs-123", "session_id": "sid-9", "note": "ok"}},
		"nested_str": `{"private_key":"pem-raw","inner":{"user":"alice@example.com"}}`,
	}
	out := red.RedactMap(in)
	hdrs := out["headers"].(map[string]string)
	if hdrs["X-API-Key"] != "<REDACTED_SECRET>" || strings.Contains(hdrs["Trace"], "tok+1/2=") {
		t.Fatalf("map[string]string not redacted: %+v", hdrs)
	}
	tags := out["tags"].([]string)
	if tags[0] != "safe" || strings.Contains(tags[1], "13912345678") {
		t.Fatalf("[]string not redacted: %+v", tags)
	}
	items := out["items"].([]map[string]any)
	if items[0]["client_secret"] != "<REDACTED_SECRET>" || items[0]["session_id"] != "<REDACTED_SECRET>" || items[0]["note"] != "ok" {
		t.Fatalf("[]map[string]any not redacted: %+v", items)
	}
	nestedStr := out["nested_str"].(string)
	if strings.Contains(nestedStr, "pem-raw") || strings.Contains(nestedStr, "alice@example.com") {
		t.Fatalf("nested JSON string not redacted: %s", nestedStr)
	}
}
