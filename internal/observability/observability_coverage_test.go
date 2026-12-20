package observability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsPrometheusHandlerMiddlewareAndRouteNormCoverage(t *testing.T) {
	reg := NewMetricsRegistry()
	reg.IncCounter("evo_test_total", "test counter", map[string]string{"env": "dev"}, 1)
	reg.SetGauge("evo_test_gauge", "test gauge", nil, 3.5)
	reg.ObserveHistogram("evo_test_dur", "test hist", nil, 0.05)

	scraped := false
	h := reg.PrometheusHandler(func() { scraped = true })
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !scraped || !strings.Contains(rec.Body.String(), "evo_test_total") {
		t.Fatalf("PrometheusHandler failed: code=%d scraped=%v body=%s", rec.Code, scraped, rec.Body.String())
	}

	// statusRecorder Unwrap
	inner := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: inner, status: http.StatusOK}
	if sr.Unwrap() != inner {
		t.Fatal("expected statusRecorder.Unwrap to return inner ResponseWriter")
	}

	// normalizeHTTPRoute across templates
	paths := []string{
		"/v1/health",
		"/metrics",
		"/v1/tools",
		"/v1/tools/sha256:abcdef",
		"/v1/tools/sha256:abcdef/deprecate",
		"/v1/approvals/apr-1/approve",
		"/v1/approvals/apr-1/reject",
		"/v1/approvals/apr-1",
		"/v1/incidents/runs/run-1",
		"/v1/incidents/snapshots/inc-1",
		"/v1/outbox/evt-1/replay",
		"/v1/outbox/evt-1",
		"/v1/skills/my-skill/execute",
		"/v1/skills/my-skill",
		"/v1/internal/store/artifacts/sha256:abc",
		"/v1/internal/store/outbox/evt-1/claim",
		"/v1/internal/store/approvals/apr-1/cas",
		"/unknown/random/12345",
	}
	for _, p := range paths {
		if got := normalizeHTTPRoute(p); got == "" {
			t.Errorf("normalizeHTTPRoute(%q) returned empty", p)
		}
	}
}
