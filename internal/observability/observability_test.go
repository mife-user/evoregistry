package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestMetricsPrometheusAndOTLP(t *testing.T) {
	reg := NewMetricsRegistry()
	reg.IncCounter("evoregistry_http_requests_total", "Total HTTP\nrequests.", map[string]string{"method": "GET", "route": `/v1/tools`}, 3)
	reg.IncCounter("evoregistry_http_requests_total", "", map[string]string{"method": "GET", "route": `/v1/tools`}, -1) // 忽略负值
	reg.SetGauge("evoregistry_routes_quarantined", "Quarantined routes.", map[string]string{"note": `a"b\c`}, 2)
	reg.ObserveHistogram("evoregistry_http_request_duration_seconds", "Request duration.", map[string]string{"route": "/mcp"}, 0.002)
	reg.ObserveHistogram("evoregistry_http_request_duration_seconds", "Request duration.", map[string]string{"route": "/mcp"}, 0.2)

	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `# HELP evoregistry_http_requests_total Total HTTP\nrequests.`) {
		t.Fatalf("expected escaped HELP line, got:\n%s", out)
	}
	if !strings.Contains(out, `evoregistry_http_requests_total{method="GET",route="/v1/tools"} 3`) {
		t.Fatalf("expected counter=3 (negative ignored), got:\n%s", out)
	}
	if !strings.Contains(out, `note="a\"b\\c"`) {
		t.Fatalf("expected escaped label value, got:\n%s", out)
	}
	if !strings.Contains(out, `le="+Inf",route="/mcp"} 2`) || !strings.Contains(out, `evoregistry_http_request_duration_seconds_count{route="/mcp"} 2`) {
		t.Fatalf("expected histogram +Inf and count=2, got:\n%s", out)
	}

	// 验证 OTLP/HTTP JSON Metrics 结构
	otlpBytes, err := reg.BuildOTLPMetricsPayload("evoregistry", "1.0.0")
	if err != nil {
		t.Fatalf("BuildOTLPMetricsPayload failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(otlpBytes, &parsed); err != nil {
		t.Fatalf("invalid OTLP metrics JSON: %v", err)
	}
	if _, ok := parsed["resourceMetrics"].([]any); !ok {
		t.Fatalf("expected resourceMetrics array, got %s", string(otlpBytes))
	}

	// 高基数保护
	for i := 0; i < maxMetricSeries+50; i++ {
		reg.IncCounter("high_card", "test", map[string]string{"id": fmt.Sprintf("s-%d", i)}, 1)
	}
	reg.mu.RLock()
	total := reg.totalSeries
	reg.mu.RUnlock()
	if total > maxMetricSeries {
		t.Fatalf("expected totalSeries capped at %d, got %d", maxMetricSeries, total)
	}
}

func TestW3CTraceContextAndOTLPExporter(t *testing.T) {
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	parentID := "00f067aa0ba902b7"
	tp := FormatTraceparent(traceID, parentID, true)
	gotT, gotP, sampled, ok := ParseTraceparent(tp)
	if !ok || gotT != traceID || gotP != parentID || !sampled {
		t.Fatalf("ParseTraceparent roundtrip failed: ok=%v t=%s p=%s s=%v", ok, gotT, gotP, sampled)
	}

	for _, bad := range []string{
		"",
		"01-" + traceID + "-" + parentID + "-01",
		"00-00000000000000000000000000000000-" + parentID + "-01",
		"00-" + traceID + "-0000000000000000-01",
		"00-short-bad-01",
	} {
		if _, _, _, ok := ParseTraceparent(bad); ok {
			t.Errorf("expected invalid traceparent %q rejected", bad)
		}
	}

	tracer := NewTracer()
	ctx, root := tracer.StartSpan(context.Background(), "root", map[string]any{"k": "v"})
	_, child := tracer.StartSpan(ctx, "child", nil)
	child.RecordError(errors.New("boom"))
	child.End()
	child.End() // 幂等
	root.End()

	spans := tracer.RecentSpans(10)
	if len(spans) != 2 || spans[0].TraceID != spans[1].TraceID || spans[1].ParentSpanID != root.SpanID() {
		t.Fatalf("unexpected parent/child span hierarchy: %+v", spans)
	}

	reg := NewMetricsRegistry()
	reg.IncCounter("evoregistry_test_total", "test", nil, 1)

	var postedPaths []string
	var mu sync.Mutex
	exp := NewOTLPExporter(OTLPExporterConfig{
		ServiceName:     "evoregistry-test",
		ServiceVersion:  "0.4.0",
		TracesEndpoint:  "http://otel-collector.example/v1/traces",
		MetricsEndpoint: "http://otel-collector.example/v1/metrics",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				b, _ := io.ReadAll(r.Body)
				if !json.Valid(b) {
					t.Errorf("expected valid JSON body for %s", r.URL.Path)
				}
				mu.Lock()
				postedPaths = append(postedPaths, r.URL.Path)
				mu.Unlock()
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				return rec.Result(), nil
			}),
		},
	}, reg, tracer)

	if err := exp.Flush(context.Background()); err != nil {
		t.Fatalf("OTLPExporter.Flush failed: %v", err)
	}
	if len(postedPaths) != 2 {
		t.Fatalf("expected traces and metrics flushed, got %v", postedPaths)
	}
}

func TestHTTPMiddlewareFlusherAndConcurrency(t *testing.T) {
	reg := NewMetricsRegistry()
	tracer := NewTracer()

	handler := HTTPMiddleware(reg, tracer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("expected wrapped ResponseWriter to implement http.Flusher")
		} else {
			flusher.Flush()
		}
		_, _ = w.Write([]byte("ok"))
	}))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/tools/sha256:%d", idx), nil)
			req.Header.Set(HeaderTraceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Errorf("expected 201, got %d", rec.Code)
			}
			if !strings.HasPrefix(rec.Header().Get(HeaderTraceparent), "00-4bf92f3577b34da6a3ce929d0e0e4736-") {
				t.Errorf("expected propagated traceparent header, got %q", rec.Header().Get(HeaderTraceparent))
			}
		}(i)
	}
	wg.Wait()

	var buf bytes.Buffer
	_ = reg.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), `route="/v1/tools/:hash"`) || !strings.Contains(buf.String(), `} 8`) {
		t.Fatalf("expected normalized route counter=8, got:\n%s", buf.String())
	}
}
