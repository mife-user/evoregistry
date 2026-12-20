package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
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

	// 回归测试：未知 404 路径归并为 "unmatched"；/metrics 短路不污染 traces
	if got := normalizeHTTPRoute("/random/attacker/path-12345"); got != "unmatched" {
		t.Fatalf("expected unknown path normalized to unmatched, got %q", got)
	}
	if got := normalizeHTTPRoute("/v1/outbox/ev-99/replay"); got != "/v1/outbox/:id/replay" {
		t.Fatalf("expected outbox replay normalized, got %q", got)
	}
	spanCountBefore := len(tracer.RecentSpans(200))
	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	handler.ServeHTTP(metricsRec, metricsReq)
	if got := len(tracer.RecentSpans(200)); got != spanCountBefore {
		t.Fatalf("expected /metrics scrape skipped by tracer, before=%d after=%d", spanCountBefore, got)
	}

	// 回归测试：同名不同类型指标拒绝；Histogram 忽略负值；Flush 失败回填 Span
	reg.SetGauge("evoregistry_http_requests_total", "wrong kind", nil, 99) // 必须忽略
	var pbuf bytes.Buffer
	_ = reg.WritePrometheus(&pbuf)
	if strings.Contains(pbuf.String(), " 99\n") {
		t.Fatal("expected mismatched metric kind rejected")
	}
	reg.ObserveHistogram("evoregistry_neg_test", "test", nil, -5)
	var hbuf bytes.Buffer
	_ = reg.WritePrometheus(&hbuf)
	if strings.Contains(hbuf.String(), "evoregistry_neg_test") {
		t.Fatal("expected negative histogram sample ignored")
	}

	failTracer := NewTracer()
	_, sp := failTracer.StartSpan(context.Background(), "retry-me", nil)
	sp.SetStatus("error")
	sp.End()
	failExp := NewOTLPExporter(OTLPExporterConfig{
		TracesEndpoint: "http://otel.example/v1/traces",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("collector down")
			}),
		},
	}, nil, failTracer)
	if err := failExp.Flush(context.Background()); err == nil {
		t.Fatal("expected Flush error when collector unreachable")
	}
	if got := len(failTracer.RecentSpans(10)); got != 1 {
		t.Fatalf("expected failed spans requeued, got %d", got)
	}
	if err := failExp.Stop(nil); err != nil {
		t.Fatalf("expected Stop(nil) safe, got %v", err)
	}
}

func TestH308MetricsSanitizationNonBlockingWriteAndOTLPStopLifecycle(t *testing.T) {
	reg := NewMetricsRegistry()
	reg.IncCounter("bad-name!", "bad", nil, 1)
	reg.SetGauge("evoregistry_good_gauge", "line1\r\nline2", map[string]string{"bad-label": "x"}, 1)
	reg.SetGauge("evoregistry_good_gauge", "line1\r\nline2", map[string]string{"env": "prod\r\ntest"}, math.NaN())
	reg.SetGauge("evoregistry_good_gauge", "line1\r\nline2", map[string]string{"env": "prod\r\ntest"}, math.Inf(1))
	reg.SetGauge("evoregistry_good_gauge", "line1\r\nline2", map[string]string{"env": "prod\r\ntest"}, 42)
	reg.IncCounter("evoregistry_good_counter", "ok", nil, math.NaN())
	reg.IncCounter("evoregistry_good_counter", "ok", nil, math.Inf(1))
	reg.IncCounter("evoregistry_good_counter", "ok", nil, 5)

	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "bad-name") || strings.Contains(out, "bad-label") || strings.Contains(out, "NaN") || strings.Contains(out, "+Inf\n") {
		t.Fatalf("unexpected invalid metric or NaN/Inf in output:\n%s", out)
	}
	if !strings.Contains(out, `line1\r\nline2`) || !strings.Contains(out, `env="prod\r\ntest"`) {
		t.Fatalf("expected CR/LF escaped in Prometheus output:\n%s", out)
	}
	if _, err := reg.BuildOTLPMetricsPayload("svc", "1.0"); err != nil {
		t.Fatalf("expected OTLP JSON marshal clean without NaN/Inf: %v", err)
	}

	// HTTPMiddleware 将非法 HTTP Method 归并为 "OTHER" 防高基数 DoS
	mw := HTTPMiddleware(reg, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	badMethodReq := httptest.NewRequest("FOOBAR_CUSTOM", "/v1/tools", nil)
	mw.ServeHTTP(httptest.NewRecorder(), badMethodReq)
	var mwBuf bytes.Buffer
	_ = reg.WritePrometheus(&mwBuf)
	if strings.Contains(mwBuf.String(), "FOOBAR_CUSTOM") || !strings.Contains(mwBuf.String(), `method="OTHER"`) {
		t.Fatalf("expected non-standard HTTP method normalized to OTHER, got:\n%s", mwBuf.String())
	}

	// OTLPExporter.Stop 短超时返回后再次 Start 不得创建双后台循环
	blockCh := make(chan struct{})
	exp := NewOTLPExporter(OTLPExporterConfig{
		TracesEndpoint: "http://otel.example/v1/traces",
		FlushInterval:  10 * time.Millisecond,
		Timeout:        5 * time.Second,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				<-blockCh
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}),
		},
	}, reg, NewTracer())
	exp.Start(context.Background())
	// 放一条 span 并触发短超时 Stop
	shortCtx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if err := exp.Stop(shortCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected Stop error: %v", err)
	}
	close(blockCh)
	if err := exp.Stop(context.Background()); err != nil {
		t.Fatalf("final Stop failed: %v", err)
	}
}

func TestCycle13MetricsMiddlewareAndExporterRegressions(t *testing.T) {
	reg := NewMetricsRegistry()

	// 1. ObserveHistogram sum 溢出至 +Inf 不得污染 OTLP JSON
	reg.ObserveHistogram("evoregistry_overflow_seconds", "Overflow test.", map[string]string{"route": "/a"}, math.MaxFloat64)
	reg.ObserveHistogram("evoregistry_overflow_seconds", "Overflow test.", map[string]string{"route": "/a"}, math.MaxFloat64)
	if _, err := reg.BuildOTLPMetricsPayload("svc", "1.0"); err != nil {
		t.Fatalf("expected OTLP JSON clean after Histogram overflow, got: %v", err)
	}

	// 2. 拒绝 Histogram 保留标签 le 及 Prometheus 保留前缀 __
	reg.ObserveHistogram("evoregistry_le_reject_seconds", "LE reject.", map[string]string{"le": "0.5"}, 0.1)
	reg.IncCounter("evoregistry_reserved_label_total", "Reserved label.", map[string]string{"__name__": "evil"}, 1)
	var buf bytes.Buffer
	_ = reg.WritePrometheus(&buf)
	out := buf.String()
	if strings.Contains(out, "evoregistry_le_reject_seconds") || strings.Contains(out, "evoregistry_reserved_label_total") {
		t.Fatalf("expected le and __ labels rejected, got:\n%s", out)
	}

	// 3. HEAD /mcp/sse 匹配 "GET /mcp/sse" pattern 时仍须归一化为 "/mcp/sse" 并跳过延迟 Histogram
	mw := HTTPMiddleware(reg, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Pattern = "GET /mcp/sse"
		w.WriteHeader(http.StatusOK)
	}))
	headReq := httptest.NewRequest(http.MethodHead, "/mcp/sse", nil)
	mw.ServeHTTP(httptest.NewRecorder(), headReq)
	var mwBuf bytes.Buffer
	_ = reg.WritePrometheus(&mwBuf)
	mwOut := mwBuf.String()
	if strings.Contains(mwOut, `route="GET /mcp/sse"`) || strings.Contains(mwOut, `evoregistry_http_request_duration_seconds_count{method="HEAD",route="/mcp/sse"}`) {
		t.Fatalf("expected HEAD /mcp/sse normalized to /mcp/sse and excluded from histogram, got:\n%s", mwOut)
	}

	// 4. OTLPExporter.Stop 短超时返回后再次 Start 不会启动双后台循环，且 Flush(nil) 不 panic
	hdrs := map[string]string{"X-Test": "initial"}
	blockCh := make(chan struct{})
	entered := make(chan struct{}, 1)
	var starts int
	var mu sync.Mutex
	exp := NewOTLPExporter(OTLPExporterConfig{
		TracesEndpoint: "http://otel.example/v1/traces",
		Headers:        hdrs,
		FlushInterval:  10 * time.Millisecond,
		Timeout:        5 * time.Second,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-Test") != "initial" {
					t.Errorf("expected cloned header 'initial', got %q", r.Header.Get("X-Test"))
				}
				mu.Lock()
				starts++
				mu.Unlock()
				select {
				case entered <- struct{}{}:
				default:
				}
				<-blockCh
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}),
		},
	}, reg, NewTracer())
	hdrs["X-Test"] = "mutated"
	_, sp := exp.tracer.StartSpan(context.Background(), "op", nil)
	sp.End()
	exp.Start(context.Background())
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first flush")
	}
	shortCtx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	_ = exp.Stop(shortCtx)
	// 在旧协程尚未退出时再次 Start 必须被忽略
	exp.Start(context.Background())
	close(blockCh)
	if err := exp.Stop(context.Background()); err != nil {
		t.Fatalf("final Stop failed: %v", err)
	}
	if err := exp.Flush(nil); err != nil {
		t.Fatalf("Flush(nil) failed: %v", err)
	}
	mu.Lock()
	gotStarts := starts
	mu.Unlock()
	if gotStarts != 1 {
		t.Fatalf("expected single active flush loop (starts=1), got %d", gotStarts)
	}
}
