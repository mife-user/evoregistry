package observability

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.status = http.StatusOK
		r.wrote = true
	}
	return r.ResponseWriter.Write(p)
}

// Flush 实现 http.Flusher，保证 MCP SSE / Streamable HTTP 长连接实时推送不被缓冲。
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap 暴露底层 ResponseWriter 以兼容 http.ResponseController。
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// HTTPMiddleware 注入 W3C TraceContext 传播、Span 记录以及标准化 HTTP 指标采集。
func HTTPMiddleware(metrics *MetricsRegistry, tracer *Tracer, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		normRoute := normalizeHTTPRoute(r.URL.Path)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		var span *Span
		if tracer != nil {
			traceID, parentID, sampled, ok := ParseTraceparent(r.Header.Get(HeaderTraceparent))
			if ok {
				var ctx = r.Context()
				ctx, span = tracer.StartSpanWithParent(ctx, r.Method+" "+normRoute, traceID, parentID, sampled, map[string]any{
					"http.method": r.Method,
					"http.route":  normRoute,
				})
				r = r.WithContext(ctx)
			} else {
				var ctx = r.Context()
				ctx, span = tracer.StartSpan(ctx, r.Method+" "+normRoute, map[string]any{
					"http.method": r.Method,
					"http.route":  normRoute,
				})
				r = r.WithContext(ctx)
			}
			rec.Header().Set(HeaderTraceparent, FormatTraceparent(span.TraceID(), span.SpanID(), span.Sampled()))
		}

		next.ServeHTTP(rec, r)

		durationSec := time.Since(start).Seconds()
		statusStr := strconv.Itoa(rec.status)
		if span != nil {
			span.SetAttribute("http.status_code", rec.status)
			if rec.status >= 500 {
				span.data.Status = "error"
			}
			span.End()
		}
		if metrics != nil && normRoute != "/metrics" {
			metrics.IncCounter(
				"evoregistry_http_requests_total",
				"Total HTTP requests handled by EvoRegistry.",
				map[string]string{
					"method": r.Method,
					"route":  normRoute,
					"status": statusStr,
				},
				1,
			)
			metrics.ObserveHistogram(
				"evoregistry_http_request_duration_seconds",
				"HTTP request latency distribution in seconds.",
				map[string]string{
					"method": r.Method,
					"route":  normRoute,
				},
				durationSec,
			)
		}
	})
}

// normalizeHTTPRoute 将动态路径段（哈希、ID 等）归并，防止指标标签高基数爆炸。
func normalizeHTTPRoute(p string) string {
	switch {
	case strings.HasPrefix(p, "/v1/tools/") && len(p) > len("/v1/tools/"):
		return "/v1/tools/:hash"
	case strings.HasPrefix(p, "/v1/approvals/"):
		if strings.HasSuffix(p, "/approve") {
			return "/v1/approvals/:id/approve"
		}
		if strings.HasSuffix(p, "/reject") {
			return "/v1/approvals/:id/reject"
		}
		return "/v1/approvals/:id"
	case strings.HasPrefix(p, "/v1/skills/") && strings.HasSuffix(p, "/execute"):
		return "/v1/skills/:name/execute"
	case strings.HasPrefix(p, "/v1/internal/store/artifacts/"):
		return "/v1/internal/store/artifacts/:hash"
	case strings.HasPrefix(p, "/v1/internal/store/approvals/"):
		return "/v1/internal/store/approvals/:id"
	default:
		return p
	}
}
