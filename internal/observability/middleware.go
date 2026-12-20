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
		// 对 /metrics 抓取直接短路，避免高频抓取冲刷 Trace 缓冲与指标自污染
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		initRoute := normalizeHTTPRoute(r.URL.Path)
		normMethod := normalizeHTTPMethod(r.Method)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		var span *Span
		if tracer != nil {
			traceID, parentID, sampled, ok := ParseTraceparent(r.Header.Get(HeaderTraceparent))
			if ok {
				ctx := r.Context()
				ctx, span = tracer.StartSpanWithParent(ctx, normMethod+" "+initRoute, traceID, parentID, sampled, map[string]any{
					"http.method": normMethod,
					"http.route":  initRoute,
				})
				r = r.WithContext(ctx)
			} else {
				ctx := r.Context()
				ctx, span = tracer.StartSpan(ctx, normMethod+" "+initRoute, map[string]any{
					"http.method": normMethod,
					"http.route":  initRoute,
				})
				r = r.WithContext(ctx)
			}
			rec.Header().Set(HeaderTraceparent, FormatTraceparent(span.TraceID(), span.SpanID(), span.Sampled()))
		}

		next.ServeHTTP(rec, r)

		// 优先使用 Go 1.22+ 路由匹配模板，避免未知 404 原始路径造成高基数爆炸
		normRoute := initRoute
		if r.Pattern != "" {
			if meth, pat, ok := strings.Cut(r.Pattern, " "); ok && normalizeHTTPMethod(meth) != "OTHER" && pat != "" {
				normRoute = strings.TrimSpace(pat)
			} else {
				normRoute = strings.TrimSpace(r.Pattern)
			}
			if normRoute == "/{$}" {
				normRoute = "/"
			}
		}

		durationSec := time.Since(start).Seconds()
		statusStr := strconv.Itoa(rec.status)
		if span != nil {
			span.SetAttribute("http.route", normRoute)
			span.SetAttribute("http.status_code", rec.status)
			if rec.status >= 500 {
				span.SetStatus("error")
			}
			span.End()
		}
		if metrics != nil {
			metrics.IncCounter(
				"evoregistry_http_requests_total",
				"Total HTTP requests handled by EvoRegistry.",
				map[string]string{
					"method": normMethod,
					"route":  normRoute,
					"status": statusStr,
				},
				1,
			)
			// SSE 长连接不计入普通请求延迟 Histogram，避免拉高 P99 延迟
			if normRoute != "/mcp/sse" {
				metrics.ObserveHistogram(
					"evoregistry_http_request_duration_seconds",
					"HTTP request latency distribution in seconds.",
					map[string]string{
						"method": normMethod,
						"route":  normRoute,
					},
					durationSec,
				)
			}
		}
	})
}

func normalizeHTTPMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions:
		return strings.ToUpper(strings.TrimSpace(method))
	default:
		return "OTHER"
	}
}

// normalizeHTTPRoute 将动态路径段（哈希、ID 等）归并，并对未知路径返回 "unmatched" 防止高基数 DoS。
func normalizeHTTPRoute(p string) string {
	switch {
	case p == "/", p == "/mcp", p == "/mcp/sse", p == "/v1/health",
		p == "/v1/tools", p == "/v1/routes", p == "/v1/routes/promote",
		p == "/v1/routes/rollback", p == "/v1/routes/unquarantine",
		p == "/v1/skills", p == "/v1/incidents", p == "/v1/events",
		p == "/v1/events/ingest", p == "/v1/outbox", p == "/v1/vcr",
		p == "/v1/approvals", p == "/v1/darwin/budget",
		p == "/v1/policy/callback", p == "/v1/policy/callbacks",
		p == "/v1/audit/logs", p == "/v1/audit/verify", p == "/v1/audit/export",
		p == "/v1/observability/traces",
		p == "/v1/internal/store/artifacts", p == "/v1/internal/store/routes",
		p == "/v1/internal/store/routes/by-uri", p == "/v1/internal/store/approvals",
		p == "/v1/internal/events/publish", p == "/v1/internal/events/subscribe",
		p == "/v1/execute":
		return p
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
	case strings.HasPrefix(p, "/v1/outbox/") && strings.HasSuffix(p, "/replay"):
		return "/v1/outbox/:id/replay"
	case strings.HasPrefix(p, "/v1/internal/store/artifacts/"):
		return "/v1/internal/store/artifacts/:hash"
	case strings.HasPrefix(p, "/v1/internal/store/approvals/"):
		return "/v1/internal/store/approvals/:id"
	case strings.HasPrefix(p, "/v1/internal/store/snapshots/"):
		return "/v1/internal/store/snapshots/:id"
	case strings.HasPrefix(p, "/v1/internal/store/evolution-runs/"):
		return "/v1/internal/store/evolution-runs/:id"
	case strings.HasPrefix(p, "/v1/internal/store/skills/"):
		return "/v1/internal/store/skills/:name"
	case strings.HasPrefix(p, "/v1/internal/store/outbox/"):
		return "/v1/internal/store/outbox/:id"
	default:
		return "unmatched"
	}
}
