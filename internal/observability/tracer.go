package observability

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	HeaderTraceparent  = "traceparent"
	maxBufferedSpans   = 4096
	defaultFlushEvery  = 15 * time.Second
	defaultExportTimet = 5 * time.Second
)

type spanContextKey struct{}

// SpanData 保存一条已结束的分布式追踪 Span 快照。
type SpanData struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	Name         string         `json:"name"`
	StartTime    time.Time      `json:"start_time"`
	EndTime      time.Time      `json:"end_time"`
	Status       string         `json:"status"` // ok | error
	Error        string         `json:"error,omitempty"`
	Attributes   map[string]any `json:"attributes,omitempty"`
	Sampled      bool           `json:"sampled"`
}

// Span 表示进行中的追踪跨度。
type Span struct {
	tracer  *Tracer
	mu      sync.Mutex
	once    sync.Once
	data    SpanData
}

func (s *Span) TraceID() string { return s.data.TraceID }
func (s *Span) SpanID() string  { return s.data.SpanID }
func (s *Span) Sampled() bool   { return s.data.Sampled }

// SetAttribute 设置 Span 属性键值对。
func (s *Span) SetAttribute(key string, val any) {
	if s == nil || key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Attributes == nil {
		s.data.Attributes = make(map[string]any)
	}
	s.data.Attributes[key] = val
}

// SetStatus 并发安全地设置 Span 状态（ok / error）。
func (s *Span) SetStatus(status string) {
	if s == nil || status == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Status = status
}

// RecordError 标记 Span 状态为 error 并记录错误摘要。
func (s *Span) RecordError(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Status = "error"
	s.data.Error = err.Error()
}

// End 幂等结束 Span 并提交至 Tracer 有界缓冲区。
func (s *Span) End() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.mu.Lock()
		if s.data.EndTime.IsZero() {
			s.data.EndTime = time.Now().UTC()
		}
		if s.data.Status == "" {
			s.data.Status = "ok"
		}
		cp := s.data
		if len(s.data.Attributes) > 0 {
			cp.Attributes = make(map[string]any, len(s.data.Attributes))
			for k, v := range s.data.Attributes {
				cp.Attributes[k] = v
			}
		}
		s.mu.Unlock()
		if s.tracer != nil {
			s.tracer.recordSpan(cp)
		}
	})
}

// Tracer 管理 W3C TraceContext Span 生命周期与有界内存缓冲。
type Tracer struct {
	mu    sync.Mutex
	spans []SpanData
}

// NewTracer 创建新的纯 Go Tracer 实例。
func NewTracer() *Tracer {
	return &Tracer{}
}

// StartSpan 开启一条新 Span，若 ctx 已包含父 Span 则自动继承 TraceID 与 ParentSpanID。
func (t *Tracer) StartSpan(ctx context.Context, name string, attrs map[string]any) (context.Context, *Span) {
	var traceID, parentID string
	sampled := true
	if parent, ok := ctx.Value(spanContextKey{}).(*Span); ok && parent != nil {
		traceID = parent.data.TraceID
		parentID = parent.data.SpanID
		sampled = parent.data.Sampled
	}
	if traceID == "" {
		traceID = NewTraceID()
	}
	return t.StartSpanWithParent(ctx, name, traceID, parentID, sampled, attrs)
}

// StartSpanWithParent 使用显式父级 W3C TraceContext 字段开启 Span。
func (t *Tracer) StartSpanWithParent(ctx context.Context, name, traceID, parentSpanID string, sampled bool, attrs map[string]any) (context.Context, *Span) {
	if !isValidHexID(traceID, 32) {
		traceID = NewTraceID()
	}
	if parentSpanID != "" && !isValidHexID(parentSpanID, 16) {
		parentSpanID = ""
	}
	var cpAttrs map[string]any
	if len(attrs) > 0 {
		cpAttrs = make(map[string]any, len(attrs))
		for k, v := range attrs {
			cpAttrs[k] = v
		}
	}
	s := &Span{
		tracer: t,
		data: SpanData{
			TraceID:      traceID,
			SpanID:       NewSpanID(),
			ParentSpanID: parentSpanID,
			Name:         name,
			StartTime:    time.Now().UTC(),
			Status:       "ok",
			Attributes:   cpAttrs,
			Sampled:      sampled,
		},
	}
	return context.WithValue(ctx, spanContextKey{}, s), s
}

func (t *Tracer) recordSpan(s SpanData) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.spans = append(t.spans, s)
	if len(t.spans) > maxBufferedSpans {
		t.spans = t.spans[len(t.spans)-maxBufferedSpans:]
	}
}

// RecentSpans 返回最近的 limit 条 Span 副本（按时间倒序）。
func (t *Tracer) RecentSpans(limit int) []SpanData {
	if t == nil {
		return nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.spans)
	if n == 0 {
		return []SpanData{}
	}
	if limit > n {
		limit = n
	}
	out := make([]SpanData, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, t.spans[i])
	}
	return out
}

// DrainSpans 原子取出并清空当前缓冲的全部已结束 Span（用于 OTLP 批量刷出）。
func (t *Tracer) DrainSpans() []SpanData {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.spans) == 0 {
		return nil
	}
	out := t.spans
	t.spans = nil
	return out
}

func (t *Tracer) requeueSpans(spans []SpanData) {
	if t == nil || len(spans) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	combined := make([]SpanData, 0, len(spans)+len(t.spans))
	combined = append(combined, spans...)
	combined = append(combined, t.spans...)
	if len(combined) > maxBufferedSpans {
		combined = combined[len(combined)-maxBufferedSpans:]
	}
	t.spans = combined
}

// ParseTraceparent 严格解析 W3C TraceContext traceparent 头（00-<32hex>-<16hex>-<2hex>）。
func ParseTraceparent(header string) (traceID, parentSpanID string, sampled bool, ok bool) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(header)), "-")
	if len(parts) != 4 || parts[0] != "00" {
		return "", "", false, false
	}
	if !isValidHexID(parts[1], 32) || !isValidHexID(parts[2], 16) || len(parts[3]) != 2 {
		return "", "", false, false
	}
	flags, err := hex.DecodeString(parts[3])
	if err != nil || len(flags) != 1 {
		return "", "", false, false
	}
	return parts[1], parts[2], (flags[0] & 0x01) == 0x01, true
}

// FormatTraceparent 格式化为标准 W3C traceparent 头值。
func FormatTraceparent(traceID, spanID string, sampled bool) string {
	flag := "00"
	if sampled {
		flag = "01"
	}
	return fmt.Sprintf("00-%s-%s-%s", traceID, spanID, flag)
}

func NewTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func NewSpanID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isValidHexID(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

// BuildOTLPTracesPayload 生成标准 OTLP/HTTP JSON Traces 导出载荷。
func BuildOTLPTracesPayload(serviceName, serviceVersion string, spans []SpanData) ([]byte, error) {
	otlpSpans := make([]map[string]any, 0, len(spans))
	for _, s := range spans {
		attrs := make([]map[string]any, 0, len(s.Attributes))
		if len(s.Attributes) > 0 {
			keys := make([]string, 0, len(s.Attributes))
			for k := range s.Attributes {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				attrs = append(attrs, map[string]any{
					"key":   k,
					"value": map[string]any{"stringValue": fmt.Sprint(s.Attributes[k])},
				})
			}
		}
		statusCode := 1 // STATUS_CODE_OK
		if s.Status == "error" {
			statusCode = 2 // STATUS_CODE_ERROR
		}
		statusObj := map[string]any{"code": statusCode}
		if s.Error != "" {
			statusObj["message"] = s.Error
		}
		item := map[string]any{
			"traceId":           s.TraceID,
			"spanId":            s.SpanID,
			"name":              s.Name,
			"kind":              2, // SPAN_KIND_SERVER
			"startTimeUnixNano": strconv.FormatInt(s.StartTime.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.EndTime.UnixNano(), 10),
			"attributes":        attrs,
			"status":            statusObj,
		}
		if s.ParentSpanID != "" {
			item["parentSpanId"] = s.ParentSpanID
		}
		otlpSpans = append(otlpSpans, item)
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{"key": "service.name", "value": map[string]any{"stringValue": serviceName}},
						{"key": "service.version", "value": map[string]any{"stringValue": serviceVersion}},
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": "evoregistry.observability"},
						"spans": otlpSpans,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

// OTLPExporterConfig 配置 OTLP/HTTP JSON 后台批量导出器。
type OTLPExporterConfig struct {
	ServiceName     string
	ServiceVersion  string
	TracesEndpoint  string
	MetricsEndpoint string
	Headers         map[string]string
	FlushInterval   time.Duration
	Timeout         time.Duration
	HTTPClient      *http.Client
}

// OTLPExporter 将 Traces 与 Metrics 批量推送至 OpenTelemetry Collector (OTLP/HTTP JSON)。
type OTLPExporter struct {
	cfg     OTLPExporterConfig
	metrics *MetricsRegistry
	tracer  *Tracer
	client  *http.Client

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
	flushCh chan struct{}
}

// NewOTLPExporter 创建 OTLP/HTTP JSON 导出器。
func NewOTLPExporter(cfg OTLPExporterConfig, metrics *MetricsRegistry, tracer *Tracer) *OTLPExporter {
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = "evoregistry"
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultFlushEvery
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultExportTimet
	}
	if len(cfg.Headers) > 0 {
		hdrs := make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			hdrs[k] = v
		}
		cfg.Headers = hdrs
	}
	var client *http.Client
	if cfg.HTTPClient != nil {
		cp := *cfg.HTTPClient
		cp.Timeout = cfg.Timeout
		client = &cp
	} else {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	return &OTLPExporter{
		cfg:     cfg,
		metrics: metrics,
		tracer:  tracer,
		client:  client,
		flushCh: make(chan struct{}, 1),
	}
}

// Start 启动后台定时刷出协程（幂等，若上一次 Stop 超时但旧协程未退出则拒绝启动双循环）。
func (e *OTLPExporter) Start(ctx context.Context) {
	if e == nil || (strings.TrimSpace(e.cfg.TracesEndpoint) == "" && strings.TrimSpace(e.cfg.MetricsEndpoint) == "") {
		return
	}
	e.mu.Lock()
	if e.running || e.done != nil {
		e.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	e.cancel = cancel
	e.running = true
	e.done = done
	e.mu.Unlock()

	go func() {
		defer func() {
			e.mu.Lock()
			e.running = false
			e.done = nil
			e.cancel = nil
			e.mu.Unlock()
			close(done)
		}()
		ticker := time.NewTicker(e.cfg.FlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				fCtx, fCancel := context.WithTimeout(runCtx, e.cfg.Timeout)
				_ = e.Flush(fCtx)
				fCancel()
			case <-runCtx.Done():
				return
			}
		}
	}()
}

// Stop 优雅停止后台协程并执行最后一次 Flush（超时不泄漏等待协程，且避免双循环竞态）。
func (e *OTLPExporter) Stop(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	cancel := e.cancel
	done := e.done
	e.mu.Unlock()
	if done == nil {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return e.Flush(ctx)
}

// Flush 立即推送当前缓冲的 Spans 与 Metrics 快照（通过 flushCh 串行化，防止并发 Flush 竞态）。
func (e *OTLPExporter) Flush(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.flushCh != nil {
		select {
		case e.flushCh <- struct{}{}:
			defer func() { <-e.flushCh }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var errs []error
	if ep := strings.TrimSpace(e.cfg.TracesEndpoint); ep != "" && e.tracer != nil {
		if spans := e.tracer.DrainSpans(); len(spans) > 0 {
			body, err := BuildOTLPTracesPayload(e.cfg.ServiceName, e.cfg.ServiceVersion, spans)
			if err != nil {
				e.tracer.requeueSpans(spans)
				errs = append(errs, err)
			} else if err := e.postJSON(ctx, ep, body); err != nil {
				e.tracer.requeueSpans(spans)
				errs = append(errs, err)
			}
		}
	}
	if ep := strings.TrimSpace(e.cfg.MetricsEndpoint); ep != "" && e.metrics != nil {
		body, err := e.metrics.BuildOTLPMetricsPayload(e.cfg.ServiceName, e.cfg.ServiceVersion)
		if err != nil {
			errs = append(errs, err)
		} else if err := e.postJSON(ctx, ep, body); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (e *OTLPExporter) postJSON(ctx context.Context, endpoint string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OTLP export to %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	return nil
}
