package observability

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxMetricSeries        = 4096
	prometheusContentType  = "text/plain; version=0.0.4; charset=utf-8"
)

var defaultHistogramBuckets = []float64{
	0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
}

type metricKind string

const (
	kindCounter   metricKind = "counter"
	kindGauge     metricKind = "gauge"
	kindHistogram metricKind = "histogram"
)

type metricSeries struct {
	labels  map[string]string
	value   float64
	count   uint64
	sum     float64
	buckets []uint64
	updated time.Time
}

type metricFamily struct {
	name   string
	help   string
	kind   metricKind
	series map[string]*metricSeries
}

// MetricsRegistry 实现零外部依赖、线程安全、带高基数保护的 Metrics 注册表。
// 支持 Prometheus Text Exposition 0.0.4 与 OTLP/HTTP JSON 双格式导出。
type MetricsRegistry struct {
	mu          sync.RWMutex
	families    map[string]*metricFamily
	totalSeries int
	startTime   time.Time
}

// NewMetricsRegistry 创建新的指标注册表实例。
func NewMetricsRegistry() *MetricsRegistry {
	return &MetricsRegistry{
		families:  make(map[string]*metricFamily),
		startTime: time.Now().UTC(),
	}
}

// IncCounter 累加 Counter 类型指标（忽略负数 delta、NaN/Inf 及非法指标名以符合单调递增与导出安全）。
func (r *MetricsRegistry) IncCounter(name, help string, labels map[string]string, delta float64) {
	if r == nil || math.IsNaN(delta) || math.IsInf(delta, 0) || delta < 0 || !isValidPromMetricName(name) || !areValidPromLabels(labels) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.getOrCreateSeriesLocked(name, help, kindCounter, labels)
	if s == nil {
		return
	}
	next := s.value + delta
	if math.IsNaN(next) || math.IsInf(next, 0) {
		return
	}
	s.value = next
	s.updated = time.Now().UTC()
}

// SetGauge 设置 Gauge 类型指标的当前值（忽略 NaN/Inf 及非法指标/标签名）。
func (r *MetricsRegistry) SetGauge(name, help string, labels map[string]string, value float64) {
	if r == nil || math.IsNaN(value) || math.IsInf(value, 0) || !isValidPromMetricName(name) || !areValidPromLabels(labels) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.getOrCreateSeriesLocked(name, help, kindGauge, labels)
	if s == nil {
		return
	}
	s.value = value
	s.updated = time.Now().UTC()
}

// ObserveHistogram 记录一次 Histogram 样本观测值（默认使用 SLO 秒级分桶，忽略负值/NaN/Inf、保留标签 le 及非法指标/标签名）。
func (r *MetricsRegistry) ObserveHistogram(name, help string, labels map[string]string, value float64) {
	if r == nil || !isValidPromMetricName(name) || !areValidPromLabels(labels) || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return
	}
	if _, hasLE := labels["le"]; hasLE {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.getOrCreateSeriesLocked(name, help, kindHistogram, labels)
	if s == nil {
		return
	}
	if len(s.buckets) != len(defaultHistogramBuckets) {
		s.buckets = make([]uint64, len(defaultHistogramBuckets))
	}
	nextSum := s.sum + value
	if math.IsNaN(nextSum) || math.IsInf(nextSum, 0) {
		return
	}
	s.count++
	s.sum = nextSum
	for i, bound := range defaultHistogramBuckets {
		if value <= bound {
			s.buckets[i]++
		}
	}
	s.updated = time.Now().UTC()
}

func (r *MetricsRegistry) getOrCreateSeriesLocked(name, help string, kind metricKind, labels map[string]string) *metricSeries {
	fam, ok := r.families[name]
	if !ok {
		fam = &metricFamily{
			name:   name,
			help:   help,
			kind:   kind,
			series: make(map[string]*metricSeries),
		}
		r.families[name] = fam
	} else {
		if fam.kind != kind {
			return nil // 拒绝同名不同类型指标注册，保证 # TYPE 语义一致
		}
		if fam.help == "" && help != "" {
			fam.help = help
		}
	}
	key := canonicalLabelKey(labels)
	if s, exists := fam.series[key]; exists {
		return s
	}
	if r.totalSeries >= maxMetricSeries {
		return nil // 高基数保护：超过上限时拒绝新增时间序列
	}
	cpLabels := make(map[string]string, len(labels))
	for k, v := range labels {
		cpLabels[k] = v
	}
	s := &metricSeries{
		labels:  cpLabels,
		updated: time.Now().UTC(),
	}
	if kind == kindHistogram {
		s.buckets = make([]uint64, len(defaultHistogramBuckets))
	}
	fam.series[key] = s
	r.totalSeries++
	return s
}

// WritePrometheus 以 Prometheus Text Exposition 0.0.4 格式确定性输出全部指标（先解锁再写 HTTP 响应防慢客户端阻塞）。
func (r *MetricsRegistry) WritePrometheus(w io.Writer) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		fam := r.families[name]
		if fam.help != "" {
			fmt.Fprintf(&buf, "# HELP %s %s\n", fam.name, escapePromHelp(fam.help))
		}
		fmt.Fprintf(&buf, "# TYPE %s %s\n", fam.name, fam.kind)

		sKeys := make([]string, 0, len(fam.series))
		for k := range fam.series {
			sKeys = append(sKeys, k)
		}
		sort.Strings(sKeys)

		for _, sk := range sKeys {
			s := fam.series[sk]
			switch fam.kind {
			case kindCounter, kindGauge:
				fmt.Fprintf(&buf, "%s%s %s\n", fam.name, formatPromLabels(s.labels), strconv.FormatFloat(s.value, 'g', -1, 64))
			case kindHistogram:
				for i, bound := range defaultHistogramBuckets {
					bLabels := cloneLabelsWithLE(s.labels, strconv.FormatFloat(bound, 'g', -1, 64))
					fmt.Fprintf(&buf, "%s_bucket%s %d\n", fam.name, formatPromLabels(bLabels), s.buckets[i])
				}
				infLabels := cloneLabelsWithLE(s.labels, "+Inf")
				fmt.Fprintf(&buf, "%s_bucket%s %d\n", fam.name, formatPromLabels(infLabels), s.count)
				fmt.Fprintf(&buf, "%s_sum%s %s\n", fam.name, formatPromLabels(s.labels), strconv.FormatFloat(s.sum, 'g', -1, 64))
				fmt.Fprintf(&buf, "%s_count%s %d\n", fam.name, formatPromLabels(s.labels), s.count)
			}
		}
	}
	r.mu.RUnlock()

	_, err := w.Write(buf.Bytes())
	return err
}

// PrometheusHandler 返回 HTTP /metrics 抓取处理器，支持在抓取前通过 onScrape 刷新实时 Gauge。
func (r *MetricsRegistry) PrometheusHandler(onScrape func()) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if onScrape != nil {
			onScrape()
		}
		w.Header().Set("Content-Type", prometheusContentType)
		w.WriteHeader(http.StatusOK)
		_ = r.WritePrometheus(w)
	}
}

// BuildOTLPMetricsPayload 生成标准 OTLP/HTTP JSON Metrics 导出载荷。
func (r *MetricsRegistry) BuildOTLPMetricsPayload(serviceName, serviceVersion string) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	startNano := strconv.FormatInt(r.startTime.UnixNano(), 10)
	nowNano := strconv.FormatInt(time.Now().UTC().UnixNano(), 10)

	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)

	otlpMetrics := make([]map[string]any, 0, len(names))
	for _, name := range names {
		fam := r.families[name]
		sKeys := make([]string, 0, len(fam.series))
		for k := range fam.series {
			sKeys = append(sKeys, k)
		}
		sort.Strings(sKeys)

		m := map[string]any{
			"name":        fam.name,
			"description": fam.help,
		}
		switch fam.kind {
		case kindCounter:
			dps := make([]map[string]any, 0, len(sKeys))
			for _, sk := range sKeys {
				s := fam.series[sk]
				if math.IsNaN(s.value) || math.IsInf(s.value, 0) {
					continue
				}
				dps = append(dps, map[string]any{
					"attributes":        toOTLPAttributes(s.labels),
					"startTimeUnixNano": startNano,
					"timeUnixNano":      nowNano,
					"asDouble":          s.value,
				})
			}
			m["sum"] = map[string]any{
				"aggregationTemporality": 2, // CUMULATIVE
				"isMonotonic":            true,
				"dataPoints":             dps,
			}
		case kindGauge:
			dps := make([]map[string]any, 0, len(sKeys))
			for _, sk := range sKeys {
				s := fam.series[sk]
				if math.IsNaN(s.value) || math.IsInf(s.value, 0) {
					continue
				}
				dps = append(dps, map[string]any{
					"attributes":   toOTLPAttributes(s.labels),
					"timeUnixNano": nowNano,
					"asDouble":     s.value,
				})
			}
			m["gauge"] = map[string]any{"dataPoints": dps}
		case kindHistogram:
			dps := make([]map[string]any, 0, len(sKeys))
			for _, sk := range sKeys {
				s := fam.series[sk]
				if math.IsNaN(s.sum) || math.IsInf(s.sum, 0) {
					continue
				}
				// OTLP bucketCounts 是非累积区间计数
				bucketCounts := make([]uint64, len(defaultHistogramBuckets)+1)
				var prev uint64
				for i := range defaultHistogramBuckets {
					bucketCounts[i] = s.buckets[i] - prev
					prev = s.buckets[i]
				}
				bucketCounts[len(defaultHistogramBuckets)] = s.count - prev
				dps = append(dps, map[string]any{
					"attributes":        toOTLPAttributes(s.labels),
					"startTimeUnixNano": startNano,
					"timeUnixNano":      nowNano,
					"count":             s.count,
					"sum":               s.sum,
					"explicitBounds":    defaultHistogramBuckets,
					"bucketCounts":      bucketCounts,
				})
			}
			m["histogram"] = map[string]any{
				"aggregationTemporality": 2,
				"dataPoints":             dps,
			}
		}
		otlpMetrics = append(otlpMetrics, m)
	}

	payload := map[string]any{
		"resourceMetrics": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{"key": "service.name", "value": map[string]any{"stringValue": serviceName}},
						{"key": "service.version", "value": map[string]any{"stringValue": serviceVersion}},
					},
				},
				"scopeMetrics": []map[string]any{
					{
						"scope":   map[string]any{"name": "evoregistry.observability"},
						"metrics": otlpMetrics,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func canonicalLabelKey(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := labels[k]
		b.WriteString(strconv.Itoa(len(k)))
		b.WriteByte(':')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
		b.WriteByte(';')
	}
	return b.String()
}

func formatPromLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(escapePromLabelValue(labels[k]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func cloneLabelsWithLE(labels map[string]string, le string) map[string]string {
	cp := make(map[string]string, len(labels)+1)
	for k, v := range labels {
		cp[k] = v
	}
	cp["le"] = le
	return cp
}

func isValidPromMetricName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func isValidPromLabelName(name string) bool {
	if name == "" || strings.HasPrefix(name, "__") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func areValidPromLabels(labels map[string]string) bool {
	for k := range labels {
		if !isValidPromLabelName(k) {
			return false
		}
	}
	return true
}

func escapePromLabelValue(v string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, `"`, `\"`)
	return r.Replace(v)
}

func escapePromHelp(v string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`)
	return r.Replace(v)
}

func toOTLPAttributes(labels map[string]string) []map[string]any {
	if len(labels) == 0 {
		return nil
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{
			"key":   k,
			"value": map[string]any{"stringValue": labels[k]},
		})
	}
	return out
}
