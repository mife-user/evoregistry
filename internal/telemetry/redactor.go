package telemetry

import (
	"regexp"
	"strings"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

var (
	bearerPattern = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-]+`)
	skKeyPattern  = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{8,}\b`)
	emailPattern  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phonePattern  = regexp.MustCompile(`\b1[3-9]\d{9}\b`)

	sensitiveKeyFragments = []string{
		"authorization",
		"api_key",
		"apikey",
		"secret",
		"password",
		"passwd",
		"token",
		"cookie",
	}
)

// Redactor 负责在案发现场落盘及送入 Darwin LLM Prompt 前剥离密钥、凭证与 PII 个人隐私数据，同时保留 JSON 结构完整性。
type Redactor struct{}

func NewRedactor() *Redactor {
	return &Redactor{}
}

// RedactString 对纯文本（堆栈、HTTP 报文体、Header 值）执行正则脱敏。
func (r *Redactor) RedactString(s string) string {
	s = bearerPattern.ReplaceAllString(s, "Bearer <REDACTED_SECRET>")
	s = skKeyPattern.ReplaceAllString(s, "<REDACTED_SECRET>")
	s = emailPattern.ReplaceAllString(s, "<REDACTED_PII>")
	s = phonePattern.ReplaceAllString(s, "<REDACTED_PII>")
	return s
}

// RedactMap 递归清洗 JSON 对象中的敏感键与嵌套字符串值，绝不破坏原有键层级结构。
func (r *Redactor) RedactMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = "<REDACTED_SECRET>"
			continue
		}
		out[k] = r.redactValue(v)
	}
	return out
}

func (r *Redactor) redactValue(v any) any {
	switch val := v.(type) {
	case string:
		return r.RedactString(val)
	case map[string]any:
		return r.RedactMap(val)
	case []any:
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = r.redactValue(elem)
		}
		return cp
	default:
		return val
	}
}

// RedactHTTPExchange 脱敏请求头与响应体样本。
func (r *Redactor) RedactHTTPExchange(ex *v1.HTTPExchange) *v1.HTTPExchange {
	if ex == nil {
		return nil
	}
	clean := *ex
	clean.RequestURL = r.RedactString(ex.RequestURL)
	clean.ResponseBodySample = r.RedactString(ex.ResponseBodySample)
	if ex.RequestHeaders != nil {
		clean.RequestHeaders = make(map[string]string, len(ex.RequestHeaders))
		for k, v := range ex.RequestHeaders {
			if isSensitiveKey(k) {
				clean.RequestHeaders[k] = "<REDACTED_SECRET>"
			} else {
				clean.RequestHeaders[k] = r.RedactString(v)
			}
		}
	}
	return &clean
}

func isSensitiveKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}
