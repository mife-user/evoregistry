package telemetry

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	maxRedactorJSONDepth = 32
	maxRedactorJSONBytes = 256 << 10
)

var (
	bearerPattern        = regexp.MustCompile(`(?i)\b(Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._\-+/=~]+`)
	skKeyPattern         = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{8,}\b`)
	cloudKeyPattern      = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b`)
	jwtPattern           = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-=+/]+`)
	pemPrivateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)`)
	urlUserinfoPattern   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@]+@`)
	urlQuerySecretPat    = regexp.MustCompile(`(?i)([?&#](?:access_token|refresh_token|id_token|api_key|apikey|token|secret|password|passwd|client_secret|auth|signature|sig|private_key|code|x-amz-security-token|x-amz-signature|x-amz-credential)=)[^&#\s"'<>)]+`)
	emailPattern         = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phonePattern         = regexp.MustCompile(`\b1[3-9]\d{9}\b`)

	sensitiveKeyFragments = []string{
		"authorization",
		"api_key",
		"apikey",
		"x-api-key",
		"x_api_key",
		"secret",
		"client_secret",
		"private_key",
		"privatekey",
		"access_key",
		"accesskey",
		"credential",
		"session_id",
		"sessionid",
		"refresh_token",
		"id_token",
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

// RedactString 对纯文本（堆栈、HTTP 报文体、Header 值）及合法 JSON 对象/数组字符串执行脱敏。
func (r *Redactor) RedactString(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && len(trimmed) <= maxRedactorJSONBytes && ((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
		if redacted, ok := r.tryRedactJSONString(trimmed, 0); ok {
			return redacted
		}
	}
	return r.redactPlainString(s)
}

func (r *Redactor) redactPlainString(s string) string {
	s = pemPrivateKeyPattern.ReplaceAllString(s, "<REDACTED_PRIVATE_KEY>")
	s = bearerPattern.ReplaceAllString(s, "${1} <REDACTED_SECRET>")
	s = jwtPattern.ReplaceAllString(s, "<REDACTED_SECRET>")
	s = skKeyPattern.ReplaceAllString(s, "<REDACTED_SECRET>")
	s = cloudKeyPattern.ReplaceAllString(s, "<REDACTED_SECRET>")
	s = urlUserinfoPattern.ReplaceAllString(s, "${1}<REDACTED_SECRET>@")
	s = urlQuerySecretPat.ReplaceAllString(s, "${1}<REDACTED_SECRET>")
	s = emailPattern.ReplaceAllString(s, "<REDACTED_PII>")
	s = phonePattern.ReplaceAllString(s, "<REDACTED_PII>")
	return s
}

func (r *Redactor) tryRedactJSONString(raw string, depth int) (string, bool) {
	if depth >= maxRedactorJSONDepth || len(raw) > maxRedactorJSONBytes {
		return "", false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", false
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return "", false
	}
	clean := r.redactValueDepth(parsed, depth)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return "", false
	}
	return strings.TrimSuffix(buf.String(), "\n"), true
}

// RedactMap 递归清洗 JSON 对象中的敏感键与嵌套字符串值，绝不破坏原有键层级结构。
func (r *Redactor) RedactMap(in map[string]any) map[string]any {
	return r.redactMapDepth(in, 0)
}

func (r *Redactor) redactMapDepth(in map[string]any, depth int) map[string]any {
	if in == nil {
		return nil
	}
	if depth >= maxRedactorJSONDepth {
		return map[string]any{"_truncated": "<REDACTED_MAX_DEPTH>"}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = "<REDACTED_SECRET>"
			continue
		}
		out[k] = r.redactValueDepth(v, depth+1)
	}
	return out
}

func (r *Redactor) redactStringSafe(s string, depth int) string {
	v := r.redactValueDepth(s, depth)
	if str, ok := v.(string); ok {
		return str
	}
	return r.redactPlainString(s)
}

func (r *Redactor) redactValue(v any) any {
	return r.redactValueDepth(v, 0)
}

func (r *Redactor) redactValueDepth(v any, depth int) any {
	if depth > maxRedactorJSONDepth {
		return "<REDACTED_MAX_DEPTH>"
	}
	switch val := v.(type) {
	case string:
		trimmed := strings.TrimSpace(val)
		if len(trimmed) >= 2 && ((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
			if depth >= maxRedactorJSONDepth {
				return "<REDACTED_MAX_DEPTH>"
			}
			if redacted, ok := r.tryRedactJSONString(trimmed, depth+1); ok {
				return redacted
			}
		}
		return r.redactPlainString(val)
	case map[string]any:
		return r.redactMapDepth(val, depth)
	case map[string]string:
		if val == nil {
			return nil
		}
		cp := make(map[string]string, len(val))
		for k, s := range val {
			if isSensitiveKey(k) {
				cp[k] = "<REDACTED_SECRET>"
			} else {
				cp[k] = r.redactStringSafe(s, depth+1)
			}
		}
		return cp
	case map[string][]string:
		if val == nil {
			return nil
		}
		cp := make(map[string][]string, len(val))
		for k, arr := range val {
			if isSensitiveKey(k) {
				cp[k] = []string{"<REDACTED_SECRET>"}
				continue
			}
			if arr == nil {
				cp[k] = nil
				continue
			}
			sub := make([]string, len(arr))
			for i, s := range arr {
				sub[i] = r.redactStringSafe(s, depth+1)
			}
			cp[k] = sub
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = r.redactValueDepth(elem, depth+1)
		}
		return cp
	case []string:
		if val == nil {
			return nil
		}
		cp := make([]string, len(val))
		for i, s := range val {
			cp[i] = r.redactStringSafe(s, depth+1)
		}
		return cp
	case []map[string]any:
		if val == nil {
			return nil
		}
		cp := make([]map[string]any, len(val))
		for i, m := range val {
			cp[i] = r.redactMapDepth(m, depth+1)
		}
		return cp
	case []map[string]string:
		if val == nil {
			return nil
		}
		cp := make([]map[string]string, len(val))
		for i, m := range val {
			if m == nil {
				continue
			}
			sub := make(map[string]string, len(m))
			for k, s := range m {
				if isSensitiveKey(k) {
					sub[k] = "<REDACTED_SECRET>"
				} else {
					sub[k] = r.redactStringSafe(s, depth+1)
				}
			}
			cp[i] = sub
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
	if lk == "prompt_tokens" || lk == "completion_tokens" || lk == "total_tokens" || lk == "input_tokens" || lk == "output_tokens" {
		return false
	}
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}
