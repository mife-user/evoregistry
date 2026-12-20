package darwin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/telemetry"
)

const (
	defaultOpenAIBaseURL    = "https://api.openai.com/v1"
	defaultOpenAIModel      = "gpt-4o-mini"
	defaultAnthropicBaseURL = "https://api.anthropic.com/v1"
	defaultAnthropicModel   = "claude-3-5-sonnet-latest"
	defaultHTTPTimeout      = 30 * time.Second
	defaultMaxRetries       = 2
	defaultRetryDelay       = 200 * time.Millisecond
	maxRetryBackoff         = 10 * time.Second
)

// UsageReportingProvider 是可选扩展接口，用于在返回补丁代码的同时上报真实或估算的 Token 消耗。
type UsageReportingProvider interface {
	LLMProvider
	GeneratePatchWithUsage(ctx context.Context, req RepairRequest) (string, TokenUsage, error)
}

func estimateTokenUsage(promptText, completionText string) TokenUsage {
	pt := int64(len(promptText)+3) / 4
	ct := int64(len(completionText)+3) / 4
	if pt < 1 && promptText != "" {
		pt = 1
	}
	if ct < 1 && completionText != "" {
		ct = 1
	}
	return TokenUsage{
		PromptTokens:     pt,
		CompletionTokens: ct,
		TotalTokens:      pt + ct,
	}
}

// HTTPProviderConfig 配置真实 OpenAI 兼容或 Anthropic LLM 修复提供方。
type HTTPProviderConfig struct {
	Provider   string // deterministic_local | openai | openai_compatible | anthropic
	BaseURL    string
	APIKey     string
	Model      string
	HTTPClient *http.Client
	Timeout    time.Duration
	MaxRetries int // 0 使用默认重试次数 (2)；< 0 禁用重试
	RetryDelay time.Duration
}

// NewLLMProvider 根据配置工厂化创建可插拔的 LLMProvider，对未知 provider 或缺失凭据严格 fail-closed 报错。
func NewLLMProvider(cfg HTTPProviderConfig) (LLMProvider, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch name {
	case "", "deterministic_local":
		return NewDeterministicRepairProvider(), nil
	case "openai", "openai_compatible":
		p := NewOpenAICompatibleProvider(cfg)
		if p.cfg.APIKey == "" {
			return nil, fmt.Errorf("%s provider: missing API key (set OPENAI_API_KEY)", name)
		}
		return p, nil
	case "anthropic":
		p := NewAnthropicProvider(cfg)
		if p.cfg.APIKey == "" {
			return nil, errors.New("anthropic provider: missing API key (set ANTHROPIC_API_KEY)")
		}
		return p, nil
	default:
		return nil, fmt.Errorf("unsupported llm provider %q (expected deterministic_local, openai, openai_compatible, or anthropic)", cfg.Provider)
	}
}

// BuildForensicPrompt 组装包含双锁约束、脱敏案发现场与历史错误反馈的高信噪比法医修复 Prompt。
func BuildForensicPrompt(req RepairRequest) (systemPrompt, userPrompt string) {
	systemPrompt = `You are EvoRegistry Darwin Worker, a bounded automated tool repair agent.
Strict rules (Dual-Lock & Security Gateway):
1. You may ONLY modify the tool source_code. Do NOT assume changes to security_manifest, egress_allowlist, input/output schemas, side_effect_level, or runtime_fingerprint.
2. NEVER use os.system, subprocess, eval, exec, __import__, ctypes, socket, or unauthorized network URLs.
3. Preserve the exact entrypoint function signature and output dict keys.
4. Respond ONLY with a valid JSON object: {"source_code": "<complete updated source code>", "explanation": "<brief root cause fix>"}.`

	red := telemetry.NewRedactor()
	redactedSnap := req.Snapshot
	redactedSnap.IncidentID = red.RedactString(req.Snapshot.IncidentID)
	redactedSnap.ToolName = red.RedactString(req.Snapshot.ToolName)
	redactedSnap.ErrorType = red.RedactString(req.Snapshot.ErrorType)
	redactedSnap.ErrorSignature = red.RedactString(req.Snapshot.ErrorSignature)
	redactedSnap.InputPayload = red.RedactMap(req.Snapshot.InputPayload)
	redactedSnap.StackTrace = red.RedactString(req.Snapshot.StackTrace)
	redactedSnap.HTTPExchange = red.RedactHTTPExchange(req.Snapshot.HTTPExchange)

	snapJSON, _ := json.MarshalIndent(redactedSnap, "", "  ")
	prevErr := red.RedactString(strings.TrimSpace(req.PreviousErrors))
	if prevErr == "" {
		prevErr = "(none)"
	}

	userPrompt = fmt.Sprintf(`Tool Name: %s
Repair Attempt: %d

--- Previous Source Code ---
%s

--- Redacted Forensic Snapshot ---
%s

--- Previous Audit / Sandbox Feedback ---
%s

Generate the fixed complete source_code in JSON format.`,
		red.RedactString(req.ToolName),
		req.Attempt,
		red.RedactString(req.ParentCode),
		string(snapJSON),
		prevErr,
	)
	return systemPrompt, userPrompt
}

var codeFencePattern = regexp.MustCompile("(?s)```([a-zA-Z0-9_-]*)(?:[ \\t]*\\r?\\n|\\s+)(.*?)\\r?\\n?```")

type patchEnvelope struct {
	SourceCode  string `json:"source_code"`
	Explanation string `json:"explanation,omitempty"`
}

// ExtractPatchedSource 从大模型返回的 JSON、Markdown JSON 围栏或代码围栏中提取修复后的完整源码。
func ExtractPatchedSource(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("llm returned empty response")
	}

	// 1. 直接解析纯 JSON 对象
	if code, ok := tryParsePatchJSON(trimmed); ok {
		return code, nil
	}

	// 2. 尝试解析 Markdown 围栏中的 JSON 对象
	matches := codeFencePattern.FindAllStringSubmatch(trimmed, -1)
	for _, m := range matches {
		inner := strings.TrimSpace(m[2])
		if inner == "" {
			continue
		}
		if code, ok := tryParsePatchJSON(inner); ok {
			return code, nil
		}
	}

	// 3. 单遍 O(N) 线性扫描提取嵌入式 JSON 对象（避免对每个 '{' 重复 Decode 导致 O(N^2) CPU DoS）
	if code, ok := extractPatchJSONLinear(trimmed); ok {
		return code, nil
	}

	// 4. 兜底提取首个非 JSON 代码围栏作为源码（排除 json/json5/jsonc 及 '{' 开头的 JSON 信封）
	for _, m := range matches {
		lang := strings.ToLower(strings.TrimSpace(m[1]))
		inner := strings.TrimSpace(m[2])
		if inner == "" {
			continue
		}
		if lang == "json" || lang == "json5" || lang == "jsonc" || strings.HasPrefix(inner, "{") {
			continue
		}
		return inner, nil
	}

	return "", errors.New("unable to extract non-empty source_code from llm response")
}

const (
	maxJSONExtractDepth    = 64
	maxJSONExtractAttempts = 64
)

type jsonBraceFrame struct {
	start    int
	hasKey   bool
	maxDepth int
}

func extractPatchJSONLinear(s string) (string, bool) {
	attempts := 0
	var stack []jsonBraceFrame
	inString := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			if len(stack) > 0 && strings.HasPrefix(s[i:], `"source_code"`) {
				stack[len(stack)-1].hasKey = true
			}
			inString = true
		case '{':
			stack = append(stack, jsonBraceFrame{start: i, maxDepth: 1})
		case '}':
			if len(stack) == 0 {
				continue
			}
			frame := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) > 0 && frame.maxDepth+1 > stack[len(stack)-1].maxDepth {
				stack[len(stack)-1].maxDepth = frame.maxDepth + 1
			}
			if !frame.hasKey {
				continue
			}
			if frame.maxDepth <= maxJSONExtractDepth {
				attempts++
				if code, ok := tryParsePatchJSON(s[frame.start : i+1]); ok {
					return code, true
				}
				if attempts >= maxJSONExtractAttempts {
					return "", false
				}
			}
			if len(stack) > 0 {
				stack[len(stack)-1].hasKey = true
			}
		}
	}
	return "", false
}

func tryParsePatchJSON(s string) (string, bool) {
	var env patchEnvelope
	if err := json.Unmarshal([]byte(s), &env); err != nil {
		return "", false
	}
	if strings.TrimSpace(env.SourceCode) == "" {
		return "", false
	}
	return env.SourceCode, true
}

// OpenAICompatibleProvider 实现 OpenAI / OpenAI 兼容 Chat Completions 接口的真实代码修复器。
type OpenAICompatibleProvider struct {
	cfg HTTPProviderConfig
}

// NewOpenAICompatibleProvider 创建 OpenAI 兼容 HTTP Provider（默认读取 OPENAI_API_KEY）。
func NewOpenAICompatibleProvider(cfg HTTPProviderConfig) *OpenAICompatibleProvider {
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultOpenAIBaseURL
	}
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Model == "" {
		cfg.Model = defaultOpenAIModel
	}
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.APIKey == "" {
		cfg.APIKey = strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	}
	normalizeHTTPProviderConfig(&cfg)
	return &OpenAICompatibleProvider{cfg: cfg}
}

func (p *OpenAICompatibleProvider) Name() string {
	return "darwin-worker:openai:" + p.cfg.Model
}

func (p *OpenAICompatibleProvider) GeneratePatch(ctx context.Context, req RepairRequest) (string, error) {
	code, _, err := p.GeneratePatchWithUsage(ctx, req)
	return code, err
}

func (p *OpenAICompatibleProvider) GeneratePatchWithUsage(ctx context.Context, req RepairRequest) (string, TokenUsage, error) {
	if p.cfg.APIKey == "" {
		return "", TokenUsage{}, errors.New("openai provider: missing API key (set OPENAI_API_KEY)")
	}
	sysPrompt, userPrompt := BuildForensicPrompt(req)
	payload := map[string]any{
		"model":       p.cfg.Model,
		"temperature": 0.1,
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", TokenUsage{}, err
	}
	endpoint := strings.TrimRight(p.cfg.BaseURL, "/") + "/chat/completions"

	respBytes, err := doLLMRequestWithRetry(ctx, p.cfg, func() (*http.Request, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+p.cfg.APIKey)
		return httpReq, nil
	})
	if err != nil {
		return "", TokenUsage{}, sanitizeError(err, p.cfg.APIKey)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content any `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			TotalTokens      int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", TokenUsage{}, fmt.Errorf("openai response decode failed: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", TokenUsage{}, errors.New("openai response contained no choices")
	}
	rawText := extractOpenAIContent(parsed.Choices[0].Message.Content)
	code, err := ExtractPatchedSource(rawText)
	usage := TokenUsage{
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		TotalTokens:      parsed.Usage.TotalTokens,
	}
	if usage.TotalTokens <= 0 {
		usage = estimateTokenUsage(sysPrompt+userPrompt, rawText)
	}
	return code, usage, err
}

func extractOpenAIContent(c any) string {
	switch val := c.(type) {
	case string:
		return val
	case []any:
		var sb strings.Builder
		for _, item := range val {
			if m, ok := item.(map[string]any); ok {
				if txt, ok := m["text"].(string); ok {
					sb.WriteString(txt)
				}
			}
		}
		return sb.String()
	default:
		return ""
	}
}

// AnthropicProvider 实现 Anthropic Messages API 真实代码修复器。
type AnthropicProvider struct {
	cfg HTTPProviderConfig
}

// NewAnthropicProvider 创建 Anthropic HTTP Provider（默认读取 ANTHROPIC_API_KEY）。
func NewAnthropicProvider(cfg HTTPProviderConfig) *AnthropicProvider {
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultAnthropicBaseURL
	}
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Model == "" {
		cfg.Model = defaultAnthropicModel
	}
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.APIKey == "" {
		cfg.APIKey = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	}
	normalizeHTTPProviderConfig(&cfg)
	return &AnthropicProvider{cfg: cfg}
}

func (p *AnthropicProvider) Name() string {
	return "darwin-worker:anthropic:" + p.cfg.Model
}

func (p *AnthropicProvider) GeneratePatch(ctx context.Context, req RepairRequest) (string, error) {
	code, _, err := p.GeneratePatchWithUsage(ctx, req)
	return code, err
}

func (p *AnthropicProvider) GeneratePatchWithUsage(ctx context.Context, req RepairRequest) (string, TokenUsage, error) {
	if p.cfg.APIKey == "" {
		return "", TokenUsage{}, errors.New("anthropic provider: missing API key (set ANTHROPIC_API_KEY)")
	}
	sysPrompt, userPrompt := BuildForensicPrompt(req)
	payload := map[string]any{
		"model":       p.cfg.Model,
		"max_tokens":  4096,
		"temperature": 0.1,
		"system":      sysPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": userPrompt},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", TokenUsage{}, err
	}
	endpoint := strings.TrimRight(p.cfg.BaseURL, "/") + "/messages"

	respBytes, err := doLLMRequestWithRetry(ctx, p.cfg, func() (*http.Request, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("x-api-key", p.cfg.APIKey)
		httpReq.Header.Set("anthropic-version", "2023-06-01")
		return httpReq, nil
	})
	if err != nil {
		return "", TokenUsage{}, sanitizeError(err, p.cfg.APIKey)
	}

	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", TokenUsage{}, fmt.Errorf("anthropic response decode failed: %w", err)
	}
	var sb strings.Builder
	for _, blk := range parsed.Content {
		if blk.Type == "text" || blk.Type == "" {
			sb.WriteString(blk.Text)
		}
	}
	rawText := sb.String()
	code, err := ExtractPatchedSource(rawText)
	usage := TokenUsage{
		PromptTokens:     parsed.Usage.InputTokens,
		CompletionTokens: parsed.Usage.OutputTokens,
		TotalTokens:      satAddInt64(parsed.Usage.InputTokens, parsed.Usage.OutputTokens),
	}
	if usage.TotalTokens <= 0 {
		usage = estimateTokenUsage(sysPrompt+userPrompt, rawText)
	}
	return code, usage, err
}

func normalizeHTTPProviderConfig(cfg *HTTPProviderConfig) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultHTTPTimeout
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	} else if cfg.MaxRetries == 0 {
		cfg.MaxRetries = defaultMaxRetries
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = defaultRetryDelay
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
}

func computeRetryWait(base time.Duration, attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	d := base << attempt
	if d <= 0 || d > maxRetryBackoff {
		return maxRetryBackoff
	}
	return d
}

func doLLMRequestWithRetry(ctx context.Context, cfg HTTPProviderConfig, buildReq func() (*http.Request, error)) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		resp, err := cfg.HTTPClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			if attempt < cfg.MaxRetries {
				if sleepErr := sleepWithContext(ctx, computeRetryWait(cfg.RetryDelay, attempt)); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, lastErr
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt < cfg.MaxRetries {
				if sleepErr := sleepWithContext(ctx, computeRetryWait(cfg.RetryDelay, attempt)); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, lastErr
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return respBytes, nil
		}

		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		httpErr := fmt.Errorf("llm api error (status=%d): %s", resp.StatusCode, msg)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = httpErr
			if attempt < cfg.MaxRetries {
				if sleepErr := sleepWithContext(ctx, computeRetryWait(cfg.RetryDelay, attempt)); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, lastErr
		}
		// 400 / 401 / 403 / 404 等非瞬时客户端错误立即失败不重试
		return nil, httpErr
	}
	return nil, lastErr
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func sanitizeError(err error, secret string) error {
	if err == nil {
		return nil
	}
	orig := err.Error()
	cleaned := telemetry.NewRedactor().RedactString(orig)
	if secret != "" {
		cleaned = strings.ReplaceAll(cleaned, secret, "<REDACTED_API_KEY>")
	}
	if cleaned == orig {
		return err
	}
	return errors.New(cleaned)
}
