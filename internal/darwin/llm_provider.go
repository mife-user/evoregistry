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
)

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

// NewLLMProvider 根据配置工厂化创建可插拔的 LLMProvider，对未知 provider 严格 fail-closed 报错。
func NewLLMProvider(cfg HTTPProviderConfig) (LLMProvider, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch name {
	case "", "deterministic_local":
		return NewDeterministicRepairProvider(), nil
	case "openai", "openai_compatible":
		return NewOpenAICompatibleProvider(cfg), nil
	case "anthropic":
		return NewAnthropicProvider(cfg), nil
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
	snapJSON, _ := json.MarshalIndent(req.Snapshot, "", "  ")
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
		req.ToolName,
		req.Attempt,
		req.ParentCode,
		string(snapJSON),
		prevErr,
	)
	return systemPrompt, userPrompt
}

var codeFencePattern = regexp.MustCompile("(?s)```(?:[a-zA-Z0-9_-]+)?\\s*\\n?(.*?)\\n?```")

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

	// 2. 尝试解析 Markdown 围栏中的 JSON 或代码
	matches := codeFencePattern.FindAllStringSubmatch(trimmed, -1)
	for _, m := range matches {
		inner := strings.TrimSpace(m[1])
		if inner == "" {
			continue
		}
		if code, ok := tryParsePatchJSON(inner); ok {
			return code, nil
		}
	}

	// 3. 尝试提取文本中嵌入的 JSON 对象 {...}
	if start := strings.IndexByte(trimmed, '{'); start >= 0 {
		if end := strings.LastIndexByte(trimmed, '}'); end > start {
			if code, ok := tryParsePatchJSON(trimmed[start : end+1]); ok {
				return code, nil
			}
		}
	}

	// 4. 兜底提取首个非空代码围栏作为源码（仅当模型未按 JSON 包装时）
	for _, m := range matches {
		inner := strings.TrimSpace(m[1])
		if inner != "" {
			return inner, nil
		}
	}

	return "", errors.New("unable to extract non-empty source_code from llm response")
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
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultOpenAIBaseURL
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = defaultOpenAIModel
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		cfg.APIKey = os.Getenv("OPENAI_API_KEY")
	}
	normalizeHTTPProviderConfig(&cfg)
	return &OpenAICompatibleProvider{cfg: cfg}
}

func (p *OpenAICompatibleProvider) Name() string {
	return "darwin-worker:openai:" + p.cfg.Model
}

func (p *OpenAICompatibleProvider) GeneratePatch(ctx context.Context, req RepairRequest) (string, error) {
	if strings.TrimSpace(p.cfg.APIKey) == "" {
		return "", errors.New("openai provider: missing API key (set OPENAI_API_KEY)")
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
		return "", err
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
		return "", sanitizeError(err, p.cfg.APIKey)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content any `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("openai response decode failed: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("openai response contained no choices")
	}
	rawText := extractOpenAIContent(parsed.Choices[0].Message.Content)
	return ExtractPatchedSource(rawText)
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
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultAnthropicBaseURL
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = defaultAnthropicModel
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		cfg.APIKey = os.Getenv("ANTHROPIC_API_KEY")
	}
	normalizeHTTPProviderConfig(&cfg)
	return &AnthropicProvider{cfg: cfg}
}

func (p *AnthropicProvider) Name() string {
	return "darwin-worker:anthropic:" + p.cfg.Model
}

func (p *AnthropicProvider) GeneratePatch(ctx context.Context, req RepairRequest) (string, error) {
	if strings.TrimSpace(p.cfg.APIKey) == "" {
		return "", errors.New("anthropic provider: missing API key (set ANTHROPIC_API_KEY)")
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
		return "", err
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
		return "", sanitizeError(err, p.cfg.APIKey)
	}

	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("anthropic response decode failed: %w", err)
	}
	var sb strings.Builder
	for _, blk := range parsed.Content {
		if blk.Type == "text" || blk.Type == "" {
			sb.WriteString(blk.Text)
		}
	}
	return ExtractPatchedSource(sb.String())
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
				if sleepErr := sleepWithContext(ctx, cfg.RetryDelay<<attempt); sleepErr != nil {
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
				if sleepErr := sleepWithContext(ctx, cfg.RetryDelay<<attempt); sleepErr != nil {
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
				if sleepErr := sleepWithContext(ctx, cfg.RetryDelay<<attempt); sleepErr != nil {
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
	if secret == "" || !strings.Contains(err.Error(), secret) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "<REDACTED_API_KEY>"))
}
