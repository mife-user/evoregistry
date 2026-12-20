package darwin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func sampleRepairRequest() RepairRequest {
	return RepairRequest{
		ToolName:   "tool:search_financial_report",
		ParentCode: "def execute(params):\n    return {'revenue_usd': resp_json['data']['annual_revenue']}\n",
		Snapshot: v1.ForensicSnapshot{
			IncidentID:     "inc-1",
			ErrorType:      "KeyError",
			ErrorSignature: "sha256:err123",
			InputPayload:   map[string]any{"ticker": "NVDA", "api_key": "<REDACTED_SECRET>"},
			StackTrace:     "KeyError: 'annual_revenue'",
			HTTPExchange: &v1.HTTPExchange{
				RequestMethod:      "GET",
				RequestURL:         "https://api.sec.gov/v1/company/NVDA/financials",
				ResponseStatus:     200,
				ResponseBodySample: `{"data":{"total_revenue_usd":120500000000}}`,
			},
		},
		Attempt:        2,
		PreviousErrors: "audit_rejected: forbidden call eval()",
	}
}

func TestOpenAICompatibleProviderRequestAndRetriesAndSecretSanitization(t *testing.T) {
	var attempts atomic.Int32
	var capturedAuth, capturedPath, capturedBody string

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := attempts.Add(1)
			capturedAuth = r.Header.Get("Authorization")
			capturedPath = r.URL.Path
			b, _ := io.ReadAll(r.Body)
			capturedBody = string(b)

			if n == 1 {
				return jsonResponse(http.StatusTooManyRequests, `{"error":"rate limit"}`), nil
			}
			if n == 2 {
				return jsonResponse(http.StatusBadGateway, `{"error":"upstream 502"}`), nil
			}
			reply, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{
					{
						"message": map[string]any{
							"content": "```json\n{\"source_code\":\"def execute(params):\\n    return {'revenue_usd': 42}\",\"explanation\":\"use new field\"}\n```",
						},
					},
				},
			})
			return jsonResponse(http.StatusOK, string(reply)), nil
		}),
	}

	prov := NewOpenAICompatibleProvider(HTTPProviderConfig{
		BaseURL:    "https://api.example.invalid/v1/",
		APIKey:     "sk-openai-secret-9999",
		Model:      "gpt-4o-mini",
		HTTPClient: client,
		MaxRetries: 2,
		RetryDelay: time.Millisecond,
	})

	patched, err := prov.GeneratePatch(context.Background(), sampleRepairRequest())
	if err != nil {
		t.Fatalf("expected OpenAI retry recovery to succeed, got %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (2 retries), got %d", attempts.Load())
	}
	if capturedAuth != "Bearer sk-openai-secret-9999" || capturedPath != "/v1/chat/completions" {
		t.Fatalf("unexpected auth/path: auth=%q path=%q", capturedAuth, capturedPath)
	}
	if !strings.Contains(capturedBody, "total_revenue_usd") || !strings.Contains(capturedBody, "forbidden call eval()") {
		t.Fatalf("forensic prompt missing snapshot or feedback: %s", capturedBody)
	}
	if !strings.Contains(patched, "def execute(params):") {
		t.Fatalf("unexpected patched source: %q", patched)
	}

	// 验证 401 客户端错误不重试且报错绝不泄露 APIKey 明文
	var authFailHits atomic.Int32
	secretKey := "sk-must-not-leak-abc123"
	failClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			authFailHits.Add(1)
			return jsonResponse(http.StatusUnauthorized, "invalid key: "+secretKey), nil
		}),
	}
	failProv := NewOpenAICompatibleProvider(HTTPProviderConfig{
		APIKey:     secretKey,
		HTTPClient: failClient,
		MaxRetries: 3,
		RetryDelay: time.Millisecond,
	})
	_, err = failProv.GeneratePatch(context.Background(), sampleRepairRequest())
	if err == nil {
		t.Fatal("expected 401 error")
	}
	if authFailHits.Load() != 1 {
		t.Fatalf("expected 401 not to retry, hits=%d", authFailHits.Load())
	}
	if strings.Contains(err.Error(), secretKey) {
		t.Fatalf("error leaked API key: %v", err)
	}
}

func TestAnthropicProviderAndEnvFallbackAndContextCancel(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-secret-111")

	var capturedKey, capturedVer, capturedPath string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedKey = r.Header.Get("x-api-key")
			capturedVer = r.Header.Get("anthropic-version")
			capturedPath = r.URL.Path
			reply, _ := json.Marshal(map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": `{"source_code":"def execute(params):\n    return {'revenue_usd': 100}"}`},
				},
			})
			return jsonResponse(http.StatusOK, string(reply)), nil
		}),
	}

	prov := NewAnthropicProvider(HTTPProviderConfig{
		BaseURL:    "https://anthropic.example.invalid/v1",
		HTTPClient: client,
	})
	code, err := prov.GeneratePatch(context.Background(), sampleRepairRequest())
	if err != nil {
		t.Fatalf("anthropic GeneratePatch failed: %v", err)
	}
	if capturedKey != "sk-ant-env-secret-111" || capturedVer != "2023-06-01" || capturedPath != "/v1/messages" {
		t.Fatalf("unexpected anthropic headers/path: key=%q ver=%q path=%q", capturedKey, capturedVer, capturedPath)
	}
	if !strings.Contains(code, "'revenue_usd': 100") {
		t.Fatalf("unexpected anthropic extracted code: %q", code)
	}

	// 上下文取消必须立刻中断重试
	ctx, cancel := context.WithCancel(context.Background())
	var retryHits atomic.Int32
	cancelClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			retryHits.Add(1)
			cancel()
			return nil, errors.New("temporary transport failure")
		}),
	}
	cancelProv := NewAnthropicProvider(HTTPProviderConfig{
		APIKey:     "sk-ant-cancel",
		HTTPClient: cancelClient,
		MaxRetries: 3,
		RetryDelay: time.Second,
	})
	_, err = cancelProv.GeneratePatch(ctx, sampleRepairRequest())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if retryHits.Load() != 1 {
		t.Fatalf("expected cancellation to abort after 1 hit, got %d", retryHits.Load())
	}

	// 缺失 APIKey 立即报错
	t.Setenv("OPENAI_API_KEY", "")
	noKeyProv := NewOpenAICompatibleProvider(HTTPProviderConfig{})
	if _, err := noKeyProv.GeneratePatch(context.Background(), sampleRepairRequest()); err == nil {
		t.Fatal("expected missing API key error")
	}
}

func TestExtractPatchedSourceAndProviderFactory(t *testing.T) {
	// 1. 纯 JSON
	c1, err := ExtractPatchedSource(`{"source_code":"def execute(p): return {}"}`)
	if err != nil || c1 != "def execute(p): return {}" {
		t.Fatalf("pure json extract failed: %q err=%v", c1, err)
	}

	// 2. 前置说明 + python 代码围栏兜底
	c2, err := ExtractPatchedSource("Here is the fix:\n```python\ndef execute(p):\n    return {'ok': True}\n```")
	if err != nil || !strings.Contains(c2, "return {'ok': True}") {
		t.Fatalf("fence fallback failed: %q err=%v", c2, err)
	}

	// 3. 空内容/空 source_code 拒绝（不得把空 source_code 的 json 围栏当成源码）
	if _, err := ExtractPatchedSource(`{"source_code":"   "}`); err == nil {
		t.Fatal("expected empty source_code to fail")
	}
	if _, err := ExtractPatchedSource("```json\n{\"source_code\":\"\",\"explanation\":\"cannot fix\"}\n```"); err == nil {
		t.Fatal("expected json fence with empty source_code to fail")
	}

	// 4. OpenAI []any 多段文本 content 与 BuildForensicPrompt 纵深脱敏
	multiContent := extractOpenAIContent([]any{
		map[string]any{"type": "text", "text": `{"source_code":`},
		map[string]any{"type": "text", "text": `"def execute(p): return {}"}`},
	})
	if c3, err := ExtractPatchedSource(multiContent); err != nil || c3 != "def execute(p): return {}" {
		t.Fatalf("multi-part OpenAI content extract failed: %q err=%v", c3, err)
	}

	rawReq := sampleRepairRequest()
	rawReq.ParentCode = "API_KEY = 'sk-parent-secret-99999'\nHDR = 'Bearer tok+1/2='\nDSN = 'postgres://admin:pw123@db.internal/x'\ndef execute(p): return {}\n"
	rawReq.Snapshot.InputPayload = map[string]any{"api_key": "sk-raw-leak-99999999", "email": "alice@corp.example"}
	rawReq.Snapshot.StackTrace = "Bearer eyJrawtoken12345"
	_, userPrompt := BuildForensicPrompt(rawReq)
	for _, leaked := range []string{"sk-parent-secret-99999", "tok+1/2=", "pw123", "sk-raw-leak", "alice@corp.example", "eyJrawtoken12345"} {
		if strings.Contains(userPrompt, leaked) {
			t.Fatalf("BuildForensicPrompt leaked unredacted secret/PII %q: %s", leaked, userPrompt)
		}
	}

	// 5. 工厂模式与未知 provider / 缺 Key fail-closed
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	if p, err := NewLLMProvider(HTTPProviderConfig{Provider: "deterministic_local"}); err != nil || p == nil {
		t.Fatalf("expected deterministic_local factory success, err=%v", err)
	}
	if _, err := NewLLMProvider(HTTPProviderConfig{Provider: "openai"}); err == nil {
		t.Fatal("expected openai without key to fail-closed")
	}
	if _, err := NewLLMProvider(HTTPProviderConfig{Provider: "anthropic"}); err == nil {
		t.Fatal("expected anthropic without key to fail-closed")
	}
	if p, err := NewLLMProvider(HTTPProviderConfig{Provider: "openai_compatible", APIKey: "sk-ok"}); err != nil || p == nil {
		t.Fatalf("expected openai_compatible with key to succeed, err=%v", err)
	}
	if p, err := NewLLMProvider(HTTPProviderConfig{Provider: "anthropic", APIKey: "sk-ant-ok"}); err != nil || p == nil {
		t.Fatalf("expected anthropic with key to succeed, err=%v", err)
	}
	if _, err := NewLLMProvider(HTTPProviderConfig{Provider: "unknown_llm"}); err == nil {
		t.Fatal("expected unknown provider to be rejected")
	}
}

func TestAnthropicRetryAndConcurrentProviders(t *testing.T) {
	var hits atomic.Int32
	client := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			if hits.Add(1) == 1 {
				return jsonResponse(http.StatusTooManyRequests, "rate limited"), nil
			}
			return jsonResponse(http.StatusOK, `{"content":[{"type":"text","text":"{\"source_code\":\"def execute(p): return {'ok': True}\"}"}]}`), nil
		}),
	}
	prov := NewAnthropicProvider(HTTPProviderConfig{
		APIKey:     "sk-ant-conc",
		HTTPClient: client,
		MaxRetries: 2,
		RetryDelay: time.Millisecond,
	})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, err := prov.GeneratePatch(context.Background(), sampleRepairRequest())
			if err != nil || !strings.Contains(code, "return {'ok': True}") {
				t.Errorf("concurrent GeneratePatch failed: code=%q err=%v", code, err)
			}
		}()
	}
	wg.Wait()
}

func TestH307BudgetGuardNaNInfNegativeOverflowAndConcurrentSettle(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	bg := NewBudgetGuard(BudgetConfig{
		MaxTokensPerHour:        100,
		MaxTokensPerDay:         200,
		MaxTokensPerToolPerHour: 80,
		MaxCostUSDPerDay:        1.0,
		CostPer1KPromptUSD:      1.0,
		CostPer1KCompletionUSD:  1.0,
		Now:                     func() time.Time { return now },
	})

	// 1. 负数与 MaxInt64 溢出必须被拒绝，不能绕过配额
	if _, err := bg.Reserve("tool:a", -50); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected negative Reserve rejected, got %v", err)
	}
	res1, err := bg.Reserve("tool:a", 50)
	if err != nil {
		t.Fatalf("expected valid Reserve to succeed, got %v", err)
	}
	if _, err := bg.Reserve("tool:a", math.MaxInt64); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected MaxInt64 overflow Reserve rejected, got %v", err)
	}

	// 2. NaN / +Inf / -Inf / 负数 RecordUsage 不得毒化配额或清空既有分桶
	bg.RecordUsage("tool:a", TokenUsage{TotalTokens: 10, EstimatedCostUSD: math.NaN()})
	bg.RecordUsage("tool:a", TokenUsage{TotalTokens: 10, EstimatedCostUSD: math.Inf(1)})
	bg.RecordUsage("tool:a", TokenUsage{TotalTokens: -500, EstimatedCostUSD: -10})
	snap := bg.Snapshot()
	if snap.TokensLastHour != 50 || math.IsNaN(snap.CostLastDayUSD) || math.IsInf(snap.CostLastDayUSD, 0) {
		t.Fatalf("expected bucket unpoisoned after invalid RecordUsage, got %+v", snap)
	}

	// 3. 并发重复调用 Settle 必须零竞态且仅结算一次
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bg.Settle(&res1, TokenUsage{PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, EstimatedCostUSD: math.NaN()})
		}()
	}
	wg.Wait()
	after := bg.Snapshot()
	if after.TokensLastHour != 40 || math.IsNaN(after.CostLastDayUSD) || math.IsInf(after.CostLastDayUSD, 0) {
		t.Fatalf("expected single safe settle to 40 tokens, got %+v", after)
	}
}

func TestH307ExtractPatchedSourceLinearAntiDoS(t *testing.T) {
	payload := strings.Repeat("{", 100000) + ` {"source_code": "def execute(p): return {'ok': True}"}`
	start := time.Now()
	code, err := ExtractPatchedSource(payload)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ExtractPatchedSource took too long (%s); expected O(N) linear scan", elapsed)
	}
	if err != nil || !strings.Contains(code, "return {'ok': True}") {
		t.Fatalf("expected linear extraction success, err=%v code=%q", err, code)
	}
}

func TestCycle13BudgetAndExtractRegressions(t *testing.T) {
	// 1. satAddInt64(-1, math.MinInt64) 不得因 -b 溢出返回 MaxInt64
	if got := satAddInt64(-1, math.MinInt64); got != 0 {
		t.Fatalf("expected satAddInt64(-1, MinInt64) == 0, got %d", got)
	}
	if got := satAddInt64(10, math.MinInt64); got != 0 {
		t.Fatalf("expected satAddInt64(10, MinInt64) == 0, got %d", got)
	}

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	bg1 := NewBudgetGuard(BudgetConfig{
		MaxTokensPerHour:       1000,
		MaxTokensPerDay:        2000,
		MaxCostUSDPerDay:       100.0,
		CostPer1KPromptUSD:     1.0,
		CostPer1KCompletionUSD: 2.0,
		Now:                    func() time.Time { return now },
	})
	bg2 := NewBudgetGuard(BudgetConfig{
		MaxTokensPerHour: 1000,
		Now:              func() time.Time { return now },
	})

	// 2. 跨实例 Settle 必须被忽略
	resCross, err := bg1.Reserve("tool:cross", 100)
	if err != nil {
		t.Fatal(err)
	}
	bg2.Settle(&resCross, TokenUsage{TotalTokens: 10})
	if bg2.Snapshot().TokensLastHour != 0 || bg1.Snapshot().TokensLastHour != 100 {
		t.Fatalf("expected cross-instance Settle ignored, bg1=%+v bg2=%+v", bg1.Snapshot(), bg2.Snapshot())
	}

	// 3. 仅提供 TotalTokens>0 或 NaN/+Inf 成本不得清零退款
	resTotal, err := bg1.Reserve("tool:total", 100)
	if err != nil {
		t.Fatal(err)
	}
	bg1.Settle(&resTotal, TokenUsage{TotalTokens: 50, EstimatedCostUSD: 0})
	snap := bg1.Snapshot()
	if snap.TokensLastHour != 150 || snap.CostLastDayUSD <= 0.10 {
		t.Fatalf("expected TotalTokens-only Settle to bill fallback rate, got %+v", snap)
	}
	resNeg, err := bg1.Reserve("tool:neg", 50)
	if err != nil {
		t.Fatal(err)
	}
	bg1.Settle(&resNeg, TokenUsage{PromptTokens: -1, TotalTokens: 10})
	if got := bg1.Snapshot().TokensLastHour; got != 200 {
		t.Fatalf("expected negative token Settle to keep reservation (200), got %d", got)
	}
	resBadCost, err := bg1.Reserve("tool:badcost", 50)
	if err != nil {
		t.Fatal(err)
	}
	costBefore := bg1.Snapshot().CostLastDayUSD
	bg1.Settle(&resBadCost, TokenUsage{PromptTokens: 50, EstimatedCostUSD: math.Inf(1)})
	if bg1.Snapshot().CostLastDayUSD < costBefore {
		t.Fatalf("expected +Inf cost Settle to preserve reservation cost, before=%v after=%v", costBefore, bg1.Snapshot().CostLastDayUSD)
	}

	// 4. 超过 24 小时延迟结算不得覆盖已轮转的新分钟桶
	resExpired, err := bg1.Reserve("tool:old", 10)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(25 * time.Hour)
	if _, err := bg1.Reserve("tool:fresh", 77); err != nil {
		t.Fatal(err)
	}
	bg1.Settle(&resExpired, TokenUsage{TotalTokens: 999})
	if got := bg1.Snapshot().TokensLastHour; got != 77 {
		t.Fatalf("expected expired Settle (>24h) ignored without overwriting fresh bucket, got %d", got)
	}

	// 5. 外层非 JSON 花括号包裹内层有效补丁 JSON 必须成功提取
	nested := `Here is {note: {"source_code": "def execute(p): return {'nested': True}"}}`
	code, err := ExtractPatchedSource(nested)
	if err != nil || !strings.Contains(code, "'nested': True") {
		t.Fatalf("expected inner JSON extraction inside outer braces, err=%v code=%q", err, code)
	}

	// 6. 65 个无关 {} 之后的有效补丁 JSON 不得被 attempt 上限误杀
	manyBenign := strings.Repeat("{} ", 65) + `{"source_code": "def execute(p): return {'after': 65}"}`
	code, err = ExtractPatchedSource(manyBenign)
	if err != nil || !strings.Contains(code, "'after': 65") {
		t.Fatalf("expected extraction after 65 benign {}, err=%v code=%q", err, code)
	}
}
