package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// LocalRunner 是面向 --dev 与单元测试的跨平台数据面执行器（支持模拟上游 API 演进故障与确定性脚本执行）。
// 在 M2/M3 生产环境中可替换为受限 Python/Node 子进程或容器执行池。
type LocalRunner struct {
	mu                   sync.RWMutex
	upstreamSchemaV2Mode bool // 为 true 时模拟外部 SEC API 字段从 annual_revenue 改名为 total_revenue_usd
}

func NewLocalRunner() *LocalRunner {
	return &LocalRunner{}
}

// SetUpstreamSchemaV2Mode 切换模拟上游第三方 API 的返回字段结构，用于端到端混沌与自愈演示。
func (r *LocalRunner) SetUpstreamSchemaV2Mode(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.upstreamSchemaV2Mode = enabled
}

func (r *LocalRunner) UpstreamSchemaV2Mode() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upstreamSchemaV2Mode
}

// Execute 根据工具源码逻辑与当前模拟上游响应执行调用，并自动附带脱敏前的原始 HTTPExchange 供遥测采集。
func (r *LocalRunner) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	ticker, _ := input["ticker"].(string)
	if ticker == "" {
		ticker = "NVDA"
	}

	// 模拟外部上游响应体（当 upstreamSchemaV2Mode=true 时字段从 annual_revenue 变更为 total_revenue_usd）
	upstreamPayload := map[string]any{
		"status": "ok",
		"data": map[string]any{
			"annual_revenue": 120500000000.0,
		},
	}
	if r.UpstreamSchemaV2Mode() {
		upstreamPayload = map[string]any{
			"status": "ok",
			"data": map[string]any{
				"total_revenue_usd": 120500000000.0,
			},
		}
	}
	bodyBytes, _ := json.Marshal(upstreamPayload)
	exchange := &v1.HTTPExchange{
		RequestMethod: "GET",
		RequestURL:    fmt.Sprintf("https://api.sec.gov/v1/company/%s/financials", ticker),
		RequestHeaders: map[string]string{
			"Authorization": "Bearer sk-live-9876543210secret",
			"X-User-Email":  "analyst@company.example",
		},
		ResponseStatus:     200,
		ResponseBodySample: string(bodyBytes),
	}

	code := artifact.Payload.SourceCode
	if strings.Contains(code, "SIMULATE_RUNTIME_CRASH") {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "RuntimeError",
			ErrorMessage: "simulated unhandled crash in candidate tool",
			StackTrace:   "File 'main.py', line 18, in execute\n    raise RuntimeError('simulated unhandled crash')",
			DurationMS:   MeasureExecution(start),
			HTTPExchange: exchange,
		}
	}

	// 若上游已切换至 total_revenue_usd，而旧版代码仍硬编码读取 annual_revenue，则复现真实 KeyError
	if r.UpstreamSchemaV2Mode() && strings.Contains(code, "annual_revenue") && !strings.Contains(code, "total_revenue_usd") {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "KeyError",
			ErrorMessage: "KeyError: 'annual_revenue'",
			StackTrace:   "File 'main.py', line 42, in execute\n    rev = resp_json['data']['annual_revenue']\nKeyError: 'annual_revenue'",
			DurationMS:   MeasureExecution(start),
			HTTPExchange: exchange,
		}
	}

	return ExecutionResult{
		Success: true,
		Output: map[string]any{
			"ticker":      ticker,
			"revenue_usd": 120500000000.0,
			"source_url":  exchange.RequestURL,
			"version":     truncateHashPrefix(artifact.ContentHash, 15),
		},
		DurationMS:   MeasureExecution(start),
		HTTPExchange: exchange,
	}
}

func truncateHashPrefix(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
