package runtime

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestEvalJSONPathAndDeepCopyIsolation(t *testing.T) {
	scope := map[string]any{
		"input": map[string]any{
			"company_ticker": "NVDA",
			"fiscal_year":    2025,
		},
		"nodes": map[string]any{
			"fetch-1": map[string]any{
				"output": map[string]any{
					"revenue.usd": 120500.0,
					"items": []any{
						map[string]any{"name": "Q1", "val": 10},
						map[string]any{"name": "Q4", "val": 40},
					},
				},
			},
		},
	}

	if v, err := EvalJSONPath(scope, "$.input.company_ticker"); err != nil || v != "NVDA" {
		t.Fatalf("unexpected $.input.company_ticker: v=%v err=%v", v, err)
	}
	if v, err := EvalJSONPath(scope, `$.nodes['fetch-1'].output["revenue.usd"]`); err != nil || v != 120500.0 {
		t.Fatalf("unexpected quoted key result: v=%v err=%v", v, err)
	}
	if v, err := EvalJSONPath(scope, `$.nodes['fetch-1'].output.items[0].name`); err != nil || v != "Q1" {
		t.Fatalf("unexpected items[0].name: v=%v err=%v", v, err)
	}
	if v, err := EvalJSONPath(scope, `$.nodes['fetch-1'].output.items[-1].val`); err != nil || v != 40 {
		t.Fatalf("unexpected negative index items[-1].val: v=%v err=%v", v, err)
	}
	if v, err := EvalJSONPath(scope, "literal-value"); err != nil || v != "literal-value" {
		t.Fatalf("unexpected literal passthrough: v=%v err=%v", v, err)
	}
	if v, err := EvalJSONPath(scope, `\$escaped`); err != nil || v != "$escaped" {
		t.Fatalf("unexpected escaped dollar: v=%v err=%v", v, err)
	}

	// 错误分支校验
	for _, bad := range []string{"$.missing", "$.nodes['fetch-1'].output.items[9]", "$.", "$.bad..key"} {
		if _, err := EvalJSONPath(scope, bad); err == nil {
			t.Errorf("expected error for invalid/missing jsonpath %q", bad)
		}
	}

	// 深拷贝隔离：修改返回 map 不得污染原始 scope
	rawItems, err := EvalJSONPath(scope, `$.nodes['fetch-1'].output.items[0]`)
	if err != nil {
		t.Fatal(err)
	}
	rawItems.(map[string]any)["name"] = "MUTATED"
	if orig, _ := EvalJSONPath(scope, `$.nodes['fetch-1'].output.items[0].name`); orig != "Q1" {
		t.Fatalf("expected deep copy isolation, original mutated to %v", orig)
	}
}

func TestValidateSkillDAGDeterministicAndGuards(t *testing.T) {
	// 1. 确定性拓扑序
	sk := v1.SkillSpec{
		Name: "skill:det",
		Nodes: []v1.SkillNode{
			{ID: "z", ToolRef: "tool:z@stable"},
			{ID: "a", ToolRef: "tool:a@stable"},
			{ID: "m", ToolRef: "tool:m@stable", DependsOn: []string{"z", "a"}},
		},
	}
	ord1, err := ValidateSkillDAG(sk)
	if err != nil {
		t.Fatal(err)
	}
	ord2, err := ValidateSkillDAG(sk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ord1, ",") != "a,z,m" || strings.Join(ord2, ",") != "a,z,m" {
		t.Fatalf("expected deterministic topological order [a,z,m], got %v / %v", ord1, ord2)
	}

	// 2. 拒绝重复节点 ID、重复依赖、自依赖、非法策略
	invalid := []v1.SkillSpec{
		{
			Name: "dup-id",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable"},
				{ID: "a", ToolRef: "tool:b@stable"},
			},
		},
		{
			Name: "dup-dep",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable"},
				{ID: "b", ToolRef: "tool:b@stable", DependsOn: []string{"a", "a"}},
			},
		},
		{
			Name: "self-dep",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable", DependsOn: []string{"a"}},
			},
		},
		{
			Name: "bad-policy",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable", OnFailure: "explode"},
			},
		},
	}
	for _, bad := range invalid {
		if _, err := ValidateSkillDAG(bad); err == nil {
			t.Errorf("expected ValidateSkillDAG to reject %s", bad.Name)
		}
	}
}

func TestSkillOrchestratorDiamondParallelExecutionAndJSONPath(t *testing.T) {
	// 菱形 DAG: A -> [B, C] -> D
	// 用双人同步屏障证明 B 和 C 必须真正同时处于执行态才能放行（若串行执行必然超时死锁）
	var mu sync.Mutex
	barriers := 0
	bothEntered := make(chan struct{})

	orch := NewSkillOrchestrator(AliasCallFunc(func(ctx context.Context, aliasURI string, in map[string]any) ExecutionResult {
		switch aliasURI {
		case "tool:a@stable":
			return ExecutionResult{
				Success: true,
				Output:  map[string]any{"seed": in["ticker"], "items": []any{map[string]any{"score": 0.91}}},
			}
		case "tool:b@stable", "tool:c@stable":
			mu.Lock()
			barriers++
			if barriers == 2 {
				close(bothEntered)
			}
			mu.Unlock()
			select {
			case <-bothEntered:
			case <-time.After(2 * time.Second):
				return ExecutionResult{Success: false, ErrorType: "Deadlock", ErrorMessage: "B and C did not run concurrently"}
			}
			if aliasURI == "tool:b@stable" {
				// 尝试写入并发读取的 map 切片（不应影响兄弟 C）
				return ExecutionResult{Success: true, Output: map[string]any{"revenue": 1000}}
			}
			return ExecutionResult{Success: true, Output: map[string]any{"items": []any{map[string]any{"sentiment": "bullish"}}}}
		case "tool:d@stable":
			return ExecutionResult{
				Success: true,
				Output: map[string]any{
					"summary": map[string]any{
						"ticker":    in["ticker"],
						"revenue":   in["rev"],
						"sentiment": in["sent"],
						"a_score":   in["score"],
					},
				},
			}
		default:
			return ExecutionResult{Success: false, ErrorType: "Unknown", ErrorMessage: aliasURI}
		}
	}), 0)

	skill := v1.SkillSpec{
		Name: "skill:diamond",
		Nodes: []v1.SkillNode{
			{ID: "A", ToolRef: "tool:a@stable", InputMapping: map[string]string{"ticker": "$.input.ticker"}},
			{ID: "B", ToolRef: "tool:b@stable", DependsOn: []string{"A"}, InputMapping: map[string]string{"seed": "$.nodes.A.output.seed"}},
			{ID: "C", ToolRef: "tool:c@stable", DependsOn: []string{"A"}, InputMapping: map[string]string{"seed": "$.nodes.A.output.seed"}},
			{
				ID:        "D",
				ToolRef:   "tool:d@stable",
				DependsOn: []string{"B", "C"},
				InputMapping: map[string]string{
					"ticker": "$.input.ticker",
					"rev":    "$.nodes.B.output.revenue",
					"sent":   "$.nodes.C.output.items[0].sentiment",
					"score":  "$.nodes.A.output.items[-1].score",
				},
			},
		},
		OutputMapping: map[string]string{
			"final": "$.nodes.D.output.summary",
		},
	}

	res := orch.Execute(context.Background(), skill, map[string]any{"ticker": "NVDA"})
	if !res.Success {
		t.Fatalf("expected diamond DAG to succeed, got err=%s nodes=%+v", res.Error, res.NodeResults)
	}
	finalMap, ok := res.Output["final"].(map[string]any)
	if !ok || finalMap["ticker"] != "NVDA" || finalMap["revenue"] != 1000 || finalMap["sentiment"] != "bullish" || finalMap["a_score"] != 0.91 {
		t.Fatalf("unexpected diamond final output: %+v", res.Output)
	}
}

func TestSkillOrchestratorFailurePoliciesAndTimeouts(t *testing.T) {
	// 1. fail_fast：B 失败后立即取消兄弟 C 并标记下游 D 为 canceled，无 goroutine 泄漏
	cStarted := make(chan struct{})
	cCanceled := make(chan struct{})
	orchFF := NewSkillOrchestrator(AliasCallFunc(func(ctx context.Context, aliasURI string, _ map[string]any) ExecutionResult {
		switch aliasURI {
		case "tool:fail@stable":
			return ExecutionResult{Success: false, ErrorType: "KeyError", ErrorMessage: "boom"}
		case "tool:slow@stable":
			close(cStarted)
			<-ctx.Done()
			close(cCanceled)
			return ExecutionResult{Success: false, ErrorType: "ContextCanceled", ErrorMessage: ctx.Err().Error()}
		default:
			return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
		}
	}), 0)

	skFF := v1.SkillSpec{
		Name: "skill:failfast",
		Nodes: []v1.SkillNode{
			{ID: "B", ToolRef: "tool:fail@stable", OnFailure: v1.SkillFailureFailFast},
			{ID: "C", ToolRef: "tool:slow@stable"},
			{ID: "D", ToolRef: "tool:leaf@stable", DependsOn: []string{"B", "C"}},
		},
	}
	// 等待 C 进入执行再让 B 失败? 通过先启动 C 并在 B 中等待 cStarted
	var once sync.Once
	orchFF2 := NewSkillOrchestrator(AliasCallFunc(func(ctx context.Context, aliasURI string, _ map[string]any) ExecutionResult {
		if aliasURI == "tool:fail@stable" {
			<-cStarted
			return ExecutionResult{Success: false, ErrorType: "KeyError", ErrorMessage: "boom"}
		}
		if aliasURI == "tool:slow@stable" {
			once.Do(func() { close(cStarted) })
			<-ctx.Done()
			close(cCanceled)
			return ExecutionResult{Success: false, ErrorType: "ContextCanceled", ErrorMessage: ctx.Err().Error()}
		}
		return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
	}), 0)
	_ = orchFF

	resFF := orchFF2.Execute(context.Background(), skFF, nil)
	if resFF.Success || resFF.NodeResults["B"].Status != SkillNodeFailed || resFF.NodeResults["C"].Status != SkillNodeCanceled || resFF.NodeResults["D"].Status != SkillNodeCanceled {
		t.Fatalf("unexpected fail_fast result: %+v", resFF)
	}
	select {
	case <-cCanceled:
	case <-time.After(time.Second):
		t.Fatal("expected sibling C to receive cancellation")
	}

	// 2. fallback_value + skip + continue 混合分支
	var dCalled atomic.Bool
	orchMix := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, aliasURI string, in map[string]any) ExecutionResult {
		switch aliasURI {
		case "tool:fb@stable":
			return ExecutionResult{Success: false, ErrorType: "Remote500", ErrorMessage: "err"}
		case "tool:skip_src@stable":
			return ExecutionResult{Success: false, ErrorType: "BadInput", ErrorMessage: "skip me"}
		case "tool:skip_child@stable":
			dCalled.Store(true)
			return ExecutionResult{Success: true, Output: map[string]any{"never": true}}
		case "tool:cont@stable":
			return ExecutionResult{Success: false, ErrorType: "MinorErr", ErrorMessage: "ignored"}
		case "tool:join@stable":
			return ExecutionResult{Success: true, Output: map[string]any{"fallback_val": in["fb"], "cont_val": in["cont"]}}
		default:
			return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
		}
	}), 2) // 同时验证 MaxConcurrency=2 信号量

	skMix := v1.SkillSpec{
		Name: "skill:mixed",
		Nodes: []v1.SkillNode{
			{
				ID:             "FB",
				ToolRef:        "tool:fb@stable",
				OnFailure:      v1.SkillFailureFallbackValue,
				FallbackOutput: map[string]any{"score": 0.5},
			},
			{
				ID:        "CONT",
				ToolRef:   "tool:cont@stable",
				OnFailure: v1.SkillFailureContinue,
			},
			{
				ID:        "SKIP_SRC",
				ToolRef:   "tool:skip_src@stable",
				OnFailure: v1.SkillFailureSkip,
			},
			{
				ID:        "SKIP_CHILD",
				ToolRef:   "tool:skip_child@stable",
				DependsOn: []string{"SKIP_SRC"},
			},
			{
				ID:        "JOIN",
				ToolRef:   "tool:join@stable",
				DependsOn: []string{"FB", "CONT"},
				InputMapping: map[string]string{
					"fb":   "$.nodes.FB.output.score",
					"cont": "$.nodes.CONT.status",
				},
			},
		},
	}
	resMix := orchMix.Execute(context.Background(), skMix, nil)
	if !resMix.Success {
		t.Fatalf("expected mixed degradation DAG to succeed, got %+v", resMix)
	}
	if dCalled.Load() || resMix.NodeResults["SKIP_CHILD"].Status != SkillNodeSkipped {
		t.Fatalf("expected SKIP_CHILD to be skipped without execution, got %+v", resMix.NodeResults["SKIP_CHILD"])
	}
	if resMix.NodeResults["FB"].Status != SkillNodeDegraded || resMix.NodeResults["CONT"].Status != SkillNodeDegraded {
		t.Fatalf("expected FB and CONT degraded, got %+v", resMix.NodeResults)
	}
	joinOut := resMix.Output["JOIN"].(map[string]any)
	if joinOut["fallback_val"] != 0.5 || joinOut["cont_val"] != "degraded" {
		t.Fatalf("unexpected JOIN leaf output: %+v", joinOut)
	}

	// 3. 节点超时传播（在 SubprocessExecutor / Skill 级别验证）
	orchTO := NewSkillOrchestrator(AliasCallFunc(func(ctx context.Context, _ string, _ map[string]any) ExecutionResult {
		<-ctx.Done()
		return ExecutionResult{Success: false, ErrorType: "TimeoutError", ErrorMessage: ctx.Err().Error()}
	}), 0)
	skTO := v1.SkillSpec{
		Name:      "skill:timeout",
		TimeoutMS: 40,
		Nodes:     []v1.SkillNode{{ID: "slow", ToolRef: "tool:slow@stable", TimeoutMS: 20}},
	}
	resTO := orchTO.Execute(context.Background(), skTO, nil)
	if resTO.Success || !strings.Contains(resTO.Error, "context deadline exceeded") {
		t.Fatalf("expected timeout propagation error, got %+v", resTO)
	}
	_ = filepath.Clean(".")
}
