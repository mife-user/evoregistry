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

func TestSkillOrchestratorGlobalTimeoutBlocksFallbackAndSkip(t *testing.T) {
	var leafCalled atomic.Bool
	orch := NewSkillOrchestrator(AliasCallFunc(func(ctx context.Context, aliasURI string, _ map[string]any) ExecutionResult {
		if aliasURI == "tool:leaf@stable" {
			leafCalled.Store(true)
			return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
		}
		<-ctx.Done()
		return ExecutionResult{Success: false, ErrorType: "TimeoutError", ErrorMessage: ctx.Err().Error()}
	}), 0)

	sk := v1.SkillSpec{
		Name:      "skill:global_timeout_fallback",
		TimeoutMS: 30,
		Nodes: []v1.SkillNode{
			{
				ID:             "root",
				ToolRef:        "tool:slow@stable",
				OnFailure:      v1.SkillFailureFallbackValue,
				FallbackOutput: map[string]any{"ok": true},
			},
			{
				ID:        "leaf",
				ToolRef:   "tool:leaf@stable",
				DependsOn: []string{"root"},
			},
		},
	}
	res := orch.Execute(context.Background(), sk, nil)
	if res.Success {
		t.Fatalf("expected global timeout to fail Skill even with fallback_value, got %+v", res)
	}
	if leafCalled.Load() {
		t.Fatal("expected downstream leaf NOT to execute after global skill timeout")
	}
}

func TestSkillOrchestratorLargeDAGConcurrencyLimitPanicAndSkipConvergence(t *testing.T) {
	// 1. 60 节点扇出压测 + 严格验证峰值并发度 <= maxConcurrency(5)
	var active, peak atomic.Int32
	orch := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, _ string, _ map[string]any) ExecutionResult {
		cur := active.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond)
		active.Add(-1)
		return ExecutionResult{Success: true, Output: map[string]any{"v": 1}}
	}), 5)

	nodes := make([]v1.SkillNode, 0, 60)
	for i := 0; i < 60; i++ {
		nodes = append(nodes, v1.SkillNode{
			ID:      "n" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
			ToolRef: "tool:worker@stable",
		})
	}
	res := orch.Execute(context.Background(), v1.SkillSpec{Name: "skill:fanout60", Nodes: nodes}, nil)
	if !res.Success || len(res.NodeResults) != 60 {
		t.Fatalf("expected 60-node fanout success, got success=%v err=%s count=%d", res.Success, res.Error, len(res.NodeResults))
	}
	if peak.Load() > 5 {
		t.Fatalf("expected peak concurrency <= 5, got %d", peak.Load())
	}

	// 2. AliasCaller panic 恢复（不得死锁 Execute）
	panicOrch := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, _ string, _ map[string]any) ExecutionResult {
		panic("boom inside caller")
	}), 0)
	resPanic := panicOrch.Execute(context.Background(), v1.SkillSpec{
		Name:  "skill:panic",
		Nodes: []v1.SkillNode{{ID: "p", ToolRef: "tool:p@stable"}},
	}, nil)
	if resPanic.Success || resPanic.NodeResults["p"].ErrorType != "PanicError" {
		t.Fatalf("expected PanicError recovered cleanly, got %+v", resPanic)
	}

	// 3. 多跳 Skip 收敛：A(skip) -> B -> C 与 D(ok) -> C
	var cCalled atomic.Bool
	skipOrch := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, aliasURI string, _ map[string]any) ExecutionResult {
		switch aliasURI {
		case "tool:a@stable":
			return ExecutionResult{Success: false, ErrorType: "Err", ErrorMessage: "a failed"}
		case "tool:c@stable":
			cCalled.Store(true)
			return ExecutionResult{Success: true, Output: map[string]any{"c": 1}}
		default:
			return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
		}
	}), 0)
	resSkip := skipOrch.Execute(context.Background(), v1.SkillSpec{
		Name: "skill:skip_diamond",
		Nodes: []v1.SkillNode{
			{ID: "A", ToolRef: "tool:a@stable", OnFailure: v1.SkillFailureSkip},
			{ID: "B", ToolRef: "tool:b@stable", DependsOn: []string{"A"}},
			{ID: "D", ToolRef: "tool:d@stable"},
			{ID: "C", ToolRef: "tool:c@stable", DependsOn: []string{"B", "D"}},
			{ID: "E", ToolRef: "tool:e@stable"},
		},
	}, nil)
	if !resSkip.Success || cCalled.Load() {
		t.Fatalf("expected multi-hop skip convergence without running C, got success=%v cCalled=%v res=%+v", resSkip.Success, cCalled.Load(), resSkip)
	}
	if resSkip.NodeResults["B"].Status != SkillNodeSkipped || resSkip.NodeResults["C"].Status != SkillNodeSkipped || resSkip.NodeResults["D"].Status != SkillNodeSucceeded {
		t.Fatalf("unexpected skip statuses: %+v", resSkip.NodeResults)
	}
	if _, hasE := resSkip.Output["E"]; !hasE {
		t.Fatalf("expected independent leaf E in output, got %+v", resSkip.Output)
	}

	// 4. ValidateSkillDAG 补充校验：环、SHA256 大小写、畸形别名、非祖先引用、负超时
	badSpecs := []v1.SkillSpec{
		{Name: "empty", Nodes: nil},
		{Name: "empty-id", Nodes: []v1.SkillNode{{ID: " ", ToolRef: "tool:a@stable"}}},
		{Name: "neg-timeout", TimeoutMS: -1, Nodes: []v1.SkillNode{{ID: "a", ToolRef: "tool:a@stable"}}},
		{Name: "upper-sha", Nodes: []v1.SkillNode{{ID: "a", ToolRef: "SHA256:deadbeef@stable"}}},
		{Name: "malformed-alias", Nodes: []v1.SkillNode{{ID: "a", ToolRef: "@stable"}}},
		{
			Name: "cycle",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable", DependsOn: []string{"b"}},
				{ID: "b", ToolRef: "tool:b@stable", DependsOn: []string{"a"}},
			},
		},
		{
			Name: "non-ancestor-ref",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable"},
				{ID: "b", ToolRef: "tool:b@stable", InputMapping: map[string]string{"x": "$.nodes.a.output.v"}},
			},
		},
		{
			Name: "bad-output-jsonpath",
			Nodes: []v1.SkillNode{
				{ID: "a", ToolRef: "tool:a@stable"},
			},
			OutputMapping: map[string]string{"x": "$['unclosed]"},
		},
	}
	for _, sp := range badSpecs {
		if _, err := ValidateSkillDAG(sp); err == nil {
			t.Errorf("expected ValidateSkillDAG to reject %s", sp.Name)
		}
	}

	// 5. JSONPath 与深拷贝数组/指针/结构体隔离补充验证
	type sampleStruct struct {
		Items []int
	}
	origStruct := &sampleStruct{Items: []int{1, 2, 3}}
	if rootVal, err := EvalJSONPath(map[string]any{"s": origStruct}, "$"); err != nil {
		t.Fatal(err)
	} else {
		copiedPtr := rootVal.(map[string]any)["s"].(*sampleStruct)
		copiedPtr.Items[0] = 999
		if origStruct.Items[0] != 1 {
			t.Fatalf("expected struct/ptr deep copy isolation, original mutated to %v", origStruct.Items[0])
		}
	}
	for _, badExpr := range []string{"$[", "$['abc]", "$[abc]", "$.input[0]", "$.items[-99]"} {
		if _, err := EvalJSONPath(map[string]any{"input": map[string]any{"a": 1}, "items": []any{1}}, badExpr); err == nil {
			t.Errorf("expected EvalJSONPath error for %q", badExpr)
		}
	}
}

func TestH308TimeoutClampAncestorScopeCopyAndDeepCopyCycleGuard(t *testing.T) {
	// 1. ClampTimeoutMS 钳位超大与负数/溢出超时
	if got := ClampTimeoutMS(99999999, 5000); got != 300000*time.Millisecond {
		t.Fatalf("expected ClampTimeoutMS clamped to 300000ms, got %v", got)
	}
	if got := ClampTimeoutMS(0, 5000); got != 5000*time.Millisecond {
		t.Fatalf("expected ClampTimeoutMS default 5000ms, got %v", got)
	}
	if got := ClampTimeoutMS(150, 5000); got != 150*time.Millisecond {
		t.Fatalf("expected ClampTimeoutMS passthrough 150ms, got %v", got)
	}

	// 2. deepCopyValue 防循环引用与超深嵌套栈溢出
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	copied := deepCopyMap(cyclic)
	if copied == nil {
		t.Fatal("expected non-nil map from cyclic deepCopyMap")
	}
	deep := map[string]any{"leaf": "ok"}
	for i := 0; i < 100; i++ {
		deep = map[string]any{"n": deep}
	}
	_ = deepCopyMap(deep)

	// 3. LocalRunner 短哈希不切片越界 Panic
	lr := NewLocalRunner()
	shortRes := lr.Execute(context.Background(), v1.ToolArtifact{
		ContentHash: "sha256:short",
		Name:        "tool:short",
	}, map[string]any{"ticker": "NVDA"})
	if !shortRes.Success {
		t.Fatalf("expected LocalRunner to handle short hash without panic, got %+v", shortRes)
	}

	// 4. SkillOrchestrator 下游忽略 ctx.Done() 时仍按 node.TimeoutMS 提前解脱
	orch := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, _ string, _ map[string]any) ExecutionResult {
		time.Sleep(300 * time.Millisecond)
		return ExecutionResult{Success: true, Output: map[string]any{"late": true}}
	}), 2)
	start := time.Now()
	timeoutRes := orch.Execute(context.Background(), v1.SkillSpec{
		Name:      "skill:uncoop-timeout",
		TimeoutMS: 500,
		Nodes: []v1.SkillNode{
			{ID: "slow", ToolRef: "tool:slow@stable", TimeoutMS: 40},
		},
	}, nil)
	if timeoutRes.Success || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("expected uncooperative node canceled near 40ms, success=%v elapsed=%v res=%+v", timeoutRes.Success, time.Since(start), timeoutRes)
	}
}

func TestCycle13DeepCopyAndSemaphoreOwnership(t *testing.T) {
	// 1. 超过 maxDeepCopyDepth 时必须返回安全空容器而非原始可变引用
	leaf := map[string]any{"secret": "orig"}
	cur := leaf
	for i := 0; i < maxDeepCopyDepth+5; i++ {
		cur = map[string]any{"next": cur}
	}
	copied := deepCopyMap(cur)
	walk := copied
	for i := 0; i < maxDeepCopyDepth+1; i++ {
		nxt, ok := walk["next"].(map[string]any)
		if !ok {
			t.Fatalf("unexpected non-map at depth %d: %T", i, walk["next"])
		}
		walk = nxt
	}
	walk["mutated"] = true
	if _, leaked := leaf["mutated"]; leaked {
		t.Fatalf("deepCopyMap leaked raw mutable reference past maxDeepCopyDepth")
	}

	// 2. 共享 DAG 指数级展开必须被 maxDeepCopyNodes 截断（不得 2^64 OOM/挂死）
	node := map[string]any{"v": 1}
	for i := 0; i < 30; i++ {
		node = map[string]any{"a": node, "b": node}
	}
	start := time.Now()
	dagCopy := deepCopyMap(node)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond || dagCopy == nil {
		t.Fatalf("expected shared DAG deepCopyMap bounded in <500ms, elapsed=%v", elapsed)
	}

	// 3. 超时后不配合退出的 CallAlias 仍须持有并发信号量，不得绕过 maxConcurrency
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	releaseFirst := make(chan struct{})
	firstEntered := make(chan struct{}, 1)
	orch := NewSkillOrchestrator(AliasCallFunc(func(_ context.Context, aliasURI string, _ map[string]any) ExecutionResult {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		if aliasURI == "tool:first@stable" {
			select {
			case firstEntered <- struct{}{}:
			default:
			}
			<-releaseFirst
		}
		return ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
	}), 1)

	doneCh := make(chan SkillExecutionResult, 1)
	go func() {
		doneCh <- orch.Execute(context.Background(), v1.SkillSpec{
			Name:      "skill:sem-hold",
			TimeoutMS: 2000,
			Nodes: []v1.SkillNode{
				{ID: "first", ToolRef: "tool:first@stable", TimeoutMS: 30, OnFailure: v1.SkillFailureSkip},
				{ID: "second", ToolRef: "tool:second@stable", TimeoutMS: 1000},
			},
		}, nil)
	}()

	<-firstEntered
	time.Sleep(80 * time.Millisecond) // 等待 first 超时返回 outer goroutine
	if peak := maxInFlight.Load(); peak > 1 {
		close(releaseFirst)
		t.Fatalf("expected maxConcurrency=1 preserved while timed-out inner CallAlias still runs, peak=%d", peak)
	}
	close(releaseFirst)
	<-doneCh
}

