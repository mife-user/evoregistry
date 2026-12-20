package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// AliasCaller 抽象 Skill DAG 节点按语义别名 (@Alias) 发起的原子工具调用能力。
type AliasCaller interface {
	CallAlias(ctx context.Context, aliasURI string, input map[string]any) ExecutionResult
}

// AliasCallFunc 将函数适配为 AliasCaller。
type AliasCallFunc func(ctx context.Context, aliasURI string, input map[string]any) ExecutionResult

func (f AliasCallFunc) CallAlias(ctx context.Context, aliasURI string, input map[string]any) ExecutionResult {
	return f(ctx, aliasURI, input)
}

// SkillNodeStatus 表示 DAG 节点执行收口状态。
type SkillNodeStatus string

const (
	SkillNodeSucceeded SkillNodeStatus = "succeeded"
	SkillNodeDegraded  SkillNodeStatus = "degraded"
	SkillNodeFailed    SkillNodeStatus = "failed"
	SkillNodeSkipped   SkillNodeStatus = "skipped"
	SkillNodeCanceled  SkillNodeStatus = "canceled"
)

// SkillNodeResult 记录单个 DAG 节点的执行输出、降级与耗时画像。
type SkillNodeResult struct {
	NodeID       string          `json:"node_id"`
	ToolRef      string          `json:"tool_ref"`
	Status       SkillNodeStatus `json:"status"`
	Output       map[string]any  `json:"output,omitempty"`
	ErrorType    string          `json:"error_type,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
}

// SkillExecutionResult 汇总一次复合 Skill DAG 的并发编排执行结果。
type SkillExecutionResult struct {
	SkillName   string                     `json:"skill_name"`
	Success     bool                       `json:"success"`
	Output      map[string]any             `json:"output,omitempty"`
	NodeResults map[string]SkillNodeResult `json:"node_results"`
	Error       string                     `json:"error,omitempty"`
	DurationMS  int64                      `json:"duration_ms"`
}

// SkillOrchestrator 是事件驱动的无锁协调并发 Skill DAG 编排执行引擎。
type SkillOrchestrator struct {
	caller         AliasCaller
	maxConcurrency int
}

// NewSkillOrchestrator 创建 Skill DAG 并发编排引擎（maxConcurrency <= 0 表示不限制并行度）。
func NewSkillOrchestrator(caller AliasCaller, maxConcurrency int) *SkillOrchestrator {
	return &SkillOrchestrator{
		caller:         caller,
		maxConcurrency: maxConcurrency,
	}
}

type nodeOutcome struct {
	id     string
	result SkillNodeResult
}

// Execute 并发调度执行 Skill DAG，支持 JSONPath 数据映射、四种失败降级策略与超时/取消传播。
func (o *SkillOrchestrator) Execute(ctx context.Context, skill v1.SkillSpec, input map[string]any) SkillExecutionResult {
	start := time.Now()
	out := SkillExecutionResult{
		SkillName:   skill.Name,
		NodeResults: make(map[string]SkillNodeResult, len(skill.Nodes)),
	}
	if o == nil || o.caller == nil {
		out.Error = "skill orchestrator caller is nil"
		out.DurationMS = MeasureExecution(start)
		return out
	}

	order, err := ValidateSkillDAG(skill)
	if err != nil {
		out.Error = err.Error()
		out.DurationMS = MeasureExecution(start)
		return out
	}

	if ctx == nil {
		ctx = context.Background()
	}
	skillCtx := ctx
	var cancelSkill context.CancelFunc
	if skill.TimeoutMS > 0 {
		skillCtx, cancelSkill = context.WithTimeout(ctx, ClampTimeoutMS(skill.TimeoutMS, MaxExecutionTimeoutMS))
		defer cancelSkill()
	}
	dagCtx, cancelDAG := context.WithCancel(skillCtx)
	defer cancelDAG()

	baseInput := deepCopyMap(input)

	nodesByID := make(map[string]v1.SkillNode, len(skill.Nodes))
	children := make(map[string][]string, len(skill.Nodes))
	remainingDeps := make(map[string]int, len(skill.Nodes))
	for _, n := range skill.Nodes {
		nodesByID[n.ID] = n
		remainingDeps[n.ID] = len(n.DependsOn)
		for _, dep := range n.DependsOn {
			children[dep] = append(children[dep], n.ID)
		}
	}
	// 按拓扑序预计算每个节点的传递祖先集合，确保仅按需拷贝依赖作用域（避免宽扇出 O(N^2 * Scope) 拷贝）
	ancestors := make(map[string][]string, len(skill.Nodes))
	for _, id := range order {
		n := nodesByID[id]
		if len(n.DependsOn) == 0 {
			continue
		}
		seen := make(map[string]struct{}, len(n.DependsOn))
		var list []string
		for _, dep := range n.DependsOn {
			if _, ok := seen[dep]; !ok {
				seen[dep] = struct{}{}
				list = append(list, dep)
			}
			for _, anc := range ancestors[dep] {
				if _, ok := seen[anc]; !ok {
					seen[anc] = struct{}{}
					list = append(list, anc)
				}
			}
		}
		ancestors[id] = list
	}

	var sem chan struct{}
	if o.maxConcurrency > 0 {
		sem = make(chan struct{}, o.maxConcurrency)
	}

	doneCh := make(chan nodeOutcome, len(skill.Nodes))
	var scopeMu sync.RWMutex
	completedScope := make(map[string]any, len(skill.Nodes))
	started := make(map[string]bool, len(skill.Nodes))
	finished := make(map[string]bool, len(skill.Nodes))
	inFlight := 0
	aborted := false
	fatalErr := ""

	snapshotScopeForNode := func(nodeID string) map[string]any {
		ancs := ancestors[nodeID]
		nodesCopy := make(map[string]any, len(ancs))
		scopeMu.RLock()
		for _, ancID := range ancs {
			if v, ok := completedScope[ancID]; ok {
				nodesCopy[ancID] = deepCopyValue(v)
			}
		}
		scopeMu.RUnlock()
		return map[string]any{
			"input": deepCopyMap(baseInput),
			"nodes": nodesCopy,
		}
	}

	launchNode := func(node v1.SkillNode) {
		started[node.ID] = true
		inFlight++
		go func() {
			nodeStart := time.Now()
			defer func() {
				if rec := recover(); rec != nil {
					doneCh <- nodeOutcome{
						id: node.ID,
						result: SkillNodeResult{
							NodeID:       node.ID,
							ToolRef:      node.ToolRef,
							Status:       SkillNodeFailed,
							ErrorType:    "PanicError",
							ErrorMessage: fmt.Sprintf("node panic: %v", rec),
							DurationMS:   MeasureExecution(nodeStart),
						},
					}
				}
			}()

			if dagCtx.Err() != nil {
				doneCh <- nodeOutcome{
					id: node.ID,
					result: SkillNodeResult{
						NodeID:       node.ID,
						ToolRef:      node.ToolRef,
						Status:       SkillNodeCanceled,
						ErrorType:    "ContextCanceled",
						ErrorMessage: dagCtx.Err().Error(),
						DurationMS:   MeasureExecution(nodeStart),
					},
				}
				return
			}

			semHeld := false
			releaseSem := func() {
				if semHeld {
					semHeld = false
					<-sem
				}
			}
			defer releaseSem()

			if sem != nil {
				select {
				case sem <- struct{}{}:
					semHeld = true
				case <-dagCtx.Done():
					doneCh <- nodeOutcome{
						id: node.ID,
						result: SkillNodeResult{
							NodeID:       node.ID,
							ToolRef:      node.ToolRef,
							Status:       SkillNodeCanceled,
							ErrorType:    "ContextCanceled",
							ErrorMessage: dagCtx.Err().Error(),
							DurationMS:   MeasureExecution(nodeStart),
						},
					}
					return
				}
				if dagCtx.Err() != nil {
					doneCh <- nodeOutcome{
						id: node.ID,
						result: SkillNodeResult{
							NodeID:       node.ID,
							ToolRef:      node.ToolRef,
							Status:       SkillNodeCanceled,
							ErrorType:    "ContextCanceled",
							ErrorMessage: dagCtx.Err().Error(),
							DurationMS:   MeasureExecution(nodeStart),
						},
					}
					return
				}
			}

			var nodeInput map[string]any
			if len(node.InputMapping) > 0 {
				scopeSnap := snapshotScopeForNode(node.ID)
				mapped, mapErr := ResolveMapping(scopeSnap, node.InputMapping)
				if mapErr != nil {
					doneCh <- nodeOutcome{
						id: node.ID,
						result: SkillNodeResult{
							NodeID:       node.ID,
							ToolRef:      node.ToolRef,
							Status:       SkillNodeFailed,
							ErrorType:    "InputMappingError",
							ErrorMessage: mapErr.Error(),
							DurationMS:   MeasureExecution(nodeStart),
						},
					}
					return
				}
				nodeInput = mapped
			} else {
				nodeInput = deepCopyMap(baseInput)
			}

			nodeCtx := dagCtx
			var cancelNode context.CancelFunc
			if node.TimeoutMS > 0 {
				nodeCtx, cancelNode = context.WithTimeout(dagCtx, ClampTimeoutMS(node.TimeoutMS, MaxExecutionTimeoutMS))
			}
			var execRes ExecutionResult
			if nodeCtx.Done() != nil {
				resCh := make(chan ExecutionResult, 1)
				// 将信号量所有权转移给内部执行协程，防止超时后不配合退出的 CallAlias 绕过 maxConcurrency
				releaseInnerSem := semHeld
				semHeld = false
				go func() {
					if releaseInnerSem {
						defer func() { <-sem }()
					}
					defer func() {
						if rec := recover(); rec != nil {
							resCh <- ExecutionResult{
								Success:      false,
								ErrorType:    "PanicError",
								ErrorMessage: fmt.Sprintf("node panic: %v", rec),
								DurationMS:   MeasureExecution(nodeStart),
							}
						}
					}()
					resCh <- o.caller.CallAlias(nodeCtx, node.ToolRef, nodeInput)
				}()
				select {
				case execRes = <-resCh:
				case <-nodeCtx.Done():
					errType := "TimeoutExceeded"
					if errors.Is(nodeCtx.Err(), context.Canceled) {
						errType = "ContextCanceled"
					}
					execRes = ExecutionResult{
						Success:      false,
						ErrorType:    errType,
						ErrorMessage: nodeCtx.Err().Error(),
						DurationMS:   MeasureExecution(nodeStart),
					}
				}
			} else {
				execRes = o.caller.CallAlias(nodeCtx, node.ToolRef, nodeInput)
			}
			nodeErr := nodeCtx.Err()
			if cancelNode != nil {
				cancelNode()
			}

			if execRes.Success {
				doneCh <- nodeOutcome{
					id: node.ID,
					result: SkillNodeResult{
						NodeID:     node.ID,
						ToolRef:    node.ToolRef,
						Status:     SkillNodeSucceeded,
						Output:     deepCopyMap(execRes.Output),
						DurationMS: execRes.DurationMS,
					},
				}
				return
			}

			status := SkillNodeFailed
			if dagCtx.Err() != nil && nodeErr != nil && (execRes.ErrorType == "ContextCanceled" || errors.Is(dagCtx.Err(), context.Canceled)) {
				status = SkillNodeCanceled
			}
			doneCh <- nodeOutcome{
				id: node.ID,
				result: SkillNodeResult{
					NodeID:       node.ID,
					ToolRef:      node.ToolRef,
					Status:       status,
					ErrorType:    execRes.ErrorType,
					ErrorMessage: execRes.ErrorMessage,
					DurationMS:   execRes.DurationMS,
				},
			}
		}()
	}

	var markSkipped func(nodeID string)
	markSkipped = func(nodeID string) {
		if finished[nodeID] || started[nodeID] {
			return
		}
		n := nodesByID[nodeID]
		finished[nodeID] = true
		out.NodeResults[nodeID] = SkillNodeResult{
			NodeID:       nodeID,
			ToolRef:      n.ToolRef,
			Status:       SkillNodeSkipped,
			ErrorMessage: "skipped due to upstream failure",
		}
		for _, childID := range children[nodeID] {
			markSkipped(childID)
		}
	}

	// 启动全部零入度起始节点并发执行
	for _, id := range order {
		if remainingDeps[id] == 0 {
			launchNode(nodesByID[id])
		}
	}

	for inFlight > 0 {
		ev := <-doneCh
		inFlight--
		finished[ev.id] = true
		node := nodesByID[ev.id]
		res := ev.result

		// 若全局 skillCtx（整体超时或外部取消）已终止，绝不允许被节点局部策略掩盖并继续拉起下游
		if !aborted && skillCtx.Err() != nil {
			aborted = true
			if fatalErr == "" {
				fatalErr = skillCtx.Err().Error()
			}
			cancelDAG()
		}

		if res.Status == SkillNodeSucceeded {
			out.NodeResults[ev.id] = res
			scopeMu.Lock()
			completedScope[ev.id] = map[string]any{
				"status": string(res.Status),
				"output": deepCopyMap(res.Output),
			}
			scopeMu.Unlock()
			if !aborted && dagCtx.Err() == nil {
				for _, childID := range children[ev.id] {
					if finished[childID] || started[childID] {
						continue
					}
					remainingDeps[childID]--
					if remainingDeps[childID] == 0 {
						launchNode(nodesByID[childID])
					}
				}
			}
			continue
		}

		// 节点失败：依据 OnFailure 策略决定快速终止、降级继续或跳过子树
		policy := node.OnFailure
		if policy == "" {
			policy = v1.SkillFailureFailFast
		}

		if aborted {
			if res.Status == SkillNodeFailed && dagCtx.Err() != nil {
				res.Status = SkillNodeCanceled
			}
			out.NodeResults[ev.id] = res
			continue
		}

		switch policy {
		case v1.SkillFailureFallbackValue:
			res.Status = SkillNodeDegraded
			res.Output = deepCopyMap(node.FallbackOutput)
			out.NodeResults[ev.id] = res
			scopeMu.Lock()
			completedScope[ev.id] = map[string]any{
				"status": string(res.Status),
				"output": deepCopyMap(res.Output),
			}
			scopeMu.Unlock()
			for _, childID := range children[ev.id] {
				if finished[childID] || started[childID] {
					continue
				}
				remainingDeps[childID]--
				if remainingDeps[childID] == 0 {
					launchNode(nodesByID[childID])
				}
			}
		case v1.SkillFailureContinue:
			res.Status = SkillNodeDegraded
			res.Output = map[string]any{}
			out.NodeResults[ev.id] = res
			scopeMu.Lock()
			completedScope[ev.id] = map[string]any{
				"status": string(res.Status),
				"output": map[string]any{},
			}
			scopeMu.Unlock()
			for _, childID := range children[ev.id] {
				if finished[childID] || started[childID] {
					continue
				}
				remainingDeps[childID]--
				if remainingDeps[childID] == 0 {
					launchNode(nodesByID[childID])
				}
			}
		case v1.SkillFailureSkip:
			out.NodeResults[ev.id] = res
			for _, childID := range children[ev.id] {
				markSkipped(childID)
			}
		default: // fail_fast
			out.NodeResults[ev.id] = res
			aborted = true
			if fatalErr == "" {
				fatalErr = fmt.Sprintf("node %q failed (%s): %s", ev.id, res.ErrorType, res.ErrorMessage)
			}
			cancelDAG()
		}
	}

	// 为因 fail_fast 或全局超时取消而尚未启动的节点补充 canceled 终态记录
	for _, id := range order {
		if !finished[id] {
			n := nodesByID[id]
			msg := "canceled after upstream fail_fast"
			if skillCtx.Err() != nil {
				msg = skillCtx.Err().Error()
			}
			out.NodeResults[id] = SkillNodeResult{
				NodeID:       id,
				ToolRef:      n.ToolRef,
				Status:       SkillNodeCanceled,
				ErrorType:    "ContextCanceled",
				ErrorMessage: msg,
			}
		}
	}

	if aborted || skillCtx.Err() != nil {
		out.Success = false
		if fatalErr != "" {
			out.Error = fatalErr
		} else if skillCtx.Err() != nil {
			out.Error = skillCtx.Err().Error()
		}
		out.DurationMS = MeasureExecution(start)
		return out
	}

	if len(skill.OutputMapping) > 0 {
		scopeMu.RLock()
		nodesCopy := make(map[string]any, len(completedScope))
		for id, v := range completedScope {
			nodesCopy[id] = deepCopyValue(v)
		}
		scopeMu.RUnlock()
		finalScope := map[string]any{
			"input": deepCopyMap(baseInput),
			"nodes": nodesCopy,
		}
		mappedOut, mapErr := ResolveMapping(finalScope, skill.OutputMapping)
		if mapErr != nil {
			out.Success = false
			out.Error = mapErr.Error()
			out.DurationMS = MeasureExecution(start)
			return out
		}
		out.Output = mappedOut
		out.Success = true
		out.DurationMS = MeasureExecution(start)
		return out
	}

	// 未显式声明 OutputMapping 时，汇总所有叶子节点（无下游依赖者）的输出
	leafIDs := make([]string, 0)
	for _, id := range order {
		if len(children[id]) == 0 {
			leafIDs = append(leafIDs, id)
		}
	}
	sort.Strings(leafIDs)
	leafOut := make(map[string]any, len(leafIDs))
	for _, id := range leafIDs {
		r := out.NodeResults[id]
		if r.Status == SkillNodeSucceeded || r.Status == SkillNodeDegraded {
			leafOut[id] = deepCopyMap(r.Output)
		}
	}
	out.Output = leafOut
	out.Success = true
	out.DurationMS = MeasureExecution(start)
	return out
}
