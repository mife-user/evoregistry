package runtime

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	// MaxExecutionTimeoutMS 限制单次工具/节点/沙盒最大超时为 5 分钟，防止挂死或 Duration 乘法溢出。
	MaxExecutionTimeoutMS = 300000
)

// ClampTimeoutMS 将毫秒超时安全钳位至 [1, MaxExecutionTimeoutMS]；<=0 时使用 defaultMS。
func ClampTimeoutMS(timeoutMS, defaultMS int) time.Duration {
	if timeoutMS <= 0 {
		timeoutMS = defaultMS
	}
	if timeoutMS <= 0 {
		timeoutMS = 5000
	}
	if timeoutMS > MaxExecutionTimeoutMS {
		timeoutMS = MaxExecutionTimeoutMS
	}
	return time.Duration(timeoutMS) * time.Millisecond
}

// ExecutionResult 封装生产执行面或沙盒执行器的结构化运行结果与出向现场。
type ExecutionResult struct {
	Output       map[string]any   `json:"output,omitempty"`
	Success      bool             `json:"success"`
	ErrorType    string           `json:"error_type,omitempty"`
	ErrorMessage string           `json:"error_message,omitempty"`
	StackTrace   string           `json:"stack_trace,omitempty"`
	DurationMS   int64            `json:"duration_ms"`
	HTTPExchange *v1.HTTPExchange `json:"http_exchange,omitempty"`
}

// ToolExecutor 抽象生产数据面执行器接口（可由本地受限进程、容器池或微服务执行池实现）。
type ToolExecutor interface {
	Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult
}

// ValidateSkillDAG 使用 Kahn 拓扑排序校验 Skill 编排图无环、无重复节点/依赖、失败策略与超时合法、JSONPath 与祖先依赖可达，且全部节点仅引用语义别名 (@Alias)。
func ValidateSkillDAG(skill v1.SkillSpec) ([]string, error) {
	if len(skill.Nodes) == 0 {
		return nil, fmt.Errorf("skill %q has no nodes", skill.Name)
	}
	if skill.TimeoutMS < 0 {
		return nil, fmt.Errorf("skill %q has negative timeout_ms %d", skill.Name, skill.TimeoutMS)
	}
	inDegree := make(map[string]int, len(skill.Nodes))
	adj := make(map[string][]string, len(skill.Nodes))
	exists := make(map[string]bool, len(skill.Nodes))
	nodeByID := make(map[string]v1.SkillNode, len(skill.Nodes))

	for _, n := range skill.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return nil, fmt.Errorf("skill %q contains node with empty id", skill.Name)
		}
		if exists[n.ID] {
			return nil, fmt.Errorf("skill %q contains duplicate node id %q", skill.Name, n.ID)
		}
		if n.TimeoutMS < 0 {
			return nil, fmt.Errorf("skill node %q has negative timeout_ms %d", n.ID, n.TimeoutMS)
		}
		if err := model.ValidateAliasRef(n.ToolRef); err != nil {
			return nil, fmt.Errorf("skill node %q: %w", n.ID, err)
		}
		switch n.OnFailure {
		case "", v1.SkillFailureFailFast, v1.SkillFailureFallbackValue, v1.SkillFailureSkip, v1.SkillFailureContinue:
		default:
			return nil, fmt.Errorf("skill node %q has unsupported on_failure policy %q", n.ID, n.OnFailure)
		}
		exists[n.ID] = true
		inDegree[n.ID] = 0
		nodeByID[n.ID] = n
	}

	for _, n := range skill.Nodes {
		seenDep := make(map[string]bool, len(n.DependsOn))
		for _, dep := range n.DependsOn {
			if dep == n.ID {
				return nil, fmt.Errorf("skill node %q cannot depend on itself", n.ID)
			}
			if !exists[dep] {
				return nil, fmt.Errorf("skill node %q depends on unknown node %q", n.ID, dep)
			}
			if seenDep[dep] {
				return nil, fmt.Errorf("skill node %q has duplicate dependency %q", n.ID, dep)
			}
			seenDep[dep] = true
			adj[dep] = append(adj[dep], n.ID)
			inDegree[n.ID]++
		}
	}

	queue := make([]string, 0, len(skill.Nodes))
	for id, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	sort.Strings(queue)
	for k := range adj {
		sort.Strings(adj[k])
	}

	order := make([]string, 0, len(skill.Nodes))
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		order = append(order, curr)
		for _, next := range adj[curr] {
			inDegree[next]--
			if inDegree[next] == 0 {
				queue = append(queue, next)
			}
		}
		if len(queue) > 1 {
			sort.Strings(queue)
		}
	}

	if len(order) != len(skill.Nodes) {
		return nil, fmt.Errorf("skill %q contains cyclic dependency", skill.Name)
	}

	// 计算每个节点的传递祖先集合，校验 $.nodes.<id> 引用的上游节点必须可达且属于其传递依赖
	ancestors := make(map[string]map[string]bool, len(order))
	for _, id := range order {
		anc := make(map[string]bool)
		for _, dep := range nodeByID[id].DependsOn {
			anc[dep] = true
			for a := range ancestors[dep] {
				anc[a] = true
			}
		}
		ancestors[id] = anc

		for field, expr := range nodeByID[id].InputMapping {
			refNode, err := validateMappingExpr(expr)
			if err != nil {
				return nil, fmt.Errorf("skill node %q input_mapping %q: %w", id, field, err)
			}
			if refNode != "" && !anc[refNode] {
				return nil, fmt.Errorf("skill node %q input_mapping %q references non-ancestor node %q", id, field, refNode)
			}
		}
	}
	for field, expr := range skill.OutputMapping {
		refNode, err := validateMappingExpr(expr)
		if err != nil {
			return nil, fmt.Errorf("skill %q output_mapping %q: %w", skill.Name, field, err)
		}
		if refNode != "" && !exists[refNode] {
			return nil, fmt.Errorf("skill %q output_mapping %q references unknown node %q", skill.Name, field, refNode)
		}
	}
	return order, nil
}

func validateMappingExpr(expr string) (refNodeID string, err error) {
	if strings.HasPrefix(expr, `\$`) || !strings.HasPrefix(expr, "$") {
		return "", nil
	}
	steps, err := parseJSONPath(expr)
	if err != nil {
		return "", err
	}
	if len(steps) >= 2 && !steps[0].isIndex && steps[0].key == "nodes" && !steps[1].isIndex {
		return steps[1].key, nil
	}
	return "", nil
}

// MeasureExecution 辅助计算耗时。
func MeasureExecution(start time.Time) int64 {
	d := time.Since(start).Milliseconds()
	if d <= 0 {
		return 1
	}
	return d
}
