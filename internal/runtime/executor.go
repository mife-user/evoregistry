package runtime

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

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

// ValidateSkillDAG 使用 Kahn 拓扑排序校验 Skill 编排图无环、无重复节点/依赖、失败策略合法且全部节点仅引用语义别名 (@Alias)。
func ValidateSkillDAG(skill v1.SkillSpec) ([]string, error) {
	if len(skill.Nodes) == 0 {
		return nil, fmt.Errorf("skill %q has no nodes", skill.Name)
	}
	inDegree := make(map[string]int, len(skill.Nodes))
	adj := make(map[string][]string, len(skill.Nodes))
	exists := make(map[string]bool, len(skill.Nodes))

	for _, n := range skill.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return nil, fmt.Errorf("skill %q contains node with empty id", skill.Name)
		}
		if exists[n.ID] {
			return nil, fmt.Errorf("skill %q contains duplicate node id %q", skill.Name, n.ID)
		}
		if strings.Contains(n.ToolRef, "sha256:") || !strings.Contains(n.ToolRef, "@") {
			return nil, fmt.Errorf("skill node %q must reference @Alias, got %q", n.ID, n.ToolRef)
		}
		switch n.OnFailure {
		case "", v1.SkillFailureFailFast, v1.SkillFailureFallbackValue, v1.SkillFailureSkip, v1.SkillFailureContinue:
		default:
			return nil, fmt.Errorf("skill node %q has unsupported on_failure policy %q", n.ID, n.OnFailure)
		}
		exists[n.ID] = true
		inDegree[n.ID] = 0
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
	return order, nil
}

// MeasureExecution 辅助计算耗时。
func MeasureExecution(start time.Time) int64 {
	d := time.Since(start).Milliseconds()
	if d <= 0 {
		return 1
	}
	return d
}
