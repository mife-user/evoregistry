package sandbox

import (
	"context"

	"github.com/evoregistry/evoregistry/internal/runtime"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const defaultContainerReplayTimeoutMS = 15000

// ContainerDriver 基于 Docker / Rootless Podman 实现 Tier 1 强隔离沙盒回放驱动。
type ContainerDriver struct {
	name     string
	executor *runtime.ContainerExecutor
}

// NewContainerDriver 创建 Tier 1 容器沙盒驱动（内部强制启用 VCR 非只读保护）。
func NewContainerDriver(exec *runtime.ContainerExecutor) *ContainerDriver {
	if exec == nil {
		exec = runtime.NewContainerExecutor(runtime.ContainerConfig{})
	}
	vcrExec := exec.WithReplayVCR(true)
	return &ContainerDriver{
		name:     "tier1-container-" + vcrExec.EngineName(),
		executor: vcrExec,
	}
}

func (d *ContainerDriver) Name() string {
	return d.name
}

func (d *ContainerDriver) Replay(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	tCtx, cancel := context.WithTimeout(ctx, runtime.ClampTimeoutMS(artifact.RuntimeFingerprint.TimeoutMS, defaultContainerReplayTimeoutMS))
	defer cancel()
	return d.executor.Execute(tCtx, artifact, input)
}
