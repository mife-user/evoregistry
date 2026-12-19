package sandbox

import (
	"context"
	"time"

	"github.com/evoregistry/evoregistry/internal/runtime"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const defaultMicroVMReplayTimeoutMS = 10000

// MicroVMDriver 基于 Firecracker MicroVM / Wasmtime 实现 Tier 2 强内核隔离沙盒回放驱动。
type MicroVMDriver struct {
	name     string
	executor *runtime.MicroVMExecutor
}

// NewMicroVMDriver 创建 Tier 2 微虚拟机/Wasmtime 沙盒驱动（内部强制启用 VCR 非只读保护）。
func NewMicroVMDriver(exec *runtime.MicroVMExecutor) *MicroVMDriver {
	if exec == nil {
		exec = runtime.NewMicroVMExecutor(runtime.MicroVMConfig{})
	}
	vcrExec := exec.WithReplayVCR(true)
	return &MicroVMDriver{
		name:     "tier2-microvm-" + vcrExec.BackendName(),
		executor: vcrExec,
	}
}

func (d *MicroVMDriver) Name() string {
	return d.name
}

func (d *MicroVMDriver) Replay(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	timeoutMS := artifact.RuntimeFingerprint.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = defaultMicroVMReplayTimeoutMS
	}
	tCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	return d.executor.Execute(tCtx, artifact, input)
}
