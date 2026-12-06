package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type recordedInvocation struct {
	Name  string
	Args  []string
	Stdin []byte
}

type fakeContainerRunner struct {
	mu          sync.Mutex
	invocations []recordedInvocation
	onRun       func(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error
}

func (f *fakeContainerRunner) Run(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error {
	f.mu.Lock()
	f.invocations = append(f.invocations, recordedInvocation{
		Name:  name,
		Args:  slices.Clone(args),
		Stdin: slices.Clone(stdin),
	})
	fn := f.onRun
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, name, args, stdin, stdout, stderr)
	}
	return nil
}

func (f *fakeContainerRunner) calls() []recordedInvocation {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedInvocation, len(f.invocations))
	copy(out, f.invocations)
	return out
}

type fakeContainerEgressHook struct {
	proxyURL     string
	blockedError string
	lastReplay   bool
}

func (h *fakeContainerEgressHook) Prepare(_ v1.ToolArtifact, replayVCR bool) (*EgressSession, error) {
	h.lastReplay = replayVCR
	return &EgressSession{
		ProxyURL: h.proxyURL,
		NoProxy:  "localhost,127.0.0.1",
		Finish: func() EgressSummary {
			return EgressSummary{BlockedError: h.blockedError}
		},
	}, nil
}

func findMountOutDir(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--mount" && strings.Contains(args[i+1], "target=/workspace/out") {
			for _, part := range strings.Split(args[i+1], ",") {
				if strings.HasPrefix(part, "source=") {
					return strings.TrimPrefix(part, "source=")
				}
			}
		}
	}
	return ""
}

func findMountCodeDir(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--mount" && strings.Contains(args[i+1], "target=/workspace/code") {
			for _, part := range strings.Split(args[i+1], ",") {
				if strings.HasPrefix(part, "source=") {
					return strings.TrimPrefix(part, "source=")
				}
			}
		}
	}
	return ""
}

func TestContainerExecutorHardenedFlagsAndNoEgressNetworkNone(t *testing.T) {
	runner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, stdin []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			if outDir == "" {
				return errors.New("missing /workspace/out mount")
			}
			codeDir := findMountCodeDir(args)
			if codeDir == "" {
				return errors.New("missing /workspace/code mount")
			}
			// 验证代码文件与 harness 已写入 codeDir
			if _, err := os.Stat(filepath.Join(codeDir, pythonHarnessFileName)); err != nil {
				return err
			}
			if _, err := os.Stat(filepath.Join(codeDir, "main.py")); err != nil {
				return err
			}
			var in map[string]any
			_ = json.Unmarshal(stdin, &in)
			resBytes, _ := json.Marshal(harnessResult{
				Success: true,
				Output:  map[string]any{"echo": in["msg"], "ok": true},
			})
			return os.WriteFile(filepath.Join(outDir, resultFileName), resBytes, 0o600)
		},
	}

	exec := NewContainerExecutor(ContainerConfig{
		Engine: "docker",
		Runner: runner,
		Egress: &fakeContainerEgressHook{proxyURL: "http://evoreg:tok123@127.0.0.1:19001"},
	})

	art := v1.ToolArtifact{
		Name:            "tool:ctr_py",
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     4000,
			MemoryLimitMB: 128,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: nil, // 无白名单必须强制 --network=none 且不注入代理
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p): return {'ok': True}",
		},
	}

	res := exec.Execute(context.Background(), art, map[string]any{"msg": "hello"})
	if !res.Success || res.Output["echo"] != "hello" {
		t.Fatalf("expected container execution success, got %+v", res)
	}

	calls := runner.calls()
	if len(calls) != 1 {
		t.Fatalf("expected 1 container invocation, got %d", len(calls))
	}
	joined := strings.Join(calls[0].Args, " ")
	for _, must := range []string{
		"--rm",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=64",
		"--memory=128m",
		"--memory-swap=128m",
		"--cpus=1.0",
		"--user=65534:65534",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"--network=none",
		"python:3.11-slim",
		"python3 -I -X utf8 -B /workspace/code/_evoreg_harness.py /workspace/code/main.py execute /workspace/out/_evoreg_result.json",
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("expected hardened flag %q in args: %s", must, joined)
		}
	}
	if strings.Contains(joined, "HTTP_PROXY=") {
		t.Fatalf("did not expect HTTP_PROXY when egress_allowlist is empty: %s", joined)
	}
}

func TestContainerExecutorAllowlistProxyHostRewriteDockerAndPodman(t *testing.T) {
	runSuccess := func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
		outDir := findMountOutDir(args)
		resBytes, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"ok": true}})
		return os.WriteFile(filepath.Join(outDir, resultFileName), resBytes, 0o600)
	}

	artNode := v1.ToolArtifact{
		Name:            "tool:ctr_node",
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "node:20-alpine",
			TimeoutMS: 5000,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.sec\.gov/.*`},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "worker.mjs:run",
			SourceCode: "export async function run(p) { return { ok: true }; }",
		},
	}

	// 1. Docker 模式：自定义隔离网桥 + host.docker.internal + --add-host
	dockerRunner := &fakeContainerRunner{onRun: runSuccess}
	dockerExec := NewContainerExecutor(ContainerConfig{
		Engine:      "docker",
		NetworkName: "evoreg-isolated",
		Runner:      dockerRunner,
		Egress:      &fakeContainerEgressHook{proxyURL: "http://evoreg:secret99@127.0.0.1:41234"},
	})
	if res := dockerExec.Execute(context.Background(), artNode, nil); !res.Success {
		t.Fatalf("docker node execution failed: %+v", res)
	}
	dArgs := strings.Join(dockerRunner.calls()[0].Args, " ")
	for _, want := range []string{
		"--network=evoreg-isolated",
		"--add-host=host.docker.internal:host-gateway",
		"HTTP_PROXY=http://evoreg:secret99@host.docker.internal:41234",
		"HTTPS_PROXY=http://evoreg:secret99@host.docker.internal:41234",
		"node /workspace/code/_evoreg_harness.js /workspace/code/worker.mjs run /workspace/out/_evoreg_result.json",
	} {
		if !strings.Contains(dArgs, want) {
			t.Fatalf("expected %q in docker args: %s", want, dArgs)
		}
	}

	// 2. Podman 模式：默认 host.containers.internal 且不附带 Docker 专属 host-gateway
	podmanRunner := &fakeContainerRunner{onRun: runSuccess}
	podmanExec := NewContainerExecutor(ContainerConfig{
		Engine:      "podman",
		NetworkName: "podman-egress",
		Runner:      podmanRunner,
		Egress:      &fakeContainerEgressHook{proxyURL: "http://evoreg:tok77@127.0.0.1:41235"},
	})
	if res := podmanExec.Execute(context.Background(), artNode, nil); !res.Success {
		t.Fatalf("podman node execution failed: %+v", res)
	}
	pArgs := strings.Join(podmanRunner.calls()[0].Args, " ")
	if !strings.Contains(pArgs, "HTTP_PROXY=http://evoreg:tok77@host.containers.internal:41235") {
		t.Fatalf("expected host.containers.internal rewrite in podman args: %s", pArgs)
	}
	if strings.Contains(pArgs, "host-gateway") {
		t.Fatalf("did not expect docker --add-host flag in podman args: %s", pArgs)
	}
}

func TestContainerExecutorSecurityGuardsTimeoutCleanupAndEgressOverride(t *testing.T) {
	runner := &fakeContainerRunner{}
	exec := NewContainerExecutor(ContainerConfig{
		Engine: "docker",
		Runner: runner,
	})

	// 1. 恶意 OCI 镜像名（以 - 开头尝试 CLI 参数注入）必须拒绝
	evilImg := v1.ToolArtifact{
		Name: "tool:evil_img",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "--privileged",
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	resImg := exec.Execute(context.Background(), evilImg, nil)
	if resImg.Success || resImg.ErrorType != "InvalidImageReference" || len(runner.calls()) != 0 {
		t.Fatalf("expected InvalidImageReference before running docker, got %+v calls=%d", resImg, len(runner.calls()))
	}

	// 2. 含逗号的 WorkBaseDir 防止 --mount CSV 参数注入
	commaExec := NewContainerExecutor(ContainerConfig{
		Engine:      "docker",
		WorkBaseDir: filepath.Join(t.TempDir(), "bad,dir"),
		Runner:      runner,
	})
	safeArt := v1.ToolArtifact{
		Name:               "tool:comma",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim"},
		Payload:            v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	resComma := commaExec.Execute(context.Background(), safeArt, nil)
	if resComma.Success || len(runner.calls()) != 0 {
		t.Fatalf("expected mount delimiter guard to block execution, got %+v", resComma)
	}

	// 3. 超时后自动执行 docker rm -f <containerName> 清理孤儿容器
	timeoutRunner := &fakeContainerRunner{
		onRun: func(ctx context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			if len(args) > 0 && args[0] == "run" {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		},
	}
	timeoutExec := NewContainerExecutor(ContainerConfig{
		Engine: "docker",
		Runner: timeoutRunner,
	})
	timeoutArt := safeArt
	timeoutArt.RuntimeFingerprint.TimeoutMS = 40
	resTimeout := timeoutExec.Execute(context.Background(), timeoutArt, nil)
	if resTimeout.Success || resTimeout.ErrorType != "TimeoutError" {
		t.Fatalf("expected TimeoutError, got %+v", resTimeout)
	}
	tCalls := timeoutRunner.calls()
	if len(tCalls) != 2 || len(tCalls[1].Args) < 3 || tCalls[1].Args[0] != "rm" || tCalls[1].Args[1] != "-f" {
		t.Fatalf("expected automatic `rm -f <container>` cleanup on timeout, got %+v", tCalls)
	}

	// 4. Egress 违规必须覆盖容器退出码 0
	egressRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			resBytes, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"ok": true}})
			return os.WriteFile(filepath.Join(outDir, resultFileName), resBytes, 0o600)
		},
	}
	egressExec := NewContainerExecutor(ContainerConfig{
		Engine: "docker",
		Runner: egressRunner,
		Egress: &fakeContainerEgressHook{
			proxyURL:     "http://evoreg:tok@127.0.0.1:19999",
			blockedError: "egress denied: url http://evil.local blocked",
		},
	})
	egressArt := safeArt
	egressArt.SecurityManifest.EgressAllowlist = []string{`^https://api\.sec\.gov/.*`}
	resEgress := egressExec.Execute(context.Background(), egressArt, nil)
	if resEgress.Success || resEgress.ErrorType != "EgressPolicyViolation" {
		t.Fatalf("expected EgressPolicyViolation override, got %+v", resEgress)
	}

	// 5. 结构化工具异常与容器非零退出解析
	errRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, stderr io.Writer) error {
			outDir := findMountOutDir(args)
			resBytes, _ := json.Marshal(harnessResult{
				Success:      false,
				ErrorType:    "KeyError",
				ErrorMessage: "'total_revenue_usd'",
			})
			_ = os.WriteFile(filepath.Join(outDir, resultFileName), resBytes, 0o600)
			_, _ = io.WriteString(stderr, "traceback line")
			return errors.New("exit status 1")
		},
	}
	errExec := NewContainerExecutor(ContainerConfig{
		Engine:         "docker",
		DefaultTimeout: 2 * time.Second,
		Runner:         errRunner,
	})
	resErr := errExec.Execute(context.Background(), safeArt, nil)
	if resErr.Success || resErr.ErrorType != "KeyError" || !strings.Contains(resErr.ErrorMessage, "total_revenue_usd") {
		t.Fatalf("expected KeyError parsed from container result, got %+v", resErr)
	}
}
