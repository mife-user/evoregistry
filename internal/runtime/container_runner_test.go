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

	// 1. Docker 模式：自定义隔离网桥 + host.docker.internal + --add-host + --env-file（令牌不得暴露在 argv）
	var dEnvFile string
	dockerRunner := &fakeContainerRunner{onRun: func(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--env-file" {
				if b, err := os.ReadFile(args[i+1]); err == nil {
					dEnvFile = string(b)
				}
			}
		}
		return runSuccess(ctx, name, args, stdin, stdout, stderr)
	}}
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
		"--env-file",
		"node /workspace/code/_evoreg_harness.js /workspace/code/worker.mjs run /workspace/out/_evoreg_result.json",
	} {
		if !strings.Contains(dArgs, want) {
			t.Fatalf("expected %q in docker args: %s", want, dArgs)
		}
	}
	if strings.Contains(dArgs, "secret99") {
		t.Fatalf("proxy token must not appear in argv: %s", dArgs)
	}
	for _, want := range []string{
		"HTTP_PROXY=http://evoreg:secret99@host.docker.internal:41234",
		"HTTPS_PROXY=http://evoreg:secret99@host.docker.internal:41234",
	} {
		if !strings.Contains(dEnvFile, want) {
			t.Fatalf("expected %q in proxy env-file: %s", want, dEnvFile)
		}
	}

	// 2. Podman 模式：默认 host.containers.internal 且不附带 Docker 专属 host-gateway
	var pEnvFile string
	podmanRunner := &fakeContainerRunner{onRun: func(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--env-file" {
				if b, err := os.ReadFile(args[i+1]); err == nil {
					pEnvFile = string(b)
				}
			}
		}
		return runSuccess(ctx, name, args, stdin, stdout, stderr)
	}}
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
	if strings.Contains(pArgs, "tok77") {
		t.Fatalf("proxy token must not appear in podman argv: %s", pArgs)
	}
	if !strings.Contains(pEnvFile, "HTTP_PROXY=http://evoreg:tok77@host.containers.internal:41235") {
		t.Fatalf("expected host.containers.internal rewrite in podman env-file: %s", pEnvFile)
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

func TestContainerExecutorEdgeCasesFailClosedAndResultGuards(t *testing.T) {
	// 1. EgressAllowlist 非空但 Egress==nil 必须 fail-closed 拒绝启动容器
	runner := &fakeContainerRunner{}
	noEgressExec := NewContainerExecutor(ContainerConfig{Engine: "docker", Runner: runner})
	artWithNet := v1.ToolArtifact{
		Name: "tool:fail_closed",
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.sec\.gov/.*`},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	resFailClosed := noEgressExec.Execute(context.Background(), artWithNet, nil)
	if resFailClosed.Success || resFailClosed.ErrorType != "EgressSetupError" || len(runner.calls()) != 0 {
		t.Fatalf("expected EgressSetupError fail-closed, got %+v calls=%d", resFailClosed, len(runner.calls()))
	}

	// 2. EgressSession 返回空 ProxyURL 也必须 fail-closed
	emptyProxyExec := NewContainerExecutor(ContainerConfig{
		Engine: "docker",
		Runner: runner,
		Egress: &fakeContainerEgressHook{proxyURL: ""},
	})
	if resEmpty := emptyProxyExec.Execute(context.Background(), artWithNet, nil); resEmpty.Success || resEmpty.ErrorType != "EgressSetupError" {
		t.Fatalf("expected EgressSetupError on empty proxy URL, got %+v", resEmpty)
	}

	// 3. RequireIsolatedNetwork=true 且未指定 NetworkName 时拒绝启动
	strictNetExec := NewContainerExecutor(ContainerConfig{
		Engine:                 "docker",
		RequireIsolatedNetwork: true,
		Runner:                 runner,
		Egress:                 &fakeContainerEgressHook{proxyURL: "http://evoreg:t@127.0.0.1:9999"},
	})
	if resStrict := strictNetExec.Execute(context.Background(), artWithNet, nil); resStrict.Success || resStrict.ErrorType != "ContainerConfigError" {
		t.Fatalf("expected ContainerConfigError for missing isolated network, got %+v", resStrict)
	}

	// 4. 私有仓库带端口镜像 + AllowedImagePrefixes + --entrypoint= + MemoryLimitMB 钳位 + DisableHostGateway + IPv6 ProxyHost
	okRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			resBytes, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"ok": true}})
			return os.WriteFile(filepath.Join(outDir, resultFileName), resBytes, 0o600)
		},
	}
	privExec := NewContainerExecutor(ContainerConfig{
		Engine:               "auto",
		Binary:               "/usr/local/bin/podman",
		DisableHostGateway:   true,
		ProxyHost:            "fd00::1",
		AllowedImagePrefixes: []string{"registry.internal:8443/"},
		Runner:               okRunner,
		Egress:               &fakeContainerEgressHook{proxyURL: "http://evoreg:tok@127.0.0.1:12345"},
	})
	if privExec.EngineName() != "podman" {
		t.Fatalf("expected auto binary detection to resolve podman, got %s", privExec.EngineName())
	}
	privArt := artWithNet
	privArt.RuntimeFingerprint.BaseImage = "registry.internal:8443/team/python:3.11"
	privArt.RuntimeFingerprint.MemoryLimitMB = 8 // 低于 32MB 应钳位至 32m
	privRes := privExec.Execute(context.Background(), privArt, nil)
	if !privRes.Success {
		t.Fatalf("expected private registry image to succeed, got %+v", privRes)
	}
	argsStr := strings.Join(okRunner.calls()[0].Args, " ")
	for _, want := range []string{
		"--entrypoint=",
		"--memory=32m",
		"--memory-swap=32m",
		"--env-file",
	} {
		if !strings.Contains(argsStr, want) {
			t.Fatalf("expected %q in args: %s", want, argsStr)
		}
	}
	if strings.Contains(argsStr, "evoreg:tok@") {
		t.Fatalf("proxy credentials must not leak via argv: %s", argsStr)
	}

	// 前缀边界绕过必须拒绝
	evilPrefixArt := privArt
	evilPrefixArt.RuntimeFingerprint.BaseImage = "registry.internal.evil.com/team/python:3.11"
	evilPrefixExec := NewContainerExecutor(ContainerConfig{
		Engine:               "podman",
		AllowedImagePrefixes: []string{"registry.internal"},
		Runner:               okRunner,
		Egress:               &fakeContainerEgressHook{proxyURL: "http://evoreg:tok@127.0.0.1:12345"},
	})
	if r := evilPrefixExec.Execute(context.Background(), evilPrefixArt, nil); r.Success || r.ErrorType != "InvalidImageReference" {
		t.Fatalf("expected prefix boundary bypass blocked, got %+v", r)
	}

	// 危险网络模式与 root 用户变体必须全部拒绝
	for _, badNet := range []string{"host", "HOST", "bridge", "default", "podman", "pasta", "slirp4netns", "private", "container:target", "ns:/proc/1/ns/net"} {
		badExec := NewContainerExecutor(ContainerConfig{Engine: "docker", NetworkName: badNet, Runner: okRunner})
		if r := badExec.Execute(context.Background(), artWithNet, nil); r.Success || r.ErrorType != "ContainerConfigError" {
			t.Fatalf("expected network %q blocked, got %+v", badNet, r)
		}
	}
	for _, badUser := range []string{"0", "0:0", "00", "00:65534", "+0", "-0", "1000:0", "1000:root", ":0", ":1000", ":", "root", "root:root", "0 :1000", "nobody"} {
		badExec := NewContainerExecutor(ContainerConfig{Engine: "docker", User: badUser, Runner: okRunner})
		if r := badExec.Execute(context.Background(), artWithNet, nil); r.Success || r.ErrorType != "ContainerConfigError" {
			t.Fatalf("expected user %q blocked, got %+v", badUser, r)
		}
	}

	// sanitizeNoProxy 阻断换行/CRLF/引号/注入字符
	for _, badNP := range []string{"localhost\nLD_PRELOAD=/evil.so", "localhost\r\nHTTP_PROXY=http://x", "a,\"b\"", "a;b", "a$PATH"} {
		if got := sanitizeNoProxy(badNP); got != "" {
			t.Fatalf("expected malicious NoProxy %q sanitized to empty, got %q", badNP, got)
		}
	}

	// tag 后追加 @sha256:、裸官方镜像组织名与 .. 穿越必须拒绝
	for _, tc := range []struct {
		prefix string
		img    string
	}{
		{"registry.internal/team/python:3.11", "registry.internal/team/python:3.11@sha256:" + strings.Repeat("a", 64)},
		{"registry.internal", "registry.internal:9999/team/app:1"},
		{"python", "python/evil:latest"},
		{"registry.internal/team/", "registry.internal/team/../evil:1"},
	} {
		pxExec := NewContainerExecutor(ContainerConfig{
			Engine:               "podman",
			AllowedImagePrefixes: []string{tc.prefix},
			Runner:               okRunner,
		})
		testArt := privArt
		testArt.RuntimeFingerprint.BaseImage = tc.img
		if r := pxExec.Execute(context.Background(), testArt, nil); r.Success || r.ErrorType != "InvalidImageReference" {
			t.Fatalf("expected prefix=%q image=%q blocked, got %+v", tc.prefix, tc.img, r)
		}
	}

	// 非白名单前缀镜像必须拒绝
	unallowedArt := privArt
	unallowedArt.RuntimeFingerprint.BaseImage = "docker.io/library/python:3.11"
	if resUnallowed := privExec.Execute(context.Background(), unallowedArt, nil); resUnallowed.Success || resUnallowed.ErrorType != "InvalidImageReference" {
		t.Fatalf("expected InvalidImageReference for unallowed prefix, got %+v", resUnallowed)
	}

	// 5. 相对 WorkBaseDir 解析为绝对路径成功挂载
	relDirName := "rel-ctr-test-" + t.Name()
	t.Cleanup(func() { _ = os.RemoveAll(relDirName) })
	relExec := NewContainerExecutor(ContainerConfig{
		Engine:      "docker",
		WorkBaseDir: relDirName,
		Runner:      okRunner,
	})
	relArt := v1.ToolArtifact{
		Name:    "tool:rel",
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	if resRel := relExec.Execute(context.Background(), relArt, nil); !resRel.Success {
		t.Fatalf("expected relative WorkBaseDir to resolve cleanly, got %+v", resRel)
	}
	lastCodeMount := findMountCodeDir(okRunner.calls()[len(okRunner.calls())-1].Args)
	if !filepath.IsAbs(lastCodeMount) {
		t.Fatalf("expected absolute mount path, got %q", lastCodeMount)
	}

	// 6. 畸形 JSON 结果文件与超限文件、零值 ContainerExecutor、符号链接防护
	malformedRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			return os.WriteFile(filepath.Join(outDir, resultFileName), []byte("{bad-json"), 0o600)
		},
	}
	malExec := NewContainerExecutor(ContainerConfig{Engine: "docker", Runner: malformedRunner})
	resMal := malExec.Execute(context.Background(), relArt, nil)
	if resMal.Success || !strings.Contains(resMal.ErrorMessage, "malformed container result JSON") {
		t.Fatalf("expected malformed JSON error message, got %+v", resMal)
	}

	// 合法结果但容器退出码非零 -> ContainerError
	exitErrRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			raw, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"ok": true}})
			_ = os.WriteFile(filepath.Join(outDir, resultFileName), raw, 0o600)
			return errors.New("exit status 137")
		},
	}
	exitExec := NewContainerExecutor(ContainerConfig{Engine: "docker", Runner: exitErrRunner})
	if resExit := exitExec.Execute(context.Background(), relArt, nil); resExit.Success || resExit.ErrorType != "ContainerError" {
		t.Fatalf("expected ContainerError on non-zero exit after result, got %+v", resExit)
	}

	// 零值 &ContainerExecutor{} 在已取消 context 下不会 panic
	zeroExec := &ContainerExecutor{}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if resZero := zeroExec.Execute(canceledCtx, relArt, nil); resZero.Success || resZero.ErrorType != "ContextCanceled" {
		t.Fatalf("expected safe ContextCanceled on zero-value ContainerExecutor, got %+v", resZero)
	}

	// readLimitedFile 拒绝目录（非常规文件）
	if _, err := readLimitedFile(t.TempDir(), maxResultFileBytes); err == nil {
		t.Fatal("expected readLimitedFile to reject directory non-regular path")
	}
}

func TestContainerExecutorFSAllowlistMountsAndShadowReplay(t *testing.T) {
	hostDir := t.TempDir()
	okRunner := &fakeContainerRunner{
		onRun: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
			outDir := findMountOutDir(args)
			raw, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"ok": true}})
			return os.WriteFile(filepath.Join(outDir, resultFileName), raw, 0o600)
		},
	}

	art := v1.ToolArtifact{
		Name:               "tool:ctr_fs",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 5000},
		SecurityManifest: v1.SecurityManifest{
			FSAllowlist: []v1.FSAllowRule{
				{Alias: "desk", Path: hostDir, Mode: "rw"},
				{Alias: "ref", Path: hostDir, Mode: "ro"},
			},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
	}

	// 1. 生产模式挂载真实目录（rw 不带 readonly，ro 带 readonly），注入 EVOREG_FS_MOUNTS
	execProd := NewContainerExecutor(ContainerConfig{
		Engine:         "docker",
		AllowedFSRoots: []string{hostDir},
		Runner:         okRunner,
	})
	res := execProd.Execute(context.Background(), art, nil)
	if !res.Success {
		t.Fatalf("expected container fs_allowlist run to succeed, got %+v", res)
	}
	argsStr := strings.Join(okRunner.calls()[0].Args, " ")
	if !strings.Contains(argsStr, "target=/workspace/mounts/desk") || !strings.Contains(argsStr, "target=/workspace/mounts/ref,readonly") {
		t.Fatalf("expected fs bind mounts in args: %s", argsStr)
	}
	if !strings.Contains(argsStr, "EVOREG_FS_MOUNTS=") {
		t.Fatalf("expected EVOREG_FS_MOUNTS env in args: %s", argsStr)
	}

	// 2. ReplayVCR=true 时挂载影子目录，绝不挂载真实宿主机目录
	execShadow := execProd.WithReplayVCR(true)
	resShadow := execShadow.Execute(context.Background(), art, nil)
	if !resShadow.Success {
		t.Fatalf("expected container shadow replay to succeed, got %+v", resShadow)
	}
	shadowArgs := strings.Join(okRunner.calls()[1].Args, " ")
	if strings.Contains(shadowArgs, "source="+hostDir+",target=/workspace/mounts/") {
		t.Fatalf("ReplayVCR must mount shadow dir instead of host dir: %s", shadowArgs)
	}
	if !strings.Contains(shadowArgs, "fs_shadow") {
		t.Fatalf("expected fs_shadow path in ReplayVCR mount args: %s", shadowArgs)
	}

	// 3. 未配置 AllowedFSRoots 时 Fail-Closed
	execDeny := NewContainerExecutor(ContainerConfig{Engine: "docker", Runner: okRunner})
	resDeny := execDeny.Execute(context.Background(), art, nil)
	if resDeny.Success || resDeny.ErrorType != "FSPolicyViolation" {
		t.Fatalf("expected FSPolicyViolation without AllowedFSRoots, got %+v", resDeny)
	}
}

