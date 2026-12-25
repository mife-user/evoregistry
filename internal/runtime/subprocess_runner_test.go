package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestSubprocessPythonSuccessAndNoiseIsolation(t *testing.T) {
	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	workBase := t.TempDir()
	exec := NewSubprocessExecutor(SubprocessConfig{WorkBaseDir: workBase})

	art := v1.ToolArtifact{
		Name: "tool:py_calc",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim",
			TimeoutMS: 5000,
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    print("debug stdout noise should not break json")
    return {"sum": params["a"] + params["b"], "ticker": params["ticker"]}
`,
		},
	}

	res := exec.Execute(context.Background(), art, map[string]any{"a": 2, "b": 40, "ticker": "NVDA"})
	if !res.Success {
		t.Fatalf("expected success, got err=%s (%s)\n%s", res.ErrorType, res.ErrorMessage, res.StackTrace)
	}
	if res.Output["ticker"] != "NVDA" {
		t.Fatalf("expected ticker NVDA, got %v", res.Output["ticker"])
	}
	if sum, _ := res.Output["sum"].(float64); sum != 42 {
		t.Fatalf("expected sum 42, got %v", res.Output["sum"])
	}
	entries, err := os.ReadDir(workBase)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected temp dir cleaned up, entries=%v err=%v", entries, err)
	}
}

func TestSubprocessPythonExceptionCapture(t *testing.T) {
	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	exec := NewSubprocessExecutor(SubprocessConfig{})

	art := v1.ToolArtifact{
		Name: "tool:py_keyerror",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim",
			TimeoutMS: 5000,
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    data = {"total_revenue_usd": 100}
    return {"revenue_usd": data["annual_revenue"]}
`,
		},
	}

	res := exec.Execute(context.Background(), art, map[string]any{"ticker": "NVDA"})
	if res.Success {
		t.Fatal("expected KeyError failure")
	}
	if res.ErrorType != "KeyError" {
		t.Fatalf("expected ErrorType KeyError, got %q (%s)", res.ErrorType, res.ErrorMessage)
	}
	if !strings.Contains(res.StackTrace, "annual_revenue") {
		t.Fatalf("expected stack trace to mention annual_revenue, got %s", res.StackTrace)
	}
}

func TestSubprocessNodeSyncAsyncAndException(t *testing.T) {
	if _, err := FindNodeBinary(); err != nil {
		t.Skipf("node not available: %v", err)
	}
	exec := NewSubprocessExecutor(SubprocessConfig{})

	syncArt := v1.ToolArtifact{
		Name: "tool:node_sync",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "node:20-alpine",
			TimeoutMS: 5000,
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main.js:execute",
			SourceCode: `exports.execute = function(params) {
  console.log("node stdout noise");
  return { greeting: "hello " + params.name };
};`,
		},
	}
	res := exec.Execute(context.Background(), syncArt, map[string]any{"name": "EvoRegistry"})
	if !res.Success || res.Output["greeting"] != "hello EvoRegistry" {
		t.Fatalf("node sync failed: %+v", res)
	}

	asyncArt := syncArt
	asyncArt.Payload.SourceCode = `exports.execute = async function(params) {
  await Promise.resolve();
  return { async_ok: true, value: params.x * 2 };
};`
	resAsync := exec.Execute(context.Background(), asyncArt, map[string]any{"x": 21})
	if !resAsync.Success || resAsync.Output["async_ok"] != true {
		t.Fatalf("node async failed: %+v", resAsync)
	}

	errArt := syncArt
	errArt.Payload.SourceCode = `exports.execute = function() {
  throw new RangeError("bad range");
};`
	resErr := exec.Execute(context.Background(), errArt, nil)
	if resErr.Success || resErr.ErrorType != "RangeError" || !strings.Contains(resErr.ErrorMessage, "bad range") {
		t.Fatalf("expected RangeError capture, got %+v", resErr)
	}
}

func TestSubprocessTimeoutKillAndCleanup(t *testing.T) {
	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	workBase := t.TempDir()
	exec := NewSubprocessExecutor(SubprocessConfig{WorkBaseDir: workBase})

	art := v1.ToolArtifact{
		Name: "tool:py_sleep",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim",
			TimeoutMS: 200,
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `import time
def execute(params):
    time.sleep(10)
    return {"ok": True}
`,
		},
	}

	start := time.Now()
	res := exec.Execute(context.Background(), art, nil)
	elapsed := time.Since(start)
	if res.Success {
		t.Fatal("expected timeout failure")
	}
	if res.ErrorType != "TimeoutError" {
		t.Fatalf("expected TimeoutError, got %q (%s)", res.ErrorType, res.ErrorMessage)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected fast kill under 3s, took %s", elapsed)
	}

	entries, err := os.ReadDir(workBase)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected temp dir cleaned up after timeout, entries=%v err=%v", entries, err)
	}
}

func TestSubprocessEnvIsolationSanitizesSecrets(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-leak-test-openai")
	t.Setenv("EVOREG_TEST_SECRET", "super-secret-value")

	exec := NewSubprocessExecutor(SubprocessConfig{})

	if _, err := FindPythonBinary(); err == nil {
		pyArt := v1.ToolArtifact{
			Name:               "tool:py_env",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 3000},
			Payload: v1.ToolPayload{
				Entrypoint: "main:execute",
				SourceCode: `import os
def execute(params):
    return {
        "openai": os.environ.get("OPENAI_API_KEY"),
        "secret": os.environ.get("EVOREG_TEST_SECRET"),
    }
`,
			},
		}
		res := exec.Execute(context.Background(), pyArt, nil)
		if !res.Success {
			t.Fatalf("py env check failed: %+v", res)
		}
		if res.Output["openai"] != nil || res.Output["secret"] != nil {
			t.Fatalf("expected secrets stripped from python env, got %+v", res.Output)
		}
	}

	if _, err := FindNodeBinary(); err == nil {
		nodeArt := v1.ToolArtifact{
			Name:               "tool:node_env",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "node:20-alpine", TimeoutMS: 3000},
			Payload: v1.ToolPayload{
				Entrypoint: "main.js:execute",
				SourceCode: `exports.execute = function() {
  return {
    openai: process.env.OPENAI_API_KEY || null,
    secret: process.env.EVOREG_TEST_SECRET || null,
  };
};`,
			},
		}
		res := exec.Execute(context.Background(), nodeArt, nil)
		if !res.Success {
			t.Fatalf("node env check failed: %+v", res)
		}
		if res.Output["openai"] != nil || res.Output["secret"] != nil {
			t.Fatalf("expected secrets stripped from node env, got %+v", res.Output)
		}
	}
}

func TestSubprocessRejectsInvalidEntrypoint(t *testing.T) {
	exec := NewSubprocessExecutor(SubprocessConfig{})
	for _, ep := range []string{"../evil:run", "main:a;b", "a/b:execute", "main:123bad"} {
		art := v1.ToolArtifact{
			Name:    "tool:bad_ep",
			Payload: v1.ToolPayload{Entrypoint: ep, SourceCode: "def execute(p): return {}"},
		}
		res := exec.Execute(context.Background(), art, nil)
		if res.Success || res.ErrorType != "InvalidEntrypoint" {
			t.Fatalf("expected InvalidEntrypoint for %q, got %+v", ep, res)
		}
	}
}

type fakeEgressHook struct {
	proxyURL string
	summary  EgressSummary
	seenVCR  bool
}

func (f *fakeEgressHook) Prepare(_ v1.ToolArtifact, replayVCR bool) (*EgressSession, error) {
	f.seenVCR = replayVCR
	return &EgressSession{
		ProxyURL: f.proxyURL,
		Finish: func() EgressSummary {
			return f.summary
		},
	}, nil
}

func TestSubprocessEgressHookProxyInjectionAndBlockedOverride(t *testing.T) {
	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}

	hook := &fakeEgressHook{
		proxyURL: "http://evoreg:tok123@127.0.0.1:18081",
		summary: EgressSummary{
			LastExchange: &v1.HTTPExchange{
				RequestMethod:  "GET",
				RequestURL:     "https://api.sec.gov/v1/company/NVDA",
				ResponseStatus: 200,
			},
		},
	}

	exec := NewSubprocessExecutor(SubprocessConfig{Egress: hook}).WithReplayVCR(true)
	art := v1.ToolArtifact{
		Name:               "tool:py_proxy",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 3000},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `import os
def execute(params):
    return {"proxy": os.environ.get("HTTP_PROXY")}
`,
		},
	}
	res := exec.Execute(context.Background(), art, nil)
	if !res.Success || !hook.seenVCR {
		t.Fatalf("expected success with replayVCR=true, res=%+v seenVCR=%v", res, hook.seenVCR)
	}
	if res.Output["proxy"] != hook.proxyURL {
		t.Fatalf("expected HTTP_PROXY=%q, got %v", hook.proxyURL, res.Output["proxy"])
	}
	if res.HTTPExchange == nil || res.HTTPExchange.ResponseStatus != 200 {
		t.Fatalf("expected HTTPExchange propagated from egress hook, got %+v", res.HTTPExchange)
	}

	// 即便脚本返回成功，只要出向代理记录了越权阻断，仍必须强制失败
	hook.summary.BlockedError = "egress denied: url http://evil.attacker.local blocked"
	blockedRes := exec.Execute(context.Background(), art, nil)
	if blockedRes.Success || blockedRes.ErrorType != "EgressPolicyViolation" {
		t.Fatalf("expected EgressPolicyViolation override, got %+v", blockedRes)
	}
}

func TestSubprocessPythonUTF8AndAsyncAndStdlibNoShadow(t *testing.T) {
	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	exec := NewSubprocessExecutor(SubprocessConfig{})

	// 1. UTF-8 奇数长度中文入参/输出 + print 含非 ASCII 字符
	utf8Art := v1.ToolArtifact{
		Name:               "tool:py_utf8",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 5000},
		Payload: v1.ToolPayload{
			Entrypoint: "main.py:execute",
			SourceCode: `def execute(params):
    print("中文日志测试")
    return {"company": params["company"], "note": "智体工具舱"}
`,
		},
	}
	res := exec.Execute(context.Background(), utf8Art, map[string]any{"company": "英伟达"})
	if !res.Success {
		t.Fatalf("utf8 execution failed: %+v", res)
	}
	if res.Output["company"] != "英伟达" || res.Output["note"] != "智体工具舱" {
		t.Fatalf("utf8 roundtrip corrupted: %+v", res.Output)
	}

	// 2. async def 协程支持（避免在禁用 loopback socketpair 的受限沙盒中调用 ProactorEventLoop）
	asyncArt := utf8Art
	asyncArt.Payload.SourceCode = `async def _sub(v):
    return v
async def execute(params):
    val = await _sub(params.get("v"))
    return {"async_ok": True, "val": val}
`
	asyncRes := exec.Execute(context.Background(), asyncArt, map[string]any{"v": "ok"})
	if !asyncRes.Success || asyncRes.Output["async_ok"] != true {
		t.Fatalf("python async failed: %+v", asyncRes)
	}

	// 3. 模块名与标准库同名（http:execute）不应遮蔽 stdlib http.client
	shadowArt := utf8Art
	shadowArt.Payload.Entrypoint = "http:execute"
	shadowArt.Payload.SourceCode = `import http.client
def execute(params):
    return {"status_ok": http.client.OK}
`
	shadowRes := exec.Execute(context.Background(), shadowArt, nil)
	if !shadowRes.Success {
		t.Fatalf("stdlib http shadowed by user module: %+v", shadowRes)
	}
}

func TestSubprocessRejectsReservedPrefixAndNonZeroExitAfterResult(t *testing.T) {
	exec := NewSubprocessExecutor(SubprocessConfig{})
	for _, ep := range []string{"_evoreg_harness:main", "_evoreg_harness.py:main", "_evoreg_result:execute"} {
		art := v1.ToolArtifact{
			Name:    "tool:reserved_ep",
			Payload: v1.ToolPayload{Entrypoint: ep, SourceCode: "def execute(p): return {}"},
		}
		res := exec.Execute(context.Background(), art, nil)
		if res.Success || res.ErrorType != "InvalidEntrypoint" {
			t.Fatalf("expected InvalidEntrypoint for %q, got %+v", ep, res)
		}
	}

	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	// 写结果后主动触发非零退出（atexit os._exit(2)），不得误判成功
	art := v1.ToolArtifact{
		Name:               "tool:py_atexit_fail",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 3000},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `import atexit, os
def _boom():
    os._exit(2)
atexit.register(_boom)
def execute(params):
    return {"ok": True}
`,
		},
	}
	res := exec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "SubprocessError" {
		t.Fatalf("expected SubprocessError when process exits non-zero after result, got %+v", res)
	}
}

func TestSubprocessNodeESMTimeoutAndFastExit(t *testing.T) {
	if _, err := FindNodeBinary(); err != nil {
		t.Skipf("node not available: %v", err)
	}
	exec := NewSubprocessExecutor(SubprocessConfig{})

	// 1. .mjs ESM 模块 + 活跃 setTimeout 定时器不应阻塞退出
	esmArt := v1.ToolArtifact{
		Name:               "tool:node_esm",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "node:20-alpine", TimeoutMS: 1500},
		Payload: v1.ToolPayload{
			Entrypoint: "main.mjs:execute",
			SourceCode: `export async function execute(params) {
  setTimeout(() => {}, 10000);
  return { esm: true, echo: params.msg };
}
`,
		},
	}
	start := time.Now()
	res := exec.Execute(context.Background(), esmArt, map[string]any{"msg": "你好"})
	if !res.Success || res.Output["esm"] != true || res.Output["echo"] != "你好" {
		t.Fatalf("node mjs execution failed: %+v", res)
	}
	if time.Since(start) > 1200*time.Millisecond {
		t.Fatalf("expected fast exit despite pending timer, took %s", time.Since(start))
	}

	// 2. Node 超时强杀
	sleepArt := esmArt
	sleepArt.RuntimeFingerprint.TimeoutMS = 200
	sleepArt.Payload.SourceCode = `export async function execute() {
  await new Promise(r => setTimeout(r, 10000));
  return { ok: true };
}
`
	timeoutRes := exec.Execute(context.Background(), sleepArt, nil)
	if timeoutRes.Success || timeoutRes.ErrorType != "TimeoutError" {
		t.Fatalf("expected Node TimeoutError, got %+v", timeoutRes)
	}
}

func TestSubprocessAllowedEnvKeysAndOutputLimitAndCanceledCtx(t *testing.T) {
	t.Setenv("EVOREG_CUSTOM_PUBLIC", "visible-val")
	t.Setenv("PYTHONPATH", "/evil/path")

	if _, err := FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	exec := NewSubprocessExecutor(SubprocessConfig{
		AllowedEnvKeys: []string{"EVOREG_CUSTOM_PUBLIC", "PYTHONPATH"},
		MaxOutputBytes: 32,
	})

	art := v1.ToolArtifact{
		Name:               "tool:py_allowed_env",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 3000},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `import os, sys
def execute(params):
    print("A" * 100)
    print("B" * 100, file=sys.stderr)
    return {
        "custom": os.environ.get("EVOREG_CUSTOM_PUBLIC"),
        "pypath": os.environ.get("PYTHONPATH"),
    }
`,
		},
	}
	res := exec.Execute(context.Background(), art, nil)
	if !res.Success {
		t.Fatalf("expected success, got %+v", res)
	}
	if res.Output["custom"] != "visible-val" || res.Output["pypath"] != nil {
		t.Fatalf("unexpected env filtering result: %+v", res.Output)
	}

	// 验证 limitedBuffer 截断标记
	lb := newLimitedBuffer(10)
	_, _ = lb.Write([]byte{})
	if strings.Contains(lb.String(), "truncated") {
		t.Fatal("empty write should not mark truncated")
	}
	_, _ = lb.Write([]byte("0123456789abcdef"))
	if !strings.Contains(lb.String(), "...[output truncated]") {
		t.Fatalf("expected truncation marker, got %q", lb.String())
	}

	// 外部 ctx 已取消
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cRes := exec.Execute(cCtx, art, nil)
	if cRes.Success || cRes.ErrorType != "ContextCanceled" {
		t.Fatalf("expected ContextCanceled, got %+v", cRes)
	}
}

func TestSubprocessSecurityHardening(t *testing.T) {
	// 1. Windows 保留设备名拒绝
	for _, ep := range []string{"CON:execute", "nul.py:execute", "COM1:execute", "lpt9.js:execute"} {
		if _, _, _, err := parseEntrypoint(ep); err == nil {
			t.Fatalf("expected reserved device name entrypoint %q rejected", ep)
		}
	}

	// 2. 新增敏感环境变量黑名单
	for _, k := range []string{"COMSPEC", "LD_AUDIT", "GLIBC_TUNABLES", "NODE_EXTRA_CA_CERTS", "SOCKS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"} {
		if !isReservedEnvKey(k) {
			t.Fatalf("expected env key %q reserved", k)
		}
	}

	// 3. NO_PROXY=* 与逗号列表中的通配符禁止注入子进程
	execNoProxy := NewSubprocessExecutor(SubprocessConfig{})
	for _, raw := range []string{"*", "localhost,*", "*,api.example.com", "foo,*.local"} {
		env := execNoProxy.buildSanitizedEnv(t.TempDir(), "", &EgressSession{ProxyURL: "http://evoreg:tok@127.0.0.1:8080", NoProxy: raw}, nil)
		for _, kv := range env {
			if strings.HasPrefix(strings.ToUpper(kv), "NO_PROXY=") {
				t.Fatalf("expected wildcard NO_PROXY %q dropped, got %q", raw, kv)
			}
		}
	}

	// 3b. EgressHook.Prepare 返回空 ProxyURL 时必须 Fail-Closed 并回收会话
	var finished bool
	emptyProxyExec := NewSubprocessExecutor(SubprocessConfig{
		Egress: egressHookFunc(func(_ v1.ToolArtifact, _ bool) (*EgressSession, error) {
			return &EgressSession{ProxyURL: "   ", Finish: func() EgressSummary { finished = true; return EgressSummary{} }}, nil
		}),
	})
	artEmpty := v1.ToolArtifact{
		Name:               "tool:empty_proxy",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 2000},
		SecurityManifest:   v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.example\.com/.*`}},
		Payload:            v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	if r := emptyProxyExec.Execute(context.Background(), artEmpty, nil); r.Success || r.ErrorType != "EgressSetupError" || !finished {
		t.Fatalf("expected fail-closed EgressSetupError with Finish called, got res=%+v finished=%v", r, finished)
	}

	// 4. EgressAllowlist 非空且 Egress==nil 必须 Fail-Closed
	artEgress := v1.ToolArtifact{
		Name:               "tool:needs_egress",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 2000},
		SecurityManifest:   v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.example\.com/.*`}},
		Payload:            v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	res := execNoProxy.Execute(context.Background(), artEgress, nil)
	if res.Success || res.ErrorType != "EgressSetupError" {
		t.Fatalf("expected EgressSetupError fail-closed, got %+v", res)
	}

	// 5. 相对 WorkBaseDir 不得因 cmd.Dir 双拼而失败
	if _, err := FindPythonBinary(); err == nil {
		relExec := NewSubprocessExecutor(SubprocessConfig{WorkBaseDir: filepath.Join(".", "rel-test-work-"+t.Name())})
		defer os.RemoveAll(relExec.cfg.WorkBaseDir)
		okArt := v1.ToolArtifact{
			Name:               "tool:rel_workdir",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 3000},
			Payload:            v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
		}
		r := relExec.Execute(context.Background(), okArt, nil)
		if !r.Success || r.Output["ok"] != true {
			t.Fatalf("expected relative WorkBaseDir to work, got %+v", r)
		}
	}

	// 6. 超时强杀进程树不挂起（含孙进程）
	if _, err := FindPythonBinary(); err == nil {
		treeExec := NewSubprocessExecutor(SubprocessConfig{})
		treeArt := v1.ToolArtifact{
			Name:               "tool:grandchild_timeout",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 400},
			Payload: v1.ToolPayload{
				Entrypoint: "main:execute",
				SourceCode: `import subprocess, sys, time
def execute(p):
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    time.sleep(30)
    return {}
`,
			},
		}
		start := time.Now()
		r := treeExec.Execute(context.Background(), treeArt, nil)
		elapsed := time.Since(start)
		if r.Success || r.ErrorType != "TimeoutError" {
			t.Fatalf("expected TimeoutError, got %+v", r)
		}
		if elapsed > 4*time.Second {
			t.Fatalf("expected process tree killed promptly, took %s", elapsed)
		}
	}

	// 7. removeTempDirBestEffort 绝不跟随 symlink 修改宿主机目标文件权限
	targetDir := t.TempDir()
	targetFile := filepath.Join(targetDir, "secret.key")
	if err := os.WriteFile(targetFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetInfoBefore, _ := os.Stat(targetFile)
	sandboxTmp := t.TempDir()
	linkPath := filepath.Join(sandboxTmp, "escape-link")
	if err := os.Symlink(targetFile, linkPath); err == nil {
		removeTempDirBestEffort(sandboxTmp)
		targetInfoAfter, err := os.Stat(targetFile)
		if err != nil {
			t.Fatalf("target file disappeared: %v", err)
		}
		if targetInfoAfter.Mode() != targetInfoBefore.Mode() {
			t.Fatalf("symlink target mode altered: before=%v after=%v", targetInfoBefore.Mode(), targetInfoAfter.Mode())
		}
	}
}

type egressHookFunc func(v1.ToolArtifact, bool) (*EgressSession, error)

func (f egressHookFunc) Prepare(art v1.ToolArtifact, replayVCR bool) (*EgressSession, error) {
	return f(art, replayVCR)
}

func TestSubprocessFSAllowlistPythonAndNode(t *testing.T) {
	allowedRoot := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "escape.txt")
	rules := []v1.FSAllowRule{{Alias: "desk", Path: allowedRoot, Mode: "rw"}}

	// Python 实跑：允许写白名单目录，拦截写白名单外目录，ReplayVCR 仅写影子目录
	if _, err := FindPythonBinary(); err == nil {
		pyExec := NewSubprocessExecutor(SubprocessConfig{AllowedFSRoots: []string{allowedRoot}})
		pyArt := v1.ToolArtifact{
			Name:               "tool:py_fs_ok",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 5000},
			SecurityManifest:   v1.SecurityManifest{FSAllowlist: rules},
			Payload: v1.ToolPayload{
				Entrypoint: "main:execute",
				SourceCode: `import evoreg_fs
def execute(p):
    target = evoreg_fs.join("desk", "hello_py.txt")
    with open(target, "w", encoding="utf-8") as f:
        f.write("helloworld")
    return {"path": target}
`,
			},
		}
		res := pyExec.Execute(context.Background(), pyArt, nil)
		if !res.Success {
			t.Fatalf("python allowed write failed: %+v", res)
		}
		got, err := os.ReadFile(filepath.Join(allowedRoot, "hello_py.txt"))
		if err != nil || string(got) != "helloworld" {
			t.Fatalf("expected helloworld written by python, got data=%q err=%v", string(got), err)
		}

		// 尝试写白名单外目录必须被 _guarded_open 拦截为 FSPolicyViolation
		pyEscape := pyArt
		pyEscape.Payload.SourceCode = `def execute(p):
    with open(p["target"], "w", encoding="utf-8") as f:
        f.write("bad")
    return {"ok": True}
`
		escRes := pyExec.Execute(context.Background(), pyEscape, map[string]any{"target": outsideFile})
		if escRes.Success || escRes.ErrorType != "FSPolicyViolation" {
			t.Fatalf("expected python outside write FSPolicyViolation, got %+v", escRes)
		}
		if _, err := os.Stat(outsideFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("outside file should not exist after blocked write, err=%v", err)
		}

		// ro 规则尝试写必须被拦截
		pyRO := pyArt
		pyRO.SecurityManifest.FSAllowlist = []v1.FSAllowRule{{Alias: "desk", Path: allowedRoot, Mode: "ro"}}
		pyRO.Payload.SourceCode = `import evoreg_fs
def execute(p):
    with open(evoreg_fs.join("desk", "ro_nope.txt"), "w", encoding="utf-8") as f:
        f.write("nope")
    return {"ok": True}
`
		roRes := pyExec.Execute(context.Background(), pyRO, nil)
		if roRes.Success || roRes.ErrorType != "FSPolicyViolation" {
			t.Fatalf("expected python ro write FSPolicyViolation, got %+v", roRes)
		}

		// ReplayVCR=true 只能写入临时影子目录，绝不污染宿主机真实目录
		shadowRoot := t.TempDir()
		shadowArt := pyArt
		shadowArt.SecurityManifest.FSAllowlist = []v1.FSAllowRule{{Alias: "desk", Path: shadowRoot, Mode: "rw"}}
		shadowExec := NewSubprocessExecutor(SubprocessConfig{AllowedFSRoots: []string{shadowRoot}}).WithReplayVCR(true)
		shadowRes := shadowExec.Execute(context.Background(), shadowArt, nil)
		if !shadowRes.Success {
			t.Fatalf("python shadow replay failed: %+v", shadowRes)
		}
		if _, err := os.Stat(filepath.Join(shadowRoot, "hello_py.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReplayVCR must not pollute real host directory, err=%v", err)
		}
	}

	// Node.js 实跑：原生 --permission 允许写白名单目录，拦截写白名单外目录与 child_process
	if _, err := FindNodeBinary(); err == nil {
		nodeExec := NewSubprocessExecutor(SubprocessConfig{AllowedFSRoots: []string{allowedRoot}})
		nodeArt := v1.ToolArtifact{
			Name:               "tool:node_fs_ok",
			RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "node:20-alpine", TimeoutMS: 5000},
			SecurityManifest:   v1.SecurityManifest{FSAllowlist: rules},
			Payload: v1.ToolPayload{
				Entrypoint: "main.mjs:execute",
				SourceCode: `import fs from "node:fs";
import path from "node:path";
export function execute() {
  const mounts = JSON.parse(process.env.EVOREG_FS_MOUNTS || "{}");
  const filePath = path.join(mounts.desk, "hello_node.txt");
  fs.writeFileSync(filePath, "helloworld", "utf8");
  return { path: filePath };
}
`,
			},
		}
		res := nodeExec.Execute(context.Background(), nodeArt, nil)
		if !res.Success {
			t.Fatalf("node allowed write failed: %+v", res)
		}
		got, err := os.ReadFile(filepath.Join(allowedRoot, "hello_node.txt"))
		if err != nil || string(got) != "helloworld" {
			t.Fatalf("expected helloworld written by node, got data=%q err=%v", string(got), err)
		}

		// Node 尝试写白名单外文件必须被 --permission 拦截
		nodeEscape := nodeArt
		nodeEscape.Payload.SourceCode = `import fs from "node:fs";
export function execute(p) {
  fs.writeFileSync(p.target, "bad", "utf8");
  return { ok: true };
}
`
		escRes := nodeExec.Execute(context.Background(), nodeEscape, map[string]any{"target": outsideFile})
		if escRes.Success || escRes.ErrorType != "FSPolicyViolation" {
			t.Fatalf("expected node outside write FSPolicyViolation, got %+v", escRes)
		}

		// Node 尝试调用 child_process 必须被 --permission 拦截
		nodeProc := nodeArt
		nodeProc.Payload.SourceCode = `import cp from "node:child_process";
export function execute() {
  cp.spawnSync("echo", ["hi"]);
  return { ok: true };
}
`
		procRes := nodeExec.Execute(context.Background(), nodeProc, nil)
		if procRes.Success || procRes.ErrorType != "FSPolicyViolation" {
			t.Fatalf("expected node child_process FSPolicyViolation, got %+v", procRes)
		}

		// ReplayVCR=true 不污染宿主机真实目录
		shadowRoot := t.TempDir()
		shadowArt := nodeArt
		shadowArt.SecurityManifest.FSAllowlist = []v1.FSAllowRule{{Alias: "desk", Path: shadowRoot, Mode: "rw"}}
		shadowExec := NewSubprocessExecutor(SubprocessConfig{AllowedFSRoots: []string{shadowRoot}}).WithReplayVCR(true)
		shadowRes := shadowExec.Execute(context.Background(), shadowArt, nil)
		if !shadowRes.Success {
			t.Fatalf("node shadow replay failed: %+v", shadowRes)
		}
		if _, err := os.Stat(filepath.Join(shadowRoot, "hello_node.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReplayVCR must not pollute real host directory for node, err=%v", err)
		}
	}

	// 未配置 AllowedFSRoots 时 Fail-Closed
	unconfiguredExec := NewSubprocessExecutor(SubprocessConfig{})
	resFail := unconfiguredExec.Execute(context.Background(), v1.ToolArtifact{
		Name:               "tool:fs_unconfigured",
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "node:20-alpine", TimeoutMS: 2000},
		SecurityManifest:   v1.SecurityManifest{FSAllowlist: rules},
		Payload:            v1.ToolPayload{Entrypoint: "main.mjs:execute", SourceCode: "export function execute(){return {};}"},
	}, nil)
	if resFail.Success || resFail.ErrorType != "FSPolicyViolation" {
		t.Fatalf("expected FSPolicyViolation without AllowedFSRoots, got %+v", resFail)
	}
}
