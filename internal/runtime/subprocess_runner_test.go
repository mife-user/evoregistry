package runtime

import (
	"context"
	"os"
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
