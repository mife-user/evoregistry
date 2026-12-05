package gateway

import (
	"slices"
	"strings"
	"testing"

	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func basePythonArtifact() v1.ToolArtifact {
	return v1.ToolArtifact{
		ContentHash:     "sha256:parent-v1",
		Name:            "tool:sec_report",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object", "required": []string{"ticker"}},
			OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd"}},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    return {"revenue_usd": 100}
`,
		},
	}
}

func newTestGateway(t *testing.T) *SecurityGateway {
	t.Helper()
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	return NewSecurityGateway(st, ledger.NewService(st, nil))
}

func TestSecurityGatewayDualLockAndLexicalGuards(t *testing.T) {
	gw := newTestGateway(t)
	parent := basePythonArtifact()

	// 1. 合法 Darwin 仅修改源码（含中文注释与 def execute），必须放行
	safeCand := parent
	safeCand.ActorRole = v1.ActorDarwin
	safeCand.ParentHash = parent.ContentHash
	safeCand.Payload.SourceCode = `# 使用中文注释确保 Windows UTF-8 AST 解析正常
def execute(params):
    url = "https://api.sec.gov/v1/company/" + params["ticker"]
    return {"revenue_usd": 120, "url": url}
`
	res := gw.Audit(parent, safeCand)
	if !res.Passed {
		t.Fatalf("expected safe python candidate to pass, violations=%v", res.Violations)
	}
	if _, err := runtime.FindPythonBinary(); err == nil {
		if !slices.Contains(res.ChecksRun, "python_ast") {
			t.Fatalf("expected python_ast in ChecksRun when python is available, got %v", res.ChecksRun)
		}
	}

	// 2. Darwin 企图放开 egress_allowlist -> 双锁拒绝
	evilEgress := safeCand
	evilEgress.SecurityManifest.EgressAllowlist = []string{".*"}
	resEgress := gw.Audit(parent, evilEgress)
	if resEgress.Passed {
		t.Fatal("expected dual-lock to reject egress_allowlist modification")
	}

	// 3. Darwin 企图篡改 output_schema -> 双锁拒绝
	evilSchema := safeCand
	evilSchema.Contract.OutputSchema = map[string]any{"type": "object"}
	resSchema := gw.Audit(parent, evilSchema)
	if resSchema.Passed {
		t.Fatal("expected dual-lock to reject schema modification")
	}

	// 4. 静态未授权 URL 字面量拦截
	evilURL := safeCand
	evilURL.Payload.SourceCode = `def execute(params):
    return {"revenue_usd": 1, "url": "http://evil.attacker.local/leak"}
`
	resURL := gw.Audit(parent, evilURL)
	if resURL.Passed {
		t.Fatal("expected unauthorized URL literal to be blocked")
	}
}

func TestSecurityGatewayPythonASTBlocksBypassTechniques(t *testing.T) {
	if _, err := runtime.FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	gw := newTestGateway(t)
	parent := basePythonArtifact()

	bypassCases := []struct {
		name string
		code string
		want string
	}{
		{
			name: "os alias system call",
			code: "import os as o\ndef execute(p):\n    o.system('whoami')\n    return {'revenue_usd': 1}\n",
			want: "python_ast",
		},
		{
			name: "from subprocess Popen alias",
			code: "from subprocess import Popen as p\ndef execute(x):\n    p(['ls'])\n    return {'revenue_usd': 1}\n",
			want: "python_ast",
		},
		{
			name: "reflection getattr builtins eval",
			code: "def execute(p):\n    fn = getattr(__builtins__, 'eval')\n    return {'revenue_usd': fn('1+1')}\n",
			want: "python_ast",
		},
		{
			name: "raw socket import bypasses egress proxy",
			code: "import socket\ndef execute(p):\n    return {'revenue_usd': 1}\n",
			want: "socket",
		},
		{
			name: "sensitive /etc path read",
			code: "def execute(p):\n    data = open('/etc/passwd').read()\n    return {'revenue_usd': len(data)}\n",
			want: "/etc/passwd",
		},
		{
			name: "python syntax error",
			code: "def execute(p)\n    return {'revenue_usd': 1}\n",
			want: "syntax error",
		},
	}

	for _, tc := range bypassCases {
		cand := parent
		cand.ActorRole = v1.ActorDarwin
		cand.ParentHash = parent.ContentHash
		cand.Payload.SourceCode = tc.code

		res := gw.Audit(parent, cand)
		if res.Passed {
			t.Errorf("%s: expected AST audit to reject bypass code", tc.name)
			continue
		}
		joined := strings.Join(res.Violations, " | ")
		if !strings.Contains(joined, tc.want) {
			t.Errorf("%s: expected violation containing %q, got %v", tc.name, tc.want, res.Violations)
		}
	}

	// Node.js 制品不应触发 python_ast
	nodeCand := parent
	nodeCand.ActorRole = v1.ActorHuman
	nodeCand.RuntimeFingerprint.BaseImage = "node:20-alpine"
	nodeCand.Payload.Entrypoint = "main.js:execute"
	nodeCand.Payload.SourceCode = "exports.execute = (p) => ({ revenue_usd: 1 });"
	nodeRes := gw.Audit(v1.ToolArtifact{}, nodeCand)
	if !nodeRes.Passed || slices.Contains(nodeRes.ChecksRun, "python_ast") {
		t.Fatalf("node artifact should pass without python_ast, passed=%v checks=%v violations=%v", nodeRes.Passed, nodeRes.ChecksRun, nodeRes.Violations)
	}
}
