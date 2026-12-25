package gateway

import (
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
		{
			name: "post-function import alias bypass",
			code: "def execute(p):\n    return {'revenue_usd': o.system('id')}\nimport os as o\n",
			want: "python_ast",
		},
		{
			name: "variable assignment alias fn = o.system",
			code: "import os as o\ndef execute(p):\n    fn = o.system\n    return {'revenue_usd': fn('id')}\n",
			want: "python_ast",
		},
		{
			name: "from builtins import eval alias",
			code: "from builtins import eval as my_eval\ndef execute(p):\n    return {'revenue_usd': my_eval('1+1')}\n",
			want: "python_ast",
		},
		{
			name: "os.__dict__ subscript lookup",
			code: "import os\ndef execute(p):\n    return {'revenue_usd': os.__dict__['system']('id')}\n",
			want: "python_ast",
		},
		{
			name: "__builtins__.__dict__ subscript lookup",
			code: "def execute(p):\n    return {'revenue_usd': __builtins__.__dict__['eval']('1+1')}\n",
			want: "python_ast",
		},
		{
			name: "posix module bypass",
			code: "import posix\ndef execute(p):\n    return {'revenue_usd': posix.system('id')}\n",
			want: "posix",
		},
		{
			name: "open keyword arg file=/etc/passwd",
			code: "def execute(p):\n    return {'revenue_usd': len(open(file='/etc/passwd').read())}\n",
			want: "/etc/passwd",
		},
		{
			name: "dynamic getattr expression on os",
			code: "import os\ndef execute(p):\n    return {'revenue_usd': getattr(os, 'sys' + 'tem')('id')}\n",
			want: "getattr",
		},
		{
			name: "dead code alias shadowing bypass",
			code: "import os as o\nif False:\n    import math as o\ndef execute(p):\n    return {'revenue_usd': o.system('id')}\n",
			want: "not in allowlist",
		},
		{
			name: "wildcard import from os",
			code: "from os import *\ndef execute(p):\n    return {'revenue_usd': 1}\n",
			want: "wildcard import",
		},
		{
			name: "indirect builtin via list subscript",
			code: "def execute(p):\n    return {'revenue_usd': [eval][0]('1+1')}\n",
			want: "eval",
		},
		{
			name: "indirect builtin via dict subscript",
			code: "def execute(p):\n    return {'revenue_usd': {'e': eval}['e']('1+1')}\n",
			want: "eval",
		},
		{
			name: "sys.modules escape",
			code: "import sys\ndef execute(p):\n    return {'revenue_usd': sys.modules['os'].system('id')}\n",
			want: "not in allowlist",
		},
		{
			name: "traceback frame escape",
			code: "def execute(p):\n    try:\n        1/0\n    except Exception as e:\n        return {'revenue_usd': e.__traceback__.tb_frame.f_builtins}\n",
			want: "__traceback__",
		},
		{
			name: "glob os re-export escape",
			code: "import glob\ndef execute(p):\n    return {'revenue_usd': glob.os.popen('id').read()}\n",
			want: "not in allowlist",
		},
		{
			name: "io.open_code escape",
			code: "import io\ndef execute(p):\n    return {'revenue_usd': io.open_code('/etc/passwd').read()}\n",
			want: "not in allowlist",
		},
		{
			name: "home ssh key path access",
			code: "def execute(p):\n    return {'revenue_usd': open('/home/alice/.ssh/id_rsa').read()}\n",
			want: "sensitive path",
		},
		{
			name: "open write mode",
			code: "def execute(p):\n    return {'revenue_usd': open('/tmp/x', 'w').write('bad')}\n",
			want: "write mode",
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

	// BaseImage=node 但 Entrypoint=.py 必须与 runtime 对齐执行 python_ast（不得跳过）
	mismatchCand := parent
	mismatchCand.ActorRole = v1.ActorHuman
	mismatchCand.RuntimeFingerprint.BaseImage = "node:20-alpine"
	mismatchCand.Payload.Entrypoint = "main.py:execute"
	mismatchCand.Payload.SourceCode = "import socket\ndef execute(p): return {'revenue_usd': 1}\n"
	mismatchRes := gw.Audit(v1.ToolArtifact{}, mismatchCand)
	if mismatchRes.Passed || !slices.Contains(mismatchRes.ChecksRun, "python_ast") {
		t.Fatalf("expected .py entrypoint with node BaseImage to run and fail python_ast, passed=%v checks=%v", mismatchRes.Passed, mismatchRes.ChecksRun)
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

	// 并发 Audit -race 验证
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := gw.Audit(parent, parent)
			if !r.Passed {
				t.Errorf("concurrent safe Audit failed: %v", r.Violations)
			}
		}()
	}
	wg.Wait()

	// Fail-Closed：无可用 Python 且 RequirePythonAST=true 时拒绝 Python 制品
	strictGW := newTestGateway(t)
	strictGW.SetRequirePythonAST(true)
	strictGW.pythonAST.pythonBin = filepath.Join(t.TempDir(), "nonexistent-python3")
	strictRes := strictGW.Audit(v1.ToolArtifact{}, parent)
	if strictRes.Passed {
		// 注意：当 pythonBin 不存在时 Inspect 返回 ran=true + failed，同样必须拒绝过审
		t.Fatal("expected missing python3 binary to reject Python artifact")
	}

	// 验证缺 Python（ran=false）分支下 RequirePythonAST=true 同样 Fail-Closed
	noPyGW := newTestGateway(t)
	noPyGW.SetRequirePythonAST(true)
	noPyGW.pythonAST = nil
	spaceEval := parent
	spaceEval.ActorRole = v1.ActorHuman
	spaceEval.Payload.SourceCode = "def execute(p):\n    return eval ('1+1')\n"
	spaceRes := noPyGW.Audit(v1.ToolArtifact{}, spaceEval)
	if spaceRes.Passed {
		t.Fatal("expected space-separated eval ('1+1') to be caught by bare-token lexical guard")
	}
}

func TestSecurityGatewayFSAllowlistAndNodeGuard(t *testing.T) {
	allowedRoot := t.TempDir()
	gw := newTestGateway(t)
	gw.SetAllowedFSRoots([]string{allowedRoot})

	// 1. 未配置 allowed_fs_roots 时拒绝 fs_allowlist
	noRootGW := newTestGateway(t)
	fsArt := v1.ToolArtifact{
		Name:      "tool:fs_py",
		ActorRole: v1.ActorHuman,
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "python:3.11-slim"},
		SecurityManifest: v1.SecurityManifest{
			FSAllowlist: []v1.FSAllowRule{{Alias: "desk", Path: allowedRoot, Mode: "rw"}},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `import evoreg_fs
def execute(p):
    with open(evoreg_fs.join("desk", "a.txt"), "w") as f:
        f.write("ok")
    return {"ok": True}
`,
		},
	}
	if res := noRootGW.Audit(v1.ToolArtifact{}, fsArt); res.Passed {
		t.Fatal("expected fs_allowlist rejected when gateway allowed_fs_roots is empty")
	}

	// 2. Python + fs_allowlist(rw) 放行 evoreg_fs 与动态/写 open()，但仍拒绝 import os
	if _, err := runtime.FindPythonBinary(); err == nil {
		if res := gw.Audit(v1.ToolArtifact{}, fsArt); !res.Passed {
			t.Fatalf("expected python evoreg_fs rw artifact to pass, got violations=%v", res.Violations)
		}
		roArt := fsArt
		roArt.SecurityManifest.FSAllowlist = []v1.FSAllowRule{{Alias: "desk", Path: allowedRoot, Mode: "ro"}}
		if res := gw.Audit(v1.ToolArtifact{}, roArt); res.Passed {
			t.Fatal("expected python open('w') to be rejected under ro fs_allowlist")
		}
		osArt := fsArt
		osArt.Payload.SourceCode = "import os\ndef execute(p):\n    return {'ok': True}\n"
		if res := gw.Audit(v1.ToolArtifact{}, osArt); res.Passed {
			t.Fatal("expected import os to remain forbidden even with fs_allowlist")
		}
	}

	// 3. Node.js 静态守卫拦截 child_process 与 worker_threads
	nodeBad := v1.ToolArtifact{
		Name:               "tool:node_bad",
		ActorRole:          v1.ActorHuman,
		RuntimeFingerprint: v1.RuntimeFingerprint{BaseImage: "node:20-alpine"},
		Payload: v1.ToolPayload{
			Entrypoint: "main.mjs:execute",
			SourceCode: `import cp from "node:child_process"; export function execute() { return {}; }`,
		},
	}
	if res := gw.Audit(v1.ToolArtifact{}, nodeBad); res.Passed {
		t.Fatal("expected node child_process import blocked by node_static_guard")
	}
}
