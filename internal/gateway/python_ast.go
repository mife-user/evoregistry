package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/runtime"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultASTTimeout = 1500 * time.Millisecond
	maxASTOutputBytes = 64 * 1024
	astCmdWaitDelay   = 500 * time.Millisecond
)

// PythonASTAnalyzer 在隔离态 `python -I -X utf8 -B` 子进程中仅通过 `ast.parse()` 对候选代码做静态语法树扫描，
// 绝对不执行候选代码，用于拦截别名导入、后置导入、变量别名赋值、反射调用、原始 socket 与语法错误等词法扫描盲区。
type PythonASTAnalyzer struct {
	pythonBin string
	timeout   time.Duration
}

func NewPythonASTAnalyzer() *PythonASTAnalyzer {
	return &PythonASTAnalyzer{timeout: defaultASTTimeout}
}

type astScanResult struct {
	Violations []string `json:"violations"`
}

// Inspect 对 Python 制品运行 AST 扫描；若宿主未安装 Python 则优雅跳过返回 ran=false。
func (a *PythonASTAnalyzer) Inspect(candidate v1.ToolArtifact) (violations []string, ran bool) {
	if !isPythonArtifact(candidate) {
		return nil, false
	}

	binPath := a.pythonBin
	if binPath == "" {
		p, err := runtime.FindPythonBinary()
		if err != nil {
			return nil, false
		}
		binPath = p
	}

	timeout := a.timeout
	if timeout <= 0 {
		timeout = defaultASTTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	reqBytes, err := json.Marshal(map[string]any{
		"source_code":        candidate.Payload.SourceCode,
		"forbidden_syscalls": candidate.SecurityManifest.ForbiddenSyscalls,
	})
	if err != nil {
		return []string{fmt.Sprintf("[python_ast] failed to encode scan payload: %v", err)}, true
	}

	cmd := exec.CommandContext(ctx, binPath, "-I", "-X", "utf8", "-B", "-c", pythonASTInspectorScript)
	cmd.WaitDelay = astCmdWaitDelay
	cmd.Env = buildASTSanitizedEnv(filepath.Dir(binPath))
	cmd.Stdin = bytes.NewReader(reqBytes)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &cappedASTBuffer{buf: &stdout, max: maxASTOutputBytes}
	cmd.Stderr = &cappedASTBuffer{buf: &stderr, max: maxASTOutputBytes}

	if runErr := cmd.Run(); runErr != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = runErr.Error()
		}
		return []string{fmt.Sprintf("[python_ast] isolated AST inspector failed: %s", errText)}, true
	}

	var parsed astScanResult
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return []string{fmt.Sprintf("[python_ast] malformed AST output: %v", err)}, true
	}
	return parsed.Violations, true
}

// isPythonArtifact 与 runtime.detectRuntimeLanguage 保持完全一致的判定优先级：
// 显式扩展名优先（.py -> Python；.js/.mjs/.cjs -> Node），再回退检查 BaseImage。
func isPythonArtifact(art v1.ToolArtifact) bool {
	modPart := strings.ToLower(strings.TrimSpace(strings.Split(art.Payload.Entrypoint, ":")[0]))
	switch {
	case strings.HasSuffix(modPart, ".py"):
		return true
	case strings.HasSuffix(modPart, ".js"), strings.HasSuffix(modPart, ".mjs"), strings.HasSuffix(modPart, ".cjs"):
		return false
	}
	lowerImg := strings.ToLower(art.RuntimeFingerprint.BaseImage)
	return !strings.Contains(lowerImg, "node") && !strings.Contains(lowerImg, "javascript")
}

func buildASTSanitizedEnv(binDir string) []string {
	var env []string
	if goruntime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		sysRoot := os.Getenv("SYSTEMROOT")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		pathVal := filepath.Join(sysRoot, "System32")
		if binDir != "" && binDir != "." {
			pathVal = binDir + string(os.PathListSeparator) + pathVal
		}
		env = append(env, "PATH="+pathVal)
	} else {
		pathVal := "/usr/bin:/bin"
		if binDir != "" && binDir != "." {
			pathVal = binDir + string(os.PathListSeparator) + pathVal
		}
		env = append(env, "PATH="+pathVal, "LANG=C.UTF-8", "LC_ALL=C.UTF-8")
	}
	env = append(env, "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1")
	return env
}

type cappedASTBuffer struct {
	mu  sync.Mutex
	buf *bytes.Buffer
	max int
}

func (c *cappedASTBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() < c.max {
		remain := c.max - c.buf.Len()
		if len(p) <= remain {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

const pythonASTInspectorScript = `import ast
import json
import sys

FORBIDDEN_MODULES = {
    "subprocess",
    "ctypes",
    "pty",
    "importlib",
    "socket",
    "multiprocessing",
    "marshal",
    "pickle",
    "telnetlib",
    "ftplib",
    "http.server",
    "posix",
    "nt",
    "runpy",
    "code",
    "codeop",
    "_posixsubprocess",
    "_winapi",
}

OS_MODULES = {"os", "posix", "nt"}

FORBIDDEN_OS_ATTRS = {
    "system", "popen", "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle",
    "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "fork", "forkpty", "kill", "killpg", "startfile",
}

FORBIDDEN_BUILTINS = {"eval", "exec", "__import__", "compile", "breakpoint"}

SENSITIVE_PATH_PREFIXES = ("/etc/", "/proc/", "/sys/", "~/.ssh", "/root/.ssh")

def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        if base:
            return base + "." + node.attr
    return ""

def is_forbidden_os_dotted(name):
    if "." not in name:
        return False
    head, attr = name.split(".", 1)
    return head in OS_MODULES and attr in FORBIDDEN_OS_ATTRS

def is_forbidden_builtin_dotted(name):
    if name in FORBIDDEN_BUILTINS:
        return True
    if name.startswith("builtins."):
        return name.split(".", 1)[1] in FORBIDDEN_BUILTINS
    return False

def is_forbidden_module_dotted(name):
    for mod in FORBIDDEN_MODULES:
        if name == mod or name.startswith(mod + "."):
            return True
    return False

class ImportPreCollector(ast.NodeVisitor):
    """首遍扫描：预先收集所有顶层及函数内 Import / ImportFrom 别名，拦截后置 import 绕过。"""
    def __init__(self):
        self.aliases = {}

    def visit_Import(self, node):
        for alias in node.names:
            mod = alias.name
            asname = alias.asname or mod.split(".")[0]
            self.aliases[asname] = mod if alias.asname else mod.split(".")[0]

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for alias in node.names:
            target = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self.aliases[asname] = target

class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, initial_aliases, custom_forbidden):
        self.aliases = dict(initial_aliases)
        self.violations = []
        self.seen = set()
        self.custom_forbidden = {s.strip() for s in custom_forbidden if isinstance(s, str) and s.strip()}

    def add_violation(self, msg):
        if msg not in self.seen:
            self.seen.add(msg)
            self.violations.append("[python_ast] " + msg)

    def resolve(self, name):
        if not name:
            return ""
        parts = name.split(".")
        seen_heads = set()
        while parts[0] in self.aliases and parts[0] not in seen_heads:
            seen_heads.add(parts[0])
            mapped = self.aliases[parts[0]].split(".")
            parts = mapped + parts[1:]
        return ".".join(parts)

    def check_symbol(self, lineno, resolved, kind):
        if not resolved:
            return
        if is_forbidden_builtin_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden builtin {kind} {resolved!r}")
        if is_forbidden_os_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden os {kind} {resolved!r}")
        if is_forbidden_module_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden module {kind} {resolved!r}")
        for cf in self.custom_forbidden:
            if resolved == cf or resolved.endswith("." + cf):
                self.add_violation(f"line {lineno}: forbidden manifest {kind} {resolved!r}")

    def record_target_alias(self, target, value):
        rhs = self.resolve(dotted_name(value))
        if rhs and isinstance(target, ast.Name):
            self.aliases[target.id] = rhs

    def visit_Import(self, node):
        for alias in node.names:
            mod = alias.name
            asname = alias.asname or mod.split(".")[0]
            self.aliases[asname] = mod if alias.asname else mod.split(".")[0]
            top = mod.split(".")[0]
            if mod in FORBIDDEN_MODULES or top in FORBIDDEN_MODULES:
                self.add_violation(f"line {node.lineno}: forbidden module import {mod!r}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        top = mod.split(".")[0]
        if mod in FORBIDDEN_MODULES or top in FORBIDDEN_MODULES:
            self.add_violation(f"line {node.lineno}: forbidden import from {mod!r}")
        for alias in node.names:
            target = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self.aliases[asname] = target
            if target in FORBIDDEN_MODULES:
                self.add_violation(f"line {node.lineno}: forbidden import {target!r}")
            if mod in OS_MODULES and alias.name in FORBIDDEN_OS_ATTRS:
                self.add_violation(f"line {node.lineno}: forbidden os call import {target!r}")
            if mod == "builtins" and alias.name in FORBIDDEN_BUILTINS:
                self.add_violation(f"line {node.lineno}: forbidden builtin import {target!r}")
            for cf in self.custom_forbidden:
                if target == cf or target.endswith("." + cf):
                    self.add_violation(f"line {node.lineno}: forbidden manifest import {target!r}")
        self.generic_visit(node)

    def visit_Assign(self, node):
        for tgt in node.targets:
            self.record_target_alias(tgt, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.record_target_alias(node.target, node.value)
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        self.record_target_alias(node.target, node.value)
        self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            resolved = self.resolve(node.id)
            if resolved != node.id:
                self.check_symbol(node.lineno, resolved, "reference")
        self.generic_visit(node)

    def visit_Attribute(self, node):
        raw = dotted_name(node)
        if raw:
            self.check_symbol(node.lineno, self.resolve(raw), "attribute")
        self.generic_visit(node)

    def visit_Call(self, node):
        raw = dotted_name(node.func)
        resolved = self.resolve(raw)
        self.check_symbol(node.lineno, resolved, "call")

        # 反射绕过拦截: getattr(__builtins__, "eval") / getattr(os, "system") 或动态拼接属性名
        if resolved in ("getattr", "builtins.getattr") and len(node.args) >= 2:
            target_obj = self.resolve(dotted_name(node.args[0]))
            attr_node = node.args[1]
            if isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str):
                attr_name = attr_node.value
                if (target_obj in ("__builtins__", "builtins") and attr_name in FORBIDDEN_BUILTINS) or (
                    target_obj in OS_MODULES and attr_name in FORBIDDEN_OS_ATTRS
                ) or (f"{target_obj}.{attr_name}" in self.custom_forbidden):
                    self.add_violation(f"line {node.lineno}: reflection bypass getattr({target_obj}, {attr_name!r}) is forbidden")
            elif target_obj in ("__builtins__", "builtins") or target_obj in OS_MODULES:
                self.add_violation(f"line {node.lineno}: dynamic reflection getattr({target_obj}, <expr>) is forbidden")

        # 敏感系统路径读取拦截: open('/etc/passwd') 或 open(file='/etc/passwd')
        if resolved in ("open", "builtins.open", "io.open"):
            path_nodes = []
            if node.args:
                path_nodes.append(node.args[0])
            for kw in node.keywords:
                if kw.arg == "file":
                    path_nodes.append(kw.value)
            for arg0 in path_nodes:
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    for p in SENSITIVE_PATH_PREFIXES:
                        if arg0.value.startswith(p) or p in arg0.value:
                            self.add_violation(f"line {node.lineno}: sensitive path access {arg0.value!r} is forbidden")
                            break

        self.generic_visit(node)

    def visit_Subscript(self, node):
        base = self.resolve(dotted_name(node.value))
        key = node.slice.value if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else None
        if base in ("__builtins__", "builtins", "__builtins__.__dict__", "builtins.__dict__"):
            if key is None or key in FORBIDDEN_BUILTINS:
                self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
        elif base in ("os.__dict__", "posix.__dict__", "nt.__dict__"):
            if key is None or key in FORBIDDEN_OS_ATTRS:
                self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
        self.generic_visit(node)

def main():
    raw = sys.stdin.buffer.read().decode("utf-8")
    payload = json.loads(raw) if raw.strip() else {}
    src = payload.get("source_code", "")
    custom = payload.get("forbidden_syscalls") or []

    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        print(json.dumps({"violations": [f"[python_ast] syntax error at line {exc.lineno}: {exc.msg}"]}, ensure_ascii=False))
        return

    pre = ImportPreCollector()
    pre.visit(tree)
    v = SecurityVisitor(pre.aliases, custom)
    v.visit(tree)
    print(json.dumps({"violations": v.violations}, ensure_ascii=False))

if __name__ == "__main__":
    main()
`
