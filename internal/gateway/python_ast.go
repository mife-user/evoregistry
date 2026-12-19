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
    "ssl",
    "multiprocessing",
    "marshal",
    "pickle",
    "telnetlib",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "webbrowser",
    "shutil",
    "pathlib",
    "codecs",
    "asyncio",
    "operator",
    "fcntl",
    "resource",
    "signal",
    "tempfile",
    "http.server",
    "http.client",
    "urllib",
    "posix",
    "nt",
    "sys",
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
    "posix_spawn", "posix_spawnp", "fork", "forkpty", "kill", "killpg",
    "startfile", "open", "remove", "unlink", "rmdir", "rename", "chmod", "chown",
}

FORBIDDEN_BUILTINS = {
    "eval", "exec", "__import__", "compile", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "memoryview",
}

FORBIDDEN_DUNDER_ATTRS = {
    "__subclasses__", "__globals__", "__builtins__", "__dict__",
    "__getattribute__", "__import__", "__loader__", "__spec__",
    "__code__", "__closure__", "__bases__", "__mro__",
}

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

def is_dangerous_symbol(name, custom_forbidden):
    if not name:
        return False
    if is_forbidden_builtin_dotted(name) or is_forbidden_os_dotted(name) or is_forbidden_module_dotted(name):
        return True
    if name in OS_MODULES or name in ("builtins", "__builtins__", "io.FileIO"):
        return True
    for cf in custom_forbidden:
        if name == cf or name.endswith("." + cf):
            return True
    return False

class ImportPreCollector(ast.NodeVisitor):
    """首遍扫描：收集全部导入别名集合（采用集合保守合并，防止死代码 if False: import math as o 覆写危险别名）。"""
    def __init__(self):
        self.aliases = {}

    def _add(self, asname, target):
        self.aliases.setdefault(asname, set()).add(target)

    def visit_Import(self, node):
        for alias in node.names:
            mod = alias.name
            asname = alias.asname or mod.split(".")[0]
            self._add(asname, mod if alias.asname else mod.split(".")[0])

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for alias in node.names:
            target = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self._add(asname, target)

class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, initial_aliases, custom_forbidden):
        self.aliases = {k: set(v) for k, v in initial_aliases.items()}
        self.violations = []
        self.seen = set()
        self.custom_forbidden = {s.strip() for s in custom_forbidden if isinstance(s, str) and s.strip()}

    def add_violation(self, msg):
        if msg not in self.seen:
            self.seen.add(msg)
            self.violations.append("[python_ast] " + msg)

    def _bind_alias(self, name, target):
        if name and target:
            self.aliases.setdefault(name, set()).add(target)

    def resolve_all(self, name):
        """保守展开所有可能的别名目标集合，避免死代码分支遮蔽真实危险引用。"""
        if not name:
            return set()
        results = set()
        work = [(name, frozenset())]
        while work and len(results) < 32:
            cur, visited = work.pop()
            results.add(cur)
            parts = cur.split(".")
            head = parts[0]
            if head in self.aliases and head not in visited:
                next_visited = visited | {head}
                for mapped in self.aliases[head]:
                    expanded = mapped + ("." + ".".join(parts[1:]) if len(parts) > 1 else "")
                    if expanded != cur:
                        work.append((expanded, next_visited))
        return results

    def check_symbol(self, lineno, resolved, kind):
        if not resolved:
            return
        if is_forbidden_builtin_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden builtin {kind} {resolved!r}")
        if is_forbidden_os_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden os {kind} {resolved!r}")
        if is_forbidden_module_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden module {kind} {resolved!r}")
        if resolved == "io.FileIO":
            self.add_violation(f"line {lineno}: forbidden low-level file {kind} {resolved!r}")
        for cf in self.custom_forbidden:
            if resolved == cf or resolved.endswith("." + cf):
                self.add_violation(f"line {lineno}: forbidden manifest {kind} {resolved!r}")

    def check_all_targets(self, lineno, raw, kind):
        for resolved in self.resolve_all(raw):
            self.check_symbol(lineno, resolved, kind)

    def record_target_alias(self, target, value):
        if not isinstance(target, ast.Name):
            return
        raw = dotted_name(value)
        if not raw:
            return
        for rhs in self.resolve_all(raw):
            self._bind_alias(target.id, rhs)

    def visit_Import(self, node):
        for alias in node.names:
            mod = alias.name
            asname = alias.asname or mod.split(".")[0]
            self._bind_alias(asname, mod if alias.asname else mod.split(".")[0])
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
            if alias.name == "*":
                if not mod or mod in OS_MODULES or mod in ("builtins", "io") or mod in FORBIDDEN_MODULES or top in FORBIDDEN_MODULES:
                    self.add_violation(f"line {node.lineno}: wildcard import from {mod or '<relative>'!r} is forbidden")
                continue
            target = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self._bind_alias(asname, target)
            if target in FORBIDDEN_MODULES or target == "io.FileIO":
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
            # 无条件校验裸内建危险符号（拦截 [eval][0](...) / {"e": eval}["e"](...) / fn = eval）
            self.check_all_targets(node.lineno, node.id, "reference")
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr in FORBIDDEN_DUNDER_ATTRS:
            self.add_violation(f"line {node.lineno}: forbidden reflection attribute {node.attr!r}")
        raw = dotted_name(node)
        if raw:
            self.check_all_targets(node.lineno, raw, "attribute")
        self.generic_visit(node)

    def visit_Call(self, node):
        raw = dotted_name(node.func)
        resolved_set = self.resolve_all(raw)
        for resolved in resolved_set:
            self.check_symbol(node.lineno, resolved, "call")

            # 敏感系统路径与动态/写入 open() 拦截
            if resolved in ("open", "builtins.open", "io.open"):
                path_node = None
                if node.args:
                    path_node = node.args[0]
                else:
                    for kw in node.keywords:
                        if kw.arg == "file":
                            path_node = kw.value
                            break
                if path_node is None or not (isinstance(path_node, ast.Constant) and isinstance(path_node.value, str)):
                    self.add_violation(f"line {node.lineno}: dynamic path in open() is forbidden")
                else:
                    for p in SENSITIVE_PATH_PREFIXES:
                        if path_node.value.startswith(p) or p in path_node.value:
                            self.add_violation(f"line {node.lineno}: sensitive path access {path_node.value!r} is forbidden")
                            break
                mode_node = None
                if len(node.args) >= 2:
                    mode_node = node.args[1]
                else:
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_node = kw.value
                            break
                if mode_node is not None:
                    if not (isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str)):
                        self.add_violation(f"line {node.lineno}: dynamic mode in open() is forbidden")
                    elif any(ch in mode_node.value for ch in ("w", "a", "x", "+")):
                        self.add_violation(f"line {node.lineno}: write mode {mode_node.value!r} in open() is forbidden")

        self.generic_visit(node)

    def visit_Subscript(self, node):
        base_set = self.resolve_all(dotted_name(node.value))
        key = node.slice.value if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else None
        for base in base_set:
            if base in ("__builtins__", "builtins", "__builtins__.__dict__", "builtins.__dict__"):
                if key is None or key in FORBIDDEN_BUILTINS:
                    self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
            elif base in ("os.__dict__", "posix.__dict__", "nt.__dict__"):
                if key is None or key in FORBIDDEN_OS_ATTRS:
                    self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
            elif base == "sys.modules":
                self.add_violation(f"line {node.lineno}: sys.modules[{key!r}] access is forbidden")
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
