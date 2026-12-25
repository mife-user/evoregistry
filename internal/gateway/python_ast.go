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

	"github.com/evoregistry/evoregistry/internal/fssec"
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
		"has_egress":         len(candidate.SecurityManifest.EgressAllowlist) > 0,
		"has_fs_allowlist":   len(candidate.SecurityManifest.FSAllowlist) > 0,
		"has_fs_write":       fssec.HasWrite(candidate.SecurityManifest.FSAllowlist),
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
from collections import deque
import json
import sys

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_ALIAS_RESULTS = 64

# 严格标准库模块白名单（仅允许纯计算/数据解析库，彻底封堵 os/sys/io/_io/glob/tarfile/zipfile 等重导出与反射面）
ALLOWED_MODULES = {
    "json", "math", "decimal", "fractions", "numbers",
    "datetime", "time", "calendar", "re", "string",
    "collections", "itertools", "functools", "statistics",
    "typing", "dataclasses", "enum", "copy", "hashlib",
    "hmac", "base64", "binascii", "csv", "html", "uuid",
    "bisect", "heapq", "array", "textwrap", "unicodedata",
    "urllib.parse", "urllib.error",
}

# 当且仅当 SecurityManifest.EgressAllowlist 非空（受 L2 透明代理保护）时允许的 HTTP 客户端模块
ALLOWED_EGRESS_MODULES = {"urllib.request", "http.client"}

# 当且仅当 SecurityManifest.FSAllowlist 非空（受 evoreg_fs 与运行时守卫保护）时允许的受控路径模块
ALLOWED_FS_MODULES = {"evoreg_fs", "posixpath", "ntpath"}

FORBIDDEN_URLLIB_ATTRS = {"ProxyHandler", "build_opener", "install_opener"}

FORBIDDEN_BUILTINS = {
    "eval", "exec", "__import__", "compile", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr",
    "memoryview", "type", "object",
}

FORBIDDEN_DUNDER_ATTRS = {
    "__subclasses__", "__globals__", "__builtins__", "__dict__",
    "__getattribute__", "__setattr__", "__delattr__", "__import__",
    "__loader__", "__spec__", "__code__", "__closure__",
    "__class__", "__base__", "__bases__", "__mro__",
    "__traceback__", "tb_frame", "tb_next",
    "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code",
    "f_builtins", "f_globals", "f_back", "f_locals", "f_code",
    "__func__", "__self__", "im_func", "im_self",
}

SENSITIVE_PATH_FRAGMENTS = (
    "/etc/", "/proc/", "/sys/", "/.ssh", "~/.ssh", "/root/.ssh",
    "/.aws", "~/.aws", ".env", "/var/run/docker.sock", "/dev/mem",
)

def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        if base:
            return base + "." + node.attr
    return ""

def is_allowed_module(name, has_egress, has_fs=False):
    if not name:
        return False
    allowed = set(ALLOWED_MODULES)
    if has_egress:
        allowed |= ALLOWED_EGRESS_MODULES
    if has_fs:
        allowed |= ALLOWED_FS_MODULES
    if name in allowed:
        return True
    for mod in allowed:
        if name.startswith(mod + "."):
            return True
    return False

def is_forbidden_builtin_dotted(name):
    if name in FORBIDDEN_BUILTINS:
        return True
    if name.startswith("builtins."):
        return name.split(".", 1)[1] in FORBIDDEN_BUILTINS
    return False

class ImportPreCollector(ast.NodeVisitor):
    """首遍扫描：收集全部导入别名集合（集合保守合并，防止死代码分支覆写危险别名）。"""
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
    def __init__(self, initial_aliases, custom_forbidden, has_egress, has_fs=False, has_fs_write=False):
        self.aliases = {k: set(v) for k, v in initial_aliases.items()}
        self.violations = []
        self.seen = set()
        self.has_egress = bool(has_egress)
        self.has_fs = bool(has_fs)
        self.has_fs_write = bool(has_fs_write)
        self.custom_forbidden = {s.strip() for s in custom_forbidden if isinstance(s, str) and s.strip()}

    def add_violation(self, msg):
        if msg not in self.seen:
            self.seen.add(msg)
            self.violations.append("[python_ast] " + msg)

    def _bind_alias(self, name, target):
        if name and target:
            self.aliases.setdefault(name, set()).add(target)

    def resolve_all(self, lineno, name):
        """BFS 保守展开所有别名目标；一旦超出预算上限立即 Fail-Closed 报错，杜绝静默截断绕过。"""
        if not name:
            return set()
        results = set()
        q = deque([(name, frozenset())])
        while q:
            cur, visited = q.popleft()
            if cur in results:
                continue
            results.add(cur)
            if len(results) > MAX_ALIAS_RESULTS:
                self.add_violation(f"line {lineno}: alias resolution budget exceeded (fail-closed)")
                return results
            parts = cur.split(".")
            head = parts[0]
            if head in self.aliases and head not in visited:
                next_visited = visited | {head}
                for mapped in self.aliases[head]:
                    expanded = mapped + ("." + ".".join(parts[1:]) if len(parts) > 1 else "")
                    if expanded not in results:
                        q.append((expanded, next_visited))
        return results

    def check_symbol(self, lineno, resolved, kind):
        if not resolved:
            return
        if is_forbidden_builtin_dotted(resolved):
            self.add_violation(f"line {lineno}: forbidden builtin {kind} {resolved!r}")
        if resolved.startswith("urllib.request.") and resolved.split(".")[-1] in FORBIDDEN_URLLIB_ATTRS:
            self.add_violation(f"line {lineno}: forbidden proxy override {resolved!r}")
        if resolved in ("io.FileIO", "io.open_code", "_io.FileIO", "_io.open_code"):
            self.add_violation(f"line {lineno}: forbidden low-level file {kind} {resolved!r}")
        for cf in self.custom_forbidden:
            if resolved == cf or resolved.endswith("." + cf):
                self.add_violation(f"line {lineno}: forbidden manifest {kind} {resolved!r}")

    def check_all_targets(self, lineno, raw, kind):
        for resolved in self.resolve_all(lineno, raw):
            self.check_symbol(lineno, resolved, kind)

    def record_target_alias(self, lineno, target, value):
        if not isinstance(target, ast.Name):
            return
        raw = dotted_name(value)
        if not raw:
            return
        for rhs in self.resolve_all(lineno, raw):
            self._bind_alias(target.id, rhs)

    def visit_Import(self, node):
        for alias in node.names:
            mod = alias.name
            asname = alias.asname or mod.split(".")[0]
            self._bind_alias(asname, mod if alias.asname else mod.split(".")[0])
            if not is_allowed_module(mod, self.has_egress, self.has_fs):
                self.add_violation(f"line {node.lineno}: forbidden module import {mod!r} (not in allowlist)")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        if node.level and node.level > 0:
            self.add_violation(f"line {node.lineno}: relative import is forbidden")
        for alias in node.names:
            if alias.name == "*":
                self.add_violation(f"line {node.lineno}: wildcard import from {mod or '<relative>'!r} is forbidden")
                continue
            target = f"{mod}.{alias.name}" if mod else alias.name
            asname = alias.asname or alias.name
            self._bind_alias(asname, target)
            if not is_allowed_module(mod, self.has_egress, self.has_fs) and not is_allowed_module(target, self.has_egress, self.has_fs):
                self.add_violation(f"line {node.lineno}: forbidden import from {mod!r} ({target!r} not in allowlist)")
            if mod == "urllib.request" and alias.name in FORBIDDEN_URLLIB_ATTRS:
                self.add_violation(f"line {node.lineno}: forbidden proxy override import {target!r}")
            if mod == "builtins" and alias.name in FORBIDDEN_BUILTINS:
                self.add_violation(f"line {node.lineno}: forbidden builtin import {target!r}")
            for cf in self.custom_forbidden:
                if target == cf or target.endswith("." + cf):
                    self.add_violation(f"line {node.lineno}: forbidden manifest import {target!r}")
        self.generic_visit(node)

    def visit_Assign(self, node):
        for tgt in node.targets:
            self.record_target_alias(node.lineno, tgt, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.record_target_alias(node.lineno, node.target, node.value)
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        self.record_target_alias(node.lineno, node.target, node.value)
        self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.check_all_targets(node.lineno, node.id, "reference")
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr in FORBIDDEN_DUNDER_ATTRS:
            self.add_violation(f"line {node.lineno}: forbidden reflection/frame attribute {node.attr!r}")
        raw = dotted_name(node)
        if raw:
            self.check_all_targets(node.lineno, raw, "attribute")
        self.generic_visit(node)

    def visit_Call(self, node):
        raw = dotted_name(node.func)
        resolved_set = self.resolve_all(node.lineno, raw)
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
                    if not self.has_fs:
                        self.add_violation(f"line {node.lineno}: dynamic path in open() is forbidden")
                else:
                    norm_path = path_node.value.replace("\\", "/").lower()
                    for p in SENSITIVE_PATH_FRAGMENTS:
                        if p in norm_path:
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
                        if not self.has_fs_write:
                            self.add_violation(f"line {node.lineno}: dynamic mode in open() is forbidden")
                    elif any(ch in mode_node.value for ch in ("w", "a", "x", "+")):
                        if not self.has_fs_write:
                            self.add_violation(f"line {node.lineno}: write mode {mode_node.value!r} in open() is forbidden")

        self.generic_visit(node)

    def visit_Subscript(self, node):
        base_set = self.resolve_all(node.lineno, dotted_name(node.value))
        key = node.slice.value if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else None
        for base in base_set:
            if base in ("__builtins__", "builtins", "__builtins__.__dict__", "builtins.__dict__"):
                if key is None or key in FORBIDDEN_BUILTINS:
                    self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
            elif base in ("os.__dict__", "posix.__dict__", "nt.__dict__"):
                self.add_violation(f"line {node.lineno}: {base}[{key!r}] lookup is forbidden")
            elif base == "sys.modules":
                self.add_violation(f"line {node.lineno}: sys.modules[{key!r}] access is forbidden")
        self.generic_visit(node)

def main():
    raw_bytes = sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1)
    if len(raw_bytes) > MAX_SOURCE_BYTES:
        print(json.dumps({"violations": ["[python_ast] source payload exceeds maximum allowed size"]}, ensure_ascii=False))
        return
    raw = raw_bytes.decode("utf-8")
    payload = json.loads(raw) if raw.strip() else {}
    src = payload.get("source_code", "")
    custom = payload.get("forbidden_syscalls") or []
    has_egress = payload.get("has_egress", False)
    has_fs = payload.get("has_fs_allowlist", False)
    has_fs_write = payload.get("has_fs_write", False)

    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        print(json.dumps({"violations": [f"[python_ast] syntax error at line {exc.lineno}: {exc.msg}"]}, ensure_ascii=False))
        return

    pre = ImportPreCollector()
    pre.visit(tree)
    v = SecurityVisitor(pre.aliases, custom, has_egress, has_fs, has_fs_write)
    v.visit(tree)
    print(json.dumps({"violations": v.violations}, ensure_ascii=False))

if __name__ == "__main__":
    main()
`
