package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultSubprocessTimeout  = 5 * time.Second
	defaultMaxOutputBytes     = 64 * 1024
	binaryProbeTimeout        = 2 * time.Second
	subprocessWaitDelay       = 500 * time.Millisecond
	resultFileName            = "_evoreg_result.json"
	pythonHarnessFileName     = "_evoreg_harness.py"
	nodeHarnessFileName       = "_evoreg_harness.js"
)

var identPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// EgressSummary 汇总单次受控执行期间出向代理捕获的外部 HTTP 交互或违规阻断信息。
type EgressSummary struct {
	LastExchange *v1.HTTPExchange
	BlockedError string
}

// EgressSession 表示为单次工具执行分配的隔离出向代理会话。
type EgressSession struct {
	ProxyURL string
	NoProxy  string
	Finish   func() EgressSummary
}

// EgressHook 为 SubprocessExecutor 提供可插拔的运行时 L2 透明出向代理衔接能力。
type EgressHook interface {
	Prepare(artifact v1.ToolArtifact, replayVCR bool) (*EgressSession, error)
}

// SubprocessConfig 配置跨平台 Python / Node.js 受限子进程执行器。
type SubprocessConfig struct {
	PythonBin      string
	NodeBin        string
	DefaultTimeout time.Duration
	MaxOutputBytes int
	AllowedEnvKeys []string
	Egress         EgressHook
	ReplayVCR      bool
	WorkBaseDir    string
}

// SubprocessExecutor 是基于隔离临时目录、白名单环境变量与强超时回收的 Tier 0 真实子进程执行器。
type SubprocessExecutor struct {
	cfg SubprocessConfig
}

// NewSubprocessExecutor 创建真实子进程执行器并填充安全默认参数。
func NewSubprocessExecutor(cfg SubprocessConfig) *SubprocessExecutor {
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = defaultSubprocessTimeout
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}
	return &SubprocessExecutor{cfg: cfg}
}

// WithReplayVCR 派生一个仅切换 VCR 回放标志的执行器副本（用于沙盒与生产复用同一运行时能力）。
func (e *SubprocessExecutor) WithReplayVCR(replay bool) *SubprocessExecutor {
	cp := e.cfg
	cp.ReplayVCR = replay
	return NewSubprocessExecutor(cp)
}

var (
	pythonCacheMu sync.Mutex
	pythonCached  string
	nodeCacheMu   sync.Mutex
	nodeCached    string
)

// FindPythonBinary 探测并验证可用的 Python 解释器（规避 Windows Store 占位符陷阱）。
func FindPythonBinary() (string, error) {
	pythonCacheMu.Lock()
	defer pythonCacheMu.Unlock()
	if pythonCached != "" {
		if _, err := os.Stat(pythonCached); err == nil {
			return pythonCached, nil
		}
		pythonCached = ""
	}

	candidates := []string{"python3", "python"}
	if goruntime.GOOS == "windows" {
		candidates = []string{"python", "python3"}
	}
	for _, name := range candidates {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if probeBinary(path, "-I", "-c", "import sys; print(sys.version_info[0])") {
			pythonCached = path
			return path, nil
		}
	}
	return "", errors.New("no working python interpreter found in PATH")
}

// FindNodeBinary 探测并验证可用的 Node.js 解释器。
func FindNodeBinary() (string, error) {
	nodeCacheMu.Lock()
	defer nodeCacheMu.Unlock()
	if nodeCached != "" {
		if _, err := os.Stat(nodeCached); err == nil {
			return nodeCached, nil
		}
		nodeCached = ""
	}

	candidates := []string{"node", "nodejs"}
	if goruntime.GOOS == "windows" {
		candidates = []string{"node"}
	}
	for _, name := range candidates {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if probeBinary(path, "-e", "console.log(process.version)") {
			nodeCached = path
			return path, nil
		}
	}
	return "", errors.New("no working node interpreter found in PATH")
}

func probeBinary(bin string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), binaryProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = subprocessWaitDelay
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return false
	}
	return strings.TrimSpace(out.String()) != ""
}

// Execute 在隔离临时目录中拉起真实 Python / Node.js 子进程执行工具代码。
func (e *SubprocessExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	modName, funcName, extHint, err := parseEntrypoint(artifact.Payload.Entrypoint)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidEntrypoint",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	lang := detectRuntimeLanguage(artifact.RuntimeFingerprint.BaseImage, artifact.Payload.Entrypoint, extHint)
	binPath, err := e.resolveBinary(lang)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "RuntimeUnavailable",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	if e.cfg.WorkBaseDir != "" {
		if err := os.MkdirAll(e.cfg.WorkBaseDir, 0o700); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "SandboxSetupError",
				ErrorMessage: fmt.Sprintf("create work base dir: %v", err),
				DurationMS:   MeasureExecution(start),
			}
		}
	}

	tmpDir, err := os.MkdirTemp(e.cfg.WorkBaseDir, "evoreg-run-*")
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create temp dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	defer os.RemoveAll(tmpDir)

	var egressSess *EgressSession
	if e.cfg.Egress != nil {
		sess, err := e.cfg.Egress.Prepare(artifact, e.cfg.ReplayVCR)
		if err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "EgressSetupError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		egressSess = sess
	}

	userFile, harnessFile, args, err := prepareRuntimeFiles(tmpDir, lang, modName, funcName, artifact.Payload.SourceCode)
	if err != nil {
		if egressSess != nil && egressSess.Finish != nil {
			_ = egressSess.Finish()
		}
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}
	_ = userFile
	_ = harnessFile

	timeout := e.cfg.DefaultTimeout
	if artifact.RuntimeFingerprint.TimeoutMS > 0 {
		timeout = time.Duration(artifact.RuntimeFingerprint.TimeoutMS) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = tmpDir
	cmd.WaitDelay = subprocessWaitDelay
	cmd.Env = e.buildSanitizedEnv(tmpDir, filepath.Dir(binPath), egressSess)

	if input == nil {
		input = map[string]any{}
	}
	inBytes, err := json.Marshal(input)
	if err != nil {
		if egressSess != nil && egressSess.Finish != nil {
			_ = egressSess.Finish()
		}
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidInput",
			ErrorMessage: fmt.Sprintf("marshal input payload: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	cmd.Stdin = bytes.NewReader(inBytes)

	stdoutBuf := newLimitedBuffer(e.cfg.MaxOutputBytes)
	stderrBuf := newLimitedBuffer(e.cfg.MaxOutputBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	durationMS := MeasureExecution(start)

	var egressSummary EgressSummary
	if egressSess != nil && egressSess.Finish != nil {
		egressSummary = egressSess.Finish()
	}

	// 强安全门禁：即使脚本在内部 try/except 吞掉了 403 响应，只要代理记录到越权阻断即判定执行失败。
	if egressSummary.BlockedError != "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressPolicyViolation",
			ErrorMessage: egressSummary.BlockedError,
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: egressSummary.LastExchange,
		}
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "TimeoutError",
			ErrorMessage: fmt.Sprintf("execution exceeded timeout %s", timeout),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: egressSummary.LastExchange,
		}
	}
	if errors.Is(runCtx.Err(), context.Canceled) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: runCtx.Err().Error(),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: egressSummary.LastExchange,
		}
	}

	resPath := filepath.Join(tmpDir, resultFileName)
	rawRes, readErr := os.ReadFile(resPath)
	if readErr == nil && len(rawRes) > 0 {
		var parsed harnessResult
		if jsonErr := json.Unmarshal(rawRes, &parsed); jsonErr == nil {
			if parsed.Success {
				return ExecutionResult{
					Success:      true,
					Output:       parsed.Output,
					DurationMS:   durationMS,
					HTTPExchange: egressSummary.LastExchange,
				}
			}
			stack := parsed.StackTrace
			if stack == "" {
				stack = strings.TrimSpace(stderrBuf.String())
			}
			errType := parsed.ErrorType
			if errType == "" {
				errType = "RuntimeError"
			}
			return ExecutionResult{
				Success:      false,
				ErrorType:    errType,
				ErrorMessage: parsed.ErrorMessage,
				StackTrace:   stack,
				DurationMS:   durationMS,
				HTTPExchange: egressSummary.LastExchange,
			}
		}
	}

	// Harness 未能落盘结构化结果（例如语法错误在加载前或进程被外部信号终止）
	errMsg := "subprocess failed without structured output"
	if runErr != nil {
		errMsg = runErr.Error()
	}
	stderrText := strings.TrimSpace(stderrBuf.String())
	if stderrText != "" {
		errMsg = stderrText
	}
	return ExecutionResult{
		Success:      false,
		ErrorType:    "SubprocessError",
		ErrorMessage: errMsg,
		StackTrace:   stderrText,
		DurationMS:   durationMS,
		HTTPExchange: egressSummary.LastExchange,
	}
}

func (e *SubprocessExecutor) resolveBinary(lang string) (string, error) {
	if lang == "node" {
		if e.cfg.NodeBin != "" {
			return e.cfg.NodeBin, nil
		}
		return FindNodeBinary()
	}
	if e.cfg.PythonBin != "" {
		return e.cfg.PythonBin, nil
	}
	return FindPythonBinary()
}

func (e *SubprocessExecutor) buildSanitizedEnv(tmpDir, binDir string, sess *EgressSession) []string {
	envMap := make(map[string]string)

	if goruntime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				envMap[k] = v
			}
		}
		sysRoot := envMap["SYSTEMROOT"]
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		pathParts := []string{}
		if binDir != "" {
			pathParts = append(pathParts, binDir)
		}
		pathParts = append(pathParts, filepath.Join(sysRoot, "System32"))
		envMap["PATH"] = strings.Join(pathParts, string(os.PathListSeparator))
	} else {
		pathParts := []string{"/usr/bin", "/bin"}
		if binDir != "" {
			pathParts = append(pathParts, binDir)
		}
		envMap["PATH"] = strings.Join(pathParts, string(os.PathListSeparator))
		envMap["LANG"] = "C.UTF-8"
		envMap["LC_ALL"] = "C.UTF-8"
	}

	// 允许列表显式指定的额外键（不得覆盖隔离目录/代理/解释器安全变量）
	for _, k := range e.cfg.AllowedEnvKeys {
		k = strings.TrimSpace(k)
		if k == "" || isReservedEnvKey(k) {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			envMap[k] = v
		}
	}

	// 强制隔离用户目录与临时目录
	envMap["HOME"] = tmpDir
	envMap["USERPROFILE"] = tmpDir
	envMap["TMPDIR"] = tmpDir
	envMap["TEMP"] = tmpDir
	envMap["TMP"] = tmpDir

	// 解释器硬化标志
	envMap["PYTHONDONTWRITEBYTECODE"] = "1"
	envMap["PYTHONNOUSERSITE"] = "1"
	envMap["PYTHONUTF8"] = "1"
	envMap["NODE_DISABLE_COLORS"] = "1"

	if sess != nil && sess.ProxyURL != "" {
		envMap["HTTP_PROXY"] = sess.ProxyURL
		envMap["HTTPS_PROXY"] = sess.ProxyURL
		envMap["http_proxy"] = sess.ProxyURL
		envMap["https_proxy"] = sess.ProxyURL
		envMap["NO_PROXY"] = sess.NoProxy
		envMap["no_proxy"] = sess.NoProxy
	}

	env := make([]string, 0, len(envMap))
	for k, v := range envMap {
		env = append(env, k+"="+v)
	}
	return env
}

func isReservedEnvKey(k string) bool {
	switch strings.ToUpper(k) {
	case "PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE", "PYTHONUTF8", "PYTHONPATH", "NODE_OPTIONS":
		return true
	default:
		return false
	}
}

func parseEntrypoint(ep string) (modName, funcName, extHint string, err error) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "main", "execute", "", nil
	}
	parts := strings.Split(ep, ":")
	if len(parts) > 2 {
		return "", "", "", fmt.Errorf("invalid entrypoint %q: expected module:func", ep)
	}
	rawMod := strings.TrimSpace(parts[0])
	funcName = "execute"
	if len(parts) == 2 {
		funcName = strings.TrimSpace(parts[1])
	}

	for _, suffix := range []string{".py", ".mjs", ".js", ".cjs"} {
		if strings.HasSuffix(strings.ToLower(rawMod), suffix) {
			extHint = suffix
			rawMod = rawMod[:len(rawMod)-len(suffix)]
			break
		}
	}

	if !identPattern.MatchString(rawMod) {
		return "", "", "", fmt.Errorf("invalid entrypoint module %q", parts[0])
	}
	if !identPattern.MatchString(funcName) {
		return "", "", "", fmt.Errorf("invalid entrypoint function %q", funcName)
	}
	return rawMod, funcName, extHint, nil
}

func detectRuntimeLanguage(baseImage, entrypoint, extHint string) string {
	lowerImg := strings.ToLower(baseImage)
	lowerEP := strings.ToLower(entrypoint)
	if extHint == ".js" || extHint == ".mjs" || extHint == ".cjs" ||
		strings.Contains(lowerImg, "node") || strings.Contains(lowerImg, "javascript") ||
		strings.HasSuffix(lowerEP, ".js") || strings.HasSuffix(lowerEP, ".mjs") {
		return "node"
	}
	return "python"
}

func prepareRuntimeFiles(tmpDir, lang, modName, funcName, sourceCode string) (userFile, harnessFile string, args []string, err error) {
	resPath := filepath.Join(tmpDir, resultFileName)
	if lang == "node" {
		ext := ".js"
		userFile = filepath.Join(tmpDir, modName+ext)
		harnessFile = filepath.Join(tmpDir, nodeHarnessFileName)
		if err := os.WriteFile(userFile, []byte(sourceCode), 0o600); err != nil {
			return "", "", nil, fmt.Errorf("write node module: %w", err)
		}
		if err := os.WriteFile(harnessFile, []byte(nodeHarnessScript), 0o600); err != nil {
			return "", "", nil, fmt.Errorf("write node harness: %w", err)
		}
		return userFile, harnessFile, []string{harnessFile, userFile, funcName, resPath}, nil
	}

	userFile = filepath.Join(tmpDir, modName+".py")
	harnessFile = filepath.Join(tmpDir, pythonHarnessFileName)
	if err := os.WriteFile(userFile, []byte(sourceCode), 0o600); err != nil {
		return "", "", nil, fmt.Errorf("write python module: %w", err)
	}
	if err := os.WriteFile(harnessFile, []byte(pythonHarnessScript), 0o600); err != nil {
		return "", "", nil, fmt.Errorf("write python harness: %w", err)
	}
	return userFile, harnessFile, []string{"-I", "-B", harnessFile, userFile, funcName, resPath}, nil
}

type harnessResult struct {
	Success      bool           `json:"success"`
	Output       map[string]any `json:"output,omitempty"`
	ErrorType    string         `json:"error_type,omitempty"`
	ErrorMessage string         `json:"error_message,omitempty"`
	StackTrace   string         `json:"stack_trace,omitempty"`
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return &limitedBuffer{maxBytes: maxBytes}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	remain := b.maxBytes - b.buf.Len()
	if remain <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > remain {
		b.buf.Write(p[:remain])
		b.truncated = true
		return origLen, nil
	}
	b.buf.Write(p)
	return origLen, nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return b.buf.String() + "\n...[output truncated]"
	}
	return b.buf.String()
}

const pythonHarnessScript = `import asyncio
import importlib.util
import inspect
import json
import os
import sys
import traceback

def write_result(path, payload):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)

def main():
    user_file = sys.argv[1]
    func_name = sys.argv[2]
    result_file = sys.argv[3]
    try:
        raw_in = sys.stdin.read()
        params = json.loads(raw_in) if raw_in.strip() else {}
        if not isinstance(params, dict):
            raise TypeError("input payload must be a JSON object")

        user_dir = os.path.dirname(os.path.abspath(user_file))
        if user_dir not in sys.path:
            sys.path.insert(0, user_dir)

        spec = importlib.util.spec_from_file_location("evoreg_user_tool", user_file)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load module from {user_file}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        fn = getattr(mod, func_name, None)
        if not callable(fn):
            raise AttributeError(f"entrypoint function {func_name!r} not found or not callable")

        out = fn(params)
        if inspect.iscoroutine(out):
            out = asyncio.run(out)
        if not isinstance(out, dict):
            raise TypeError(f"tool output must be a dict, got {type(out).__name__}")

        write_result(result_file, {"success": True, "output": out})
    except Exception as exc:
        write_result(result_file, {
            "success": False,
            "error_type": type(exc).__name__,
            "error_message": str(exc),
            "stack_trace": traceback.format_exc(),
        })
        sys.exit(1)

if __name__ == "__main__":
    main()
`

const nodeHarnessScript = `const fs = require("fs");
const path = require("path");

function writeResult(resultPath, payload) {
  fs.writeFileSync(resultPath, JSON.stringify(payload), "utf8");
}

async function main() {
  const userFile = sysArg(2);
  const funcName = sysArg(3);
  const resultFile = sysArg(4);
  try {
    const rawIn = fs.readFileSync(0, "utf8");
    const params = rawIn.trim() ? JSON.parse(rawIn) : {};
    if (params === null || typeof params !== "object" || Array.isArray(params)) {
      throw new TypeError("input payload must be a JSON object");
    }

    const loaded = require(path.resolve(userFile));
    let fn = loaded && typeof loaded[funcName] === "function" ? loaded[funcName] : null;
    if (!fn && loaded && loaded.default && typeof loaded.default[funcName] === "function") {
      fn = loaded.default[funcName];
    }
    if (typeof fn !== "function") {
      throw new Error("entrypoint function '" + funcName + "' not found or not callable");
    }

    const out = await fn(params);
    if (out === null || typeof out !== "object" || Array.isArray(out)) {
      throw new TypeError("tool output must be a plain JSON object");
    }
    writeResult(resultFile, { success: true, output: out });
  } catch (err) {
    writeResult(resultFile, {
      success: false,
      error_type: (err && err.name) || "Error",
      error_message: (err && err.message) || String(err),
      stack_trace: (err && err.stack) || String(err),
    });
    process.exitCode = 1;
  }
}

function sysArg(idx) {
  return process.argv[idx] || "";
}

main();
`
