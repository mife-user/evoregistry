package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/fssec"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultSubprocessTimeout = 5 * time.Second
	defaultMaxOutputBytes    = 64 * 1024
	maxResultFileBytes       = 1 << 20 // 1MB 结构化结果文件读取上限
	binaryProbeTimeout       = 2 * time.Second
	subprocessWaitDelay      = 500 * time.Millisecond
	resultFileName           = "_evoreg_result.json"
	pythonHarnessFileName    = "_evoreg_harness.py"
	nodeHarnessFileName      = "_evoreg_harness.js"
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
	AllowedFSRoots []string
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
	cfg.AllowedEnvKeys = slices.Clone(cfg.AllowedEnvKeys)
	cfg.AllowedFSRoots = slices.Clone(cfg.AllowedFSRoots)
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
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false
	}
	return strings.TrimSpace(stdout.String()) != ""
}

// Execute 在隔离临时目录中拉起真实 Python / Node.js 子进程执行工具代码。
func (e *SubprocessExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult {
	defaultTimeout := e.cfg.DefaultTimeout
	if defaultTimeout <= 0 {
		defaultTimeout = defaultSubprocessTimeout
	}
	maxOutput := e.cfg.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutputBytes
	}

	if err := ctx.Err(); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	modName, funcName, extHint, err := parseEntrypoint(artifact.Payload.Entrypoint)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidEntrypoint",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	lang := detectRuntimeLanguage(artifact.RuntimeFingerprint.BaseImage, extHint)
	binPath, err := e.resolveBinary(lang)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "RuntimeUnavailable",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	// 将实际执行与临时沙盒准备起点放在冷二进制探测之后，避免首次探测计入工具超时阈值。
	start := time.Now()

	workBase := e.cfg.WorkBaseDir
	if workBase != "" {
		absBase, absErr := filepath.Abs(workBase)
		if absErr != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "SandboxSetupError",
				ErrorMessage: fmt.Sprintf("resolve work base dir: %v", absErr),
				DurationMS:   MeasureExecution(start),
			}
		}
		workBase = absBase
		if err := os.MkdirAll(workBase, 0o700); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "SandboxSetupError",
				ErrorMessage: fmt.Sprintf("create work base dir: %v", err),
				DurationMS:   MeasureExecution(start),
			}
		}
	}

	tmpDir, err := os.MkdirTemp(workBase, "evoreg-run-*")
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create temp dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	if absTmp, absErr := filepath.Abs(tmpDir); absErr == nil {
		tmpDir = absTmp
	}
	defer removeTempDirBestEffort(tmpDir)

	resolvedFS, fsErr := fssec.ValidateRules(artifact.SecurityManifest.FSAllowlist, e.cfg.AllowedFSRoots)
	if fsErr != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "FSPolicyViolation",
			ErrorMessage: fsErr.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	fsPolicy, fsPrepErr := prepareSubprocessFSPolicy(tmpDir, resolvedFS, e.cfg.ReplayVCR)
	if fsPrepErr != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fsPrepErr.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	hasAllowlist := len(artifact.SecurityManifest.EgressAllowlist) > 0
	if hasAllowlist && e.cfg.Egress == nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressSetupError",
			ErrorMessage: "egress allowlist configured but no egress proxy hook attached (fail-closed)",
			DurationMS:   MeasureExecution(start),
		}
	}

	var egressSess *EgressSession
	if e.cfg.Egress != nil {
		sess, err := e.cfg.Egress.Prepare(artifact, e.cfg.ReplayVCR)
		if err != nil {
			if sess != nil && sess.Finish != nil {
				_ = sess.Finish()
			}
			return ExecutionResult{
				Success:      false,
				ErrorType:    "EgressSetupError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if hasAllowlist && (sess == nil || strings.TrimSpace(sess.ProxyURL) == "") {
			if sess != nil && sess.Finish != nil {
				_ = sess.Finish()
			}
			return ExecutionResult{
				Success:      false,
				ErrorType:    "EgressSetupError",
				ErrorMessage: "egress hook returned empty proxy URL for non-empty egress_allowlist (fail-closed)",
				DurationMS:   MeasureExecution(start),
			}
		}
		egressSess = sess
	}
	var finishOnce sync.Once
	var egressSummary EgressSummary
	finishEgress := func() EgressSummary {
		finishOnce.Do(func() {
			if egressSess != nil && egressSess.Finish != nil {
				egressSummary = egressSess.Finish()
			}
		})
		return egressSummary
	}
	defer finishEgress()

	args, err := prepareRuntimeFiles(tmpDir, lang, modName, funcName, extHint, artifact.Payload.SourceCode)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	if lang == "node" {
		permFlag, permErr := detectNodePermissionFlag(binPath)
		if permErr != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "RuntimeUnavailable",
				ErrorMessage: permErr.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		var permArgs []string
		permArgs = append(permArgs, permFlag)
		for _, rr := range fsPolicy.ReadRoots {
			permArgs = append(permArgs, "--allow-fs-read="+rr)
		}
		for _, wr := range fsPolicy.WriteRoots {
			permArgs = append(permArgs, "--allow-fs-write="+wr)
		}
		args = append(permArgs, args...)
	}

	if input == nil {
		input = map[string]any{}
	}
	inBytes, err := json.Marshal(input)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidInput",
			ErrorMessage: fmt.Sprintf("marshal input payload: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}

	timeout := defaultTimeout
	if artifact.RuntimeFingerprint.TimeoutMS > 0 {
		timeout = ClampTimeoutMS(artifact.RuntimeFingerprint.TimeoutMS, int(defaultTimeout/time.Millisecond))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = tmpDir
	cmd.WaitDelay = subprocessWaitDelay
	cmd.Env = e.buildSanitizedEnv(tmpDir, resolveBinDir(binPath), egressSess, fsPolicy)
	cmd.Stdin = bytes.NewReader(inBytes)

	stdoutBuf := newLimitedBuffer(maxOutput)
	stderrBuf := newLimitedBuffer(maxOutput)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := runCmdWithProcessTree(runCtx, cmd)
	durationMS := MeasureExecution(start)
	summary := finishEgress()

	// 强安全门禁：即使脚本在内部 try/except 吞掉了 403 响应，只要代理记录到越权阻断即判定执行失败。
	if summary.BlockedError != "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressPolicyViolation",
			ErrorMessage: summary.BlockedError,
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "TimeoutError",
			ErrorMessage: fmt.Sprintf("execution exceeded timeout %s", timeout),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}
	if errors.Is(runCtx.Err(), context.Canceled) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: runCtx.Err().Error(),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}

	resPath := filepath.Join(tmpDir, resultFileName)
	rawRes, readErr := readLimitedFile(resPath, maxResultFileBytes)
	if readErr == nil && len(rawRes) > 0 {
		var parsed harnessResult
		if jsonErr := json.Unmarshal(rawRes, &parsed); jsonErr == nil {
			if parsed.Success {
				if runErr != nil {
					return ExecutionResult{
						Success:      false,
						ErrorType:    "SubprocessError",
						ErrorMessage: fmt.Sprintf("subprocess exited with error after writing result: %v", runErr),
						StackTrace:   strings.TrimSpace(stderrBuf.String()),
						DurationMS:   durationMS,
						HTTPExchange: summary.LastExchange,
					}
				}
				return ExecutionResult{
					Success:      true,
					Output:       parsed.Output,
					DurationMS:   durationMS,
					HTTPExchange: summary.LastExchange,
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
				HTTPExchange: summary.LastExchange,
			}
		}
	}

	// Harness 未能落盘合法结构化结果（例如语法错误、结果过大或进程被异常终止）
	errMsg := "subprocess failed without structured output"
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		errMsg = readErr.Error()
	} else if runErr != nil {
		errMsg = runErr.Error()
	}
	stderrText := strings.TrimSpace(stderrBuf.String())
	if stderrText != "" {
		errMsg = stderrText
	} else if stdoutText := strings.TrimSpace(stdoutBuf.String()); stdoutText != "" {
		stderrText = stdoutText
	}
	return ExecutionResult{
		Success:      false,
		ErrorType:    "SubprocessError",
		ErrorMessage: errMsg,
		StackTrace:   stderrText,
		DurationMS:   durationMS,
		HTTPExchange: summary.LastExchange,
	}
}

func (e *SubprocessExecutor) resolveBinary(lang string) (string, error) {
	if lang == "node" {
		if e.cfg.NodeBin != "" {
			if !filepath.IsAbs(e.cfg.NodeBin) && !strings.ContainsAny(e.cfg.NodeBin, `/\`) {
				if p, err := exec.LookPath(e.cfg.NodeBin); err == nil {
					return p, nil
				}
			}
			return e.cfg.NodeBin, nil
		}
		return FindNodeBinary()
	}
	if e.cfg.PythonBin != "" {
		if !filepath.IsAbs(e.cfg.PythonBin) && !strings.ContainsAny(e.cfg.PythonBin, `/\`) {
			if p, err := exec.LookPath(e.cfg.PythonBin); err == nil {
				return p, nil
			}
		}
		return e.cfg.PythonBin, nil
	}
	return FindPythonBinary()
}

func resolveBinDir(binPath string) string {
	dir := filepath.Dir(binPath)
	if dir == "" || dir == "." {
		return ""
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}

func (e *SubprocessExecutor) buildSanitizedEnv(tmpDir, binDir string, sess *EgressSession, fsPol *runtimeFSPolicy) []string {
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
		pathParts := []string{}
		if binDir != "" {
			pathParts = append(pathParts, binDir)
		}
		pathParts = append(pathParts, "/usr/bin", "/bin")
		envMap["PATH"] = strings.Join(pathParts, string(os.PathListSeparator))
		envMap["LANG"] = "C.UTF-8"
		envMap["LC_ALL"] = "C.UTF-8"
	}

	// 允许列表显式指定的额外键（不得覆盖隔离目录/代理/解释器注入安全变量）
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

	if fsPol != nil {
		if mb, err := json.Marshal(fsPol.Mounts); err == nil {
			envMap["EVOREG_FS_MOUNTS"] = string(mb)
		}
		if pb, err := json.Marshal(fsPol); err == nil {
			envMap["EVOREG_FS_POLICY"] = string(pb)
		}
	}

	if sess != nil && sess.ProxyURL != "" {
		envMap["HTTP_PROXY"] = sess.ProxyURL
		envMap["HTTPS_PROXY"] = sess.ProxyURL
		envMap["http_proxy"] = sess.ProxyURL
		envMap["https_proxy"] = sess.ProxyURL
		if noProxy := sanitizeNoProxy(sess.NoProxy); noProxy != "" {
			envMap["NO_PROXY"] = noProxy
			envMap["no_proxy"] = noProxy
		}
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+envMap[k])
	}
	return env
}

// sanitizeNoProxy 过滤包含 "*" 通配符或控制/引号/换行字符的 NO_PROXY 列表，防止旁路代理或 env-file 注入。
func sanitizeNoProxy(raw string) string {
	if strings.ContainsAny(raw, "\r\n\x00\"'\\#$") {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		if tok == "*" || strings.Contains(tok, "*") {
			return ""
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == ':' || c == '[' || c == ']' || c == '-'
			if !ok {
				return ""
			}
		}
		cleaned = append(cleaned, tok)
	}
	return strings.Join(cleaned, ",")
}

func isReservedEnvKey(k string) bool {
	up := strings.ToUpper(k)
	if strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_") || strings.HasPrefix(up, "PYTHON") {
		return true
	}
	switch up {
	case "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP",
		"COMSPEC", "PATHEXT", "SYSTEMROOT", "WINDIR",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY", "FTP_PROXY", "NO_PROXY",
		"GLOBAL_AGENT_HTTP_PROXY", "NPM_CONFIG_PROXY", "NPM_CONFIG_HTTPS_PROXY",
		"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
		"EVOREG_FS_MOUNTS", "EVOREG_FS_POLICY",
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"GLIBC_TUNABLES", "GCONV_PATH", "HOSTALIASES",
		"BASH_ENV", "ENV", "SHELLOPTS", "PS4":
		return true
	default:
		return false
	}
}

func isWindowsReservedDeviceName(name string) bool {
	switch strings.ToUpper(name) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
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
	if isWindowsReservedDeviceName(rawMod) {
		return "", "", "", fmt.Errorf("invalid entrypoint module %q: reserved device name", parts[0])
	}
	if strings.HasPrefix(strings.ToLower(rawMod), "_evoreg_") {
		return "", "", "", fmt.Errorf("invalid entrypoint module %q: reserved _evoreg_ prefix", parts[0])
	}
	if !identPattern.MatchString(funcName) {
		return "", "", "", fmt.Errorf("invalid entrypoint function %q", funcName)
	}
	return rawMod, funcName, extHint, nil
}

func detectRuntimeLanguage(baseImage, extHint string) string {
	switch extHint {
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs":
		return "node"
	}
	lowerImg := strings.ToLower(baseImage)
	if strings.Contains(lowerImg, "node") || strings.Contains(lowerImg, "javascript") {
		return "node"
	}
	return "python"
}

func prepareRuntimeFiles(tmpDir, lang, modName, funcName, extHint, sourceCode string) ([]string, error) {
	resPath := filepath.Join(tmpDir, resultFileName)
	if lang == "node" {
		ext := ".js"
		if extHint == ".mjs" || extHint == ".cjs" || extHint == ".js" {
			ext = extHint
		}
		userFile := filepath.Join(tmpDir, modName+ext)
		harnessFile := filepath.Join(tmpDir, nodeHarnessFileName)
		if err := os.WriteFile(userFile, []byte(sourceCode), 0o600); err != nil {
			return nil, fmt.Errorf("write node module: %w", err)
		}
		if err := os.WriteFile(harnessFile, []byte(nodeHarnessScript), 0o600); err != nil {
			return nil, fmt.Errorf("write node harness: %w", err)
		}
		return []string{harnessFile, userFile, funcName, resPath}, nil
	}

	userFile := filepath.Join(tmpDir, modName+".py")
	harnessFile := filepath.Join(tmpDir, pythonHarnessFileName)
	if err := os.WriteFile(userFile, []byte(sourceCode), 0o600); err != nil {
		return nil, fmt.Errorf("write python module: %w", err)
	}
	if err := os.WriteFile(harnessFile, []byte(pythonHarnessScript), 0o600); err != nil {
		return nil, fmt.Errorf("write python harness: %w", err)
	}
	// 显式使用 -X utf8 绕过 -I/-E 对 PYTHONUTF8 环境变量的忽略，防止 Windows 代码页破坏非 ASCII 入参。
	return []string{"-I", "-X", "utf8", "-B", harnessFile, userFile, funcName, resPath}, nil
}

func readLimitedFile(path string, maxBytes int64) ([]byte, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("invalid result path %q", path)
	}
	// 使用 Go 1.24 原生 os.OpenRoot 限制打开操作在目标目录内且不跟随目录外软链，消除 Lstat->Open TOCTOU。
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("result path %q is not a regular file (mode=%s)", path, info.Mode())
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if stat, statErr := f.Stat(); statErr != nil {
		return nil, statErr
	} else if !stat.Mode().IsRegular() || !os.SameFile(info, stat) {
		return nil, fmt.Errorf("result file %q changed during open (TOCTOU rejected)", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("result file exceeds limit (%d bytes)", maxBytes)
	}
	return data, nil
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
	if len(p) == 0 {
		return 0, nil
	}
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
import builtins
import importlib.util
import inspect
import io
import json
import os
import sys
import traceback
import types

_ORIG_OPEN = builtins.open
_ORIG_OS = os

def write_result(path, payload):
    with _ORIG_OPEN(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, allow_nan=False)

def _norm_case(p):
    return _ORIG_OS.path.normcase(_ORIG_OS.path.normpath(p))

def _resolve_target(p):
    if isinstance(p, int):
        raise PermissionError("fs_allowlist violation: numeric file descriptor open() is forbidden")
    raw = _ORIG_OS.fspath(p)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="surrogateescape")
    abs_p = _ORIG_OS.path.abspath(raw)
    return _ORIG_OS.path.realpath(abs_p)

def _install_fs_guard():
    raw_pol = _ORIG_OS.environ.pop("EVOREG_FS_POLICY", "")
    try:
        pol = json.loads(raw_pol) if raw_pol.strip() else {}
    except Exception:
        pol = {}
    read_roots = [_norm_case(_ORIG_OS.path.realpath(p)) for p in (pol.get("read_roots") or [])]
    write_roots = [_norm_case(_ORIG_OS.path.realpath(p)) for p in (pol.get("write_roots") or [])]
    mounts_map = dict(pol.get("mounts") or {})

    def _within(target, roots):
        nt = _norm_case(target)
        for r in roots:
            try:
                if _ORIG_OS.path.commonpath([nt, r]) == r:
                    return True
            except ValueError:
                continue
        return False

    def _check_access(path, need_write=False):
        real = _resolve_target(path)
        roots = write_roots if need_write else read_roots
        if not _within(real, roots):
            kind = "write" if need_write else "read"
            raise PermissionError(f"fs_allowlist violation: {kind} access denied for {real!r}")
        return real

    def _guarded_open(file, mode="r", *args, **kwargs):
        if isinstance(mode, str):
            need_write = any(ch in mode for ch in ("w", "a", "x", "+"))
        else:
            need_write = True
        real = _check_access(file, need_write=need_write)
        return _ORIG_OPEN(real, mode, *args, **kwargs)

    def _mount_path(alias):
        if alias not in mounts_map:
            raise PermissionError(f"fs_allowlist violation: unknown fs mount alias {alias!r}")
        return mounts_map[alias]

    def _join(alias, *parts):
        base = _mount_path(alias)
        for part in parts:
            if not isinstance(part, str) or "\x00" in part:
                raise ValueError("path segment must be a valid string")
        target = _ORIG_OS.path.join(base, *parts) if parts else base
        return _check_access(target, need_write=False)

    def _mkdir(alias, *parts):
        base = _mount_path(alias)
        target = _ORIG_OS.path.join(base, *parts) if parts else base
        real = _check_access(target, need_write=True)
        _ORIG_OS.makedirs(real, exist_ok=True)
        return real

    def _exists(alias, *parts):
        real = _join(alias, *parts)
        return _ORIG_OS.path.exists(real)

    def _listdir(alias, *parts):
        real = _join(alias, *parts)
        return _ORIG_OS.listdir(real)

    fs_mod = types.ModuleType("evoreg_fs")
    fs_mod.mounts = lambda: dict(mounts_map)
    fs_mod.mount_path = _mount_path
    fs_mod.join = _join
    fs_mod.open = _guarded_open
    fs_mod.mkdir = _mkdir
    fs_mod.exists = _exists
    fs_mod.listdir = _listdir
    sys.modules["evoreg_fs"] = fs_mod

    builtins.open = _guarded_open
    io.open = _guarded_open

def _run_coroutine(coro):
    try:
        yielded = coro.send(None)
    except StopIteration as stop:
        return stop.value
    async def _cont():
        val = yielded
        while True:
            try:
                if val is None:
                    await asyncio.sleep(0)
                    val = coro.send(None)
                else:
                    val = coro.send(await val)
            except StopIteration as stop:
                return stop.value
    return asyncio.run(_cont())

def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    user_file = sys.argv[1]
    func_name = sys.argv[2]
    result_file = sys.argv[3]
    try:
        raw_in = sys.stdin.buffer.read().decode("utf-8")
        params = json.loads(raw_in) if raw_in.strip() else {}
        if not isinstance(params, dict):
            raise TypeError("input payload must be a JSON object")

        user_dir = _ORIG_OS.path.dirname(_ORIG_OS.path.abspath(user_file))
        if user_dir not in sys.path:
            sys.path.append(user_dir)

        _install_fs_guard()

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
            out = _run_coroutine(out)
        if not isinstance(out, dict):
            raise TypeError(f"tool output must be a dict, got {type(out).__name__}")

        write_result(result_file, {"success": True, "output": out})
    except Exception as exc:
        err_type = type(exc).__name__
        err_msg = str(exc)
        if isinstance(exc, PermissionError) and "fs_allowlist violation" in err_msg:
            err_type = "FSPolicyViolation"
        write_result(result_file, {
            "success": False,
            "error_type": err_type,
            "error_message": err_msg,
            "stack_trace": traceback.format_exc(),
        })
        sys.exit(1)

if __name__ == "__main__":
    main()
`

const nodeHarnessScript = `const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");

function writeResult(resultPath, payload) {
  fs.writeFileSync(resultPath, JSON.stringify(payload), "utf8");
}

function isPlainObject(v) {
  return Object.prototype.toString.call(v) === "[object Object]";
}

async function main() {
  const userFile = process.argv[2] || "";
  const funcName = process.argv[3] || "";
  const resultFile = process.argv[4] || "";
  try {
    const rawIn = fs.readFileSync(0, "utf8");
    const params = rawIn.trim() ? JSON.parse(rawIn) : {};
    if (!isPlainObject(params)) {
      throw new TypeError("input payload must be a JSON object");
    }

    const absUserFile = path.resolve(userFile);
    const loaded = await import(pathToFileURL(absUserFile).href);
    let fn = loaded && typeof loaded[funcName] === "function" ? loaded[funcName] : null;
    if (!fn && loaded && loaded.default && typeof loaded.default[funcName] === "function") {
      fn = loaded.default[funcName];
    }
    if (typeof fn !== "function") {
      throw new Error("entrypoint function '" + funcName + "' not found or not callable");
    }

    const out = await fn(params);
    if (!isPlainObject(out)) {
      throw new TypeError("tool output must be a plain JSON object");
    }
    writeResult(resultFile, { success: true, output: out });
    process.exit(0);
  } catch (err) {
    const code = err && err.code ? String(err.code) : "";
    let errType = String((err && err.name) || "Error");
    if (code === "ERR_ACCESS_DENIED") {
      errType = "FSPolicyViolation";
    }
    writeResult(resultFile, {
      success: false,
      error_type: errType,
      error_message: String((err && err.message) || err),
      stack_trace: String((err && err.stack) || err),
    });
    process.exit(1);
  }
}

main();
`

type runtimeFSPolicy struct {
	ReadRoots  []string          `json:"read_roots"`
	WriteRoots []string          `json:"write_roots"`
	Mounts     map[string]string `json:"mounts"`
}

func prepareSubprocessFSPolicy(tmpDir string, rules []fssec.ResolvedRule, replayVCR bool) (*runtimeFSPolicy, error) {
	pol := &runtimeFSPolicy{
		ReadRoots:  []string{tmpDir},
		WriteRoots: []string{tmpDir},
		Mounts:     make(map[string]string, len(rules)),
	}
	for _, r := range rules {
		target := r.HostPath
		if replayVCR {
			target = filepath.Join(tmpDir, "_evoreg_fs_shadow", r.Alias)
			if err := os.MkdirAll(target, 0o700); err != nil {
				return nil, fmt.Errorf("create fs shadow dir for %q: %w", r.Alias, err)
			}
		}
		pol.Mounts[r.Alias] = target
		pol.ReadRoots = append(pol.ReadRoots, target)
		if r.Mode == v1.FSModeReadWrite {
			pol.WriteRoots = append(pol.WriteRoots, target)
		}
	}
	return pol, nil
}

var (
	nodePermFlagMu    sync.Mutex
	nodePermFlagCache = map[string]string{}
)

func detectNodePermissionFlag(binPath string) (string, error) {
	nodePermFlagMu.Lock()
	if cached, ok := nodePermFlagCache[binPath]; ok {
		nodePermFlagMu.Unlock()
		return cached, nil
	}
	nodePermFlagMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), binaryProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "-v")
	cmd.WaitDelay = subprocessWaitDelay
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("probe node version failed: %w", err)
	}
	ver := strings.TrimPrefix(strings.TrimSpace(stdout.String()), "v")
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("unexpected node version string %q", stdout.String())
	}
	var major, minor int
	if _, err := fmt.Sscanf(parts[0], "%d", &major); err != nil {
		return "", fmt.Errorf("parse node major version %q: %w", ver, err)
	}
	_, _ = fmt.Sscanf(parts[1], "%d", &minor)
	var flag string
	switch {
	case major > 22 || (major == 22 && minor >= 13):
		flag = "--permission"
	case major >= 20:
		flag = "--experimental-permission"
	default:
		return "", fmt.Errorf("node version %s is too old for permission model (require >= 20.0.0)", ver)
	}
	nodePermFlagMu.Lock()
	nodePermFlagCache[binPath] = flag
	nodePermFlagMu.Unlock()
	return flag, nil
}
