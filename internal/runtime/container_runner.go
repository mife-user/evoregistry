package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/fssec"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultContainerTimeout     = 15 * time.Second
	defaultContainerPythonImage = "python:3.11-slim"
	defaultContainerNodeImage   = "node:20-slim"
	defaultContainerUser        = "65534:65534"
	defaultContainerCPUs        = "1.0"
	defaultContainerPIDsLimit   = 64
	defaultContainerTmpfsMB     = 64
	defaultContainerMemMB       = 256
	minContainerMemMB           = 32
	maxContainerMemMB           = 4096
	containerCleanupTimeout     = 3 * time.Second
)

var (
	ociImagePattern    = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d+)?/)?[A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9_.-]+)?(?:@sha256:[a-fA-F0-9]{64})?$`)
	containerSafeToken          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]*$`)
	containerNetworkPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	containerNonRootUserPattern = regexp.MustCompile(`^[1-9][0-9]*(:[1-9][0-9]*)?$`)
)

// CommandRunner 抽象容器 CLI 执行层，便于在无本地 Docker/Podman Daemon 时通过注入桩执行全量单元测试。
type CommandRunner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = subprocessWaitDelay
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return runCmdWithProcessTree(ctx, cmd)
}

// ContainerConfig 配置基于 Docker / Rootless Podman 的 Tier 1 强隔离容器执行器。
type ContainerConfig struct {
	Engine                 string // "auto" | "docker" | "podman"
	Binary                 string
	NetworkName            string
	RequireIsolatedNetwork bool // 为 true 且工具声明了 egress_allowlist 时，必须显式配置 NetworkName，否则 fail-closed 拒绝启动
	ProxyHost              string
	DisableHostGateway     bool
	AllowedImagePrefixes   []string // 可选允许镜像前缀白名单
	AllowedFSRoots         []string // 可选宿主机全局文件系统白名单根路径
	DefaultPythonImage     string
	DefaultNodeImage       string
	User                   string
	CPUs                   string
	PIDsLimit              int
	TmpfsSizeMB            int
	DefaultTimeout         time.Duration
	MaxOutputBytes         int
	Egress                 EgressHook
	ReplayVCR              bool
	WorkBaseDir            string
	Runner                 CommandRunner
}

// ContainerExecutor 实现基于只读根文件系统、禁用特权与隔离网桥的 Tier 1 容器执行器。
type ContainerExecutor struct {
	cfg ContainerConfig
}

// NewContainerExecutor 创建容器执行器并填充安全默认基线参数。
func NewContainerExecutor(cfg ContainerConfig) *ContainerExecutor {
	return &ContainerExecutor{cfg: normalizeContainerConfig(cfg)}
}

func normalizeContainerConfig(cfg ContainerConfig) ContainerConfig {
	if strings.TrimSpace(cfg.Engine) == "" {
		cfg.Engine = "auto"
	} else {
		cfg.Engine = strings.ToLower(strings.TrimSpace(cfg.Engine))
	}
	if strings.TrimSpace(cfg.DefaultPythonImage) == "" {
		cfg.DefaultPythonImage = defaultContainerPythonImage
	}
	if strings.TrimSpace(cfg.DefaultNodeImage) == "" {
		cfg.DefaultNodeImage = defaultContainerNodeImage
	}
	if strings.TrimSpace(cfg.User) == "" {
		cfg.User = defaultContainerUser
	}
	if strings.TrimSpace(cfg.CPUs) == "" {
		cfg.CPUs = defaultContainerCPUs
	}
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = defaultContainerPIDsLimit
	}
	if cfg.TmpfsSizeMB <= 0 {
		cfg.TmpfsSizeMB = defaultContainerTmpfsMB
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = defaultContainerTimeout
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}
	if cfg.Runner == nil {
		cfg.Runner = execCommandRunner{}
	}
	if len(cfg.AllowedFSRoots) > 0 {
		cp := make([]string, len(cfg.AllowedFSRoots))
		copy(cp, cfg.AllowedFSRoots)
		cfg.AllowedFSRoots = cp
	}
	return cfg
}

// WithReplayVCR 派生仅切换 VCR 回放标志的容器执行器副本（用于沙盒安全回放）。
func (e *ContainerExecutor) WithReplayVCR(replay bool) *ContainerExecutor {
	cp := e.cfg
	cp.ReplayVCR = replay
	return NewContainerExecutor(cp)
}

// EngineName 返回配置或探测解析后的容器引擎名称（docker / podman）。
func (e *ContainerExecutor) EngineName() string {
	eng, _, err := e.resolveEngine()
	if err == nil && eng != "" {
		return eng
	}
	cfg := normalizeContainerConfig(e.cfg)
	if cfg.Engine == "docker" || cfg.Engine == "podman" {
		return cfg.Engine
	}
	return "docker"
}

func (e *ContainerExecutor) resolveEngine() (engine, bin string, err error) {
	cfg := normalizeContainerConfig(e.cfg)
	customRunner := e.hasCustomRunner(cfg)
	switch cfg.Engine {
	case "docker", "podman":
		if strings.TrimSpace(cfg.Binary) != "" {
			return cfg.Engine, strings.TrimSpace(cfg.Binary), nil
		}
		if p, lookErr := exec.LookPath(cfg.Engine); lookErr == nil {
			return cfg.Engine, p, nil
		}
		if customRunner {
			return cfg.Engine, cfg.Engine, nil
		}
		return "", "", fmt.Errorf("container engine %q not found in PATH", cfg.Engine)
	case "auto":
		if strings.TrimSpace(cfg.Binary) != "" {
			b := strings.TrimSpace(cfg.Binary)
			base := strings.ToLower(filepath.Base(b))
			if strings.Contains(base, "podman") {
				return "podman", b, nil
			}
			return "docker", b, nil
		}
		for _, candidate := range []string{"docker", "podman"} {
			if p, lookErr := exec.LookPath(candidate); lookErr == nil {
				return candidate, p, nil
			}
		}
		if customRunner {
			return "docker", "docker", nil
		}
		return "", "", errors.New("no container engine (docker or podman) found in PATH")
	default:
		return "", "", fmt.Errorf("unsupported container engine %q", cfg.Engine)
	}
}

func (e *ContainerExecutor) hasCustomRunner(cfg ContainerConfig) bool {
	if cfg.Runner == nil {
		return false
	}
	_, isDefault := cfg.Runner.(execCommandRunner)
	return !isDefault
}

func (e *ContainerExecutor) effectiveProxyHost(cfg ContainerConfig, engine string) string {
	if strings.TrimSpace(cfg.ProxyHost) != "" {
		return strings.TrimSpace(cfg.ProxyHost)
	}
	if engine == "podman" {
		return "host.containers.internal"
	}
	return "host.docker.internal"
}

// Execute 在只读根文件系统、禁用 Linux Capabilities、强制非特权及受控网络的隔离容器中执行工具代码。
func (e *ContainerExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult {
	cfg := normalizeContainerConfig(e.cfg)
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
	image, err := e.resolveImage(cfg, lang, artifact.RuntimeFingerprint.BaseImage)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidImageReference",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	engine, binPath, err := e.resolveEngine()
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "RuntimeUnavailable",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	netTrim := strings.TrimSpace(cfg.NetworkName)
	netLower := strings.ToLower(netTrim)
	if netTrim != "" {
		switch netLower {
		case "host", "bridge", "default", "podman", "pasta", "slirp4netns", "private":
			return ExecutionResult{
				Success:      false,
				ErrorType:    "ContainerConfigError",
				ErrorMessage: fmt.Sprintf("forbidden non-isolated container network mode %q", netTrim),
				DurationMS:   1,
			}
		}
		if strings.HasPrefix(netLower, "container:") || strings.HasPrefix(netLower, "ns:") || !containerNetworkPattern.MatchString(netTrim) {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "ContainerConfigError",
				ErrorMessage: fmt.Sprintf("invalid container network name %q", netTrim),
				DurationMS:   1,
			}
		}
		if len(artifact.SecurityManifest.EgressAllowlist) > 0 && netLower == "none" {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "ContainerConfigError",
				ErrorMessage: "network mode \"none\" cannot satisfy non-empty egress_allowlist",
				DurationMS:   1,
			}
		}
		cfg.NetworkName = netTrim
	}
	userTrim := strings.TrimSpace(cfg.User)
	if !isStrictNonRootNumericUser(userTrim) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContainerConfigError",
			ErrorMessage: fmt.Sprintf("forbidden or invalid container user %q (strict non-zero numeric uid[:gid] required)", cfg.User),
			DurationMS:   1,
		}
	}
	cfg.User = userTrim
	if cfg.ProxyHost != "" && !containerSafeToken.MatchString(strings.Trim(cfg.ProxyHost, "[]")) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContainerConfigError",
			ErrorMessage: fmt.Sprintf("invalid container proxy host %q", cfg.ProxyHost),
			DurationMS:   1,
		}
	}

	hasAllowlist := len(artifact.SecurityManifest.EgressAllowlist) > 0
	if hasAllowlist && cfg.RequireIsolatedNetwork && strings.TrimSpace(cfg.NetworkName) == "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContainerConfigError",
			ErrorMessage: "egress_allowlist requires explicit isolated container network when RequireIsolatedNetwork is enabled",
			DurationMS:   1,
		}
	}
	if hasAllowlist && cfg.Egress == nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressSetupError",
			ErrorMessage: "egress proxy hook is required when security_manifest.egress_allowlist is non-empty (fail-closed)",
			DurationMS:   1,
		}
	}

	start := time.Now()

	workBase := cfg.WorkBaseDir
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

	tmpDir, err := os.MkdirTemp(workBase, "evoreg-ctr-*")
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

	codeDir := filepath.Join(tmpDir, "code")
	outDir := filepath.Join(tmpDir, "out")
	if err := os.MkdirAll(codeDir, 0o755); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create code dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create out dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	_ = os.Chmod(codeDir, 0o755)
	_ = os.Chmod(outDir, 0o777)

	// 防止 --mount CSV 参数注入：宿主机挂载路径绝不允许包含逗号、双引号或换行符
	if strings.ContainsAny(codeDir, ",\"\r\n") || strings.ContainsAny(outDir, ",\"\r\n") {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: "container mount path contains forbidden delimiter",
			DurationMS:   MeasureExecution(start),
		}
	}

	resolvedFS, fsErr := fssec.ValidateRules(artifact.SecurityManifest.FSAllowlist, cfg.AllowedFSRoots)
	if fsErr != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "FSPolicyViolation",
			ErrorMessage: fsErr.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	fsMounts, fsPol, fsPrepErr := prepareContainerFSMounts(tmpDir, resolvedFS, cfg.ReplayVCR)
	if fsPrepErr != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fsPrepErr.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	containerCmd, err := prepareContainerRuntimeFiles(codeDir, lang, modName, funcName, extHint, artifact.Payload.SourceCode)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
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

	var egressSess *EgressSession
	if hasAllowlist {
		sess, err := cfg.Egress.Prepare(artifact, cfg.ReplayVCR)
		if err != nil || sess == nil || strings.TrimSpace(sess.ProxyURL) == "" {
			if sess != nil && sess.Finish != nil {
				_ = sess.Finish()
			}
			errMsg := "egress session failed to supply proxy URL (fail-closed)"
			if err != nil {
				errMsg = err.Error()
			}
			return ExecutionResult{
				Success:      false,
				ErrorType:    "EgressSetupError",
				ErrorMessage: errMsg,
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

	containerName := newContainerName()
	proxyHost := e.effectiveProxyHost(cfg, engine)
	args, err := e.buildDockerArgs(cfg, engine, containerName, image, codeDir, outDir, artifact, egressSess, proxyHost, containerCmd, fsMounts, fsPol)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContainerConfigError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	timeout := cfg.DefaultTimeout
	if artifact.RuntimeFingerprint.TimeoutMS > 0 {
		timeout = ClampTimeoutMS(artifact.RuntimeFingerprint.TimeoutMS, int(cfg.DefaultTimeout/time.Millisecond))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdoutBuf := newLimitedBuffer(cfg.MaxOutputBytes)
	stderrBuf := newLimitedBuffer(cfg.MaxOutputBytes)
	runErr := cfg.Runner.Run(runCtx, binPath, args, inBytes, stdoutBuf, stderrBuf)
	durationMS := MeasureExecution(start)

	if runErr != nil && runCtx.Err() != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), containerCleanupTimeout)
		_ = cfg.Runner.Run(cleanCtx, binPath, []string{"rm", "-f", containerName}, nil, io.Discard, io.Discard)
		cleanCancel()
	}

	summary := finishEgress()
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

	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "TimeoutError",
				ErrorMessage: fmt.Sprintf("container execution exceeded timeout %s", timeout),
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
	}

	resPath := filepath.Join(outDir, resultFileName)
	rawRes, readErr := readLimitedFile(resPath, maxResultFileBytes)
	var unmarshalErr error
	if readErr == nil && len(rawRes) > 0 {
		var parsed harnessResult
		if unmarshalErr = json.Unmarshal(rawRes, &parsed); unmarshalErr == nil {
			if parsed.Success {
				if runErr != nil {
					return ExecutionResult{
						Success:      false,
						ErrorType:    "ContainerError",
						ErrorMessage: fmt.Sprintf("container exited with error after writing result: %v", runErr),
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

	errMsg := "container failed without structured output"
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		errMsg = readErr.Error()
	} else if unmarshalErr != nil {
		errMsg = fmt.Sprintf("malformed container result JSON: %v", unmarshalErr)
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
		ErrorType:    "ContainerError",
		ErrorMessage: errMsg,
		StackTrace:   stderrText,
		DurationMS:   durationMS,
		HTTPExchange: summary.LastExchange,
	}
}

func isStrictNonRootNumericUser(u string) bool {
	if !containerNonRootUserPattern.MatchString(u) {
		return false
	}
	parts := strings.Split(u, ":")
	for _, p := range parts {
		id, err := strconv.ParseUint(p, 10, 32)
		if err != nil || id == 0 {
			return false
		}
	}
	return true
}

func (e *ContainerExecutor) resolveImage(cfg ContainerConfig, lang, raw string) (string, error) {
	img := strings.TrimSpace(raw)
	if img == "" {
		if lang == "node" {
			img = cfg.DefaultNodeImage
		} else {
			img = cfg.DefaultPythonImage
		}
	}
	if strings.HasPrefix(img, "-") || !ociImagePattern.MatchString(img) || strings.Contains(img, "..") || strings.Contains(img, "//") {
		return "", fmt.Errorf("invalid OCI image reference %q", img)
	}
	if len(cfg.AllowedImagePrefixes) > 0 {
		matched := false
		for _, prefix := range cfg.AllowedImagePrefixes {
			p := strings.TrimSpace(prefix)
			if p == "" || !strings.HasPrefix(img, p) {
				continue
			}
			if strings.HasSuffix(p, "/") || len(img) == len(p) {
				matched = true
				break
			}
			// 若前缀已含 :tag，严禁继续追加 @sha256: 覆盖标签指向
			if strings.Contains(p[strings.LastIndex(p, "/")+1:], ":") && strings.HasPrefix(img[len(p):], "@") {
				continue
			}
			next := img[len(p)]
			// 不含 '.'、':' 且不含 '/' 的裸官方镜像名禁止通过 '/' 放行同名第三方组织
			if !strings.ContainsAny(p, "./:") && next == '/' {
				continue
			}
			if next == '/' || next == '@' {
				matched = true
				break
			}
			if next == ':' && strings.Contains(p, "/") {
				matched = true
				break
			}
		}
		if !matched {
			return "", fmt.Errorf("image %q is not in allowed_image_prefixes", img)
		}
	}
	return img, nil
}

func (e *ContainerExecutor) buildDockerArgs(
	cfg ContainerConfig,
	engine, containerName, image, codeDir, outDir string,
	artifact v1.ToolArtifact,
	egressSess *EgressSession,
	proxyHost string,
	containerCmd []string,
	fsMounts []containerMountSpec,
	fsPol *runtimeFSPolicy,
) ([]string, error) {
	memMB := artifact.RuntimeFingerprint.MemoryLimitMB
	if memMB <= 0 {
		memMB = defaultContainerMemMB
	}
	if memMB < minContainerMemMB {
		memMB = minContainerMemMB
	}
	if memMB > maxContainerMemMB {
		memMB = maxContainerMemMB
	}
	memFlag := strconv.Itoa(memMB) + "m"

	args := []string{
		"run",
		"--rm",
		"-i",
		"--name", containerName,
		"--entrypoint=",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=" + strconv.Itoa(cfg.PIDsLimit),
		"--memory=" + memFlag,
		"--memory-swap=" + memFlag,
		"--cpus=" + cfg.CPUs,
		"--user=" + cfg.User,
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,size=%dm", cfg.TmpfsSizeMB),
		"-w", "/workspace/code",
		"--mount", fmt.Sprintf("type=bind,source=%s,target=/workspace/code,readonly", codeDir),
		"--mount", fmt.Sprintf("type=bind,source=%s,target=/workspace/out", outDir),
	}
	for _, m := range fsMounts {
		mountSpec := fmt.Sprintf("type=bind,source=%s,target=%s", m.HostSource, m.ContainerTarget)
		if m.ReadOnly {
			mountSpec += ",readonly"
		}
		args = append(args, "--mount", mountSpec)
	}

	hasAllowlist := len(artifact.SecurityManifest.EgressAllowlist) > 0
	if !hasAllowlist {
		args = append(args, "--network=none")
	} else {
		if cfg.NetworkName != "" {
			args = append(args, "--network="+cfg.NetworkName)
		}
		if engine == "docker" && !cfg.DisableHostGateway && proxyHost == "host.docker.internal" {
			args = append(args, "--add-host=host.docker.internal:host-gateway")
		}
	}

	envVars := []string{
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TEMP=/tmp",
		"TMP=/tmp",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONNOUSERSITE=1",
		"PYTHONUTF8=1",
		"NODE_DISABLE_COLORS=1",
	}
	if fsPol != nil {
		if mb, err := json.Marshal(fsPol.Mounts); err == nil {
			envVars = append(envVars, "EVOREG_FS_MOUNTS="+string(mb))
		}
		if pb, err := json.Marshal(fsPol); err == nil {
			envVars = append(envVars, "EVOREG_FS_POLICY="+string(pb))
		}
	}
	if hasAllowlist && egressSess != nil && egressSess.ProxyURL != "" {
		rewritten, err := rewriteProxyHostForContainer(egressSess.ProxyURL, proxyHost)
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(rewritten, "\r\n\x00") {
			return nil, errors.New("proxy URL contains forbidden control characters")
		}
		pu, parseErr := url.Parse(rewritten)
		if parseErr != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
			return nil, errors.New("proxy URL must use http or https scheme")
		}
		proxyLines := []string{
			"HTTP_PROXY=" + rewritten,
			"HTTPS_PROXY=" + rewritten,
			"http_proxy=" + rewritten,
			"https_proxy=" + rewritten,
		}
		if noProxy := sanitizeNoProxy(egressSess.NoProxy); noProxy != "" {
			proxyLines = append(proxyLines,
				"NO_PROXY="+noProxy,
				"no_proxy="+noProxy,
			)
		}
		// 通过 0600 独占创建临时 env-file 传入代理令牌，防止在宿主机 /proc/<pid>/cmdline 中明文暴露
		envFilePath := filepath.Join(filepath.Dir(codeDir), "proxy.env")
		ef, openErr := os.OpenFile(envFilePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return nil, fmt.Errorf("create container proxy env-file: %w", openErr)
		}
		_, writeErr := ef.WriteString(strings.Join(proxyLines, "\n") + "\n")
		closeErr := ef.Close()
		if writeErr != nil || closeErr != nil {
			return nil, fmt.Errorf("write container proxy env-file: write=%v close=%v", writeErr, closeErr)
		}
		args = append(args, "--env-file", envFilePath)
	}
	for _, kv := range envVars {
		args = append(args, "-e", kv)
	}

	args = append(args, image)
	args = append(args, containerCmd...)
	return args, nil
}

func rewriteProxyHostForContainer(proxyURL, containerHost string) (string, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return "", fmt.Errorf("parse proxy URL: %w", err)
	}
	host := u.Hostname()
	port := u.Port()
	cleanTarget := strings.Trim(containerHost, "[]")
	if cleanTarget != "" && (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "0.0.0.0" || host == "") {
		if port != "" {
			u.Host = net.JoinHostPort(cleanTarget, port)
		} else if strings.Contains(cleanTarget, ":") {
			u.Host = "[" + cleanTarget + "]"
		} else {
			u.Host = cleanTarget
		}
	}
	return u.String(), nil
}

func prepareContainerRuntimeFiles(codeDir, lang, modName, funcName, extHint, sourceCode string) ([]string, error) {
	if lang == "node" {
		ext := ".js"
		if extHint == ".mjs" || extHint == ".cjs" || extHint == ".js" {
			ext = extHint
		}
		userFile := filepath.Join(codeDir, modName+ext)
		harnessFile := filepath.Join(codeDir, nodeHarnessFileName)
		if err := os.WriteFile(userFile, []byte(sourceCode), 0o644); err != nil {
			return nil, fmt.Errorf("write node module: %w", err)
		}
		if err := os.WriteFile(harnessFile, []byte(nodeHarnessScript), 0o644); err != nil {
			return nil, fmt.Errorf("write node harness: %w", err)
		}
		return []string{
			"node",
			"/workspace/code/" + nodeHarnessFileName,
			"/workspace/code/" + modName + ext,
			funcName,
			"/workspace/out/" + resultFileName,
		}, nil
	}

	userFile := filepath.Join(codeDir, modName+".py")
	harnessFile := filepath.Join(codeDir, pythonHarnessFileName)
	if err := os.WriteFile(userFile, []byte(sourceCode), 0o644); err != nil {
		return nil, fmt.Errorf("write python module: %w", err)
	}
	if err := os.WriteFile(harnessFile, []byte(pythonHarnessScript), 0o644); err != nil {
		return nil, fmt.Errorf("write python harness: %w", err)
	}
	return []string{
		"python3", "-I", "-X", "utf8", "-B",
		"/workspace/code/" + pythonHarnessFileName,
		"/workspace/code/" + modName + ".py",
		funcName,
		"/workspace/out/" + resultFileName,
	}, nil
}

func removeTempDirBestEffort(tmpDir string) {
	if err := os.RemoveAll(tmpDir); err == nil {
		return
	}
	_ = filepath.WalkDir(tmpDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		// 严禁跟随符号链接或修改设备/FIFO 文件权限，防止容器/Wasm 通过软链篡改宿主机敏感文件为全局可读
		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			return nil
		}
		if typ.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else if typ.IsRegular() && goruntime.GOOS == "windows" {
			_ = os.Chmod(path, 0o600)
		}
		return nil
	})
	_ = os.RemoveAll(tmpDir)
}

func newContainerName() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evoreg-%d", time.Now().UnixNano())
	}
	return "evoreg-" + hex.EncodeToString(b[:])
}

type containerMountSpec struct {
	Alias           string
	HostSource      string
	ContainerTarget string
	ReadOnly        bool
}

func prepareContainerFSMounts(tmpDir string, rules []fssec.ResolvedRule, replayVCR bool) ([]containerMountSpec, *runtimeFSPolicy, error) {
	pol := &runtimeFSPolicy{
		ReadRoots:  []string{"/workspace/code", "/tmp"},
		WriteRoots: []string{"/tmp"},
		Mounts:     make(map[string]string, len(rules)),
	}
	mounts := make([]containerMountSpec, 0, len(rules))
	for _, r := range rules {
		hostSrc := r.HostPath
		if replayVCR {
			hostSrc = filepath.Join(tmpDir, "fs_shadow", r.Alias)
			if err := os.MkdirAll(hostSrc, 0o777); err != nil {
				return nil, nil, fmt.Errorf("create container fs shadow dir for %q: %w", r.Alias, err)
			}
			_ = os.Chmod(hostSrc, 0o777)
		}
		if strings.ContainsAny(hostSrc, ",\"\r\n") {
			return nil, nil, fmt.Errorf("container fs mount path for %q contains forbidden delimiter", r.Alias)
		}
		target := "/workspace/mounts/" + r.Alias
		ro := r.Mode != v1.FSModeReadWrite
		mounts = append(mounts, containerMountSpec{
			Alias:           r.Alias,
			HostSource:      hostSrc,
			ContainerTarget: target,
			ReadOnly:        ro,
		})
		pol.Mounts[r.Alias] = target
		pol.ReadRoots = append(pol.ReadRoots, target)
		if !ro {
			pol.WriteRoots = append(pol.WriteRoots, target)
		}
	}
	return mounts, pol, nil
}
