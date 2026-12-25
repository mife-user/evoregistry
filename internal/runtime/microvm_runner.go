package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultMicroVMTimeout         = 10 * time.Second
	defaultFirecrackerBinary      = "firecracker"
	defaultJailerBinary           = "jailer"
	defaultFirecrackerProxyHost   = "172.16.0.1"
	defaultFirecrackerVCPUCount   = 1
	minFirecrackerVCPUCount       = 1
	maxFirecrackerVCPUCount       = 4
	defaultFirecrackerMemoryMB    = 128
	minFirecrackerMemoryMB        = 32
	maxFirecrackerMemoryMB        = 4096
	defaultFirecrackerVsockCID    = uint32(3)
	defaultFirecrackerVsockPort   = uint32(5000)
	defaultFirecrackerAPITimeout  = 2 * time.Second
	defaultFirecrackerBootArgs    = "console=ttyS0 reboot=k panic=1 pci=off ro"
	defaultWasmtimeBinary         = "wasmtime"
	defaultWasmFuelLimit          = uint64(100_000_000)
	defaultWasmMaxMemoryMB        = 256
	minWasmMaxMemoryMB            = 16
	maxWasmMaxMemoryMB            = 4096
	defaultWasmMaxStackBytes      = 1048576
	microVMShutdownTimeout        = 500 * time.Millisecond
	microVMSocketPollInterval     = 5 * time.Millisecond
	maxFirecrackerAPIErrorBytes   = 4096
	wasmMagicHeader               = "\x00asm"
	wasmBase64Prefix              = "base64:"
	maxWasmPayloadBytes           = 16 << 20 // 16MB Wasm 模块硬上限
	defaultGuestMAC               = "AA:FC:00:00:00:01"
	firecrackerVMSockFileName     = "firecracker.sock"
	firecrackerVsockUDSFileName   = "vsock.sock"
)

var (
	firecrackerSnapSem = make(chan struct{}, 1)
	macAddressPattern  = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	tapDevicePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
	proxyHostnamePat  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

// FirecrackerAPIClient 抽象 Firecracker 控制面 Unix Socket REST API 调用层。
type FirecrackerAPIClient interface {
	Do(ctx context.Context, sockPath, method, path string, body any) error
}

// MicroVMGuestRequest 定义宿主机经由 vsock 发送给 Firecracker Guest Agent 的执行请求载荷。
type MicroVMGuestRequest struct {
	VMID       string            `json:"vm_id"`
	Language   string            `json:"language"`
	Entrypoint string            `json:"entrypoint"`
	Module     string            `json:"module"`
	Function   string            `json:"function"`
	SourceCode string            `json:"source_code"`
	Input      map[string]any    `json:"input"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutMS  int               `json:"timeout_ms"`
}

// FirecrackerGuestRPC 抽象宿主机与 Firecracker Guest Agent 之间的 vsock RPC 载荷交换。
type FirecrackerGuestRPC interface {
	Invoke(ctx context.Context, vsockPath string, port uint32, req MicroVMGuestRequest) (harnessResult, error)
}

// MicroVMConfig 配置基于 Firecracker MicroVM / Wasmtime WASI 的 Tier 2 强隔离沙盒执行器。
type MicroVMConfig struct {
	Backend string // "auto" | "firecracker" | "wasmtime"

	// Firecracker 配置
	FirecrackerBinary string
	JailerBinary      string
	EnableJailer      bool
	JailerUID         int
	JailerGID         int
	ChrootBaseDir     string
	KernelImagePath   string
	RootfsPath        string
	SnapshotPath      string
	MemFilePath       string
	TapDevice         string
	GuestMAC          string
	RequireTapNetwork bool
	ProxyHost         string
	VCPUCount         int
	MemoryMB          int
	VsockCID          uint32
	VsockPort         uint32
	APITimeout        time.Duration
	APIClient         FirecrackerAPIClient
	GuestRPC          FirecrackerGuestRPC

	// Wasmtime 配置
	WasmtimeBinary   string
	WasmFuelLimit    uint64
	WasmPythonModule string
	WasmNodeModule   string
	WasmMaxMemoryMB  int

	// 公共配置
	DefaultTimeout time.Duration
	MaxOutputBytes int
	Egress         EgressHook
	ReplayVCR      bool
	WorkBaseDir    string
	Runner         CommandRunner
}

// MicroVMExecutor 实现 Linux 生产级 Tier 2 Firecracker MicroVM 与跨平台 Wasmtime WASI 双后端执行器。
type MicroVMExecutor struct {
	cfg MicroVMConfig
}

// NewMicroVMExecutor 创建 Tier 2 微虚拟机 / Wasmtime 执行器并填充安全默认值。
func NewMicroVMExecutor(cfg MicroVMConfig) *MicroVMExecutor {
	return &MicroVMExecutor{cfg: normalizeMicroVMConfig(cfg)}
}

func normalizeMicroVMConfig(cfg MicroVMConfig) MicroVMConfig {
	if strings.TrimSpace(cfg.Backend) == "" {
		cfg.Backend = "auto"
	} else {
		cfg.Backend = strings.ToLower(strings.TrimSpace(cfg.Backend))
	}
	if strings.TrimSpace(cfg.FirecrackerBinary) == "" {
		cfg.FirecrackerBinary = defaultFirecrackerBinary
	}
	if strings.TrimSpace(cfg.JailerBinary) == "" {
		cfg.JailerBinary = defaultJailerBinary
	}
	if strings.TrimSpace(cfg.ProxyHost) == "" {
		cfg.ProxyHost = defaultFirecrackerProxyHost
	}
	if cfg.VCPUCount <= 0 {
		cfg.VCPUCount = defaultFirecrackerVCPUCount
	}
	if cfg.MemoryMB <= 0 {
		cfg.MemoryMB = defaultFirecrackerMemoryMB
	}
	if cfg.VsockCID == 0 {
		cfg.VsockCID = defaultFirecrackerVsockCID
	}
	if cfg.VsockPort == 0 {
		cfg.VsockPort = defaultFirecrackerVsockPort
	}
	if cfg.APITimeout <= 0 {
		cfg.APITimeout = defaultFirecrackerAPITimeout
	}
	if strings.TrimSpace(cfg.WasmtimeBinary) == "" {
		cfg.WasmtimeBinary = defaultWasmtimeBinary
	}
	if cfg.WasmFuelLimit == 0 {
		cfg.WasmFuelLimit = defaultWasmFuelLimit
	}
	if cfg.WasmMaxMemoryMB <= 0 {
		cfg.WasmMaxMemoryMB = defaultWasmMaxMemoryMB
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = defaultMicroVMTimeout
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}
	if cfg.Runner == nil {
		cfg.Runner = execCommandRunner{}
	}
	return cfg
}

// WithReplayVCR 派生仅切换 VCR 回放标志的 MicroVM 执行器副本。
func (e *MicroVMExecutor) WithReplayVCR(replay bool) *MicroVMExecutor {
	cp := e.cfg
	cp.ReplayVCR = replay
	return NewMicroVMExecutor(cp)
}

// BackendName 返回当前解析后的 Tier 2 后端名称（firecracker / wasmtime）。
func (e *MicroVMExecutor) BackendName() string {
	backend, _, err := e.resolveBackend()
	if err == nil && backend != "" {
		return backend
	}
	cfg := normalizeMicroVMConfig(e.cfg)
	if cfg.Backend == "firecracker" || cfg.Backend == "wasmtime" {
		return cfg.Backend
	}
	if cfg.WasmPythonModule != "" || cfg.WasmNodeModule != "" {
		return "wasmtime"
	}
	return "unavailable"
}

func (e *MicroVMExecutor) hasCustomRunner(cfg MicroVMConfig) bool {
	if cfg.Runner == nil {
		return false
	}
	_, isDefault := cfg.Runner.(execCommandRunner)
	return !isDefault
}

func (e *MicroVMExecutor) resolveBackend() (backend, binPath string, err error) {
	cfg := normalizeMicroVMConfig(e.cfg)
	switch cfg.Backend {
	case "firecracker":
		if cfg.APIClient != nil && cfg.GuestRPC != nil {
			return "firecracker", cfg.FirecrackerBinary, nil
		}
		if p, lookErr := exec.LookPath(cfg.FirecrackerBinary); lookErr == nil {
			return "firecracker", p, nil
		}
		if e.hasCustomRunner(cfg) {
			return "firecracker", cfg.FirecrackerBinary, nil
		}
		return "", "", fmt.Errorf("firecracker binary %q not found in PATH", cfg.FirecrackerBinary)
	case "wasmtime":
		if p, lookErr := exec.LookPath(cfg.WasmtimeBinary); lookErr == nil {
			return "wasmtime", p, nil
		}
		if e.hasCustomRunner(cfg) {
			return "wasmtime", cfg.WasmtimeBinary, nil
		}
		return "", "", fmt.Errorf("wasmtime binary %q not found in PATH", cfg.WasmtimeBinary)
	case "auto":
		if cfg.APIClient != nil && cfg.GuestRPC != nil {
			return "firecracker", cfg.FirecrackerBinary, nil
		}
		if p, lookErr := exec.LookPath(cfg.FirecrackerBinary); lookErr == nil {
			return "firecracker", p, nil
		}
		if p, lookErr := exec.LookPath(cfg.WasmtimeBinary); lookErr == nil {
			return "wasmtime", p, nil
		}
		if cfg.WasmPythonModule != "" || cfg.WasmNodeModule != "" {
			if e.hasCustomRunner(cfg) {
				return "wasmtime", cfg.WasmtimeBinary, nil
			}
		}
		return "", "", errors.New("no tier2 microvm backend (firecracker or wasmtime) available")
	default:
		return "", "", fmt.Errorf("unsupported microvm backend %q (expected auto, firecracker, or wasmtime)", cfg.Backend)
	}
}

// Execute 在 Tier 2 Firecracker MicroVM 或 Wasmtime WASI 强隔离沙盒中执行工具。
func (e *MicroVMExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) ExecutionResult {
	cfg := normalizeMicroVMConfig(e.cfg)
	if err := ctx.Err(); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "ContextCanceled",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}
	if len(artifact.SecurityManifest.FSAllowlist) > 0 {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "FSPolicyViolation",
			ErrorMessage: "fs_allowlist is not supported in Tier 2 microvm mode (fail-closed)",
			DurationMS:   1,
		}
	}

	backend, binPath, err := e.resolveBackend()
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "RuntimeUnavailable",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}

	if backend == "wasmtime" {
		return e.executeWasmtime(ctx, cfg, binPath, artifact, input)
	}
	return e.executeFirecracker(ctx, cfg, binPath, artifact, input)
}

func (e *MicroVMExecutor) executeFirecracker(
	ctx context.Context,
	cfg MicroVMConfig,
	fcBin string,
	artifact v1.ToolArtifact,
	input map[string]any,
) ExecutionResult {
	start := time.Now()

	modName, funcName, extHint, err := parseEntrypoint(artifact.Payload.Entrypoint)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "InvalidEntrypoint",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}
	lang := detectRuntimeLanguage(artifact.RuntimeFingerprint.BaseImage, extHint)

	// 严格安全参数校验
	if cfg.VsockCID < 3 {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: fmt.Sprintf("invalid vsock CID %d (must be >= 3)", cfg.VsockCID),
			DurationMS:   MeasureExecution(start),
		}
	}
	if cfg.VsockPort == 0 {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: "vsock port must be > 0",
			DurationMS:   MeasureExecution(start),
		}
	}
	if cfg.EnableJailer {
		if cfg.JailerUID <= 0 || cfg.JailerGID <= 0 {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: "jailer uid and gid must be > 0 (refusing to run as root)",
				DurationMS:   MeasureExecution(start),
			}
		}
		if err := validateSafeFSPath("jailer_binary", cfg.JailerBinary, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if err := validateSafeFSPath("chroot_base_dir", cfg.ChrootBaseDir, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if err := validateSafeFSPath("firecracker_binary", fcBin, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if cfg.APIClient == nil || cfg.GuestRPC == nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: "jailer chroot asset mapping is not yet implemented for live process launch",
				DurationMS:   MeasureExecution(start),
			}
		}
	}

	snapshotMode := strings.TrimSpace(cfg.SnapshotPath) != "" || strings.TrimSpace(cfg.MemFilePath) != ""
	if snapshotMode {
		if err := validateSafeFSPath("snapshot_path", cfg.SnapshotPath, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if err := validateSafeFSPath("mem_file_path", cfg.MemFilePath, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
	} else {
		if err := validateSafeFSPath("kernel_image_path", cfg.KernelImagePath, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		if err := validateSafeFSPath("rootfs_path", cfg.RootfsPath, true); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: err.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
	}

	if cfg.TapDevice != "" && !tapDevicePattern.MatchString(cfg.TapDevice) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: fmt.Sprintf("invalid tap device name %q", cfg.TapDevice),
			DurationMS:   MeasureExecution(start),
		}
	}
	guestMAC := strings.TrimSpace(cfg.GuestMAC)
	if guestMAC == "" {
		guestMAC = defaultGuestMAC
	}
	if !macAddressPattern.MatchString(guestMAC) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: fmt.Sprintf("invalid guest MAC address %q", guestMAC),
			DurationMS:   MeasureExecution(start),
		}
	}
	if cfg.ProxyHost != "" && !isValidProxyHost(cfg.ProxyHost) {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: fmt.Sprintf("invalid microvm proxy host %q", cfg.ProxyHost),
			DurationMS:   MeasureExecution(start),
		}
	}

	hasAllowlist := len(artifact.SecurityManifest.EgressAllowlist) > 0
	if hasAllowlist && cfg.Egress == nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressSetupError",
			ErrorMessage: "egress proxy hook is required when security_manifest.egress_allowlist is non-empty (fail-closed)",
			DurationMS:   MeasureExecution(start),
		}
	}
	if hasAllowlist && cfg.RequireTapNetwork && strings.TrimSpace(cfg.TapDevice) == "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: "egress_allowlist requires explicit tap device when RequireTapNetwork is enabled",
			DurationMS:   MeasureExecution(start),
		}
	}
	if hasAllowlist && snapshotMode && strings.TrimSpace(cfg.TapDevice) == "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: "snapshot restore with egress_allowlist requires explicit tap device to guarantee network isolation parity",
			DurationMS:   MeasureExecution(start),
		}
	}

	injectedMock := cfg.APIClient != nil && cfg.GuestRPC != nil

	// 快照恢复安全检查与可取消信号量抢占（前移至 createMicroVMWorkDir 与 Egress.Prepare 之前）
	if snapshotMode && !hasAllowlist {
		if strings.TrimSpace(cfg.TapDevice) != "" {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMConfigError",
				ErrorMessage: "refusing to restore networked snapshot for tool with empty egress_allowlist (fail-closed)",
				DurationMS:   MeasureExecution(start),
			}
		}
		if !injectedMock {
			if err := verifySnapshotNoNetworkManifest(cfg.SnapshotPath); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: err.Error(),
					DurationMS:   MeasureExecution(start),
				}
			}
		}
	}

	timeout := cfg.DefaultTimeout
	if artifact.RuntimeFingerprint.TimeoutMS > 0 {
		timeout = ClampTimeoutMS(artifact.RuntimeFingerprint.TimeoutMS, MaxExecutionTimeoutMS)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if snapshotMode {
		select {
		case firecrackerSnapSem <- struct{}{}:
			defer func() { <-firecrackerSnapSem }()
		case <-runCtx.Done():
			return ExecutionResult{
				Success:      false,
				ErrorType:    "TimeoutError",
				ErrorMessage: fmt.Sprintf("canceled while waiting for firecracker snapshot slot: %v", runCtx.Err()),
				DurationMS:   MeasureExecution(start),
			}
		}
	}

	tmpDir, err := createMicroVMWorkDir(cfg.WorkBaseDir)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}
	defer removeTempDirBestEffort(tmpDir)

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

	vmID := newMicroVMID()
	apiSock := filepath.Join(tmpDir, firecrackerVMSockFileName)
	vsockPath := filepath.Join(tmpDir, firecrackerVsockUDSFileName)
	if len(apiSock) >= 100 || len(vsockPath) >= 100 {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: fmt.Sprintf("unix socket path too long (%d bytes); set a shorter WorkBaseDir", max(len(apiSock), len(vsockPath))),
			DurationMS:   MeasureExecution(start),
		}
	}

	// 仅在未同时注入测试用 APIClient 和 GuestRPC 时启动真实 Firecracker / Jailer 进程
	var procCancel context.CancelFunc
	var procDone chan struct{}
	var procErrMu sync.Mutex
	var procErr error
	stderrBuf := newLimitedBuffer(cfg.MaxOutputBytes)

	if !injectedMock {
		var procCtx context.Context
		procCtx, procCancel = context.WithCancel(runCtx)
		procDone = make(chan struct{})

		procName := fcBin
		var procArgs []string
		if cfg.EnableJailer {
			procName = cfg.JailerBinary
			procArgs = []string{
				"--id", vmID,
				"--exec-file", fcBin,
				"--uid", strconv.Itoa(cfg.JailerUID),
				"--gid", strconv.Itoa(cfg.JailerGID),
				"--chroot-base-dir", cfg.ChrootBaseDir,
				"--",
				"--api-sock", apiSock,
			}
		} else {
			procArgs = []string{
				"--api-sock", apiSock,
			}
		}

		go func() {
			defer close(procDone)
			err := cfg.Runner.Run(procCtx, procName, procArgs, nil, io.Discard, stderrBuf)
			procErrMu.Lock()
			procErr = err
			procErrMu.Unlock()
		}()

		getProcErr := func() error {
			procErrMu.Lock()
			defer procErrMu.Unlock()
			return procErr
		}

		if waitErr := waitForSocket(procCtx, apiSock, cfg.APITimeout, procDone, getProcErr); waitErr != nil {
			procCancel()
			waitProcessExit(procDone)
			summary := finishEgress()
			if summary.BlockedError != "" {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "EgressPolicyViolation",
					ErrorMessage: summary.BlockedError,
					StackTrace:   strings.TrimSpace(stderrBuf.String()),
					DurationMS:   MeasureExecution(start),
					HTTPExchange: summary.LastExchange,
				}
			}
			return ExecutionResult{
				Success:      false,
				ErrorType:    "MicroVMBootError",
				ErrorMessage: fmt.Sprintf("wait for firecracker api socket: %v", waitErr),
				StackTrace:   strings.TrimSpace(stderrBuf.String()),
				DurationMS:   MeasureExecution(start),
				HTTPExchange: summary.LastExchange,
			}
		}
	}

	apiClient := cfg.APIClient
	if apiClient == nil {
		apiClient = newUnixFirecrackerClient(cfg.APITimeout)
	}
	guestRPC := cfg.GuestRPC
	if guestRPC == nil {
		guestRPC = newVsockGuestRPC()
	}

	shutdownVM := func() {
		ctrlCtx, ctrlCancel := context.WithTimeout(context.Background(), microVMShutdownTimeout)
		_ = apiClient.Do(ctrlCtx, apiSock, http.MethodPut, "/actions", map[string]any{
			"action_type": "SendCtrlAltDel",
		})
		ctrlCancel()
		if procCancel != nil {
			procCancel()
			waitProcessExit(procDone)
		}
	}

	apiCtx, apiCancel := context.WithTimeout(runCtx, cfg.APITimeout)
	if snapshotMode {
		if err := configureFirecrackerSnapshot(apiCtx, apiClient, apiSock, cfg.SnapshotPath, cfg.MemFilePath); err != nil {
			apiCancel()
			shutdownVM()
			summary := finishEgress()
			return buildMicroVMErrorResult("MicroVMBootError", err, summary, stderrBuf, start)
		}
	} else {
		vcpu := clampInt(cfg.VCPUCount, minFirecrackerVCPUCount, maxFirecrackerVCPUCount)
		memMB := cfg.MemoryMB
		if artifact.RuntimeFingerprint.MemoryLimitMB > 0 {
			memMB = artifact.RuntimeFingerprint.MemoryLimitMB
		}
		memMB = clampInt(memMB, minFirecrackerMemoryMB, maxFirecrackerMemoryMB)

		bootArgs := firecrackerBootParams{
			VCPUCount:       vcpu,
			MemSizeMiB:      memMB,
			KernelImagePath: cfg.KernelImagePath,
			RootfsPath:      cfg.RootfsPath,
			VsockCID:        cfg.VsockCID,
			VsockUDSPath:    vsockPath,
			EnableNetwork:   hasAllowlist && strings.TrimSpace(cfg.TapDevice) != "",
			TapDevice:       cfg.TapDevice,
			GuestMAC:        guestMAC,
		}
		if err := configureFirecrackerColdBoot(apiCtx, apiClient, apiSock, bootArgs); err != nil {
			apiCancel()
			shutdownVM()
			summary := finishEgress()
			return buildMicroVMErrorResult("MicroVMBootError", err, summary, stderrBuf, start)
		}
	}
	apiCancel()

	// 组装最小安全环境变量（零宿主机环境变量继承）
	envMap := map[string]string{
		"HOME":                  "/tmp",
		"TMPDIR":                "/tmp",
		"TEMP":                  "/tmp",
		"TMP":                   "/tmp",
		"PYTHONDONTWRITEBYTECODE": "1",
		"PYTHONNOUSERSITE":      "1",
		"PYTHONUTF8":            "1",
		"NODE_DISABLE_COLORS":   "1",
	}
	// 注意：短期会话代理凭据通过 --env 传入时在 Linux 上可能对同权限 /proc/<pid>/cmdline 可见，
	// 生产环境应搭配短生命周期会话 Token 与受限宿主机命名空间。
	if hasAllowlist && egressSess != nil && egressSess.ProxyURL != "" {
		rewritten, err := rewriteProxyHostForContainer(egressSess.ProxyURL, cfg.ProxyHost)
		if err != nil {
			shutdownVM()
			summary := finishEgress()
			return buildMicroVMErrorResult("MicroVMConfigError", err, summary, stderrBuf, start)
		}
		envMap["HTTP_PROXY"] = rewritten
		envMap["HTTPS_PROXY"] = rewritten
		envMap["http_proxy"] = rewritten
		envMap["https_proxy"] = rewritten
		if noProxy := sanitizeNoProxy(egressSess.NoProxy); noProxy != "" {
			envMap["NO_PROXY"] = noProxy
			envMap["no_proxy"] = noProxy
		}
	}

	if input == nil {
		input = map[string]any{}
	}
	guestReq := MicroVMGuestRequest{
		VMID:       vmID,
		Language:   lang,
		Entrypoint: artifact.Payload.Entrypoint,
		Module:     modName,
		Function:   funcName,
		SourceCode: artifact.Payload.SourceCode,
		Input:      input,
		Env:        envMap,
		TimeoutMS:  int(timeout.Milliseconds()),
	}

	parsed, rpcErr := guestRPC.Invoke(runCtx, vsockPath, cfg.VsockPort, guestReq)
	durationMS := MeasureExecution(start)
	shutdownVM()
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

	if rpcErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "TimeoutError",
				ErrorMessage: fmt.Sprintf("microvm execution exceeded timeout %s", timeout),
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
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMExecutionError",
			ErrorMessage: rpcErr.Error(),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}

	if parsed.Success {
		return ExecutionResult{
			Success:      true,
			Output:       parsed.Output,
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}
	errType := parsed.ErrorType
	if errType == "" {
		errType = "RuntimeError"
	}
	stack := parsed.StackTrace
	if stack == "" {
		stack = strings.TrimSpace(stderrBuf.String())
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

type firecrackerBootParams struct {
	VCPUCount       int
	MemSizeMiB      int
	KernelImagePath string
	RootfsPath      string
	VsockCID        uint32
	VsockUDSPath    string
	EnableNetwork   bool
	TapDevice       string
	GuestMAC        string
}

func configureFirecrackerColdBoot(ctx context.Context, client FirecrackerAPIClient, sock string, p firecrackerBootParams) error {
	steps := []struct {
		method string
		path   string
		body   any
	}{
		{
			method: http.MethodPut,
			path:   "/machine-config",
			body: map[string]any{
				"vcpu_count":   p.VCPUCount,
				"mem_size_mib": p.MemSizeMiB,
				"smt":          false,
			},
		},
		{
			method: http.MethodPut,
			path:   "/boot-source",
			body: map[string]any{
				"kernel_image_path": p.KernelImagePath,
				"boot_args":         defaultFirecrackerBootArgs,
			},
		},
		{
			method: http.MethodPut,
			path:   "/drives/rootfs",
			body: map[string]any{
				"drive_id":       "rootfs",
				"path_on_host":   p.RootfsPath,
				"is_root_device": true,
				"is_read_only":   true,
			},
		},
		{
			method: http.MethodPut,
			path:   "/vsock",
			body: map[string]any{
				"guest_cid": p.VsockCID,
				"uds_path":  p.VsockUDSPath,
			},
		},
	}
	if p.EnableNetwork {
		steps = append(steps, struct {
			method string
			path   string
			body   any
		}{
			method: http.MethodPut,
			path:   "/network-interfaces/eth0",
			body: map[string]any{
				"iface_id":      "eth0",
				"host_dev_name": p.TapDevice,
				"guest_mac":     p.GuestMAC,
			},
		})
	}
	steps = append(steps, struct {
		method string
		path   string
		body   any
	}{
		method: http.MethodPut,
		path:   "/actions",
		body: map[string]any{
			"action_type": "InstanceStart",
		},
	})

	for _, step := range steps {
		if err := client.Do(ctx, sock, step.method, step.path, step.body); err != nil {
			return fmt.Errorf("%s %s: %w", step.method, step.path, err)
		}
	}
	return nil
}

func configureFirecrackerSnapshot(ctx context.Context, client FirecrackerAPIClient, sock, snapPath, memPath string) error {
	if err := client.Do(ctx, sock, http.MethodPut, "/snapshot/load", map[string]any{
		"snapshot_path": snapPath,
		"mem_backend": map[string]any{
			"backend_path": memPath,
			"backend_type": "File",
		},
		"enable_diff_snapshots": false,
		"resume_vm":             false,
	}); err != nil {
		return fmt.Errorf("PUT /snapshot/load: %w", err)
	}
	if err := client.Do(ctx, sock, http.MethodPatch, "/vm", map[string]any{
		"state": "Resumed",
	}); err != nil {
		return fmt.Errorf("PATCH /vm: %w", err)
	}
	return nil
}

func (e *MicroVMExecutor) executeWasmtime(
	ctx context.Context,
	cfg MicroVMConfig,
	wasmBin string,
	artifact v1.ToolArtifact,
	input map[string]any,
) ExecutionResult {
	start := time.Now()

	if err := validateSafeFSPath("wasmtime_binary", wasmBin, true); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "MicroVMConfigError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}

	hasAllowlist := len(artifact.SecurityManifest.EgressAllowlist) > 0
	if hasAllowlist && cfg.Egress == nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressSetupError",
			ErrorMessage: "egress proxy hook is required when security_manifest.egress_allowlist is non-empty (fail-closed)",
			DurationMS:   MeasureExecution(start),
		}
	}

	tmpDir, err := createMicroVMWorkDir(cfg.WorkBaseDir)
	if err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: err.Error(),
			DurationMS:   MeasureExecution(start),
		}
	}
	defer removeTempDirBestEffort(tmpDir)

	codeDir := filepath.Join(tmpDir, "code")
	outDir := filepath.Join(tmpDir, "out")
	if err := os.MkdirAll(codeDir, 0o700); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create code dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "SandboxSetupError",
			ErrorMessage: fmt.Sprintf("create out dir: %v", err),
			DurationMS:   MeasureExecution(start),
		}
	}

	// 准备 Wasm 模块或语言 WASI 运行时载荷
	var wasmModulePath string
	var guestArgs []string
	rawSrc := artifact.Payload.SourceCode
	if isRawWasm(rawSrc) || strings.HasPrefix(strings.TrimSpace(rawSrc), wasmBase64Prefix) {
		var wasmBytes []byte
		if isRawWasm(rawSrc) {
			if len(rawSrc) > maxWasmPayloadBytes {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: fmt.Sprintf("raw wasm module exceeds maximum allowed size (%d bytes)", maxWasmPayloadBytes),
					DurationMS:   MeasureExecution(start),
				}
			}
			wasmBytes = []byte(rawSrc)
		} else {
			encoded := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawSrc), wasmBase64Prefix))
			compact := strings.NewReplacer("\r", "", "\n", "").Replace(encoded)
			maxEncodedLen := base64.StdEncoding.EncodedLen(maxWasmPayloadBytes)
			if len(compact) > maxEncodedLen {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: fmt.Sprintf("base64 wasm module exceeds maximum allowed size (%d bytes)", maxWasmPayloadBytes),
					DurationMS:   MeasureExecution(start),
				}
			}
			wasmBytes, err = base64.StdEncoding.DecodeString(compact)
			if err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: fmt.Sprintf("decode base64 wasm module: %v", err),
					DurationMS:   MeasureExecution(start),
				}
			}
			if len(wasmBytes) > maxWasmPayloadBytes {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: fmt.Sprintf("decoded wasm module exceeds maximum allowed size (%d bytes)", maxWasmPayloadBytes),
					DurationMS:   MeasureExecution(start),
				}
			}
			if !bytes.HasPrefix(wasmBytes, []byte(wasmMagicHeader)) {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: "decoded wasm payload missing valid \\x00asm magic header",
					DurationMS:   MeasureExecution(start),
				}
			}
		}
		wasmModulePath = filepath.Join(codeDir, "tool.wasm")
		if err := os.WriteFile(wasmModulePath, wasmBytes, 0o400); err != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "SandboxSetupError",
				ErrorMessage: fmt.Sprintf("write wasm module: %v", err),
				DurationMS:   MeasureExecution(start),
			}
		}
		guestArgs = []string{"/workspace/out/" + resultFileName}
	} else {
		modName, funcName, extHint, parseErr := parseEntrypoint(artifact.Payload.Entrypoint)
		if parseErr != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    "InvalidEntrypoint",
				ErrorMessage: parseErr.Error(),
				DurationMS:   MeasureExecution(start),
			}
		}
		lang := detectRuntimeLanguage(artifact.RuntimeFingerprint.BaseImage, extHint)
		if lang == "node" {
			if err := validateSafeFSPath("wasm_node_module", cfg.WasmNodeModule, true); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: "node wasi execution requires valid wasm_node_module: " + err.Error(),
					DurationMS:   MeasureExecution(start),
				}
			}
			wasmModulePath = cfg.WasmNodeModule
			ext := ".js"
			if extHint == ".mjs" || extHint == ".cjs" || extHint == ".js" {
				ext = extHint
			}
			if err := os.WriteFile(filepath.Join(codeDir, modName+ext), []byte(rawSrc), 0o644); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "SandboxSetupError",
					ErrorMessage: fmt.Sprintf("write node module: %v", err),
					DurationMS:   MeasureExecution(start),
				}
			}
			if err := os.WriteFile(filepath.Join(codeDir, nodeHarnessFileName), []byte(nodeHarnessScript), 0o644); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "SandboxSetupError",
					ErrorMessage: fmt.Sprintf("write node harness: %v", err),
					DurationMS:   MeasureExecution(start),
				}
			}
			guestArgs = []string{
				"/workspace/code/" + nodeHarnessFileName,
				"/workspace/code/" + modName + ext,
				funcName,
				"/workspace/out/" + resultFileName,
			}
		} else {
			if err := validateSafeFSPath("wasm_python_module", cfg.WasmPythonModule, true); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "MicroVMConfigError",
					ErrorMessage: "python wasi execution requires valid wasm_python_module: " + err.Error(),
					DurationMS:   MeasureExecution(start),
				}
			}
			wasmModulePath = cfg.WasmPythonModule
			if err := os.WriteFile(filepath.Join(codeDir, modName+".py"), []byte(rawSrc), 0o644); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "SandboxSetupError",
					ErrorMessage: fmt.Sprintf("write python module: %v", err),
					DurationMS:   MeasureExecution(start),
				}
			}
			if err := os.WriteFile(filepath.Join(codeDir, pythonHarnessFileName), []byte(pythonHarnessScript), 0o644); err != nil {
				return ExecutionResult{
					Success:      false,
					ErrorType:    "SandboxSetupError",
					ErrorMessage: fmt.Sprintf("write python harness: %v", err),
					DurationMS:   MeasureExecution(start),
				}
			}
			guestArgs = []string{
				"-I", "-X", "utf8", "-B",
				"/workspace/code/" + pythonHarnessFileName,
				"/workspace/code/" + modName + ".py",
				funcName,
				"/workspace/out/" + resultFileName,
			}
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

	memMB := cfg.WasmMaxMemoryMB
	if artifact.RuntimeFingerprint.MemoryLimitMB > 0 {
		memMB = artifact.RuntimeFingerprint.MemoryLimitMB
	}
	memMB = clampInt(memMB, minWasmMaxMemoryMB, maxWasmMaxMemoryMB)
	memBytes := int64(memMB) * 1024 * 1024

	args := []string{
		"run",
		"--fuel=" + strconv.FormatUint(cfg.WasmFuelLimit, 10),
		"-W", "max-wasm-stack=" + strconv.Itoa(defaultWasmMaxStackBytes),
		"-W", "memory-reservation=" + strconv.FormatInt(memBytes, 10),
		"--dir=" + codeDir + "::/workspace/code",
		"--dir=" + outDir + "::/workspace/out",
		"--env", "HOME=/tmp",
		"--env", "TMPDIR=/tmp",
		"--env", "PYTHONDONTWRITEBYTECODE=1",
		"--env", "PYTHONUTF8=1",
	}
	// 注意：短期会话代理凭据通过 --env 传入时在 Linux 上可能对同权限 /proc/<pid>/cmdline 可见，
	// 生产环境应搭配短生命周期会话 Token 与受限宿主机命名空间。
	if hasAllowlist && egressSess != nil && egressSess.ProxyURL != "" {
		args = append(args,
			"-S", "http=y",
			"--env", "HTTP_PROXY="+egressSess.ProxyURL,
			"--env", "HTTPS_PROXY="+egressSess.ProxyURL,
			"--env", "http_proxy="+egressSess.ProxyURL,
			"--env", "https_proxy="+egressSess.ProxyURL,
		)
		if noProxy := sanitizeNoProxy(egressSess.NoProxy); noProxy != "" {
			args = append(args,
				"--env", "NO_PROXY="+noProxy,
				"--env", "no_proxy="+noProxy,
			)
		}
	}
	args = append(args, wasmModulePath)
	args = append(args, guestArgs...)

	timeout := cfg.DefaultTimeout
	if artifact.RuntimeFingerprint.TimeoutMS > 0 {
		timeout = ClampTimeoutMS(artifact.RuntimeFingerprint.TimeoutMS, int(cfg.DefaultTimeout/time.Millisecond))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdoutBuf := newLimitedBuffer(cfg.MaxOutputBytes)
	stderrBuf := newLimitedBuffer(cfg.MaxOutputBytes)
	runErr := cfg.Runner.Run(runCtx, wasmBin, args, inBytes, stdoutBuf, stderrBuf)
	durationMS := MeasureExecution(start)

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
				ErrorMessage: fmt.Sprintf("wasmtime execution exceeded timeout %s", timeout),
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
	if readErr == nil && len(rawRes) > 0 {
		var parsed harnessResult
		if err := json.Unmarshal(rawRes, &parsed); err == nil {
			return finalizeHarnessResult(parsed, runErr, stderrBuf, durationMS, summary, "WasmtimeError")
		}
		return ExecutionResult{
			Success:      false,
			ErrorType:    "WasmtimeError",
			ErrorMessage: fmt.Sprintf("malformed wasmtime result JSON: %v", err),
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   durationMS,
			HTTPExchange: summary.LastExchange,
		}
	}

	// 纯 .wasm 模块若直接向 stdout 输出 JSON 结果，也允许安全解析
	stdoutText := strings.TrimSpace(stdoutBuf.String())
	if runErr == nil && stdoutText != "" && (isRawWasm(rawSrc) || strings.HasPrefix(strings.TrimSpace(rawSrc), wasmBase64Prefix)) {
		var parsed harnessResult
		if err := json.Unmarshal([]byte(stdoutText), &parsed); err == nil && (parsed.Success || parsed.ErrorType != "" || parsed.ErrorMessage != "") {
			return finalizeHarnessResult(parsed, nil, stderrBuf, durationMS, summary, "WasmtimeError")
		}
		var outMap map[string]any
		if err := json.Unmarshal([]byte(stdoutText), &outMap); err == nil {
			return ExecutionResult{
				Success:      true,
				Output:       outMap,
				DurationMS:   durationMS,
				HTTPExchange: summary.LastExchange,
			}
		}
	}

	errMsg := "wasmtime failed without structured output"
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		errMsg = readErr.Error()
	} else if runErr != nil {
		errMsg = runErr.Error()
	}
	stderrText := strings.TrimSpace(stderrBuf.String())
	if stderrText != "" {
		errMsg = stderrText
	} else if stdoutText != "" {
		stderrText = stdoutText
	}
	return ExecutionResult{
		Success:      false,
		ErrorType:    "WasmtimeError",
		ErrorMessage: errMsg,
		StackTrace:   stderrText,
		DurationMS:   durationMS,
		HTTPExchange: summary.LastExchange,
	}
}

func finalizeHarnessResult(parsed harnessResult, runErr error, stderrBuf *limitedBuffer, durationMS int64, summary EgressSummary, exitErrType string) ExecutionResult {
	if parsed.Success {
		if runErr != nil {
			return ExecutionResult{
				Success:      false,
				ErrorType:    exitErrType,
				ErrorMessage: fmt.Sprintf("sandbox exited with error after writing result: %v", runErr),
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

func buildMicroVMErrorResult(errType string, err error, summary EgressSummary, stderrBuf *limitedBuffer, start time.Time) ExecutionResult {
	if summary.BlockedError != "" {
		return ExecutionResult{
			Success:      false,
			ErrorType:    "EgressPolicyViolation",
			ErrorMessage: summary.BlockedError,
			StackTrace:   strings.TrimSpace(stderrBuf.String()),
			DurationMS:   MeasureExecution(start),
			HTTPExchange: summary.LastExchange,
		}
	}
	return ExecutionResult{
		Success:      false,
		ErrorType:    errType,
		ErrorMessage: err.Error(),
		StackTrace:   strings.TrimSpace(stderrBuf.String()),
		DurationMS:   MeasureExecution(start),
		HTTPExchange: summary.LastExchange,
	}
}

// unixFirecrackerClient 通过 Unix Domain Socket 调用 Firecracker REST 控制面 API。
type unixFirecrackerClient struct {
	timeout time.Duration
}

func newUnixFirecrackerClient(timeout time.Duration) *unixFirecrackerClient {
	if timeout <= 0 {
		timeout = defaultFirecrackerAPITimeout
	}
	return &unixFirecrackerClient{timeout: timeout}
}

func (c *unixFirecrackerClient) Do(ctx context.Context, sockPath, method, path string, body any) error {
	dialer := &net.Dialer{Timeout: c.timeout}
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   c.timeout,
	}
	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal firecracker request: %w", err)
		}
		reqBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, reqBody)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errData, _ := io.ReadAll(io.LimitReader(resp.Body, maxFirecrackerAPIErrorBytes))
		return fmt.Errorf("firecracker API %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(errData)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxFirecrackerAPIErrorBytes))
	return nil
}

// vsockGuestRPC 通过 Firecracker vsock Unix Socket 协议与 Guest Agent 交换 JSON 载荷。
type vsockGuestRPC struct{}

func newVsockGuestRPC() *vsockGuestRPC {
	return &vsockGuestRPC{}
}

func (g *vsockGuestRPC) Invoke(ctx context.Context, vsockPath string, port uint32, req MicroVMGuestRequest) (harnessResult, error) {
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", vsockPath)
	if err != nil {
		return harnessResult{}, fmt.Errorf("dial vsock uds: %w", err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stopWatch()

	// Firecracker vsock 握手: 发送 "CONNECT <port>\n"，期待 "OK <host_port>\n"（严格限制握手行 <= 256 字节）
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		return harnessResult{}, fmt.Errorf("send vsock CONNECT: %w", err)
	}
	handshakeReader := bufio.NewReader(io.LimitReader(conn, 256))
	ack, err := handshakeReader.ReadString('\n')
	if err != nil {
		return harnessResult{}, fmt.Errorf("read vsock ack: %w", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(ack), "OK ") {
		return harnessResult{}, fmt.Errorf("unexpected vsock handshake response %q", strings.TrimSpace(ack))
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return harnessResult{}, fmt.Errorf("marshal guest request: %w", err)
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return harnessResult{}, fmt.Errorf("write guest request: %w", err)
	}

	// 支持 Guest Agent 按单条 JSON 行响应，无需强依赖对端立即关闭连接（EOF）
	dec := json.NewDecoder(io.MultiReader(handshakeReader, io.LimitReader(conn, maxResultFileBytes+1)))
	var parsed harnessResult
	if err := dec.Decode(&parsed); err != nil {
		return harnessResult{}, fmt.Errorf("decode guest response JSON: %w", err)
	}
	return parsed, nil
}

func verifySnapshotNoNetworkManifest(snapshotPath string) error {
	manifestPath := snapshotPath + ".manifest.json"
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("snapshot isolation manifest %q missing (fail-closed): %w", manifestPath, err)
	}
	var meta struct {
		HasNetwork *bool `json:"has_network"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("invalid snapshot isolation manifest %q: %w", manifestPath, err)
	}
	if meta.HasNetwork == nil || *meta.HasNetwork {
		return fmt.Errorf("snapshot %q does not guarantee network-free state (has_network must be false)", snapshotPath)
	}
	return nil
}

func waitForSocket(ctx context.Context, sockPath string, timeout time.Duration, procDone <-chan struct{}, getProcErr func() error) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(microVMSocketPollInterval)
	defer ticker.Stop()

	exitedErr := func() error {
		if getProcErr != nil {
			if err := getProcErr(); err != nil {
				return fmt.Errorf("firecracker exited before socket ready: %w", err)
			}
		}
		return errors.New("firecracker exited unexpectedly before socket ready")
	}

	for {
		// 优先检查进程是否已退出，避免进程创建 socket 后秒崩残留文件被误判为就绪
		select {
		case <-procDone:
			return exitedErr()
		default:
		}
		if info, err := os.Lstat(sockPath); err == nil {
			select {
			case <-procDone:
				return exitedErr()
			default:
			}
			if info.Mode()&os.ModeSocket != 0 {
				return nil
			}
			return fmt.Errorf("api socket path %s exists but is not a unix socket (mode %s)", sockPath, info.Mode())
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s", timeout, sockPath)
		}
		select {
		case <-procDone:
			return exitedErr()
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func waitProcessExit(procDone <-chan struct{}) {
	if procDone == nil {
		return
	}
	select {
	case <-procDone:
	case <-time.After(containerCleanupTimeout):
	}
}

func createMicroVMWorkDir(workBase string) (string, error) {
	if workBase != "" {
		absBase, err := filepath.Abs(workBase)
		if err != nil {
			return "", fmt.Errorf("resolve work base dir: %w", err)
		}
		workBase = absBase
		if err := os.MkdirAll(workBase, 0o700); err != nil {
			return "", fmt.Errorf("create work base dir: %w", err)
		}
	}
	tmpDir, err := os.MkdirTemp(workBase, "evoreg-vm-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir: %w", err)
	}
	if absTmp, err := filepath.Abs(tmpDir); err == nil {
		tmpDir = absTmp
	}
	return tmpDir, nil
}

func validateSafeFSPath(label, p string, required bool) error {
	p = strings.TrimSpace(p)
	if p == "" {
		if required {
			return fmt.Errorf("%s is required", label)
		}
		return nil
	}
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("%s must not start with '-'", label)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("%s contains forbidden control character", label)
	}
	return nil
}

func isValidProxyHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	if trimmed == "" {
		return false
	}
	if net.ParseIP(trimmed) != nil {
		return true
	}
	return proxyHostnamePat.MatchString(trimmed)
}

func isRawWasm(src string) bool {
	return len(src) >= 4 && strings.HasPrefix(src, wasmMagicHeader)
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func newMicroVMID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evovm-%d", time.Now().UnixNano())
	}
	return "evovm-" + hex.EncodeToString(b[:])
}
